//! Scheduler execution helpers for [`SupervisorCore`]: applying [`SchedulerActions`],
//! single-flight promotion via [`ReservedPromotion`], pausing on window-close/metered holds,
//! per-download rate-cap purging on Cancel (`C2-005`), and uncancelled `30-second` post-actions.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use vortex_application::{AppResult, PostActionCountdownDto};
use vortex_domain::{
    DownloadCommand, DownloadId, DownloadState, PostCompleteAction, Priority, Queue, QueueId,
};
use vortex_error::TraceId;

use crate::scheduler::SchedulerActions;
use crate::supervisor::{ReservedPromotion, SupervisorCore};
use crate::worker::ActorControlMsg;

impl SupervisorCore {
    pub(crate) async fn apply_scheduler_actions_with_promotions(
        self: &Arc<Self>,
        actions: SchedulerActions,
        reserved_promotions: Vec<ReservedPromotion>,
        trace_id: TraceId,
    ) {
        for ev in actions.events {
            self.event_bus.publish(ev);
        }

        // 1. Durably pause active downloads held by closed schedule windows or metered network (`0` retries!)
        for pause_id in actions.to_pause_and_hold {
            let ctrl_opt = self.lock_inner().active_ctrl_tx(pause_id);
            if let Some(tx) = ctrl_opt {
                send_pause_with_timeout(&tx, trace_id).await;
            }
        }

        // 2. Promote newly admitted queued or previously suspended downloads in `(Priority DESC, FIFO)` order
        self.promote_reserved_downloads(reserved_promotions, trace_id)
            .await;

        // 3. Execute any post-completion actions whose 30-second countdown reached 0 uncancelled
        for (queue_id, action) in actions.post_actions_to_execute {
            self.execute_post_action(&queue_id, action, trace_id);
        }
    }

    pub(crate) async fn promote_reserved_downloads(
        self: &Arc<Self>,
        promotions: Vec<ReservedPromotion>,
        trace_id: TraceId,
    ) {
        for item in promotions {
            Box::pin(self.promote_single_reserved(item, trace_id)).await;
        }
    }

    async fn promote_single_reserved(self: &Arc<Self>, item: ReservedPromotion, trace_id: TraceId) {
        let ReservedPromotion { id, cancel, guard } = item;
        let waiting_opt = self.lock_inner().waiting.remove(&id);
        if let Some(mut next) = waiting_opt {
            let now_ms = self.ctx.clock.now_unix_ms();
            let _ = next
                .download
                .apply(DownloadCommand::StartProbe, now_ms, next.trace_id);
            let _ = self.finalize_actor_spawn(
                next.download,
                next.preopened_probe,
                cancel,
                guard,
                next.trace_id,
            );
            return;
        }

        // Previously active download durably paused by scheduler (window closed / metered network):
        // reload from SQLite and resume cleanly (`Paused -> Probing`, zero retry consumption!).
        // Any `Err` / `None` / `Completed` returns early so `guard` rolls back slot & sleep_guard (`C2-006`)!
        let Ok(Some(mut stored)) = self.download_repo.find(id, trace_id).await else {
            return;
        };
        if matches!(stored.state(), DownloadState::Completed { .. }) {
            return;
        }
        let now_ms = self.ctx.clock.now_unix_ms();
        let evs = match stored.state() {
            DownloadState::Paused { .. } => stored.apply(DownloadCommand::Resume, now_ms, trace_id),
            DownloadState::Pending
            | DownloadState::Queued { .. }
            | DownloadState::Failed { .. } => {
                stored.apply(DownloadCommand::StartProbe, now_ms, trace_id)
            }
            _ => Ok(Vec::new()),
        };
        if let Ok(evs) = evs
            && self
                .ctx
                .persistence
                .save_and_wait(stored.clone(), evs, trace_id)
                .await
                .is_ok()
        {
            let _ = self.finalize_actor_spawn(stored, None, cancel, guard, trace_id);
        }
    }

    pub(crate) async fn run_start_queue(
        self: &Arc<Self>,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<usize> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        let (metered_hold, raw_metered) = self.current_metered_flags();

        let (actions, reserved) = {
            let mut guard = self.lock_inner();
            let mut acts = guard.scheduler.mark_queue_started(
                &queue_id,
                now_ms,
                now_mono_ms,
                metered_hold,
                raw_metered,
            );
            let to_promote = std::mem::take(&mut acts.to_promote);
            let res = self.reserve_promoted_slots(&mut guard, to_promote);
            (acts, res)
        };
        let mut count = reserved.len();
        self.apply_scheduler_actions_with_promotions(actions, reserved, trace_id)
            .await;

        let mut candidates: Vec<_> = self
            .download_repo
            .list_all(trace_id)
            .await?
            .into_iter()
            .filter(|dl| {
                dl.queue_id() == &queue_id
                    && matches!(
                        dl.state(),
                        DownloadState::Pending
                            | DownloadState::Paused { .. }
                            | DownloadState::Queued { .. }
                            | DownloadState::Failed { .. }
                    )
            })
            .collect();
        candidates.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.times().created_at_ms().cmp(&b.times().created_at_ms()))
        });

        for dl in candidates {
            let already_tracked = {
                let guard = self.lock_inner();
                guard.has_live_slot(dl.id())
                    || guard.waiting.contains_key(&dl.id())
                    || guard.scheduler.is_tracked(dl.id())
            };
            if !already_tracked {
                // Route through single-flight `resume_download_inner` (`C2-002`)!
                self.resume_download_inner(dl.id(), trace_id).await?;
                count += 1;
            }
        }

        self.run_tick_scheduler(trace_id).await?;
        Ok(count)
    }

    pub(crate) async fn run_stop_queue(
        self: &Arc<Self>,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<usize> {
        let (active_ids, waiting_ids, events) = self.lock_inner().scheduler.stop_queue(&queue_id);
        for ev in events {
            self.event_bus.publish(ev);
        }

        let mut stopped = 0_usize;
        let now_ms = self.ctx.clock.now_unix_ms();

        for wid in waiting_ids {
            let waiting_opt = self.lock_inner().waiting.remove(&wid);
            if let Some(mut w) = waiting_opt {
                if let Ok(evs) = w.download.apply(DownloadCommand::Pause, now_ms, trace_id) {
                    let _ = self
                        .ctx
                        .persistence
                        .save_and_wait(w.download, evs, trace_id)
                        .await;
                }
                stopped += 1;
            } else if let Ok(Some(mut stored)) = self.download_repo.find(wid, trace_id).await {
                if let Ok(evs) = stored.apply(DownloadCommand::Pause, now_ms, trace_id) {
                    let _ = self
                        .ctx
                        .persistence
                        .save_and_wait(stored, evs, trace_id)
                        .await;
                }
                stopped += 1;
            }
        }

        for aid in active_ids {
            let ctrl_opt = {
                let guard = self.lock_inner();
                if let Some(slot) = guard.actors.get(&aid) {
                    if let Some(tx) = slot.ctrl_tx() {
                        Some(tx)
                    } else {
                        slot.cancel_token().cancel();
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(tx) = ctrl_opt {
                send_pause_with_timeout(&tx, trace_id).await;
                stopped += 1;
            }
        }

        Ok(stopped)
    }

    fn execute_post_action(
        &self,
        queue_id: &QueueId,
        action: PostCompleteAction,
        trace_id: TraceId,
    ) {
        let res = match action {
            PostCompleteAction::None => Ok(()),
            PostCompleteAction::ExitVortex => self.ctx.platform.request_app_exit(trace_id),
            PostCompleteAction::SleepSystem => self.ctx.platform.request_system_sleep(trace_id),
            PostCompleteAction::ShutdownSystem => {
                self.ctx.platform.request_system_shutdown(trace_id)
            }
        };
        if let Err(err) = res {
            tracing::error!(
                %trace_id,
                queue_id = %queue_id,
                action = action.as_str(),
                error_code = %err.code(),
                detail = %err.as_api_error().technical_detail(),
                "Post-completion action failed cleanly without panicking"
            );
        }
    }

    pub(crate) async fn run_pause_download(
        self: &Arc<Self>,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();

        let (waiting_opt, ctrl_opt, reserved_promotions) = {
            let mut guard = self.lock_inner();
            if let Some(waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (Some(waiting), None, res)
            } else if let Some(slot) = guard.actors.get(&id) {
                let maybe_tx = slot.ctrl_tx();
                if maybe_tx.is_none() {
                    slot.cancel_token().cancel();
                }
                guard.scheduler.clear_scheduler_hold(id);
                (None, maybe_tx, Vec::new())
            } else {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (None, None, res)
            }
        };

        if let Some(mut waiting) = waiting_opt {
            let evs = waiting
                .download
                .apply(DownloadCommand::Pause, now_ms, trace_id)?;
            self.ctx
                .persistence
                .save_and_wait(waiting.download, evs, trace_id)
                .await?;
            self.promote_reserved_downloads(reserved_promotions, trace_id)
                .await;
            return Ok(());
        }

        if let Some(tx) = ctrl_opt {
            send_pause_with_timeout(&tx, trace_id).await;
            return Ok(());
        }

        if let Some(mut stored) = self.download_repo.find(id, trace_id).await? {
            let evs = stored.apply(
                DownloadCommand::Pause,
                self.ctx.clock.now_unix_ms(),
                trace_id,
            )?;
            self.ctx
                .persistence
                .save_and_wait(stored, evs, trace_id)
                .await?;
        }
        self.promote_reserved_downloads(reserved_promotions, trace_id)
            .await;
        Ok(())
    }

    pub(crate) async fn run_cancel_download(
        self: &Arc<Self>,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        // C2-005: Cancel is terminal — purge per-download rate limit cap & bucket state!
        self.ctx.rate_limiter.purge_download_state(id);

        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();
        let (waiting_opt, ctrl_opt, reserved_promotions) = {
            let mut guard = self.lock_inner();
            if let Some(waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (Some(waiting), None, res)
            } else if let Some(slot) = guard.actors.get(&id) {
                let maybe_tx = slot.ctrl_tx();
                if maybe_tx.is_none() {
                    slot.cancel_token().cancel();
                }
                guard.scheduler.clear_scheduler_hold(id);
                (None, maybe_tx, Vec::new())
            } else {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (None, None, res)
            }
        };

        if let Some(waiting) = waiting_opt {
            if delete_partial_files {
                let _ = tokio::fs::remove_file(waiting.download.temp_path()).await;
                let _ = tokio::fs::remove_file(waiting.download.meta_sidecar_path()).await;
            }
            self.promote_reserved_downloads(reserved_promotions, trace_id)
                .await;
            return Ok(());
        }

        if let Some(tx) = ctrl_opt {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx
                .send(ActorControlMsg::Cancel {
                    delete_partial: delete_partial_files,
                    trace_id,
                    ack: ack_tx,
                })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(Duration::from_secs(3), ack_rx).await;
            }
        }
        self.promote_reserved_downloads(reserved_promotions, trace_id)
            .await;
        Ok(())
    }

    pub(crate) async fn run_sync_queue(
        self: &Arc<Self>,
        queue: Queue,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.ctx
            .rate_limiter
            .set_queue_limit(queue.id.clone(), queue.speed_limit_bps);
        let events = self.lock_inner().scheduler.upsert_queue(queue);
        for ev in events {
            self.event_bus.publish(ev);
        }
        self.run_tick_scheduler(trace_id).await
    }

    pub(crate) async fn run_remove_queue(
        self: &Arc<Self>,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.ctx
            .rate_limiter
            .set_queue_limit(queue_id.clone(), None);
        let events = self.lock_inner().scheduler.remove_queue(&queue_id);
        for ev in events {
            self.event_bus.publish(ev);
        }
        self.run_tick_scheduler(trace_id).await
    }

    pub(crate) async fn run_move_download_to_queue(
        self: &Arc<Self>,
        id: DownloadId,
        new_queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let _ = self
            .ctx
            .persistence
            .update_queue_and_priority(id, Some(new_queue_id.clone()), None, now_ms, trace_id)
            .await?;
        let (metered_hold, _) = self.current_metered_flags();
        let reserved = {
            let mut guard = self.lock_inner();
            if let Some(w) = guard.waiting.get_mut(&id) {
                w.download.set_queue_id(new_queue_id.clone(), now_ms);
            }
            let promoted =
                guard
                    .scheduler
                    .move_download_to_queue(id, new_queue_id, now_ms, metered_hold);
            self.reserve_promoted_slots(&mut guard, promoted)
        };
        self.promote_reserved_downloads(reserved, trace_id).await;
        Ok(())
    }

    pub(crate) async fn run_set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let _ = self
            .ctx
            .persistence
            .update_queue_and_priority(id, None, Some(priority), now_ms, trace_id)
            .await?;
        let mut guard = self.lock_inner();
        if let Some(w) = guard.waiting.get_mut(&id) {
            w.download.set_priority(priority, now_ms);
        }
        guard.scheduler.set_download_priority(id, priority);
        Ok(())
    }

    pub(crate) fn run_cancel_post_action(&self, queue_id: &QueueId) -> bool {
        let (cancelled, events) = self.lock_inner().scheduler.cancel_post_action(queue_id);
        for ev in events {
            self.event_bus.publish(ev);
        }
        cancelled
    }

    pub(crate) async fn run_tick_scheduler(self: &Arc<Self>, trace_id: TraceId) -> AppResult<()> {
        let now_unix_ms = self.ctx.clock.now_unix_ms();
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        let (metered_hold, raw_metered) = self.current_metered_flags();
        let global_max = usize::from(self.ctx.config_rx.borrow().max_concurrent_downloads);

        let (actions, reserved) = {
            let mut guard = self.lock_inner();
            guard.scheduler.set_global_max_parallel(global_max);
            let mut acts =
                guard
                    .scheduler
                    .evaluate_tick(now_unix_ms, now_mono_ms, metered_hold, raw_metered);
            let to_promote = std::mem::take(&mut acts.to_promote);
            let res = self.reserve_promoted_slots(&mut guard, to_promote);
            (acts, res)
        };
        self.apply_scheduler_actions_with_promotions(actions, reserved, trace_id)
            .await;
        Ok(())
    }

    pub(crate) fn run_queue_runtime_stats(&self, queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        self.lock_inner()
            .scheduler
            .queue_runtime_stats(queue_id, now_mono_ms)
    }

    pub(crate) fn run_active_post_action_countdowns(&self) -> Vec<PostActionCountdownDto> {
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        self.lock_inner()
            .scheduler
            .active_post_action_countdowns(now_mono_ms)
    }
}

async fn send_pause_with_timeout(
    tx: &tokio::sync::mpsc::Sender<ActorControlMsg>,
    trace_id: TraceId,
) {
    let (ack_tx, ack_rx) = oneshot::channel();
    if tx
        .send(ActorControlMsg::Pause {
            trace_id,
            ack: ack_tx,
        })
        .await
        .is_ok()
    {
        let _ = tokio::time::timeout(Duration::from_secs(5), ack_rx).await;
    }
}
