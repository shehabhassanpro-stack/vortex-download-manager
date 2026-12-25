//! Scheduler execution helpers for [`EngineSupervisor`]: applying [`SchedulerActions`],
//! promoting queued/suspended downloads, pausing on window-close/metered holds, and
//! executing uncancelled `30-second` post-completion actions (`P2-T13`).

#![forbid(unsafe_code)]

use std::time::Duration;

use tokio::sync::oneshot;
use vortex_application::{AppResult, EngineControlPort, PostActionCountdownDto};
use vortex_domain::{
    DownloadCommand, DownloadId, DownloadState, PostCompleteAction, Priority, Queue, QueueId,
};
use vortex_error::TraceId;

use crate::scheduler::SchedulerActions;
use crate::supervisor::EngineSupervisor;
use crate::worker::ActorControlMsg;

impl EngineSupervisor {
    pub(crate) fn current_metered_flags(&self) -> (bool, bool) {
        let pause_on_metered = self.ctx.config_rx.borrow().pause_on_metered_network;
        if !pause_on_metered {
            return (false, false);
        }
        let raw_metered = self.ctx.platform.is_metered_connection();
        (raw_metered, raw_metered)
    }

    pub(crate) async fn apply_scheduler_actions(
        &self,
        actions: SchedulerActions,
        trace_id: TraceId,
    ) {
        for ev in actions.events {
            self.event_bus.publish(ev);
        }

        // 1. Durably pause any active downloads held by closed schedule windows or metered network (`0` retries consumed!)
        for pause_id in actions.to_pause_and_hold {
            let ctrl_opt = {
                let guard = self.inner.lock().await;
                guard.active.get(&pause_id).map(|e| e.ctrl_tx.clone())
            };
            if let Some(tx) = ctrl_opt {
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
        }

        // 2. Promote newly admitted queued or previously suspended downloads in `(Priority DESC, FIFO)` order
        self.promote_download_ids(actions.to_promote, trace_id)
            .await;

        // 3. Execute any post-completion actions whose 30-second countdown reached 0 uncancelled
        for (queue_id, action) in actions.post_actions_to_execute {
            self.execute_post_action(&queue_id, action, trace_id);
        }
    }

    pub(crate) async fn promote_download_ids(
        &self,
        promoted_ids: Vec<DownloadId>,
        trace_id: TraceId,
    ) {
        for pid in promoted_ids {
            Box::pin(self.promote_single_download(pid, trace_id)).await;
        }
    }

    async fn promote_single_download(&self, pid: DownloadId, trace_id: TraceId) {
        let waiting_opt = self.inner.lock().await.waiting.remove(&pid);
        if let Some(mut next) = waiting_opt {
            let now_ms = self.ctx.clock.now_unix_ms();
            let _ = next
                .download
                .apply(DownloadCommand::StartProbe, now_ms, next.trace_id);
            if self
                .spawn_actor_now(next.download, next.preopened_probe, next.trace_id)
                .await
                .is_err()
            {
                self.abandon_promoted_slot(pid).await;
            }
            return;
        }

        // Previously active download durably paused by scheduler (window closed / metered network):
        // reload from SQLite and resume cleanly (`Paused -> Probing`, zero retry consumption!).
        match self.download_repo.find(pid, trace_id).await {
            Ok(Some(mut stored)) if !matches!(stored.state(), DownloadState::Completed { .. }) => {
                let now_ms = self.ctx.clock.now_unix_ms();
                let evs = match stored.state() {
                    DownloadState::Paused { .. } => {
                        stored.apply(DownloadCommand::Resume, now_ms, trace_id)
                    }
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
                    && self.spawn_actor_now(stored, None, trace_id).await.is_ok()
                {
                    return;
                }
                self.abandon_promoted_slot(pid).await;
            }
            _ => {
                self.abandon_promoted_slot(pid).await;
            }
        }
    }

    async fn abandon_promoted_slot(&self, id: DownloadId) {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();
        let mut guard = self.inner.lock().await;
        let _ = guard.scheduler.remove_download(id, now_ms, metered_hold);
        if guard.active.is_empty() {
            guard.sleep_guard = None;
        }
    }

    pub(crate) async fn run_start_queue(
        &self,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<usize> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        let (metered_hold, raw_metered) = self.current_metered_flags();

        let actions = {
            let mut guard = self.inner.lock().await;
            guard.scheduler.mark_queue_started(
                &queue_id,
                now_ms,
                now_mono_ms,
                metered_hold,
                raw_metered,
            )
        };
        let mut count = actions.to_promote.len();
        self.apply_scheduler_actions(actions, trace_id).await;

        // Also enqueue any persisted Paused/Pending/Queued/Failed downloads belonging to `queue_id`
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

        for mut dl in candidates {
            let already_tracked = {
                let guard = self.inner.lock().await;
                guard.active.contains_key(&dl.id())
                    || guard.waiting.contains_key(&dl.id())
                    || guard.scheduler.is_tracked(dl.id())
            };
            if !already_tracked {
                let evs = match dl.state() {
                    DownloadState::Paused { .. } => {
                        dl.apply(DownloadCommand::Resume, now_ms, trace_id)?
                    }
                    DownloadState::Pending
                    | DownloadState::Queued { .. }
                    | DownloadState::Failed { .. } => {
                        dl.apply(DownloadCommand::StartProbe, now_ms, trace_id)?
                    }
                    _ => Vec::new(),
                };
                self.ctx
                    .persistence
                    .save_and_wait(dl.clone(), evs, trace_id)
                    .await?;
                self.start_download(dl, None, trace_id).await?;
                count += 1;
            }
        }

        self.tick_scheduler(trace_id).await?;
        Ok(count)
    }

    pub(crate) async fn run_stop_queue(
        &self,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<usize> {
        let (active_ids, waiting_ids, events) = {
            let mut guard = self.inner.lock().await;
            guard.scheduler.stop_queue(&queue_id)
        };
        for ev in events {
            self.event_bus.publish(ev);
        }

        let mut stopped = 0_usize;
        let now_ms = self.ctx.clock.now_unix_ms();

        // Pause drained waiting entries cleanly
        for wid in waiting_ids {
            let waiting_opt = self.inner.lock().await.waiting.remove(&wid);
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

        // Durably pause all active actors in this queue
        for aid in active_ids {
            let ctrl_opt = {
                let guard = self.inner.lock().await;
                guard.active.get(&aid).map(|e| e.ctrl_tx.clone())
            };
            if let Some(tx) = ctrl_opt {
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
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();
        let (ctrl_opt, promoted_ids) = {
            let mut guard = self.inner.lock().await;
            if let Some(mut waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let evs = waiting
                    .download
                    .apply(DownloadCommand::Pause, now_ms, trace_id)?;
                drop(guard);
                self.ctx
                    .persistence
                    .save_and_wait(waiting.download, evs, trace_id)
                    .await?;
                self.promote_download_ids(promoted, trace_id).await;
                return Ok(());
            }
            if let Some(tx) = guard.active.get(&id).map(|e| e.ctrl_tx.clone()) {
                guard.scheduler.clear_scheduler_hold(id);
                (Some(tx), Vec::new())
            } else {
                (
                    None,
                    guard.scheduler.remove_download(id, now_ms, metered_hold),
                )
            }
        };

        if let Some(tx) = ctrl_opt {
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
        self.promote_download_ids(promoted_ids, trace_id).await;
        Ok(())
    }

    pub(crate) async fn run_cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();
        let (ctrl_opt, promoted_ids) = {
            let mut guard = self.inner.lock().await;
            if let Some(waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                drop(guard);
                if delete_partial_files {
                    let _ = tokio::fs::remove_file(waiting.download.temp_path()).await;
                    let _ = tokio::fs::remove_file(waiting.download.meta_sidecar_path()).await;
                }
                self.promote_download_ids(promoted, trace_id).await;
                return Ok(());
            }
            if let Some(tx) = guard.active.get(&id).map(|e| e.ctrl_tx.clone()) {
                guard.scheduler.clear_scheduler_hold(id);
                (Some(tx), Vec::new())
            } else {
                (
                    None,
                    guard.scheduler.remove_download(id, now_ms, metered_hold),
                )
            }
        };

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
        self.promote_download_ids(promoted_ids, trace_id).await;
        Ok(())
    }

    pub(crate) async fn run_sync_queue(&self, queue: Queue, trace_id: TraceId) -> AppResult<()> {
        self.ctx
            .rate_limiter
            .set_queue_limit(queue.id.clone(), queue.speed_limit_bps);
        let events = self.inner.lock().await.scheduler.upsert_queue(queue);
        for ev in events {
            self.event_bus.publish(ev);
        }
        self.run_tick_scheduler(trace_id).await
    }

    pub(crate) async fn run_remove_queue(
        &self,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.ctx
            .rate_limiter
            .set_queue_limit(queue_id.clone(), None);
        let events = self.inner.lock().await.scheduler.remove_queue(&queue_id);
        for ev in events {
            self.event_bus.publish(ev);
        }
        self.run_tick_scheduler(trace_id).await
    }

    pub(crate) async fn run_move_download_to_queue(
        &self,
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
        let promoted = {
            let mut guard = self.inner.lock().await;
            if let Some(w) = guard.waiting.get_mut(&id) {
                w.download.set_queue_id(new_queue_id.clone(), now_ms);
            }
            guard
                .scheduler
                .move_download_to_queue(id, new_queue_id, now_ms, metered_hold)
        };
        self.promote_download_ids(promoted, trace_id).await;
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
        let mut guard = self.inner.lock().await;
        if let Some(w) = guard.waiting.get_mut(&id) {
            w.download.set_priority(priority, now_ms);
        }
        guard.scheduler.set_download_priority(id, priority);
        Ok(())
    }

    pub(crate) async fn run_cancel_post_action(&self, queue_id: QueueId) -> bool {
        let (cancelled, events) = self
            .inner
            .lock()
            .await
            .scheduler
            .cancel_post_action(&queue_id);
        for ev in events {
            self.event_bus.publish(ev);
        }
        cancelled
    }

    pub(crate) async fn run_tick_scheduler(&self, trace_id: TraceId) -> AppResult<()> {
        let now_unix_ms = self.ctx.clock.now_unix_ms();
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        let (metered_hold, raw_metered) = self.current_metered_flags();
        let global_max = usize::from(self.ctx.config_rx.borrow().max_concurrent_downloads);

        let actions = {
            let mut guard = self.inner.lock().await;
            guard.scheduler.set_global_max_parallel(global_max);
            guard
                .scheduler
                .evaluate_tick(now_unix_ms, now_mono_ms, metered_hold, raw_metered)
        };
        self.apply_scheduler_actions(actions, trace_id).await;
        Ok(())
    }

    pub(crate) async fn run_queue_runtime_stats(
        &self,
        queue_id: &QueueId,
    ) -> (u32, u32, Option<u32>) {
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        self.inner
            .lock()
            .await
            .scheduler
            .queue_runtime_stats(queue_id, now_mono_ms)
    }

    pub(crate) async fn run_active_post_action_countdowns(&self) -> Vec<PostActionCountdownDto> {
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        self.inner
            .lock()
            .await
            .scheduler
            .active_post_action_countdowns(now_mono_ms)
    }
}
