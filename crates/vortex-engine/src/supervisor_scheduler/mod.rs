//! Scheduler execution helpers for [`SupervisorCore`]: applying [`SchedulerActions`],
//! parallel pause-for-hold fan-out with retryable rollback (`C2-017`), single-flight promotion
//! via [`ReservedPromotion`], live actor queue migration (`C2-019`), and pre-flushed `30s`
//! post-action safety execution (`C2-018`).

mod actors;
mod control;

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use vortex_application::AppResult;
use vortex_domain::{DownloadCommand, DownloadId, DownloadState, Priority, Queue, QueueId};
use vortex_error::TraceId;

use crate::scheduler::SchedulerActions;
use crate::supervisor::{ReservedPromotion, SupervisorCore};
use crate::worker::ActorControlMsg;

const MIGRATE_SEND_TIMEOUT: Duration = Duration::from_secs(1);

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

        // 1. Durably pause held downloads in PARALLEL (`0` retries), rolling back `pausing_for_hold`
        //    on any spawning-slot miss or transient pause error so the next tick retries (`C2-017`)!
        self.pause_held_downloads_parallel(actions.to_pause_and_hold, trace_id)
            .await;

        // 2. Promote newly admitted queued or previously suspended downloads in `(Priority DESC, FIFO)` order.
        self.promote_reserved_downloads(reserved_promotions, trace_id)
            .await;

        // 3. Flush PersistenceActor + SQLite WAL strictly BEFORE executing any 0s post-action (`C2-018`)!
        for (queue_id, action) in actions.post_actions_to_execute {
            self.execute_post_action_safely(&queue_id, action, trace_id)
                .await;
        }
    }

    async fn pause_held_downloads_parallel(
        self: &Arc<Self>,
        pause_ids: Vec<DownloadId>,
        trace_id: TraceId,
    ) {
        if pause_ids.is_empty() {
            return;
        }
        let mut join_set = JoinSet::new();
        for pause_id in pause_ids {
            let core = Arc::clone(self);
            join_set.spawn(async move {
                let outcome = core.pause_active_slot_for_hold(pause_id, trace_id).await;
                if !outcome {
                    let _ = core
                        .lock_inner()
                        .scheduler
                        .rollback_pause_for_hold(pause_id);
                }
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    pub(crate) async fn promote_reserved_downloads(
        self: &Arc<Self>,
        promotions: Vec<ReservedPromotion>,
        trace_id: TraceId,
    ) {
        for item in promotions {
            self.promote_single_reserved(item, trace_id).await;
        }
    }

    async fn promote_single_reserved(self: &Arc<Self>, item: ReservedPromotion, trace_id: TraceId) {
        let ReservedPromotion { id, cancel, guard } = item;
        // Bind before `if let` so the `MutexGuard` drops BEFORE `finalize_actor_spawn` re-locks `L1`!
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
        self.resume_suspended_promotion(id, cancel, guard, trace_id)
            .await;
    }

    async fn resume_suspended_promotion(
        self: &Arc<Self>,
        id: DownloadId,
        cancel: tokio_util::sync::CancellationToken,
        guard: crate::supervisor::SlotReservationGuard,
        trace_id: TraceId,
    ) {
        // Previously active download durably paused by scheduler (window closed / metered network):
        // reload from SQLite and resume cleanly (`Paused -> Probing`, zero retry consumption!).
        // Any `Err` / `None` / `Completed` returns early so `guard` rolls back slot & sleep_guard (`C2-006`)!
        let Ok(Some(stored)) = self.download_repo.find(id, trace_id).await else {
            return;
        };
        let mut stored = Box::new(stored);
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
                .save_and_wait((*stored).clone(), evs, trace_id)
                .await
                .is_ok()
        {
            let _ = self.finalize_actor_spawn(*stored, None, cancel, guard, trace_id);
        }
    }

    pub(crate) async fn run_sync_queue(
        self: &Arc<Self>,
        queue: Queue,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.ctx
            .rate_limiter
            .set_queue_limit(queue.id.clone(), queue.speed_limit_bps);
        let actions = self.lock_inner().scheduler.upsert_queue(queue);
        self.apply_scheduler_actions_with_promotions(actions, Vec::new(), trace_id)
            .await;
        self.run_tick_scheduler_cached(trace_id).await
    }

    pub(crate) async fn run_remove_queue(
        self: &Arc<Self>,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let main_id = QueueId::main_queue();

        let (events, migrate_targets) = {
            let mut guard = self.lock_inner();
            let outcome = guard.scheduler.remove_queue(&queue_id);
            for wid in &outcome.migrated_waiting {
                if let Some(w) = guard.waiting.get_mut(wid) {
                    w.download.set_queue_id(main_id.clone(), now_ms);
                }
            }
            let targets: Vec<tokio::sync::mpsc::Sender<ActorControlMsg>> = outcome
                .migrated_active
                .iter()
                .filter_map(|&aid| guard.active_ctrl_tx(aid))
                .collect();
            (outcome.events, targets)
        };

        // C2-019: Switch live migrated actors to `"main"`'s rate-limiter bucket immediately!
        for tx in migrate_targets {
            send_migrate_queue(&tx, main_id.clone()).await;
        }
        self.ctx
            .rate_limiter
            .set_queue_limit(queue_id.clone(), None);
        for ev in events {
            self.event_bus.publish(ev);
        }
        self.run_tick_scheduler_cached(trace_id).await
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

        let (live_ctrl_tx, reserved) = {
            let mut guard = self.lock_inner();
            if let Some(w) = guard.waiting.get_mut(&id) {
                w.download.set_queue_id(new_queue_id.clone(), now_ms);
            }
            let promoted = guard.scheduler.move_download_to_queue(
                id,
                new_queue_id.clone(),
                now_ms,
                metered_hold,
            );
            let ctrl = guard.active_ctrl_tx(id);
            let res = self.reserve_promoted_slots(&mut guard, promoted);
            (ctrl, res)
        };

        // C2-019 (`W2-R3-07`): Immediately notify any live actor to switch its rate-limiter bucket!
        if let Some(tx) = live_ctrl_tx {
            send_migrate_queue(&tx, new_queue_id).await;
        }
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

    /// Explicit scheduler tick (refreshes metered state off-Tokio on the dedicated OS thread first,
    /// then evaluates time windows, concurrency caps, promotions, and `30s` countdowns — `C2-017`).
    pub(crate) async fn run_tick_scheduler(self: &Arc<Self>, trace_id: TraceId) -> AppResult<()> {
        let _ = self.metered_watcher.refresh_off_tokio().await;
        self.run_tick_scheduler_cached(trace_id).await
    }

    /// Lock-free cached scheduler tick used by the background `1s` / `metered_rx` loop (`0` COM calls!).
    pub(crate) async fn run_tick_scheduler_cached(
        self: &Arc<Self>,
        trace_id: TraceId,
    ) -> AppResult<()> {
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
}

async fn send_migrate_queue(
    tx: &tokio::sync::mpsc::Sender<ActorControlMsg>,
    new_queue_id: QueueId,
) {
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let msg = ActorControlMsg::MigrateQueue {
        new_queue_id,
        ack: ack_tx,
    };
    let _ = tokio::time::timeout(MIGRATE_SEND_TIMEOUT, async {
        if tx.send(msg).await.is_ok() {
            let _ = ack_rx.await;
        }
    })
    .await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
