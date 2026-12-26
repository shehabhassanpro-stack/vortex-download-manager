//! Parallel queue control (`start_queue`, `stop_queue`, `pause_all`), indexed per-queue
//! startup queries, and pause/cancel entrypoints for [`SupervisorCore`] (`C2-017`, `C2-020`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::task::JoinSet;
use vortex_application::{AppResult, DownloadListFilter};
use vortex_domain::{DownloadCommand, DownloadId, DownloadState, QueueId};
use vortex_error::{TraceId, VortexError};

use crate::supervisor::SupervisorCore;

use super::actors::{LiveControlTarget, extract_live_target};

impl SupervisorCore {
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

        // C2-020: Indexed per-queue query (`WHERE queue_id = ?1`) — NEVER full-table `list_all()`!
        let filter = DownloadListFilter {
            queue_id: Some(queue_id.as_str().to_owned()),
            ..DownloadListFilter::default()
        };
        let mut candidates: Vec<_> = self
            .download_repo
            .list_filtered_page(&filter, trace_id)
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
                self.resume_download_inner(dl.id(), trace_id).await?;
                count += 1;
            }
        }

        self.run_tick_scheduler_cached(trace_id).await?;
        Ok(count)
    }

    pub(crate) async fn run_stop_queue(
        self: &Arc<Self>,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<usize> {
        let (active_targets, waiting_downloads, remaining_waiting_ids, events) = {
            let mut guard = self.lock_inner();
            let (active_ids, waiting_ids, events) = guard.scheduler.stop_queue(&queue_id);
            let mut parked = Vec::new();
            let mut db_waiting = Vec::new();
            for wid in waiting_ids {
                if let Some(w) = guard.waiting.remove(&wid) {
                    parked.push(w.download);
                } else {
                    db_waiting.push(wid);
                }
            }
            let targets: Vec<(DownloadId, LiveControlTarget)> = active_ids
                .into_iter()
                .filter_map(|aid| extract_live_target(guard.actors.get(&aid)).map(|t| (aid, t)))
                .collect();
            (targets, parked, db_waiting, events)
        };

        for ev in events {
            self.event_bus.publish(ev);
        }

        // C2-020: Fan out active actor pauses concurrently via JoinSet (`O(max_actor_latency) <= 3s`)!
        let mut active_join_set = JoinSet::new();
        for (aid, target) in active_targets {
            let core = Arc::clone(self);
            active_join_set.spawn(async move {
                let _ = core.send_pause_to_target(aid, target, trace_id).await;
                1_usize
            });
        }

        let mut stopped = 0_usize;
        let now_ms = self.ctx.clock.now_unix_ms();
        for mut dl in waiting_downloads {
            if let Ok(evs) = dl.apply(DownloadCommand::Pause, now_ms, trace_id) {
                let _ = self.ctx.persistence.save_and_wait(dl, evs, trace_id).await;
            }
            stopped += 1;
        }
        for wid in remaining_waiting_ids {
            if let Ok(Some(mut stored)) = self.download_repo.find(wid, trace_id).await {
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
        while let Some(res) = active_join_set.join_next().await {
            if let Ok(n) = res {
                stopped += n;
            }
        }
        Ok(stopped)
    }

    /// Parallel `JoinSet` `pause_all` (`C2-020` / `W2-T10`): captures and drains all waiting items
    /// atomically up front so pausing actor #1 never promotes waiting item #2, then pauses all
    /// live actors concurrently (`8 x 400ms` completes in `< 600ms`!).
    pub(crate) async fn run_pause_all(self: &Arc<Self>, trace_id: TraceId) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();

        let (waiting_downloads, active_targets) = {
            let mut guard = self.lock_inner();
            let waiting_ids: Vec<DownloadId> = guard.waiting.keys().copied().collect();
            let mut parked = Vec::with_capacity(waiting_ids.len());
            for wid in waiting_ids {
                if let Some(w) = guard.waiting.remove(&wid) {
                    parked.push(w.download);
                }
                let _ = guard.scheduler.remove_download(wid, now_ms, metered_hold);
            }
            let active_ids: Vec<DownloadId> = guard.actors.keys().copied().collect();
            let mut targets = Vec::with_capacity(active_ids.len());
            for aid in active_ids {
                guard.scheduler.clear_scheduler_hold(aid);
                if let Some(target) = extract_live_target(guard.actors.get(&aid)) {
                    targets.push((aid, target));
                }
            }
            (parked, targets)
        };

        let mut join_set = JoinSet::new();
        for (aid, target) in active_targets {
            let core = Arc::clone(self);
            join_set.spawn(async move { core.send_pause_to_target(aid, target, trace_id).await });
        }

        for mut dl in waiting_downloads {
            if let Ok(evs) = dl.apply(DownloadCommand::Pause, now_ms, trace_id) {
                let _ = self.ctx.persistence.save_and_wait(dl, evs, trace_id).await;
            }
        }

        let mut first_err: Option<VortexError> = None;
        while let Some(joined) = join_set.join_next().await {
            if let Ok(Err(err)) = joined
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    pub(crate) async fn run_pause_download(
        self: &Arc<Self>,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();

        let (waiting_opt, live_target, reserved_promotions) = {
            let mut guard = self.lock_inner();
            if let Some(waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (Some(waiting), None, res)
            } else if let Some(target) = extract_live_target(guard.actors.get(&id)) {
                guard.scheduler.clear_scheduler_hold(id);
                (None, Some(target), Vec::new())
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

        if let Some(target) = live_target {
            return self.send_pause_to_target(id, target, trace_id).await;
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
        let (waiting_opt, live_target, reserved_promotions) = {
            let mut guard = self.lock_inner();
            if let Some(waiting) = guard.waiting.remove(&id) {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (Some(waiting), None, res)
            } else if let Some(target) = extract_live_target(guard.actors.get(&id)) {
                guard.scheduler.clear_scheduler_hold(id);
                (None, Some(target), Vec::new())
            } else {
                let promoted = guard.scheduler.remove_download(id, now_ms, metered_hold);
                let res = self.reserve_promoted_slots(&mut guard, promoted);
                (None, None, res)
            }
        };

        if let Some(waiting) = waiting_opt {
            Box::pin(self.finalize_non_live_cancel(
                waiting.download,
                delete_partial_files,
                trace_id,
            ))
            .await?;
            self.promote_reserved_downloads(reserved_promotions, trace_id)
                .await;
            return Ok(());
        }

        if let Some(target) = live_target {
            let cancel_res =
                Box::pin(self.send_cancel_to_target(id, target, delete_partial_files, trace_id))
                    .await;
            if delete_partial_files
                && let Ok(Some(stored)) = self.download_repo.find(id, trace_id).await
            {
                let _ = Box::pin(self.finalize_non_live_cancel(stored, true, trace_id)).await;
            }
            self.promote_reserved_downloads(reserved_promotions, trace_id)
                .await;
            return cancel_res;
        }

        // C2-020 (`W2-T10`): No live actor (Paused/Queued/NeedsAttention/Failed on disk):
        // unlink `.vortex` & `.vortex.meta` off the Tokio runtime and reset persisted progress!
        if let Ok(Some(stored)) = self.download_repo.find(id, trace_id).await {
            Box::pin(self.finalize_non_live_cancel(stored, delete_partial_files, trace_id)).await?;
        }
        self.promote_reserved_downloads(reserved_promotions, trace_id)
            .await;
        Ok(())
    }

    /// Sends `Pause` to an `Active` slot for a scheduler hold (`C2-017`). Returns `true` iff the
    /// pause reached an active actor and succeeded (or exited); returns `false` for `Spawning`
    /// slots or transient failures so the caller rolls back `pausing_for_hold`!
    pub(super) async fn pause_active_slot_for_hold(
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> bool {
        let target_opt = extract_live_target(self.lock_inner().actors.get(&id));
        match target_opt {
            None => true,
            Some(LiveControlTarget::Spawning { .. }) => false,
            Some(target @ LiveControlTarget::Active { .. }) => self
                .send_pause_to_target(id, target, trace_id)
                .await
                .is_ok(),
        }
    }
}
