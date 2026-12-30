//! Multi-Queue fair scheduler enforcing per-queue `max_parallel`, global `max_concurrent_downloads`,
//! two-phase RAII slot reservation (`INV-ENG-2`), `(Priority DESC, FIFO)` dequeue ordering,
//! daily/weekly & overnight time windows, metered-network holds, live queue migration (`C2-019`),
//! and all-queues-idle cancellable `30-second` post-action safety gates (`P2-T13`, `R2-T04`).

mod eval;
mod state;

use rustc_hash::{FxHashMap, FxHashSet};
use vortex_application::AppEvent;
#[cfg(any(test, feature = "test-utils"))]
use vortex_application::PostActionCountdownDto;
use vortex_domain::{DownloadId, PostCompleteAction, Priority, Queue, QueueId};

#[cfg(test)]
pub(super) use self::state::PRIORITY_AGING_INTERVAL_MS;
use self::state::{DownloadTrack, QueueRuntimeState};

/// Immediate admission result when submitting a download into [`MultiQueueScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitDecision {
    /// Both global and per-queue slots are free and the queue is currently admitting: spawn actor now.
    StartNow,
    /// Slot saturated, time window closed, metered hold active, or queue manually stopped: hold in queue.
    Queued,
}

/// Terminal or intermediate exit disposition reported by the Reaper on actor exit (`C2-018`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorExitDisposition {
    /// Download transitioned cleanly into `DownloadState::Completed`.
    Completed,
    /// Download exited cleanly into `Paused` (manual or scheduler hold) or was cancelled.
    PausedOrCancelled,
    /// Download exited into `Failed` or `NeedsAttention` (suppresses automatic post-action!).
    FailedOrAttention,
}

/// Side-effect directives produced by [`MultiQueueScheduler`] for [`crate::EngineSupervisor`] to execute.
#[derive(Debug, Default)]
pub struct SchedulerActions {
    /// Active downloads that must be durably paused and held for automatic resume (`0` retry consumption).
    pub to_pause_and_hold: Vec<DownloadId>,
    /// Queued or held downloads promoted to start/resume now in `(Priority DESC, FIFO)` order.
    pub to_promote: Vec<DownloadId>,
    /// Post-action countdown / cancellation / metered-network events to publish on `EventBus`.
    pub events: Vec<AppEvent>,
    /// Post-completion actions whose `30s` countdown reached `0` uncancelled and must execute once now.
    pub post_actions_to_execute: Vec<(QueueId, PostCompleteAction)>,
}

/// Result returned when deleting a custom queue (`C2-014`, `C2-019`).
#[derive(Debug, Default)]
pub struct RemoveQueueOutcome {
    /// Live active downloads re-keyed from the deleted queue back to `"main"` (need live `MigrateQueue`).
    pub migrated_active: Vec<DownloadId>,
    /// Waiting downloads re-keyed from the deleted queue back to `"main"`.
    pub migrated_waiting: Vec<DownloadId>,
    /// Countdown cancellation events emitted by removing the queue.
    pub events: Vec<AppEvent>,
}

/// Deterministic Multi-Queue fair scheduler coordinating concurrency, two-phase slot reservations,
/// time windows, metered-network holds, and all-queues-idle `30s` post-completion countdowns.
#[derive(Debug)]
pub struct MultiQueueScheduler {
    global_max_parallel: usize,
    next_seq: u64,
    queues: FxHashMap<QueueId, QueueRuntimeState>,
    tracked: FxHashMap<DownloadId, DownloadTrack>,
    reserved_slots: FxHashSet<DownloadId>,
    batch_failed_or_attention: u32,
    last_metered_state: Option<bool>,
}

impl MultiQueueScheduler {
    /// Creates a new [`MultiQueueScheduler`] seeded with the built-in `"main"` queue.
    #[must_use]
    pub fn new(global_max_parallel: usize) -> Self {
        let cap = global_max_parallel.max(1);
        let mut queues = FxHashMap::default();
        let mut main = Queue::main_default();
        main.max_parallel = u8::try_from(cap).unwrap_or(vortex_domain::MAX_QUEUE_PARALLEL);
        queues.insert(main.id.clone(), QueueRuntimeState::new(main, true));
        Self {
            global_max_parallel: cap,
            next_seq: 1,
            queues,
            tracked: FxHashMap::default(),
            reserved_slots: FxHashSet::default(),
            batch_failed_or_attention: 0,
            last_metered_state: None,
        }
    }

    /// Updates global `max_concurrent_downloads` live.
    pub fn set_global_max_parallel(&mut self, max_parallel: usize) {
        self.global_max_parallel = max_parallel.max(1);
        if let Some(main_q) = self.queues.get_mut(&QueueId::main_queue())
            && main_q.tracks_global_limit
        {
            main_q.config.max_parallel =
                u8::try_from(self.global_max_parallel).unwrap_or(vortex_domain::MAX_QUEUE_PARALLEL);
        }
    }

    /// Inserts or updates a [`Queue`] configuration in place, preserving `active` & `waiting` sets,
    /// preserving `tracks_global_limit == true` unconditionally for `"main"` (`C2-019`), and
    /// emitting excess active downloads in `SchedulerActions::to_pause_and_hold` if `max_parallel`
    /// shrunk or the queue was disabled (`C2-014`).
    pub fn upsert_queue(&mut self, mut queue: Queue) -> SchedulerActions {
        let mut actions = SchedulerActions::default();
        let qid = queue.id.clone();
        let is_main = qid.as_str() == QueueId::MAIN_ID;
        if is_main {
            queue.enabled = true;
        }
        let global_max = self.global_max_parallel;

        if let Some(existing) = self.queues.get_mut(&qid) {
            existing.config = queue;
            existing.tracks_global_limit = is_main;
            if existing.config.post_action == PostCompleteAction::None {
                let _ = existing.cancel_countdown(&qid, &mut actions.events);
            }
            if existing.config.enabled {
                let cap = existing.effective_max_parallel(global_max);
                existing.mark_excess_active_for_hold(
                    cap,
                    &self.tracked,
                    &mut actions.to_pause_and_hold,
                );
            } else {
                existing.mark_all_active_for_hold(&self.tracked, &mut actions.to_pause_and_hold);
            }
        } else {
            self.queues
                .insert(qid, QueueRuntimeState::new(queue, is_main));
        }
        actions
    }

    /// Removes a deleted custom queue, migrating all active, waiting, and held downloads back to
    /// `"main"` while re-keying every entry in `tracked` and preserving `total_active_count()`
    /// (`C2-014`, `C2-019`).
    pub fn remove_queue(&mut self, queue_id: &QueueId) -> RemoveQueueOutcome {
        let mut out = RemoveQueueOutcome::default();
        if queue_id.as_str() == QueueId::MAIN_ID {
            return out;
        }
        let Some(mut removed) = self.queues.remove(queue_id) else {
            return out;
        };
        let _ = removed.cancel_countdown(queue_id, &mut out.events);

        let main_id = QueueId::main_queue();
        out.migrated_active = removed.active.iter().copied().collect();
        out.migrated_active.sort();
        let waiting_ids = removed.waiting.drain_all();
        out.migrated_waiting.clone_from(&waiting_ids);

        // Re-key EVERY tracked entry pointing at `queue_id` (active, waiting, held, suspended).
        for track in self.tracked.values_mut() {
            if track.queue_id == *queue_id {
                track.queue_id = main_id.clone();
            }
        }

        let mut waiting_reinsert = Vec::with_capacity(waiting_ids.len());
        for id in waiting_ids {
            if let Some(tr) = self.tracked.get(&id) {
                waiting_reinsert.push((id, tr.priority, tr.seq));
            }
        }

        let main_state = self.ensure_queue_mut(&main_id);
        main_state.active.extend(removed.active);
        main_state.pausing_for_hold.extend(removed.pausing_for_hold);
        main_state
            .suspended_on_disk
            .extend(removed.suspended_on_disk);
        for (id, prio, seq) in waiting_reinsert {
            main_state.waiting.push_with_seq(id, prio, seq);
        }
        out
    }

    /// Phase-1 two-phase slot reservation (`INV-ENG-2`, `C2-006`, `C2-014`): admits `id` into
    /// `queue_id` at `priority`, reserving a slot in `active` + `reserved_slots` on `StartNow` or
    /// enqueueing in `(Priority DESC, FIFO)` order on `Queued`, and cancelling any ticking
    /// post-action countdown across all queues (`C2-018`).
    pub fn try_reserve_slot(
        &mut self,
        id: DownloadId,
        queue_id: &QueueId,
        priority: Priority,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> (SubmitDecision, Vec<AppEvent>) {
        let mut events = Vec::new();
        if let Some(existing) = self.tracked.get(&id).cloned()
            && self
                .queues
                .get(&existing.queue_id)
                .is_some_and(|q| q.active.contains(&id))
        {
            return (SubmitDecision::StartNow, events);
        }

        if self.all_queues_idle() {
            self.reset_batch_completion_counters();
        }
        self.cancel_all_countdowns(&mut events);
        self.remove_from_queue_only(id);
        self.reserved_slots.remove(&id);

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.tracked.insert(
            id,
            DownloadTrack {
                queue_id: queue_id.clone(),
                base_priority: priority,
                priority,
                seq,
                waiting_since_mono_ms: None,
            },
        );

        let total_active = self.total_active_count();
        let global_max = self.global_max_parallel;
        let q = self.ensure_queue_mut(queue_id);
        let q_cap = q.effective_max_parallel(global_max);
        if q.is_admitting(now_unix_ms, metered_hold)
            && q.active.len() < q_cap
            && total_active < global_max
        {
            q.active.insert(id);
            self.reserved_slots.insert(id);
            (SubmitDecision::StartNow, events)
        } else {
            q.waiting.push_with_seq(id, priority, seq);
            (SubmitDecision::Queued, events)
        }
    }

    /// Submits a download into `queue_id` at `priority` (alias of [`Self::try_reserve_slot`]).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn submit(
        &mut self,
        id: DownloadId,
        queue_id: &QueueId,
        priority: Priority,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> (SubmitDecision, Vec<AppEvent>) {
        self.try_reserve_slot(id, queue_id, priority, now_unix_ms, metered_hold)
    }

    /// Phase-2 commit transitioning a reserved slot into a live running actor slot (`INV-ENG-2`).
    pub fn commit_reserved_slot(&mut self, id: DownloadId) -> bool {
        self.reserved_slots.remove(&id)
    }

    /// Phase-2 rollback releasing an uncommitted reserved slot (`None`/terminal DB row or shutdown
    /// race) and returning any newly promoted waiting downloads (`INV-ENG-2`, `C2-006`, `C2-014`).
    pub fn rollback_reserved_slot(
        &mut self,
        id: DownloadId,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> Vec<DownloadId> {
        self.reserved_slots.remove(&id);
        self.remove_from_queue_only(id);
        self.tracked.remove(&id);
        self.promote_eligible(now_unix_ms, metered_hold)
    }

    /// Removes `id` completely from active, waiting, reserved, and scheduler-held sets.
    pub fn remove_download(
        &mut self,
        id: DownloadId,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> Vec<DownloadId> {
        self.reserved_slots.remove(&id);
        self.remove_from_queue_only(id);
        self.tracked.remove(&id);
        self.promote_eligible(now_unix_ms, metered_hold)
    }

    /// Clears any pending scheduler-hold flag on an active download so a manual pause/cancel
    /// does not leave it marked for automatic resume.
    pub fn clear_scheduler_hold(&mut self, id: DownloadId) {
        if let Some(tr) = self.tracked.get(&id)
            && let Some(q) = self.queues.get_mut(&tr.queue_id)
        {
            let _ = q.pausing_for_hold.remove(&id);
            let _ = q.suspended_on_disk.remove(&id);
        }
    }

    /// Resets `pausing_for_hold` after a transient pause failure or spawning-slot miss so the
    /// next scheduler tick retries pausing `id` cleanly instead of leaving it stuck (`C2-017`).
    pub fn rollback_pause_for_hold(&mut self, id: DownloadId) -> bool {
        if let Some(tr) = self.tracked.get(&id)
            && let Some(q) = self.queues.get_mut(&tr.queue_id)
        {
            return q.pausing_for_hold.remove(&id).is_some();
        }
        false
    }

    /// Reassigns `id` to `new_queue_id` inside the live scheduler and promotes if slots open.
    pub fn move_download_to_queue(
        &mut self,
        id: DownloadId,
        new_queue_id: QueueId,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> Vec<DownloadId> {
        let Some(old_track) = self.tracked.get(&id).cloned() else {
            return Vec::new();
        };
        if old_track.queue_id == new_queue_id {
            return Vec::new();
        }

        let (mut was_active, mut was_waiting, mut was_suspended, mut held_meta) =
            (false, false, false, None);
        if let Some(old_q) = self.queues.get_mut(&old_track.queue_id) {
            was_active = old_q.active.remove(&id);
            was_waiting = old_q.waiting.remove(id).is_some();
            was_suspended = old_q.suspended_on_disk.remove(&id);
            held_meta = old_q.pausing_for_hold.remove(&id);
        }

        let new_q = self.ensure_queue_mut(&new_queue_id);
        if was_active {
            new_q.active.insert(id);
        }
        if let Some(meta) = held_meta {
            new_q.pausing_for_hold.insert(id, meta);
        }
        if was_waiting {
            new_q
                .waiting
                .push_with_seq(id, old_track.priority, old_track.seq);
            if was_suspended {
                new_q.suspended_on_disk.insert(id);
            }
        }
        if let Some(tr) = self.tracked.get_mut(&id) {
            tr.queue_id = new_queue_id;
        }
        self.promote_eligible(now_unix_ms, metered_hold)
    }

    /// Updates `id`'s scheduling priority in place (preserving original FIFO sequence number) and
    /// resets monotonic priority aging from the explicit priority change (`C2-026`).
    pub fn set_download_priority(&mut self, id: DownloadId, new_priority: Priority) {
        let Some(track) = self.tracked.get_mut(&id) else {
            return;
        };
        track.base_priority = new_priority;
        track.priority = new_priority;
        track.waiting_since_mono_ms = None;
        if let Some(q) = self.queues.get_mut(&track.queue_id) {
            let _ = q.waiting.update_priority(id, new_priority);
            if let Some(meta) = q.pausing_for_hold.get_mut(&id) {
                meta.0 = new_priority;
            }
        }
    }

    /// Cancels an active `30s` post-action countdown on `queue_id` immediately in `0ms`.
    pub fn cancel_post_action(&mut self, queue_id: &QueueId) -> (bool, Vec<AppEvent>) {
        let mut events = Vec::new();
        let cancelled = self
            .queues
            .get_mut(queue_id)
            .is_some_and(|q| q.cancel_countdown(queue_id, &mut events));
        (cancelled, events)
    }

    /// Returns live `(active_count, queued_count, pending_post_action_secs)` for `queue_id`.
    #[must_use]
    pub fn queue_runtime_stats(
        &self,
        queue_id: &QueueId,
        now_mono_ms: u64,
    ) -> (u32, u32, Option<u32>) {
        self.queues.get(queue_id).map_or((0, 0, None), |q| {
            (
                u32::try_from(q.active.len()).unwrap_or(u32::MAX),
                u32::try_from(q.waiting.len()).unwrap_or(u32::MAX),
                q.pending_countdown.map(|cd| cd.remaining_secs(now_mono_ms)),
            )
        })
    }

    /// Returns all currently active post-action countdowns.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn active_post_action_countdowns(&self, now_mono_ms: u64) -> Vec<PostActionCountdownDto> {
        self.queues
            .iter()
            .filter_map(|(qid, q)| {
                q.pending_countdown.map(|cd| PostActionCountdownDto {
                    queue_id: qid.clone(),
                    action: cd.action,
                    seconds_remaining: cd.remaining_secs(now_mono_ms),
                })
            })
            .collect()
    }

    /// Total active downloads across all queues (`total_active == sum(q.active.len())`).
    #[must_use]
    pub fn total_active_count(&self) -> usize {
        self.queues.values().map(|q| q.active.len()).sum()
    }

    /// Returns `true` if `id` is tracked in any queue.
    #[must_use]
    pub fn is_tracked(&self, id: DownloadId) -> bool {
        self.tracked.contains_key(&id)
    }

    /// Returns the queue currently owning `id` if tracked (`C2-019`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn download_queue(&self, id: DownloadId) -> Option<&QueueId> {
        self.tracked.get(&id).map(|t| &t.queue_id)
    }

    /// Returns `true` if `queue_id` currently tracks the global concurrency limit (`C2-019`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn queue_tracks_global_limit(&self, queue_id: &QueueId) -> bool {
        self.queues
            .get(queue_id)
            .is_some_and(|q| q.tracks_global_limit)
    }

    /// Returns `true` if `id` holds an uncommitted two-phase slot reservation (`INV-ENG-2`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn is_slot_reserved(&self, id: DownloadId) -> bool {
        self.reserved_slots.contains(&id)
    }

    fn all_queues_idle(&self) -> bool {
        self.queues.values().all(|q| !q.has_outstanding_work())
    }

    fn reset_batch_completion_counters(&mut self) {
        self.batch_failed_or_attention = 0;
        for q in self.queues.values_mut() {
            q.completed_in_run = 0;
        }
    }

    fn cancel_all_countdowns(&mut self, events: &mut Vec<AppEvent>) {
        let mut queue_ids: Vec<QueueId> = self.queues.keys().cloned().collect();
        queue_ids.sort();
        for qid in queue_ids {
            if let Some(q) = self.queues.get_mut(&qid) {
                let _ = q.cancel_countdown(&qid, events);
            }
        }
    }

    fn remove_from_queue_only(&mut self, id: DownloadId) {
        if let Some(tr) = self.tracked.get(&id)
            && let Some(q) = self.queues.get_mut(&tr.queue_id)
        {
            let _ = q.active.remove(&id);
            let _ = q.waiting.remove(id);
            let _ = q.pausing_for_hold.remove(&id);
            let _ = q.suspended_on_disk.remove(&id);
            return;
        }
        // Defense-in-depth purge if `id` somehow lingered without a tracking entry.
        for q in self.queues.values_mut() {
            let _ = q.active.remove(&id);
            let _ = q.waiting.remove(id);
            let _ = q.pausing_for_hold.remove(&id);
            let _ = q.suspended_on_disk.remove(&id);
        }
    }

    fn ensure_queue_mut(&mut self, queue_id: &QueueId) -> &mut QueueRuntimeState {
        let global_max = self.global_max_parallel;
        self.queues.entry(queue_id.clone()).or_insert_with(|| {
            let mut q = Queue::main_default();
            q.id = queue_id.clone();
            queue_id.as_str().clone_into(&mut q.name);
            q.max_parallel = u8::try_from(global_max).unwrap_or(vortex_domain::MAX_QUEUE_PARALLEL);
            QueueRuntimeState::new(q, queue_id.as_str() == QueueId::MAIN_ID)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
