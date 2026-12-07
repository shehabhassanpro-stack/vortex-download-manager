//! Multi-Queue fair scheduler enforcing per-queue `max_parallel`, global `max_concurrent_downloads`,
//! `(Priority DESC, FIFO)` dequeue ordering, daily/weekly & overnight time windows, Windows
//! Metered-Network auto-pause/resume, and mandatory cancellable `30-second` post-action countdowns
//! (`P2-T13` / `SADD §8.10` & `§9`).

#![forbid(unsafe_code)]

use rustc_hash::{FxHashMap, FxHashSet};
use vortex_application::{AppEvent, PostActionCountdownDto};
use vortex_domain::{
    DownloadId, POST_ACTION_COUNTDOWN_SECS, PostCompleteAction, Priority, Queue, QueueId,
    QueuePriorityHeap,
};

/// Immediate admission result when submitting a download into [`MultiQueueScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitDecision {
    /// Both global and per-queue slots are free and the queue is currently admitting: spawn actor now.
    StartNow,
    /// Slot saturated, time window closed, metered hold active, or queue manually stopped: hold in queue.
    Queued,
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

#[derive(Debug, Clone, Copy)]
struct PendingCountdown {
    action: PostCompleteAction,
    deadline_mono_ms: u64,
    last_broadcast_secs: u32,
}

impl PendingCountdown {
    const fn remaining_secs(&self, now_mono_ms: u64) -> u32 {
        if now_mono_ms >= self.deadline_mono_ms {
            return 0;
        }
        let secs = (self.deadline_mono_ms - now_mono_ms).div_ceil(1_000);
        #[allow(clippy::cast_possible_truncation)]
        if secs > POST_ACTION_COUNTDOWN_SECS as u64 {
            POST_ACTION_COUNTDOWN_SECS
        } else {
            secs as u32
        }
    }
}

#[derive(Debug, Clone)]
struct DownloadTrack {
    queue_id: QueueId,
    priority: Priority,
    seq: u64,
}

#[derive(Debug)]
struct QueueRuntimeState {
    config: Queue,
    tracks_global_limit: bool,
    manually_stopped: bool,
    active: FxHashSet<DownloadId>,
    waiting: QueuePriorityHeap,
    pausing_for_hold: FxHashMap<DownloadId, (Priority, u64)>,
    suspended_on_disk: FxHashSet<DownloadId>,
    completed_in_run: u32,
    pending_countdown: Option<PendingCountdown>,
}

impl QueueRuntimeState {
    fn new(config: Queue, tracks_global_limit: bool) -> Self {
        Self {
            config,
            tracks_global_limit,
            manually_stopped: false,
            active: FxHashSet::default(),
            waiting: QueuePriorityHeap::new(),
            pausing_for_hold: FxHashMap::default(),
            suspended_on_disk: FxHashSet::default(),
            completed_in_run: 0,
            pending_countdown: None,
        }
    }

    fn effective_max_parallel(&self, global_max: usize) -> usize {
        if self.tracks_global_limit {
            global_max.max(1)
        } else {
            usize::from(self.config.max_parallel).max(1)
        }
    }

    fn is_admitting(&self, now_unix_ms: i64, metered_hold: bool) -> bool {
        !self.manually_stopped && !metered_hold && self.config.is_window_open_at(now_unix_ms)
    }

    fn has_outstanding_work(&self) -> bool {
        !self.active.is_empty()
            || !self.waiting.is_empty()
            || !self.pausing_for_hold.is_empty()
            || !self.suspended_on_disk.is_empty()
    }

    fn cancel_countdown(&mut self, queue_id: &QueueId, events: &mut Vec<AppEvent>) -> bool {
        if self.pending_countdown.take().is_some() {
            events.push(AppEvent::PostActionCancelled {
                queue_id: queue_id.clone(),
            });
            true
        } else {
            false
        }
    }
}

/// Deterministic Multi-Queue fair scheduler coordinating concurrency, time windows,
/// metered-network holds, and `30s` cancellable post-completion countdowns (`P2-T13`).
#[derive(Debug)]
pub struct MultiQueueScheduler {
    global_max_parallel: usize,
    next_seq: u64,
    queues: FxHashMap<QueueId, QueueRuntimeState>,
    tracked: FxHashMap<DownloadId, DownloadTrack>,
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

    /// Inserts or updates a [`Queue`] configuration in the live scheduler.
    pub fn upsert_queue(&mut self, queue: Queue) -> Vec<AppEvent> {
        let mut events = Vec::new();
        let qid = queue.id.clone();
        if let Some(existing) = self.queues.get_mut(&qid) {
            existing.config = queue;
            existing.tracks_global_limit = false;
            if existing.config.post_action == PostCompleteAction::None {
                let _ = existing.cancel_countdown(&qid, &mut events);
            }
        } else {
            self.queues
                .insert(qid, QueueRuntimeState::new(queue, false));
        }
        events
    }

    /// Removes a deleted custom queue, moving any tracked members back to `"main"` and cancelling
    /// any pending post-action countdown on the deleted queue.
    pub fn remove_queue(&mut self, queue_id: &QueueId) -> Vec<AppEvent> {
        let mut events = Vec::new();
        if queue_id.as_str() == QueueId::MAIN_ID {
            return events;
        }
        let Some(mut removed) = self.queues.remove(queue_id) else {
            return events;
        };
        let _ = removed.cancel_countdown(queue_id, &mut events);
        let main_id = QueueId::main_queue();
        let waiting_ids = removed.waiting.drain_all();
        let mut waiting_reinsert = Vec::with_capacity(waiting_ids.len());
        for &id in &removed.active {
            if let Some(tr) = self.tracked.get_mut(&id) {
                tr.queue_id = main_id.clone();
            }
        }
        for id in waiting_ids {
            if let Some(tr) = self.tracked.get_mut(&id) {
                tr.queue_id = main_id.clone();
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
        events
    }

    /// Submits a download into `queue_id` at `priority`, returning whether it should spawn now
    /// or wait in the queue's `(Priority DESC, FIFO)` heap.
    pub fn submit(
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
        self.remove_from_queue_only(id);

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.tracked.insert(
            id,
            DownloadTrack {
                queue_id: queue_id.clone(),
                priority,
                seq,
            },
        );

        let total_active = self.total_active_count();
        let global_max = self.global_max_parallel;
        let q = self.ensure_queue_mut(queue_id);
        let _ = q.cancel_countdown(queue_id, &mut events);
        let q_cap = q.effective_max_parallel(global_max);
        if q.is_admitting(now_unix_ms, metered_hold)
            && q.active.len() < q_cap
            && total_active < global_max
        {
            q.active.insert(id);
            (SubmitDecision::StartNow, events)
        } else {
            q.waiting.push_with_seq(id, priority, seq);
            (SubmitDecision::Queued, events)
        }
    }

    /// Marks `queue_id` explicitly started (clearing `manually_stopped`) and promotes eligible work.
    pub fn mark_queue_started(
        &mut self,
        queue_id: &QueueId,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
        raw_metered: bool,
    ) -> SchedulerActions {
        self.ensure_queue_mut(queue_id).manually_stopped = false;
        self.evaluate_tick(now_unix_ms, now_mono_ms, metered_hold, raw_metered)
    }

    /// Marks `queue_id` manually stopped, cancels any pending countdown, drains waiting entries,
    /// and returns `(active_to_pause, waiting_drained, events)`.
    pub fn stop_queue(
        &mut self,
        queue_id: &QueueId,
    ) -> (Vec<DownloadId>, Vec<DownloadId>, Vec<AppEvent>) {
        let mut events = Vec::new();
        let Some(q) = self.queues.get_mut(queue_id) else {
            return (Vec::new(), Vec::new(), events);
        };
        q.manually_stopped = true;
        q.completed_in_run = 0;
        q.pausing_for_hold.clear();
        q.suspended_on_disk.clear();
        let _ = q.cancel_countdown(queue_id, &mut events);
        let active_ids: Vec<DownloadId> = q.active.iter().copied().collect();
        let waiting_ids = q.waiting.drain_all();
        for id in &waiting_ids {
            self.tracked.remove(id);
        }
        (active_ids, waiting_ids, events)
    }

    /// Records that a running actor exited (`was_completed == true` iff `DownloadState::Completed`),
    /// transitions scheduler-paused downloads into `waiting + suspended_on_disk`, promotes eligible
    /// waiting work, and arms a `30s` post-action countdown when a queue finishes its run.
    pub fn on_actor_exited(
        &mut self,
        id: DownloadId,
        was_completed: bool,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
    ) -> SchedulerActions {
        let mut actions = SchedulerActions::default();
        let Some(track) = self.tracked.get(&id).cloned() else {
            return actions;
        };

        let mut finished_queue = None;
        if let Some(q) = self.queues.get_mut(&track.queue_id) {
            q.active.remove(&id);
            let held_meta = q.pausing_for_hold.remove(&id);
            if let Some((prio, seq)) = held_meta.filter(|_| !was_completed) {
                q.waiting.push_with_seq(id, prio, seq);
                q.suspended_on_disk.insert(id);
            } else {
                q.suspended_on_disk.remove(&id);
                q.waiting.remove(id);
                self.tracked.remove(&id);
                if was_completed {
                    q.completed_in_run = q.completed_in_run.saturating_add(1);
                }
                finished_queue = Some(track.queue_id);
            }
        } else {
            self.tracked.remove(&id);
        }

        actions.to_promote = self.promote_eligible(now_unix_ms, metered_hold);
        if let Some(qid) = finished_queue {
            self.maybe_arm_post_action(&qid, now_mono_ms, &mut actions.events);
        }
        actions
    }

    /// Removes `id` completely from active, waiting, and scheduler-held sets (manual pause/cancel/remove).
    pub fn remove_download(
        &mut self,
        id: DownloadId,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> Vec<DownloadId> {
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

    /// Updates `id`'s scheduling priority in place (preserving original FIFO sequence number).
    pub fn set_download_priority(&mut self, id: DownloadId, new_priority: Priority) {
        let Some(track) = self.tracked.get_mut(&id) else {
            return;
        };
        track.priority = new_priority;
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

    /// Evaluates queue time windows, metered-network guard, and `30s` post-action countdowns
    /// deterministically at `(now_unix_ms, now_mono_ms)`.
    pub fn evaluate_tick(
        &mut self,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
        raw_metered: bool,
    ) -> SchedulerActions {
        let mut actions = SchedulerActions::default();

        if self.last_metered_state != Some(raw_metered) {
            if self.last_metered_state.is_some() {
                actions.events.push(AppEvent::MeteredNetworkChanged {
                    metered: raw_metered,
                });
            }
            self.last_metered_state = Some(raw_metered);
        }

        // 1. Pause active downloads in queues whose time window closed or when metered-network hold is active
        for q in self.queues.values_mut() {
            if !q.is_admitting(now_unix_ms, metered_hold) {
                for &id in &q.active {
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        q.pausing_for_hold.entry(id)
                    {
                        let meta = self
                            .tracked
                            .get(&id)
                            .map_or((Priority::Normal, u64::MAX), |t| (t.priority, t.seq));
                        e.insert(meta);
                        actions.to_pause_and_hold.push(id);
                    }
                }
            }
        }

        // 2. Promote waiting/suspended downloads across open queues up to per-queue & global caps
        actions.to_promote = self.promote_eligible(now_unix_ms, metered_hold);

        // 3. Advance all ticking 30s post-action countdowns
        let queue_ids: Vec<QueueId> = self.queues.keys().cloned().collect();
        for qid in queue_ids {
            let Some(q) = self.queues.get_mut(&qid) else {
                continue;
            };
            let Some(mut cd) = q.pending_countdown else {
                continue;
            };
            let rem = cd.remaining_secs(now_mono_ms);
            if rem == 0 {
                q.pending_countdown = None;
                actions.events.push(AppEvent::PostActionCountdown {
                    queue_id: qid.clone(),
                    action: cd.action,
                    seconds_remaining: 0,
                });
                actions.post_actions_to_execute.push((qid, cd.action));
            } else if rem < cd.last_broadcast_secs {
                cd.last_broadcast_secs = rem;
                q.pending_countdown = Some(cd);
                actions.events.push(AppEvent::PostActionCountdown {
                    queue_id: qid,
                    action: cd.action,
                    seconds_remaining: rem,
                });
            }
        }

        actions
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

    /// Total active downloads across all queues.
    #[must_use]
    pub fn total_active_count(&self) -> usize {
        self.queues.values().map(|q| q.active.len()).sum()
    }

    /// Returns `true` if `id` was previously active and is currently tracked as scheduler-held.
    #[must_use]
    pub fn is_tracked(&self, id: DownloadId) -> bool {
        self.tracked.contains_key(&id)
    }

    fn promote_eligible(&mut self, now_unix_ms: i64, metered_hold: bool) -> Vec<DownloadId> {
        let mut promoted = Vec::new();
        let mut total_active = self.total_active_count();
        let global_max = self.global_max_parallel;

        while total_active < global_max {
            let mut best_choice: Option<(Priority, u64, QueueId)> = None;
            for (qid, q) in &mut self.queues {
                if !q.is_admitting(now_unix_ms, metered_hold)
                    || q.active.len() >= q.effective_max_parallel(global_max)
                {
                    continue;
                }
                if let Some((prio, seq, _)) = q.waiting.peek()
                    && best_choice
                        .as_ref()
                        .is_none_or(|&(bp, bseq, _)| prio > bp || (prio == bp && seq < bseq))
                {
                    best_choice = Some((prio, seq, qid.clone()));
                }
            }

            let Some((_, _, chosen_qid)) = best_choice else {
                break;
            };
            let Some(next_id) = self.queues.get_mut(&chosen_qid).and_then(|q| {
                let id = q.waiting.pop()?;
                q.suspended_on_disk.remove(&id);
                q.active.insert(id);
                Some(id)
            }) else {
                break;
            };
            total_active += 1;
            promoted.push(next_id);
        }
        promoted
    }

    fn maybe_arm_post_action(
        &mut self,
        queue_id: &QueueId,
        now_mono_ms: u64,
        events: &mut Vec<AppEvent>,
    ) {
        let Some(q) = self.queues.get_mut(queue_id) else {
            return;
        };
        if q.has_outstanding_work()
            || q.completed_in_run == 0
            || !q.config.post_action.is_actionable()
            || q.pending_countdown.is_some()
        {
            return;
        }
        let action = q.config.post_action;
        q.completed_in_run = 0;
        let deadline_mono_ms =
            now_mono_ms.saturating_add(u64::from(POST_ACTION_COUNTDOWN_SECS) * 1_000);
        q.pending_countdown = Some(PendingCountdown {
            action,
            deadline_mono_ms,
            last_broadcast_secs: POST_ACTION_COUNTDOWN_SECS,
        });
        events.push(AppEvent::PostActionCountdown {
            queue_id: queue_id.clone(),
            action,
            seconds_remaining: POST_ACTION_COUNTDOWN_SECS,
        });
    }

    fn remove_from_queue_only(&mut self, id: DownloadId) {
        if let Some(tr) = self.tracked.get(&id)
            && let Some(q) = self.queues.get_mut(&tr.queue_id)
        {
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
