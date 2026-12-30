//! Tick evaluation, fair `(Priority DESC, FIFO)` promotion, queue start/stop transitions, and
//! all-queues-idle `30s` post-action safety gate for [`super::MultiQueueScheduler`]
//! (`C2-014`, `C2-017`, `C2-018`).

use vortex_application::AppEvent;
use vortex_domain::{
    DownloadId, POST_ACTION_COUNTDOWN_SECS, PostCompleteAction, Priority, QueueId,
};

use super::state::{PendingCountdown, compute_aged_priority};
use super::{ActorExitDisposition, MultiQueueScheduler, SchedulerActions};

impl MultiQueueScheduler {
    /// Marks `queue_id` explicitly started (clearing `manually_stopped`) and promotes eligible work.
    pub fn mark_queue_started(
        &mut self,
        queue_id: &QueueId,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
        raw_metered: bool,
    ) -> SchedulerActions {
        let mut cancel_events = Vec::new();
        self.cancel_all_countdowns(&mut cancel_events);
        self.ensure_queue_mut(queue_id).manually_stopped = false;
        let mut actions = self.evaluate_tick(now_unix_ms, now_mono_ms, metered_hold, raw_metered);
        if !cancel_events.is_empty() {
            cancel_events.extend(actions.events);
            actions.events = cancel_events;
        }
        actions
    }

    /// Marks `queue_id` manually stopped, cancels ALL pending post-action countdowns (`C2-018`),
    /// drains waiting entries, and returns `(active_to_pause, waiting_drained, events)`.
    pub fn stop_queue(
        &mut self,
        queue_id: &QueueId,
    ) -> (Vec<DownloadId>, Vec<DownloadId>, Vec<AppEvent>) {
        let mut events = Vec::new();
        // C2-018: Manual operator intervention on ANY queue cancels active shutdown/sleep countdowns!
        self.cancel_all_countdowns(&mut events);

        let Some(q) = self.queues.get_mut(queue_id) else {
            return (Vec::new(), Vec::new(), events);
        };
        q.manually_stopped = true;
        q.completed_in_run = 0;
        q.pausing_for_hold.clear();
        q.suspended_on_disk.clear();
        let active_ids: Vec<DownloadId> = q.active.iter().copied().collect();
        let waiting_ids = q.waiting.drain_all();
        for id in &waiting_ids {
            self.tracked.remove(id);
            self.reserved_slots.remove(id);
        }
        (active_ids, waiting_ids, events)
    }

    /// Backward-compatible wrapper around [`Self::on_actor_exited_with_disposition`].
    #[cfg(any(test, feature = "test-utils"))]
    pub fn on_actor_exited(
        &mut self,
        id: DownloadId,
        was_completed: bool,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
    ) -> SchedulerActions {
        let disposition = if was_completed {
            ActorExitDisposition::Completed
        } else {
            ActorExitDisposition::PausedOrCancelled
        };
        self.on_actor_exited_with_disposition(
            id,
            disposition,
            now_unix_ms,
            now_mono_ms,
            metered_hold,
        )
    }

    /// Records that a running actor exited with explicit [`ActorExitDisposition`], transitions
    /// scheduler-held downloads into `waiting + suspended_on_disk`, promotes eligible waiting work,
    /// and evaluates the all-queues-idle `30s` post-action safety gate (`C2-018`).
    pub fn on_actor_exited_with_disposition(
        &mut self,
        id: DownloadId,
        disposition: ActorExitDisposition,
        now_unix_ms: i64,
        now_mono_ms: u64,
        metered_hold: bool,
    ) -> SchedulerActions {
        let mut actions = SchedulerActions::default();
        self.reserved_slots.remove(&id);
        let Some(track) = self.tracked.get(&id).cloned() else {
            return actions;
        };

        let mut finished_queue = None;
        if let Some(q) = self.queues.get_mut(&track.queue_id) {
            q.active.remove(&id);
            let held_meta = q.pausing_for_hold.remove(&id);
            if let Some((prio, seq)) =
                held_meta.filter(|_| disposition == ActorExitDisposition::PausedOrCancelled)
            {
                q.waiting.push_with_seq(id, prio, seq);
                q.suspended_on_disk.insert(id);
            } else {
                q.suspended_on_disk.remove(&id);
                q.waiting.remove(id);
                self.tracked.remove(&id);
                match disposition {
                    ActorExitDisposition::Completed => {
                        q.completed_in_run = q.completed_in_run.saturating_add(1);
                    }
                    ActorExitDisposition::FailedOrAttention => {
                        self.batch_failed_or_attention =
                            self.batch_failed_or_attention.saturating_add(1);
                        self.cancel_all_countdowns(&mut actions.events);
                    }
                    ActorExitDisposition::PausedOrCancelled => {}
                }
                finished_queue = Some(track.queue_id);
            }
        } else {
            self.tracked.remove(&id);
        }

        self.apply_priority_aging(now_mono_ms);
        actions.to_promote = self.promote_eligible(now_unix_ms, metered_hold);
        if let Some(qid) = finished_queue {
            self.maybe_arm_post_action_if_all_idle(&qid, now_mono_ms, &mut actions.events);
        }
        actions
    }

    /// Evaluates queue time windows, per-queue/global concurrency caps, metered-network guard, and
    /// `30s` post-action countdowns deterministically at `(now_unix_ms, now_mono_ms)` (`C2-014`).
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

        self.enforce_admitting_and_caps(now_unix_ms, metered_hold, &mut actions.to_pause_and_hold);
        self.apply_priority_aging(now_mono_ms);
        actions.to_promote = self.promote_eligible(now_unix_ms, metered_hold);
        self.advance_countdowns(now_mono_ms, &mut actions);
        actions
    }

    pub(super) fn enforce_admitting_and_caps(
        &mut self,
        now_unix_ms: i64,
        metered_hold: bool,
        out_to_pause: &mut Vec<DownloadId>,
    ) {
        let global_max = self.global_max_parallel;
        let mut queue_ids: Vec<QueueId> = self.queues.keys().cloned().collect();
        queue_ids.sort();

        // 1. Hold active items in closed/disabled/metered queues OR exceeding per-queue cap (`C2-014`).
        for qid in &queue_ids {
            let Some(q) = self.queues.get_mut(qid) else {
                continue;
            };
            if q.is_admitting(now_unix_ms, metered_hold) {
                let q_cap = q.effective_max_parallel(global_max);
                q.mark_excess_active_for_hold(q_cap, &self.tracked, out_to_pause);
            } else {
                q.mark_all_active_for_hold(&self.tracked, out_to_pause);
            }
        }

        // 2. Enforce global `global_max_parallel` cap if it was reduced live.
        let mut global_candidates: Vec<(Priority, u64, QueueId, DownloadId)> = Vec::new();
        for qid in &queue_ids {
            if let Some(q) = self.queues.get(qid) {
                for &id in &q.active {
                    if !q.pausing_for_hold.contains_key(&id) {
                        let (prio, seq) = self
                            .tracked
                            .get(&id)
                            .map_or((Priority::Normal, u64::MAX), |t| (t.priority, t.seq));
                        global_candidates.push((prio, seq, qid.clone(), id));
                    }
                }
            }
        }
        if global_candidates.len() > global_max {
            global_candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| b.3.cmp(&a.3))
            });
            let excess = global_candidates.len().saturating_sub(global_max);
            for (prio, seq, qid, id) in global_candidates.into_iter().take(excess) {
                if let Some(q) = self.queues.get_mut(&qid) {
                    q.pausing_for_hold.insert(id, (prio, seq));
                    out_to_pause.push(id);
                }
            }
        }
    }

    pub(super) fn promote_eligible(
        &mut self,
        now_unix_ms: i64,
        metered_hold: bool,
    ) -> Vec<DownloadId> {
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
            self.reserved_slots.insert(next_id);
            if let Some(tr) = self.tracked.get_mut(&next_id) {
                tr.waiting_since_mono_ms = None;
            }
            total_active += 1;
            promoted.push(next_id);
        }
        promoted
    }

    /// Applies monotonic wait-time priority aging (`+1` tier every `5 min` of waiting) across all
    /// queued downloads so low-priority entries cannot starve behind fresh arrivals (`C2-026`).
    pub(super) fn apply_priority_aging(&mut self, now_mono_ms: u64) -> usize {
        let mut boosted = 0_usize;
        for (&id, track) in &mut self.tracked {
            let Some(q) = self.queues.get_mut(&track.queue_id) else {
                continue;
            };
            if !q.waiting.contains(id) {
                track.waiting_since_mono_ms = None;
                continue;
            }
            let since = *track.waiting_since_mono_ms.get_or_insert(now_mono_ms);
            let waited_ms = now_mono_ms.saturating_sub(since);
            let aged = compute_aged_priority(track.base_priority, waited_ms);
            if aged > track.priority {
                track.priority = aged;
                let _ = q.waiting.update_priority(id, aged);
                boosted += 1;
            }
        }
        boosted
    }

    fn advance_countdowns(&mut self, now_mono_ms: u64, actions: &mut SchedulerActions) {
        let mut queue_ids: Vec<QueueId> = self.queues.keys().cloned().collect();
        queue_ids.sort();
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
    }

    /// Evaluates the strict All-Queues-Idle `30s` Post-Action Safety Gate (`C2-018` / `W2-R3-06`):
    /// 1. ALL registered queues have zero outstanding work (`active`, `waiting`, `pausing_for_hold`, `suspended_on_disk`).
    /// 2. ZERO queues have `manually_stopped == true`.
    /// 3. `batch_failed_or_attention == 0`.
    /// 4. At least one actionable queue completed `>= 1` download in this batch.
    fn maybe_arm_post_action_if_all_idle(
        &mut self,
        preferred_queue: &QueueId,
        now_mono_ms: u64,
        events: &mut Vec<AppEvent>,
    ) {
        if !self.all_queues_idle() {
            return;
        }
        let any_manually_stopped = self.queues.values().any(|q| q.manually_stopped);
        if any_manually_stopped || self.batch_failed_or_attention > 0 {
            self.reset_batch_completion_counters();
            return;
        }
        if self.queues.values().any(|q| q.pending_countdown.is_some()) {
            return;
        }

        let chosen_qid = self.select_actionable_completed_queue(preferred_queue);
        let Some(target_qid) = chosen_qid else {
            return;
        };
        self.reset_batch_completion_counters();
        if let Some(q) = self.queues.get_mut(&target_qid) {
            let action = q.config.post_action;
            q.pending_countdown = Some(PendingCountdown::new(action, now_mono_ms));
            events.push(AppEvent::PostActionCountdown {
                queue_id: target_qid,
                action,
                seconds_remaining: POST_ACTION_COUNTDOWN_SECS,
            });
        }
    }

    fn select_actionable_completed_queue(&self, preferred: &QueueId) -> Option<QueueId> {
        if let Some(q) = self.queues.get(preferred)
            && q.completed_in_run > 0
            && q.config.post_action.is_actionable()
        {
            return Some(preferred.clone());
        }
        let mut candidates: Vec<(&QueueId, PostCompleteAction)> = self
            .queues
            .iter()
            .filter(|(_, q)| q.completed_in_run > 0 && q.config.post_action.is_actionable())
            .map(|(qid, q)| (qid, q.config.post_action))
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(b.0));
        candidates.first().map(|(qid, _)| (*qid).clone())
    }
}
