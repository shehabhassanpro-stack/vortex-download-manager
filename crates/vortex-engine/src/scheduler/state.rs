//! Per-queue runtime state, countdown timer arithmetic, and excess-eviction selection for
//! [`super::MultiQueueScheduler`] (`C2-014`, `C2-017`, `C2-018`, `C2-019`).

#![forbid(unsafe_code)]

use rustc_hash::{FxHashMap, FxHashSet};
use vortex_application::AppEvent;
use vortex_domain::{
    DownloadId, POST_ACTION_COUNTDOWN_SECS, PostCompleteAction, Priority, Queue, QueueId,
    QueuePriorityHeap,
};

/// Active `30-second` monotonic post-completion countdown state (`C2-018`).
#[derive(Debug, Clone, Copy)]
pub(super) struct PendingCountdown {
    pub(super) action: PostCompleteAction,
    pub(super) deadline_mono_ms: u64,
    pub(super) last_broadcast_secs: u32,
}

impl PendingCountdown {
    pub(super) fn new(action: PostCompleteAction, now_mono_ms: u64) -> Self {
        let deadline_mono_ms =
            now_mono_ms.saturating_add(u64::from(POST_ACTION_COUNTDOWN_SECS) * 1_000);
        Self {
            action,
            deadline_mono_ms,
            last_broadcast_secs: POST_ACTION_COUNTDOWN_SECS,
        }
    }

    pub(super) const fn remaining_secs(&self, now_mono_ms: u64) -> u32 {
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

/// Monotonic wait-time interval (`5 minutes` = `300,000 ms`) per `+1` priority tier aging step
/// (`Low -> Normal -> High -> Critical`) preventing low-priority starvation (`C2-026`).
pub const PRIORITY_AGING_INTERVAL_MS: u64 = 300_000;

/// Authoritative tracking entry mapping each tracked [`DownloadId`] to its queue, base/effective
/// priority, FIFO sequence, and monotonic wait-start timestamp for priority aging (`C2-026`).
#[derive(Debug, Clone)]
pub(super) struct DownloadTrack {
    pub(super) queue_id: QueueId,
    pub(super) base_priority: Priority,
    pub(super) priority: Priority,
    pub(super) seq: u64,
    pub(super) waiting_since_mono_ms: Option<u64>,
}

/// Computes the monotonic wait-time aged priority (`+1` tier every [`PRIORITY_AGING_INTERVAL_MS`],
/// clamped at [`Priority::Critical`]) so waiting low-priority downloads never starve (`C2-026`).
#[must_use]
pub(super) const fn compute_aged_priority(base: Priority, waited_ms: u64) -> Priority {
    let steps = waited_ms / PRIORITY_AGING_INTERVAL_MS;
    if steps == 0 {
        return base;
    }
    let base_rank: u64 = match base {
        Priority::Low => 1,
        Priority::Normal => 2,
        Priority::High => 3,
        Priority::Critical => 4,
    };
    match base_rank.saturating_add(steps) {
        1 => Priority::Low,
        2 => Priority::Normal,
        3 => Priority::High,
        _ => Priority::Critical,
    }
}

/// Live scheduling state for one registered [`Queue`].
#[derive(Debug)]
pub(super) struct QueueRuntimeState {
    pub(super) config: Queue,
    pub(super) tracks_global_limit: bool,
    pub(super) manually_stopped: bool,
    pub(super) active: FxHashSet<DownloadId>,
    pub(super) waiting: QueuePriorityHeap,
    pub(super) pausing_for_hold: FxHashMap<DownloadId, (Priority, u64)>,
    pub(super) suspended_on_disk: FxHashSet<DownloadId>,
    pub(super) completed_in_run: u32,
    pub(super) pending_countdown: Option<PendingCountdown>,
}

impl QueueRuntimeState {
    pub(super) fn new(config: Queue, tracks_global_limit: bool) -> Self {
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

    pub(super) fn effective_max_parallel(&self, global_max: usize) -> usize {
        if self.tracks_global_limit {
            global_max.max(1)
        } else {
            usize::from(self.config.max_parallel).max(1)
        }
    }

    pub(super) fn is_admitting(&self, now_unix_ms: i64, metered_hold: bool) -> bool {
        !self.manually_stopped && !metered_hold && self.config.is_window_open_at(now_unix_ms)
    }

    pub(super) fn has_outstanding_work(&self) -> bool {
        !self.active.is_empty()
            || !self.waiting.is_empty()
            || !self.pausing_for_hold.is_empty()
            || !self.suspended_on_disk.is_empty()
    }

    pub(super) fn cancel_countdown(
        &mut self,
        queue_id: &QueueId,
        events: &mut Vec<AppEvent>,
    ) -> bool {
        if self.pending_countdown.take().is_some() {
            events.push(AppEvent::PostActionCancelled {
                queue_id: queue_id.clone(),
            });
            true
        } else {
            false
        }
    }

    /// Deterministically marks excess active downloads (those not already in `pausing_for_hold`)
    /// for scheduler-managed pause-and-hold whenever active count exceeds `cap` (`C2-014`).
    ///
    /// Evicts lowest-priority, newest-FIFO downloads first so highest-priority oldest work stays running.
    pub(super) fn mark_excess_active_for_hold(
        &mut self,
        cap: usize,
        tracked: &FxHashMap<DownloadId, DownloadTrack>,
        out_to_pause: &mut Vec<DownloadId>,
    ) {
        let mut candidates: Vec<(Priority, u64, DownloadId)> = self
            .active
            .iter()
            .filter(|id| !self.pausing_for_hold.contains_key(id))
            .map(|&id| {
                let (prio, seq) = tracked
                    .get(&id)
                    .map_or((Priority::Normal, u64::MAX), |t| (t.priority, t.seq));
                (prio, seq, id)
            })
            .collect();

        if candidates.len() <= cap {
            return;
        }
        // Sort eviction order: lowest priority first, newest seq first, deterministic DownloadId tie-break.
        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });

        let excess_count = candidates.len().saturating_sub(cap);
        for (prio, seq, id) in candidates.into_iter().take(excess_count) {
            self.pausing_for_hold.insert(id, (prio, seq));
            out_to_pause.push(id);
        }
    }

    /// Marks every active download not yet in `pausing_for_hold` for pause-and-hold.
    pub(super) fn mark_all_active_for_hold(
        &mut self,
        tracked: &FxHashMap<DownloadId, DownloadTrack>,
        out_to_pause: &mut Vec<DownloadId>,
    ) {
        let mut ids: Vec<(Priority, u64, DownloadId)> = self
            .active
            .iter()
            .filter(|id| !self.pausing_for_hold.contains_key(id))
            .map(|&id| {
                let (prio, seq) = tracked
                    .get(&id)
                    .map_or((Priority::Normal, u64::MAX), |t| (t.priority, t.seq));
                (prio, seq, id)
            })
            .collect();
        ids.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
        for (prio, seq, id) in ids {
            self.pausing_for_hold.insert(id, (prio, seq));
            out_to_pause.push(id);
        }
    }
}
