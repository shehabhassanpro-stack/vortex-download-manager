//! Priority FIFO scheduler (`BinaryHeap<(Priority, Reverse<Seq>)>` — `§9` & `P1-T18`).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};

use vortex_domain::{DownloadId, Priority};

#[derive(Debug, Clone, Eq, PartialEq)]
struct QueuedEntry {
    priority: Priority,
    seq: Reverse<u64>,
    id: DownloadId,
}

impl Ord for QueuedEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for QueuedEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Priority FIFO scheduler (`BinaryHeap<(Priority, Reverse<Seq>)>` — `§9` & `P1-T18`).
#[derive(Debug)]
pub struct PriorityQueueScheduler {
    max_parallel: usize,
    next_seq: u64,
    active_set: HashSet<DownloadId>,
    waiting_heap: BinaryHeap<QueuedEntry>,
    cancelled_waiting: HashSet<DownloadId>,
}

impl PriorityQueueScheduler {
    /// Creates a new [`PriorityQueueScheduler`] with `max_parallel` concurrency slots.
    #[must_use]
    pub fn new(max_parallel: usize) -> Self {
        Self {
            max_parallel: max_parallel.max(1),
            next_seq: 1,
            active_set: HashSet::new(),
            waiting_heap: BinaryHeap::new(),
            cancelled_waiting: HashSet::new(),
        }
    }

    /// Updates `max_parallel` live (Hot-Reload).
    pub fn set_max_parallel(&mut self, max_parallel: usize) {
        self.max_parallel = max_parallel.max(1);
    }

    /// Attempts to acquire an active slot immediately; returns `false` and enqueues in `BinaryHeap` if full.
    pub fn try_acquire_or_enqueue(&mut self, id: DownloadId, priority: Priority) -> bool {
        self.cancelled_waiting.remove(&id);
        if self.active_set.contains(&id) {
            return true;
        }
        if self.active_set.len() < self.max_parallel {
            self.active_set.insert(id);
            true
        } else {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.waiting_heap.push(QueuedEntry {
                priority,
                seq: Reverse(seq),
                id,
            });
            false
        }
    }

    /// Releases `id`'s slot (or removes it from the waiting queue) and returns the next promoted `DownloadId`s.
    pub fn release_and_promote(&mut self, id: DownloadId) -> Vec<DownloadId> {
        if !self.active_set.remove(&id) {
            self.cancelled_waiting.insert(id);
        }
        self.drain_available_promotions()
    }

    /// Promotes waiting downloads while `active_set.len() < max_parallel`.
    pub fn drain_available_promotions(&mut self) -> Vec<DownloadId> {
        let mut promoted = Vec::new();
        while self.active_set.len() < self.max_parallel {
            let Some(next) = self.waiting_heap.pop() else {
                break;
            };
            if self.cancelled_waiting.remove(&next.id) || self.active_set.contains(&next.id) {
                continue;
            }
            self.active_set.insert(next.id);
            promoted.push(next.id);
        }
        promoted
    }

    /// Number of currently active transfers.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_set.len()
    }
}
