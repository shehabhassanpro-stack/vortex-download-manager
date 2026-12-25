//! Fair `(Priority DESC, created_seq ASC)` scheduling heap backed by `BinaryHeap` with
//! amortized `O(1)` `2×`-threshold tombstone compaction, idempotent `push_with_seq`,
//! `u64::MAX` sequence rebaselining, and ordered `drain_all()` (`C1-056`, `W1-R3-08`).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use crate::value_objects::{DownloadId, Priority};

/// Minimum backing heap length before tombstone compaction rebuilds the binary heap.
const MIN_COMPACT_HEAP_LEN: usize = 32;

/// Fair `(Priority DESC, created_seq ASC)` queue backed by `BinaryHeap<(Priority, Reverse<u64>, DownloadId)>`
/// (`SADD §9` / `C1-056`) with `2×`-threshold tombstone compaction and FIFO-preserving re-prioritization.
#[derive(Debug, Default)]
pub struct QueuePriorityHeap {
    next_seq: u64,
    heap: BinaryHeap<(Priority, Reverse<u64>, DownloadId)>,
    live: HashMap<DownloadId, (Priority, u64)>,
}

impl QueuePriorityHeap {
    /// Creates an empty [`QueuePriorityHeap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            heap: BinaryHeap::new(),
            live: HashMap::new(),
        }
    }

    /// Enqueues `id` with `priority` assigning the next monotonic FIFO sequence number.
    ///
    /// If `id` is already present, updates its priority while preserving its original FIFO sequence.
    /// Automatically rebaselines live sequence numbers if `next_seq` reaches `u64::MAX` (`C1-056`).
    pub fn push(&mut self, id: DownloadId, priority: Priority) -> u64 {
        if let Some(&(existing_prio, existing_seq)) = self.live.get(&id) {
            if existing_prio != priority {
                self.live.insert(id, (priority, existing_seq));
                self.heap.push((priority, Reverse(existing_seq), id));
                self.compact_if_needed();
            }
            return existing_seq;
        }
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        if self.next_seq == u64::MAX {
            self.rebaseline_sequences();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.live.insert(id, (priority, seq));
        self.heap.push((priority, Reverse(seq), id));
        self.compact_if_needed();
        seq
    }

    /// Enqueues `id` with an explicit caller-supplied global FIFO sequence number `seq`.
    ///
    /// Duplicate calls for an already-live `id` are idempotent (preserving original FIFO sequence
    /// and updating priority only when changed). If `seq == u64::MAX`, rebaselines all live entries
    /// monotonically to prevent wrap-around or duplicate-sequence FIFO inversion (`C1-056`).
    pub fn push_with_seq(&mut self, id: DownloadId, priority: Priority, seq: u64) {
        if let Some(&(existing_prio, existing_seq)) = self.live.get(&id) {
            if existing_prio != priority {
                self.live.insert(id, (priority, existing_seq));
                self.heap.push((priority, Reverse(existing_seq), id));
                self.compact_if_needed();
            }
            return;
        }
        if seq == u64::MAX {
            self.rebaseline_sequences();
            let assigned = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.live.insert(id, (priority, assigned));
            self.heap.push((priority, Reverse(assigned), id));
            self.compact_if_needed();
            return;
        }
        self.next_seq = self.next_seq.max(seq.saturating_add(1));
        self.live.insert(id, (priority, seq));
        self.heap.push((priority, Reverse(seq), id));
        self.compact_if_needed();
    }

    /// Updates `id`'s priority in place while preserving its original FIFO creation sequence.
    /// Returns `true` if `id` was present in the queue.
    pub fn update_priority(&mut self, id: DownloadId, new_priority: Priority) -> bool {
        let Some(&(old_prio, seq)) = self.live.get(&id) else {
            return false;
        };
        if old_prio != new_priority {
            self.live.insert(id, (new_priority, seq));
            self.heap.push((new_priority, Reverse(seq), id));
            self.compact_if_needed();
        }
        true
    }

    /// Removes `id` from the queue if present, returning its `(Priority, created_seq)`.
    /// Compacts stale tombstones in `O(N)` whenever backing heap length exceeds `max(2 * live, 32)`.
    pub fn remove(&mut self, id: DownloadId) -> Option<(Priority, u64)> {
        let removed = self.live.remove(&id)?;
        self.compact_if_needed();
        Some(removed)
    }

    /// Peeks the highest `(Priority DESC, created_seq ASC)` live entry without removing it.
    pub fn peek(&mut self) -> Option<(Priority, u64, DownloadId)> {
        self.discard_stale_top();
        self.heap
            .peek()
            .map(|&(prio, Reverse(seq), id)| (prio, seq, id))
    }

    /// Pops the next `(Priority, created_seq, DownloadId)` in strict `(Priority DESC, FIFO)` order.
    pub fn pop_entry(&mut self) -> Option<(Priority, u64, DownloadId)> {
        self.discard_stale_top();
        let (prio, Reverse(seq), id) = self.heap.pop()?;
        let _ = self.live.remove(&id);
        self.compact_if_needed();
        Some((prio, seq, id))
    }

    /// Pops the next [`DownloadId`] in strict `(Priority DESC, FIFO)` order.
    pub fn pop(&mut self) -> Option<DownloadId> {
        self.pop_entry().map(|(_, _, id)| id)
    }

    /// Returns `true` if `id` is currently queued.
    #[must_use]
    pub fn contains(&self, id: DownloadId) -> bool {
        self.live.contains_key(&id)
    }

    /// Number of live queued downloads.
    #[must_use]
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Current backing `BinaryHeap` entry count (live entries plus lazy tombstones).
    #[must_use]
    pub fn heap_len(&self) -> usize {
        self.heap.len()
    }

    /// Returns `true` if no live downloads are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Removes all queued downloads and returns their IDs in strict `(Priority DESC, seq ASC)` order (`C1-056`).
    pub fn drain_all(&mut self) -> Vec<DownloadId> {
        let mut ordered = Vec::with_capacity(self.live.len());
        while let Some(id) = self.pop() {
            ordered.push(id);
        }
        self.heap.clear();
        self.live.clear();
        ordered
    }

    fn discard_stale_top(&mut self) {
        while let Some(&(prio, Reverse(seq), id)) = self.heap.peek() {
            if self.live.get(&id).copied() == Some((prio, seq)) {
                break;
            }
            let _ = self.heap.pop();
        }
    }

    fn compact_if_needed(&mut self) {
        let threshold = self.live.len().saturating_mul(2).max(MIN_COMPACT_HEAP_LEN);
        if self.heap.len() > threshold {
            self.rebuild_heap();
        }
    }

    fn rebuild_heap(&mut self) {
        let entries: Vec<(Priority, Reverse<u64>, DownloadId)> = self
            .live
            .iter()
            .map(|(&id, &(prio, seq))| (prio, Reverse(seq), id))
            .collect();
        self.heap = BinaryHeap::from(entries);
    }

    fn rebaseline_sequences(&mut self) {
        let mut entries: Vec<(u64, DownloadId, Priority)> = self
            .live
            .iter()
            .map(|(&id, &(prio, seq))| (seq, id, prio))
            .collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        self.live.clear();
        let mut next = 1_u64;
        for (_, id, prio) in entries {
            self.live.insert(id, (prio, next));
            next = next.saturating_add(1);
        }
        self.next_seq = next;
        self.rebuild_heap();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn priority_heap_enforces_priority_desc_then_fifo_and_preserves_seq_on_reprioritize() {
        let mut heap = QueuePriorityHeap::new();
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();
        let d3 = DownloadId::new();
        let d4 = DownloadId::new();

        heap.push(d1, Priority::Normal);
        heap.push(d2, Priority::High);
        heap.push(d3, Priority::Normal);
        heap.push(d4, Priority::Critical);

        assert!(heap.update_priority(d1, Priority::High));
        assert!(heap.remove(d3).is_some());

        assert_eq!(heap.pop(), Some(d4));
        assert_eq!(heap.pop(), Some(d1));
        assert_eq!(heap.pop(), Some(d2));
        assert_eq!(heap.pop(), None);
        assert!(heap.is_empty());
    }

    #[test]
    fn tombstone_compaction_bounds_heap_len_under_5000_churn_cycles() {
        let mut heap = QueuePriorityHeap::new();
        for _ in 0..16 {
            heap.push(DownloadId::new(), Priority::Normal);
        }
        let churn = DownloadId::new();
        for cycle in 0..5_000_u64 {
            heap.push_with_seq(churn, Priority::High, 100 + cycle);
            assert!(heap.remove(churn).is_some());
            assert!(
                heap.heap_len() <= 64,
                "backing heap grew to {} at cycle {cycle}",
                heap.heap_len()
            );
        }
        assert_eq!(heap.len(), 16);
        assert!(heap.heap_len() <= 64);
    }

    proptest! {
        #[test]
        fn proptest_priority_heap_always_dequeues_priority_desc_then_fifo(
            priorities in prop::collection::vec(1_i32..=4_i32, 1..64)
        ) {
            let mut heap = QueuePriorityHeap::new();
            let mut expected: Vec<(Priority, u64, DownloadId)> = Vec::with_capacity(priorities.len());

            for raw_p in priorities {
                let p = Priority::from_i32(raw_p);
                let id = DownloadId::new();
                let seq = heap.push(id, p);
                expected.push((p, seq, id));
            }

            expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

            let mut actual = Vec::with_capacity(expected.len());
            while let Some(entry) = heap.pop_entry() {
                actual.push(entry);
            }
            prop_assert_eq!(actual, expected);
        }
    }
}
