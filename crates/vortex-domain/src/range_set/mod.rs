//! Interval set (`RangeSet`) backed by `BTreeMap<u64, u64>` and validated `SegmentMap`
//! (`P1-T02`, `C1-045`, `C1-048`, `C1-051`).
//!
//! Guarantees `O(M + log K)` coalescing of overlapping and adjacent `[start, end)` intervals,
//! `O(1)` total completed byte queries, zero-allocation streaming gap iteration, and exact
//! overflow-free `u128` proportional projection onto the 512-bin `<canvas>` state array.

mod active_segment;
mod segment_map;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::collections::btree_map;
use std::ops::Bound;

use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

pub use active_segment::ActiveSegment;
pub(crate) use active_segment::RawSegmentMap;
pub use segment_map::SegmentMap;

use crate::value_objects::ByteRange;

/// Visual bin count used by the `<canvas>` segment progress bar (`Design-System.md` §4.2).
pub const VISUAL_BIN_COUNT: usize = 512;

/// Bin value indicating an uncompleted, idle byte region.
pub const BIN_REMAINING: u8 = 0;

/// Bin value indicating a completed byte region.
pub const BIN_COMPLETED: u8 = 1;

/// Coalescing set of disjoint, non-adjacent half-open byte intervals `[start, end)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    /// Map of `start -> end` maintaining strict invariant: `start_i < end_i < start_{i+1}`.
    intervals: BTreeMap<u64, u64>,
    /// Incrementally maintained sum of `(end - start)` across all intervals (`O(1)` read).
    total_bytes: u64,
}

/// Zero-allocation streaming iterator yielding uncovered `[start, end)` gaps in `[0, total_size)`
/// (`C1-051`).
#[derive(Debug, Clone)]
pub struct UnassignedGapsIter<'a> {
    iter: btree_map::Range<'a, u64, u64>,
    cursor: u64,
    total_size: u64,
}

impl Iterator for UnassignedGapsIter<'_> {
    type Item = ByteRange;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.total_size {
            if let Some((&s, &e)) = self.iter.next() {
                let clamped_end = e.min(self.total_size);
                if s > self.cursor {
                    let gap_end = s.min(self.total_size);
                    let gap = ByteRange::try_new(self.cursor, gap_end);
                    self.cursor = self.cursor.max(clamped_end);
                    if gap.is_some() {
                        return gap;
                    }
                } else {
                    self.cursor = self.cursor.max(clamped_end);
                }
            } else {
                let tail = ByteRange::try_new(self.cursor, self.total_size);
                self.cursor = self.total_size;
                return tail;
            }
        }
        None
    }
}

impl RangeSet {
    /// Creates an empty [`RangeSet`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            intervals: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    /// Inserts `range` (`[start, end)`), coalescing all overlapping or touching intervals in
    /// strict `O(M + log K)` time with zero duplicate membership scans (`C1-051`).
    pub fn insert(&mut self, range: ByteRange) {
        let range_start = range.start();
        let range_end = range.end();
        let mut merged_start = range_start;
        let mut merged_end = range_end;
        let mut removed_bytes = 0_u64;
        let mut to_remove = SmallVec::<[u64; 8]>::new();

        // Check at most one predecessor whose start <= range.start()
        let scan_start = if let Some((&prev_start, &prev_end)) =
            self.intervals.range(..=range_start).next_back()
            && prev_end >= range_start
        {
            if prev_end >= range_end {
                // Fast path: already 100% covered by existing coalesced interval
                return;
            }
            merged_start = prev_start;
            removed_bytes = prev_end - prev_start;
            to_remove.push(prev_start);
            Bound::Excluded(prev_start)
        } else {
            Bound::Included(range_start)
        };

        // Single bounded range pass over all intervals starting in `(prev_start, range_end]`
        // (or `[range_start, range_end]`). Because existing intervals are strictly non-adjacent
        // (`e_k < s_{k+1}`), no interval starting strictly after `range_end` can touch `merged_end`.
        for (&s, &e) in self
            .intervals
            .range((scan_start, Bound::Included(range_end)))
        {
            if e > merged_end {
                merged_end = e;
            }
            removed_bytes = removed_bytes.saturating_add(e - s);
            to_remove.push(s);
        }

        for key in to_remove {
            self.intervals.remove(&key);
        }

        self.intervals.insert(merged_start, merged_end);
        self.total_bytes = self
            .total_bytes
            .saturating_sub(removed_bytes)
            .saturating_add(merged_end - merged_start);
    }

    /// Total number of distinct bytes stored across all coalesced intervals (`O(1)`).
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Exclusive upper byte offset of the highest completed interval, or `0` if empty (`O(log K)`).
    #[must_use]
    pub fn max_end(&self) -> u64 {
        self.intervals.values().next_back().copied().unwrap_or(0)
    }

    /// Number of disjoint intervals currently stored (`K <= 32` in typical downloads).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn interval_count(&self) -> usize {
        self.intervals.len()
    }

    /// Returns `true` if no bytes have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Iterates over coalesced [`ByteRange`] intervals in ascending byte order.
    pub fn iter(&self) -> impl Iterator<Item = ByteRange> + '_ {
        self.intervals
            .iter()
            .filter_map(|(&s, &e)| ByteRange::try_new(s, e))
    }

    /// Returns `true` if `target` is completely covered by a single coalesced interval.
    #[must_use]
    pub(crate) fn contains_range(&self, target: ByteRange) -> bool {
        self.intervals
            .range(..=target.start())
            .next_back()
            .is_some_and(|(_, &end)| end >= target.end())
    }

    /// Returns `true` if `[0, total_size)` is 100% covered.
    #[must_use]
    pub fn is_complete(&self, total_size: u64) -> bool {
        if total_size == 0 {
            return true;
        }
        ByteRange::try_new(0, total_size).is_some_and(|full| self.contains_range(full))
    }

    /// Total completed bytes strictly within `[0, total_size)`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn covered_within(&self, total_size: u64) -> u64 {
        self.covered_within_inner(total_size)
    }

    fn covered_within_inner(&self, total_size: u64) -> u64 {
        if total_size == 0 {
            return 0;
        }
        let mut sum = 0_u64;
        for (&s, &e) in self.intervals.range(..total_size) {
            let clamped_end = e.min(total_size);
            sum = sum.saturating_add(clamped_end - s);
        }
        sum
    }

    /// Exact number of uncompleted bytes remaining in `[0, total_size)`.
    #[must_use]
    pub fn remaining_bytes(&self, total_size: u64) -> u64 {
        total_size.saturating_sub(self.covered_within_inner(total_size))
    }

    /// Streaming zero-`Vec` iterator yielding unassigned `[gap_start, gap_end)` intervals
    /// inside `[0, total_size)` in ascending order (`C1-051`).
    #[must_use]
    pub fn unassigned_gaps(&self, total_size: u64) -> UnassignedGapsIter<'_> {
        UnassignedGapsIter {
            iter: self.intervals.range(..total_size),
            cursor: 0,
            total_size,
        }
    }

    /// Computes all uncompleted `[a, b)` gaps inside `[0, total_size)` in ascending order.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn gaps(&self, total_size: u64) -> Vec<ByteRange> {
        self.unassigned_gaps(total_size).collect()
    }

    /// Computes exact uncovered sub-ranges inside `target` (`target \ self`) in `O(M + log K)` time
    /// (`C1-045`).
    #[must_use]
    pub fn uncovered_subranges(&self, target: ByteRange) -> Vec<ByteRange> {
        let mut out = Vec::new();
        let mut cursor = target.start();
        let end = target.end();

        if let Some((_, &prev_end)) = self.intervals.range(..=cursor).next_back()
            && prev_end > cursor
        {
            cursor = prev_end.min(end);
        }

        if cursor >= end {
            return out;
        }

        for (&s, &e) in self.intervals.range(cursor..end) {
            if s > cursor
                && let Some(gap) = ByteRange::try_new(cursor, s)
            {
                out.push(gap);
            }
            cursor = cursor.max(e.min(end));
            if cursor >= end {
                break;
            }
        }

        if cursor < end
            && let Some(tail) = ByteRange::try_new(cursor, end)
        {
            out.push(tail);
        }
        out
    }

    /// Projects completed intervals and active workers onto the 512-bin visual array (`[u8; 512]`),
    /// handling `total_size == None`, `Some(0)`, and `Some(1..512)` via exact overflow-free
    /// `u128` proportional overlap (`C1-051`).
    ///
    /// - `0`: remaining
    /// - `1`: completed
    /// - `2..=33`: active worker head/lease (`WorkerId::as_bin_marker`)
    #[must_use]
    pub fn render_512_bins(
        &self,
        total_size: Option<u64>,
        active: &[ActiveSegment],
    ) -> [u8; VISUAL_BIN_COUNT] {
        let mut bins = [BIN_REMAINING; VISUAL_BIN_COUNT];
        match total_size {
            Some(0) => {
                if active.is_empty() {
                    bins.fill(BIN_COMPLETED);
                } else {
                    mark_indeterminate_active(&mut bins, active);
                }
                return bins;
            }
            None => {
                if !active.is_empty() {
                    mark_indeterminate_active(&mut bins, active);
                } else if !self.is_empty() {
                    bins.fill(BIN_COMPLETED);
                }
                return bins;
            }
            Some(total) => {
                self.project_completed_bins(&mut bins, total);
                overlay_active_workers(&mut bins, total, active);
            }
        }
        bins
    }

    fn project_completed_bins(&self, bins: &mut [u8; VISUAL_BIN_COUNT], total: u64) {
        let total_u128 = u128::from(total);
        let n_bins = VISUAL_BIN_COUNT as u128;

        // In scaled coordinates (`* 512`), bin `i` spans `[i * total, (i + 1) * total)` with width
        // `total > 0`. Because stored intervals are strictly disjoint & non-adjacent, bin `i` has
        // full proportional overlap `total` iff a single interval `[s, e)` satisfies
        // `s * 512 <= i * total` and `(i + 1) * total <= e * 512`.
        for (&s, &e) in self.intervals.range(..total) {
            let clamped_end = e.min(total);
            let s_scaled = u128::from(s) * n_bins;
            let e_scaled = u128::from(clamped_end) * n_bins;
            let first_full =
                usize::try_from(s_scaled.div_ceil(total_u128)).unwrap_or(VISUAL_BIN_COUNT);
            let end_full = usize::try_from(e_scaled / total_u128)
                .unwrap_or(VISUAL_BIN_COUNT)
                .min(VISUAL_BIN_COUNT);
            if first_full < end_full {
                for slot in bins.iter_mut().take(end_full).skip(first_full) {
                    *slot = BIN_COMPLETED;
                }
            }
        }
    }
}

fn mark_indeterminate_active(bins: &mut [u8; VISUAL_BIN_COUNT], active: &[ActiveSegment]) {
    if let Some(first) = active.first() {
        let marker = first.worker_id().as_bin_marker();
        for slot in bins.iter_mut().take(64) {
            *slot = marker;
        }
    }
}

fn overlay_active_workers(bins: &mut [u8; VISUAL_BIN_COUNT], total: u64, active: &[ActiveSegment]) {
    let total_u128 = u128::from(total);
    let n_bins = VISUAL_BIN_COUNT as u128;

    for seg in active {
        let cursor = seg.cursor();
        if cursor < seg.assigned_range().end() && cursor < total {
            let head_bin = usize::try_from((u128::from(cursor) * n_bins) / total_u128)
                .unwrap_or(0)
                .min(VISUAL_BIN_COUNT - 1);
            let lease_limit = seg
                .active_lease_end()
                .max(cursor.saturating_add(1))
                .min(total);
            let end_bin =
                usize::try_from((u128::from(lease_limit) * n_bins).saturating_sub(1) / total_u128)
                    .unwrap_or(head_bin)
                    .min(VISUAL_BIN_COUNT - 1);
            let marker = seg.worker_id().as_bin_marker();

            for (bin_idx, slot) in bins.iter_mut().enumerate().take(end_bin + 1).skip(head_bin) {
                if bin_idx == head_bin || *slot == BIN_REMAINING {
                    *slot = marker;
                }
            }
        }
    }
}

impl Serialize for RangeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for RangeSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ranges = Vec::<ByteRange>::deserialize(deserializer)?;
        let mut set = Self::new();
        for r in ranges {
            set.insert(r);
        }
        Ok(set)
    }
}
