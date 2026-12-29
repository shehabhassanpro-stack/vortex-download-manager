//! Validated `SegmentMap` state machine (`C1-045`, `C1-048`, `C1-051`).
//!
//! Single source of truth for `total_size`, `supports_range`, coalesced completed [`RangeSet`],
//! and active worker [`ActiveSegment`] assignments.

use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::clock::domain_validation_trace_id;
use crate::range_set::active_segment::{
    RawSegmentMap, subtract_sorted_spans, validate_segment_invariants,
};
use crate::range_set::{ActiveSegment, RangeSet, VISUAL_BIN_COUNT};
use crate::value_objects::{ByteRange, WorkerId};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct BoxedActiveSegments(Option<Box<SmallVec<[ActiveSegment; 8]>>>);

impl BoxedActiveSegments {
    fn from_smallvec(active: SmallVec<[ActiveSegment; 8]>) -> Self {
        Self((!active.is_empty()).then(|| Box::new(active)))
    }

    fn as_slice(&self) -> &[ActiveSegment] {
        self.0.as_deref().map_or(&[], SmallVec::as_slice)
    }

    fn as_mut_slice(&mut self) -> &mut [ActiveSegment] {
        self.0
            .as_deref_mut()
            .map_or(&mut [], SmallVec::as_mut_slice)
    }

    fn ensure_mut(&mut self) -> &mut SmallVec<[ActiveSegment; 8]> {
        self.0.get_or_insert_with(|| Box::new(SmallVec::new()))
    }

    fn drop_if_empty(&mut self) {
        if self.0.as_ref().is_some_and(|v| v.is_empty()) {
            self.0 = None;
        }
    }

    fn clear(&mut self) {
        self.0 = None;
    }
}

impl Serialize for BoxedActiveSegments {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_slice().serialize(serializer)
    }
}

/// Complete segmentation state of a `Download` (coalesced completed `RangeSet` + active workers).
///
/// Single source of truth for `total_size`, `supports_range`, `completed`, and `active` (`C1-048`).
/// Active worker state is lazily boxed (`Option<Box<SmallVec<[ActiveSegment; 8]>>>`) so idle,
/// paused, queued, and completed downloads consume zero inline worker slots (`C1-052`, `INV-MOD02`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSegmentMap")]
pub struct SegmentMap {
    completed: RangeSet,
    active: BoxedActiveSegments,
    total_size: Option<u64>,
    supports_range: bool,
}

impl TryFrom<RawSegmentMap> for SegmentMap {
    type Error = String;

    fn try_from(raw: RawSegmentMap) -> Result<Self, Self::Error> {
        raw.into_validated(None)
    }
}

impl SegmentMap {
    pub(crate) fn from_validated_raw(
        completed: RangeSet,
        active: SmallVec<[ActiveSegment; 8]>,
        total_size: Option<u64>,
        supports_range: bool,
    ) -> Self {
        Self {
            completed,
            active: BoxedActiveSegments::from_smallvec(active),
            total_size,
            supports_range,
        }
    }

    /// Creates a new empty [`SegmentMap`] for `total_size`.
    #[must_use]
    pub const fn new(total_size: Option<u64>) -> Self {
        Self {
            completed: RangeSet::new(),
            active: BoxedActiveSegments(None),
            total_size,
            supports_range: false,
        }
    }

    /// Constructs a validated [`SegmentMap`] from persisted components (`C1-048`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if range bounds, unique `WorkerId`s, or disjoint active invariants fail.
    pub fn from_parts(
        total_size: Option<u64>,
        supports_range: bool,
        completed: RangeSet,
        active: impl IntoIterator<Item = ActiveSegment>,
        trace_id: TraceId,
    ) -> DomainResult<Self> {
        let collected: SmallVec<[ActiveSegment; 8]> = active.into_iter().collect();
        validate_segment_invariants(total_size, &completed, &collected)
            .map_err(|msg| VortexError::coded(ErrorCode::BugInternalIsolated, trace_id, msg))?;
        Ok(Self {
            completed,
            active: BoxedActiveSegments::from_smallvec(collected),
            total_size,
            supports_range,
        })
    }

    /// Constructs a validated [`SegmentMap`] from persisted completed ranges with no active workers
    /// (`C1-048`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if `completed.max_end()` exceeds `total_size`.
    pub fn from_completed(
        total_size: Option<u64>,
        supports_range: bool,
        completed: RangeSet,
        trace_id: TraceId,
    ) -> DomainResult<Self> {
        Self::from_parts(
            total_size,
            supports_range,
            completed,
            std::iter::empty(),
            trace_id,
        )
    }

    /// Borrows the coalesced completed [`RangeSet`].
    #[must_use]
    pub const fn completed(&self) -> &RangeSet {
        &self.completed
    }

    /// Borrows the currently active worker segments slice.
    #[must_use]
    pub fn active_segments(&self) -> &[ActiveSegment] {
        self.active.as_slice()
    }

    /// Total known file size in bytes, if reported by origin.
    #[must_use]
    pub const fn total_size(&self) -> Option<u64> {
        self.total_size
    }

    /// Whether the origin server currently supports `206 Partial Content` byte ranges.
    #[must_use]
    pub const fn supports_range(&self) -> bool {
        self.supports_range
    }

    /// Total distinct completed bytes (`O(1)`).
    #[must_use]
    pub const fn completed_bytes(&self) -> u64 {
        self.completed.total_bytes()
    }

    /// Updates `total_size`, failing closed with `VTX-RES-003` if `new_total` would truncate
    /// already-completed bytes or active worker segments (`C1-046`, `C1-047`).
    ///
    /// # Errors
    /// Returns `VTX-RES-003` (`ErrorCode::ResResourceChanged`) if `new_total` is smaller than
    /// existing completed or active byte offsets.
    pub fn set_total_size(
        &mut self,
        new_total: Option<u64>,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if let Some(total) = new_total {
            if self.completed.max_end() > total {
                return Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    trace_id,
                    format!(
                        "New total_size ({total}) is smaller than completed byte end ({})",
                        self.completed.max_end()
                    ),
                ));
            }
            if let Some(offending) = self
                .active_segments()
                .iter()
                .find(|s| s.assigned_range().end() > total)
            {
                return Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    trace_id,
                    format!(
                        "New total_size ({total}) is smaller than active worker {} end ({})",
                        offending.worker_id(),
                        offending.assigned_range().end()
                    ),
                ));
            }
        }
        self.total_size = new_total;
        Ok(())
    }

    /// Synchronizes server range-request capability (`C1-046`).
    pub fn set_supports_range(&mut self, supports_range: bool) {
        self.supports_range = supports_range;
    }

    /// Assigns `assigned_range` with initial bounded lease `lease_end` to `worker_id` (`C1-045`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if `assigned_range` exceeds `total_size` or overlaps another worker.
    pub fn assign_segment(
        &mut self,
        worker_id: WorkerId,
        assigned_range: ByteRange,
        lease_end: u64,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if let Some(total) = self.total_size
            && assigned_range.end() > total
        {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Assigned segment {assigned_range} exceeds total_size {total}"),
            ));
        }
        if let Some(other) = self
            .active_segments()
            .iter()
            .find(|s| s.worker_id() != worker_id && s.assigned_range().overlaps(assigned_range))
        {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!(
                    "Assigned segment {assigned_range} overlaps active worker {} ({})",
                    other.worker_id(),
                    other.assigned_range()
                ),
            ));
        }
        let active = self.ensure_active_mut();
        active.retain(|s| s.worker_id() != worker_id);
        active.push(ActiveSegment::new_internal(
            worker_id,
            assigned_range,
            lease_end,
        ));
        Ok(())
    }

    /// Atomically splits `from_worker` at `split_offset`, synchronizing both `victim.assigned_range`
    /// and `victim.active_lease_end` before assigning `[split_offset, old_end)` to `new_worker` (`C1-045`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if `from_worker == new_worker`, `from_worker` is absent, or `split_offset`
    /// violates `victim.cursor() <= split_offset < victim.assigned_range().end()`.
    pub fn split_worker_segment(
        &mut self,
        from_worker: WorkerId,
        new_worker: WorkerId,
        split_offset: u64,
        new_lease_end: u64,
        trace_id: TraceId,
    ) -> DomainResult<ByteRange> {
        if from_worker == new_worker {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Cannot split a worker segment onto the same WorkerId",
            ));
        }
        let Some(v_idx) = self
            .active_segments()
            .iter()
            .position(|s| s.worker_id() == from_worker)
        else {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Split victim {from_worker} is not active"),
            ));
        };
        let Some(victim) = self.active_segments().get(v_idx) else {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Split victim {from_worker} disappeared"),
            ));
        };
        let old_end = victim.assigned_range().end();
        if split_offset < victim.cursor()
            || split_offset <= victim.assigned_range().start()
            || split_offset >= old_end
        {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!(
                    "Invalid split offset {split_offset} for {from_worker} (range={}, cursor={})",
                    victim.assigned_range(),
                    victim.cursor()
                ),
            ));
        }
        let stolen = ByteRange::new(split_offset, old_end, trace_id)?;
        let active = self.ensure_active_mut();
        if let Some(victim_mut) = active.get_mut(v_idx) {
            let _ = victim_mut.shrink_assigned_end(split_offset);
        }
        active.retain(|s| s.worker_id() != new_worker);
        active.push(ActiveSegment::new_internal(
            new_worker,
            stolen,
            new_lease_end,
        ));
        Ok(stolen)
    }

    /// Commits a written `chunk` (`[start, end)`) for `worker_id` enforcing strict contiguous
    /// cursor monotonicity (`assigned_range.start() <= chunk.start() <= seg.cursor` and
    /// `chunk.end() <= seg.active_lease_end`) (`C1-045`).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `chunk.end() > total_size`, or `VTX-BUG-001` if an active worker
    /// attempts an out-of-order or out-of-lease commit (leaving `cursor` and `completed` untouched).
    pub fn commit_chunk(
        &mut self,
        worker_id: WorkerId,
        chunk: ByteRange,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if let Some(total) = self.total_size
            && chunk.end() > total
        {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Written chunk {chunk} exceeds total size {total}"),
            ));
        }

        if let Some(active) = self.active.0.as_deref_mut()
            && let Some(seg) = active.iter_mut().find(|s| s.worker_id() == worker_id)
        {
            if chunk.start() < seg.assigned_range().start()
                || chunk.start() > seg.cursor()
                || chunk.end() > seg.active_lease_end()
            {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!(
                        "Non-contiguous or out-of-lease chunk {chunk} for {worker_id} (range={}, cursor={}, active_lease_end={})",
                        seg.assigned_range(),
                        seg.cursor(),
                        seg.active_lease_end()
                    ),
                ));
            }
            self.completed.insert(chunk);
            seg.cursor = seg.cursor.max(chunk.end()).min(seg.active_lease_end);
            active.retain(|s| s.cursor() < s.assigned_range().end());
            self.active.drop_if_empty();
        } else {
            self.completed.insert(chunk);
        }
        Ok(())
    }

    /// Records a newly written `chunk` (`[start, end)`) for `worker_id` and retires finished workers.
    ///
    /// Delegates to [`Self::commit_chunk`] with a zero-syscall validation `TraceId`.
    ///
    /// # Errors
    /// Returns `VTX-NET-005` on `total_size` overflow or `VTX-BUG-001` on out-of-order/out-of-lease writes.
    pub fn record_written(&mut self, worker_id: WorkerId, chunk: ByteRange) -> DomainResult<()> {
        self.commit_chunk(worker_id, chunk, domain_validation_trace_id())
    }

    /// Records an already-validated completed byte range directly into `completed` (e.g., mirroring
    /// an authoritative worker `SegmentMap` into a `Download` aggregate snapshot).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `chunk.end()` exceeds `total_size`.
    pub fn record_completed_range(
        &mut self,
        chunk: ByteRange,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if let Some(total) = self.total_size
            && chunk.end() > total
        {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Completed chunk {chunk} exceeds total size {total}"),
            ));
        }
        self.completed.insert(chunk);
        Ok(())
    }

    /// Updates a live worker's EWMA speed estimate.
    pub fn update_worker_speed(&mut self, worker_id: WorkerId, speed_bps: f64) {
        if let Some(seg) = self
            .active_slice_mut()
            .iter_mut()
            .find(|s| s.worker_id() == worker_id)
        {
            seg.set_speed_bps(speed_bps);
        }
    }

    /// Copies active worker snapshots from another validated [`SegmentMap`] when bounds match.
    pub fn sync_active_from(&mut self, other: &Self) {
        let other_slice = other.active_segments();
        if let Some(total) = self.total_size
            && other_slice.iter().any(|s| s.assigned_range().end() > total)
        {
            return;
        }
        if other_slice.is_empty() {
            self.active.clear();
        } else {
            let dst = self.active.ensure_mut();
            dst.clear();
            dst.extend(other_slice.iter().cloned());
        }
    }

    /// Resets all completed and active byte progress (e.g. `UX-M03` missing `.vortex` restart).
    pub fn reset_progress(&mut self) {
        self.completed = RangeSet::new();
        self.active.clear();
    }

    /// Computes unassigned gaps in `[0, total_size)` excluding both `completed` and `active`
    /// assignments without cloning the `completed` `BTreeMap` (`C1-051`).
    #[must_use]
    pub fn unassigned_gaps(&self) -> Vec<ByteRange> {
        let Some(total) = self.total_size else {
            return Vec::new();
        };
        let active_slice = self.active_segments();
        if active_slice.is_empty() {
            return self.completed.unassigned_gaps(total).collect();
        }

        let mut active_spans: SmallVec<[(u64, u64); 32]> = active_slice
            .iter()
            .filter_map(|seg| {
                let s = seg.cursor().min(total);
                let e = seg.assigned_range().end().min(total);
                (s < e).then_some((s, e))
            })
            .collect();
        active_spans.sort_unstable_by_key(|&(s, _)| s);

        let mut out = Vec::new();
        for gap in self.completed.unassigned_gaps(total) {
            subtract_sorted_spans(gap, &active_spans, &mut out);
        }
        out
    }

    /// Remaining uncompleted bytes (`None` if total size is unknown).
    #[must_use]
    pub fn remaining_bytes(&self) -> Option<u64> {
        self.total_size.map(|sz| self.completed.remaining_bytes(sz))
    }

    /// Returns `true` if `total_size` is known and `[0, total_size)` is completely written.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.total_size
            .is_some_and(|sz| self.completed.is_complete(sz))
    }

    /// Atomically removes an aborted worker (`worker_id`) and returns exact uncovered sub-ranges
    /// (`completed.uncovered_subranges(seg.assigned_range)`) so every written byte stays preserved
    /// while every unwritten hole returns to `unassigned_gaps()` (`C1-045`).
    pub fn abort_and_reclaim_worker(&mut self, worker_id: WorkerId) -> Vec<ByteRange> {
        let Some(active) = self.active.0.as_deref_mut() else {
            return Vec::new();
        };
        let Some(idx) = active.iter().position(|s| s.worker_id() == worker_id) else {
            return Vec::new();
        };
        let removed = active.remove(idx);
        self.active.drop_if_empty();
        self.completed.uncovered_subranges(removed.assigned_range())
    }

    /// Clears all transient active worker assignments (e.g., on `Pause` or crash recovery).
    pub fn clear_active_workers(&mut self) {
        self.active.clear();
    }

    /// Renders the 512-bin visual progress state array.
    #[must_use]
    pub fn render_512_bins(&self) -> [u8; VISUAL_BIN_COUNT] {
        self.completed
            .render_512_bins(self.total_size, self.active_segments())
    }

    pub(crate) fn active_slice_mut(&mut self) -> &mut [ActiveSegment] {
        self.active.as_mut_slice()
    }

    pub(crate) fn push_active_segment(&mut self, seg: ActiveSegment) {
        self.active.ensure_mut().push(seg);
    }

    pub(crate) fn retain_active_segments(&mut self, mut f: impl FnMut(&ActiveSegment) -> bool) {
        if let Some(active) = self.active.0.as_deref_mut() {
            active.retain(|s| f(s));
            self.active.drop_if_empty();
        }
    }

    fn ensure_active_mut(&mut self) -> &mut SmallVec<[ActiveSegment; 8]> {
        self.active.ensure_mut()
    }
}
