//! Validated [`ActiveSegment`] and `SegmentMap` deserialization/invariant checks (`C1-045`, `C1-048`).
//!
//! Enforces strict contiguous cursor invariants (`assigned_range.start() <= cursor <=
//! active_lease_end <= assigned_range.end() <= total_size`), unique `WorkerId`s,
//! non-overlapping active worker assignments, and finite non-negative `NonNanF64` speeds.

use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::events::NonNanF64;
use crate::range_set::{RangeSet, SegmentMap};
use crate::value_objects::{ByteRange, WorkerId};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActiveSegment {
    worker_id: WorkerId,
    assigned_range: ByteRange,
    cursor: u64,
    active_lease_end: u64,
    speed_bps: NonNanF64,
}

/// Live progress and bounded HTTP/1.1 lease state of a single active connection worker.
///
/// All fields are private and guaranteed to satisfy:
/// `assigned_range.start() <= cursor <= active_lease_end <= assigned_range.end()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawActiveSegment")]
pub struct ActiveSegment {
    worker_id: WorkerId,
    assigned_range: ByteRange,
    pub(crate) cursor: u64,
    pub(crate) active_lease_end: u64,
    speed_bps: NonNanF64,
}

impl TryFrom<RawActiveSegment> for ActiveSegment {
    type Error = String;

    fn try_from(raw: RawActiveSegment) -> Result<Self, Self::Error> {
        let start = raw.assigned_range.start();
        let end = raw.assigned_range.end();
        if raw.cursor < start || raw.cursor > raw.active_lease_end || raw.active_lease_end > end {
            return Err(format!(
                "ActiveSegment cursor/lease inversion: range=[{start}, {end}), cursor={}, active_lease_end={}",
                raw.cursor, raw.active_lease_end
            ));
        }
        Ok(Self {
            worker_id: raw.worker_id,
            assigned_range: raw.assigned_range,
            cursor: raw.cursor,
            active_lease_end: raw.active_lease_end,
            speed_bps: raw.speed_bps,
        })
    }
}

impl ActiveSegment {
    /// Creates a new [`ActiveSegment`] with an initial bounded lease ending at `lease_end`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn new(worker_id: WorkerId, assigned_range: ByteRange, lease_end: u64) -> Self {
        Self::new_internal(worker_id, assigned_range, lease_end)
    }

    #[must_use]
    pub(crate) fn new_internal(
        worker_id: WorkerId,
        assigned_range: ByteRange,
        lease_end: u64,
    ) -> Self {
        let clamped_lease = lease_end
            .max(assigned_range.start().saturating_add(1))
            .min(assigned_range.end());
        Self {
            worker_id,
            assigned_range,
            cursor: assigned_range.start(),
            active_lease_end: clamped_lease,
            speed_bps: NonNanF64::ZERO,
        }
    }

    /// Constructs a validated [`ActiveSegment`] from explicit components (`C1-048`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if `assigned_range.start() <= cursor <= active_lease_end <= assigned_range.end()` fails.
    pub fn try_new(
        worker_id: WorkerId,
        assigned_range: ByteRange,
        cursor: u64,
        active_lease_end: u64,
        speed_bps: NonNanF64,
        trace_id: TraceId,
    ) -> DomainResult<Self> {
        Self::try_from(RawActiveSegment {
            worker_id,
            assigned_range,
            cursor,
            active_lease_end,
            speed_bps,
        })
        .map_err(|msg| VortexError::coded(ErrorCode::BugInternalIsolated, trace_id, msg))
    }

    /// Owning worker ID.
    #[must_use]
    pub const fn worker_id(&self) -> WorkerId {
        self.worker_id
    }

    /// Logical segment `[start, end)` assigned to this worker.
    #[must_use]
    pub const fn assigned_range(&self) -> ByteRange {
        self.assigned_range
    }

    /// Next unwritten byte offset inside `assigned_range`.
    #[must_use]
    pub const fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Exclusive end offset of the currently open HTTP/1.1 bounded chunk request.
    #[must_use]
    pub const fn active_lease_end(&self) -> u64 {
        self.active_lease_end
    }

    /// Latest EWMA worker speed in bytes/sec (guaranteed finite and `>= 0.0`).
    #[must_use]
    pub const fn speed_bps(&self) -> f64 {
        self.speed_bps.get()
    }

    /// Latest validated [`NonNanF64`] worker speed.
    #[must_use]
    pub const fn speed_non_nan(&self) -> NonNanF64 {
        self.speed_bps
    }

    /// Updates worker speed, clamping non-finite or negative values to `0.0`.
    pub fn set_speed_bps(&mut self, speed_bps: f64) {
        self.speed_bps = NonNanF64::from_clamped(speed_bps);
    }

    /// Uncompleted bytes remaining in `assigned_range`.
    #[must_use]
    pub(crate) const fn remaining_bytes(&self) -> u64 {
        self.assigned_range.end().saturating_sub(self.cursor)
    }

    /// Portion `[active_lease_end, assigned_range.end)` not yet requested on the wire —
    /// 100% free to steal without closing the worker's HTTP/1.1 Keep-Alive socket!
    #[must_use]
    pub(crate) fn unleased_tail(&self) -> Option<ByteRange> {
        ByteRange::try_new(self.active_lease_end, self.assigned_range.end())
    }

    pub(crate) fn advance_lease_end(&mut self, new_lease_end: u64) {
        self.active_lease_end = new_lease_end
            .max(self.cursor)
            .min(self.assigned_range.end());
    }

    pub(crate) fn shrink_assigned_end(&mut self, new_end: u64) -> Option<ByteRange> {
        if new_end < self.cursor || new_end >= self.assigned_range.end() {
            return None;
        }
        let trimmed = ByteRange::try_new(self.assigned_range.start(), new_end)?;
        self.assigned_range = trimmed;
        self.active_lease_end = self.active_lease_end.min(new_end);
        Some(trimmed)
    }

    pub(crate) fn rollback_lease_end(&mut self, prefetched: ByteRange) {
        if self.active_lease_end == prefetched.end() && self.cursor <= prefetched.start() {
            self.active_lease_end = prefetched.start();
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSegmentMap {
    pub(crate) completed: RangeSet,
    pub(crate) active: SmallVec<[ActiveSegment; 8]>,
    pub(crate) total_size: Option<u64>,
    #[serde(default)]
    pub(crate) supports_range: Option<bool>,
}

impl RawSegmentMap {
    pub(crate) fn into_validated(
        self,
        expected_supports_range: Option<bool>,
    ) -> Result<SegmentMap, String> {
        if let (Some(seg_sr), Some(exp_sr)) = (self.supports_range, expected_supports_range)
            && seg_sr != exp_sr
        {
            return Err(format!(
                "SegmentMap supports_range ({seg_sr}) contradicts Download supports_range ({exp_sr})"
            ));
        }
        validate_segment_invariants(self.total_size, &self.completed, &self.active)?;
        Ok(SegmentMap::from_validated_raw(
            self.completed,
            self.active,
            self.total_size,
            self.supports_range
                .or(expected_supports_range)
                .unwrap_or(false),
        ))
    }
}

pub(crate) fn validate_segment_invariants(
    total_size: Option<u64>,
    completed: &RangeSet,
    active: &[ActiveSegment],
) -> Result<(), String> {
    if let Some(total) = total_size {
        if completed.max_end() > total {
            return Err(format!(
                "SegmentMap completed range end ({}) exceeds total_size ({total})",
                completed.max_end()
            ));
        }
        for seg in active {
            if seg.assigned_range().end() > total {
                return Err(format!(
                    "ActiveSegment {} end ({}) exceeds total_size ({total})",
                    seg.worker_id(),
                    seg.assigned_range().end()
                ));
            }
        }
    }
    for (idx, seg) in active.iter().enumerate() {
        for other in active.iter().skip(idx + 1) {
            if seg.worker_id() == other.worker_id() {
                return Err(format!(
                    "Duplicate WorkerId {} in SegmentMap::active",
                    seg.worker_id()
                ));
            }
            if seg.assigned_range().overlaps(other.assigned_range()) {
                return Err(format!(
                    "Overlapping active segments {} ({}) and {} ({})",
                    seg.worker_id(),
                    seg.assigned_range(),
                    other.worker_id(),
                    other.assigned_range()
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn subtract_sorted_spans(
    gap: ByteRange,
    active_spans: &[(u64, u64)],
    out: &mut Vec<ByteRange>,
) {
    let mut cur = gap.start();
    let end = gap.end();
    for &(as_, ae) in active_spans {
        if ae <= cur {
            continue;
        }
        if as_ >= end {
            break;
        }
        if as_ > cur
            && let Some(piece) = ByteRange::try_new(cur, as_)
        {
            out.push(piece);
        }
        cur = cur.max(ae.min(end));
        if cur >= end {
            return;
        }
    }
    if cur < end
        && let Some(tail) = ByteRange::try_new(cur, end)
    {
        out.push(tail);
    }
}
