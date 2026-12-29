//! Hybrid protocol-aware segmentation and Keep-Alive-preserving work stealing (`ADR-009`, `C1-049`).

use crate::numeric::u64_to_f64;
use crate::range_set::{ActiveSegment, SegmentMap};
#[cfg(any(test, feature = "test-utils"))]
use crate::segmentation::lease::compute_chunk_lease_bytes;
use crate::segmentation::lease::{
    LEASE_ALIGN_BYTES, MAX_CHUNK_LEASE_BYTES, align_down_64kib, compute_proportional_split_offset,
    worth_splitting,
};
use crate::value_objects::{ByteRange, WorkerId};

/// Outcome of requesting the next bounded HTTP/1.1 chunk lease from [`SegmentationPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDecision {
    /// Worker continued into its next bounded HTTP/1.1 chunk lease on its existing assignment
    /// (`100%` Keep-Alive socket reuse!).
    ContinuedExisting {
        /// Exact HTTP `Range` to fetch in this bounded request.
        http_lease: ByteRange,
    },
    /// Worker claimed a previously unassigned gap `[assigned_range.start, assigned_range.end)`.
    ClaimedUnassigned {
        /// Full logical assignment reserved for this worker.
        assigned_range: ByteRange,
        /// First bounded HTTP `Range` lease inside `assigned_range`.
        http_lease: ByteRange,
    },
    /// Fast worker stole the unleased tail of `victim_worker` without interrupting `victim_worker`'s
    /// in-flight HTTP/1.1 chunk (`100%` Keep-Alive preserved on BOTH workers!).
    StoleUnleasedTail {
        /// Slow worker whose unleased tail was split proportionally.
        victim_worker: WorkerId,
        /// Logical interval stolen by this worker.
        stolen_range: ByteRange,
        /// First bounded HTTP `Range` lease inside `stolen_range`.
        http_lease: ByteRange,
    },
    /// No splittable or unassigned work remains for an additional worker right now.
    NoWorkAvailable,
}

/// Hybrid protocol-aware segmentation and work-stealing policy (`ADR-009`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SegmentationPolicy;

impl SegmentationPolicy {
    /// Allocates the next bounded HTTP/1.1 chunk lease for `worker_id`, preserving Keep-Alive
    /// and guaranteeing 100% disjoint coverage of `[0, total_size)`.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn acquire_next_lease(
        map: &mut SegmentMap,
        worker_id: WorkerId,
        worker_speed_bps: f64,
        rtt_secs: f64,
        warm_connection: bool,
    ) -> LeaseDecision {
        let lease_span = compute_chunk_lease_bytes(worker_speed_bps);
        Self::acquire_next_lease_with_span(
            map,
            worker_id,
            lease_span,
            worker_speed_bps,
            rtt_secs,
            warm_connection,
        )
    }

    /// Allocates the next bounded chunk lease using an explicit protocol-aware `lease_span`
    /// (`P1.8-T01` / `ADR-022` / `C1-049`).
    pub fn acquire_next_lease_with_span(
        map: &mut SegmentMap,
        worker_id: WorkerId,
        lease_span: u64,
        worker_speed_bps: f64,
        rtt_secs: f64,
        warm_connection: bool,
    ) -> LeaseDecision {
        let lease_span = lease_span.clamp(LEASE_ALIGN_BYTES, MAX_CHUNK_LEASE_BYTES);

        if let Some(decision) = try_continue_existing(map, worker_id, lease_span, worker_speed_bps)
        {
            return decision;
        }

        map.retain_active_segments(|s| {
            s.worker_id() != worker_id || s.cursor() < s.assigned_range().end()
        });

        if let Some(decision) = try_claim_largest_gap(map, worker_id, lease_span, worker_speed_bps)
        {
            return decision;
        }

        try_steal_unleased_tail(
            map,
            worker_id,
            lease_span,
            worker_speed_bps,
            rtt_secs,
            warm_connection,
        )
        .unwrap_or(LeaseDecision::NoWorkAvailable)
    }

    /// Advances `worker_id`'s active HTTP lease forward from `active_lease_end` without waiting for
    /// in-flight async disk writes to catch `ActiveSegment::cursor` up to `active_lease_end`.
    #[must_use]
    pub fn advance_active_lease(
        map: &mut SegmentMap,
        worker_id: WorkerId,
        lease_span: u64,
        worker_speed_bps: f64,
    ) -> Option<ByteRange> {
        let lease_span = lease_span.clamp(LEASE_ALIGN_BYTES, MAX_CHUNK_LEASE_BYTES);
        let existing = map
            .active_slice_mut()
            .iter_mut()
            .find(|s| s.worker_id() == worker_id)?;
        existing.set_speed_bps(worker_speed_bps);
        if existing.active_lease_end() < existing.assigned_range().end() {
            let next_start = existing.active_lease_end();
            let next_end = next_start
                .saturating_add(lease_span)
                .min(existing.assigned_range().end());
            existing.advance_lease_end(next_end);
            ByteRange::try_new(next_start, next_end)
        } else {
            None
        }
    }

    /// Rolls back an unused lookahead-prefetched lease tail if the prefetch was cancelled before
    /// reading any bytes from it, making the tail immediately available again (`P1.8-T01` / `ADR-022`).
    pub fn rollback_prefetched_lease(
        map: &mut SegmentMap,
        worker_id: WorkerId,
        prefetched: ByteRange,
    ) {
        if let Some(existing) = map
            .active_slice_mut()
            .iter_mut()
            .find(|s| s.worker_id() == worker_id)
        {
            existing.rollback_lease_end(prefetched);
        }
    }
}

fn try_continue_existing(
    map: &mut SegmentMap,
    worker_id: WorkerId,
    lease_span: u64,
    worker_speed_bps: f64,
) -> Option<LeaseDecision> {
    let existing = map
        .active_slice_mut()
        .iter_mut()
        .find(|s| s.worker_id() == worker_id)?;
    existing.set_speed_bps(worker_speed_bps);
    if existing.cursor() < existing.active_lease_end() {
        let rem_in_lease = ByteRange::try_new(existing.cursor(), existing.active_lease_end())?;
        return Some(LeaseDecision::ContinuedExisting {
            http_lease: rem_in_lease,
        });
    }
    if existing.active_lease_end() < existing.assigned_range().end() {
        let next_start = existing.active_lease_end();
        let next_end = next_start
            .saturating_add(lease_span)
            .min(existing.assigned_range().end());
        existing.advance_lease_end(next_end);
        let http_lease = ByteRange::try_new(next_start, next_end)?;
        return Some(LeaseDecision::ContinuedExisting { http_lease });
    }
    None
}

fn try_claim_largest_gap(
    map: &mut SegmentMap,
    worker_id: WorkerId,
    lease_span: u64,
    worker_speed_bps: f64,
) -> Option<LeaseDecision> {
    let largest_gap = map.unassigned_gaps().into_iter().max_by_key(|g| g.len())?;
    let first_end = largest_gap
        .start()
        .saturating_add(lease_span)
        .min(largest_gap.end());
    let http_lease = ByteRange::try_new(largest_gap.start(), first_end)?;
    let mut seg = ActiveSegment::new_internal(worker_id, largest_gap, first_end);
    seg.set_speed_bps(worker_speed_bps);
    map.push_active_segment(seg);
    Some(LeaseDecision::ClaimedUnassigned {
        assigned_range: largest_gap,
        http_lease,
    })
}

fn try_steal_unleased_tail(
    map: &mut SegmentMap,
    worker_id: WorkerId,
    lease_span: u64,
    worker_speed_bps: f64,
    rtt_secs: f64,
    warm_connection: bool,
) -> Option<LeaseDecision> {
    let v_idx = select_worst_eta_victim(
        map.active_segments(),
        worker_id,
        worker_speed_bps,
        rtt_secs,
        warm_connection,
    )?;

    let (victim_id, split_point, old_end) = {
        let victim = map.active_segments().get(v_idx)?;
        let unleased = victim.unleased_tail()?;
        let split_point = compute_steal_split_point(victim, unleased, worker_speed_bps)?;
        (
            victim.worker_id(),
            split_point,
            victim.assigned_range().end(),
        )
    };

    let stolen_range = ByteRange::try_new(split_point, old_end)?;
    let first_end = stolen_range
        .start()
        .saturating_add(lease_span)
        .min(stolen_range.end());
    let http_lease = ByteRange::try_new(stolen_range.start(), first_end)?;

    let victim_mut = map.active_slice_mut().get_mut(v_idx)?;
    victim_mut.shrink_assigned_end(split_point)?;

    let mut thief = ActiveSegment::new_internal(worker_id, stolen_range, first_end);
    thief.set_speed_bps(worker_speed_bps);
    map.push_active_segment(thief);

    Some(LeaseDecision::StoleUnleasedTail {
        victim_worker: victim_id,
        stolen_range,
        http_lease,
    })
}

fn select_worst_eta_victim(
    active: &[ActiveSegment],
    worker_id: WorkerId,
    worker_speed_bps: f64,
    rtt_secs: f64,
    warm_connection: bool,
) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut worst_eta = -1.0_f64;

    for (idx, candidate) in active.iter().enumerate() {
        if candidate.worker_id() == worker_id {
            continue;
        }
        let Some(unleased) = candidate.unleased_tail() else {
            continue;
        };
        if !worth_splitting(
            unleased.len(),
            candidate.speed_bps(),
            worker_speed_bps,
            rtt_secs,
            warm_connection,
        ) {
            continue;
        }
        let rem_work = candidate.remaining_bytes();
        let eta = if candidate.speed_bps() <= 0.0 {
            f64::INFINITY
        } else {
            u64_to_f64(rem_work) / candidate.speed_bps()
        };
        if best_idx.is_none() || eta > worst_eta {
            worst_eta = eta;
            best_idx = Some(idx);
        }
    }
    best_idx
}

fn compute_steal_split_point(
    victim: &ActiveSegment,
    unleased: ByteRange,
    worker_speed_bps: f64,
) -> Option<u64> {
    let old_end = victim.assigned_range().end();
    let proportional = compute_proportional_split_offset(
        victim.cursor(),
        old_end,
        victim.speed_bps(),
        worker_speed_bps,
        LEASE_ALIGN_BYTES,
    )?;

    // Never cross `victim.active_lease_end()` (Keep-Alive preservation)
    let clamped = proportional.max(unleased.start());
    if clamped > victim.assigned_range().start() && clamped < unleased.end() {
        return Some(clamped);
    }

    let fallback_mid = unleased.midpoint()?;
    let aligned_fallback = align_down_64kib(fallback_mid);
    if aligned_fallback > unleased.start() && aligned_fallback < unleased.end() {
        Some(aligned_fallback)
    } else {
        Some(fallback_mid)
    }
}
