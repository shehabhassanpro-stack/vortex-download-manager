//! Unit and property-based tests for `SegmentationPolicy`, `SlidingWindowSpeed`,
//! `DualHorizonEwma`, and `C1-049`/`C1-050` mathematical invariants.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_precision_loss
)]

use std::collections::BTreeSet;

use proptest::prelude::*;

use super::lease::{
    MAX_CHUNK_LEASE_BYTES, MIN_CHUNK_LEASE_BYTES, align_down_64kib, compute_chunk_lease_bytes,
};
use super::speed::SLIDING_SPEED_BUCKETS;
use super::*;
use crate::range_set::SegmentMap;
use crate::value_objects::{ByteRange, WorkerId};

#[test]
fn adaptive_chunk_lease_clamps_and_aligns_to_64kib() {
    assert_eq!(compute_chunk_lease_bytes(0.0), MIN_CHUNK_LEASE_BYTES);
    assert_eq!(compute_chunk_lease_bytes(100_000.0), MIN_CHUNK_LEASE_BYTES);
    let c = compute_chunk_lease_bytes(2_202_009.0);
    assert_eq!(c % LEASE_ALIGN_BYTES, 0);
    assert!((MIN_CHUNK_LEASE_BYTES..=MAX_CHUNK_LEASE_BYTES).contains(&c));
    assert_eq!(
        compute_chunk_lease_bytes(100_000_000.0),
        MAX_CHUNK_LEASE_BYTES
    );
    assert_eq!(align_up_64kib(u64::MAX - 10), !0xFFFF_u64);
    assert_eq!(align_up_64kib(u64::MAX), !0xFFFF_u64);
}

#[test]
fn split_worthiness_proportional_split_and_32_worker_golden_ratio_stagger() {
    let mib = 1024 * 1024;
    // < 2 MiB is never split
    assert!(!worth_splitting(
        1_500_000,
        500_000.0,
        5_000_000.0,
        0.02,
        true
    ));
    // Stalled worker (v_slow = 0) with >= 2 MiB is ALWAYS worth splitting
    assert!(worth_splitting(
        8 * mib,
        0.0,
        4.0 * (mib as f64),
        0.05,
        false
    ));
    assert!(worth_splitting(
        2 * mib,
        0.0,
        500.0 * (mib as f64),
        0.05,
        false
    ));
    // 20 MiB on slow 1 MiB/s worker -> worth splitting
    assert!(worth_splitting(
        20 * mib,
        1_048_576.0,
        5_242_880.0,
        0.05,
        false
    ));
    // 4 MiB on blazing 100 MiB/s worker -> NOT worth splitting
    assert!(!worth_splitting(
        4 * mib,
        100_000_000.0,
        100_000_000.0,
        0.05,
        true
    ));

    // Proportional split offset: 1 MiB/s vs 3 MiB/s on [0, 16 MiB) -> 4 MiB (25% / 75%)
    let split = compute_proportional_split_offset(
        0,
        16 * mib,
        mib as f64,
        3.0 * (mib as f64),
        LEASE_ALIGN_BYTES,
    );
    assert_eq!(split, Some(align_up_64kib(4 * mib)));

    // 32-worker golden-ratio stagger in 0..120ms, all strictly distinct
    let mut ms_seen = BTreeSet::new();
    for ord in 0..32_u16 {
        let ms = initial_worker_stagger_ms(ord);
        assert!(ms < 120);
        assert!(ms_seen.insert(ms), "duplicate stagger ms {ms} at ord {ord}");
    }
    assert_eq!(initial_worker_stagger_ms(0), 0);
}

#[test]
fn dual_horizon_ewma_uses_exp_m1_and_clamps_u64_max_eta() {
    let mut ewma = DualHorizonEwma::new();
    assert_eq!(ewma.eta_secs(Some(1000)), None);
    ewma.observe(10_000_000, 1.0); // 10 MB/s
    assert!((ewma.speed_fast_bps() - 10_000_000.0).abs() < 1.0);
    assert_eq!(ewma.eta_secs(Some(25_000_000)), Some(3));
    assert_eq!(ewma.eta_secs(Some(0)), Some(0));

    // Sub-millisecond micro-updates remain cancellation-free
    let mut micro = DualHorizonEwma::new();
    micro.observe(10_000, 1.0);
    for _ in 0..1_000 {
        micro.observe(100, 1e-5); // 10_000_000 B/s over 10us ticks
    }
    assert!(micro.speed_fast_bps() > 10_000.0);
    assert!(micro.speed_slow_bps() > 10_000.0);

    // Quotient >= u64::MAX as f64 clamps cleanly to None
    let mut slow = DualHorizonEwma::new();
    slow.observe(1, 1.0);
    assert_eq!(slow.eta_secs(Some(u64::MAX)), None);
}

#[test]
fn sliding_window_speed_is_time_windowed_at_2hz_20hz_and_50khz() {
    let mut sw = SlidingWindowSpeed::new();
    assert!(!sw.is_initialized());
    assert!((sw.bytes_per_sec() - 0.0).abs() < f64::EPSILON);

    // 20 Hz bursty ticks alternating 0.5 MB and 1.5 MB around 20 MB/s
    for i in 0..SLIDING_SPEED_BUCKETS {
        let bytes = if i % 2 == 0 { 500_000 } else { 1_500_000 };
        sw.observe(bytes, 0.05);
    }
    assert!(sw.is_initialized());
    assert!((sw.bytes_per_sec() - 20_000_000.0).abs() < 10_000.0);

    // Full 2.5s stall brings speed truthfully to 0.0
    for _ in 0..SLIDING_SPEED_BUCKETS {
        sw.observe(0, 0.05);
    }
    assert!((sw.bytes_per_sec() - 0.0).abs() < 1.0);

    // 50,000 Hz bursts over 3.0s keep O(1) bounded memory and exact rate
    let mut hi = SlidingWindowSpeed::new_at(0);
    for tick in 1..=150_000_u64 {
        hi.observe_at(200, tick * 20_000); // 200 B / 20 us = 10_000_000 B/s
    }
    assert!(hi.sample_count() <= 128);
    assert!((hi.bytes_per_sec() - 10_000_000.0).abs() < 200_000.0);
    // Silent stall >= 2.5s evaluated via bytes_per_sec_at drops cleanly to 0.0
    assert!((hi.bytes_per_sec_at(3_000_000_000 + SLIDING_SPEED_WINDOW_NS) - 0.0).abs() < 1.0);
}

#[test]
fn protocol_lease_staggers_workers_and_advances_without_waiting_for_disk_cursor() {
    let total = 256 * 1024 * 1024;
    let l1 = compute_chunk_lease_bytes_for_protocol(
        2_500_000.0,
        false,
        WorkerId::new(1),
        true,
        Some(total),
    );
    let l5 = compute_chunk_lease_bytes_for_protocol(
        2_500_000.0,
        false,
        WorkerId::new(5),
        true,
        Some(total),
    );
    assert!(
        l5 > l1,
        "worker 5 stagger ({l5}) should exceed worker 1 ({l1})"
    );

    let h2_l = compute_chunk_lease_bytes_for_protocol(
        2_097_152.0,
        true,
        WorkerId::new(2),
        false,
        Some(total),
    );
    assert!(h2_l >= 48 * 1024 * 1024);

    let mut map = SegmentMap::new(Some(64 * 1024 * 1024));
    let w1 = WorkerId::new(1);
    let d1 = SegmentationPolicy::acquire_next_lease_with_span(
        &mut map,
        w1,
        8 * 1024 * 1024,
        2_000_000.0,
        0.02,
        true,
    );
    assert!(matches!(d1, LeaseDecision::ClaimedUnassigned { .. }));
    assert!(
        map.record_written(w1, ByteRange::try_new(0, 6 * 1024 * 1024).unwrap())
            .is_ok()
    );
    let next = SegmentationPolicy::advance_active_lease(&mut map, w1, 8 * 1024 * 1024, 2_000_000.0)
        .expect("should advance from active_lease_end=8MiB");
    assert_eq!(
        next,
        ByteRange::try_new(8 * 1024 * 1024, 16 * 1024 * 1024).unwrap()
    );

    SegmentationPolicy::rollback_prefetched_lease(&mut map, w1, next);
    assert_eq!(map.active_segments()[0].active_lease_end(), 8 * 1024 * 1024);
}

#[test]
fn clamp_lease_span_respects_optional_ceiling_and_leaves_none_unchanged() {
    let nine_mib = 9 * 1024 * 1024;
    assert_eq!(
        clamp_lease_span_to_ceiling(MAX_CHUNK_LEASE_BYTES, None),
        MAX_CHUNK_LEASE_BYTES
    );
    assert_eq!(
        clamp_lease_span_to_ceiling(MIN_CHUNK_LEASE_BYTES, None),
        MIN_CHUNK_LEASE_BYTES
    );
    assert_eq!(
        clamp_lease_span_to_ceiling(MAX_CHUNK_LEASE_BYTES, Some(nine_mib)),
        nine_mib
    );
    assert_eq!(
        clamp_lease_span_to_ceiling(4 * 1024 * 1024, Some(nine_mib)),
        4 * 1024 * 1024
    );
    assert_eq!(
        clamp_lease_span_to_ceiling(4 * 1024 * 1024, Some(1_000_000)),
        align_down_64kib(1_000_000)
    );
    assert_eq!(
        clamp_lease_span_to_ceiling(4 * 1024 * 1024, Some(1_024)),
        LEASE_ALIGN_BYTES
    );
}

proptest! {
    #[test]
    fn proptest_hybrid_leases_and_work_stealing_cover_100_percent_with_zero_overlap(
        file_size in 1_u64..(64 * 1024 * 1024),
        worker_speeds in prop::collection::vec(256_000.0_f64..12_000_000.0, 2..=8),
    ) {
        let mut map = SegmentMap::new(Some(file_size));
        let mut leased_history: Vec<ByteRange> = Vec::new();

        for step in 0..4096_usize {
            if map.is_complete() {
                break;
            }
            let w_idx = step % worker_speeds.len();
            let worker_id = WorkerId::new(u16::try_from(w_idx + 1).unwrap());
            let speed = worker_speeds[w_idx];

            let decision = SegmentationPolicy::acquire_next_lease(
                &mut map,
                worker_id,
                speed,
                0.03,
                step >= worker_speeds.len(),
            );

            match decision {
                LeaseDecision::ContinuedExisting { http_lease }
                | LeaseDecision::ClaimedUnassigned { http_lease, .. }
                | LeaseDecision::StoleUnleasedTail { http_lease, .. } => {
                    for prev in &leased_history {
                        prop_assert!(
                            !prev.overlaps(http_lease),
                            "Overlap detected between {prev} and {http_lease}"
                        );
                    }
                    leased_history.push(http_lease);
                    map.record_written(worker_id, http_lease).unwrap();
                }
                LeaseDecision::NoWorkAvailable => {
                    if let Some(in_flight) = map.active_segments().first().cloned()
                        && let Some(rem) =
                            ByteRange::try_new(in_flight.cursor(), in_flight.active_lease_end())
                    {
                        map.record_written(in_flight.worker_id(), rem).unwrap();
                    }
                }
            }
        }

        prop_assert!(map.is_complete());
        prop_assert_eq!(map.completed().total_bytes(), file_size);
        prop_assert_eq!(map.completed().interval_count(), 1);
        let total_leased: u64 = leased_history.iter().map(|r| r.len()).sum();
        prop_assert_eq!(total_leased, file_size);
    }

    #[test]
    fn proptest_abort_and_reclaim_worker_guarantees_100_percent_completion_on_step_down(
        file_size in (2 * 1024 * 1024_u64)..(48 * 1024 * 1024),
        abort_after_steps in 1_usize..12,
    ) {
        let mut map = SegmentMap::new(Some(file_size));
        let w1 = WorkerId::new(1);
        let w2 = WorkerId::new(2);
        let w3 = WorkerId::new(3);
        let mut w2_aborted = false;
        let mut w3_aborted = false;

        for step in 0..2048_usize {
            if map.is_complete() {
                break;
            }
            if step == abort_after_steps && !w3_aborted {
                let _reclaimed = map.abort_and_reclaim_worker(w3);
                w3_aborted = true;
            }
            if step == abort_after_steps + 2 && !w2_aborted {
                let _reclaimed = map.abort_and_reclaim_worker(w2);
                w2_aborted = true;
            }

            let active_pool: &[WorkerId] = match (w2_aborted, w3_aborted) {
                (false, false) => &[w1, w2, w3],
                (false, true) => &[w1, w2],
                (true, false) => &[w1, w3],
                (true, true) => &[w1],
            };
            let wid = active_pool[step % active_pool.len()];
            let decision = SegmentationPolicy::acquire_next_lease(
                &mut map,
                wid,
                4_000_000.0,
                0.025,
                true,
            );
            match decision {
                LeaseDecision::ContinuedExisting { http_lease }
                | LeaseDecision::ClaimedUnassigned { http_lease, .. }
                | LeaseDecision::StoleUnleasedTail { http_lease, .. } => {
                    let write_len = if wid != w1 && http_lease.len() > 4096 {
                        http_lease.len() / 2
                    } else {
                        http_lease.len()
                    };
                    let written =
                        ByteRange::try_new(http_lease.start(), http_lease.start() + write_len)
                            .unwrap();
                    map.record_written(wid, written).unwrap();
                }
                LeaseDecision::NoWorkAvailable => {
                    if let Some(in_flight) = map.active_segments().first().cloned()
                        && let Some(rem) =
                            ByteRange::try_new(in_flight.cursor(), in_flight.active_lease_end())
                    {
                        map.record_written(in_flight.worker_id(), rem).unwrap();
                    }
                }
            }
        }

        prop_assert!(map.is_complete());
        prop_assert_eq!(map.completed().total_bytes(), file_size);
        prop_assert_eq!(map.completed().interval_count(), 1);
        prop_assert!(map.unassigned_gaps().is_empty());
    }
}
