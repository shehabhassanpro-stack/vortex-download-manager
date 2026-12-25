//! Unit and property-based tests for `RangeSet` and `SegmentMap` (`C1-045`, `C1-048`, `C1-051`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use proptest::prelude::*;
use vortex_error::{ErrorCode, TraceId};

use super::*;
use crate::value_objects::{ByteRange, WorkerId};

#[test]
fn merges_adjacent_and_overlapping_intervals_into_single_span() {
    let mut set = RangeSet::new();
    set.insert(ByteRange::try_new(0, 10).unwrap());
    set.insert(ByteRange::try_new(20, 30).unwrap());
    assert_eq!(set.interval_count(), 2);
    assert_eq!(set.total_bytes(), 20);
    assert_eq!(set.max_end(), 30);

    // Bridge exact gap [10, 20)
    set.insert(ByteRange::try_new(10, 20).unwrap());
    assert_eq!(set.interval_count(), 1);
    assert_eq!(set.total_bytes(), 30);
    assert!(set.is_complete(30));
    assert_eq!(set.gaps(30).len(), 0);
    assert_eq!(set.unassigned_gaps(30).count(), 0);

    // Redundant sub-interval insert hits O(log K) fast path
    set.insert(ByteRange::try_new(5, 15).unwrap());
    assert_eq!(set.interval_count(), 1);
    assert_eq!(set.total_bytes(), 30);
}

#[test]
fn render_512_bins_handles_multi_terabyte_zero_and_tiny_sizes_without_overflow() {
    let trace = TraceId::from_unix_ms(1_000);
    let total = 20_u64 * 1024 * 1024 * 1024 * 1024; // 20 TiB
    let half = total / 2;
    let mut map = SegmentMap::new(Some(total));
    map.record_completed_range(ByteRange::try_new(0, half).unwrap(), trace)
        .unwrap();
    map.assign_segment(
        WorkerId::new(3),
        ByteRange::try_new(half, total).unwrap(),
        half + (total / 8),
        trace,
    )
    .unwrap();

    let bins = map.render_512_bins();
    assert_eq!(bins[0], BIN_COMPLETED);
    assert_eq!(bins[255], BIN_COMPLETED);
    assert_eq!(bins[256], WorkerId::new(3).as_bin_marker());
    assert_eq!(bins[511], BIN_REMAINING);

    // 0-byte download
    assert_eq!(
        RangeSet::new().render_512_bins(Some(0), &[]),
        [BIN_COMPLETED; VISUAL_BIN_COUNT]
    );
    // 1-byte complete download
    let mut one_byte = RangeSet::new();
    one_byte.insert(ByteRange::try_new(0, 1).unwrap());
    assert_eq!(
        one_byte.render_512_bins(Some(1), &[]),
        [BIN_COMPLETED; VISUAL_BIN_COUNT]
    );
    // u64::MAX complete download without overflow
    let mut max_set = RangeSet::new();
    max_set.insert(ByteRange::try_new(0, u64::MAX).unwrap());
    assert_eq!(
        max_set.render_512_bins(Some(u64::MAX), &[]),
        [BIN_COMPLETED; VISUAL_BIN_COUNT]
    );
}

#[test]
fn segment_map_enforces_contiguous_cursor_and_reclaims_exact_uncovered_subranges() {
    let trace = TraceId::from_unix_ms(2_000);
    let mib = 1024 * 1024;
    let w1 = WorkerId::new(1);
    let w2 = WorkerId::new(2);
    let mut map = SegmentMap::new(Some(10 * mib));
    map.assign_segment(
        w1,
        ByteRange::new(0, 10 * mib, trace).unwrap(),
        10 * mib,
        trace,
    )
    .unwrap();

    let ooo_err = map
        .commit_chunk(w1, ByteRange::new(2 * mib, 4 * mib, trace).unwrap(), trace)
        .unwrap_err();
    assert_eq!(ooo_err.code(), ErrorCode::BugInternalIsolated);
    assert_eq!(map.active_segments()[0].cursor(), 0);
    assert!(map.completed().is_empty());

    map.commit_chunk(w1, ByteRange::new(0, 2 * mib, trace).unwrap(), trace)
        .unwrap();
    let stolen = map
        .split_worker_segment(w1, w2, 6 * mib, 10 * mib, trace)
        .unwrap();
    assert_eq!(stolen, ByteRange::new(6 * mib, 10 * mib, trace).unwrap());
    assert_eq!(map.active_segments()[0].active_lease_end(), 6 * mib);

    let reclaimed = map.abort_and_reclaim_worker(w1);
    assert_eq!(
        reclaimed,
        vec![ByteRange::new(2 * mib, 6 * mib, trace).unwrap()]
    );
    assert_eq!(
        map.completed().iter().collect::<Vec<_>>(),
        vec![ByteRange::new(0, 2 * mib, trace).unwrap()]
    );
    assert_eq!(
        map.unassigned_gaps(),
        vec![ByteRange::new(2 * mib, 6 * mib, trace).unwrap()]
    );
}

proptest! {
    #[test]
    fn proptest_rangeset_invariants_never_overlap_or_lose_bytes(
        ops in prop::collection::vec((0_u64..2048, 1_u64..256), 1..80),
        total_size in 1_u64..2500,
    ) {
        let mut set = RangeSet::new();
        let mut covered_bitmap = vec![false; 2500];

        for (start, len) in ops {
            let end = (start + len).min(2500);
            if start < end {
                let range = ByteRange::try_new(start, end).unwrap();
                set.insert(range);
                for bit in &mut covered_bitmap[start as usize..end as usize] {
                    *bit = true;
                }
            }
        }

        // 1. Strict disjoint & non-adjacent invariant: end_i < start_{i+1}
        let intervals: Vec<ByteRange> = set.iter().collect();
        for pair in intervals.windows(2) {
            prop_assert!(pair[0].end() < pair[1].start());
        }

        // 2. Exact byte count equality against ground-truth bitmap
        let expected_total = covered_bitmap.iter().filter(|&&b| b).count() as u64;
        prop_assert_eq!(set.total_bytes(), expected_total);

        // 3. Streaming unassigned_gaps matches Vec gaps and partitions [0, total_size)
        let gaps: Vec<ByteRange> = set.unassigned_gaps(total_size).collect();
        prop_assert_eq!(&gaps, &set.gaps(total_size));
        let gap_sum: u64 = gaps.iter().map(|g| g.len()).sum();
        prop_assert_eq!(set.covered_within(total_size) + gap_sum, total_size);
        prop_assert_eq!(set.remaining_bytes(total_size), gap_sum);

        // 4. All 512 bins are BIN_COMPLETED iff RangeSet covers [0, total_size) 100%
        let bins = set.render_512_bins(Some(total_size), &[]);
        let all_done = bins.iter().all(|&b| b == BIN_COMPLETED);
        prop_assert_eq!(all_done, set.is_complete(total_size));

        // 5. Serde round-trip preserves exact RangeSet
        let json = serde_json::to_string(&set).unwrap();
        let restored: RangeSet = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(restored, set);
    }
}
