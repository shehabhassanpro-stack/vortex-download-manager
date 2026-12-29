//! Criterion micro-benchmarks for core engine, domain, and DASH hot paths (`C5-021`, `W5-G07`).
//!
//! Covers:
//! 1. `RangeSet::insert` (`4,096` intervals + coalescing + 512-bin visual projection)
//! 2. `SegmentationPolicy::acquire_next_lease_with_span` (gap claiming & work stealing)
//! 3. `WindowedMinFilter::observe` + `AdaptiveConcurrencyController::evaluate` (`BBRv3`)
//! 4. `QueuePriorityHeap` `2x` tombstone compaction & fair `(Priority DESC, FIFO)` pop
//! 5. `DashLazyTemplateCursor` `PT2844H` `> 25,000`-segment `O(1)` rejection & `segment_at`

#![forbid(unsafe_code)]
#![allow(missing_docs)]

use criterion::{BatchSize, Criterion, black_box, criterion_group, criterion_main};
use vortex_domain::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, ByteRange, ConcurrencyObservation,
    DownloadId, Priority, QueuePriorityHeap, RangeSet, SegmentMap, SegmentationPolicy,
    WindowedMinFilter, WorkerId,
};
use vortex_error::TraceId;
use vortex_media::{DashAddressingPlan, parse_dash_mpd};

const PT2844H_OVERSIZED_MPD: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT2844H">
  <Period>
    <AdaptationSet mimeType="video/mp4">
      <Representation id="1080p" bandwidth="4000000">
        <SegmentTemplate timescale="1000" duration="4000" startNumber="1" media="seg_$Number$.m4s"/>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;

const VALID_STATIC_MPD: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT1000S">
  <Period>
    <AdaptationSet mimeType="video/mp4">
      <Representation id="1080p" bandwidth="4000000">
        <SegmentTemplate timescale="1000" duration="4000" startNumber="1" media="seg_$RepresentationID$_$Number$.m4s"/>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;

fn bench_range_set_4096(c: &mut Criterion) {
    let tid = TraceId::new();
    let intervals: Vec<ByteRange> = (0_u64..4_096)
        .filter_map(|i| {
            let start = i * 4_096;
            ByteRange::new(start, start + 4_096, tid).ok()
        })
        .collect();

    c.bench_function("engine/range_set_insert_4096_intervals", |b| {
        b.iter(|| {
            let mut set = RangeSet::new();
            for &r in black_box(&intervals) {
                set.insert(r);
            }
            black_box(set.render_512_bins(Some(4_096 * 4_096), &[]))
        });
    });
}

fn bench_segmentation_policy(c: &mut Criterion) {
    let total_size = 512 * 1024 * 1024_u64;
    let lease_span = 4 * 1024 * 1024_u64;
    c.bench_function("engine/segmentation_policy_acquire_next_lease", |b| {
        b.iter_batched(
            || {
                let mut map = SegmentMap::new(Some(total_size));
                map.set_supports_range(true);
                map
            },
            |mut map| {
                for w in 0_u16..16 {
                    let dec = SegmentationPolicy::acquire_next_lease_with_span(
                        &mut map,
                        WorkerId::new(w),
                        black_box(lease_span),
                        black_box(12_000_000.0),
                        black_box(0.015),
                        true,
                    );
                    black_box(dec);
                }
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_min_filter_and_bbrv3(c: &mut Criterion) {
    c.bench_function("engine/windowed_min_filter_and_bbrv3_evaluate", |b| {
        b.iter(|| {
            let mut filter = WindowedMinFilter::default();
            let mut ctrl =
                AdaptiveConcurrencyController::new(4, AdaptiveConcurrencyConfig::default());
            for tick in 0_u64..64 {
                let rtt = 10_000 + ((tick % 7) * 800);
                let min_rtt = filter.observe(black_box(rtt), tick * 500_000_000);
                let step = f64::from(u32::try_from(tick % 5).unwrap_or(0));
                let decision = ctrl.evaluate(ConcurrencyObservation {
                    active_workers: ctrl.current_target(),
                    throughput_bps: 48_000_000.0 + step * 1_500_000.0,
                    rtt_us: Some(rtt),
                    min_rtt_us: Some(min_rtt),
                    rate_limited: false,
                    hard_cap: None,
                    auto_scale_enabled: true,
                    user_throttled: false,
                });
                black_box(decision);
            }
        });
    });
}

fn bench_queue_priority_heap_compaction(c: &mut Criterion) {
    let ids: Vec<DownloadId> = (0..256).map(|_| DownloadId::new()).collect();
    c.bench_function("engine/queue_priority_heap_2x_compaction", |b| {
        b.iter(|| {
            let mut heap = QueuePriorityHeap::new();
            for (idx, &id) in ids.iter().enumerate() {
                let prio = if idx % 3 == 0 {
                    Priority::High
                } else {
                    Priority::Normal
                };
                heap.push(id, prio);
            }
            for &id in ids.iter().take(192) {
                heap.update_priority(id, Priority::Low);
                let _ = heap.remove(id);
            }
            while let Some(item) = heap.pop_entry() {
                black_box(item);
            }
        });
    });
}

fn bench_dash_lazy_template_cursor(c: &mut Criterion) {
    let tid = TraceId::new();
    let rejected = parse_dash_mpd(
        PT2844H_OVERSIZED_MPD,
        "https://cdn.example.com/live.mpd",
        tid,
    );
    debug_assert!(rejected.is_err());

    let cursor = parse_dash_mpd(VALID_STATIC_MPD, "https://cdn.example.com/vod.mpd", tid)
        .ok()
        .and_then(|manifest| {
            manifest
                .periods
                .first()
                .and_then(|p| p.adaptation_sets.first())
                .and_then(|a| a.representations.first())
                .and_then(|r| match &r.addressing {
                    DashAddressingPlan::LazyTemplate(cur) => Some(cur.clone()),
                    _ => None,
                })
        });

    let mut group = c.benchmark_group("media");
    group.bench_function("dash_pt2844h_rejection", |b| {
        b.iter(|| {
            let res = parse_dash_mpd(
                black_box(PT2844H_OVERSIZED_MPD),
                "https://cdn.example.com/live.mpd",
                tid,
            );
            black_box(res.is_err())
        });
    });
    if let Some(cur) = cursor {
        group.bench_function("dash_lazy_template_cursor_segment_at", |b| {
            b.iter(|| black_box(cur.segment_at(black_box(125), tid).is_ok()));
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_range_set_4096,
    bench_segmentation_policy,
    bench_min_filter_and_bbrv3,
    bench_queue_priority_heap_compaction,
    bench_dash_lazy_template_cursor
);
criterion_main!(benches);
