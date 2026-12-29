//! Deterministic Red -> Green remediation and `proptest` verification suite for `R1-T06`
//! (`C1-045`, `C1-046`, `C1-047`, `C1-048`, `C1-049`, `C1-050`, `C1-051`):
//! `W1-R3-03`, `W1-R3-04`, `W1-R3-05`, and BP01 §4.1 (`C1-047`, `C1-048`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proptest::prelude::*;
use vortex_domain::{
    ActiveSegment, BIN_COMPLETED, BIN_REMAINING, ByteRange, CategoryId, Download, DownloadCommand,
    DownloadId, DualHorizonEwma, EtagValidator, LEASE_ALIGN_BYTES, LeaseDecision,
    LinkRefreshUpdate, NonNanF64, PostProcessStage, Priority, QueueId, RangeSet, Resource,
    ResumeValidators, SLIDING_SPEED_WINDOW_NS, SafeBasename, SegmentMap, SegmentationPolicy,
    SlidingWindowSpeed, VISUAL_BIN_COUNT, WorkerId, align_up_64kib,
    compute_proportional_split_offset, initial_worker_stagger_ms, link_refresh_prefix_window,
    worker_phase_stagger, worth_splitting,
};
use vortex_error::{ApiError, ErrorCode, TraceId};

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

fn make_sample_download(url: &str, trace: TraceId) -> Download {
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url),
        url_redacted: url.to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "archive.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    dl
}

#[test]
fn w1_r3_03_c1_045_segment_map_rejects_out_of_order_commit_and_reclaims_uncovered_subranges() {
    let trace = TraceId::from_unix_ms(1_000);
    let w1 = WorkerId::new(1);
    let w2 = WorkerId::new(2);
    let mut map = SegmentMap::new(Some(10 * MIB));
    map.assign_segment(
        w1,
        ByteRange::new(0, 10 * MIB, trace).unwrap(),
        10 * MIB,
        trace,
    )
    .unwrap();

    // Out-of-order commit [2 MiB, 4 MiB) while cursor == 0 must return BugInternalIsolated
    let err = map
        .commit_chunk(w1, ByteRange::new(2 * MIB, 4 * MIB, trace).unwrap(), trace)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BugInternalIsolated);
    assert_eq!(map.active_segments()[0].cursor(), 0);
    assert!(map.completed().is_empty());

    // Commit [0, 2 MiB), split W1 at 6 MiB (synchronizing active_lease_end == 6 MiB)
    map.commit_chunk(w1, ByteRange::new(0, 2 * MIB, trace).unwrap(), trace)
        .unwrap();
    let stolen = map
        .split_worker_segment(w1, w2, 6 * MIB, 10 * MIB, trace)
        .unwrap();
    assert_eq!(stolen, ByteRange::new(6 * MIB, 10 * MIB, trace).unwrap());
    assert_eq!(map.active_segments()[0].assigned_range().end(), 6 * MIB);
    assert_eq!(map.active_segments()[0].active_lease_end(), 6 * MIB);

    // Out-of-lease write past active_lease_end (6 MiB) must be rejected
    let past_lease_err = map
        .commit_chunk(w1, ByteRange::new(2 * MIB, 7 * MIB, trace).unwrap(), trace)
        .unwrap_err();
    assert_eq!(past_lease_err.code(), ErrorCode::BugInternalIsolated);

    // abort_and_reclaim_worker(W1) preserves [0, 2 MiB) in completed and returns [2 MiB, 6 MiB)
    let reclaimed = map.abort_and_reclaim_worker(w1);
    assert_eq!(
        reclaimed,
        vec![ByteRange::new(2 * MIB, 6 * MIB, trace).unwrap()]
    );
    assert_eq!(
        map.completed().iter().collect::<Vec<_>>(),
        vec![ByteRange::new(0, 2 * MIB, trace).unwrap()]
    );
    assert_eq!(
        map.unassigned_gaps(),
        vec![ByteRange::new(2 * MIB, 6 * MIB, trace).unwrap()]
    );
}

#[test]
fn w1_r3_04_c1_046_download_fsm_completed_immutability_needs_attention_recovery_and_range_sync() {
    let trace = TraceId::from_unix_ms(2_000);
    let mut dl = make_sample_download("https://origin.test/file.bin", trace);

    dl.apply(DownloadCommand::StartProbe, 2_010, trace).unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(8 * MIB),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""v1""#),
                last_modified: None,
                content_length: Some(8 * MIB),
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        2_020,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 8 * MIB, trace).unwrap(),
            speed_fast_bps: 1_000_000.0,
            speed_slow_bps: 1_000_000.0,
            eta_secs: Some(0),
        },
        2_030,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        2_040,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 8 * MIB,
        },
        2_050,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "completed");

    // (1) Every mutating command on Completed returns SecPolicyViolation leaving state Completed
    for cmd in [
        DownloadCommand::Fail {
            error: ApiError::new(ErrorCode::NetConnectionLost, trace),
        },
        DownloadCommand::Pause,
        DownloadCommand::Resume,
        DownloadCommand::StartProbe,
        DownloadCommand::ScheduleRetry {
            attempt: 1,
            retry_after_ms: 500,
            code: ErrorCode::NetConnectionLost,
        },
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "expired".to_owned(),
        },
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 64, trace).unwrap(),
            speed_fast_bps: 100.0,
            speed_slow_bps: 100.0,
            eta_secs: None,
        },
    ] {
        let err = dl.apply(cmd, 2_060, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(dl.state().as_slug(), "completed");
    }

    // (2) NeedsAttention recovers cleanly via StartProbe, Resume, and Pause
    let mut attn = make_sample_download("https://origin.test/attn.bin", trace);
    attn.apply(DownloadCommand::StartProbe, 2_100, trace)
        .unwrap();
    attn.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "403 expired".to_owned(),
        },
        2_110,
        trace,
    )
    .unwrap();
    let mut attn_pause = attn.clone();
    let mut attn_resume = attn.clone();
    attn.apply(DownloadCommand::StartProbe, 2_120, trace)
        .unwrap();
    assert_eq!(attn.state().as_slug(), "probing");
    attn_pause
        .apply(DownloadCommand::Pause, 2_120, trace)
        .unwrap();
    assert_eq!(attn_pause.state().as_slug(), "paused");
    attn_resume
        .apply(DownloadCommand::Resume, 2_120, trace)
        .unwrap();
    assert_eq!(attn_resume.state().as_slug(), "probing");

    // (3) CompleteProbe { supports_range: false } after earlier supports_range: true updates in lockstep
    let mut range_drop = make_sample_download("https://origin.test/drop.bin", trace);
    range_drop
        .apply(DownloadCommand::StartProbe, 2_200, trace)
        .unwrap();
    range_drop
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(8 * MIB),
                supports_range: true,
                validators: ResumeValidators {
                    etag: EtagValidator::parse(r#""r1""#),
                    last_modified: None,
                    content_length: Some(8 * MIB),
                },
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            2_210,
            trace,
        )
        .unwrap();
    assert!(range_drop.supports_range());
    assert!(range_drop.segments().supports_range());

    range_drop
        .apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(0, 4 * KIB, trace).unwrap(),
                speed_fast_bps: 1000.0,
                speed_slow_bps: 1000.0,
                eta_secs: Some(10),
            },
            2_220,
            trace,
        )
        .unwrap();
    range_drop
        .apply(DownloadCommand::Pause, 2_230, trace)
        .unwrap();
    range_drop
        .apply(DownloadCommand::Resume, 2_240, trace)
        .unwrap();

    // Shrinking total_size below completed max_end must reject with ResResourceChanged
    let shrink_err = range_drop
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(2 * KIB),
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            2_245,
            trace,
        )
        .unwrap_err();
    assert_eq!(shrink_err.code(), ErrorCode::ResResourceChanged);

    // Dropping supports_range syncs both Download and SegmentMap
    range_drop
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(8 * MIB),
                supports_range: false,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            2_250,
            trace,
        )
        .unwrap();
    assert!(!range_drop.supports_range());
    assert!(!range_drop.segments().supports_range());
    assert_eq!(range_drop.state().as_slug(), "needs_attention");
}

#[test]
fn link_refresh_selects_widest_window_rejects_shrunk_unknown_total_and_purges_cross_origin_metadata()
 {
    let trace = TraceId::from_unix_ms(3_000);

    // (1) Partial completed = {[0, 4), [1 MiB, 10 MiB)} selects full 64 KiB window [1 MiB, 1 MiB + 64 KiB)
    let mut completed = RangeSet::new();
    completed.insert(ByteRange::new(0, 4, trace).unwrap());
    completed.insert(ByteRange::new(MIB, 10 * MIB, trace).unwrap());
    assert_eq!(
        link_refresh_prefix_window(&completed),
        Some(ByteRange::new(MIB, MIB + 64 * KIB, trace).unwrap())
    );

    // (2) total_size == None with 10 MiB on disk rejects shrunk total_size = Some(5 MiB)
    let mut unknown_dl = make_sample_download("https://origin-a.test/stream.bin", trace);
    unknown_dl
        .apply(DownloadCommand::StartProbe, 3_010, trace)
        .unwrap();
    unknown_dl
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: None,
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            3_020,
            trace,
        )
        .unwrap();
    unknown_dl
        .apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(0, 10 * MIB, trace).unwrap(),
                speed_fast_bps: 1_000_000.0,
                speed_slow_bps: 1_000_000.0,
                eta_secs: None,
            },
            3_030,
            trace,
        )
        .unwrap();
    unknown_dl
        .apply(DownloadCommand::Pause, 3_040, trace)
        .unwrap();
    assert_eq!(
        unknown_dl.link_refresh_verification_window(),
        Some(ByteRange::new(0, 64 * KIB, trace).unwrap())
    );

    let shrunk_err = unknown_dl
        .apply_link_refresh(
            LinkRefreshUpdate {
                new_url: "https://origin-a.test/stream-v2.bin".to_owned(),
                new_url_redacted: "https://origin-a.test/stream-v2.bin".to_owned(),
                final_url: None,
                referrer: None,
                top_level_site: None,
                user_agent: None,
                headers: None,
                has_secret_credentials: None,
                validators: ResumeValidators::default(),
                supports_range: true,
                total_size: Some(5 * MIB),
            },
            3_050,
            trace,
        )
        .unwrap_err();
    assert_eq!(shrunk_err.code(), ErrorCode::ResResourceChanged);

    // (3) Cross-origin refresh (both via apply_link_refresh and unified DownloadCommand::RefreshLink)
    //     purges referrer, top_level_site, user_agent, headers, validators, and max_chunk_lease_bytes
    let mut hdrs = BTreeMap::new();
    hdrs.insert("X-Mirror-Token".to_owned(), "origin-a-secret".to_owned());
    unknown_dl.resource_mut().referrer = Some("https://origin-a.test/page".to_owned());
    unknown_dl.resource_mut().top_level_site = Some("https://origin-a.test".to_owned());
    unknown_dl.resource_mut().user_agent = Some("CustomOriginA/1.0".to_owned());
    unknown_dl.resource_mut().headers = hdrs;
    unknown_dl.resource_mut().has_secret_credentials = true;
    unknown_dl.resource_mut().max_chunk_lease_bytes = Some(9 * MIB);

    unknown_dl
        .apply(
            DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
                new_url: "https://mirror-b.test/stream.bin".to_owned(),
                new_url_redacted: "https://mirror-b.test/stream.bin".to_owned(),
                final_url: None,
                referrer: None,
                top_level_site: None,
                user_agent: None,
                headers: None,
                has_secret_credentials: None,
                validators: ResumeValidators::default(),
                supports_range: true,
                total_size: Some(10 * MIB),
            })),
            3_060,
            trace,
        )
        .unwrap();
    assert_eq!(unknown_dl.resource().referrer, None);
    assert_eq!(unknown_dl.resource().top_level_site, None);
    assert_eq!(unknown_dl.resource().user_agent, None);
    assert!(unknown_dl.resource().headers.is_empty());
    assert!(!unknown_dl.resource().has_secret_credentials);
    assert_eq!(unknown_dl.resource().max_chunk_lease_bytes, None);
    assert_eq!(unknown_dl.total_size(), Some(10 * MIB));

    // (4) When downloaded_bytes() == 0, apply_link_refresh permits updating total_size
    let mut zero_dl = make_sample_download("https://origin-a.test/zero.bin", trace);
    zero_dl
        .apply(DownloadCommand::StartProbe, 3_100, trace)
        .unwrap();
    zero_dl
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(MIB),
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            3_110,
            trace,
        )
        .unwrap();
    zero_dl.apply(DownloadCommand::Pause, 3_120, trace).unwrap();
    zero_dl
        .apply_link_refresh(
            LinkRefreshUpdate {
                new_url: "https://origin-a.test/zero-new.bin".to_owned(),
                new_url_redacted: "https://origin-a.test/zero-new.bin".to_owned(),
                final_url: None,
                referrer: None,
                top_level_site: None,
                user_agent: None,
                headers: None,
                has_secret_credentials: None,
                validators: ResumeValidators::default(),
                supports_range: true,
                total_size: Some(2 * MIB),
            },
            3_130,
            trace,
        )
        .unwrap();
    assert_eq!(zero_dl.total_size(), Some(2 * MIB));
}

#[test]
fn download_and_segment_map_deserialization_reject_path_escape_nan_and_cursor_inversions() {
    let trace = TraceId::from_unix_ms(4_000);
    let dl = make_sample_download("https://origin.test/good.bin", trace);
    let val = serde_json::to_value(&dl).unwrap();

    // Valid round-trip succeeds
    let round_trip: Download = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(round_trip, dl);

    // (1) Path-escaping file_name must fail deserialization
    let mut bad_name = val.clone();
    bad_name["file_name"] = serde_json::json!("../../evil.dll");
    assert!(serde_json::from_value::<Download>(bad_name).is_err());

    // (2) Contradictory total_size vs segments.total_size must fail deserialization
    let mut bad_total = val.clone();
    bad_total["total_size"] = serde_json::json!(100);
    bad_total["segments"]["total_size"] = serde_json::json!(200);
    assert!(serde_json::from_value::<Download>(bad_total).is_err());

    // (3) ActiveSegment with cursor < assigned_range.start(), lease > end, or invalid speed fails
    let inverted_seg = serde_json::json!({
        "worker_id": 1,
        "assigned_range": { "start": 100, "end": 200 },
        "cursor": 50,
        "active_lease_end": 150,
        "speed_bps": 100.0
    });
    assert!(serde_json::from_value::<ActiveSegment>(inverted_seg).is_err());

    let negative_speed = serde_json::json!({
        "worker_id": 1,
        "assigned_range": { "start": 100, "end": 200 },
        "cursor": 100,
        "active_lease_end": 150,
        "speed_bps": -5.0
    });
    assert!(serde_json::from_value::<ActiveSegment>(negative_speed).is_err());

    let null_speed = serde_json::json!({
        "worker_id": 1,
        "assigned_range": { "start": 100, "end": 200 },
        "cursor": 100,
        "active_lease_end": 150,
        "speed_bps": null
    });
    assert!(serde_json::from_value::<ActiveSegment>(null_speed).is_err());
    assert!(NonNanF64::try_new(f64::NAN).is_none());

    // (4) Duplicate WorkerId in SegmentMap must fail deserialization
    let dup_worker = serde_json::json!({
        "completed": [],
        "active": [
            {
                "worker_id": 1,
                "assigned_range": { "start": 0, "end": 100 },
                "cursor": 0,
                "active_lease_end": 100,
                "speed_bps": 0.0
            },
            {
                "worker_id": 1,
                "assigned_range": { "start": 100, "end": 200 },
                "cursor": 100,
                "active_lease_end": 200,
                "speed_bps": 0.0
            }
        ],
        "total_size": 200,
        "supports_range": true
    });
    assert!(serde_json::from_value::<SegmentMap>(dup_worker).is_err());

    // (5) SafeBasename::try_new rejects separators, .., ADS :, and reserved devices
    for bad in [
        "../../evil.dll",
        "dir/file.bin",
        r"dir\file.bin",
        "..",
        "file.txt:Zone.Identifier",
        "CON.txt",
        "CONIN$.exe",
        "CLOCK$",
        "trailing.",
        "   ",
    ] {
        assert!(
            SafeBasename::try_new(bad).is_err(),
            "SafeBasename should reject {bad:?}"
        );
    }
    assert!(SafeBasename::try_new("ubuntu-26.04.iso").is_ok());
}

#[test]
fn w1_r3_05_c1_049_stalled_worth_splitting_proportional_split_and_32_worker_stagger() {
    // (1) Stalled worker (v_slow = 0) returns true (t_saved = +inf)
    assert!(worth_splitting(8 * MIB, 0.0, 4.0 * MIB as f64, 0.05, false));
    assert!(worth_splitting(
        2 * MIB,
        0.0,
        100.0 * MIB as f64,
        0.05,
        false
    ));

    // (2) Speed-proportional split: v_slow = 1 MiB/s, v_new = 3 MiB/s on [0, 16 MiB) -> 4 MiB
    assert_eq!(
        compute_proportional_split_offset(
            0,
            16 * MIB,
            MIB as f64,
            3.0 * MIB as f64,
            LEASE_ALIGN_BYTES
        ),
        Some(align_up_64kib(4 * MIB))
    );

    let mut map = SegmentMap::new(Some(16 * MIB));
    let w1 = WorkerId::new(1);
    let w2 = WorkerId::new(2);
    let d1 = SegmentationPolicy::acquire_next_lease_with_span(
        &mut map,
        w1,
        2 * MIB,
        MIB as f64,
        0.02,
        true,
    );
    assert!(matches!(d1, LeaseDecision::ClaimedUnassigned { .. }));

    let d2 = SegmentationPolicy::acquire_next_lease_with_span(
        &mut map,
        w2,
        2 * MIB,
        3.0 * MIB as f64,
        0.02,
        true,
    );
    match d2 {
        LeaseDecision::StoleUnleasedTail { stolen_range, .. } => {
            assert_eq!(stolen_range.start(), 4 * MIB);
            assert_eq!(stolen_range.end(), 16 * MIB);
        }
        other => panic!("expected proportional StoleUnleasedTail at 4 MiB, got {other:?}"),
    }

    // (3) Overflow-safe align_up_64kib and 32-worker golden-ratio phases
    assert_eq!(align_up_64kib(u64::MAX - 10), !0xFFFF_u64);
    let mut seen_ms = BTreeSet::new();
    for ord in 0..32_u16 {
        let ms = initial_worker_stagger_ms(ord);
        assert!(ms < 120);
        assert!(seen_ms.insert(ms));
    }
    let mut seen_bits = BTreeSet::new();
    for id in 1..=32_u16 {
        let phase = worker_phase_stagger(WorkerId::new(id));
        assert!((0.72..1.28).contains(&phase));
        assert!(seen_bits.insert(phase.to_bits()));
    }
}

#[test]
fn c1_050_time_windowed_sliding_speed_and_eta_overflow_clamp() {
    // (1) 2 Hz ticks: 2.5s stall drops cleanly to 0 B/s
    let mut sw = SlidingWindowSpeed::new();
    for _ in 0..5 {
        sw.observe(5_000_000, 0.5);
    }
    assert!((sw.bytes_per_sec() - 10_000_000.0).abs() < 10_000.0);
    for _ in 0..5 {
        sw.observe(0, 0.5);
    }
    assert!(sw.bytes_per_sec() < 1.0);

    // (2) 50,000 Hz bursts over monotonic clock retain O(1) memory and accurate speed
    let mut fast = SlidingWindowSpeed::new_at(0);
    for i in 1..=150_000_u64 {
        fast.observe_at(400, i * 20_000); // 20 MB/s
    }
    assert!(fast.sample_count() <= 128);
    assert!((fast.bytes_per_sec() - 20_000_000.0).abs() < 500_000.0);
    assert_eq!(
        fast.bytes_per_sec_at(3_000_000_000 + SLIDING_SPEED_WINDOW_NS),
        0.0
    );

    // (3) DualHorizonEwma::eta_secs returns None when quotient >= u64::MAX as f64
    let mut ewma = DualHorizonEwma::new();
    ewma.observe(1, 1.0);
    assert_eq!(ewma.eta_secs(Some(u64::MAX)), None);
}

#[test]
fn c1_051_rangeset_fast_coalescing_streaming_gaps_and_exact_512_bins() {
    // (1) Complete 0-byte download renders all BIN_COMPLETED
    let empty = RangeSet::new();
    assert_eq!(
        empty.render_512_bins(Some(0), &[]),
        [BIN_COMPLETED; VISUAL_BIN_COUNT]
    );

    // (2) 10-byte download with [0, 1) completed: proportional overlap marks exact 51 bins
    let mut tiny = RangeSet::new();
    tiny.insert(ByteRange::try_new(0, 1).unwrap());
    let bins = tiny.render_512_bins(Some(10), &[]);
    assert_eq!(bins[50], BIN_COMPLETED);
    assert_eq!(bins[51], BIN_REMAINING);

    // (3) 4,096 disjoint intervals coalesced in a single O(M + log K) bridging insert
    let mut fragmented = RangeSet::new();
    for i in 0..4_096_u64 {
        fragmented.insert(ByteRange::try_new(i * 4, i * 4 + 2).unwrap());
    }
    assert_eq!(fragmented.interval_count(), 4_096);
    assert_eq!(fragmented.unassigned_gaps(4_096 * 4).count(), 4_096);

    fragmented.insert(ByteRange::try_new(0, 4_096 * 4).unwrap());
    assert_eq!(fragmented.interval_count(), 1);
    assert_eq!(fragmented.total_bytes(), 4_096 * 4);
    assert_eq!(fragmented.unassigned_gaps(4_096 * 4).count(), 0);
}

proptest! {
    #[test]
    fn proptest_c1_051_rangeset_tiny_and_large_bins_never_false_complete(
        total_size in prop_oneof![1_u64..512, 512_u64..100_000],
        missing_byte_ratio in 0.0_f64..1.0,
    ) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let missing = ((total_size as f64) * missing_byte_ratio).floor() as u64;
        let missing = missing.min(total_size - 1);

        let mut set = RangeSet::new();
        if let Some(left) = ByteRange::try_new(0, missing) {
            set.insert(left);
        }
        if let Some(right) = ByteRange::try_new(missing + 1, total_size) {
            set.insert(right);
        }

        prop_assert!(!set.is_complete(total_size));
        let bins = set.render_512_bins(Some(total_size), &[]);
        prop_assert!(
            bins.contains(&BIN_REMAINING),
            "1-byte hole at {missing}/{total_size} must leave at least one BIN_REMAINING"
        );
        prop_assert_eq!(
            set.unassigned_gaps(total_size).collect::<Vec<_>>(),
            vec![ByteRange::try_new(missing, missing + 1).unwrap()]
        );

        // Filling the exact 1-byte hole turns all 512 bins BIN_COMPLETED
        set.insert(ByteRange::try_new(missing, missing + 1).unwrap());
        prop_assert!(set.is_complete(total_size));
        prop_assert_eq!(
            set.render_512_bins(Some(total_size), &[]),
            [BIN_COMPLETED; VISUAL_BIN_COUNT]
        );
    }

    #[test]
    fn proptest_c1_049_proportional_split_always_strictly_inside_and_aligned(
        cursor in 0_u64..(1024 * MIB),
        rem in (4 * MIB)..(256 * MIB),
        v_slow in 0.0_f64..50_000_000.0,
        v_new in 65_536.0_f64..50_000_000.0,
    ) {
        let end = cursor.saturating_add(rem);
        let split = compute_proportional_split_offset(cursor, end, v_slow, v_new, LEASE_ALIGN_BYTES)
            .expect("valid split");
        prop_assert!(split > cursor);
        prop_assert!(split < end);
        prop_assert_eq!(split % LEASE_ALIGN_BYTES, 0);
    }
}
