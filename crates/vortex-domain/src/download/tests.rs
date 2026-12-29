//! Unit tests for `Download` aggregate FSM, `SafeBasename`, Link Refresh, and serde invariants.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use vortex_error::{ErrorCode, TraceId};

use super::*;
use crate::events::{DomainEvent, DomainEventEnvelope, PostProcessStage};
use crate::range_set::RangeSet;
use crate::value_objects::{
    ByteRange, CategoryId, Checksum, DownloadId, EtagValidator, HashAlgorithm, Priority, QueueId,
    ResumeValidators, WorkerId,
};

fn sample_download(expected_hash: Option<Checksum>) -> Download {
    let (dl, _) = Download::new_pending(NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://cdn.example.com/ubuntu.iso"),
        url_redacted: "https://cdn.example.com/ubuntu.iso".to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "ubuntu.iso".to_owned(),
        category_id: CategoryId::builtin(CategoryId::COMPRESSED),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash,
        now_ms: 1_000,
        trace_id: TraceId::from_unix_ms(1_000),
    })
    .unwrap();
    dl
}

fn complete_probe(
    dl: &mut Download,
    total_size: u64,
    etag: &str,
    final_url: Option<&str>,
    now_ms: i64,
    trace: TraceId,
) {
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(total_size),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(etag),
                last_modified: None,
                content_length: Some(total_size),
            },
            final_url: final_url.map(str::to_owned),
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        now_ms,
        trace,
    )
    .unwrap();
}

fn record_chunk(dl: &mut Download, start: u64, end: u64, now_ms: i64, trace: TraceId) {
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(start, end, trace).unwrap(),
            speed_fast_bps: 10_000.0,
            speed_slow_bps: 9_500.0,
            eta_secs: Some(1),
        },
        now_ms,
        trace,
    )
    .unwrap();
}

fn build_refresh_update(
    new_url: &str,
    new_url_redacted: &str,
    etag: &str,
    total_size: u64,
) -> LinkRefreshUpdate {
    LinkRefreshUpdate {
        new_url: new_url.to_owned(),
        new_url_redacted: new_url_redacted.to_owned(),
        final_url: None,
        referrer: None,
        top_level_site: None,
        user_agent: None,
        headers: None,
        has_secret_credentials: None,
        validators: ResumeValidators {
            etag: EtagValidator::parse(etag),
            last_modified: None,
            content_length: Some(total_size),
        },
        supports_range: true,
        total_size: Some(total_size),
    }
}

#[test]
fn happy_path_lifecycle_with_pause_resume_and_checksum_verification() {
    let hash_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let expected = Checksum::new(HashAlgorithm::Sha256, hash_hex).unwrap();
    let mut dl = sample_download(Some(expected));
    let trace = TraceId::from_unix_ms(1_000);

    dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
    assert_eq!(dl.state().as_slug(), "probing");
    complete_probe(&mut dl, 1_000, r#""v1""#, None, 1_020, trace);
    assert_eq!(dl.state().as_slug(), "downloading");

    dl.apply(
        DownloadCommand::StartWorkerSegment {
            worker_id: WorkerId::new(1),
            assigned_range: ByteRange::new(0, 1_000, trace).unwrap(),
            lease_end: 1_000,
        },
        1_025,
        trace,
    )
    .unwrap();
    record_chunk(&mut dl, 0, 500, 1_050, trace);

    // Pause is idempotent; Resume re-validates via Probing
    assert_eq!(
        dl.apply(DownloadCommand::Pause, 1_060, trace)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        dl.apply(DownloadCommand::Pause, 1_061, trace)
            .unwrap()
            .len(),
        0
    );
    dl.apply(DownloadCommand::Resume, 1_100, trace).unwrap();
    assert_eq!(dl.state().as_slug(), "probing");

    complete_probe(&mut dl, 1_000, r#""v1""#, None, 1_110, trace);
    record_chunk(&mut dl, 500, 1_000, 1_150, trace);

    dl.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        1_160,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 1_000,
        },
        1_170,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "verifying");

    dl.apply(
        DownloadCommand::CompleteVerification {
            actual_hex: hash_hex.to_owned(),
            final_size_bytes: 1_000,
        },
        1_180,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "completed");
    assert_eq!(
        dl.apply(DownloadCommand::Pause, 1_200, trace)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
}

#[test]
fn resume_detects_mutated_etag_and_moves_to_needs_attention_then_link_refresh_recovers() {
    let mut dl = sample_download(None);
    let trace = TraceId::from_unix_ms(1_000);

    dl.apply(DownloadCommand::StartProbe, 100, trace).unwrap();
    complete_probe(&mut dl, 2_000, r#""orig""#, None, 110, trace);
    record_chunk(&mut dl, 0, 512, 120, trace);
    dl.apply(DownloadCommand::Pause, 130, trace).unwrap();
    dl.apply(DownloadCommand::Resume, 140, trace).unwrap();

    // Server returns mutated ETag on resume probe
    complete_probe(&mut dl, 2_000, r#""mutated""#, None, 150, trace);
    assert_eq!(dl.state().as_slug(), "needs_attention");

    let update = build_refresh_update(
        "https://cdn2.example.com/ubuntu.iso?sig=fresh",
        "https://cdn2.example.com/ubuntu.iso?sig=[REDACTED]",
        r#""fresh""#,
        2_000,
    );
    dl.apply(DownloadCommand::RefreshLink(Box::new(update)), 200, trace)
        .unwrap();
    assert_eq!(dl.state().as_slug(), "probing");
}

#[test]
fn link_refresh_prefix_window_selects_widest_contiguous_window_up_to_64kib() {
    let mut set = RangeSet::new();
    assert_eq!(link_refresh_prefix_window(&set), None);

    // Partial [0, 12_345) alone -> [0, 12_345)
    set.insert(ByteRange::try_new(0, 12_345).unwrap());
    assert_eq!(
        link_refresh_prefix_window(&set),
        Some(ByteRange::try_new(0, 12_345).unwrap())
    );

    // Adding a wider interval [100_000, 200_000) selects the full 64 KiB window (`C1-047`)
    set.insert(ByteRange::try_new(100_000, 200_000).unwrap());
    assert_eq!(
        link_refresh_prefix_window(&set),
        Some(ByteRange::try_new(100_000, 100_000 + LINK_REFRESH_PREFIX_BYTES).unwrap())
    );

    // Once byte 0 also reaches >= 64 KiB, earliest tie-break returns [0, 64 KiB)
    set.insert(ByteRange::try_new(12_345, 100_000).unwrap());
    assert_eq!(
        link_refresh_prefix_window(&set),
        Some(ByteRange::try_new(0, LINK_REFRESH_PREFIX_BYTES).unwrap())
    );

    // Non-zero segment shorter than 64 KiB -> exact [500_000, 504_096)
    let mut short_nonzero = RangeSet::new();
    short_nonzero.insert(ByteRange::try_new(500_000, 504_096).unwrap());
    assert_eq!(
        link_refresh_prefix_window(&short_nonzero),
        Some(ByteRange::try_new(500_000, 504_096).unwrap())
    );
}

#[test]
fn apply_link_refresh_preserves_completed_segments_and_updates_metadata() {
    let mut dl = sample_download(None);
    let trace = TraceId::from_unix_ms(1_000);
    dl.apply(DownloadCommand::StartProbe, 100, trace).unwrap();
    complete_probe(
        &mut dl,
        262_144,
        r#""old-etag""#,
        Some("https://cdn-a.test/file.bin?sig=old"),
        110,
        trace,
    );
    record_chunk(&mut dl, 0, 131_072, 120, trace);
    dl.apply(DownloadCommand::Pause, 130, trace).unwrap();
    let completed_before = dl.segments().completed().clone();

    let mut bad = build_refresh_update(
        "https://cdn-b.test/wrong.bin",
        "https://cdn-b.test/wrong.bin",
        r#""wrong""#,
        999_999,
    );
    bad.final_url = Some("https://cdn-b.test/wrong.bin".to_owned());
    let bad_size_err = dl.apply_link_refresh(bad, 140, trace).unwrap_err();
    assert_eq!(bad_size_err.code(), ErrorCode::ResResourceChanged);
    assert_eq!(dl.state().as_slug(), "paused");
    assert_eq!(dl.resource().url, "https://cdn.example.com/ubuntu.iso");
    assert_eq!(dl.segments().completed(), &completed_before);

    let mut new_headers = BTreeMap::new();
    new_headers.insert("X-Mirror".to_owned(), "cdn-b".to_owned());
    let mut fresh = build_refresh_update(
        "https://cdn-b.test/file.bin?sig=fresh",
        "https://cdn-b.test/file.bin?sig=[REDACTED]",
        r#""fresh-etag""#,
        262_144,
    );
    fresh.final_url = Some("https://cdn-b.test/edge/file.bin?sig=fresh".to_owned());
    fresh.referrer = Some("https://source.test/page".to_owned());
    fresh.top_level_site = Some("https://source.test".to_owned());
    fresh.user_agent = Some("VortexTestUA/1.0".to_owned());
    fresh.headers = Some(new_headers.clone());
    fresh.has_secret_credentials = Some(true);
    let refreshed_validators = fresh.validators.clone();

    let evs = dl.apply_link_refresh(fresh, 150, trace).unwrap();
    assert_eq!(dl.state().as_slug(), "probing");
    assert_eq!(dl.resource().url, "https://cdn-b.test/file.bin?sig=fresh");
    assert_eq!(
        dl.resource().final_url.as_deref(),
        Some("https://cdn-b.test/edge/file.bin?sig=fresh")
    );
    assert_eq!(
        dl.resource().referrer.as_deref(),
        Some("https://source.test/page")
    );
    assert_eq!(
        dl.resource().user_agent.as_deref(),
        Some("VortexTestUA/1.0")
    );
    assert_eq!(dl.resource().headers, new_headers);
    assert!(dl.resource().has_secret_credentials);
    assert_eq!(dl.resource().validators, refreshed_validators);
    assert_eq!(dl.segments().completed(), &completed_before);
    assert!(matches!(
        evs.as_slice(),
        [DomainEventEnvelope {
            event: DomainEvent::LinkRefreshed { .. },
            ..
        }]
    ));
}

#[test]
fn c1_052_inv_mod02_download_footprint_is_strictly_under_320_bytes() {
    let dl_sz = std::mem::size_of::<Download>();
    let seg_sz = std::mem::size_of::<crate::range_set::SegmentMap>();
    let state_sz = std::mem::size_of::<DownloadState>();
    let res_sz = std::mem::size_of::<Resource>();
    let active_sz = std::mem::size_of::<crate::range_set::ActiveSegment>();
    assert!(
        dl_sz < 320,
        "INV-MOD02 / C1-052: size_of::<Download>()={dl_sz} B (SegmentMap={seg_sz} B, DownloadState={state_sz} B, Resource={res_sz} B, ActiveSegment={active_sz} B) >= 320 B"
    );
}
