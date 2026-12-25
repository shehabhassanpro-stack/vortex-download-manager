//! Unit tests for `Download` aggregate FSM, `SafeBasename`, Link Refresh, and serde invariants.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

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
    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new("https://cdn.example.com/ubuntu.iso"),
        "https://cdn.example.com/ubuntu.iso".to_owned(),
        PathBuf::from("D:/Downloads"),
        "ubuntu.iso".to_owned(),
        CategoryId::builtin(CategoryId::COMPRESSED),
        QueueId::main_queue(),
        Priority::Normal,
        expected_hash,
        1_000,
        TraceId::from_unix_ms(1_000),
    )
    .unwrap();
    dl
}

#[test]
fn happy_path_lifecycle_with_pause_resume_and_checksum_verification() {
    let hash_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let expected = Checksum::new(HashAlgorithm::Sha256, hash_hex).unwrap();
    let mut dl = sample_download(Some(expected));
    let trace = TraceId::from_unix_ms(1_000);

    dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
    assert_eq!(dl.state().as_slug(), "probing");

    let validators = ResumeValidators {
        etag: EtagValidator::parse(r#""v1""#),
        last_modified: None,
        content_length: Some(1_000),
    };
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(1_000),
            supports_range: true,
            validators: validators.clone(),
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_020,
        trace,
    )
    .unwrap();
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

    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 500, trace).unwrap(),
            speed_fast_bps: 10_000.0,
            speed_slow_bps: 9_500.0,
            eta_secs: Some(1),
        },
        1_050,
        trace,
    )
    .unwrap();

    // Pause is idempotent
    let ev1 = dl.apply(DownloadCommand::Pause, 1_060, trace).unwrap();
    assert_eq!(ev1.len(), 1);
    let ev2 = dl.apply(DownloadCommand::Pause, 1_061, trace).unwrap();
    assert_eq!(ev2.len(), 0);

    // Resume re-validates via Probing
    dl.apply(DownloadCommand::Resume, 1_100, trace).unwrap();
    assert_eq!(dl.state().as_slug(), "probing");

    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(1_000),
            supports_range: true,
            validators,
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_110,
        trace,
    )
    .unwrap();

    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(500, 1_000, trace).unwrap(),
            speed_fast_bps: 12_000.0,
            speed_slow_bps: 10_000.0,
            eta_secs: Some(0),
        },
        1_150,
        trace,
    )
    .unwrap();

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
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(2_000),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""orig""#),
                last_modified: None,
                content_length: Some(2_000),
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        110,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 512, trace).unwrap(),
            speed_fast_bps: 1_000.0,
            speed_slow_bps: 1_000.0,
            eta_secs: Some(2),
        },
        120,
        trace,
    )
    .unwrap();
    dl.apply(DownloadCommand::Pause, 130, trace).unwrap();
    dl.apply(DownloadCommand::Resume, 140, trace).unwrap();

    // Server returns mutated ETag on resume probe
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(2_000),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""mutated""#),
                last_modified: None,
                content_length: Some(2_000),
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        150,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "needs_attention");

    dl.apply(
        DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
            new_url: "https://cdn2.example.com/ubuntu.iso?sig=fresh".to_owned(),
            new_url_redacted: "https://cdn2.example.com/ubuntu.iso?sig=[REDACTED]".to_owned(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: None,
            has_secret_credentials: None,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""fresh""#),
                last_modified: None,
                content_length: Some(2_000),
            },
            supports_range: true,
            total_size: Some(2_000),
        })),
        200,
        trace,
    )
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
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(262_144),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""old-etag""#),
                last_modified: None,
                content_length: Some(262_144),
            },
            final_url: Some("https://cdn-a.test/file.bin?sig=old".to_owned()),
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        110,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 131_072, trace).unwrap(),
            speed_fast_bps: 100_000.0,
            speed_slow_bps: 100_000.0,
            eta_secs: Some(1),
        },
        120,
        trace,
    )
    .unwrap();
    dl.apply(DownloadCommand::Pause, 130, trace).unwrap();
    let completed_before = dl.segments().completed().clone();

    let bad_size_err = dl
        .apply_link_refresh(
            LinkRefreshUpdate {
                new_url: "https://cdn-b.test/wrong.bin".to_owned(),
                new_url_redacted: "https://cdn-b.test/wrong.bin".to_owned(),
                final_url: Some("https://cdn-b.test/wrong.bin".to_owned()),
                referrer: None,
                top_level_site: None,
                user_agent: None,
                headers: None,
                has_secret_credentials: None,
                validators: ResumeValidators {
                    etag: EtagValidator::parse(r#""wrong""#),
                    last_modified: None,
                    content_length: Some(999_999),
                },
                supports_range: true,
                total_size: Some(999_999),
            },
            140,
            trace,
        )
        .unwrap_err();
    assert_eq!(bad_size_err.code(), ErrorCode::ResResourceChanged);
    assert_eq!(dl.state().as_slug(), "paused");
    assert_eq!(dl.resource().url, "https://cdn.example.com/ubuntu.iso");
    assert_eq!(dl.segments().completed(), &completed_before);

    let mut new_headers = BTreeMap::new();
    new_headers.insert("X-Mirror".to_owned(), "cdn-b".to_owned());
    let refreshed_validators = ResumeValidators {
        etag: EtagValidator::parse(r#""fresh-etag""#),
        last_modified: None,
        content_length: Some(262_144),
    };
    let evs = dl
        .apply_link_refresh(
            LinkRefreshUpdate {
                new_url: "https://cdn-b.test/file.bin?sig=fresh".to_owned(),
                new_url_redacted: "https://cdn-b.test/file.bin?sig=[REDACTED]".to_owned(),
                final_url: Some("https://cdn-b.test/edge/file.bin?sig=fresh".to_owned()),
                referrer: Some("https://source.test/page".to_owned()),
                top_level_site: Some("https://source.test".to_owned()),
                user_agent: Some("VortexTestUA/1.0".to_owned()),
                headers: Some(new_headers.clone()),
                has_secret_credentials: Some(true),
                validators: refreshed_validators.clone(),
                supports_range: true,
                total_size: Some(262_144),
            },
            150,
            trace,
        )
        .unwrap();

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
