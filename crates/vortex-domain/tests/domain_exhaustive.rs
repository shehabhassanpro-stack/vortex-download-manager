//! Exhaustive behavioral & edge-case test suite for `vortex-domain` (`P1-T01`..`P1-T05`),
//! verifying every FSM branch, RFC 9110 validator rule, sanitization defense, and math edge case.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use uuid::Uuid;
use vortex_domain::{
    ActiveSegment, AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, BIN_COMPLETED,
    BbrPhase, ByteRange, CategorizationPolicy, CategoryId, Checksum, Clock, ConcurrencyDecision,
    ConcurrencyObservation, DEFAULT_FALLBACK_FILENAME, DEFAULT_MIN_RTT_WINDOW_NS, Download,
    DownloadCommand, DownloadId, DstRule, DstTransitionPoint, DualHorizonEwma,
    ENDGAME_MAX_REMAINING_BYTES, ENDGAME_MIN_WORKER_REMAINING_BYTES, ENDGAME_REMAINING_FRACTION,
    EtagValidator, EventId, FakeClock, FilenameSanitizer, HashAlgorithm, IfRangeDirective,
    LastModifiedValidator, LeaseDecision, LinkRefreshUpdate, LocalTimezone, MAX_FILENAME_BYTES,
    PostProcessStage, Priority, QueueId, QueuePriorityHeap, QueueSchedule, RangeSet, Resource,
    ResumeValidators, RttEwma, SegmentMap, SegmentationPolicy, StepDownReason, VISUAL_BIN_COUNT,
    WEEKDAY_ALL_MASK, Weekday, WindowedMinFilter, WorkerId, align_up_64kib, compute_delay_gradient,
    compute_delay_inflation, compute_delay_pressure, compute_utility, worth_hedging,
    worth_splitting,
};
use vortex_error::{ApiError, ErrorCode, TraceId};

#[test]
fn value_objects_cover_all_constructors_formatting_and_validation_branches() {
    let clock = FakeClock::new(1_764_094_000_000);
    let trace = clock.next_trace_id();
    let raw_uuid = DownloadId::from_clock(&clock).as_uuid();
    let did = DownloadId::try_from_uuid(raw_uuid).unwrap();
    assert_eq!(did.as_uuid(), raw_uuid);
    assert_eq!(DownloadId::default().to_string().len(), 36);
    assert!(DownloadId::try_from_uuid(Uuid::nil()).is_err());

    let eid = EventId::try_from_uuid(raw_uuid).unwrap();
    assert_eq!(eid.to_string(), raw_uuid.to_string());
    assert_eq!(EventId::default().to_string().len(), 36);
    assert!(EventId::try_from_uuid(Uuid::nil()).is_err());

    assert_eq!(QueueId::default().as_str(), "main");
    let q = QueueId::new("night-queue").unwrap();
    assert_eq!(q.to_string(), "night-queue");
    assert!(QueueId::new("   ").is_err());
    assert!(QueueId::new("  night-queue  ").is_err());
    assert!(QueueId::new("x".repeat(65)).is_err());

    assert_eq!(CategoryId::default().as_str(), "other");
    let c = CategoryId::new("VIDEO").unwrap();
    assert_eq!(c.to_string(), "video");
    assert!(CategoryId::new("").is_err());
    assert!(CategoryId::new("  VIDEO ").is_err());
    assert!(CategoryId::new("y".repeat(65)).is_err());

    assert!(WorkerId::try_new(0).is_none());
    assert!(WorkerId::try_new(33).is_none());
    let w1 = WorkerId::try_new(1).unwrap();
    assert_eq!(w1.get(), 1);
    assert_eq!(w1.to_string(), "W1");

    let r1 = ByteRange::new(0, 10, trace).unwrap();
    let r2 = ByteRange::new(10, 20, trace).unwrap();
    let r3 = ByteRange::new(5, 15, trace).unwrap();
    assert!(!r1.overlaps(r2));
    assert!(r1.touches_or_overlaps(r2));
    assert!(r1.overlaps(r3));
    assert_eq!(r1.to_string(), "[0, 10)");
    assert_eq!(
        r1.split_at(4),
        Some((
            ByteRange::new(0, 4, trace).unwrap(),
            ByteRange::new(4, 10, trace).unwrap()
        ))
    );
    assert_eq!(r1.split_at(0), None);
    assert_eq!(r1.split_at(10), None);
    assert_eq!(ByteRange::new(0, 1, trace).unwrap().midpoint(), None);

    // Checksums: Blake3, Sha256, Sha1, Md5 + errors
    let b3 = Checksum::parse_prefixed(&format!("blake3:{}", "ab".repeat(32))).unwrap();
    assert_eq!(b3.algorithm(), HashAlgorithm::Blake3);
    assert!(b3.to_string().starts_with("blake3:"));
    let s1 = Checksum::parse_prefixed(&format!("sha-1:{}", "cd".repeat(20))).unwrap();
    assert_eq!(s1.algorithm(), HashAlgorithm::Sha1);
    let md5 = Checksum::parse_prefixed(&format!("md5:{}", "ef".repeat(16))).unwrap();
    assert_eq!(md5.algorithm(), HashAlgorithm::Md5);
    assert!(!md5.matches_hex("short"));
    assert!(Checksum::parse_prefixed("no_colon").is_err());
    assert!(Checksum::parse_prefixed("crc32:12345678").is_err());

    // Strict RFC 9110 ETag & ResumeValidators branches
    assert!(EtagValidator::parse("   ").is_none());
    assert!(EtagValidator::parse("W/   ").is_none());
    assert!(EtagValidator::parse("w/abc").is_none());
    assert!(EtagValidator::parse("xyz").is_none());
    let quoted_weak = EtagValidator::parse(r#"W/"abc""#).unwrap();
    assert!(!quoted_weak.is_strong());
    assert_eq!(quoted_weak.as_str(), r#"W/"abc""#);
    let quoted_strong = EtagValidator::parse(r#""xyz""#).unwrap();
    assert!(quoted_strong.is_strong());
    assert_eq!(quoted_strong.as_str(), r#""xyz""#);

    let v_base = ResumeValidators {
        etag: Some(quoted_strong),
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "Mon, 01 Jan 2026 00:00:00 GMT".to_owned(),
            last_modified_epoch_secs: None,
            response_date_epoch_secs: None,
        }),
        content_length: Some(100),
    };
    assert_eq!(
        v_base.select_if_range(),
        IfRangeDirective::SendHeader(r#""xyz""#.to_owned())
    );
    // Size mismatch
    let v_diff_len = ResumeValidators {
        content_length: Some(200),
        ..v_base.clone()
    };
    assert_eq!(
        v_base.validate_on_resume(&v_diff_len).unwrap_err().code(),
        ErrorCode::ResResourceChanged
    );
    // Last-Modified mismatch
    let v_diff_lm = ResumeValidators {
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "Tue, 02 Jan 2026 00:00:00 GMT".to_owned(),
            last_modified_epoch_secs: None,
            response_date_epoch_secs: None,
        }),
        ..v_base.clone()
    };
    assert_eq!(
        v_base.validate_on_resume(&v_diff_lm).unwrap_err().code(),
        ErrorCode::ResResourceChanged
    );

    assert_eq!(Priority::from_i32(-5), Priority::Low);
    assert_eq!(Priority::from_i32(2), Priority::Normal);
    assert_eq!(Priority::from_i32(99), Priority::Critical);

    let clock2 = FakeClock::new(100);
    assert_eq!(clock2.now_unix_ms(), 100);
}

#[test]
fn download_fsm_covers_queueing_retries_splits_hash_failure_and_illegal_transitions() {
    let trace = TraceId::from_unix_ms(500);
    let expected_hash = Checksum::new(HashAlgorithm::Md5, &"aa".repeat(16)).unwrap();
    let (mut dl, added_evt) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://origin.example.com/archive.zip"),
        url_redacted: "https://origin.example.com/archive.zip".to_owned(),
        save_dir: PathBuf::from("D:/Downloads/Compressed"),
        file_name: "archive.zip".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: Some(expected_hash),
        now_ms: 500,
        trace_id: trace,
    })
    .unwrap();
    assert_eq!(added_evt.download_id, dl.id());
    assert!(dl.final_path().ends_with("archive.zip"));
    assert!(dl.temp_path().ends_with("archive.zip.vortex"));
    assert!(dl.meta_sidecar_path().ends_with("archive.zip.vortex.meta"));
    assert!(!dl.state().is_active());

    // StartProbe + idempotent StartProbe
    dl.apply(DownloadCommand::StartProbe, 510, trace).unwrap();
    assert!(dl.state().is_active());
    assert_eq!(
        dl.apply(DownloadCommand::StartProbe, 511, trace)
            .unwrap()
            .len(),
        0
    );

    // CompleteProbe with queue_full = true -> Queued
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(4_000),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""tag1""#),
                last_modified: None,
                content_length: Some(4_000),
            },
            final_url: Some("https://cdn.example.com/archive.zip".to_owned()),
            resolved_file_name: Some("archive-v2.zip".to_owned()),
            queue_full: true,
            final_url_redacted: Some("https://cdn.example.com/archive.zip".to_owned()),
        },
        520,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "queued");
    assert_eq!(dl.file_name(), "archive-v2.zip");
    assert_eq!(
        dl.resource().effective_url(),
        "https://cdn.example.com/archive.zip"
    );

    // PromoteFromQueue -> Downloading
    dl.apply(
        DownloadCommand::PromoteFromQueue {
            supports_range: true,
        },
        530,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "downloading");
    assert_eq!(
        dl.apply(DownloadCommand::Resume, 531, trace).unwrap().len(),
        0
    );

    // StartWorkerSegment + RecordSplit
    dl.apply(
        DownloadCommand::StartWorkerSegment {
            worker_id: WorkerId::new(1),
            assigned_range: ByteRange::new(0, 4_000, trace).unwrap(),
            lease_end: 2_000,
        },
        535,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordSplit {
            from_worker: WorkerId::new(1),
            new_worker: WorkerId::new(2),
            stolen_range: ByteRange::new(2_000, 4_000, trace).unwrap(),
            lease_end: 4_000,
        },
        540,
        trace,
    )
    .unwrap();

    // ScheduleRetry -> BackoffElapsed
    dl.apply(
        DownloadCommand::ScheduleRetry {
            attempt: 1,
            retry_after_ms: 500,
            code: ErrorCode::NetConnectionLost,
        },
        550,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "retrying");
    dl.apply(
        DownloadCommand::BackoffElapsed {
            supports_range: true,
        },
        1_050,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "downloading");

    // Cannot BeginPostProcessing while incomplete
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 2_000, trace).unwrap(),
            speed_fast_bps: 1000.0,
            speed_slow_bps: 1000.0,
            eta_secs: Some(2),
        },
        1_100,
        trace,
    )
    .unwrap();
    assert!(
        dl.apply(
            DownloadCommand::BeginPostProcessing {
                stage: PostProcessStage::FinalizeFile
            },
            1_105,
            trace
        )
        .is_err()
    );

    // MarkNeedsAttention -> RefreshLink -> Resume fails if server dropped Range support
    dl.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "410 Gone".to_owned(),
        },
        1_110,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "needs_attention");
    dl.apply(
        DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
            new_url: "https://cdn.example.com/archive-new.zip".to_owned(),
            new_url_redacted: "https://cdn.example.com/archive-new.zip".to_owned(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: None,
            has_secret_credentials: None,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""tag1""#),
                last_modified: None,
                content_length: Some(4_000),
            },
            supports_range: true,
            total_size: Some(4_000),
        })),
        1_120,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(4_000),
            supports_range: false, // server lost range support!
            validators: ResumeValidators::default(),
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_130,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "needs_attention");
    assert!(!dl.supports_range());

    // Refresh again, finish remaining bytes, and fail checksum verification
    dl.apply(
        DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
            new_url: "https://cdn.example.com/archive-good.zip".to_owned(),
            new_url_redacted: "https://cdn.example.com/archive-good.zip".to_owned(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: None,
            has_secret_credentials: None,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""tag1""#),
                last_modified: None,
                content_length: Some(4_000),
            },
            supports_range: true,
            total_size: Some(4_000),
        })),
        1_140,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(4_000),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""tag1""#),
                last_modified: None,
                content_length: Some(4_000),
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_150,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(2),
            chunk: ByteRange::new(2_000, 4_000, trace).unwrap(),
            speed_fast_bps: 2000.0,
            speed_slow_bps: 2000.0,
            eta_secs: Some(0),
        },
        1_160,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        1_170,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 4_000,
        },
        1_180,
        trace,
    )
    .unwrap();
    // Mismatched hash -> Failed(VTX-INTG-001)
    dl.apply(
        DownloadCommand::CompleteVerification {
            actual_hex: "bb".repeat(16),
            final_size_bytes: 4_000,
        },
        1_190,
        trace,
    )
    .unwrap();
    assert_eq!(dl.state().as_slug(), "failed");

    // Manual retry from Failed -> Probing -> Complete without checksum!
    let (mut dl2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://origin.example.com/tiny.bin"),
        url_redacted: "https://origin.example.com/tiny.bin".to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "tiny.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Low,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    assert!(
        dl2.apply(
            DownloadCommand::PromoteFromQueue {
                supports_range: false
            },
            2_001,
            trace
        )
        .is_err()
    );
    assert!(dl2.apply(DownloadCommand::Resume, 2_001, trace).is_err());
    dl2.apply(DownloadCommand::StartProbe, 2_010, trace)
        .unwrap();
    dl2.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(16),
            supports_range: false,
            validators: ResumeValidators::default(),
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        2_020,
        trace,
    )
    .unwrap();
    dl2.apply(
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 16, trace).unwrap(),
            speed_fast_bps: 160.0,
            speed_slow_bps: 160.0,
            eta_secs: Some(0),
        },
        2_030,
        trace,
    )
    .unwrap();
    dl2.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::SecurityScan,
        },
        2_040,
        trace,
    )
    .unwrap();
    dl2.apply(
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 16,
        },
        2_050,
        trace,
    )
    .unwrap();
    assert_eq!(dl2.state().as_slug(), "completed");

    // Explicit Fail command
    let (mut dl3, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://origin.example.com/404.bin"),
        url_redacted: "https://origin.example.com/404.bin".to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "404.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 3_000,
        trace_id: trace,
    })
    .unwrap();
    dl3.apply(
        DownloadCommand::Fail {
            error: ApiError::new(ErrorCode::ResNotFound, trace),
        },
        3_010,
        trace,
    )
    .unwrap();
    assert_eq!(dl3.state().as_slug(), "failed");
}

#[test]
fn range_set_segmentation_and_sanitizer_edge_cases() {
    // Unknown-size & 0-byte RangeSet bins
    let empty_set = RangeSet::new();
    assert!(empty_set.is_complete(0));
    assert_eq!(empty_set.covered_within(0), 0);
    assert_eq!(empty_set.gaps(0).len(), 0);

    let active_unknown = [ActiveSegment::new(
        WorkerId::new(2),
        ByteRange::try_new(0, 1000).unwrap(),
        500,
    )];
    let bins_active = empty_set.render_512_bins(None, &active_unknown);
    assert_eq!(bins_active[0], WorkerId::new(2).as_bin_marker());

    let mut non_empty = RangeSet::new();
    non_empty.insert(ByteRange::try_new(0, 64).unwrap());
    let bins_done = non_empty.render_512_bins(None, &[]);
    assert_eq!(bins_done[0], BIN_COMPLETED);

    let mut sm = SegmentMap::new(Some(100));
    assert!(
        sm.record_written(WorkerId::new(1), ByteRange::try_new(90, 110).unwrap())
            .is_err()
    );
    assert_eq!(SegmentMap::new(None).unassigned_gaps().len(), 0);
    assert_eq!(SegmentMap::new(None).remaining_bytes(), None);

    // Segmentation mid-lease continuation & stalled worker worth_splitting
    assert_eq!(align_up_64kib(1), 65_536);
    assert!(worth_splitting(4 * 1024 * 1024, 0.0, 0.0, f64::NAN, false));
    let mut ewma = DualHorizonEwma::default();
    ewma.observe(1000, 0.0); // ignored when dt <= 1e-6
    assert_eq!(ewma.eta_secs(None), None);

    let mut map = SegmentMap::new(Some(4 * 1024 * 1024));
    let first =
        SegmentationPolicy::acquire_next_lease(&mut map, WorkerId::new(1), 512_000.0, 0.02, false);
    assert!(matches!(first, LeaseDecision::ClaimedUnassigned { .. }));
    // Partial progress inside current lease -> ContinuedExisting returns remaining part of current lease
    map.record_written(WorkerId::new(1), ByteRange::try_new(0, 256 * 1024).unwrap())
        .unwrap();
    let cont =
        SegmentationPolicy::acquire_next_lease(&mut map, WorkerId::new(1), 512_000.0, 0.02, true);
    assert!(matches!(cont, LeaseDecision::ContinuedExisting { .. }));

    // Sanitizer URL percent-decoding, truncation preserving compound extension, and MIME fallbacks
    let url = FilenameSanitizer::validate_download_url(
        "https://example.com/files/%D9%85%D9%84%D9%81%201.mp3",
    )
    .unwrap();
    assert_eq!(FilenameSanitizer::filename_from_url(&url), "ملف 1.mp3");
    let root_url = FilenameSanitizer::validate_download_url("https://example.com/").unwrap();
    assert_eq!(
        FilenameSanitizer::filename_from_url(&root_url),
        DEFAULT_FALLBACK_FILENAME
    );

    let very_long = format!("{}.tar.gz", "أ".repeat(160));
    let truncated = FilenameSanitizer::sanitize_untrusted(&very_long);
    assert!(truncated.len() <= MAX_FILENAME_BYTES);
    assert!(truncated.ends_with(".tar.gz"));

    assert_eq!(
        FilenameSanitizer::resolve_collision("README", |n| n == "README"),
        "README (1)"
    );
    assert!(FilenameSanitizer::safe_join(Path::new("D:/Downloads"), "..").is_err());

    // Categorization by extension & MIME fallback
    for (name, mime, expected) in [
        ("song.flac", None, CategoryId::AUDIO),
        ("setup.msi", None, CategoryId::PROGRAMS),
        ("photo.webp", None, CategoryId::IMAGES),
        ("blob", Some("audio/mpeg"), CategoryId::AUDIO),
        ("blob", Some("image/png"), CategoryId::IMAGES),
        ("blob", Some("application/zip"), CategoryId::COMPRESSED),
        ("blob", Some("application/pdf"), CategoryId::DOCUMENTS),
        ("blob", Some("application/x-msi"), CategoryId::PROGRAMS),
        ("blob", Some("application/octet-stream"), CategoryId::OTHER),
    ] {
        assert_eq!(
            CategorizationPolicy::classify(name, mime).id.as_str(),
            expected
        );
    }

    // URL validation errors + video/* MIME fallback
    assert!(FilenameSanitizer::validate_download_url("not a url").is_err());
    assert!(FilenameSanitizer::validate_download_url("http://").is_err());
    assert_eq!(
        CategorizationPolicy::classify("clip", Some("video/webm"))
            .id
            .as_str(),
        CategoryId::VIDEO
    );
}

#[test]
fn download_fsm_rejects_every_illegal_command_in_pending_state() {
    let trace = TraceId::from_unix_ms(100);
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://origin.example.com/file.bin"),
        url_redacted: "https://origin.example.com/file.bin".to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "file.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 100,
        trace_id: trace,
    })
    .unwrap();
    assert_eq!(dl.state().as_slug(), "pending");

    let illegal_cmds = vec![
        DownloadCommand::CompleteProbe {
            total_size: Some(10),
            supports_range: true,
            validators: ResumeValidators::default(),
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        DownloadCommand::StartWorkerSegment {
            worker_id: WorkerId::new(1),
            assigned_range: ByteRange::new(0, 10, trace).unwrap(),
            lease_end: 10,
        },
        DownloadCommand::RecordSplit {
            from_worker: WorkerId::new(1),
            new_worker: WorkerId::new(2),
            stolen_range: ByteRange::new(5, 10, trace).unwrap(),
            lease_end: 10,
        },
        DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 5, trace).unwrap(),
            speed_fast_bps: 1.0,
            speed_slow_bps: 1.0,
            eta_secs: None,
        },
        DownloadCommand::ScheduleRetry {
            attempt: 1,
            retry_after_ms: 100,
            code: ErrorCode::NetConnectionLost,
        },
        DownloadCommand::BackoffElapsed {
            supports_range: true,
        },
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "expired".to_owned(),
        },
        DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
            new_url: "https://origin.example.com/new.bin".to_owned(),
            new_url_redacted: "https://origin.example.com/new.bin".to_owned(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: None,
            has_secret_credentials: None,
            validators: ResumeValidators::default(),
            supports_range: true,
            total_size: None,
        })),
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 10,
        },
        DownloadCommand::CompleteVerification {
            actual_hex: "00".repeat(32),
            final_size_bytes: 10,
        },
    ];

    for cmd in illegal_cmds {
        let err = dl.apply(cmd, 110, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::BugInternalIsolated);
    }
}

/// Builds a valid [`Download`] positioned in each of the 11 canonical `DownloadState` variants
/// for exhaustive `11 × 16` FSM matrix verification (`C1-060`).
fn build_download_in_state(state_idx: usize, trace: TraceId) -> (&'static str, Download) {
    let expected_hash = Checksum::new(HashAlgorithm::Md5, &"aa".repeat(16)).unwrap();
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://origin.example.com/matrix.bin"),
        url_redacted: "https://origin.example.com/matrix.bin".to_owned(),
        save_dir: PathBuf::from("D:/Downloads"),
        file_name: "matrix.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: Some(expected_hash),
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let validators = ResumeValidators {
        etag: EtagValidator::parse(r#""m-tag""#),
        last_modified: None,
        content_length: Some(8_192),
    };
    let complete_probe = |dl: &mut Download, queue_full: bool| {
        dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
        dl.apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(8_192),
                supports_range: true,
                validators: validators.clone(),
                final_url: None,
                resolved_file_name: None,
                queue_full,
                final_url_redacted: None,
            },
            1_020,
            trace,
        )
        .unwrap();
    };

    match state_idx {
        0 => ("pending", dl),
        1 => {
            dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
            ("probing", dl)
        }
        2 => {
            complete_probe(&mut dl, true);
            ("queued", dl)
        }
        3 => {
            complete_probe(&mut dl, false);
            dl.apply(
                DownloadCommand::StartWorkerSegment {
                    worker_id: WorkerId::new(1),
                    assigned_range: ByteRange::new(0, 4_096, trace).unwrap(),
                    lease_end: 4_096,
                },
                1_030,
                trace,
            )
            .unwrap();
            ("downloading", dl)
        }
        4 => {
            complete_probe(&mut dl, false);
            dl.apply(DownloadCommand::Pause, 1_030, trace).unwrap();
            ("paused", dl)
        }
        5 => {
            complete_probe(&mut dl, false);
            dl.apply(
                DownloadCommand::ScheduleRetry {
                    attempt: 1,
                    retry_after_ms: 500,
                    code: ErrorCode::NetConnectionLost,
                },
                1_030,
                trace,
            )
            .unwrap();
            ("retrying", dl)
        }
        6 => {
            complete_probe(&mut dl, false);
            dl.apply(
                DownloadCommand::MarkNeedsAttention {
                    reason_code: ErrorCode::ResLinkExpired,
                    detail: "expired".to_owned(),
                },
                1_030,
                trace,
            )
            .unwrap();
            ("needs_attention", dl)
        }
        7 => {
            complete_probe(&mut dl, false);
            dl.apply(
                DownloadCommand::StartWorkerSegment {
                    worker_id: WorkerId::new(1),
                    assigned_range: ByteRange::new(0, 8_192, trace).unwrap(),
                    lease_end: 8_192,
                },
                1_030,
                trace,
            )
            .unwrap();
            dl.apply(
                DownloadCommand::RecordProgress {
                    worker_id: WorkerId::new(1),
                    chunk: ByteRange::new(0, 8_192, trace).unwrap(),
                    speed_fast_bps: 10_000.0,
                    speed_slow_bps: 10_000.0,
                    eta_secs: Some(0),
                },
                1_040,
                trace,
            )
            .unwrap();
            dl.apply(
                DownloadCommand::BeginPostProcessing {
                    stage: PostProcessStage::FinalizeFile,
                },
                1_050,
                trace,
            )
            .unwrap();
            ("post_processing", dl)
        }
        8 => {
            let (_, mut dl) = build_download_in_state(7, trace);
            dl.apply(
                DownloadCommand::AdvanceAfterPostProcessing {
                    final_size_bytes: 8_192,
                },
                1_060,
                trace,
            )
            .unwrap();
            ("verifying", dl)
        }
        9 => {
            let (_, mut dl) = build_download_in_state(8, trace);
            dl.apply(
                DownloadCommand::CompleteVerification {
                    actual_hex: "aa".repeat(16),
                    final_size_bytes: 8_192,
                },
                1_070,
                trace,
            )
            .unwrap();
            ("completed", dl)
        }
        10 => {
            dl.apply(
                DownloadCommand::Fail {
                    error: ApiError::new(ErrorCode::ResNotFound, trace),
                },
                1_010,
                trace,
            )
            .unwrap();
            ("failed", dl)
        }
        _ => unreachable!(),
    }
}

/// Builds each of the 16 canonical `DownloadCommand` variants for the `11 × 16` matrix (`C1-060`).
fn build_command(cmd_idx: usize, trace: TraceId) -> DownloadCommand {
    let validators = ResumeValidators {
        etag: EtagValidator::parse(r#""m-tag""#),
        last_modified: None,
        content_length: Some(8_192),
    };
    match cmd_idx {
        0 => DownloadCommand::StartProbe,
        1 => DownloadCommand::CompleteProbe {
            total_size: Some(8_192),
            supports_range: true,
            validators,
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        2 => DownloadCommand::PromoteFromQueue {
            supports_range: true,
        },
        3 => DownloadCommand::StartWorkerSegment {
            worker_id: WorkerId::new(3),
            assigned_range: ByteRange::new(4_096, 8_192, trace).unwrap(),
            lease_end: 8_192,
        },
        4 => DownloadCommand::RecordSplit {
            from_worker: WorkerId::new(1),
            new_worker: WorkerId::new(2),
            stolen_range: ByteRange::new(2_048, 4_096, trace).unwrap(),
            lease_end: 4_096,
        },
        5 => DownloadCommand::RecordProgress {
            worker_id: WorkerId::new(1),
            chunk: ByteRange::new(0, 1_024, trace).unwrap(),
            speed_fast_bps: 5_000.0,
            speed_slow_bps: 4_500.0,
            eta_secs: Some(1),
        },
        6 => DownloadCommand::Pause,
        7 => DownloadCommand::Resume,
        8 => DownloadCommand::ScheduleRetry {
            attempt: 1,
            retry_after_ms: 500,
            code: ErrorCode::NetConnectionLost,
        },
        9 => DownloadCommand::BackoffElapsed {
            supports_range: true,
        },
        10 => DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "expired".to_owned(),
        },
        11 => DownloadCommand::RefreshLink(Box::new(LinkRefreshUpdate {
            new_url: "https://origin.example.com/matrix-refreshed.bin".to_owned(),
            new_url_redacted: "https://origin.example.com/matrix-refreshed.bin".to_owned(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: None,
            has_secret_credentials: None,
            validators,
            supports_range: true,
            total_size: Some(8_192),
        })),
        12 => DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        13 => DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: 8_192,
        },
        14 => DownloadCommand::CompleteVerification {
            actual_hex: "aa".repeat(16),
            final_size_bytes: 8_192,
        },
        15 => DownloadCommand::Fail {
            error: ApiError::new(ErrorCode::ResNotFound, trace),
        },
        _ => unreachable!(),
    }
}

#[test]
fn c1_060_exhaustive_11_by_16_download_fsm_transition_matrix() {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Expect {
        Ok(&'static str),
        Err(ErrorCode),
    }
    use Expect::{Err as E, Ok as O};
    const BUG: ErrorCode = ErrorCode::BugInternalIsolated;
    const SEC: ErrorCode = ErrorCode::SecPolicyViolation;
    const INTG: ErrorCode = ErrorCode::IntgHashMismatch;

    // Columns (16 commands):
    // 0:StartProbe 1:CompleteProbe 2:Promote 3:StartWorker 4:RecordSplit 5:RecordProgress
    // 6:Pause 7:Resume 8:ScheduleRetry 9:BackoffElapsed 10:NeedsAttention 11:RefreshLink
    // 12:BeginPostProc 13:AdvancePostProc 14:CompleteVerify 15:Fail
    let matrix: [[Expect; 16]; 11] = [
        // 0: pending
        [
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 1: probing
        [
            O("probing"),
            O("downloading"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            O("probing"),
            O("retrying"),
            E(BUG),
            O("needs_attention"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 2: queued
        [
            O("probing"),
            E(BUG),
            O("downloading"),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 3: downloading (with incomplete 0/4096 bytes -> BeginPostProcessing returns IntgHashMismatch)
        [
            E(BUG),
            E(BUG),
            E(BUG),
            O("downloading"),
            O("downloading"),
            O("downloading"),
            O("paused"),
            O("downloading"),
            O("retrying"),
            E(BUG),
            O("needs_attention"),
            E(BUG),
            E(INTG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 4: paused
        [
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            O("probing"),
            E(BUG),
            E(BUG),
            O("needs_attention"),
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 5: retrying
        [
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            E(BUG),
            O("retrying"),
            O("downloading"),
            O("needs_attention"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 6: needs_attention
        [
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("paused"),
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
        // 7: post_processing (C2-031: ScheduleRetry & MarkNeedsAttention permitted for transient disk/AV/post-proc recovery)
        [
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("retrying"),
            E(BUG),
            O("needs_attention"),
            E(BUG),
            O("post_processing"),
            O("verifying"),
            E(BUG),
            O("failed"),
        ],
        // 8: verifying
        [
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("completed"),
            O("failed"),
        ],
        // 9: completed (STRICTLY IMMUTABLE for ALL 16 commands!)
        [E(SEC); 16],
        // 10: failed
        [
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            E(BUG),
            O("probing"),
            E(BUG),
            E(BUG),
            E(BUG),
            O("failed"),
        ],
    ];

    let trace = TraceId::from_unix_ms(2_000);
    let mut verified_cells = 0_usize;
    for (s_idx, row) in matrix.iter().enumerate() {
        for (c_idx, &expected) in row.iter().enumerate() {
            let (state_slug, mut dl) = build_download_in_state(s_idx, trace);
            assert_eq!(dl.state().as_slug(), state_slug);
            let before_state = dl.state().clone();
            let cmd = build_command(c_idx, trace);
            let cmd_name = cmd.name();
            let res = dl.apply(cmd, 2_000, trace);

            match expected {
                Expect::Ok(next_slug) => {
                    let _events = res.unwrap_or_else(|e| {
                        panic!("cell ({state_slug}, {cmd_name}) expected Ok({next_slug}), got Err({e:?})")
                    });
                    assert_eq!(
                        dl.state().as_slug(),
                        next_slug,
                        "cell ({state_slug}, {cmd_name}) ended in unexpected state"
                    );
                }
                Expect::Err(expected_code) => {
                    let err = res.unwrap_err_or_else(|_| {
                        panic!("cell ({state_slug}, {cmd_name}) expected Err({expected_code:?}), got Ok")
                    });
                    assert_eq!(
                        err.code(),
                        expected_code,
                        "cell ({state_slug}, {cmd_name}) wrong error code"
                    );
                    assert_eq!(
                        dl.state(),
                        &before_state,
                        "failed command ({state_slug}, {cmd_name}) must leave state unchanged"
                    );
                }
            }
            verified_cells += 1;
        }
    }
    assert_eq!(verified_cells, 11 * 16);
}

trait UnwrapErrOrElse<T, E> {
    fn unwrap_err_or_else<F: FnOnce(T) -> E>(self, f: F) -> E;
}

impl<T, E> UnwrapErrOrElse<T, E> for Result<T, E> {
    fn unwrap_err_or_else<F: FnOnce(T) -> E>(self, f: F) -> E {
        match self {
            Ok(v) => f(v),
            Err(e) => e,
        }
    }
}

#[test]
fn c1_060_multi_tick_bbrv3_convergence_probe_bw_bufferbloat_and_aimd_lifecycle() {
    let mut ctrl = AdaptiveConcurrencyController::new(4, AdaptiveConcurrencyConfig::default());
    let mut min_filter = WindowedMinFilter::new(DEFAULT_MIN_RTT_WINDOW_NS);
    let mut ewma = RttEwma::default();
    let clock = FakeClock::new(1_764_094_000_000);

    // Phase 1: SlowStart converges cleanly to saturation at 12 MB/s (3 MB/s per worker -> optimal N=4)
    for _tick in 0..4 {
        clock.advance_ms(1_500);
        let min_r = min_filter.observe_with_clock(20_000, &clock);
        let cur_r = ewma.observe_with_baseline(21_000, Some(min_r)).unwrap();
        let target = ctrl.current_target();
        let bps = (f64::from(target) * 3_000_000.0).min(12_000_000.0);
        let _ = ctrl.evaluate(ConcurrencyObservation {
            active_workers: target,
            throughput_bps: bps,
            rtt_us: Some(cur_r),
            min_rtt_us: Some(min_r),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
    }
    assert_eq!(ctrl.phase(), BbrPhase::SteadyCruise);
    assert_eq!(ctrl.current_target(), 4);

    // Phase 2: Capacity triples to 36 MB/s -> periodic ProbeBw unlocks SteadyCruise -> scales >= 8
    for _tick in 0..16 {
        clock.advance_ms(1_500);
        let min_r = min_filter.observe_with_clock(20_000, &clock);
        let cur_r = ewma.observe_with_baseline(21_000, Some(min_r)).unwrap();
        let target = ctrl.current_target();
        let bps = (f64::from(target) * 3_000_000.0).min(36_000_000.0);
        let _ = ctrl.evaluate(ConcurrencyObservation {
            active_workers: target,
            throughput_bps: bps,
            rtt_us: Some(cur_r),
            min_rtt_us: Some(min_r),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
    }
    assert!(ctrl.current_target() >= 8);

    // Phase 3: HTTP 429 rate limit -> AimdBackoff -> cooldown expires -> SteadyCruise re-baselined
    let pre_429 = ctrl.current_target();
    let d_429 = ctrl.evaluate(ConcurrencyObservation {
        active_workers: pre_429,
        throughput_bps: 4_000_000.0,
        rtt_us: Some(21_000),
        min_rtt_us: Some(20_000),
        rate_limited: true,
        hard_cap: Some(16),
        auto_scale_enabled: true,
        user_throttled: true,
    });
    assert_eq!(
        d_429,
        ConcurrencyDecision::StepDown {
            target_workers: (pre_429 / 2).max(1),
            reason: StepDownReason::AimdRateLimit,
        }
    );
    assert_eq!(ctrl.phase(), BbrPhase::AimdBackoff);

    for _ in 0..6 {
        let cur = ctrl.current_target();
        let d = ctrl.evaluate(ConcurrencyObservation {
            active_workers: cur,
            throughput_bps: 6_000_000.0,
            rtt_us: Some(21_000),
            min_rtt_us: Some(20_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
        assert!(matches!(d, ConcurrencyDecision::Hold { .. }));
    }
    assert_eq!(ctrl.phase(), BbrPhase::SteadyCruise);
    assert!((ctrl.cruise_baseline_bps() - 6_000_000.0).abs() < 1.0);
}

#[test]
fn c1_060_priority_heap_10000_tombstone_compaction_and_strict_order() {
    let mut heap = QueuePriorityHeap::new();
    let mut expected_stable = Vec::new();
    for idx in 0..16_u8 {
        let id = DownloadId::new();
        let prio = Priority::from_i32(i32::from(idx % 4) + 1);
        let seq = heap.push(id, prio);
        expected_stable.push((prio, seq, id));
    }

    let churn_a = DownloadId::new();
    let churn_b = DownloadId::new();
    for i in 0..10_000_u64 {
        heap.push_with_seq(churn_a, Priority::Critical, 1_000 + i * 2);
        heap.push_with_seq(churn_b, Priority::High, 1_001 + i * 2);
        assert!(heap.update_priority(churn_a, Priority::Low));
        assert!(heap.remove(churn_a).is_some());
        assert!(heap.remove(churn_b).is_some());
        assert!(
            heap.heap_len() <= 64,
            "10k churn exceeded tombstone ceiling: heap_len={} at iter {i}",
            heap.heap_len()
        );
    }

    expected_stable.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let expected_ids: Vec<DownloadId> = expected_stable.into_iter().map(|(_, _, id)| id).collect();
    assert_eq!(heap.drain_all(), expected_ids);
    assert!(heap.is_empty());
    assert_eq!(heap.heap_len(), 0);
}

proptest! {
    #[test]
    fn proptest_c1_060_rangeset_zero_tiny_and_u64_max_boundaries(
        tiny_total in 0_u64..512,
        tiny_ops in prop::collection::vec((0_u64..512, 1_u64..128), 0..32),
        near_max_ops in prop::collection::vec((0_u64..8_192, 1_u64..2_048), 1..24),
    ) {
        // 1. 0 B and < 512 B exact partition & 512-bin coverage invariants
        let mut tiny_set = RangeSet::new();
        for (s, len) in tiny_ops {
            if tiny_total == 0 {
                continue;
            }
            let start = s % tiny_total;
            let end = start.saturating_add(len).min(tiny_total);
            if start < end {
                tiny_set.insert(ByteRange::try_new(start, end).unwrap());
            }
        }
        if tiny_total == 0 {
            prop_assert!(tiny_set.is_complete(0));
            prop_assert_eq!(tiny_set.covered_within(0), 0);
            prop_assert_eq!(tiny_set.unassigned_gaps(0).count(), 0);
            let bins0 = tiny_set.render_512_bins(Some(0), &[]);
            prop_assert_eq!(bins0.len(), VISUAL_BIN_COUNT);
        } else {
            let gaps: Vec<ByteRange> = tiny_set.unassigned_gaps(tiny_total).collect();
            let gap_bytes: u64 = gaps.iter().map(|r| r.len()).sum();
            prop_assert_eq!(tiny_set.covered_within(tiny_total) + gap_bytes, tiny_total);
            let bins = tiny_set.render_512_bins(Some(tiny_total), &[]);
            if !tiny_set.is_complete(tiny_total) {
                prop_assert!(bins.iter().any(|&b| b != BIN_COMPLETED));
            }
        }

        // 2. Near-u64::MAX coalescing, gaps, and 512-bin rendering never overflow or panic
        let base = u64::MAX - 8_192;
        let mut high_set = RangeSet::new();
        for (off, len) in near_max_ops {
            let start = base.saturating_add(off);
            let end = start.saturating_add(len);
            if start < end {
                high_set.insert(ByteRange::try_new(start, end).unwrap());
            }
        }
        let intervals: Vec<ByteRange> = high_set.iter().collect();
        for pair in intervals.windows(2) {
            prop_assert!(pair[0].end() < pair[1].start());
        }
        let high_covered: u64 = intervals.iter().map(|r| r.len()).sum();
        prop_assert_eq!(high_set.covered_within(u64::MAX), high_covered);
        let high_bins = high_set.render_512_bins(Some(u64::MAX), &[]);
        prop_assert_eq!(high_bins.len(), VISUAL_BIN_COUNT);
    }

    #[test]
    fn proptest_c1_060_multi_tick_bbrv3_and_windowed_min_filter_invariants(
        init_w in 1_u16..=16,
        max_w in 1_u16..=32,
        ticks in prop::collection::vec(
            (
                0.0_f64..100_000_000.0,
                1_u64..400_000,
                0_u64..15_000,
                any::<bool>(),
                prop::option::of(1_u16..=32),
                any::<bool>(),
                any::<bool>(),
            ),
            1..32,
        ),
    ) {
        let cfg = AdaptiveConcurrencyConfig {
            min_workers: 1,
            max_workers: max_w,
            ..AdaptiveConcurrencyConfig::default()
        };
        let mut ctrl = AdaptiveConcurrencyController::new(init_w, cfg);
        let mut min_filter = WindowedMinFilter::default();
        let mut ewma = RttEwma::default();
        let mut now_ns = 0_u64;

        for (bps, rtt_us, dt_ms, rate_limited, hard_cap, auto_scale, user_throttled) in ticks {
            now_ns = now_ns.saturating_add(dt_ms.saturating_mul(1_000_000));
            let min_r = min_filter.observe(rtt_us, now_ns);
            prop_assert!(min_r >= 1);
            let cur_r = ewma.observe_with_baseline(rtt_us, Some(min_r)).unwrap();
            let inflation = compute_delay_inflation(Some(min_r), Some(cur_r));
            let psi = compute_delay_pressure(inflation);
            let grad = compute_delay_gradient(Some(min_r), Some(cur_r));
            prop_assert!(inflation >= 0.0 && inflation.is_finite());
            prop_assert!((0.0..=1.0).contains(&psi));
            prop_assert!((0.1..=1.0).contains(&grad));
            prop_assert!(compute_utility(bps, grad) >= 0.0);

            let d = ctrl.evaluate(ConcurrencyObservation {
                active_workers: ctrl.current_target(),
                throughput_bps: bps,
                rtt_us: Some(cur_r),
                min_rtt_us: Some(min_r),
                rate_limited,
                hard_cap,
                auto_scale_enabled: auto_scale,
                user_throttled,
            });
            let ceiling = hard_cap.map_or(max_w, |c| c.clamp(1, max_w));
            prop_assert!(d.target_workers() >= 1);
            prop_assert!(d.target_workers() <= ceiling);
        }
    }

    #[test]
    fn proptest_c1_060_priority_heap_differential_against_oracle_with_compaction(
        ops in prop::collection::vec((0_u8..5, 0_usize..24, 1_i32..=4), 1..120),
    ) {
        let ids: Vec<DownloadId> = (0..24).map(|_| DownloadId::new()).collect();
        let mut heap = QueuePriorityHeap::new();
        let mut oracle: BTreeMap<DownloadId, (Priority, u64)> = BTreeMap::new();
        let mut next_seq = 1_u64;

        for (op, idx, raw_p) in ops {
            let id = ids[idx];
            let prio = Priority::from_i32(raw_p);
            match op {
                0 => {
                    let seq = heap.push(id, prio);
                    if let Some(&( _, old_seq)) = oracle.get(&id) {
                        prop_assert_eq!(seq, old_seq);
                        oracle.insert(id, (prio, old_seq));
                    } else {
                        prop_assert_eq!(seq, next_seq);
                        oracle.insert(id, (prio, next_seq));
                        next_seq += 1;
                    }
                }
                1 => {
                    let updated = heap.update_priority(id, prio);
                    prop_assert_eq!(updated, oracle.contains_key(&id));
                    if let Some((_, seq)) = oracle.get(&id).copied() {
                        oracle.insert(id, (prio, seq));
                    }
                }
                2 => {
                    prop_assert_eq!(heap.remove(id), oracle.remove(&id));
                }
                3 => {
                    let expected_best = oracle
                        .iter()
                        .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
                        .map(|(&k, &(p, s))| (p, s, k));
                    prop_assert_eq!(heap.peek(), expected_best);
                }
                _ => {
                    let expected_best = oracle
                        .iter()
                        .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
                        .map(|(&k, &(p, s))| (p, s, k));
                    prop_assert_eq!(heap.pop_entry(), expected_best);
                    if let Some((_, _, popped_id)) = expected_best {
                        oracle.remove(&popped_id);
                    }
                }
            }
            prop_assert_eq!(heap.len(), oracle.len());
            prop_assert!(heap.heap_len() <= oracle.len().saturating_mul(2).max(32) + 1);
        }

        let mut expected_drain: Vec<(Priority, u64, DownloadId)> = oracle
            .into_iter()
            .map(|(id, (p, s))| (p, s, id))
            .collect();
        expected_drain.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let expected_ids: Vec<DownloadId> = expected_drain.into_iter().map(|(_, _, id)| id).collect();
        prop_assert_eq!(heap.drain_all(), expected_ids);
        prop_assert_eq!(heap.heap_len(), 0);
    }

    #[test]
    fn proptest_c1_060_dst_schedule_and_worth_hedging_invariants(
        unix_ms in -2_000_000_000_000_i64..4_000_000_000_000_i64,
        std_off in -720_i16..=720_i16,
        southern in any::<bool>(),
        days_mask in 1_u8..=WEEKDAY_ALL_MASK,
        total_size in 0_u64..10_000_000_000_u64,
        total_rem in 0_u64..100_000_000_u64,
        worker_rem in 0_u64..100_000_000_u64,
        worker_bps in 0.0_f64..100_000_000.0,
        median_bps in 0.0_f64..100_000_000.0,
        rtt_secs in 0.0_f64..5.0,
        hard_cap in prop::option::of(0_u16..=32),
    ) {
        let dst_off = std_off.saturating_add(60).clamp(-720, 840);
        let (start_m, end_m) = if southern { (10, 4) } else { (3, 10) };
        let tz = LocalTimezone::Dst(DstRule {
            standard_offset_minutes: std_off,
            dst_offset_minutes: dst_off,
            dst_start: DstTransitionPoint {
                month: start_m,
                week: 5,
                weekday: Weekday::Sun,
                transition_minute: 120,
            },
            dst_end: DstTransitionPoint {
                month: end_m,
                week: 5,
                weekday: Weekday::Sun,
                transition_minute: 180,
            },
        });
        let civil = tz.resolve_unix_ms(unix_ms);
        prop_assert!((1..=12).contains(&civil.month));
        prop_assert!((1..=31).contains(&civil.day));
        prop_assert!(civil.weekday_mon0 < 7);
        prop_assert!(civil.minute_of_day < 1_440);

        let sched = QueueSchedule::new(days_mask, 0, 1_440).unwrap();
        let json = serde_json::to_string(&sched).unwrap();
        let decoded: QueueSchedule = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(decoded, sched);
        prop_assert_eq!(sched.is_active_at(civil), sched.is_day_enabled(civil.weekday()));

        let hedged = worth_hedging(
            total_size,
            total_rem,
            worker_rem,
            worker_bps,
            median_bps,
            rtt_secs,
            hard_cap,
        );
        if hard_cap.is_some_and(|c| c <= 1) || worker_rem < ENDGAME_MIN_WORKER_REMAINING_BYTES {
            prop_assert!(!hedged);
        }
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let max_tail = ((total_size as f64) * ENDGAME_REMAINING_FRACTION)
            .ceil()
            .min(ENDGAME_MAX_REMAINING_BYTES as f64) as u64;
        if total_rem > max_tail {
            prop_assert!(!hedged);
        }
    }
}
