//! Deterministic Red -> Green regression test suite for `R1-T04`
//! (`C1-034`, `C1-035`, `C1-036`, `C1-037`, `C1-038`, `C1-039`, `C1-041`, `C1-042`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEvent, DomainEventEnvelope, DownloadId,
    EtagValidator, EventId, FakeClock, HashAlgorithm, HttpDateValidator, IfRangeDirective,
    LastModifiedValidator, NonNanF64, QueueId, RFC9110_STRONG_LM_MIN_AGE_SECS, ResumeValidators,
    SystemClock, Timestamps, WorkerId, parse_checksum_manifest,
};
use vortex_error::{ApiError, ErrorCode};

#[test]
fn w1_r3_01_checksum_rejects_multiline_supports_openssl_gnu_escape_and_ct_eq() {
    let h_wrong = "a".repeat(64);
    let h_target = "b".repeat(64);

    // C1-034: Multi-line SHA256SUMS paste MUST fail closed with SecPolicyViolation.
    let multi = format!("{h_wrong}  other.iso\n{h_target}  ubuntu.iso");
    let multi_err = Checksum::parse_user_input(&multi).unwrap_err();
    assert_eq!(multi_err.code(), ErrorCode::SecPolicyViolation);

    let multi_cr = format!("{h_wrong}  other.iso\r{h_target}  ubuntu.iso");
    assert_eq!(
        Checksum::parse_user_input(&multi_cr).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );

    // C1-034: GNU star binary prefix, OpenSSL SHA2-256, and `<algo>=<hex>` prefix.
    let gnu = Checksum::parse_user_input(&format!("{h_target} *ubuntu.iso")).unwrap();
    assert_eq!(gnu.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(gnu.hex_digest(), h_target);

    let openssl = Checksum::parse_user_input(&format!(
        "SHA2-256(ubuntu.iso)= {}",
        h_target.to_uppercase()
    ))
    .unwrap();
    assert_eq!(openssl.algorithm(), HashAlgorithm::Sha256);
    assert!(openssl.ct_eq(&gnu));
    assert!(openssl.matches_hex(&h_target));

    let eq_prefixed = Checksum::parse_user_input(&format!("sha256={h_target}")).unwrap();
    assert!(eq_prefixed.ct_eq(&gnu));

    // C1-041: Branchless constant-time `ct_eq` rejects different digest and different algorithm.
    let wrong_cs = Checksum::new(HashAlgorithm::Sha256, &h_wrong).unwrap();
    let blake3_same_hex = Checksum::new(HashAlgorithm::Blake3, &h_target).unwrap();
    assert!(!gnu.ct_eq(&wrong_cs));
    assert!(!gnu.ct_eq(&blake3_same_hex));

    // C1-041: GNU leading-`\` escaping (`\\`, `\n`, `\r`) in manifests.
    let escaped_manifest = format!("\\{h_target}  dir\\\\sub\\\\odd\\nname.bin\n");
    let matched_escaped =
        parse_checksum_manifest(&escaped_manifest, "dir/sub/odd\nname.bin", None).unwrap();
    assert!(matched_escaped.ct_eq(&gnu));

    // C1-041: Exact normalized relative path wins over basename; ambiguous basename returns None.
    let multi_dir_manifest = format!(
        "{h_wrong}  linux/archive.tar.gz\n\
         {h_target}  windows/archive.tar.gz\n"
    );
    let exact =
        parse_checksum_manifest(&multi_dir_manifest, "./windows/archive.tar.gz", None).unwrap();
    assert!(exact.ct_eq(&gnu));
    assert!(
        parse_checksum_manifest(&multi_dir_manifest, "archive.tar.gz", None).is_none(),
        "ambiguous multi-directory basename collision must fail closed"
    );
}

fn assert_eq_trait<T: Eq>() {}

#[test]
fn c1_036_rfc9110_etag_and_http_date_reject_malformed_and_crlf() {
    // C1-036: Strict RFC 9110 §8.8.3 ETag & §5.6.7 IMF-fixdate grammar.
    for bad in [
        "\"abc\"\r\nX-Inj: 1",
        "\"a\"b\"",
        "\"\"",
        "foo",
        "w/\"abc\"",
        "W/ \"abc\"",
        "\"bad space\"",
    ] {
        assert!(
            EtagValidator::parse(bad).is_none(),
            "malformed ETag must be rejected: {bad:?}"
        );
    }
    assert!(HttpDateValidator::parse("invalid\r\nHeader: 1").is_none());
    assert!(HttpDateValidator::parse("Wed, 25 Nov 2026 22:00:00 GMT").is_some());

    // C1-036: Invalid/CRLF HTTP-date MUST NOT be emitted in If-Range even when >= 60s.
    let crlf_lm = ResumeValidators {
        etag: None,
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "invalid\r\nHeader: 1".to_owned(),
            last_modified_epoch_secs: Some(1_000),
            response_date_epoch_secs: Some(1_200),
        }),
        content_length: Some(4096),
    };
    assert_eq!(
        crlf_lm.select_if_range(),
        IfRangeDirective::ManualValidate206
    );
}

#[test]
fn w1_r3_02_rfc9110_strong_resume_rejects_weak_young_and_disappeared_validators() {
    let clock = FakeClock::new(1_764_094_000_000);
    let trace = clock.next_trace_id();
    assert_eq!(RFC9110_STRONG_LM_MIN_AGE_SECS, 60);

    let weak = EtagValidator::parse("W/\"weak-1\"").unwrap();
    assert!(!weak.is_strong());
    let strong = EtagValidator::parse("\"strong-1\"").unwrap();
    assert!(strong.is_strong());

    // C1-035: Weak ETag never emitted in If-Range and never satisfies resume.
    let weak_baseline = ResumeValidators {
        etag: Some(weak),
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
            last_modified_epoch_secs: Some(1_000),
            response_date_epoch_secs: Some(1_200),
        }),
        content_length: Some(4096),
    };
    assert_eq!(
        weak_baseline.select_if_range(),
        IfRangeDirective::ManualValidate206
    );
    assert_eq!(weak_baseline.select_if_range_at(Some(1_200)), None);
    let weak_err = weak_baseline
        .verify_resume_continuity(&weak_baseline, 1_200, trace)
        .unwrap_err();
    assert_eq!(weak_err.code(), ErrorCode::ResResourceChanged);
    assert_eq!(weak_err.trace_id(), trace);

    // C1-035: Last-Modified aged < 60s (10s) MUST NOT be treated as strong.
    let young_lm = ResumeValidators {
        etag: None,
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
            last_modified_epoch_secs: Some(1_000),
            response_date_epoch_secs: Some(1_010),
        }),
        content_length: Some(4096),
    };
    assert_eq!(
        young_lm.select_if_range(),
        IfRangeDirective::ManualValidate206
    );
    assert_eq!(
        young_lm
            .verify_resume_continuity(&young_lm, 1_010, trace)
            .unwrap_err()
            .code(),
        ErrorCode::ResResourceChanged
    );

    // C1-035: Last-Modified aged >= 60s with no ETag IS strong and allows continuity when preserved.
    let strong_lm = ResumeValidators {
        etag: None,
        last_modified: Some(LastModifiedValidator {
            raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
            last_modified_epoch_secs: Some(1_000),
            response_date_epoch_secs: Some(1_060),
        }),
        content_length: Some(4096),
    };
    assert_eq!(
        strong_lm.select_if_range(),
        IfRangeDirective::SendHeader("Wed, 25 Nov 2026 22:00:00 GMT".to_owned())
    );
    assert!(
        strong_lm
            .verify_resume_continuity(&strong_lm, 1_060, trace)
            .is_ok()
    );

    // C1-035: Validator disappearance and strong-to-weak downgrade MUST return ResResourceChanged.
    let strong_baseline = ResumeValidators {
        etag: Some(strong),
        last_modified: None,
        content_length: Some(4096),
    };
    let disappeared = ResumeValidators {
        etag: None,
        last_modified: None,
        content_length: Some(4096),
    };
    assert_eq!(
        strong_baseline
            .verify_resume_continuity(&disappeared, 1_200, trace)
            .unwrap_err()
            .code(),
        ErrorCode::ResResourceChanged
    );
    let downgraded = ResumeValidators {
        etag: EtagValidator::parse("W/\"strong-1\""),
        last_modified: None,
        content_length: Some(4096),
    };
    assert_eq!(
        strong_baseline
            .verify_resume_continuity(&downgraded, 1_200, trace)
            .unwrap_err()
            .code(),
        ErrorCode::ResResourceChanged
    );
}

#[test]
fn w1_r4_03_and_c1_042_value_objects_reject_invalid_serde_and_domain_event_is_compact() {
    // QueueId: empty, whitespace, CTL, > 64 chars rejected.
    assert!(serde_json::from_str::<QueueId>("\"\"").is_err());
    assert!(serde_json::from_str::<QueueId>("\"a\\u0000b\"").is_err());
    assert!(serde_json::from_str::<QueueId>("\"has space\"").is_err());
    assert!(QueueId::new("a".repeat(65)).is_err());

    // CategoryId: normalizes uppercase to lowercase, rejects empty/CTL/whitespace.
    let cat: CategoryId = serde_json::from_str("\"VIDEO\"").unwrap();
    assert_eq!(cat.as_str(), "video");
    assert!(serde_json::from_str::<CategoryId>("\"\"").is_err());
    assert!(serde_json::from_str::<CategoryId>("\"bad\\ncat\"").is_err());

    // WorkerId: 0 and 33 rejected; 1..=32 accepted.
    assert!(serde_json::from_str::<WorkerId>("0").is_err());
    assert!(serde_json::from_str::<WorkerId>("33").is_err());
    assert_eq!(serde_json::from_str::<WorkerId>("32").unwrap().get(), 32);

    // DownloadId & EventId: nil UUID rejected.
    let nil_json = "\"00000000-0000-0000-0000-000000000000\"";
    assert!(serde_json::from_str::<DownloadId>(nil_json).is_err());
    assert!(serde_json::from_str::<EventId>(nil_json).is_err());

    // Checksum: uppercase or wrong length rejected via serde.
    let upper_cs = format!(
        r#"{{"algorithm":"sha256","hex_digest":"{}"}}"#,
        "A".repeat(64)
    );
    assert!(serde_json::from_str::<Checksum>(&upper_cs).is_err());
    assert!(
        serde_json::from_str::<Checksum>(r#"{"algorithm":"sha256","hex_digest":"abcd"}"#).is_err()
    );

    // Timestamps: inverted updated < created, started < created, completed < started rejected.
    for bad_ts in [
        r#"{"created_at_ms":2000,"started_at_ms":null,"updated_at_ms":1000,"completed_at_ms":null}"#,
        r#"{"created_at_ms":2000,"started_at_ms":1500,"updated_at_ms":2000,"completed_at_ms":null}"#,
        r#"{"created_at_ms":1000,"started_at_ms":1500,"updated_at_ms":2000,"completed_at_ms":1400}"#,
    ] {
        assert!(serde_json::from_str::<Timestamps>(bad_ts).is_err());
    }

    // C1-042: NonNanF64 canonicalizes -0.0, rejects NaN/Inf/< 0, DomainEvent derives Eq, size_of <= 96 B.
    assert_eq!(NonNanF64::try_new(-0.0), Some(NonNanF64::ZERO));
    assert!(NonNanF64::try_new(f64::NAN).is_none());
    assert!(NonNanF64::try_new(f64::INFINITY).is_none());
    assert!(NonNanF64::try_new(-1.0).is_none());

    let neg_speed_event = r#"{"kind":"progress_tick","downloaded_bytes":10,"total_size":100,"speed_fast_bps":-1.0,"speed_slow_bps":0.0,"eta_secs":null,"active_workers":1}"#;
    assert!(serde_json::from_str::<DomainEvent>(neg_speed_event).is_err());
    let null_speed_event = r#"{"kind":"progress_tick","downloaded_bytes":10,"total_size":100,"speed_fast_bps":null,"speed_slow_bps":0.0,"eta_secs":null,"active_workers":1}"#;
    assert!(serde_json::from_str::<DomainEvent>(null_speed_event).is_err());

    assert_eq_trait::<DomainEvent>();
    assert_eq_trait::<DomainEventEnvelope>();

    let clock = FakeClock::new(1_764_094_000_000);
    let failed_evt = DomainEvent::DownloadFailed {
        error: Box::new(ApiError::new(ErrorCode::ResNotFound, clock.next_trace_id())),
    };
    assert_eq!(failed_evt, failed_evt.clone());

    let size = std::mem::size_of::<DomainEvent>();
    assert!(size <= 96, "DomainEvent size {size} exceeds 96 bytes");
    assert_eq!(size, 96, "unexpected DomainEvent size: {size}");
}

#[test]
fn w1_t09_and_w1_t10_clock_pre1970_seqlock_from_clock_and_byte_range_trace_propagation() {
    // W1-T09 (C1-038): Pre-1970 SystemTime yields exact signed negative ms.
    let pre_1970 = UNIX_EPOCH - Duration::from_hours(24);
    assert_eq!(SystemClock::system_time_to_unix_ms(pre_1970), -86_400_000);

    // W1-T09 (C1-038): 8 writer threads saturating u64::MAX + 8 reader threads observing tear-free snapshots.
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&clock);
        handles.push(thread::spawn(move || {
            for _ in 0..64 {
                c.advance_ms(u64::MAX);
            }
        }));
    }
    for _ in 0..8 {
        let c = Arc::clone(&clock);
        handles.push(thread::spawn(move || {
            for _ in 0..256 {
                let (unix, mono) = c.snapshot();
                // Must be either initial (1_700_000_000_000, 0) or saturated (i64::MAX, u64::MAX) — NEVER torn!
                assert!(
                    (unix == 1_700_000_000_000 && mono == 0)
                        || (unix == i64::MAX && mono == u64::MAX),
                    "torn seqlock snapshot observed: unix={unix}, mono={mono}"
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(clock.now_unix_ms(), i64::MAX);
    assert_eq!(clock.monotonic_ns(), u64::MAX);

    // W1-T09 (C1-038): from_clock UUIDv7 timestamp prefix matches FakeClock exactly.
    let fixed_ms = 1_700_000_000_123_i64;
    let fixed_clock = FakeClock::new(fixed_ms);
    let did = DownloadId::from_clock(&fixed_clock);
    let eid = EventId::from_clock(&fixed_clock);
    let trace_id = fixed_clock.next_trace_id();
    for u in [did.as_uuid(), eid.as_uuid(), trace_id.as_uuid()] {
        assert_eq!(u.get_version_num(), 7);
        let (secs, nanos) = u.get_timestamp().unwrap().to_unix();
        assert_eq!(
            secs * 1_000 + u64::from(nanos / 1_000_000),
            u64::try_from(fixed_ms).unwrap()
        );
    }

    let env = DomainEventEnvelope::record_with_clock(
        did,
        trace_id,
        &fixed_clock,
        DomainEvent::ProbeStarted,
    );
    assert_eq!(env.timestamp_ms, fixed_ms);
    let (secs, nanos) = env.event_id.as_uuid().get_timestamp().unwrap().to_unix();
    assert_eq!(
        secs * 1_000 + u64::from(nanos / 1_000_000),
        u64::try_from(fixed_ms).unwrap()
    );

    // W1-T10 (C1-039): ByteRange::new(500, 100, caller_trace_id) preserves exact caller_trace_id.
    let br_err = ByteRange::new(500, 100, trace_id).unwrap_err();
    assert_eq!(br_err.code(), ErrorCode::BugInternalIsolated);
    assert_eq!(br_err.trace_id(), trace_id);
}
