//! External public API contract tests for `vortex-observability` (`W1-T06`, `C1-017`..`C1-023`).
//!
//! Verifies that external crates can import and use `LocalMetrics`, `MetricsSnapshot`,
//! `SizeRotatingFile`, and `RotationStats` across ALL feature profiles (including minimal
//! `--no-default-features` for `vortex-bridge`), and `LogWorkerGuard`/`NonBlockingLogSink`/
//! `SinkLineWriter` under `--features full`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "full")]
use std::fs;

use vortex_error::ErrorCode;
use vortex_observability::{
    LocalMetrics, MetricsSnapshot, RotatingFileConfig, RotationStats, SizeRotatingFile,
    redact_sensitive_text,
};

#[cfg(feature = "full")]
#[test]
fn public_api_exports_log_worker_guard_and_sink_line_writer_with_deterministic_drop_flush() {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    use tracing_subscriber::fmt::MakeWriter;
    use vortex_observability::{LogWorkerGuard, NonBlockingLogSink, SinkLineWriter};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = RotatingFileConfig::production_defaults(tmp.path().to_path_buf(), "pubapi");
    let active_path = cfg.active_path();
    let dropped = Arc::new(AtomicU64::new(0));

    let (sink, guard): (NonBlockingLogSink, LogWorkerGuard) =
        NonBlockingLogSink::spawn(cfg, dropped).unwrap();

    {
        let mut writer: SinkLineWriter = sink.make_writer();
        writer
            .write_all(
                br#"{"level":"INFO","msg":"public api ok","auth":"Bearer PUB_API_SECRET_1"}"#,
            )
            .unwrap();
        writer.write_all(b"\n").unwrap();
    }

    drop(guard);

    let out = fs::read_to_string(&active_path).unwrap();
    assert!(out.contains("public api ok"), "expected line in `{out}`");
    assert!(
        !out.contains("PUB_API_SECRET_1"),
        "secret leaked through SinkLineWriter: `{out}`"
    );
    assert!(out.contains("[REDACTED]"), "expected redaction in `{out}`");
}

#[cfg(feature = "full")]
#[test]
fn sink_line_writer_fail_closes_and_scrubs_non_utf8_secret_payloads() {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    use tracing_subscriber::fmt::MakeWriter;
    use vortex_observability::{LogWorkerGuard, NonBlockingLogSink, SinkLineWriter};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = RotatingFileConfig::production_defaults(tmp.path().to_path_buf(), "nonutf8");
    let active_path = cfg.active_path();
    let dropped = Arc::new(AtomicU64::new(0));

    let (sink, guard): (NonBlockingLogSink, LogWorkerGuard) =
        NonBlockingLogSink::spawn(cfg, dropped).unwrap();

    {
        let mut writer: SinkLineWriter = sink.make_writer();
        let mut payload = vec![0xFF, 0xFE, b' '];
        payload.extend_from_slice(b"Authorization: Bearer NON_UTF8_RAW_SEC_99\n");
        writer.write_all(&payload).unwrap();
    }

    drop(guard);

    let out = fs::read_to_string(&active_path).unwrap();
    assert!(
        !out.contains("NON_UTF8_RAW_SEC_99"),
        "non-UTF-8 secret leaked through SinkLineWriter: `{out}`"
    );
    assert!(
        out.contains("[REDACTED]"),
        "expected fail-closed [REDACTED] marker in `{out}`"
    );
}

#[test]
fn c1_021_minimal_profile_rotates_and_redacts_without_flate2() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = RotatingFileConfig {
        log_dir: tmp.path().to_path_buf(),
        file_stem: "bridge".to_owned(),
        max_file_bytes: 96,
        max_files: 3,
        retention_days: 14,
    };
    let mut file = SizeRotatingFile::open(cfg.clone()).unwrap();
    for i in 0..5 {
        let scrubbed = redact_sensitive_text(&format!(
            "{{\"seq\":{i},\"auth\":\"Bearer MIN_SECRET_{i}\"}}\n"
        ));
        assert!(!scrubbed.contains("MIN_SECRET_"));
        file.write_record(scrubbed.as_bytes()).unwrap();
    }
    file.flush().unwrap();
    assert!(cfg.active_path().is_file());
    assert!(cfg.archive_path(1).is_file());
    assert_eq!(file.stats(), RotationStats::default());
}

#[test]
fn public_api_local_metrics_and_metrics_snapshot_work_across_all_feature_profiles() {
    let metrics = LocalMetrics::default();
    metrics.add_bytes_downloaded(1_024);
    metrics.record_error(ErrorCode::DiskInsufficientSpace);
    let snap: MetricsSnapshot = metrics.snapshot();
    assert_eq!(snap.bytes_downloaded, 1_024);
    assert_eq!(
        snap.errors_by_code.get(&ErrorCode::DiskInsufficientSpace),
        Some(&1)
    );
}

#[cfg(feature = "full")]
#[test]
fn observability_handle_exposes_shared_arc_local_metrics_and_snapshot() {
    use std::sync::Arc;
    use vortex_observability::{ObservabilityConfig, build_subscriber};

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "metrics");
    cfg.install_panic_hook = false;

    let (_sub, handle) = build_subscriber(&cfg).unwrap();
    let shared: Arc<LocalMetrics> = Arc::clone(handle.metrics());
    shared.add_bytes_downloaded(4_096);
    shared.add_bytes_written(2_048);
    shared.record_error(ErrorCode::NetDnsFailure);
    shared.observe_ipc_latency_us(120);

    let snap: MetricsSnapshot = handle.metrics().snapshot();
    assert_eq!(snap.bytes_downloaded, 4_096);
    assert_eq!(snap.bytes_written_disk, 2_048);
    assert_eq!(snap.errors_by_code.get(&ErrorCode::NetDnsFailure), Some(&1));
    assert_eq!(snap.ipc_latency.count, 1);
    assert!(Arc::ptr_eq(&shared, handle.metrics()));
}
