//! `C3-076` & `C3-078` (`BP01 §2.1, §4.3`, `BP02 §2.1.3, W3-T11`) —
//! Zero-Leakage Diagnostic Bundle adversarial verification:
//! - Bounded `<= 1,000` line / `<= 2 MiB` tail streaming over `> 8 MiB` `core.jsonl` & `bridge.jsonl`
//! - Scrubbing JSON-escaped Windows user paths (`C:\\Users\\Alice\\...`), signed query params,
//!   Bearer/Cookie headers, and `recent_logs` `target` / `trace_id`
//! - Fail-closed rejection of UNC (`\\attacker\share\diag.zip`), non-`.zip`/protected paths
//!   (`config.toml`), and NTFS reparse-point/junction export directories (`TH-29`)
//! - Frozen preview snapshot parity (`preview_bundle` -> mutate `core.jsonl` -> `export_bundle`)
//! - Side-effect-free `check_health` (does NOT silently `create_dir_all` missing download dir)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use tempfile::tempdir;
use vortex_application::{ConfigPort, DiagnosticsPort, DownloadRepository, FileSinkFactory};
use vortex_domain::{
    CategoryId, Clock, Download, DownloadId, FakeClock, Priority, QueueId, Resource,
};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_observability::{
    FlightEvent, FlightRecorder, ObservabilityConfig, build_subscriber,
    contains_residual_unredacted_secret,
};
use vortex_platform::{
    DiagnosticBundleBuilder, DiagnosticsDeps, WindowsPlatform, assert_entry_zero_leakage,
};
use vortex_storage::{ConfigManager, SqliteDatabase, SqliteDownloadRepository};

fn write_large_jsonl_with_tail_secrets(path: &Path, total_bytes_target: usize, tail_secret: &str) {
    let mut file = File::create(path).unwrap();
    let filler = r#"{"level":"INFO","target":"vortex::engine","msg":"chunk completed cleanly padding_0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
    let mut written = 0_usize;
    while written < total_bytes_target {
        writeln!(file, "{filler}").unwrap();
        written += filler.len() + 1;
    }
    writeln!(file, "{tail_secret}").unwrap();
    file.flush().unwrap();
}

fn expand_zip_to_dir(zip_path: &Path, unpack_dir: &Path) {
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                zip_path.display(),
                unpack_dir.display()
            ),
        ])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "Windows Expand-Archive must cleanly unpack PKZIP {}",
        zip_path.display()
    );
}

#[tokio::test]
async fn diagnostic_export_scrubs_escaped_paths_verifies_prefilter_blocks_unc_and_matches_preview_token()
 {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("vortex_data");
    let log_dir = data_dir.join("logs");
    let dl_dir = dir.path().join("downloads_not_yet_created");
    fs::create_dir_all(&log_dir).unwrap();

    let (cfg_raw, _) = ConfigManager::load_or_init(&data_dir.join("config.toml"), trace).unwrap();
    let cfg = Arc::new(cfg_raw);
    let mut updated_cfg = (*cfg.current()).clone();
    updated_cfg.default_download_dir = dl_dir.clone();
    cfg.update(updated_cfg, trace).await.unwrap();

    let clock = Arc::new(FakeClock::new(1_760_000_000_000));
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &data_dir.join("vortex.db"),
        &[],
        &data_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let platform = Arc::new(WindowsPlatform::new(data_dir.join("manifests")));

    let (secret_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(
            "https://alice:TopPass76@cdn.example.test/secret.iso?X-Amz-Signature=AWS_SIG_1",
        ),
        url_redacted: "https://cdn.example.test/secret.iso".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "secret.iso".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: clock.now_unix_ms(),
        trace_id: trace,
    })
    .unwrap();
    dl_repo.save(&secret_dl, trace).await.unwrap();

    // Seed > 8 MiB `core.jsonl` and > 3 MiB `bridge.jsonl` with JSON-escaped paths & AWS/Bearer/Cookie secrets
    let core_log = log_dir.join("core.jsonl");
    let bridge_log = log_dir.join("bridge.jsonl");
    write_large_jsonl_with_tail_secrets(
        &core_log,
        8 * 1024 * 1024 + 128 * 1024,
        r#"{"level":"ERROR","target":"vortex::net","msg":"Authorization: Bearer BEARER_DIAG_76 Cookie: sid=COOKIE_DIAG_76","path":"C:\\Users\\Alice\\Downloads\\secret.iso?X-Amz-Signature=AWS_SIG_1"}"#,
    );
    write_large_jsonl_with_tail_secrets(
        &bridge_log,
        3 * 1024 * 1024,
        r#"{"level":"WARN","target":"vortex::bridge","path":"D:\\Users\\Alice\\AppData\\Local\\Vortex\\bridge.tmp?token=BRIDGE_TOK_76"}"#,
    );

    let recorder = FlightRecorder::new(200, None);
    let mut fields = BTreeMap::new();
    fields.insert(
        "trace_id".to_owned(),
        r"C:\Users\Alice\trace?token=TRACE_TOK_76".to_owned(),
    );
    recorder.record(FlightEvent {
        timestamp: "2026-12-28T10:00:00Z".to_owned(),
        level: "WARN".to_owned(),
        target: r"vortex::net Bearer TARGET_SEC_76 C:\Users\Alice\proj".to_owned(),
        message: r"Failed opening C:\Users\Alice\Downloads\secret.iso?X-Amz-Signature=AWS_SIG_1"
            .to_owned(),
        fields,
    });

    let diag = DiagnosticBundleBuilder::new(DiagnosticsDeps {
        config_port: cfg.clone(),
        download_repo: dl_repo,
        db_health: Arc::new(db),
        space_ledger: sink_factory.space_ledger(),
        platform,
        flight_recorder: recorder,
        observability: None,
        log_dir: log_dir.clone(),
        pipe_active_flag: Arc::new(AtomicBool::new(true)),
        clock: clock.clone(),
    });

    // 0. `check_health` MUST NOT silently create missing `default_download_dir` (`C3-076`)
    assert!(!dl_dir.exists());
    let _health = diag.check_health(trace).await.unwrap();
    assert!(
        !dl_dir.exists(),
        "check_health must not have a create_dir_all filesystem side effect"
    );

    // 0b. `recent_logs` MUST scrub `target` and `trace_id` in addition to `message` (`C3-076`)
    let recent = diag.recent_logs(10);
    assert_eq!(recent.len(), 1);
    assert!(!recent[0].target.contains("TARGET_SEC_76"));
    assert!(!recent[0].message.contains("Alice"));
    assert!(!recent[0].message.contains("AWS_SIG_1"));
    if let Some(ref tid) = recent[0].trace_id {
        assert!(!tid.contains("Alice"));
        assert!(!tid.contains("TRACE_TOK_76"));
    }

    // 1. UNC and non-`.zip`/protected paths MUST be rejected fail-closed (`Err(SecPolicyViolation)`)
    let unc_err = diag
        .export_bundle(Path::new(r"\\attacker\share\diag.zip"), trace)
        .await
        .expect_err("UNC export target must be rejected");
    assert_eq!(unc_err.code(), ErrorCode::SecPolicyViolation);

    let cfg_overwrite_err = diag
        .export_bundle(
            Path::new(r"C:\Users\Alice\AppData\Local\Vortex\config.toml"),
            trace,
        )
        .await
        .expect_err("non-.zip / protected config.toml export target must be rejected");
    assert_eq!(cfg_overwrite_err.code(), ErrorCode::SecPolicyViolation);

    // 1b. Junction export target MUST be rejected (`TH-29`)
    let outside_dir = dir.path().join("outside_export");
    fs::create_dir_all(&outside_dir).unwrap();
    let junction_dir = dir.path().join("junction_export");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_dir.display().to_string(),
            &outside_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(mklink.status.success());
    let junc_err = diag
        .export_bundle(&junction_dir.join("diag.zip"), trace)
        .await
        .expect_err("junction export parent dir must be rejected under TH-29");
    assert_eq!(junc_err.code(), ErrorCode::SecPolicyViolation);

    // 2. Call `preview_bundle` -> mutate `core.jsonl` -> call `export_bundle` to a valid `.zip`
    let preview = diag.preview_bundle(trace).await.unwrap();
    assert!(preview.total_zip_bytes.get() > 100);

    // Mutate `core.jsonl` AFTER preview with a post-preview marker
    {
        let mut append = fs::OpenOptions::new().append(true).open(&core_log).unwrap();
        writeln!(
            append,
            r#"{{"level":"INFO","msg":"POST_PREVIEW_MUTATION_MARKER_76"}}"#
        )
        .unwrap();
    }

    let valid_zip = dir.path().join("export_out").join("vortex-diag.zip");
    let exported = diag.export_bundle(&valid_zip, trace).await.unwrap();
    assert!(valid_zip.exists());
    assert_eq!(
        exported.total_zip_bytes, preview.total_zip_bytes,
        "exported .zip must match frozen preview snapshot byte-for-byte"
    );

    let unpack_dir = dir.path().join("unpacked");
    expand_zip_to_dir(&valid_zip, &unpack_dir);

    for rel in [
        "system_info.json",
        "config_redacted.json",
        "downloads_summary.json",
        "logs/flight_recorder.jsonl",
        "logs/core.jsonl",
        "logs/bridge.jsonl",
    ] {
        let content = fs::read_to_string(unpack_dir.join(Path::new(rel))).unwrap();
        for forbidden in [
            "Alice",
            "TopPass76",
            "AWS_SIG_1",
            "BEARER_DIAG_76",
            "COOKIE_DIAG_76",
            "BRIDGE_TOK_76",
            "TARGET_SEC_76",
            "TRACE_TOK_76",
            "POST_PREVIEW_MUTATION_MARKER_76",
        ] {
            assert!(
                !content.contains(forbidden),
                "Zero-Leakage or snapshot-parity violation: `{forbidden}` found in `{rel}`"
            );
        }
        if Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
        {
            let line_count = content.lines().count();
            assert!(
                line_count <= 1_000,
                "{rel} exceeded 1,000-line cap ({line_count} lines)"
            );
            assert!(
                content.len() <= 2 * 1024 * 1024,
                "{rel} exceeded 2 MiB byte cap ({} bytes)",
                content.len()
            );
            for line in content.lines() {
                assert!(
                    !contains_residual_unredacted_secret(line.as_bytes()),
                    "residual unredacted secret in {rel}: {line}"
                );
            }
        } else {
            assert!(
                !contains_residual_unredacted_secret(content.as_bytes()),
                "residual unredacted secret in {rel}"
            );
        }
    }
}

#[tokio::test]
async fn w3_t11_debug_mode_auto_revert_clears_check_health_debug_mode_active() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let log_dir = dir.path().join("logs");
    fs::create_dir_all(&log_dir).unwrap();

    let mut obs_cfg = ObservabilityConfig::production(log_dir.clone(), "diag_w3_t11");
    obs_cfg.install_panic_hook = false;
    let (_sub, obs_handle) = build_subscriber(&obs_cfg).unwrap();
    let obs = Arc::new(obs_handle);

    let (cfg_raw, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg = Arc::new(cfg_raw);
    let clock = Arc::new(FakeClock::new(1_760_000_000_000));
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        dir.path(),
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let platform = Arc::new(WindowsPlatform::new(dir.path().join("manifests")));

    let diag = DiagnosticBundleBuilder::new(DiagnosticsDeps {
        config_port: cfg,
        download_repo: dl_repo,
        db_health: Arc::new(db),
        space_ledger: sink_factory.space_ledger(),
        platform,
        flight_recorder: obs.flight_recorder().clone(),
        observability: Some(Arc::clone(&obs)),
        log_dir,
        pipe_active_flag: Arc::new(AtomicBool::new(true)),
        clock,
    });

    // Enable debug mode through DiagnosticsPort, then shorten timer to 60ms on ObservabilityHandle
    assert!(diag.set_debug_mode(true, trace).unwrap());
    obs.enable_debug_mode(Duration::from_millis(60)).unwrap();
    assert!(diag.check_health(trace).await.unwrap().debug_mode_active);

    // Wait for 60ms auto-revert timer to expire (bounded poll up to 1.5s)
    let deadline = std::time::Instant::now() + Duration::from_millis(1_500);
    while obs.is_debug_mode_active() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        !obs.is_debug_mode_active(),
        "ObservabilityHandle must auto-revert to INFO"
    );

    let health_after = diag.check_health(trace).await.unwrap();
    assert!(
        !health_after.debug_mode_active,
        "W3-T11 / C3-078: check_health must report debug_mode_active=false immediately after auto-revert"
    );
}

#[tokio::test]
async fn c3_076_preview_token_ttl_zero_leakage_guard_and_metrics_snapshot_enforced() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let log_dir = dir.path().join("logs");
    fs::create_dir_all(&log_dir).unwrap();

    // 1. `assert_entry_zero_leakage` fails closed on residual secrets and user paths
    assert_eq!(
        assert_entry_zero_leakage(
            "bad.jsonl",
            "Authorization: Bearer RAW_SECRET_99",
            true,
            trace
        )
        .unwrap_err()
        .code(),
        ErrorCode::SecPolicyViolation
    );
    assert_eq!(
        assert_entry_zero_leakage("bad.json", r#"{"p":"C:\\Users\\Bob\\a.iso"}"#, false, trace)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
    assert!(
        assert_entry_zero_leakage(
            "ok.json",
            r#"{"ok":true,"p":"<USERPROFILE>"}"#,
            false,
            trace
        )
        .is_ok()
    );

    // 2. Explicit token parity + 60s TTL expiration via FakeClock + metrics_snapshot in system_info.json
    let mut obs_cfg = ObservabilityConfig::production(log_dir.clone(), "diag_tok");
    obs_cfg.install_panic_hook = false;
    let (_sub, obs_handle) = build_subscriber(&obs_cfg).unwrap();
    let obs = Arc::new(obs_handle);
    obs.metrics().add_bytes_downloaded(4096);

    let (cfg_raw, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg = Arc::new(cfg_raw);
    let clock = Arc::new(FakeClock::new(1_760_000_000_000));
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        dir.path(),
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let platform = Arc::new(WindowsPlatform::new(dir.path().join("manifests")));

    let diag = DiagnosticBundleBuilder::new(DiagnosticsDeps {
        config_port: cfg,
        download_repo: dl_repo,
        db_health: Arc::new(db),
        space_ledger: sink_factory.space_ledger(),
        platform,
        flight_recorder: obs.flight_recorder().clone(),
        observability: Some(Arc::clone(&obs)),
        log_dir: log_dir.clone(),
        pipe_active_flag: Arc::new(AtomicBool::new(true)),
        clock: clock.clone(),
    });

    // Preview with explicit token, advance clock past 60s TTL -> export_bundle_with_token rejects!
    let (_rep1, expired_token) = diag.preview_bundle_with_token(trace).await.unwrap();
    clock.advance_ms(61_000);
    let expired_err = diag
        .export_bundle_with_token(&expired_token, &dir.path().join("expired.zip"), trace)
        .await
        .expect_err("preview token older than 60s TTL must fail closed");
    assert_eq!(expired_err.code(), ErrorCode::SecPolicyViolation);

    // Fresh token succeeds and includes metrics_snapshot in system_info.json
    let (rep2, valid_token) = diag.preview_bundle_with_token(trace).await.unwrap();
    let out_zip = dir.path().join("valid_token.zip");
    let exported = diag
        .export_bundle_with_token(&valid_token, &out_zip, trace)
        .await
        .unwrap();
    assert_eq!(exported.total_zip_bytes, rep2.total_zip_bytes);

    let unpack_dir = dir.path().join("unpacked_tok");
    expand_zip_to_dir(&out_zip, &unpack_dir);
    let sys_info = fs::read_to_string(unpack_dir.join("system_info.json")).unwrap();
    assert!(
        sys_info.contains("\"metrics_snapshot\"") && sys_info.contains("4096"),
        "system_info.json must embed LocalMetrics::snapshot(): {sys_info}"
    );
}
