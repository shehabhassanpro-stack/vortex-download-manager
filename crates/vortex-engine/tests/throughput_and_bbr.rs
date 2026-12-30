//! Phase 1.7 Integration Tests: Per-Worker `2 MiB` Write Coalescing (`<= 64` syscalls for `64 MiB`),
//! Decoupled Transient Socket Drops (`SmartHostProfileCache` not poisoned), `BBR/Gradient2` Dynamic
//! Auto-Scaling on `/per-conn-cap`, `End-Game` Hedged Request Tail Straggler Rescue, and High-BDP
//! `HTTP/2` Transfer + `TH-27` Header-Bomb Protection (`P1.7-T11`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::tempdir;
use vortex_application::{
    AppConfig, ByteSource, ConfigPort, DownloadLifecyclePort, DownloadRepository, EventBus,
    FileSinkFactory, ProbeOutcome, ResourceRequest,
};
use vortex_domain::{CategoryId, Download, DownloadId, Priority, QueueId, Resource, SystemClock};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

mod support;
use support::{AuditedSinkFactory, StubPlatform, sha256_file_hex};

async fn wait_download_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    pred: impl Fn(&str) -> bool,
) -> Download {
    for _ in 0..400 {
        if let Ok(Some(dl)) = repo.find(id, TraceId::new()).await
            && pred(dl.state().as_slug())
        {
            return dl;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let last = repo.find(id, TraceId::new()).await.unwrap();
    panic!(
        "Timed out waiting for download state; last={:?}",
        last.map(|d| d.state().clone())
    );
}

async fn build_test_harness_with_config(
    dir: &Path,
    max_conns: u8,
    auto_scale: bool,
    http_cfg: HttpClientConfig,
    sink_factory: Arc<dyn FileSinkFactory>,
) -> (
    Arc<EngineSupervisor>,
    Arc<SqliteDownloadRepository>,
    Arc<HttpByteSource>,
    Arc<ConfigManager>,
    std::path::PathBuf,
) {
    let dl_dir = dir.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: max_conns,
                auto_scale_connections: auto_scale,
                enable_http2: http_cfg.enable_http2,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let http = Arc::new(HttpByteSource::new(clock.clone(), http_cfg).unwrap());
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform: Arc::new(StubPlatform::default()),
        config_port: cfg_mgr.clone(),
        event_bus: bus,
        clock,
    });
    (sup, repo, http, cfg_mgr, dl_dir)
}

async fn build_test_harness(
    dir: &Path,
    max_conns: u8,
    auto_scale: bool,
    http_cfg: HttpClientConfig,
    sink_factory: Arc<dyn FileSinkFactory>,
) -> (
    Arc<EngineSupervisor>,
    Arc<SqliteDownloadRepository>,
    Arc<HttpByteSource>,
    std::path::PathBuf,
) {
    let (sup, repo, http, _cfg_mgr, dl_dir) =
        build_test_harness_with_config(dir, max_conns, auto_scale, http_cfg, sink_factory).await;
    (sup, repo, http, dl_dir)
}

#[tokio::test]
async fn per_worker_coalescing_64mb_8_workers_executes_under_64_write_syscalls_and_exact_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let audited = AuditedSinkFactory::wrap_default();
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        8,
        false,
        HttpClientConfig::for_local_testing(),
        audited.clone(),
    )
    .await;

    let size: u64 = 64 * 1024 * 1024;
    let seed: u64 = 1701;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/files/{size}?seed={seed}", lab.base_url());
    let trace = TraceId::new();

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "coalesce-64mb.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    let final_path = dl_dir.join("coalesce-64mb.bin");
    assert_eq!(sha256_file_hex(&final_path), expected_sha);

    let syscalls = audited.os_write_syscalls();
    let written = audited.os_bytes_written();
    assert_eq!(written, size);
    assert_eq!(audited.overlapping_bytes(), 0);
    assert!(
        (1..=64).contains(&syscalls),
        "Expected 1..=64 coalesced OS WriteFile syscalls for 64 MiB (2 MiB slabs), got {syscalls}"
    );
    let avg_write = written / syscalls.max(1);
    assert!(
        avg_write >= 1_572_864,
        "Expected average write size >= 1.5 MiB, got {avg_write} bytes ({syscalls} syscalls)"
    );
    for (start, end) in audited.written_ranges() {
        assert_eq!(
            start % 4_096,
            0,
            "C2-042: coalesced write offset {start} is not 4 KiB-aligned"
        );
        if end < size {
            assert_eq!(
                (end - start) % 4_096,
                0,
                "C2-042: interior coalesced write len {} is not 4 KiB-aligned",
                end - start
            );
        }
    }

    // Follow-up download on the SAME proven fast host exercises `proven_workers` 0ms parallel burst!
    let burst_size: u64 = 4 * 1024 * 1024;
    let burst_url = format!("{}/files/{burst_size}?seed=1799", lab.base_url());
    let (dl2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(burst_url.clone()),
        url_redacted: burst_url,
        save_dir: dl_dir.clone(),
        file_name: "proven-burst-4mb.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let id2 = dl2.id();
    repo.save(&dl2, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    assert_eq!(done2.downloaded_bytes(), burst_size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("proven-burst-4mb.bin")),
        deterministic_sha256(1799, burst_size)
    );

    // Non-range `3 MiB` file exercises `>= 2 MiB` coalesced slab flush in the sequential path!
    let seq_size: u64 = 3 * 1024 * 1024;
    let seq_url = format!("{}/no-range/{seq_size}?seed=1798", lab.base_url());
    let (dl3, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(seq_url.clone()),
        url_redacted: seq_url,
        save_dir: dl_dir.clone(),
        file_name: "non-range-3mb.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 3_000,
        trace_id: trace,
    })
    .unwrap();
    let id3 = dl3.id();
    repo.save(&dl3, trace).await.unwrap();
    sup.start_download(dl3, None, trace).await.unwrap();
    let done3 = wait_download_state(&repo, id3, |s| s == "completed").await;
    assert_eq!(done3.downloaded_bytes(), seq_size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("non-range-3mb.bin")),
        deterministic_sha256(1798, seq_size)
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    assert_eq!(audited.tracked_ledger().active_reserved_bytes(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn transient_net_connection_lost_does_not_poison_host_profile_or_collapse_concurrency() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        4,
        false,
        HttpClientConfig::for_local_testing(),
        sink_factory,
    )
    .await;

    let size: u64 = 16 * 1024 * 1024;
    let seed: u64 = 1702;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!(
        "{}/transient-reset-once/{size}?id=tr-1&bps=8388608&seed={seed}",
        lab.base_url()
    );
    let trace = TraceId::new();

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "transient-reset.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("transient-reset.bin")),
        expected_sha
    );

    let stats = lab.telemetry();
    assert!(
        stats.transient_reset_drops >= 1,
        "expected simulated secondary ConnectionReset drop to fire"
    );
    assert!(
        stats.transient_reset_recoveries >= 1,
        "expected respawned secondary worker to recover tail without collapsing host to 1 stream"
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn bbr_gradient2_auto_scales_up_on_per_conn_capped_host() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    // Start with ONLY 2 connections + `auto_scale_connections = true`:
    // `/per-conn-cap/1572864/25165824` caps each TCP socket to 1.5 MiB/s so BBR scales 2 -> 4 -> 6+!
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        2,
        true,
        HttpClientConfig::for_local_testing(),
        sink_factory,
    )
    .await;

    let size: u64 = 24 * 1024 * 1024;
    let seed: u64 = 1703;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/per-conn-cap/1572864/{size}?seed={seed}", lab.base_url());
    let trace = TraceId::new();

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "bbr-autoscale.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("bbr-autoscale.bin")),
        expected_sha
    );

    let stats = lab.telemetry();
    assert!(
        stats.per_conn_cap_peak_streams >= 4,
        "expected BBR/Gradient2 to scale concurrency above initial 2 (peak observed={})",
        stats.per_conn_cap_peak_streams
    );

    // Follow-up download on the SAME proven fast host exercises `proven_workers` 0ms parallel burst!
    let burst_size: u64 = 4 * 1024 * 1024;
    let burst_url = format!("{}/files/{burst_size}?seed=1797", lab.base_url());
    let (dl2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(burst_url.clone()),
        url_redacted: burst_url,
        save_dir: dl_dir.clone(),
        file_name: "bbr-proven-burst.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let id2 = dl2.id();
    repo.save(&dl2, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    assert_eq!(done2.downloaded_bytes(), burst_size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("bbr-proven-burst.bin")),
        deterministic_sha256(1797, burst_size)
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn endgame_hedged_request_rescues_slow_tail_straggler_with_exact_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let audited = AuditedSinkFactory::wrap_default();
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        8,
        false,
        HttpClientConfig::for_local_testing(),
        audited.clone(),
    )
    .await;

    // 64 MiB across 8 workers with 1 MiB lease cap (`1.56% <= 2%` canonical End-Game window,
    // `C1-058` / `R2-T07`): `[0, 63 MiB)` streams rapidly on loopback while the final `[63, 64 MiB)`
    // tail hits `serve_tail_straggler`'s `16 KiB/s` trap (~64s alone!). End-Game Mode detects the
    // straggler inside the `2%` tail window, rescues it via victim-cancelling Hedged Request with
    // zero overlapping writes (`C2-016`), and finishes in well under 10s with exact SHA-256!
    let size: u64 = 64 * 1024 * 1024;
    let seed: u64 = 1704;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!(
        "{}/tail-straggler/{size}?id=hedge-1&seed={seed}",
        lab.base_url()
    );
    let trace = TraceId::new();

    let t0 = Instant::now();
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "tail-straggler.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    dl.resource_mut().max_chunk_lease_bytes = Some(1024 * 1024);
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    let elapsed = t0.elapsed();
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("tail-straggler.bin")),
        expected_sha
    );
    assert_eq!(
        audited.overlapping_bytes(),
        0,
        "C2-016: End-Game hedge takeover must guarantee zero overlapping FileSink writes"
    );

    let stats = lab.telemetry();
    assert!(
        stats.tail_straggler_slow_hits >= 1,
        "expected tail straggler trap to trigger"
    );
    assert!(
        stats.tail_straggler_fast_rescues >= 1,
        "expected End-Game Hedged Request to rescue slow tail straggler"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "expected End-Game hedge to finish well under 10s (instead of 64s straggler), took {elapsed:?}"
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    assert_eq!(audited.tracked_ledger().active_reserved_bytes(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn high_bdp_http2_transfer_and_header_bomb_rejection_th27() {
    let h2_lab = TestLabServer::spawn_h2().await.unwrap();
    let dir = tempdir().unwrap();
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, http, dl_dir) = build_test_harness(
        dir.path(),
        8,
        false,
        HttpClientConfig::for_local_h2_testing(),
        sink_factory,
    )
    .await;

    let trace = TraceId::new();

    // 1. Verify `TH-27` Header-Bomb (`150 > 100` headers) is rejected cleanly over HTTP/2!
    let bomb_req = ResourceRequest::new(
        DownloadId::new(),
        format!("{}/header-bomb", h2_lab.base_url()),
        trace,
    );
    let bomb_err = http.probe_and_stream(&bomb_req).await.unwrap_err();
    assert_eq!(bomb_err.code(), ErrorCode::NetMalformedResponse);

    // 2. Verify `probe_and_stream` negotiates HTTP/2 (`is_http2 == true`)!
    let size: u64 = 16 * 1024 * 1024;
    let seed: u64 = 1705;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/files/{size}?seed={seed}", h2_lab.base_url());
    let probe_req = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    let ProbeOutcome::Transferable { info, .. } = http.probe_and_stream(&probe_req).await.unwrap()
    else {
        panic!("expected Transferable HTTP/2 probe");
    };
    assert!(
        info.transport_metrics.is_http2,
        "expected HTTP/2 transport metrics on h2c server"
    );

    // 3. Full 16 MiB multi-stream HTTP/2 download through `EngineSupervisor` with exact SHA-256!
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "http2-16mb.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("http2-16mb.bin")),
        expected_sha
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    h2_lab.shutdown();
}

#[tokio::test]
async fn hierarchical_rate_limiter_hot_reload_accurate_and_zero_bbr_rollbacks() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, _, cfg_mgr, dl_dir) = build_test_harness_with_config(
        dir.path(),
        4,
        true,
        HttpClientConfig::for_local_testing(),
        sink_factory,
    )
    .await;
    let trace = TraceId::new();
    assert_eq!(sup.rate_limiter().global_limit_bps(), None);

    // 1. Live hot-reload initial slow global cap (256 KiB/s) before starting both downloads
    let slow_cap: u64 = 256 * 1024;
    let mut cfg = (*cfg_mgr.current()).clone();
    cfg.global_speed_limit_bps = Some(vortex_error::SafeJsUint::saturating_new(slow_cap));
    cfg_mgr.update(cfg.clone(), trace).await.unwrap();
    for _ in 0..20 {
        if sup.rate_limiter().global_limit_bps() == Some(slow_cap) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sup.rate_limiter().global_limit_bps(), Some(slow_cap));

    // 2. Launch 2 concurrent 5 MiB multi-worker downloads (`10 MiB` aggregate, `auto_scale = true`)
    let file_size: u64 = 5 * 1024 * 1024;
    let seed1: u64 = 1801;
    let seed2: u64 = 1802;
    let expected_sha1 = deterministic_sha256(seed1, file_size);
    let expected_sha2 = deterministic_sha256(seed2, file_size);
    let url1 = format!("{}/files/{file_size}?seed={seed1}", lab.base_url());
    let url2 = format!("{}/files/{file_size}?seed={seed2}", lab.base_url());

    let (dl1, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url1.clone()),
        url_redacted: url1,
        save_dir: dl_dir.clone(),
        file_name: "rate-limit-a.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let (dl2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url2.clone()),
        url_redacted: url2,
        save_dir: dl_dir.clone(),
        file_name: "rate-limit-b.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_001,
        trace_id: trace,
    })
    .unwrap();
    let (id1, id2) = (dl1.id(), dl2.id());
    repo.save(&dl1, trace).await.unwrap();
    repo.save(&dl2, trace).await.unwrap();

    let t_start = Instant::now();
    sup.start_download(dl1, None, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();

    // Wait briefly until both multi-worker sessions are active under the 256 KiB/s cap
    for _ in 0..40 {
        if sup.active_snapshots().await.len() == 2
            && t_start.elapsed() >= Duration::from_millis(180)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. Hot-reload global limit live mid-flight to `2 MiB/s` (`2_097_152 B/s`)
    let target_bps: u64 = 2 * 1024 * 1024;
    cfg.global_speed_limit_bps = Some(vortex_error::SafeJsUint::saturating_new(target_bps));
    cfg_mgr.update(cfg, trace).await.unwrap();
    for _ in 0..40 {
        if sup.rate_limiter().global_limit_bps() == Some(target_bps) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sup.rate_limiter().global_limit_bps(), Some(target_bps));
    // Snapshot pre-reload downloaded bytes so post-reload throughput numerator is unbiased (`C2-042`)!
    let bytes_at_reload: u64 = sup
        .active_snapshots()
        .await
        .iter()
        .map(|s| s.downloaded_bytes.get())
        .sum();
    let t_reload = Instant::now();

    let done1 = wait_download_state(&repo, id1, |s| s == "completed").await;
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    let elapsed_after_reload = t_reload.elapsed();

    assert_eq!(done1.downloaded_bytes(), file_size);
    assert_eq!(done2.downloaded_bytes(), file_size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("rate-limit-a.bin")),
        expected_sha1
    );
    assert_eq!(
        sha256_file_hex(&dl_dir.join("rate-limit-b.bin")),
        expected_sha2
    );

    // Aggregate post-reload throughput across both concurrent downloads must stay within ±10% of `2 MiB/s`
    let remaining_after_reload = (file_size * 2).saturating_sub(bytes_at_reload) as f64;
    let measured_bps = remaining_after_reload / elapsed_after_reload.as_secs_f64();
    let target_f = target_bps as f64;
    let min_allowed = target_f * 0.90;
    let max_allowed = target_f * 1.10;
    assert!(
        measured_bps >= min_allowed && measured_bps <= max_allowed,
        "expected aggregate throttled rate within ±10% of {target_bps} B/s ({min_allowed:.0}..={max_allowed:.0}), got {measured_bps:.0} B/s over {elapsed_after_reload:?} (bytes_at_reload={bytes_at_reload})"
    );
    assert_eq!(
        sup.bbr_saturation_rollbacks(),
        0,
        "user-throttled downloads must trigger 0 BBRv3 ProbeSaturationRollbacks"
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}
