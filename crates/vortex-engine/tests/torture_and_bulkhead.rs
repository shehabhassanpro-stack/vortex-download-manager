//! Comprehensive Engine Integration, Bulkhead Panic Isolation, and **100× Kill-9 + Failpoint
//! Crash-Safety Torture Suite** (`P1-T18`, `P1-T19`, `P1-T20` / `ADR-004`, `ADR-008`, `ADR-009`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, ConfigPort, DownloadLifecyclePort,
    DownloadRepository, EventBus, ProbeOutcome, ResourceInfo, ResourceRequest, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Download, DownloadCommand, DownloadId, DownloadState,
    HashAlgorithm, Priority, QueueId, Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{
    BroadcastEventBus, EngineSupervisor, MultiQueueScheduler, SubmitDecision, SupervisorConfig,
};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_bytes, deterministic_sha256};

mod support;
use support::{AuditedSinkFactory, StubPlatform, sha256_file_hex};

/// Wrapper `ByteSource` that intentionally triggers a real Rust `panic!` on URLs containing `"/panic-me"`
/// to prove `EngineSupervisor` catches `JoinError::is_panic()` without affecting sibling downloads!
struct PanickingByteSource {
    inner: HttpByteSource,
}

#[async_trait]
impl ByteSource for PanickingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        assert!(
            !req.url.contains("/panic-me"),
            "Simulated unexpected panic inside DownloadActor task!"
        );
        self.inner.probe_and_stream(req).await
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.inner.open_range(req, range).await
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, ttl: Duration) {
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

async fn wait_for_terminal_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    timeout: Duration,
) -> Download {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(dl) = repo.find(id, TraceId::new()).await.unwrap()
            && matches!(
                dl.state(),
                DownloadState::Completed { .. }
                    | DownloadState::Failed { .. }
                    | DownloadState::NeedsAttention { .. }
            )
        {
            return dl;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for download {id} to reach terminal state"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Harness {
    supervisor: Arc<EngineSupervisor>,
    dl_repo: Arc<SqliteDownloadRepository>,
    cfg_mgr: Arc<ConfigManager>,
    event_bus: Arc<BroadcastEventBus>,
    audited_sink: Arc<AuditedSinkFactory>,
}

impl Harness {
    async fn shutdown(self, trace: TraceId) {
        self.supervisor.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(
            self.supervisor.live_engine_tasks(),
            0,
            "EngineSupervisor leaked live tasks after shutdown_gracefully"
        );
        assert_eq!(
            self.audited_sink.tracked_ledger().active_reserved_bytes(),
            0,
            "EngineSupervisor leaked VolumeSpaceLedger reservation bytes after shutdown_gracefully"
        );
    }

    async fn abort_abruptly(self) {
        self.supervisor.abort_abruptly().await;
        assert_eq!(
            self.supervisor.live_engine_tasks(),
            0,
            "EngineSupervisor leaked live tasks after abort_abruptly"
        );
    }
}

async fn build_harness(
    state_dir: &Path,
    downloads_dir: &Path,
    max_conns: u8,
    max_parallel: u8,
    checkpoint_secs: u64,
    custom_source: Option<Arc<dyn ByteSource>>,
) -> Harness {
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let db_path = state_dir.join("vortex.db");
    let cfg_path = state_dir.join("config.toml");

    let (cfg_mgr_raw, _) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr_raw);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: max_conns,
                max_concurrent_downloads: max_parallel,
                checkpoint_interval_secs: vortex_error::SafeJsUint::saturating_new(
                    checkpoint_secs.max(5),
                ),
                default_download_dir: downloads_dir.to_path_buf(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &db_path,
        &[downloads_dir.to_path_buf()],
        downloads_dir,
        clock.clone(),
        trace,
    )
    .unwrap();

    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let evt_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secret_store = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let audited_sink = AuditedSinkFactory::wrap_default();
    let byte_source: Arc<dyn ByteSource> = custom_source.unwrap_or_else(|| {
        Arc::new(HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap())
    });
    let event_bus = Arc::new(BroadcastEventBus::default());

    let supervisor = EngineSupervisor::start(SupervisorConfig {
        byte_source,
        sink_factory: audited_sink.clone(),
        download_repo: dl_repo.clone(),
        event_repo: evt_repo,
        secret_store,
        platform: Arc::new(StubPlatform::default()),
        config_port: cfg_mgr.clone(),
        event_bus: event_bus.clone(),
        clock,
    });

    Harness {
        supervisor,
        dl_repo,
        cfg_mgr,
        event_bus,
        audited_sink,
    }
}

#[tokio::test]
async fn multi_worker_hybrid_leases_keepalive_priority_scheduler_and_bulkhead_panic_isolation() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();

    // Pure scheduler priority ordering check (`Critical > High > Normal > Low` + FIFO tie-breaker)
    let mut sched = MultiQueueScheduler::new(1);
    let q = QueueId::main_queue();
    let id_first = DownloadId::new();
    let id_low = DownloadId::new();
    let id_crit = DownloadId::new();
    assert_eq!(
        sched.submit(id_first, &q, Priority::Normal, 1_000, false).0,
        SubmitDecision::StartNow
    );
    assert_eq!(
        sched.submit(id_low, &q, Priority::Low, 1_000, false).0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched
            .submit(id_crit, &q, Priority::Critical, 1_000, false)
            .0,
        SubmitDecision::Queued
    );
    assert_eq!(sched.total_active_count(), 1);
    let promoted = sched.remove_download(id_first, 1_000, false);
    assert_eq!(promoted, vec![id_crit]);

    let http = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let panicking_source = Arc::new(PanickingByteSource { inner: http });
    let h = build_harness(&state_dir, &dl_dir, 8, 2, 5, Some(panicking_source)).await;
    let mut sub = h.event_bus.subscribe();

    // Launch Download A (panics inside actor!) AND Download B (6 MiB multi-connection file with SHA-256!)
    let (bad_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!("{}/panic-me", lab.base_url())),
        url_redacted: format!("{}/panic-me", lab.base_url()),
        save_dir: dl_dir.clone(),
        file_name: "crash.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let bad_id = bad_dl.id();
    h.dl_repo.save(&bad_dl, trace).await.unwrap();

    let six_mib: u64 = 6 * 1024 * 1024;
    let expected_hex = deterministic_sha256(99, six_mib);
    let expected_cs = Checksum::new(HashAlgorithm::Sha256, &expected_hex).unwrap();
    let (good_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!("{}/files/{six_mib}?seed=99", lab.base_url())),
        url_redacted: format!("{}/files/{six_mib}?seed=99", lab.base_url()),
        save_dir: dl_dir.clone(),
        file_name: "ubuntu-6mb.iso".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: Some(expected_cs),
        now_ms: 1_001,
        trace_id: trace,
    })
    .unwrap();
    let good_id = good_dl.id();

    h.supervisor
        .start_download(bad_dl, None, trace)
        .await
        .unwrap();
    h.supervisor
        .start_download(good_dl, None, trace)
        .await
        .unwrap();

    let bad_final = wait_for_terminal_state(&h.dl_repo, bad_id, Duration::from_secs(10)).await;
    let good_final = wait_for_terminal_state(&h.dl_repo, good_id, Duration::from_secs(15)).await;

    // Download A isolated to `Failed(VTX-BUG-001)`, while Download B completed 100% with verified SHA-256!
    match bad_final.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::BugInternalIsolated);
        }
        other => panic!("Expected Failed(VTX-BUG-001), got {other:?}"),
    }
    assert_eq!(good_final.state().as_slug(), "completed");
    assert_eq!(
        sha256_file_hex(&dl_dir.join("ubuntu-6mb.iso")),
        expected_hex
    );
    assert!(sub.try_recv().is_ok());

    // Also test non-range (`200 OK`), `chunked` unknown-size, `429 Retry-After` recovery, and `Pause`/`Cancel`!
    let (chunked_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!("{}/chunked/131072?seed=5", lab.base_url())),
        url_redacted: format!("{}/chunked/131072?seed=5", lab.base_url()),
        save_dir: dl_dir.clone(),
        file_name: "streamed.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let cid = chunked_dl.id();
    h.supervisor
        .start_download(chunked_dl, None, trace)
        .await
        .unwrap();
    let chunked_done = wait_for_terminal_state(&h.dl_repo, cid, Duration::from_secs(10)).await;
    assert_eq!(chunked_done.state().as_slug(), "completed");
    assert_eq!(
        sha256_file_hex(&dl_dir.join("streamed.bin")),
        deterministic_sha256(5, 131_072)
    );

    let (rl_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!(
            "{}/rate-limit/65536?seed=11&fail_first=1&retry_after=1",
            lab.base_url()
        )),
        url_redacted: "https://lab/rate-limit".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "ratelimited.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_100,
        trace_id: trace,
    })
    .unwrap();
    let rlid = rl_dl.id();
    h.supervisor
        .start_download(rl_dl, None, trace)
        .await
        .unwrap();
    let rl_done = wait_for_terminal_state(&h.dl_repo, rlid, Duration::from_secs(10)).await;
    assert_eq!(rl_done.state().as_slug(), "completed");

    // Throttled download: test `pause_download`, `resume_download`, `pause_all`, `cancel_download`, and `shutdown_gracefully`
    let (throt_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!(
            "{}/throttled/1048576?bps=262144&seed=3",
            lab.base_url()
        )),
        url_redacted: "https://lab/throttled".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "throttled.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 3_000,
        trace_id: trace,
    })
    .unwrap();
    let tid = throt_dl.id();
    h.supervisor
        .start_download(throt_dl, None, trace)
        .await
        .unwrap();
    let active_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snaps = h.supervisor.active_snapshots().await;
        if snaps
            .iter()
            .any(|s| s.download_id == tid.to_string() && s.state_slug == "downloading")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < active_deadline,
            "Timed out waiting for throttled download {tid} to enter downloading snapshot"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    h.supervisor.pause_download(tid, trace).await.unwrap();
    let paused = h.dl_repo.find(tid, trace).await.unwrap().unwrap();
    assert_eq!(paused.state().as_slug(), "paused");

    h.supervisor.resume_download(tid, trace).await.unwrap();
    let resume_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snaps = h.supervisor.active_snapshots().await;
        if snaps.iter().any(|s| s.download_id == tid.to_string()) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < resume_deadline,
            "Timed out waiting for resumed download {tid} snapshot"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    h.supervisor.pause_all(trace).await.unwrap();
    h.supervisor
        .cancel_download(tid, true, trace)
        .await
        .unwrap();
    let _ = h.cfg_mgr.current();
    h.shutdown(trace).await;
    lab.shutdown();
}

/// **P1-T20 TORTURE SUITE (Part 1 — 100× Abrupt Kills + Mid-Checkpoint `Flush <-> COMMIT` Faults):**
/// Interrupts a multi-connection (`8` workers) seeded download **100 times** across random mid-flight
/// intervals and between `FlushFileBuffers` and `SQLite COMMIT`, resuming from on-disk SQLite + `.vortex`
/// sparse file, and proves **100% SHA-256 integrity** at completion!
#[tokio::test]
async fn torture_100x_abrupt_kills_and_mid_checkpoint_faults_produce_exact_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();

    // 16 MiB file throttled per-TCP-socket so 100 abrupt kill/resume cycles hit active parallel transfers!
    let total_size: u64 = 16 * 1024 * 1024;
    let seed = 2026_u64;
    let expected_sha256 = deterministic_sha256(seed, total_size);
    let url = format!(
        "{}/throttled/{total_size}?bps=2097152&seed={seed}",
        lab.base_url()
    );

    let dl_id = DownloadId::new();
    let (initial_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: dl_id,
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "torture-16mb.bin".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: Some(Checksum::new(HashAlgorithm::Sha256, &expected_sha256).unwrap()),
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();

    let fault_counter = Arc::new(AtomicU32::new(0));
    {
        let h0 = build_harness(&state_dir, &dl_dir, 8, 1, 5, None).await;
        h0.dl_repo.save(&initial_dl, trace).await.unwrap();
        h0.shutdown(trace).await;
    }

    // Execute 100 abrupt crash / failpoint cycles!
    for kill_round in 0..100_u32 {
        let inject_mid_commit_fault = kill_round % 5 == 0;
        #[cfg(feature = "failpoints")]
        let _mid_fp = if inject_mid_commit_fault {
            Some(vortex_engine::failpoints::ScopedFailpoint::arm(
                "engine::mid_checkpoint",
                vortex_engine::failpoints::FailAction::AlwaysError(
                    ErrorCode::DbCorruptOrIncompatible,
                ),
            ))
        } else {
            None
        };

        let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None).await;
        let mut stored = h.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
        if matches!(stored.state(), DownloadState::Completed { .. }) {
            h.shutdown(trace).await;
            break;
        }
        // Simulate Startup Self-Healing reconciling dirty crashed state -> resumable `Paused`
        stored.clear_active_workers();
        let _ = stored.apply(DownloadCommand::Pause, 2_000 + i64::from(kill_round), trace);
        h.dl_repo.save(&stored, trace).await.unwrap();

        let _ = h.supervisor.resume_download(dl_id, trace).await;
        let slice_us = 4_000 + u64::from((kill_round * 733) % 12_000);
        tokio::time::sleep(Duration::from_micros(slice_us)).await;

        if inject_mid_commit_fault {
            // Trigger checkpoint path via pause so the `Flush -> COMMIT` failpoint fires!
            if h.supervisor.pause_download(dl_id, trace).await.is_err() {
                fault_counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        // Abruptly abort all actor tasks WITHOUT graceful checkpoint flush (simulates sudden `kill -9` / power cut!)
        h.abort_abruptly().await;
    }

    #[cfg(feature = "failpoints")]
    assert!(fault_counter.load(Ordering::Relaxed) > 0);
    #[cfg(not(feature = "failpoints"))]
    let _ = fault_counter.load(Ordering::Relaxed);

    // Final clean resume run to 100% completion and SHA-256 verification!
    let h_final = build_harness(&state_dir, &dl_dir, 8, 1, 5, None).await;
    let mut stored = h_final.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
    if !matches!(stored.state(), DownloadState::Completed { .. }) {
        stored.clear_active_workers();
        let _ = stored.apply(DownloadCommand::Pause, 999_000, trace);
        h_final.dl_repo.save(&stored, trace).await.unwrap();
        h_final
            .supervisor
            .resume_download(dl_id, trace)
            .await
            .unwrap();
    }

    let completed = wait_for_terminal_state(&h_final.dl_repo, dl_id, Duration::from_secs(30)).await;
    assert_eq!(completed.state().as_slug(), "completed");
    assert_eq!(
        sha256_file_hex(&dl_dir.join("torture-16mb.bin")),
        expected_sha256
    );
    h_final.shutdown(trace).await;
    lab.shutdown();
}

/// **P1-T20 TORTURE SUITE (Part 2 — Real OS `Child::kill()` = Windows `TerminateProcess` / `kill -9`):**
/// Spawns a real OS child process downloading via 8 parallel workers into an NTFS sparse `.vortex`
/// file, kills the child process mid-flight via `Child::kill()` (`kill -9`), then resumes in the
/// parent process and proves 100% SHA-256 integrity!
#[tokio::test]
async fn real_os_process_kill9_mid_download_resumes_and_matches_sha256() {
    if let Ok(work_dir_str) = std::env::var("VORTEX_KILL9_WORKDIR") {
        let url = std::env::var("VORTEX_KILL9_URL").unwrap();
        let id_str = std::env::var("VORTEX_KILL9_ID").unwrap();
        let work_dir = PathBuf::from(work_dir_str);
        let state_dir = work_dir.join("state");
        let dl_dir = work_dir.join("downloads");
        let dl_id = DownloadId::parse(&id_str).unwrap();
        let trace = TraceId::new();

        let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None).await;
        if let Some(mut existing) = h.dl_repo.find(dl_id, trace).await.unwrap() {
            existing.clear_active_workers();
            let _ = existing.apply(DownloadCommand::Pause, 1_500, trace);
            h.dl_repo.save(&existing, trace).await.unwrap();
            h.supervisor.resume_download(dl_id, trace).await.unwrap();
        } else {
            let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
                id: dl_id,
                resource: Resource::new(url.clone()),
                url_redacted: url,
                save_dir: dl_dir,
                file_name: "kill9-real.bin".to_owned(),
                category_id: CategoryId::default(),
                queue_id: QueueId::main_queue(),
                priority: Priority::High,
                expected_hash: None,
                now_ms: 1_000,
                trace_id: trace,
            })
            .unwrap();
            h.dl_repo.save(&dl, trace).await.unwrap();
            h.supervisor.start_download(dl, None, trace).await.unwrap();
        }
        // Stay alive transferring until parent sends `Child::kill()` (`TerminateProcess`)!
        tokio::time::sleep(Duration::from_secs(30)).await;
        return;
    }

    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let size: u64 = 8 * 1024 * 1024;
    let seed = 777_u64;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/throttled/{size}?bps=524288&seed={seed}", lab.base_url());
    let dl_id = DownloadId::new();
    let current_test_bin = std::env::current_exe().unwrap();

    let vortex_path = dl_dir.join("kill9-real.bin.vortex");
    let final_path = dl_dir.join("kill9-real.bin");

    // Kill real child OS process with `Child::kill()` (`TerminateProcess` / `SIGKILL`) 3 times,
    // waiting deterministically until the child actually opens and streams into `.vortex` first (`C2-041`)!
    for round in 0..3_u32 {
        let mut child = tokio::process::Command::new(&current_test_bin)
            .arg("--exact")
            .arg("real_os_process_kill9_mid_download_resumes_and_matches_sha256")
            .arg("--nocapture")
            .env("VORTEX_KILL9_WORKDIR", dir.path())
            .env("VORTEX_KILL9_URL", &url)
            .env("VORTEX_KILL9_ID", dl_id.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let boot_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !vortex_path.exists() && !final_path.exists() {
            assert!(
                tokio::time::Instant::now() < boot_deadline,
                "Child kill-9 round {round} never created .vortex staging file"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !final_path.exists() {
            tokio::time::sleep(Duration::from_millis(220)).await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    assert!(
        vortex_path.exists() || final_path.exists(),
        "C2-041: child process must have materialized partial or final file before parent resume"
    );

    // Resume in parent process from on-disk SQLite + `.vortex` sparse file and verify SHA-256!
    let trace = TraceId::new();
    let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None).await;
    let mut stored = h.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
    if !matches!(stored.state(), DownloadState::Completed { .. }) {
        stored.clear_active_workers();
        let _ = stored.apply(DownloadCommand::Pause, 5_000, trace);
        h.dl_repo.save(&stored, trace).await.unwrap();
        h.supervisor.resume_download(dl_id, trace).await.unwrap();
    }

    let finished = wait_for_terminal_state(&h.dl_repo, dl_id, Duration::from_secs(25)).await;
    assert_eq!(finished.state().as_slug(), "completed");
    assert_eq!(sha256_file_hex(&final_path), expected_sha);
    h.shutdown(trace).await;
    lab.shutdown();
}

/// Stream that yields one clean `64 KiB` chunk and then panics inside the spawned range worker task.
struct MidTransferPanicStream {
    yielded_first: bool,
    panicked_flag: Arc<AtomicBool>,
}

impl ByteStream for MidTransferPanicStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        if !self.yielded_first {
            self.yielded_first = true;
            return std::task::Poll::Ready(Ok(Some(Bytes::from(vec![0xAB_u8; 64 * 1024]))));
        }
        self.panicked_flag.store(true, Ordering::SeqCst);
        panic!("Simulated mid-transfer panic inside range worker task!");
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: Some(5_000),
            min_rtt_us: Some(5_000),
            ..TransportMetrics::default()
        }
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

/// Mock `ByteSource` that probes cleanly for `"/worker-panic"` and then panics inside the spawned
/// child range worker task, while forwarding all healthy sibling URLs to `HttpByteSource`.
struct WorkerPanicByteSource {
    inner: HttpByteSource,
    worker_panicked: Arc<AtomicBool>,
}

#[async_trait]
impl ByteSource for WorkerPanicByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        if req.url.contains("/worker-panic") {
            let info = ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(4 * 1024 * 1024),
                supports_range: true,
                suggested_filename: Some("worker-panic.bin".to_owned()),
                raw_suggested_filename: Some("worker-panic.bin".to_owned()),
                mime_type: Some("application/octet-stream".to_owned()),
                server_checksum: None,
                validators: ResumeValidators::default(),
                transport_metrics: TransportMetrics {
                    rtt_us: Some(5_000),
                    min_rtt_us: Some(5_000),
                    ..TransportMetrics::default()
                },
            };
            let stream: Box<dyn ByteStream> = Box::new(MidTransferPanicStream {
                yielded_first: false,
                panicked_flag: Arc::clone(&self.worker_panicked),
            });
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: stream,
            });
        }
        self.inner.probe_and_stream(req).await
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        if req.url.contains("/worker-panic") {
            let stream: Box<dyn ByteStream> = Box::new(MidTransferPanicStream {
                yielded_first: false,
                panicked_flag: Arc::clone(&self.worker_panicked),
            });
            return Ok((stream, TransportMetrics::default()));
        }
        self.inner.open_range(req, range).await
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, ttl: Duration) {
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

/// Deterministic fast seeded range stream so peer workers finish `[0, 63 MiB)` rapidly and
/// place the tail lease cleanly inside the `2%` `End-Game Mode` window (`C1-058`, `C2-016`).
struct FastSeededRangeStream {
    seed: u64,
    offset: u64,
    end: u64,
}

impl ByteStream for FastSeededRangeStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        if self.offset >= self.end {
            return std::task::Poll::Ready(Ok(None));
        }
        let take = (self.end - self.offset).min(256 * 1024);
        let chunk = deterministic_bytes(
            self.seed,
            self.offset,
            usize::try_from(take).unwrap_or(256 * 1024),
        );
        self.offset = self.offset.saturating_add(take);
        std::task::Poll::Ready(Ok(Some(Bytes::from(chunk))))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: Some(2_000),
            min_rtt_us: Some(2_000),
            ..TransportMetrics::default()
        }
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

/// Tail straggler stream yielding one `64 KiB` deterministic seeded chunk and then waiting on an
/// event-driven watch channel until the speculative `End-Game` hedge panics and is isolated by
/// `handle_hedge_join_outcome` (`C2-016`), after which the victim finishes cleanly!
struct RecoverableTailStragglerStream {
    seed: u64,
    offset: u64,
    end: u64,
    yielded_first: bool,
    unblock_rx: tokio::sync::watch::Receiver<bool>,
    wait_fut: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

impl ByteStream for RecoverableTailStragglerStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if this.offset >= this.end {
            return std::task::Poll::Ready(Ok(None));
        }
        if !this.yielded_first {
            this.yielded_first = true;
            let take = (this.end - this.offset).min(64 * 1024);
            let chunk = deterministic_bytes(
                this.seed,
                this.offset,
                usize::try_from(take).unwrap_or(64 * 1024),
            );
            this.offset = this.offset.saturating_add(take);
            return std::task::Poll::Ready(Ok(Some(Bytes::from(chunk))));
        }
        if !*this.unblock_rx.borrow() {
            let fut = this.wait_fut.get_or_insert_with(|| {
                let mut rx = this.unblock_rx.clone();
                Box::pin(async move {
                    let _ = rx.wait_for(|&open| open).await;
                })
            });
            if std::future::Future::poll(fut.as_mut(), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.wait_fut = None;
        }
        let take = (this.end - this.offset).min(256 * 1024);
        let chunk = deterministic_bytes(
            this.seed,
            this.offset,
            usize::try_from(take).unwrap_or(256 * 1024),
        );
        this.offset = this.offset.saturating_add(take);
        std::task::Poll::Ready(Ok(Some(Bytes::from(chunk))))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: Some(5_000),
            min_rtt_us: Some(5_000),
            ..TransportMetrics::default()
        }
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

/// Mock `ByteSource` trapping the final `<= 1 MiB` tail inside the `2%` `End-Game` window on a
/// `64 MiB` seeded download, panicking inside the spawned speculative hedge worker, and verifying
/// `C2-016` isolates the hedge panic (`VTX-BUG-001` logged, `active_hedges` decremented) while the
/// victim finishes the download cleanly with 100% exact `SHA-256` and zero overlapping writes!
struct HedgePanicByteSource {
    total_size: u64,
    seed: u64,
    tail_trapped: AtomicBool,
    hedge_panicked: Arc<AtomicBool>,
    unblock_tx: tokio::sync::watch::Sender<bool>,
    unblock_rx: tokio::sync::watch::Receiver<bool>,
}

#[async_trait]
impl ByteSource for HedgePanicByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.total_size),
            supports_range: true,
            suggested_filename: Some("hedge-panic.bin".to_owned()),
            raw_suggested_filename: Some("hedge-panic.bin".to_owned()),
            mime_type: Some("application/octet-stream".to_owned()),
            server_checksum: None,
            validators: ResumeValidators::default(),
            transport_metrics: TransportMetrics {
                rtt_us: Some(2_000),
                min_rtt_us: Some(2_000),
                ..TransportMetrics::default()
            },
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(FastSeededRangeStream {
                seed: self.seed,
                offset: 0,
                end: self.total_size,
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let is_tail = range.end() == self.total_size && range.len() <= 1024 * 1024;
        if is_tail && !self.tail_trapped.swap(true, Ordering::SeqCst) {
            return Ok((
                Box::new(RecoverableTailStragglerStream {
                    seed: self.seed,
                    offset: range.start(),
                    end: range.end(),
                    yielded_first: false,
                    unblock_rx: self.unblock_rx.clone(),
                    wait_fut: None,
                }),
                TransportMetrics {
                    rtt_us: Some(5_000),
                    min_rtt_us: Some(5_000),
                    ..TransportMetrics::default()
                },
            ));
        }
        if is_tail && !self.hedge_panicked.swap(true, Ordering::SeqCst) {
            let tx = self.unblock_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let _ = tx.send(true);
            });
            panic!("Simulated panic inside End-Game hedged race worker!");
        }
        Ok((
            Box::new(FastSeededRangeStream {
                seed: self.seed,
                offset: range.start(),
                end: range.end(),
            }),
            TransportMetrics {
                rtt_us: Some(2_000),
                min_rtt_us: Some(2_000),
                ..TransportMetrics::default()
            },
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

/// Shift #3 Bulkhead Test 1: A panic inside a spawned child range worker (`state.worker_joins`)
/// must immediately isolate the download to `Failed(VTX-BUG-001)` without stalling at `0 B/s`
/// and without harming a concurrent healthy sibling download.
#[tokio::test]
async fn worker_panic_isolated_as_vtx_bug_001_without_stalling_or_harming_sibling() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();

    let http = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let worker_panicked = Arc::new(AtomicBool::new(false));
    let source = Arc::new(WorkerPanicByteSource {
        inner: http,
        worker_panicked: Arc::clone(&worker_panicked),
    });
    let h = build_harness(&state_dir, &dl_dir, 4, 2, 5, Some(source)).await;

    let (panic_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!("{}/worker-panic", lab.base_url())),
        url_redacted: format!("{}/worker-panic", lab.base_url()),
        save_dir: dl_dir.clone(),
        file_name: "worker-panic.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let panic_id = panic_dl.id();
    h.dl_repo.save(&panic_dl, trace).await.unwrap();

    let four_mib: u64 = 4 * 1024 * 1024;
    let expected_hex = deterministic_sha256(42, four_mib);
    let expected_cs = Checksum::new(HashAlgorithm::Sha256, &expected_hex).unwrap();
    let (healthy_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(format!("{}/files/{four_mib}?seed=42", lab.base_url())),
        url_redacted: format!("{}/files/{four_mib}?seed=42", lab.base_url()),
        save_dir: dl_dir.clone(),
        file_name: "healthy-sibling.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: Some(expected_cs),
        now_ms: 1_001,
        trace_id: trace,
    })
    .unwrap();
    let healthy_id = healthy_dl.id();
    h.dl_repo.save(&healthy_dl, trace).await.unwrap();

    h.supervisor
        .start_download(panic_dl, None, trace)
        .await
        .unwrap();
    h.supervisor
        .start_download(healthy_dl, None, trace)
        .await
        .unwrap();

    let (panic_final, healthy_final) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            wait_for_terminal_state(&h.dl_repo, panic_id, Duration::from_secs(5)),
            wait_for_terminal_state(&h.dl_repo, healthy_id, Duration::from_secs(5)),
        )
    })
    .await
    .expect("Both panicking worker download and healthy sibling must terminate within 5s");

    assert!(
        worker_panicked.load(Ordering::SeqCst),
        "Mock worker stream must have triggered its mid-transfer panic"
    );
    match panic_final.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::BugInternalIsolated);
        }
        other => panic!("Expected Failed(VTX-BUG-001), got {other:?}"),
    }
    assert_eq!(healthy_final.state().as_slug(), "completed");
    assert_eq!(
        sha256_file_hex(&dl_dir.join("healthy-sibling.bin")),
        expected_hex
    );
    h.shutdown(trace).await;
    lab.shutdown();
}

/// Shift #3 Bulkhead Test 2 (`C2-016` / `C1-058` / `R2-T07`): A panic inside a speculative
/// `End-Game Mode` hedged race worker (triggered inside the canonical `<= 2%` tail window) must be
/// isolated cleanly in `state.hedge_joins` (`VTX-BUG-001` logged, `active_hedges` decremented)
/// WITHOUT hanging and WITHOUT killing the healthy victim download, finishing with exact `SHA-256`
/// and zero overlapping writes!
#[tokio::test]
async fn hedged_worker_panic_isolated_as_vtx_bug_001_without_hanging() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();

    // 64 MiB file -> canonical 2% End-Game tail window = 1.28 MiB; 1 MiB lease cap guarantees the
    // final `[63 MiB, 64 MiB)` tail lease enters `worth_hedging(...)` deterministically!
    let total_size: u64 = 64 * 1024 * 1024;
    let seed: u64 = 4242;
    let expected_sha = deterministic_sha256(seed, total_size);
    let (unblock_tx, unblock_rx) = tokio::sync::watch::channel(false);
    let hedge_panicked = Arc::new(AtomicBool::new(false));
    let source = Arc::new(HedgePanicByteSource {
        total_size,
        seed,
        tail_trapped: AtomicBool::new(false),
        hedge_panicked: Arc::clone(&hedge_panicked),
        unblock_tx,
        unblock_rx,
    });
    let h = build_harness(&state_dir, &dl_dir, 4, 2, 5, Some(source)).await;

    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://edge.vortex.test/hedge-panic.bin".to_owned()),
        url_redacted: "https://edge.vortex.test/hedge-panic.bin".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "hedge-panic.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    dl.resource_mut().max_chunk_lease_bytes = Some(1024 * 1024);
    let dl_id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();

    h.supervisor.start_download(dl, None, trace).await.unwrap();

    let final_dl = tokio::time::timeout(
        Duration::from_secs(10),
        wait_for_terminal_state(&h.dl_repo, dl_id, Duration::from_secs(10)),
    )
    .await
    .expect("End-Game hedged worker panic must be isolated without hanging");

    assert!(
        hedge_panicked.load(Ordering::SeqCst),
        "End-Game hedged race worker must have fired inside the 2% tail window and panicked"
    );
    assert_eq!(
        final_dl.state().as_slug(),
        "completed",
        "C2-016: speculative hedge panic must be isolated without failing the healthy download"
    );
    assert_eq!(final_dl.downloaded_bytes(), total_size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("hedge-panic.bin")),
        expected_sha
    );
    assert_eq!(
        h.audited_sink.overlapping_bytes(),
        0,
        "C2-016: End-Game hedge isolation must guarantee zero overlapping disk writes"
    );
    h.shutdown(trace).await;
}
