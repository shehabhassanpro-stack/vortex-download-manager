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
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
    DownloadRepository, EngineControlPort, EventBus, PlatformIntegration, ProbeOutcome,
    ResourceInfo, ResourceRequest, SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Download, DownloadCommand, DownloadId, DownloadState,
    HashAlgorithm, Priority, QueueId, Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{
    BroadcastEventBus, EngineSupervisor, MidCheckpointHook, PriorityQueueScheduler,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::{SparseFileSinkFactory, apply_mark_of_the_web_and_av_scan};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

struct TestPlatform;

#[async_trait]
impl PlatformIntegration for TestPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }

    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
    }

    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        apply_mark_of_the_web_and_av_scan(file_path, source_url, referrer_url, trace_id).await
    }

    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(vec![])
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        vec![]
    }

    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        None
    }
    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<std::path::PathBuf>> {
        Ok(None)
    }
    fn reveal_in_file_manager(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_file_safely(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_url_in_browser(&self, _url: &str, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }
    fn read_clipboard_unprotected_text(
        &self,
        _max_utf16_units: usize,
    ) -> Option<vortex_observability::SecretString> {
        None
    }
}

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

fn sha256_file_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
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
}

async fn build_harness(
    state_dir: &Path,
    downloads_dir: &Path,
    max_conns: u8,
    max_parallel: u8,
    checkpoint_secs: u64,
    custom_source: Option<Arc<dyn ByteSource>>,
    mid_hook: Option<MidCheckpointHook>,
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
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let byte_source: Arc<dyn ByteSource> = custom_source.unwrap_or_else(|| {
        Arc::new(HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap())
    });
    let event_bus = Arc::new(BroadcastEventBus::default());

    let supervisor = EngineSupervisor::start(
        byte_source,
        sink_factory,
        dl_repo.clone(),
        evt_repo,
        secret_store,
        Arc::new(TestPlatform),
        cfg_mgr.clone(),
        event_bus.clone(),
        clock,
        mid_hook,
    );

    Harness {
        supervisor,
        dl_repo,
        cfg_mgr,
        event_bus,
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
    let mut sched = PriorityQueueScheduler::new(1);
    let id_first = DownloadId::new();
    let id_low = DownloadId::new();
    let id_crit = DownloadId::new();
    assert!(sched.try_acquire_or_enqueue(id_first, Priority::Normal));
    assert!(!sched.try_acquire_or_enqueue(id_low, Priority::Low));
    assert!(!sched.try_acquire_or_enqueue(id_crit, Priority::Critical));
    assert_eq!(sched.active_count(), 1);
    let promoted = sched.release_and_promote(id_first);
    assert_eq!(promoted, vec![id_crit]);

    let http = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let panicking_source = Arc::new(PanickingByteSource { inner: http });
    let h = build_harness(&state_dir, &dl_dir, 8, 2, 5, Some(panicking_source), None).await;
    let mut sub = h.event_bus.subscribe();

    // Launch Download A (panics inside actor!) AND Download B (6 MiB multi-connection file with SHA-256!)
    let (bad_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!("{}/panic-me", lab.base_url())),
        format!("{}/panic-me", lab.base_url()),
        dl_dir.clone(),
        "crash.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let bad_id = bad_dl.id();
    h.dl_repo.save(&bad_dl, trace).await.unwrap();

    let six_mib: u64 = 6 * 1024 * 1024;
    let expected_hex = deterministic_sha256(99, six_mib);
    let expected_cs = Checksum::new(HashAlgorithm::Sha256, &expected_hex).unwrap();
    let (good_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!("{}/files/{six_mib}?seed=99", lab.base_url())),
        format!("{}/files/{six_mib}?seed=99", lab.base_url()),
        dl_dir.clone(),
        "ubuntu-6mb.iso".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::High,
        Some(expected_cs),
        1_001,
        trace,
    )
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
    let (chunked_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!("{}/chunked/131072?seed=5", lab.base_url())),
        format!("{}/chunked/131072?seed=5", lab.base_url()),
        dl_dir.clone(),
        "streamed.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        2_000,
        trace,
    )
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

    let (rl_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!(
            "{}/rate-limit/65536?seed=11&fail_first=1&retry_after=1",
            lab.base_url()
        )),
        "https://lab/rate-limit".to_owned(),
        dl_dir.clone(),
        "ratelimited.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        2_100,
        trace,
    )
    .unwrap();
    let rlid = rl_dl.id();
    h.supervisor
        .start_download(rl_dl, None, trace)
        .await
        .unwrap();
    let rl_done = wait_for_terminal_state(&h.dl_repo, rlid, Duration::from_secs(10)).await;
    assert_eq!(rl_done.state().as_slug(), "completed");

    // Throttled download: test `pause_download`, `resume_download`, `pause_all`, `cancel_download`, and `shutdown_gracefully`
    let (throt_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!(
            "{}/throttled/1048576?bps=262144&seed=3",
            lab.base_url()
        )),
        "https://lab/throttled".to_owned(),
        dl_dir.clone(),
        "throttled.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        3_000,
        trace,
    )
    .unwrap();
    let tid = throt_dl.id();
    h.supervisor
        .start_download(throt_dl, None, trace)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    let _snaps = h.supervisor.active_snapshots().await;
    h.supervisor.pause_download(tid, trace).await.unwrap();
    let paused = h.dl_repo.find(tid, trace).await.unwrap().unwrap();
    assert_eq!(paused.state().as_slug(), "paused");

    h.supervisor.resume_download(tid, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    h.supervisor.pause_all(trace).await.unwrap();
    h.supervisor
        .cancel_download(tid, true, trace)
        .await
        .unwrap();
    let _ = h.cfg_mgr.current();
    h.supervisor.shutdown_gracefully(trace).await.unwrap();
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
    let (initial_dl, _) = Download::new_pending(
        dl_id,
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "torture-16mb.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::High,
        Some(Checksum::new(HashAlgorithm::Sha256, &expected_sha256).unwrap()),
        1_000,
        trace,
    )
    .unwrap();

    let fault_counter = Arc::new(AtomicU32::new(0));
    {
        let h0 = build_harness(&state_dir, &dl_dir, 8, 1, 5, None, None).await;
        h0.dl_repo.save(&initial_dl, trace).await.unwrap();
    }

    // Execute 100 abrupt crash / failpoint cycles!
    for kill_round in 0..100_u32 {
        let inject_mid_commit_fault = kill_round % 5 == 0;
        let fc = Arc::clone(&fault_counter);
        let hook: Option<MidCheckpointHook> = if inject_mid_commit_fault {
            Some(Arc::new(move || {
                fc.fetch_add(1, Ordering::Relaxed);
                Err(VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    TraceId::new(),
                    "Simulated power loss right AFTER FlushFileBuffers and BEFORE SQLite COMMIT",
                ))
            }))
        } else {
            None
        };

        let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None, hook).await;
        let mut stored = h.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
        if matches!(stored.state(), DownloadState::Completed { .. }) {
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
            let _ = h.supervisor.pause_download(dl_id, trace).await;
        }
        // Abruptly abort all actor tasks WITHOUT graceful checkpoint flush (simulates sudden `kill -9` / power cut!)
        h.supervisor.abort_abruptly().await;
        drop(h);
    }

    assert!(fault_counter.load(Ordering::Relaxed) > 0);

    // Final clean resume run to 100% completion and SHA-256 verification!
    let h_final = build_harness(&state_dir, &dl_dir, 8, 1, 5, None, None).await;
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
    h_final.supervisor.shutdown_gracefully(trace).await.unwrap();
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

        let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None, None).await;
        if let Some(mut existing) = h.dl_repo.find(dl_id, trace).await.unwrap() {
            existing.clear_active_workers();
            let _ = existing.apply(DownloadCommand::Pause, 1_500, trace);
            h.dl_repo.save(&existing, trace).await.unwrap();
            h.supervisor.resume_download(dl_id, trace).await.unwrap();
        } else {
            let (dl, _) = Download::new_pending(
                dl_id,
                Resource::new(url.clone()),
                url,
                dl_dir,
                "kill9-real.bin".to_owned(),
                CategoryId::default(),
                QueueId::main_queue(),
                Priority::High,
                None,
                1_000,
                trace,
            )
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

    // Kill real child OS process with `Child::kill()` (`TerminateProcess` / `SIGKILL`) 3 times!
    for _ in 0..3 {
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

        tokio::time::sleep(Duration::from_millis(280)).await;
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    // Resume in parent process from on-disk SQLite + `.vortex` sparse file and verify SHA-256!
    let trace = TraceId::new();
    let h = build_harness(&state_dir, &dl_dir, 8, 1, 5, None, None).await;
    let mut stored = h.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
    if !matches!(stored.state(), DownloadState::Completed { .. }) {
        stored.clear_active_workers();
        let _ = stored.apply(DownloadCommand::Pause, 5_000, trace);
        h.dl_repo.save(&stored, trace).await.unwrap();
        h.supervisor.resume_download(dl_id, trace).await.unwrap();
    }

    let finished = wait_for_terminal_state(&h.dl_repo, dl_id, Duration::from_secs(25)).await;
    assert_eq!(finished.state().as_slug(), "completed");
    assert_eq!(
        sha256_file_hex(&dl_dir.join("kill9-real.bin")),
        expected_sha
    );
    h.supervisor.shutdown_gracefully(trace).await.unwrap();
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

/// Stream that yields one `64 KiB` chunk (letting Wave 1 launch peers) and then stalls indefinitely
/// so `End-Game Mode` launches a hedged race worker to rescue it.
struct StragglerStallStream {
    yielded_first: bool,
}

impl ByteStream for StragglerStallStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        if !self.yielded_first {
            self.yielded_first = true;
            return std::task::Poll::Ready(Ok(Some(Bytes::from(vec![0xCD_u8; 64 * 1024]))));
        }
        std::task::Poll::Pending
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: Some(10_000),
            min_rtt_us: Some(10_000),
            ..TransportMetrics::default()
        }
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

/// Fast in-memory range stream so peer workers finish the tail quickly and trigger `End-Game Mode`.
struct FastInMemoryRangeStream {
    remaining: u64,
}

impl ByteStream for FastInMemoryRangeStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        if self.remaining == 0 {
            return std::task::Poll::Ready(Ok(None));
        }
        let take = self.remaining.min(256 * 1024);
        self.remaining -= take;
        #[allow(clippy::cast_possible_truncation)]
        std::task::Poll::Ready(Ok(Some(Bytes::from(vec![0xEF_u8; take as usize]))))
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

/// Mock `ByteSource` whose Worker #1 stalls at byte `65_536` while peer workers complete the tail
/// rapidly; when `End-Game Mode` spawns a hedged race worker at `start == 65_536`, it panics!
struct HedgePanicByteSource {
    total_size: u64,
    hedge_panicked: Arc<AtomicBool>,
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
                rtt_us: Some(5_000),
                min_rtt_us: Some(5_000),
                ..TransportMetrics::default()
            },
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(StragglerStallStream {
                yielded_first: false,
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        // Worker #1 owns `[0, lease_end)` and stalls after `64 KiB`; ONLY the End-Game hedged race
        // worker requests `range.start() == 65_536`!
        if range.start() == 64 * 1024 {
            self.hedge_panicked.store(true, Ordering::SeqCst);
            panic!("Simulated panic inside End-Game hedged race worker!");
        }
        Ok((
            Box::new(FastInMemoryRangeStream {
                remaining: range.len(),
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
    let h = build_harness(&state_dir, &dl_dir, 4, 2, 5, Some(source), None).await;

    let (panic_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!("{}/worker-panic", lab.base_url())),
        format!("{}/worker-panic", lab.base_url()),
        dl_dir.clone(),
        "worker-panic.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let panic_id = panic_dl.id();
    h.dl_repo.save(&panic_dl, trace).await.unwrap();

    let four_mib: u64 = 4 * 1024 * 1024;
    let expected_hex = deterministic_sha256(42, four_mib);
    let expected_cs = Checksum::new(HashAlgorithm::Sha256, &expected_hex).unwrap();
    let (healthy_dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(format!("{}/files/{four_mib}?seed=42", lab.base_url())),
        format!("{}/files/{four_mib}?seed=42", lab.base_url()),
        dl_dir.clone(),
        "healthy-sibling.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::High,
        Some(expected_cs),
        1_001,
        trace,
    )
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
    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}

/// Shift #3 Bulkhead Test 2: A panic inside an `End-Game Mode` hedged race worker must immediately
/// isolate the download to `Failed(VTX-BUG-001)` without hanging on `active_hedges > 0`.
#[tokio::test]
async fn hedged_worker_panic_isolated_as_vtx_bug_001_without_hanging() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();

    let hedge_panicked = Arc::new(AtomicBool::new(false));
    let source = Arc::new(HedgePanicByteSource {
        total_size: 4 * 1024 * 1024,
        hedge_panicked: Arc::clone(&hedge_panicked),
    });
    let h = build_harness(&state_dir, &dl_dir, 4, 2, 5, Some(source), None).await;

    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new("https://edge.vortex.test/hedge-panic.bin".to_owned()),
        "https://edge.vortex.test/hedge-panic.bin".to_owned(),
        dl_dir.clone(),
        "hedge-panic.bin".to_owned(),
        CategoryId::default(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let dl_id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();

    h.supervisor.start_download(dl, None, trace).await.unwrap();

    let final_dl = tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_terminal_state(&h.dl_repo, dl_id, Duration::from_secs(5)),
    )
    .await
    .expect("End-Game hedged worker panic must terminate promptly within 5s");

    assert!(
        hedge_panicked.load(Ordering::SeqCst),
        "End-Game hedged race worker must have triggered its panic"
    );
    match final_dl.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::BugInternalIsolated);
        }
        other => panic!("Expected Failed(VTX-BUG-001), got {other:?}"),
    }
    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}
