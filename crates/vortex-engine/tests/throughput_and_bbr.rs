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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ConfigPort, DownloadRepository,
    EngineControlPort, EventBus, FileSink, FileSinkFactory, PlatformIntegration, ProbeOutcome,
    ResourceRequest, SidecarMetadata, SleepInhibitorGuard, VolumeSpaceLedger,
};
use vortex_domain::{
    CategoryId, Download, DownloadId, HashAlgorithm, Priority, QueueId, Resource, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

#[derive(Default)]
struct MockPlatform;

#[async_trait]
impl PlatformIntegration for MockPlatform {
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
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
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

/// Thin spy wrapper around `SparseFileSinkFactory` recording exact `write_at` syscall & byte totals.
struct CountingSinkFactory {
    inner: SparseFileSinkFactory,
    total_write_syscalls: Arc<AtomicU64>,
    total_written_bytes: Arc<AtomicU64>,
}

impl CountingSinkFactory {
    fn new() -> Self {
        Self {
            inner: SparseFileSinkFactory::default(),
            total_write_syscalls: Arc::new(AtomicU64::new(0)),
            total_written_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    fn write_syscalls(&self) -> u64 {
        self.total_write_syscalls.load(Ordering::Relaxed)
    }

    fn written_bytes(&self) -> u64 {
        self.total_written_bytes.load(Ordering::Relaxed)
    }
}

struct CountingSink {
    inner: Arc<dyn FileSink>,
    syscalls: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
}

#[async_trait]
impl FileSink for CountingSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        let len = data.len() as u64;
        self.inner.write_at(offset, data, trace_id).await?;
        self.syscalls.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        self.inner.read_at(offset, len, trace_id).await
    }
    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()> {
        self.inner.flush_durable(sidecar, trace_id).await
    }
    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner.flush_durable_concurrent(sidecar, trace_id).await
    }
    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String> {
        self.inner.verify_hash(algorithm, trace_id).await
    }
    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64> {
        self.inner.finalize(final_path, trace_id).await
    }
    fn write_syscall_count(&self) -> u64 {
        self.inner.write_syscall_count()
    }
    fn total_bytes_written(&self) -> u64 {
        self.inner.total_bytes_written()
    }
}

#[async_trait]
impl FileSinkFactory for CountingSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let inner = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(CountingSink {
            inner,
            syscalls: Arc::clone(&self.total_write_syscalls),
            bytes: Arc::clone(&self.total_written_bytes),
        }))
    }
    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        self.inner.space_ledger()
    }
    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        self.inner
            .compute_file_hash(path, algorithm, trace_id)
            .await
    }
    async fn read_existing_slice(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        self.inner
            .read_existing_slice(temp_path, meta_path, offset, len, trace_id)
            .await
    }
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    hex::encode(Sha256::digest(&bytes))
}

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
    let sup = EngineSupervisor::start(
        http.clone(),
        sink_factory,
        repo.clone(),
        ev_repo,
        secrets,
        Arc::new(MockPlatform),
        cfg_mgr.clone(),
        bus,
        clock,
    );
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
    let counting = Arc::new(CountingSinkFactory::new());
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        8,
        false,
        HttpClientConfig::for_local_testing(),
        counting.clone(),
    )
    .await;

    let size: u64 = 64 * 1024 * 1024;
    let seed: u64 = 1701;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/files/{size}?seed={seed}", lab.base_url());
    let trace = TraceId::new();

    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "coalesce-64mb.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    let final_path = dl_dir.join("coalesce-64mb.bin");
    assert_eq!(sha256_file(&final_path), expected_sha);

    let syscalls = counting.write_syscalls();
    let written = counting.written_bytes();
    assert_eq!(written, size);
    assert!(
        syscalls <= 64,
        "Expected <= 64 coalesced WriteFile syscalls for 64 MiB (2 MiB slabs), got {syscalls}"
    );
    let avg_write = written / syscalls.max(1);
    assert!(
        avg_write >= 1_572_864,
        "Expected average write size >= 1.5 MiB, got {avg_write} bytes ({syscalls} syscalls)"
    );

    // Follow-up download on the SAME proven fast host exercises `proven_workers` 0ms parallel burst!
    let burst_size: u64 = 4 * 1024 * 1024;
    let burst_url = format!("{}/files/{burst_size}?seed=1799", lab.base_url());
    let (dl2, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(burst_url.clone()),
        burst_url,
        dl_dir.clone(),
        "proven-burst-4mb.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        2_000,
        trace,
    )
    .unwrap();
    let id2 = dl2.id();
    repo.save(&dl2, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    assert_eq!(done2.downloaded_bytes(), burst_size);
    assert_eq!(
        sha256_file(&dl_dir.join("proven-burst-4mb.bin")),
        deterministic_sha256(1799, burst_size)
    );

    // Non-range `3 MiB` file exercises `>= 2 MiB` coalesced slab flush in the sequential path!
    let seq_size: u64 = 3 * 1024 * 1024;
    let seq_url = format!("{}/no-range/{seq_size}?seed=1798", lab.base_url());
    let (dl3, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(seq_url.clone()),
        seq_url,
        dl_dir.clone(),
        "non-range-3mb.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        3_000,
        trace,
    )
    .unwrap();
    let id3 = dl3.id();
    repo.save(&dl3, trace).await.unwrap();
    sup.start_download(dl3, None, trace).await.unwrap();
    let done3 = wait_download_state(&repo, id3, |s| s == "completed").await;
    assert_eq!(done3.downloaded_bytes(), seq_size);
    assert_eq!(
        sha256_file(&dl_dir.join("non-range-3mb.bin")),
        deterministic_sha256(1798, seq_size)
    );

    let _ = sup.shutdown_gracefully(trace).await;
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

    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "transient-reset.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file(&dl_dir.join("transient-reset.bin")),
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

    let _ = sup.shutdown_gracefully(trace).await;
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

    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "bbr-autoscale.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(sha256_file(&dl_dir.join("bbr-autoscale.bin")), expected_sha);

    let stats = lab.telemetry();
    assert!(
        stats.per_conn_cap_peak_streams >= 4,
        "expected BBR/Gradient2 to scale concurrency above initial 2 (peak observed={})",
        stats.per_conn_cap_peak_streams
    );

    // Follow-up download on the SAME proven fast host exercises `proven_workers` 0ms parallel burst!
    let burst_size: u64 = 4 * 1024 * 1024;
    let burst_url = format!("{}/files/{burst_size}?seed=1797", lab.base_url());
    let (dl2, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(burst_url.clone()),
        burst_url,
        dl_dir.clone(),
        "bbr-proven-burst.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        2_000,
        trace,
    )
    .unwrap();
    let id2 = dl2.id();
    repo.save(&dl2, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    assert_eq!(done2.downloaded_bytes(), burst_size);
    assert_eq!(
        sha256_file(&dl_dir.join("bbr-proven-burst.bin")),
        deterministic_sha256(1797, burst_size)
    );

    let _ = sup.shutdown_gracefully(trace).await;
    lab.shutdown();
}

#[tokio::test]
async fn endgame_hedged_request_rescues_slow_tail_straggler_with_exact_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, _, dl_dir) = build_test_harness(
        dir.path(),
        8,
        false,
        HttpClientConfig::for_local_testing(),
        sink_factory,
    )
    .await;

    // 16 MiB across 8 workers (`6 MiB/s` fast workers): final `<= 2 MiB` tail is throttled to
    // `16 KiB/s` (~128s alone!). End-Game Mode detects the slow straggler and rescues it via Hedged Request!
    let size: u64 = 16 * 1024 * 1024;
    let seed: u64 = 1704;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!(
        "{}/tail-straggler/{size}?id=hedge-1&bps=6291456&seed={seed}",
        lab.base_url()
    );
    let trace = TraceId::new();

    let t0 = Instant::now();
    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "tail-straggler.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    let elapsed = t0.elapsed();
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file(&dl_dir.join("tail-straggler.bin")),
        expected_sha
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
        "expected End-Game hedge to finish well under 10s (instead of 128s straggler), took {elapsed:?}"
    );

    let _ = sup.shutdown_gracefully(trace).await;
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
    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.clone(),
        "http2-16mb.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(sha256_file(&dl_dir.join("http2-16mb.bin")), expected_sha);

    let _ = sup.shutdown_gracefully(trace).await;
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

    let (dl1, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url1.clone()),
        url1,
        dl_dir.clone(),
        "rate-limit-a.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let (dl2, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url2.clone()),
        url2,
        dl_dir.clone(),
        "rate-limit-b.bin".to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_001,
        trace,
    )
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
    let t_reload = Instant::now();

    let done1 = wait_download_state(&repo, id1, |s| s == "completed").await;
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    let elapsed_after_reload = t_reload.elapsed();

    assert_eq!(done1.downloaded_bytes(), file_size);
    assert_eq!(done2.downloaded_bytes(), file_size);
    assert_eq!(sha256_file(&dl_dir.join("rate-limit-a.bin")), expected_sha1);
    assert_eq!(sha256_file(&dl_dir.join("rate-limit-b.bin")), expected_sha2);

    // Aggregate throughput across both concurrent downloads must stay within ±10% of `2 MiB/s`
    let total_bytes = (file_size * 2) as f64;
    let measured_bps = total_bytes / elapsed_after_reload.as_secs_f64();
    let target_f = target_bps as f64;
    let min_allowed = target_f * 0.90;
    let max_allowed = target_f * 1.10;
    assert!(
        measured_bps >= min_allowed && measured_bps <= max_allowed,
        "expected aggregate throttled rate within ±10% of {target_bps} B/s ({min_allowed:.0}..={max_allowed:.0}), got {measured_bps:.0} B/s over {elapsed_after_reload:?}"
    );
    assert_eq!(
        sup.bbr_saturation_rollbacks(),
        0,
        "user-throttled downloads must trigger 0 BBRv3 ProbeSaturationRollbacks"
    );

    let _ = sup.shutdown_gracefully(trace).await;
    lab.shutdown();
}
