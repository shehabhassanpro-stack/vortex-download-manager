//! Phase 1.8 Integration & Stability Tests (`P1.8-T09` / `Steady-Line-Rate-And-Zero-Stall-Spec.md` `V1`–`V6`):
//! - `V1`: Steady Line-Rate on `/aggregate-cap` (`CV < 8%`, `p10/p50 >= 0.88`, `100% SHA-256`)
//! - `V2`: Zero-Stall Epoch-Snapshot Non-Blocking Background Checkpointer (`400ms` slow `FlushFileBuffers`
//!   never blocks concurrent `write_at` or `ProgressBatch` ticks, `ADR-008` 100% intact)
//! - `V3`: Per-Worker Double-Buffered Async Write Pipeline (`peak_inflight == 2`, zero byte re-fetch)
//! - `V4`: `HTTP/2 85%` Lookahead Stream Prefetch (`h2_peak_streams >= 3` with 2 workers, `0ms` gap)
//! - `V5`: Live Slow-Edge IP Quarantine (`< 25%` of peer median for `>= 4s` triggers `report_slow_peer`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppEvent, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream,
    ConfigPort, DownloadRepository, EngineControlPort, EventBus, FileSink, FileSinkFactory,
    PlatformIntegration, ProbeOutcome, ResourceRequest, SidecarMetadata, SleepInhibitorGuard,
    TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Download, DownloadId, HashAlgorithm, Priority, QueueId, Resource,
    SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor};
use vortex_error::TraceId;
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
    ) -> AppResult<Option<PathBuf>> {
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

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read finalized file");
    hex::encode(Sha256::digest(&bytes))
}

async fn setup_harness(
    dir: &Path,
    mut cfg: AppConfig,
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
) -> (
    Arc<EngineSupervisor>,
    Arc<SqliteDownloadRepository>,
    Arc<BroadcastEventBus>,
    PathBuf,
) {
    let dl_dir = dir.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    cfg.default_download_dir = dl_dir.clone();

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
    cfg_mgr.update(cfg, trace).await.unwrap();

    let bus = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(
        byte_source,
        sink_factory,
        repo.clone(),
        ev_repo,
        secrets,
        Arc::new(MockPlatform),
        cfg_mgr,
        bus.clone() as Arc<dyn EventBus>,
        clock,
    );
    (sup, repo, bus, dl_dir)
}

async fn wait_completed(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    timeout: Duration,
) -> Download {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(dl)) = repo.find(id, TraceId::new()).await {
            if matches!(dl.state(), vortex_domain::DownloadState::Completed { .. }) {
                return dl;
            }
            if matches!(
                dl.state(),
                vortex_domain::DownloadState::Failed { .. }
                    | vortex_domain::DownloadState::NeedsAttention { .. }
            ) {
                panic!("Download ended unexpectedly in {:?}", dl.state());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let last = repo.find(id, TraceId::new()).await.ok().flatten();
    panic!(
        "Timed out waiting for download {id} to complete; last={:?}",
        last.map(|d| d.state().clone())
    );
}

fn new_test_download(url: String, dl_dir: &Path, filename: &str, trace: TraceId) -> Download {
    let (dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(url.clone()),
        url,
        dl_dir.to_path_buf(),
        filename.to_owned(),
        CategoryId::compressed(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_764_250_000_000,
        trace,
    )
    .unwrap();
    dl
}

// ============================================================================
// V1: Steady Line-Rate (`CV < 8%`, `p10/p50 >= 0.88`, `100% SHA-256`)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v1_steady_line_rate_cv_under_8_percent_on_aggregate_cap() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();

    let cap_bps: u64 = 10 * 1024 * 1024; // 10 MiB/s shared line pipe
    let file_size: u64 = 70 * 1024 * 1024; // ~7.0s steady transfer (crosses 5s non-blocking checkpoint!)
    let url = format!(
        "{}/aggregate-cap/{cap_bps}/{file_size}?seed=181",
        lab.base_url()
    );

    let cfg = AppConfig {
        max_connections_per_download: 8,
        auto_scale_connections: true,
        checkpoint_interval_secs: vortex_error::SafeJsUint::from(5_u32), // Valid minimum (5..=120); fires mid-transfer!
        ..AppConfig::default()
    };

    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> =
        Arc::new(HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap());
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, bus, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let mut ev_rx = bus.subscribe();
    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "steady_line.bin", trace);
    let id = dl.id();
    let id_str = id.to_string();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let start_t = Instant::now();
    let mut steady_samples: Vec<f64> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        if let Ok(Ok(AppEvent::ProgressBatch(batch))) =
            tokio::time::timeout(Duration::from_millis(150), ev_rx.recv()).await
        {
            for snap in batch {
                if snap.download_id == id_str && snap.state_slug == "downloading" {
                    let elapsed_s = start_t.elapsed().as_secs_f64();
                    let pct = snap.total_size.map_or(0.0, |t| {
                        (snap.downloaded_bytes.get() as f64) / (t.get().max(1) as f64)
                    });
                    // Collect steady-state samples after 2.2s warmup & before final 10% tail ramp-down
                    if elapsed_s >= 2.2 && pct < 0.90 && snap.speed_fast_bps > 0.0 {
                        steady_samples.push(snap.speed_fast_bps);
                    }
                }
            }
        }
        if let Ok(Some(cur)) = repo.find(id, TraceId::new()).await
            && matches!(cur.state(), vortex_domain::DownloadState::Completed { .. })
        {
            break;
        }
    }

    let done = wait_completed(&repo, id, Duration::from_secs(5)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(181, file_size)
    );
    assert!(
        steady_samples.len() >= 10,
        "expected >= 10 steady samples, got {}",
        steady_samples.len()
    );

    let mean = steady_samples.iter().sum::<f64>() / (steady_samples.len() as f64);
    let variance = steady_samples
        .iter()
        .map(|&v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / (steady_samples.len() as f64);
    let cv = variance.sqrt() / mean.max(1.0);

    steady_samples.sort_by(f64::total_cmp);
    let p10 = steady_samples
        .get((steady_samples.len() * 10) / 100)
        .copied()
        .unwrap();
    let p50 = steady_samples
        .get(steady_samples.len() / 2)
        .copied()
        .unwrap();
    let p10_over_p50 = p10 / p50.max(1.0);

    assert!(
        mean >= (cap_bps as f64) * 0.78,
        "steady mean ({mean:.0} B/s) should track shared 10 MiB/s pipe"
    );
    assert!(
        cv < 0.08,
        "steady-state speed CV must be < 8%, got {:.2}% (mean={mean:.0}, p10={p10:.0}, p50={p50:.0})",
        cv * 100.0
    );
    assert!(
        p10_over_p50 >= 0.88,
        "p10/p50 stability ratio must be >= 0.88, got {p10_over_p50:.3} (p10={p10:.0}, p50={p50:.0})"
    );
}

// ============================================================================
// V2: Non-Blocking Epoch-Snapshot Checkpointer (`0ms` stall during 400ms flush)
// ============================================================================

struct SlowFlushSpyFactory {
    inner: SparseFileSinkFactory,
    flush_delay: Duration,
    flush_in_progress: Arc<AtomicBool>,
    concurrent_flush_calls: Arc<AtomicU64>,
    writes_during_flush: Arc<AtomicU64>,
}

struct SlowFlushSpySink {
    inner: Arc<dyn FileSink>,
    flush_delay: Duration,
    flush_in_progress: Arc<AtomicBool>,
    concurrent_flush_calls: Arc<AtomicU64>,
    writes_during_flush: Arc<AtomicU64>,
}

#[async_trait]
impl FileSink for SlowFlushSpySink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        if self.flush_in_progress.load(Ordering::Acquire) {
            self.writes_during_flush.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.write_at(offset, data, trace_id).await
    }
    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()> {
        self.inner.flush_durable(sidecar, trace_id).await
    }
    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.concurrent_flush_calls.fetch_add(1, Ordering::Relaxed);
        self.flush_in_progress.store(true, Ordering::Release);
        tokio::time::sleep(self.flush_delay).await;
        let res = self.inner.flush_durable_concurrent(sidecar, trace_id).await;
        self.flush_in_progress.store(false, Ordering::Release);
        res
    }
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        self.inner.read_at(offset, len, trace_id).await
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
impl FileSinkFactory for SlowFlushSpyFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let inner = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(SlowFlushSpySink {
            inner,
            flush_delay: self.flush_delay,
            flush_in_progress: Arc::clone(&self.flush_in_progress),
            concurrent_flush_calls: Arc::clone(&self.concurrent_flush_calls),
            writes_during_flush: Arc::clone(&self.writes_during_flush),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_non_blocking_checkpoint_zero_stall_during_400ms_slow_flush() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();

    let cap_bps: u64 = 6 * 1024 * 1024;
    let file_size: u64 = 42 * 1024 * 1024; // ~7.0s transfer (crosses 5s background checkpoint with 12 MiB still flowing!)
    let url = format!(
        "{}/aggregate-cap/{cap_bps}/{file_size}?seed=182",
        lab.base_url()
    );

    let flush_calls = Arc::new(AtomicU64::new(0));
    let writes_during = Arc::new(AtomicU64::new(0));
    let sink_factory = Arc::new(SlowFlushSpyFactory {
        inner: SparseFileSinkFactory::default(),
        flush_delay: Duration::from_millis(400),
        flush_in_progress: Arc::new(AtomicBool::new(false)),
        concurrent_flush_calls: Arc::clone(&flush_calls),
        writes_during_flush: Arc::clone(&writes_during),
    });

    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        checkpoint_interval_secs: vortex_error::SafeJsUint::from(5_u32), // Valid minimum (5..=120); fires at t=5s while workers stream!
        ..AppConfig::default()
    };

    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> =
        Arc::new(HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap());
    let (sup, repo, bus, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let mut ev_rx = bus.subscribe();
    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "zero_stall_cp.bin", trace);
    let id = dl.id();
    let id_str = id.to_string();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    // Verify `ProgressBatch` continues receiving fresh advancing `downloaded_bytes` ticks even
    // while `flush_durable_concurrent` sleeps 400ms!
    let mut last_tick = Instant::now();
    let mut max_gap_ms: u128 = 0;
    let mut saw_first = false;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(Ok(AppEvent::ProgressBatch(batch))) =
            tokio::time::timeout(Duration::from_millis(250), ev_rx.recv()).await
        {
            for snap in batch {
                if snap.download_id == id_str
                    && snap.state_slug == "downloading"
                    && snap.downloaded_bytes.get() > 0
                {
                    if saw_first {
                        let gap = last_tick.elapsed().as_millis();
                        if gap > max_gap_ms {
                            max_gap_ms = gap;
                        }
                    }
                    saw_first = true;
                    last_tick = Instant::now();
                }
            }
        }
        if let Ok(Some(cur)) = repo.find(id, TraceId::new()).await
            && matches!(cur.state(), vortex_domain::DownloadState::Completed { .. })
        {
            break;
        }
    }

    let done = wait_completed(&repo, id, Duration::from_secs(10)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(182, file_size)
    );
    assert!(
        flush_calls.load(Ordering::Relaxed) >= 1,
        "expected >= 1 background flush_durable_concurrent call"
    );
    assert!(
        writes_during.load(Ordering::Relaxed) >= 2,
        "expected parallel write_at calls to proceed right through 400ms FlushFileBuffers, got {}",
        writes_during.load(Ordering::Relaxed)
    );
    assert!(
        max_gap_ms < 350,
        "DownloadActor progress ticks stalled for {max_gap_ms}ms during 400ms flush!"
    );
}

// ============================================================================
// V3: Per-Worker Double-Buffered Async Write Pipeline (`peak_inflight == 2`)
// ============================================================================

struct DelayedWriteSpyFactory {
    inner: SparseFileSinkFactory,
    write_delay: Duration,
    current_inflight: Arc<AtomicUsize>,
    peak_inflight: Arc<AtomicUsize>,
    total_written_bytes: Arc<AtomicU64>,
}

struct DelayedWriteSpySink {
    inner: Arc<dyn FileSink>,
    write_delay: Duration,
    current_inflight: Arc<AtomicUsize>,
    peak_inflight: Arc<AtomicUsize>,
    total_written_bytes: Arc<AtomicU64>,
}

#[async_trait]
impl FileSink for DelayedWriteSpySink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        let len = data.len() as u64;
        let now_in = self.current_inflight.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.peak_inflight.fetch_max(now_in, Ordering::AcqRel);
        tokio::time::sleep(self.write_delay).await;
        let res = self.inner.write_at(offset, data, trace_id).await;
        self.current_inflight.fetch_sub(1, Ordering::AcqRel);
        if res.is_ok() {
            self.total_written_bytes.fetch_add(len, Ordering::Relaxed);
        }
        res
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
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        self.inner.read_at(offset, len, trace_id).await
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
impl FileSinkFactory for DelayedWriteSpyFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let inner = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(DelayedWriteSpySink {
            inner,
            write_delay: self.write_delay,
            current_inflight: Arc::clone(&self.current_inflight),
            peak_inflight: Arc::clone(&self.peak_inflight),
            total_written_bytes: Arc::clone(&self.total_written_bytes),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v3_double_buffered_async_write_pipeline_overlaps_two_slabs_per_worker() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();

    let file_size: u64 = 16 * 1024 * 1024; // 8 x 2 MiB slabs on 1 worker
    let url = format!("{}/files/{file_size}?seed=183", lab.base_url());

    let peak_inflight = Arc::new(AtomicUsize::new(0));
    let total_written = Arc::new(AtomicU64::new(0));
    let sink_factory = Arc::new(DelayedWriteSpyFactory {
        inner: SparseFileSinkFactory::default(),
        write_delay: Duration::from_millis(60),
        current_inflight: Arc::new(AtomicUsize::new(0)),
        peak_inflight: Arc::clone(&peak_inflight),
        total_written_bytes: Arc::clone(&total_written),
    });

    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        ..AppConfig::default()
    };

    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> =
        Arc::new(HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap());
    let (sup, repo, _, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "double_buffered.bin", trace);
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_completed(&repo, id, Duration::from_secs(15)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(183, file_size)
    );
    assert_eq!(
        peak_inflight.load(Ordering::Acquire),
        2,
        "single worker must overlap exactly MAX_INFLIGHT_WRITES_PER_WORKER=2 writes!"
    );
    assert_eq!(
        total_written.load(Ordering::Relaxed),
        file_size,
        "double-buffered lease handoff must never re-fetch or double-write bytes!"
    );
}

// ============================================================================
// V4: HTTP/2 `85%` Lookahead Stream Prefetch (`h2_peak_streams >= 3`, `0ms` gap)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v4_http2_85_percent_lookahead_prefetch_opens_next_stream_before_eof() {
    let lab = TestLabServer::spawn_h2().await.unwrap();
    let dir = tempdir().unwrap();

    // 32 MiB over H2 with 2 workers at 6 MiB/s per stream:
    // W1 holds continuous probe [0, 16 MiB), W2 steals [16, 32 MiB) with Lease #1 = 4 MiB ([16, 20 MiB)).
    // At 85% of [16, 20 MiB), W2 lookahead-prefetches [20, 32 MiB) on the SAME H2 connection while
    // W1 and W2's Lease #1 are STILL active -> `h2_peak_streams >= 3`!
    let file_size: u64 = 32 * 1024 * 1024;
    let url = format!("{}/files/{file_size}?seed=184&bps=6291456", lab.base_url());

    let cfg = AppConfig {
        max_connections_per_download: 2,
        auto_scale_connections: false,
        enable_http2: true,
        ..AppConfig::default()
    };

    let clock = Arc::new(SystemClock::new());
    let http_cfg = HttpClientConfig {
        enable_http2: true,
        http2_prior_knowledge_for_test: true,
        ..HttpClientConfig::for_local_testing()
    };
    let byte_source: Arc<dyn ByteSource> = Arc::new(HttpByteSource::new(clock, http_cfg).unwrap());
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, _, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "h2_prefetch.bin", trace);
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_completed(&repo, id, Duration::from_secs(20)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(184, file_size)
    );
    let peak = lab.telemetry().h2_peak_streams;
    assert!(
        peak >= 3,
        "expected HTTP/2 85% lookahead prefetch to overlap >= 3 concurrent streams with 2 workers, got peak={peak}"
    );
}

// ============================================================================
// V5: Live Slow-Edge IP Quarantine (`< 25%` median for `>= 4s` -> `60s` quarantine)
// ============================================================================

struct ThrottledIpByteStream {
    inner: Box<dyn ByteStream>,
    synthetic_ip: IpAddr,
    max_bps: Option<u64>,
    pending_chunk: Option<Bytes>,
    pending_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl ByteStream for ThrottledIpByteStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if let Some(sleep) = this.pending_sleep.as_mut() {
            if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.pending_sleep = None;
            return std::task::Poll::Ready(Ok(this.pending_chunk.take()));
        }
        match std::pin::Pin::new(&mut *this.inner).poll_next_chunk(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(Some(bytes))) => {
                if let Some(bps) = this.max_bps {
                    let sleep_ms = ((bytes.len() as u64).saturating_mul(1_000)) / bps.max(1);
                    if sleep_ms > 0 {
                        let mut sleep = Box::pin(tokio::time::sleep(Duration::from_millis(
                            sleep_ms.min(1_500),
                        )));
                        if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                            this.pending_chunk = Some(bytes);
                            this.pending_sleep = Some(sleep);
                            return std::task::Poll::Pending;
                        }
                    }
                }
                std::task::Poll::Ready(Ok(Some(bytes)))
            }
            std::task::Poll::Ready(other) => std::task::Poll::Ready(other),
        }
    }
    fn transport_metrics(&self) -> TransportMetrics {
        let mut m = self.inner.transport_metrics();
        m.remote_ip = Some(self.synthetic_ip);
        m
    }
    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}

struct DummyEmptyStream {
    ip: IpAddr,
}

impl ByteStream for DummyEmptyStream {
    fn poll_next_chunk(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(None))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            remote_ip: Some(self.ip),
            ..TransportMetrics::default()
        }
    }
    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct SlowEdgeSpyByteSource {
    inner: HttpByteSource,
    open_counter: AtomicU64,
    slow_ip: IpAddr,
    fast_ip: IpAddr,
    quarantined: Arc<Mutex<Vec<IpAddr>>>,
}

#[async_trait]
impl ByteSource for SlowEdgeSpyByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let mut outcome = self.inner.probe_and_stream(req).await?;
        if let ProbeOutcome::Transferable {
            ref mut info,
            ref mut initial_stream,
        } = outcome
        {
            info.transport_metrics.remote_ip = Some(self.fast_ip);
            let taken = std::mem::replace(
                initial_stream,
                Box::new(DummyEmptyStream { ip: self.fast_ip }),
            );
            *initial_stream = Box::new(ThrottledIpByteStream {
                inner: taken,
                synthetic_ip: self.fast_ip,
                max_bps: None,
                pending_chunk: None,
                pending_sleep: None,
            });
        }
        Ok(outcome)
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let call = self.open_counter.fetch_add(1, Ordering::Relaxed);
        let (stream, mut metrics) = self.inner.open_range(req, range).await?;
        // Make strictly the 2nd secondary connection (`call == 1`) hit a degraded slow CDN Edge IP!
        let is_slow = call == 1;
        let ip = if is_slow { self.slow_ip } else { self.fast_ip };
        metrics.remote_ip = Some(ip);
        let wrapped = ThrottledIpByteStream {
            inner: stream,
            synthetic_ip: ip,
            // Byte-accurate 128 KiB/s (< 5% of 2.5 MiB/s peers, immune to loopback coalescing!)
            max_bps: is_slow.then_some(128 * 1024),
            pending_chunk: None,
            pending_sleep: None,
        };
        Ok((Box::new(wrapped), metrics))
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        if let Ok(mut q) = self.quarantined.lock() {
            q.push(ip);
        }
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration) {
        if let Ok(mut q) = self.quarantined.lock() {
            q.push(ip);
        }
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v5_slow_edge_ip_quarantined_after_4s_below_25_percent_median() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();

    // 64 MiB at 2.5 MiB/s per fast connection (~8s with >= 3 active workers) so the slow peer
    // (`~180 KiB/s` on `198.51.100.10`) stays below 25% of median for >= 4s and gets quarantined!
    let file_size: u64 = 64 * 1024 * 1024;
    let url = format!(
        "{}/per-conn-cap/2621440/{file_size}?seed=185",
        lab.base_url()
    );

    let slow_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let fast_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let quarantined = Arc::new(Mutex::new(Vec::new()));

    let clock = Arc::new(SystemClock::new());
    let http = HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap();
    let byte_source: Arc<dyn ByteSource> = Arc::new(SlowEdgeSpyByteSource {
        inner: http,
        open_counter: AtomicU64::new(0),
        slow_ip,
        fast_ip,
        quarantined: Arc::clone(&quarantined),
    });

    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };

    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::default());
    let (sup, repo, _, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "slow_edge.bin", trace);
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_completed(&repo, id, Duration::from_secs(30)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(185, file_size)
    );

    let recorded = quarantined.lock().unwrap().clone();
    assert!(
        recorded.contains(&slow_ip),
        "expected slow CDN Edge IP {slow_ip} to be quarantined, got {recorded:?}"
    );
    assert!(
        !recorded.contains(&fast_ip),
        "fast CDN Edge IP {fast_ip} must NOT be quarantined, got {recorded:?}"
    );
}

// ============================================================================
// V6: Pause Mid-Background-Checkpoint & Background Checkpoint Failure Handling
// ============================================================================

struct FailingConcurrentFlushFactory {
    inner: SparseFileSinkFactory,
}

struct FailingConcurrentFlushSink {
    inner: Arc<dyn FileSink>,
}

#[async_trait]
impl FileSink for FailingConcurrentFlushSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        self.inner.write_at(offset, data, trace_id).await
    }
    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()> {
        self.inner.flush_durable(sidecar, trace_id).await
    }
    async fn flush_durable_concurrent(
        &self,
        _sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::DiskInsufficientSpace,
            trace_id,
            "simulated background checkpoint ENOSPC",
        ))
    }
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        self.inner.read_at(offset, len, trace_id).await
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
impl FileSinkFactory for FailingConcurrentFlushFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let inner = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(FailingConcurrentFlushSink { inner }))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v6_pause_awaits_inflight_background_checkpoint_and_flush_failure_surfaces_cleanly() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();

    // Part A: Pause right while a slow 400ms background checkpoint is in flight -> monotonic Pause + Resume!
    let cap_bps: u64 = 4 * 1024 * 1024;
    let file_size: u64 = 36 * 1024 * 1024;
    let url = format!(
        "{}/aggregate-cap/{cap_bps}/{file_size}?seed=186",
        lab.base_url()
    );

    let flush_in_progress = Arc::new(AtomicBool::new(false));
    let flush_calls = Arc::new(AtomicU64::new(0));
    let sink_factory = Arc::new(SlowFlushSpyFactory {
        inner: SparseFileSinkFactory::default(),
        flush_delay: Duration::from_millis(450),
        flush_in_progress: Arc::clone(&flush_in_progress),
        concurrent_flush_calls: Arc::clone(&flush_calls),
        writes_during_flush: Arc::new(AtomicU64::new(0)),
    });
    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        checkpoint_interval_secs: vortex_error::SafeJsUint::from(5_u32),
        ..AppConfig::default()
    };
    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> =
        Arc::new(HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap());
    let (sup, repo, _, dl_dir) = setup_harness(dir.path(), cfg, byte_source, sink_factory).await;

    let trace = TraceId::new();
    let dl = new_test_download(url, &dl_dir, "pause_mid_cp.bin", trace);
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    // Wait until the background checkpoint is actively mid-flight, then Pause immediately!
    let wait_deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < wait_deadline && !flush_in_progress.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        flush_calls.load(Ordering::Relaxed) >= 1,
        "expected background checkpoint to start before pause"
    );
    sup.pause_download(id, TraceId::new()).await.unwrap();

    // Resume from paused durable checkpoint and verify exact 100% SHA-256 completion!
    let mut paused = repo.find(id, TraceId::new()).await.unwrap().unwrap();
    assert_eq!(paused.state().as_slug(), "paused");
    assert!(paused.downloaded_bytes() > 0);
    let resume_trace = TraceId::new();
    let _ = paused
        .apply(
            vortex_domain::DownloadCommand::Resume,
            1_764_250_010_000,
            resume_trace,
        )
        .unwrap();
    repo.save(&paused, resume_trace).await.unwrap();
    sup.start_download(paused, None, resume_trace)
        .await
        .unwrap();
    let done = wait_completed(&repo, id, Duration::from_secs(20)).await;
    assert_eq!(
        sha256_file(&done.final_path()),
        deterministic_sha256(186, file_size)
    );

    // Part B: Background checkpoint `DiskInsufficientSpace` surfaces cleanly as `NeedsAttention`!
    let dir_b = tempdir().unwrap();
    let fail_url = format!(
        "{}/aggregate-cap/{cap_bps}/{file_size}?seed=187",
        lab.base_url()
    );
    let fail_factory: Arc<dyn FileSinkFactory> = Arc::new(FailingConcurrentFlushFactory {
        inner: SparseFileSinkFactory::default(),
    });
    let cfg_b = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        checkpoint_interval_secs: vortex_error::SafeJsUint::from(5_u32),
        ..AppConfig::default()
    };
    let byte_source_b: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig::for_local_testing(),
        )
        .unwrap(),
    );
    let (sup_b, repo_b, _, dl_dir_b) =
        setup_harness(dir_b.path(), cfg_b, byte_source_b, fail_factory).await;
    let dl_b = new_test_download(fail_url, &dl_dir_b, "fail_cp.bin", TraceId::new());
    let id_b = dl_b.id();
    repo_b.save(&dl_b, TraceId::new()).await.unwrap();
    sup_b
        .start_download(dl_b, None, TraceId::new())
        .await
        .unwrap();

    let err_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_needs_attention = false;
    while Instant::now() < err_deadline {
        if let Ok(Some(cur)) = repo_b.find(id_b, TraceId::new()).await
            && cur.state().as_slug() == "needs_attention"
        {
            saw_needs_attention = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_needs_attention,
        "background checkpoint ENOSPC must transition download cleanly to needs_attention"
    );
}
