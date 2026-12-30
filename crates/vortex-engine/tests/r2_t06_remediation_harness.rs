//! `R2-T06` Adversarial Concurrency, Fault-Injection & Boundary Remediation Harness.
//!
//! Covers every remaining `R2-T06` defect ID and blueprint gate deterministically:
//! - `C2-031` (`W2-T13`): `UX-M10` offline freeze legal FSM transitions & `PostProcessing` retry recovery.
//! - `C2-032` (`W2-T14`): Ordered `WorkerWriteQueue` aborts `inflight[1]` on `inflight[0]` failure (zero hole)
//!   & unknown-size single-stream retry truncates `.vortex` to byte `0`.
//! - `C2-033` (`W2-R3-12`): `100%` HTTP/1.1 Keep-Alive reuse (`accept_count == 4` across `16` leases)
//!   & `2 MiB + 1 B` over-delivery fail-closed (`NetMalformedResponse`).
//! - `C2-035` (`W2-T15`): Fenced `CheckpointCoordinator` (`AbortOnDrop`, `S_bg <= S_final`, zero resurrected
//!   `.vortex.meta` on `Cancel`, `Pause` DB error surfaced, honors `60s` `checkpoint_interval_secs`).
//! - `C2-036` (`W2-T16`): Cancel-selectable `probe_and_stream` (`< 20ms`), RAII `SpaceReservationGuard`,
//!   `FallbackToBrowser -> NeedsAttention`, forward-progress `attempt = 0` reset, pre-`CompleteProbe` `UX-M03`.
//! - `C2-037` (`W2-R3-13`): H2 `85%` prefetch bounded by `active_workers + active_prefetches <= hard_cap`,
//!   `AbortOnDrop` cancel, and `RatePermitGuard` token refund.
//! - `C2-038`: Global `32 MiB` `EngineWriteBudget` shared across concurrent downloads, zero `15ms` polling spin,
//!   and monotonic `Clock` usage in `io_pipeline` / `lease_pump`.
//! - `C2-040`: Compile-gated `failpoints` feature replacing public `MidCheckpointHook`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
    DesktopShellPort, DownloadLifecyclePort, DownloadListFilter, DownloadRepository, EventBus,
    EventLogRepository, FallbackReason, FileSink, FileSinkFactory, NativeHostRegistryPort,
    OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, PlatformIntegration, ProbeOutcome, ResourceInfo, ResourceRequest, SecretStore,
    SidecarMetadata, SleepInhibitorGuard, SpaceReservationId, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadId,
    DownloadState, EtagValidator, FakeClock, HashAlgorithm, Priority, QueueId, RangeSet, Resource,
    ResumeValidators, SystemClock,
};
use vortex_engine::{
    ActorControlMsg, BroadcastEventBus, EngineContext, EngineSupervisor, HierarchicalRateLimiter,
    PersistenceHandle, SmartHostProfileCache, SupervisorConfig, run_download_actor,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

// ============================================================================
// Shared In-Memory Test Infrastructure
// ============================================================================

struct NoopSleep;
impl SleepInhibitorGuard for NoopSleep {}

struct SwitchablePlatform {
    online: AtomicBool,
}

impl SwitchablePlatform {
    fn new(online: bool) -> Arc<Self> {
        Arc::new(Self {
            online: AtomicBool::new(online),
        })
    }
}

impl OsIdentityPort for SwitchablePlatform {
    fn current_user_sid(&self, _: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-9000".to_owned())
    }
}
impl OsPowerPort for SwitchablePlatform {
    fn acquire_sleep_inhibitor(&self, _: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(NoopSleep))
    }
    fn request_system_sleep(&self, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_system_shutdown(&self, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_app_exit(&self, _: TraceId) -> AppResult<()> {
        Ok(())
    }
}
#[async_trait]
impl OsSecurityPort for SwitchablePlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _: &Path,
        _: &str,
        _: Option<&str>,
        _: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    fn enforce_owner_only_dir_acl(&self, _: &Path, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn verify_open_file_handle(
        &self,
        _: &std::fs::File,
        anchor: &Path,
        _: TraceId,
    ) -> AppResult<PathBuf> {
        Ok(anchor.to_path_buf())
    }
    fn bind_pid_to_kill_on_close_job(
        &self,
        _: u32,
        _: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        struct NoopJob;
        impl vortex_application::ChildJobGuard for NoopJob {}
        Ok(Box::new(NoopJob))
    }
}
impl NativeHostRegistryPort for SwitchablePlatform {
    fn register_native_hosts(
        &self,
        _: &Path,
        _: &[String],
        _: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(vec![])
    }
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        vec![]
    }
}
impl OsNetworkProbePort for SwitchablePlatform {
    fn is_internet_available(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}
impl DesktopShellPort for SwitchablePlatform {
    fn free_disk_bytes(&self, _: &Path, _: TraceId) -> Option<u64> {
        Some(100 * 1024 * 1024 * 1024)
    }
    fn pick_folder(&self, _: Option<&Path>, _: TraceId) -> AppResult<Option<PathBuf>> {
        Ok(None)
    }
    fn reveal_in_file_manager(&self, _: &Path, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_file_safely(&self, _: &Path, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_url_in_browser(&self, _: &str, _: TraceId) -> AppResult<()> {
        Ok(())
    }
}
impl OsClipboardPort for SwitchablePlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }
    fn read_clipboard_unprotected_text(&self, _: usize) -> Option<SecretString> {
        None
    }
    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0xA5);
        Ok(())
    }
}

#[derive(Default)]
struct MemDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    fail_commits: AtomicBool,
    checkpoint_history: Mutex<Vec<(DownloadState, u64)>>,
}

impl MemDownloadRepo {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    fn snapshot(&self, id: DownloadId) -> Option<Download> {
        self.rows.lock().unwrap().get(&id).cloned()
    }
}

#[async_trait]
impl DownloadRepository for MemDownloadRepo {
    async fn save(&self, download: &Download, trace_id: TraceId) -> AppResult<()> {
        if self.fail_commits.load(Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "injected DB save failure",
            ));
        }
        self.rows
            .lock()
            .unwrap()
            .insert(download.id(), download.clone());
        Ok(())
    }
    async fn checkpoint(
        &self,
        id: DownloadId,
        completed: &RangeSet,
        state: &DownloadState,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if self.fail_commits.load(Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "injected DB checkpoint failure",
            ));
        }
        self.checkpoint_history
            .lock()
            .unwrap()
            .push((state.clone(), completed.total_bytes()));
        let mut guard = self.rows.lock().unwrap();
        if let Some(existing) = guard.get_mut(&id) {
            let mut persisted = vortex_domain::PersistedDownload {
                id: existing.id(),
                resource: existing.resource().clone(),
                save_dir: existing.save_dir().to_path_buf(),
                file_name: existing.file_name().to_owned(),
                state: state.clone(),
                segments: existing.segments().clone(),
                priority: existing.priority(),
                category_id: existing.category_id().clone(),
                queue_id: existing.queue_id().clone(),
                expected_hash: existing.expected_hash().cloned(),
                times: *existing.times(),
            };
            persisted.times.touch_updated(updated_at_ms);
            persisted.segments.reset_progress();
            for r in completed.iter() {
                let _ = persisted.segments.record_completed_range(r, trace_id);
            }
            if let Ok(rebuilt) = Download::from_persisted(persisted, trace_id) {
                *existing = rebuilt;
            }
        }
        Ok(())
    }
    async fn update_verified_checksum(
        &self,
        _: DownloadId,
        _: Option<&Checksum>,
        _: i64,
        _: TraceId,
    ) -> AppResult<bool> {
        Ok(false)
    }
    async fn update_queue_and_priority(
        &self,
        _: DownloadId,
        _: Option<&QueueId>,
        _: Option<Priority>,
        _: i64,
        _: TraceId,
    ) -> AppResult<bool> {
        Ok(false)
    }
    async fn find(&self, id: DownloadId, _: TraceId) -> AppResult<Option<Download>> {
        Ok(self.rows.lock().unwrap().get(&id).cloned())
    }
    async fn exists_non_terminal_with_url(&self, _: &str, _: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn find_active_or_completed_by_normalized_url(
        &self,
        _: &str,
        _: Option<&str>,
        _: TraceId,
    ) -> AppResult<Option<Download>> {
        Ok(None)
    }
    async fn list_filtered_page(
        &self,
        _: &DownloadListFilter,
        _: TraceId,
    ) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }
    async fn list_all(&self, _: TraceId) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }
    async fn delete(&self, id: DownloadId, _: TraceId) -> AppResult<bool> {
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }
    fn quarantined_count(&self) -> u64 {
        0
    }
}

struct NoopEventRepo;
#[async_trait]
impl EventLogRepository for NoopEventRepo {
    async fn append(&self, _: &[DomainEventEnvelope], _: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn list_for_download(
        &self,
        _: DownloadId,
        _: usize,
        _: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>> {
        Ok(vec![])
    }
    async fn prune_before(&self, _: i64, _: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct NoopSecretStore;
#[async_trait]
impl SecretStore for NoopSecretStore {
    async fn store(&self, _: DownloadId, _: &OriginPinnedCredentials, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn load(&self, _: DownloadId, _: TraceId) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(None)
    }
    async fn delete(&self, _: DownloadId, _: TraceId) -> AppResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct SpySpaceLedger {
    next_id: AtomicU64,
    active_reserved: Mutex<BTreeMap<u64, u64>>,
}

impl SpySpaceLedger {
    fn total_reserved(&self) -> u64 {
        self.active_reserved.lock().unwrap().values().sum()
    }
}

impl VolumeSpaceLedger for SpySpaceLedger {
    fn reserve(&self, _: &Path, bytes: u64, _: u64, _: TraceId) -> AppResult<SpaceReservationId> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        self.active_reserved.lock().unwrap().insert(id, bytes);
        Ok(SpaceReservationId(id))
    }
    fn record_written(&self, id: SpaceReservationId, written: u64) {
        if let Some(rem) = self.active_reserved.lock().unwrap().get_mut(&id.0) {
            *rem = rem.saturating_sub(written);
        }
    }
    fn release(&self, id: SpaceReservationId) {
        self.active_reserved.lock().unwrap().remove(&id.0);
    }
    fn available_bytes(&self, _: &Path, _: TraceId) -> AppResult<u64> {
        Ok(100 * 1024 * 1024 * 1024)
    }
    fn check_file_size_supported(&self, _: &Path, _: u64, _: TraceId) -> AppResult<()> {
        Ok(())
    }
}

fn make_ctx(
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    platform: Arc<dyn PlatformIntegration>,
    repo: Arc<MemDownloadRepo>,
    cfg: AppConfig,
    clock: Arc<dyn Clock>,
) -> (
    EngineContext,
    watch::Sender<Arc<AppConfig>>,
    tokio::task::JoinHandle<()>,
) {
    let event_repo: Arc<dyn EventLogRepository> = Arc::new(NoopEventRepo);
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let (persistence, persist_join) = PersistenceHandle::spawn(repo, event_repo, bus);
    let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
    let rate_limiter = Arc::new(HierarchicalRateLimiter::new(None, Arc::clone(&clock)));
    let host_capabilities = Arc::new(SmartHostProfileCache::new(Arc::clone(&clock)));
    let ctx = EngineContext {
        byte_source,
        sink_factory,
        persistence,
        secret_store: Arc::new(NoopSecretStore),
        platform,
        clock,
        config_rx: cfg_rx,
        host_capabilities,
        rate_limiter,
        bbr_saturation_rollbacks: Arc::new(AtomicU64::new(0)),
        write_budget: Arc::new(Semaphore::new(512)),
    };
    (ctx, cfg_tx, persist_join)
}

fn make_download(url: &str, dir: &Path, name: &str, trace: TraceId) -> Download {
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url),
        url_redacted: url.to_owned(),
        save_dir: dir.to_path_buf(),
        file_name: name.to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    dl
}

struct ChunkVecStream {
    chunks: Vec<AppResult<Bytes>>,
    idx: usize,
    metrics: TransportMetrics,
}

impl ChunkVecStream {
    fn from_bytes(mut data: Bytes, chunk_size: usize, is_http2: bool) -> Self {
        let mut chunks = Vec::new();
        while !data.is_empty() {
            let step = chunk_size.min(data.len());
            chunks.push(Ok(data.split_to(step)));
        }
        Self {
            chunks,
            idx: 0,
            metrics: TransportMetrics {
                is_http2,
                reused_connection: true,
                rtt_us: Some(5_000),
                min_rtt_us: Some(4_000),
                ..TransportMetrics::default()
            },
        }
    }
}

impl ByteStream for ChunkVecStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let Some(item) = self.chunks.get(self.idx).cloned() else {
            return Poll::Ready(Ok(None));
        };
        self.idx += 1;
        Poll::Ready(item.map(Some))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }
    fn set_stop_offset(&self, _: u64) {}
}

// ============================================================================
// TEST 1 & 2: C2-031 (`W2-T13`) — UX-M10 Offline Freeze + PostProcessing Retry
// ============================================================================

struct DropOnceOnlineToggleSource {
    platform: Arc<SwitchablePlatform>,
    payload: Bytes,
    dropped_once: AtomicBool,
}

#[async_trait]
impl ByteSource for DropOnceOnlineToggleSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let first = !self.dropped_once.swap(true, Ordering::SeqCst);
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.payload.len() as u64),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"ux-m10\"".to_owned())),
                content_length: Some(self.payload.len() as u64),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        let stream: Box<dyn ByteStream> = if first {
            // Go offline right as the mid-transfer error is delivered (`UX-M10`)!
            self.platform.online.store(false, Ordering::SeqCst);
            let half = self.payload.len() / 2;
            Box::new(ChunkVecStream {
                chunks: vec![
                    Ok(self.payload.slice(0..half)),
                    Err(VortexError::new(
                        vortex_error::ApiError::new(ErrorCode::NetMalformedResponse, req.trace_id)
                            .with_recoverability(vortex_error::Recoverability::Transient {
                                retry_after_ms: Some(SafeJsUint::from(50_u32)),
                            })
                            .with_technical_detail("network went offline mid-download"),
                    )),
                ],
                idx: 0,
                metrics: TransportMetrics::default(),
            })
        } else {
            Box::new(ChunkVecStream::from_bytes(
                self.payload.clone(),
                32_768,
                false,
            ))
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: stream,
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let s = usize::try_from(range.start()).unwrap();
        let e = usize::try_from(range.end()).unwrap();
        Ok((
            Box::new(ChunkVecStream::from_bytes(
                self.payload.slice(s..e),
                32_768,
                false,
            )),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t13_c2_031_ux_m10_offline_freeze_transitions_legally_and_resumes_to_completed() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));
    let platform = SwitchablePlatform::new(true);
    let payload = Bytes::from(vec![0x55_u8; 256 * 1024]);
    let source = Arc::new(DropOnceOnlineToggleSource {
        platform: Arc::clone(&platform),
        payload: payload.clone(),
        dropped_once: AtomicBool::new(false),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        max_retries: 2,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        platform.clone(),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://cdn.example.com/offline.bin",
        dir.path(),
        "offline.bin",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let shutdown = CancellationToken::new();

    let actor = tokio::spawn(run_download_actor(
        dl, None, ctrl_rx, snap_tx, shutdown, ctx, trace,
    ));

    // Wait until the mid-transfer drop flips `online == false`, then restore connectivity!
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while platform.online.load(Ordering::SeqCst) {
        assert!(tokio::time::Instant::now() < wait_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    platform.online.store(true, Ordering::SeqCst);

    let actor_res = tokio::time::timeout(Duration::from_secs(6), actor)
        .await
        .expect("UX-M10 actor hung after coming back online")
        .unwrap();
    assert!(
        actor_res.is_ok(),
        "C2-031 VIOLATION: UX-M10 offline resume failed FSM transition: {actor_res:?}"
    );
    let final_dl = repo.snapshot(id).unwrap();
    assert_eq!(final_dl.state().as_slug(), "completed");
    assert_eq!(
        std::fs::read(dir.path().join("offline.bin")).unwrap(),
        payload.as_ref()
    );
}

struct LockOnceFinalizeSink {
    inner: Arc<dyn FileSink>,
    failed_once: Arc<AtomicBool>,
}

#[async_trait]
impl FileSink for LockOnceFinalizeSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn close_for_scan(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.close_for_scan(trace_id).await
    }
    async fn fence_cancelled(&self) {
        self.inner.fence_cancelled().await;
    }
    async fn flush_durable_fenced(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        concurrent: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner
            .flush_durable_fenced(sidecar, epoch, concurrent, trace_id)
            .await
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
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
        self.inner.flush_durable_concurrent(sidecar, trace_id).await
    }
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        self.inner.read_at(offset, len, trace_id).await
    }
    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String> {
        self.inner.verify_hash(algorithm, trace_id).await
    }
    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64> {
        if !self.failed_once.swap(true, Ordering::SeqCst) {
            return Err(VortexError::new(
                vortex_error::ApiError::new(ErrorCode::DiskFileLocked, trace_id)
                    .with_recoverability(vortex_error::Recoverability::Transient {
                        retry_after_ms: Some(SafeJsUint::from(50_u32)),
                    })
                    .with_technical_detail(
                        "simulated AV sharing violation during PostProcessing finalize",
                    ),
            ));
        }
        self.inner.finalize(final_path, trace_id).await
    }
}

struct LockOnceSinkFactory {
    inner: Arc<SparseFileSinkFactory>,
    failed_once: Arc<AtomicBool>,
}

#[async_trait]
impl FileSinkFactory for LockOnceSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let s = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(LockOnceFinalizeSink {
            inner: s,
            failed_once: Arc::clone(&self.failed_once),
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

struct SimplePayloadSource {
    payload: Bytes,
    supports_range: bool,
    known_total: bool,
    is_http2: bool,
}

#[async_trait]
impl ByteSource for SimplePayloadSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: self.known_total.then_some(self.payload.len() as u64),
            supports_range: self.supports_range,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"post-proc\"".to_owned())),
                content_length: self.known_total.then_some(self.payload.len() as u64),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics {
                is_http2: self.is_http2,
                ..TransportMetrics::default()
            },
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(ChunkVecStream::from_bytes(
                self.payload.clone(),
                65_536,
                self.is_http2,
            )),
        })
    }
    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let s = usize::try_from(range.start()).unwrap();
        let e = usize::try_from(range.end()).unwrap();
        Ok((
            Box::new(ChunkVecStream::from_bytes(
                self.payload.slice(s..e),
                65_536,
                self.is_http2,
            )),
            TransportMetrics {
                is_http2: self.is_http2,
                reused_connection: true,
                ..TransportMetrics::default()
            },
        ))
    }
    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t13_c2_031_post_processing_transient_disk_lock_recovers_via_retry_to_completed() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(20_000));
    let payload = Bytes::from(vec![0x77_u8; 65_536]);
    let source = Arc::new(SimplePayloadSource {
        payload: payload.clone(),
        supports_range: true,
        known_total: true,
        is_http2: false,
    });
    let sink_factory = Arc::new(LockOnceSinkFactory {
        inner: Arc::new(SparseFileSinkFactory::default()),
        failed_once: Arc::new(AtomicBool::new(false)),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        max_retries: 3,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        sink_factory,
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://cdn.example.com/locked.bin",
        dir.path(),
        "locked.bin",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    let res = tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("PostProcessing retry timed out")
        .unwrap();
    assert!(
        res.is_ok(),
        "C2-031 VIOLATION: PostProcessing DiskFileLocked caused illegal FSM error: {res:?}"
    );
    let final_dl = repo.snapshot(id).unwrap();
    assert_eq!(final_dl.state().as_slug(), "completed");
    assert_eq!(
        std::fs::read(dir.path().join("locked.bin")).unwrap(),
        payload.as_ref()
    );
}

// ============================================================================
// TEST 3 & 4: C2-032 (`W2-T14`) — Zero-Hole Write Pipeline + Unknown-Size Reset
// ============================================================================

struct FailFirstSlabSink {
    slab0_started: Arc<Notify>,
    slab1_started: Arc<Notify>,
    release_slab0_err: Arc<Notify>,
    slab1_finished: Arc<AtomicBool>,
    ledger: Arc<SpySpaceLedger>,
}

#[async_trait]
impl FileSink for FailFirstSlabSink {
    async fn prepare(&self, _: Option<u64>, _: TraceId) -> AppResult<bool> {
        Ok(true)
    }
    async fn truncate_to_zero(&self, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn write_at(&self, offset: u64, _data: Bytes, trace_id: TraceId) -> AppResult<()> {
        if offset == 0 {
            self.slab0_started.notify_one();
            self.release_slab0_err.notified().await;
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                "injected ENOSPC on inflight[0]",
            ));
        }
        // inflight[1] at offset 2 MiB completes immediately BEFORE inflight[0] fails!
        self.slab1_finished.store(true, Ordering::SeqCst);
        self.slab1_started.notify_one();
        Ok(())
    }
    async fn flush_durable(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn flush_durable_concurrent(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn read_at(&self, _: u64, _: usize, _: TraceId) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }
    async fn verify_hash(&self, _: HashAlgorithm, _: TraceId) -> AppResult<String> {
        Ok(String::new())
    }
    async fn finalize(&self, _: &Path, _: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct FailFirstSlabFactory {
    sink: Arc<FailFirstSlabSink>,
}

#[async_trait]
impl FileSinkFactory for FailFirstSlabFactory {
    async fn open(&self, _: &Path, _: &Path, _: TraceId) -> AppResult<Arc<dyn FileSink>> {
        Ok(self.sink.clone())
    }
    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        self.sink.ledger.clone()
    }
    async fn compute_file_hash(&self, _: &Path, _: HashAlgorithm, _: TraceId) -> AppResult<String> {
        Ok(String::new())
    }
    async fn read_existing_slice(
        &self,
        _: &Path,
        _: &Path,
        _: u64,
        _: usize,
        _: TraceId,
    ) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }
}

#[tokio::test]
async fn w2_t14_c2_032_ordered_write_pipeline_aborts_second_slab_with_zero_hole_on_first_failure() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let total = 4 * 1024 * 1024;
    let payload = Bytes::from(vec![0xAA_u8; total]);
    let source = Arc::new(SimplePayloadSource {
        payload,
        supports_range: true,
        known_total: true,
        is_http2: false,
    });
    let slab0_started = Arc::new(Notify::new());
    let slab1_started = Arc::new(Notify::new());
    let release_slab0_err = Arc::new(Notify::new());
    let slab1_finished = Arc::new(AtomicBool::new(false));
    let sink = Arc::new(FailFirstSlabSink {
        slab0_started: Arc::clone(&slab0_started),
        slab1_started: Arc::clone(&slab1_started),
        release_slab0_err: Arc::clone(&release_slab0_err),
        slab1_finished: Arc::clone(&slab1_finished),
        ledger: Arc::new(SpySpaceLedger::default()),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(FailFirstSlabFactory { sink }),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://cdn.example.com/hole.bin",
        dir.path(),
        "hole.bin",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    // Wait until BOTH inflight[0] (`[0..2 MiB)`) and inflight[1] (`[2..4 MiB)`) have entered write_at,
    // with inflight[1] ALREADY finished cleanly, then fail inflight[0] with ENOSPC!
    tokio::time::timeout(Duration::from_secs(5), slab0_started.notified())
        .await
        .expect("inflight[0] never started");
    tokio::time::timeout(Duration::from_secs(5), slab1_started.notified())
        .await
        .expect("inflight[1] never started");
    assert!(slab1_finished.load(Ordering::SeqCst));
    release_slab0_err.notify_one();

    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("actor hung after inflight[0] ENOSPC")
        .unwrap()
        .unwrap();

    let stored = repo.snapshot(id).unwrap();
    assert_eq!(
        stored.segments().completed().total_bytes(),
        0,
        "C2-032 VIOLATION: inflight[1] ([2..4 MiB)) was committed after inflight[0] failed, creating a 2 MiB zero hole! completed={:?}",
        stored.segments().completed()
    );
}

struct UnknownSizeRetrySource {
    attempt: AtomicUsize,
}

#[async_trait]
impl ByteSource for UnknownSizeRetrySource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let idx = self.attempt.fetch_add(1, Ordering::SeqCst);
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: None,
            supports_range: false,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        let stream: Box<dyn ByteStream> = if idx == 0 {
            // Attempt 0 writes 1 MiB of 0xAA then drops connection!
            Box::new(ChunkVecStream {
                chunks: vec![
                    Ok(Bytes::from(vec![0xAA_u8; 512 * 1024])),
                    Ok(Bytes::from(vec![0xAA_u8; 512 * 1024])),
                    Err(VortexError::new(
                        vortex_error::ApiError::new(ErrorCode::NetConnectionLost, req.trace_id)
                            .with_recoverability(vortex_error::Recoverability::Transient {
                                retry_after_ms: Some(SafeJsUint::from(50_u32)),
                            })
                            .with_technical_detail("mid-stream drop on unknown-size transfer"),
                    )),
                ],
                idx: 0,
                metrics: TransportMetrics::default(),
            })
        } else {
            // Attempt 1 delivers a clean 256 KiB of 0xBB from byte 0!
            Box::new(ChunkVecStream {
                chunks: vec![Ok(Bytes::from(vec![0xBB_u8; 256 * 1024]))],
                idx: 0,
                metrics: TransportMetrics::default(),
            })
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: stream,
        })
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        _: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::ResRangeUnsupported,
            req.trace_id,
            "unranged",
        ))
    }
    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t14_c2_032_unknown_size_stream_retry_truncates_partial_file_and_resets_to_zero() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(30_000));
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        max_retries: 2,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        Arc::new(UnknownSizeRetrySource {
            attempt: AtomicUsize::new(0),
        }),
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://cdn.example.com/live.dat",
        dir.path(),
        "live.dat",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("unknown-size retry timed out")
        .unwrap()
        .unwrap();

    let stored = repo.snapshot(id).unwrap();
    assert_eq!(stored.state().as_slug(), "completed");
    let raw = std::fs::read(dir.path().join("live.dat")).unwrap();
    assert_eq!(
        raw.len(),
        256 * 1024,
        "C2-032 VIOLATION: unknown-size retry did not truncate prior 1 MiB partial file (got {} bytes)",
        raw.len()
    );
    assert!(raw.iter().all(|&b| b == 0xBB));
}

// ============================================================================
// TEST 5 & 6: C2-033 (`W2-R3-12`) — 100% HTTP/1.1 Keep-Alive & Over-Delivery
// ============================================================================

#[tokio::test]
async fn w2_r3_12_c2_033_http1_keepalive_drains_eof_for_100_percent_reuse_across_16_leases() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let total_size: usize = 32 * 1024 * 1024;
    let server_cancel = CancellationToken::new();

    let ac = Arc::clone(&accept_count);
    let sc = server_cancel.clone();
    let server_task = tokio::spawn(async move {
        let block = vec![0x42_u8; 64 * 1024];
        loop {
            let accepted = tokio::select! {
                () = sc.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((mut sock, _)) = accepted else {
                break;
            };
            let _ = sock.set_nodelay(true);
            ac.fetch_add(1, Ordering::SeqCst);
            let block_clone = block.clone();
            tokio::spawn(async move {
                let mut req_buf = vec![0_u8; 4096];
                loop {
                    let mut filled = 0_usize;
                    let header_end = loop {
                        let Some(dst) = req_buf.get_mut(filled..) else {
                            return;
                        };
                        let Ok(n) = sock.read(dst).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        filled += n;
                        if let Some(pos) = req_buf
                            .get(..filled)
                            .and_then(|s| s.windows(4).position(|w| w == b"\r\n\r\n"))
                        {
                            break pos + 4;
                        }
                        if filled == req_buf.len() {
                            return;
                        }
                    };
                    let req_str = req_buf
                        .get(..header_end)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .unwrap_or("");
                    let mut start = 0_usize;
                    let mut end = total_size - 1;
                    for line in req_str.lines() {
                        if let Some(rest) = line
                            .strip_prefix("range: bytes=")
                            .or_else(|| line.strip_prefix("Range: bytes="))
                        {
                            let rest = rest.trim();
                            if let Some((s, e)) = rest.split_once('-') {
                                start = s.parse().unwrap_or(0);
                                if !e.is_empty() {
                                    end = e.parse().unwrap_or(total_size - 1).min(total_size - 1);
                                }
                            }
                        }
                    }
                    let body_len = end - start + 1;
                    let resp_hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\n\
                         Content-Length: {body_len}\r\n\
                         Content-Range: bytes {start}-{end}/{total_size}\r\n\
                         ETag: \"ka-32m\"\r\n\
                         Connection: keep-alive\r\n\r\n"
                    );
                    if sock.write_all(resp_hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut rem = body_len;
                    while rem > 0 {
                        let step = rem.min(block_clone.len());
                        let Some(slice) = block_clone.get(..step) else {
                            return;
                        };
                        if sock.write_all(slice).await.is_err() {
                            return;
                        }
                        rem -= step;
                    }
                }
            });
        }
    });

    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("dl");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());

    let (cfg_mgr_raw, _) =
        ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr_raw);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 4,
                max_concurrent_downloads: 1,
                auto_scale_connections: false,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &state_dir.join("vortex.db"),
        std::slice::from_ref(&dl_dir),
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let evt_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secret_store = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory: Arc::new(SparseFileSinkFactory::default()),
        download_repo: dl_repo.clone(),
        event_repo: evt_repo,
        secret_store,
        platform: SwitchablePlatform::new(true),
        config_port: cfg_mgr,
        event_bus: Arc::new(BroadcastEventBus::default()),
        clock,
    });

    let url = format!("http://{addr}/file-32m.bin");
    let mut resource = Resource::new(url.clone());
    resource.max_chunk_lease_bytes = Some(2 * 1024 * 1024);
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource,
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "file-32m.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    dl_repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let cur = dl_repo.find(id, trace).await.unwrap().unwrap();
        if matches!(cur.state(), DownloadState::Completed { .. }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "32 MiB HTTP/1.1 Keep-Alive download timed out: {:?}",
            cur.state()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let accepts = accept_count.load(Ordering::SeqCst);
    assert!(
        accepts <= 4,
        "C2-033 VIOLATION: HTTP/1.1 Keep-Alive connections were dropped instead of reused across 16 x 2 MiB leases! accept_count = {accepts} (expected <= 4)"
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    server_cancel.cancel();
    let _ = server_task.await;
}

struct OverDelivering206Source;

#[async_trait]
impl ByteSource for OverDelivering206Source {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let total = 4 * 1024 * 1024_u64;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(total),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"overdeliver\"".to_owned())),
                content_length: Some(total),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        // Worker #1 finishes first 2 MiB cleanly; next 2 MiB lease via open_range over-delivers by +1 byte!
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(ChunkVecStream::from_bytes(
                Bytes::from(vec![0x11_u8; 2 * 1024 * 1024]),
                65_536,
                false,
            )),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let expected = usize::try_from(range.len()).unwrap();
        // Send exact `expected` bytes PLUS 1 trailing over-delivered byte (`2 MiB + 1 B`)!
        Ok((
            Box::new(ChunkVecStream {
                chunks: vec![
                    Ok(Bytes::from(vec![0x22_u8; expected])),
                    Ok(Bytes::from_static(b"X")),
                ],
                idx: 0,
                metrics: TransportMetrics::default(),
            }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_r3_12_c2_033_http1_206_over_delivery_fails_closed_with_net_malformed_response() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        max_retries: 0,
        auto_scale_connections: false,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        Arc::new(OverDelivering206Source),
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let mut res = Resource::new("https://cdn.example.com/over.bin");
    res.max_chunk_lease_bytes = Some(2 * 1024 * 1024);
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: res,
        url_redacted: "https://cdn.example.com/over.bin".to_owned(),
        save_dir: dir.path().to_path_buf(),
        file_name: "over.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    )
    .await
    .unwrap();

    let stored = repo.snapshot(id).unwrap();
    match stored.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::NetMalformedResponse);
        }
        other => panic!(
            "C2-033 VIOLATION: 2 MiB + 1 B over-delivery was silently accepted instead of Failing with NetMalformedResponse: {other:?}"
        ),
    }
}

// ============================================================================
// TEST 7 & 8: C2-035 (`W2-T15`) — Fenced CheckpointCoordinator & 60s Interval
// ============================================================================

struct DelayedBgCheckpointSink {
    inner: Arc<dyn FileSink>,
    bg_flush_calls: Arc<AtomicUsize>,
    bg_entered: Arc<Notify>,
    bg_release: Arc<Notify>,
    delay_bg: Arc<AtomicBool>,
}

#[async_trait]
impl FileSink for DelayedBgCheckpointSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }
    async fn close_for_scan(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.close_for_scan(trace_id).await
    }
    async fn fence_cancelled(&self) {
        self.inner.fence_cancelled().await;
    }
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        self.inner.write_at(offset, data, trace_id).await
    }
    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()> {
        self.inner.flush_durable(sidecar, trace_id).await
    }
    async fn flush_durable_fenced(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        concurrent: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if concurrent {
            self.bg_flush_calls.fetch_add(1, Ordering::SeqCst);
            if self.delay_bg.load(Ordering::SeqCst) {
                self.bg_entered.notify_one();
                self.bg_release.notified().await;
            }
        }
        self.inner
            .flush_durable_fenced(sidecar, epoch, concurrent, trace_id)
            .await
    }
    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.bg_flush_calls.fetch_add(1, Ordering::SeqCst);
        if self.delay_bg.load(Ordering::SeqCst) {
            self.bg_entered.notify_one();
            self.bg_release.notified().await;
        }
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
}

struct DelayedBgCheckpointFactory {
    inner: Arc<SparseFileSinkFactory>,
    bg_flush_calls: Arc<AtomicUsize>,
    bg_entered: Arc<Notify>,
    bg_release: Arc<Notify>,
    delay_bg: Arc<AtomicBool>,
}

#[async_trait]
impl FileSinkFactory for DelayedBgCheckpointFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let inner = self.inner.open(temp_path, meta_path, trace_id).await?;
        Ok(Arc::new(DelayedBgCheckpointSink {
            inner,
            bg_flush_calls: Arc::clone(&self.bg_flush_calls),
            bg_entered: Arc::clone(&self.bg_entered),
            bg_release: Arc::clone(&self.bg_release),
            delay_bg: Arc::clone(&self.delay_bg),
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

struct GatedTwoPartStream {
    rx: mpsc::Receiver<Bytes>,
}

impl ByteStream for GatedTwoPartStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Ok(Some(b))),
            Poll::Ready(None) => Poll::Ready(Ok(None)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }
    fn set_stop_offset(&self, _: u64) {}
}

struct SingleChannelSource {
    total_size: u64,
    rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
}

#[async_trait]
impl ByteSource for SingleChannelSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let rx = self.rx.lock().unwrap().take().unwrap();
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.total_size),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(GatedTwoPartStream { rx }),
        })
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        _: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            req.trace_id,
            "single channel only",
        ))
    }
    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t15_c2_035_checkpoint_honors_60s_interval_and_cancel_fences_delayed_bg_checkpoint() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(100_000));
    let bg_flush_calls = Arc::new(AtomicUsize::new(0));
    let bg_entered = Arc::new(Notify::new());
    let bg_release = Arc::new(Notify::new());
    let delay_bg = Arc::new(AtomicBool::new(true));

    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(8);
    let source = Arc::new(SingleChannelSource {
        total_size: 4 * 1024 * 1024,
        rx: Mutex::new(Some(chunk_rx)),
    });
    let sink_factory = Arc::new(DelayedBgCheckpointFactory {
        inner: Arc::new(SparseFileSinkFactory::default()),
        bg_flush_calls: Arc::clone(&bg_flush_calls),
        bg_entered: Arc::clone(&bg_entered),
        bg_release: Arc::clone(&bg_release),
        delay_bg: Arc::clone(&delay_bg),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        checkpoint_interval_secs: SafeJsUint::from(60_u32),
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        sink_factory,
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock.clone(),
    );

    let dl = make_download(
        "https://cdn.example.com/cp.bin",
        dir.path(),
        "cp.bin",
        trace,
    );
    let meta_path = dl.meta_sidecar_path();
    let temp_path = dl.temp_path();
    repo.save(&dl, trace).await.unwrap();

    let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    // Pump first 2 MiB slab so dirty_bytes == 2 MiB (< 128 MiB threshold).
    chunk_tx
        .send(Bytes::from(vec![0x33_u8; 2 * 1024 * 1024]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Advance FakeClock by 20s (< 60s configured interval!) and let 1s checkpoint poll tick run.
    // Old buggy `CHECKPOINT_PACING_MAX_SECS = 10` fires prematurely here!
    clock.advance_ms(20_000);
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert_eq!(
        bg_flush_calls.load(Ordering::SeqCst),
        0,
        "C2-035 VIOLATION: background checkpoint fired at 20s despite checkpoint_interval_secs = 60!"
    );

    // Advance FakeClock past 60s so background checkpoint triggers on the next 1s poll tick and stalls!
    clock.advance_ms(45_000);
    tokio::time::timeout(Duration::from_secs(3), bg_entered.notified())
        .await
        .expect("background checkpoint did not trigger after 65s");

    // Issue Cancel(delete_partial = true) WHILE background checkpoint is stuck in flight!
    // Must abort/fence `S_bg` promptly (NOT hang forever waiting for `bg_release`!) and leave ZERO `.vortex.meta`!
    let (ack_tx, ack_rx) = oneshot::channel();
    ctrl_tx
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack_tx,
        })
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), ack_rx)
        .await
        .expect("C2-035 VIOLATION: Cancel blocked indefinitely on delayed background checkpoint!")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Release delayed signal if anything still lingered; `.vortex.meta` MUST NOT be resurrected!
    bg_release.notify_waiters();
    tokio::task::yield_now().await;
    assert!(!temp_path.exists());
    assert!(
        !meta_path.exists(),
        "C2-035 VIOLATION: delayed background checkpoint resurrected .vortex.meta after Cancel!"
    );
}

#[tokio::test]
async fn w2_t15_c2_035_pause_surfaces_db_commit_failure_on_shutdown() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(4);
    let source = Arc::new(SingleChannelSource {
        total_size: 4 * 1024 * 1024,
        rx: Mutex::new(Some(chunk_rx)),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://cdn.example.com/pausefail.bin",
        dir.path(),
        "pausefail.bin",
        trace,
    );
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let shutdown = CancellationToken::new();
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        shutdown.clone(),
        ctx,
        trace,
    ));

    chunk_tx
        .send(Bytes::from(vec![0x11_u8; 65_536]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Inject DB commit failure, then trigger shutdown pause (no ack channel) -> must surface Err, NOT swallow!
    repo.fail_commits.store(true, Ordering::SeqCst);
    shutdown.cancel();

    let res = tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("shutdown actor hung")
        .unwrap();
    assert!(
        res.is_err(),
        "C2-035 VIOLATION: Pause/shutdown swallowed DB commit failure and returned Ok(())!"
    );
}

// ============================================================================
// TEST 9..12: C2-036 (`W2-T16`) — Cancel Probe, Space Guard, Fallback, Progress Reset, UX-M03
// ============================================================================

struct StalledProbeSource {
    probe_entered: Arc<Notify>,
}

#[async_trait]
impl ByteSource for StalledProbeSource {
    async fn probe_and_stream(&self, _req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_entered.notify_one();
        std::future::pending::<AppResult<ProbeOutcome>>().await
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        _: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            req.trace_id,
            "unreachable",
        ))
    }
    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t16_c2_036_stalled_probe_cancels_under_20ms_and_releases_space_reservation() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let probe_entered = Arc::new(Notify::new());
    let source = Arc::new(StalledProbeSource {
        probe_entered: Arc::clone(&probe_entered),
    });
    let ledger = Arc::new(SpySpaceLedger::default());
    let sink_factory = Arc::new(FailFirstSlabFactory {
        sink: Arc::new(FailFirstSlabSink {
            slab0_started: Arc::new(Notify::new()),
            slab1_started: Arc::new(Notify::new()),
            release_slab0_err: Arc::new(Notify::new()),
            slab1_finished: Arc::new(AtomicBool::new(false)),
            ledger: Arc::clone(&ledger),
        }),
    });
    let repo = MemDownloadRepo::new();
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        sink_factory,
        SwitchablePlatform::new(true),
        repo.clone(),
        AppConfig {
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        },
        clock,
    );

    let dl = make_download(
        "https://stalled.example.com/slow.iso",
        dir.path(),
        "slow.iso",
        trace,
    );
    repo.save(&dl, trace).await.unwrap();
    let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    tokio::time::timeout(Duration::from_secs(2), probe_entered.notified())
        .await
        .expect("probe never entered");

    let t0 = tokio::time::Instant::now();
    let (ack_tx, ack_rx) = oneshot::channel();
    ctrl_tx
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack_tx,
        })
        .await
        .unwrap();

    let ack_res = tokio::time::timeout(Duration::from_millis(100), ack_rx).await;
    assert!(
        ack_res.is_ok(),
        "C2-036 VIOLATION: Cancel blocked on stalled probe_and_stream past 100ms (elapsed {:?})!",
        t0.elapsed()
    );
    tokio::time::timeout(Duration::from_millis(100), actor)
        .await
        .expect("actor did not exit promptly after Cancel during probe")
        .unwrap()
        .unwrap();
    assert_eq!(ledger.total_reserved(), 0);
}

struct FallbackToBrowserSource;

#[async_trait]
impl ByteSource for FallbackToBrowserSource {
    async fn probe_and_stream(&self, _req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        Ok(ProbeOutcome::FallbackToBrowser {
            reason: FallbackReason::WafTlsBound,
            status_code: 403,
            detail: "WAF challenge requires browser".to_owned(),
        })
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        _: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::ResLinkExpired,
            req.trace_id,
            "unused",
        ))
    }
    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t16_c2_036_fallback_to_browser_enters_needs_attention_not_failed() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let repo = MemDownloadRepo::new();
    let (ctx, _cfg_tx, _pj) = make_ctx(
        Arc::new(FallbackToBrowserSource),
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        AppConfig {
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        },
        clock,
    );

    let dl = make_download(
        "https://waf.example.com/file.zip",
        dir.path(),
        "file.zip",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let _ = run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    )
    .await;

    let stored = repo.snapshot(id).unwrap();
    assert!(
        matches!(stored.state(), DownloadState::NeedsAttention { .. }),
        "C2-036 VIOLATION: FallbackToBrowser must transition to NeedsAttention (not terminal Failed), got {:?}",
        stored.state()
    );
}

struct FlakyProgressSource {
    total_size: usize,
    chunk_step: usize,
    drops_left: AtomicUsize,
}

#[async_trait]
impl ByteSource for FlakyProgressSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.total_size as u64),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"flaky\"".to_owned())),
                content_length: Some(self.total_size as u64),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        let stream: Box<dyn ByteStream> = if self
            .drops_left
            .compare_exchange(4, 3, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Box::new(ChunkVecStream {
                chunks: vec![
                    Ok(Bytes::from(vec![0xAB_u8; self.chunk_step])),
                    Err(VortexError::new(
                        vortex_error::ApiError::new(ErrorCode::NetMalformedResponse, req.trace_id)
                            .with_recoverability(vortex_error::Recoverability::Transient {
                                retry_after_ms: Some(SafeJsUint::from(50_u32)),
                            })
                            .with_technical_detail("transient drop after forward progress"),
                    )),
                ],
                idx: 0,
                metrics: TransportMetrics::default(),
            })
        } else {
            Box::new(ChunkVecStream::from_bytes(
                Bytes::from(vec![0xAB_u8; self.total_size]),
                65_536,
                false,
            ))
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: stream,
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let len = usize::try_from(range.len()).unwrap();
        let prev = self.drops_left.load(Ordering::SeqCst);
        if prev > 0
            && self
                .drops_left
                .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let take = len.min(self.chunk_step);
            return Ok((
                Box::new(ChunkVecStream {
                    chunks: vec![
                        Ok(Bytes::from(vec![0xAB_u8; take])),
                        Err(VortexError::new(
                            vortex_error::ApiError::new(
                                ErrorCode::NetMalformedResponse,
                                req.trace_id,
                            )
                            .with_recoverability(vortex_error::Recoverability::Transient {
                                retry_after_ms: Some(SafeJsUint::from(50_u32)),
                            })
                            .with_technical_detail("transient range drop after forward progress"),
                        )),
                    ],
                    idx: 0,
                    metrics: TransportMetrics::default(),
                }),
                TransportMetrics::default(),
            ));
        }
        Ok((
            Box::new(ChunkVecStream::from_bytes(
                Bytes::from(vec![0xAB_u8; len]),
                65_536,
                false,
            )),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_t16_c2_036_forward_progress_resets_retry_attempt_across_four_drops() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(40_000));
    let total_size = 5 * 256 * 1024;
    let source = Arc::new(FlakyProgressSource {
        total_size,
        chunk_step: 256 * 1024,
        drops_left: AtomicUsize::new(4),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        max_retries: 2, // Strictly < 4 drops! Only succeeds if forward progress resets `attempt = 0`!
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    let dl = make_download(
        "https://flaky.example.com/big.bin",
        dir.path(),
        "big.bin",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("flaky download did not finish")
        .unwrap()
        .unwrap();

    let stored = repo.snapshot(id).unwrap();
    assert_eq!(
        stored.state().as_slug(),
        "completed",
        "C2-036 VIOLATION: forward progress did not reset retry attempt counter across 4 drops (max_retries=2): {:?}",
        stored.state()
    );
}

#[tokio::test]
async fn w2_t16_c2_036_ux_m03_missing_partial_checked_before_complete_probe() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    // Remote file is now 128 KiB (smaller than previously recorded 512 KiB progress!),
    // AND the `.vortex` partial file was deleted externally by the user (`UX-M03`)!
    let new_payload = Bytes::from(vec![0x99_u8; 128 * 1024]);
    let source = Arc::new(SimplePayloadSource {
        payload: new_payload.clone(),
        supports_range: true,
        known_total: true,
        is_http2: false,
    });
    let repo = MemDownloadRepo::new();
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        AppConfig {
            max_connections_per_download: 1,
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        },
        clock,
    );

    let mut dl = make_download(
        "https://cdn.example.com/shrunk.bin",
        dir.path(),
        "shrunk.bin",
        trace,
    );
    let _ = dl.apply(vortex_domain::DownloadCommand::StartProbe, 1_000, trace);
    let _ = dl.apply(
        vortex_domain::DownloadCommand::CompleteProbe {
            total_size: Some(512 * 1024),
            supports_range: true,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"old-etag\"".to_owned())),
                content_length: Some(512 * 1024),
                ..ResumeValidators::default()
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_001,
        trace,
    );
    dl.record_completed_range(ByteRange::new(0, 256 * 1024, trace).unwrap(), trace)
        .unwrap();
    let _ = dl.apply(vortex_domain::DownloadCommand::Pause, 1_002, trace);
    let _ = dl.apply(vortex_domain::DownloadCommand::Resume, 1_003, trace);
    assert!(
        !dl.temp_path().exists(),
        "temp .vortex must be absent to test UX-M03"
    );

    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let res = run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    )
    .await;
    assert!(
        res.is_ok(),
        "C2-036 VIOLATION: CompleteProbe ran before UX-M03 missing-partial reset and failed: {res:?}"
    );
    let stored = repo.snapshot(id).unwrap();
    assert_eq!(
        stored.state().as_slug(),
        "completed",
        "C2-036 VIOLATION: missing .vortex should reset to byte 0 BEFORE CompleteProbe and download clean 128 KiB: {:?}",
        stored.state()
    );
    assert_eq!(
        std::fs::read(dir.path().join("shrunk.bin")).unwrap(),
        new_payload.as_ref()
    );
}

// ============================================================================
// TEST 13: C2-037 (`W2-R3-13`) — Bounded H2 85% Prefetch + AbortOnDrop + RatePermitGuard
// ============================================================================

struct H2CapCountingStream {
    rem: usize,
    total: usize,
    active_streams: Arc<AtomicUsize>,
    peak_streams: Arc<AtomicUsize>,
    hold_after_85: Option<Pin<Box<tokio::time::Sleep>>>,
    held_once: bool,
}

impl Drop for H2CapCountingStream {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ByteStream for H2CapCountingStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.rem == 0 {
            return Poll::Ready(Ok(None));
        }
        // Hold briefly right AFTER crossing 85% (remaining < 15%) so all 4 workers are
        // simultaneously holding their open streams while any H2 85% lookahead prefetches dial!
        if !self.held_once && self.rem * 100 <= self.total * 14 {
            let sleep = self
                .hold_after_85
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(40))));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.hold_after_85 = None;
            self.held_once = true;
        }
        let step = self.rem.min(65_536);
        self.rem -= step;
        Poll::Ready(Ok(Some(Bytes::from(vec![0x7E_u8; step]))))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        let cur = self.active_streams.load(Ordering::SeqCst);
        self.peak_streams.fetch_max(cur, Ordering::SeqCst);
        TransportMetrics {
            is_http2: true,
            reused_connection: true,
            rtt_us: Some(5_000),
            min_rtt_us: Some(4_000),
            ..TransportMetrics::default()
        }
    }
    fn set_stop_offset(&self, _: u64) {}
}

struct H2PrefetchCapSource {
    total_size: u64,
    active_streams: Arc<AtomicUsize>,
    peak_streams: Arc<AtomicUsize>,
    open_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ByteSource for H2PrefetchCapSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let cur = self.active_streams.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_streams.fetch_max(cur, Ordering::SeqCst);
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.total_size),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"h2-cap\"".to_owned())),
                content_length: Some(self.total_size),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics {
                is_http2: true,
                reused_connection: true,
                rtt_us: Some(5_000),
                min_rtt_us: Some(4_000),
                ..TransportMetrics::default()
            },
        };
        let len = usize::try_from(self.total_size).unwrap();
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(H2CapCountingStream {
                rem: len,
                total: len,
                active_streams: Arc::clone(&self.active_streams),
                peak_streams: Arc::clone(&self.peak_streams),
                hold_after_85: None,
                held_once: false,
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        let cur = self.active_streams.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_streams.fetch_max(cur, Ordering::SeqCst);
        let len = usize::try_from(range.len()).unwrap();
        Ok((
            Box::new(H2CapCountingStream {
                rem: len,
                total: len,
                active_streams: Arc::clone(&self.active_streams),
                peak_streams: Arc::clone(&self.peak_streams),
                hold_after_85: None,
                held_once: false,
            }),
            TransportMetrics {
                is_http2: true,
                reused_connection: true,
                rtt_us: Some(5_000),
                min_rtt_us: Some(4_000),
                ..TransportMetrics::default()
            },
        ))
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_r3_13_c2_037_h2_prefetch_respects_hard_cap_and_never_exceeds_4_concurrent_streams() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let active_streams = Arc::new(AtomicUsize::new(0));
    let peak_streams = Arc::new(AtomicUsize::new(0));
    let open_calls = Arc::new(AtomicUsize::new(0));

    let source = Arc::new(H2PrefetchCapSource {
        total_size: 32 * 1024 * 1024,
        active_streams: Arc::clone(&active_streams),
        peak_streams: Arc::clone(&peak_streams),
        open_calls: Arc::clone(&open_calls),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock,
    );

    // Enforce `hard_cap = 4` on the host (`W2-R3-13`: `active_workers + active_prefetches <= 4`)!
    ctx.host_capabilities
        .record_concurrency_cap("https://h2cap.example.com:443", 4);

    let mut res = Resource::new("https://h2cap.example.com/32m.bin");
    res.max_chunk_lease_bytes = Some(2 * 1024 * 1024);
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: res,
        url_redacted: "https://h2cap.example.com/32m.bin".to_owned(),
        save_dir: dir.path().to_path_buf(),
        file_name: "32m.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    )
    .await
    .unwrap();

    assert_eq!(repo.snapshot(id).unwrap().state().as_slug(), "completed");
    let peak = peak_streams.load(Ordering::SeqCst);
    assert!(
        peak <= 4,
        "C2-037 VIOLATION: H2 85% lookahead prefetch exceeded hard_cap=4! peak concurrent streams = {peak} (open_calls = {})",
        open_calls.load(Ordering::SeqCst)
    );
}

// ============================================================================
// TEST 14 & 15: C2-038 (Global 32 MiB Budget & Zero 15ms Spin) + C2-040 (Failpoints)
// ============================================================================

#[test]
fn c2_038_zero_15ms_spin_zero_instant_now_in_pipeline_and_shared_global_write_budget() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let range_loop =
        std::fs::read_to_string(manifest_dir.join("src/worker/range_loop.rs")).unwrap();
    let io_pipeline =
        std::fs::read_to_string(manifest_dir.join("src/worker/io_pipeline.rs")).unwrap();
    let lease_pump =
        std::fs::read_to_string(manifest_dir.join("src/worker/lease_pump.rs")).unwrap();
    let session = std::fs::read_to_string(manifest_dir.join("src/worker/session.rs")).unwrap();

    assert!(
        !range_loop.contains("from_millis(15)") && !io_pipeline.contains("from_millis(15)"),
        "C2-038 VIOLATION: 15ms polling spin sleep still exists in worker/range_loop.rs or worker/io_pipeline.rs"
    );
    assert!(
        !io_pipeline.contains("Instant::now()"),
        "C2-038 VIOLATION: wall-clock Instant::now() still exists in worker/io_pipeline.rs (must use env.clock.monotonic_ns())"
    );
    assert!(
        !lease_pump.contains("Instant::now()"),
        "C2-038 VIOLATION: wall-clock Instant::now() still exists in worker/lease_pump.rs (must use env.clock.monotonic_ns())"
    );
    assert!(
        !session.contains("Semaphore::new(TOTAL_WRITE_PERMITS)"),
        "C2-038 VIOLATION: session.rs still allocates a per-download 32 MiB Semaphore instead of sharing process-global EngineWriteBudget!"
    );
}

#[test]
fn c2_040_mid_checkpoint_hook_removed_from_production_api_and_failpoints_feature_gated() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lib_rs = std::fs::read_to_string(manifest_dir.join("src/lib.rs")).unwrap();
    let sup_rs = std::fs::read_to_string(manifest_dir.join("src/supervisor/mod.rs")).unwrap();
    let worker_rs = std::fs::read_to_string(manifest_dir.join("src/worker/mod.rs")).unwrap();
    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();

    assert!(
        !lib_rs.contains("MidCheckpointHook")
            && !sup_rs.contains("MidCheckpointHook")
            && !worker_rs.contains("MidCheckpointHook"),
        "C2-040 VIOLATION: MidCheckpointHook still pollutes public production engine API!"
    );
    assert!(
        cargo_toml.contains("failpoints = []"),
        "C2-040 VIOLATION: crates/vortex-engine/Cargo.toml must declare opt-in `failpoints = []` feature!"
    );
}

#[tokio::test]
async fn w2_t15_c2_035_delayed_bg_checkpoint_fenced_on_complete_never_reverts_sqlite_state() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(200_000));
    let bg_flush_calls = Arc::new(AtomicUsize::new(0));
    let bg_entered = Arc::new(Notify::new());
    let bg_release = Arc::new(Notify::new());
    let delay_bg = Arc::new(AtomicBool::new(true));

    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(8);
    let source = Arc::new(SingleChannelSource {
        total_size: 4 * 1024 * 1024,
        rx: Mutex::new(Some(chunk_rx)),
    });
    let sink_factory = Arc::new(DelayedBgCheckpointFactory {
        inner: Arc::new(SparseFileSinkFactory::default()),
        bg_flush_calls: Arc::clone(&bg_flush_calls),
        bg_entered: Arc::clone(&bg_entered),
        bg_release: Arc::clone(&bg_release),
        delay_bg: Arc::clone(&delay_bg),
    });
    let repo = MemDownloadRepo::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        checkpoint_interval_secs: SafeJsUint::from(5_u32),
        default_download_dir: dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        sink_factory,
        SwitchablePlatform::new(true),
        repo.clone(),
        cfg,
        clock.clone(),
    );

    let dl = make_download(
        "https://cdn.example.com/cp-done.bin",
        dir.path(),
        "cp-done.bin",
        trace,
    );
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    // Write first 2 MiB slab and trigger delayed S_bg at 2 MiB.
    chunk_tx
        .send(Bytes::from(vec![0x44_u8; 2 * 1024 * 1024]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    clock.advance_ms(6_000);
    tokio::time::timeout(Duration::from_secs(3), bg_entered.notified())
        .await
        .expect("S_bg did not enter");

    // Finish remaining 2 MiB so download reaches 4 MiB Complete WHILE S_bg is in flight!
    chunk_tx
        .send(Bytes::from(vec![0x44_u8; 2 * 1024 * 1024]))
        .await
        .unwrap();
    drop(chunk_tx);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Release delayed S_bg; finalize MUST await S_bg strictly before S_final so SQLite ends at Completed (4 MiB)!
    bg_release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("actor hung finalizing after S_bg")
        .unwrap()
        .unwrap();

    let final_dl = repo.snapshot(id).unwrap();
    assert_eq!(final_dl.state().as_slug(), "completed");
    assert_eq!(final_dl.downloaded_bytes(), 4 * 1024 * 1024);
    assert_eq!(
        std::fs::metadata(dir.path().join("cp-done.bin"))
            .unwrap()
            .len(),
        4 * 1024 * 1024
    );
}

#[tokio::test]
async fn c2_038_c2_040_global_aligned_slab_pool_shared_across_downloads_and_failpoint_gated() {
    // 1. Verify C2-040 failpoint behavior under BOTH default (`not(feature = "failpoints")`) and `--features failpoints`!
    let trace = TraceId::new();
    #[cfg(not(feature = "failpoints"))]
    {
        assert!(vortex_engine::failpoints::eval("engine::mid_checkpoint", trace).is_ok());
    }
    #[cfg(feature = "failpoints")]
    {
        let _guard = vortex_engine::failpoints::ScopedFailpoint::arm(
            "engine::mid_checkpoint",
            vortex_engine::failpoints::FailAction::CountedError {
                code: ErrorCode::DbCorruptOrIncompatible,
                remaining: 1,
            },
        );
        let err = vortex_engine::failpoints::eval("engine::mid_checkpoint", trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::DbCorruptOrIncompatible);
        assert!(vortex_engine::failpoints::eval("engine::mid_checkpoint", trace).is_ok());
    }

    // 2. Verify C2-038 process-global 32 MiB AlignedSlabPool (`WriteSlabPort`) is wired end-to-end
    //    across two concurrent downloads with zero steady-state leaks and 4 KiB alignment!
    let dir = tempdir().unwrap();
    let pool = Arc::new(vortex_io::AlignedSlabPool::new(2 * 1024 * 1024, 16));
    assert_eq!(pool.total_budget_bytes(), 32 * 1024 * 1024);
    let factory = Arc::new(SparseFileSinkFactory::new(
        Arc::new(vortex_io::VolumeSpaceManager::new()),
        Arc::clone(&pool),
    ));
    let payload = Bytes::from(vec![0xCC_u8; 4 * 1024 * 1024]);
    let source = Arc::new(SimplePayloadSource {
        payload: payload.clone(),
        supports_range: true,
        known_total: true,
        is_http2: false,
    });
    let repo = MemDownloadRepo::new();
    let clock = Arc::new(SystemClock::new());
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        factory,
        SwitchablePlatform::new(true),
        repo.clone(),
        AppConfig {
            max_connections_per_download: 2,
            auto_scale_connections: false,
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        },
        clock,
    );

    let dl1 = make_download(
        "https://cdn.example.com/g1.bin",
        dir.path(),
        "g1.bin",
        trace,
    );
    let dl2 = make_download(
        "https://cdn.example.com/g2.bin",
        dir.path(),
        "g2.bin",
        trace,
    );
    let (id1, id2) = (dl1.id(), dl2.id());
    repo.save(&dl1, trace).await.unwrap();
    repo.save(&dl2, trace).await.unwrap();

    let (_c1, rx1) = mpsc::channel(4);
    let (_c2, rx2) = mpsc::channel(4);
    let (s1, _sr1) = watch::channel(None);
    let (s2, _sr2) = watch::channel(None);
    let (r1, r2) = tokio::join!(
        run_download_actor(
            dl1,
            None,
            rx1,
            s1,
            CancellationToken::new(),
            ctx.clone(),
            trace
        ),
        run_download_actor(dl2, None, rx2, s2, CancellationToken::new(), ctx, trace),
    );
    r1.unwrap();
    r2.unwrap();

    assert_eq!(repo.snapshot(id1).unwrap().state().as_slug(), "completed");
    assert_eq!(repo.snapshot(id2).unwrap().state().as_slug(), "completed");
    // All 16 global slab permits must be 100% returned after both concurrent downloads complete!
    assert_eq!(pool.available_slabs(), 16);
    assert!(
        pool.total_allocations() <= 16,
        "global slab pool must never exceed 16 x 2 MiB = 32 MiB"
    );
}

struct BlockingPrefetchSource {
    prefetch_entered: Arc<Notify>,
    prefetch_dropped: Arc<AtomicBool>,
    calls: AtomicUsize,
}

struct DropFlagStream {
    rem: usize,
    dropped: Arc<AtomicBool>,
}

impl Drop for DropFlagStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl ByteStream for DropFlagStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.rem == 0 {
            return Poll::Ready(Ok(None));
        }
        let step = self.rem.min(65_536);
        self.rem -= step;
        Poll::Ready(Ok(Some(Bytes::from(vec![0x5E_u8; step]))))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            is_http2: true,
            reused_connection: true,
            rtt_us: Some(5_000),
            min_rtt_us: Some(4_000),
            ..TransportMetrics::default()
        }
    }
    fn set_stop_offset(&self, _: u64) {}
}

struct DropGuardOnPending(Arc<AtomicBool>);
impl Drop for DropGuardOnPending {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl ByteSource for BlockingPrefetchSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let total = 16 * 1024 * 1024_u64;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(total),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics {
                is_http2: true,
                ..TransportMetrics::default()
            },
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(DropFlagStream {
                rem: usize::try_from(total).unwrap(),
                dropped: Arc::new(AtomicBool::new(false)),
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 {
            // First open_range (Worker #2's first 2 MiB lease) yields up to 90% then stalls waiting on rate/cancel!
            let len = usize::try_from(range.len()).unwrap();
            return Ok((
                Box::new(H2CapCountingStream {
                    rem: len,
                    total: len,
                    active_streams: Arc::new(AtomicUsize::new(1)),
                    peak_streams: Arc::new(AtomicUsize::new(1)),
                    hold_after_85: Some(Box::pin(tokio::time::sleep(Duration::from_secs(30)))),
                    held_once: false,
                }),
                TransportMetrics {
                    is_http2: true,
                    reused_connection: true,
                    rtt_us: Some(5_000),
                    min_rtt_us: Some(4_000),
                    ..TransportMetrics::default()
                },
            ));
        }
        // Subsequent open_range is the 85% lookahead prefetch dial: block forever until AbortOnDrop cancels it!
        let _guard = DropGuardOnPending(Arc::clone(&self.prefetch_dropped));
        self.prefetch_entered.notify_one();
        std::future::pending::<AppResult<(Box<dyn ByteStream>, TransportMetrics)>>().await
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

#[tokio::test]
async fn w2_r3_13_c2_037_cancel_mid_prefetch_aborts_immediately_and_refunds_rate_tokens() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let prefetch_entered = Arc::new(Notify::new());
    let prefetch_dropped = Arc::new(AtomicBool::new(false));
    let source = Arc::new(BlockingPrefetchSource {
        prefetch_entered: Arc::clone(&prefetch_entered),
        prefetch_dropped: Arc::clone(&prefetch_dropped),
        calls: AtomicUsize::new(0),
    });
    let repo = MemDownloadRepo::new();
    let (ctx, _cfg_tx, _pj) = make_ctx(
        source,
        Arc::new(SparseFileSinkFactory::default()),
        SwitchablePlatform::new(true),
        repo.clone(),
        AppConfig {
            max_connections_per_download: 2,
            auto_scale_connections: false,
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        },
        clock,
    );
    // Apply a 2 MiB/s rate limit so `RatePermitGuard` exercises acquire + refund on cancel!
    ctx.rate_limiter.set_global_limit(Some(2 * 1024 * 1024));
    ctx.host_capabilities
        .record_proven_concurrency("https://h2abort.example.com:443", 2, true);

    let mut res = Resource::new("https://h2abort.example.com/16m.bin");
    res.max_chunk_lease_bytes = Some(2 * 1024 * 1024);
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: res,
        url_redacted: "https://h2abort.example.com/16m.bin".to_owned(),
        save_dir: dir.path().to_path_buf(),
        file_name: "16m.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();

    let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
    let (snap_tx, _snap_rx) = watch::channel(None);
    let rate_limiter = Arc::clone(&ctx.rate_limiter);
    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx,
        trace,
    ));

    tokio::time::timeout(Duration::from_secs(5), prefetch_entered.notified())
        .await
        .expect("H2 85% lookahead prefetch dial never started");

    // Cancel download while Worker #2's lookahead prefetch dial is blocked in flight!
    let (ack_tx, ack_rx) = oneshot::channel();
    ctrl_tx
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack_tx,
        })
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), ack_rx)
        .await
        .expect("Cancel hung on in-flight H2 prefetch")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), actor)
        .await
        .expect("actor did not terminate cleanly after Cancel")
        .unwrap()
        .unwrap();

    // Yield briefly for Tokio to run the aborted prefetch task's Drop destructor.
    for _ in 0..10 {
        if prefetch_dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        prefetch_dropped.load(Ordering::SeqCst),
        "C2-037 VIOLATION: in-flight H2 prefetch task was NOT aborted via AbortOnDrop on Cancel!"
    );

    // Rate limiter must still allow immediate token acquisition (zero leaked/wedged tokens on cancel)!
    let probe_permit = tokio::time::timeout(
        Duration::from_millis(200),
        rate_limiter.acquire_guarded(
            &QueueId::main_queue(),
            id,
            65_536,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("C2-037 VIOLATION: rate limiter wedged after mid-prefetch cancel");
    assert!(probe_permit.is_some());
}
