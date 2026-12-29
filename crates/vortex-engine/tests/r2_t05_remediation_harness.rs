//! Adversarial Concurrency, Fault-Injection & Boundary Harness for **`R2-T05`**
//! (`C2-015`, `C2-016`, `C2-021`, `C2-022`, `C2-023`, `C2-024`, `C2-025`, `C2-026`, `C2-030` |
//!  `W2-T08`, `W2-T11`, `W2-T12`, `W2-R3-05`, `W2-R3-08`, `W2-R3-09`, `W2-R3-10`, `W2-R3-11`).
//!
//! Deterministically reproduces every `worker/{session,scaling,endgame,mod}` and `scheduler`
//! concurrency, livelock, deadlock, End-Game overlap/panic, CAS retirement, NTP-step,
//! Wave-2/Worker-1 symmetry, Half-Open/live-config/AIMD, Slow-Edge quarantine, `10 Hz`
//! telemetry, and priority-aging defect.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::items_after_statements
)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::{Barrier, Notify, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, DesktopShellPort,
    DownloadListFilter, DownloadRepository, EventBus, EventLogRepository, FileSink,
    FileSinkFactory, NativeHostRegistryPort, OriginPinnedCredentials, OsClipboardPort,
    OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort, ProbeOutcome,
    ProgressSnapshotDto, ResourceInfo, ResourceRequest, SecretStore, SidecarMetadata,
    SleepInhibitorGuard, SpaceReservationId, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadId,
    DownloadState, FakeClock, HashAlgorithm, Priority, QueueId, RangeSet, Resource,
    ResumeValidators,
};
use vortex_engine::actors::PersistenceHandle;
use vortex_engine::{
    ActorControlMsg, BroadcastEventBus, EngineContext, HierarchicalRateLimiter,
    MultiQueueScheduler, SmartHostProfileCache, SubmitDecision, run_download_actor,
};
use vortex_error::{ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};
use vortex_observability::SecretString;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Deterministic Mock Infrastructure
// ---------------------------------------------------------------------------

struct NoopSleepGuard;
impl SleepInhibitorGuard for NoopSleepGuard {}

struct MockPlatform;

impl OsIdentityPort for MockPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-R2T05".to_owned())
    }
}

impl OsPowerPort for MockPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(NoopSleepGuard))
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
}

#[async_trait]
impl OsSecurityPort for MockPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn verify_open_file_handle(
        &self,
        _file: &std::fs::File,
        anchor_dir: &Path,
        _trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        Ok(anchor_dir.to_path_buf())
    }
    fn bind_pid_to_kill_on_close_job(
        &self,
        _pid: u32,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        struct NoopJob;
        impl vortex_application::ChildJobGuard for NoopJob {}
        Ok(Box::new(NoopJob))
    }
}

impl NativeHostRegistryPort for MockPlatform {
    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
}

impl OsNetworkProbePort for MockPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for MockPlatform {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        Some(100 * 1024 * MIB)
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
}

impl OsClipboardPort for MockPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }
    fn read_clipboard_unprotected_text(&self, _max_utf16_units: usize) -> Option<SecretString> {
        None
    }
    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0xA5);
        Ok(())
    }
}

struct NoopSecretStore;

#[async_trait]
impl SecretStore for NoopSecretStore {
    async fn store(
        &self,
        _download_id: DownloadId,
        _creds: &OriginPinnedCredentials,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn load(
        &self,
        _download_id: DownloadId,
        _trace_id: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(None)
    }
    async fn delete(&self, _download_id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

struct NoopEventRepo;

#[async_trait]
impl EventLogRepository for NoopEventRepo {
    async fn append(&self, _events: &[DomainEventEnvelope], _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn list_for_download(
        &self,
        _id: DownloadId,
        _limit: usize,
        _trace_id: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>> {
        Ok(Vec::new())
    }
    async fn prune_before(&self, _cutoff_unix_ms: i64, _trace_id: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct MemDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    save_notify: Notify,
}

impl MemDownloadRepo {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            save_notify: Notify::new(),
        })
    }

    fn get(&self, id: DownloadId) -> Option<Download> {
        self.rows.lock().unwrap().get(&id).cloned()
    }
}

#[async_trait]
impl DownloadRepository for MemDownloadRepo {
    async fn save(&self, download: &Download, _trace_id: TraceId) -> AppResult<()> {
        self.rows
            .lock()
            .unwrap()
            .insert(download.id(), download.clone());
        self.save_notify.notify_waiters();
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
        let mut guard = self.rows.lock().unwrap();
        if let Some(existing) = guard.get(&id).cloned() {
            let mut segs = existing.segments().clone();
            for r in completed.iter() {
                let _ = segs.record_completed_range(r, trace_id);
            }
            let mut times = *existing.times();
            times.touch_updated(updated_at_ms);
            let rebuilt = Download::from_persisted(
                vortex_domain::PersistedDownload {
                    id: existing.id(),
                    resource: existing.resource().clone(),
                    save_dir: existing.save_dir().to_path_buf(),
                    file_name: existing.file_name().to_owned(),
                    state: state.clone(),
                    segments: segs,
                    priority: existing.priority(),
                    category_id: existing.category_id().clone(),
                    queue_id: existing.queue_id().clone(),
                    expected_hash: existing.expected_hash().cloned(),
                    times,
                },
                trace_id,
            )?;
            guard.insert(id, rebuilt);
        }
        self.save_notify.notify_waiters();
        Ok(())
    }
    async fn update_verified_checksum(
        &self,
        _id: DownloadId,
        _verified: Option<&Checksum>,
        _updated_at_ms: i64,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        Ok(true)
    }
    async fn update_queue_and_priority(
        &self,
        _id: DownloadId,
        _queue_id: Option<&QueueId>,
        _priority: Option<Priority>,
        _updated_at_ms: i64,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        Ok(true)
    }
    async fn find(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<Option<Download>> {
        Ok(self.rows.lock().unwrap().get(&id).cloned())
    }
    async fn exists_non_terminal_with_url(
        &self,
        _normalized_url: &str,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        Ok(false)
    }
    async fn find_active_or_completed_by_normalized_url(
        &self,
        _normalized_url: &str,
        _file_name: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<Option<Download>> {
        Ok(None)
    }
    async fn list_filtered_page(
        &self,
        _filter: &DownloadListFilter,
        _trace_id: TraceId,
    ) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }
    async fn list_all(&self, _trace_id: TraceId) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }
    async fn delete(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }
    fn quarantined_count(&self) -> u64 {
        0
    }
}

/// Instrumented space ledger tracking exact `record_written` byte totals (detects `C2-016` double-deduction).
struct RecordingSpaceLedger {
    next_id: AtomicU64,
    recorded_written: AtomicU64,
}

impl RecordingSpaceLedger {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            recorded_written: AtomicU64::new(0),
        })
    }
    fn recorded_written_bytes(&self) -> u64 {
        self.recorded_written.load(Ordering::SeqCst)
    }
}

impl VolumeSpaceLedger for RecordingSpaceLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        _bytes: u64,
        _min_free_reserve: u64,
        _trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        Ok(SpaceReservationId(
            self.next_id.fetch_add(1, Ordering::Relaxed),
        ))
    }
    fn record_written(&self, _id: SpaceReservationId, written_bytes: u64) {
        self.recorded_written
            .fetch_add(written_bytes, Ordering::SeqCst);
    }
    fn release(&self, _id: SpaceReservationId) {}
    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(100 * 1024 * MIB)
    }
    fn check_file_size_supported(
        &self,
        _target_dir: &Path,
        _total_size: u64,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
}

/// In-memory instrumented `FileSink` tracking every written `(offset, end)` interval and exact
/// overlapping byte counts (`0` expected under `C2-016`) + write counts.
struct RecordingSink {
    writes: Mutex<Vec<(u64, u64)>>,
    covered: Mutex<RangeSet>,
    overlapping_bytes: AtomicU64,
    write_calls: AtomicU64,
    total_written: AtomicU64,
    write_notify: Notify,
    final_size: AtomicU64,
    write_delay: Mutex<Option<Duration>>,
}

impl RecordingSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            writes: Mutex::new(Vec::new()),
            covered: Mutex::new(RangeSet::new()),
            overlapping_bytes: AtomicU64::new(0),
            write_calls: AtomicU64::new(0),
            total_written: AtomicU64::new(0),
            write_notify: Notify::new(),
            final_size: AtomicU64::new(0),
            write_delay: Mutex::new(None),
        })
    }

    fn overlapping_bytes(&self) -> u64 {
        self.overlapping_bytes.load(Ordering::SeqCst)
    }

    fn write_calls(&self) -> u64 {
        self.write_calls.load(Ordering::SeqCst)
    }

    fn covered_snapshot(&self) -> RangeSet {
        self.covered.lock().unwrap().clone()
    }
}

#[async_trait]
impl FileSink for RecordingSink {
    async fn prepare(&self, total_size: Option<u64>, _trace_id: TraceId) -> AppResult<bool> {
        if let Some(sz) = total_size {
            self.final_size.store(sz, Ordering::SeqCst);
        }
        Ok(true)
    }
    async fn truncate_to_zero(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn write_at(&self, offset: u64, data: Bytes, _trace_id: TraceId) -> AppResult<()> {
        let delay = *self.write_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let len = data.len() as u64;
        if len > 0 {
            let end = offset.saturating_add(len);
            {
                let mut cov = self.covered.lock().unwrap();
                let before = cov.total_bytes();
                if let Some(r) = ByteRange::try_new(offset, end) {
                    cov.insert(r);
                }
                let added = cov.total_bytes().saturating_sub(before);
                let overlap = len.saturating_sub(added);
                if overlap > 0 {
                    self.overlapping_bytes.fetch_add(overlap, Ordering::SeqCst);
                }
            }
            self.writes.lock().unwrap().push((offset, end));
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            self.total_written.fetch_add(len, Ordering::SeqCst);
            self.write_notify.notify_waiters();
        }
        Ok(())
    }
    async fn flush_durable(&self, _sidecar: &SidecarMetadata, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn flush_durable_concurrent(
        &self,
        _sidecar: &SidecarMetadata,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn read_at(&self, _offset: u64, _len: usize, _trace_id: TraceId) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }
    async fn verify_hash(
        &self,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }
    async fn finalize(&self, _final_path: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(self.final_size.load(Ordering::SeqCst))
    }
}

impl RecordingSink {
    fn total_bytes_written(&self) -> u64 {
        self.total_written.load(Ordering::SeqCst)
    }
}

struct RecordingSinkFactory {
    sink: Arc<RecordingSink>,
    ledger: Arc<RecordingSpaceLedger>,
}

impl RecordingSinkFactory {
    fn new() -> (Arc<Self>, Arc<RecordingSink>, Arc<RecordingSpaceLedger>) {
        let sink = RecordingSink::new();
        let ledger = RecordingSpaceLedger::new();
        let f = Arc::new(Self {
            sink: Arc::clone(&sink),
            ledger: Arc::clone(&ledger),
        });
        (f, sink, ledger)
    }
}

#[async_trait]
impl FileSinkFactory for RecordingSinkFactory {
    async fn open(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        Ok(self.sink.clone())
    }
    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        self.ledger.clone()
    }
    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }
    async fn read_existing_slice(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _offset: u64,
        _len: usize,
        _trace_id: TraceId,
    ) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }
}

fn build_actor_env(
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    cfg: AppConfig,
    clock: Arc<dyn Clock>,
) -> (
    EngineContext,
    Arc<MemDownloadRepo>,
    watch::Sender<Arc<AppConfig>>,
    tokio::task::JoinHandle<()>,
) {
    let repo = MemDownloadRepo::new();
    let event_repo: Arc<dyn EventLogRepository> = Arc::new(NoopEventRepo);
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let (persistence, persist_join) = PersistenceHandle::spawn(repo.clone(), event_repo, bus);
    let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
    let rate_limiter = Arc::new(HierarchicalRateLimiter::new(None, Arc::clone(&clock)));
    let host_capabilities = Arc::new(SmartHostProfileCache::new(Arc::clone(&clock)));
    let ctx = EngineContext {
        byte_source,
        sink_factory,
        persistence,
        secret_store: Arc::new(NoopSecretStore),
        platform: Arc::new(MockPlatform),
        clock,
        config_rx: cfg_rx,
        host_capabilities,
        rate_limiter,
        bbr_saturation_rollbacks: Arc::new(AtomicU64::new(0)),
        write_budget: Arc::new(Semaphore::new(512)),
    };
    (ctx, repo, cfg_tx, persist_join)
}

fn make_download(
    url: &str,
    dir: &Path,
    name: &str,
    max_chunk_lease_bytes: Option<u64>,
    trace: TraceId,
) -> Download {
    let mut resource = Resource::new(url.to_owned());
    resource.max_chunk_lease_bytes = max_chunk_lease_bytes;
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource,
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

// ---------------------------------------------------------------------------
// Generic Controllable ByteStream
// ---------------------------------------------------------------------------

struct ChannelStream {
    rx: mpsc::Receiver<AppResult<Bytes>>,
    metrics: TransportMetrics,
    stop_offset: Arc<AtomicU64>,
    dropped_flag: Option<Arc<AtomicBool>>,
    active_counter: Option<Arc<AtomicUsize>>,
    panic_on_poll: bool,
}

impl Drop for ChannelStream {
    fn drop(&mut self) {
        if let Some(f) = &self.dropped_flag {
            f.store(true, Ordering::SeqCst);
        }
        if let Some(c) = &self.active_counter {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl ByteStream for ChannelStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        assert!(!self.panic_on_poll, "boom: injected hedge worker panic");
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(b))) => Poll::Ready(Ok(Some(b))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            Poll::Ready(None) => Poll::Ready(Ok(None)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }
    fn set_stop_offset(&self, stop_offset: u64) {
        self.stop_offset.fetch_min(stop_offset, Ordering::SeqCst);
    }
}

/// Fast in-memory deterministic range stream that yields `chunk_size` slices up to `len`.
struct FastRangeStream {
    remaining: u64,
    chunk_size: usize,
    metrics: TransportMetrics,
    active_counter: Option<Arc<AtomicUsize>>,
    stop_offset: Arc<AtomicU64>,
    cursor: u64,
    delay: Option<Duration>,
    pending_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Drop for FastRangeStream {
    fn drop(&mut self) {
        if let Some(c) = &self.active_counter {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl ByteStream for FastRangeStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let stop = self.stop_offset.load(Ordering::Acquire);
        if self.remaining == 0 || self.cursor >= stop {
            return Poll::Ready(Ok(None));
        }
        if let Some(d) = self.delay {
            let sleep = self
                .pending_sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(d)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.pending_sleep = None;
        }
        let allowed = self.remaining.min(stop.saturating_sub(self.cursor));
        let take = usize::try_from(allowed.min(self.chunk_size as u64)).unwrap_or(65_536);
        self.remaining = self.remaining.saturating_sub(take as u64);
        self.cursor = self.cursor.saturating_add(take as u64);
        Poll::Ready(Ok(Some(Bytes::from(vec![0xA5_u8; take]))))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }
    fn set_stop_offset(&self, stop_offset: u64) {
        self.stop_offset.fetch_min(stop_offset, Ordering::SeqCst);
    }
}

// ===========================================================================
// 1. W2-T08 / C2-015: Closed `ctrl_rx` 100% CPU Livelock & Retry Short-Circuit
// ===========================================================================

struct StalledOrRetrySource {
    fail_with_retry_after: bool,
    probe_count: AtomicU32,
    opened_notify: Arc<Notify>,
    _hold_tx: Mutex<Vec<mpsc::Sender<AppResult<Bytes>>>>,
}

#[async_trait]
impl ByteSource for StalledOrRetrySource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_count.fetch_add(1, Ordering::SeqCst);
        if self.fail_with_retry_after {
            let api = vortex_error::ApiError::new(ErrorCode::NetRateLimited, req.trace_id)
                .with_recoverability(Recoverability::Transient {
                    retry_after_ms: Some(SafeJsUint::from(60_000_u32)),
                })
                .with_technical_detail("simulated 429 retry-after 60s");
            return Err(VortexError::new(api));
        }
        let (tx, rx) = mpsc::channel(4);
        // Send one small chunk then stall open so session enters active loop
        let _ = tx.send(Ok(Bytes::from(vec![1_u8; 4096]))).await;
        self._hold_tx.lock().unwrap().push(tx);
        self.opened_notify.notify_waiters();
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(4 * MIB),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(ChannelStream {
                rx,
                metrics: TransportMetrics::default(),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                dropped_flag: None,
                active_counter: None,
                panic_on_poll: false,
            }),
        })
    }
    async fn open_range(
        &self,
        _req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let (tx, rx) = mpsc::channel(1);
        self._hold_tx.lock().unwrap().push(tx);
        Ok((
            Box::new(ChannelStream {
                rx,
                metrics: TransportMetrics::default(),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                dropped_flag: None,
                active_counter: None,
                panic_on_poll: false,
            }),
            TransportMetrics::default(),
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test]
async fn w2_t08_c2_015_dropped_ctrl_tx_exits_cleanly_in_session_and_retry_without_spin() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));

    // Part A: Dropping `ctrl_tx` inside active session must initiate clean pause & exit
    // (pre-fix spins forever at 100% CPU matching `ctrl_rx.recv() == None` in `biased; select!`).
    let opened = Arc::new(Notify::new());
    let src_a = Arc::new(StalledOrRetrySource {
        fail_with_retry_after: false,
        probe_count: AtomicU32::new(0),
        opened_notify: Arc::clone(&opened),
        _hold_tx: Mutex::new(Vec::new()),
    });
    let (sink_factory_a, _, _) = RecordingSinkFactory::new();
    let cfg_a = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx_a, repo_a, _cfg_tx_a, persist_a) =
        build_actor_env(src_a, sink_factory_a, cfg_a, clock.clone());
    let dl_a = make_download(
        "https://cdn.vortex.test/a.bin",
        dir.path(),
        "a.bin",
        None,
        trace,
    );
    let dl_a_id = dl_a.id();
    let (ctrl_tx_a, ctrl_rx_a) = mpsc::channel(4);
    let (snap_tx_a, _snap_rx_a) = watch::channel(None);
    let shutdown_a = CancellationToken::new();

    let actor_a = tokio::spawn(run_download_actor(
        dl_a,
        None,
        ctrl_rx_a,
        snap_tx_a,
        shutdown_a.clone(),
        ctx_a.clone(),
        trace,
    ));

    opened.notified().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(ctrl_tx_a);

    let res_a = tokio::time::timeout(Duration::from_millis(800), actor_a).await;
    assert!(
        res_a.is_ok(),
        "C2-015 / W2-T08: dropping ctrl_tx during active session caused infinite livelock!"
    );
    assert!(res_a.unwrap().unwrap().is_ok());
    let stored_a = repo_a.get(dl_a_id).expect("paused download saved");
    assert_eq!(stored_a.state().as_slug(), "paused");
    drop(ctx_a);
    let _ = persist_a.await;

    // Part B: Dropping `ctrl_tx` inside retry backoff must NOT short-circuit the 60s sleep to
    // spam immediate retries, and must cleanly pause & exit!
    let src_b = Arc::new(StalledOrRetrySource {
        fail_with_retry_after: true,
        probe_count: AtomicU32::new(0),
        opened_notify: Arc::new(Notify::new()),
        _hold_tx: Mutex::new(Vec::new()),
    });
    let (sink_factory_b, _, _) = RecordingSinkFactory::new();
    let cfg_b = AppConfig {
        max_retries: 5,
        ..AppConfig::default()
    };
    let (ctx_b, repo_b, _cfg_tx_b, persist_b) =
        build_actor_env(src_b.clone(), sink_factory_b, cfg_b, clock);
    let dl_b = make_download(
        "https://cdn.vortex.test/b.bin",
        dir.path(),
        "b.bin",
        None,
        trace,
    );
    let dl_b_id = dl_b.id();
    let (ctrl_tx_b, ctrl_rx_b) = mpsc::channel(4);
    let (snap_tx_b, _snap_rx_b) = watch::channel(None);
    let shutdown_b = CancellationToken::new();

    let actor_b = tokio::spawn(run_download_actor(
        dl_b,
        None,
        ctrl_rx_b,
        snap_tx_b,
        shutdown_b,
        ctx_b.clone(),
        trace,
    ));

    // Wait until retry #1 is scheduled
    for _ in 0..50 {
        if repo_b
            .get(dl_b_id)
            .is_some_and(|d| d.state().as_slug() == "retrying")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(src_b.probe_count.load(Ordering::SeqCst), 1);

    drop(ctrl_tx_b);

    let res_b = tokio::time::timeout(Duration::from_millis(800), actor_b).await;
    assert!(
        res_b.is_ok(),
        "C2-015 / W2-T08: dropping ctrl_tx during retry backoff failed to exit cleanly!"
    );
    assert_eq!(
        src_b.probe_count.load(Ordering::SeqCst),
        1,
        "C2-015 / W2-T08: dropping ctrl_tx short-circuited 60s retry backoff and spammed retries!"
    );
    let stored_b = repo_b.get(dl_b_id).expect("paused download saved");
    assert_eq!(stored_b.state().as_slug(), "paused");
    drop(ctx_b);
    let _ = persist_b.await;
}

// ===========================================================================
// 2. W2-T12 / C2-030: `256`-Slot `report_rx` Pause Teardown Deadlock & Loss
// ===========================================================================

struct FloodReportByteSource {
    total_size: u64,
}

#[async_trait]
impl ByteSource for FloodReportByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(FastRangeStream {
                remaining: self.total_size,
                chunk_size: 65_536,
                metrics: TransportMetrics::default(),
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: 0,
                delay: None,
                pending_sleep: None,
            }),
        })
    }
    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 65_536,
                metrics: TransportMetrics::default(),
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: None,
                pending_sleep: None,
            }),
            TransportMetrics::default(),
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_t12_c2_030_full_report_channel_pause_teardown_drains_without_deadlock_or_loss() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));
    let url = "https://flood.vortex.test/32mib.bin";

    // Run 3 deterministic iterations with 16 workers blasting 64 KiB leases (> 300 reports > 256 cap)
    // and firing Pause mid-flood so `report_rx` is saturated when teardown begins!
    for round in 0..3 {
        let (sink_factory, sink, _) = RecordingSinkFactory::new();
        let src: Arc<dyn ByteSource> = Arc::new(FloodReportByteSource {
            total_size: 64 * MIB,
        });
        let cfg = AppConfig {
            max_connections_per_download: 16,
            auto_scale_connections: false,
            ..AppConfig::default()
        };
        let (ctx, repo, _cfg_tx, persist) = build_actor_env(src, sink_factory, cfg, clock.clone());
        // Pre-seed proven concurrency so all 16 workers launch immediately at t=0
        ctx.host_capabilities
            .record_proven_concurrency(url, 16, false);
        ctx.host_capabilities
            .record_proven_concurrency("flood.vortex.test", 16, false);

        let dl = make_download(
            url,
            dir.path(),
            &format!("flood-{round}.bin"),
            Some(64 * KIB),
            trace,
        );
        let dl_id = dl.id();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(4);
        let (snap_tx, _snap_rx) = watch::channel(None);
        let shutdown = CancellationToken::new();

        let actor = tokio::spawn(run_download_actor(
            dl,
            None,
            ctrl_rx,
            snap_tx,
            shutdown,
            ctx.clone(),
            trace,
        ));

        // Wait until >= 150 slabs (> 450 WorkerReports across StreamOpened/ChunkWritten/LeaseFinished)
        // have hit the sink, then immediately trigger Pause mid-storm!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while sink.write_calls() < 150 && tokio::time::Instant::now() < deadline {
            sink.write_notify.notified().await;
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = ctrl_tx
            .send(ActorControlMsg::Pause {
                trace_id: trace,
                ack: ack_tx,
            })
            .await;

        let ack_res = tokio::time::timeout(Duration::from_secs(2), ack_rx).await;
        assert!(
            ack_res.is_ok(),
            "C2-030 / W2-T12: Pause deadlocked waiting for workers blocked on full 256-slot report_tx (round {round})!"
        );
        let actor_res = tokio::time::timeout(Duration::from_secs(2), actor).await;
        assert!(
            actor_res.is_ok(),
            "C2-030 / W2-T12: run_download_actor hung during post-loop join (round {round})!"
        );
        let saved = repo.get(dl_id).expect("saved state after pause");
        let sink_written = sink.covered_snapshot();
        assert!(
            saved.segments().completed().total_bytes() >= sink_written.total_bytes(),
            "C2-030 / W2-T12: lost committed byte ranges on Pause teardown (persisted={}, sink={})!",
            saved.segments().completed().total_bytes(),
            sink_written.total_bytes()
        );

        drop(ctx);
        let _ = persist.await;
    }
}

// ===========================================================================
// 3. W2-R3-05 / C2-016: Victim-Cancelling End-Game & Hedge Panic Isolation
// ===========================================================================

struct EndGameAdversarialSource {
    total_size: u64,
    tail_start: u64,
    tail_opens: AtomicU32,
    victim_dropped: Arc<AtomicBool>,
    victim_unblock: Arc<Notify>,
    hedge_panics: bool,
    hedge_panicked: Arc<AtomicBool>,
    clock: Arc<FakeClock>,
}

#[async_trait]
impl ByteSource for EndGameAdversarialSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics {
                    rtt_us: Some(10_000),
                    min_rtt_us: Some(10_000),
                    ..TransportMetrics::default()
                },
            }),
            initial_stream: Box::new(FastRangeStream {
                remaining: self.total_size,
                chunk_size: 256 * 1024,
                metrics: TransportMetrics {
                    rtt_us: Some(10_000),
                    min_rtt_us: Some(10_000),
                    ..TransportMetrics::default()
                },
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: 0,
                delay: None,
                pending_sleep: None,
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let metrics = TransportMetrics {
            rtt_us: Some(10_000),
            min_rtt_us: Some(10_000),
            ..TransportMetrics::default()
        };
        if range.start() >= self.tail_start {
            let open_n = self.tail_opens.fetch_add(1, Ordering::SeqCst);
            if open_n == 0 {
                // First tail open = VICTIM worker: sends 64 KiB, stalls until unblocked, then
                // tries to emit overlapping tail bytes (or completes if hedge panicked!).
                let (tx, rx) = mpsc::channel(16);
                let unblock = Arc::clone(&self.victim_unblock);
                let clock = Arc::clone(&self.clock);
                let total_tail = range.len();
                tokio::spawn(async move {
                    let first = 64 * KIB;
                    if tx
                        .send(Ok(Bytes::from(vec![0x11_u8; first as usize])))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    // Wait briefly so worker calls `reset_lease` and consumes the first 64 KiB
                    // at t0, THEN advance virtual clock +3s so victim appears genuinely stalled!
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    clock.advance_ms(3_000);
                    unblock.notified().await;
                    let mut rem = total_tail.saturating_sub(first);
                    while rem > 0 {
                        let take = rem.min(64 * KIB) as usize;
                        if tx.send(Ok(Bytes::from(vec![0x11_u8; take]))).await.is_err() {
                            return;
                        }
                        rem -= take as u64;
                        tokio::task::yield_now().await;
                    }
                });
                return Ok((
                    Box::new(ChannelStream {
                        rx,
                        metrics,
                        stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                        dropped_flag: Some(Arc::clone(&self.victim_dropped)),
                        active_counter: None,
                        panic_on_poll: false,
                    }),
                    metrics,
                ));
            }

            // Second tail open = END-GAME HEDGE!
            if self.hedge_panics {
                self.hedge_panicked.store(true, Ordering::SeqCst);
                let unblock = Arc::clone(&self.victim_unblock);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    unblock.notify_waiters();
                });
                let (_tx, rx) = mpsc::channel(1);
                return Ok((
                    Box::new(ChannelStream {
                        rx,
                        metrics,
                        stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                        dropped_flag: None,
                        active_counter: None,
                        panic_on_poll: true,
                    }),
                    metrics,
                ));
            }

            // Fast hedge: sends first chunk, immediately unblocks victim to race overlapping bytes,
            // and finishes the tail rapidly!
            let (tx, rx) = mpsc::channel(32);
            let unblock = Arc::clone(&self.victim_unblock);
            let hedge_len = range.len();
            tokio::spawn(async move {
                let first = hedge_len.min(64 * KIB) as usize;
                let _ = tx.send(Ok(Bytes::from(vec![0x22_u8; first]))).await;
                // Give victim a chance to wake up right after hedge's first chunk arrives!
                tokio::time::sleep(Duration::from_millis(15)).await;
                unblock.notify_waiters();
                let mut rem = hedge_len.saturating_sub(first as u64);
                while rem > 0 {
                    let take = rem.min(128 * KIB) as usize;
                    if tx.send(Ok(Bytes::from(vec![0x22_u8; take]))).await.is_err() {
                        return;
                    }
                    rem -= take as u64;
                }
            });
            return Ok((
                Box::new(ChannelStream {
                    rx,
                    metrics,
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    dropped_flag: None,
                    active_counter: None,
                    panic_on_poll: false,
                }),
                metrics,
            ));
        }

        // Fast non-tail ranges
        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 256 * 1024,
                metrics,
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: None,
                pending_sleep: None,
            }),
            metrics,
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_r3_05_c2_016_endgame_victim_cancel_zero_overlap_exact_space_and_hedge_panic_isolation()
{
    let dir = tempdir().unwrap();
    let trace = TraceId::new();

    // Part A: Victim-cancelling hedge guarantees ZERO overlapping disk writes and EXACT 64 MiB space deduction!
    let total_size = 64 * MIB;
    let tail_start = 63 * MIB;
    let clock_a = Arc::new(FakeClock::new(10_000));
    let victim_dropped = Arc::new(AtomicBool::new(false));
    let src_a = Arc::new(EndGameAdversarialSource {
        total_size,
        tail_start,
        tail_opens: AtomicU32::new(0),
        victim_dropped: Arc::clone(&victim_dropped),
        victim_unblock: Arc::new(Notify::new()),
        hedge_panics: false,
        hedge_panicked: Arc::new(AtomicBool::new(false)),
        clock: Arc::clone(&clock_a),
    });
    let (sink_factory_a, sink_a, ledger_a) = RecordingSinkFactory::new();
    let cfg_a = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx_a, repo_a, _cfg_tx_a, persist_a) =
        build_actor_env(src_a.clone(), sink_factory_a, cfg_a, clock_a.clone());
    let url_a = "https://endgame.vortex.test/64mib.bin";
    ctx_a
        .host_capabilities
        .record_proven_concurrency(url_a, 4, false);

    let dl_a = make_download(url_a, dir.path(), "eg-a.bin", Some(MIB), trace);
    let dl_a_id = dl_a.id();
    let (_ctrl_tx_a, ctrl_rx_a) = mpsc::channel(4);
    let (snap_tx_a, _snap_rx_a) = watch::channel(None);

    let res_a = tokio::time::timeout(
        Duration::from_secs(10),
        run_download_actor(
            dl_a,
            None,
            ctrl_rx_a,
            snap_tx_a,
            CancellationToken::new(),
            ctx_a.clone(),
            trace,
        ),
    )
    .await;
    assert!(
        res_a.is_ok(),
        "Part A End-Game timed out (tail_opens={}, victim_dropped={}, sink_written={}, sink_overlap={}, ledger_written={})",
        src_a.tail_opens.load(Ordering::SeqCst),
        victim_dropped.load(Ordering::SeqCst),
        sink_a.total_bytes_written(),
        sink_a.overlapping_bytes(),
        ledger_a.recorded_written_bytes()
    );
    res_a.unwrap().unwrap();

    assert!(
        src_a.tail_opens.load(Ordering::SeqCst) >= 2,
        "C2-016: End-Game hedge must have launched for slow 1 MiB tail of 64 MiB download"
    );
    assert_eq!(
        sink_a.overlapping_bytes(),
        0,
        "C2-016 / W2-R3-05: FileSink recorded overlapping duplicate writes between victim and hedge!"
    );
    assert_eq!(
        ledger_a.recorded_written_bytes(),
        total_size,
        "C2-016 / W2-R3-05: VolumeSpaceLedger double-deducted hedged bytes!"
    );
    assert!(
        victim_dropped.load(Ordering::SeqCst),
        "C2-016 / W2-R3-05: victim worker stream must be cancelled and dropped on hedge takeover"
    );
    assert_eq!(repo_a.get(dl_a_id).unwrap().state().as_slug(), "completed");
    drop(ctx_a);
    let _ = persist_a.await;

    // Part B: Panic inside End-Game hedge task is isolated so victim finishes 64 MiB cleanly!
    let clock_b = Arc::new(FakeClock::new(10_000));
    let hedge_panicked = Arc::new(AtomicBool::new(false));
    let src_b = Arc::new(EndGameAdversarialSource {
        total_size,
        tail_start,
        tail_opens: AtomicU32::new(0),
        victim_dropped: Arc::new(AtomicBool::new(false)),
        victim_unblock: Arc::new(Notify::new()),
        hedge_panics: true,
        hedge_panicked: Arc::clone(&hedge_panicked),
        clock: Arc::clone(&clock_b),
    });
    let (sink_factory_b, sink_b, ledger_b) = RecordingSinkFactory::new();
    let cfg_b = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx_b, repo_b, _cfg_tx_b, persist_b) =
        build_actor_env(src_b, sink_factory_b, cfg_b, clock_b);
    let url_b = "https://endgame-panic.vortex.test/64mib.bin";
    ctx_b
        .host_capabilities
        .record_proven_concurrency(url_b, 4, false);

    let dl_b = make_download(url_b, dir.path(), "eg-b.bin", Some(MIB), trace);
    let dl_b_id = dl_b.id();
    let (_ctrl_tx_b, ctrl_rx_b) = mpsc::channel(4);
    let (snap_tx_b, _snap_rx_b) = watch::channel(None);

    let res_b = tokio::time::timeout(
        Duration::from_secs(10),
        run_download_actor(
            dl_b,
            None,
            ctrl_rx_b,
            snap_tx_b,
            CancellationToken::new(),
            ctx_b.clone(),
            trace,
        ),
    )
    .await;
    assert!(res_b.is_ok(), "Part B hedge-panic timed out");
    res_b.unwrap().unwrap();

    assert!(
        hedge_panicked.load(Ordering::SeqCst),
        "expected hedge panic to fire"
    );
    assert_eq!(
        repo_b.get(dl_b_id).unwrap().state().as_slug(),
        "completed",
        "C2-016 / W2-R3-05: hedge panic killed download instead of letting victim complete cleanly!"
    );
    assert_eq!(sink_b.overlapping_bytes(), 0);
    assert_eq!(ledger_b.recorded_written_bytes(), total_size);
    drop(ctx_b);
    let _ = persist_b.await;
}

// ===========================================================================
// 4. W2-R3-08 / C2-021: Atomic CAS Step-Down (No 16->1 Collapse) & Replenish
// ===========================================================================

struct CasScalingByteSource {
    total_size: u64,
    phase: AtomicU32, // 0 = initial wave, 1 = post step-down wave, 2 = post-drop wave
    wave1_arrived: AtomicUsize,
    wave1_ready: Arc<Notify>,
    wave1_release: Arc<Notify>,
    wave2_concurrent: Arc<AtomicUsize>,
    wave2_peak: Arc<AtomicUsize>,
    wave2_drop_budget: AtomicU32,
    wave3_concurrent: Arc<AtomicUsize>,
    wave3_peak: Arc<AtomicUsize>,
}

#[async_trait]
impl ByteSource for CasScalingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let (tx, rx) = mpsc::channel(8);
        let ready = Arc::clone(&self.wave1_ready);
        let release = Arc::clone(&self.wave1_release);
        let arrived = &self.wave1_arrived;
        let _ = arrived;
        // Deliver first 1 MiB lease then wait on release barrier if still in phase 0
        let tx_clone = tx.clone();
        let total = self.total_size;
        tokio::spawn(async move {
            let mut sent = 0_u64;
            // Send 1 MiB - 64 KiB immediately so worker #1 is active
            while sent < MIB - 64 * KIB {
                if tx_clone
                    .send(Ok(Bytes::from(vec![1_u8; 65_536])))
                    .await
                    .is_err()
                {
                    return;
                }
                sent += 64 * KIB;
            }
            ready.notify_waiters();
            release.notified().await;
            while sent < total {
                let take = (total - sent).min(64 * KIB) as usize;
                if tx_clone
                    .send(Ok(Bytes::from(vec![1_u8; take])))
                    .await
                    .is_err()
                {
                    return;
                }
                sent += take as u64;
            }
        });
        drop(tx);
        self.wave1_arrived.fetch_add(1, Ordering::SeqCst);
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(ChannelStream {
                rx,
                metrics: TransportMetrics::default(),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                dropped_flag: None,
                active_counter: None,
                panic_on_poll: false,
            }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let p = self.phase.load(Ordering::SeqCst);
        if p == 0 {
            let n = self.wave1_arrived.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 16 {
                self.wave1_ready.notify_waiters();
            }
            let (tx, rx) = mpsc::channel(8);
            let release = Arc::clone(&self.wave1_release);
            let len = range.len();
            tokio::spawn(async move {
                let first = len.saturating_sub(64 * KIB);
                let mut sent = 0_u64;
                while sent < first {
                    let take = (first - sent).min(64 * KIB) as usize;
                    if tx.send(Ok(Bytes::from(vec![2_u8; take]))).await.is_err() {
                        return;
                    }
                    sent += take as u64;
                }
                // Hold the final 64 KiB until all 16 workers finish simultaneously!
                release.notified().await;
                let tail = len.saturating_sub(sent);
                if tail > 0 {
                    let _ = tx.send(Ok(Bytes::from(vec![2_u8; tail as usize]))).await;
                }
            });
            return Ok((
                Box::new(ChannelStream {
                    rx,
                    metrics: TransportMetrics::default(),
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    dropped_flag: None,
                    active_counter: None,
                    panic_on_poll: false,
                }),
                TransportMetrics::default(),
            ));
        }

        if p == 1 {
            let cur = self.wave2_concurrent.fetch_add(1, Ordering::SeqCst) + 1;
            self.wave2_peak.fetch_max(cur, Ordering::SeqCst);
            return Ok((
                Box::new(FastRangeStream {
                    remaining: range.len(),
                    chunk_size: 256 * 1024,
                    metrics: TransportMetrics::default(),
                    active_counter: Some(Arc::clone(&self.wave2_concurrent)),
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    cursor: range.start(),
                    delay: Some(Duration::from_millis(60)),
                    pending_sleep: None,
                }),
                TransportMetrics::default(),
            ));
        }

        // Phase 2: inject 3 transient worker drops to prove deficit replenishment (`C2-021`)!
        if self
            .wave2_drop_budget
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c > 0).then(|| c - 1)
            })
            .is_ok()
        {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "simulated transient worker EOF",
            ));
        }

        let cur = self.wave3_concurrent.fetch_add(1, Ordering::SeqCst) + 1;
        self.wave3_peak.fetch_max(cur, Ordering::SeqCst);
        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 256 * 1024,
                metrics: TransportMetrics::default(),
                active_counter: Some(Arc::clone(&self.wave3_concurrent)),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: Some(Duration::from_millis(60)),
                pending_sleep: None,
            }),
            TransportMetrics::default(),
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_r3_08_c2_021_atomic_cas_step_down_retires_exactly_one_and_replenishes_deficit() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));
    let url = "https://cas-scale.vortex.test/64mib.bin";

    let src = Arc::new(CasScalingByteSource {
        total_size: 64 * MIB,
        phase: AtomicU32::new(0),
        wave1_arrived: AtomicUsize::new(0),
        wave1_ready: Arc::new(Notify::new()),
        wave1_release: Arc::new(Notify::new()),
        wave2_concurrent: Arc::new(AtomicUsize::new(0)),
        wave2_peak: Arc::new(AtomicUsize::new(0)),
        wave2_drop_budget: AtomicU32::new(0),
        wave3_concurrent: Arc::new(AtomicUsize::new(0)),
        wave3_peak: Arc::new(AtomicUsize::new(0)),
    });
    let (sink_factory, _, _) = RecordingSinkFactory::new();
    let cfg = AppConfig {
        max_connections_per_download: 16,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx, repo, cfg_tx, persist) =
        build_actor_env(src.clone(), sink_factory, cfg.clone(), clock);
    ctx.host_capabilities
        .record_proven_concurrency(url, 16, false);

    let dl = make_download(url, dir.path(), "cas.bin", Some(MIB), trace);
    let dl_id = dl.id();
    let (_ctrl_tx, ctrl_rx) = mpsc::channel(4);
    let (snap_tx, _snap_rx) = watch::channel(None);

    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        CancellationToken::new(),
        ctx.clone(),
        trace,
    ));

    // Wait until all 16 workers hold wave-1 leases at the barrier
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while src.wave1_arrived.load(Ordering::SeqCst) < 16
        && tokio::time::Instant::now() < wait_deadline
    {
        let _ = tokio::time::timeout(Duration::from_millis(50), src.wave1_ready.notified()).await;
    }
    assert_eq!(
        src.wave1_arrived.load(Ordering::SeqCst),
        16,
        "expected all 16 workers to start wave 1"
    );

    // Step desired workers down strictly from 16 -> 15 BEFORE releasing all 16 workers simultaneously!
    let _ = cfg_tx.send(Arc::new(AppConfig {
        max_connections_per_download: 15,
        auto_scale_connections: false,
        ..cfg
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;
    src.phase.store(1, Ordering::SeqCst);
    src.wave1_release.notify_waiters();

    // Wait for wave-2 concurrent leases to populate (14 secondary open_range + Worker #1 = 15 total!)
    tokio::time::sleep(Duration::from_millis(350)).await;
    let peak_secondary = src.wave2_peak.load(Ordering::SeqCst);
    assert!(
        peak_secondary >= 13,
        "C2-021 / W2-R3-08: stepping 16->15 caused simultaneous retirement collapse (secondary wave peak={peak_secondary}, expected ~14)!"
    );
    assert!(
        peak_secondary <= 15,
        "C2-021 / W2-R3-08: exceeded new desired limit of 15 (peak={peak_secondary})"
    );

    // Phase 2: inject 3 transient worker drops (leaving 12 < 15) and verify deficit
    // replenishment restores concurrency cleanly back to ~14-15 without starvation!
    src.wave2_drop_budget.store(3, Ordering::SeqCst);
    src.phase.store(2, Ordering::SeqCst);
    let res = tokio::time::timeout(Duration::from_secs(15), actor).await;
    assert!(res.is_ok(), "CAS scaling test timed out");
    res.unwrap().unwrap().unwrap();
    assert_eq!(
        src.wave2_drop_budget.load(Ordering::SeqCst),
        0,
        "expected all 3 injected transient drops to fire in phase 2"
    );
    let peak_replenished = src.wave3_peak.load(Ordering::SeqCst);
    assert!(
        peak_replenished >= 13,
        "C2-021 / W2-R3-08: deficit replenishment failed to restore concurrency after 3 drops (wave3_peak={peak_replenished})"
    );
    assert_eq!(repo.get(dl_id).unwrap().state().as_slug(), "completed");
    drop(ctx);
    let _ = persist.await;
}

// ===========================================================================
// 5. W2-T11 / C2-022: Monotonic Tracker Immunity to `-3,600s` NTP Step
// ===========================================================================

#[derive(Debug)]
struct NtpJumpClock {
    wall_ms: AtomicI64,
    mono_ns: AtomicU64,
}

impl NtpJumpClock {
    fn new(wall_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            wall_ms: AtomicI64::new(wall_ms),
            mono_ns: AtomicU64::new(1_000_000_000),
        })
    }
    fn step_ntp_backward_1h(&self) {
        self.wall_ms.fetch_sub(3_600_000, Ordering::SeqCst);
    }
    fn advance_mono_ms(&self, ms: u64) {
        self.mono_ns.fetch_add(ms * 1_000_000, Ordering::SeqCst);
    }
}

impl Clock for NtpJumpClock {
    fn now_unix_ms(&self) -> i64 {
        self.wall_ms.load(Ordering::SeqCst)
    }
    fn monotonic_ns(&self) -> u64 {
        self.mono_ns.load(Ordering::SeqCst)
    }
}

// (NtpEndGameSource defined inline inside w2_t11_c2_022_ntp_backward_wall_clock_jump_keeps_speed_finite_and_monotonic)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_t11_c2_022_ntp_backward_wall_clock_jump_keeps_speed_finite_and_monotonic() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    // Custom clock whose wall-clock `now_unix_ms` jumps backward `-3,600s` (-1 hour NTP step)
    // right after the tail straggler starts while `monotonic_ns` advances `+3,000ms`!
    // Pre-fix `WorkerLiveTracker` computes `now_unix_ms.saturating_sub(start_ms).max(1) == 1ms`,
    // inflating a 21 KiB/s straggler to 64 MiB/s and completely blinding End-Game!
    let clock = NtpJumpClock::new(1_764_500_000_000);
    let total_size = 64 * MIB;
    let tail_start = 63 * MIB;
    let tail_opens = Arc::new(AtomicU32::new(0));
    let victim_unblock = Arc::new(Notify::new());

    struct NtpEndGameSource {
        total_size: u64,
        tail_start: u64,
        tail_opens: Arc<AtomicU32>,
        victim_unblock: Arc<Notify>,
        clock: Arc<NtpJumpClock>,
    }

    #[async_trait]
    impl ByteSource for NtpEndGameSource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            let m = TransportMetrics {
                rtt_us: Some(12_000),
                min_rtt_us: Some(12_000),
                ..TransportMetrics::default()
            };
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(self.total_size),
                    supports_range: true,
                    mime_type: None,
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: m,
                }),
                initial_stream: Box::new(FastRangeStream {
                    remaining: self.total_size,
                    chunk_size: 256 * 1024,
                    metrics: m,
                    active_counter: None,
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    cursor: 0,
                    delay: None,
                    pending_sleep: None,
                }),
            })
        }

        async fn open_range(
            &self,
            _req: &ResourceRequest,
            range: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            let m = TransportMetrics {
                rtt_us: Some(4_500),
                min_rtt_us: Some(4_500),
                ..TransportMetrics::default()
            };
            if range.start() >= self.tail_start {
                let n = self.tail_opens.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Slow victim: delivers 64 KiB, then NTP jumps wall clock BACKWARD -3,600s
                    // while monotonic clock advances +3,000ms!
                    let (tx, rx) = mpsc::channel(8);
                    let clock = Arc::clone(&self.clock);
                    let unblock = Arc::clone(&self.victim_unblock);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Bytes::from(vec![0x11_u8; 65_536]))).await;
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        clock.step_ntp_backward_1h();
                        clock.advance_mono_ms(3_000);
                        unblock.notified().await;
                    });
                    return Ok((
                        Box::new(ChannelStream {
                            rx,
                            metrics: m,
                            stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                            dropped_flag: None,
                            active_counter: None,
                            panic_on_poll: false,
                        }),
                        m,
                    ));
                }
                // Hedge rescues tail!
                self.clock.advance_mono_ms(100);
                return Ok((
                    Box::new(FastRangeStream {
                        remaining: range.len(),
                        chunk_size: 256 * 1024,
                        metrics: TransportMetrics {
                            rtt_us: Some(18_000),
                            min_rtt_us: Some(18_000),
                            ..TransportMetrics::default()
                        },
                        active_counter: None,
                        stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                        cursor: range.start(),
                        delay: None,
                        pending_sleep: None,
                    }),
                    m,
                ));
            }
            self.clock.advance_mono_ms(10);
            Ok((
                Box::new(FastRangeStream {
                    remaining: range.len(),
                    chunk_size: 256 * 1024,
                    metrics: m,
                    active_counter: None,
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    cursor: range.start(),
                    delay: None,
                    pending_sleep: None,
                }),
                m,
            ))
        }
        fn report_slow_peer(&self, _ip: IpAddr) {}
        fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
    }

    let src: Arc<dyn ByteSource> = Arc::new(NtpEndGameSource {
        total_size,
        tail_start,
        tail_opens: Arc::clone(&tail_opens),
        victim_unblock: Arc::clone(&victim_unblock),
        clock: Arc::clone(&clock),
    });
    let (sink_factory, _, _) = RecordingSinkFactory::new();
    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx, repo, _cfg_tx, persist) = build_actor_env(src, sink_factory, cfg, clock.clone());
    let url = "https://ntp.vortex.test/64mib.bin";
    ctx.host_capabilities
        .record_proven_concurrency(url, 4, false);
    ctx.host_capabilities
        .record_proven_concurrency("ntp.vortex.test", 4, false);

    let dl = make_download(url, dir.path(), "ntp.bin", Some(MIB), trace);
    let dl_id = dl.id();
    let (_ctrl_tx, ctrl_rx) = mpsc::channel(4);
    let (snap_tx, mut snap_rx) = watch::channel(None::<ProgressSnapshotDto>);

    let observer = tokio::spawn(async move {
        let mut speeds = Vec::new();
        while snap_rx.changed().await.is_ok() {
            if let Some(snap) = snap_rx.borrow().clone() {
                speeds.push(snap.speed_fast_bps);
            }
        }
        speeds
    });

    let res = tokio::time::timeout(
        Duration::from_secs(4),
        run_download_actor(
            dl,
            None,
            ctrl_rx,
            snap_tx,
            CancellationToken::new(),
            ctx.clone(),
            trace,
        ),
    )
    .await;
    victim_unblock.notify_waiters();
    assert!(
        res.is_ok(),
        "C2-022 / W2-T11: backward -3,600s NTP wall-clock step blinded monotonic tracker so straggler stalled!"
    );
    res.unwrap().unwrap();
    let speeds = observer.await.unwrap();
    assert!(
        speeds.iter().all(|s| s.is_finite() && *s >= 0.0),
        "C2-022: non-finite speed observed after NTP step: {speeds:?}"
    );
    assert!(
        tail_opens.load(Ordering::SeqCst) >= 2,
        "C2-022 / W2-T11: monotonic tracker must trigger End-Game despite -3,600s NTP wall step!"
    );
    assert_eq!(repo.get(dl_id).unwrap().state().as_slug(), "completed");
    drop(ctx);
    let _ = persist.await;
}

// ===========================================================================
// 6. W2-R3-09 / C2-023: Wave-2 Handoff, Symmetric Worker #1 Retry, ResLinkExpired
// ===========================================================================

enum Worker1Scenario {
    Wave2NoRefetch,
    Worker1TransientDrop,
    Worker2LinkExpired,
}

struct SymmetryByteSource {
    scenario: Worker1Scenario,
    total_size: u64,
    probe_calls: AtomicU32,
    range_requests: Mutex<Vec<ByteRange>>,
    w1_dropped_once: AtomicBool,
    w2_expired_once: AtomicBool,
}

#[async_trait]
impl ByteSource for SymmetryByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(32);
        let trace = req.trace_id;
        match self.scenario {
            Worker1Scenario::Wave2NoRefetch => {
                // Pre-buffer 1.5 MiB inside Worker #1's probe stream immediately!
                for _ in 0..24 {
                    let _ = tx.send(Ok(Bytes::from(vec![0x33_u8; 65_536]))).await;
                }
                let total = self.total_size;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let mut sent = 24 * 64 * KIB;
                    while sent < total {
                        let take = (total - sent).min(64 * KIB) as usize;
                        if tx.send(Ok(Bytes::from(vec![0x33_u8; take]))).await.is_err() {
                            return;
                        }
                        sent += take as u64;
                    }
                });
            }
            Worker1Scenario::Worker1TransientDrop => {
                let should_drop = !self.w1_dropped_once.swap(true, Ordering::SeqCst);
                let total = self.total_size;
                tokio::spawn(async move {
                    for _ in 0..4 {
                        if tx
                            .send(Ok(Bytes::from(vec![0x44_u8; 65_536])))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    if should_drop {
                        let _ = tx
                            .send(Err(VortexError::coded(
                                ErrorCode::NetConnectionLost,
                                trace,
                                "simulated mid-stream Worker #1 TCP reset",
                            )))
                            .await;
                        return;
                    }
                    let mut sent = 4 * 64 * KIB;
                    while sent < total {
                        let take = (total - sent).min(64 * KIB) as usize;
                        if tx.send(Ok(Bytes::from(vec![0x44_u8; take]))).await.is_err() {
                            return;
                        }
                        sent += take as u64;
                    }
                });
            }
            Worker1Scenario::Worker2LinkExpired => {
                let total = self.total_size;
                tokio::spawn(async move {
                    let mut sent = 0_u64;
                    while sent < total {
                        let take = (total - sent).min(64 * KIB) as usize;
                        if tx.send(Ok(Bytes::from(vec![0x55_u8; take]))).await.is_err() {
                            return;
                        }
                        sent += take as u64;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                });
            }
        }
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(ChannelStream {
                rx,
                metrics: TransportMetrics::default(),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                dropped_flag: None,
                active_counter: None,
                panic_on_poll: false,
            }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.range_requests.lock().unwrap().push(range);
        if matches!(self.scenario, Worker1Scenario::Worker2LinkExpired)
            && !self.w2_expired_once.swap(true, Ordering::SeqCst)
        {
            return Err(VortexError::coded(
                ErrorCode::ResLinkExpired,
                req.trace_id,
                "HTTP 403 signed URL expired",
            ));
        }
        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 65_536,
                metrics: TransportMetrics::default(),
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: Some(Duration::from_millis(1)),
                pending_sleep: None,
            }),
            TransportMetrics::default(),
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_r3_09_c2_023_wave2_probe_handoff_symmetric_worker1_retry_and_res_link_expired() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));

    // (1) Wave-1 -> Wave-2 split must NOT overlap or re-fetch Worker #1's buffered [0, 1.5 MiB)
    let src1 = Arc::new(SymmetryByteSource {
        scenario: Worker1Scenario::Wave2NoRefetch,
        total_size: 8 * MIB,
        probe_calls: AtomicU32::new(0),
        range_requests: Mutex::new(Vec::new()),
        w1_dropped_once: AtomicBool::new(false),
        w2_expired_once: AtomicBool::new(false),
    });
    let (sf1, sink1, _) = RecordingSinkFactory::new();
    let cfg1 = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx1, repo1, _tx1, p1) = build_actor_env(src1.clone(), sf1, cfg1, clock.clone());
    // Unknown host -> starts in Wave-1 probe then splits to Wave-2!
    let dl1 = make_download(
        "https://wave2.vortex.test/8mib.bin",
        dir.path(),
        "w2.bin",
        Some(2 * MIB),
        trace,
    );
    let dl1_id = dl1.id();
    let (_ctx_c1, rx_c1) = mpsc::channel(4);
    let (st1, _sr1) = watch::channel(None);
    clock.advance_ms(50);
    run_download_actor(
        dl1,
        None,
        rx_c1,
        st1,
        CancellationToken::new(),
        ctx1.clone(),
        trace,
    )
    .await
    .unwrap();
    assert_eq!(repo1.get(dl1_id).unwrap().state().as_slug(), "completed");
    let refetched_prefix = src1
        .range_requests
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.start() < 1_572_864);
    assert!(
        !refetched_prefix,
        "C2-023 / W2-R3-09: Wave-2 re-fetched Worker #1 buffered [0, 1.5 MiB) range: {:?}",
        *src1.range_requests.lock().unwrap()
    );
    assert_eq!(sink1.overlapping_bytes(), 0);
    drop(ctx1);
    let _ = p1.await;

    // (2) Worker #1 mid-stream `NetConnectionLost` retries symmetrically INSIDE session (probe_calls == 1!)
    let src2 = Arc::new(SymmetryByteSource {
        scenario: Worker1Scenario::Worker1TransientDrop,
        total_size: 16 * MIB,
        probe_calls: AtomicU32::new(0),
        range_requests: Mutex::new(Vec::new()),
        w1_dropped_once: AtomicBool::new(false),
        w2_expired_once: AtomicBool::new(false),
    });
    let (sf2, _, _) = RecordingSinkFactory::new();
    let cfg2 = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx2, repo2, _tx2, p2) = build_actor_env(src2.clone(), sf2, cfg2, clock.clone());
    let url2 = "https://sym-w1.vortex.test/16mib.bin";
    ctx2.host_capabilities
        .record_proven_concurrency(url2, 4, false);
    let dl2 = make_download(url2, dir.path(), "w1drop.bin", Some(2 * MIB), trace);
    let dl2_id = dl2.id();
    let (_ctx_c2, rx_c2) = mpsc::channel(4);
    let (st2, _sr2) = watch::channel(None);
    run_download_actor(
        dl2,
        None,
        rx_c2,
        st2,
        CancellationToken::new(),
        ctx2.clone(),
        trace,
    )
    .await
    .unwrap();
    assert_eq!(repo2.get(dl2_id).unwrap().state().as_slug(), "completed");
    assert_eq!(
        src2.probe_calls.load(Ordering::SeqCst),
        1,
        "C2-023 / W2-R3-09: Worker #1 transient NetConnectionLost aborted entire session instead of retrying symmetrically!"
    );
    drop(ctx2);
    let _ = p2.await;

    // (3) Worker #2 `ResLinkExpired` MUST transition to `NeedsAttention` WITHOUT poisoning SmartHostProfileCache!
    let src3 = Arc::new(SymmetryByteSource {
        scenario: Worker1Scenario::Worker2LinkExpired,
        total_size: 16 * MIB,
        probe_calls: AtomicU32::new(0),
        range_requests: Mutex::new(Vec::new()),
        w1_dropped_once: AtomicBool::new(false),
        w2_expired_once: AtomicBool::new(false),
    });
    let (sf3, _, _) = RecordingSinkFactory::new();
    let cfg3 = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx3, repo3, _tx3, p3) = build_actor_env(src3, sf3, cfg3, clock);
    let url3 = "https://expired.vortex.test/signed.bin";
    ctx3.host_capabilities
        .record_proven_concurrency(url3, 4, false);
    let dl3 = make_download(url3, dir.path(), "expired.bin", Some(2 * MIB), trace);
    let dl3_id = dl3.id();
    let (_ctx_c3, rx_c3) = mpsc::channel(4);
    let (st3, _sr3) = watch::channel(None);
    run_download_actor(
        dl3,
        None,
        rx_c3,
        st3,
        CancellationToken::new(),
        ctx3.clone(),
        trace,
    )
    .await
    .unwrap();
    let final3 = repo3.get(dl3_id).unwrap();
    assert!(
        matches!(
            final3.state(),
            DownloadState::NeedsAttention {
                reason_code: ErrorCode::ResLinkExpired,
                ..
            }
        ),
        "C2-023 / W2-R3-09: ResLinkExpired on Worker #2 must transition to NeedsAttention, got {:?}",
        final3.state()
    );
    assert_eq!(
        ctx3.host_capabilities.hard_cap(url3),
        None,
        "C2-023 / W2-R3-09: ResLinkExpired poisoned SmartHostProfileCache with a false concurrency cap!"
    );
    assert_eq!(
        ctx3.host_capabilities.hard_cap("expired.vortex.test"),
        None,
        "C2-023 / W2-R3-09: ResLinkExpired poisoned bare-host SmartHostProfileCache!"
    );
    drop(ctx3);
    let _ = p3.await;
}

// ===========================================================================
// 7. W2-R3-10 / C2-024: Half-Open Cap Ceiling, Live ConfigPort & AIMD Recovery
// ===========================================================================

struct ConcurrencySpySource {
    total_size: u64,
    active_streams: Arc<AtomicUsize>,
    peak_streams: Arc<AtomicUsize>,
    delay_per_chunk: Duration,
    inject_429_once: AtomicBool,
}

#[async_trait]
impl ByteSource for ConcurrencySpySource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let cur = self.active_streams.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_streams.fetch_max(cur, Ordering::SeqCst);
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics {
                    rtt_us: Some(20_000),
                    min_rtt_us: Some(20_000),
                    ..TransportMetrics::default()
                },
            }),
            initial_stream: Box::new(FastRangeStream {
                remaining: self.total_size,
                chunk_size: 65_536,
                metrics: TransportMetrics {
                    rtt_us: Some(20_000),
                    min_rtt_us: Some(20_000),
                    ..TransportMetrics::default()
                },
                active_counter: Some(Arc::clone(&self.active_streams)),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: 0,
                delay: Some(self.delay_per_chunk),
                pending_sleep: None,
            }),
        })
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        if self.inject_429_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::NetRateLimited,
                req.trace_id,
                "simulated HTTP 429 rate limit",
            ));
        }
        let cur = self.active_streams.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_streams.fetch_max(cur, Ordering::SeqCst);
        let metrics = TransportMetrics {
            rtt_us: Some(20_000),
            min_rtt_us: Some(20_000),
            ..TransportMetrics::default()
        };
        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 65_536,
                metrics,
                active_counter: Some(Arc::clone(&self.active_streams)),
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: Some(self.delay_per_chunk),
                pending_sleep: None,
            }),
            metrics,
        ))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_r3_10_c2_024_half_open_probe_ceiling_and_live_config_scale_down() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));
    let url = "https://halfopen.vortex.test/32mib.bin";

    // Part A: `max_connections_per_download = 6` and `host_cap = 6` -> Half-Open probe NEVER exceeds 6!
    let src_a = Arc::new(ConcurrencySpySource {
        total_size: 16 * MIB,
        active_streams: Arc::new(AtomicUsize::new(0)),
        peak_streams: Arc::new(AtomicUsize::new(0)),
        delay_per_chunk: Duration::from_millis(5),
        inject_429_once: AtomicBool::new(false),
    });
    let (sf_a, _, _) = RecordingSinkFactory::new();
    let cfg_a = AppConfig {
        max_connections_per_download: 6,
        auto_scale_connections: true,
        ..AppConfig::default()
    };
    let (ctx_a, repo_a, _tx_a, p_a) = build_actor_env(src_a.clone(), sf_a, cfg_a, clock.clone());
    // Seed both canonical origin and bare host cap = 6, then advance past 5 min Half-Open window!
    ctx_a.host_capabilities.record_concurrency_cap(url, 6);
    ctx_a
        .host_capabilities
        .record_concurrency_cap("halfopen.vortex.test", 6);
    clock.advance_ms(5 * 60 * 1_000 + 1_000);

    let dl_a = make_download(url, dir.path(), "ho-a.bin", Some(MIB), trace);
    let dl_a_id = dl_a.id();
    let (_c_a, rx_a) = mpsc::channel(4);
    let (st_a, _sr_a) = watch::channel(None);
    run_download_actor(
        dl_a,
        None,
        rx_a,
        st_a,
        CancellationToken::new(),
        ctx_a.clone(),
        trace,
    )
    .await
    .unwrap();
    assert_eq!(repo_a.get(dl_a_id).unwrap().state().as_slug(), "completed");
    assert!(
        src_a.peak_streams.load(Ordering::SeqCst) <= 6,
        "C2-024 / W2-R3-10: Half-Open probe exceeded hard_cap=6 (peak={})!",
        src_a.peak_streams.load(Ordering::SeqCst)
    );
    drop(ctx_a);
    let _ = p_a.await;

    // Part B: Dynamic ConfigPort update `6 -> 4` scales live session down to <= 4 within 500ms!
    let src_b = Arc::new(ConcurrencySpySource {
        total_size: 32 * MIB,
        active_streams: Arc::new(AtomicUsize::new(0)),
        peak_streams: Arc::new(AtomicUsize::new(0)),
        delay_per_chunk: Duration::from_millis(12),
        inject_429_once: AtomicBool::new(false),
    });
    let (sf_b, _, _) = RecordingSinkFactory::new();
    let cfg_b = AppConfig {
        max_connections_per_download: 6,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx_b, _repo_b, cfg_tx_b, p_b) =
        build_actor_env(src_b.clone(), sf_b, cfg_b.clone(), clock.clone());
    let url_b = "https://livecfg.vortex.test/32mib.bin";
    ctx_b
        .host_capabilities
        .record_proven_concurrency(url_b, 6, false);

    let dl_b = make_download(url_b, dir.path(), "live-b.bin", Some(256 * KIB), trace);
    let (ctrl_tx_b, ctrl_rx_b) = mpsc::channel(4);
    let (st_b, mut sr_b) = watch::channel(None);
    let actor_b = tokio::spawn(run_download_actor(
        dl_b,
        None,
        ctrl_rx_b,
        st_b,
        CancellationToken::new(),
        ctx_b.clone(),
        trace,
    ));

    // Wait until session reaches 6 active workers
    let deadline_6 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline_6 {
        if sr_b
            .borrow()
            .as_ref()
            .is_some_and(|s| s.active_workers >= 6)
        {
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(50), sr_b.changed()).await;
    }
    assert!(
        sr_b.borrow()
            .as_ref()
            .is_some_and(|s| s.active_workers >= 6),
        "expected session to reach 6 active workers before config shrink"
    );

    // Push live ConfigPort reduction `6 -> 4`!
    let _ = cfg_tx_b.send(Arc::new(AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..cfg_b
    }));

    // Must scale down to <= 4 within 500ms!
    let deadline_4 = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut scaled_down = false;
    while tokio::time::Instant::now() < deadline_4 {
        if sr_b
            .borrow()
            .as_ref()
            .is_some_and(|s| s.active_workers <= 4)
        {
            scaled_down = true;
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(25), sr_b.changed()).await;
    }
    assert!(
        scaled_down,
        "C2-024 / W2-R3-10: live ConfigPort update 6->4 did not scale active workers down within 500ms (active={:?})!",
        sr_b.borrow().as_ref().map(|s| s.active_workers)
    );

    let (ack_tx, ack_rx) = oneshot::channel();
    let _ = ctrl_tx_b
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack_tx,
        })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), actor_b).await;
    drop(ctx_b);
    let _ = p_b.await;

    // Part C: HTTP 429 feeds `AimdBackoff` (NOT permanently locking `hard_cap` in host cache!)
    let src_c = Arc::new(ConcurrencySpySource {
        total_size: 16 * MIB,
        active_streams: Arc::new(AtomicUsize::new(0)),
        peak_streams: Arc::new(AtomicUsize::new(0)),
        delay_per_chunk: Duration::from_millis(2),
        inject_429_once: AtomicBool::new(true),
    });
    let (sf_c, _, _) = RecordingSinkFactory::new();
    let cfg_c = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: true,
        ..AppConfig::default()
    };
    let (ctx_c, repo_c, _tx_c, p_c) = build_actor_env(src_c.clone(), sf_c, cfg_c, clock);
    let url_c = "https://aimd429.vortex.test/16mib.bin";
    ctx_c
        .host_capabilities
        .record_proven_concurrency(url_c, 4, false);
    let dl_c = make_download(url_c, dir.path(), "aimd-429.bin", Some(MIB), trace);
    let dl_c_id = dl_c.id();
    let (_c_c, rx_c) = mpsc::channel(4);
    let (st_c, _sr_c) = watch::channel(None);
    run_download_actor(
        dl_c,
        None,
        rx_c,
        st_c,
        CancellationToken::new(),
        ctx_c.clone(),
        trace,
    )
    .await
    .unwrap();
    assert_eq!(repo_c.get(dl_c_id).unwrap().state().as_slug(), "completed");
    assert!(
        !src_c.inject_429_once.load(Ordering::SeqCst),
        "expected HTTP 429 injection to fire during Part C"
    );
    assert_eq!(
        ctx_c.host_capabilities.hard_cap(url_c),
        None,
        "C2-024 / W2-R3-10: transient 429 must use AimdBackoff instead of permanently locking hard_cap!"
    );
    drop(ctx_c);
    let _ = p_c.await;
}

// ===========================================================================
// 8. W2-R3-11 / C2-025: Single-IP No Self-Quarantine & Multi-IP 60s Expiry
// ===========================================================================

struct EdgeIpSource {
    total_size: u64,
    fast_ip: IpAddr,
    slow_ip: Option<IpAddr>, // None => single-IP origin (all workers use fast_ip!)
    open_calls: AtomicU32,
    quarantined_events: Mutex<Vec<(String, IpAddr, Duration)>>,
    slow_stream_dropped: Arc<AtomicBool>,
    clock: Arc<FakeClock>,
    reconnected_fast_after_quarantine: AtomicBool,
    allow_second_slow_episode: AtomicBool,
}

#[async_trait]
impl ByteSource for EdgeIpSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let metrics = TransportMetrics {
            rtt_us: Some(15_000),
            min_rtt_us: Some(15_000),
            remote_ip: Some(self.fast_ip),
            ..TransportMetrics::default()
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(self.total_size),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: metrics,
            }),
            initial_stream: Box::new(FastRangeStream {
                remaining: self.total_size,
                chunk_size: 65_536,
                metrics,
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: 0,
                delay: Some(Duration::from_millis(8)),
                pending_sleep: None,
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let idx = self.open_calls.fetch_add(1, Ordering::SeqCst);
        let already_quarantined = !self.quarantined_events.lock().unwrap().is_empty();
        // Inject first degraded episode on open #1, plus an optional second episode after 60s TTL expiry!
        let second_episode =
            already_quarantined && self.allow_second_slow_episode.swap(false, Ordering::SeqCst);
        let is_degraded = (idx == 1 && !already_quarantined) || second_episode;
        let ip = if is_degraded {
            self.slow_ip.unwrap_or(self.fast_ip)
        } else {
            if already_quarantined {
                self.reconnected_fast_after_quarantine
                    .store(true, Ordering::SeqCst);
            }
            self.fast_ip
        };
        let metrics = TransportMetrics {
            rtt_us: Some(15_000),
            min_rtt_us: Some(15_000),
            remote_ip: Some(ip),
            ..TransportMetrics::default()
        };

        if is_degraded {
            let (tx, rx) = mpsc::channel(8);
            let clock = Arc::clone(&self.clock);
            let len = range.len();
            tokio::spawn(async move {
                // Drip 16 KiB every ~300ms real (~50 KiB/s) while advancing FakeClock 700ms per tick
                // so virtual time crosses 2.5s..4.5s cleanly!
                let mut sent = 0_u64;
                while sent < len {
                    let take = (len - sent).min(16 * KIB) as usize;
                    if tx.send(Ok(Bytes::from(vec![0x77_u8; take]))).await.is_err() {
                        return;
                    }
                    sent += take as u64;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    clock.advance_ms(700);
                }
            });
            return Ok((
                Box::new(ChannelStream {
                    rx,
                    metrics,
                    stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                    dropped_flag: Some(Arc::clone(&self.slow_stream_dropped)),
                    active_counter: None,
                    panic_on_poll: false,
                }),
                metrics,
            ));
        }

        Ok((
            Box::new(FastRangeStream {
                remaining: range.len(),
                chunk_size: 128 * 1024,
                metrics,
                active_counter: None,
                stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
                cursor: range.start(),
                delay: Some(Duration::from_millis(8)),
                pending_sleep: None,
            }),
            metrics,
        ))
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        self.quarantined_events.lock().unwrap().push((
            "legacy".to_owned(),
            ip,
            Duration::from_secs(60),
        ));
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration) {
        self.quarantined_events
            .lock()
            .unwrap()
            .push((scheme.to_owned(), ip, ttl));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_r3_11_c2_025_single_ip_never_self_quarantines_and_multi_ip_retires_degraded_socket() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let fast_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let slow_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));

    // (1) Single-IP origin: degraded worker on the ONLY IP MUST record 0 quarantined IPs!
    let clock1 = Arc::new(FakeClock::new(10_000));
    let src1 = Arc::new(EdgeIpSource {
        total_size: 32 * MIB,
        fast_ip,
        slow_ip: None,
        open_calls: AtomicU32::new(0),
        quarantined_events: Mutex::new(Vec::new()),
        slow_stream_dropped: Arc::new(AtomicBool::new(false)),
        clock: Arc::clone(&clock1),
        reconnected_fast_after_quarantine: AtomicBool::new(false),
        allow_second_slow_episode: AtomicBool::new(false),
    });
    let (sf1, _, _) = RecordingSinkFactory::new();
    let cfg1 = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx1, _repo1, _tx1, p1) = build_actor_env(src1.clone(), sf1, cfg1, clock1);
    let url1 = "https://single-ip.vortex.test/32mib.bin";
    ctx1.host_capabilities
        .record_proven_concurrency(url1, 4, false);
    let dl1 = make_download(url1, dir.path(), "single-ip.bin", Some(2 * MIB), trace);
    let (ctrl_tx1, ctrl_rx1) = mpsc::channel(4);
    let (st1, _sr1) = watch::channel(None);
    let actor1 = tokio::spawn(run_download_actor(
        dl1,
        None,
        ctrl_rx1,
        st1,
        CancellationToken::new(),
        ctx1.clone(),
        trace,
    ));

    // Let several 500ms ticks run past > 4.5s of virtual clock time!
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let (ack1, ack_rx1) = oneshot::channel();
    let _ = ctrl_tx1
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack1,
        })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx1).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), actor1).await;
    assert!(
        src1.quarantined_events.lock().unwrap().is_empty(),
        "C2-025 / W2-R3-11: single-IP origin self-quarantined its only IP: {:?}",
        *src1.quarantined_events.lock().unwrap()
    );
    drop(ctx1);
    let _ = p1.await;

    // (2) Multi-IP origin: quarantines `.11` via scheme-scoped `quarantine_slow_peer("https", .11, 60s)`,
    //     immediately retires its degraded socket, reconnects onto `.10`, and expires cleanly after 60s!
    let clock2 = Arc::new(FakeClock::new(10_000));
    let slow_dropped = Arc::new(AtomicBool::new(false));
    let src2 = Arc::new(EdgeIpSource {
        total_size: 64 * MIB,
        fast_ip,
        slow_ip: Some(slow_ip),
        open_calls: AtomicU32::new(0),
        quarantined_events: Mutex::new(Vec::new()),
        slow_stream_dropped: Arc::clone(&slow_dropped),
        clock: Arc::clone(&clock2),
        reconnected_fast_after_quarantine: AtomicBool::new(false),
        allow_second_slow_episode: AtomicBool::new(false),
    });
    let (sf2, _, _) = RecordingSinkFactory::new();
    let cfg2 = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx2, _repo2, _tx2, p2) = build_actor_env(src2.clone(), sf2, cfg2, clock2.clone());
    let url2 = "https://multi-ip.vortex.test/32mib.bin";
    ctx2.host_capabilities
        .record_proven_concurrency(url2, 4, false);
    let dl2 = make_download(url2, dir.path(), "multi-ip.bin", Some(2 * MIB), trace);
    let (ctrl_tx2, ctrl_rx2) = mpsc::channel(4);
    let (st2, _sr2) = watch::channel(None);
    let actor2 = tokio::spawn(run_download_actor(
        dl2,
        None,
        ctrl_rx2,
        st2,
        CancellationToken::new(),
        ctx2.clone(),
        trace,
    ));

    let q_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < q_deadline {
        if !src2.quarantined_events.lock().unwrap().is_empty()
            && slow_dropped.load(Ordering::SeqCst)
            && src2
                .reconnected_fast_after_quarantine
                .load(Ordering::SeqCst)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let events = src2.quarantined_events.lock().unwrap().clone();
    assert!(
        events.iter().any(|(scheme, ip, ttl)| scheme == "https"
            && *ip == slow_ip
            && *ttl == Duration::from_secs(60)),
        "C2-025 / W2-R3-11: expected scheme-scoped quarantine_slow_peer(\"https\", {slow_ip}, 60s), got {events:?}"
    );
    assert!(
        slow_dropped.load(Ordering::SeqCst),
        "C2-025 / W2-R3-11: degraded slow-IP worker socket was NOT retired on quarantine!"
    );
    assert!(
        src2.reconnected_fast_after_quarantine
            .load(Ordering::SeqCst),
        "C2-025 / W2-R3-11: replacement worker did not reconnect onto healthy edge IP {fast_ip}"
    );

    // Advance monotonic clock past the 60s quarantine TTL (+61s) and verify expiry allows
    // re-quarantining `.11` on a subsequent degraded episode (`C2-025` / `W2-R3-11`)!
    clock2.advance_ms(61_000);
    src2.allow_second_slow_episode.store(true, Ordering::SeqCst);
    let exp_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < exp_deadline {
        if src2.quarantined_events.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        src2.quarantined_events.lock().unwrap().len() >= 2,
        "C2-025 / W2-R3-11: 60s quarantine TTL did not expire cleanly after +61s monotonic advance!"
    );

    let (ack2, ack_rx2) = oneshot::channel();
    let _ = ctrl_tx2
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack2,
        })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx2).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), actor2).await;
    drop(ctx2);
    let _ = p2.await;
}

// ===========================================================================
// 9. C2-026: `10 Hz` Progress Telemetry Cadence & Scheduler Priority Aging
// ===========================================================================

#[test]
fn c2_026_scheduler_monotonic_priority_aging_prevents_low_priority_starvation() {
    let mut sched = MultiQueueScheduler::new(1);
    let main_q = QueueId::main_queue();

    let d_active = DownloadId::new();
    let d_low = DownloadId::new();
    let d_fresh_normal = DownloadId::new();

    assert_eq!(
        sched
            .try_reserve_slot(d_active, &main_q, Priority::Normal, 1_000, false)
            .0,
        SubmitDecision::StartNow
    );
    assert!(sched.commit_reserved_slot(d_active));

    // Enqueue `d_low` at t_mono = 0
    assert_eq!(
        sched
            .try_reserve_slot(d_low, &main_q, Priority::Low, 1_000, false)
            .0,
        SubmitDecision::Queued
    );
    // Stamp initial monotonic wait start at t_mono = 0
    let _ = sched.evaluate_tick(1_000, 0, false, false);

    // After only 30s (< 5 min aging interval), a fresh Normal item still beats Low
    let d_early_normal = DownloadId::new();
    assert_eq!(
        sched
            .try_reserve_slot(d_early_normal, &main_q, Priority::Normal, 31_000, false)
            .0,
        SubmitDecision::Queued
    );
    let _ = sched.evaluate_tick(31_000, 30_000, false, false);
    let acts_early = sched.on_actor_exited(d_active, true, 31_000, 30_000, false);
    assert_eq!(
        acts_early.to_promote,
        vec![d_early_normal],
        "Before aging threshold, Normal must still outrank Low"
    );
    assert!(sched.commit_reserved_slot(d_early_normal));

    // Now advance monotonic wait time to 10 minutes (600_000 ms = 2 aging steps: Low -> Normal -> High!)
    // and submit a brand-new Normal arrival right before slot frees up.
    assert_eq!(
        sched
            .try_reserve_slot(d_fresh_normal, &main_q, Priority::Normal, 601_000, false)
            .0,
        SubmitDecision::Queued
    );
    let _ = sched.evaluate_tick(601_000, 600_000, false, false);
    let acts_aged = sched.on_actor_exited(d_early_normal, true, 601_000, 600_000, false);
    assert_eq!(
        acts_aged.to_promote,
        vec![d_low],
        "C2-026: long-waiting Low download starved behind fresh Normal arrival despite 10 min monotonic aging!"
    );
}

#[tokio::test]
async fn c2_026_progress_snapshot_publisher_aligned_to_10hz_not_20hz() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(10_000));
    let opened = Arc::new(Notify::new());
    let src = Arc::new(StalledOrRetrySource {
        fail_with_retry_after: false,
        probe_count: AtomicU32::new(0),
        opened_notify: Arc::clone(&opened),
        _hold_tx: Mutex::new(Vec::new()),
    });
    let (sf, _, _) = RecordingSinkFactory::new();
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let (ctx, _repo, _cfg_tx, persist) = build_actor_env(src, sf, cfg, clock.clone());
    let dl = make_download(
        "https://rate10hz.vortex.test/a.bin",
        dir.path(),
        "r10.bin",
        None,
        trace,
    );
    let (ctrl_tx, ctrl_rx) = mpsc::channel(4);
    let (snap_tx, mut snap_rx) = watch::channel(None::<ProgressSnapshotDto>);
    let shutdown = CancellationToken::new();

    let actor = tokio::spawn(run_download_actor(
        dl,
        None,
        ctrl_rx,
        snap_tx,
        shutdown,
        ctx.clone(),
        trace,
    ));

    opened.notified().await;
    // Wait for first snapshot to settle
    let _ = tokio::time::timeout(Duration::from_millis(250), snap_rx.changed()).await;

    let count = Arc::new(AtomicUsize::new(0));
    let count_bg = Arc::clone(&count);
    let counter_task = tokio::spawn(async move {
        while snap_rx.changed().await.is_ok() {
            if snap_rx.borrow().is_some() {
                count_bg.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    // Measure over a 1.0s wall window stepping FakeClock alongside real time
    for _ in 0..20 {
        clock.advance_ms(50);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let published_in_1s = count.load(Ordering::SeqCst);
    assert!(
        (7..=13).contains(&published_in_1s),
        "C2-026: expected ~10 Hz (7..=13 snapshots/sec), got {published_in_1s} (legacy 20 Hz = ~20)!"
    );

    let (ack_tx, ack_rx) = oneshot::channel();
    let _ = ctrl_tx
        .send(ActorControlMsg::Cancel {
            delete_partial: true,
            trace_id: trace,
            ack: ack_tx,
        })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), actor).await;
    counter_task.abort();
    drop(ctx);
    let _ = persist.await;
}

// Keep unused imports quiet if clippy warns
#[allow(dead_code)]
fn _keep_type_refs() {
    let _: SafeJsUint = SafeJsUint::from(1_u32);
    let _: BTreeMap<u64, u64> = BTreeMap::new();
    let _: Arc<Barrier> = Arc::new(Barrier::new(1));
}
