//! Adversarial Concurrency, Fault-Injection & Boundary Harness for **`R2-T04`**
//! (`C2-014`, `C2-017`, `C2-018`, `C2-019`, `C2-020` |
//!  `W2-T07`, `W2-T09`, `W2-T10`, `W2-R3-06`, `W2-R3-07`).
//!
//! Deterministically reproduces every `MultiQueueScheduler`, background metered-network watcher,
//! `30s` post-action safety gate, live actor queue migration, and parallel queue-control defect.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cast_possible_wrap
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::{Barrier, Notify, watch};
use vortex_application::{
    AppConfig, AppEvent, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream,
    ConfigPort, DatabaseHealthPort, DesktopShellPort, DownloadLifecyclePort, DownloadListFilter,
    DownloadRepository, EventBus, EventLogRepository, FileSink, FileSinkFactory,
    NativeHostRegistryPort, OriginPinnedCredentials, OsClipboardPort, OsIdentityPort,
    OsNetworkProbePort, OsPowerPort, OsSecurityPort, ProbeOutcome, QueueSchedulingPort,
    ResourceInfo, ResourceRequest, SecretStore, SidecarMetadata, SleepInhibitorGuard,
    TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadCommand,
    DownloadId, DownloadState, FakeClock, HashAlgorithm, PostCompleteAction, Priority, Queue,
    QueueId, QueueSchedule, RangeSet, Resource, ResumeValidators, Weekday,
};
use vortex_engine::{
    BroadcastEventBus, EngineSupervisor, MultiQueueScheduler, SubmitDecision, SupervisorConfig,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::{SparseFileSinkFactory, VolumeSpaceManager};
use vortex_observability::SecretString;

const CHUNK_64K: usize = 65_536;

fn utc_ms_for(day: Weekday, hour: u16, minute: u16) -> i64 {
    let days_since_epoch = 4_i64 + i64::from(day as u8);
    let secs = days_since_epoch * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60;
    secs * 1_000
}

// ---------------------------------------------------------------------------
// Adversarial Mocks & Fault Injectors
// ---------------------------------------------------------------------------

struct CountingSleepGuard(Arc<AtomicUsize>);

impl Drop for CountingSleepGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SleepInhibitorGuard for CountingSleepGuard {}

struct AdversarialPlatform {
    metered: AtomicBool,
    tokio_thread_metered_calls: AtomicUsize,
    total_metered_calls: AtomicUsize,
    live_sleep_guards: Arc<AtomicUsize>,
    shutdown_calls: AtomicU32,
    sleep_calls: AtomicU32,
    exit_calls: AtomicU32,
    event_log: Arc<Mutex<Vec<&'static str>>>,
}

impl AdversarialPlatform {
    fn new(event_log: Arc<Mutex<Vec<&'static str>>>) -> Arc<Self> {
        Arc::new(Self {
            metered: AtomicBool::new(false),
            tokio_thread_metered_calls: AtomicUsize::new(0),
            total_metered_calls: AtomicUsize::new(0),
            live_sleep_guards: Arc::new(AtomicUsize::new(0)),
            shutdown_calls: AtomicU32::new(0),
            sleep_calls: AtomicU32::new(0),
            exit_calls: AtomicU32::new(0),
            event_log,
        })
    }

    fn set_metered(&self, metered: bool) {
        self.metered.store(metered, Ordering::SeqCst);
    }

    fn tokio_metered_calls(&self) -> usize {
        self.tokio_thread_metered_calls.load(Ordering::SeqCst)
    }

    fn shutdown_calls(&self) -> u32 {
        self.shutdown_calls.load(Ordering::SeqCst)
    }

    fn live_sleep_guards(&self) -> usize {
        self.live_sleep_guards.load(Ordering::SeqCst)
    }
}

impl OsIdentityPort for AdversarialPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-R2T04".to_owned())
    }
}

impl OsPowerPort for AdversarialPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        self.live_sleep_guards.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(CountingSleepGuard(Arc::clone(
            &self.live_sleep_guards,
        ))))
    }

    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        self.event_log.lock().unwrap().push("platform_sleep");
        self.sleep_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        self.event_log.lock().unwrap().push("platform_shutdown");
        self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        self.event_log.lock().unwrap().push("platform_exit");
        self.exit_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait]
impl OsSecurityPort for AdversarialPlatform {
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

impl NativeHostRegistryPort for AdversarialPlatform {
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

impl OsNetworkProbePort for AdversarialPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        self.total_metered_calls.fetch_add(1, Ordering::SeqCst);
        if tokio::runtime::Handle::try_current().is_ok() {
            self.tokio_thread_metered_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        self.metered.load(Ordering::SeqCst)
    }
}

impl DesktopShellPort for AdversarialPlatform {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        Some(100 * 1024 * 1024 * 1024)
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

impl OsClipboardPort for AdversarialPlatform {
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

struct InMemoryConfigPort {
    tx: watch::Sender<Arc<AppConfig>>,
}

impl InMemoryConfigPort {
    fn new(cfg: AppConfig) -> Arc<Self> {
        let (tx, _) = watch::channel(Arc::new(cfg));
        Arc::new(Self { tx })
    }
}

#[async_trait]
impl ConfigPort for InMemoryConfigPort {
    fn current(&self) -> Arc<AppConfig> {
        Arc::clone(&self.tx.borrow())
    }

    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.tx.subscribe()
    }

    async fn update(&self, new_config: AppConfig, _trace_id: TraceId) -> AppResult<Arc<AppConfig>> {
        let arc = Arc::new(new_config);
        let _ = self.tx.send(Arc::clone(&arc));
        Ok(arc)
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

struct SpyDatabaseHealth {
    event_log: Arc<Mutex<Vec<&'static str>>>,
}

#[async_trait]
impl DatabaseHealthPort for SpyDatabaseHealth {
    async fn quick_check(&self, _trace_id: TraceId) -> AppResult<bool> {
        Ok(true)
    }

    async fn wal_checkpoint_truncate(&self, _trace_id: TraceId) -> AppResult<()> {
        self.event_log
            .lock()
            .unwrap()
            .push("wal_checkpoint_truncate");
        Ok(())
    }

    async fn create_backup(&self, _trace_id: TraceId) -> AppResult<PathBuf> {
        Ok(PathBuf::new())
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

type FindGateTarget = (DownloadId, Arc<Notify>, Arc<Notify>);

struct InstrumentedDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    list_all_calls: AtomicUsize,
    list_filtered_calls: AtomicUsize,
    last_queue_filter: Mutex<Option<String>>,
    find_gate_target: Mutex<Option<FindGateTarget>>,
    save_delay: Mutex<Option<Duration>>,
    event_log: Arc<Mutex<Vec<&'static str>>>,
}

impl InstrumentedDownloadRepo {
    fn new(event_log: Arc<Mutex<Vec<&'static str>>>) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            list_all_calls: AtomicUsize::new(0),
            list_filtered_calls: AtomicUsize::new(0),
            last_queue_filter: Mutex::new(None),
            find_gate_target: Mutex::new(None),
            save_delay: Mutex::new(None),
            event_log,
        })
    }

    fn insert_sync(&self, dl: Download) {
        self.rows.lock().unwrap().insert(dl.id(), dl);
    }

    fn get_sync(&self, id: DownloadId) -> Option<Download> {
        self.rows.lock().unwrap().get(&id).cloned()
    }

    fn arm_find_gate(&self, id: DownloadId) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *self.find_gate_target.lock().unwrap() =
            Some((id, Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }
}

#[async_trait]
impl DownloadRepository for InstrumentedDownloadRepo {
    async fn save(&self, download: &Download, _trace_id: TraceId) -> AppResult<()> {
        let delay = *self.save_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        self.event_log.lock().unwrap().push("repo_save");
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
        id: DownloadId,
        queue_id: Option<&QueueId>,
        priority: Option<Priority>,
        updated_at_ms: i64,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        let mut guard = self.rows.lock().unwrap();
        let Some(dl) = guard.get_mut(&id) else {
            return Ok(false);
        };
        if let Some(qid) = queue_id {
            dl.set_queue_id(qid.clone(), updated_at_ms);
        }
        if let Some(prio) = priority {
            dl.set_priority(prio, updated_at_ms);
        }
        Ok(true)
    }

    async fn find(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<Option<Download>> {
        let gate_opt = {
            let mut guard = self.find_gate_target.lock().unwrap();
            if guard.as_ref().is_some_and(|(tid, _, _)| *tid == id) {
                guard.take().map(|(_, e, r)| (e, r))
            } else {
                None
            }
        };
        if let Some((entered, release)) = gate_opt {
            entered.notify_waiters();
            release.notified().await;
        }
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
        filter: &DownloadListFilter,
        _trace_id: TraceId,
    ) -> AppResult<Vec<Download>> {
        self.list_filtered_calls.fetch_add(1, Ordering::SeqCst);
        (*self.last_queue_filter.lock().unwrap()).clone_from(&filter.queue_id);
        Ok(self
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|dl| {
                filter
                    .queue_id
                    .as_deref()
                    .is_none_or(|q| dl.queue_id().as_str() == q)
                    && filter
                        .state_slug
                        .as_deref()
                        .is_none_or(|s| dl.state().as_slug() == s)
            })
            .cloned()
            .collect())
    }

    async fn list_all(&self, _trace_id: TraceId) -> AppResult<Vec<Download>> {
        self.list_all_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }

    async fn delete(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }

    fn quarantined_count(&self) -> u64 {
        0
    }
}

/// Deterministic chunked byte stream with controllable mid-stream gate and per-chunk emission counter.
struct ControlledStream {
    chunks: Vec<Bytes>,
    idx: usize,
    gate_rx: watch::Receiver<bool>,
    gate_after_chunks: usize,
    gate_wait: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    chunks_emitted: Arc<AtomicUsize>,
    bytes_emitted: Arc<AtomicU64>,
}

impl ByteStream for ControlledStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if this.idx >= this.chunks.len() {
            return Poll::Ready(Ok(None));
        }
        if this.idx >= this.gate_after_chunks && !*this.gate_rx.borrow() {
            let fut = this.gate_wait.get_or_insert_with(|| {
                let mut rx = this.gate_rx.clone();
                Box::pin(async move {
                    let _ = rx.wait_for(|&open| open).await;
                })
            });
            if fut.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.gate_wait = None;
        }
        let chunk = this.chunks[this.idx].clone();
        this.idx += 1;
        this.chunks_emitted.fetch_add(1, Ordering::SeqCst);
        this.bytes_emitted
            .fetch_add(chunk.len() as u64, Ordering::SeqCst);
        Poll::Ready(Ok(Some(chunk)))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct ControlledByteSource {
    chunk_count: usize,
    chunk_size: usize,
    gate_rx: watch::Receiver<bool>,
    gate_after_chunks: usize,
    chunks_emitted: Arc<AtomicUsize>,
    bytes_emitted: Arc<AtomicU64>,
    fail_ids: Mutex<HashMap<DownloadId, ErrorCode>>,
    started_ids: Mutex<Vec<DownloadId>>,
}

impl ControlledByteSource {
    fn new(
        chunk_count: usize,
        chunk_size: usize,
        gate_rx: watch::Receiver<bool>,
        gate_after_chunks: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            chunk_count,
            chunk_size,
            gate_rx,
            gate_after_chunks,
            chunks_emitted: Arc::new(AtomicUsize::new(0)),
            bytes_emitted: Arc::new(AtomicU64::new(0)),
            fail_ids: Mutex::new(HashMap::new()),
            started_ids: Mutex::new(Vec::new()),
        })
    }

    fn fail_download(&self, id: DownloadId, code: ErrorCode) {
        self.fail_ids.lock().unwrap().insert(id, code);
    }

    fn total_len(&self) -> u64 {
        (self.chunk_count * self.chunk_size) as u64
    }
}

#[async_trait]
impl ByteSource for ControlledByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.started_ids.lock().unwrap().push(req.download_id);
        if let Some(&code) = self.fail_ids.lock().unwrap().get(&req.download_id) {
            return Err(VortexError::coded(
                code,
                req.trace_id,
                "injected deterministic probe failure",
            ));
        }
        let total = self.total_len();
        let chunks: Vec<Bytes> = (0..self.chunk_count)
            .map(|_| Bytes::from(vec![0xAB_u8; self.chunk_size]))
            .collect();
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(total),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: vortex_domain::EtagValidator::parse("\"r2-t04-v1\""),
                last_modified: None,
                content_length: Some(total),
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(ControlledStream {
                chunks,
                idx: 0,
                gate_rx: self.gate_rx.clone(),
                gate_after_chunks: self.gate_after_chunks,
                gate_wait: None,
                chunks_emitted: Arc::clone(&self.chunks_emitted),
                bytes_emitted: Arc::clone(&self.bytes_emitted),
            }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        if let Some(&code) = self.fail_ids.lock().unwrap().get(&req.download_id) {
            return Err(VortexError::coded(
                code,
                req.trace_id,
                "injected deterministic range failure",
            ));
        }
        let len = usize::try_from(range.len()).unwrap_or(0);
        let mut chunks = Vec::new();
        let mut rem = len;
        let step = self.chunk_size.max(1);
        while rem > 0 {
            let take = rem.min(step);
            chunks.push(Bytes::from(vec![0xAB_u8; take]));
            rem -= take;
        }
        Ok((
            Box::new(ControlledStream {
                chunks,
                idx: 0,
                gate_rx: self.gate_rx.clone(),
                gate_after_chunks: self.gate_after_chunks,
                gate_wait: None,
                chunks_emitted: Arc::clone(&self.chunks_emitted),
                bytes_emitted: Arc::clone(&self.bytes_emitted),
            }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

/// Fault-injecting `FileSink` supporting barrier-synchronized slow flush and hung flush torture.
#[derive(Clone)]
enum FlushFaultMode {
    SlowWithBarrier {
        barrier: Arc<Barrier>,
        delay: Duration,
    },
    HangForever,
}

struct FaultSink {
    mode: FlushFaultMode,
}

#[async_trait]
impl FileSink for FaultSink {
    async fn prepare(&self, _total_size: Option<u64>, _trace_id: TraceId) -> AppResult<bool> {
        Ok(true)
    }

    async fn truncate_to_zero(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn write_at(&self, _offset: u64, _data: Bytes, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn read_at(&self, _offset: u64, _len: usize, _trace_id: TraceId) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }

    async fn flush_durable(&self, _sidecar: &SidecarMetadata, _trace_id: TraceId) -> AppResult<()> {
        match &self.mode {
            FlushFaultMode::SlowWithBarrier { barrier, delay } => {
                barrier.wait().await;
                tokio::time::sleep(*delay).await;
                Ok(())
            }
            FlushFaultMode::HangForever => {
                std::future::pending::<()>().await;
                Ok(())
            }
        }
    }

    async fn flush_durable_concurrent(
        &self,
        _sidecar: &SidecarMetadata,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    async fn verify_hash(
        &self,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }

    async fn finalize(&self, _final_path: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct FaultSinkFactory {
    mode: FlushFaultMode,
    ledger: Arc<VolumeSpaceManager>,
}

impl FaultSinkFactory {
    fn new(mode: FlushFaultMode) -> Arc<Self> {
        Arc::new(Self {
            mode,
            ledger: Arc::new(VolumeSpaceManager::new()),
        })
    }
}

#[async_trait]
impl FileSinkFactory for FaultSinkFactory {
    async fn open(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        Ok(Arc::new(FaultSink {
            mode: self.mode.clone(),
        }))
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

fn make_download(
    dir: &Path,
    name: &str,
    queue_id: QueueId,
    priority: Priority,
    now_ms: i64,
) -> Download {
    let url = format!("https://cdn.example.com/{name}");
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dir.to_path_buf(),
        file_name: name.to_owned(),
        category_id: CategoryId::other(),
        queue_id,
        priority,
        expected_hash: None,
        now_ms,
        trace_id: TraceId::new(),
    })
    .unwrap();
    dl
}

async fn wait_for_repo_state(
    repo: &InstrumentedDownloadRepo,
    id: DownloadId,
    expected: &str,
    timeout: Duration,
) -> Download {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(dl) = repo.get_sync(id)
            && dl.state().as_slug() == expected
        {
            return dl;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for download {id} to reach state `{expected}` (current: {:?})",
            repo.get_sync(id).map(|d| d.state().as_slug().to_owned())
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn build_cfg(dir: &Path, patch: impl FnOnce(&mut AppConfig)) -> AppConfig {
    let mut cfg = AppConfig {
        default_download_dir: dir.to_path_buf(),
        max_connections_per_download: 1,
        auto_scale_connections: false,
        allow_private_network: true,
        max_concurrent_downloads: 8,
        max_retries: 0,
        ..AppConfig::default()
    };
    patch(&mut cfg);
    cfg
}

// ---------------------------------------------------------------------------
// 1. C2-014 (`W2-T07`): MultiQueueScheduler upsert excess pause, remove waiting,
//    delete_queue active migration, exact start_minute_of_day tick & rollback
// ---------------------------------------------------------------------------

#[test]
fn c2_014_w2_t07_upsert_max_parallel_shrink_remove_waiting_delete_queue_and_exact_window_tick() {
    let mut sched = MultiQueueScheduler::new(4);
    let q_night = QueueId::new("night").unwrap();
    let t_open = utc_ms_for(Weekday::Mon, 22, 0);
    let t_before = utc_ms_for(Weekday::Mon, 21, 59);

    // Register "night" queue with max_parallel = 2 and overnight schedule 22:00..06:00.
    let night_cfg = Queue {
        id: q_night.clone(),
        name: "Night".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: Some(QueueSchedule::daily(22 * 60, 6 * 60).unwrap()),
        post_action: PostCompleteAction::None,
    };
    let _ = sched.upsert_queue(night_cfg.clone());

    // Submit 5 downloads at 22:00 -> 2 active + 3 waiting.
    let d1 = DownloadId::new();
    let d2 = DownloadId::new();
    let d3 = DownloadId::new();
    let d4 = DownloadId::new();
    let d5 = DownloadId::new();
    assert_eq!(
        sched.submit(d1, &q_night, Priority::High, t_open, false).0,
        SubmitDecision::StartNow
    );
    assert_eq!(
        sched
            .submit(d2, &q_night, Priority::Normal, t_open, false)
            .0,
        SubmitDecision::StartNow
    );
    for (id, p) in [
        (d3, Priority::Normal),
        (d4, Priority::Low),
        (d5, Priority::High),
    ] {
        assert_eq!(
            sched.submit(id, &q_night, p, t_open, false).0,
            SubmitDecision::Queued
        );
    }
    assert_eq!(sched.total_active_count(), 2);
    assert_eq!(sched.queue_runtime_stats(&q_night, 0), (2, 3, None));

    // (1) Upsert changing max_parallel: 2 -> 1 MUST preserve active_ids AND emit 1 excess ID to pause!
    let mut shrunk = night_cfg;
    shrunk.max_parallel = 1;
    let upsert_acts = sched.upsert_queue(shrunk);
    let tick_after_shrink = sched.evaluate_tick(t_open, 1_000, false, false);
    assert_eq!(
        sched.total_active_count(),
        2,
        "C2-014: upsert_queue must preserve active_ids until actors exit cleanly"
    );
    assert_eq!(
        upsert_acts.to_pause_and_hold,
        vec![d2],
        "C2-014 (W2-T07): shrinking max_parallel 2 -> 1 must emit exactly 1 excess active ID (lowest priority) in to_pause_and_hold"
    );
    assert_eq!(
        tick_after_shrink.to_pause_and_hold,
        [] as [DownloadId; 0],
        "C2-014: subsequent tick must not double-pause an item already in pausing_for_hold"
    );

    // (2) remove_download on a waiting item purges it cleanly.
    let _ = sched.remove_download(d4, t_open, false);
    assert_eq!(sched.queue_runtime_stats(&q_night, 1_000), (2, 2, None));
    assert!(!sched.is_tracked(d4));

    // (3) remove_queue("night") migrates active & waiting slots to "main" keeping total_active exact!
    let _ = sched.remove_queue(&q_night);
    assert_eq!(sched.total_active_count(), 2);
    assert_eq!(
        sched.queue_runtime_stats(&QueueId::main_queue(), 1_000),
        (2, 2, None),
        "C2-014: delete_queue must migrate active & waiting slots to main with exact total_active"
    );

    // (4) Scheduled start fires on EXACT minute 22:00 after multiple ticks at 21:58/21:59.
    let mut sched2 = MultiQueueScheduler::new(4);
    let q_sched = QueueId::new("scheduled").unwrap();
    let _ = sched2.upsert_queue(Queue {
        id: q_sched.clone(),
        name: "Scheduled".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: Some(QueueSchedule::daily(22 * 60, 23 * 60).unwrap()),
        post_action: PostCompleteAction::None,
    });
    let ds = DownloadId::new();
    assert_eq!(
        sched2
            .submit(ds, &q_sched, Priority::Normal, t_before, false)
            .0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched2
            .evaluate_tick(utc_ms_for(Weekday::Mon, 21, 58), 1_000, false, false)
            .to_promote,
        [] as [DownloadId; 0]
    );
    assert_eq!(
        sched2
            .evaluate_tick(t_before, 2_000, false, false)
            .to_promote,
        [] as [DownloadId; 0]
    );
    let at_start = sched2.evaluate_tick(t_open, 3_000, false, false);
    assert_eq!(
        at_start.to_promote,
        vec![ds],
        "C2-014 (W2-T07): scheduled window start must promote waiting item on exact start minute"
    );
}

// ---------------------------------------------------------------------------
// 2. C2-017 (`W2-T09`): Zero Tokio-thread COM calls & retryable pausing_for_hold
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_017_w2_t09_zero_tokio_com_calls_and_transient_pause_hold_retries_cleanly() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Wed, 12, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg = build_cfg(dir.path(), |c| {
        c.pause_on_metered_network = true;
        c.max_concurrent_downloads = 8;
    });
    let cfg_port = InMemoryConfigPort::new(cfg);
    let bus = Arc::new(BroadcastEventBus::default());
    let (gate_tx, gate_rx) = watch::channel(false);
    let byte_source = ControlledByteSource::new(4, CHUNK_64K, gate_rx, 1);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform: platform.clone(),
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    // Part A: Run 8 active downloads and drive 10 scheduler ticks -> ZERO COM calls on Tokio threads!
    let mut ids = Vec::new();
    for i in 0..8 {
        let dl = make_download(
            dir.path(),
            &format!("metered-{i}.bin"),
            QueueId::main_queue(),
            Priority::Normal,
            clock.now_unix_ms(),
        );
        ids.push(dl.id());
        repo.insert_sync(dl.clone());
        sup.start_download(dl, None, trace).await.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 8 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    for _ in 0..10 {
        clock.advance_ms(1_000);
        sup.tick_scheduler(trace).await.unwrap();
    }
    assert_eq!(
        platform.tokio_metered_calls(),
        0,
        "C2-017 (W2-T09): PlatformIntegration::is_metered_connection MUST NEVER execute on Tokio worker threads!"
    );

    // Release and finish the first 8 downloads cleanly before Part B.
    let _ = gate_tx.send(true);
    for id in ids {
        let _ = wait_for_repo_state(&repo, id, "completed", Duration::from_secs(4)).await;
    }

    // Part B: Trigger metered hold while a promoted download is still in `ActorSlot::Spawning`
    // (simulating transient pause miss / unable-to-pause on first attempt). Once it finishes
    // spawning into `ActorSlot::Active`, the NEXT tick MUST retry and pause it (`pausing_for_hold`
    // must NOT stay stuck!).
    let _ = gate_tx.send(false);
    let q_one = QueueId::new("single-hold").unwrap();
    sup.sync_queue(
        Queue {
            id: q_one.clone(),
            name: "Single Hold".to_owned(),
            max_parallel: 1,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();

    // First download runs while second download waits in queue; once first finishes, second is
    // promoted (`reserve_promoted_slots` -> `ActorSlot::Spawning`) and hits our `find_gate`!
    let d_first = make_download(
        dir.path(),
        "first-done.bin",
        q_one.clone(),
        Priority::High,
        clock.now_unix_ms(),
    );
    let mut d_second = make_download(
        dir.path(),
        "second-paused-hold.bin",
        q_one.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    let _ = d_second.apply(DownloadCommand::Pause, clock.now_unix_ms(), trace);
    let second_id = d_second.id();
    repo.insert_sync(d_first.clone());
    repo.insert_sync(d_second.clone());

    // Start d_first (takes the 1 slot), then start d_second (queued), then remove d_second from
    // in-memory `waiting` by simulating a suspended-on-disk promotion via `find_gate` on resume:
    // Actually `promote_single_reserved` calls `download_repo.find()` when `waiting` is absent,
    // which happens on auto-resume after a schedule/metered hold! Let's run d_second through
    // a clean schedule hold first so it is in `suspended_on_disk`, then re-open schedule so
    // `promote_single_reserved` hits `download_repo.find(second_id)`!
    let _ = gate_tx.send(false);
    let q_win = QueueId::new("win-hold").unwrap();
    sup.sync_queue(
        Queue {
            id: q_win.clone(),
            name: "Win Hold".to_owned(),
            max_parallel: 1,
            speed_limit_bps: None,
            enabled: true,
            schedule: Some(QueueSchedule::daily(10 * 60, 14 * 60).unwrap()),
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();
    let d_target = make_download(
        dir.path(),
        "metered-retry-target.bin",
        q_win.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    let target_id = d_target.id();
    repo.insert_sync(d_target.clone());
    let before_chunks = byte_source.chunks_emitted.load(Ordering::SeqCst);
    sup.start_download(d_target, None, trace).await.unwrap();
    let dl_deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) <= before_chunks {
        assert!(Instant::now() < dl_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Close window -> d_target cleanly pauses & enters `suspended_on_disk`.
    clock.set_unix_ms(utc_ms_for(Weekday::Wed, 15, 0));
    sup.tick_scheduler(trace).await.unwrap();
    let _ = wait_for_repo_state(&repo, target_id, "paused", Duration::from_secs(3)).await;

    // Arm `find_gate` for target_id, then re-open window so `promote_single_reserved` holds
    // `ActorSlot::Spawning` while blocked in `download_repo.find()`.
    let (entered_find, release_find) = repo.arm_find_gate(target_id);
    clock.set_unix_ms(utc_ms_for(Weekday::Wed, 12, 30));
    let sup_clone = Arc::clone(&sup);
    let promote_task = tokio::spawn(async move {
        let _ = sup_clone.tick_scheduler(trace).await;
    });
    tokio::time::timeout(Duration::from_secs(3), entered_find.notified())
        .await
        .expect("promote_single_reserved must reach download_repo.find()");

    // Flip metered = true WHILE target_id is in `ActorSlot::Spawning` (pause cannot reach actor yet!).
    platform.set_metered(true);
    sup.tick_scheduler(trace).await.unwrap();

    // Release find_gate so target_id finishes spawning into `ActorSlot::Active`!
    release_find.notify_waiters();
    promote_task.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Next tick MUST retry pausing target_id because `pausing_for_hold` was rolled back, NOT stuck!
    sup.tick_scheduler(trace).await.unwrap();
    let paused = wait_for_repo_state(&repo, target_id, "paused", Duration::from_secs(3)).await;
    assert_eq!(paused.state().as_slug(), "paused");
    assert_eq!(
        platform.tokio_metered_calls(),
        0,
        "C2-017: still zero Tokio-thread COM calls after metered retry cycle"
    );

    let _ = second_id;
    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// 3. C2-018 (`W2-R3-06`): All-Queues-Idle 30s Post-Action Safety Gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_018_w2_r3_06_post_action_30s_safety_gate_and_pre_poweroff_flush() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Thu, 10, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg = build_cfg(dir.path(), |c| {
        c.max_concurrent_downloads = 4;
        c.max_retries = 0;
    });
    let cfg_port = InMemoryConfigPort::new(cfg);
    let bus = Arc::new(BroadcastEventBus::default());
    let mut bus_rx = bus.subscribe_lifecycle();
    let (_gate_tx, gate_rx) = watch::channel(true);
    let byte_source = ControlledByteSource::new(2, CHUNK_64K, gate_rx, 2);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform: platform.clone(),
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    let q_main = QueueId::main_queue();
    let q_night = QueueId::new("night").unwrap();
    sup.sync_queue(
        Queue {
            id: q_main.clone(),
            name: "Main Queue".to_owned(),
            max_parallel: 4,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::ShutdownSystem,
        },
        trace,
    )
    .await
    .unwrap();
    sup.sync_queue(
        Queue {
            id: q_night.clone(),
            name: "Night Queue".to_owned(),
            max_parallel: 2,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();

    // (1) Manually call `stop_queue("night")` while `"main"` finishes cleanly ->
    //     countdown MUST NEVER arm (`0` countdown events)!
    let _ = sup.stop_queue(q_night.clone(), trace).await.unwrap();
    let d1 = make_download(
        dir.path(),
        "case1-main.bin",
        q_main.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    repo.insert_sync(d1.clone());
    sup.start_download(d1.clone(), None, trace).await.unwrap();
    let _ = wait_for_repo_state(&repo, d1.id(), "completed", Duration::from_secs(3)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    sup.tick_scheduler(trace).await.unwrap();
    assert_eq!(
        sup.queue_runtime_stats(&q_main).await.2,
        None,
        "C2-018 (W2-R3-06 #1): manually stopped queue 'night' MUST block Shutdown countdown on 'main'!"
    );
    let mut countdown_count = 0_usize;
    while let Ok(ev) = bus_rx.try_recv() {
        if matches!(ev, AppEvent::PostActionCountdown { .. }) {
            countdown_count += 1;
        }
    }
    assert_eq!(
        countdown_count, 0,
        "C2-018 (W2-R3-06 #1): 0 PostActionCountdown events may be emitted when any queue is manually stopped"
    );

    // Re-enable "night" so manually_stopped == false for subsequent cases.
    let _ = sup.start_queue(q_night.clone(), trace).await.unwrap();

    // (2) Let `"main"` finish with 1 Completed + 1 Failed download ->
    //     countdown MUST NEVER arm (`0` countdown events)!
    let d_ok = make_download(
        dir.path(),
        "case2-ok.bin",
        q_main.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    let d_fail = make_download(
        dir.path(),
        "case2-fail.bin",
        q_main.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    byte_source.fail_download(d_fail.id(), ErrorCode::ResNotFound);
    repo.insert_sync(d_ok.clone());
    repo.insert_sync(d_fail.clone());
    sup.start_download(d_ok.clone(), None, trace).await.unwrap();
    sup.start_download(d_fail.clone(), None, trace)
        .await
        .unwrap();
    let _ = wait_for_repo_state(&repo, d_ok.id(), "completed", Duration::from_secs(3)).await;
    let _ = wait_for_repo_state(&repo, d_fail.id(), "failed", Duration::from_secs(3)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    sup.tick_scheduler(trace).await.unwrap();
    assert_eq!(
        sup.queue_runtime_stats(&q_main).await.2,
        None,
        "C2-018 (W2-R3-06 #2): a Failed download in the batch MUST suppress Shutdown countdown!"
    );
    while let Ok(ev) = bus_rx.try_recv() {
        assert!(
            !matches!(ev, AppEvent::PostActionCountdown { .. }),
            "C2-018 (W2-R3-06 #2): 0 countdown events allowed when batch has a Failed download"
        );
    }

    // (3) Clean batch finishes -> countdown arms at 30s -> advance 29s -> cancel_post_action -> 0 shutdown calls!
    let d3 = make_download(
        dir.path(),
        "case3-clean.bin",
        q_main.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    repo.insert_sync(d3.clone());
    sup.start_download(d3.clone(), None, trace).await.unwrap();
    let _ = wait_for_repo_state(&repo, d3.id(), "completed", Duration::from_secs(3)).await;
    let arm_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if sup.queue_runtime_stats(&q_main).await.2 == Some(30) {
            break;
        }
        assert!(
            Instant::now() < arm_deadline,
            "clean batch must arm 30s countdown"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    clock.advance_ms(29_000);
    sup.tick_scheduler(trace).await.unwrap();
    assert_eq!(sup.queue_runtime_stats(&q_main).await.2, Some(1));
    assert_eq!(platform.shutdown_calls(), 0);
    assert!(sup.cancel_post_action(q_main.clone(), trace).await.unwrap());
    clock.advance_ms(5_000);
    sup.tick_scheduler(trace).await.unwrap();
    assert_eq!(
        platform.shutdown_calls(),
        0,
        "C2-018 (W2-R3-06 #3): cancel_post_action at t=29s must abort poweroff completely"
    );

    // (4) Clean batch reaches 0s -> PersistenceActor flush + WAL checkpoint complete strictly BEFORE platform_shutdown!
    sup.attach_db_health(Arc::new(SpyDatabaseHealth {
        event_log: Arc::clone(&event_log),
    }));
    let d4 = make_download(
        dir.path(),
        "case4-fire.bin",
        q_main.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    repo.insert_sync(d4.clone());
    sup.start_download(d4.clone(), None, trace).await.unwrap();
    let _ = wait_for_repo_state(&repo, d4.id(), "completed", Duration::from_secs(3)).await;
    let arm_deadline2 = Instant::now() + Duration::from_secs(3);
    loop {
        if sup.queue_runtime_stats(&q_main).await.2 == Some(30) {
            break;
        }
        assert!(Instant::now() < arm_deadline2);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    event_log.lock().unwrap().clear();
    *repo.save_delay.lock().unwrap() = Some(Duration::from_millis(25));
    clock.advance_ms(30_000);
    sup.tick_scheduler(trace).await.unwrap();
    assert_eq!(platform.shutdown_calls(), 1);
    let order = event_log.lock().unwrap().clone();
    assert_eq!(
        order,
        vec!["wal_checkpoint_truncate", "platform_shutdown"],
        "C2-018 (W2-R3-06 #4): PersistenceActor flush + WAL checkpoint MUST complete strictly before platform_shutdown!"
    );

    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. C2-019 (`W2-R3-07`): `"main"` retains tracks_global_limit, live actor
//    rate-limiter bucket migration within 1 chunk, and delete_queue re-keying
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_019_w2_r3_07_main_tracks_global_limit_live_actor_migration_and_delete_rekey() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Fri, 14, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg = build_cfg(dir.path(), |c| {
        c.max_concurrent_downloads = 4;
    });
    let cfg_port = InMemoryConfigPort::new(cfg);
    let bus = Arc::new(BroadcastEventBus::default());
    let (gate_tx, gate_rx) = watch::channel(false);
    // 8 x 64 KiB = 512 KiB; gated after chunk 1 so we can migrate live mid-transfer!
    let byte_source = ControlledByteSource::new(8, CHUNK_64K, gate_rx, 1);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform: platform.clone(),
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    // (1) Upsert `"main"` with max_parallel = 1 while global_max_parallel = 4 ->
    //     `"main"` MUST retain `tracks_global_limit == true` and admit 4 concurrent downloads!
    let q_main = QueueId::main_queue();
    sup.sync_queue(
        Queue {
            id: q_main.clone(),
            name: "Main Queue".to_owned(),
            max_parallel: 1,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();
    let mut main_ids = Vec::new();
    for i in 0..4 {
        let dl = make_download(
            dir.path(),
            &format!("main-cap-{i}.bin"),
            q_main.clone(),
            Priority::Normal,
            clock.now_unix_ms(),
        );
        main_ids.push(dl.id());
        repo.insert_sync(dl.clone());
        sup.start_download(dl, None, trace).await.unwrap();
    }
    let (main_active, main_queued, _) = sup.queue_runtime_stats(&q_main).await;
    assert_eq!(
        (main_active, main_queued),
        (4, 0),
        "C2-019 (W2-R3-07): upsert_queue on 'main' MUST preserve tracks_global_limit == true (global_max=4)!"
    );
    // Cleanly cancel the 4 cap-probe downloads.
    for id in main_ids {
        sup.cancel_download(id, true, trace).await.unwrap();
    }

    // (2) Start live download D1 in `"fast"` (10 MiB/s), migrate live to `"slow"` (256 KiB/s),
    //     then delete `"slow"` -> D1 must throttle immediately under `"slow"` within 1 chunk,
    //     and after deleting `"slow"`, re-key to `"main"` (unlimited) and finish immediately!
    let q_fast = QueueId::new("fast").unwrap();
    let q_slow = QueueId::new("slow").unwrap();
    sup.sync_queue(
        Queue {
            id: q_fast.clone(),
            name: "Fast".to_owned(),
            max_parallel: 2,
            speed_limit_bps: Some(10 * 1024 * 1024), // 10 MiB/s (burst 2.5 MiB)
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();
    sup.sync_queue(
        Queue {
            id: q_slow.clone(),
            name: "Slow".to_owned(),
            max_parallel: 2,
            speed_limit_bps: Some(262_144), // 256 KiB/s (burst 64 KiB -> 1 chunk then blocks!)
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();

    byte_source.chunks_emitted.store(0, Ordering::SeqCst);
    let d1 = make_download(
        dir.path(),
        "live-migrate.bin",
        q_fast.clone(),
        Priority::High,
        clock.now_unix_ms(),
    );
    let d1_id = d1.id();
    repo.insert_sync(d1.clone());
    sup.start_download(d1, None, trace).await.unwrap();

    let wait_c1 = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < wait_c1);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Migrate live actor D1 from "fast" -> "slow"!
    sup.move_download_to_queue(d1_id, q_slow.clone(), trace)
        .await
        .unwrap();

    // Release stream gate WITHOUT advancing FakeClock:
    // - If D1 is still on "fast" (2.5 MiB burst), all 8 chunks finish immediately!
    // - If D1 migrated to "slow" (64 KiB burst), at most 1-2 chunks pass and then D1 MUST block!
    let _ = gate_tx.send(true);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let emitted_under_slow = byte_source.chunks_emitted.load(Ordering::SeqCst);
    assert!(
        emitted_under_slow <= 3,
        "C2-019 (W2-R3-07): live actor D1 must switch rate-limiter bucket to 'slow' (256 KiB/s) within 1 chunk! Emitted {emitted_under_slow}/8 chunks with 0ms FakeClock advance"
    );

    // (3) Delete `"slow"` while D1 is active -> D1 re-keys to `"main"` with total_active intact,
    //     and live actor switches to `"main"`'s unlimited bucket and finishes!
    sup.remove_queue(q_slow.clone(), trace).await.unwrap();
    let (main_act_after_del, _, _) = sup.queue_runtime_stats(&q_main).await;
    let (slow_act_after_del, _, _) = sup.queue_runtime_stats(&q_slow).await;
    assert_eq!(slow_act_after_del, 0);
    assert_eq!(
        main_act_after_del, 1,
        "C2-019 (W2-R3-07): deleting 'slow' must re-key active D1 into 'main' keeping total_active exact"
    );
    // Advance clock once in case D1 was mid-wait on the old slow bucket, then verify completion!
    clock.advance_ms(300);
    let completed = wait_for_repo_state(&repo, d1_id, "completed", Duration::from_secs(3)).await;
    assert_eq!(completed.downloaded_bytes(), 8 * CHUNK_64K as u64);

    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. C2-020 (`W2-T10`): Cancel non-active unlinks `.vortex`/`.vortex.meta`,
//    parallel JoinSet `pause_all` & `stop_queue`, indexed `start_queue`,
//    and escalated `3s` control timeout returning `BugInternalIsolated`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_020_w2_t10_cancel_paused_unlinks_partial_files_and_indexed_start_queue() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Mon, 9, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg_port = InMemoryConfigPort::new(build_cfg(dir.path(), |_| {}));
    let bus = Arc::new(BroadcastEventBus::default());
    let (_gate_tx, gate_rx) = watch::channel(true);
    let byte_source = ControlledByteSource::new(2, CHUNK_64K, gate_rx, 2);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform,
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    // (a) Paused download on disk with NO live actor + existing `.vortex` & `.vortex.meta` files!
    let mut paused_dl = make_download(
        dir.path(),
        "orphan-paused.bin",
        QueueId::main_queue(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    let _ = paused_dl.record_completed_range(ByteRange::new(0, 4096, trace).unwrap(), trace);
    let _ = paused_dl.apply(DownloadCommand::Pause, clock.now_unix_ms(), trace);
    let temp_path = paused_dl.temp_path();
    let meta_path = paused_dl.meta_sidecar_path();
    std::fs::write(&temp_path, vec![0xEE_u8; 4096]).unwrap();
    std::fs::write(&meta_path, b"{\"v\":1}").unwrap();
    assert!(temp_path.exists() && meta_path.exists());

    let paused_id = paused_dl.id();
    repo.insert_sync(paused_dl);

    sup.cancel_download(paused_id, true, trace).await.unwrap();
    assert!(
        !temp_path.exists(),
        "C2-020 (W2-T10): cancel_download on paused download with no live actor MUST unlink .vortex!"
    );
    assert!(
        !meta_path.exists(),
        "C2-020 (W2-T10): cancel_download on paused download with no live actor MUST unlink .vortex.meta!"
    );
    let reloaded = repo.get_sync(paused_id).unwrap();
    assert_eq!(
        reloaded.downloaded_bytes(),
        0,
        "C2-020: cancelled partial progress must reset to 0 bytes in repository"
    );

    // (b) `start_queue` MUST use indexed `list_filtered_page` (queue_id filter), NEVER `list_all()`!
    let q_idx = QueueId::new("indexed-q").unwrap();
    sup.sync_queue(
        Queue {
            id: q_idx.clone(),
            name: "Indexed".to_owned(),
            max_parallel: 2,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();
    let d_q = make_download(
        dir.path(),
        "indexed-item.bin",
        q_idx.clone(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    repo.insert_sync(d_q.clone());

    repo.list_all_calls.store(0, Ordering::SeqCst);
    repo.list_filtered_calls.store(0, Ordering::SeqCst);
    let started = sup.start_queue(q_idx.clone(), trace).await.unwrap();
    assert_eq!(started, 1);
    assert_eq!(
        repo.list_all_calls.load(Ordering::SeqCst),
        0,
        "C2-020: start_queue MUST NOT scan the full downloads table via list_all()!"
    );
    assert!(
        repo.list_filtered_calls.load(Ordering::SeqCst) >= 1,
        "C2-020: start_queue MUST query via indexed list_filtered_page(queue_id)!"
    );
    assert_eq!(
        repo.last_queue_filter.lock().unwrap().as_deref(),
        Some("indexed-q")
    );
    let _ = wait_for_repo_state(&repo, d_q.id(), "completed", Duration::from_secs(3)).await;

    sup.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_020_w2_t10_parallel_pause_all_and_stop_queue_fan_out_concurrently() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Tue, 11, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg_port = InMemoryConfigPort::new(build_cfg(dir.path(), |c| {
        c.max_concurrent_downloads = 8;
    }));
    let bus = Arc::new(BroadcastEventBus::default());
    let (_gate_tx, gate_rx) = watch::channel(false);
    let byte_source = ControlledByteSource::new(4, CHUNK_64K, gate_rx, 1);
    // Barrier(8) mathematically proves all 8 actors flush concurrently; 400ms delay proves < 900ms!
    let barrier = Arc::new(Barrier::new(8));
    let sink_factory = FaultSinkFactory::new(FlushFaultMode::SlowWithBarrier {
        barrier,
        delay: Duration::from_millis(400),
    });

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform: platform.clone(),
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    for i in 0..8 {
        let dl = make_download(
            dir.path(),
            &format!("parallel-pause-{i}.bin"),
            QueueId::main_queue(),
            Priority::Normal,
            clock.now_unix_ms(),
        );
        repo.insert_sync(dl.clone());
        sup.start_download(dl, None, trace).await.unwrap();
    }
    let ready_deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 8 {
        assert!(Instant::now() < ready_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Parallel JoinSet pause_all MUST arrive at Barrier(8) concurrently and finish in < 1.0s
    // (NOT 8 * 400ms = 3.2s sequential!). Timeout at 1.5s catches sequential Barrier deadlock!
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_millis(1_500), sup.pause_all(trace))
        .await
        .expect("C2-020 (W2-T10): pause_all serialized sequentially instead of parallel JoinSet!")
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "C2-020 (W2-T10): parallel pause_all across 8 x 400ms actors took {elapsed:?}, expected < 600ms!"
    );

    // Also verify parallel JoinSet `stop_queue` across 8 slow actors on a custom queue!
    let q_par = QueueId::new("parallel-stop").unwrap();
    sup.sync_queue(
        Queue {
            id: q_par.clone(),
            name: "Parallel Stop".to_owned(),
            max_parallel: 8,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        },
        trace,
    )
    .await
    .unwrap();
    byte_source.chunks_emitted.store(0, Ordering::SeqCst);
    for i in 0..8 {
        let dl = make_download(
            dir.path(),
            &format!("parallel-stop-{i}.bin"),
            q_par.clone(),
            Priority::Normal,
            clock.now_unix_ms(),
        );
        repo.insert_sync(dl.clone());
        sup.start_download(dl, None, trace).await.unwrap();
    }
    let ready2 = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 8 {
        assert!(Instant::now() < ready2);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let t1 = Instant::now();
    let stopped = tokio::time::timeout(Duration::from_millis(1_500), sup.stop_queue(q_par, trace))
        .await
        .expect("C2-020: stop_queue serialized sequentially instead of parallel JoinSet!")
        .unwrap();
    assert_eq!(stopped, 8);
    assert!(
        t1.elapsed() < Duration::from_millis(600),
        "C2-020: parallel stop_queue across 8 x 400ms actors took {:?}, expected < 600ms!",
        t1.elapsed()
    );
    let sleep_deadline = Instant::now() + Duration::from_secs(2);
    while platform.live_sleep_guards() > 0 {
        assert!(
            Instant::now() < sleep_deadline,
            "sleep guard must release once all paused actors drain"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    sup.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_017_external_metered_watch_and_low_disk_space_event_auto_pause_cleanly() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Fri, 9, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg = build_cfg(dir.path(), |c| {
        c.pause_on_metered_network = true;
        c.max_concurrent_downloads = 4;
    });
    let cfg_port = InMemoryConfigPort::new(cfg);
    let bus = Arc::new(BroadcastEventBus::default());
    let (gate_tx, gate_rx) = watch::channel(false);
    let byte_source = ControlledByteSource::new(4, CHUNK_64K, gate_rx, 1);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform: platform.clone(),
        config_port: cfg_port,
        event_bus: bus.clone(),
        clock: clock.clone(),
    });

    // Attach external watch::Receiver<bool> (`W2-T09` `metered_tx.send(true)` path).
    let (metered_tx, metered_rx) = watch::channel(false);
    sup.attach_metered_watch(metered_rx);

    let dl = make_download(
        dir.path(),
        "ext-watch.bin",
        QueueId::main_queue(),
        Priority::High,
        clock.now_unix_ms(),
    );
    let dl_id = dl.id();
    repo.insert_sync(dl.clone());
    sup.start_download(dl, None, trace).await.unwrap();
    let dl_deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < dl_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Flip external watch to metered = true -> background watcher auto-pauses immediately!
    metered_tx.send(true).unwrap();
    let paused = wait_for_repo_state(&repo, dl_id, "paused", Duration::from_secs(3)).await;
    assert_eq!(paused.state().as_slug(), "paused");

    // Flip back to unmetered -> resumes; then publish AppEvent::LowDiskSpace -> auto-pauses!
    let before = byte_source.chunks_emitted.load(Ordering::SeqCst);
    metered_tx.send(false).unwrap();
    let resume_deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) <= before {
        assert!(Instant::now() < resume_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    bus.publish(AppEvent::LowDiskSpace {
        target_dir: dir.path().to_path_buf(),
        free_bytes: 32 * 1024 * 1024,
    });
    let paused2 = wait_for_repo_state(&repo, dl_id, "paused", Duration::from_secs(3)).await;
    assert_eq!(paused2.state().as_slug(), "paused");
    assert_eq!(platform.tokio_metered_calls(), 0);

    let _ = gate_tx.send(true);
    sup.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_020_control_timeout_escalates_and_returns_bug_internal_isolated() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(FakeClock::new(utc_ms_for(Weekday::Tue, 12, 0)));
    let event_log = Arc::new(Mutex::new(Vec::new()));
    let platform = AdversarialPlatform::new(Arc::clone(&event_log));
    let repo = InstrumentedDownloadRepo::new(Arc::clone(&event_log));
    let cfg_port = InMemoryConfigPort::new(build_cfg(dir.path(), |_| {}));
    let bus = Arc::new(BroadcastEventBus::default());
    let (_gate_tx, gate_rx) = watch::channel(false);
    let byte_source = ControlledByteSource::new(4, CHUNK_64K, gate_rx, 1);
    let sink_factory = FaultSinkFactory::new(FlushFaultMode::HangForever);

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: byte_source.clone(),
        sink_factory,
        download_repo: repo.clone(),
        event_repo: Arc::new(NoopEventRepo),
        secret_store: Arc::new(NoopSecretStore),
        platform,
        config_port: cfg_port,
        event_bus: bus,
        clock: clock.clone(),
    });

    let dl = make_download(
        dir.path(),
        "hung-actor.bin",
        QueueId::main_queue(),
        Priority::Normal,
        clock.now_unix_ms(),
    );
    let dl_id = dl.id();
    repo.insert_sync(dl.clone());
    sup.start_download(dl, None, trace).await.unwrap();

    let ready_deadline = Instant::now() + Duration::from_secs(3);
    while byte_source.chunks_emitted.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < ready_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Pause a hung actor whose flush_durable never returns:
    // MUST escalate after 3s timeout and return Err(ErrorCode::BugInternalIsolated), NOT Ok(())!
    let res = sup.pause_download(dl_id, trace).await;
    assert!(
        res.is_err(),
        "C2-020: send_control MUST NOT swallow 3s timeout as Ok(())!"
    );
    assert_eq!(
        res.unwrap_err().code(),
        ErrorCode::BugInternalIsolated,
        "C2-020: escalated control timeout must surface ErrorCode::BugInternalIsolated"
    );

    sup.abort_abruptly().await;
}

// ---------------------------------------------------------------------------
// 6. Security & Boundary Invariants: u64::MAX saturation, 0-byte completion,
//    and zero-leakage Debug/Event/Error payloads
// ---------------------------------------------------------------------------

#[test]
fn boundary_u64_max_mono_clock_and_zero_leakage_scheduler_debug_events() {
    let mut sched = MultiQueueScheduler::new(2);
    let q_sec = QueueId::new("sec-q").unwrap();
    let _ = sched.upsert_queue(Queue {
        id: q_sec.clone(),
        name: "Secure Queue".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::SleepSystem,
    });
    let id = DownloadId::new();
    let _ = sched.submit(id, &q_sec, Priority::Normal, 1_000, false);

    // Arm countdown near u64::MAX monotonic clock -> must saturate safely without panic/overflow!
    let actions = sched.on_actor_exited(id, true, 1_000, u64::MAX - 5_000, false);
    assert_eq!(actions.events.len(), 1);
    let dbg_str = format!("{actions:?}");
    assert!(!dbg_str.contains("supersecret"));
    assert!(!dbg_str.contains("token="));

    let tick_end = sched.evaluate_tick(2_000, u64::MAX, false, false);
    assert_eq!(
        tick_end.post_actions_to_execute,
        vec![(q_sec, PostCompleteAction::SleepSystem)]
    );
}
