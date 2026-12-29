//! Adversarial Fault-Injecting & Concurrency-Race Test Harness for `R1-T09`
//! (`C1-079`, `C1-080`, `C1-081`, `C1-082`, `C1-083`, `C1-085` + partial-failure rollback,
//! concurrency races, zero-leakage spy, and boundary input verification).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Barrier, Notify, broadcast, watch};
use vortex_application::{
    AddDownloadCommand, AppConfig, AppEvent, AppResult, ApplicationDeps, ApplicationService,
    BandwidthControlPort, BrowserHandoffCommand, BrowserIntegrationStatusDto, ByteSource,
    ByteStream, CategoryRecord, CategoryRepository, ConfigPort, DesktopShellPort,
    DiagnosticBundleReportDto, DiagnosticsPort, DiskInspectionPort, DownloadFilterDto,
    DownloadLifecyclePort, DownloadListFilter, DownloadRepository, EngineControlPort, EventBus,
    EventLogRepository, FallbackReason, FileSink, FileSinkFactory, HealthStatusDto, LogEntryDto,
    NativeHostRegistryPort, OriginPinnedCredentials, OsClipboardPort, OsIdentityPort,
    OsNetworkProbePort, OsPowerPort, OsSecurityPort, PlatformIntegration, PrepareAddInput,
    ProbeOutcome, ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo, ResourceRequest,
    SecretStore, SleepInhibitorGuard, SpaceReservationId, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadCommand,
    DownloadId, DownloadState, FakeClock, HashAlgorithm, PersistedDownload, Priority, Queue,
    QueueId, RangeSet, Resource, ResumeValidators,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::SecretString;

// ============================================================================
// DETERMINISTIC STREAM & FAULT-INJECTING SPY ADAPTERS
// ============================================================================

struct ScriptedStream {
    steps: VecDeque<StreamStep>,
    pending_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

enum StreamStep {
    Chunk(Bytes),
    Delay(Duration),
    Error(ErrorCode),
}

impl ScriptedStream {
    fn from_bytes(data: &'static [u8]) -> Box<dyn ByteStream> {
        let mut steps = VecDeque::new();
        if !data.is_empty() {
            steps.push_back(StreamStep::Chunk(Bytes::from_static(data)));
        }
        Box::new(Self {
            steps,
            pending_sleep: None,
        })
    }

    fn with_steps(steps: Vec<StreamStep>) -> Box<dyn ByteStream> {
        Box::new(Self {
            steps: steps.into(),
            pending_sleep: None,
        })
    }
}

impl ByteStream for ScriptedStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        loop {
            if let Some(sleep) = self.pending_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => self.pending_sleep = None,
                }
            }
            match self.steps.pop_front() {
                None => return Poll::Ready(Ok(None)),
                Some(StreamStep::Chunk(bytes)) => return Poll::Ready(Ok(Some(bytes))),
                Some(StreamStep::Delay(dur)) => {
                    self.pending_sleep = Some(Box::pin(tokio::time::sleep(dur)));
                }
                Some(StreamStep::Error(code)) => {
                    return Poll::Ready(Err(VortexError::coded(
                        code,
                        TraceId::new(),
                        "injected stream fault",
                    )));
                }
            }
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

type ProbeHandler = Box<
    dyn Fn(
            &ResourceRequest,
        ) -> Pin<Box<dyn std::future::Future<Output = AppResult<ProbeOutcome>> + Send>>
        + Send
        + Sync,
>;

struct SpyByteSource {
    seen_requests: Mutex<Vec<ResourceRequest>>,
    handler: Mutex<Option<ProbeHandler>>,
    default_final_url: Mutex<Option<String>>,
    default_total_size: Mutex<Option<u64>>,
    default_suggested_name: Mutex<Option<String>>,
    default_payload: Mutex<Vec<u8>>,
}

impl SpyByteSource {
    fn new() -> Self {
        Self {
            seen_requests: Mutex::new(Vec::new()),
            handler: Mutex::new(None),
            default_final_url: Mutex::new(None),
            default_total_size: Mutex::new(Some(1_024)),
            default_suggested_name: Mutex::new(None),
            default_payload: Mutex::new(b"PK\x03\x04dummy-zip-body".to_vec()),
        }
    }

    fn set_handler(&self, handler: ProbeHandler) {
        *self.handler.lock().unwrap() = Some(handler);
    }

    fn set_redirect_final_url(&self, final_url: impl Into<String>) {
        *self.default_final_url.lock().unwrap() = Some(final_url.into());
    }

    fn set_total_size(&self, size: Option<u64>) {
        *self.default_total_size.lock().unwrap() = size;
    }

    fn set_suggested_name(&self, name: Option<String>) {
        *self.default_suggested_name.lock().unwrap() = name;
    }

    fn seen_requests(&self) -> Vec<ResourceRequest> {
        self.seen_requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl ByteSource for SpyByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.seen_requests.lock().unwrap().push(req.clone());
        let custom_fut = {
            let guard = self.handler.lock().unwrap();
            guard.as_ref().map(|f| f(req))
        };
        if let Some(fut) = custom_fut {
            return fut.await;
        }
        let final_url = self
            .default_final_url
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| req.url.clone());
        let total_size = *self.default_total_size.lock().unwrap();
        let suggested = self.default_suggested_name.lock().unwrap().clone();
        let payload = self.default_payload.lock().unwrap().clone();
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url,
                total_size,
                supports_range: true,
                mime_type: Some("application/octet-stream".to_owned()),
                suggested_filename: suggested.clone(),
                raw_suggested_filename: suggested,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: ScriptedStream::with_steps(vec![StreamStep::Chunk(Bytes::from(
                payload,
            ))]),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Ok((ScriptedStream::from_bytes(b""), TransportMetrics::default()))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

struct SpyDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    call_log: Mutex<Vec<String>>,
    list_all_calls: AtomicUsize,
    fail_save_once: AtomicBool,
    fail_delete_once: AtomicBool,
}

impl SpyDownloadRepo {
    fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            call_log: Mutex::new(Vec::new()),
            list_all_calls: AtomicUsize::new(0),
            fail_save_once: AtomicBool::new(false),
            fail_delete_once: AtomicBool::new(false),
        }
    }

    fn insert_directly(&self, dl: Download) {
        self.rows.lock().unwrap().insert(dl.id(), dl);
    }

    fn remove_directly(&self, id: DownloadId) -> Option<Download> {
        self.rows.lock().unwrap().remove(&id)
    }

    fn get_directly(&self, id: DownloadId) -> Option<Download> {
        self.rows.lock().unwrap().get(&id).cloned()
    }

    fn count(&self) -> usize {
        self.rows.lock().unwrap().len()
    }

    fn list_all_calls(&self) -> usize {
        self.list_all_calls.load(Ordering::SeqCst)
    }

    fn call_log(&self) -> Vec<String> {
        self.call_log.lock().unwrap().clone()
    }

    fn clear_call_log(&self) {
        self.call_log.lock().unwrap().clear();
    }
}

#[async_trait]
impl DownloadRepository for SpyDownloadRepo {
    async fn save(&self, download: &Download, trace_id: TraceId) -> AppResult<()> {
        self.call_log.lock().unwrap().push("db.save".to_owned());
        if self.fail_save_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "injected save fault",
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
        _id: DownloadId,
        _completed: &RangeSet,
        _state: &DownloadState,
        _updated_at_ms: i64,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    async fn update_verified_checksum(
        &self,
        id: DownloadId,
        verified: Option<&Checksum>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        self.call_log
            .lock()
            .unwrap()
            .push("db.update_verified_checksum".to_owned());
        let mut guard = self.rows.lock().unwrap();
        let Some(existing) = guard.get(&id).cloned() else {
            return Ok(false);
        };
        let DownloadState::Completed {
            completed_at_ms,
            final_size_bytes,
            ..
        } = *existing.state()
        else {
            return Ok(false);
        };
        let mut times = *existing.times();
        times.touch_updated(updated_at_ms);
        let updated = Download::from_persisted(
            PersistedDownload {
                id: existing.id(),
                resource: existing.resource().clone(),
                save_dir: existing.save_dir().to_path_buf(),
                file_name: existing.file_name().to_owned(),
                state: DownloadState::Completed {
                    completed_at_ms,
                    final_size_bytes,
                    verified_checksum: verified.cloned(),
                },
                segments: existing.segments().clone(),
                priority: existing.priority(),
                category_id: existing.category_id().clone(),
                queue_id: existing.queue_id().clone(),
                expected_hash: verified
                    .cloned()
                    .or_else(|| existing.expected_hash().cloned()),
                times,
            },
            trace_id,
        )?;
        guard.insert(id, updated);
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
        if let Some(q) = queue_id {
            dl.set_queue_id(q.clone(), updated_at_ms);
        }
        if let Some(p) = priority {
            dl.set_priority(p, updated_at_ms);
        }
        Ok(true)
    }

    async fn find(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<Option<Download>> {
        Ok(self.rows.lock().unwrap().get(&id).cloned())
    }

    async fn exists_non_terminal_with_url(
        &self,
        normalized_url: &str,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        let guard = self.rows.lock().unwrap();
        Ok(guard.values().any(|dl| {
            let non_terminal = !matches!(
                dl.state(),
                DownloadState::Completed { .. } | DownloadState::Failed { .. }
            );
            non_terminal
                && (vortex_application::normalize_url_for_dedupe(&dl.resource().url)
                    == normalized_url
                    || dl.resource().final_url.as_deref().is_some_and(|f| {
                        vortex_application::normalize_url_for_dedupe(f) == normalized_url
                    }))
        }))
    }

    async fn find_active_or_completed_by_normalized_url(
        &self,
        normalized_url: &str,
        file_name: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<Option<Download>> {
        fn strip_frag(u: &str) -> &str {
            u.split('#').next().unwrap_or(u).trim()
        }
        let guard = self.rows.lock().unwrap();
        let by_url = guard.values().find(|dl| {
            strip_frag(&dl.resource().url) == normalized_url
                || dl
                    .resource()
                    .final_url
                    .as_deref()
                    .is_some_and(|f| strip_frag(f) == normalized_url)
        });
        if let Some(hit) = by_url {
            return Ok(Some(hit.clone()));
        }
        if let Some(name) = file_name {
            let needle = name.to_lowercase();
            if let Some(hit) = guard
                .values()
                .find(|dl| dl.file_name().to_lowercase() == needle)
            {
                return Ok(Some(hit.clone()));
            }
        }
        Ok(None)
    }

    async fn list_filtered_page(
        &self,
        filter: &DownloadListFilter,
        _trace_id: TraceId,
    ) -> AppResult<Vec<Download>> {
        let guard = self.rows.lock().unwrap();
        let mut out: Vec<Download> = guard
            .values()
            .filter(|dl| {
                filter
                    .state_slug
                    .as_deref()
                    .is_none_or(|st| dl.state().as_slug() == st)
                    && filter
                        .category_id
                        .as_deref()
                        .is_none_or(|cat| dl.category_id().as_str() == cat)
                    && filter
                        .queue_id
                        .as_deref()
                        .is_none_or(|q| dl.queue_id().as_str() == q)
            })
            .cloned()
            .collect();
        if let Some(offset) = filter.offset {
            out = out.into_iter().skip(offset).collect();
        }
        if let Some(limit) = filter.limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    async fn list_all(&self, _trace_id: TraceId) -> AppResult<Vec<Download>> {
        self.list_all_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }

    async fn delete(&self, id: DownloadId, trace_id: TraceId) -> AppResult<bool> {
        self.call_log.lock().unwrap().push("db.delete".to_owned());
        if self.fail_delete_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "injected transient db.delete fault",
            ));
        }
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }

    fn quarantined_count(&self) -> u64 {
        0
    }
}

struct SpySecretStore {
    entries: Mutex<HashMap<DownloadId, OriginPinnedCredentials>>,
    shared_timeline: Arc<Mutex<Vec<String>>>,
    fail_store_once: AtomicBool,
}

impl SpySecretStore {
    fn new(shared_timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            shared_timeline,
            fail_store_once: AtomicBool::new(false),
        }
    }

    fn get(&self, id: DownloadId) -> Option<OriginPinnedCredentials> {
        self.entries.lock().unwrap().get(&id).cloned()
    }

    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

#[async_trait]
impl SecretStore for SpySecretStore {
    async fn store(
        &self,
        download_id: DownloadId,
        creds: &OriginPinnedCredentials,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.shared_timeline
            .lock()
            .unwrap()
            .push("secret.store".to_owned());
        if self.fail_store_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                "injected secret store fault",
            ));
        }
        self.entries
            .lock()
            .unwrap()
            .insert(download_id, creds.clone());
        Ok(())
    }

    async fn load(
        &self,
        download_id: DownloadId,
        _trace_id: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(self.entries.lock().unwrap().get(&download_id).cloned())
    }

    async fn delete(&self, download_id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        self.shared_timeline
            .lock()
            .unwrap()
            .push("secret.delete".to_owned());
        self.entries.lock().unwrap().remove(&download_id);
        Ok(())
    }
}

struct SpyEngine {
    shared_timeline: Arc<Mutex<Vec<String>>>,
    started_downloads: Mutex<Vec<Download>>,
    snapshots: Mutex<Vec<ProgressSnapshotDto>>,
    fail_start_once: AtomicBool,
    fail_cancel_once: AtomicBool,
    cancel_delay: Mutex<Option<Duration>>,
    hash_result: Mutex<String>,
    hash_started: Arc<Notify>,
    hash_gate: Mutex<Option<Arc<Notify>>>,
}

impl SpyEngine {
    fn new(shared_timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            shared_timeline,
            started_downloads: Mutex::new(Vec::new()),
            snapshots: Mutex::new(Vec::new()),
            fail_start_once: AtomicBool::new(false),
            fail_cancel_once: AtomicBool::new(false),
            cancel_delay: Mutex::new(None),
            hash_result: Mutex::new("a".repeat(64)),
            hash_started: Arc::new(Notify::new()),
            hash_gate: Mutex::new(None),
        }
    }

    fn set_hash_result(&self, hex: impl Into<String>) {
        *self.hash_result.lock().unwrap() = hex.into();
    }

    fn set_hash_gate(&self, gate: Option<Arc<Notify>>) {
        *self.hash_gate.lock().unwrap() = gate;
    }

    fn set_snapshots(&self, snaps: Vec<ProgressSnapshotDto>) {
        *self.snapshots.lock().unwrap() = snaps;
    }
}

#[async_trait]
impl DownloadLifecyclePort for SpyEngine {
    async fn start_download(
        &self,
        download: Download,
        _preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.shared_timeline
            .lock()
            .unwrap()
            .push("engine.start".to_owned());
        if self.fail_start_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "injected engine start fault",
            ));
        }
        self.started_downloads.lock().unwrap().push(download);
        Ok(())
    }

    async fn pause_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn pause_all(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn resume_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn cancel_download(
        &self,
        _id: DownloadId,
        _delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let delay = *self.cancel_delay.lock().unwrap();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.shared_timeline
            .lock()
            .unwrap()
            .push("engine.cancel".to_owned());
        if self.fail_cancel_once.swap(false, Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "injected cancel fault",
            ));
        }
        Ok(())
    }

    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        self.snapshots.lock().unwrap().clone()
    }

    async fn shutdown_gracefully(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

impl BandwidthControlPort for SpyEngine {
    fn set_download_speed_limit(&self, _id: DownloadId, _limit_bps: Option<u64>) {}
    fn set_queue_speed_limit(&self, _queue_id: QueueId, _limit_bps: Option<u64>) {}
}

#[async_trait]
impl QueueSchedulingPort for SpyEngine {
    async fn sync_queue(&self, _queue: Queue, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn remove_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn start_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn stop_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn move_download_to_queue(
        &self,
        _id: DownloadId,
        _new_queue_id: QueueId,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn set_download_priority(
        &self,
        _id: DownloadId,
        _priority: Priority,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_post_action(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn tick_scheduler(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn queue_runtime_stats(&self, _queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        (0, 0, None)
    }
}

#[async_trait]
impl DiskInspectionPort for SpyEngine {
    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        self.hash_started.notify_one();
        let gate = self.hash_gate.lock().unwrap().clone();
        if let Some(notify) = gate {
            notify.notified().await;
        }
        Ok(self.hash_result.lock().unwrap().clone())
    }

    async fn read_partial_file_slice(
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

struct SpySpaceLedger {
    total_free: u64,
    next_id: AtomicU64,
    reservations: Mutex<HashMap<SpaceReservationId, u64>>,
}

impl SpySpaceLedger {
    fn new(total_free: u64) -> Self {
        Self {
            total_free,
            next_id: AtomicU64::new(1),
            reservations: Mutex::new(HashMap::new()),
        }
    }

    fn total_reserved(&self) -> u64 {
        self.reservations.lock().unwrap().values().copied().sum()
    }
}

impl VolumeSpaceLedger for SpySpaceLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        let mut guard = self.reservations.lock().unwrap();
        let already: u64 = guard.values().copied().sum();
        if self.total_free.saturating_sub(already) < bytes.saturating_add(min_free_reserve) {
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                "insufficient logical space on mock volume",
            ));
        }
        let id = SpaceReservationId(self.next_id.fetch_add(1, Ordering::Relaxed));
        guard.insert(id, bytes);
        Ok(id)
    }

    fn record_written(&self, _id: SpaceReservationId, _written_bytes: u64) {}

    fn release(&self, id: SpaceReservationId) {
        self.reservations.lock().unwrap().remove(&id);
    }

    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(self.total_free)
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

struct SpySinkFactory {
    ledger: Arc<SpySpaceLedger>,
}

#[async_trait]
impl FileSinkFactory for SpySinkFactory {
    async fn open(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "not used",
        ))
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::clone(&self.ledger) as Arc<dyn VolumeSpaceLedger>
    }

    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok("0".repeat(64))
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

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

struct SpyPlatform {
    blocking_shell_delay: Mutex<Duration>,
    opened_urls: Mutex<Vec<String>>,
    opened_files: Mutex<Vec<PathBuf>>,
    revealed_paths: Mutex<Vec<PathBuf>>,
    free_bytes: AtomicU64,
}

impl SpyPlatform {
    fn new() -> Self {
        Self {
            blocking_shell_delay: Mutex::new(Duration::ZERO),
            opened_urls: Mutex::new(Vec::new()),
            opened_files: Mutex::new(Vec::new()),
            revealed_paths: Mutex::new(Vec::new()),
            free_bytes: AtomicU64::new(50 * 1024 * 1024 * 1024),
        }
    }

    fn set_blocking_shell_delay(&self, delay: Duration) {
        *self.blocking_shell_delay.lock().unwrap() = delay;
    }

    fn sleep_blocking_if_configured(&self) {
        let dur = *self.blocking_shell_delay.lock().unwrap();
        if !dur.is_zero() {
            std::thread::sleep(dur);
        }
    }
}

impl OsIdentityPort for SpyPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-1000-1000-1000-1001".to_owned())
    }
}

impl OsPowerPort for SpyPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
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
impl OsSecurityPort for SpyPlatform {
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

impl NativeHostRegistryPort for SpyPlatform {
    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        self.sleep_blocking_if_configured();
        Ok(Vec::new())
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
}

impl OsNetworkProbePort for SpyPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for SpyPlatform {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        Some(self.free_bytes.load(Ordering::SeqCst))
    }

    fn pick_folder(
        &self,
        initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        self.sleep_blocking_if_configured();
        Ok(initial_dir.map(Path::to_path_buf))
    }

    fn reveal_in_file_manager(&self, path: &Path, _trace_id: TraceId) -> AppResult<()> {
        self.sleep_blocking_if_configured();
        self.revealed_paths.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }

    fn open_file_safely(&self, path: &Path, _trace_id: TraceId) -> AppResult<()> {
        self.sleep_blocking_if_configured();
        self.opened_files.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }

    fn open_url_in_browser(&self, url: &str, _trace_id: TraceId) -> AppResult<()> {
        self.sleep_blocking_if_configured();
        self.opened_urls.lock().unwrap().push(url.to_owned());
        Ok(())
    }
}

impl OsClipboardPort for SpyPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }

    fn read_clipboard_unprotected_text(&self, _max_utf16_units: usize) -> Option<SecretString> {
        None
    }

    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0x55);
        Ok(())
    }
}

struct NoopCategoryRepo;
#[async_trait]
impl CategoryRepository for NoopCategoryRepo {
    async fn list_all(&self, _trace_id: TraceId) -> AppResult<Vec<CategoryRecord>> {
        Ok(Vec::new())
    }
    async fn upsert(&self, _record: &CategoryRecord, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn find(
        &self,
        _id: &CategoryId,
        _trace_id: TraceId,
    ) -> AppResult<Option<CategoryRecord>> {
        Ok(None)
    }
}

struct SpyEventRepo {
    events: Mutex<Vec<DomainEventEnvelope>>,
}

impl SpyEventRepo {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl EventLogRepository for SpyEventRepo {
    async fn append(&self, events: &[DomainEventEnvelope], _trace_id: TraceId) -> AppResult<()> {
        self.events.lock().unwrap().extend(events.iter().cloned());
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

struct MemConfigPort {
    tx: watch::Sender<Arc<AppConfig>>,
}

impl MemConfigPort {
    fn new(cfg: AppConfig) -> Self {
        let (tx, _rx) = watch::channel(Arc::new(cfg));
        Self { tx }
    }
}

#[async_trait]
impl ConfigPort for MemConfigPort {
    fn current(&self) -> Arc<AppConfig> {
        Arc::clone(&*self.tx.borrow())
    }
    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.tx.subscribe()
    }
    async fn update(&self, new_config: AppConfig, trace_id: TraceId) -> AppResult<Arc<AppConfig>> {
        new_config.validate(trace_id)?;
        let arc = Arc::new(new_config);
        let _ = self.tx.send(Arc::clone(&arc));
        Ok(arc)
    }
}

struct NoopDiagnostics;
#[async_trait]
impl DiagnosticsPort for NoopDiagnostics {
    async fn check_health(&self, _trace_id: TraceId) -> AppResult<HealthStatusDto> {
        Ok(HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: SafeJsUint::from(1_000_000_u32),
            quarantined_records: SafeJsUint::from(0_u32),
            debug_mode_active: false,
            browsers: Vec::new(),
        })
    }
    async fn preview_bundle(&self, _trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
            files: Vec::new(),
        })
    }
    async fn export_bundle(
        &self,
        _dest_zip_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
            files: Vec::new(),
        })
    }
    fn recent_logs(&self, _limit: usize) -> Vec<LogEntryDto> {
        Vec::new()
    }
    fn set_debug_mode(&self, enabled: bool, _trace_id: TraceId) -> AppResult<bool> {
        Ok(enabled)
    }
    fn is_debug_mode_active(&self) -> bool {
        false
    }
}

struct SpyEventBus {
    tx: broadcast::Sender<AppEvent>,
    recorded: Mutex<Vec<AppEvent>>,
}

impl SpyEventBus {
    fn new() -> Self {
        let (tx, _rx) = broadcast::channel(128);
        Self {
            tx,
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<AppEvent> {
        self.recorded.lock().unwrap().clone()
    }
}

impl EventBus for SpyEventBus {
    fn publish(&self, event: AppEvent) {
        self.recorded.lock().unwrap().push(event.clone());
        let _ = self.tx.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.tx.subscribe()
    }
}

struct TestDir(PathBuf);
impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vortex-r1t09-{label}-{}", TraceId::new()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    app: Arc<ApplicationService>,
    byte_source: Arc<SpyByteSource>,
    engine: Arc<SpyEngine>,
    repo: Arc<SpyDownloadRepo>,
    secrets: Arc<SpySecretStore>,
    platform: Arc<SpyPlatform>,
    bus: Arc<SpyEventBus>,
    clock: Arc<FakeClock>,
    ledger: Arc<SpySpaceLedger>,
    timeline: Arc<Mutex<Vec<String>>>,
    dir: TestDir,
}

impl Harness {
    fn new(label: &str) -> Self {
        Self::with_volume_bytes(label, 50 * 1024 * 1024 * 1024)
    }

    fn with_volume_bytes(label: &str, volume_free_bytes: u64) -> Self {
        let dir = TestDir::new(label);
        let clock = Arc::new(FakeClock::new(1_765_000_000_000));
        let timeline = Arc::new(Mutex::new(Vec::new()));
        let byte_source = Arc::new(SpyByteSource::new());
        let engine = Arc::new(SpyEngine::new(Arc::clone(&timeline)));
        let repo = Arc::new(SpyDownloadRepo::new());
        let secrets = Arc::new(SpySecretStore::new(Arc::clone(&timeline)));
        let platform = Arc::new(SpyPlatform::new());
        platform
            .free_bytes
            .store(volume_free_bytes, Ordering::SeqCst);
        let bus = Arc::new(SpyEventBus::new());
        let ledger = Arc::new(SpySpaceLedger::new(volume_free_bytes));
        let sink_factory = Arc::new(SpySinkFactory {
            ledger: Arc::clone(&ledger),
        });
        let cfg = AppConfig {
            default_download_dir: dir.path().to_path_buf(),
            ..AppConfig::default()
        };

        let app = Arc::new(
            ApplicationService::new(ApplicationDeps {
                byte_source: Arc::clone(&byte_source) as Arc<dyn ByteSource>,
                engine: Arc::clone(&engine) as Arc<dyn EngineControlPort>,
                download_repo: Arc::clone(&repo) as Arc<dyn DownloadRepository>,
                category_repo: Arc::new(NoopCategoryRepo),
                event_repo: Arc::new(SpyEventRepo::new()),
                secret_store: Arc::clone(&secrets) as Arc<dyn SecretStore>,
                config_port: Arc::new(MemConfigPort::new(cfg)),
                platform: Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
                diagnostics: Arc::new(NoopDiagnostics),
                event_bus: Arc::clone(&bus) as Arc<dyn EventBus>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
            })
            .with_sink_factory(sink_factory),
        );

        Self {
            app,
            byte_source,
            engine,
            repo,
            secrets,
            platform,
            bus,
            clock,
            ledger,
            timeline,
            dir,
        }
    }

    fn make_completed_download(&self, url: &str, file_name: &str, trace: TraceId) -> Download {
        let now = self.clock.now_unix_ms();
        let id = DownloadId::from_clock(self.clock.as_ref());
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id,
            resource: Resource::new(url.to_owned()),
            url_redacted: url.to_owned(),
            save_dir: self.dir.path().to_path_buf(),
            file_name: file_name.to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: now,
            trace_id: trace,
        })
        .unwrap();
        let _ = dl.apply(DownloadCommand::StartProbe, now, trace).unwrap();
        let _ = dl
            .apply(
                DownloadCommand::CompleteProbe {
                    total_size: Some(16),
                    supports_range: true,
                    validators: ResumeValidators::default(),
                    final_url: Some(url.to_owned()),
                    resolved_file_name: None,
                    queue_full: false,
                    final_url_redacted: None,
                },
                now,
                trace,
            )
            .unwrap();
        dl.record_completed_range(ByteRange::new(0, 16, trace).unwrap(), trace)
            .unwrap();
        let _ = dl
            .apply(
                DownloadCommand::BeginPostProcessing {
                    stage: vortex_domain::PostProcessStage::FinalizeFile,
                },
                now,
                trace,
            )
            .unwrap();
        let _ = dl
            .apply(
                DownloadCommand::AdvanceAfterPostProcessing {
                    final_size_bytes: 16,
                },
                now,
                trace,
            )
            .unwrap();
        std::fs::write(dl.final_path(), b"0123456789abcdef").unwrap();
        dl
    }

    fn make_paused_download(&self, url: &str, file_name: &str, trace: TraceId) -> Download {
        let now = self.clock.now_unix_ms();
        let id = DownloadId::from_clock(self.clock.as_ref());
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id,
            resource: Resource::new(url.to_owned()),
            url_redacted: url.to_owned(),
            save_dir: self.dir.path().to_path_buf(),
            file_name: file_name.to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: now,
            trace_id: trace,
        })
        .unwrap();
        let _ = dl.apply(DownloadCommand::Pause, now, trace).unwrap();
        std::fs::write(dl.final_path(), b"partial-content").unwrap();
        dl
    }
}

// ============================================================================
// DEFECT REGRESSION 1: C1-079 (BP01 §2.3 / §4.1)
// ============================================================================

#[tokio::test]
async fn c1_079_redirected_and_canonicalized_downloads_pin_secrets_to_initial_origin() {
    let h = Harness::new("c1-079");
    let trace = h.clock.next_trace_id();
    h.byte_source
        .set_redirect_final_url("https://cdn-b.other.net/blob.bin");

    // 1. Browser handoff (auto-start): initial origin auth-a.example redirects to cdn-b.other.net
    let ack = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://auth-a.example/dl".to_owned(),
                final_url: None,
                referrer: Some("https://auth-a.example/page".to_owned()),
                suggested_name: Some("blob.bin".to_owned()),
                mime_type: Some("application/octet-stream".to_owned()),
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: Some(SecretString::from("sid=SECRET_A".to_owned())),
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: true,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(ack.accepted);
    let handoff_id = DownloadId::parse(ack.download_id.as_deref().unwrap()).unwrap();
    let stored = h.secrets.get(handoff_id).expect("credentials stored");
    assert_eq!(
        stored.pinned_origin().as_str(),
        "https://auth-a.example:443"
    );
    assert!(!stored.matches_target_url("https://cdn-b.other.net/blob.bin"));

    // 2. Manual prepare_add_download + add_download with cross-origin UrlCanonicalizer rewrite
    h.byte_source
        .set_redirect_final_url("https://raw.githubusercontent.com/org/repo/main/file.zip");
    let preview = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: "https://github.com/org/repo/blob/main/file.zip".to_owned(),
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=SECRET_GH".to_owned())),
                authorization: Some(SecretString::from("Bearer TOK_GH".to_owned())),
            },
            trace,
        )
        .await
        .unwrap();
    let last_probe = h.byte_source.seen_requests().pop().unwrap();
    assert!(
        last_probe.cookies.is_none(),
        "C1-079: cross-origin canonicalizer rewrite must strip cookies before probe"
    );
    assert!(
        last_probe.authorization.is_none(),
        "C1-079: cross-origin canonicalizer rewrite must strip authorization before probe"
    );

    let staged_id = DownloadId::parse(&preview.staged_id).unwrap();
    let added = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(staged_id),
                url: "https://github.com/org/repo/blob/main/file.zip".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: None,
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await
        .unwrap();
    let added_id = DownloadId::parse(&added.id).unwrap();
    let gh_creds = h.secrets.get(added_id).expect("github credentials stored");
    assert_eq!(gh_creds.pinned_origin().as_str(), "https://github.com:443");
    assert!(
        !gh_creds.matches_target_url("https://raw.githubusercontent.com/org/repo/main/file.zip")
    );
}

// ============================================================================
// DEFECT REGRESSION 2: C1-080 (BP02 §2.1.7 / W1-T11)
// ============================================================================

#[tokio::test]
async fn c1_080_monotonic_undo_actor_barrier_and_db_before_secrets_commit() {
    let h = Harness::new("c1-080");
    let trace = h.clock.next_trace_id();
    let dl = h.make_completed_download("https://cdn.example/video.mkv", "video.mkv", trace);
    let id = dl.id();
    std::fs::write(dl.temp_path(), b"temp-data").unwrap();
    std::fs::write(dl.meta_sidecar_path(), b"meta-data").unwrap();
    h.repo.insert_directly(dl.clone());
    let creds = OriginPinnedCredentials::new(
        "https://cdn.example/video.mkv",
        Some(SecretString::from("sid=KEEP_UNTIL_DB_COMMIT".to_owned())),
        None,
    )
    .unwrap();
    h.secrets.store(id, &creds, trace).await.unwrap();
    h.timeline.lock().unwrap().clear();
    h.repo.clear_call_log();

    // Remove with delete_completed_file = true
    h.app.remove_download(id, true, trace).await.unwrap();
    assert!(
        h.timeline
            .lock()
            .unwrap()
            .contains(&"engine.cancel".to_owned()),
        "C1-080: engine.cancel must complete before staging deletion"
    );

    // Jump wall clock BACKWARD by 1 hour while advancing monotonic clock +6,001ms
    let before_unix = h.clock.now_unix_ms();
    h.clock.advance_ms(6_001);
    h.clock.set_unix_ms(before_unix - 3_600_000);

    // Inject transient download_repo.delete failure ONCE
    h.repo.fail_delete_once.store(true, Ordering::SeqCst);
    let purged_fail = h.app.purge_expired_deletions(trace).await;
    assert_eq!(
        purged_fail, 0,
        "C1-080: failed DB delete must not report item as purged"
    );
    assert!(
        h.secrets.get(id).is_some(),
        "C1-080: failed download_repo.delete must preserve SecretStore credentials intact"
    );
    assert!(
        dl.final_path().exists(),
        "C1-080: failed download_repo.delete must preserve disk file intact"
    );

    // Retry purge: must succeed using monotonic expiry despite -1h wall clock, deleting DB -> secrets -> disk
    h.timeline.lock().unwrap().clear();
    h.repo.clear_call_log();
    let purged_ok = h.app.purge_expired_deletions(trace).await;
    assert_eq!(
        purged_ok, 1,
        "C1-080: retry after transient DB failure must purge expired monotonic deletion"
    );
    assert!(h.repo.get_directly(id).is_none());
    assert!(h.secrets.get(id).is_none());
    assert!(!dl.temp_path().exists());
    assert!(!dl.meta_sidecar_path().exists());
    assert!(!dl.final_path().exists());
    assert_eq!(h.repo.call_log(), vec!["db.delete".to_owned()]);
    assert!(
        h.timeline
            .lock()
            .unwrap()
            .contains(&"secret.delete".to_owned())
    );
}

// ============================================================================
// DEFECT REGRESSION 3: C1-081 (BP02 §2.1.8 / W1-T12)
// ============================================================================

#[tokio::test]
async fn c1_081_concurrent_filename_reservation_and_staged_space_reservation() {
    // Part A: Large volume (20 GiB) -> two concurrent handoffs for ubuntu.iso get distinct names
    let h = Harness::with_volume_bytes("c1-081-names", 20 * 1024 * 1024 * 1024);
    let trace = h.clock.next_trace_id();
    let barrier = Arc::new(Barrier::new(2));
    let b_clone = Arc::clone(&barrier);
    h.byte_source.set_handler(Box::new(move |req| {
        let b = Arc::clone(&b_clone);
        let url = req.url.clone();
        Box::pin(async move {
            b.wait().await;
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: url,
                    total_size: Some(4 * 1024 * 1024 * 1024),
                    supports_range: true,
                    mime_type: Some("application/octet-stream".to_owned()),
                    suggested_filename: Some("ubuntu.iso".to_owned()),
                    raw_suggested_filename: Some("ubuntu.iso".to_owned()),
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                }),
                initial_stream: ScriptedStream::from_bytes(b"ISO9660-DATA"),
            })
        })
    }));

    let mk_cmd = || BrowserHandoffCommand {
        url: "https://cdn.example/ubuntu.iso".to_owned(),
        final_url: None,
        referrer: None,
        suggested_name: Some("ubuntu.iso".to_owned()),
        mime_type: None,
        size_bytes: Some(4 * 1024 * 1024 * 1024),
        user_agent: None,
        cookies: None,
        authorization: None,
        headers: BTreeMap::new(),
        incognito: false,
        source: "determining-filename".to_owned(),
        auto_start: false,
        top_level_site: None,
    };

    let (r1, r2) = tokio::join!(
        h.app.handoff_from_browser(mk_cmd(), trace),
        h.app.handoff_from_browser(mk_cmd(), trace),
    );
    assert!(r1.unwrap().accepted);
    assert!(r2.unwrap().accepted);
    let staged = h.app.list_staged_downloads().await;
    assert_eq!(staged.len(), 2);
    let mut names: Vec<String> = staged.into_iter().map(|s| s.suggested_file_name).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["ubuntu (1).iso".to_owned(), "ubuntu.iso".to_owned()],
        "C1-081: concurrent staged handoffs must reserve distinct filenames"
    );

    // Part B: 5 GiB volume -> two 4 GiB staged handoffs cannot over-commit space
    let h_small = Harness::with_volume_bytes("c1-081-space", 5 * 1024 * 1024 * 1024);
    h_small
        .byte_source
        .set_total_size(Some(4 * 1024 * 1024 * 1024));
    h_small
        .byte_source
        .set_suggested_name(Some("ubuntu.iso".to_owned()));
    let first = h_small
        .app
        .handoff_from_browser(mk_cmd(), trace)
        .await
        .unwrap();
    assert!(first.accepted);
    assert!(
        h_small.ledger.total_reserved() >= 4 * 1024 * 1024 * 1024,
        "C1-081: staged download must hold VolumeSpaceLedger reservation"
    );
    let second = h_small.app.handoff_from_browser(mk_cmd(), trace).await;
    assert!(
        matches!(second, Err(ref e) if e.code() == ErrorCode::DiskInsufficientSpace),
        "C1-081: second 4 GiB staged handoff on 5 GiB volume must fail with DiskInsufficientSpace, got {second:?}"
    );
}

#[tokio::test]
async fn c1_081_peek_propagates_stream_error_and_respects_1400ms_cumulative_budget() {
    // Part A: Mid-peek NetConnectionLost MUST propagate (never silently swallowed)
    let h_err = Harness::new("c1-081-peek-err");
    let trace = h_err.clock.next_trace_id();
    h_err.byte_source.set_handler(Box::new(|req| {
        let url = req.url.clone();
        Box::pin(async move {
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: url,
                    total_size: Some(2_048),
                    supports_range: true,
                    mime_type: None,
                    suggested_filename: Some("broken.bin".to_owned()),
                    raw_suggested_filename: Some("broken.bin".to_owned()),
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                }),
                initial_stream: ScriptedStream::with_steps(vec![StreamStep::Error(
                    ErrorCode::NetConnectionLost,
                )]),
            })
        })
    }));
    let err = h_err
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://cdn.example/broken.bin".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("broken.bin".to_owned()),
                mime_type: None,
                size_bytes: Some(2_048),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await;
    assert!(
        matches!(err, Err(ref e) if e.code() == ErrorCode::NetConnectionLost),
        "C1-081: mid-peek NetConnectionLost must propagate instead of swallowing, got {err:?}"
    );

    // Part B: Cumulative budget (1,300ms probe + 800ms slow header peek must complete <= 1,400ms)
    let h_slow = Harness::new("c1-081-sla");
    h_slow.byte_source.set_handler(Box::new(|req| {
        let url = req.url.clone();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(1_300)).await;
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: url,
                    total_size: Some(1_024),
                    supports_range: true,
                    mime_type: None,
                    suggested_filename: Some("slow.bin".to_owned()),
                    raw_suggested_filename: Some("slow.bin".to_owned()),
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                }),
                initial_stream: ScriptedStream::with_steps(vec![
                    StreamStep::Delay(Duration::from_millis(800)),
                    StreamStep::Chunk(Bytes::from_static(b"data")),
                ]),
            })
        })
    }));
    let start = tokio::time::Instant::now();
    let _res = h_slow
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://cdn.example/slow.bin".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("slow.bin".to_owned()),
                mime_type: None,
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed <= Duration::from_millis(1_400),
        "C1-081: cumulative handoff (probe + peek) exceeded 1,400ms SLA: {elapsed:?}"
    );
}

// ============================================================================
// DEFECT REGRESSION 4: C1-082 (BP02 §2.1.9 / W1-T13)
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn c1_082_blocking_shell_and_fs_calls_never_stall_current_thread_runtime() {
    let h = Harness::new("c1-082");
    let trace = h.clock.next_trace_id();
    let dl = h.make_completed_download("https://cdn.example/doc.pdf", "doc.pdf", trace);
    let id = dl.id();
    h.repo.insert_directly(dl);
    h.platform
        .set_blocking_shell_delay(Duration::from_millis(150));

    let ticks = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let ticks_bg = Arc::clone(&ticks);
    let done_bg = Arc::clone(&done);
    let heartbeat = tokio::spawn(async move {
        while !done_bg.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
            ticks_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    h.app.reveal_in_folder(id, trace).await.unwrap();
    h.app.open_downloaded_file(id, trace).await.unwrap();
    let _ = h.app.pick_folder(Some(h.dir.path()), trace).await.unwrap();
    h.app
        .open_external_url("https://vortex.example/help", trace)
        .await
        .unwrap();
    done.store(true, Ordering::SeqCst);
    heartbeat.await.unwrap();

    let recorded_ticks = ticks.load(Ordering::SeqCst);
    assert!(
        recorded_ticks >= 30,
        "C1-082: current_thread Tokio worker stalled during 600ms blocking shell calls (ticks={recorded_ticks})"
    );
}

// ============================================================================
// DEFECT REGRESSION 5: C1-083 (BP04 §2.1.5 / W1-R4-06)
// ============================================================================

#[tokio::test]
async fn c1_083_completed_only_verify_open_no_resurrect_clear_mismatch_and_canonical_direct_add() {
    let h = Harness::new("c1-083");
    let trace = h.clock.next_trace_id();

    // 1. Paused download rejects verify_download_checksum & open_downloaded_file with SecPolicyViolation
    let paused = h.make_paused_download("https://cdn.example/paused.zip", "paused.zip", trace);
    let paused_id = paused.id();
    h.repo.insert_directly(paused);

    let verify_paused = h
        .app
        .verify_download_checksum(paused_id, &format!("sha256:{}", "a".repeat(64)), trace)
        .await;
    assert!(
        matches!(verify_paused, Err(ref e) if e.code() == ErrorCode::SecPolicyViolation),
        "C1-083: verify_download_checksum on Paused must return SecPolicyViolation, got {verify_paused:?}"
    );

    let open_paused = h.app.open_downloaded_file(paused_id, trace).await;
    assert!(
        matches!(open_paused, Err(ref e) if e.code() == ErrorCode::SecPolicyViolation),
        "C1-083: open_downloaded_file on Paused must return SecPolicyViolation, got {open_paused:?}"
    );

    // 2. Mid-hash deletion MUST NOT resurrect row
    let completed = h.make_completed_download("https://cdn.example/app.iso", "app.iso", trace);
    let comp_id = completed.id();
    h.repo.insert_directly(completed);
    let expected_match = format!("sha256:{}", "a".repeat(64));
    h.engine.set_hash_result("a".repeat(64));
    let gate = Arc::new(Notify::new());
    h.engine.set_hash_gate(Some(Arc::clone(&gate)));

    let app_clone = Arc::clone(&h.app);
    let hash_task = tokio::spawn(async move {
        app_clone
            .verify_download_checksum(comp_id, &expected_match, trace)
            .await
    });
    h.engine.hash_started.notified().await;
    let _ = h.repo.remove_directly(comp_id);
    gate.notify_one();
    let _ = hash_task.await.unwrap();
    assert!(
        h.repo.get_directly(comp_id).is_none(),
        "C1-083: mid-hash deletion must NEVER resurrect deleted download row"
    );

    // 3. Mismatch clears prior verified_checksum to None
    h.engine.set_hash_gate(None);
    let second_completed = h.make_completed_download("https://cdn.example/ok.iso", "ok.iso", trace);
    let second_completed_id = second_completed.id();
    h.repo.insert_directly(second_completed);
    h.engine.set_hash_result("b".repeat(64));
    let pass = h
        .app
        .verify_download_checksum(
            second_completed_id,
            &format!("sha256:{}", "b".repeat(64)),
            trace,
        )
        .await
        .unwrap();
    assert!(pass.matched);
    let fail = h
        .app
        .verify_download_checksum(
            second_completed_id,
            &format!("sha256:{}", "c".repeat(64)),
            trace,
        )
        .await
        .unwrap();
    assert!(!fail.matched);
    let after_mismatch = h.repo.get_directly(second_completed_id).unwrap();
    assert!(
        matches!(
            after_mismatch.state(),
            DownloadState::Completed {
                verified_checksum: None,
                ..
            }
        ),
        "C1-083: checksum mismatch must clear stale verified_checksum to None"
    );

    // 4. open_external_url rejects ftp://
    let ftp_err = h
        .app
        .open_external_url("ftp://host.example/a.bin", trace)
        .await;
    assert!(
        matches!(ftp_err, Err(ref e) if e.code() == ErrorCode::SecPolicyViolation),
        "C1-083: open_external_url must reject ftp://, got {ftp_err:?}"
    );

    // 5. add_download preserves browser suggested_name from staged capture (even when Content-Disposition is absent)
    h.byte_source.set_suggested_name(None);
    h.byte_source
        .set_redirect_final_url("https://cdn.example/opaque-hash-id");
    let handoff = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://cdn.example/opaque-hash-id".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("browser-picked.pdf".to_owned()),
                mime_type: Some("application/pdf".to_owned()),
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    let staged_id = DownloadId::parse(handoff.download_id.as_deref().unwrap()).unwrap();
    let confirmed = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(staged_id),
                url: "https://cdn.example/opaque-hash-id".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: None,
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await
        .unwrap();
    assert_eq!(
        confirmed.file_name, "browser-picked.pdf",
        "C1-083: add_download must preserve browser suggested_file_name"
    );

    // 6. Direct add_download canonicalizes viewer URLs (Pixeldrain)
    let direct = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: "https://pixeldrain.com/u/8nHKszgt".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: Some("direct.bin".to_owned()),
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await
        .unwrap();
    let direct_id = DownloadId::parse(&direct.id).unwrap();
    let persisted_direct = h.repo.get_directly(direct_id).unwrap();
    assert_eq!(
        persisted_direct.resource().url,
        "https://pixeldrain.com/api/file/8nHKszgt?download",
        "C1-083: direct add_download must run UrlCanonicalizer"
    );

    // 7. handoff_from_browser deduplicates against final_url
    h.byte_source
        .set_redirect_final_url("https://cdn.example/ok.iso");
    let dup_ack = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://short.example/redirect-to-ok".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("different-name.bin".to_owned()),
                mime_type: None,
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(
        dup_ack.duplicate_found,
        "C1-083: handoff_from_browser must deduplicate against redirected info.final_url"
    );
}

// ============================================================================
// DEFECT REGRESSION 6: C1-085 (BP03 §2.1.8)
// ============================================================================

#[tokio::test]
async fn c1_085_indexed_duplicate_and_filtered_list_avoid_full_table_list_all() {
    let h = Harness::new("c1-085");
    let trace = h.clock.next_trace_id();
    let dl = h.make_completed_download("https://cdn.example/indexed.zip", "indexed.zip", trace);
    let dl_id = dl.id();
    h.repo.insert_directly(dl);
    h.engine.set_snapshots(vec![ProgressSnapshotDto {
        download_id: dl_id.to_string(),
        state_slug: "completed".to_owned(),
        downloaded_bytes: SafeJsUint::from(16_u32),
        total_size: Some(SafeJsUint::from(16_u32)),
        speed_fast_bps: 0.0,
        speed_slow_bps: 0.0,
        eta_secs: None,
        active_workers: 0,
        protocol: None,
        concurrency_mode: None,
        bins: vec![1; 512],
    }]);

    let dup = h
        .app
        .check_duplicate("https://cdn.example/indexed.zip#frag", None, trace)
        .await
        .unwrap();
    assert!(dup.is_some());

    let listed = h
        .app
        .list_downloads(
            Some(DownloadFilterDto {
                state_slug: Some("completed".to_owned()),
                category_id: Some("compressed".to_owned()),
                queue_id: Some("main".to_owned()),
            }),
            trace,
        )
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        h.repo.list_all_calls(),
        0,
        "C1-085: indexed check_duplicate and list_downloads must use indexed repository queries, not full-table list_all()"
    );
}

// ============================================================================
// ADVERSARIAL: PARTIAL-FAILURE ROLLBACK & ZERO-LEAKAGE SPY
// ============================================================================

#[tokio::test]
async fn adversarial_partial_failure_rollback_leaves_zero_orphaned_secrets_or_rows() {
    let h = Harness::new("rollback");
    let trace = h.clock.next_trace_id();

    // Case 1: download_repo.save fails -> SecretStore must have 0 orphaned secrets
    h.repo.fail_save_once.store(true, Ordering::SeqCst);
    let res1 = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: "https://secure.example/private.zip".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: Some(SecretString::from("sid=ROLLBACK_SECRET_1".to_owned())),
                authorization: None,
                file_name: Some("private.zip".to_owned()),
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await;
    assert!(res1.is_err());
    assert_eq!(
        h.secrets.len(),
        0,
        "failed download_repo.save must leave 0 orphaned secrets"
    );
    assert_eq!(h.repo.count(), 0);

    // Case 2: engine.start_download fails -> both DB row and SecretStore entry must roll back
    h.engine.fail_start_once.store(true, Ordering::SeqCst);
    let res2 = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: "https://secure.example/private2.zip".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: Some(SecretString::from("sid=ROLLBACK_SECRET_2".to_owned())),
                authorization: None,
                file_name: Some("private2.zip".to_owned()),
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: true,
                overwrite_existing: false,
            },
            trace,
        )
        .await;
    assert!(res2.is_err());
    assert_eq!(
        h.secrets.len(),
        0,
        "failed engine.start_download must roll back secrets"
    );
    assert_eq!(
        h.repo.count(),
        0,
        "failed engine.start_download must roll back DB row"
    );
}

#[tokio::test]
async fn adversarial_zero_leakage_across_dtos_events_and_debug_output() {
    let h = Harness::new("zero-leak");
    let trace = h.clock.next_trace_id();
    let secret_tok = "ULTRA_SECRET_TOKEN_98765";
    let secret_cookie = "COOKIE_SECRET_54321";
    let secret_auth = "JWT_BEARER_SECRET_11111";
    let secret_pass = "USER_PASS_SECRET_22222";

    // Reject HTTP embedded userinfo without leaking the password in ApiError
    let userinfo_err = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: format!("https://alice:{secret_pass}@vault.example/file.bin"),
                ..PrepareAddInput::default()
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(userinfo_err.code(), ErrorCode::SecPolicyViolation);
    assert!(!format!("{userinfo_err:?}").contains(secret_pass));

    // Valid URL with sensitive query token + cookies + authorization + referrer token
    let raw_url = format!("https://vault.example/file.bin?token={secret_tok}");
    let preview = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: raw_url.clone(),
                referrer: Some(format!(
                    "https://vault.example/ref?access_token={secret_tok}"
                )),
                user_agent: None,
                cookies: Some(SecretString::from(format!("sid={secret_cookie}"))),
                authorization: Some(SecretString::from(format!("Bearer {secret_auth}"))),
            },
            trace,
        )
        .await
        .unwrap();

    let staged_id = DownloadId::parse(&preview.staged_id).unwrap();
    let summary = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(staged_id),
                url: raw_url,
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: None,
                save_dir: Some(h.dir.path().to_path_buf()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await
        .unwrap();
    let details = h
        .app
        .get_download_details(DownloadId::parse(&summary.id).unwrap(), trace)
        .await
        .unwrap();

    let combined = format!("{preview:?} {summary:?} {details:?} {:?}", h.bus.recorded());
    for needle in [secret_tok, secret_cookie, secret_auth, secret_pass] {
        assert!(
            !combined.contains(needle),
            "Zero-Leakage violation: secret `{needle}` leaked into DTO/event/Debug output"
        );
    }

    // FallbackToBrowser should stay unused warning-free
    assert_eq!(FallbackReason::WafTlsBound.as_str(), "waf_tls_bound");
}

// ============================================================================
// ADVERSARIAL: CONCURRENCY RACES, BOUNDARY INPUTS & TERMINAL IMMUTABILITY
// ============================================================================

#[tokio::test]
async fn adversarial_concurrent_races_undo_expiry_shutdown_flush_and_pooled_matcher() {
    let h = Harness::new("races");
    let trace = h.clock.next_trace_id();

    // 1. Concurrent pause / cancel / remove + config updates complete race-free
    let dl = h.make_paused_download("https://cdn.example/race.zip", "race.zip", trace);
    let id = dl.id();
    h.repo.insert_directly(dl);

    let cfg1 = AppConfig {
        max_connections_per_download: 12,
        default_download_dir: h.dir.path().to_path_buf(),
        ..AppConfig::default()
    };
    let cfg2 = AppConfig {
        max_connections_per_download: 16,
        default_download_dir: h.dir.path().to_path_buf(),
        ..AppConfig::default()
    };

    let (p_res, u1, u2, rm1, rm2) = tokio::join!(
        h.app.pause_download(id, trace),
        h.app.update_settings(cfg1, trace),
        h.app.update_settings(cfg2, trace),
        h.app.remove_download(id, false, trace),
        h.app.remove_download(id, false, trace),
    );
    assert!(p_res.is_ok());
    assert!(u1.is_ok() && u2.is_ok());
    // Exactly one remove_download succeeds; the concurrent duplicate fails with ResNotFound
    assert_ne!(rm1.is_ok(), rm2.is_ok());

    // 2. Undo after 6s monotonic expiry rejects with ResNotFound and commits permanent purge
    let prev_unix = h.clock.now_unix_ms();
    h.clock.advance_ms(6_001);
    h.clock.set_unix_ms(prev_unix - 1_000_000);
    let late_undo = h.app.undo_remove_download(id, trace).await;
    assert!(matches!(late_undo, Err(ref e) if e.code() == ErrorCode::ResNotFound));
    assert!(h.repo.get_directly(id).is_none());

    // 3. Shutdown flush (`purge_deletions(true)`) purges even before 6s elapsed
    let dl2 = h.make_paused_download("https://cdn.example/shutdown.zip", "shutdown.zip", trace);
    let id2 = dl2.id();
    h.repo.insert_directly(dl2);
    h.app.remove_download(id2, true, trace).await.unwrap();
    assert_eq!(h.app.purge_expired_deletions(trace).await, 0);
    assert_eq!(h.app.purge_deletions(true, trace).await, 1);
    assert!(h.repo.get_directly(id2).is_none());

    // 4. Staged-entry TTL eviction respects monotonic clock despite backward wall-clock jump
    h.byte_source.set_suggested_name(Some("ttl.zip".to_owned()));
    let _ = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://cdn.example/ttl.zip".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("ttl.zip".to_owned()),
                mime_type: None,
                size_bytes: Some(512),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    assert_eq!(h.app.list_staged_downloads().await.len(), 1);
    let before = h.clock.now_unix_ms();
    h.clock.advance_ms(120_001);
    h.clock.set_unix_ms(before - 500_000);
    assert_eq!(h.app.evict_expired_staged_probes().await, 1);
    assert_eq!(h.app.list_staged_downloads().await.len(), 0);

    // 5. Concurrent fuzzy searches reuse pooled nucleo_matcher::Matcher cleanly
    for idx in 0..5 {
        let item = h.make_completed_download(
            &format!("https://cdn.example/archive-{idx}.tar.gz"),
            &format!("archive-{idx}.tar.gz"),
            trace,
        );
        h.repo.insert_directly(item);
    }
    let (s1, s2, s3) = tokio::join!(
        h.app.search_downloads("archive-2", trace),
        h.app.search_downloads("archive-4", trace),
        h.app.search_downloads("   ", trace),
    );
    assert_eq!(s1.unwrap().first().unwrap().file_name, "archive-2.tar.gz");
    assert_eq!(s2.unwrap().first().unwrap().file_name, "archive-4.tar.gz");
    assert_eq!(s3.unwrap().len(), 5);
}

#[tokio::test]
async fn adversarial_boundary_inputs_path_traversal_unc_cross_origin_and_u64_max() {
    let h = Harness::new("boundaries");
    let trace = h.clock.next_trace_id();

    // 1. Path traversal & UNC save_dir rejected with SecPolicyViolation
    for bad_dir in [
        PathBuf::from(r"\\evil-server\share\drop"),
        PathBuf::from("relative/downloads"),
        h.dir.path().join("..").join("escape"),
        PathBuf::from(""),
    ] {
        let err = h
            .app
            .add_download(
                AddDownloadCommand {
                    staged_id: None,
                    url: "https://cdn.example/safe.bin".to_owned(),
                    referrer: None,
                    user_agent: None,
                    headers: BTreeMap::new(),
                    cookies: None,
                    authorization: None,
                    file_name: Some("safe.bin".to_owned()),
                    save_dir: Some(bad_dir.clone()),
                    category_id: None,
                    queue_id: None,
                    priority: Priority::Normal,
                    expected_hash: None,
                    auto_start: false,
                    overwrite_existing: false,
                },
                trace,
            )
            .await;
        assert!(
            matches!(err, Err(ref e) if e.code() == ErrorCode::SecPolicyViolation),
            "bad save_dir `{}` must fail with SecPolicyViolation, got {err:?}",
            bad_dir.display()
        );
    }

    // 2. Empty, whitespace, oversized (> 8 KiB), and forbidden-scheme URLs rejected
    let oversized = format!("https://cdn.example/{}", "a".repeat(9_000));
    for bad_url in [
        "",
        "   ",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        &oversized,
    ] {
        let err = h
            .app
            .prepare_add_download(
                PrepareAddInput {
                    url: bad_url.to_owned(),
                    ..PrepareAddInput::default()
                },
                trace,
            )
            .await;
        assert!(
            matches!(err, Err(ref e) if e.code() == ErrorCode::SecPolicyViolation),
            "bad URL must fail with SecPolicyViolation, got {err:?}"
        );
    }

    // 3. Cross-origin browser final_url strips cookies before probe_and_stream
    h.byte_source.set_total_size(Some(0));
    let ack = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://origin-a.example/download".to_owned(),
                final_url: Some("https://cdn-b.example/zero-byte.bin".to_owned()),
                referrer: None,
                suggested_name: Some("zero-byte.bin".to_owned()),
                mime_type: None,
                size_bytes: Some(0),
                user_agent: None,
                cookies: Some(SecretString::from("sid=ORIGIN_A_ONLY".to_owned())),
                authorization: Some(SecretString::from("Bearer ORIGIN_A_ONLY".to_owned())),
                headers: BTreeMap::new(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(ack.accepted);
    let last_req = h.byte_source.seen_requests().pop().unwrap();
    assert!(
        last_req.cookies.is_none(),
        "C1-079: cross-origin browser final_url must strip origin-a cookies before probe"
    );
    assert!(
        last_req.authorization.is_none(),
        "C1-079 / C3-061: cross-origin browser final_url must strip origin-a Authorization before probe"
    );

    // 4. u64::MAX total_size saturates cleanly to SafeJsUint::MAX without panic (zero-panic boundary)
    let h_huge = Harness::with_volume_bytes("u64-max", u64::MAX);
    h_huge.byte_source.set_total_size(Some(u64::MAX));
    let preview = h_huge
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: "https://cdn.example/huge.bin".to_owned(),
                ..PrepareAddInput::default()
            },
            trace,
        )
        .await
        .unwrap();
    assert_eq!(
        preview.total_size.map(SafeJsUint::get),
        Some(SafeJsUint::MAX)
    );
}
