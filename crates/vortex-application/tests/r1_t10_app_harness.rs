//! Adversarial Fault-Injection, Timing, Security & Concurrency Test Harness for `R1-T10`
//! (`C1-087`, `C1-088`, `C1-089`, `C1-090`, `C1-091`, `C1-092`).
//!
//! Covers every defect and blueprint gate (`BP01 §2.3/§4.1`, `BP02 §2.1.10..§2.1.12`/`W1-T14..W1-T16`,
//! `BP03 §2.1.8..§2.1.9`/`W1-R3-10`) using deterministic `FakeClock`, `tokio::time::pause()`,
//! and `tokio::sync::Barrier` synchronization (zero wall-clock flakiness).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Barrier, Notify, broadcast, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, AppResult, ApplicationService, BrowserIntegrationStatusDto, ByteSource,
    ByteStream, CLIPBOARD_DEDUPE_CAPACITY, CLIPBOARD_DEDUPE_TTL_MS, CategoryRecord,
    CategoryRepository, ClipboardDuplicateChecker, ClipboardMonitor, ClipboardPollOutcome,
    ConfigPort, DiagnosticBundleReportDto, DiagnosticsPort, DownloadListFilter, DownloadRepository,
    EngineControlPort, EventBus, EventLogRepository, HealthStatusDto, LINK_REFRESH_AUTO_TIMEOUT,
    LINK_REFRESH_MANUAL_TIMEOUT, LINK_REFRESH_SESSION_TTL_MS, LinkRefreshCandidateCommand,
    LogEntryDto, MediaDetectedNoticeDto, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand,
    MediaEnginePort, MediaFormatChoice, MediaInspectCommand, MediaInspectResultDto,
    MediaSourceKind, OriginPinnedCredentials, PlatformIntegration, PostActionCountdownDto,
    PrepareAddInput, ProbeOutcome, ProgressSnapshotDto, QueueRecord, QueueRepository, ResourceInfo,
    ResourceRequest, SecretStore, SleepInhibitorGuard, TransportMetrics, UpsertQueueCommand,
    normalize_url_for_dedupe, spawn_clipboard_monitor_with_interval,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadCommand,
    DownloadId, DownloadState, EtagValidator, FakeClock, HashAlgorithm, OriginKey,
    PostCompleteAction, Priority, Queue, QueueId, RangeSet, Resource, ResumeValidators, WorkerId,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::{ExposeSecret, SecretString};

// ============================================================================
// Deterministic Fault-Injecting Spies & Harness
// ============================================================================

struct ChunkedStream {
    chunks: VecDeque<AppResult<Bytes>>,
    delay: Option<Duration>,
    delay_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl ChunkedStream {
    fn from_bytes(data: &[u8]) -> Box<dyn ByteStream> {
        let mut q = VecDeque::new();
        if !data.is_empty() {
            q.push_back(Ok(Bytes::copy_from_slice(data)));
        }
        Box::new(Self {
            chunks: q,
            delay: None,
            delay_sleep: None,
        })
    }

    fn from_results(items: Vec<AppResult<Bytes>>) -> Box<dyn ByteStream> {
        Box::new(Self {
            chunks: items.into(),
            delay: None,
            delay_sleep: None,
        })
    }
}

impl ByteStream for ChunkedStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if let Some(d) = this.delay.take() {
            this.delay_sleep = Some(Box::pin(tokio::time::sleep(d)));
        }
        if let Some(sleep) = this.delay_sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.delay_sleep = None;
        }
        match this.chunks.pop_front() {
            Some(Ok(b)) => Poll::Ready(Ok(Some(b))),
            Some(Err(e)) => Poll::Ready(Err(e)),
            None => Poll::Ready(Ok(None)),
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

enum ProbePlan {
    Immediate {
        final_url: Option<String>,
        total_size: Option<u64>,
        supports_range: bool,
        validators: ResumeValidators,
        body: Vec<AppResult<Bytes>>,
        delay: Duration,
    },
    Error(ErrorCode),
}

struct SpyByteSource {
    seen_probes: Mutex<Vec<ResourceRequest>>,
    seen_ranges: Mutex<Vec<(ResourceRequest, ByteRange)>>,
    plans: Mutex<VecDeque<ProbePlan>>,
    range_body: Mutex<Vec<u8>>,
    in_flight: AtomicUsize,
    max_concurrent: AtomicUsize,
    probe_barrier: Mutex<Option<Arc<Barrier>>>,
    probe_notify: Arc<Notify>,
}

impl SpyByteSource {
    fn new() -> Self {
        Self {
            seen_probes: Mutex::new(Vec::new()),
            seen_ranges: Mutex::new(Vec::new()),
            plans: Mutex::new(VecDeque::new()),
            range_body: Mutex::new(vec![0x5A_u8; 64 * 1024]),
            in_flight: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            probe_barrier: Mutex::new(None),
            probe_notify: Arc::new(Notify::new()),
        }
    }

    fn push_plan(&self, plan: ProbePlan) {
        self.plans.lock().unwrap().push_back(plan);
    }
}

#[async_trait]
impl ByteSource for SpyByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.max_concurrent.fetch_max(active, Ordering::SeqCst);
        self.seen_probes.lock().unwrap().push(req.clone());
        self.probe_notify.notify_waiters();

        let barrier = self.probe_barrier.lock().unwrap().clone();
        if let Some(b) = barrier {
            let _ = b.wait().await;
        }

        let plan = self
            .plans
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(ProbePlan::Immediate {
                final_url: None,
                total_size: Some(128 * 1024),
                supports_range: true,
                validators: ResumeValidators::default(),
                body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
                delay: Duration::ZERO,
            });

        let result = match plan {
            ProbePlan::Error(code) => {
                Err(VortexError::coded(code, req.trace_id, "injected probe err"))
            }
            ProbePlan::Immediate {
                final_url,
                total_size,
                supports_range,
                validators,
                body,
                delay,
            } => {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(ResourceInfo {
                        final_url: final_url.unwrap_or_else(|| req.url.clone()),
                        total_size,
                        supports_range,
                        mime_type: Some("application/octet-stream".to_owned()),
                        suggested_filename: None,
                        raw_suggested_filename: None,
                        validators,
                        server_checksum: None,
                        transport_metrics: TransportMetrics::default(),
                    }),
                    initial_stream: ChunkedStream::from_results(body),
                })
            }
        };

        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        result
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.seen_ranges.lock().unwrap().push((req.clone(), range));
        let data = self.range_body.lock().unwrap().clone();
        Ok((
            ChunkedStream::from_bytes(&data),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

struct SpyDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    save_calls: AtomicUsize,
    list_all_calls: AtomicUsize,
    fail_next_save: Mutex<Option<ErrorCode>>,
    on_find_inject_progress: Mutex<Option<(DownloadId, ByteRange)>>,
}

impl SpyDownloadRepo {
    fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            save_calls: AtomicUsize::new(0),
            list_all_calls: AtomicUsize::new(0),
            fail_next_save: Mutex::new(None),
            on_find_inject_progress: Mutex::new(None),
        }
    }
}

#[async_trait]
impl DownloadRepository for SpyDownloadRepo {
    async fn save(&self, dl: &Download, trace_id: TraceId) -> AppResult<()> {
        self.save_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.fail_next_save.lock().unwrap().take() {
            return Err(VortexError::coded(code, trace_id, "injected save failure"));
        }
        self.rows.lock().unwrap().insert(dl.id(), dl.clone());
        Ok(())
    }

    async fn checkpoint(
        &self,
        id: DownloadId,
        completed: &RangeSet,
        _s: &DownloadState,
        _u: i64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut guard = self.rows.lock().unwrap();
        if let Some(dl) = guard.get_mut(&id) {
            for r in completed.iter() {
                dl.record_completed_range(r, trace_id)?;
            }
        }
        Ok(())
    }

    async fn update_verified_checksum(
        &self,
        _id: DownloadId,
        _v: Option<&Checksum>,
        _u: i64,
        _t: TraceId,
    ) -> AppResult<bool> {
        Ok(false)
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

    async fn find(&self, id: DownloadId, trace_id: TraceId) -> AppResult<Option<Download>> {
        let snap = self.rows.lock().unwrap().get(&id).cloned();
        // Simulate PersistenceActor committing live progress concurrently right after read!
        let inject = self.on_find_inject_progress.lock().unwrap().take();
        if let Some((target_id, range)) = inject
            && target_id == id
            && let Some(live) = self.rows.lock().unwrap().get_mut(&id)
        {
            live.record_completed_range(range, trace_id)?;
        }
        Ok(snap)
    }

    async fn exists_non_terminal_with_url(
        &self,
        normalized_url: &str,
        _t: TraceId,
    ) -> AppResult<bool> {
        let guard = self.rows.lock().unwrap();
        Ok(guard.values().any(|dl| {
            let non_terminal = !matches!(
                dl.state(),
                DownloadState::Completed { .. } | DownloadState::Failed { .. }
            );
            non_terminal
                && (normalize_url_for_dedupe(&dl.resource().url) == normalized_url
                    || dl
                        .resource()
                        .final_url
                        .as_deref()
                        .is_some_and(|f| normalize_url_for_dedupe(f) == normalized_url))
        }))
    }

    async fn find_active_or_completed_by_normalized_url(
        &self,
        normalized_url: &str,
        file_name: Option<&str>,
        _t: TraceId,
    ) -> AppResult<Option<Download>> {
        let guard = self.rows.lock().unwrap();
        if let Some(hit) = guard.values().find(|dl| {
            dl.resource().url.split('#').next().unwrap_or("") == normalized_url
                || dl
                    .resource()
                    .final_url
                    .as_deref()
                    .is_some_and(|f| f.split('#').next().unwrap_or("") == normalized_url)
        }) {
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
        _f: &DownloadListFilter,
        _t: TraceId,
    ) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }

    async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
        self.list_all_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }

    async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<bool> {
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }

    fn quarantined_count(&self) -> u64 {
        0
    }
}

struct SpyQueueRepo {
    rows: Mutex<BTreeMap<QueueId, QueueRecord>>,
    fail_next_delete: Mutex<Option<ErrorCode>>,
}

impl SpyQueueRepo {
    fn new() -> Self {
        let mut map = BTreeMap::new();
        let main = Queue::main_default();
        map.insert(
            main.id.clone(),
            QueueRecord::from_domain(&main, TraceId::new()).unwrap(),
        );
        Self {
            rows: Mutex::new(map),
            fail_next_delete: Mutex::new(None),
        }
    }
}

#[async_trait]
impl QueueRepository for SpyQueueRepo {
    async fn list_all(&self, _t: TraceId) -> AppResult<Vec<QueueRecord>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }

    async fn upsert(&self, rec: &QueueRecord, _t: TraceId) -> AppResult<()> {
        self.rows
            .lock()
            .unwrap()
            .insert(rec.id.clone(), rec.clone());
        Ok(())
    }

    async fn find(&self, id: &QueueId, _t: TraceId) -> AppResult<Option<QueueRecord>> {
        Ok(self.rows.lock().unwrap().get(id).cloned())
    }

    async fn delete(&self, id: &QueueId, trace_id: TraceId) -> AppResult<bool> {
        Queue::ensure_deletable(id)?;
        if let Some(code) = self.fail_next_delete.lock().unwrap().take() {
            return Err(VortexError::coded(
                code,
                trace_id,
                "injected SQLite delete_queue failure",
            ));
        }
        Ok(self.rows.lock().unwrap().remove(id).is_some())
    }
}

struct SpySecrets {
    map: Mutex<HashMap<DownloadId, OriginPinnedCredentials>>,
    fail_next_store: Mutex<Option<ErrorCode>>,
    delete_calls: AtomicUsize,
}

impl SpySecrets {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            fail_next_store: Mutex::new(None),
            delete_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl SecretStore for SpySecrets {
    async fn store(
        &self,
        id: DownloadId,
        creds: &OriginPinnedCredentials,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Some(code) = self.fail_next_store.lock().unwrap().take() {
            return Err(VortexError::coded(
                code,
                trace_id,
                "injected secret store failure",
            ));
        }
        self.map.lock().unwrap().insert(id, creds.clone());
        Ok(())
    }

    async fn load(
        &self,
        id: DownloadId,
        _t: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(self.map.lock().unwrap().get(&id).cloned())
    }

    async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<()> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.map.lock().unwrap().remove(&id);
        Ok(())
    }
}

struct SpyEngine {
    repo: Arc<SpyDownloadRepo>,
    partial_bytes: Mutex<Bytes>,
    active_ids: Mutex<Vec<DownloadId>>,
    removed_queues: Mutex<Vec<QueueId>>,
    queue_speed_limits: Mutex<Vec<(QueueId, Option<u64>)>>,
    moved_downloads: Mutex<Vec<(DownloadId, QueueId)>>,
    priority_updates: Mutex<Vec<(DownloadId, Priority)>>,
    fail_next_start: Mutex<Option<ErrorCode>>,
    started: Mutex<Vec<DownloadId>>,
}

impl SpyEngine {
    fn new(repo: Arc<SpyDownloadRepo>) -> Self {
        Self {
            repo,
            partial_bytes: Mutex::new(Bytes::from(vec![0x5A_u8; 64 * 1024])),
            active_ids: Mutex::new(Vec::new()),
            removed_queues: Mutex::new(Vec::new()),
            queue_speed_limits: Mutex::new(Vec::new()),
            moved_downloads: Mutex::new(Vec::new()),
            priority_updates: Mutex::new(Vec::new()),
            fail_next_start: Mutex::new(None),
            started: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl EngineControlPort for SpyEngine {
    async fn start_download(
        &self,
        dl: Download,
        _p: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Some(code) = self.fail_next_start.lock().unwrap().take() {
            return Err(VortexError::coded(
                code,
                trace_id,
                "injected engine start failure",
            ));
        }
        self.started.lock().unwrap().push(dl.id());
        Ok(())
    }
    async fn pause_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn pause_all(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn resume_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_download(&self, _id: DownloadId, _d: bool, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        self.active_ids
            .lock()
            .unwrap()
            .iter()
            .map(|id| ProgressSnapshotDto {
                download_id: id.to_string(),
                downloaded_bytes: SafeJsUint::from(0_u32),
                total_size: Some(SafeJsUint::from(128 * 1024_u32)),
                speed_fast_bps: 0.0,
                speed_slow_bps: 0.0,
                eta_secs: None,
                active_workers: 1,
                protocol: None,
                concurrency_mode: None,
                state_slug: "downloading".to_owned(),
                bins: vec![0; 512],
            })
            .collect()
    }
    fn set_download_speed_limit(&self, _id: DownloadId, _l: Option<u64>) {}
    fn set_queue_speed_limit(&self, q: QueueId, l: Option<u64>) {
        self.queue_speed_limits.lock().unwrap().push((q, l));
    }
    async fn sync_queue(&self, _q: Queue, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn remove_queue(&self, q: QueueId, _t: TraceId) -> AppResult<()> {
        self.removed_queues.lock().unwrap().push(q);
        Ok(())
    }
    async fn start_queue(&self, _q: QueueId, _t: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn stop_queue(&self, _q: QueueId, _t: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn move_download_to_queue(
        &self,
        id: DownloadId,
        q: QueueId,
        _t: TraceId,
    ) -> AppResult<()> {
        self.moved_downloads.lock().unwrap().push((id, q.clone()));
        // Simulate PersistenceActor narrow column update (preserving segments!).
        if let Some(live) = self.repo.rows.lock().unwrap().get_mut(&id) {
            live.set_queue_id(q, live.times().updated_at_ms().saturating_add(1));
        }
        Ok(())
    }
    async fn set_download_priority(
        &self,
        id: DownloadId,
        p: Priority,
        _t: TraceId,
    ) -> AppResult<()> {
        self.priority_updates.lock().unwrap().push((id, p));
        // Simulate PersistenceActor narrow column update (preserving segments!).
        if let Some(live) = self.repo.rows.lock().unwrap().get_mut(&id) {
            live.set_priority(p, live.times().updated_at_ms().saturating_add(1));
        }
        Ok(())
    }
    async fn cancel_post_action(&self, _q: QueueId, _t: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn tick_scheduler(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn queue_runtime_stats(&self, _q: &QueueId) -> (u32, u32, Option<u32>) {
        (0, 0, None)
    }
    async fn active_post_action_countdowns(&self) -> Vec<PostActionCountdownDto> {
        Vec::new()
    }
    async fn compute_file_hash(
        &self,
        _p: &Path,
        _a: HashAlgorithm,
        _t: TraceId,
    ) -> AppResult<String> {
        Ok("a".repeat(64))
    }
    async fn read_partial_file_slice(
        &self,
        _tp: &Path,
        _mp: &Path,
        _o: u64,
        len: usize,
        _t: TraceId,
    ) -> AppResult<Bytes> {
        let data = self.partial_bytes.lock().unwrap().clone();
        Ok(data.slice(..len.min(data.len())))
    }
    async fn shutdown_gracefully(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
}

struct SpyMediaEngine {
    dispatched: Mutex<Vec<MediaDownloadDispatchCommand>>,
    repo_count_at_dispatch: Mutex<Vec<usize>>,
    repo: Arc<SpyDownloadRepo>,
    fail_next_dispatch: Mutex<Option<ErrorCode>>,
}

impl SpyMediaEngine {
    fn new(repo: Arc<SpyDownloadRepo>) -> Self {
        Self {
            dispatched: Mutex::new(Vec::new()),
            repo_count_at_dispatch: Mutex::new(Vec::new()),
            repo,
            fail_next_dispatch: Mutex::new(None),
        }
    }
}

#[async_trait]
impl MediaEnginePort for SpyMediaEngine {
    async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        _t: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        Ok(MediaInspectResultDto {
            page_url: cmd.page_url.unwrap_or_default(),
            media_url: cmd.media_url,
            title: "Sample".to_owned(),
            duration_secs: Some(SafeJsUint::from(60_u32)),
            uploader: None,
            thumbnail_url: None,
            is_playlist: false,
            playlist_count: 0,
            playlist_entries: Vec::new(),
            playlist_title: None,
            options: Vec::new(),
            subtitles: Vec::new(),
            resolved_kind: MediaSourceKind::Youtube,
        })
    }

    async fn dispatch_media_download(
        &self,
        cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let count = self.repo.rows.lock().unwrap().len();
        self.repo_count_at_dispatch.lock().unwrap().push(count);
        let format_id = cmd.format_id.clone();
        let title = cmd.title.clone().unwrap_or_else(|| "media".to_owned());
        self.dispatched.lock().unwrap().push(cmd);
        if let Some(code) = self.fail_next_dispatch.lock().unwrap().take() {
            return Err(VortexError::coded(
                code,
                trace_id,
                "injected media dispatch failure",
            ));
        }
        Ok(MediaDownloadDispatchAckDto {
            job_id: DownloadId::new().to_string(),
            accepted: true,
            format_id,
            title,
            target_path: None,
        })
    }
}

struct DummySleep;
impl SleepInhibitorGuard for DummySleep {}

struct SpyPlatform {
    seq: AtomicU32,
    text: Mutex<Option<String>>,
    opened_urls: Mutex<Vec<String>>,
}

impl SpyPlatform {
    fn new(seq: u32, text: Option<&str>) -> Self {
        Self {
            seq: AtomicU32::new(seq),
            text: Mutex::new(text.map(str::to_owned)),
            opened_urls: Mutex::new(Vec::new()),
        }
    }

    fn set_clipboard(&self, text: Option<&str>) {
        *self.text.lock().unwrap() = text.map(str::to_owned);
        self.seq.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl PlatformIntegration for SpyPlatform {
    fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
    fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleep))
    }
    async fn apply_motw_and_av_scan(
        &self,
        _f: &Path,
        _u: &str,
        _r: Option<&str>,
        _t: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    fn register_native_hosts(
        &self,
        _b: &Path,
        _e: &[String],
        _t: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
    fn request_system_sleep(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_system_shutdown(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn request_app_exit(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn free_disk_bytes(&self, _d: &Path, _t: TraceId) -> Option<u64> {
        Some(50 * 1024 * 1024 * 1024)
    }
    fn pick_folder(&self, d: Option<&Path>, _t: TraceId) -> AppResult<Option<PathBuf>> {
        Ok(d.map(Path::to_path_buf))
    }
    fn reveal_in_file_manager(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_file_safely(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn open_url_in_browser(&self, url: &str, _t: TraceId) -> AppResult<()> {
        self.opened_urls.lock().unwrap().push(url.to_owned());
        Ok(())
    }
    fn enforce_owner_only_dir_acl(&self, _d: &Path, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    fn verify_open_file_handle(
        &self,
        _f: &std::fs::File,
        anchor: &Path,
        _t: TraceId,
    ) -> AppResult<PathBuf> {
        Ok(anchor.to_path_buf())
    }
    fn bind_pid_to_kill_on_close_job(
        &self,
        _pid: u32,
        _t: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        struct NoopJob;
        impl vortex_application::ChildJobGuard for NoopJob {}
        Ok(Box::new(NoopJob))
    }
    fn clipboard_sequence_number(&self) -> u32 {
        self.seq.load(Ordering::SeqCst)
    }
    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString> {
        let guard = self.text.lock().unwrap();
        let raw = guard.as_deref()?;
        let truncated: String = raw.chars().take(max_utf16_units).collect();
        Some(SecretString::from(truncated))
    }
}

struct NoopCatRepo;
#[async_trait]
impl CategoryRepository for NoopCatRepo {
    async fn list_all(&self, _t: TraceId) -> AppResult<Vec<CategoryRecord>> {
        Ok(Vec::new())
    }
    async fn upsert(&self, _r: &CategoryRecord, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn find(&self, _id: &CategoryId, _t: TraceId) -> AppResult<Option<CategoryRecord>> {
        Ok(None)
    }
}

struct NoopEventRepo;
#[async_trait]
impl EventLogRepository for NoopEventRepo {
    async fn append(&self, _e: &[DomainEventEnvelope], _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn list_for_download(
        &self,
        _id: DownloadId,
        _l: usize,
        _t: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>> {
        Ok(Vec::new())
    }
    async fn prune_before(&self, _c: i64, _t: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct MemConfigPort(watch::Sender<Arc<AppConfig>>);
#[async_trait]
impl ConfigPort for MemConfigPort {
    fn current(&self) -> Arc<AppConfig> {
        Arc::clone(&*self.0.borrow())
    }
    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.0.subscribe()
    }
    async fn update(&self, c: AppConfig, t: TraceId) -> AppResult<Arc<AppConfig>> {
        c.validate(t)?;
        let a = Arc::new(c);
        let _ = self.0.send(Arc::clone(&a));
        Ok(a)
    }
}

struct NoopDiag;
#[async_trait]
impl DiagnosticsPort for NoopDiag {
    async fn check_health(&self, _t: TraceId) -> AppResult<HealthStatusDto> {
        Ok(HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: SafeJsUint::from(1_u32),
            quarantined_records: SafeJsUint::from(0_u32),
            debug_mode_active: false,
            browsers: Vec::new(),
        })
    }
    async fn preview_bundle(&self, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
            files: Vec::new(),
        })
    }
    async fn export_bundle(&self, _p: &Path, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
            files: Vec::new(),
        })
    }
    fn recent_logs(&self, _l: usize) -> Vec<LogEntryDto> {
        Vec::new()
    }
    fn set_debug_mode(&self, e: bool, _t: TraceId) -> AppResult<bool> {
        Ok(e)
    }
    fn is_debug_mode_active(&self) -> bool {
        false
    }
}

struct MemEventBus(broadcast::Sender<AppEvent>);
impl EventBus for MemEventBus {
    fn publish(&self, e: AppEvent) {
        let _ = self.0.send(e);
    }
    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.0.subscribe()
    }
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let dir = std::env::temp_dir().join(format!(
            "vortex-r1t10-{label}-{}-{}",
            SEQ.fetch_add(1, Ordering::Relaxed),
            TraceId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct R1T10Harness {
    app: Arc<ApplicationService>,
    byte_source: Arc<SpyByteSource>,
    repo: Arc<SpyDownloadRepo>,
    queue_repo: Arc<SpyQueueRepo>,
    secrets: Arc<SpySecrets>,
    engine: Arc<SpyEngine>,
    media: Arc<SpyMediaEngine>,
    platform: Arc<SpyPlatform>,
    bus: Arc<MemEventBus>,
    clock: Arc<FakeClock>,
    dir: TempDirGuard,
}

impl R1T10Harness {
    fn new(label: &str) -> Self {
        let dir = TempDirGuard::new(label);
        let clock = Arc::new(FakeClock::new(1_765_000_000_000));
        let byte_source = Arc::new(SpyByteSource::new());
        let repo = Arc::new(SpyDownloadRepo::new());
        let queue_repo = Arc::new(SpyQueueRepo::new());
        let secrets = Arc::new(SpySecrets::new());
        let engine = Arc::new(SpyEngine::new(Arc::clone(&repo)));
        let media = Arc::new(SpyMediaEngine::new(Arc::clone(&repo)));
        let platform = Arc::new(SpyPlatform::new(1, None));
        let cfg = AppConfig {
            default_download_dir: dir.0.clone(),
            ..AppConfig::default()
        };
        let (cfg_tx, _) = watch::channel(Arc::new(cfg));
        let (bus_tx, _) = broadcast::channel(128);
        let bus = Arc::new(MemEventBus(bus_tx));

        let app = Arc::new(
            ApplicationService::new(
                Arc::clone(&byte_source) as Arc<dyn ByteSource>,
                Arc::clone(&engine) as Arc<dyn EngineControlPort>,
                Arc::clone(&repo) as Arc<dyn DownloadRepository>,
                Arc::new(NoopCatRepo),
                Arc::new(NoopEventRepo),
                Arc::clone(&secrets) as Arc<dyn SecretStore>,
                Arc::new(MemConfigPort(cfg_tx)),
                Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
                Arc::new(NoopDiag),
                Arc::clone(&bus) as Arc<dyn EventBus>,
                Arc::clone(&clock) as Arc<dyn Clock>,
            )
            .with_queue_repo(Arc::clone(&queue_repo) as Arc<dyn QueueRepository>)
            .with_media_engine(Arc::clone(&media) as Arc<dyn MediaEnginePort>),
        );

        Self {
            app,
            byte_source,
            repo,
            queue_repo,
            secrets,
            engine,
            media,
            platform,
            bus,
            clock,
            dir,
        }
    }

    fn seed_partial_download(
        &self,
        url: &str,
        total_size: u64,
        completed_len: u64,
        state_kind: &str,
        trace: TraceId,
    ) -> Download {
        let now = self.clock.now_unix_ms();
        let mut resource = Resource::new(url.to_owned());
        resource.referrer = Some("https://portal.test/item".to_owned());
        resource.has_secret_credentials = true;
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::from_clock(self.clock.as_ref()),
            resource,
            url_redacted: url.to_owned(),
            save_dir: self.dir.0.clone(),
            file_name: "archive.bin".to_owned(),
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
                    total_size: Some(total_size),
                    supports_range: true,
                    validators: ResumeValidators {
                        etag: EtagValidator::parse("\"v1\""),
                        last_modified: None,
                        content_length: Some(total_size),
                    },
                    final_url: Some(url.to_owned()),
                    resolved_file_name: None,
                    queue_full: false,
                    final_url_redacted: None,
                },
                now,
                trace,
            )
            .unwrap();
        if completed_len > 0 {
            let _ = dl
                .apply(
                    DownloadCommand::RecordProgress {
                        worker_id: WorkerId::new(1),
                        chunk: ByteRange::new(0, completed_len, trace).unwrap(),
                        speed_fast_bps: 1_000_000.0,
                        speed_slow_bps: 1_000_000.0,
                        eta_secs: Some(1),
                    },
                    now,
                    trace,
                )
                .unwrap();
        }
        match state_kind {
            "downloading" => {}
            "paused" => {
                let _ = dl.apply(DownloadCommand::Pause, now, trace).unwrap();
            }
            "needs_attention" => {
                let _ = dl
                    .apply(
                        DownloadCommand::MarkNeedsAttention {
                            reason_code: ErrorCode::ResLinkExpired,
                            detail: "expired".to_owned(),
                        },
                        now,
                        trace,
                    )
                    .unwrap();
            }
            other => panic!("unexpected state_kind: {other}"),
        }
        self.repo.rows.lock().unwrap().insert(dl.id(), dl.clone());
        dl
    }
}

#[derive(Clone, Default)]
struct SharedLogBuf(Arc<Mutex<Vec<u8>>>);
struct BufWriter(Arc<Mutex<Vec<u8>>>);
impl io::Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuf {
    type Writer = BufWriter;
    fn make_writer(&'a self) -> Self::Writer {
        BufWriter(Arc::clone(&self.0))
    }
}

// ============================================================================
// C1-087: Cross-Origin Candidate Credential Leakage & Cancel-Safe Commit
// ============================================================================

#[tokio::test]
async fn c1_087_cross_origin_candidate_strips_probe_creds_and_db_fail_preserves_secret_store() {
    let h = R1T10Harness::new("c1-087-cross-origin");
    let trace = h.clock.next_trace_id();
    let dl = h.seed_partial_download(
        "https://origin-a.test/files/archive.bin?token=OLD",
        128 * 1024,
        64 * 1024,
        "needs_attention",
        trace,
    );
    let orig_creds = OriginPinnedCredentials::new(
        "https://origin-a.test/files/archive.bin",
        Some(SecretString::from("sid=ORIG_SECRET_A")),
        None,
    )
    .unwrap();
    h.secrets.store(dl.id(), &orig_creds, trace).await.unwrap();
    let _ = h.app.begin_link_refresh(dl.id(), trace).await.unwrap();

    // Inject DB save failure AFTER prefix verification passes.
    *h.repo.fail_next_save.lock().unwrap() = Some(ErrorCode::DiskInsufficientSpace);

    let res = h
        .app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-a.test/dl".to_owned(),
                final_url: Some("https://cdn-b.test/f.bin".to_owned()),
                referrer: Some("https://origin-a.test/page".to_owned()),
                user_agent: None,
                cookies: Some(SecretString::from("sid=SEC_A")),
                authorization: Some(SecretString::from("Bearer TOK_A")),
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: true,
            },
            trace,
        )
        .await;
    assert_eq!(res.unwrap_err().code(), ErrorCode::DiskInsufficientSpace);

    // 1. Probe to `cdn-b.test` MUST NOT transmit `origin-a.test` cookies or authorization!
    let probe = h.byte_source.seen_probes.lock().unwrap().pop().unwrap();
    assert_eq!(probe.url, "https://cdn-b.test/f.bin");
    assert!(
        probe.cookies.is_none(),
        "C1-087 LEAK: origin-a cookies sent to cross-origin final_url cdn-b.test"
    );
    assert!(
        probe.authorization.is_none(),
        "C1-087 LEAK: origin-a authorization sent to cross-origin final_url cdn-b.test"
    );

    // 2. Original SecretStore credentials MUST remain 100% intact on DB save failure!
    let still_stored = h
        .secrets
        .load(dl.id(), trace)
        .await
        .unwrap()
        .expect("original secrets must survive failed DB commit");
    assert_eq!(
        still_stored.cookies().unwrap().expose_secret(),
        "sid=ORIG_SECRET_A"
    );
    assert_eq!(
        still_stored.pinned_origin().as_str(),
        "https://origin-a.test:443"
    );
}

#[tokio::test]
async fn c1_087_same_origin_redirect_to_cdn_without_new_creds_retains_existing_secrets() {
    let h = R1T10Harness::new("c1-087-retain-creds");
    let trace = h.clock.next_trace_id();
    let dl = h.seed_partial_download(
        "https://origin-a.test/files/archive.bin?sig=v1",
        128 * 1024,
        64 * 1024,
        "paused",
        trace,
    );
    let orig_creds = OriginPinnedCredentials::new(
        "https://origin-a.test/files/archive.bin",
        Some(SecretString::from("sid=KEEP_ME")),
        None,
    )
    .unwrap();
    h.secrets.store(dl.id(), &orig_creds, trace).await.unwrap();

    // Candidate URL is still on `origin-a.test`, redirecting to `cdn-b.test` during probe,
    // with no replacement cookies passed (manual paste).
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: Some("https://cdn-b.test/blob.bin".to_owned()),
        total_size: Some(128 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(),
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
        delay: Duration::ZERO,
    });

    let _ = h
        .app
        .apply_manual_link_refresh(
            dl.id(),
            "https://origin-a.test/files/archive.bin?sig=v2".to_owned(),
            trace,
        )
        .await
        .unwrap();

    let kept =
        h.secrets.load(dl.id(), trace).await.unwrap().expect(
            "C1-087: same-origin redirect to CDN must retain existing origin-a credentials",
        );
    assert_eq!(kept.cookies().unwrap().expose_secret(), "sid=KEEP_ME");
    assert_eq!(kept.pinned_origin().as_str(), "https://origin-a.test:443");
}

#[tokio::test]
async fn c1_087_secret_store_failure_rolls_back_sqlite_download_state() {
    let h = R1T10Harness::new("c1-087-secret-rollback");
    let trace = h.clock.next_trace_id();
    let dl = h.seed_partial_download(
        "https://origin-a.test/old.bin",
        128 * 1024,
        64 * 1024,
        "paused",
        trace,
    );
    let orig_creds = OriginPinnedCredentials::new(
        "https://origin-a.test/old.bin",
        Some(SecretString::from("sid=OLD")),
        None,
    )
    .unwrap();
    h.secrets.store(dl.id(), &orig_creds, trace).await.unwrap();
    *h.secrets.fail_next_store.lock().unwrap() = Some(ErrorCode::DbCorruptOrIncompatible);

    let err = h
        .app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-b.test/new.bin".to_owned(),
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=NEW")),
                authorization: None,
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: false,
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::DbCorruptOrIncompatible);

    // SQLite row MUST be rolled back to original `origin-a.test` URL & `Paused` state!
    let rolled_back = h.repo.find(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(rolled_back.resource().url, "https://origin-a.test/old.bin");
    assert_eq!(rolled_back.state().as_slug(), "paused");
    let restored = h
        .secrets
        .load(dl.id(), trace)
        .await
        .unwrap()
        .expect("previous secrets must be restored on secret_store.store failure");
    assert_eq!(restored.cookies().unwrap().expose_secret(), "sid=OLD");
}

// ============================================================================
// C1-088 (W1-T14): Active Reject, Session Guard, Per-Download Mutex, Timeouts & Short Read
// ============================================================================

#[tokio::test]
async fn c1_088_w1_t14_active_reject_short_read_net_lost_per_download_mutex_and_manual_20s_timeout()
{
    let h = R1T10Harness::new("c1-088-w1-t14");
    let trace = h.clock.next_trace_id();
    let dl = h.seed_partial_download(
        "https://cdn.example.com/archive.bin",
        128 * 1024,
        64 * 1024,
        "downloading",
        trace,
    );
    h.engine.active_ids.lock().unwrap().push(dl.id());

    // 1. Active `Downloading` item MUST fail fast with `ErrorCode::SecPolicyViolation`!
    let active_err = h
        .app
        .apply_manual_link_refresh(
            dl.id(),
            "https://cdn.example.com/archive.bin?tok=2".to_owned(),
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(
        active_err.code(),
        ErrorCode::SecPolicyViolation,
        "C1-088: active download must fail with SecPolicyViolation"
    );

    // Pause item and remove from active engine set.
    h.engine.active_ids.lock().unwrap().clear();
    {
        let mut rows = h.repo.rows.lock().unwrap();
        let live = rows.get_mut(&dl.id()).unwrap();
        let _ = live
            .apply(DownloadCommand::Pause, h.clock.now_unix_ms(), trace)
            .unwrap();
    }

    // 2. Plan 1: drops TCP after 12 KiB (< 64 KiB overlap) -> MUST return `NetConnectionLost` (NOT `ResResourceChanged`).
    //    Plan 2: serialized manual refresh succeeds after call 1 releases the per-DownloadId mutex!
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: None,
        total_size: Some(128 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(),
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 12 * 1024]))],
        delay: Duration::from_millis(120),
    });
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: None,
        total_size: Some(128 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(),
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
        delay: Duration::from_millis(60),
    });

    // Fire 2 concurrent manual refreshes on the SAME `download_id`!
    let (res1, res2) = tokio::join!(
        h.app.apply_manual_link_refresh(
            dl.id(),
            "https://cdn.example.com/archive.bin?tok=short".to_owned(),
            trace,
        ),
        async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            h.app
                .apply_manual_link_refresh(
                    dl.id(),
                    "https://cdn.example.com/archive.bin?tok=manual12s".to_owned(),
                    trace,
                )
                .await
        }
    );

    assert_eq!(
        res1.unwrap_err().code(),
        ErrorCode::NetConnectionLost,
        "C1-088: 12 KiB premature EOF must classify as transient NetConnectionLost, NOT ResResourceChanged"
    );
    assert!(
        res2.is_ok(),
        "C1-088: manual refresh taking 12s must succeed under 20s manual timeout after per-download mutex serialization: {res2:?}"
    );
    assert_eq!(
        h.byte_source.max_concurrent.load(Ordering::SeqCst),
        1,
        "C1-088: per-DownloadId mutex must serialize concurrent refreshes on the same download"
    );
    assert_eq!(LINK_REFRESH_MANUAL_TIMEOUT, Duration::from_secs(20));
    assert_eq!(LINK_REFRESH_AUTO_TIMEOUT, Duration::from_secs(8));
}

#[tokio::test]
async fn c1_088_ipc_candidate_requires_armed_monotonic_session_and_rejects_poisoned_headers() {
    let h = R1T10Harness::new("c1-088-session-and-headers");
    let trace = h.clock.next_trace_id();
    let dl = h.seed_partial_download(
        "https://cdn.example.com/archive.bin",
        128 * 1024,
        64 * 1024,
        "needs_attention",
        trace,
    );

    // 1. Unarmed IPC candidate MUST be rejected without probing or mutating state!
    let unarmed = h
        .app
        .submit_ipc_link_refresh_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://cdn.example.com/archive.bin?tok=unarmed".to_owned(),
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: true,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(!unarmed.accepted, "C1-088: unarmed IPC candidate must fail");
    assert!(unarmed.fallback_to_browser);
    assert!(h.byte_source.seen_probes.lock().unwrap().is_empty());

    // 2. Arm session, jump wall clock BACKWARD by -1 hour, advance monotonic clock +10 min -> MUST expire!
    let _ = h.app.begin_link_refresh(dl.id(), trace).await.unwrap();
    assert!(h.app.active_link_refresh_session(dl.id()).await.is_some());
    h.clock.set_unix_ms(h.clock.now_unix_ms() - 3_600_000);
    h.clock
        .advance_ms(u64::try_from(LINK_REFRESH_SESSION_TTL_MS).unwrap());
    assert!(
        h.app.active_link_refresh_session(dl.id()).await.is_none(),
        "C1-088: session TTL must use monotonic clock (immune to backward wall-clock jump)"
    );

    // 3. Poisoned CRLF / smuggled Cookie header MUST be rejected with SecPolicyViolation!
    let mut poisoned = BTreeMap::new();
    poisoned.insert("X-Test".to_owned(), "good\r\nEvil: injected".to_owned());
    let crlf_err = h
        .app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://cdn.example.com/archive.bin?tok=crlf".to_owned(),
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: poisoned,
                top_level_site: None,
                is_browser_candidate: false,
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(crlf_err.code(), ErrorCode::SecPolicyViolation);
}

// ============================================================================
// C1-089 (W1-T15): PersistenceActor-Routed Queue/Priority, Protect `main`, Atomic `delete_queue`
// ============================================================================

#[tokio::test]
async fn c1_089_w1_t15_queue_priority_preserves_segments_blocks_disabling_main_and_atomic_delete() {
    let h = R1T10Harness::new("c1-089-w1-t15");
    let trace = h.clock.next_trace_id();

    // Create custom queue `"night"`.
    let q_night = QueueId::new("night").unwrap();
    let _ = h
        .app
        .upsert_queue(
            UpsertQueueCommand {
                id: q_night.clone(),
                name: "Night Queue".to_owned(),
                max_parallel: 2,
                speed_limit_bps: Some(SafeJsUint::from(1_000_000_u32)),
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::None,
            },
            trace,
        )
        .await
        .unwrap();

    // 1. Attempting to disable `"main"` queue MUST fail with `ErrorCode::SecPolicyViolation`!
    let disable_main_err = h
        .app
        .upsert_queue(
            UpsertQueueCommand {
                id: QueueId::main_queue(),
                name: "Main Queue".to_owned(),
                max_parallel: 3,
                speed_limit_bps: None,
                enabled: false,
                schedule: None,
                post_action: PostCompleteAction::None,
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(
        disable_main_err.code(),
        ErrorCode::SecPolicyViolation,
        "C1-089: disabling default `main` queue must return SecPolicyViolation"
    );

    // 2. While active download commits [0..4 MiB] in PersistenceActor concurrently with
    //    `set_download_priority(High)` and `assign_download_queue("night")`,
    //    `SegmentMap` MUST NOT be clobbered (zero direct `download_repo.save` overwrite)!
    let dl = h.seed_partial_download(
        "https://cdn.example.com/big.iso",
        16 * 1024 * 1024,
        0,
        "downloading",
        trace,
    );
    let saves_before = h.repo.save_calls.load(Ordering::SeqCst);
    *h.repo.on_find_inject_progress.lock().unwrap() =
        Some((dl.id(), ByteRange::new(0, 4 * 1024 * 1024, trace).unwrap()));

    let prio_dto = h
        .app
        .set_download_priority(dl.id(), Priority::High, trace)
        .await
        .unwrap();
    assert_eq!(prio_dto.priority, Priority::High);

    let queue_dto = h
        .app
        .assign_download_queue(dl.id(), q_night.clone(), trace)
        .await
        .unwrap();
    assert_eq!(queue_dto.queue_id, q_night);

    assert_eq!(
        h.repo.save_calls.load(Ordering::SeqCst),
        saves_before,
        "C1-089: queue/priority edits must NOT call full download_repo.save() overwriting live checkpoints"
    );
    let persisted = h.repo.find(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(
        persisted.downloaded_bytes(),
        4 * 1024 * 1024,
        "C1-089: live [0..4 MiB] SegmentMap checkpoint MUST survive concurrent priority/queue updates"
    );
    assert_eq!(persisted.priority(), Priority::High);
    assert_eq!(persisted.queue_id(), &q_night);

    // 3. Failed SQLite `delete_queue("night")` MUST leave engine scheduler & rate limiter intact!
    *h.queue_repo.fail_next_delete.lock().unwrap() = Some(ErrorCode::DbCorruptOrIncompatible);
    let limits_before = h.engine.queue_speed_limits.lock().unwrap().len();
    let del_err = h.app.delete_queue(&q_night, trace).await.unwrap_err();
    assert_eq!(del_err.code(), ErrorCode::DbCorruptOrIncompatible);
    assert!(
        h.engine.removed_queues.lock().unwrap().is_empty(),
        "C1-089: failed DB delete_queue must NOT remove queue from MultiQueueScheduler"
    );
    assert_eq!(
        h.engine.queue_speed_limits.lock().unwrap().len(),
        limits_before,
        "C1-089: failed DB delete_queue must NOT clear queue rate limit"
    );
}

// ============================================================================
// C1-090 (W1-R3-10): Audio `Music/` Routing, `save_dir` Traversal/UNC Guard & Repo Tracking
// ============================================================================

#[tokio::test]
async fn c1_090_w1_r3_10_audio_routes_to_music_rejects_unc_traversal_and_persists_download_row() {
    let h = R1T10Harness::new("c1-090-w1-r3-10");
    let trace = h.clock.next_trace_id();
    let media_url = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
    let origin = OriginKey::from_url(media_url).unwrap();

    // 1. Audio formats (`MediaFormatChoice::AudioOnlyOpus` / `Mp3Best`) with empty `save_dir` route to `Music/` (NOT `Video/` or root)
    //    AND persist a first-class `Download` row in `DownloadRepository` PRIOR to `media_engine.dispatch`!
    for fmt_id in [
        MediaFormatChoice::AudioOnlyOpus.to_format_id(),
        MediaFormatChoice::Mp3Best.to_format_id(),
    ] {
        let ack = h
            .app
            .dispatch_media_download(
                MediaDownloadDispatchCommand {
                    page_url: Some(media_url.to_owned()),
                    media_url: media_url.to_owned(),
                    origin_key: origin.clone(),
                    format_id: fmt_id.clone(),
                    subtitle_langs: Vec::new(),
                    referrer: None,
                    user_agent: None,
                    cookies: None,
                    top_level_site: None,
                    is_playlist: false,
                    title: Some(format!("Track {fmt_id}")),
                    media_kind: Some(MediaSourceKind::Youtube),
                    save_dir: PathBuf::new(),
                },
                trace,
            )
            .await
            .unwrap();
        assert!(ack.accepted);
    }

    let dispatched = h.media.dispatched.lock().unwrap().clone();
    assert_eq!(dispatched.len(), 2);
    for cmd in &dispatched {
        assert_eq!(
            cmd.save_dir,
            h.dir.0.join("Music"),
            "C1-090: audio format `{}` must route to Music/ subfolder, got {}",
            cmd.format_id,
            cmd.save_dir.display()
        );
    }
    let repo_counts = h.media.repo_count_at_dispatch.lock().unwrap().clone();
    assert_eq!(
        repo_counts,
        vec![1, 2],
        "C1-090: first-class Download row MUST be persisted in DownloadRepository BEFORE media_engine.dispatch"
    );
    {
        let rows = h.repo.rows.lock().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.values()
                .all(|d| d.category_id() == &CategoryId::audio())
        );
    }

    // 2. UNC and `..` traversal `save_dir` MUST fail closed with `ErrorCode::SecPolicyViolation`!
    for bad_dir in [r"\\evil-smb\share", r"..\..\Windows"] {
        let err = h
            .app
            .dispatch_media_download(
                MediaDownloadDispatchCommand {
                    page_url: None,
                    media_url: media_url.to_owned(),
                    origin_key: origin.clone(),
                    format_id: "best".to_owned(),
                    subtitle_langs: Vec::new(),
                    referrer: None,
                    user_agent: None,
                    cookies: None,
                    top_level_site: None,
                    is_playlist: false,
                    title: Some("Evil".to_owned()),
                    media_kind: Some(MediaSourceKind::Youtube),
                    save_dir: PathBuf::from(bad_dir),
                },
                trace,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "C1-090: save_dir `{bad_dir}` must fail closed with SecPolicyViolation"
        );
    }

    // 3. Engine dispatch failure rolls back the newly persisted Download row (zero orphan)!
    *h.media.fail_next_dispatch.lock().unwrap() = Some(ErrorCode::NetConnectionLost);
    let fail_err = h
        .app
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                media_url: media_url.to_owned(),
                origin_key: origin,
                format_id: "1080p".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: Some("Rollback".to_owned()),
                media_kind: Some(MediaSourceKind::Youtube),
                save_dir: PathBuf::new(),
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(fail_err.code(), ErrorCode::NetConnectionLost);
    assert_eq!(
        h.repo.rows.lock().unwrap().len(),
        2,
        "C1-090: failed media dispatch must roll back Download row"
    );
}

// ============================================================================
// C1-091 & C1-092 (W1-T16): Clipboard Case Sensitivity, Post-Dedupe LRU, Monotonic TTL & No Scan
// ============================================================================

struct DynamicDupChecker {
    blocked: Mutex<Vec<String>>,
}

impl DynamicDupChecker {
    fn new(urls: &[&str]) -> Self {
        Self {
            blocked: Mutex::new(urls.iter().map(|s| (*s).to_owned()).collect()),
        }
    }
    fn clear(&self) {
        self.blocked.lock().unwrap().clear();
    }
}

#[async_trait]
impl ClipboardDuplicateChecker for DynamicDupChecker {
    async fn is_active_queued_or_staged(&self, url: &str, _trace_id: TraceId) -> bool {
        self.blocked.lock().unwrap().iter().any(|u| u == url)
    }
}

#[tokio::test]
async fn c1_091_w1_t16_case_sensitive_path_post_dedupe_lru_monotonic_ttl_and_zero_list_all_scan() {
    let h = R1T10Harness::new("c1-091-w1-t16");
    let trace = h.clock.next_trace_id();

    // 1. Seed an active download `https://cdn.example.com/FileA.zip`.
    let _ = h.seed_partial_download(
        "https://cdn.example.com/FileA.zip",
        128 * 1024,
        0,
        "downloading",
        trace,
    );

    // `ApplicationService::is_active_queued_or_staged` MUST NOT call full-table `list_all()`,
    // MUST match `FileA.zip`, and MUST NOT falsely match case-distinct `filea.zip`!
    let list_all_before = h.repo.list_all_calls.load(Ordering::SeqCst);
    assert!(
        h.app
            .is_active_queued_or_staged("https://CDN.EXAMPLE.COM:443/FileA.zip#frag", trace)
            .await,
        "C1-091: normalized scheme/host/port/fragment match should detect active FileA.zip"
    );
    assert!(
        !h.app
            .is_active_queued_or_staged("https://cdn.example.com/filea.zip", trace)
            .await,
        "C1-091: case-distinct path `filea.zip` MUST NOT falsely deduplicate against `FileA.zip`"
    );
    assert_eq!(
        h.repo.list_all_calls.load(Ordering::SeqCst),
        list_all_before,
        "C1-091/C1-092: is_active_queued_or_staged must use indexed repo lookup, NOT list_all()"
    );

    // 2. ClipboardMonitor:
    //    - Case-distinct paths `FileA.zip` vs `filea.zip` MUST both emit!
    //    - Staged URL MUST NOT poison LRU so cancelling staged and re-copying re-emits!
    //    - Backward wall-clock jump MUST NOT break 120s monotonic TTL!
    let platform = Arc::new(SpyPlatform::new(1, None));
    let dup = Arc::new(DynamicDupChecker::new(&[
        "https://cdn.example.com/staged-cancel.zip",
    ]));
    let mut monitor = ClipboardMonitor::new(
        Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
        Arc::new(AppConfig::default()),
        Arc::clone(&h.bus) as Arc<dyn EventBus>,
        Arc::clone(&h.clock) as Arc<dyn Clock>,
        Arc::clone(&dup) as Arc<dyn ClipboardDuplicateChecker>,
    );

    // Staged URL skipped WITHOUT poisoning LRU -> clear staged -> re-copy MUST emit!
    platform.set_clipboard(Some("https://cdn.example.com/staged-cancel.zip"));
    assert!(monitor.poll_once().await.is_none());
    dup.clear();
    platform.set_clipboard(Some("https://cdn.example.com/staged-cancel.zip"));
    assert!(
        monitor.poll_once().await.is_some(),
        "C1-091: staged duplicate must NOT poison LRU; cancelling & re-copying must emit"
    );

    // Case-distinct path check
    platform.set_clipboard(Some("https://cdn.example.com/FileA.zip"));
    assert!(monitor.poll_once().await.is_some());
    platform.set_clipboard(Some("https://cdn.example.com/filea.zip"));
    assert!(
        monitor.poll_once().await.is_some(),
        "C1-091: case-distinct path `filea.zip` must not collide with `FileA.zip`"
    );

    // Backward wall-clock jump (-1h) MUST NOT stall 120s monotonic TTL expiry!
    h.clock.set_unix_ms(h.clock.now_unix_ms() - 3_600_000);
    h.clock
        .advance_ms(u64::try_from(CLIPBOARD_DEDUPE_TTL_MS).unwrap() + 1);
    platform.set_clipboard(Some("https://cdn.example.com/FileA.zip"));
    assert!(
        monitor.poll_once().await.is_some(),
        "C1-091: monotonic TTL must expire after 120s despite backward wall-clock jump"
    );
}

#[tokio::test]
async fn c1_091_clipboard_adversarial_payloads_bounded_lru_shutdown_and_zero_secret_leakage() {
    let log_buf = SharedLogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log_buf.clone())
        .finish();
    let platform = Arc::new(SpyPlatform::new(1, None));
    let (cfg_tx, _) = watch::channel(Arc::new(AppConfig::default()));
    let (bus_tx, _rx) = broadcast::channel(64);
    let bus = Arc::new(MemEventBus(bus_tx));
    let clock = Arc::new(FakeClock::new(1_765_000_000_000));
    let dup = Arc::new(DynamicDupChecker::new(&[]));

    let mut monitor = ClipboardMonitor::new(
        Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
        Arc::new(AppConfig::default()),
        Arc::clone(&bus) as Arc<dyn EventBus>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&dup) as Arc<dyn ClipboardDuplicateChecker>,
    );

    let guard = tracing::subscriber::set_default(subscriber);

    // Oversized (> 8 KiB), multi-line, binary/CTL, forbidden scheme, and credential-bearing URLs
    let huge = format!("https://cdn.example.com/{}.zip", "a".repeat(16 * 1024));
    for hostile in [
        huge.as_str(),
        "https://cdn.example.com/a.zip\nhttps://cdn.example.com/b.zip",
        "https://cdn.example.com/a.zip\0evil",
        "file:///C:/Windows/System32/cmd.exe",
        "javascript:alert(1)",
        "https://user:SUPER_PASS_77@cdn.example.com/file.zip",
        "https://127.0.0.1/secret.zip",
    ] {
        platform.set_clipboard(Some(hostile));
        assert!(
            monitor.poll_once().await.is_none(),
            "hostile clipboard payload must be ignored: len={}",
            hostile.len()
        );
    }

    // Valid signed URL: DTO display_url and Debug MUST redact query secrets!
    platform.set_clipboard(Some(
        "https://cdn.example.com/release.iso?token=RAW_SECRET_TOKEN_XYZ&auth=BEARER_ZZZ",
    ));
    let dto = monitor.poll_once().await.unwrap();
    assert!(!dto.auto_start());
    assert!(!dto.display_url().contains("RAW_SECRET_TOKEN_XYZ"));
    assert!(!dto.display_url().contains("BEARER_ZZZ"));
    let dbg_str = format!("{dto:?}");
    assert!(!dbg_str.contains("RAW_SECRET_TOKEN_XYZ"));
    assert!(!dbg_str.contains("BEARER_ZZZ"));

    // Flood beyond LRU capacity to ensure bounded memory
    for i in 0..(CLIPBOARD_DEDUPE_CAPACITY + 20) {
        platform.set_clipboard(Some(&format!("https://cdn.example.com/burst-{i}.zip")));
        let _ = monitor.poll_once().await;
    }
    drop(guard);

    let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains("SUPER_PASS_77"));
    assert!(!logs.contains("RAW_SECRET_TOKEN_XYZ"));
    assert!(!logs.contains("BEARER_ZZZ"));

    // Clean cancellation shutdown with zero orphan tasks
    let cancel = CancellationToken::new();
    let handle = spawn_clipboard_monitor_with_interval(
        Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
        Arc::new(MemConfigPort(cfg_tx)),
        bus,
        clock,
        dup,
        Duration::from_millis(10),
        cancel.clone(),
    );
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("clipboard task must exit cleanly on CancellationToken")
        .unwrap();
}

#[tokio::test]
async fn c1_090_media_detected_validates_urls_and_sanitizes_title() {
    let h = R1T10Harness::new("c1-090-media-detected");
    let trace = h.clock.next_trace_id();
    let mut rx = h.bus.subscribe();

    let bad = h.app.record_media_detected(
        MediaDetectedNoticeDto {
            page_url: "https://example.com".to_owned(),
            media_url: "javascript:alert(1)".to_owned(),
            title: "bad".to_owned(),
            mime_type: "video/mp4".to_owned(),
            media_kind: Some(MediaSourceKind::Direct),
            size_bytes: None,
            tab_id: Some(1),
        },
        trace,
    );
    assert_eq!(bad.unwrap_err().code(), ErrorCode::SecPolicyViolation);

    h.app
        .record_media_detected(
            MediaDetectedNoticeDto {
                page_url: "https://example.com/watch".to_owned(),
                media_url: "https://cdn.example.com/video.m3u8".to_owned(),
                title: "../../evil\u{202E}name.mp4".to_owned(),
                mime_type: "application/vnd.apple.mpegurl".to_owned(),
                media_kind: Some(MediaSourceKind::Hls),
                size_bytes: None,
                tab_id: Some(7),
            },
            trace,
        )
        .unwrap();
    let ev = rx.try_recv().unwrap();
    let AppEvent::MediaDetected(notice) = ev else {
        panic!("expected MediaDetected");
    };
    assert!(!notice.title.contains(".."));
    assert!(!notice.title.contains('\u{202E}'));

    // Also verify staged URL duplicate check does not falsely collide on case-distinct paths.
    let _preview = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: "https://cdn.example.com/StagedCase.zip".to_owned(),
                ..PrepareAddInput::default()
            },
            trace,
        )
        .await
        .unwrap();
    assert!(
        h.app
            .is_active_queued_or_staged("https://cdn.example.com/StagedCase.zip", trace)
            .await
    );
    assert!(
        !h.app
            .is_active_queued_or_staged("https://cdn.example.com/stagedcase.zip", trace)
            .await,
        "C1-091: staged URL check must preserve path case"
    );
    let _ = AtomicBool::new(false);
}

#[tokio::test(flavor = "current_thread")]
async fn c1_091_clipboard_poll_offloads_to_spawn_blocking_and_retries_transient_lock_busy() {
    struct BlockingBusyPlatform {
        calls: AtomicUsize,
    }
    #[async_trait]
    impl PlatformIntegration for BlockingBusyPlatform {
        fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-TEST".to_owned())
        }
        fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(DummySleep))
        }
        async fn apply_motw_and_av_scan(
            &self,
            _f: &Path,
            _u: &str,
            _r: Option<&str>,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn register_native_hosts(
            &self,
            _b: &Path,
            _e: &[String],
            _t: TraceId,
        ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
            Ok(Vec::new())
        }
        fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
            Vec::new()
        }
        fn is_internet_available(&self) -> bool {
            true
        }
        fn is_metered_connection(&self) -> bool {
            false
        }
        fn request_system_sleep(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_system_shutdown(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_app_exit(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn free_disk_bytes(&self, _d: &Path, _t: TraceId) -> Option<u64> {
            None
        }
        fn pick_folder(&self, _d: Option<&Path>, _t: TraceId) -> AppResult<Option<PathBuf>> {
            Ok(None)
        }
        fn reveal_in_file_manager(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_file_safely(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_url_in_browser(&self, _u: &str, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn enforce_owner_only_dir_acl(&self, _d: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn verify_open_file_handle(
            &self,
            _f: &std::fs::File,
            anchor: &Path,
            _t: TraceId,
        ) -> AppResult<PathBuf> {
            Ok(anchor.to_path_buf())
        }
        fn bind_pid_to_kill_on_close_job(
            &self,
            _pid: u32,
            _t: TraceId,
        ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
            struct NoopJob;
            impl vortex_application::ChildJobGuard for NoopJob {}
            Ok(Box::new(NoopJob))
        }
        fn clipboard_sequence_number(&self) -> u32 {
            42
        }
        fn read_clipboard_unprotected_text(&self, _m: usize) -> Option<SecretString> {
            None
        }
        fn poll_clipboard_if_changed(
            &self,
            _last_seq: Option<u32>,
            _max_utf16_units: usize,
        ) -> ClipboardPollOutcome {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return ClipboardPollOutcome::Read { seq: 1, text: None };
            }
            if n == 1 {
                // Simulate 80ms blocking Win32 OpenClipboard contention on spawn_blocking thread!
                std::thread::sleep(Duration::from_millis(80));
                return ClipboardPollOutcome::TransientLockBusy { current_seq: 42 };
            }
            ClipboardPollOutcome::Read {
                seq: 42,
                text: Some(SecretString::from("https://cdn.example.com/AfterLock.zip")),
            }
        }
    }

    let platform = Arc::new(BlockingBusyPlatform {
        calls: AtomicUsize::new(0),
    });
    let (bus_tx, _rx) = broadcast::channel(16);
    let clock = Arc::new(FakeClock::new(1_765_000_000_000));
    let dup = Arc::new(DynamicDupChecker::new(&[]));
    let mut monitor = ClipboardMonitor::new(
        Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
        Arc::new(AppConfig::default()),
        Arc::new(MemEventBus(bus_tx)),
        clock,
        dup,
    );

    // Heartbeat task on current_thread runtime must keep ticking during the 80ms blocking Win32 poll!
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&ticks);
    let stop = CancellationToken::new();
    let stop_bg = stop.clone();
    let hb = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_millis(10));
        loop {
            tokio::select! {
                () = stop_bg.cancelled() => break,
                _ = iv.tick() => { ticks_bg.fetch_add(1, Ordering::SeqCst); }
            }
        }
    });

    assert!(monitor.poll_once().await.is_none());
    stop.cancel();
    hb.await.unwrap();
    assert!(
        ticks.load(Ordering::SeqCst) >= 3,
        "C1-091: blocking clipboard poll must execute on spawn_blocking without stalling Tokio current_thread"
    );

    let detected = monitor
        .poll_once()
        .await
        .expect("seq 42 must retry cleanly after TransientLockBusy");
    assert_eq!(
        detected.display_url(),
        "https://cdn.example.com/AfterLock.zip"
    );
}

#[tokio::test]
async fn c1_087_c1_088_link_refresh_boundary_cases_shrunk_size_byte_mismatch_nonzero_window_and_engine_rollback()
 {
    let h = R1T10Harness::new("c1-087-088-boundaries");
    let trace = h.clock.next_trace_id();
    let now = h.clock.now_unix_ms();

    // 1. Partial download with non-zero widest window [1 MiB, 1 MiB + 128 KiB)
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::from_clock(h.clock.as_ref()),
        resource: Resource::new("https://origin-a.test/blob.iso".to_owned()),
        url_redacted: "https://origin-a.test/blob.iso".to_owned(),
        save_dir: h.dir.0.clone(),
        file_name: "blob.iso".to_owned(),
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
                total_size: Some(2 * 1024 * 1024),
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: Some("https://origin-a.test/blob.iso".to_owned()),
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            now,
            trace,
        )
        .unwrap();
    let _ = dl
        .apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(1024 * 1024, 1024 * 1024 + 128 * 1024, trace).unwrap(),
                speed_fast_bps: 100_000.0,
                speed_slow_bps: 100_000.0,
                eta_secs: Some(1),
            },
            now,
            trace,
        )
        .unwrap();
    let _ = dl.apply(DownloadCommand::Pause, now, trace).unwrap();
    h.repo.rows.lock().unwrap().insert(dl.id(), dl.clone());

    // 1a. Tampered/shrunk total_size -> ResResourceChanged
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: None,
        total_size: Some(1024 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(),
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
        delay: Duration::ZERO,
    });
    let shrunk_err = h
        .app
        .apply_manual_link_refresh(
            dl.id(),
            "https://origin-a.test/blob.iso?sig=shrunk".to_owned(),
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(shrunk_err.code(), ErrorCode::ResResourceChanged);

    // 1b. Full-length byte mismatch on non-zero window -> ResResourceChanged + cross-origin redirect strips range creds!
    *h.byte_source.range_body.lock().unwrap() = vec![0x99_u8; 64 * 1024];
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: Some("https://cdn-other.test/blob.iso".to_owned()),
        total_size: Some(2 * 1024 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(), // missing/weak validators OK if bytes match, fail if bytes differ
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
        delay: Duration::ZERO,
    });
    let mismatch_err = h
        .app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-a.test/blob.iso?sig=diff".to_owned(),
                final_url: None,
                referrer: Some("https://origin-a.test/ref".to_owned()),
                user_agent: None,
                cookies: Some(SecretString::from("sid=ORIGIN_A_ONLY")),
                authorization: Some(SecretString::from("Bearer ORIGIN_A_TOK")),
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: false,
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch_err.code(), ErrorCode::ResResourceChanged);
    let (range_req, range) = h.byte_source.seen_ranges.lock().unwrap().pop().unwrap();
    assert_eq!(range.start(), 1024 * 1024);
    assert_eq!(range.len(), 64 * 1024);
    assert!(range_req.cookies.is_none());
    assert!(range_req.authorization.is_none());
    assert!(range_req.referrer.is_none());

    // 1c. Engine start_download failure rolls back BOTH SecretStore AND SQLite state!
    *h.byte_source.range_body.lock().unwrap() = vec![0x5A_u8; 64 * 1024];
    let orig_creds = OriginPinnedCredentials::new(
        "https://origin-a.test/blob.iso",
        Some(SecretString::from("sid=BEFORE_ENGINE_FAIL")),
        None,
    )
    .unwrap();
    h.secrets.store(dl.id(), &orig_creds, trace).await.unwrap();
    h.byte_source.push_plan(ProbePlan::Immediate {
        final_url: None,
        total_size: Some(2 * 1024 * 1024),
        supports_range: true,
        validators: ResumeValidators::default(),
        body: vec![Ok(Bytes::from(vec![0x5A_u8; 64 * 1024]))],
        delay: Duration::ZERO,
    });
    *h.engine.fail_next_start.lock().unwrap() = Some(ErrorCode::BugInternalIsolated);
    let eng_err = h
        .app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-c.test/blob.iso".to_owned(),
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=NEW_C")),
                authorization: None,
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: false,
            },
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(eng_err.code(), ErrorCode::BugInternalIsolated);
    assert_eq!(
        h.repo
            .find(dl.id(), trace)
            .await
            .unwrap()
            .unwrap()
            .resource()
            .url,
        "https://origin-a.test/blob.iso"
    );
    assert_eq!(
        h.secrets
            .load(dl.id(), trace)
            .await
            .unwrap()
            .unwrap()
            .cookies()
            .unwrap()
            .expose_secret(),
        "sid=BEFORE_ENGINE_FAIL"
    );
}
