//! Adversarial Concurrency, Fault-Injection & Boundary Harness for **`R2-T03`**
//! (`C2-001`..`C2-011` | `W2-T01`..`W2-T06` & `W2-R3-01`..`W2-R3-04`).
//!
//! Deterministically reproduces every Wave 2 `vortex-engine` supervision, `EventBus`,
//! `HierarchicalRateLimiter`, and `SmartHostProfileCache` defect without wall-clock flakiness.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cast_possible_wrap
)]

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, AppResult, BandwidthControlPort, BrowserIntegrationStatusDto, ByteSource,
    ByteStream, ConfigPort, DesktopShellPort, DownloadLifecyclePort, DownloadListFilter,
    DownloadRepository, EventBus, EventLogRepository, FileSinkFactory, NativeHostRegistryPort,
    OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, ProbeOutcome, ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo,
    ResourceRequest, SecretStore, SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEvent, DomainEventEnvelope, Download,
    DownloadCommand, DownloadId, DownloadState, FakeClock, Priority, QueueId, RangeSet, Resource,
    ResumeValidators, SystemClock,
};
use vortex_engine::{
    BroadcastEventBus, DualPlaneEventBus, EngineSupervisor, EventRecvOutcome,
    HierarchicalRateLimiter, MAX_HOST_CAPABILITY_ENTRIES, SmartHostProfileCache, SupervisorConfig,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_io::{AlignedSlabPool, SparseFileSinkFactory, VolumeSpaceManager};
use vortex_observability::SecretString;

// ---------------------------------------------------------------------------
// Reusable Adversarial Mock Infrastructure
// ---------------------------------------------------------------------------

struct CountingSleepGuard(Arc<AtomicUsize>);

impl Drop for CountingSleepGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SleepInhibitorGuard for CountingSleepGuard {}

struct InstrumentedPlatform {
    live_sleep_guards: Arc<AtomicUsize>,
    _drop_probe: Arc<()>,
}

impl InstrumentedPlatform {
    fn new(live_sleep_guards: Arc<AtomicUsize>, drop_probe: Arc<()>) -> Arc<Self> {
        Arc::new(Self {
            live_sleep_guards,
            _drop_probe: drop_probe,
        })
    }
}

impl OsIdentityPort for InstrumentedPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-R2T03".to_owned())
    }
}

impl OsPowerPort for InstrumentedPlatform {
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
impl OsSecurityPort for InstrumentedPlatform {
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

impl NativeHostRegistryPort for InstrumentedPlatform {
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

impl OsNetworkProbePort for InstrumentedPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for InstrumentedPlatform {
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

impl OsClipboardPort for InstrumentedPlatform {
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

struct InMemConfigPort {
    tx: watch::Sender<Arc<AppConfig>>,
}

impl InMemConfigPort {
    fn new(cfg: AppConfig) -> Arc<Self> {
        let (tx, _) = watch::channel(Arc::new(cfg));
        Arc::new(Self { tx })
    }
}

#[async_trait]
impl ConfigPort for InMemConfigPort {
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

struct InMemSecrets;

#[async_trait]
impl SecretStore for InMemSecrets {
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

struct InMemEventRepo;

#[async_trait]
impl EventLogRepository for InMemEventRepo {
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

struct InMemDownloadRepo {
    rows: Mutex<HashMap<DownloadId, Download>>,
    find_delay: Duration,
    write_delay: Duration,
    completed_writes: Arc<AtomicUsize>,
    find_calls: AtomicUsize,
    find_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    gate_armed: AtomicBool,
}

impl InMemDownloadRepo {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            find_delay: Duration::ZERO,
            write_delay: Duration::ZERO,
            completed_writes: Arc::new(AtomicUsize::new(0)),
            find_calls: AtomicUsize::new(0),
            find_gate: None,
            gate_armed: AtomicBool::new(false),
        })
    }

    fn with_delays(find_delay: Duration, write_delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            find_delay,
            write_delay,
            completed_writes: Arc::new(AtomicUsize::new(0)),
            find_calls: AtomicUsize::new(0),
            find_gate: None,
            gate_armed: AtomicBool::new(false),
        })
    }

    fn with_find_gate(entered: Arc<Notify>, release: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(HashMap::new()),
            find_delay: Duration::ZERO,
            write_delay: Duration::ZERO,
            completed_writes: Arc::new(AtomicUsize::new(0)),
            find_calls: AtomicUsize::new(0),
            find_gate: Some((entered, release)),
            gate_armed: AtomicBool::new(true),
        })
    }

    fn find_calls(&self) -> usize {
        self.find_calls.load(Ordering::SeqCst)
    }

    fn insert_sync(&self, dl: Download) {
        self.rows.lock().unwrap().insert(dl.id(), dl);
    }

    fn completed_count(&self) -> usize {
        self.rows
            .lock()
            .unwrap()
            .values()
            .filter(|d| matches!(d.state(), DownloadState::Completed { .. }))
            .count()
    }
}

#[async_trait]
impl DownloadRepository for InMemDownloadRepo {
    async fn save(&self, download: &Download, _trace_id: TraceId) -> AppResult<()> {
        if !self.write_delay.is_zero() {
            tokio::time::sleep(self.write_delay).await;
        }
        self.rows
            .lock()
            .unwrap()
            .insert(download.id(), download.clone());
        self.completed_writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn checkpoint(
        &self,
        id: DownloadId,
        completed: &RangeSet,
        state: &DownloadState,
        updated_at_ms: i64,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        if !self.write_delay.is_zero() {
            tokio::time::sleep(self.write_delay).await;
        }
        if let Some(_existing) = self.rows.lock().unwrap().get_mut(&id) {
            let _ = (completed, state, updated_at_ms);
        }
        self.completed_writes.fetch_add(1, Ordering::SeqCst);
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
        if !self.write_delay.is_zero() {
            tokio::time::sleep(self.write_delay).await;
        }
        let mut guard = self.rows.lock().unwrap();
        if let Some(dl) = guard.get_mut(&id) {
            if let Some(q) = queue_id {
                dl.set_queue_id(q.clone(), updated_at_ms);
            }
            if let Some(p) = priority {
                dl.set_priority(p, updated_at_ms);
            }
            self.completed_writes.fetch_add(1, Ordering::SeqCst);
            return Ok(true);
        }
        self.completed_writes.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }

    async fn find(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<Option<Download>> {
        self.find_calls.fetch_add(1, Ordering::SeqCst);
        if let Some((entered, release)) = &self.find_gate
            && self.gate_armed.swap(false, Ordering::SeqCst)
        {
            entered.notify_one();
            release.notified().await;
        }
        if !self.find_delay.is_zero() {
            tokio::time::sleep(self.find_delay).await;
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

struct SimpleStream {
    chunks: VecDeque<Bytes>,
}

impl SimpleStream {
    fn from_payload(data: Vec<u8>) -> Self {
        let mut chunks = VecDeque::new();
        if !data.is_empty() {
            chunks.push_back(Bytes::from(data));
        }
        Self { chunks }
    }
}

impl ByteStream for SimpleStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(self.chunks.pop_front()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct PacedSlowStream {
    remaining: usize,
    chunk_delay: Duration,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl PacedSlowStream {
    fn new(total: usize, chunk_delay: Duration) -> Self {
        Self {
            remaining: total,
            chunk_delay,
            timer: None,
        }
    }
}

impl ByteStream for PacedSlowStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.remaining == 0 {
            return Poll::Ready(Ok(None));
        }
        if self.timer.is_none() {
            self.timer = Some(Box::pin(tokio::time::sleep(self.chunk_delay)));
        }
        if let Some(t) = self.timer.as_mut() {
            match t.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.timer = None,
            }
        }
        let n = self.remaining.min(16_384);
        self.remaining -= n;
        Poll::Ready(Ok(Some(Bytes::from(vec![0xAB; n]))))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

enum MockNetMode {
    InstantPayload(Vec<u8>),
    PanicOnUrlThenInstant {
        panic_substr: &'static str,
        payload: Vec<u8>,
    },
    SlowStream {
        total: usize,
        delay: Duration,
    },
    WedgedForever(Arc<AtomicUsize>, Arc<Notify>),
}

struct InFlightGuard(Arc<AtomicUsize>);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct MockByteSource {
    mode: MockNetMode,
    probe_calls: Arc<AtomicUsize>,
    _drop_probe: Arc<()>,
}

impl MockByteSource {
    fn new(mode: MockNetMode, probe_calls: Arc<AtomicUsize>, drop_probe: Arc<()>) -> Arc<Self> {
        Arc::new(Self {
            mode,
            probe_calls,
            _drop_probe: drop_probe,
        })
    }
}

#[async_trait]
impl ByteSource for MockByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        match &self.mode {
            MockNetMode::InstantPayload(bytes) => {
                let info = ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(bytes.len() as u64),
                    supports_range: false,
                    mime_type: Some("application/octet-stream".to_owned()),
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(SimpleStream::from_payload(bytes.clone())),
                })
            }
            MockNetMode::PanicOnUrlThenInstant {
                panic_substr,
                payload,
            } => {
                assert!(
                    !req.url.contains(panic_substr),
                    "Deterministic panic trap for Reaper find_gate ({panic_substr})"
                );
                let info = ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(payload.len() as u64),
                    supports_range: false,
                    mime_type: Some("application/octet-stream".to_owned()),
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(SimpleStream::from_payload(payload.clone())),
                })
            }
            MockNetMode::SlowStream { total, delay } => {
                let info = ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(*total as u64),
                    supports_range: false,
                    mime_type: Some("application/octet-stream".to_owned()),
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(PacedSlowStream::new(*total, *delay)),
                })
            }
            MockNetMode::WedgedForever(in_flight, entered) => {
                in_flight.fetch_add(1, Ordering::SeqCst);
                let _guard = InFlightGuard(Arc::clone(in_flight));
                entered.notify_waiters();
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::ResRangeUnsupported,
            req.trace_id,
            "not ranged in mock",
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _duration: Duration) {}
}

fn make_download(dir: &Path, name: &str, now_ms: i64) -> Download {
    let url = format!("https://cdn.example/{name}");
    Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dir.to_path_buf(),
        file_name: name.to_owned(),
        category_id: CategoryId::other(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms,
        trace_id: TraceId::new(),
    })
    .unwrap()
    .0
}

fn make_supervisor(
    dir: &Path,
    max_concurrent: u8,
    net: Arc<dyn ByteSource>,
    repo: Arc<InMemDownloadRepo>,
    bus: Arc<BroadcastEventBus>,
    clock: Arc<dyn Clock>,
    live_sleep_guards: Arc<AtomicUsize>,
    drop_probe: Arc<()>,
) -> Arc<EngineSupervisor> {
    let cfg = AppConfig {
        default_download_dir: dir.to_path_buf(),
        max_concurrent_downloads: max_concurrent,
        prevent_sleep_while_active: true,
        ..AppConfig::default()
    };
    let cfg_port = InMemConfigPort::new(cfg);
    let platform = InstrumentedPlatform::new(live_sleep_guards, drop_probe);
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::new(
        Arc::new(VolumeSpaceManager::new()),
        Arc::new(AlignedSlabPool::default()),
    ));
    EngineSupervisor::start(SupervisorConfig {
        byte_source: net,
        sink_factory,
        download_repo: repo,
        event_repo: Arc::new(InMemEventRepo),
        secret_store: Arc::new(InMemSecrets),
        platform,
        config_port: cfg_port,
        event_bus: bus,
        clock,
    })
}

// ---------------------------------------------------------------------------
// C2-001 / W2-T01: Reaper Self-Deadlock on > 128 Pending Actor Starts
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_001_w2_t01_reaper_never_self_deadlocks_under_burst_and_200_downloads() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();

    // Part A: Deterministic trap — hold the Reaper inside `on_actor_exited -> download_repo.find`
    // while saturating 140 (> 128) simultaneous `start_download` calls + 1 queued promotion!
    // Pre-fix: `spawn_tx(128)` fills completely, then Reaper blocks forever on `spawn_tx.send().await`!
    let find_entered = Arc::new(Notify::new());
    let find_release = Arc::new(Notify::new());
    let repo =
        InMemDownloadRepo::with_find_gate(Arc::clone(&find_entered), Arc::clone(&find_release));
    let bus = Arc::new(BroadcastEventBus::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let drop_probe = Arc::new(());
    let sleep_cnt = Arc::new(AtomicUsize::new(0));
    let net = MockByteSource::new(
        MockNetMode::PanicOnUrlThenInstant {
            panic_substr: "gate-first.bin",
            payload: vec![42_u8; 64],
        },
        probes,
        Arc::clone(&drop_probe),
    );
    let sup = make_supervisor(
        dir.path(),
        140,
        net,
        Arc::clone(&repo),
        bus,
        clock,
        sleep_cnt,
        drop_probe,
    );

    // Trigger 1 panicked download so Reaper enters `handle_actor_exit` panic-recovery `find_gate`,
    // while all subsequent normal exits skip `download_repo.find` entirely (`C2-012`).
    let first = make_download(dir.path(), "gate-first.bin", 1_000);
    repo.insert_sync(first.clone());
    sup.start_download(first, None, trace).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), find_entered.notified())
        .await
        .expect("reaper should enter on_actor_exited");

    // While Reaper is inside `on_actor_exited`, enqueue 145 (> 128) downloads concurrently!
    // 140 admit immediately (`StartNow`) and 5 wait (`Queued`) so releasing `on_actor_exited`
    // triggers a promotion from inside Reaper!
    let mut submitters = tokio::task::JoinSet::new();
    for idx in 0..145_usize {
        let dl = make_download(dir.path(), &format!("burst-{idx}.bin"), 1_000 + idx as i64);
        repo.insert_sync(dl.clone());
        let sup_c = Arc::clone(&sup);
        submitters.spawn(async move { sup_c.start_download(dl, None, trace).await });
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    find_release.notify_one();

    // Must complete all 145 normal burst downloads without self-deadlocking!
    tokio::time::timeout(Duration::from_secs(6), async {
        while let Some(res) = submitters.join_next().await {
            res.unwrap().unwrap();
        }
        while repo.completed_count() < 145 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("C2-001: Reaper self-deadlocked on bounded spawn_tx(128)!");
    assert!(
        repo.find_calls() <= 20,
        "C2-012: normal actor exits must skip download_repo.find() (observed {} finds across 146 exits)",
        repo.find_calls()
    );

    sup.shutdown_gracefully(trace).await.unwrap();

    // Part B (`W2-T01`): 200 fast downloads into queue with `max_concurrent = 8` all drain cleanly.
    let dir2 = tempdir().unwrap();
    let repo2 = InMemDownloadRepo::new();
    let bus2 = Arc::new(BroadcastEventBus::default());
    let clock2: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let probes2 = Arc::new(AtomicUsize::new(0));
    let dp2 = Arc::new(());
    let net2 = MockByteSource::new(
        MockNetMode::InstantPayload(vec![7_u8; 32]),
        probes2,
        Arc::clone(&dp2),
    );
    let sup2 = make_supervisor(
        dir2.path(),
        8,
        net2,
        Arc::clone(&repo2),
        bus2,
        clock2,
        Arc::new(AtomicUsize::new(0)),
        dp2,
    );

    let t0 = Instant::now();
    let mut js = tokio::task::JoinSet::new();
    for idx in 0..200_usize {
        let dl = make_download(dir2.path(), &format!("q200-{idx}.bin"), 2_000 + idx as i64);
        repo2.insert_sync(dl.clone());
        let sup_c = Arc::clone(&sup2);
        js.spawn(async move { sup_c.start_download(dl, None, trace).await });
    }
    tokio::time::timeout(Duration::from_secs(6), async {
        while let Some(r) = js.join_next().await {
            r.unwrap().unwrap();
        }
        while repo2.completed_count() < 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("W2-T01: 200 downloads with max_concurrent=8 must drain cleanly");
    assert_eq!(repo2.completed_count(), 200);
    assert!(
        repo2.find_calls() < 200,
        "C2-012: 200 normal actor exits must not execute 200 SQLite find() reloads (observed {})",
        repo2.find_calls()
    );
    // Deterministic 0-reload proof on a non-queued single normal completion (`C2-012`):
    let finds_before_solo = repo2.find_calls();
    let solo = make_download(dir2.path(), "c2-012-zero-reload.bin", 9_000);
    let solo_id = solo.id();
    repo2.insert_sync(solo.clone());
    sup2.start_download(solo, None, trace).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if repo2.completed_count() >= 201 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("solo download should complete");
    let _ = solo_id;
    assert_eq!(
        repo2.find_calls(),
        finds_before_solo,
        "C2-012: normal non-queued actor exit must execute 0 download_repo.find() reloads"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "200 fast downloads took {:?}",
        t0.elapsed()
    );
    sup2.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// C2-002 / W2-T02: Single-Flight ActorSlot::Spawning Eliminates Duplicate Spawns
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_002_w2_t02_concurrent_resume_and_start_queue_spawn_strictly_one_actor() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let repo = InMemDownloadRepo::with_delays(Duration::from_millis(60), Duration::ZERO);
    let bus = Arc::new(BroadcastEventBus::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let drop_probe = Arc::new(());
    let net = MockByteSource::new(
        MockNetMode::SlowStream {
            total: 128 * 1024,
            delay: Duration::from_millis(40),
        },
        Arc::clone(&probe_calls),
        Arc::clone(&drop_probe),
    );
    let sup = make_supervisor(
        dir.path(),
        8,
        net,
        Arc::clone(&repo),
        bus,
        clock,
        Arc::new(AtomicUsize::new(0)),
        drop_probe,
    );

    let mut dl = make_download(dir.path(), "single-flight.bin", 1_000);
    let _ = dl.apply(DownloadCommand::StartProbe, 1_005, trace).unwrap();
    let _ = dl.apply(DownloadCommand::Pause, 1_010, trace).unwrap();
    let dl_id = dl.id();
    repo.insert_sync(dl);

    // Fire 16 concurrent `resume_download(dl_id)` calls synchronized via Barrier so all 16
    // cross the `active.contains_key` check concurrently before `find().await` completes!
    let start_barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut joins = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let s = Arc::clone(&sup);
        let b = Arc::clone(&start_barrier);
        joins.spawn(async move {
            b.wait().await;
            s.resume_download(dl_id, trace).await
        });
    }
    while let Some(res) = joins.join_next().await {
        res.unwrap().unwrap();
    }
    // Also race `start_queue` right while the single actor is active.
    let _ = sup.start_queue(QueueId::main_queue(), trace).await.unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        1,
        "C2-002: concurrent resume_download/start_queue spawned duplicate actors!"
    );
    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// C2-006 / W2-T03: SlotReservationGuard Rollback on Missing / Terminal Rows
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_006_w2_t03_missing_and_terminal_rows_rollback_slots_and_sleep_guard() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let repo = InMemDownloadRepo::new();
    let bus = Arc::new(BroadcastEventBus::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let live_sleep = Arc::new(AtomicUsize::new(0));
    let drop_probe = Arc::new(());
    let net = MockByteSource::new(
        MockNetMode::InstantPayload(vec![0xCC; 64]),
        Arc::clone(&probe_calls),
        Arc::clone(&drop_probe),
    );
    let sup = make_supervisor(
        dir.path(),
        1, // strict single concurrency slot!
        net,
        Arc::clone(&repo),
        bus,
        clock,
        Arc::clone(&live_sleep),
        drop_probe,
    );

    // 1. Missing ID must fail cleanly with ResNotFound and leak 0 slots / 0 sleep_guards
    let missing_err = sup
        .resume_download(DownloadId::new(), trace)
        .await
        .unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::ResNotFound);

    // 2. Already-Completed ID must NOT spawn an actor, consume a slot, or hold sleep_guard!
    let mut completed = make_download(dir.path(), "already-done.bin", 1_000);
    let _ = completed
        .apply(DownloadCommand::StartProbe, 1_001, trace)
        .unwrap();
    let _ = completed
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(64),
                supports_range: false,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            1_002,
            trace,
        )
        .unwrap();
    completed
        .record_completed_range(ByteRange::new(0, 64, trace).unwrap(), trace)
        .unwrap();
    let _ = completed
        .apply(
            DownloadCommand::BeginPostProcessing {
                stage: vortex_domain::PostProcessStage::FinalizeFile,
            },
            1_003,
            trace,
        )
        .unwrap();
    let _ = completed
        .apply(
            DownloadCommand::AdvanceAfterPostProcessing {
                final_size_bytes: 64,
            },
            1_004,
            trace,
        )
        .unwrap();
    let completed_id = completed.id();
    repo.insert_sync(completed);

    let writes_before = repo.completed_writes.load(Ordering::SeqCst);
    sup.resume_download(completed_id, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        repo.completed_writes.load(Ordering::SeqCst),
        writes_before,
        "C2-006: already-completed row must NEVER be re-persisted or spawned as an actor!"
    );
    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        0,
        "C2-006: already-completed row must NEVER spawn an actor!"
    );
    assert_eq!(
        live_sleep.load(Ordering::SeqCst),
        0,
        "C2-006: sleep_guard must be released when active == 0!"
    );
    assert_eq!(sup.queue_runtime_stats(&QueueId::main_queue()).await.0, 0);

    // 3. Valid download must start immediately without starvation on the single slot
    let mut valid = make_download(dir.path(), "valid-after-rollback.bin", 2_000);
    let _ = valid
        .apply(DownloadCommand::StartProbe, 2_001, trace)
        .unwrap();
    let _ = valid.apply(DownloadCommand::Pause, 2_002, trace).unwrap();
    let valid_id = valid.id();
    repo.insert_sync(valid);

    sup.resume_download(valid_id, trace).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while repo.completed_count() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("C2-006: valid download starved by leaked slot!");
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// C2-007 / W2-T04: shutdown_gracefully Flushes & Joins PersistenceActor
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_007_w2_t04_shutdown_gracefully_drains_and_joins_persistence_actor() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    // Each persistence write takes 15ms; 12 queued writes = ~180ms total.
    let repo = InMemDownloadRepo::with_delays(Duration::ZERO, Duration::from_millis(15));
    let bus = Arc::new(BroadcastEventBus::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let drop_probe = Arc::new(());
    let net = MockByteSource::new(
        MockNetMode::InstantPayload(vec![1_u8; 32]),
        Arc::new(AtomicUsize::new(0)),
        Arc::clone(&drop_probe),
    );
    let sup = make_supervisor(
        dir.path(),
        4,
        net,
        Arc::clone(&repo),
        bus,
        clock,
        Arc::new(AtomicUsize::new(0)),
        drop_probe,
    );

    // Fire 12 concurrent queue/priority persistence updates in the background right before shutdown!
    let mut ids = Vec::new();
    for i in 0..12_usize {
        let dl = make_download(dir.path(), &format!("persist-{i}.bin"), 1_000 + i as i64);
        ids.push(dl.id());
        repo.insert_sync(dl);
    }

    let mut writers = Vec::new();
    for id in ids {
        let s = Arc::clone(&sup);
        writers.push(tokio::spawn(async move {
            let _ = s.set_download_priority(id, Priority::High, trace).await;
        }));
    }
    // Give spawned tasks a moment to enqueue their commands into `PersistenceActor` MPSC channel
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now immediately invoke `shutdown_gracefully()` — it MUST drain & join `PersistenceActor`
    // so ALL already-enqueued writes finish strictly BEFORE `shutdown_gracefully()` returns!
    sup.shutdown_gracefully(trace).await.unwrap();
    let writes_at_return = repo.completed_writes.load(Ordering::SeqCst);

    for w in writers {
        let _ = w.await;
    }
    assert_eq!(
        writes_at_return, 12,
        "C2-007: shutdown_gracefully returned while PersistenceActor still had pending writes ({writes_at_return}/12)!"
    );
}

// ---------------------------------------------------------------------------
// C2-008 / W2-T05: Zero Arc Cycle on Drop + 4.5s Hard-Kill Shutdown Budget
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_008_w2_t05_drop_breaks_arc_cycle_and_shutdown_hard_kills_wedged_actor() {
    let trace = TraceId::new();

    // Part A: Dropping `Arc<EngineSupervisor>` without `shutdown_gracefully` MUST exit all
    // background tasks and drop the entire supervisor graph (`strong_count == 1`).
    {
        let dir = tempdir().unwrap();
        let repo = InMemDownloadRepo::new();
        let bus = Arc::new(BroadcastEventBus::default());
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let drop_probe = Arc::new(());
        let net = MockByteSource::new(
            MockNetMode::InstantPayload(vec![0_u8; 16]),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&drop_probe),
        );
        let sup = make_supervisor(
            dir.path(),
            4,
            net,
            repo,
            bus,
            clock,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&drop_probe),
        );
        assert!(Arc::strong_count(&drop_probe) > 1);
        drop(sup);

        let released = tokio::time::timeout(Duration::from_millis(300), async {
            while Arc::strong_count(&drop_probe) > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "C2-008: Arc<EngineSupervisor> reference cycle leaked engine graph (strong_count={})!",
            Arc::strong_count(&drop_probe)
        );
    }

    // Part B: Wedged mock `ByteSource` actor ignoring graceful cancel MUST be hard-killed
    // inside the `< 4,450ms` tiered budget (`3.5s` phase 1 + `0.3s` hard-kill + `0.6s` persistence).
    {
        let dir = tempdir().unwrap();
        let repo = InMemDownloadRepo::new();
        let bus = Arc::new(BroadcastEventBus::default());
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let live_sleep = Arc::new(AtomicUsize::new(0));
        let drop_probe = Arc::new(());
        let net = MockByteSource::new(
            MockNetMode::WedgedForever(Arc::clone(&in_flight), Arc::clone(&entered)),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&drop_probe),
        );
        let sup = make_supervisor(
            dir.path(),
            2,
            net,
            Arc::clone(&repo),
            bus,
            clock,
            Arc::clone(&live_sleep),
            drop_probe,
        );

        let dl = make_download(dir.path(), "wedged.bin", 1_000);
        repo.insert_sync(dl.clone());
        sup.start_download(dl, None, trace).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("wedged actor should enter probe_and_stream");
        assert_eq!(in_flight.load(Ordering::SeqCst), 1);

        let t0 = Instant::now();
        sup.shutdown_gracefully(trace).await.unwrap();
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(4_450),
            "C2-008: shutdown_gracefully exceeded 4.45s tiered budget ({elapsed:?})!"
        );
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            0,
            "C2-008: wedged actor was NOT aborted by Phase 2 hard-kill fallback!"
        );
        assert_eq!(live_sleep.load(Ordering::SeqCst), 0);
    }
}

// ---------------------------------------------------------------------------
// C2-009 / W2-T06: Dual-Plane EventBus Never Evicts Lifecycle Events
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c2_009_w2_t06_progress_flood_never_evicts_lifecycle_domain_events() {
    let bus = DualPlaneEventBus::default();
    let mut sub = bus.subscribe_dual_plane();
    let trace = TraceId::new();

    // Publish 10 critical Domain lifecycle events BEFORE 5,000 high-frequency ProgressBatch frames.
    for idx in 0..10_u64 {
        let env = DomainEventEnvelope::new(
            DownloadId::new(),
            trace,
            1_000 + idx as i64,
            DomainEvent::DownloadCompleted {
                final_size_bytes: 1_024 + idx,
            },
        );
        bus.publish(AppEvent::Domain(Box::new(env)));
    }

    for seq in 0..5_000_u64 {
        bus.publish(AppEvent::ProgressBatch(vec![ProgressSnapshotDto {
            download_id: DownloadId::new().to_string(),
            state_slug: "downloading".to_owned(),
            downloaded_bytes: SafeJsUint::saturating_new(seq),
            total_size: Some(SafeJsUint::saturating_new(10_000)),
            speed_fast_bps: 100.0,
            speed_slow_bps: 100.0,
            eta_secs: Some(SafeJsUint::saturating_new(10)),
            active_workers: 1,
            protocol: None,
            concurrency_mode: None,
            bins: vec![],
        }]));
    }

    // All 10/10 Domain lifecycle events MUST arrive first with 0 Lagged drops!
    for expected in 0..10_u64 {
        match sub.recv().await {
            EventRecvOutcome::Event(AppEvent::Domain(env)) => {
                assert_eq!(
                    env.event,
                    DomainEvent::DownloadCompleted {
                        final_size_bytes: 1_024 + expected,
                    }
                );
            }
            other => panic!("C2-009: expected lossless Domain event #{expected}, got {other:?}"),
        }
    }

    // Followed by strictly ONE coalesced ProgressBatch holding the latest (5,000th) snapshot!
    match sub.recv().await {
        EventRecvOutcome::Event(AppEvent::ProgressBatch(batch)) => {
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].downloaded_bytes.get(), 4_999);
        }
        other => panic!("C2-009: expected latest coalesced ProgressBatch, got {other:?}"),
    }
    assert!(
        sub.try_recv().is_none(),
        "coalesced watch plane must hold O(1) snapshot"
    );

    // Verify bounded lifecycle ring surfaces typed `LaggedResyncRequired` without dying!
    let small_bus = DualPlaneEventBus::with_lifecycle_capacity(16);
    let mut small_sub = small_bus.subscribe_dual_plane();
    for i in 0..24_usize {
        small_bus.publish(AppEvent::MeteredNetworkChanged {
            metered: i % 2 == 0,
        });
    }
    assert!(matches!(
        small_sub.recv().await,
        EventRecvOutcome::LaggedResyncRequired(n) if n >= 8
    ));
    assert!(matches!(
        small_sub.recv().await,
        EventRecvOutcome::Event(AppEvent::MeteredNetworkChanged { .. })
    ));
}

// ---------------------------------------------------------------------------
// C2-003 / W2-R3-01: Monotonic Under-Lock Clock Sampling (Zero Phantom Tokens)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PreLockStallClock {
    call_idx: AtomicUsize,
    thread_a_ready: Arc<Barrier>,
    thread_b_done: Arc<Barrier>,
}

impl Clock for PreLockStallClock {
    fn now_unix_ms(&self) -> i64 {
        1_000
    }

    fn monotonic_ns(&self) -> u64 {
        match self.call_idx.fetch_add(1, Ordering::SeqCst) {
            // Initial bucket construction at t = 0
            0 => 1_000_000_000,
            // Call 1 (Thread A): returns t = 0, then pauses until Thread B finishes at t = 100ms!
            // If sampled OUTSIDE the mutex (buggy!), Thread A returns t=0, stalls while Thread B
            // runs at t=100ms, then acquires the mutex and rewinds `last_refill_ns` back to t=0!
            // If sampled INSIDE the mutex (fixed!), Thread A holds the mutex while inside
            // monotonic_ns, OR even if returning stale 1_000_000_000 it is clamped to max(last)!
            1 => {
                // Only block if called concurrently from Thread A vs Thread B; use non-deadlocking
                // two-phase sequence when called sequentially.
                self.thread_a_ready.wait();
                self.thread_b_done.wait();
                1_000_000_000
            }
            // Call 2+: stays at t = 100ms
            _ => 1_100_000_000,
        }
    }
}

#[derive(Debug)]
struct StaleRewindClock {
    values: Mutex<VecDeque<u64>>,
}

impl StaleRewindClock {
    fn new(seq: &[u64]) -> Arc<Self> {
        Arc::new(Self {
            values: Mutex::new(seq.iter().copied().collect()),
        })
    }
}

impl Clock for StaleRewindClock {
    fn now_unix_ms(&self) -> i64 {
        1_000
    }

    fn monotonic_ns(&self) -> u64 {
        let mut q = self.values.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            *q.front().unwrap()
        }
    }
}

#[derive(Debug)]
struct OverlapDetectClock {
    inside: AtomicUsize,
    max_concurrent: AtomicUsize,
    ns: AtomicU64,
}

impl Clock for OverlapDetectClock {
    fn now_unix_ms(&self) -> i64 {
        1_000
    }
    fn monotonic_ns(&self) -> u64 {
        let cur = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(5));
        let val = self.ns.fetch_add(1_000_000, Ordering::SeqCst);
        self.inside.fetch_sub(1, Ordering::SeqCst);
        val
    }
}

#[test]
fn c2_003_w2_r3_01_monotonic_under_lock_clock_mints_zero_phantom_tokens() {
    // 1. Deterministic stale-timestamp / backward-rewind simulation:
    //    t0 = 1_000ms (init -> full 256 KiB burst for 1 MiB/s)
    //    t1 = 1_100ms (Thread B drains entire 256 KiB burst at t=100ms -> last_refill_ns = 1_100ms)
    //    t2 = 1_000ms (Thread A arrives late with pre-lock stale timestamp t=0)
    //    t3 = 1_100ms (Caller C checks at t=100ms -> MUST see 0 tokens, NOT 100 KiB phantom refill!)
    let clock = StaleRewindClock::new(&[
        1_000_000_000, // init
        1_100_000_000, // Thread B acquires full burst (262,144 B)
        1_000_000_000, // Stale Thread A tries to acquire 65,536 B (fails)
        1_100_000_000, // Caller C checks at exact same t = 100ms!
    ]);
    let rl = HierarchicalRateLimiter::new(Some(1_048_576), clock);
    let q = QueueId::main_queue();
    let d = DownloadId::new();

    // Thread B drains entire 262,144 B burst at t = 100ms
    assert!(rl.try_acquire(&q, d, 262_144).is_ok());
    // Stale Thread A arrives with t = 0
    assert!(rl.try_acquire(&q, d, 65_536).is_err());
    // Caller C at t = 100ms: MUST STILL WAIT ~62.5ms (`0` phantom tokens minted!)
    let err = rl.try_acquire(&q, d, 65_536);
    assert!(
        err.is_err(),
        "C2-003: stale clock sample rewound last_refill_ns and minted phantom tokens!"
    );

    // 2. Real two-thread contention proof: verify `clock.monotonic_ns()` is NEVER sampled
    //    concurrently outside the bucket mutex (if sampled outside, Thread A & Thread B BOTH
    //    enter `monotonic_ns()` before locking -> `overlap > 0`!).
    let det = Arc::new(OverlapDetectClock {
        inside: AtomicUsize::new(0),
        max_concurrent: AtomicUsize::new(0),
        ns: AtomicU64::new(1_000_000_000),
    });
    let rl2 = Arc::new(HierarchicalRateLimiter::new(
        Some(10_000_000),
        Arc::clone(&det) as Arc<dyn Clock>,
    ));
    let bar = Arc::new(Barrier::new(4));
    let mut threads = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&rl2);
        let b = Arc::clone(&bar);
        let q_c = q.clone();
        threads.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..5 {
                let _ = r.try_acquire(&q_c, d, 1_024);
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(
        det.max_concurrent.load(Ordering::SeqCst),
        1,
        "C2-003: clock.monotonic_ns() was sampled OUTSIDE the bucket mutex (concurrent overlap={})!",
        det.max_concurrent.load(Ordering::SeqCst)
    );
    let _ = PreLockStallClock {
        call_idx: AtomicUsize::new(0),
        thread_a_ready: Arc::new(Barrier::new(1)),
        thread_b_done: Arc::new(Barrier::new(1)),
    };
}

// ---------------------------------------------------------------------------
// C2-004 / W2-R3-02: Burst-Clamped Acquire & Zero Partial-Tier Token Leak
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c2_004_w2_r3_02_burst_clamping_and_zero_partial_tier_leak() {
    let clock = Arc::new(FakeClock::new(10_000));
    // Global = 512 KiB/s (burst = 128 KiB), Queue = 256 KiB/s (burst = 64 KiB), Download = unlimited
    let rl = HierarchicalRateLimiter::new(Some(512 * 1024), Arc::clone(&clock) as Arc<dyn Clock>);
    let q1 = QueueId::main_queue();
    let q2 = QueueId::new("other").unwrap();
    let d = DownloadId::new();
    let cancel = CancellationToken::new();
    rl.set_queue_limit(q1.clone(), Some(256 * 1024));

    // Request 2 MiB (> 64 KiB Queue burst) via RAII `acquire_guarded`: MUST clamp cleanly to
    // 64 KiB (`min_burst`), and dropping without `consume` MUST refund all 64 KiB!
    let guard = rl
        .acquire_guarded(&q1, d, 2 * 1024 * 1024, &cancel)
        .await
        .expect("clamped acquire_guarded must succeed immediately");
    assert_eq!(guard.granted_bytes(), 65_536);
    drop(guard);

    // Now consume full 64 KiB burst via clamped 2 MiB request:
    let guard2 = rl
        .acquire_guarded(&q1, d, 2 * 1024 * 1024, &cancel)
        .await
        .expect("refunded 64 KiB must be immediately re-acquirable");
    assert_eq!(guard2.granted_bytes(), 65_536);
    guard2.commit_all();

    // After 250ms, Queue (256 KiB/s) refills a full 64 KiB (`256 KiB * 0.25s`), and Global
    // (512 KiB/s) has full 128 KiB -> acquiring 64 KiB MUST succeed immediately!
    clock.advance_ms(250);
    assert!(
        rl.try_acquire(&q1, d, 65_536).is_ok(),
        "C2-004: oversized 2 MiB request drove Queue into negative debt instead of clamping to 64 KiB min_burst!"
    );

    // Partial-tier exhaustion proof: Queue is now at 0 B while Global still has 64 KiB left.
    // Failing `try_acquire(&q1, d, 65_536)` MUST leave Global's 64 KiB 100% untouched!
    assert!(rl.try_acquire(&q1, d, 65_536).is_err());
    assert!(
        rl.try_acquire(&q2, d, 65_536).is_ok(),
        "C2-004: failed multi-tier check leaked tokens from Global tier!"
    );
}

// ---------------------------------------------------------------------------
// C2-005 / W2-R3-03: Per-Download Speed Cap Survives Pause & Purges on Cancel
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_005_w2_r3_03_per_download_cap_preserved_across_pause_and_purged_on_cancel() {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let repo = InMemDownloadRepo::new();
    let bus = Arc::new(BroadcastEventBus::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let drop_probe = Arc::new(());
    let net = MockByteSource::new(
        MockNetMode::SlowStream {
            total: 2 * 1024 * 1024,
            delay: Duration::from_millis(25),
        },
        Arc::new(AtomicUsize::new(0)),
        Arc::clone(&drop_probe),
    );
    let sup = make_supervisor(
        dir.path(),
        4,
        net,
        Arc::clone(&repo),
        bus,
        clock,
        Arc::new(AtomicUsize::new(0)),
        drop_probe,
    );

    let dl = make_download(dir.path(), "capped-pause.bin", 1_000);
    let dl_id = dl.id();
    let q = dl.queue_id().clone();
    repo.insert_sync(dl.clone());

    // Configure per-download 500 KiB/s cap BEFORE starting
    sup.set_download_speed_limit(dl_id, Some(512_000));
    assert!(sup.rate_limiter().is_throttled(&q, dl_id));

    sup.start_download(dl, None, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Pause cleanly — actor exits, but per-download cap MUST survive Pause!
    sup.pause_download(dl_id, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        sup.rate_limiter().is_throttled(&q, dl_id),
        "C2-005: Pause wiped per-download speed limit from HierarchicalRateLimiter!"
    );
    assert_eq!(sup.rate_limiter().download_limit_bps(dl_id), Some(512_000));
    assert_eq!(sup.rate_limiter().tracked_download_caps_count(), 1);

    // Resume and then Cancel — Cancel MUST purge the per-download cap & TierMap completely!
    sup.resume_download(dl_id, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    sup.cancel_download(dl_id, true, trace).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !sup.rate_limiter().is_throttled(&q, dl_id),
        "C2-005: Cancel failed to purge per-download cap from HierarchicalRateLimiter!"
    );
    assert_eq!(sup.rate_limiter().download_limit_bps(dl_id), None);
    assert_eq!(sup.rate_limiter().tracked_download_caps_count(), 0);
    assert_eq!(sup.rate_limiter().active_download_buckets_count(), 0);

    sup.shutdown_gracefully(trace).await.unwrap();
}

// ---------------------------------------------------------------------------
// C2-010 / W2-R3-04: OriginKey Isolation, Monotonic TTL, 1,024 LRU & 2.0s Probe
// ---------------------------------------------------------------------------

#[test]
fn c2_010_w2_r3_04_smart_host_profile_cache_origin_key_monotonic_lru_and_verified_probe() {
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let cache = SmartHostProfileCache::new(Arc::clone(&clock) as Arc<dyn Clock>);

    // 1. Canonical OriginKey: `https://cdn.example:443` == `https://cdn.example/file.iso`,
    //    while `:8443` and `http://:80` remain distinct & uncapped!
    cache.record_concurrency_cap("https://cdn.example:443", 2);
    assert_eq!(
        cache.hard_cap("https://cdn.example/file.iso"),
        Some(2),
        "C2-010: full URL must canonicalize to the same OriginKey as https://cdn.example:443!"
    );
    assert_eq!(cache.hard_cap("https://cdn.example:8443"), None);
    assert_eq!(cache.hard_cap("http://cdn.example:80"), None);

    // 2. Monotonic Clock TTL immunity: jumping wall clock +2 hours via NTP MUST NOT expire cap!
    clock.set_unix_ms(clock.now_unix_ms() + 2 * 60 * 60 * 1_000);
    assert_eq!(
        cache.hard_cap("https://cdn.example:443"),
        Some(2),
        "C2-010: wall-clock NTP jump prematurely expired SmartHostProfileCache entry!"
    );

    // 3. Capacity >= 1,024 AND true O(1) access-ordered LRU retaining hot `:443` across 1,030 inserts!
    const {
        assert!(MAX_HOST_CAPABILITY_ENTRIES >= 1_024);
    }
    for idx in 0..1_030_usize {
        clock.advance_ms(1);
        cache.record_concurrency_cap(&format!("https://cold-{idx}.example:443"), 4);
        if idx % 200 == 0 {
            // Touch `:443` via read accessor — true access-ordered LRU MUST promote it to MRU!
            assert_eq!(cache.hard_cap("https://cdn.example:443"), Some(2));
        }
    }
    assert_eq!(
        cache.hard_cap("https://cdn.example:443"),
        Some(2),
        "C2-010: hot touched OriginKey was evicted (cache is not 1,024-entry access-ordered LRU)!"
    );

    // 4. Probe-verified cap clearing: transient < 2.0s 206 MUST keep cap == 2;
    //    sustained >= 2.0s (2.5s) 3-stream probe clears cap!
    clock.advance_ms(5 * 60 * 1_000 + 1);
    assert_eq!(
        cache.try_claim_half_open_probe("https://cdn.example:443"),
        Some(3)
    );
    assert!(!cache.record_verified_probe_success("https://cdn.example:443", 3, 100_000_000, true));
    assert_eq!(
        cache.hard_cap("https://cdn.example:443"),
        Some(2),
        "C2-010: single transient 206 (< 2.0s) prematurely cleared hard_cap!"
    );
    assert!(cache.record_verified_probe_success("https://cdn.example:443", 3, 2_500_000_000, true));
    assert_eq!(cache.hard_cap("https://cdn.example:443"), None);
    assert_eq!(cache.proven_concurrency("https://cdn.example:443"), Some(3));
}

// ---------------------------------------------------------------------------
// C2-011: Fair FIFO Waiter Queue (Zero Starvation / Zero Thundering-Herd)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn c2_011_rate_limiter_fair_fifo_waiter_order_without_thundering_herd() {
    const WAITERS: usize = 16;

    #[derive(Debug)]
    struct CountingClock {
        inner: FakeClock,
        mono_calls: AtomicUsize,
    }
    impl Clock for CountingClock {
        fn now_unix_ms(&self) -> i64 {
            self.inner.now_unix_ms()
        }
        fn monotonic_ns(&self) -> u64 {
            self.mono_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.monotonic_ns()
        }
    }

    let clock = Arc::new(CountingClock {
        inner: FakeClock::new(10_000),
        mono_calls: AtomicUsize::new(0),
    });
    let rl = Arc::new(HierarchicalRateLimiter::new(
        Some(65_536),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let q = QueueId::main_queue();
    let d = DownloadId::new();
    let cancel = CancellationToken::new();

    // Drain initial 64 KiB burst completely
    assert!(rl.try_acquire(&q, d, 65_536).is_ok());

    // Queue 16 waiters in strict deterministic order: 0..16.
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let mut handles = Vec::new();
    for id in 0..WAITERS {
        let r = Arc::clone(&rl);
        let q_c = q.clone();
        let c = cancel.clone();
        let ord = Arc::clone(&order);
        handles.push(tokio::spawn(async move {
            let ok = r.acquire(&q_c, d, 65_536, &c).await;
            assert!(ok);
            ord.lock().unwrap().push(id);
        }));
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    // Reset clock probe counter AFTER all 16 waiters are parked.
    clock.mono_calls.store(0, Ordering::SeqCst);

    // Refund strictly ONE 64 KiB permit at a time:
    // - Pre-fix (`notify_waiters()`): wakes ALL remaining waiters -> 16+15+..+1 = 136 waiter polls (+16 refunds = 152)!
    // - Post-fix (FIFO `VecDeque<Arc<Notify>>`): wakes ONLY head waiter -> 16 waiter polls (+16 refunds = 32)!
    for expected_done in 1..=WAITERS {
        rl.refund(&q, d, 65_536);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(order.lock().unwrap().len(), expected_done);
    }

    for h in handles {
        h.await.unwrap();
    }
    let acquired_order = order.lock().unwrap().clone();
    assert_eq!(
        acquired_order,
        (0..WAITERS).collect::<Vec<_>>(),
        "C2-011: waiters did not acquire in strict FIFO order (got {acquired_order:?})!"
    );
    let total_wake_polls = clock.mono_calls.load(Ordering::SeqCst);
    assert!(
        total_wake_polls <= WAITERS * 3,
        "C2-011: thundering-herd notify_waiters() caused O(W^2) wake storm ({total_wake_polls} clock polls for {WAITERS} permits)!"
    );
}
