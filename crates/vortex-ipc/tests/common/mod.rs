//! Shared minimal `ApplicationService` test harness for `vortex-ipc` integration suites (`R3-T09`).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::struct_field_names
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::sync::{broadcast, watch};
use vortex_application::{
    AppConfig, AppEvent, AppResult, ApplicationDeps, ApplicationService, BandwidthControlPort,
    BrowserIntegrationStatusDto, ByteSource, ByteStream, CategoryRecord, CategoryRepository,
    ChildJobGuard, ConfigPort, DesktopShellPort, DiagnosticBundleReportDto, DiagnosticsPort,
    DiskInspectionPort, DownloadLifecyclePort, DownloadListFilter, DownloadRepository, EventBus,
    EventLogRepository, HealthStatusDto, LogEntryDto, MediaDownloadDispatchAckDto,
    MediaDownloadDispatchCommand, MediaEnginePort, MediaInspectCommand, MediaInspectResultDto,
    MediaSourceKind, NativeHostRegistryPort, OriginPinnedCredentials, OsClipboardPort,
    OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort, ProbeOutcome,
    ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo, ResourceRequest, SecretStore,
    SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, DomainEventEnvelope, Download, DownloadId, DownloadState,
    HashAlgorithm, Priority, Queue, QueueId, RangeSet, ResumeValidators, SystemClock,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::ExposeSecret;

pub struct RecordingByteSource {
    pub recorded_headers: Mutex<Vec<BTreeMap<String, String>>>,
    pub recorded_cookies_present: Mutex<Vec<bool>>,
    pub recorded_authorization: Mutex<Vec<Option<String>>>,
    pub recorded_urls: Mutex<Vec<String>>,
}

impl RecordingByteSource {
    pub fn new() -> Self {
        Self {
            recorded_headers: Mutex::new(Vec::new()),
            recorded_cookies_present: Mutex::new(Vec::new()),
            recorded_authorization: Mutex::new(Vec::new()),
            recorded_urls: Mutex::new(Vec::new()),
        }
    }
}

struct EmptyStream;

impl ByteStream for EmptyStream {
    fn poll_next_chunk(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<tokio_util::bytes::Bytes>>> {
        std::task::Poll::Ready(Ok(None))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

#[async_trait]
impl ByteSource for RecordingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.recorded_urls.lock().unwrap().push(req.url.clone());
        self.recorded_headers
            .lock()
            .unwrap()
            .push(req.headers.clone());
        self.recorded_cookies_present
            .lock()
            .unwrap()
            .push(req.cookies.is_some());
        self.recorded_authorization.lock().unwrap().push(
            req.authorization
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
        );
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(2_097_152),
                supports_range: true,
                mime_type: Some("application/octet-stream".to_owned()),
                suggested_filename: Some("sample.bin".to_owned()),
                raw_suggested_filename: Some("sample.bin".to_owned()),
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(EmptyStream),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Ok((Box::new(EmptyStream), TransportMetrics::default()))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(
        &self,
        _scheme: &str,
        _ip: std::net::IpAddr,
        _ttl: std::time::Duration,
    ) {
    }
}

pub struct DelayedMediaEngine {
    pub delay: std::time::Duration,
}

#[async_trait]
impl MediaEnginePort for DelayedMediaEngine {
    async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        _trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        Ok(MediaInspectResultDto {
            page_url: cmd.page_url.unwrap_or_else(|| cmd.media_url.clone()),
            media_url: cmd.media_url,
            title: "Demo".to_owned(),
            duration_secs: Some(SafeJsUint::from(60_u32)),
            uploader: None,
            thumbnail_url: None,
            is_playlist: false,
            playlist_count: 0,
            playlist_title: None,
            playlist_entries: Vec::new(),
            options: Vec::new(),
            subtitles: Vec::new(),
            resolved_kind: MediaSourceKind::Direct,
        })
    }

    async fn dispatch_media_download(
        &self,
        cmd: MediaDownloadDispatchCommand,
        _trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        Ok(MediaDownloadDispatchAckDto {
            job_id: TraceId::new().to_string(),
            accepted: true,
            format_id: cmd.format_id,
            title: cmd.title.unwrap_or_else(|| "Demo".to_owned()),
            target_path: None,
        })
    }
}

pub struct TestEventBus {
    tx: broadcast::Sender<AppEvent>,
}

impl TestEventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }
}

impl EventBus for TestEventBus {
    fn publish(&self, event: AppEvent) {
        let _ = self.tx.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.tx.subscribe()
    }
}

pub struct StubDownloadRepo(Mutex<Vec<Download>>);

impl StubDownloadRepo {
    pub fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }
}

#[async_trait]
impl DownloadRepository for StubDownloadRepo {
    async fn save(&self, dl: &Download, _t: TraceId) -> AppResult<()> {
        let mut g = self.0.lock().unwrap();
        if let Some(slot) = g.iter_mut().find(|d| d.id() == dl.id()) {
            *slot = dl.clone();
        } else {
            g.push(dl.clone());
        }
        Ok(())
    }
    async fn checkpoint(
        &self,
        _id: DownloadId,
        _c: &RangeSet,
        _s: &DownloadState,
        _u: i64,
        _t: TraceId,
    ) -> AppResult<()> {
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
        _id: DownloadId,
        _q: Option<&QueueId>,
        _p: Option<Priority>,
        _u: i64,
        _t: TraceId,
    ) -> AppResult<bool> {
        Ok(false)
    }
    async fn find(&self, id: DownloadId, _t: TraceId) -> AppResult<Option<Download>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.id() == id)
            .cloned())
    }
    async fn exists_non_terminal_with_url(&self, _url: &str, _t: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn find_active_or_completed_by_normalized_url(
        &self,
        _url: &str,
        _name: Option<&str>,
        _t: TraceId,
    ) -> AppResult<Option<Download>> {
        Ok(None)
    }
    async fn list_filtered_page(
        &self,
        _f: &DownloadListFilter,
        _t: TraceId,
    ) -> AppResult<Vec<Download>> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<bool> {
        let mut g = self.0.lock().unwrap();
        let before = g.len();
        g.retain(|d| d.id() != id);
        Ok(g.len() < before)
    }
    fn quarantined_count(&self) -> u64 {
        0
    }
}

struct StubCategoryRepo;

#[async_trait]
impl CategoryRepository for StubCategoryRepo {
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

struct StubEventRepo;

#[async_trait]
impl EventLogRepository for StubEventRepo {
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

struct StubSecretStore;

#[async_trait]
impl SecretStore for StubSecretStore {
    async fn store(
        &self,
        _id: DownloadId,
        _c: &OriginPinnedCredentials,
        _t: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn load(
        &self,
        _id: DownloadId,
        _t: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(None)
    }
    async fn delete(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
}

struct StubConfigPort(watch::Sender<Arc<AppConfig>>);

#[async_trait]
impl ConfigPort for StubConfigPort {
    fn current(&self) -> Arc<AppConfig> {
        self.0.borrow().clone()
    }
    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.0.subscribe()
    }
    async fn update(&self, new_cfg: AppConfig, trace_id: TraceId) -> AppResult<Arc<AppConfig>> {
        new_cfg.validate(trace_id)?;
        let arc = Arc::new(new_cfg);
        let _ = self.0.send(Arc::clone(&arc));
        Ok(arc)
    }
}

pub struct StubEngine {
    pub started: Mutex<Vec<DownloadId>>,
}

impl StubEngine {
    pub fn new() -> Self {
        Self {
            started: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl DownloadLifecyclePort for StubEngine {
    async fn start_download(
        &self,
        dl: Download,
        _p: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        _t: TraceId,
    ) -> AppResult<()> {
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
        Vec::new()
    }
    async fn shutdown_gracefully(&self, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
}

impl BandwidthControlPort for StubEngine {
    fn set_download_speed_limit(&self, _id: DownloadId, _l: Option<u64>) {}
    fn set_queue_speed_limit(&self, _q: QueueId, _l: Option<u64>) {}
}

#[async_trait]
impl QueueSchedulingPort for StubEngine {
    async fn sync_queue(&self, _q: Queue, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn remove_queue(&self, _q: QueueId, _t: TraceId) -> AppResult<()> {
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
        _id: DownloadId,
        _q: QueueId,
        _t: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn set_download_priority(
        &self,
        _id: DownloadId,
        _p: Priority,
        _t: TraceId,
    ) -> AppResult<()> {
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
}

#[async_trait]
impl DiskInspectionPort for StubEngine {
    async fn compute_file_hash(
        &self,
        _p: &Path,
        _a: HashAlgorithm,
        t: TraceId,
    ) -> AppResult<String> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            t,
            "stub",
        ))
    }
    async fn read_partial_file_slice(
        &self,
        _tp: &Path,
        _mp: &Path,
        _o: u64,
        _l: usize,
        t: TraceId,
    ) -> AppResult<vortex_application::Bytes> {
        Err(VortexError::coded(
            ErrorCode::DiskPartialFileMissing,
            t,
            "stub",
        ))
    }
}

struct StubSleepGuard;
impl SleepInhibitorGuard for StubSleepGuard {}

struct StubJobGuard;
impl ChildJobGuard for StubJobGuard {}

struct StubPlatform;

impl OsIdentityPort for StubPlatform {
    fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for StubPlatform {
    fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(StubSleepGuard))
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
}

#[async_trait]
impl OsSecurityPort for StubPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _p: &Path,
        _u: &str,
        _r: Option<&str>,
        _t: TraceId,
    ) -> AppResult<()> {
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
    ) -> AppResult<Box<dyn ChildJobGuard>> {
        Ok(Box::new(StubJobGuard))
    }
}

impl NativeHostRegistryPort for StubPlatform {
    fn register_native_hosts(
        &self,
        _b: &Path,
        _ids: &[String],
        _t: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
}

impl OsNetworkProbePort for StubPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for StubPlatform {
    fn free_disk_bytes(&self, _dir: &Path, _t: TraceId) -> Option<u64> {
        Some(100_000_000_000)
    }
    fn pick_folder(&self, _i: Option<&Path>, _t: TraceId) -> AppResult<Option<PathBuf>> {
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
}

impl OsClipboardPort for StubPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }
    fn read_clipboard_unprotected_text(
        &self,
        _m: usize,
    ) -> Option<vortex_observability::SecretString> {
        None
    }
    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0xA5);
        Ok(())
    }
}

struct StubDiagnostics {
    logs: Vec<LogEntryDto>,
}

#[async_trait]
impl DiagnosticsPort for StubDiagnostics {
    async fn check_health(&self, _t: TraceId) -> AppResult<HealthStatusDto> {
        Ok(HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: SafeJsUint::from(1_000_000_000_u32),
            quarantined_records: SafeJsUint::from(0_u32),
            debug_mode_active: false,
            browsers: Vec::new(),
        })
    }
    async fn preview_bundle(&self, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: "diag.zip".to_owned(),
            files: Vec::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
        })
    }
    async fn export_bundle(&self, p: &Path, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: p.display().to_string(),
            files: Vec::new(),
            total_zip_bytes: SafeJsUint::from(0_u32),
        })
    }
    fn recent_logs(&self, limit: usize) -> Vec<LogEntryDto> {
        self.logs.iter().take(limit).cloned().collect()
    }
    fn set_debug_mode(&self, enabled: bool, _t: TraceId) -> AppResult<bool> {
        Ok(enabled)
    }
    fn is_debug_mode_active(&self) -> bool {
        false
    }
}

pub struct TestAppBundle {
    pub app: Arc<ApplicationService>,
    pub bus: Arc<TestEventBus>,
    pub repo: Arc<StubDownloadRepo>,
    pub engine: Arc<StubEngine>,
}

pub fn build_test_app_bundle(
    temp_dir: &Path,
    byte_source: Arc<dyn ByteSource>,
    media_engine: Option<Arc<dyn MediaEnginePort>>,
    sink_factory: Option<Arc<dyn vortex_application::FileSinkFactory>>,
    clock: Arc<dyn vortex_domain::Clock>,
    logs: Vec<LogEntryDto>,
    bus_capacity: usize,
) -> TestAppBundle {
    let cfg = AppConfig {
        default_download_dir: temp_dir.to_path_buf(),
        ..AppConfig::default()
    };
    let (cfg_tx, _) = watch::channel(Arc::new(cfg));
    let bus = Arc::new(TestEventBus::new(bus_capacity));
    let repo = Arc::new(StubDownloadRepo::new());
    let engine = Arc::new(StubEngine::new());
    let mut svc = ApplicationService::new(ApplicationDeps {
        byte_source,
        engine: Arc::clone(&engine) as Arc<dyn vortex_application::EngineControlPort>,
        download_repo: Arc::clone(&repo) as Arc<dyn DownloadRepository>,
        category_repo: Arc::new(StubCategoryRepo),
        event_repo: Arc::new(StubEventRepo),
        secret_store: Arc::new(StubSecretStore),
        config_port: Arc::new(StubConfigPort(cfg_tx)),
        platform: Arc::new(StubPlatform),
        diagnostics: Arc::new(StubDiagnostics { logs }),
        event_bus: bus.clone(),
        clock,
    });
    if let Some(media) = media_engine {
        svc = svc.with_media_engine(media);
    }
    if let Some(sf) = sink_factory {
        svc = svc.with_sink_factory(sf);
    }
    TestAppBundle {
        app: Arc::new(svc),
        bus,
        repo,
        engine,
    }
}

pub fn build_test_app_and_bus(
    temp_dir: &Path,
    byte_source: Arc<dyn ByteSource>,
    media_engine: Arc<dyn MediaEnginePort>,
    logs: Vec<LogEntryDto>,
    bus_capacity: usize,
) -> (Arc<ApplicationService>, Arc<TestEventBus>) {
    let bundle = build_test_app_bundle(
        temp_dir,
        byte_source,
        Some(media_engine),
        None,
        Arc::new(SystemClock::new()),
        logs,
        bus_capacity,
    );
    (bundle.app, bundle.bus)
}

pub fn make_env(
    msg_id: &str,
    body: vortex_ipc::proto::envelope::Body,
) -> vortex_ipc::proto::Envelope {
    vortex_ipc::proto::Envelope {
        protocol_version: vortex_ipc::PROTOCOL_VERSION,
        message_id: msg_id.to_owned(),
        reply_to: String::new(),
        trace_id: TraceId::new().to_string(),
        timestamp_ms: 1_764_094_000_000,
        body: Some(body),
    }
}

pub async fn write_env<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    env: &vortex_ipc::proto::Envelope,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let raw = vortex_ipc::encode_frame(env, vortex_ipc::MAX_PIPE_FRAME_BYTES).unwrap();
    w.write_all(&raw).await?;
    w.flush().await
}

pub async fn read_env<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Option<vortex_ipc::proto::Envelope> {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0_u8; 4];
    r.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_le_bytes(hdr) as usize;
    let mut body = vec![0_u8; len];
    r.read_exact(&mut body).await.ok()?;
    let mut full = Vec::with_capacity(4 + len);
    full.extend_from_slice(&hdr);
    full.extend_from_slice(&body);
    vortex_ipc::decode_frame(&full, vortex_ipc::MAX_PIPE_FRAME_BYTES).ok()
}

pub async fn do_hello<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    client_kind: &str,
    caps: &[&str],
) -> vortex_ipc::proto::HelloAck {
    let env = make_env(
        &TraceId::new().to_string(),
        vortex_ipc::proto::envelope::Body::Hello(vortex_ipc::proto::HelloRequest {
            client_kind: client_kind.to_owned(),
            client_version: "0.1.1".to_owned(),
            min_supported_v: vortex_ipc::PROTOCOL_VERSION,
            max_supported_v: vortex_ipc::PROTOCOL_VERSION,
            capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        }),
    );
    write_env(stream, &env).await.unwrap();
    let ack = read_env(stream).await.expect("expected HelloAck");
    match ack.body {
        Some(vortex_ipc::proto::envelope::Body::HelloAck(a)) => a,
        other => panic!("expected HelloAck, got {other:?}"),
    }
}

pub struct UniqueTestPipeFactory {
    pub pipe_name: String,
    pub fail_count: std::sync::atomic::AtomicUsize,
}

#[cfg(all(windows, feature = "server"))]
impl vortex_ipc::PipeServerInstanceFactory for UniqueTestPipeFactory {
    fn create_instance(
        &self,
        first_instance: bool,
        trace_id: TraceId,
    ) -> AppResult<tokio::net::windows::named_pipe::NamedPipeServer> {
        use std::sync::atomic::Ordering;
        if self.fail_count.load(Ordering::SeqCst) > 0 {
            self.fail_count.fetch_sub(1, Ordering::SeqCst);
            return Err(VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                "injected transient create_instance failure",
            ));
        }
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .create(&self.pipe_name)
            .map_err(|e| VortexError::coded(ErrorCode::IpcCoreUnreachable, trace_id, e.to_string()))
    }
}
