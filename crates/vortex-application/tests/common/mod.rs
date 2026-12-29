//! Shared deterministic spy/fault-injection harness for `vortex-application` contract tests.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::struct_field_names
)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Notify, broadcast, watch};
use vortex_application::{
    AppConfig, AppEvent, AppResult, ApplicationDeps, ApplicationService, BandwidthControlPort,
    BrowserIntegrationStatusDto, ByteSource, ByteStream, CategoryRecord, CategoryRepository,
    ConfigPort, DesktopShellPort, DiagnosticBundleReportDto, DiagnosticsPort, DiskInspectionPort,
    DownloadLifecyclePort, DownloadListFilter, DownloadRepository, EngineControlPort, EventBus,
    EventLogRepository, HealthStatusDto, NativeHostRegistryPort, OriginPinnedCredentials,
    OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort, ProbeOutcome,
    ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo, ResourceRequest, SecretStore,
    SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Clock, DomainEventEnvelope, Download, DownloadCommand,
    DownloadId, DownloadState, FakeClock, HashAlgorithm, PersistedDownload, PostProcessStage,
    Priority, Queue, QueueId, RangeSet, Resource, ResumeValidators,
};
use vortex_error::{SafeJsUint, TraceId};
use vortex_observability::SecretString;

pub struct VecStream(VecDeque<Bytes>);
impl VecStream {
    pub fn from_slice(data: &[u8]) -> Box<dyn ByteStream> {
        let mut q = VecDeque::new();
        if !data.is_empty() {
            q.push_back(Bytes::copy_from_slice(data));
        }
        Box::new(Self(q))
    }
}
impl ByteStream for VecStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(self.0.pop_front()))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }
    fn set_stop_offset(&self, _stop_offset: u64) {}
}

pub struct MockByteSource {
    pub seen_requests: Mutex<Vec<ResourceRequest>>,
    pub redirect_final_url: Mutex<Option<String>>,
    pub suggested_name: Mutex<Option<String>>,
    pub probe_delay: Mutex<Option<Duration>>,
}
impl MockByteSource {
    pub fn new() -> Self {
        Self {
            seen_requests: Mutex::new(Vec::new()),
            redirect_final_url: Mutex::new(None),
            suggested_name: Mutex::new(None),
            probe_delay: Mutex::new(None),
        }
    }
}
#[async_trait]
impl ByteSource for MockByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.seen_requests.lock().unwrap().push(req.clone());
        let delay = *self.probe_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let final_url = self
            .redirect_final_url
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| req.url.clone());
        let suggested = self.suggested_name.lock().unwrap().clone();
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url,
                total_size: Some(1_024),
                supports_range: true,
                mime_type: Some("application/octet-stream".to_owned()),
                suggested_filename: suggested.clone(),
                raw_suggested_filename: suggested,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: {
                let mut payload = vec![0x5A_u8; 1_024];
                payload[..4].copy_from_slice(b"PK\x03\x04");
                VecStream::from_slice(&payload)
            },
        })
    }
    async fn open_range(
        &self,
        _req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Ok((VecStream::from_slice(b""), TransportMetrics::default()))
    }
    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

pub struct MockRepo {
    pub rows: Mutex<HashMap<DownloadId, Download>>,
    pub fail_next_save: Mutex<Option<vortex_error::ErrorCode>>,
}
impl MockRepo {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            fail_next_save: Mutex::new(None),
        }
    }
}
#[async_trait]
impl DownloadRepository for MockRepo {
    async fn save(&self, dl: &Download, trace_id: TraceId) -> AppResult<()> {
        if let Some(code) = self.fail_next_save.lock().unwrap().take() {
            return Err(vortex_error::VortexError::coded(
                code,
                trace_id,
                "injected save error",
            ));
        }
        self.rows.lock().unwrap().insert(dl.id(), dl.clone());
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
        id: DownloadId,
        verified: Option<&Checksum>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool> {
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
    async fn find(&self, id: DownloadId, _t: TraceId) -> AppResult<Option<Download>> {
        Ok(self.rows.lock().unwrap().get(&id).cloned())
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
        _t: TraceId,
    ) -> AppResult<Option<Download>> {
        fn strip_frag(u: &str) -> &str {
            u.split('#').next().unwrap_or(u).trim()
        }
        let guard = self.rows.lock().unwrap();
        if let Some(hit) = guard.values().find(|dl| {
            strip_frag(&dl.resource().url) == normalized_url
                || dl
                    .resource()
                    .final_url
                    .as_deref()
                    .is_some_and(|f| strip_frag(f) == normalized_url)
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
        filter: &DownloadListFilter,
        _t: TraceId,
    ) -> AppResult<Vec<Download>> {
        let guard = self.rows.lock().unwrap();
        Ok(guard
            .values()
            .filter(|dl| {
                filter
                    .state_slug
                    .as_deref()
                    .is_none_or(|st| dl.state().as_slug() == st)
                    && filter
                        .category_id
                        .as_deref()
                        .is_none_or(|c| dl.category_id().as_str() == c)
                    && filter
                        .queue_id
                        .as_deref()
                        .is_none_or(|q| dl.queue_id().as_str() == q)
            })
            .cloned()
            .collect())
    }
    async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
        Ok(self.rows.lock().unwrap().values().cloned().collect())
    }
    async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<bool> {
        Ok(self.rows.lock().unwrap().remove(&id).is_some())
    }
    fn quarantined_count(&self) -> u64 {
        0
    }
}

pub struct MockSecrets(pub Mutex<HashMap<DownloadId, OriginPinnedCredentials>>);
#[async_trait]
impl SecretStore for MockSecrets {
    async fn store(
        &self,
        id: DownloadId,
        creds: &OriginPinnedCredentials,
        _t: TraceId,
    ) -> AppResult<()> {
        self.0.lock().unwrap().insert(id, creds.clone());
        Ok(())
    }
    async fn load(
        &self,
        id: DownloadId,
        _t: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(self.0.lock().unwrap().get(&id).cloned())
    }
    async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<()> {
        self.0.lock().unwrap().remove(&id);
        Ok(())
    }
}

pub struct MockEngine {
    pub hash_hex: Mutex<String>,
    pub hash_started: Arc<Notify>,
    pub hash_gate: Mutex<Option<Arc<Notify>>>,
}
impl MockEngine {
    pub fn new() -> Self {
        Self {
            hash_hex: Mutex::new("a".repeat(64)),
            hash_started: Arc::new(Notify::new()),
            hash_gate: Mutex::new(None),
        }
    }
}
#[async_trait]
impl DownloadLifecyclePort for MockEngine {
    async fn start_download(
        &self,
        _d: Download,
        _p: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        _t: TraceId,
    ) -> AppResult<()> {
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
impl BandwidthControlPort for MockEngine {
    fn set_download_speed_limit(&self, _id: DownloadId, _l: Option<u64>) {}
    fn set_queue_speed_limit(&self, _q: QueueId, _l: Option<u64>) {}
}
#[async_trait]
impl QueueSchedulingPort for MockEngine {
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
impl DiskInspectionPort for MockEngine {
    async fn compute_file_hash(
        &self,
        _p: &Path,
        _a: HashAlgorithm,
        _t: TraceId,
    ) -> AppResult<String> {
        self.hash_started.notify_one();
        let gate = self.hash_gate.lock().unwrap().clone();
        if let Some(n) = gate {
            n.notified().await;
        }
        Ok(self.hash_hex.lock().unwrap().clone())
    }
    async fn read_partial_file_slice(
        &self,
        _tp: &Path,
        _mp: &Path,
        _o: u64,
        len: usize,
        _t: TraceId,
    ) -> AppResult<Bytes> {
        let mut payload = vec![0x5A_u8; len];
        let head = b"PK\x03\x04";
        let take = len.min(head.len());
        payload[..take].copy_from_slice(&head[..take]);
        Ok(Bytes::from(payload))
    }
}

struct DummyGuard;
impl SleepInhibitorGuard for DummyGuard {}
struct NoopPlatform;
impl OsIdentityPort for NoopPlatform {
    fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-1-1-1-1001".to_owned())
    }
}
impl OsPowerPort for NoopPlatform {
    fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummyGuard))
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
impl OsSecurityPort for NoopPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _f: &Path,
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
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        struct NoopJob;
        impl vortex_application::ChildJobGuard for NoopJob {}
        Ok(Box::new(NoopJob))
    }
}
impl NativeHostRegistryPort for NoopPlatform {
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
}
impl OsNetworkProbePort for NoopPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}
impl DesktopShellPort for NoopPlatform {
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
    fn open_url_in_browser(&self, _u: &str, _t: TraceId) -> AppResult<()> {
        Ok(())
    }
}
impl OsClipboardPort for NoopPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }
    fn read_clipboard_unprotected_text(&self, _m: usize) -> Option<SecretString> {
        None
    }
    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0x55);
        Ok(())
    }
}

struct NoopCat;
#[async_trait]
impl CategoryRepository for NoopCat {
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

struct NoopEvents;
#[async_trait]
impl EventLogRepository for NoopEvents {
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

struct MemCfg(watch::Sender<Arc<AppConfig>>);
#[async_trait]
impl ConfigPort for MemCfg {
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
    fn recent_logs(&self, _l: usize) -> Vec<vortex_application::LogEntryDto> {
        Vec::new()
    }
    fn set_debug_mode(&self, e: bool, _t: TraceId) -> AppResult<bool> {
        Ok(e)
    }
    fn is_debug_mode_active(&self) -> bool {
        false
    }
}

struct MemBus(broadcast::Sender<AppEvent>);
impl EventBus for MemBus {
    fn publish(&self, e: AppEvent) {
        let _ = self.0.send(e);
    }
    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.0.subscribe()
    }
}

pub struct TempDirGuard(pub PathBuf);
impl TempDirGuard {
    pub fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "vortex-r1t09-{label}-{}-{}",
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

pub struct ContractHarness {
    pub app: Arc<ApplicationService>,
    pub byte_source: Arc<MockByteSource>,
    pub repo: Arc<MockRepo>,
    pub secrets: Arc<MockSecrets>,
    pub engine: Arc<MockEngine>,
    pub clock: Arc<FakeClock>,
    pub dir: TempDirGuard,
}

impl ContractHarness {
    pub fn new(label: &str) -> Self {
        let dir = TempDirGuard::new(label);
        let clock = Arc::new(FakeClock::new(1_765_000_000_000));
        let byte_source = Arc::new(MockByteSource::new());
        let repo = Arc::new(MockRepo::new());
        let secrets = Arc::new(MockSecrets(Mutex::new(HashMap::new())));
        let engine = Arc::new(MockEngine::new());
        let cfg = AppConfig {
            default_download_dir: dir.0.clone(),
            ..AppConfig::default()
        };
        let (cfg_tx, _) = watch::channel(Arc::new(cfg));
        let (bus_tx, _) = broadcast::channel(64);
        let app = Arc::new(ApplicationService::new(ApplicationDeps {
            byte_source: Arc::clone(&byte_source) as Arc<dyn ByteSource>,
            engine: Arc::clone(&engine) as Arc<dyn EngineControlPort>,
            download_repo: Arc::clone(&repo) as Arc<dyn DownloadRepository>,
            category_repo: Arc::new(NoopCat),
            event_repo: Arc::new(NoopEvents),
            secret_store: Arc::clone(&secrets) as Arc<dyn SecretStore>,
            config_port: Arc::new(MemCfg(cfg_tx)),
            platform: Arc::new(NoopPlatform),
            diagnostics: Arc::new(NoopDiag),
            event_bus: Arc::new(MemBus(bus_tx)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        }));
        Self {
            app,
            byte_source,
            repo,
            secrets,
            engine,
            clock,
            dir,
        }
    }

    pub fn make_completed(&self, url: &str, file_name: &str, trace: TraceId) -> Download {
        let now = self.clock.now_unix_ms();
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::from_clock(self.clock.as_ref()),
            resource: Resource::new(url.to_owned()),
            url_redacted: url.to_owned(),
            save_dir: self.dir.0.clone(),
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
                    total_size: Some(8),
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
        dl.record_completed_range(ByteRange::new(0, 8, trace).unwrap(), trace)
            .unwrap();
        let _ = dl
            .apply(
                DownloadCommand::BeginPostProcessing {
                    stage: PostProcessStage::FinalizeFile,
                },
                now,
                trace,
            )
            .unwrap();
        let _ = dl
            .apply(
                DownloadCommand::AdvanceAfterPostProcessing {
                    final_size_bytes: 8,
                },
                now,
                trace,
            )
            .unwrap();
        std::fs::write(dl.final_path(), b"12345678").unwrap();
        dl
    }

    pub fn make_paused(&self, url: &str, file_name: &str, trace: TraceId) -> Download {
        let now = self.clock.now_unix_ms();
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::from_clock(self.clock.as_ref()),
            resource: Resource::new(url.to_owned()),
            url_redacted: url.to_owned(),
            save_dir: self.dir.0.clone(),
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
        std::fs::write(dl.final_path(), b"partial").unwrap();
        dl
    }
}

pub fn empty_headers() -> BTreeMap<String, String> {
    BTreeMap::new()
}
