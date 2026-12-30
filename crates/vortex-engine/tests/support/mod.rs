//! Shared deterministic `TestEngineHarness`, `StubPlatform`, and instrumentation adapters for
//! `crates/vortex-engine/tests/*.rs` (`C2-041`, `C2-042`, `C2-043`, `W2-T17`).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
    DesktopShellPort, DownloadLifecyclePort, DownloadRepository, FileSink, FileSinkFactory,
    NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, ProbeOutcome, ResourceRequest, SidecarMetadata, SleepInhibitorGuard,
    SpaceReservationId, TransportMetrics, VolumeSpaceLedger, WriteSlabPort,
};
use vortex_domain::{
    ByteRange, CategoryId, Clock, Download, DownloadId, DownloadState, HashAlgorithm, Priority,
    QueueId, Resource, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{SafeJsUint, TraceId};
use vortex_io::{SparseFileSink, SparseFileSinkFactory};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::TestLabServer;

/// Minimal RAII sleep inhibitor guard used by engine integration tests.
pub struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

/// Reusable configurable [`PlatformIntegration`] test double eliminating boilerplate duplication
/// across all `crates/vortex-engine/tests/*.rs` suites (`C2-043`).
#[derive(Debug)]
pub struct StubPlatform {
    pub online: Arc<AtomicBool>,
    pub metered: Arc<AtomicBool>,
    pub sleep_calls: Arc<AtomicU32>,
    pub shutdown_calls: Arc<AtomicU32>,
    pub exit_calls: Arc<AtomicU32>,
    pub opened_urls: Arc<Mutex<Vec<String>>>,
    pub motw_calls: Arc<AtomicU32>,
    pub motw_fail_code: Arc<Mutex<Option<vortex_error::ErrorCode>>>,
}

impl Default for StubPlatform {
    fn default() -> Self {
        Self {
            online: Arc::new(AtomicBool::new(true)),
            metered: Arc::new(AtomicBool::new(false)),
            sleep_calls: Arc::new(AtomicU32::new(0)),
            shutdown_calls: Arc::new(AtomicU32::new(0)),
            exit_calls: Arc::new(AtomicU32::new(0)),
            opened_urls: Arc::new(Mutex::new(Vec::new())),
            motw_calls: Arc::new(AtomicU32::new(0)),
            motw_fail_code: Arc::new(Mutex::new(None)),
        }
    }
}

impl StubPlatform {
    pub fn set_online(&self, is_online: bool) {
        self.online.store(is_online, Ordering::SeqCst);
    }

    pub fn set_metered(&self, is_metered: bool) {
        self.metered.store(is_metered, Ordering::SeqCst);
    }

    pub fn set_motw_failure(&self, code: Option<vortex_error::ErrorCode>) {
        if let Ok(mut guard) = self.motw_fail_code.lock() {
            *guard = code;
        }
    }

    pub fn opened_urls(&self) -> Vec<String> {
        self.opened_urls
            .lock()
            .map_or_default(|guard| guard.clone())
    }

    pub fn sleep_calls(&self) -> u32 {
        self.sleep_calls.load(Ordering::SeqCst)
    }

    pub fn shutdown_calls(&self) -> u32 {
        self.shutdown_calls.load(Ordering::SeqCst)
    }

    pub fn motw_calls(&self) -> u32 {
        self.motw_calls.load(Ordering::SeqCst)
    }
}

impl OsIdentityPort for StubPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for StubPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
    }

    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        self.sleep_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        self.exit_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait]
impl OsSecurityPort for StubPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.motw_calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.motw_fail_code.lock().ok().and_then(|g| *g);
        if let Some(code) = fail {
            return Err(vortex_error::VortexError::coded(
                code,
                trace_id,
                format!("Injected MotW/AV scan error: {code}"),
            ));
        }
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

impl NativeHostRegistryPort for StubPlatform {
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

impl OsNetworkProbePort for StubPlatform {
    fn is_internet_available(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    fn is_metered_connection(&self) -> bool {
        self.metered.load(Ordering::SeqCst)
    }
}

impl DesktopShellPort for StubPlatform {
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

    fn open_url_in_browser(&self, url: &str, _trace_id: TraceId) -> AppResult<()> {
        if let Ok(mut guard) = self.opened_urls.lock() {
            guard.push(url.to_owned());
        }
        Ok(())
    }
}

impl OsClipboardPort for StubPlatform {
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

/// Space-ledger wrapper tracking exact currently-held reservation bytes so tests can assert
/// `reserved_bytes() == 0` on completion, cancellation, error, or teardown (`C2-036`, `C2-041`).
pub struct TrackedSpaceLedger {
    inner: Arc<dyn VolumeSpaceLedger>,
    active: Mutex<HashMap<SpaceReservationId, u64>>,
    total_recorded_written: AtomicU64,
}

impl TrackedSpaceLedger {
    pub fn wrap(inner: Arc<dyn VolumeSpaceLedger>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            active: Mutex::new(HashMap::new()),
            total_recorded_written: AtomicU64::new(0),
        })
    }

    pub fn active_reserved_bytes(&self) -> u64 {
        self.active
            .lock()
            .map_or(0, |m| m.values().copied().sum::<u64>())
    }

    pub fn active_reservation_count(&self) -> usize {
        self.active.lock().map_or(0, |m| m.len())
    }

    pub fn total_recorded_written(&self) -> u64 {
        self.total_recorded_written.load(Ordering::Relaxed)
    }
}

impl VolumeSpaceLedger for TrackedSpaceLedger {
    fn reserve(
        &self,
        target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        let id = self
            .inner
            .reserve(target_dir, bytes, min_free_reserve, trace_id)?;
        if let Ok(mut guard) = self.active.lock() {
            guard.insert(id, bytes);
        }
        Ok(id)
    }

    fn record_written(&self, id: SpaceReservationId, written_bytes: u64) {
        self.total_recorded_written
            .fetch_add(written_bytes, Ordering::Relaxed);
        if let Ok(mut guard) = self.active.lock()
            && let Some(rem) = guard.get_mut(&id)
        {
            *rem = rem.saturating_sub(written_bytes);
        }
        self.inner.record_written(id, written_bytes);
    }

    fn release(&self, id: SpaceReservationId) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&id);
        }
        self.inner.release(id);
    }

    fn available_bytes(&self, target_dir: &Path, trace_id: TraceId) -> AppResult<u64> {
        self.inner.available_bytes(target_dir, trace_id)
    }

    fn check_file_size_supported(
        &self,
        target_dir: &Path,
        total_size: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner
            .check_file_size_supported(target_dir, total_size, trace_id)
    }
}

/// Instrumentation wrapper around [`SparseFileSinkFactory`] capturing:
/// - Actual underlying `SparseFileSink::write_syscall_count()` & `total_bytes_written()` (`C2-042`),
/// - Overlapping byte count (`0` expected under `C2-016` single-write End-Game invariant),
/// - Every `(offset, len)` written so tests can assert `4 KiB` offset/length alignment,
/// - Live [`TrackedSpaceLedger`] reservation balance (`0` on clean exit).
pub struct AuditedSinkFactory {
    inner: Arc<SparseFileSinkFactory>,
    ledger: Arc<TrackedSpaceLedger>,
    sinks: Mutex<Vec<Arc<SparseFileSink>>>,
    written_ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    overlap_bytes: Arc<AtomicU64>,
    wrapper_write_calls: Arc<AtomicU64>,
    wrapper_written_bytes: Arc<AtomicU64>,
}

impl AuditedSinkFactory {
    pub fn wrap_default() -> Arc<Self> {
        Self::wrap(Arc::new(SparseFileSinkFactory::default()))
    }

    pub fn wrap(inner: Arc<SparseFileSinkFactory>) -> Arc<Self> {
        let ledger = TrackedSpaceLedger::wrap(inner.space_ledger());
        Arc::new(Self {
            inner,
            ledger,
            sinks: Mutex::new(Vec::new()),
            written_ranges: Arc::new(Mutex::new(Vec::new())),
            overlap_bytes: Arc::new(AtomicU64::new(0)),
            wrapper_write_calls: Arc::new(AtomicU64::new(0)),
            wrapper_written_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn tracked_ledger(&self) -> &Arc<TrackedSpaceLedger> {
        &self.ledger
    }

    pub fn os_write_syscalls(&self) -> u64 {
        self.sinks
            .lock()
            .map_or(0, |v| v.iter().map(|s| s.write_syscall_count()).sum())
    }

    pub fn os_bytes_written(&self) -> u64 {
        self.sinks
            .lock()
            .map_or(0, |v| v.iter().map(|s| s.total_bytes_written()).sum())
    }

    pub fn wrapper_write_calls(&self) -> u64 {
        self.wrapper_write_calls.load(Ordering::Relaxed)
    }

    pub fn wrapper_written_bytes(&self) -> u64 {
        self.wrapper_written_bytes.load(Ordering::Relaxed)
    }

    pub fn overlapping_bytes(&self) -> u64 {
        self.overlap_bytes.load(Ordering::Relaxed)
    }

    pub fn written_ranges(&self) -> Vec<(u64, u64)> {
        self.written_ranges
            .lock()
            .map_or_default(|guard| guard.clone())
    }
}

struct AuditedSink {
    inner: Arc<dyn FileSink>,
    written_ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    overlap_bytes: Arc<AtomicU64>,
    wrapper_write_calls: Arc<AtomicU64>,
    wrapper_written_bytes: Arc<AtomicU64>,
}

#[async_trait]
impl FileSink for AuditedSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        self.inner.prepare(total_size, trace_id).await
    }

    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.truncate_to_zero(trace_id).await
    }

    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        let len = data.len() as u64;
        let end = offset.saturating_add(len);
        self.inner.write_at(offset, data, trace_id).await?;
        self.wrapper_write_calls.fetch_add(1, Ordering::Relaxed);
        self.wrapper_written_bytes.fetch_add(len, Ordering::Relaxed);
        if let Ok(mut guard) = self.written_ranges.lock() {
            for &(prev_s, prev_e) in guard.iter() {
                let ov_s = offset.max(prev_s);
                let ov_e = end.min(prev_e);
                if ov_e > ov_s {
                    self.overlap_bytes.fetch_add(ov_e - ov_s, Ordering::Relaxed);
                }
            }
            guard.push((offset, end));
        }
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

    async fn fence_cancelled(&self) {
        self.inner.fence_cancelled().await;
    }

    async fn close_for_scan(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.close_for_scan(trace_id).await
    }

    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String> {
        self.inner.verify_hash(algorithm, trace_id).await
    }

    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64> {
        self.inner.finalize(final_path, trace_id).await
    }
}

#[async_trait]
impl FileSinkFactory for AuditedSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let anchor = temp_path.parent().unwrap_or_else(|| Path::new("."));
        let concrete = self
            .inner
            .open_concrete_in_anchor(anchor, temp_path, meta_path, trace_id)
            .await?;
        if let Ok(mut guard) = self.sinks.lock() {
            guard.push(Arc::clone(&concrete));
        }
        let inner: Arc<dyn FileSink> = concrete;
        Ok(Arc::new(AuditedSink {
            inner,
            written_ranges: Arc::clone(&self.written_ranges),
            overlap_bytes: Arc::clone(&self.overlap_bytes),
            wrapper_write_calls: Arc::clone(&self.wrapper_write_calls),
            wrapper_written_bytes: Arc::clone(&self.wrapper_written_bytes),
        }))
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::clone(&self.ledger) as Arc<dyn VolumeSpaceLedger>
    }

    fn slab_port(&self) -> Option<Arc<dyn WriteSlabPort>> {
        self.inner.slab_port()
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

/// Recorded `(url, cookie_opt, authorization_opt)` tuple captured by [`NetworkMetricsSpySource`].
pub type ObservedRequest = (String, Option<String>, Option<String>);

/// Counting [`ByteSource`] spy tracking raw unsmoothed network bytes received AND HTTP Keep-Alive
/// `reused_connection` statistics on every `open_range` (`C2-042`).
pub struct NetworkMetricsSpySource {
    inner: Arc<dyn ByteSource>,
    live_bytes_received: Arc<AtomicU64>,
    open_range_total: Arc<AtomicU64>,
    open_range_reused: Arc<AtomicU64>,
    observed_requests: Arc<Mutex<Vec<ObservedRequest>>>,
}

impl NetworkMetricsSpySource {
    pub fn wrap(inner: Arc<dyn ByteSource>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            live_bytes_received: Arc::new(AtomicU64::new(0)),
            open_range_total: Arc::new(AtomicU64::new(0)),
            open_range_reused: Arc::new(AtomicU64::new(0)),
            observed_requests: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn live_bytes_received(&self) -> u64 {
        self.live_bytes_received.load(Ordering::Relaxed)
    }

    pub fn open_range_total(&self) -> u64 {
        self.open_range_total.load(Ordering::Relaxed)
    }

    pub fn open_range_reused(&self) -> u64 {
        self.open_range_reused.load(Ordering::Relaxed)
    }

    pub fn observed_requests(&self) -> Vec<ObservedRequest> {
        self.observed_requests
            .lock()
            .map_or_default(|guard| guard.clone())
    }

    fn record_req(&self, req: &ResourceRequest) {
        use vortex_observability::ExposeSecret;
        let cookie = req.cookies.as_ref().map(|c| c.expose_secret().to_owned());
        let auth = req
            .authorization
            .as_ref()
            .map(|a| a.expose_secret().to_owned());
        if let Ok(mut guard) = self.observed_requests.lock() {
            guard.push((req.url.clone(), cookie, auth));
        }
    }
}

struct CountingByteStream {
    inner: Box<dyn ByteStream>,
    counter: Arc<AtomicU64>,
}

impl ByteStream for CountingByteStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let poll = std::pin::Pin::new(&mut *self.inner).poll_next_chunk(cx);
        if let std::task::Poll::Ready(Ok(Some(ref chunk))) = poll {
            self.counter
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        }
        poll
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.inner.transport_metrics()
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}

#[async_trait]
impl ByteSource for NetworkMetricsSpySource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.record_req(req);
        let outcome = self.inner.probe_and_stream(req).await?;
        Ok(match outcome {
            ProbeOutcome::Transferable {
                info,
                initial_stream,
            } => ProbeOutcome::Transferable {
                info,
                initial_stream: Box::new(CountingByteStream {
                    inner: initial_stream,
                    counter: Arc::clone(&self.live_bytes_received),
                }),
            },
            ProbeOutcome::FallbackToBrowser {
                reason,
                status_code,
                detail,
            } => ProbeOutcome::FallbackToBrowser {
                reason,
                status_code,
                detail,
            },
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.record_req(req);
        let (stream, metrics) = self.inner.open_range(req, range).await?;
        self.open_range_total.fetch_add(1, Ordering::Relaxed);
        if metrics.reused_connection {
            self.open_range_reused.fetch_add(1, Ordering::Relaxed);
        }
        Ok((
            Box::new(CountingByteStream {
                inner: stream,
                counter: Arc::clone(&self.live_bytes_received),
            }),
            metrics,
        ))
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, ttl: Duration) {
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

/// Deterministic RAII engine integration harness (`C2-041` / `W2-T17`, `C2-043`).
///
/// Guarantees deterministic teardown via [`Self::shutdown`] (draining `EngineSupervisor`,
/// shutting down `TestLabServer`, and verifying zero leaked handles / space reservations) with
/// a safety [`Drop`] fallback so even a panicking test cannot strand `TestLabServer` listeners.
pub struct TestEngineHarness {
    pub _tmp: Option<TempDir>,
    pub state_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub supervisor: Arc<EngineSupervisor>,
    pub dl_repo: Arc<SqliteDownloadRepository>,
    pub ev_repo: Arc<SqliteEventLogRepository>,
    pub secrets: Arc<DpapiSecretStore>,
    pub cfg_mgr: Arc<ConfigManager>,
    pub event_bus: Arc<BroadcastEventBus>,
    pub platform: Arc<StubPlatform>,
    pub audited_sink: Option<Arc<AuditedSinkFactory>>,
    pub lab: Option<TestLabServer>,
    pub clock: Arc<dyn Clock>,
    shut_down: bool,
}

impl Drop for TestEngineHarness {
    fn drop(&mut self) {
        if let Some(lab) = self.lab.take() {
            lab.shutdown();
        }
    }
}

impl TestEngineHarness {
    /// Boots a full SQLite + `ConfigManager` + `DpapiSecretStore` + `EngineSupervisor` harness
    /// inside a fresh temporary directory with optional local `TestLabServer` and custom adapters.
    pub async fn boot(
        mut cfg: AppConfig,
        custom_source: Option<Arc<dyn ByteSource>>,
        custom_sink: Option<Arc<dyn FileSinkFactory>>,
        platform: Option<Arc<StubPlatform>>,
        clock: Option<Arc<dyn Clock>>,
        lab: Option<TestLabServer>,
    ) -> Self {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let downloads_dir = tmp.path().join("downloads");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&downloads_dir).unwrap();
        cfg.default_download_dir.clone_from(&downloads_dir);

        let clock: Arc<dyn Clock> = clock.unwrap_or_else(|| Arc::new(SystemClock::new()));
        let trace = TraceId::new();

        let (cfg_raw, _) =
            ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
        let cfg_mgr = Arc::new(cfg_raw);
        cfg_mgr.update(cfg.clone(), trace).await.unwrap();

        let (db, _) = SqliteDatabase::open_with_self_healing(
            &state_dir.join("vortex.db"),
            std::slice::from_ref(&downloads_dir),
            &downloads_dir,
            Arc::clone(&clock),
            trace,
        )
        .unwrap();
        let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
        let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
        let secrets = Arc::new(DpapiSecretStore::new(db, Arc::clone(&clock)));
        let platform = platform.unwrap_or_else(|| Arc::new(StubPlatform::default()));
        let event_bus = Arc::new(BroadcastEventBus::default());

        let (sink_factory, audited_sink): (
            Arc<dyn FileSinkFactory>,
            Option<Arc<AuditedSinkFactory>>,
        ) = if let Some(sf) = custom_sink {
            (sf, None)
        } else {
            let audited = AuditedSinkFactory::wrap_default();
            (
                Arc::clone(&audited) as Arc<dyn FileSinkFactory>,
                Some(audited),
            )
        };

        let byte_source: Arc<dyn ByteSource> = custom_source.unwrap_or_else(|| {
            let http_cfg = HttpClientConfig {
                enable_http2: cfg.enable_http2,
                ..HttpClientConfig::for_local_testing()
            };
            Arc::new(HttpByteSource::new(Arc::clone(&clock), http_cfg).unwrap())
        });

        let supervisor = EngineSupervisor::start(SupervisorConfig {
            byte_source,
            sink_factory,
            download_repo: dl_repo.clone(),
            event_repo: ev_repo.clone(),
            secret_store: secrets.clone(),
            platform: platform.clone(),
            config_port: cfg_mgr.clone(),
            event_bus: event_bus.clone(),
            clock: clock.clone(),
        });

        Self {
            _tmp: Some(tmp),
            state_dir,
            downloads_dir,
            supervisor,
            dl_repo,
            ev_repo,
            secrets,
            cfg_mgr,
            event_bus,
            platform,
            audited_sink,
            lab,
            clock,
            shut_down: false,
        }
    }

    /// Deterministically drains `EngineSupervisor`, shuts down `TestLabServer`, and asserts
    /// `live_engine_tasks() == 0` + zero leaked `VolumeSpaceLedger` reservations (`W2-T17`, `C2-041`).
    pub async fn shutdown(mut self) {
        self.shut_down = true;
        let _ = self.supervisor.shutdown_gracefully(TraceId::new()).await;
        assert_eq!(
            self.supervisor.live_engine_tasks(),
            0,
            "TestEngineHarness::shutdown detected leaked background/actor engine tasks!"
        );
        if let Some(lab) = self.lab.take() {
            lab.shutdown();
        }
        if let Some(ref audited) = self.audited_sink {
            assert_eq!(
                audited.tracked_ledger().active_reserved_bytes(),
                0,
                "TestEngineHarness::shutdown detected leaked VolumeSpaceLedger reservation bytes!"
            );
            assert_eq!(
                audited.tracked_ledger().active_reservation_count(),
                0,
                "TestEngineHarness::shutdown detected leaked VolumeSpaceLedger reservation entries!"
            );
        }
    }

    /// Abruptly aborts the supervisor (for crash-recovery simulation), asserts `live_engine_tasks() == 0`,
    /// and stops `TestLabServer`.
    pub async fn abort_abruptly(mut self) {
        self.shut_down = true;
        self.supervisor.abort_abruptly().await;
        assert_eq!(
            self.supervisor.live_engine_tasks(),
            0,
            "TestEngineHarness::abort_abruptly detected leaked background/actor engine tasks!"
        );
        if let Some(lab) = self.lab.take() {
            lab.shutdown();
        }
    }
}

pub fn sha256_file_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read finalized file for SHA-256");
    hex::encode(Sha256::digest(&bytes))
}

pub fn make_pending_download(
    url: impl Into<String>,
    save_dir: &Path,
    filename: &str,
    priority: Priority,
    now_ms: i64,
    trace: TraceId,
) -> Download {
    let url_str = url.into();
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url_str.clone()),
        url_redacted: url_str,
        save_dir: save_dir.to_path_buf(),
        file_name: filename.to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority,
        expected_hash: None,
        now_ms,
        trace_id: trace,
    })
    .unwrap();
    dl
}

pub async fn wait_for_download_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    timeout: Duration,
    pred: impl Fn(&DownloadState) -> bool,
) -> Download {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(Some(dl)) = repo.find(id, TraceId::new()).await
            && pred(dl.state())
        {
            return dl;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for download {id} state; last={:?}",
            repo.find(id, TraceId::new())
                .await
                .ok()
                .flatten()
                .map(|d| d.state().clone())
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn safe_uint(v: u64) -> SafeJsUint {
    SafeJsUint::saturating_new(v)
}
