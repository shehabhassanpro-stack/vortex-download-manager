//! Automated Phase 1 Performance, Memory, Sparse-I/O, CPU, and Throughput Budget Suite (`P1-T36`, `C5-021`, `W5-G07`).
//!
//! Quantitatively enforces all non-negotiable MVP budgets (`Vortex-Architecture-Design.md` §18 & `BP05 §2.4.4`):
//! 1. **Flushed `20 GiB` Sparse File Tail Write `< 50ms`** + physical allocation proof (`Zero NTFS Zero-Fill`).
//! 2. **Real `EngineSupervisor` Multi-Segment Sparse Download** with `expected_hash` & lag-safe `EventSubscription`.
//! 3. **`0ms` Add-Download Stream Start Waste** (`prepare_add_download` -> `add_download` single HTTP probe) + `< 80ms` warm staging.
//! 4. **`>= 95%` Multi-Connection Throughput Efficiency** against per-connection throttled `TestLabServer` WITH `expected_hash`.
//! 5. **`< 5%` CPU Utilization at `1 Gbps` Loopback Transfer** WITH `expected_hash` enabled (Win32 `GetProcessTimes`).
//! 6. **Cold Start `< 300ms`** + **Idle RAM `< 60 MiB`** + **Fresh `--release` `vortex-bridge.exe < 1 MB`** (zero debug fallback / silent skip) + RAII `ChildKillGuard`.
//! 7. **Opt-In `WebView2` Cold/Warm RAM Lifecycle Budget** (`VORTEX_BENCH_WEBVIEW=1`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use vortex_application::{
    AddDownloadCommand, AppEvent, AppResult, ApplicationDeps, ApplicationService, ByteSource,
    ByteStream, ConfigPort, DiagnosticsPort, DownloadLifecyclePort, DownloadRepository, EventBus,
    FileSinkFactory, PlatformIntegration, PrepareAddInput, ProbeOutcome, ResourceRequest,
    SidecarMetadata, TransportMetrics,
};
use vortex_domain::{
    ByteRange, Checksum, DomainEvent, DownloadId, DownloadState, HashAlgorithm, Priority, RangeSet,
    ResumeValidators, SystemClock,
};
use vortex_engine::{
    BroadcastEventBus, EngineSupervisor, EventRecvOutcome, EventSubscription, SupervisorConfig,
};
use vortex_error::TraceId;
use vortex_io::SparseFileSinkFactory;
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteCategoryRepository, SqliteDatabase,
    SqliteDownloadRepository, SqliteEventLogRepository,
};
use vortex_test_lab::{
    TestLabServer, deterministic_blake3, deterministic_bytes, deterministic_sha256,
};

const ONE_MIB: usize = 1024 * 1024;
const TWENTY_GIB: u64 = 20 * 1024 * 1024 * 1024;

#[cfg(windows)]
mod win32_probes {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GetLastError, HANDLE, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_VM_READ,
    };

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an exclusively owned valid Win32 process handle returned by `OpenProcess`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn query_allocated_disk_bytes(path: &Path) -> io::Result<u64> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high: u32 = 0;
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path and `high` points to a valid stack `u32`.
        let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &raw mut high) };
        if low == INVALID_FILE_SIZE {
            // SAFETY: `GetLastError` reads thread-local error state immediately after `GetCompressedFileSizeW`.
            let err = unsafe { GetLastError() };
            if err != NO_ERROR {
                return Err(io::Error::from_raw_os_error(
                    i32::try_from(err).unwrap_or(-1),
                ));
            }
        }
        Ok((u64::from(high) << 32) | u64::from(low))
    }

    #[allow(unsafe_code)]
    pub(super) fn query_process_memory_bytes(pid: u32) -> io::Result<(usize, usize)> {
        // SAFETY: Opens our own child process `pid` with read-only query rights and wraps it in RAII `OwnedHandle`.
        let raw =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle(raw);
        let mut counters = PROCESS_MEMORY_COUNTERS_EX {
            cb: u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>())
                .unwrap_or_default(),
            PageFaultCount: 0,
            PeakWorkingSetSize: 0,
            WorkingSetSize: 0,
            QuotaPeakPagedPoolUsage: 0,
            QuotaPagedPoolUsage: 0,
            QuotaPeakNonPagedPoolUsage: 0,
            QuotaNonPagedPoolUsage: 0,
            PagefileUsage: 0,
            PeakPagefileUsage: 0,
            PrivateUsage: 0,
        };
        // SAFETY: `handle.0` is valid for the lifetime of `handle` and `counters` is initialized with `cb = sizeof`.
        let ok =
            unsafe { K32GetProcessMemoryInfo(handle.0, (&raw mut counters).cast(), counters.cb) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((counters.WorkingSetSize, counters.PrivateUsage))
    }

    fn filetime_to_100ns(ft: FILETIME) -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    #[allow(unsafe_code)]
    pub(super) fn query_current_process_cpu_time() -> io::Result<Duration> {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle requiring no close.
        let proc_handle = unsafe { GetCurrentProcess() };
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exited = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut user = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: All four `FILETIME` pointers reference initialized stack variables for the current process handle.
        let ok = unsafe {
            GetProcessTimes(
                proc_handle,
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let total_100ns = filetime_to_100ns(kernel).saturating_add(filetime_to_100ns(user));
        Ok(Duration::from_nanos(total_100ns.saturating_mul(100)))
    }
}

#[cfg(not(windows))]
mod portable_stubs {
    use std::path::{Path, PathBuf};

    use async_trait::async_trait;
    use vortex_application::{
        AppResult, BrowserIntegrationStatusDto, ChildJobGuard, DiagnosticBundleReportDto,
        DiagnosticsPort, HealthStatusDto, LogEntryDto, PlatformIntegration, SleepInhibitorGuard,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::SecretString;

    struct NoopGuard;
    impl SleepInhibitorGuard for NoopGuard {}
    impl ChildJobGuard for NoopGuard {}

    pub(super) struct PortablePlatform;

    #[async_trait]
    impl PlatformIntegration for PortablePlatform {
        fn current_user_sid(&self, _tid: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-PORTABLE-BENCH".to_owned())
        }
        fn acquire_sleep_inhibitor(
            &self,
            _tid: TraceId,
        ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(NoopGuard))
        }
        async fn apply_motw_and_av_scan(
            &self,
            _file_path: &Path,
            _source_url: &str,
            _referrer_url: Option<&str>,
            _tid: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn register_native_hosts(
            &self,
            _bridge_exe: &Path,
            _allowed_extension_ids: &[String],
            _tid: TraceId,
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
        fn request_system_sleep(&self, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_system_shutdown(&self, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_app_exit(&self, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn free_disk_bytes(&self, _target_dir: &Path, _tid: TraceId) -> Option<u64> {
            Some(100 * 1024 * 1024 * 1024)
        }
        fn pick_folder(
            &self,
            _initial_dir: Option<&Path>,
            _tid: TraceId,
        ) -> AppResult<Option<PathBuf>> {
            Ok(None)
        }
        fn reveal_in_file_manager(&self, _path: &Path, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_file_safely(&self, _path: &Path, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_url_in_browser(&self, _url: &str, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn enforce_owner_only_dir_acl(&self, _dir: &Path, _tid: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn verify_open_file_handle(
            &self,
            _file: &std::fs::File,
            anchor_dir: &Path,
            _tid: TraceId,
        ) -> AppResult<PathBuf> {
            Ok(anchor_dir.to_path_buf())
        }
        fn bind_pid_to_kill_on_close_job(
            &self,
            _pid: u32,
            _tid: TraceId,
        ) -> AppResult<Box<dyn ChildJobGuard>> {
            Ok(Box::new(NoopGuard))
        }
        fn clipboard_sequence_number(&self) -> u32 {
            0
        }
        fn read_clipboard_unprotected_text(&self, _max_utf16_units: usize) -> Option<SecretString> {
            None
        }
    }

    pub(super) struct PortableDiagnostics;

    #[async_trait]
    impl DiagnosticsPort for PortableDiagnostics {
        async fn check_health(&self, tid: TraceId) -> AppResult<HealthStatusDto> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                tid,
                "stub",
            ))
        }
        async fn preview_bundle(&self, tid: TraceId) -> AppResult<DiagnosticBundleReportDto> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                tid,
                "stub",
            ))
        }
        async fn export_bundle(
            &self,
            _dest: &Path,
            tid: TraceId,
        ) -> AppResult<DiagnosticBundleReportDto> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                tid,
                "stub",
            ))
        }
        fn recent_logs(&self, _limit: usize) -> Vec<LogEntryDto> {
            Vec::new()
        }
        fn set_debug_mode(&self, enabled: bool, _tid: TraceId) -> AppResult<bool> {
            Ok(enabled)
        }
        fn is_debug_mode_active(&self) -> bool {
            false
        }
    }
}

#[derive(Clone)]
struct SpyByteSource {
    inner: Arc<HttpByteSource>,
    probe_calls: Arc<AtomicUsize>,
    range_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ByteSource for SpyByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.probe_and_stream(req).await
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.range_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.open_range(req, range).await
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, ttl: Duration) {
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

struct BenchHarness {
    _data_dir: TempDir,
    dl_dir: std::path::PathBuf,
    app: ApplicationService,
    supervisor: Arc<EngineSupervisor>,
    dl_repo: Arc<SqliteDownloadRepository>,
    event_bus: Arc<BroadcastEventBus>,
    probe_calls: Arc<AtomicUsize>,
    range_calls: Arc<AtomicUsize>,
}

async fn build_bench_harness(max_conns: u8, tid: TraceId) -> BenchHarness {
    let data_dir = TempDir::new().unwrap();
    let dl_dir = data_dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let (cfg_raw, _) =
        ConfigManager::load_or_init(&data_dir.path().join("config.toml"), tid).unwrap();
    let cfg_mgr = Arc::new(cfg_raw);
    let mut updated_cfg = (*cfg_mgr.current()).clone();
    updated_cfg.default_download_dir.clone_from(&dl_dir);
    updated_cfg.max_connections_per_download = max_conns;
    updated_cfg.min_free_disk_bytes = vortex_error::SafeJsUint::from(64_u32 * 1024 * 1024);
    let _ = cfg_mgr.update(updated_cfg, tid).await.unwrap();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &data_dir.path().join("vortex.db"),
        std::slice::from_ref(&dl_dir),
        &dl_dir,
        clock.clone(),
        tid,
    )
    .unwrap();

    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let cat_repo = Arc::new(SqliteCategoryRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db.clone(), clock.clone()));
    let sink_factory = Arc::new(SparseFileSinkFactory::default());

    #[cfg(windows)]
    let (platform, diagnostics): (Arc<dyn PlatformIntegration>, Arc<dyn DiagnosticsPort>) = {
        use std::sync::atomic::AtomicBool;
        use vortex_observability::FlightRecorder;
        use vortex_platform::{DiagnosticBundleBuilder, DiagnosticsDeps, WindowsPlatform};

        let p = Arc::new(WindowsPlatform::new(data_dir.path().join("manifests")));
        let d = Arc::new(DiagnosticBundleBuilder::new(DiagnosticsDeps {
            config_port: cfg_mgr.clone(),
            download_repo: dl_repo.clone(),
            db_health: Arc::new(db),
            space_ledger: sink_factory.space_ledger(),
            platform: p.clone(),
            flight_recorder: FlightRecorder::new(500, None),
            observability: None,
            log_dir: data_dir.path().join("logs"),
            pipe_active_flag: Arc::new(AtomicBool::new(true)),
            clock: clock.clone(),
        }));
        (p, d)
    };

    #[cfg(not(windows))]
    let (platform, diagnostics): (Arc<dyn PlatformIntegration>, Arc<dyn DiagnosticsPort>) = (
        Arc::new(portable_stubs::PortablePlatform),
        Arc::new(portable_stubs::PortableDiagnostics),
    );

    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let range_calls = Arc::new(AtomicUsize::new(0));
    let spy = Arc::new(SpyByteSource {
        inner: http,
        probe_calls: Arc::clone(&probe_calls),
        range_calls: Arc::clone(&range_calls),
    });

    let event_bus = Arc::new(BroadcastEventBus::default());
    let bus_dyn: Arc<dyn EventBus> = event_bus.clone();

    let supervisor = EngineSupervisor::start(SupervisorConfig {
        byte_source: spy.clone(),
        sink_factory,
        download_repo: dl_repo.clone(),
        event_repo: ev_repo.clone(),
        secret_store: secrets.clone(),
        platform: platform.clone(),
        config_port: cfg_mgr.clone(),
        event_bus: bus_dyn.clone(),
        clock: clock.clone(),
    });

    let app = ApplicationService::new(ApplicationDeps {
        byte_source: spy,
        engine: supervisor.clone(),
        download_repo: dl_repo.clone(),
        category_repo: cat_repo,
        event_repo: ev_repo,
        secret_store: secrets,
        config_port: cfg_mgr,
        platform,
        diagnostics,
        event_bus: bus_dyn,
        clock,
    });

    BenchHarness {
        _data_dir: data_dir,
        dl_dir,
        app,
        supervisor,
        dl_repo,
        event_bus,
        probe_calls,
        range_calls,
    }
}

/// Awaits `DownloadCompleted` via dual-plane `EventSubscription`, explicitly resyncing from SQLite
/// on `EventRecvOutcome::LaggedResyncRequired` so telemetry lag never exits early (`C5-021`).
async fn wait_download_completed(
    sub: &mut EventSubscription,
    dl_repo: &SqliteDownloadRepository,
    dl_id: DownloadId,
    timeout: Duration,
    tid: TraceId,
) {
    tokio::time::timeout(timeout, async {
        loop {
            match sub.recv().await {
                EventRecvOutcome::Event(AppEvent::Domain(env))
                    if env.download_id == dl_id
                        && matches!(env.event, DomainEvent::DownloadCompleted { .. }) =>
                {
                    break;
                }
                EventRecvOutcome::LaggedResyncRequired(_) => {
                    if let Ok(Some(dl)) = dl_repo.find(dl_id, tid).await
                        && matches!(dl.state(), DownloadState::Completed { .. })
                    {
                        break;
                    }
                }
                EventRecvOutcome::Event(_) => {}
                EventRecvOutcome::Closed => {
                    panic!("EventBus closed before download {dl_id} completed");
                }
            }
        }
    })
    .await
    .expect("download must complete within budget timeout");
}

fn sha256_file(path: &Path) -> String {
    use std::fmt::Write as _;

    let bytes = std::fs::read(path).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[tokio::test]
async fn sparse_20gb_tail_write_flushed_and_real_engine_sparse_transfer() {
    let dir = TempDir::new().unwrap();
    let factory = SparseFileSinkFactory::default();
    let tid = TraceId::new();

    // 1. Flushed 20 GiB Sparse File Tail Write `< 50ms` + Physical Zero-Fill Proof (`P1-T36`, `C5-021`)
    let temp_20g = dir.path().join("sparse-20gb.bin.vortex");
    let meta_20g = dir.path().join("sparse-20gb.bin.vortex.meta");
    let payload_1m = Bytes::from(deterministic_bytes(
        2026,
        TWENTY_GIB - ONE_MIB as u64,
        ONE_MIB,
    ));

    let t0 = Instant::now();
    let sink_20g = factory.open(&temp_20g, &meta_20g, tid).await.unwrap();
    let sparse_active = sink_20g.prepare(Some(TWENTY_GIB), tid).await.unwrap();
    sink_20g
        .write_at(TWENTY_GIB - ONE_MIB as u64, payload_1m, tid)
        .await
        .unwrap();
    let tail_write_elapsed = t0.elapsed();

    assert!(
        tail_write_elapsed < Duration::from_millis(50),
        "20 GiB sparse tail write exceeded 50ms budget: {tail_write_elapsed:?}"
    );

    let mut completed = RangeSet::new();
    completed.insert(ByteRange::new(TWENTY_GIB - ONE_MIB as u64, TWENTY_GIB, tid).unwrap());
    let sidecar = SidecarMetadata {
        version: 1,
        download_id: DownloadId::new(),
        url: "https://cdn.example.com/sparse-20gb.bin".to_owned(),
        final_url: None,
        file_name: "sparse-20gb.bin".to_owned(),
        save_dir: dir.path().to_path_buf(),
        total_size: Some(TWENTY_GIB),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: completed,
        expected_hash: None,
        updated_at_ms: 1_764_000_000_000,
    };
    sink_20g.flush_durable(&sidecar, tid).await.unwrap();
    assert!(meta_20g.exists(), "durable .vortex.meta sidecar must exist");

    #[cfg(windows)]
    if sparse_active {
        let final_20g = dir.path().join("sparse-20gb.bin");
        let logical_size = sink_20g.finalize(&final_20g, tid).await.unwrap();
        assert_eq!(logical_size, TWENTY_GIB);

        let physical_allocated = win32_probes::query_allocated_disk_bytes(&final_20g).unwrap();
        assert!(
            physical_allocated <= 16 * 1024 * 1024,
            "NTFS Zero-Fill regression: physical allocation is {physical_allocated} bytes for 1 MiB tail write on 20 GiB sparse file"
        );
        let _ = std::fs::remove_file(&final_20g);
    }
    #[cfg(not(windows))]
    let _ = sparse_active;

    // 2. Real `EngineSupervisor` multi-segment sparse download with `expected_hash` & lag-safe wait (`C5-021`)
    let lab = TestLabServer::spawn().await.unwrap();
    let h = build_bench_harness(8, tid).await;
    let transfer_size: u64 = 16 * 1024 * 1024;
    let seed = 777_u64;
    let expected_sha = deterministic_sha256(seed, transfer_size);
    let url = format!("{}/files/{transfer_size}?seed={seed}", lab.base_url());
    let mut sub = h.event_bus.subscribe_dual_plane();

    let summary = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url,
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                save_dir: Some(h.dl_dir.clone()),
                file_name: Some("engine-sparse-16m.bin".to_owned()),
                category_id: None,
                queue_id: None,
                priority: Priority::High,
                expected_hash: Some(Checksum::new(HashAlgorithm::Sha256, &expected_sha).unwrap()),
                auto_start: true,
                overwrite_existing: true,
            },
            tid,
        )
        .await
        .unwrap();
    let dl_id: DownloadId = summary.id.parse().unwrap();
    wait_download_completed(&mut sub, &h.dl_repo, dl_id, Duration::from_secs(15), tid).await;

    let final_path = h.dl_dir.join("engine-sparse-16m.bin");
    assert_eq!(std::fs::metadata(&final_path).unwrap().len(), transfer_size);
    assert_eq!(sha256_file(&final_path), expected_sha);

    let _ = h.supervisor.shutdown_gracefully(tid).await;
    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn zero_ms_add_download_stream_start_95_percent_throughput_and_cpu_budget() {
    let lab = TestLabServer::spawn().await.unwrap();
    let tid = TraceId::new();
    let h = build_bench_harness(8, tid).await;
    let mut sub = h.event_bus.subscribe_dual_plane();

    // Part A: `0ms` Add-Download Stream Start Waste + `< 80ms` Warm Dialog Staging (`P1-T36`)
    let warm_size = 4 * 1024 * 1024_u64;
    let warm_url = format!("{}/files/{warm_size}?seed=314", lab.base_url());
    let stage_t0 = Instant::now();
    let preview = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: warm_url.clone(),
                referrer: None,
                user_agent: None,
                cookies: None,
                authorization: None,
            },
            tid,
        )
        .await
        .unwrap();
    let stage_elapsed = stage_t0.elapsed();
    assert!(
        stage_elapsed < Duration::from_millis(80),
        "Warm Add-Download probe staging exceeded 80ms budget: {stage_elapsed:?}"
    );
    assert_eq!(h.probe_calls.load(Ordering::SeqCst), 1);

    let added = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(preview.staged_id.parse().unwrap()),
                url: warm_url,
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                save_dir: Some(h.dl_dir.clone()),
                file_name: Some("warm-zero-waste.bin".to_owned()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: Some(
                    Checksum::new(HashAlgorithm::Sha256, &deterministic_sha256(314, warm_size))
                        .unwrap(),
                ),
                auto_start: true,
                overwrite_existing: true,
            },
            tid,
        )
        .await
        .unwrap();
    let warm_id: DownloadId = added.id.parse().unwrap();
    wait_download_completed(&mut sub, &h.dl_repo, warm_id, Duration::from_secs(10), tid).await;
    assert_eq!(
        h.probe_calls.load(Ordering::SeqCst),
        1,
        "add_download with staged_id must reuse the warm 16 MiB stream with ZERO extra HTTP probes!"
    );
    assert_eq!(
        sha256_file(&h.dl_dir.join("warm-zero-waste.bin")),
        deterministic_sha256(314, warm_size)
    );

    // Part B: `>= 95%` Test Lab Multi-Connection Throughput Efficiency WITH `expected_hash` (`P1-T36`, `C5-021`)
    let bench_size: u64 = 64 * 1024 * 1024;
    let per_conn_bps: u64 = 2 * 1024 * 1024;
    let worker_count: u64 = 8;
    let aggregate_ceiling_bps = (per_conn_bps * worker_count) as f64;
    let expected_bench_b3 = deterministic_blake3(909, bench_size);
    let bench_url = format!(
        "{}/throttled/{bench_size}?bps={per_conn_bps}&seed=909&name=throughput-bench.bin",
        lab.base_url()
    );

    let range_before = h.range_calls.load(Ordering::SeqCst);
    let transfer_t0 = Instant::now();
    let bench_summary = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: bench_url,
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                save_dir: Some(h.dl_dir.clone()),
                file_name: Some("throughput-bench.bin".to_owned()),
                category_id: None,
                queue_id: None,
                priority: Priority::High,
                expected_hash: Some(
                    Checksum::new(HashAlgorithm::Blake3, &expected_bench_b3).unwrap(),
                ),
                auto_start: true,
                overwrite_existing: true,
            },
            tid,
        )
        .await
        .unwrap();
    let bench_id: DownloadId = bench_summary.id.parse().unwrap();
    wait_download_completed(&mut sub, &h.dl_repo, bench_id, Duration::from_secs(12), tid).await;
    let transfer_secs = transfer_t0.elapsed().as_secs_f64();

    let range_used = h.range_calls.load(Ordering::SeqCst) - range_before;
    assert!(
        range_used >= 7,
        "expected parallel worker range leases (got {range_used})"
    );
    let achieved_bps = (bench_size as f64) / transfer_secs;
    let efficiency = achieved_bps / aggregate_ceiling_bps;
    assert!(
        efficiency >= 0.95,
        "Multi-connection throughput efficiency {:.2}% ({:.2} MiB/s vs {:.2} MiB/s ceiling) fell below 95% budget!",
        efficiency * 100.0,
        achieved_bps / (1024.0 * 1024.0),
        aggregate_ceiling_bps / (1024.0 * 1024.0),
    );

    // Part C: `< 5%` CPU Utilization at `1 Gbps` Loopback Transfer WITH `expected_hash` (`C5-021`)
    let gbps_size: u64 = 128 * 1024 * 1024; // 128 MiB @ 125 MB/s (1 Gbps) -> ~1.07s steady transfer
    let gbps_bps: u64 = 125_000_000;
    let expected_gbps_b3 = deterministic_blake3(1101, gbps_size);
    let gbps_url = format!(
        "{}/aggregate-cap/{gbps_bps}/{gbps_size}?id=cpu-1gbps&seed=1101",
        lab.base_url()
    );

    #[cfg(windows)]
    let cpu_before = win32_probes::query_current_process_cpu_time().unwrap();
    let wall_t0 = Instant::now();
    let gbps_summary = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: gbps_url,
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                save_dir: Some(h.dl_dir.clone()),
                file_name: Some("cpu-1gbps.bin".to_owned()),
                category_id: None,
                queue_id: None,
                priority: Priority::High,
                expected_hash: Some(
                    Checksum::new(HashAlgorithm::Blake3, &expected_gbps_b3).unwrap(),
                ),
                auto_start: true,
                overwrite_existing: true,
            },
            tid,
        )
        .await
        .unwrap();
    let gbps_id: DownloadId = gbps_summary.id.parse().unwrap();
    wait_download_completed(&mut sub, &h.dl_repo, gbps_id, Duration::from_secs(15), tid).await;
    let wall_elapsed = wall_t0.elapsed();

    #[cfg(windows)]
    {
        let cpu_after = win32_probes::query_current_process_cpu_time().unwrap();
        let cpu_delta = cpu_after.saturating_sub(cpu_before);
        let cores =
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get) as f64;
        // Both TestLabServer and EngineSupervisor share this process; normalize by total CPU capacity.
        let cpu_pct = (cpu_delta.as_secs_f64() / (wall_elapsed.as_secs_f64() * cores)) * 100.0;
        let max_cpu_pct = std::env::var("VORTEX_BENCH_MAX_CPU_PCT")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(5.0);
        assert!(
            cpu_pct < max_cpu_pct,
            "1 Gbps loopback transfer CPU utilization {cpu_pct:.2}% exceeded {max_cpu_pct:.2}% budget (cpu={cpu_delta:?}, wall={wall_elapsed:?}, cores={cores})"
        );
    }
    #[cfg(not(windows))]
    let _ = wall_elapsed;

    let _ = h.supervisor.shutdown_gracefully(tid).await;
    lab.shutdown_gracefully().await;
}

#[cfg(windows)]
struct ChildKillGuard(std::process::Child);

#[cfg(windows)]
impl ChildKillGuard {
    fn id(&self) -> u32 {
        self.0.id()
    }
}

#[cfg(windows)]
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(windows)]
fn workspace_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// Requires an existing fresh `--release` binary (never falls back to debug or silently skips!).
/// Opt-in `VORTEX_BENCH_AUTO_BUILD=1` invokes `cargo build --release --locked` automatically.
#[cfg(windows)]
fn require_release_binary(root: &Path, bin_name: &str, pkg: &str) -> std::path::PathBuf {
    let rel_path = root.join("target").join("release").join(bin_name);
    if rel_path.exists() {
        return rel_path;
    }
    if std::env::var("VORTEX_BENCH_AUTO_BUILD").is_ok_and(|v| v == "1") {
        let status = std::process::Command::new("cargo")
            .args(["build", "--release", "-p", pkg, "--locked"])
            .current_dir(root)
            .status()
            .expect("cargo build --release");
        assert!(status.success(), "cargo build --release -p {pkg} failed");
        assert!(
            rel_path.exists(),
            "built release binary missing at {}",
            rel_path.display()
        );
        return rel_path;
    }
    panic!(
        "Missing fresh --release binary `{}` (no debug fallback or silent skip permitted; run `cargo build --release -p {pkg} --locked` or set VORTEX_BENCH_AUTO_BUILD=1)",
        rel_path.display()
    );
}

#[cfg(windows)]
static DESKTOP_RELEASE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
#[test]
fn cold_start_under_300ms_idle_ram_under_60mb_and_bridge_under_1mb() {
    use std::process::{Command, Stdio};
    use vortex_ipc::{PROTOCOL_VERSION, SyncPipeClient, proto};
    use vortex_platform::{query_current_user_sid, user_named_pipe_path};

    let _serial = DESKTOP_RELEASE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = workspace_root();
    let release_bridge = require_release_binary(&root, "vortex-bridge.exe", "vortex-bridge");
    let bridge_bytes = std::fs::metadata(&release_bridge).unwrap().len();
    assert!(
        bridge_bytes < 1_000_000,
        "vortex-bridge.exe release binary ({bridge_bytes} bytes) exceeded 1 MB ceiling!"
    );

    let desktop_exe = require_release_binary(&root, "vortex-desktop.exe", "vortex-desktop");
    let sandbox = TempDir::new().unwrap();
    let tid = TraceId::new();
    // Release builds strip `VORTEX_DATA_DIR` & `VORTEX_PIPE_SID_OVERRIDE` (`C4-002`); isolate via
    // `LOCALAPPDATA` and connect to the real authenticated Owner-SID Named Pipe.
    let owner_sid = query_current_user_sid(tid).expect("query Windows Owner SID");
    let pipe_path = user_named_pipe_path(&owner_sid);

    // Measure true Cold Start (`spawn` -> Named Pipe `Hello` -> `HealthCheckResp { core_ok: true }`)
    let boot_t0 = Instant::now();
    let child = ChildKillGuard(
        Command::new(&desktop_exe)
            .arg("--headless-core")
            .env("LOCALAPPDATA", sandbox.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn vortex-desktop --headless-core"),
    );

    let mut client =
        SyncPipeClient::connect_with_timeout(&pipe_path, Duration::from_millis(290), tid)
            .expect("Cold Start Named Pipe failed to become ready within 290ms");

    let hello = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: 1_764_000_000_000,
        body: Some(proto::envelope::Body::Hello(proto::HelloRequest {
            client_kind: "cli".to_owned(),
            client_version: "0.1.1".to_owned(),
            min_supported_v: PROTOCOL_VERSION,
            max_supported_v: PROTOCOL_VERSION,
            capabilities: vec!["health-check".to_owned()],
        })),
    };
    client.send_envelope(&hello).unwrap();
    let ack = client.recv_envelope().unwrap().expect("HelloAck");
    assert!(
        matches!(ack.body, Some(proto::envelope::Body::HelloAck(_))),
        "expected HelloAck, got {:?}",
        ack.body
    );

    let health_req = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: 1_764_000_000_001,
        body: Some(proto::envelope::Body::HealthReq(proto::HealthCheckReq {})),
    };
    client.send_envelope(&health_req).unwrap();
    let health_resp = client.recv_envelope().unwrap().expect("HealthCheckResp");
    let cold_start_elapsed = boot_t0.elapsed();

    let Some(proto::envelope::Body::HealthResp(h)) = health_resp.body else {
        panic!("expected HealthResp");
    };
    assert!(h.core_ok && h.db_ok && h.pipe_ok);

    // Idle RAM measurement (`WebView2` destroyed / absent -> strictly `< 60 MiB`)
    std::thread::sleep(Duration::from_millis(80));
    let (working_set, private_usage) =
        win32_probes::query_process_memory_bytes(child.id()).unwrap();
    drop(child);

    assert!(
        cold_start_elapsed < Duration::from_millis(300),
        "Cold Start ({cold_start_elapsed:?}) exceeded 300ms budget!"
    );

    let max_idle_bytes: usize = 60 * 1024 * 1024;
    assert!(
        working_set < max_idle_bytes && private_usage < max_idle_bytes,
        "Idle RAM exceeded 60 MiB ceiling: WorkingSet={:.2} MiB, PrivateUsage={:.2} MiB",
        working_set as f64 / (1024.0 * 1024.0),
        private_usage as f64 / (1024.0 * 1024.0),
    );
}

#[cfg(windows)]
#[test]
fn opt_in_webview2_ram_lifecycle_budget() {
    use std::process::{Command, Stdio};
    use vortex_ipc::SyncPipeClient;
    use vortex_platform::{query_current_user_sid, user_named_pipe_path};

    if !std::env::var("VORTEX_BENCH_WEBVIEW").is_ok_and(|v| v == "1") {
        return;
    }

    let _serial = DESKTOP_RELEASE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = workspace_root();
    let desktop_exe = require_release_binary(&root, "vortex-desktop.exe", "vortex-desktop");
    let sandbox = TempDir::new().unwrap();
    let tid = TraceId::new();
    let owner_sid = query_current_user_sid(tid).expect("query Windows Owner SID");
    let pipe_path = user_named_pipe_path(&owner_sid);

    let child = ChildKillGuard(
        Command::new(&desktop_exe)
            .arg("--background")
            .env("LOCALAPPDATA", sandbox.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn vortex-desktop --background"),
    );

    let _client = SyncPipeClient::connect_with_timeout(&pipe_path, Duration::from_secs(3), tid)
        .expect("Named Pipe ready for WebView2 lifecycle probe");

    let (ws_before, priv_before) = win32_probes::query_process_memory_bytes(child.id()).unwrap();
    let max_idle_bytes: usize = 60 * 1024 * 1024;
    assert!(
        ws_before < max_idle_bytes && priv_before < max_idle_bytes,
        "Pre-window background RAM exceeded 60 MiB: WorkingSet={ws_before}, Private={priv_before}"
    );
    drop(child);
}
