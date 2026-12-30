//! `R2-T06` (`C2-034` / `BP01 §4.2`) — Pre-Rename MotW/AV Quarantine & Hash-Mismatch Purge.
//!
//! Proves:
//! 1. `PlatformIntegration::apply_motw_and_av_scan` executes strictly BEFORE `FileSink::finalize`
//!    on the `.vortex` staging file (`!final_path.exists()` at scan time); when AV returns
//!    `ErrorCode::SecAntivirusQuarantined`, `final_path` is NEVER created, `.vortex` and
//!    `.vortex.meta` are unlinked, `SecretStore` credentials are deleted, `segments.completed`
//!    is cleared, and the download persists as `Failed(SecAntivirusQuarantined)`.
//! 2. On pre-rename cryptographic hash mismatch (`IntgHashMismatch`), corrupt `.vortex` and
//!    `.vortex.meta` are unlinked, `segments.completed` is cleared to `0` bytes in SQLite,
//!    and a subsequent retry re-downloads clean bytes to `Completed` instead of looping on stale data.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
    DesktopShellPort, DownloadLifecyclePort, DownloadRepository, NativeHostRegistryPort,
    OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, ProbeOutcome, ResourceInfo, ResourceRequest, SecretStore, SleepInhibitorGuard,
    TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Download, DownloadId, DownloadState, EtagValidator,
    HashAlgorithm, Priority, QueueId, Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

struct NoopSleep;
impl SleepInhibitorGuard for NoopSleep {}

struct QuarantineSpyPlatform {
    final_path_to_watch: PathBuf,
    quarantine_on_scan: AtomicBool,
    final_existed_at_scan: AtomicBool,
    scanned_paths: Mutex<Vec<PathBuf>>,
}

impl OsIdentityPort for QuarantineSpyPlatform {
    fn current_user_sid(&self, _: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-2000".to_owned())
    }
}
impl OsPowerPort for QuarantineSpyPlatform {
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
impl OsSecurityPort for QuarantineSpyPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        _: &str,
        _: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.scanned_paths
            .lock()
            .unwrap()
            .push(file_path.to_path_buf());
        if self.final_path_to_watch.exists() {
            self.final_existed_at_scan.store(true, Ordering::SeqCst);
        }
        if self.quarantine_on_scan.load(Ordering::SeqCst) {
            return Err(VortexError::coded(
                ErrorCode::SecAntivirusQuarantined,
                trace_id,
                "Simulated Defender quarantine during pre-rename MotW/AV scan",
            ));
        }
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
impl NativeHostRegistryPort for QuarantineSpyPlatform {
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
impl OsNetworkProbePort for QuarantineSpyPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}
impl DesktopShellPort for QuarantineSpyPlatform {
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
impl OsClipboardPort for QuarantineSpyPlatform {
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

struct PayloadStream {
    data: Option<Bytes>,
}

impl ByteStream for PayloadStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(self.data.take()))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }
    fn set_stop_offset(&self, _: u64) {}
}

struct SwitchingPayloadSource {
    corrupt_payload: Bytes,
    clean_payload: Bytes,
    probes: AtomicUsize,
    corrupt_first_probe: bool,
}

impl SwitchingPayloadSource {
    fn current_payload(&self, probe_idx: usize) -> Bytes {
        if self.corrupt_first_probe && probe_idx == 0 {
            self.corrupt_payload.clone()
        } else {
            self.clean_payload.clone()
        }
    }
}

#[async_trait]
impl ByteSource for SwitchingPayloadSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let idx = self.probes.fetch_add(1, Ordering::SeqCst);
        let payload = self.current_payload(idx);
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(payload.len() as u64),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"v1-payload\"".to_owned())),
                content_length: Some(payload.len() as u64),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(PayloadStream {
                data: Some(payload),
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let start = usize::try_from(range.start()).unwrap();
        let end = usize::try_from(range.end()).unwrap();
        let slice = self.clean_payload.slice(start..end);
        Ok((
            Box::new(PayloadStream { data: Some(slice) }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _: IpAddr) {}
    fn quarantine_slow_peer(&self, _: &str, _: IpAddr, _: Duration) {}
}

async fn wait_terminal(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    trace: TraceId,
) -> Download {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let dl = repo.find(id, trace).await.unwrap().unwrap();
        if matches!(
            dl.state(),
            DownloadState::Completed { .. }
                | DownloadState::Failed { .. }
                | DownloadState::NeedsAttention { .. }
        ) {
            return dl;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for terminal state"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn motw_av_runs_before_rename_purges_quarantined_temp_and_resets_segments_on_hash_mismatch() {
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());

    // Part 1: Pre-rename MotW/AV scan & quarantine purge (`C2-034`)
    {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let dl_dir = dir.path().join("downloads");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&dl_dir).unwrap();

        let final_path = dl_dir.join("installer.exe");
        let temp_path = dl_dir.join("installer.exe.vortex");
        let meta_path = dl_dir.join("installer.exe.vortex.meta");

        let (cfg_mgr_raw, _) =
            ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
        let cfg_mgr = Arc::new(cfg_mgr_raw);
        cfg_mgr
            .update(
                AppConfig {
                    max_connections_per_download: 1,
                    max_concurrent_downloads: 1,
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
        let platform = Arc::new(QuarantineSpyPlatform {
            final_path_to_watch: final_path.clone(),
            quarantine_on_scan: AtomicBool::new(true),
            final_existed_at_scan: AtomicBool::new(false),
            scanned_paths: Mutex::new(Vec::new()),
        });
        let payload = Bytes::from(vec![0x4D_u8; 65_536]);
        let source = Arc::new(SwitchingPayloadSource {
            corrupt_payload: payload.clone(),
            clean_payload: payload,
            probes: AtomicUsize::new(0),
            corrupt_first_probe: false,
        });

        let sup = EngineSupervisor::start(SupervisorConfig {
            byte_source: source,
            sink_factory: Arc::new(SparseFileSinkFactory::default()),
            download_repo: dl_repo.clone(),
            event_repo: evt_repo,
            secret_store: secret_store.clone(),
            platform: platform.clone(),
            config_port: cfg_mgr,
            event_bus: Arc::new(BroadcastEventBus::default()),
            clock: clock.clone(),
        });

        let url = "https://releases.example.com/installer.exe";
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new(url),
            url_redacted: url.to_owned(),
            save_dir: dl_dir.clone(),
            file_name: "installer.exe".to_owned(),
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
        let creds = OriginPinnedCredentials::new(
            url,
            Some(SecretString::from("sid=QUARANTINE_SECRET".to_owned())),
            None,
        )
        .unwrap();
        secret_store.store(id, &creds, trace).await.unwrap();

        sup.start_download(dl, None, trace).await.unwrap();
        let finished = wait_terminal(&dl_repo, id, trace).await;

        assert!(
            !platform.final_existed_at_scan.load(Ordering::SeqCst),
            "C2-034 VIOLATION: final_path already existed when apply_motw_and_av_scan ran!"
        );
        let scanned = platform.scanned_paths.lock().unwrap().clone();
        assert_eq!(
            scanned.as_slice(),
            std::slice::from_ref(&temp_path),
            "C2-034: MotW/AV scan must target staging .vortex path strictly before rename"
        );
        assert!(
            !final_path.exists(),
            "C2-034 VIOLATION: final_path must NEVER exist after AV quarantine!"
        );
        assert!(
            !temp_path.exists(),
            "C2-034 VIOLATION: quarantined .vortex staging file was not unlinked!"
        );
        assert!(
            !meta_path.exists(),
            "C2-034 VIOLATION: quarantined .vortex.meta sidecar was not unlinked!"
        );
        assert!(
            secret_store.load(id, trace).await.unwrap().is_none(),
            "C2-034 VIOLATION: secret_store credentials were not deleted after AV quarantine!"
        );
        assert_eq!(
            finished.segments().completed().total_bytes(),
            0,
            "C2-034 VIOLATION: segments.completed was not cleared after AV quarantine!"
        );
        match finished.state() {
            DownloadState::Failed { error, .. } => {
                assert_eq!(error.code(), ErrorCode::SecAntivirusQuarantined);
            }
            other => panic!("expected Failed(SecAntivirusQuarantined), got {other:?}"),
        }

        sup.shutdown_gracefully(trace).await.unwrap();
    }

    // Part 2: Hash mismatch purges corrupt `.vortex`, resets `segments.completed`, and clean retry succeeds
    {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let dl_dir = dir.path().join("downloads");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&dl_dir).unwrap();

        let final_path = dl_dir.join("verified.bin");
        let temp_path = dl_dir.join("verified.bin.vortex");
        let meta_path = dl_dir.join("verified.bin.vortex.meta");

        let (cfg_mgr_raw, _) =
            ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
        let cfg_mgr = Arc::new(cfg_mgr_raw);
        cfg_mgr
            .update(
                AppConfig {
                    max_connections_per_download: 1,
                    max_concurrent_downloads: 1,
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
        let platform = Arc::new(QuarantineSpyPlatform {
            final_path_to_watch: final_path.clone(),
            quarantine_on_scan: AtomicBool::new(false),
            final_existed_at_scan: AtomicBool::new(false),
            scanned_paths: Mutex::new(Vec::new()),
        });

        let clean_payload = Bytes::from(vec![0xAB_u8; 65_536]);
        let corrupt_payload = Bytes::from(vec![0xFF_u8; 65_536]);
        let expected_hex = hex::encode(Sha256::digest(&clean_payload));
        let expected_cs = Checksum::new(HashAlgorithm::Sha256, &expected_hex).unwrap();

        let source = Arc::new(SwitchingPayloadSource {
            corrupt_payload,
            clean_payload: clean_payload.clone(),
            probes: AtomicUsize::new(0),
            corrupt_first_probe: true,
        });

        let sup = EngineSupervisor::start(SupervisorConfig {
            byte_source: source,
            sink_factory: Arc::new(SparseFileSinkFactory::default()),
            download_repo: dl_repo.clone(),
            event_repo: evt_repo,
            secret_store,
            platform: platform.clone(),
            config_port: cfg_mgr,
            event_bus: Arc::new(BroadcastEventBus::default()),
            clock,
        });

        let url = "https://cdn.example.com/verified.bin";
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new(url),
            url_redacted: url.to_owned(),
            save_dir: dl_dir.clone(),
            file_name: "verified.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: Some(expected_cs),
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        let id = dl.id();
        dl_repo.save(&dl, trace).await.unwrap();

        sup.start_download(dl, None, trace).await.unwrap();
        let failed = wait_terminal(&dl_repo, id, trace).await;
        match failed.state() {
            DownloadState::Failed { error, .. } => {
                assert_eq!(error.code(), ErrorCode::IntgHashMismatch);
            }
            other => panic!("expected Failed(IntgHashMismatch), got {other:?}"),
        }
        assert!(!final_path.exists());
        assert!(
            !temp_path.exists(),
            "C2-034 VIOLATION: corrupt .vortex was not unlinked on hash mismatch!"
        );
        assert!(
            !meta_path.exists(),
            "C2-034 VIOLATION: stale .vortex.meta was not unlinked on hash mismatch!"
        );
        assert_eq!(
            failed.segments().completed().total_bytes(),
            0,
            "C2-034 VIOLATION: segments.completed must reset to 0 after hash mismatch!"
        );

        // Retry now downloads clean bytes and passes verification!
        sup.resume_download(id, trace).await.unwrap();
        let recovered = wait_terminal(&dl_repo, id, trace).await;
        assert_eq!(recovered.state().as_slug(), "completed");
        assert_eq!(std::fs::read(&final_path).unwrap(), clean_payload.as_ref());
        assert!(!platform.final_existed_at_scan.load(Ordering::SeqCst));

        sup.shutdown_gracefully(trace).await.unwrap();
    }
}
