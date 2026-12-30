//! `R2-T06` (`C2-029` / `BP01 §4.2`) — `TH-28` Cross-Origin Redirect Range-Worker Isolation.
//!
//! Proves that when `probe_and_stream` redirects across origins (`https://origin-a.example` ->
//! `https://cdn-b.untrusted.example`), ALL subsequent `open_range` requests strip `Cookie`,
//! `Authorization`, cross-origin `Referer`, and sensitive custom headers, leaking `0` bytes of
//! secrets to `cdn-b`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
    DesktopShellPort, DownloadLifecyclePort, DownloadRepository, NativeHostRegistryPort,
    OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, ProbeOutcome, ResourceInfo, ResourceRequest, SecretStore, SleepInhibitorGuard,
    TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Download, DownloadId, DownloadState, EtagValidator, Priority, QueueId,
    Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::TraceId;
use vortex_io::SparseFileSinkFactory;
use vortex_observability::{ExposeSecret, SecretString};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

struct NoopSleep;
impl SleepInhibitorGuard for NoopSleep {}

struct MockPlatform;

impl OsIdentityPort for MockPlatform {
    fn current_user_sid(&self, _: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-1000".to_owned())
    }
}
impl OsPowerPort for MockPlatform {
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
impl OsSecurityPort for MockPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _: &Path,
        _: &str,
        _: Option<&str>,
        _: TraceId,
    ) -> AppResult<()> {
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
impl NativeHostRegistryPort for MockPlatform {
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
impl OsNetworkProbePort for MockPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }
    fn is_metered_connection(&self) -> bool {
        false
    }
}
impl DesktopShellPort for MockPlatform {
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
impl OsClipboardPort for MockPlatform {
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

struct DeterministicRangeStream {
    cursor: u64,
    end: u64,
    chunk_size: usize,
}

impl ByteStream for DeterministicRangeStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.cursor >= self.end {
            return Poll::Ready(Ok(None));
        }
        let take = usize::try_from(self.end - self.cursor)
            .unwrap_or(self.chunk_size)
            .min(self.chunk_size);
        let fill = u8::try_from((self.cursor / 65_536) % 251).unwrap_or(0x5A);
        self.cursor += take as u64;
        Poll::Ready(Ok(Some(Bytes::from(vec![fill; take]))))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: Some(5_000),
            min_rtt_us: Some(4_000),
            is_proxied: false,
            reused_connection: true,
            is_http2: false,
            remote_ip: None,
        }
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

#[derive(Debug, Clone)]
struct RecordedRangeRequest {
    url: String,
    cookies: Option<String>,
    authorization: Option<String>,
    referrer: Option<String>,
    headers: BTreeMap<String, String>,
}

struct RedirectingProbeSource {
    total_size: u64,
    redirect_target: String,
    recorded_probe_reqs: Mutex<Vec<RecordedRangeRequest>>,
    recorded_range_reqs: Mutex<Vec<RecordedRangeRequest>>,
}

impl RedirectingProbeSource {
    fn capture(req: &ResourceRequest) -> RecordedRangeRequest {
        RecordedRangeRequest {
            url: req.url.clone(),
            cookies: req.cookies.as_ref().map(|s| s.expose_secret().to_owned()),
            authorization: req
                .authorization
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
            referrer: req.referrer.clone(),
            headers: req.headers.clone(),
        }
    }
}

#[async_trait]
impl ByteSource for RedirectingProbeSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.recorded_probe_reqs
            .lock()
            .unwrap()
            .push(Self::capture(req));
        let info = ResourceInfo {
            final_url: self.redirect_target.clone(),
            total_size: Some(self.total_size),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: Some("archive.iso".to_owned()),
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: Some(EtagValidator::Strong("\"v1-redirect\"".to_owned())),
                content_length: Some(self.total_size),
                ..ResumeValidators::default()
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        let initial = DeterministicRangeStream {
            cursor: 0,
            end: self.total_size,
            chunk_size: 65_536,
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(initial),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.recorded_range_reqs
            .lock()
            .unwrap()
            .push(Self::capture(req));
        let stream = DeterministicRangeStream {
            cursor: range.start(),
            end: range.end(),
            chunk_size: 65_536,
        };
        Ok((Box::new(stream), TransportMetrics::default()))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn range_workers_strip_cookies_and_auth_after_cross_origin_probe_redirect() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());

    let (cfg_mgr_raw, _) =
        ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr_raw);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 4,
                max_concurrent_downloads: 1,
                auto_scale_connections: false,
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
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let event_bus = Arc::new(BroadcastEventBus::default());

    let total_size: u64 = 16 * 1024 * 1024;
    let origin_a_url = "https://origin-a.example/archive.iso";
    let cdn_b_url = "https://cdn-b.untrusted.example/archive.iso";

    let source = Arc::new(RedirectingProbeSource {
        total_size,
        redirect_target: cdn_b_url.to_owned(),
        recorded_probe_reqs: Mutex::new(Vec::new()),
        recorded_range_reqs: Mutex::new(Vec::new()),
    });

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: source.clone(),
        sink_factory,
        download_repo: dl_repo.clone(),
        event_repo: evt_repo,
        secret_store: secret_store.clone(),
        platform: Arc::new(MockPlatform),
        config_port: cfg_mgr,
        event_bus,
        clock,
    });

    let mut res = Resource::new(origin_a_url);
    res.referrer = Some("https://origin-a.example/private?token=SECRET_REF".to_owned());
    res.headers
        .insert("X-Api-Key".to_owned(), "SECRET_API_KEY".to_owned());
    res.max_chunk_lease_bytes = Some(2 * 1024 * 1024);

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: res,
        url_redacted: origin_a_url.to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "archive.iso".to_owned(),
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

    let pinned = OriginPinnedCredentials::new(
        origin_a_url,
        Some(SecretString::from("session=SECRET_A".to_owned())),
        Some(SecretString::from("Bearer JWT_A".to_owned())),
    )
    .unwrap();
    secret_store.store(id, &pinned, trace).await.unwrap();

    sup.start_download(dl, None, trace).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let cur = dl_repo.find(id, trace).await.unwrap().unwrap();
        if matches!(
            cur.state(),
            DownloadState::Completed { .. } | DownloadState::Failed { .. }
        ) {
            assert_eq!(cur.state().as_slug(), "completed");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for redirected range download"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let probe_reqs = source.recorded_probe_reqs.lock().unwrap().clone();
    assert_eq!(probe_reqs.len(), 1);
    let first_probe = probe_reqs.first().unwrap();
    assert_eq!(first_probe.url, origin_a_url);
    assert_eq!(first_probe.cookies.as_deref(), Some("session=SECRET_A"));
    assert_eq!(first_probe.authorization.as_deref(), Some("Bearer JWT_A"));

    let range_reqs = source.recorded_range_reqs.lock().unwrap().clone();
    assert!(
        !range_reqs.is_empty(),
        "expected multi-connection range workers to issue open_range requests to {cdn_b_url}"
    );
    for req in &range_reqs {
        assert_eq!(req.url, cdn_b_url);
        assert!(
            req.cookies.is_none(),
            "C2-029 TH-28 VIOLATION: Cookie leaked to cross-origin redirect target: {:?}",
            req.cookies
        );
        assert!(
            req.authorization.is_none(),
            "C2-029 TH-28 VIOLATION: Authorization leaked to cross-origin redirect target: {:?}",
            req.authorization
        );
        assert!(
            req.headers.is_empty(),
            "C2-029 TH-28 VIOLATION: Custom sensitive headers leaked to cross-origin target: {:?}",
            req.headers
        );
        assert!(
            req.referrer
                .as_deref()
                .is_none_or(|r| !r.contains("SECRET_REF")),
            "C2-029 TH-28 VIOLATION: Unsanitized cross-origin Referer leaked: {:?}",
            req.referrer
        );
    }

    sup.shutdown_gracefully(trace).await.unwrap();
}
