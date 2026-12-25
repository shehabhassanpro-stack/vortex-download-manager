//! End-to-End Integration Tests for `P2-T14` Link Refresh Core Flow & `64 KiB` Byte-Prefix Sanity Check.
//!
//! Verifies:
//! 1. Happy-path expiring signed token (`/expiring-token/...` -> `410` mid-transfer -> `NeedsAttention`
//!    `VTX-RES-002` -> `begin_link_refresh` referrer launch + IPC push -> refreshed token with new `ETag` ->
//!    `64 KiB` byte-prefix check passes -> resumes from saved offset -> `100% SHA-256` match!).
//! 2. `64 KiB` prefix mismatch guard (`VTX-RES-003`) with identical `Content-Length`, leaving `.vortex`
//!    bytes and SQLite `SegmentMap`/`URL`/`validators` 100% untouched, plus `UX-M03` deleted `.vortex` (`VTX-DISK-006`).
//! 3. Non-zero offset partial segment verification (`[131_072, 262_144)` on disk -> bounded `open_range`
//!    check at offset `131_072` -> mismatch rejected, match resumes & completes with `100% SHA-256`).
//! 4. `TH-28` Cross-CDN Origin-Pinned Cookie Rotation (`cdn-a.test` -> `cdn-b.test` purges `tok_a=secret1`
//!    and never leaks `tok_a` to `cdn-b`, sending only `tok_b=secret2` pinned to `cdn-b.test`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use vortex_application::{
    AddDownloadCommand, AppConfig, AppEvent, AppResult, ApplicationService,
    BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort, DiagnosticBundleReportDto,
    DiagnosticsPort, DownloadRepository, EventBus, HealthStatusDto, LinkRefreshCandidateCommand,
    LinkRefreshLaunchMode, LogEntryDto, OriginPinnedCredentials, PlatformIntegration, ProbeOutcome,
    ResourceInfo, ResourceRequest, SecretStore, SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{
    ByteRange, CategoryId, Download, DownloadCommand, DownloadId, DownloadState, EtagValidator,
    Priority, QueueId, Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::{ExposeSecret, SecretString};
use vortex_storage::{
    SqliteCategoryRepository, SqliteDatabase, SqliteDownloadRepository, SqliteEventLogRepository,
    SqliteQueueRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_bytes, deterministic_sha256};

// ----------------------------------------------------------------------------
// Minimal Deterministic Test Harness Adapters
// ----------------------------------------------------------------------------

struct StaticConfigPort {
    tx: watch::Sender<Arc<AppConfig>>,
}

impl StaticConfigPort {
    fn new(cfg: AppConfig) -> Self {
        let (tx, _) = watch::channel(Arc::new(cfg));
        Self { tx }
    }
}

#[async_trait]
impl ConfigPort for StaticConfigPort {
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

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

#[derive(Default)]
struct RecordingPlatform {
    opened_urls: Mutex<Vec<String>>,
}

impl RecordingPlatform {
    fn opened_urls(&self) -> Vec<String> {
        self.opened_urls.lock().map_or_default(|v| v.clone())
    }
}

#[async_trait]
impl PlatformIntegration for RecordingPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }

    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
    }

    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(vec![])
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        vec![]
    }

    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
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

    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn clipboard_sequence_number(&self) -> u32 {
        0
    }

    fn read_clipboard_unprotected_text(&self, _max_utf16_units: usize) -> Option<SecretString> {
        None
    }
}

#[derive(Default)]
struct InMemorySecretStore {
    entries: Mutex<BTreeMap<DownloadId, OriginPinnedCredentials>>,
    delete_count: Mutex<u64>,
}

impl InMemorySecretStore {
    fn delete_count(&self) -> u64 {
        self.delete_count.lock().map_or(0, |c| *c)
    }

    fn peek(&self, id: DownloadId) -> Option<OriginPinnedCredentials> {
        self.entries.lock().ok().and_then(|m| m.get(&id).cloned())
    }
}

#[async_trait]
impl SecretStore for InMemorySecretStore {
    async fn store(
        &self,
        download_id: DownloadId,
        creds: &OriginPinnedCredentials,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(download_id, creds.clone());
        }
        Ok(())
    }

    async fn load(
        &self,
        download_id: DownloadId,
        _trace_id: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        Ok(self.peek(download_id))
    }

    async fn delete(&self, download_id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(&download_id);
        }
        if let Ok(mut cnt) = self.delete_count.lock() {
            *cnt += 1;
        }
        Ok(())
    }
}

struct StubDiagnostics;

#[async_trait]
impl DiagnosticsPort for StubDiagnostics {
    async fn check_health(&self, _trace_id: TraceId) -> AppResult<HealthStatusDto> {
        Ok(HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: SafeJsUint::saturating_new(100 * 1024 * 1024 * 1024),
            quarantined_records: SafeJsUint::default(),
            debug_mode_active: false,
            browsers: vec![],
        })
    }

    async fn preview_bundle(&self, _trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            files: vec![],
            total_zip_bytes: SafeJsUint::default(),
        })
    }

    async fn export_bundle(
        &self,
        _dest_zip_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            files: vec![],
            total_zip_bytes: SafeJsUint::default(),
        })
    }

    fn recent_logs(&self, _limit: usize) -> Vec<LogEntryDto> {
        vec![]
    }

    fn set_debug_mode(&self, enabled: bool, _trace_id: TraceId) -> AppResult<bool> {
        Ok(enabled)
    }

    fn is_debug_mode_active(&self) -> bool {
        false
    }
}

struct TestHarness {
    _tmp: tempfile::TempDir,
    save_dir: PathBuf,
    app: Arc<ApplicationService>,
    dl_repo: Arc<SqliteDownloadRepository>,
    secrets: Arc<InMemorySecretStore>,
    platform: Arc<RecordingPlatform>,
    event_bus: Arc<BroadcastEventBus>,
}

fn build_harness(byte_source: Arc<dyn ByteSource>, max_conns: u8) -> TestHarness {
    let tmp = tempfile::tempdir().unwrap();
    let save_dir = tmp.path().join("downloads");
    std::fs::create_dir_all(&save_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &tmp.path().join("vortex.db"),
        std::slice::from_ref(&save_dir),
        &save_dir,
        clock.clone(),
        TraceId::new(),
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let cat_repo = Arc::new(SqliteCategoryRepository::new(db.clone()));
    let queue_repo = Arc::new(SqliteQueueRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db));
    let secrets = Arc::new(InMemorySecretStore::default());
    let platform = Arc::new(RecordingPlatform::default());
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let event_bus = Arc::new(BroadcastEventBus::default());
    let bus_dyn: Arc<dyn EventBus> = event_bus.clone();

    let cfg = AppConfig {
        default_download_dir: save_dir.clone(),
        max_connections_per_download: max_conns,
        auto_scale_connections: false,
        allow_private_network: true,
        min_free_disk_bytes: SafeJsUint::saturating_new(16 * 1024 * 1024),
        ..AppConfig::default()
    };
    let cfg_port: Arc<dyn ConfigPort> = Arc::new(StaticConfigPort::new(cfg));

    let supervisor = EngineSupervisor::start(
        Arc::clone(&byte_source),
        sink_factory.clone(),
        dl_repo.clone(),
        ev_repo.clone(),
        secrets.clone(),
        platform.clone(),
        cfg_port.clone(),
        bus_dyn.clone(),
        clock.clone(),
        None,
    );

    let app = Arc::new(
        ApplicationService::new(
            byte_source,
            supervisor,
            dl_repo.clone(),
            cat_repo,
            ev_repo,
            secrets.clone(),
            cfg_port,
            platform.clone(),
            Arc::new(StubDiagnostics),
            bus_dyn,
            clock,
        )
        .with_queue_repo(queue_repo)
        .with_sink_factory(sink_factory),
    );

    TestHarness {
        _tmp: tmp,
        save_dir,
        app,
        dl_repo,
        secrets,
        platform,
        event_bus,
    }
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    hex::encode(Sha256::digest(&bytes))
}

async fn wait_until_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    target_slug: &str,
    timeout: Duration,
) -> Download {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(dl) = repo.find(id, TraceId::new()).await.unwrap()
            && dl.state().as_slug() == target_slug
        {
            return dl;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for download {id} to reach `{target_slug}`"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ----------------------------------------------------------------------------
// Test 1: Happy-Path Expiring Signed Token (410 -> NeedsAttention -> 64 KiB Refresh -> 100% SHA-256)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn expiring_signed_token_refreshes_with_64kib_prefix_check_and_completes_with_exact_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock,
            HttpClientConfig {
                allow_private_network: true,
                enable_http2: false,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let h = build_harness(http, 1);

    let size: u64 = 2 * 1024 * 1024; // 2 MiB
    let seed: u64 = 42;
    let expected_sha256 = deterministic_sha256(seed, size);
    let referrer_url = format!("{}/download-source", lab.base_url());
    // Emit 768 KiB (> 512 KiB coalesced write flush -> >= 256 KiB durable on `.vortex`), then expire token with 410 Gone!
    let expired_url = format!(
        "{}/expiring-token/tok-v1/{size}?seed={seed}&expire_after_bytes=786432&status=410",
        lab.base_url()
    );

    let trace = TraceId::new();
    let added = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: expired_url,
                referrer: Some(referrer_url.clone()),
                user_agent: Some("VortexLinkRefreshTest/1.0".to_owned()),
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: Some("signed-release.bin".to_owned()),
                save_dir: Some(h.save_dir.clone()),
                category_id: Some(CategoryId::other()),
                queue_id: Some(QueueId::main_queue()),
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: true,
                overwrite_existing: true,
            },
            trace,
        )
        .await
        .unwrap();
    let dl_id = DownloadId::parse(&added.id).unwrap();

    // 1. Wait until `tok-v1` expires mid-transfer and transitions to `NeedsAttention (VTX-RES-002)`!
    let paused_expired = wait_until_state(
        &h.dl_repo,
        dl_id,
        "needs_attention",
        Duration::from_secs(15),
    )
    .await;
    assert!(
        matches!(
            paused_expired.state(),
            DownloadState::NeedsAttention {
                reason_code: ErrorCode::ResLinkExpired,
                ..
            }
        ),
        "Expected NeedsAttention(VTX-RES-002), got {:?}",
        paused_expired.state()
    );
    let bytes_before_refresh = paused_expired.downloaded_bytes();
    assert!(
        bytes_before_refresh >= 256 * 1024,
        "Expected >= 256 KiB durably flushed before expiration, got {bytes_before_refresh}"
    );
    assert!(paused_expired.temp_path().exists());

    // 2. Call `begin_link_refresh` -> validates `TH-03` referrer, opens browser, pushes `LinkRefreshRequested`!
    let mut bus_rx = h.event_bus.subscribe();
    let session = h.app.begin_link_refresh(dl_id, trace).await.unwrap();
    assert_eq!(session.mode, LinkRefreshLaunchMode::ReferrerOpened);
    assert_eq!(h.platform.opened_urls(), vec![referrer_url.clone()]);
    assert!(h.app.active_link_refresh_session(dl_id).await.is_some());

    let push_ev = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(AppEvent::LinkRefreshRequested(payload)) = bus_rx.recv().await
                && payload.download_id == dl_id
            {
                return payload;
            }
        }
    })
    .await
    .expect("EventBus must emit LinkRefreshRequested for IPC server push");
    assert_eq!(push_ev.referrer_url, referrer_url);
    assert_eq!(push_ev.expected_size_bytes, Some(size));

    // 3. Submit refreshed signed URL (`tok-v2`, DIFFERENT ETag `"tok-tok-v2-s42"`, SAME `seed = 42` bytes!)
    let fresh_url = format!(
        "{}/expiring-token/tok-v2/{size}?seed={seed}",
        lab.base_url()
    );
    let resumed_dto = h
        .app
        .apply_manual_link_refresh(dl_id, fresh_url, trace)
        .await
        .unwrap();
    assert_eq!(resumed_dto.state_slug, "probing");
    assert!(h.app.active_link_refresh_session(dl_id).await.is_none());

    // 4. Wait for completion and verify 100% SHA-256 + resumed from saved offset!
    let completed = wait_until_state(&h.dl_repo, dl_id, "completed", Duration::from_secs(15)).await;
    assert!(completed.final_path().exists());
    assert_eq!(sha256_file(&completed.final_path()), expected_sha256);

    // Verify `tok-v2` resumed from saved offset (did NOT re-download the completed `[64 KiB, bytes_before_refresh)` region!)
    let tok2_ranges = lab.token_ranges("tok-v2");
    assert!(
        tok2_ranges
            .iter()
            .any(|&(start, _)| start >= bytes_before_refresh),
        "Expected tok-v2 to resume from saved offset >= {bytes_before_refresh}, got {tok2_ranges:?}"
    );
}

// ----------------------------------------------------------------------------
// Test 2: 64 KiB Prefix Mismatch Guard (`VTX-RES-003`) & Deleted `.vortex` (`VTX-DISK-006`)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn prefix_mismatch_with_identical_size_rejects_vtx_res_003_and_preserves_disk_and_db() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock,
            HttpClientConfig {
                allow_private_network: true,
                enable_http2: false,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let h = build_harness(http, 2);
    let trace = TraceId::new();

    let size: u64 = 1024 * 1024; // 1 MiB
    let orig_seed: u64 = 42;
    let partial_len: u64 = 256 * 1024;
    let orig_url = format!(
        "{}/expiring-token/expired-a/{size}?seed={orig_seed}",
        lab.base_url()
    );
    lab.expire_token("expired-a");

    let (mut dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(orig_url.clone()),
        orig_url.clone(),
        h.save_dir.clone(),
        "mismatch-guard.bin".to_owned(),
        CategoryId::other(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    let orig_validators = ResumeValidators {
        etag: EtagValidator::parse(r#""orig-etag-v1""#),
        last_modified: None,
        content_length: Some(size),
    };
    dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(size),
            supports_range: true,
            validators: orig_validators.clone(),
            final_url: Some(orig_url.clone()),
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_020,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: vortex_domain::WorkerId::new(1),
            chunk: ByteRange::try_new(0, partial_len).unwrap(),
            speed_fast_bps: 100_000.0,
            speed_slow_bps: 100_000.0,
            eta_secs: Some(5),
        },
        1_030,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "HTTP 403 expired".to_owned(),
        },
        1_040,
        trace,
    )
    .unwrap();

    // Write real `seed = 42` partial bytes to `.vortex`
    let partial_bytes = deterministic_bytes(orig_seed, 0, usize::try_from(partial_len).unwrap());
    std::fs::write(dl.temp_path(), &partial_bytes).unwrap();
    let disk_sha_before = sha256_file(&dl.temp_path());
    h.dl_repo.save(&dl, trace).await.unwrap();

    // Submit candidate with EXACT SAME `Content-Length` (`1 MiB`), but DIFFERENT bytes (`seed = 999`)!
    let wrong_file_url = format!("{}/files/{size}?seed=999", lab.base_url());
    let err = h
        .app
        .apply_manual_link_refresh(dl.id(), wrong_file_url, trace)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResResourceChanged);

    // Verify `.vortex` bytes & SQLite state/URL/validators/segments are 100% untouched!
    assert_eq!(sha256_file(&dl.temp_path()), disk_sha_before);
    let stored = h.dl_repo.find(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(stored.state().as_slug(), "needs_attention");
    assert_eq!(stored.resource().url, orig_url);
    assert_eq!(stored.resource().validators, orig_validators);
    assert_eq!(stored.segments().completed(), dl.segments().completed());

    // Also verify `UX-M03` deleted `.vortex` -> `VTX-DISK-006` without recreating an empty `.vortex`!
    std::fs::remove_file(dl.temp_path()).unwrap();
    let good_url = format!("{}/files/{size}?seed={orig_seed}", lab.base_url());
    let missing_err = h
        .app
        .apply_manual_link_refresh(dl.id(), good_url, trace)
        .await
        .unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::DiskPartialFileMissing);
    assert!(!dl.temp_path().exists());
}

// ----------------------------------------------------------------------------
// Test 3: Non-Zero Offset Segment Prefix Verification (`[131_072, 262_144)` on disk)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn nonzero_offset_completed_segment_verifies_via_bounded_range_and_completes_sha256() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock,
            HttpClientConfig {
                allow_private_network: true,
                enable_http2: false,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let h = build_harness(http, 2);
    let trace = TraceId::new();

    let size: u64 = 512 * 1024;
    let seed: u64 = 77;
    let expected_sha256 = deterministic_sha256(seed, size);
    let orig_url = format!(
        "{}/expiring-token/nonzero-old/{size}?seed={seed}",
        lab.base_url()
    );

    let (mut dl, _) = Download::new_pending(
        DownloadId::new(),
        Resource::new(orig_url.clone()),
        orig_url,
        h.save_dir.clone(),
        "nonzero-offset.bin".to_owned(),
        CategoryId::other(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(size),
            supports_range: true,
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""nz-v1""#),
                last_modified: None,
                content_length: Some(size),
            },
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_020,
        trace,
    )
    .unwrap();
    // Only `[131_072, 262_144)` is completed; byte 0 was NOT downloaded yet!
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: vortex_domain::WorkerId::new(2),
            chunk: ByteRange::try_new(131_072, 262_144).unwrap(),
            speed_fast_bps: 100_000.0,
            speed_slow_bps: 100_000.0,
            eta_secs: Some(2),
        },
        1_030,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "expired".to_owned(),
        },
        1_040,
        trace,
    )
    .unwrap();

    // Populate `.vortex` with zeros at `[0, 131_072)` and valid `seed = 77` bytes at `[131_072, 262_144)`
    let mut partial = vec![0_u8; 262_144];
    let slice_bytes = deterministic_bytes(seed, 131_072, 131_072);
    if let Some(dst) = partial.get_mut(131_072..262_144) {
        dst.copy_from_slice(&slice_bytes);
    }
    std::fs::write(dl.temp_path(), &partial).unwrap();
    h.dl_repo.save(&dl, trace).await.unwrap();

    // Mismatched seed at offset 131_072 MUST be rejected with VTX-RES-003!
    let wrong_url = format!("{}/files/{size}?seed=88", lab.base_url());
    let mismatch_err = h
        .app
        .apply_manual_link_refresh(dl.id(), wrong_url, trace)
        .await
        .unwrap_err();
    assert_eq!(mismatch_err.code(), ErrorCode::ResResourceChanged);

    // Matching seed at offset 131_072 passes bounded range check & reuses warm offset-0 stream!
    let fresh_url = format!("{}/files/{size}?seed={seed}", lab.base_url());
    h.app
        .apply_manual_link_refresh(dl.id(), fresh_url, trace)
        .await
        .unwrap();
    let completed =
        wait_until_state(&h.dl_repo, dl.id(), "completed", Duration::from_secs(15)).await;
    assert_eq!(sha256_file(&completed.final_path()), expected_sha256);
}

// ----------------------------------------------------------------------------
// Test 4: `TH-28` Cross-CDN Cookie Rotation (`cdn-a.test` -> `cdn-b.test` Zero Leak!)
// ----------------------------------------------------------------------------

struct SliceByteStream {
    data: Bytes,
    pos: usize,
}

impl ByteStream for SliceByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(None));
        }
        let end = (self.pos + 32 * 1024).min(self.data.len());
        let chunk = self.data.slice(self.pos..end);
        self.pos = end;
        Poll::Ready(Ok(Some(chunk)))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct MultiCdnRecordingByteSource {
    seed: u64,
    size: u64,
    /// Recorded `(url, cookie_header_opt)` for every probe and range request.
    observed_requests: Mutex<Vec<(String, Option<String>)>>,
}

impl MultiCdnRecordingByteSource {
    fn new(seed: u64, size: u64) -> Self {
        Self {
            seed,
            size,
            observed_requests: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, req: &ResourceRequest) {
        let cookie_val = req.cookies.as_ref().map(|s| s.expose_secret().to_owned());
        if let Ok(mut guard) = self.observed_requests.lock() {
            guard.push((req.url.clone(), cookie_val));
        }
    }

    fn observed(&self) -> Vec<(String, Option<String>)> {
        self.observed_requests.lock().map_or_default(|v| v.clone())
    }
}

#[async_trait]
impl ByteSource for MultiCdnRecordingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.record(req);
        if req.url.contains("cdn-a.test") {
            return Err(VortexError::coded(
                ErrorCode::ResLinkExpired,
                req.trace_id,
                "cdn-a.test expired",
            ));
        }
        let data = Bytes::from(deterministic_bytes(
            self.seed,
            0,
            usize::try_from(self.size).unwrap(),
        ));
        let info = Box::new(ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(self.size),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: Some("cross-cdn.bin".to_owned()),
            raw_suggested_filename: Some("cross-cdn.bin".to_owned()),
            validators: ResumeValidators {
                etag: EtagValidator::parse(r#""cdn-b-etag""#),
                last_modified: None,
                content_length: Some(self.size),
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        });
        Ok(ProbeOutcome::Transferable {
            info,
            initial_stream: Box::new(SliceByteStream { data, pos: 0 }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.record(req);
        let data = Bytes::from(deterministic_bytes(
            self.seed,
            range.start(),
            usize::try_from(range.len()).unwrap(),
        ));
        Ok((
            Box::new(SliceByteStream { data, pos: 0 }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test]
async fn cross_cdn_cookie_rotation_th28_purges_old_origin_and_never_leaks_tok_a_to_cdn_b() {
    let size: u64 = 256 * 1024;
    let seed: u64 = 123;
    let expected_sha256 = deterministic_sha256(seed, size);
    let mock_cdn = Arc::new(MultiCdnRecordingByteSource::new(seed, size));
    let h = build_harness(mock_cdn.clone(), 2);
    let trace = TraceId::new();

    let old_url = "https://cdn-a.test/files/archive.bin?sig=old";
    let mut resource = Resource::new(old_url);
    resource.final_url = Some(old_url.to_owned());
    resource.has_secret_credentials = true;
    resource.validators = ResumeValidators {
        etag: EtagValidator::parse(r#""cdn-a-etag""#),
        last_modified: None,
        content_length: Some(size),
    };

    let (mut dl, _) = Download::new_pending(
        DownloadId::new(),
        resource,
        old_url.to_owned(),
        h.save_dir.clone(),
        "cross-cdn.bin".to_owned(),
        CategoryId::other(),
        QueueId::main_queue(),
        Priority::Normal,
        None,
        1_000,
        trace,
    )
    .unwrap();
    dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(size),
            supports_range: true,
            validators: dl.resource().validators.clone(),
            final_url: Some(old_url.to_owned()),
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_020,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::RecordProgress {
            worker_id: vortex_domain::WorkerId::new(1),
            chunk: ByteRange::try_new(0, 128 * 1024).unwrap(),
            speed_fast_bps: 100_000.0,
            speed_slow_bps: 100_000.0,
            eta_secs: Some(1),
        },
        1_030,
        trace,
    )
    .unwrap();
    dl.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code: ErrorCode::ResLinkExpired,
            detail: "cdn-a expired".to_owned(),
        },
        1_040,
        trace,
    )
    .unwrap();

    // Seed `.vortex` with first 128 KiB and store `cdn-a.test` secret (`tok_a=secret1`)
    std::fs::write(dl.temp_path(), deterministic_bytes(seed, 0, 128 * 1024)).unwrap();
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.secrets
        .store(
            dl.id(),
            &OriginPinnedCredentials::new(old_url, Some(SecretString::from("tok_a=secret1")), None)
                .unwrap(),
            trace,
        )
        .await
        .unwrap();

    // Refresh to `cdn-b.test` with new cookie `tok_b=secret2`!
    let new_url = "https://cdn-b.test/files/archive.bin?sig=fresh";
    h.app
        .verify_and_apply_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: new_url.to_owned(),
                final_url: Some(new_url.to_owned()),
                referrer: Some("https://source.test/page".to_owned()),
                user_agent: Some("VortexCrossCdnTest/1.0".to_owned()),
                cookies: Some(SecretString::from("tok_b=secret2")),
                authorization: None,
                headers: BTreeMap::new(),
                top_level_site: Some("https://source.test".to_owned()),
                is_browser_candidate: true,
            },
            trace,
        )
        .await
        .unwrap();

    // Wait for completion and verify 100% SHA-256
    let completed =
        wait_until_state(&h.dl_repo, dl.id(), "completed", Duration::from_secs(10)).await;
    assert_eq!(sha256_file(&completed.final_path()), expected_sha256);

    // Assert old `cdn-a.test` secret was deleted (`TH-28`), and NO request to `cdn-b.test` ever saw `tok_a=secret1`!
    assert!(
        h.secrets.delete_count() >= 1,
        "SecretStore::delete MUST be invoked when rotating origin from cdn-a.test to cdn-b.test"
    );
    let requests = mock_cdn.observed();
    assert!(requests.len() >= 2);
    for (url, cookie_opt) in &requests {
        assert!(url.contains("cdn-b.test"));
        assert_ne!(
            cookie_opt.as_deref(),
            Some("tok_a=secret1"),
            "CRITICAL TH-28 LEAK: cdn-a.test cookie leaked to cdn-b.test!"
        );
        assert_eq!(
            cookie_opt.as_deref(),
            Some("tok_b=secret2"),
            "Expected rotated cdn-b.test cookie on every request to cdn-b.test"
        );
    }
}
