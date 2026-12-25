//! Deterministic `FakeClock` integration tests for `P2-T13` Multi-Queue Scheduler:
//! - Per-queue `max_parallel`, `(Priority DESC, FIFO)` promotion, and `HierarchicalRateLimiter` wiring
//! - Overnight time-window open -> auto-start -> close -> auto-pause (`0` retries) -> re-open -> auto-resume
//! - Windows Metered-Network auto-pause (`0` retries) & auto-resume when `pause_on_metered_network = true`
//! - Mandatory `30-second` cancellable post-action countdown (cancel at `t = 12s` vs uncancelled `30s` expiry)
//! - End-to-end `ApplicationService` + `SqliteQueueRepository` queue CRUD & Main Queue guard.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::watch;
use vortex_application::{
    AddDownloadCommand, AppConfig, AppEvent, AppResult, ApplicationService,
    BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort, DiagnosticBundleReportDto,
    DiagnosticsPort, DownloadRepository, EngineControlPort, EventBus, EventLogRepository,
    HealthStatusDto, LogEntryDto, PlatformIntegration, ProbeOutcome, QueueRepository, ResourceInfo,
    ResourceRequest, SleepInhibitorGuard, TransportMetrics, UpsertQueueCommand,
};
use vortex_domain::{
    ByteRange, CategoryId, Clock, DomainEvent, Download, DownloadId, DownloadState, FakeClock,
    PostCompleteAction, Priority, Queue, QueueId, QueueSchedule, Resource, ResumeValidators,
    Weekday,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor};
use vortex_error::TraceId;
use vortex_io::SparseFileSinkFactory;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteCategoryRepository, SqliteDatabase,
    SqliteDownloadRepository, SqliteEventLogRepository, SqliteQueueRepository,
};

const TEST_PAYLOAD_LEN: usize = 131_072; // 128 KiB
const TEST_PAYLOAD_SIZE: u64 = 131_072; // 128 KiB
const HALF_PAYLOAD: usize = 65_536; // 64 KiB

/// Helper: UTC epoch ms for `(day, hour, minute)` in the week starting Mon 1970-01-05.
fn utc_ms_for(day: Weekday, hour: u16, minute: u16) -> i64 {
    let days_since_epoch = 4_i64 + i64::from(day as u8);
    let secs = days_since_epoch * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60;
    secs * 1_000
}

#[derive(Debug)]
struct NoopSleepGuard;
impl SleepInhibitorGuard for NoopSleepGuard {}

#[derive(Debug, Default)]
struct MockSchedulerPlatform {
    metered: AtomicBool,
    sleep_calls: AtomicU32,
    shutdown_calls: AtomicU32,
    exit_calls: AtomicU32,
}

impl MockSchedulerPlatform {
    fn set_metered(&self, metered: bool) {
        self.metered.store(metered, Ordering::SeqCst);
    }

    fn sleep_calls(&self) -> u32 {
        self.sleep_calls.load(Ordering::SeqCst)
    }

    fn shutdown_calls(&self) -> u32 {
        self.shutdown_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PlatformIntegration for MockSchedulerPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }

    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(NoopSleepGuard))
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
        Ok(Vec::new())
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }

    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        self.metered.load(Ordering::SeqCst)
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

    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        None
    }

    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<std::path::PathBuf>> {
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

    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn clipboard_sequence_number(&self) -> u32 {
        0
    }

    fn read_clipboard_unprotected_text(
        &self,
        _max_utf16_units: usize,
    ) -> Option<vortex_observability::SecretString> {
        None
    }
}

#[derive(Debug)]
struct StubDiagnostics;

#[async_trait]
impl DiagnosticsPort for StubDiagnostics {
    async fn check_health(&self, _trace_id: TraceId) -> AppResult<HealthStatusDto> {
        Ok(HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: vortex_error::SafeJsUint::from(1_000_000_000_u32),
            quarantined_records: vortex_error::SafeJsUint::from(0_u32),
            debug_mode_active: false,
            browsers: Vec::new(),
        })
    }

    async fn preview_bundle(&self, _trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        Ok(DiagnosticBundleReportDto {
            bundle_path: String::new(),
            files: Vec::new(),
            total_zip_bytes: vortex_error::SafeJsUint::from(0_u32),
        })
    }

    async fn export_bundle(
        &self,
        _dest: &Path,
        _trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        self.preview_bundle(TraceId::new()).await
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

/// Deterministic gated byte stream: immediately emits the first half, then waits until
/// `gate_rx` allows finishing so tests can trigger mid-transfer pauses cleanly!
struct GatedStream {
    chunks: Vec<Bytes>,
    idx: usize,
    gate_rx: watch::Receiver<bool>,
    gate_wait: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    gated_after_first: bool,
    first_chunk_emitted: Arc<AtomicU32>,
}

impl ByteStream for GatedStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if this.idx >= this.chunks.len() {
            return std::task::Poll::Ready(Ok(None));
        }
        if this.idx > 0 && this.gated_after_first && !*this.gate_rx.borrow() {
            let fut = this.gate_wait.get_or_insert_with(|| {
                let mut rx = this.gate_rx.clone();
                Box::pin(async move {
                    let _ = rx.wait_for(|&open| open).await;
                })
            });
            if fut.as_mut().poll(cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.gate_wait = None;
        }
        let Some(chunk) = this.chunks.get(this.idx).cloned() else {
            return std::task::Poll::Ready(Ok(None));
        };
        this.idx += 1;
        if this.idx == 1 {
            this.first_chunk_emitted.fetch_add(1, Ordering::SeqCst);
        }
        std::task::Poll::Ready(Ok(Some(chunk)))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct GatedByteSource {
    payload: Bytes,
    gate_rx: watch::Receiver<bool>,
    gate_mid_transfer: bool,
    started_ids: Mutex<Vec<DownloadId>>,
    first_chunk_emitted: Arc<AtomicU32>,
}

impl GatedByteSource {
    fn new(gate_rx: watch::Receiver<bool>, gate_mid_transfer: bool) -> Self {
        Self {
            payload: Bytes::from(vec![0x5A_u8; TEST_PAYLOAD_LEN]),
            gate_rx,
            gate_mid_transfer,
            started_ids: Mutex::new(Vec::new()),
            first_chunk_emitted: Arc::new(AtomicU32::new(0)),
        }
    }

    fn started_ids(&self) -> Vec<DownloadId> {
        self.started_ids.lock().unwrap().clone()
    }

    fn first_chunks_count(&self) -> u32 {
        self.first_chunk_emitted.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ByteSource for GatedByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.started_ids.lock().unwrap().push(req.download_id);
        let chunks = vec![
            self.payload.slice(0..HALF_PAYLOAD),
            self.payload.slice(HALF_PAYLOAD..TEST_PAYLOAD_LEN),
        ];
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(TEST_PAYLOAD_SIZE),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators {
                etag: vortex_domain::EtagValidator::parse("\"vtx-sched-v1\""),
                last_modified: None,
                content_length: Some(TEST_PAYLOAD_SIZE),
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(GatedStream {
                chunks,
                idx: 0,
                gate_rx: self.gate_rx.clone(),
                gate_wait: None,
                gated_after_first: self.gate_mid_transfer,
                first_chunk_emitted: Arc::clone(&self.first_chunk_emitted),
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let start = usize::try_from(range.start()).unwrap_or(0);
        let end = usize::try_from(range.end()).unwrap_or(self.payload.len());
        let slice = self.payload.slice(start..end.min(self.payload.len()));
        Ok((
            Box::new(GatedStream {
                chunks: vec![slice],
                idx: 0,
                gate_rx: self.gate_rx.clone(),
                gate_wait: None,
                gated_after_first: false,
                first_chunk_emitted: Arc::clone(&self.first_chunk_emitted),
            }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

struct TestHarness {
    _dir: tempfile::TempDir,
    downloads_dir: PathBuf,
    clock: Arc<FakeClock>,
    platform: Arc<MockSchedulerPlatform>,
    byte_source: Arc<GatedByteSource>,
    gate_tx: watch::Sender<bool>,
    dl_repo: Arc<SqliteDownloadRepository>,
    ev_repo: Arc<SqliteEventLogRepository>,
    queue_repo: Arc<SqliteQueueRepository>,
    config_mgr: Arc<ConfigManager>,
    event_bus: Arc<BroadcastEventBus>,
    supervisor: Arc<EngineSupervisor>,
    app: Arc<ApplicationService>,
}

impl TestHarness {
    fn boot(initial_unix_ms: i64, cfg_patch: impl FnOnce(&mut AppConfig), gate_mid: bool) -> Self {
        let dir = tempdir().unwrap();
        let downloads_dir = dir.path().join("Downloads");
        std::fs::create_dir_all(&downloads_dir).unwrap();
        let trace = TraceId::new();
        let clock = Arc::new(FakeClock::new(initial_unix_ms));

        let (cfg_mgr, _) =
            ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
        let mut cfg = (*cfg_mgr.current()).clone();
        cfg.default_download_dir.clone_from(&downloads_dir);
        cfg.max_connections_per_download = 1;
        cfg.auto_scale_connections = false;
        cfg.allow_private_network = true;
        cfg_patch(&mut cfg);
        let cfg_mgr = Arc::new(cfg_mgr);
        let cfg_for_update = cfg;
        let cfg_mgr_ref = Arc::clone(&cfg_mgr);
        // Sync initial patched config before starting supervisor
        futures_update_config(&cfg_mgr_ref, cfg_for_update, trace);

        let (db, _) = SqliteDatabase::open_with_self_healing(
            &dir.path().join("vortex.db"),
            &[],
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
        let cat_repo = Arc::new(SqliteCategoryRepository::new(db.clone()));
        let queue_repo = Arc::new(SqliteQueueRepository::new(db.clone()));
        let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
        let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
        let sink_factory = Arc::new(SparseFileSinkFactory::default());
        let platform = Arc::new(MockSchedulerPlatform::default());
        let event_bus = Arc::new(BroadcastEventBus::default());
        let bus_dyn: Arc<dyn EventBus> = event_bus.clone();

        let (gate_tx, gate_rx) = watch::channel(!gate_mid);
        let byte_source = Arc::new(GatedByteSource::new(gate_rx, gate_mid));

        let supervisor = EngineSupervisor::start(
            byte_source.clone(),
            sink_factory,
            dl_repo.clone(),
            ev_repo.clone(),
            secrets.clone(),
            platform.clone(),
            cfg_mgr.clone(),
            bus_dyn.clone(),
            clock.clone(),
            None,
        );

        let app = Arc::new(
            ApplicationService::new(
                byte_source.clone(),
                supervisor.clone(),
                dl_repo.clone(),
                cat_repo,
                ev_repo.clone(),
                secrets,
                cfg_mgr.clone(),
                platform.clone(),
                Arc::new(StubDiagnostics),
                bus_dyn,
                clock.clone(),
            )
            .with_queue_repo(queue_repo.clone()),
        );

        Self {
            _dir: dir,
            downloads_dir,
            clock,
            platform,
            byte_source,
            gate_tx,
            dl_repo,
            ev_repo,
            queue_repo,
            config_mgr: cfg_mgr,
            event_bus,
            supervisor,
            app,
        }
    }

    fn make_download(&self, name: &str, queue_id: QueueId, priority: Priority) -> Download {
        let (dl, _) = Download::new_pending(
            DownloadId::new(),
            Resource::new(format!("https://cdn.example.com/{name}")),
            format!("https://cdn.example.com/{name}"),
            self.downloads_dir.clone(),
            name.to_owned(),
            CategoryId::other(),
            queue_id,
            priority,
            None,
            self.clock.now_unix_ms(),
            TraceId::new(),
        )
        .unwrap();
        dl
    }

    async fn wait_for_state(&self, id: DownloadId, expected_slug: &str) -> Download {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(dl)) = self.dl_repo.find(id, TraceId::new()).await
                && dl.state().as_slug() == expected_slug
            {
                return dl;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for download {id} to reach `{expected_slug}`"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn wait_until_idle(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (active, _, _) = self
                .supervisor
                .queue_runtime_stats(&QueueId::main_queue())
                .await;
            if active == 0 && self.supervisor.active_snapshots().await.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for supervisor to drain"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
}

fn futures_update_config(mgr: &Arc<ConfigManager>, cfg: AppConfig, trace: TraceId) {
    let handle = tokio::runtime::Handle::current();
    tokio::task::block_in_place(|| {
        handle.block_on(async {
            mgr.update(cfg, trace).await.unwrap();
        });
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_queue_max_parallel_priority_promotion_and_rate_limiter_sync() {
    let h = TestHarness::boot(
        utc_ms_for(Weekday::Mon, 12, 0),
        |cfg| {
            cfg.max_concurrent_downloads = 4;
        },
        true,
    );
    let trace = TraceId::new();
    let custom_qid = QueueId::new("priority-q").unwrap();

    // Upsert custom queue with `max_parallel = 1` and `speed_limit_bps = 10 MiB/s` (2.5 MiB burst)
    let q_dto = h
        .app
        .upsert_queue(
            UpsertQueueCommand {
                id: custom_qid.clone(),
                name: "Priority Queue".to_owned(),
                max_parallel: 1,
                speed_limit_bps: Some(vortex_error::SafeJsUint::from(10_485_760_u32)),
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::None,
            },
            trace,
        )
        .await
        .unwrap();
    assert_eq!(q_dto.max_parallel, 1);
    assert_eq!(
        q_dto.speed_limit_bps,
        Some(vortex_error::SafeJsUint::from(10_485_760_u32))
    );

    // Verify per-queue speed limit is wired directly into `HierarchicalRateLimiter`!
    let dummy_dl = DownloadId::new();
    let rl = h.supervisor.rate_limiter();
    assert!(rl.is_throttled(&custom_qid, dummy_dl));
    assert!(!rl.is_throttled(&QueueId::main_queue(), dummy_dl));
    // Also verify updating queue speed limit to 256 KiB/s immediately updates the queue bucket!
    h.supervisor
        .set_queue_speed_limit(custom_qid.clone(), Some(262_144));
    assert!(rl.try_acquire(&custom_qid, dummy_dl, 65_536).is_ok());
    assert!(rl.try_acquire(&custom_qid, dummy_dl, 65_536).is_err());
    h.clock.advance_ms(300);
    assert!(rl.try_acquire(&custom_qid, dummy_dl, 65_536).is_ok());
    // Restore high queue cap and refill bucket so all 5 downloads run without advancing FakeClock
    h.supervisor
        .set_queue_speed_limit(custom_qid.clone(), Some(10_485_760));
    h.clock.advance_ms(300);

    // Submit 4 downloads into `priority-q`: blocker (Normal), then Low, High1, Critical, High2
    let d_blocker = h.make_download("blocker.bin", custom_qid.clone(), Priority::Normal);
    let d_low = h.make_download("low.bin", custom_qid.clone(), Priority::Low);
    let d_high1 = h.make_download("high1.bin", custom_qid.clone(), Priority::High);
    let d_crit = h.make_download("crit.bin", custom_qid.clone(), Priority::Critical);
    let d_high2 = h.make_download("high2.bin", custom_qid.clone(), Priority::High);

    for dl in [&d_blocker, &d_low, &d_high1, &d_crit, &d_high2] {
        h.dl_repo.save(dl, trace).await.unwrap();
        h.supervisor
            .start_download(dl.clone(), None, trace)
            .await
            .unwrap();
    }

    // Wait until blocker has started and verify per-queue `max_parallel = 1` held the other 4!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while h.byte_source.first_chunks_count() < 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.byte_source.started_ids(), vec![d_blocker.id()]);
    let (active, queued, _) = h.supervisor.queue_runtime_stats(&custom_qid).await;
    assert_eq!(active, 1);
    assert_eq!(queued, 4);

    // Release gate so downloads finish sequentially, proving `(Priority DESC, FIFO)` promotion order!
    let _ = h.gate_tx.send(true);
    for dl in [&d_blocker, &d_low, &d_high1, &d_crit, &d_high2] {
        let _ = h.wait_for_state(dl.id(), "completed").await;
    }

    assert_eq!(
        h.byte_source.started_ids(),
        vec![
            d_blocker.id(),
            d_crit.id(),
            d_high1.id(),
            d_high2.id(),
            d_low.id()
        ],
        "queued items must promote strictly by (Priority DESC, created_seq ASC)"
    );

    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overnight_window_auto_starts_auto_pauses_without_retries_and_auto_resumes() {
    // Start at Monday 21:55 UTC (5 minutes BEFORE 22:00 -> 06:00 overnight window opens)
    let h = TestHarness::boot(utc_ms_for(Weekday::Mon, 21, 55), |_| {}, true);
    let trace = TraceId::new();
    let night_qid = QueueId::new("night").unwrap();

    h.app
        .upsert_queue(
            UpsertQueueCommand {
                id: night_qid.clone(),
                name: "Overnight Window".to_owned(),
                max_parallel: 2,
                speed_limit_bps: None,
                enabled: true,
                schedule: Some(QueueSchedule::daily(22 * 60, 6 * 60).unwrap()),
                post_action: PostCompleteAction::None,
            },
            trace,
        )
        .await
        .unwrap();

    let dl = h.make_download("overnight.iso", night_qid.clone(), Priority::Normal);
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor
        .start_download(dl.clone(), None, trace)
        .await
        .unwrap();

    // Window is closed at 21:55 -> held in Queued state with zero probe calls!
    let stored = h.dl_repo.find(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(stored.state().as_slug(), "queued");
    assert_eq!(h.byte_source.started_ids().len(), 0);

    // Advance FakeClock to Monday 22:00 UTC -> window opens -> auto-starts!
    h.clock.set_unix_ms(utc_ms_for(Weekday::Mon, 22, 0));
    h.supervisor.tick_scheduler(trace).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while h.byte_source.first_chunks_count() < 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.byte_source.started_ids(), vec![dl.id()]);

    // Advance FakeClock across midnight to Tuesday 06:00 UTC -> window closes -> auto-pauses cleanly!
    h.clock.set_unix_ms(utc_ms_for(Weekday::Tue, 6, 0));
    h.supervisor.tick_scheduler(trace).await.unwrap();
    let paused = h.wait_for_state(dl.id(), "paused").await;
    assert_eq!(paused.downloaded_bytes(), HALF_PAYLOAD as u64);

    // Verify ZERO retries were consumed (`RetryScheduled == 0`)!
    let audit_events = h
        .ev_repo
        .list_for_download(dl.id(), 100, trace)
        .await
        .unwrap();
    let retry_events = audit_events
        .iter()
        .filter(|e| matches!(e.event, DomainEvent::RetryScheduled { .. }))
        .count();
    assert_eq!(retry_events, 0, "window close must NOT consume max_retries");

    // Advance FakeClock to Tuesday 22:05 UTC -> window re-opens -> auto-resumes to Completed!
    let _ = h.gate_tx.send(true);
    h.clock.set_unix_ms(utc_ms_for(Weekday::Tue, 22, 5));
    h.supervisor.tick_scheduler(trace).await.unwrap();

    let completed = h.wait_for_state(dl.id(), "completed").await;
    assert_eq!(completed.downloaded_bytes(), TEST_PAYLOAD_SIZE);
    assert!(completed.final_path().exists());

    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metered_network_guard_pauses_without_retries_and_resumes_when_unmetered() {
    let h = TestHarness::boot(
        utc_ms_for(Weekday::Wed, 14, 0),
        |cfg| {
            cfg.pause_on_metered_network = true;
        },
        true,
    );
    let trace = TraceId::new();

    let dl = h.make_download("metered-test.bin", QueueId::main_queue(), Priority::High);
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor
        .start_download(dl.clone(), None, trace)
        .await
        .unwrap();

    // Wait for first half to stream while unmetered
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while h.byte_source.first_chunks_count() < 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Switch network to metered -> scheduler auto-pauses cleanly with 0 retry events!
    h.platform.set_metered(true);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    let paused = h.wait_for_state(dl.id(), "paused").await;
    assert_eq!(paused.downloaded_bytes(), HALF_PAYLOAD as u64);

    let retry_events = h
        .ev_repo
        .list_for_download(dl.id(), 100, trace)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| matches!(e.event, DomainEvent::RetryScheduled { .. }))
        .count();
    assert_eq!(
        retry_events, 0,
        "metered pause must NOT consume max_retries"
    );

    // Switch back to unmetered -> scheduler auto-resumes to completion!
    let _ = h.gate_tx.send(true);
    h.platform.set_metered(false);
    h.supervisor.tick_scheduler(trace).await.unwrap();

    let completed = h.wait_for_state(dl.id(), "completed").await;
    assert_eq!(completed.downloaded_bytes(), TEST_PAYLOAD_SIZE);

    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_action_30s_countdown_cancels_at_12s_and_fires_once_on_uncancelled_expiry() {
    let h = TestHarness::boot(utc_ms_for(Weekday::Thu, 10, 0), |_| {}, false);
    let trace = TraceId::new();
    let mut bus_rx = h.event_bus.subscribe();

    let q_shutdown = QueueId::new("post-shutdown").unwrap();
    h.app
        .upsert_queue(
            UpsertQueueCommand {
                id: q_shutdown.clone(),
                name: "Shutdown Queue".to_owned(),
                max_parallel: 2,
                speed_limit_bps: None,
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::ShutdownSystem,
            },
            trace,
        )
        .await
        .unwrap();

    // --- Sub-case (a): Cancel at t = 12s aborts ShutdownSystem (0 platform calls) ---
    let d1 = h.make_download("part1.bin", q_shutdown.clone(), Priority::Normal);
    h.dl_repo.save(&d1, trace).await.unwrap();
    h.supervisor
        .start_download(d1.clone(), None, trace)
        .await
        .unwrap();
    let _ = h.wait_for_state(d1.id(), "completed").await;

    // Wait for countdown to arm at 30s once `on_actor_exited` completes
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (_, _, pending) = h.supervisor.queue_runtime_stats(&q_shutdown).await;
        if pending == Some(30) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Advance FakeClock by 12s -> remaining should be 18s -> cancel immediately!
    h.clock.advance_ms(12_000);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    let (_, _, rem_at_12) = h.supervisor.queue_runtime_stats(&q_shutdown).await;
    assert_eq!(rem_at_12, Some(18));

    assert!(
        h.app
            .cancel_post_action(q_shutdown.clone(), trace)
            .await
            .unwrap()
    );
    let (_, _, after_cancel) = h.supervisor.queue_runtime_stats(&q_shutdown).await;
    assert_eq!(after_cancel, None);

    // Advance well past 30s -> ZERO shutdown calls!
    h.clock.advance_ms(30_000);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    assert_eq!(h.platform.shutdown_calls(), 0);

    // --- Sub-case (b): Uncancelled 30s expiry invokes ShutdownSystem EXACTLY ONCE ---
    let d2 = h.make_download("part2.bin", q_shutdown.clone(), Priority::Normal);
    h.dl_repo.save(&d2, trace).await.unwrap();
    h.supervisor
        .start_download(d2.clone(), None, trace)
        .await
        .unwrap();
    let _ = h.wait_for_state(d2.id(), "completed").await;

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (_, _, pending) = h.supervisor.queue_runtime_stats(&q_shutdown).await;
        if pending == Some(30) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline2);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // At t = 29s: 1 second left, still 0 platform shutdown calls!
    h.clock.advance_ms(29_000);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    assert_eq!(h.platform.shutdown_calls(), 0);
    assert_eq!(
        h.supervisor.queue_runtime_stats(&q_shutdown).await.2,
        Some(1)
    );

    // At t = 30s: countdown hits 0 -> ShutdownSystem invoked EXACTLY ONCE!
    h.clock.advance_ms(1_000);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    assert_eq!(h.platform.shutdown_calls(), 1);
    assert_eq!(h.platform.sleep_calls(), 0);

    // Further ticks never double-fire
    h.clock.advance_ms(10_000);
    h.supervisor.tick_scheduler(trace).await.unwrap();
    assert_eq!(h.platform.shutdown_calls(), 1);

    // Confirm `PostActionCountdown` & `PostActionCancelled` events were broadcast on `EventBus`
    let mut saw_start_30 = false;
    let mut saw_mid_18 = false;
    let mut saw_cancelled = false;
    let mut saw_fired_zero = false;
    while let Ok(ev) = bus_rx.try_recv() {
        match ev {
            AppEvent::PostActionCountdown {
                queue_id,
                action,
                seconds_remaining,
            } if queue_id == q_shutdown && action == PostCompleteAction::ShutdownSystem => {
                if seconds_remaining == 30 {
                    saw_start_30 = true;
                } else if seconds_remaining == 18 {
                    saw_mid_18 = true;
                } else if seconds_remaining == 0 {
                    saw_fired_zero = true;
                }
            }
            AppEvent::PostActionCancelled { queue_id } if queue_id == q_shutdown => {
                saw_cancelled = true;
            }
            _ => {}
        }
    }
    assert!(saw_start_30 && saw_mid_18 && saw_cancelled && saw_fired_zero);

    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn application_service_queue_crud_assign_priority_start_stop_and_startup_sync() {
    let h = TestHarness::boot(utc_ms_for(Weekday::Fri, 15, 0), |_| {}, false);
    let trace = TraceId::new();

    // Upsert custom queue with sleep post-action + speed limit
    let q_work = QueueId::new("work").unwrap();
    h.app
        .upsert_queue(
            UpsertQueueCommand {
                id: q_work.clone(),
                name: "Work Queue".to_owned(),
                max_parallel: 2,
                speed_limit_bps: Some(vortex_error::SafeJsUint::from(1_048_576_u32)),
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::SleepSystem,
            },
            trace,
        )
        .await
        .unwrap();

    let queues = h.app.list_queues(trace).await.unwrap();
    assert_eq!(queues.len(), 2);
    assert_eq!(queues.first().unwrap().id, QueueId::main_queue());
    assert_eq!(queues.get(1).unwrap().id, q_work);

    // Add a paused download in Main Queue, then move it to `work` and raise priority to Critical
    let summary = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: "https://cdn.example.com/report.pdf".to_owned(),
                referrer: None,
                user_agent: None,
                headers: BTreeMap::new(),
                cookies: None,
                authorization: None,
                file_name: Some("report.pdf".to_owned()),
                save_dir: Some(h.downloads_dir.clone()),
                category_id: None,
                queue_id: None,
                priority: Priority::Low,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: true,
            },
            trace,
        )
        .await
        .unwrap();
    let dl_id = DownloadId::parse(&summary.id).unwrap();

    let moved = h
        .app
        .assign_download_queue(dl_id, q_work.clone(), trace)
        .await
        .unwrap();
    assert_eq!(moved.queue_id, q_work);

    let prio_updated = h
        .app
        .set_download_priority(dl_id, Priority::Critical, trace)
        .await
        .unwrap();
    assert_eq!(prio_updated.priority, Priority::Critical);

    // Start queue -> download runs to Completed -> 30s SleepSystem countdown triggers!
    let started = h.app.start_queue(q_work.clone(), trace).await.unwrap();
    assert_eq!(started, 1);
    let _ = h.wait_for_state(dl_id, "completed").await;
    h.wait_until_idle().await;

    // Wait for SleepSystem countdown to arm, then stop_queue cancels it cleanly!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if h.supervisor.queue_runtime_stats(&q_work).await.2.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = h.app.stop_queue(q_work.clone(), trace).await.unwrap();
    assert_eq!(h.supervisor.queue_runtime_stats(&q_work).await.2, None);
    assert_eq!(h.platform.sleep_calls(), 0);

    // Startup sync reloads queues & speed limits cleanly
    let synced = h.app.sync_queues_to_engine(trace).await.unwrap();
    assert_eq!(synced, 2);

    // Deleting Main Queue fails; deleting custom queue succeeds & moves downloads back to `main`!
    assert!(
        h.app
            .delete_queue(&QueueId::main_queue(), trace)
            .await
            .is_err()
    );
    assert!(h.app.delete_queue(&q_work, trace).await.unwrap());
    let reloaded = h.dl_repo.find(dl_id, trace).await.unwrap().unwrap();
    assert_eq!(reloaded.queue_id(), &QueueId::main_queue());
    assert!(matches!(reloaded.state(), DownloadState::Completed { .. }));

    // Ensure queue_repo matches
    assert_eq!(h.queue_repo.list_all(trace).await.unwrap().len(), 1);
    assert!(!h.config_mgr.current().pause_on_metered_network);
    assert_eq!(Queue::main_default().id, QueueId::main_queue());

    h.supervisor.shutdown_gracefully(trace).await.unwrap();
}
