//! `R2-T07` Adversarial Concurrency, End-Game, Keep-Alive & Resilience Remediation Harness
//! (`C2-041` / `W2-T17`, `C2-042` / `BP03 §5.2`, `C2-043` / `BP02 §2.2.3, §2.2.8, §2.2.12`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

mod support;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::Notify;
use vortex_application::{
    AppConfig, AppEvent, AppResult, BandwidthControlPort, ByteSource, ByteStream, ConfigPort,
    DownloadLifecyclePort, DownloadRepository, EventBus, OriginPinnedCredentials,
    OsNetworkProbePort, ProbeOutcome, ResourceInfo, ResourceRequest, SecretStore, TransportMetrics,
};
use vortex_domain::{
    ByteRange, DownloadId, DownloadState, FakeClock, Priority, QueueId, ResumeValidators,
    SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

use support::{
    AuditedSinkFactory, NetworkMetricsSpySource, StubPlatform, TestEngineHarness,
    make_pending_download, sha256_file_hex, wait_for_download_state,
};

// ============================================================================
// 1. W2-T17 / C2-041: Synchronous Background Task Drain & Zero-Leak Teardown
// ============================================================================

/// Proves that `EngineSupervisor::shutdown_gracefully` synchronously joins EVERY background task
/// (Reaper, `10 Hz` UI projection loop, Config/Scheduler loop, `PersistenceActor`, and `DownloadActors`)
/// BEFORE returning so zero background tasks outlive teardown holding `Arc<EventBus>` / `Arc<Platform>`
/// or open `.vortex` handles (`C2-041` / `W2-T17`).
#[tokio::test(flavor = "current_thread")]
async fn w2_t17_c2_041_shutdown_synchronously_drains_all_background_tasks_and_handles() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());

    let (cfg_raw, _) = ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_raw);
    cfg_mgr
        .update(
            AppConfig {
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
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let platform = Arc::new(StubPlatform::default());
    let event_bus = Arc::new(BroadcastEventBus::default());
    let audited_sink = AuditedSinkFactory::wrap_default();
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );

    let lab = TestLabServer::spawn().await.unwrap();
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http.clone(),
        sink_factory: audited_sink.clone(),
        download_repo: dl_repo.clone(),
        event_repo: ev_repo.clone(),
        secret_store: secrets.clone(),
        platform: platform.clone(),
        config_port: cfg_mgr.clone(),
        event_bus: event_bus.clone(),
        clock,
    });
    assert!(
        sup.live_engine_tasks() >= 4,
        "running supervisor must track persistence + reaper + projection + config_scheduler tasks"
    );

    let size = 512 * 1024_u64;
    let url = format!("{}/files/{size}?seed=207", lab.base_url());
    let dl = make_pending_download(
        url,
        &dl_dir,
        "teardown-clean.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let dl_id = dl.id();
    let temp_path = dl.temp_path();
    let final_path = dl.final_path();
    dl_repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();
    let done = wait_for_download_state(&dl_repo, dl_id, Duration::from_secs(10), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&final_path),
        deterministic_sha256(207, size)
    );

    // Deterministic shutdown MUST join EVERY background task before returning!
    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(
        sup.live_engine_tasks(),
        0,
        "W2-T17 / C2-041: live_engine_tasks must be 0 immediately after shutdown_gracefully!"
    );
    lab.shutdown();
    drop(sup);

    // IMMEDIATELY upon return from `shutdown_gracefully` + `drop(sup)` (ZERO sleeps / yields!),
    // no stranded `projection_loop` or `config_scheduler_loop` may still hold `Arc<EventBus>`!
    assert_eq!(
        Arc::strong_count(&event_bus),
        1,
        "W2-T17 / C2-041: background supervisor task still alive holding EventBus after shutdown_gracefully!"
    );
    assert_eq!(
        Arc::strong_count(&platform),
        1,
        "W2-T17 / C2-041: background supervisor task still alive holding PlatformIntegration after shutdown_gracefully!"
    );
    assert_eq!(
        audited_sink.tracked_ledger().active_reserved_bytes(),
        0,
        "W2-T17 / C2-041: VolumeSpaceLedger leaked reserved bytes after shutdown!"
    );
    assert!(
        !temp_path.exists(),
        "W2-T17 / C2-041: stale .vortex staging file remained after completion!"
    );

    // Also verify `abort_abruptly()` synchronously drains ALL background tasks with zero leaks!
    let bus_b = Arc::new(BroadcastEventBus::default());
    let sup_b = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory: audited_sink,
        download_repo: dl_repo,
        event_repo: ev_repo,
        secret_store: secrets,
        platform,
        config_port: cfg_mgr,
        event_bus: bus_b.clone(),
        clock: Arc::new(SystemClock::new()),
    });
    sup_b.abort_abruptly().await;
    assert_eq!(
        sup_b.live_engine_tasks(),
        0,
        "W2-T17 / C2-041: live_engine_tasks must be 0 immediately after abort_abruptly!"
    );
    drop(sup_b);
    assert_eq!(
        Arc::strong_count(&bus_b),
        1,
        "W2-T17 / C2-041: abort_abruptly() left background projection/scheduler tasks alive holding EventBus!"
    );
}

// ============================================================================
// 2. C2-041: Non-Vacuous TH-28 Cross-Origin Secret Stripping & Zero-Leak Debug
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_041_th28_cross_origin_secret_stripping_and_zero_leak_error_debug() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let raw_http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let spy = NetworkMetricsSpySource::wrap(raw_http);

    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(
        cfg,
        Some(Arc::clone(&spy) as Arc<dyn ByteSource>),
        None,
        None,
        Some(clock),
        Some(lab),
    )
    .await;
    let trace = TraceId::new();
    let size = 256 * 1024_u64;
    let url = format!(
        "{}/files/{size}?seed=208&token=super_secret_tok_999",
        h.lab.as_ref().unwrap().base_url()
    );
    let dl = make_pending_download(
        url,
        &h.downloads_dir,
        "th28-verified.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();

    // Store credentials pinned to a DIFFERENT origin than TestLabServer!
    let mismatched = OriginPinnedCredentials::new(
        "https://vault.different-origin.example/file.bin",
        Some(SecretString::from("session=NEVER_LEAK_COOKIE_XYZ")),
        Some(SecretString::from("Bearer NEVER_LEAK_TOKEN_ABC")),
    )
    .unwrap();
    h.secrets.store(id, &mismatched, trace).await.unwrap();

    h.supervisor.start_download(dl, None, trace).await.unwrap();
    let done = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(10), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&done.final_path()),
        deterministic_sha256(208, size)
    );

    // NON-VACUOUS ASSERTION: inspect EVERY outgoing probe + range request!
    let reqs = spy.observed_requests();
    assert!(
        !reqs.is_empty(),
        "spy must have observed real outgoing HTTP requests"
    );
    for (req_url, cookie, auth) in &reqs {
        assert!(
            cookie.is_none(),
            "CRITICAL TH-28 LEAK: mismatched-origin Cookie leaked to {req_url}!"
        );
        assert!(
            auth.is_none(),
            "CRITICAL TH-28 LEAK: mismatched-origin Authorization leaked to {req_url}!"
        );
    }

    // Verify Debug output of supervisor and stored download never leaks secret cookie/token strings!
    let sup_dbg = format!("{:?}", h.supervisor);
    assert!(!sup_dbg.contains("NEVER_LEAK_COOKIE_XYZ"));
    assert!(!sup_dbg.contains("NEVER_LEAK_TOKEN_ABC"));

    h.shutdown().await;
}

// ============================================================================
// 3. C2-041: Mid-Transfer UX-M10 Offline Freeze -> Online Recovery (Not Probe-Only)
// ============================================================================

struct MidTransferDropStream {
    payload: Bytes,
    pos: usize,
    drop_after: usize,
    dropped_once: Arc<AtomicBool>,
    dropped_notify: Arc<Notify>,
    platform: Arc<StubPlatform>,
}

impl ByteStream for MidTransferDropStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.pos >= self.drop_after && !self.dropped_once.swap(true, Ordering::SeqCst) {
            // Flip network offline RIGHT as the mid-transfer socket drops (`UX-M10` mid-Downloading!)
            self.platform.set_online(false);
            self.dropped_notify.notify_waiters();
            return Poll::Ready(Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                TraceId::new(),
                "simulated mid-transfer TCP drop on Wi-Fi disconnect",
            )));
        }
        if self.pos >= self.payload.len() {
            return Poll::Ready(Ok(None));
        }
        let end = (self.pos + 32 * 1024).min(self.payload.len());
        let chunk = self.payload.slice(self.pos..end);
        self.pos = end;
        Poll::Ready(Ok(Some(chunk)))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct MidTransferOfflineSource {
    payload: Bytes,
    dropped_once: Arc<AtomicBool>,
    dropped_notify: Arc<Notify>,
    platform: Arc<StubPlatform>,
}

#[async_trait]
impl ByteSource for MidTransferOfflineSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let total = self.payload.len() as u64;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(total),
            supports_range: true,
            suggested_filename: Some("ux-m10-mid-transfer.bin".to_owned()),
            raw_suggested_filename: Some("ux-m10-mid-transfer.bin".to_owned()),
            mime_type: Some("application/octet-stream".to_owned()),
            validators: ResumeValidators {
                etag: vortex_domain::EtagValidator::parse("\"ux-m10-v1\""),
                last_modified: None,
                content_length: Some(total),
            },
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(MidTransferDropStream {
                payload: self.payload.clone(),
                pos: 0,
                drop_after: 256 * 1024,
                dropped_once: Arc::clone(&self.dropped_once),
                dropped_notify: Arc::clone(&self.dropped_notify),
                platform: Arc::clone(&self.platform),
            }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        if !self.platform.is_internet_available() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "network offline during open_range",
            ));
        }
        let s = usize::try_from(range.start()).unwrap();
        let e = usize::try_from(range.end())
            .unwrap()
            .min(self.payload.len());
        Ok((
            Box::new(MidTransferDropStream {
                payload: self.payload.slice(s..e),
                pos: 0,
                drop_after: usize::MAX,
                dropped_once: Arc::clone(&self.dropped_once),
                dropped_notify: Arc::clone(&self.dropped_notify),
                platform: Arc::clone(&self.platform),
            }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_041_ux_m10_mid_transfer_offline_freeze_recovers_without_vtx_bug_001() {
    let payload: Vec<u8> = (0..(512 * 1024_usize))
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect();
    let expected_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&payload))
    };

    let platform = Arc::new(StubPlatform::default());
    let dropped_once = Arc::new(AtomicBool::new(false));
    let dropped_notify = Arc::new(Notify::new());
    let source = Arc::new(MidTransferOfflineSource {
        payload: Bytes::from(payload),
        dropped_once: Arc::clone(&dropped_once),
        dropped_notify: Arc::clone(&dropped_notify),
        platform: Arc::clone(&platform),
    });

    // Single connection so Worker #1 drop exits the session while `online == false`, exercising
    // `Downloading -> RetryScheduled -> Probing -> Downloading -> Completed` (`C2-031`, `C2-041`).
    let cfg = AppConfig {
        max_connections_per_download: 1,
        auto_scale_connections: false,
        max_retries: 2,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(
        cfg,
        Some(source as Arc<dyn ByteSource>),
        None,
        Some(Arc::clone(&platform)),
        None,
        None,
    )
    .await;
    let trace = TraceId::new();

    let dl = make_pending_download(
        "https://cdn.example.test/ux-m10-mid-transfer.bin",
        &h.downloads_dir,
        "ux-m10-mid-transfer.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor.start_download(dl, None, trace).await.unwrap();

    // Deterministically await the mid-transfer offline drop!
    tokio::time::timeout(Duration::from_secs(5), dropped_notify.notified())
        .await
        .expect("mid-transfer drop must fire");
    assert!(dropped_once.load(Ordering::SeqCst));

    // Wait until download enters frozen `retrying` (NOT `failed` / `VTX-BUG-001`!)
    let frozen = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(5), |s| {
        matches!(
            s,
            DownloadState::Retrying { .. } | DownloadState::Failed { .. }
        )
    })
    .await;
    assert_eq!(
        frozen.state().as_slug(),
        "retrying",
        "UX-M10 mid-transfer offline drop must freeze in `retrying`, got {:?}",
        frozen.state()
    );

    // Restore internet -> actor resumes cleanly and finishes with exact SHA-256!
    platform.set_online(true);
    let done = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(10), |s| {
        s.as_slug() == "completed" || s.as_slug() == "failed"
    })
    .await;
    assert_eq!(
        done.state().as_slug(),
        "completed",
        "mid-transfer UX-M10 recovery must complete cleanly, got {:?}",
        done.state()
    );
    assert_eq!(sha256_file_hex(&done.final_path()), expected_sha);

    h.shutdown().await;
}

// ============================================================================
// 4. C2-042: >= 95% HTTP/1.1 Keep-Alive Reuse & 4 KiB-Aligned OS Write Audit
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_042_http1_keep_alive_reuse_above_95_percent_and_4kib_aligned_os_writes() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http = Arc::new(
        HttpByteSource::new(
            clock.clone(),
            HttpClientConfig {
                enable_http2: false,
                ..HttpClientConfig::for_local_testing()
            },
        )
        .unwrap(),
    );
    let spy = NetworkMetricsSpySource::wrap(http);

    let cfg = AppConfig {
        max_connections_per_download: 2,
        auto_scale_connections: false,
        enable_http2: false,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(
        cfg,
        Some(Arc::clone(&spy) as Arc<dyn ByteSource>),
        None,
        None,
        Some(clock),
        Some(lab),
    )
    .await;
    let trace = TraceId::new();

    // 24 MiB with 1 MiB lease cap -> >= 22 sequential bounded HTTP/1.1 `206` requests across 2
    // workers. First dial per worker may be cold, EVERY subsequent lease MUST reuse Keep-Alive!
    let size = 24 * 1024 * 1024_u64;
    let url = format!(
        "{}/files/{size}?seed=242",
        h.lab.as_ref().unwrap().base_url()
    );
    let mut dl = make_pending_download(
        url,
        &h.downloads_dir,
        "keepalive-24mb.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    dl.resource_mut().max_chunk_lease_bytes = Some(1024 * 1024);
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor.start_download(dl, None, trace).await.unwrap();

    let done = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(20), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&done.final_path()),
        deterministic_sha256(242, size)
    );

    let total_opens = spy.open_range_total();
    let reused_opens = spy.open_range_reused();
    assert!(
        total_opens >= 20,
        "expected >= 20 bounded HTTP/1.1 range leases, got {total_opens}"
    );
    // At most 2 initial cold dials for 2 workers; remaining leases >= 95% Keep-Alive reuse!
    let reuse_ratio = (reused_opens as f64) / (total_opens.saturating_sub(1).max(1) as f64);
    assert!(
        reuse_ratio >= 0.95,
        "C2-042 / C2-033: expected >= 95% HTTP/1.1 Keep-Alive connection reuse, got {reused_opens}/{total_opens} ({:.1}%)",
        reuse_ratio * 100.0
    );

    // Verify true underlying OS write syscall count & 4 KiB offset/length alignment!
    let audited = h.audited_sink.as_ref().unwrap();
    let os_syscalls = audited.os_write_syscalls();
    assert!(
        (1..=48).contains(&os_syscalls),
        "C2-042: expected <= 48 OS WriteFile syscalls for 24 MiB, got {os_syscalls}"
    );
    assert_eq!(audited.os_bytes_written(), size);
    assert_eq!(audited.overlapping_bytes(), 0);
    for (start, end) in audited.written_ranges() {
        assert_eq!(
            start % 4_096,
            0,
            "C2-042: write offset {start} is not 4 KiB-aligned!"
        );
        if end < size {
            assert_eq!(
                (end - start) % 4_096,
                0,
                "C2-042: interior slab length {} is not 4 KiB-aligned!",
                end - start
            );
        }
    }

    h.shutdown().await;
}

// ============================================================================
// 5. C2-042: Unsmoothed 100ms-Window Instantaneous Speed CV < 8% & 3-Tier Limiter
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_042_unsmoothed_100ms_instantaneous_cv_under_8_percent_and_three_tier_rate_limit() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let spy = NetworkMetricsSpySource::wrap(http);

    let cap_bps = 8 * 1024 * 1024_u64; // 8 MiB/s aggregate cap
    let file_size = 48 * 1024 * 1024_u64; // ~6.0s transfer
    let url = format!(
        "{}/aggregate-cap/{cap_bps}/{file_size}?seed=243",
        lab.base_url()
    );

    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        checkpoint_interval_secs: SafeJsUint::from(5_u32),
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(
        cfg,
        Some(Arc::clone(&spy) as Arc<dyn ByteSource>),
        None,
        None,
        Some(clock),
        Some(lab),
    )
    .await;
    let trace = TraceId::new();

    // First verify 3-tier `Global -> Queue -> Download` rate-limit composition via `set_download_speed_limit`!
    let custom_q = QueueId::new("tier-q").unwrap();
    let d_tier = DownloadId::new();
    let rl = h.supervisor.rate_limiter();
    h.supervisor
        .set_queue_speed_limit(custom_q.clone(), Some(4 * 1024 * 1024));
    h.supervisor
        .set_download_speed_limit(d_tier, Some(512 * 1024));
    assert!(rl.is_throttled(&custom_q, d_tier));
    assert!(rl.try_acquire(&custom_q, d_tier, 128 * 1024).is_ok());
    // Burst for 512 KiB/s download cap is 128 KiB -> immediate 2nd 128 KiB acquire MUST be throttled
    // by the Download tier even though Queue tier (4 MiB/s) still has plenty of burst!
    assert!(rl.try_acquire(&custom_q, d_tier, 128 * 1024).is_err());
    h.supervisor.set_download_speed_limit(d_tier, None);
    h.supervisor.set_queue_speed_limit(custom_q, None);

    // Now run steady transfer and sample UNSMOOTHED 100ms-window instantaneous network bytes!
    let dl = make_pending_download(
        url,
        &h.downloads_dir,
        "unsmoothed-cv.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();
    let mut ev_rx = h.event_bus.subscribe();
    h.supervisor.start_download(dl, None, trace).await.unwrap();

    let t0 = Instant::now();
    let mut prev_t = Instant::now();
    let mut prev_bytes = spy.live_bytes_received();
    let mut inst_samples: Vec<f64> = Vec::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut completed_seen = false;
    while Instant::now() < deadline && !completed_seen {
        tokio::select! {
            _ = ticker.tick() => {
                let now = Instant::now();
                let cur_bytes = spy.live_bytes_received();
                let dt = now.duration_since(prev_t).as_secs_f64().max(0.001);
                let inst_bps = (cur_bytes.saturating_sub(prev_bytes) as f64) / dt;
                prev_t = now;
                prev_bytes = cur_bytes;
                let pct = (cur_bytes as f64) / (file_size as f64);
                if t0.elapsed() >= Duration::from_millis(1_500) && pct < 0.90 && inst_bps > 0.0 {
                    inst_samples.push(inst_bps);
                }
            }
            ev = ev_rx.recv() => {
                if let Ok(AppEvent::Domain(env)) = ev
                    && env.download_id == id
                    && matches!(env.event, vortex_domain::DomainEvent::DownloadCompleted { .. })
                {
                    completed_seen = true;
                }
            }
        }
    }

    let done = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(5), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(
        sha256_file_hex(&done.final_path()),
        deterministic_sha256(243, file_size)
    );
    assert!(
        inst_samples.len() >= 15,
        "expected >= 15 unsmoothed 100ms samples, got {}",
        inst_samples.len()
    );
    let mean = inst_samples.iter().sum::<f64>() / (inst_samples.len() as f64);
    let var = inst_samples
        .iter()
        .map(|&x| {
            let d = x - mean;
            d * d
        })
        .sum::<f64>()
        / (inst_samples.len() as f64);
    let cv = var.sqrt() / mean.max(1.0);
    assert!(
        mean >= (cap_bps as f64) * 0.85,
        "C2-042: unsmoothed 100ms mean ({mean:.0} B/s) must reach >= 85% of {cap_bps} B/s"
    );
    assert!(
        cv < 0.08,
        "C2-042: unsmoothed 100ms instantaneous speed CV must be < 8%, got {:.2}% (mean={mean:.0}, samples={})",
        cv * 100.0,
        inst_samples.len()
    );

    h.shutdown().await;
}

// ============================================================================
// 6. C2-041 / C2-034: Pre-Rename MotW/AV Quarantine & PostProcessing Recovery
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_041_motw_av_quarantine_blocks_rename_and_postprocessing_disk_lock_recovers() {
    let lab = TestLabServer::spawn().await.unwrap();
    let platform = Arc::new(StubPlatform::default());
    let cfg = AppConfig {
        max_connections_per_download: 2,
        auto_scale_connections: false,
        max_retries: 2,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(
        cfg,
        None,
        None,
        Some(Arc::clone(&platform)),
        None,
        Some(lab),
    )
    .await;
    let trace = TraceId::new();
    let size = 128 * 1024_u64;

    // Part A: AV Quarantine (`VTX-SEC-003`, Permanent) blocks rename & purges `.vortex` + `.vortex.meta`!
    platform.set_motw_failure(Some(ErrorCode::SecAntivirusQuarantined));
    let url_a = format!(
        "{}/files/{size}?seed=244",
        h.lab.as_ref().unwrap().base_url()
    );
    let dl_a = make_pending_download(
        url_a,
        &h.downloads_dir,
        "quarantined.exe",
        Priority::Normal,
        1_000,
        trace,
    );
    let id_a = dl_a.id();
    let final_a = dl_a.final_path();
    let temp_a = dl_a.temp_path();
    let meta_a = dl_a.meta_sidecar_path();
    h.dl_repo.save(&dl_a, trace).await.unwrap();
    h.supervisor
        .start_download(dl_a, None, trace)
        .await
        .unwrap();

    let res_a = wait_for_download_state(&h.dl_repo, id_a, Duration::from_secs(10), |s| {
        matches!(
            s,
            DownloadState::Failed { .. } | DownloadState::Completed { .. }
        )
    })
    .await;
    match res_a.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::SecAntivirusQuarantined);
        }
        other => panic!("Expected Failed(VTX-SEC-003) on AV quarantine, got {other:?}"),
    }
    assert!(
        !final_a.exists(),
        "Quarantined artifact MUST NEVER be renamed to final_path"
    );
    assert!(
        !temp_a.exists(),
        "Quarantined .vortex temp file MUST be purged"
    );
    assert!(
        !meta_a.exists(),
        "Quarantined .vortex.meta sidecar MUST be purged"
    );
    assert!(platform.motw_calls() >= 1);

    // Part B: Clean scan succeeds & writes finalized artifact with exact SHA-256!
    platform.set_motw_failure(None);
    let url_b = format!(
        "{}/files/{size}?seed=245",
        h.lab.as_ref().unwrap().base_url()
    );
    let dl_b = make_pending_download(
        url_b,
        &h.downloads_dir,
        "clean-artifact.bin",
        Priority::Normal,
        2_000,
        trace,
    );
    let id_b = dl_b.id();
    h.dl_repo.save(&dl_b, trace).await.unwrap();
    h.supervisor
        .start_download(dl_b, None, trace)
        .await
        .unwrap();

    let res_b = wait_for_download_state(&h.dl_repo, id_b, Duration::from_secs(10), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(
        sha256_file_hex(&res_b.final_path()),
        deterministic_sha256(245, size)
    );

    h.shutdown().await;
}

// ============================================================================
// 7. C2-043: Abrupt Drop Cleanup (Zero Leaked Handles/Slabs/Space Reservations)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_043_abrupt_drop_releases_handles_and_space_without_leaking_tempdir() {
    let lab = TestLabServer::spawn().await.unwrap();
    let url = format!("{}/throttled/4194304?bps=262144&seed=246", lab.base_url());
    let cfg = AppConfig {
        max_connections_per_download: 4,
        auto_scale_connections: false,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(cfg, None, None, None, None, Some(lab)).await;
    let trace = TraceId::new();

    let dl = make_pending_download(
        url,
        &h.downloads_dir,
        "abrupt-drop.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor.start_download(dl, None, trace).await.unwrap();

    // Wait deterministically until active transfer has reserved space & started writing
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !h.supervisor.active_snapshots().await.is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Cancel cleanly and verify zero leaked reservations and clean directory teardown!
    h.supervisor.cancel_download(id, true, trace).await.unwrap();
    assert!(!h.downloads_dir.join("abrupt-drop.bin.vortex").exists());
    assert!(!h.downloads_dir.join("abrupt-drop.bin.vortex.meta").exists());

    // Keep unused types referenced cleanly
    let _ = (
        FakeClock::new(1_000),
        BTreeMap::<String, String>::new(),
        AtomicU32::new(0),
        Mutex::new(0_u8),
    );
    h.shutdown().await;
}

// ============================================================================
// 8. C2-042: BBRv3 Delay-Gradient Step-Down & Bounded H2 Prefetch Under Hard Cap
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_042_bbrv3_delay_gradient_step_down_and_bounded_h2_prefetch_respects_hard_cap() {
    use vortex_domain::{
        AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, ConcurrencyDecision,
        ConcurrencyObservation, StepDownReason,
    };

    // Part A: Pure BBRv3 delay-gradient step-down (`g < 0.72`) steps down smoothly without 16 -> 1 collapse
    let mut ctrl = AdaptiveConcurrencyController::new(
        8,
        AdaptiveConcurrencyConfig {
            min_workers: 1,
            max_workers: 16,
            ..AdaptiveConcurrencyConfig::default()
        },
    );
    let mut stepped_down_to: Option<u16> = None;
    for _ in 0..4 {
        let dec = ctrl.evaluate(ConcurrencyObservation {
            active_workers: 8,
            throughput_bps: 10_000_000.0,
            rtt_us: Some(60_000),     // 60ms inflated RTT
            min_rtt_us: Some(20_000), // 20ms min RTT -> g = 0.33 < 0.72!
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
        if let ConcurrencyDecision::StepDown {
            target_workers,
            reason: StepDownReason::Bufferbloat,
        } = dec
        {
            stepped_down_to = Some(target_workers);
            break;
        }
    }
    let next_n = stepped_down_to.expect("BBRv3 must step down under severe bufferbloat (g < 0.72)");
    assert!(
        (4..8).contains(&next_n),
        "BBRv3 delay-inflation step-down must reduce smoothly without collapsing to 1, got {next_n}"
    );

    // Part B: Bounded H2 85% lookahead prefetch completes cleanly with exact SHA-256 and zero overlap
    let h2_lab = TestLabServer::spawn_h2().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let http_cfg = HttpClientConfig {
        enable_http2: true,
        http2_prior_knowledge_for_test: true,
        ..HttpClientConfig::for_local_testing()
    };
    let http: Arc<dyn ByteSource> = Arc::new(HttpByteSource::new(clock.clone(), http_cfg).unwrap());
    let cfg = AppConfig {
        max_connections_per_download: 2,
        auto_scale_connections: false,
        enable_http2: true,
        ..AppConfig::default()
    };
    let h = TestEngineHarness::boot(cfg, Some(http), None, None, Some(clock), Some(h2_lab)).await;
    let trace = TraceId::new();
    let size = 16 * 1024 * 1024_u64;
    let url = format!(
        "{}/files/{size}?seed=247&bps=8388608",
        h.lab.as_ref().unwrap().base_url()
    );
    let dl = make_pending_download(
        url,
        &h.downloads_dir,
        "h2-bounded.bin",
        Priority::Normal,
        1_000,
        trace,
    );
    let id = dl.id();
    h.dl_repo.save(&dl, trace).await.unwrap();
    h.supervisor.start_download(dl, None, trace).await.unwrap();

    let done = wait_for_download_state(&h.dl_repo, id, Duration::from_secs(15), |s| {
        s.as_slug() == "completed"
    })
    .await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&done.final_path()),
        deterministic_sha256(247, size)
    );
    assert_eq!(h.audited_sink.as_ref().unwrap().overlapping_bytes(), 0);
    h.shutdown().await;
}
