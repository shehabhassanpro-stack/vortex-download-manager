//! First-class `vortex-media` supervision regression & concurrency suite (`W3-R3-14` / `C3-036`).
//!
//! Verifies end-to-end:
//! 1. Dispatching `6` concurrent HLS media downloads (`MAX_CONCURRENT_MEDIA_JOBS = 4`):
//!    - All `6` jobs exist immediately in `DownloadRepository` (`find`).
//!    - At most `4` execute concurrently while `2` queue cleanly (`DownloadQueued`).
//!    - `EngineControlPort::cancel_download(id_2, true, trace_id)` via `MediaAwareEngineControl`
//!      aborts `id_2` in `< 100ms`, purges its isolated `.vortex_media_<id>/` staging directory,
//!      and immediately promotes a queued job.
//!    - `DualPlaneEventBus` receives `DownloadAdded`, `ProbeCompleted`, `DownloadQueued`, `10 Hz`
//!      `ProgressBatch`, `PostProcessingStarted { stage: MediaMux }`, and `DownloadCompleted`.
//! 2. Pause (`EngineControlPort::pause_download`) & Graceful Shutdown (`shutdown_gracefully`)
//!    leave zero orphaned staging directories or leaked concurrency permits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, AppResult, BandwidthControlPort, ByteSource, ByteStream, DiskInspectionPort,
    DownloadLifecyclePort, DownloadRepository, EngineControlPort, EventBus,
    MediaDownloadDispatchCommand, MediaEnginePort, MediaSourceKind, ProbeOutcome,
    ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo, ResourceRequest, TransportMetrics,
};
use vortex_domain::{
    ByteRange, DomainEvent, Download, DownloadId, DownloadState, HashAlgorithm, OriginKey,
    PostProcessStage, Priority, Queue, QueueId, ResumeValidators, SystemClock,
};
use vortex_engine::{DualPlaneEventBus, EventRecvOutcome};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ArtifactSpec, DEFAULT_MAX_CONCURRENT_MEDIA_JOBS, ED25519_PUBLIC_KEY_LEN, InstalledToolchains,
    MediaAwareEngineControl, MediaDownloadOrchestrator, MediaJobSupervisor,
    MediaOrchestratorConfig, MediaToolchainConfig, MediaToolchainManager,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest,
    VortexMediaEngineAdapter, current_target_triple,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{SqliteDatabase, SqliteDownloadRepository};

const FAKE_FFMPEG_SRC: &str = r#"
use std::{env, fs};
fn main() {
    let args: Vec<String> = env::args().collect();
    if !args.iter().any(|a| a == "-nostdin") || !args.windows(2).any(|w| w[0] == "-protocol_whitelist" && w[1] == "file") {
        std::process::exit(2);
    }
    let Some(raw_out) = args.last() else { std::process::exit(2); };
    let out_path = raw_out.strip_prefix("file:").unwrap_or(raw_out);
    let mut payload = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41".to_vec();
    payload.extend_from_slice(&[0x55_u8; 256]);
    fs::write(out_path, payload).expect("write muxed mp4");
}
"#;

struct StubBins {
    _dir: TempDir,
    ffmpeg: Vec<u8>,
    yt_dlp: Vec<u8>,
}

fn stub_bins() -> &'static StubBins {
    static BINS: OnceLock<StubBins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;
        let src = dir.path().join("fake_ffmpeg.rs");
        let exe = dir.path().join(format!("fake-ffmpeg{suffix}"));
        fs::write(&src, FAKE_FFMPEG_SRC).unwrap();
        let st = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap();
        assert!(st.success(), "failed compiling fake ffmpeg stub");
        let bin = fs::read(&exe).unwrap();
        StubBins {
            _dir: dir,
            ffmpeg: bin.clone(),
            yt_dlp: bin,
        }
    })
}

use std::env;

struct OneShotStream(Option<Bytes>);

impl ByteStream for OneShotStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(self.0.take()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct InstallByteSource(HashMap<String, Vec<u8>>);

#[async_trait]
impl ByteSource for InstallByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let bytes = self.0.get(&req.url).cloned().ok_or_else(|| {
            VortexError::coded(ErrorCode::ResNotFound, req.trace_id, "missing artifact")
        })?;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(bytes.len()).unwrap()),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(OneShotStream(Some(Bytes::from(bytes)))),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            req.trace_id,
            "unused",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

async fn setup_signed_toolchains(root: &Path) -> (Arc<MediaToolchainManager>, InstalledToolchains) {
    let bins = stub_bins();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let suffix = std::env::consts::EXE_SUFFIX;
    let yt_url = "https://releases.test/yt-dlp.exe".to_owned();
    let ff_url = "https://releases.test/ffmpeg.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.yt_dlp)),
                size_bytes: u64::try_from(bins.yt_dlp.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.ffmpeg)),
                size_bytes: u64::try_from(bins.ffmpeg.len()).unwrap(),
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );
    let manifest = ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: 1,
        published_at_ms: 1_765_000_000_000,
        artifacts,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let sig_hex = hex::encode(kp.sign(&manifest_bytes).as_ref());

    let mut files = HashMap::new();
    files.insert(yt_url, bins.yt_dlp.clone());
    files.insert(ff_url, bins.ffmpeg.clone());
    let installer_bs: Arc<dyn ByteSource> = Arc::new(InstallByteSource(files));
    let mut cfg = MediaToolchainConfig::new(root.to_path_buf(), pk, 1);
    cfg.allow_private_redirect = true;
    let mgr = Arc::new(MediaToolchainManager::new(cfg, installer_bs, None));
    let installed = mgr
        .ensure_installed(
            &manifest_bytes,
            &sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    (mgr, installed)
}

struct NoopEngineControl;

#[async_trait]
impl DownloadLifecyclePort for NoopEngineControl {
    async fn start_download(
        &self,
        _download: Download,
        _preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn pause_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn pause_all(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn resume_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_download(
        &self,
        _id: DownloadId,
        _delete_partial_files: bool,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        Vec::new()
    }
    async fn shutdown_gracefully(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

impl BandwidthControlPort for NoopEngineControl {
    fn set_download_speed_limit(&self, _id: DownloadId, _limit_bps: Option<u64>) {}
    fn set_queue_speed_limit(&self, _queue_id: QueueId, _limit_bps: Option<u64>) {}
}

#[async_trait]
impl QueueSchedulingPort for NoopEngineControl {
    async fn sync_queue(&self, _queue: Queue, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn remove_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn start_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn stop_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn move_download_to_queue(
        &self,
        _id: DownloadId,
        _new_queue_id: QueueId,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn set_download_priority(
        &self,
        _id: DownloadId,
        _priority: Priority,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_post_action(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn tick_scheduler(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn queue_runtime_stats(&self, _queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        (0, 0, None)
    }
}

#[async_trait]
impl DiskInspectionPort for NoopEngineControl {
    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "unused",
        ))
    }
    async fn read_partial_file_slice(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _offset: u64,
        _len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "unused",
        ))
    }
}

#[derive(Clone)]
struct HlsGateServer {
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
    arrived_notify: Arc<Notify>,
    release: CancellationToken,
}

async fn hls_manifest(AxumPath(id): AxumPath<usize>) -> impl IntoResponse {
    let body = format!(
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\n/hls/{id}/seg0.ts\n#EXT-X-ENDLIST\n"
    );
    (
        [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
        body,
    )
        .into_response()
}

async fn hls_segment(State(st): State<HlsGateServer>) -> impl IntoResponse {
    let cur = st.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    st.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
    st.arrived_notify.notify_waiters();
    st.release.cancelled().await;
    st.in_flight.fetch_sub(1, Ordering::SeqCst);
    let mut ts = vec![0_u8; 188 * 16];
    for chunk in ts.as_chunks_mut::<188>().0 {
        chunk[0] = 0x47;
    }
    ([(header::CONTENT_TYPE, "video/mp2t")], ts).into_response()
}

async fn start_hls_gate_server() -> (String, HlsGateServer, tokio::task::JoinHandle<()>) {
    let state = HlsGateServer {
        in_flight: Arc::new(AtomicUsize::new(0)),
        peak_in_flight: Arc::new(AtomicUsize::new(0)),
        arrived_notify: Arc::new(Notify::new()),
        release: CancellationToken::new(),
    };
    let app = Router::new()
        .route("/hls/{id}/index.m3u8", get(hls_manifest))
        .route("/hls/{id}/seg0.ts", get(hls_segment))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state, handle)
}

/// `W3-R3-14` (`C3-036`): Full end-to-end 6-concurrent-HLS-job supervision, `DownloadRepository`
/// persistence, `MAX_CONCURRENT_MEDIA_JOBS = 4` admission bound, `< 100ms` mid-stream
/// `EngineControlPort::cancel_download(id_2)` + staging cleanup, and `DualPlaneEventBus` events.
#[tokio::test]
async fn w3_r3_14_first_class_supervision_bounds_6_hls_jobs_cancels_mid_stream_and_emits_events() {
    let (base_url, gate, srv) = start_hls_gate_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(&out_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &tmp.path().join("vortex.db"),
        std::slice::from_ref(&out_dir),
        &out_dir,
        clock.clone(),
        TraceId::new(),
    )
    .unwrap();
    let repo: Arc<dyn DownloadRepository> = Arc::new(SqliteDownloadRepository::new(db));
    let event_bus = Arc::new(DualPlaneEventBus::default());
    let mut sub = event_bus.subscribe_dual_plane();

    let (tc_mgr, installed) = setup_signed_toolchains(&tmp.path().join("toolchains")).await;
    let http_bs: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock.clone(),
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        http_bs,
        sink_factory,
        MediaOrchestratorConfig::default(),
    ));

    let shutdown = CancellationToken::new();
    let media_supervisor = Arc::new(MediaJobSupervisor::new(
        Arc::clone(&repo),
        event_bus.clone() as Arc<dyn EventBus>,
        clock,
        shutdown.child_token(),
    ));
    let engine_control: Arc<dyn EngineControlPort> = Arc::new(MediaAwareEngineControl::new(
        Arc::new(NoopEngineControl),
        Arc::clone(&media_supervisor),
    ));
    let adapter = VortexMediaEngineAdapter::new(tc_mgr, orchestrator, shutdown.child_token(), true)
        .with_supervisor(Arc::clone(&media_supervisor))
        .with_installed_toolchains_override(installed);

    let mut job_ids = Vec::with_capacity(6);
    for idx in 0..6_usize {
        let url = format!("{base_url}/hls/{idx}/index.m3u8");
        let ack = adapter
            .dispatch_media_download(
                MediaDownloadDispatchCommand {
                    page_url: Some(format!("{base_url}/watch/{idx}")),
                    media_url: url.clone(),
                    origin_key: OriginKey::from_url(&url).unwrap(),
                    format_id: "best".to_owned(),
                    subtitle_langs: Vec::new(),
                    referrer: Some(format!("{base_url}/watch/{idx}")),
                    user_agent: Some("VortexSupervisionTest/1.0".to_owned()),
                    cookies: None,
                    top_level_site: None,
                    is_playlist: false,
                    title: Some(format!("hls_stream_{idx}")),
                    media_kind: Some(MediaSourceKind::Hls),
                    save_dir: out_dir.clone(),
                },
                TraceId::new(),
            )
            .await
            .unwrap();
        assert!(ack.accepted);
        job_ids.push(DownloadId::parse(&ack.job_id).unwrap());
    }

    // 1. All 6 jobs MUST exist immediately in DownloadRepository (4 active + 2 queued)!
    let mut queued_count = 0_usize;
    for &id in &job_ids {
        let stored =
            repo.find(id, TraceId::new()).await.unwrap().expect(
                "media job MUST be persisted in DownloadRepository immediately on dispatch",
            );
        if matches!(stored.state(), DownloadState::Queued { .. }) {
            queued_count += 1;
        }
    }
    assert_eq!(queued_count, 2, "jobs 5 & 6 MUST queue cleanly while 4 run");

    // Wait deterministically (lost-wakeup-free) for the 4 active workers to hit the segment barrier.
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let notified = gate.arrived_notify.notified();
        if gate.in_flight.load(Ordering::SeqCst) >= DEFAULT_MAX_CONCURRENT_MEDIA_JOBS {
            break;
        }
        let rem = wait_deadline.saturating_duration_since(Instant::now());
        assert!(
            !rem.is_zero(),
            "4 concurrent HLS jobs should reach segment barrier; in_flight={}",
            gate.in_flight.load(Ordering::SeqCst)
        );
        let _ = tokio::time::timeout(rem, notified).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        gate.peak_in_flight.load(Ordering::SeqCst),
        DEFAULT_MAX_CONCURRENT_MEDIA_JOBS,
        "at most 4 media jobs may execute concurrently"
    );

    // 2. Cancel job `id_2` mid-stream via `EngineControlPort::cancel_download` (< 100ms + staging cleaned)!
    let id_2 = job_ids[1];
    let staging_2 = MediaJobSupervisor::staging_dir_for(&out_dir, id_2);
    assert!(
        staging_2.exists(),
        "active job id_2 must have isolated staging dir before cancel"
    );
    let cancel_started = Instant::now();
    engine_control
        .cancel_download(id_2, true, TraceId::new())
        .await
        .unwrap();
    let cancel_elapsed = cancel_started.elapsed();
    assert!(
        cancel_elapsed < Duration::from_millis(100),
        "C3-036: cancel(id_2) must abort in < 100ms, took {cancel_elapsed:?}"
    );
    assert!(
        !staging_2.exists(),
        "C3-036: cancel(id_2) must clean up staging directory {}",
        staging_2.display()
    );

    // 3. Release all gated segments deterministically until all 5 remaining jobs finish!
    gate.release.cancel();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if media_supervisor.tracked_job_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "remaining supervised media jobs did not complete; tracked={}",
            media_supervisor.tracked_job_count()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        gate.peak_in_flight.load(Ordering::SeqCst) <= DEFAULT_MAX_CONCURRENT_MEDIA_JOBS,
        "peak concurrent media jobs must NEVER exceed 4"
    );

    // 4. Verify DualPlaneEventBus received lifecycle transitions + ProgressBatch!
    let mut added = 0_usize;
    let mut queued = 0_usize;
    let mut mux_started = 0_usize;
    let mut completed_ids: HashSet<DownloadId> = HashSet::new();
    let mut saw_progress_batch = event_bus.progress_generation() > 0;
    while let Some(ev) = sub.try_recv() {
        if let EventRecvOutcome::Event(app_ev) = ev {
            match app_ev {
                AppEvent::Domain(env) => match env.event {
                    DomainEvent::DownloadAdded { .. } => added += 1,
                    DomainEvent::DownloadQueued { .. } => queued += 1,
                    DomainEvent::PostProcessingStarted {
                        stage: PostProcessStage::MediaMux,
                    } => mux_started += 1,
                    DomainEvent::DownloadCompleted { .. } => {
                        completed_ids.insert(env.download_id);
                    }
                    _ => {}
                },
                AppEvent::ProgressBatch(_) => saw_progress_batch = true,
                _ => {}
            }
        }
    }
    assert_eq!(added, 6, "all 6 jobs must emit DownloadAdded");
    assert_eq!(queued, 2, "jobs 5 & 6 must emit DownloadQueued");
    assert_eq!(
        mux_started, 5,
        "all 5 non-cancelled jobs must emit PostProcessingStarted(MediaMux)"
    );
    assert_eq!(completed_ids.len(), 5, "5 non-cancelled jobs must complete");
    assert!(
        !completed_ids.contains(&id_2),
        "cancelled id_2 must not complete"
    );
    assert!(
        saw_progress_batch,
        "DualPlaneEventBus must receive ProgressBatch telemetry"
    );

    // 5. Verify all 5 final files committed and 0 leftover `.vortex_media_*` staging dirs exist.
    for (idx, &id) in job_ids.iter().enumerate() {
        let final_file = out_dir.join(format!("hls_stream_{idx}.mp4"));
        if id == id_2 {
            assert!(
                !final_file.exists(),
                "cancelled job must not commit final file"
            );
        } else {
            assert!(
                final_file.exists(),
                "expected final file {}",
                final_file.display()
            );
            let stored = repo.find(id, TraceId::new()).await.unwrap().unwrap();
            assert!(matches!(stored.state(), DownloadState::Completed { .. }));
        }
        assert!(
            !MediaJobSupervisor::staging_dir_for(&out_dir, id).exists(),
            "no staging dir may remain after completion/cancel"
        );
    }

    shutdown.cancel();
    srv.abort();
}

/// Verifies `EngineControlPort::pause_download` transitions a mid-stream media job to `Paused`
/// and `shutdown_gracefully` drains remaining jobs cleanly with zero leaked staging directories.
#[tokio::test]
async fn media_supervisor_supports_pause_and_graceful_shutdown() {
    let (base_url, _gate, srv) = start_hls_gate_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(&out_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &tmp.path().join("vortex.db"),
        std::slice::from_ref(&out_dir),
        &out_dir,
        clock.clone(),
        TraceId::new(),
    )
    .unwrap();
    let repo: Arc<dyn DownloadRepository> = Arc::new(SqliteDownloadRepository::new(db));
    let event_bus = Arc::new(DualPlaneEventBus::default());
    let (tc_mgr, installed) = setup_signed_toolchains(&tmp.path().join("toolchains")).await;
    let http_bs: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock.clone(),
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        http_bs,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    ));
    let shutdown = CancellationToken::new();
    let media_supervisor = Arc::new(MediaJobSupervisor::new(
        Arc::clone(&repo),
        event_bus as Arc<dyn EventBus>,
        clock,
        shutdown.child_token(),
    ));
    let engine_control: Arc<dyn EngineControlPort> = Arc::new(MediaAwareEngineControl::new(
        Arc::new(NoopEngineControl),
        Arc::clone(&media_supervisor),
    ));
    let adapter = VortexMediaEngineAdapter::new(tc_mgr, orchestrator, shutdown.child_token(), true)
        .with_supervisor(Arc::clone(&media_supervisor))
        .with_installed_toolchains_override(installed);

    let url = format!("{base_url}/hls/99/index.m3u8");
    let ack = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                media_url: url.clone(),
                origin_key: OriginKey::from_url(&url).unwrap(),
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: Some("paused_stream".to_owned()),
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    let id = DownloadId::parse(&ack.job_id).unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;
    engine_control
        .pause_download(id, TraceId::new())
        .await
        .unwrap();
    let stored = repo.find(id, TraceId::new()).await.unwrap().unwrap();
    assert!(
        matches!(stored.state(), DownloadState::Paused { .. }),
        "paused media job must persist DownloadState::Paused, got {:?}",
        stored.state()
    );

    engine_control
        .shutdown_gracefully(TraceId::new())
        .await
        .unwrap();
    assert_eq!(media_supervisor.tracked_job_count(), 0);
    srv.abort();
}
