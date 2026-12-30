//! Exhaustive edge-case and resilience tests for `vortex-engine` (`P1-T18`..`P1-T20`),
//! verifying `0ms` pre-opened probe handoff, queue priority promotion, validator mismatch,
//! disk reservation exhaustion, `FallbackToBrowser`, backoff cancellation/shutdown, secret
//! auto-deletion on completion (`TH-08`), and premature-EOF recovery (`>= 90%` coverage gate).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, ConfigPort, DownloadLifecyclePort,
    DownloadRepository, FallbackReason, FileSink, FileSinkFactory, OriginPinnedCredentials,
    ProbeOutcome, ResourceInfo, ResourceRequest, SecretStore, SpaceReservationId, TransportMetrics,
    VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Download, DownloadCommand, DownloadId, DownloadState, EtagValidator,
    Priority, QueueId, Resource, ResumeValidators, SystemClock,
};
use vortex_engine::{
    BroadcastEventBus, EngineSupervisor, MultiQueueScheduler, PersistenceHandle, SubmitDecision,
    SupervisorConfig, layer_name,
};
use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_observability::{ExposeSecret, SecretString};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

mod support;
use support::StubPlatform;

struct MemoryStream {
    chunks: VecDeque<AppResult<Bytes>>,
    metrics: TransportMetrics,
}

impl MemoryStream {
    fn from_bytes(data: Vec<u8>) -> Self {
        let mut chunks = VecDeque::new();
        if !data.is_empty() {
            chunks.push_back(Ok(Bytes::from(data)));
        }
        Self {
            chunks,
            metrics: TransportMetrics {
                rtt_us: Some(12_000),
                min_rtt_us: Some(10_000),
                is_proxied: false,
                reused_connection: true,
                is_http2: false,
                remote_ip: None,
            },
        }
    }
}

impl ByteStream for MemoryStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(match self.chunks.pop_front() {
            Some(Ok(b)) => Ok(Some(b)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        })
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

enum ScriptedBehavior {
    FallbackWaf,
    AuthRequired,
    TransientAlways { retry_after_ms: u64 },
    PrematureEofOnce { payload: Vec<u8> },
    MutatedEtag { etag: String, payload: Vec<u8> },
    ZeroBytes,
    SlowInfinite,
    NormalPayload { payload: Vec<u8>, ranged: bool },
}

struct ScriptedByteSource {
    mode: Mutex<ScriptedBehavior>,
    seen_cookies: Mutex<Option<String>>,
}

impl ScriptedByteSource {
    fn new(mode: ScriptedBehavior) -> Arc<Self> {
        Arc::new(Self {
            mode: Mutex::new(mode),
            seen_cookies: Mutex::new(None),
        })
    }
}

#[async_trait]
impl ByteSource for ScriptedByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        if let Some(c) = &req.cookies {
            *self.seen_cookies.lock().unwrap() = Some(c.expose_secret().to_owned());
        }
        let res_opt: Option<AppResult<ProbeOutcome>> = {
            let mut guard = self.mode.lock().unwrap();
            match &mut *guard {
                ScriptedBehavior::FallbackWaf => Some(Ok(ProbeOutcome::FallbackToBrowser {
                    reason: FallbackReason::WafTlsBound,
                    status_code: 403,
                    detail: "cf-mitigated: challenge".to_owned(),
                })),
                ScriptedBehavior::AuthRequired => Some(Err(VortexError::new(
                    ApiError::new(ErrorCode::AuthRequired, req.trace_id)
                        .with_recoverability(Recoverability::UserActionRequired)
                        .with_technical_detail("401 Unauthorized"),
                ))),
                ScriptedBehavior::TransientAlways { retry_after_ms } => {
                    Some(Err(VortexError::new(
                        ApiError::new(ErrorCode::NetConnectionLost, req.trace_id)
                            .with_recoverability(Recoverability::Transient {
                                retry_after_ms: Some(SafeJsUint::saturating_new(*retry_after_ms)),
                            })
                            .with_technical_detail("503 Service Unavailable"),
                    )))
                }
                ScriptedBehavior::PrematureEofOnce { payload } => {
                    let total = payload.len() as u64;
                    let info = ResourceInfo {
                        final_url: req.url.clone(),
                        total_size: Some(total),
                        supports_range: true,
                        mime_type: Some("application/octet-stream".to_owned()),
                        suggested_filename: None,
                        raw_suggested_filename: None,
                        validators: ResumeValidators {
                            etag: Some(EtagValidator::Strong("\"v1\"".to_owned())),
                            last_modified: None,
                            content_length: Some(total),
                        },
                        server_checksum: None,
                        transport_metrics: TransportMetrics::default(),
                    };
                    let half = payload[..(payload.len() / 2)].to_vec();
                    let full = payload.clone();
                    *guard = ScriptedBehavior::NormalPayload {
                        payload: full,
                        ranged: true,
                    };
                    Some(Ok(ProbeOutcome::Transferable {
                        info: Box::new(info),
                        initial_stream: Box::new(MemoryStream::from_bytes(half)),
                    }))
                }
                ScriptedBehavior::MutatedEtag { etag, payload } => {
                    let total = payload.len() as u64;
                    let info = ResourceInfo {
                        final_url: req.url.clone(),
                        total_size: Some(total),
                        supports_range: true,
                        mime_type: None,
                        suggested_filename: None,
                        raw_suggested_filename: None,
                        validators: ResumeValidators {
                            etag: Some(EtagValidator::Strong(etag.clone())),
                            last_modified: None,
                            content_length: Some(total),
                        },
                        server_checksum: None,
                        transport_metrics: TransportMetrics::default(),
                    };
                    Some(Ok(ProbeOutcome::Transferable {
                        info: Box::new(info),
                        initial_stream: Box::new(MemoryStream::from_bytes(payload.clone())),
                    }))
                }
                ScriptedBehavior::ZeroBytes => {
                    let info = ResourceInfo {
                        final_url: req.url.clone(),
                        total_size: Some(0),
                        supports_range: true,
                        mime_type: Some("text/plain".to_owned()),
                        suggested_filename: Some("empty.txt".to_owned()),
                        raw_suggested_filename: None,
                        validators: ResumeValidators::default(),
                        server_checksum: None,
                        transport_metrics: TransportMetrics::default(),
                    };
                    Some(Ok(ProbeOutcome::Transferable {
                        info: Box::new(info),
                        initial_stream: Box::new(MemoryStream::from_bytes(vec![])),
                    }))
                }
                ScriptedBehavior::SlowInfinite => None,
                ScriptedBehavior::NormalPayload { payload, ranged } => {
                    let total = payload.len() as u64;
                    let info = ResourceInfo {
                        final_url: req.url.clone(),
                        total_size: Some(total),
                        supports_range: *ranged,
                        mime_type: Some("application/octet-stream".to_owned()),
                        suggested_filename: None,
                        raw_suggested_filename: None,
                        validators: ResumeValidators {
                            etag: Some(EtagValidator::Strong("\"v1\"".to_owned())),
                            last_modified: None,
                            content_length: Some(total),
                        },
                        server_checksum: None,
                        transport_metrics: TransportMetrics::default(),
                    };
                    Some(Ok(ProbeOutcome::Transferable {
                        info: Box::new(info),
                        initial_stream: Box::new(MemoryStream::from_bytes(payload.clone())),
                    }))
                }
            }
        };
        if let Some(res) = res_opt {
            return res;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            req.trace_id,
            "slow",
        ))
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let slice_opt = {
            let guard = self.mode.lock().unwrap();
            if let ScriptedBehavior::NormalPayload { payload, .. } = &*guard {
                let s = usize::try_from(range.start()).unwrap();
                let e = usize::try_from(range.end()).unwrap().min(payload.len());
                Some(payload[s..e].to_vec())
            } else {
                None
            }
        };
        if let Some(slice) = slice_opt {
            let stream = MemoryStream::from_bytes(slice);
            let m = stream.transport_metrics();
            return Ok((Box::new(stream), m));
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            req.trace_id,
            "range aborted",
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

/// Sink factory wrapper whose `VolumeSpaceLedger` rejects reservations to test `VTX-DISK-001` handling.
struct FullDiskLedger;

impl VolumeSpaceLedger for FullDiskLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        _bytes: u64,
        _min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        Err(VortexError::new(
            ApiError::new(ErrorCode::DiskInsufficientSpace, trace_id)
                .with_recoverability(Recoverability::UserActionRequired)
                .with_technical_detail("Simulated ENOSPC in VolumeSpaceLedger"),
        ))
    }

    fn record_written(&self, _id: SpaceReservationId, _written_bytes: u64) {}
    fn release(&self, _id: SpaceReservationId) {}

    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(0)
    }

    fn check_file_size_supported(
        &self,
        _target_dir: &Path,
        _total_size: u64,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
}

struct FullDiskSinkFactory {
    inner: SparseFileSinkFactory,
}

#[async_trait]
impl FileSinkFactory for FullDiskSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        self.inner.open(temp_path, meta_path, trace_id).await
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::new(FullDiskLedger)
    }

    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: vortex_domain::HashAlgorithm,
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

async fn setup_env(
    dir: &Path,
    source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    max_parallel: u8,
    max_retries: u32,
) -> (
    Arc<EngineSupervisor>,
    Arc<SqliteDownloadRepository>,
    Arc<DpapiSecretStore>,
) {
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());
    let state_dir = dir.join("state");
    let dl_dir = dir.join("dl");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let (cfg_raw, _) = ConfigManager::load_or_init(&state_dir.join("config.toml"), trace).unwrap();
    let cfg = Arc::new(cfg_raw);
    cfg.update(
        AppConfig {
            max_concurrent_downloads: max_parallel,
            max_connections_per_download: 4,
            max_retries,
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
    let bus = Arc::new(BroadcastEventBus::new(128));

    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: source,
        sink_factory,
        download_repo: dl_repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets.clone(),
        platform: Arc::new(StubPlatform::default()),
        config_port: cfg,
        event_bus: bus,
        clock,
    });
    (sup, dl_repo, secrets)
}

async fn wait_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    pred: impl Fn(&DownloadState) -> bool,
) -> Download {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(d) = repo.find(id, TraceId::new()).await.unwrap()
            && pred(d.state())
        {
            return d;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timeout waiting for state on {id}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[test]
fn scheduler_priority_fifo_and_layer_helpers_work() {
    assert_eq!(layer_name(), "vortex-engine");
    let root = CancellationToken::new();
    let child = root.child_token();
    root.cancel();
    assert!(child.is_cancelled());

    let mut sched = MultiQueueScheduler::new(1);
    let q = QueueId::main_queue();
    let a = DownloadId::new();
    let low = DownloadId::new();
    let high_1 = DownloadId::new();
    let high_2 = DownloadId::new();
    let cancelled = DownloadId::new();

    assert_eq!(
        sched.submit(a, &q, Priority::Normal, 1_000, false).0,
        SubmitDecision::StartNow
    );
    // Re-acquiring active ID is idempotent
    assert_eq!(
        sched.submit(a, &q, Priority::Normal, 1_000, false).0,
        SubmitDecision::StartNow
    );
    assert_eq!(sched.total_active_count(), 1);

    assert_eq!(
        sched.submit(low, &q, Priority::Low, 1_000, false).0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched
            .submit(cancelled, &q, Priority::Critical, 1_000, false)
            .0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched.submit(high_1, &q, Priority::High, 1_000, false).0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched.submit(high_2, &q, Priority::High, 1_000, false).0,
        SubmitDecision::Queued
    );

    // Cancel waiting item before slot frees
    assert_eq!(
        sched.remove_download(cancelled, 1_000, false),
        Vec::<DownloadId>::new()
    );

    // Release active `a` -> `high_1` promoted first (FIFO within `High`)!
    assert_eq!(sched.remove_download(a, 1_000, false), vec![high_1]);
    sched.set_global_max_parallel(3);
    assert_eq!(
        sched.evaluate_tick(1_000, 1_000, false, false).to_promote,
        vec![high_2, low]
    );
    assert_eq!(sched.total_active_count(), 3);
}

#[tokio::test]
async fn preopened_probe_zero_byte_secret_cleanup_and_premature_eof_recovery() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("dl");
    let trace = TraceId::new();

    // 1. Premature EOF on first attempt -> automatic transient retry -> 100% completion + DPAPI secret auto-cleanup (`TH-08`)!
    let payload = vec![0xAB_u8; 262_144];
    let source = ScriptedByteSource::new(ScriptedBehavior::PrematureEofOnce {
        payload: payload.clone(),
    });
    let (sup, repo, secrets) = setup_env(
        dir.path(),
        source.clone(),
        Arc::new(SparseFileSinkFactory::default()),
        2,
        3,
    )
    .await;
    assert!(format!("{sup:?}").contains("EngineSupervisor"));

    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://cdn.example.com/recover.bin"),
        url_redacted: "https://cdn.example.com/recover.bin".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "recover.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    dl.resource_mut().has_secret_credentials = true;
    repo.save(&dl, trace).await.unwrap();
    secrets
        .store(
            dl.id(),
            &OriginPinnedCredentials::new(
                "https://cdn.example.com/recover.bin",
                Some(SecretString::from("sid=topsecret123")),
                None,
            )
            .unwrap(),
            trace,
        )
        .await
        .unwrap();

    let rec_id = dl.id();
    sup.start_download(dl, None, trace).await.unwrap();
    let done = wait_state(&repo, rec_id, |s| s.as_slug() == "completed").await;
    assert_eq!(done.downloaded_bytes(), 262_144);
    assert_eq!(
        source.seen_cookies.lock().unwrap().as_deref(),
        Some("sid=topsecret123")
    );
    // Secret cookies MUST be wiped once Completed (`TH-08` least retention)!
    assert!(secrets.load(rec_id, trace).await.unwrap().is_none());

    // 2. Pre-opened probe (`0ms` start) + Zero-byte file (`total_size = Some(0)`)
    let (zero_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://cdn.example.com/zero.txt"),
        url_redacted: "https://cdn.example.com/zero.txt".to_owned(),
        save_dir: dl_dir.clone(),
        file_name: "zero.txt".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_100,
        trace_id: trace,
    })
    .unwrap();
    let zid = zero_dl.id();
    repo.save(&zero_dl, trace).await.unwrap();
    let pre_info = ResourceInfo {
        final_url: "https://cdn.example.com/zero.txt".to_owned(),
        total_size: Some(0),
        supports_range: true,
        mime_type: Some("text/plain".to_owned()),
        suggested_filename: Some("zero.txt".to_owned()),
        raw_suggested_filename: None,
        validators: ResumeValidators::default(),
        server_checksum: None,
        transport_metrics: TransportMetrics::default(),
    };
    sup.start_download(
        zero_dl,
        Some((
            Box::new(pre_info),
            Box::new(MemoryStream::from_bytes(vec![])),
        )),
        trace,
    )
    .await
    .unwrap();
    let zero_done = wait_state(&repo, zid, |s| s.as_slug() == "completed").await;
    assert_eq!(zero_done.total_size(), Some(0));
    assert!(dl_dir.join("zero.txt").exists());

    // 3. `resume_download` on missing ID returns `ResNotFound`
    let missing_err = sup
        .resume_download(DownloadId::new(), trace)
        .await
        .unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::ResNotFound);

    // 4. `pause_download` on inactive `Pending` persisted record transitions to `Paused`
    let (inactive_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://cdn.example.com/idle.bin"),
        url_redacted: "https://cdn.example.com/idle.bin".to_owned(),
        save_dir: dl_dir,
        file_name: "idle.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Low,
        expected_hash: None,
        now_ms: 1_200,
        trace_id: trace,
    })
    .unwrap();
    let idle_id = inactive_dl.id();
    repo.save(&inactive_dl, trace).await.unwrap();
    sup.pause_download(idle_id, trace).await.unwrap();
    assert_eq!(
        repo.find(idle_id, trace)
            .await
            .unwrap()
            .unwrap()
            .state()
            .as_slug(),
        "paused"
    );

    // 5. `PersistenceHandle` cleanly returns `DbCorruptOrIncompatible` (zero panic!) if actor task aborts
    let (closed_db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("closed_ev.db"),
        &[],
        dir.path(),
        Arc::new(SystemClock::new()),
        trace,
    )
    .unwrap();
    let ev_repo_closed = Arc::new(SqliteEventLogRepository::new(closed_db));
    let (closed_handle, p_join) = PersistenceHandle::spawn(
        repo.clone(),
        ev_repo_closed,
        Arc::new(BroadcastEventBus::default()),
    );
    p_join.abort();
    let _ = p_join.await;
    let dummy_dl = repo.find(idle_id, trace).await.unwrap().unwrap();
    assert_eq!(
        closed_handle
            .save_and_wait(dummy_dl.clone(), vec![], trace)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::DbCorruptOrIncompatible
    );
    assert_eq!(
        closed_handle
            .commit_checkpoint(
                idle_id,
                dummy_dl.segments().completed().clone(),
                dummy_dl.state().clone(),
                2_000,
                vec![],
                trace,
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::DbCorruptOrIncompatible
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
}

#[tokio::test]
async fn fallback_waf_auth_needs_attention_validator_mismatch_and_full_disk() {
    let trace = TraceId::new();

    // Case A: WAF FallbackToBrowser -> `NeedsAttention(ResQuotaOrCaptcha)` (`C2-036`)
    {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::FallbackWaf),
            Arc::new(SparseFileSinkFactory::default()),
            2,
            1,
        )
        .await;
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://waf.example.com/f.iso"),
            url_redacted: "https://waf.example.com/f.iso".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "f.iso".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let id = dl.id();
        repo.save(&dl, trace).await.unwrap();
        sup.start_download(dl, None, trace).await.unwrap();
        let res = wait_state(&repo, id, |s| s.as_slug() == "needs_attention").await;
        match res.state() {
            DownloadState::NeedsAttention { reason_code, .. } => {
                assert_eq!(*reason_code, ErrorCode::ResQuotaOrCaptcha);
            }
            other => panic!("expected NeedsAttention(ResQuotaOrCaptcha), got {other:?}"),
        }
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    // Case B: `UserActionRequired` (`401`) -> `NeedsAttention(AuthRequired)`
    {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::AuthRequired),
            Arc::new(SparseFileSinkFactory::default()),
            2,
            1,
        )
        .await;
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://auth.example.com/f.iso"),
            url_redacted: "https://auth.example.com/f.iso".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "f.iso".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let id = dl.id();
        repo.save(&dl, trace).await.unwrap();
        sup.start_download(dl, None, trace).await.unwrap();
        let res = wait_state(&repo, id, |s| s.as_slug() == "needs_attention").await;
        match res.state() {
            DownloadState::NeedsAttention { reason_code, .. } => {
                assert_eq!(*reason_code, ErrorCode::AuthRequired);
            }
            other => panic!("expected NeedsAttention(AuthRequired), got {other:?}"),
        }
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    // Case C: Mutated `ETag` on resume -> `NeedsAttention(ResResourceChanged)`
    {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::MutatedEtag {
                etag: "\"v2-mutated\"".to_owned(),
                payload: vec![1_u8; 65_536],
            }),
            Arc::new(SparseFileSinkFactory::default()),
            2,
            1,
        )
        .await;
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/mutated.bin"),
            url_redacted: "https://cdn.example.com/mutated.bin".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "mutated.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let _ = dl.apply(DownloadCommand::StartProbe, 110, trace).unwrap();
        let _ = dl
            .apply(
                DownloadCommand::CompleteProbe {
                    total_size: Some(65_536),
                    supports_range: true,
                    validators: ResumeValidators {
                        etag: Some(EtagValidator::Strong("\"v1-orig\"".to_owned())),
                        last_modified: None,
                        content_length: Some(65_536),
                    },
                    final_url: Some("https://cdn.example.com/mutated.bin".to_owned()),
                    resolved_file_name: None,
                    queue_full: false,
                    final_url_redacted: Some("https://cdn.example.com/mutated.bin".to_owned()),
                },
                120,
                trace,
            )
            .unwrap();
        dl.record_completed_range(ByteRange::try_new(0, 4_096).unwrap(), trace)
            .unwrap();
        // Materialize the 4 KiB partial `.vortex` file on disk so resume validates ETag drift
        // instead of triggering `UX-M03` missing-partial reset (`C2-036`)!
        std::fs::create_dir_all(dl.save_dir()).unwrap();
        std::fs::write(dl.temp_path(), vec![0_u8; 4_096]).unwrap();
        let _ = dl.apply(DownloadCommand::Pause, 200, trace).unwrap();
        let id = dl.id();
        repo.save(&dl, trace).await.unwrap();
        sup.resume_download(id, trace).await.unwrap();
        let res = wait_state(&repo, id, |s| s.as_slug() == "needs_attention").await;
        match res.state() {
            DownloadState::NeedsAttention { reason_code, .. } => {
                assert_eq!(*reason_code, ErrorCode::ResResourceChanged);
            }
            other => panic!("expected NeedsAttention(ResResourceChanged), got {other:?}"),
        }
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    // Case D: `VolumeSpaceLedger::reserve` fails (`ENOSPC`) -> `NeedsAttention(DiskInsufficientSpace)`
    {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::ZeroBytes),
            Arc::new(FullDiskSinkFactory {
                inner: SparseFileSinkFactory::default(),
            }),
            2,
            1,
        )
        .await;
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/big.iso"),
            url_redacted: "https://cdn.example.com/big.iso".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "big.iso".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let id = dl.id();
        repo.save(&dl, trace).await.unwrap();
        sup.start_download(dl, None, trace).await.unwrap();
        let res = wait_state(&repo, id, |s| s.as_slug() == "needs_attention").await;
        match res.state() {
            DownloadState::NeedsAttention { reason_code, .. } => {
                assert_eq!(*reason_code, ErrorCode::DiskInsufficientSpace);
            }
            other => panic!("expected NeedsAttention(DiskInsufficientSpace), got {other:?}"),
        }
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }
}

#[tokio::test]
async fn queueing_waiting_controls_and_retry_backoff_pause_cancel_and_exhaustion() {
    let trace = TraceId::new();

    // 1. Queueing (`max_parallel = 1`): active slow download + 2 waiting downloads (`pause` one, `cancel` one)
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("dl");
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::SlowInfinite),
            Arc::new(SparseFileSinkFactory::default()),
            1,
            1,
        )
        .await;

        let mk = |name: &str, prio: Priority| {
            let (d, _) = Download::new_pending(vortex_domain::NewDownloadParams {
                id: DownloadId::new(),
                resource: Resource::new(format!("https://slow.example.com/{name}")),
                url_redacted: format!("https://slow.example.com/{name}"),
                save_dir: dl_dir.clone(),
                file_name: name.to_owned(),
                category_id: CategoryId::default(),
                queue_id: QueueId::main_queue(),
                priority: prio,
                expected_hash: None,
                now_ms: 100,
                trace_id: trace,
            })
            .unwrap();
            d
        };

        let d1 = mk("d1.bin", Priority::Normal);
        let d2 = mk("d2.bin", Priority::Low);
        let d3 = mk("d3.bin", Priority::High);
        let (id1, id2, id3) = (d1.id(), d2.id(), d3.id());
        repo.save(&d1, trace).await.unwrap();
        repo.save(&d2, trace).await.unwrap();
        repo.save(&d3, trace).await.unwrap();

        sup.start_download(d1, None, trace).await.unwrap();
        // Idempotent resume on active download
        sup.resume_download(id1, trace).await.unwrap();
        sup.start_download(d2, None, trace).await.unwrap();
        sup.start_download(d3, None, trace).await.unwrap();

        let q2 = wait_state(&repo, id2, |s| s.as_slug() == "queued").await;
        assert_eq!(q2.state().as_slug(), "queued");

        // Pause waiting `d2` and cancel waiting `d3`
        sup.pause_download(id2, trace).await.unwrap();
        assert_eq!(
            repo.find(id2, trace)
                .await
                .unwrap()
                .unwrap()
                .state()
                .as_slug(),
            "paused"
        );
        sup.cancel_download(id3, true, trace).await.unwrap();
        sup.abort_abruptly().await;
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    // 2. Transient retry backoff: test `Pause`, `Cancel`, `Graceful Shutdown`, and retry exhaustion (`max_retries = 1`)!
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("dl");
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::TransientAlways {
                retry_after_ms: 5_000,
            }),
            Arc::new(SparseFileSinkFactory::default()),
            4,
            1,
        )
        .await;

        let mk = |name: &str| {
            let (d, _) = Download::new_pending(vortex_domain::NewDownloadParams {
                id: DownloadId::new(),
                resource: Resource::new(format!("https://retry.example.com/{name}")),
                url_redacted: format!("https://retry.example.com/{name}"),
                save_dir: dl_dir.clone(),
                file_name: name.to_owned(),
                category_id: CategoryId::default(),
                queue_id: QueueId::main_queue(),
                priority: Priority::Normal,
                expected_hash: None,
                now_ms: 100,
                trace_id: trace,
            })
            .unwrap();
            d
        };

        let r_pause = mk("r_pause.bin");
        let r_cancel = mk("r_cancel.bin");
        let r_shut = mk("r_shut.bin");
        let (idp, idc, ids) = (r_pause.id(), r_cancel.id(), r_shut.id());
        repo.save(&r_pause, trace).await.unwrap();
        repo.save(&r_cancel, trace).await.unwrap();
        repo.save(&r_shut, trace).await.unwrap();

        sup.start_download(r_pause, None, trace).await.unwrap();
        sup.start_download(r_cancel, None, trace).await.unwrap();
        sup.start_download(r_shut, None, trace).await.unwrap();

        wait_state(&repo, idp, |s| s.as_slug() == "retrying").await;
        wait_state(&repo, idc, |s| s.as_slug() == "retrying").await;
        wait_state(&repo, ids, |s| s.as_slug() == "retrying").await;

        sup.pause_download(idp, trace).await.unwrap();
        assert_eq!(
            repo.find(idp, trace)
                .await
                .unwrap()
                .unwrap()
                .state()
                .as_slug(),
            "paused"
        );
        sup.cancel_download(idc, true, trace).await.unwrap();
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
        assert_eq!(
            repo.find(ids, trace)
                .await
                .unwrap()
                .unwrap()
                .state()
                .as_slug(),
            "paused"
        );
    }

    // 3. Fast retry exhaustion (`retry_after_ms = 50`, `max_retries = 1`) -> `Failed`!
    {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::TransientAlways { retry_after_ms: 50 }),
            Arc::new(SparseFileSinkFactory::default()),
            2,
            1,
        )
        .await;
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://retry.example.com/exhaust.bin"),
            url_redacted: "https://retry.example.com/exhaust.bin".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "exhaust.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let id = dl.id();
        repo.save(&dl, trace).await.unwrap();
        sup.start_download(dl, None, trace).await.unwrap();
        let failed = wait_state(&repo, id, |s| s.as_slug() == "failed").await;
        assert_eq!(failed.state().as_slug(), "failed");
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }
}

struct WriteErrorSink;

#[async_trait]
impl FileSink for WriteErrorSink {
    async fn prepare(&self, _total_size: Option<u64>, _trace_id: TraceId) -> AppResult<bool> {
        Ok(true)
    }

    async fn truncate_to_zero(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn write_at(&self, _offset: u64, _data: Bytes, trace_id: TraceId) -> AppResult<()> {
        Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            "Simulated EACCES during write_at",
        ))
    }

    async fn flush_durable(
        &self,
        _sidecar: &vortex_application::SidecarMetadata,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    async fn flush_durable_concurrent(
        &self,
        _sidecar: &vortex_application::SidecarMetadata,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    async fn read_at(&self, _offset: u64, _len: usize, _trace_id: TraceId) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }

    async fn verify_hash(
        &self,
        _algorithm: vortex_domain::HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }

    async fn finalize(&self, _final_path: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(0)
    }
}

struct WriteErrorSinkFactory {
    inner: SparseFileSinkFactory,
}

#[async_trait]
impl FileSinkFactory for WriteErrorSinkFactory {
    async fn open(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        Ok(Arc::new(WriteErrorSink))
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        self.inner.space_ledger()
    }

    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: vortex_domain::HashAlgorithm,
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

struct HangingStream;

impl ByteStream for HangingStream {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Pending
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct StreamErrSource {
    hang_in_transfer: bool,
    ranged: bool,
}

#[async_trait]
impl ByteSource for StreamErrSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(4 * 1024 * 1024),
            supports_range: self.ranged,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        if self.hang_in_transfer {
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(HangingStream),
            });
        }
        let mut chunks = VecDeque::new();
        chunks.push_back(Err(VortexError::coded(
            ErrorCode::ResNotFound,
            req.trace_id,
            "stream broken mid-body",
        )));
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(MemoryStream {
                chunks,
                metrics: TransportMetrics::default(),
            }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        if self.hang_in_transfer {
            return Ok((Box::new(HangingStream), TransportMetrics::default()));
        }
        Err(VortexError::coded(
            ErrorCode::ResNotFound,
            req.trace_id,
            "open_range rejected",
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {}
}

#[tokio::test]
async fn active_cancel_queue_promotion_disk_write_error_and_stream_errors() {
    let trace = TraceId::new();

    // 1. Queue Promotion (`max_parallel = 1`): `d1` finishes -> `d2` promoted from `WaitingDownload` -> `d2` completes!
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("dl");
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::NormalPayload {
                payload: vec![0x5A_u8; 2 * 1024 * 1024],
                ranged: true,
            }),
            Arc::new(SparseFileSinkFactory::default()),
            1,
            1,
        )
        .await;
        let (d1, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/p1.bin"),
            url_redacted: "https://cdn.example.com/p1.bin".to_owned(),
            save_dir: dl_dir.clone(),
            file_name: "p1.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let (d2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/p2.bin"),
            url_redacted: "https://cdn.example.com/p2.bin".to_owned(),
            save_dir: dl_dir,
            file_name: "p2.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::High,
            expected_hash: None,
            now_ms: 101,
            trace_id: trace,
        })
        .unwrap();
        let (id1, id2) = (d1.id(), d2.id());
        repo.save(&d1, trace).await.unwrap();
        repo.save(&d2, trace).await.unwrap();
        sup.start_download(d1, None, trace).await.unwrap();
        sup.start_download(d2, None, trace).await.unwrap();

        wait_state(&repo, id1, |s| s.as_slug() == "completed").await;
        wait_state(&repo, id2, |s| s.as_slug() == "completed").await;
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    // 2. Active in-flight `Cancel` AND active in-flight `shutdown_gracefully`!
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("dl");
        let (sup, repo, _) = setup_env(
            dir.path(),
            Arc::new(StreamErrSource {
                hang_in_transfer: true,
                ranged: true,
            }),
            Arc::new(SparseFileSinkFactory::default()),
            4,
            1,
        )
        .await;
        let (dc, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/hang_c.bin"),
            url_redacted: "https://cdn.example.com/hang_c.bin".to_owned(),
            save_dir: dl_dir.clone(),
            file_name: "hang_c.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let (ds, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/hang_s.bin"),
            url_redacted: "https://cdn.example.com/hang_s.bin".to_owned(),
            save_dir: dl_dir.clone(),
            file_name: "hang_s.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 101,
            trace_id: trace,
        })
        .unwrap();
        let (idc, ids) = (dc.id(), ds.id());
        let cancel_temp = dc.temp_path();
        let cancel_meta = dc.meta_sidecar_path();
        repo.save(&dc, trace).await.unwrap();
        repo.save(&ds, trace).await.unwrap();
        sup.start_download(dc, None, trace).await.unwrap();
        sup.start_download(ds, None, trace).await.unwrap();

        // Deterministically wait until both transfers enter live downloading snapshots (no blind sleep!)
        let active_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let snaps = sup.active_snapshots().await;
            let has_c = snaps
                .iter()
                .any(|s| s.download_id == idc.to_string() && s.state_slug == "downloading");
            let has_s = snaps
                .iter()
                .any(|s| s.download_id == ids.to_string() && s.state_slug == "downloading");
            if has_c && has_s {
                break;
            }
            assert!(
                tokio::time::Instant::now() < active_deadline,
                "Timed out waiting for both hanging downloads to enter active downloading snapshots"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        sup.cancel_download(idc, true, trace).await.unwrap();
        assert!(
            !cancel_temp.exists() && !cancel_meta.exists(),
            "cancel_download(delete_partial=true) must purge both .vortex and .vortex.meta"
        );
        assert!(
            !sup.active_snapshots()
                .await
                .iter()
                .any(|s| s.download_id == idc.to_string()),
            "cancelled download must no longer appear in active_snapshots"
        );
        let cancelled_row = repo.find(idc, trace).await.unwrap().unwrap();
        assert_eq!(cancelled_row.state().as_slug(), "paused");
        assert_eq!(cancelled_row.downloaded_bytes(), 0);
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
        assert_eq!(
            repo.find(ids, trace)
                .await
                .unwrap()
                .unwrap()
                .state()
                .as_slug(),
            "paused"
        );
    }

    // 3. `FileSink::write_at` EACCES error + non-range & ranged stream errors -> `Failed`!
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("dl");
        let (sup, repo, _) = setup_env(
            dir.path(),
            ScriptedByteSource::new(ScriptedBehavior::NormalPayload {
                payload: vec![1_u8; 65_536],
                ranged: false,
            }),
            Arc::new(WriteErrorSinkFactory {
                inner: SparseFileSinkFactory::default(),
            }),
            2,
            0,
        )
        .await;
        let (dw, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/eacces.bin"),
            url_redacted: "https://cdn.example.com/eacces.bin".to_owned(),
            save_dir: dl_dir,
            file_name: "eacces.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let idw = dw.id();
        repo.save(&dw, trace).await.unwrap();
        sup.start_download(dw, None, trace).await.unwrap();
        let attn = wait_state(&repo, idw, |s| s.as_slug() == "needs_attention").await;
        assert_eq!(attn.state().as_slug(), "needs_attention");
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }

    for ranged in [false, true] {
        let dir = tempdir().unwrap();
        let (sup, repo, _) = setup_env(
            dir.path(),
            Arc::new(StreamErrSource {
                hang_in_transfer: false,
                ranged,
            }),
            Arc::new(SparseFileSinkFactory::default()),
            2,
            0,
        )
        .await;
        let (de, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/err.bin"),
            url_redacted: "https://cdn.example.com/err.bin".to_owned(),
            save_dir: dir.path().join("dl"),
            file_name: "err.bin".to_owned(),
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 100,
            trace_id: trace,
        })
        .unwrap();
        let ide = de.id();
        repo.save(&de, trace).await.unwrap();
        sup.start_download(de, None, trace).await.unwrap();
        let failed = wait_state(&repo, ide, |s| s.as_slug() == "failed").await;
        assert_eq!(failed.state().as_slug(), "failed");
        sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(sup.live_engine_tasks(), 0);
    }
}
