//! `DownloadActor` lifecycle and modular worker subsystem (`P1-T19`, `P1-T20`, `P1.6-T04`,
//! `P1.7-T06`..`T08`, `P1.8-T06`..`T10`, `R2-T05`, `R2-T06`).
//!
//! Submodule layout:
//! - [`session`] & [`session_events`]: `run_transfer_session` coordinator, staggered wave launcher,
//!   live `ConfigPort` watch, `10 Hz` snapshot publisher, and symmetric worker report/error handling.
//! - [`scaling`]: initial concurrency planning, `BBRv3/Gradient2 + AIMD` CAS auto-scaler, `60s`
//!   `WindowedMinFilter` RTT aggregation, and multi-IP Slow-Edge quarantine.
//! - [`endgame`]: victim-cancelling `End-Game Mode` hedged racing with single-write invariant and
//!   isolated hedge panic recovery (`C2-016`).
//! - [`tracker`]: `64 B`-aligned seqlock [`tracker::WorkerLiveTracker`] (`C2-022`, `C2-026`).
//! - [`checkpoint`] & [`finalize`]: `ADR-008` + `ADR-022` `AbortOnDrop` Epoch-Snapshot background
//!   checkpointer (`C2-035`), concurrent `report_rx` drain barrier (`C2-030`), durable `Pause`/
//!   `Cancel`/`Finalize` commit, and pre-rename `MotW`/AV quarantine purge (`C2-034`).
//! - [`io_pipeline`] & [`unbounded`]: ordered zero-hole double-buffered async `2 MiB` write
//!   pipeline (`C2-032`) under process-global `32 MiB` `EngineWriteBudget` (`C2-038`), unbounded
//!   non-range stream worker, and `SinglePrefixStream`.
//! - [`range_loop`], [`lease_pump`] & [`prefetch`]: event-driven range worker loop (`C2-038`),
//!   `100%` HTTP/1.1 Keep-Alive EOF drain (`C2-033`), bounded `AbortOnDrop` `HTTP/2 85%` lookahead
//!   prefetch (`C2-037`), and continuous `bytes=0-` probe stream reuse.
//! - [`retry`]: cancel-selectable probe resolution, RAII `SpaceReservationGuard`, pre-`CompleteProbe`
//!   `UX-M03`, `TH-28` cross-origin stripping (`C2-029`), `UX-M10` legal FSM freeze (`C2-031`), and
//!   forward-progress retry reset (`C2-036`).

mod adaptation;
mod checkpoint;
mod endgame;
mod env;
mod finalize;
mod io_pipeline;
mod lease_pump;
mod paced_read;
mod prefetch;
mod range_loop;
mod retry;
mod scaling;
mod scaling_plan;
mod session;
mod session_events;
mod space_guard;
mod telemetry;
mod tracker;
mod unbounded;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, FileSinkFactory, OriginPinnedCredentials,
    PlatformIntegration, ProgressSnapshotDto, ResourceInfo, ResourceRequest, SecretStore,
};
use vortex_domain::{
    CanonicalUrl, Clock, Download, DownloadCommand, DownloadState, OriginKey, QueueId,
};
use vortex_error::{ErrorCode, TraceId};

use crate::actors::PersistenceHandle;
use crate::host_capability::SmartHostProfileCache;
use crate::rate_limiter::HierarchicalRateLimiter;
use crate::scheduler::ActorExitDisposition;

use self::retry::{
    ProbeResolution, RetryContext, apply_probe_and_guard_partial, handle_error_or_schedule_retry,
    resolve_probe_stream,
};
use self::session::{SessionArgs, run_transfer_session};
use self::space_guard::reserve_download_space;

const WORKER_EVENT_CAPACITY: usize = 256;
/// Per-worker contiguous disk write coalescing slab (`2 MiB` -> `128x` fewer `WriteFile` syscalls!).
pub(crate) const WORKER_COALESCE_BYTES: usize = 2 * 1024 * 1024;
/// Per-worker double-buffered async write pipeline depth (`P1.8-T07` / `ADR-022`).
pub(crate) const MAX_INFLIGHT_WRITES_PER_WORKER: usize = 2;
const BYTE_BACKPRESSURE_BUDGET_BYTES: usize = 32 * 1024 * 1024;
const PERMIT_QUANTUM_BYTES: usize = 64 * 1024;
/// Total `64 KiB` fallback budget permits shared process-wide (`32 MiB` ceiling — `C2-038`).
pub(crate) const TOTAL_WRITE_PERMITS: usize = BYTE_BACKPRESSURE_BUDGET_BYTES / PERMIT_QUANTUM_BYTES;
const SLOW_LINK_FLUSH_MIN_BYTES: usize = 256 * 1024;
const SLOW_LINK_FLUSH_MAX_NS: u64 = 750_000_000;
/// Maximum honored `checkpoint_interval_secs` (`1..=120s` — `C2-035`, removing `10s` clamp).
const CHECKPOINT_PACING_MAX_SECS: u64 = 120;
const CHECKPOINT_PACING_MIN_SECS: u64 = 4;
const CHECKPOINT_DIRTY_BYTES_THRESHOLD: u64 = 128 * 1024 * 1024;
const LIVE_RTT_POLL_INTERVAL_NS: u64 = 500_000_000;
const H2_LOOKAHEAD_TRIGGER_NUM: u64 = 85;
const H2_LOOKAHEAD_TRIGGER_DEN: u64 = 100;
const SLOW_EDGE_SPEED_RATIO: f64 = 0.25;
const SLOW_EDGE_MIN_MEDIAN_BPS: f64 = 512.0 * 1024.0;
const SLOW_EDGE_SUSTAINED_NS: u64 = 2_000_000_000;
const SLOW_EDGE_QUARANTINE_TTL_NS: u64 = 60_000_000_000;
const SLOW_START_WAVE1_MIN_BYTES: u64 = 16 * 1024;
const SLOW_START_WAVE1_DELAY_MS: i64 = 10;
/// UI progress telemetry publication cadence aligned to `10 Hz` (`100 ms` — `C2-026`).
const RATE_TICK_INTERVAL_MS: u64 = 100;
const BBR_EVAL_INTERVAL_MS: u64 = 1_500;
const ENDGAME_POLL_INTERVAL_MS: u64 = 500;
const MAX_CONCURRENT_HEDGES: usize = 2;
const MAX_TRANSIENT_WORKER_RESPAWNS: u16 = 16;
const EARLY_SPEED_MIN_BYTES: u64 = 1024 * 1024;
const EARLY_SPEED_MIN_MS: u64 = 250;

/// Control messages sent from `Supervisor` to a running `DownloadActor`.
pub enum ActorControlMsg {
    /// Flush durable checkpoint, save `Paused` state in SQLite, and exit cleanly.
    Pause {
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Completion reply.
        ack: oneshot::Sender<AppResult<()>>,
    },
    /// Abort immediately and optionally delete `.vortex` / `.vortex.meta`.
    Cancel {
        /// Delete partial files on disk.
        delete_partial: bool,
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Completion reply.
        ack: oneshot::Sender<AppResult<()>>,
    },
    /// Atomically migrates this live actor's queue ID so its `HierarchicalRateLimiter` bucket
    /// switches on the very next chunk read without interrupting the transfer (`C2-019`).
    MigrateQueue {
        /// Replacement queue ID.
        new_queue_id: QueueId,
        /// Acknowledgement fired once `SharedWorkerEnv.queue_id` has been updated.
        ack: oneshot::Sender<()>,
    },
}

/// Shared runtime dependencies injected into every `DownloadActor`.
#[derive(Clone)]
pub struct EngineContext {
    /// Network adapter (`HttpByteSource`).
    pub byte_source: Arc<dyn ByteSource>,
    /// Sparse disk sink factory + `VolumeSpaceLedger`.
    pub sink_factory: Arc<dyn FileSinkFactory>,
    /// Single-writer SQLite persistence actor handle.
    pub persistence: PersistenceHandle,
    /// Encrypted credential store (`DPAPI`).
    pub secret_store: Arc<dyn SecretStore>,
    /// OS integration (`MotW`, `IAttachmentExecute`, sleep inhibitor).
    pub platform: Arc<dyn PlatformIntegration>,
    /// Deterministic/system clock.
    pub clock: Arc<dyn Clock>,
    /// Live hot-reloaded configuration receiver.
    pub config_rx: watch::Receiver<Arc<AppConfig>>,
    /// Shared smart per-host profile cache (`P1.6-T04` & `P1.7-T06`).
    pub host_capabilities: Arc<SmartHostProfileCache>,
    /// Shared 3-tier hierarchical bandwidth limiter (`Global -> Queue -> Download` — `P2-T03`).
    pub rate_limiter: Arc<HierarchicalRateLimiter>,
    /// Cumulative count of `BBRv3` `ProbeSaturationRollback` step-downs (telemetry & verification).
    pub bbr_saturation_rollbacks: Arc<AtomicU64>,
    /// Process-global `32 MiB` fallback write backpressure semaphore shared across ALL active
    /// downloads when `sink_factory.slab_port()` is absent (`C2-038`).
    pub write_budget: Arc<Semaphore>,
}

/// Immutable pre-redirect origin & pinned credential context enforced across every hop (`C2-029`).
pub(super) struct OriginAuthPolicy {
    initial_origin: Option<OriginKey>,
    initial_referrer: Option<String>,
    initial_headers: BTreeMap<String, String>,
    pinned_creds: Option<OriginPinnedCredentials>,
}

impl OriginAuthPolicy {
    /// Synchronizes `base_req` for `target_url`, attaching `Cookie`/`Authorization` ONLY when
    /// `pinned_creds.origin_matches(target_url)` and stripping `cookies`, `authorization`,
    /// `referrer`, and custom `headers` whenever `target_url` crosses origins (`TH-28` / `C2-029`).
    pub(super) fn sync_request_for_target_url(
        &self,
        base_req: &mut ResourceRequest,
        target_url: &str,
        download_id: vortex_domain::DownloadId,
    ) {
        target_url.clone_into(&mut base_req.url);
        let target_origin = CanonicalUrl::parse_download(target_url, true)
            .ok()
            .map(CanonicalUrl::into_origin_key);
        let same_initial_origin = matches!(
            (&self.initial_origin, target_origin.as_ref()),
            (Some(init), Some(tgt)) if init == tgt
        );

        if same_initial_origin {
            base_req.referrer.clone_from(&self.initial_referrer);
            base_req.headers.clone_from(&self.initial_headers);
        } else {
            if base_req.referrer.is_some() || !base_req.headers.is_empty() {
                tracing::info!(
                    %download_id,
                    "Cross-origin redirect detected; stripping Referer and custom headers (TH-28)"
                );
            }
            base_req.referrer = None;
            base_req.headers.clear();
        }

        if let Some(creds) = &self.pinned_creds {
            if creds.origin_matches(target_url) {
                base_req.cookies = creds.cookies().cloned();
                base_req.authorization = creds.authorization().cloned();
            } else {
                if base_req.cookies.is_some() || base_req.authorization.is_some() {
                    tracing::warn!(
                        error_code = %ErrorCode::SecPolicyViolation,
                        %download_id,
                        "Target origin mismatch against pinned credentials; stripping Cookie/Authorization (TH-28)"
                    );
                }
                base_req.cookies = None;
                base_req.authorization = None;
            }
        } else {
            base_req.cookies = None;
            base_req.authorization = None;
        }
    }
}

enum AttemptOutcome {
    Done,
    Retry,
}

fn exit_disposition_for(state: &DownloadState) -> ActorExitDisposition {
    match state {
        DownloadState::Completed { .. } => ActorExitDisposition::Completed,
        DownloadState::Failed { .. } | DownloadState::NeedsAttention { .. } => {
            ActorExitDisposition::FailedOrAttention
        }
        _ => ActorExitDisposition::PausedOrCancelled,
    }
}

/// Runs the complete lifecycle of a single `DownloadActor` (`Single Writer Principle` — `§10.1`),
/// returning the actor's exact [`ActorExitDisposition`] so the Reaper avoids a full SQLite reload
/// on every normal actor exit (`C2-012`).
///
/// # Errors
/// Returns [`vortex_error::VortexError`] when an unrecoverable domain invariant or persistence
/// failure occurs.
pub(crate) async fn run_download_actor_with_disposition(
    mut download: Download,
    mut preopened: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    mut ctrl_rx: mpsc::Receiver<ActorControlMsg>,
    snapshot_tx: watch::Sender<Option<ProgressSnapshotDto>>,
    shutdown_token: CancellationToken,
    ctx: EngineContext,
    initial_trace: TraceId,
) -> AppResult<ActorExitDisposition> {
    let (mut base_req, auth_policy) = build_base_request(&download, &ctx, initial_trace).await;
    let mut attempt: u32 = 0;
    let mut ctrl_closed = false;

    loop {
        let cfg = Arc::clone(&ctx.config_rx.borrow());
        let mut retry_ctx = RetryContext {
            cfg: &cfg,
            ctx: &ctx,
            auth_policy: &auth_policy,
            ctrl_rx: &mut ctrl_rx,
            ctrl_closed: &mut ctrl_closed,
            shutdown_token: &shutdown_token,
            snapshot_tx: &snapshot_tx,
            trace_id: initial_trace,
        };
        match run_actor_attempt(
            &mut download,
            &mut base_req,
            &mut preopened,
            &mut attempt,
            &mut retry_ctx,
        )
        .await?
        {
            AttemptOutcome::Done => return Ok(exit_disposition_for(download.state())),
            AttemptOutcome::Retry => {}
        }
    }
}

/// Direct `DownloadActor` entrypoint exposed strictly for integration tests (`test-utils`).
///
/// # Errors
/// Returns [`vortex_error::VortexError`] when an unrecoverable domain invariant or persistence
/// failure occurs.
#[cfg(any(test, feature = "test-utils"))]
pub async fn run_download_actor(
    download: Download,
    preopened: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    ctrl_rx: mpsc::Receiver<ActorControlMsg>,
    snapshot_tx: watch::Sender<Option<ProgressSnapshotDto>>,
    shutdown_token: CancellationToken,
    ctx: EngineContext,
    initial_trace: TraceId,
) -> AppResult<()> {
    let _ = run_download_actor_with_disposition(
        download,
        preopened,
        ctrl_rx,
        snapshot_tx,
        shutdown_token,
        ctx,
        initial_trace,
    )
    .await?;
    Ok(())
}

async fn run_actor_attempt(
    download: &mut Download,
    base_req: &mut ResourceRequest,
    preopened: &mut Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<AttemptOutcome> {
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;
    let now_ms = ctx.clock.now_unix_ms();

    if !matches!(download.state(), DownloadState::Probing { .. }) {
        let evs = download.apply(DownloadCommand::StartProbe, now_ms, trace_id)?;
        ctx.persistence
            .save_and_wait(download.clone(), evs, trace_id)
            .await?;
    }

    let (probe_info, initial_stream) =
        match resolve_probe_stream(download, base_req, preopened, attempt, retry_ctx).await? {
            ProbeResolution::Ready(info, stream) => (info, stream),
            ProbeResolution::Retry => return Ok(AttemptOutcome::Retry),
            ProbeResolution::Stop => return Ok(AttemptOutcome::Done),
        };

    let initial_metrics = probe_info.transport_metrics;
    if !apply_probe_and_guard_partial(
        download,
        base_req,
        &probe_info,
        retry_ctx.auth_policy,
        ctx,
        retry_ctx.snapshot_tx,
        trace_id,
    )
    .await?
    {
        return Ok(AttemptOutcome::Done);
    }

    let space_guard = reserve_download_space(
        download,
        retry_ctx.cfg,
        ctx,
        retry_ctx.snapshot_tx,
        trace_id,
    )
    .await?;

    let bytes_before_session = download.downloaded_bytes();
    let session_res = run_transfer_session(SessionArgs {
        download,
        base_req,
        initial_stream_opt: Some(initial_stream),
        initial_metrics,
        space_reservation: space_guard.id(),
        ctx,
        ctrl_rx: retry_ctx.ctrl_rx,
        ctrl_closed: retry_ctx.ctrl_closed,
        snapshot_tx: retry_ctx.snapshot_tx,
        shutdown_token: retry_ctx.shutdown_token,
        trace_id,
    })
    .await;
    drop(space_guard);

    handle_session_exit(
        download,
        session_res,
        bytes_before_session,
        attempt,
        retry_ctx,
    )
    .await
}

async fn handle_session_exit(
    download: &mut Download,
    session_res: AppResult<()>,
    bytes_before_session: u64,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<AttemptOutcome> {
    match session_res {
        Ok(()) => {
            let _ = retry_ctx.snapshot_tx.send(None);
            Ok(AttemptOutcome::Done)
        }
        Err(transfer_err) => {
            if download.downloaded_bytes() > bytes_before_session {
                *attempt = 0;
            }
            if handle_error_or_schedule_retry(download, &transfer_err, attempt, retry_ctx).await? {
                Ok(AttemptOutcome::Retry)
            } else {
                let _ = retry_ctx.snapshot_tx.send(None);
                Ok(AttemptOutcome::Done)
            }
        }
    }
}

async fn build_base_request(
    download: &Download,
    ctx: &EngineContext,
    initial_trace: TraceId,
) -> (ResourceRequest, OriginAuthPolicy) {
    let pinned_creds = ctx
        .secret_store
        .load(download.id(), initial_trace)
        .await
        .unwrap_or(None);

    let initial_origin = pinned_creds
        .as_ref()
        .map(|c| c.pinned_origin().clone())
        .or_else(|| OriginKey::from_url(&download.resource().url));

    let auth_policy = OriginAuthPolicy {
        initial_origin,
        initial_referrer: download.resource().referrer.clone(),
        initial_headers: download.resource().headers.clone(),
        pinned_creds,
    };

    let mut base_req = ResourceRequest::new(
        download.id(),
        download.resource().effective_url(),
        initial_trace,
    );
    base_req
        .top_level_site
        .clone_from(&download.resource().top_level_site);
    base_req
        .user_agent
        .clone_from(&download.resource().user_agent);
    base_req
        .validators
        .clone_from(&download.resource().validators);
    base_req.max_chunk_lease_bytes = download.resource().max_chunk_lease_bytes;

    auth_policy.sync_request_for_target_url(
        &mut base_req,
        download.resource().effective_url(),
        download.id(),
    );
    (base_req, auth_policy)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
