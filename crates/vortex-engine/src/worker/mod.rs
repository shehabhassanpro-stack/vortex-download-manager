//! `DownloadActor` lifecycle and modular worker subsystem (`P1-T19`, `P1-T20`, `P1.6-T04`,
//! `P1.7-T06`..`T08`, `P1.8-T06`..`T10`, `R2-T05`).
//!
//! Submodule layout:
//! - [`session`] & [`session_events`]: `run_transfer_session` coordinator, staggered wave launcher,
//!   live `ConfigPort` watch, `10 Hz` snapshot publisher, and symmetric worker report/error handling.
//! - [`scaling`]: initial concurrency planning, `BBRv3/Gradient2 + AIMD` CAS auto-scaler, `60s`
//!   `WindowedMinFilter` RTT aggregation, and multi-IP Slow-Edge quarantine.
//! - [`endgame`]: victim-cancelling `End-Game Mode` hedged racing with single-write invariant and
//!   isolated hedge panic recovery (`C2-016`).
//! - [`tracker`]: `64 B`-aligned seqlock [`tracker::WorkerLiveTracker`] (`C2-022`, `C2-026`).
//! - [`checkpoint`]: `ADR-008` + `ADR-022` non-blocking Epoch-Snapshot background checkpointer,
//!   concurrent `report_rx` drain barrier (`C2-030`), durable `Pause`/`Cancel`/`Finalize` commit.
//! - [`io_pipeline`]: double-buffered async `2 MiB` coalesced write pipeline under global `32 MiB`
//!   semaphore backpressure, unbounded non-range stream worker, and `SinglePrefixStream`.
//! - [`range_loop`] & [`prefetch`]: range-capable worker loop, `HTTP/2 85%` lookahead stream
//!   prefetch, and continuous `bytes=0-` probe stream reuse.
//! - [`retry`]: probe resolution, disk space reservation, and guarded retry backoff (`C2-015`).

mod adaptation;
mod checkpoint;
mod endgame;
mod env;
mod io_pipeline;
mod lease_pump;
mod prefetch;
mod range_loop;
mod retry;
mod scaling;
mod session;
mod session_events;
mod tracker;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, FileSinkFactory, PlatformIntegration,
    ProgressSnapshotDto, ResourceInfo, ResourceRequest, SecretStore,
};
use vortex_domain::{Clock, Download, DownloadCommand, DownloadState, QueueId};
use vortex_error::{ErrorCode, TraceId};

use crate::actors::PersistenceHandle;
use crate::host_capability::SmartHostProfileCache;
use crate::rate_limiter::HierarchicalRateLimiter;

use self::retry::{
    ProbeResolution, RetryContext, apply_probe_and_guard_partial, handle_error_or_schedule_retry,
    reserve_download_space, resolve_probe_stream,
};
use self::session::{SessionArgs, run_transfer_session};

const WORKER_EVENT_CAPACITY: usize = 256;
/// Per-worker contiguous disk write coalescing slab (`2 MiB` -> `128x` fewer `WriteFile` syscalls!).
pub const WORKER_COALESCE_BYTES: usize = 2 * 1024 * 1024;
/// Per-worker double-buffered async write pipeline depth (`P1.8-T07` / `ADR-022`).
pub const MAX_INFLIGHT_WRITES_PER_WORKER: usize = 2;
const BYTE_BACKPRESSURE_BUDGET_BYTES: usize = 32 * 1024 * 1024;
const PERMIT_QUANTUM_BYTES: usize = 64 * 1024;
const TOTAL_WRITE_PERMITS: usize = BYTE_BACKPRESSURE_BUDGET_BYTES / PERMIT_QUANTUM_BYTES;
const SLOW_LINK_FLUSH_MIN_BYTES: usize = 256 * 1024;
const SLOW_LINK_FLUSH_MAX_MS: u64 = 750;
const CHECKPOINT_PACING_MAX_SECS: u64 = 10;
const CHECKPOINT_PACING_MIN_SECS: u64 = 4;
const CHECKPOINT_DIRTY_BYTES_THRESHOLD: u64 = 128 * 1024 * 1024;
const LIVE_RTT_POLL_INTERVAL_MS: u64 = 500;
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

/// Optional test-only fault hook injected between `FlushFileBuffers` and `SQLite COMMIT` (`P1-T20`).
pub type MidCheckpointHook = Arc<dyn Fn() -> AppResult<()> + Send + Sync>;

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
    /// Optional failpoint hook executed strictly between `FlushFileBuffers` and `SQLite COMMIT`.
    pub mid_checkpoint_hook: Option<MidCheckpointHook>,
}

enum SessionExit {
    Completed,
    PausedOrCancelled,
}

enum AttemptOutcome {
    Done,
    Retry,
}

/// Runs the complete lifecycle of a single `DownloadActor` (`Single Writer Principle` — `§10.1`).
///
/// # Errors
/// Returns [`vortex_error::VortexError`] when an unrecoverable domain invariant or persistence
/// failure occurs.
pub async fn run_download_actor(
    mut download: Download,
    mut preopened: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    mut ctrl_rx: mpsc::Receiver<ActorControlMsg>,
    snapshot_tx: watch::Sender<Option<ProgressSnapshotDto>>,
    shutdown_token: CancellationToken,
    ctx: EngineContext,
    initial_trace: TraceId,
) -> AppResult<()> {
    let mut base_req = build_base_request(&download, &ctx, initial_trace).await;
    let mut attempt: u32 = 0;
    let mut ctrl_closed = false;

    loop {
        let cfg = Arc::clone(&ctx.config_rx.borrow());
        let mut retry_ctx = RetryContext {
            cfg: &cfg,
            ctx: &ctx,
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
            AttemptOutcome::Done => return Ok(()),
            AttemptOutcome::Retry => {}
        }
    }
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

    let (probe_info, initial_stream_opt) =
        match resolve_probe_stream(download, base_req, preopened, attempt, retry_ctx).await? {
            ProbeResolution::Ready(info, stream_opt) => (info, stream_opt),
            ProbeResolution::Retry => return Ok(AttemptOutcome::Retry),
            ProbeResolution::Stop => return Ok(AttemptOutcome::Done),
        };

    let initial_metrics = probe_info.transport_metrics;
    let snap = retry_ctx.snapshot_tx;
    if !apply_probe_and_guard_partial(download, base_req, &probe_info, ctx, snap, trace_id).await? {
        return Ok(AttemptOutcome::Done);
    }
    let space_reservation =
        reserve_download_space(download, retry_ctx.cfg, ctx, snap, trace_id).await?;

    let session_res = run_transfer_session(SessionArgs {
        download,
        base_req,
        initial_stream_opt,
        initial_metrics,
        space_reservation,
        ctx,
        ctrl_rx: retry_ctx.ctrl_rx,
        ctrl_closed: retry_ctx.ctrl_closed,
        snapshot_tx: retry_ctx.snapshot_tx,
        shutdown_token: retry_ctx.shutdown_token,
        trace_id,
    })
    .await;

    ctx.sink_factory.space_ledger().release(space_reservation);

    match session_res {
        Ok(SessionExit::Completed | SessionExit::PausedOrCancelled) => {
            let _ = retry_ctx.snapshot_tx.send(None);
            Ok(AttemptOutcome::Done)
        }
        Err(transfer_err) => {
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
) -> ResourceRequest {
    let creds = ctx
        .secret_store
        .load(download.id(), initial_trace)
        .await
        .unwrap_or(None);

    let mut base_req = ResourceRequest::new(
        download.id(),
        download.resource().effective_url(),
        initial_trace,
    );
    base_req.referrer.clone_from(&download.resource().referrer);
    base_req
        .top_level_site
        .clone_from(&download.resource().top_level_site);
    base_req
        .user_agent
        .clone_from(&download.resource().user_agent);
    base_req.headers.clone_from(&download.resource().headers);
    base_req
        .validators
        .clone_from(&download.resource().validators);
    base_req.max_chunk_lease_bytes = download.resource().max_chunk_lease_bytes;
    if let Some(c) = creds {
        if c.origin_matches(download.resource().effective_url()) {
            base_req.cookies = c.cookies().cloned();
            base_req.authorization = c.authorization().cloned();
        } else {
            tracing::warn!(
                error_code = %ErrorCode::SecPolicyViolation,
                download_id = %download.id(),
                "Stored credentials origin mismatch detected; refusing to attach cookies/auth (TH-28)"
            );
        }
    }
    base_req
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
