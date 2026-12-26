//! `DownloadActor` lifecycle and modular worker subsystem (`P1-T19`, `P1-T20`, `P1.6-T04`,
//! `P1.7-T06`..`T08`, `P1.8-T06`..`T10`).
//!
//! Submodule layout:
//! - [`session`]: `run_transfer_session` coordinator, staggered wave launcher, `20Hz` snapshot publisher.
//! - [`scaling`]: `WorkerLiveTracker`, `BBRv3/Gradient2 + AIMD` auto-scaler, live RTT aggregation,
//!   Slow-Edge IP quarantine, concurrency step-down, and `End-Game Mode` hedged racing.
//! - [`checkpoint`]: `ADR-008` + `ADR-022` non-blocking Epoch-Snapshot background checkpointer,
//!   post-loop drain barrier, durable `Pause`/`Cancel`/`Finalize` commit, and Windows `MotW` handoff.
//! - [`io_pipeline`]: double-buffered async `2 MiB` coalesced write pipeline under global `32 MiB`
//!   semaphore backpressure, unbounded non-range stream worker, and `SinglePrefixStream`.
//! - [`range_loop`]: range-capable worker loop, `HTTP/2 85%` lookahead stream prefetch, and
//!   continuous `bytes=0-` probe stream reuse.

mod checkpoint;
mod env;
mod io_pipeline;
mod range_loop;
mod scaling;
mod session;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, FileSinkFactory, PlatformIntegration,
    ProbeOutcome, ProgressSnapshotDto, ResourceInfo, ResourceRequest, SecretStore,
    SpaceReservationId,
};
use vortex_domain::{Clock, Download, DownloadCommand, DownloadState, QueueId};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::actors::PersistenceHandle;
use crate::host_capability::SmartHostProfileCache;
use crate::rate_limiter::HierarchicalRateLimiter;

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
const SLOW_EDGE_SUSTAINED_MS: i64 = 4_000;
const SLOW_START_WAVE1_MIN_BYTES: u64 = 16 * 1024;
const SLOW_START_WAVE1_DELAY_MS: i64 = 10;
const RATE_TICK_INTERVAL_MS: u64 = 50;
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

enum ProbeResolution {
    Ready(Box<ResourceInfo>, Option<Box<dyn ByteStream>>),
    Retry,
    Stop,
}

struct RetryContext<'a> {
    cfg: &'a AppConfig,
    ctx: &'a EngineContext,
    ctrl_rx: &'a mut mpsc::Receiver<ActorControlMsg>,
    shutdown_token: &'a CancellationToken,
    snapshot_tx: &'a watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
}

/// Runs the complete lifecycle of a single `DownloadActor` (`Single Writer Principle` — `§10.1`).
///
/// # Errors
/// Returns [`VortexError`] when an unrecoverable domain invariant or persistence failure occurs.
pub async fn run_download_actor(
    mut download: Download,
    preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    mut ctrl_rx: mpsc::Receiver<ActorControlMsg>,
    snapshot_tx: watch::Sender<Option<ProgressSnapshotDto>>,
    shutdown_token: CancellationToken,
    ctx: EngineContext,
    initial_trace: TraceId,
) -> AppResult<()> {
    let mut base_req = build_base_request(&download, &ctx, initial_trace).await;
    let mut attempt: u32 = 0;
    let mut preopened = preopened_probe;

    'retry_loop: loop {
        let cfg = Arc::clone(&ctx.config_rx.borrow());
        let now_ms = ctx.clock.now_unix_ms();

        // 1. Transition to `Probing` if not already in `Probing`
        if !matches!(download.state(), DownloadState::Probing { .. }) {
            let evs = download.apply(DownloadCommand::StartProbe, now_ms, initial_trace)?;
            ctx.persistence
                .save_and_wait(download.clone(), evs, initial_trace)
                .await?;
        }

        // 2. Execute or reuse `probe_and_stream` (`0ms` effective start when `preopened` is `Some`!)
        let mut retry_ctx = RetryContext {
            cfg: &cfg,
            ctx: &ctx,
            ctrl_rx: &mut ctrl_rx,
            shutdown_token: &shutdown_token,
            snapshot_tx: &snapshot_tx,
            trace_id: initial_trace,
        };
        let (probe_info, initial_stream_opt) = match resolve_probe_stream(
            &mut download,
            &mut base_req,
            &mut preopened,
            &mut attempt,
            &mut retry_ctx,
        )
        .await?
        {
            ProbeResolution::Ready(info, stream_opt) => (info, stream_opt),
            ProbeResolution::Retry => continue 'retry_loop,
            ProbeResolution::Stop => return Ok(()),
        };

        let initial_metrics = probe_info.transport_metrics;

        // 3. Apply `CompleteProbe` to `Download` aggregate (verifies RFC 9110 resume validators!)
        if !apply_probe_and_guard_partial(
            &mut download,
            &mut base_req,
            &probe_info,
            &ctx,
            &snapshot_tx,
            initial_trace,
        )
        .await?
        {
            return Ok(());
        }

        // 4. Pre-flight FAT32 `4 GiB` filesystem ceiling check (`UX-M02`) + logical disk-space reserve (`ADR-007` & `TH-14`)
        let space_reservation =
            reserve_download_space(&mut download, &cfg, &ctx, &snapshot_tx, initial_trace).await?;

        // 5. Open `.vortex` overlapped sparse sink and run active transfer session
        let session_res = run_transfer_session(SessionArgs {
            download: &mut download,
            base_req: &base_req,
            initial_stream_opt,
            initial_metrics,
            space_reservation,
            cfg: &cfg,
            ctx: &ctx,
            ctrl_rx: &mut ctrl_rx,
            snapshot_tx: &snapshot_tx,
            shutdown_token: &shutdown_token,
            trace_id: initial_trace,
        })
        .await;

        ctx.sink_factory.space_ledger().release(space_reservation);

        match session_res {
            Ok(SessionExit::Completed | SessionExit::PausedOrCancelled) => {
                let _ = snapshot_tx.send(None);
                return Ok(());
            }
            Err(transfer_err) => {
                let mut retry_ctx = RetryContext {
                    cfg: &cfg,
                    ctx: &ctx,
                    ctrl_rx: &mut ctrl_rx,
                    shutdown_token: &shutdown_token,
                    snapshot_tx: &snapshot_tx,
                    trace_id: initial_trace,
                };
                if handle_error_or_schedule_retry(
                    &mut download,
                    &transfer_err,
                    &mut attempt,
                    &mut retry_ctx,
                )
                .await?
                {
                    continue 'retry_loop;
                }
                let _ = snapshot_tx.send(None);
                return Ok(());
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
        // Origin-Pinned Secret Vault (`TH-28`): never replay stored cookies/auth to a mismatched origin!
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

async fn resolve_probe_stream(
    download: &mut Download,
    base_req: &mut ResourceRequest,
    preopened: &mut Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<ProbeResolution> {
    if let Some((info, stream)) = preopened.take() {
        return Ok(ProbeResolution::Ready(info, Some(stream)));
    }

    download
        .resource()
        .effective_url()
        .clone_into(&mut base_req.url);
    base_req
        .validators
        .clone_from(&download.resource().validators);
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;

    match ctx.byte_source.probe_and_stream(base_req).await {
        Ok(ProbeOutcome::Transferable {
            info,
            initial_stream,
        }) => Ok(ProbeResolution::Ready(info, Some(initial_stream))),
        Ok(ProbeOutcome::FallbackToBrowser { detail, .. }) => {
            let err =
                ApiError::new(ErrorCode::ResLinkExpired, trace_id).with_technical_detail(detail);
            let evs = download.apply(
                DownloadCommand::Fail { error: err.clone() },
                ctx.clock.now_unix_ms(),
                trace_id,
            )?;
            let _ = ctx
                .persistence
                .save_and_wait(download.clone(), evs, trace_id)
                .await;
            let _ = retry_ctx.snapshot_tx.send(None);
            Err(VortexError::new(err))
        }
        Err(probe_err) => {
            if handle_error_or_schedule_retry(download, &probe_err, attempt, retry_ctx).await? {
                Ok(ProbeResolution::Retry)
            } else {
                Ok(ProbeResolution::Stop)
            }
        }
    }
}

async fn apply_probe_and_guard_partial(
    download: &mut Download,
    base_req: &mut ResourceRequest,
    probe_info: &ResourceInfo,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<bool> {
    let redacted_final =
        Some(vortex_observability::RedactedUrl::parse(&probe_info.final_url).to_string());
    let probe_events = download.apply(
        DownloadCommand::CompleteProbe {
            total_size: probe_info.total_size,
            supports_range: probe_info.supports_range,
            validators: probe_info.validators.clone(),
            final_url: Some(probe_info.final_url.clone()),
            resolved_file_name: probe_info.suggested_filename.clone(),
            queue_full: false,
            final_url_redacted: redacted_final,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;

    // Auto-capture RFC 9530 `Repr-Digest` / `Digest` / `Content-MD5` ONLY when user provided none (`P2-T04`).
    if download.expected_hash().is_none()
        && let Some(server_checksum) = &probe_info.server_checksum
    {
        download.set_expected_hash(Some(server_checksum.clone()), ctx.clock.now_unix_ms());
    }

    ctx.persistence
        .save_and_wait(download.clone(), probe_events, trace_id)
        .await?;

    // If resume validator mismatch moved `download` into `NeedsAttention`, stop cleanly!
    if matches!(download.state(), DownloadState::NeedsAttention { .. }) {
        let _ = snapshot_tx.send(None);
        return Ok(false);
    }

    download
        .resource()
        .effective_url()
        .clone_into(&mut base_req.url);
    base_req
        .validators
        .clone_from(&download.resource().validators);

    // 3b. Anti-Hole Corruption Guard on Resume (`UX-M03`): if user deleted `.vortex` while paused
    //     and `completed` ranges were non-empty, reset ranges cleanly instead of writing a hollow sparse file!
    if !download.segments().completed().is_empty() && !download.temp_path().exists() {
        let missing_path = download.temp_path();
        tracing::warn!(
            error_code = %ErrorCode::DiskPartialFileMissing,
            download_id = %download.id(),
            path = %missing_path.display(),
            "Partial .vortex file missing on resume; resetting progress to byte 0 to prevent sparse zero-hole corruption (UX-M03)"
        );
        download.reset_missing_partial_progress();
        let _ = ctx
            .persistence
            .save_and_wait(download.clone(), vec![], trace_id)
            .await;
    }

    Ok(true)
}

async fn mark_needs_attention(
    download: &mut Download,
    reason_code: ErrorCode,
    detail: String,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<()> {
    let evs = download.apply(
        DownloadCommand::MarkNeedsAttention {
            reason_code,
            detail,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    ctx.persistence
        .save_and_wait(download.clone(), evs, trace_id)
        .await?;
    let _ = snapshot_tx.send(None);
    Ok(())
}

async fn reserve_download_space(
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<SpaceReservationId> {
    let ledger = ctx.sink_factory.space_ledger();
    if let Some(total) = download.total_size()
        && let Err(fs_err) = ledger.check_file_size_supported(download.save_dir(), total, trace_id)
    {
        let _ = mark_needs_attention(
            download,
            fs_err.code(),
            fs_err.as_api_error().technical_detail().to_owned(),
            ctx,
            snapshot_tx,
            trace_id,
        )
        .await;
        return Err(fs_err);
    }

    let remaining_needed = download
        .segments()
        .remaining_bytes()
        .unwrap_or(16 * 1024 * 1024);
    match ledger.reserve(
        download.save_dir(),
        remaining_needed,
        cfg.min_free_disk_bytes.get(),
        trace_id,
    ) {
        Ok(res_id) => Ok(res_id),
        Err(space_err) => {
            let _ = mark_needs_attention(
                download,
                space_err.code(),
                space_err.as_api_error().technical_detail().to_owned(),
                ctx,
                snapshot_tx,
                trace_id,
            )
            .await;
            Err(space_err)
        }
    }
}

async fn handle_error_or_schedule_retry(
    download: &mut Download,
    err: &VortexError,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let api = err.as_api_error();
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;

    // `UserActionRequired` (`403`/`410` expired link, `VTX-RES-003` validator mismatch, `VTX-DISK-001` full)
    if matches!(
        api.recoverability(),
        vortex_error::Recoverability::UserActionRequired
    ) {
        mark_needs_attention(
            download,
            api.code(),
            api.technical_detail().to_owned(),
            ctx,
            retry_ctx.snapshot_tx,
            trace_id,
        )
        .await?;
        return Ok(false);
    }

    // Offline Network Freeze (`UX-M10`): wait for network restoration WITHOUT burning `max_retries`!
    if api.recoverability().is_retryable() && !ctx.platform.is_internet_available() {
        tracing::info!(
            download_id = %download.id(),
            error_code = %api.code(),
            "Network offline; freezing retry counter until connectivity returns (UX-M10)"
        );
        loop {
            if ctx.platform.is_internet_available() {
                return Ok(true);
            }
            if !wait_for_retry_or_control(download, Duration::from_secs(2), retry_ctx).await? {
                return Ok(false);
            }
        }
    }

    // `Transient` retry with Full-Jitter Backoff (`<= cfg.max_retries`)
    if api.recoverability().is_retryable() && *attempt < retry_ctx.cfg.max_retries {
        *attempt += 1;
        let delay_ms = compute_jittered_backoff(
            *attempt,
            api.recoverability().retry_after_ms(),
            ctx.clock.monotonic_ns(),
        );
        let evs = download.apply(
            DownloadCommand::ScheduleRetry {
                attempt: *attempt,
                retry_after_ms: delay_ms,
                code: api.code(),
            },
            ctx.clock.now_unix_ms(),
            trace_id,
        )?;
        ctx.persistence
            .save_and_wait(download.clone(), evs, trace_id)
            .await?;

        return wait_for_retry_or_control(download, Duration::from_millis(delay_ms), retry_ctx)
            .await;
    }

    // Unrecoverable / retries exhausted -> `Failed`
    let evs = download.apply(
        DownloadCommand::Fail { error: api.clone() },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    ctx.persistence
        .save_and_wait(download.clone(), evs, trace_id)
        .await?;
    let _ = retry_ctx.snapshot_tx.send(None);
    Ok(false)
}

async fn wait_for_retry_or_control(
    download: &mut Download,
    delay: Duration,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = retry_ctx.shutdown_token.cancelled() => {
                let p_evs = download.apply(DownloadCommand::Pause, ctx.clock.now_unix_ms(), trace_id)?;
                let _ = ctx.persistence.save_and_wait(download.clone(), p_evs, trace_id).await;
                return Ok(false);
            }
            ctrl_opt = retry_ctx.ctrl_rx.recv() => {
                match ctrl_opt {
                    Some(ActorControlMsg::Pause { trace_id: pt, ack }) => {
                        let p_evs = download.apply(DownloadCommand::Pause, ctx.clock.now_unix_ms(), pt)?;
                        let r = ctx.persistence.save_and_wait(download.clone(), p_evs, pt).await;
                        let _ = ack.send(r);
                        return Ok(false);
                    }
                    Some(ActorControlMsg::Cancel { delete_partial, ack, .. }) => {
                        if delete_partial {
                            let _ = tokio::fs::remove_file(download.temp_path()).await;
                            let _ = tokio::fs::remove_file(download.meta_sidecar_path()).await;
                        }
                        let _ = ack.send(Ok(()));
                        return Ok(false);
                    }
                    Some(ActorControlMsg::MigrateQueue { new_queue_id, ack }) => {
                        download.set_queue_id(new_queue_id, ctx.clock.now_unix_ms());
                        let _ = ack.send(());
                    }
                    None => return Ok(true),
                }
            }
            () = &mut sleep => return Ok(true),
        }
    }
}

fn compute_jittered_backoff(attempt: u32, retry_after_ms: Option<u64>, seed: u64) -> u64 {
    if let Some(server_ms) = retry_after_ms {
        return server_ms.clamp(50, 300_000);
    }
    let cap = 500_u64
        .saturating_mul(1_u64 << attempt.min(16))
        .min(300_000);
    let mut z = seed.wrapping_add(u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let rnd = z ^ (z >> 31);
    (rnd % (cap + 1)).max(50)
}
