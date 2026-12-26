//! Cancel-selectable probe resolution (`C2-036`), `TH-28` post-redirect credential stripping
//! (`C2-029`), RAII `EngineSpaceReservationGuard` (`C2-036`), pre-`CompleteProbe` `UX-M03`
//! validation (`C2-036`), `UX-M10` legal FSM offline freeze (`C2-031`), and guarded retry-backoff
//! control loop (`C2-015` / `W2-T08`).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteStream, FallbackReason, ProbeOutcome, ProgressSnapshotDto,
    ResourceInfo, ResourceRequest, SpaceReservationId, VolumeSpaceLedger,
};
use vortex_domain::{Download, DownloadCommand, DownloadState};
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::{ActorControlMsg, EngineContext, OriginAuthPolicy};

/// RAII guard guaranteeing logical disk space reservation release on normal exit, error,
/// cancellation, or panic unwind (`C2-036` / `W2-T16`).
pub(super) struct EngineSpaceReservationGuard {
    ledger: Arc<dyn VolumeSpaceLedger>,
    id: SpaceReservationId,
}

impl EngineSpaceReservationGuard {
    pub(super) const fn id(&self) -> SpaceReservationId {
        self.id
    }
}

impl Drop for EngineSpaceReservationGuard {
    fn drop(&mut self) {
        self.ledger.release(self.id);
    }
}

pub(super) enum ProbeResolution {
    Ready(Box<ResourceInfo>, Option<Box<dyn ByteStream>>),
    Retry,
    Stop,
}

pub(super) struct RetryContext<'a> {
    pub(super) cfg: &'a AppConfig,
    pub(super) ctx: &'a EngineContext,
    pub(super) auth_policy: &'a OriginAuthPolicy,
    pub(super) ctrl_rx: &'a mut mpsc::Receiver<ActorControlMsg>,
    pub(super) ctrl_closed: &'a mut bool,
    pub(super) shutdown_token: &'a CancellationToken,
    pub(super) snapshot_tx: &'a watch::Sender<Option<ProgressSnapshotDto>>,
    pub(super) trace_id: TraceId,
}

/// Resolves the initial stream with `ctrl_rx` / `shutdown_token` cancellation select (`C2-036`)
/// and routes `FallbackToBrowser` cleanly to `NeedsAttention` instead of terminal `Failed`.
pub(super) async fn resolve_probe_stream(
    download: &mut Download,
    base_req: &mut ResourceRequest,
    preopened: &mut Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<ProbeResolution> {
    if let Some((info, stream)) = preopened.take() {
        return Ok(ProbeResolution::Ready(info, Some(stream)));
    }

    retry_ctx.auth_policy.sync_request_for_target_url(
        base_req,
        download.resource().effective_url(),
        download.id(),
    );
    base_req
        .validators
        .clone_from(&download.resource().validators);

    let Some(probe_outcome_res) = await_probe_with_control(download, base_req, retry_ctx).await?
    else {
        return Ok(ProbeResolution::Stop);
    };

    match probe_outcome_res {
        Ok(ProbeOutcome::Transferable {
            info,
            initial_stream,
        }) => Ok(ProbeResolution::Ready(info, Some(initial_stream))),
        Ok(ProbeOutcome::FallbackToBrowser { reason, detail, .. }) => {
            let code = match reason {
                FallbackReason::WafTlsBound => ErrorCode::ResQuotaOrCaptcha,
                FallbackReason::AuthChallenge => ErrorCode::AuthRequired,
                FallbackReason::SingleUseToken | FallbackReason::BrowserNearlyDone => {
                    ErrorCode::ResLinkExpired
                }
            };
            mark_needs_attention(
                download,
                code,
                detail,
                retry_ctx.ctx,
                retry_ctx.snapshot_tx,
                retry_ctx.trace_id,
            )
            .await?;
            Ok(ProbeResolution::Stop)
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

async fn await_probe_with_control(
    download: &mut Download,
    base_req: &ResourceRequest,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<Option<AppResult<ProbeOutcome>>> {
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;
    let probe_fut = ctx.byte_source.probe_and_stream(base_req);
    tokio::pin!(probe_fut);

    loop {
        tokio::select! {
            biased;
            () = retry_ctx.shutdown_token.cancelled() => {
                pause_during_wait(download, ctx, retry_ctx.snapshot_tx, trace_id).await?;
                return Ok(None);
            }
            ctrl_opt = retry_ctx.ctrl_rx.recv(), if !*retry_ctx.ctrl_closed => {
                if handle_wait_control_msg(download, ctrl_opt, retry_ctx).await? {
                    return Ok(None);
                }
            }
            res = &mut probe_fut => return Ok(Some(res)),
        }
    }
}

/// Validates `UX-M03` missing partial file, unknown-size restart, and mid-resume `total_size`
/// drift **BEFORE** `DownloadCommand::CompleteProbe`, then re-validates `TH-28` origin pinning
/// against `probe_info.final_url` (`C2-029`, `C2-032`, `C2-036`).
pub(super) async fn apply_probe_and_guard_partial(
    download: &mut Download,
    base_req: &mut ResourceRequest,
    probe_info: &ResourceInfo,
    auth_policy: &OriginAuthPolicy,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<bool> {
    if !guard_partial_before_complete_probe(download, probe_info, ctx, snapshot_tx, trace_id)
        .await?
    {
        return Ok(false);
    }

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

    if download.expected_hash().is_none()
        && let Some(server_checksum) = &probe_info.server_checksum
    {
        download.set_expected_hash(Some(server_checksum.clone()), ctx.clock.now_unix_ms());
    }

    ctx.persistence
        .save_and_wait(download.clone(), probe_events, trace_id)
        .await?;

    if matches!(download.state(), DownloadState::NeedsAttention { .. }) {
        let _ = snapshot_tx.send(None);
        return Ok(false);
    }

    // C2-029 (`TH-28`): Strictly re-verify `OriginPinnedCredentials::origin_matches(&final_url)`
    // after probe redirects, stripping Cookie/Authorization/Referer/headers on cross-origin hops!
    auth_policy.sync_request_for_target_url(
        base_req,
        download.resource().effective_url(),
        download.id(),
    );
    base_req
        .validators
        .clone_from(&download.resource().validators);
    Ok(true)
}

async fn guard_partial_before_complete_probe(
    download: &mut Download,
    probe_info: &ResourceInfo,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<bool> {
    // 1. C2-036 (`UX-M03`): Detect missing `.vortex` partial file strictly BEFORE `CompleteProbe`
    //    so a shrunk/updated remote file restarts cleanly from byte `0` instead of failing probe!
    if !download.segments().completed().is_empty() && !download.temp_path().exists() {
        tracing::warn!(
            error_code = %ErrorCode::DiskPartialFileMissing,
            download_id = %download.id(),
            "Partial .vortex file missing on resume; resetting progress to byte 0 before CompleteProbe (UX-M03)"
        );
        download.reset_missing_partial_progress();
        let _ = ctx
            .persistence
            .save_and_wait(download.clone(), vec![], trace_id)
            .await;
        return Ok(true);
    }

    // 2. C2-032: Non-range / unknown-size downloads cannot resume mid-stream; reset progress to 0
    //    before `CompleteProbe` (physical `.vortex` truncation runs in `run_transfer_session`).
    if (!download.supports_range() || download.total_size().is_none())
        && !download.segments().completed().is_empty()
    {
        download.reset_missing_partial_progress();
        let _ = ctx
            .persistence
            .save_and_wait(download.clone(), vec![], trace_id)
            .await;
        return Ok(true);
    }

    // 3. C2-036: Detect mid-resume `total_size` drift before `CompleteProbe` fails or corrupts!
    if download.downloaded_bytes() > 0
        && let (Some(prev_total), Some(new_total)) = (download.total_size(), probe_info.total_size)
        && prev_total != new_total
    {
        let detail = format!(
            "Remote file size changed during resume (was {prev_total} B, now {new_total} B)"
        );
        mark_needs_attention(
            download,
            ErrorCode::ResResourceChanged,
            detail,
            ctx,
            snapshot_tx,
            trace_id,
        )
        .await?;
        return Ok(false);
    }
    Ok(true)
}

pub(super) async fn mark_needs_attention(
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

pub(super) async fn reserve_download_space(
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<EngineSpaceReservationGuard> {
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
        Ok(id) => Ok(EngineSpaceReservationGuard { ledger, id }),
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

pub(super) async fn handle_error_or_schedule_retry(
    download: &mut Download,
    err: &VortexError,
    attempt: &mut u32,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let api = err.as_api_error();
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;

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

    if api.recoverability().is_retryable() && !ctx.platform.is_internet_available() {
        return handle_offline_freeze(download, *attempt, api.code(), retry_ctx).await;
    }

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

/// Transitions `Downloading/Probing/PostProcessing -> Retrying` cleanly BEFORE waiting for
/// connectivity restoration so the subsequent `StartProbe` transition is 100% legal (`C2-031`).
async fn handle_offline_freeze(
    download: &mut Download,
    frozen_attempt: u32,
    code: ErrorCode,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let ctx = retry_ctx.ctx;
    let trace_id = retry_ctx.trace_id;
    tracing::info!(
        download_id = %download.id(),
        error_code = %code,
        "Network offline; transitioning to Retrying and freezing retry counter until connectivity returns (UX-M10)"
    );
    let evs = download.apply(
        DownloadCommand::ScheduleRetry {
            attempt: frozen_attempt,
            retry_after_ms: 2_000,
            code,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    ctx.persistence
        .save_and_wait(download.clone(), evs, trace_id)
        .await?;

    loop {
        if ctx.platform.is_internet_available() {
            return Ok(true);
        }
        if !wait_for_retry_or_control(download, Duration::from_secs(2), retry_ctx).await? {
            return Ok(false);
        }
    }
}

/// Waits for retry backoff while handling control messages and shutdown signals cleanly (`C2-015`).
pub(super) async fn wait_for_retry_or_control(
    download: &mut Download,
    delay: Duration,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = retry_ctx.shutdown_token.cancelled() => {
                pause_during_wait(download, retry_ctx.ctx, retry_ctx.snapshot_tx, retry_ctx.trace_id).await?;
                return Ok(false);
            }
            ctrl_opt = retry_ctx.ctrl_rx.recv(), if !*retry_ctx.ctrl_closed => {
                if handle_wait_control_msg(download, ctrl_opt, retry_ctx).await? {
                    return Ok(false);
                }
            }
            () = &mut sleep => return Ok(true),
        }
    }
}

async fn pause_during_wait(
    download: &mut Download,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<()> {
    let p_evs = download.apply(DownloadCommand::Pause, ctx.clock.now_unix_ms(), trace_id)?;
    let _ = ctx
        .persistence
        .save_and_wait(download.clone(), p_evs, trace_id)
        .await;
    let _ = snapshot_tx.send(None);
    Ok(())
}

/// Returns `Ok(true)` if the actor should stop immediately, or `Ok(false)` to keep waiting.
async fn handle_wait_control_msg(
    download: &mut Download,
    ctrl_opt: Option<ActorControlMsg>,
    retry_ctx: &mut RetryContext<'_>,
) -> AppResult<bool> {
    let ctx = retry_ctx.ctx;
    match ctrl_opt {
        Some(ActorControlMsg::Pause { trace_id: pt, ack }) => {
            let p_evs = download.apply(DownloadCommand::Pause, ctx.clock.now_unix_ms(), pt)?;
            let r = ctx
                .persistence
                .save_and_wait(download.clone(), p_evs, pt)
                .await;
            let _ = retry_ctx.snapshot_tx.send(None);
            let _ = ack.send(r);
            Ok(true)
        }
        Some(ActorControlMsg::Cancel {
            delete_partial,
            ack,
            ..
        }) => {
            if delete_partial {
                let _ = tokio::fs::remove_file(download.temp_path()).await;
                let _ = tokio::fs::remove_file(download.meta_sidecar_path()).await;
            }
            let _ = retry_ctx.snapshot_tx.send(None);
            let _ = ack.send(Ok(()));
            Ok(true)
        }
        Some(ActorControlMsg::MigrateQueue { new_queue_id, ack }) => {
            download.set_queue_id(new_queue_id, ctx.clock.now_unix_ms());
            let _ = ack.send(());
            Ok(false)
        }
        None => {
            *retry_ctx.ctrl_closed = true;
            pause_during_wait(download, ctx, retry_ctx.snapshot_tx, retry_ctx.trace_id).await?;
            Ok(true)
        }
    }
}

pub(super) fn compute_jittered_backoff(
    attempt: u32,
    retry_after_ms: Option<u64>,
    seed: u64,
) -> u64 {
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
