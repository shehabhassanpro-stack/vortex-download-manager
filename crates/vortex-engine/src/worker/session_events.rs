//! Transfer session event dispatch: worker/hedge join outcomes (`C2-016`), control messages,
//! `WorkerReport` handling, symmetric Worker #1 transient retry, and non-cap `ResLinkExpired`
//! routing (`C2-023` / `W2-R3-09`).

use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;

use vortex_application::{AppConfig, SpaceReservationId, VolumeSpaceLedger};
use vortex_domain::{Download, DownloadId, WorkerId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::env::{LaunchPhase, WorkerReport};
use super::scaling::apply_concurrency_step_down;
use super::session::SessionState;
use super::{ActorControlMsg, EngineContext, MAX_TRANSIENT_WORKER_RESPAWNS};

pub(super) fn handle_worker_join_outcome(
    join_res: Result<(), tokio::task::JoinError>,
    state: &mut SessionState,
    download_id: DownloadId,
    trace_id: TraceId,
) -> ControlFlow<()> {
    match join_res {
        Err(join_err) if join_err.is_panic() || !state.worker_env.cancel.is_cancelled() => {
            tracing::error!(
                error_code = %ErrorCode::BugInternalIsolated,
                %download_id,
                %trace_id,
                "Worker task panicked; isolating session as VTX-BUG-001"
            );
            state.fatal_worker_err = Some(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Isolated panic inside worker task: {join_err}"),
            ));
            state.worker_env.cancel.cancel();
            ControlFlow::Break(())
        }
        Ok(()) | Err(_) => ControlFlow::Continue(()),
    }
}

/// Isolates panics inside `End-Game` hedge tasks (`C2-016` / `W2-R3-05`): logs
/// `ErrorCode::BugInternalIsolated`, cleans up hedge tracking without cancelling `victim`,
/// and lets `victim` (or a replacement worker if needed) complete the download cleanly!
pub(super) fn handle_hedge_join_outcome(
    join_res: Result<(), tokio::task::JoinError>,
    state: &mut SessionState,
    download: &Download,
    trace_id: TraceId,
) {
    if let Err(join_err) = join_res {
        let victim_opt = state.scaling.hedge_task_victims.remove(&join_err.id());
        if join_err.is_panic() {
            tracing::error!(
                error_code = %ErrorCode::BugInternalIsolated,
                download_id = %download.id(),
                ?victim_opt,
                %trace_id,
                "End-Game hedge task panicked; isolating hedge so victim finishes cleanly (C2-016)"
            );
            state.scaling.active_hedges = state.scaling.active_hedges.saturating_sub(1);
            if let Some(vid) = victim_opt {
                state.scaling.hedged_victims.remove(&vid);
                state.worker_env.unregister_hedge(vid);
            }
            ensure_recovery_worker_if_incomplete(state, download);
        }
    }
}

pub(super) fn apply_control_msg(
    state: &mut SessionState,
    download: &mut Download,
    now_ms: i64,
    ctrl: ActorControlMsg,
) -> ControlFlow<()> {
    match ctrl {
        ActorControlMsg::Pause { trace_id, ack } => {
            state.pause_ack_opt = Some((trace_id, ack));
            state.worker_env.cancel.cancel();
            ControlFlow::Break(())
        }
        ActorControlMsg::Cancel {
            delete_partial,
            trace_id,
            ack,
        } => {
            state.cancel_req_opt = Some((delete_partial, trace_id, ack));
            state.worker_env.cancel.cancel();
            ControlFlow::Break(())
        }
        ActorControlMsg::MigrateQueue { new_queue_id, ack } => {
            state.worker_env.set_queue_id(new_queue_id.clone());
            download.set_queue_id(new_queue_id, now_ms);
            let _ = ack.send(());
            ControlFlow::Continue(())
        }
    }
}

pub(super) struct ReportDispatchCtx<'a> {
    pub(super) ledger: &'a Arc<dyn VolumeSpaceLedger>,
    pub(super) space_reservation: SpaceReservationId,
    pub(super) cfg: &'a AppConfig,
    pub(super) ctx: &'a EngineContext,
}

struct LeaseFinishedInfo {
    worker_id: WorkerId,
    rtt_us: Option<u64>,
    min_rtt_us: Option<u64>,
    is_http2: bool,
    reused_conn: bool,
    speed_bps: f64,
    now_mono_ns: u64,
}

pub(super) async fn handle_worker_report(
    rep: WorkerReport,
    state: &mut SessionState,
    download: &mut Download,
    rctx: &ReportDispatchCtx<'_>,
) -> ControlFlow<()> {
    let now_mono_ns = rctx.ctx.clock.monotonic_ns();
    match rep {
        WorkerReport::StreamOpened {
            worker_id,
            is_http2,
            rtt_us,
            min_rtt_us,
            remote_ip,
        } => handle_stream_opened(
            state,
            worker_id,
            is_http2,
            rtt_us,
            min_rtt_us,
            remote_ip,
            now_mono_ns,
        ),
        WorkerReport::ChunkWritten {
            worker_id,
            range,
            speed_bps,
        } => on_chunk_written(
            state,
            download,
            rctx.ledger,
            rctx.space_reservation,
            worker_id,
            range,
            speed_bps,
        ),
        WorkerReport::LeaseFinished {
            worker_id,
            rtt_us,
            min_rtt_us,
            is_http2,
            reused_conn,
            speed_bps,
        } => {
            on_lease_finished(
                state,
                download,
                LeaseFinishedInfo {
                    worker_id,
                    rtt_us,
                    min_rtt_us,
                    is_http2,
                    reused_conn,
                    speed_bps,
                    now_mono_ns,
                },
            )
            .await;
        }
        WorkerReport::WorkerExited {
            worker_id,
            retired_via_cas,
        } => state.remove_worker_tracking(worker_id, retired_via_cas),
        WorkerReport::HedgeFinished {
            victim_id,
            succeeded,
        } => on_hedge_finished(state, download, victim_id, succeeded),
        WorkerReport::WorkerError { worker_id, error } => {
            return handle_worker_error(worker_id, error, state, download, rctx.cfg, rctx.ctx)
                .await;
        }
    }
    ControlFlow::Continue(())
}

fn on_chunk_written(
    state: &mut SessionState,
    download: &mut Download,
    ledger: &Arc<dyn VolumeSpaceLedger>,
    space_reservation: SpaceReservationId,
    worker_id: WorkerId,
    range: vortex_domain::ByteRange,
    speed_bps: f64,
) {
    let len = range.len();
    if state.active_workers_set.contains(&worker_id) {
        state.workers_with_progress.insert(worker_id);
        if speed_bps.is_finite() && speed_bps > 0.0 {
            state.scaling.worker_speeds.insert(worker_id, speed_bps);
            state.scaling.record_peer_speed_baseline(speed_bps);
        }
    }
    let healthy_now = u16::try_from(state.workers_with_progress.len()).unwrap_or(1);
    state.peak_healthy_workers = state.peak_healthy_workers.max(healthy_now);
    ledger.record_written(space_reservation, len);
    let _ = download.record_completed_range(range, state.worker_env.trace_id);
}

async fn on_lease_finished(
    state: &mut SessionState,
    download: &mut Download,
    info: LeaseFinishedInfo,
) {
    state.scaling.saw_http2 = state.scaling.saw_http2 || info.is_http2;
    state
        .scaling
        .record_rtt(info.rtt_us, info.min_rtt_us, info.now_mono_ns);
    if info.speed_bps.is_finite() && info.speed_bps > 0.0 {
        if state.active_workers_set.contains(&info.worker_id) {
            state
                .scaling
                .worker_speeds
                .insert(info.worker_id, info.speed_bps);
        }
        state.scaling.record_peer_speed_baseline(info.speed_bps);
    }
    tracing::trace!(
        worker_id = info.worker_id.get(),
        rtt_us = ?info.rtt_us,
        is_http2 = info.is_http2,
        reused_conn = info.reused_conn,
        "Lease finished"
    );
    let map_snap = state.worker_env.shared_map.lock().await;
    download.sync_active_segments_from(&map_snap);
}

fn on_hedge_finished(
    state: &mut SessionState,
    download: &Download,
    victim_id: WorkerId,
    succeeded: bool,
) {
    state.scaling.active_hedges = state.scaling.active_hedges.saturating_sub(1);
    state
        .scaling
        .hedge_task_victims
        .retain(|_, &mut v| v != victim_id);
    state.worker_env.unregister_hedge(victim_id);
    if !succeeded {
        state.scaling.hedged_victims.remove(&victim_id);
        ensure_recovery_worker_if_incomplete(state, download);
    }
}

fn handle_stream_opened(
    state: &mut SessionState,
    worker_id: WorkerId,
    is_http2: bool,
    rtt_us: Option<u64>,
    min_rtt_us: Option<u64>,
    remote_ip: Option<IpAddr>,
    now_mono_ns: u64,
) {
    if state.active_workers_set.contains(&worker_id) {
        state.workers_with_progress.insert(worker_id);
        if let Some(ip) = remote_ip {
            state.scaling.observed_distinct_ips.insert(ip);
            state.scaling.worker_ips.insert(worker_id, ip);
            if let Some(tracker) = state.scaling.worker_trackers.get(&worker_id) {
                tracker.record_peer_ip(ip, now_mono_ns);
            }
        }
    }
    state.scaling.saw_http2 = state.scaling.saw_http2 || is_http2;
    state.scaling.record_rtt(rtt_us, min_rtt_us, now_mono_ns);

    if !state.scaling.step_down_locked
        && state.launch_phase == LaunchPhase::AwaitingWave2Burst
        && worker_id.get() >= 2
    {
        let missing = usize::from(state.scaling.effective_max_workers)
            .saturating_sub(state.active_workers_set.len());
        for _ in 0..missing {
            let _ = state.spawn_one_worker();
        }
        state.launch_phase = LaunchPhase::FullLaunched;
    }
}

async fn handle_worker_error(
    worker_id: WorkerId,
    error: VortexError,
    state: &mut SessionState,
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
) -> ControlFlow<()> {
    state.remove_worker_tracking(worker_id, false);

    // C2-023 (`W2-R3-09`): `ResLinkExpired` (403/410 expired signed URL) MUST transition directly
    // to `NeedsAttention` for Link Refresh and NEVER poison `SmartHostProfileCache`!
    if error.code() == ErrorCode::ResLinkExpired {
        tracing::warn!(
            worker_id = worker_id.get(),
            error_code = %error.code(),
            "Worker reported expired link (ResLinkExpired); aborting session for NeedsAttention without recording host cap"
        );
        state.fatal_worker_err = Some(error);
        state.worker_env.cancel.cancel();
        return ControlFlow::Break(());
    }

    let is_concurrency_rejection = matches!(
        error.code(),
        ErrorCode::ResConcurrencyCapped | ErrorCode::ResQuotaOrCaptcha | ErrorCode::NetRateLimited
    );
    let is_transient_socket_drop = matches!(
        error.code(),
        ErrorCode::NetConnectionLost | ErrorCode::NetDnsFailure
    );

    // C2-023 (`W2-R3-09`): Handle transient TCP/DNS drops SYMMETRICALLY across ALL workers
    // including Worker #1 on range-capable downloads without aborting the session!
    if is_transient_socket_drop
        && download.supports_range()
        && download.total_size().is_some()
        && state.transient_respawns < MAX_TRANSIENT_WORKER_RESPAWNS
    {
        try_respawn_transient_worker(state, download, worker_id, error.code()).await;
        return ControlFlow::Continue(());
    }

    let active = &state.active_workers_set;
    let has_healthy_sibling = !active.is_empty()
        && (active.contains(&WorkerId::new(1))
            || active
                .iter()
                .any(|w| state.workers_with_progress.contains(w)));

    if worker_id.get() > 1 && has_healthy_sibling && is_concurrency_rejection {
        reclaim_failed_worker(state, download, worker_id).await;
        apply_concurrency_step_down(state, download, worker_id, error.code(), cfg, ctx);
        return ControlFlow::Continue(());
    }

    tracing::warn!(
        worker_id = worker_id.get(),
        error_code = %error.code(),
        "Worker reported unrecoverable transfer error"
    );
    state.fatal_worker_err = Some(error);
    state.worker_env.cancel.cancel();
    ControlFlow::Break(())
}

async fn try_respawn_transient_worker(
    state: &mut SessionState,
    download: &mut Download,
    worker_id: WorkerId,
    error_code: ErrorCode,
) {
    reclaim_failed_worker(state, download, worker_id).await;
    let is_done = download
        .total_size()
        .is_some_and(|t| download.segments().completed().is_complete(t));
    if !is_done && state.active_workers_set.len() < usize::from(state.scaling.effective_max_workers)
    {
        state.transient_respawns = state.transient_respawns.saturating_add(1);
        let replacement_id = state.spawn_one_worker();
        tracing::info!(
            failed_worker = worker_id.get(),
            replacement_worker = replacement_id.get(),
            %error_code,
            respawn_count = state.transient_respawns,
            "Transient worker drop reclaimed and respawned symmetrically without poisoning host profile"
        );
    }
}

async fn reclaim_failed_worker(
    state: &mut SessionState,
    download: &mut Download,
    worker_id: WorkerId,
) {
    let mut map = state.worker_env.shared_map.lock().await;
    let _ = map.abort_and_reclaim_worker(worker_id);
    drop(map);
    state.worker_env.work_notify.notify_waiters();
    let _ = download.abort_and_reclaim_worker(worker_id);
}

fn ensure_recovery_worker_if_incomplete(state: &mut SessionState, download: &Download) {
    let is_complete = download
        .total_size()
        .is_some_and(|t| download.segments().completed().is_complete(t));
    if !is_complete
        && state.active_workers_set.is_empty()
        && state.scaling.effective_max_workers >= 1
        && !state.worker_env.cancel.is_cancelled()
    {
        let _ = state.spawn_one_worker();
    }
}
