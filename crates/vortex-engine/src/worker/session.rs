//! Transfer session coordinator, Smart Staggered Launch (`P1.7-T06`), worker report dispatcher,
//! and `20Hz` progress snapshot publisher (`P1.8-T08`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, FileSink, ProgressSnapshotDto, ResourceRequest,
    SpaceReservationId, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, Clock, Download, DownloadId, DualHorizonEwma, QueueId, SegmentMap,
    SegmentationPolicy, SlidingWindowSpeed, WorkerId, compute_chunk_lease_bytes_for_protocol,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};

use crate::rate_limiter::HierarchicalRateLimiter;

use super::checkpoint::{CheckpointCoordinator, FinalizeContext, finalize_transfer_session};
use super::range_loop::run_worker_loop;
use super::scaling::{
    ScalingState, WorkerLiveTracker, apply_concurrency_step_down, compute_initial_concurrency,
    evaluate_bbr_tick, evaluate_endgame_and_rtt_tick,
};
use super::{
    ActorControlMsg, BBR_EVAL_INTERVAL_MS, ENDGAME_POLL_INTERVAL_MS, EngineContext,
    MAX_TRANSIENT_WORKER_RESPAWNS, RATE_TICK_INTERVAL_MS, SLOW_START_WAVE1_DELAY_MS,
    SLOW_START_WAVE1_MIN_BYTES, SessionExit, TOTAL_WRITE_PERMITS, WORKER_EVENT_CAPACITY,
};

#[derive(Debug)]
pub(super) enum WorkerReport {
    StreamOpened {
        worker_id: WorkerId,
        is_http2: bool,
        rtt_us: Option<u64>,
        min_rtt_us: Option<u64>,
        remote_ip: Option<IpAddr>,
    },
    ChunkWritten {
        worker_id: WorkerId,
        range: ByteRange,
        speed_bps: f64,
    },
    LeaseFinished {
        worker_id: WorkerId,
        rtt_us: Option<u64>,
        min_rtt_us: Option<u64>,
        is_http2: bool,
        reused_conn: bool,
        speed_bps: f64,
    },
    WorkerExited {
        worker_id: WorkerId,
    },
    HedgeFinished {
        victim_id: WorkerId,
        succeeded: bool,
    },
    WorkerError {
        worker_id: WorkerId,
        error: VortexError,
    },
}

/// Shared session state passed to every worker task (zero per-16KiB mutex overhead!).
#[derive(Clone)]
pub(super) struct SharedWorkerEnv {
    pub(super) req: ResourceRequest,
    pub(super) byte_source: Arc<dyn ByteSource>,
    pub(super) sink: Arc<dyn FileSink>,
    pub(super) write_permits: Arc<Semaphore>,
    pub(super) shared_map: Arc<AsyncMutex<SegmentMap>>,
    pub(super) report_tx: mpsc::Sender<WorkerReport>,
    pub(super) cancel: CancellationToken,
    pub(super) preopened_holder: Arc<AsyncMutex<Option<Box<dyn ByteStream>>>>,
    pub(super) first_stream_taken: Arc<AtomicBool>,
    pub(super) probe_stop_offset: Arc<AtomicU64>,
    pub(super) session_live_bytes: Arc<AtomicU64>,
    pub(super) worker_one_live_bytes: Arc<AtomicU64>,
    pub(super) target_workers_atomic: Arc<AtomicU16>,
    pub(super) active_worker_count: Arc<AtomicU16>,
    pub(super) hard_cap_single_stream: Arc<AtomicBool>,
    pub(super) rate_limiter: Arc<HierarchicalRateLimiter>,
    pub(super) queue_id: QueueId,
    pub(super) download_id: DownloadId,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) supports_range: bool,
    pub(super) known_total: Option<u64>,
    pub(super) trace_id: TraceId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LaunchPhase {
    FullLaunched,
    AwaitingWave1Probe,
    AwaitingWave2Burst,
}

pub(super) struct SessionArgs<'a> {
    pub(super) download: &'a mut Download,
    pub(super) base_req: &'a ResourceRequest,
    pub(super) initial_stream_opt: Option<Box<dyn ByteStream>>,
    pub(super) initial_metrics: TransportMetrics,
    pub(super) space_reservation: SpaceReservationId,
    pub(super) cfg: &'a AppConfig,
    pub(super) ctx: &'a EngineContext,
    pub(super) ctrl_rx: &'a mut mpsc::Receiver<ActorControlMsg>,
    pub(super) snapshot_tx: &'a watch::Sender<Option<ProgressSnapshotDto>>,
    pub(super) shutdown_token: &'a CancellationToken,
    pub(super) trace_id: TraceId,
}

/// Mutable state owned exclusively by the `DownloadActor` transfer session coordinator.
pub(super) struct SessionState {
    pub(super) launch_phase: LaunchPhase,
    pub(super) worker_env: SharedWorkerEnv,
    pub(super) worker_joins: tokio::task::JoinSet<()>,
    next_worker_id: u16,
    pub(super) active_workers_set: BTreeSet<WorkerId>,
    pub(super) workers_with_progress: BTreeSet<WorkerId>,
    pub(super) transient_respawns: u16,
    pub(super) peak_healthy_workers: u16,
    session_start_ms: i64,
    pub(super) scaling: ScalingState,
    pub(super) ewma: DualHorizonEwma,
    pub(super) sliding_speed: SlidingWindowSpeed,
    last_rate_ns: u64,
    pub(super) fatal_worker_err: Option<VortexError>,
    pub(super) pause_ack_opt: Option<(TraceId, oneshot::Sender<AppResult<()>>)>,
    pub(super) cancel_req_opt: Option<(bool, TraceId, oneshot::Sender<AppResult<()>>)>,
    pub(super) os_shutdown_triggered: bool,
}

impl SessionState {
    fn initialize(
        args: &mut SessionArgs<'_>,
        sink: &Arc<dyn FileSink>,
        report_tx: mpsc::Sender<WorkerReport>,
    ) -> (Self, bool, bool) {
        let plan = compute_initial_concurrency(args.download, args.cfg, args.ctx);
        let has_proven_workers = plan.has_proven_workers;

        // If resuming with existing bytes > 0, discard byte-0 `initial_stream` unless `[0, ...)` is still needed!
        let dl = &args.download;
        let needs_offset_zero = dl.total_size().is_none()
            || dl
                .segments()
                .unassigned_gaps()
                .first()
                .is_some_and(|g| g.start() == 0);
        let preopened = args.initial_stream_opt.take();
        let initial_stream_opt = needs_offset_zero.then_some(preopened).flatten();

        let worker_env = SharedWorkerEnv {
            req: args.base_req.clone(),
            byte_source: Arc::clone(&args.ctx.byte_source),
            sink: Arc::clone(sink),
            write_permits: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
            shared_map: Arc::new(AsyncMutex::new(args.download.segments().clone())),
            report_tx,
            cancel: args.shutdown_token.child_token(),
            preopened_holder: Arc::new(AsyncMutex::new(initial_stream_opt)),
            first_stream_taken: Arc::new(AtomicBool::new(false)),
            probe_stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            session_live_bytes: Arc::new(AtomicU64::new(0)),
            worker_one_live_bytes: Arc::new(AtomicU64::new(0)),
            target_workers_atomic: Arc::new(AtomicU16::new(plan.effective_max_workers.max(1))),
            active_worker_count: Arc::new(AtomicU16::new(0)),
            hard_cap_single_stream: Arc::new(AtomicBool::new(plan.hard_cap_active == Some(1))),
            rate_limiter: Arc::clone(&args.ctx.rate_limiter),
            queue_id: args.download.queue_id().clone(),
            download_id: args.download.id(),
            clock: Arc::clone(&args.ctx.clock),
            supports_range: args.download.supports_range(),
            known_total: args.download.total_size(),
            trace_id: args.trace_id,
        };

        let start_ns = args.ctx.clock.monotonic_ns();
        let state = Self {
            launch_phase: LaunchPhase::FullLaunched,
            worker_env,
            worker_joins: tokio::task::JoinSet::new(),
            next_worker_id: 1,
            active_workers_set: BTreeSet::new(),
            workers_with_progress: BTreeSet::new(),
            transient_respawns: 0,
            peak_healthy_workers: 0,
            session_start_ms: args.ctx.clock.now_unix_ms(),
            scaling: ScalingState::new(plan, args.initial_metrics),
            ewma: DualHorizonEwma::new(),
            sliding_speed: SlidingWindowSpeed::new_at(start_ns),
            last_rate_ns: start_ns,
            fatal_worker_err: None,
            pause_ack_opt: None,
            cancel_req_opt: None,
            os_shutdown_triggered: false,
        };
        (state, needs_offset_zero, has_proven_workers)
    }

    fn sync_active_worker_count(&self) {
        let count = u16::try_from(self.active_workers_set.len()).unwrap_or(u16::MAX);
        self.worker_env
            .active_worker_count
            .store(count, Ordering::Release);
    }

    pub(super) fn spawn_one_worker(&mut self) -> WorkerId {
        let wid = WorkerId::new(self.next_worker_id);
        self.next_worker_id = self.next_worker_id.saturating_add(1);
        self.active_workers_set.insert(wid);
        self.sync_active_worker_count();
        let tracker = Arc::new(WorkerLiveTracker::default());
        self.scaling
            .worker_trackers
            .insert(wid, Arc::clone(&tracker));
        let env = self.worker_env.clone();
        self.worker_joins.spawn(run_worker_loop(wid, tracker, env));
        wid
    }

    fn remove_worker_tracking(&mut self, worker_id: WorkerId) {
        self.active_workers_set.remove(&worker_id);
        self.scaling.remove_worker(worker_id);
        self.sync_active_worker_count();
    }

    fn is_finished(&self, download: &Download) -> bool {
        download
            .total_size()
            .is_some_and(|total| download.segments().completed().is_complete(total))
            || (self.active_workers_set.is_empty() && self.scaling.active_hedges == 0)
    }
}

pub(super) async fn run_transfer_session(mut args: SessionArgs<'_>) -> AppResult<SessionExit> {
    let (temp_path, meta_path) = (args.download.temp_path(), args.download.meta_sidecar_path());
    let sink_factory = &args.ctx.sink_factory;
    let sink = sink_factory
        .open(&temp_path, &meta_path, args.trace_id)
        .await?;
    let _is_sparse = sink
        .prepare(args.download.total_size(), args.trace_id)
        .await?;

    let (report_tx, mut report_rx) = mpsc::channel::<WorkerReport>(WORKER_EVENT_CAPACITY);
    let ledger = sink_factory.space_ledger();
    let (mut state, needs_zero, has_proven) = SessionState::initialize(&mut args, &sink, report_tx);
    launch_initial_workers(&mut state, args.download, needs_zero, has_proven).await;

    let mut cp_coord = CheckpointCoordinator::new(
        args.download.segments().completed().clone(),
        args.ctx.clock.monotonic_ns(),
    );
    let mut checkpoint_poll_ticker = tokio::time::interval(Duration::from_secs(1));
    checkpoint_poll_ticker.tick().await;
    let mut rate_ticker = tokio::time::interval(Duration::from_millis(RATE_TICK_INTERVAL_MS));
    let mut bbr_ticker = tokio::time::interval(Duration::from_millis(BBR_EVAL_INTERVAL_MS));
    bbr_ticker.tick().await;
    let mut endgame_ticker = tokio::time::interval(Duration::from_millis(ENDGAME_POLL_INTERVAL_MS));
    endgame_ticker.tick().await;

    loop {
        if state.is_finished(args.download) {
            break;
        }
        maybe_launch_wave1_probe(&mut state, args.download, args.ctx);

        tokio::select! {
            biased;

            () = args.shutdown_token.cancelled() => {
                state.os_shutdown_triggered = true;
                state.worker_env.cancel.cancel();
                break;
            }
            ctrl_opt = args.ctrl_rx.recv() => {
                if let Some(ctrl) = ctrl_opt {
                    apply_control_msg(&mut state, ctrl);
                    break;
                }
            }
            Some(join_res) = state.worker_joins.join_next(), if !state.worker_joins.is_empty() => {
                if handle_worker_join_outcome(join_res, &mut state, args.download.id(), args.trace_id).is_break() {
                    break;
                }
            }
            rep_opt = report_rx.recv() => {
                let Some(rep) = rep_opt else { break; };
                if handle_worker_report(rep, &mut state, args.download, &ledger, args.space_reservation, args.ctx).await.is_break() {
                    break;
                }
            }
            _ = bbr_ticker.tick() => evaluate_bbr_tick(&mut state, args.download, args.cfg, args.ctx),
            _ = endgame_ticker.tick() => evaluate_endgame_and_rtt_tick(&mut state, args.download, args.ctx),
            _ = rate_ticker.tick() => publish_rate_snapshot(&mut state, args.download, args.cfg, args.ctx, args.snapshot_tx).await,
            cp_join = cp_coord.next_join() => {
                if let Err(err) = cp_coord.finish_join(cp_join, args.ctx.clock.monotonic_ns(), args.trace_id) {
                    state.fatal_worker_err = Some(err);
                    state.worker_env.cancel.cancel();
                    break;
                }
            }
            _ = checkpoint_poll_ticker.tick() => cp_coord.maybe_spawn_paced(args.download, &sink, args.cfg, args.ctx, args.trace_id),
        }
    }

    finalize_transfer_session(FinalizeContext {
        state: &mut state,
        download: args.download,
        sink,
        temp_path,
        meta_path,
        cp_coord: &mut cp_coord,
        report_rx: &mut report_rx,
        ctx: args.ctx,
        trace_id: args.trace_id,
    })
    .await
}

fn handle_worker_join_outcome(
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
                "Worker/hedge task panicked; isolating session as VTX-BUG-001"
            );
            state.fatal_worker_err = Some(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Isolated panic inside worker/hedge task: {join_err}"),
            ));
            state.worker_env.cancel.cancel();
            ControlFlow::Break(())
        }
        Ok(()) | Err(_) => ControlFlow::Continue(()),
    }
}

fn apply_control_msg(state: &mut SessionState, ctrl: ActorControlMsg) {
    match ctrl {
        ActorControlMsg::Pause { trace_id, ack } => state.pause_ack_opt = Some((trace_id, ack)),
        ActorControlMsg::Cancel {
            delete_partial,
            trace_id,
            ack,
        } => state.cancel_req_opt = Some((delete_partial, trace_id, ack)),
    }
    state.worker_env.cancel.cancel();
}

async fn launch_initial_workers(
    state: &mut SessionState,
    download: &Download,
    needs_offset_zero: bool,
    has_proven_workers: bool,
) {
    // Smart Staggered Launch (`P1.7-T06`): proven hosts burst at `t = 0ms`; unknown hosts probe `W1 -> W2 -> burst`!
    state.launch_phase = if state.scaling.effective_max_workers == 0 {
        LaunchPhase::FullLaunched
    } else if state.scaling.effective_max_workers == 1 {
        let _ = state.spawn_one_worker();
        LaunchPhase::FullLaunched
    } else if has_proven_workers && state.scaling.hard_cap_active.is_none() {
        // Reserve Worker #1's byte-0 lease synchronously BEFORE launching the parallel burst!
        if download.supports_range() && needs_offset_zero {
            let mut map = state.worker_env.shared_map.lock().await;
            let w1_span = compute_chunk_lease_bytes_for_protocol(
                1_048_576.0,
                state.scaling.saw_http2,
                WorkerId::new(1),
                true,
                download.total_size(),
            );
            let _ = SegmentationPolicy::acquire_next_lease_with_span(
                &mut map,
                WorkerId::new(1),
                w1_span,
                1_048_576.0,
                0.025,
                false,
            );
        }
        for _ in 0..state.scaling.effective_max_workers {
            let _ = state.spawn_one_worker();
        }
        LaunchPhase::FullLaunched
    } else {
        let _ = state.spawn_one_worker();
        LaunchPhase::AwaitingWave1Probe
    };
}

fn maybe_launch_wave1_probe(state: &mut SessionState, download: &Download, ctx: &EngineContext) {
    let sc = &state.scaling;
    if sc.step_down_locked
        || state.launch_phase != LaunchPhase::AwaitingWave1Probe
        || !download.supports_range()
        || sc.effective_max_workers < 2
    {
        return;
    }
    let w1_rx = state
        .worker_env
        .worker_one_live_bytes
        .load(Ordering::Relaxed);
    let elapsed_ms = ctx
        .clock
        .now_unix_ms()
        .saturating_sub(state.session_start_ms);
    if w1_rx >= SLOW_START_WAVE1_MIN_BYTES && elapsed_ms >= SLOW_START_WAVE1_DELAY_MS {
        let _ = state.spawn_one_worker();
        state.launch_phase = if state.scaling.effective_max_workers > 2 {
            LaunchPhase::AwaitingWave2Burst
        } else {
            LaunchPhase::FullLaunched
        };
    }
}

async fn handle_worker_report(
    rep: WorkerReport,
    state: &mut SessionState,
    download: &mut Download,
    ledger: &Arc<dyn VolumeSpaceLedger>,
    space_reservation: SpaceReservationId,
    ctx: &EngineContext,
) -> ControlFlow<()> {
    match rep {
        WorkerReport::StreamOpened {
            worker_id,
            is_http2,
            rtt_us,
            min_rtt_us,
            remote_ip,
        } => {
            state.workers_with_progress.insert(worker_id);
            state.scaling.saw_http2 = state.scaling.saw_http2 || is_http2;
            if let Some(ip) = remote_ip {
                state.scaling.worker_ips.insert(worker_id, ip);
            }
            state.scaling.record_rtt(rtt_us, min_rtt_us);

            // Wave 2 Parallel Burst (`P1.7-T06`): once Probe Guard `W2` confirms `206 OK`, launch `3..=max`!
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
        WorkerReport::ChunkWritten {
            worker_id,
            range,
            speed_bps,
        } => {
            let len = range.len();
            state.workers_with_progress.insert(worker_id);
            if speed_bps.is_finite() && speed_bps > 0.0 {
                state.scaling.worker_speeds.insert(worker_id, speed_bps);
            }
            let healthy_now = u16::try_from(state.workers_with_progress.len()).unwrap_or(1);
            state.peak_healthy_workers = state.peak_healthy_workers.max(healthy_now);
            ledger.record_written(space_reservation, len);
            let _ = download.record_completed_range(range, state.worker_env.trace_id);
        }
        WorkerReport::LeaseFinished {
            worker_id,
            rtt_us,
            min_rtt_us,
            is_http2,
            reused_conn,
            speed_bps,
        } => {
            state.scaling.saw_http2 = state.scaling.saw_http2 || is_http2;
            state.scaling.record_rtt(rtt_us, min_rtt_us);
            if speed_bps.is_finite() && speed_bps > 0.0 {
                state.scaling.worker_speeds.insert(worker_id, speed_bps);
            }
            tracing::trace!(
                worker_id = worker_id.get(),
                ?rtt_us,
                is_http2,
                reused_conn,
                "Lease finished"
            );
            let map_snap = state.worker_env.shared_map.lock().await;
            download.sync_active_segments_from(&map_snap);
        }
        WorkerReport::WorkerExited { worker_id } => state.remove_worker_tracking(worker_id),
        WorkerReport::HedgeFinished {
            victim_id,
            succeeded,
        } => {
            state.scaling.active_hedges = state.scaling.active_hedges.saturating_sub(1);
            if !succeeded {
                state.scaling.hedged_victims.remove(&victim_id);
            }
        }
        WorkerReport::WorkerError { worker_id, error } => {
            return handle_worker_error(worker_id, error, state, download, ctx).await;
        }
    }
    ControlFlow::Continue(())
}

async fn handle_worker_error(
    worker_id: WorkerId,
    error: VortexError,
    state: &mut SessionState,
    download: &mut Download,
    ctx: &EngineContext,
) -> ControlFlow<()> {
    state.remove_worker_tracking(worker_id);

    let is_concurrency_rejection = matches!(
        error.code(),
        ErrorCode::ResLinkExpired
            | ErrorCode::ResConcurrencyCapped
            | ErrorCode::ResQuotaOrCaptcha
            | ErrorCode::NetRateLimited
    );
    let is_transient_socket_drop = matches!(
        error.code(),
        ErrorCode::NetConnectionLost | ErrorCode::NetDnsFailure
    );
    let active = &state.active_workers_set;
    let has_healthy_sibling = !active.is_empty()
        && (active.contains(&WorkerId::new(1))
            || active
                .iter()
                .any(|w| state.workers_with_progress.contains(w)));

    if worker_id.get() > 1
        && has_healthy_sibling
        && (is_transient_socket_drop || is_concurrency_rejection)
    {
        let mut map = state.worker_env.shared_map.lock().await;
        let _ = map.abort_and_reclaim_worker(worker_id);
        drop(map);
        let _ = download.abort_and_reclaim_worker(worker_id);

        if is_transient_socket_drop {
            // DECOUPLED TRANSIENT DROP (`P1.7-T06`): NEVER poison `SmartHostProfileCache`!
            let is_done = download
                .total_size()
                .is_some_and(|t| download.segments().completed().is_complete(t));
            if !is_done
                && state.transient_respawns < MAX_TRANSIENT_WORKER_RESPAWNS
                && state.active_workers_set.len() < usize::from(state.scaling.effective_max_workers)
            {
                state.transient_respawns = state.transient_respawns.saturating_add(1);
                let replacement_id = state.spawn_one_worker();
                tracing::info!(
                    failed_worker = worker_id.get(), replacement_worker = replacement_id.get(),
                    error_code = %error.code(), respawn_count = state.transient_respawns,
                    "Transient secondary worker drop reclaimed and respawned without poisoning host profile"
                );
            }
        } else {
            apply_concurrency_step_down(state, worker_id, error.code(), ctx);
        }
        ControlFlow::Continue(())
    } else {
        tracing::warn!(worker_id = worker_id.get(), error_code = %error.code(), "Worker reported unrecoverable transfer error");
        state.fatal_worker_err = Some(error);
        state.worker_env.cancel.cancel();
        ControlFlow::Break(())
    }
}

async fn publish_rate_snapshot(
    state: &mut SessionState,
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
) {
    let env = &state.worker_env;
    let now_ns = ctx.clock.monotonic_ns();
    #[allow(clippy::cast_precision_loss)]
    let dt_s = (now_ns.saturating_sub(state.last_rate_ns) as f64) / 1_000_000_000.0;
    if dt_s >= 0.045 {
        let delta_bytes = env.session_live_bytes.swap(0, Ordering::Relaxed);
        state.ewma.observe(delta_bytes, dt_s);
        state.sliding_speed.observe_at(delta_bytes, now_ns);
        state.last_rate_ns = now_ns;
    }
    let map_snap = env.shared_map.lock().await;
    download.sync_active_segments_from(&map_snap);
    drop(map_snap);

    let active_w = u8::try_from(state.active_workers_set.len()).map_or(1, |n| n.max(1));
    let display_speed = if state.sliding_speed.is_initialized() {
        state.sliding_speed.bytes_per_sec_at(now_ns)
    } else {
        state.ewma.speed_fast_bps()
    };
    let eta = state.ewma.eta_secs(download.segments().remaining_bytes());
    download.update_live_transfer_snapshot(
        active_w,
        display_speed,
        state.ewma.speed_slow_bps(),
        eta,
    );
    let protocol_str = if state.scaling.saw_http2 {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    };
    let mode_str = match (state.scaling.hard_cap_active, cfg.auto_scale_connections) {
        (Some(_), _) => "capped",
        (None, true) => "auto",
        (None, false) => "fixed",
    };
    let _ = snapshot_tx.send(Some(ProgressSnapshotDto {
        download_id: download.id().to_string(),
        state_slug: "downloading".to_owned(),
        downloaded_bytes: SafeJsUint::saturating_new(download.downloaded_bytes()),
        total_size: download.total_size().map(SafeJsUint::saturating_new),
        speed_fast_bps: display_speed,
        speed_slow_bps: state.ewma.speed_slow_bps(),
        eta_secs: eta.map(SafeJsUint::saturating_new),
        active_workers: active_w,
        bins: download.segments().render_512_bins().to_vec(),
        protocol: Some(protocol_str.to_owned()),
        concurrency_mode: Some(mode_str.to_owned()),
    }));
}
