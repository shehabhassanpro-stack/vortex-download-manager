//! Transfer session coordinator, Smart Staggered Launch (`P1.7-T06`, `C2-023`), guarded fair
//! `tokio::select!` (`C2-015`), live `ConfigPort` watch (`C2-024`), isolated `End-Game` hedge
//! `JoinSet` (`C2-016`), and `10 Hz` progress snapshot publisher (`C2-026`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, RwLock};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ByteStream, FileSink, ProgressSnapshotDto, ResourceRequest,
    SpaceReservationId, TransportMetrics,
};
use vortex_domain::{
    Download, DualHorizonEwma, SegmentationPolicy, SlidingWindowSpeed, WorkerId,
    compute_chunk_lease_bytes_for_protocol,
};
use vortex_error::{SafeJsUint, TraceId, VortexError};

use super::adaptation::apply_live_config_update;
use super::checkpoint::CheckpointCoordinator;
pub(super) use super::env::{LaunchPhase, SharedWorkerEnv, WorkerReport};
use super::finalize::{FinalizeContext, finalize_transfer_session};
use super::range_loop::run_worker_loop;
use super::scaling::{
    ScalingState, WorkerLiveTracker, compute_initial_concurrency, evaluate_bbr_tick,
    evaluate_endgame_and_rtt_tick,
};
use super::session_events::{
    apply_control_msg, handle_hedge_join_outcome, handle_worker_join_outcome, handle_worker_report,
};
use super::{
    ActorControlMsg, BBR_EVAL_INTERVAL_MS, ENDGAME_POLL_INTERVAL_MS, EngineContext,
    RATE_TICK_INTERVAL_MS, SLOW_START_WAVE1_DELAY_MS, SLOW_START_WAVE1_MIN_BYTES, SessionExit,
    WORKER_EVENT_CAPACITY,
};

pub(super) struct SessionArgs<'a> {
    pub(super) download: &'a mut Download,
    pub(super) base_req: &'a ResourceRequest,
    pub(super) initial_stream_opt: Option<Box<dyn ByteStream>>,
    pub(super) initial_metrics: TransportMetrics,
    pub(super) space_reservation: SpaceReservationId,
    pub(super) ctx: &'a EngineContext,
    pub(super) ctrl_rx: &'a mut mpsc::Receiver<ActorControlMsg>,
    pub(super) ctrl_closed: &'a mut bool,
    pub(super) snapshot_tx: &'a watch::Sender<Option<ProgressSnapshotDto>>,
    pub(super) shutdown_token: &'a CancellationToken,
    pub(super) trace_id: TraceId,
}

/// Mutable state owned exclusively by the `DownloadActor` transfer session coordinator.
pub(super) struct SessionState {
    pub(super) launch_phase: LaunchPhase,
    pub(super) worker_env: SharedWorkerEnv,
    pub(super) worker_joins: tokio::task::JoinSet<()>,
    /// Separate `JoinSet` for `End-Game` hedges so hedge panics never kill the download (`C2-016`).
    pub(super) hedge_joins: tokio::task::JoinSet<()>,
    next_worker_id: u16,
    pub(super) active_workers_set: BTreeSet<WorkerId>,
    pub(super) worker_cancels: BTreeMap<WorkerId, CancellationToken>,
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
        live_cfg: &AppConfig,
        sink: &Arc<dyn FileSink>,
        report_tx: mpsc::Sender<WorkerReport>,
    ) -> (Self, bool, bool) {
        let plan = compute_initial_concurrency(args.download, live_cfg, args.ctx);
        let has_proven_workers = plan.has_proven_workers;

        let dl = &args.download;
        let needs_offset_zero = dl.total_size().is_none()
            || dl
                .segments()
                .unassigned_gaps()
                .first()
                .is_some_and(|g| g.start() == 0);
        let preopened = args.initial_stream_opt.take();
        let initial_stream_opt = needs_offset_zero.then_some(preopened).flatten();

        let effective_prefetch_cap = match plan.hard_cap_active {
            Some(cap) => cap.min(plan.auto_scale_ceiling).max(1),
            None => plan.auto_scale_ceiling.saturating_mul(2).clamp(1, 32),
        };
        let worker_env = SharedWorkerEnv {
            req: args.base_req.clone(),
            byte_source: Arc::clone(&args.ctx.byte_source),
            sink: Arc::clone(sink),
            slab_port: args.ctx.sink_factory.slab_port(),
            write_permits: Arc::clone(&args.ctx.write_budget),
            shared_map: Arc::new(AsyncMutex::new(args.download.segments().clone())),
            work_notify: Arc::new(Notify::new()),
            report_tx,
            cancel: args.shutdown_token.child_token(),
            preopened_holder: Arc::new(AsyncMutex::new(initial_stream_opt)),
            first_stream_taken: Arc::new(AtomicBool::new(false)),
            probe_stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            session_live_bytes: Arc::new(AtomicU64::new(0)),
            worker_one_live_bytes: Arc::new(AtomicU64::new(0)),
            target_workers_atomic: Arc::new(AtomicU16::new(plan.effective_max_workers.max(1))),
            active_worker_count: Arc::new(AtomicU16::new(0)),
            active_prefetch_count: Arc::new(AtomicU16::new(0)),
            effective_hard_cap: Arc::new(AtomicU16::new(effective_prefetch_cap)),
            hard_cap_single_stream: Arc::new(AtomicBool::new(plan.hard_cap_active == Some(1))),
            active_hedges: Arc::new(SyncMutex::new(BTreeMap::new())),
            rate_limiter: Arc::clone(&args.ctx.rate_limiter),
            queue_id: Arc::new(RwLock::new(args.download.queue_id().clone())),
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
            hedge_joins: tokio::task::JoinSet::new(),
            next_worker_id: 1,
            active_workers_set: BTreeSet::new(),
            worker_cancels: BTreeMap::new(),
            workers_with_progress: BTreeSet::new(),
            transient_respawns: 0,
            peak_healthy_workers: 0,
            session_start_ms: args.ctx.clock.now_unix_ms(),
            scaling: ScalingState::new(plan, args.initial_metrics, start_ns),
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

    pub(super) fn alloc_worker_id(&mut self) -> WorkerId {
        let wid = WorkerId::new(self.next_worker_id);
        self.next_worker_id = self.next_worker_id.saturating_add(1);
        wid
    }

    pub(super) fn spawn_one_worker(&mut self) -> WorkerId {
        let wid = self.alloc_worker_id();
        let worker_cancel = self.worker_env.cancel.child_token();
        self.active_workers_set.insert(wid);
        self.worker_cancels.insert(wid, worker_cancel.clone());
        self.worker_env
            .active_worker_count
            .fetch_add(1, Ordering::AcqRel);
        let tracker = Arc::new(WorkerLiveTracker::default());
        self.scaling
            .worker_trackers
            .insert(wid, Arc::clone(&tracker));
        let env = self.worker_env.clone();
        self.worker_joins
            .spawn(run_worker_loop(wid, worker_cancel, tracker, env));
        wid
    }

    /// Removes `worker_id` from all tracking collections (`C2-023`) and decrements
    /// `active_worker_count` ONLY when the worker did NOT already claim a CAS retirement slot (`C2-021`).
    pub(super) fn remove_worker_tracking(&mut self, worker_id: WorkerId, retired_via_cas: bool) {
        let was_active = self.active_workers_set.remove(&worker_id);
        self.worker_cancels.remove(&worker_id);
        self.workers_with_progress.remove(&worker_id);
        if let Some(tracker) = self.scaling.worker_trackers.get(&worker_id) {
            tracker.flush_live_bytes(&self.worker_env.session_live_bytes);
        }
        self.scaling.remove_worker(worker_id);
        if was_active && !retired_via_cas {
            let _ = self.worker_env.active_worker_count.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |c| Some(c.saturating_sub(1)),
            );
        }
    }

    fn is_finished(&self, download: &Download) -> bool {
        download
            .total_size()
            .is_some_and(|total| download.segments().completed().is_complete(total))
            || (self.active_workers_set.is_empty() && self.scaling.active_hedges == 0)
    }
}

struct SessionTickers {
    checkpoint_poll: tokio::time::Interval,
    rate: tokio::time::Interval,
    bbr: tokio::time::Interval,
    endgame: tokio::time::Interval,
}

impl SessionTickers {
    async fn start() -> Self {
        let mut checkpoint_poll = tokio::time::interval(Duration::from_secs(1));
        checkpoint_poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
        checkpoint_poll.tick().await;

        let mut rate = tokio::time::interval(Duration::from_millis(RATE_TICK_INTERVAL_MS));
        rate.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut bbr = tokio::time::interval(Duration::from_millis(BBR_EVAL_INTERVAL_MS));
        bbr.set_missed_tick_behavior(MissedTickBehavior::Skip);
        bbr.tick().await;

        let mut endgame = tokio::time::interval(Duration::from_millis(ENDGAME_POLL_INTERVAL_MS));
        endgame.set_missed_tick_behavior(MissedTickBehavior::Skip);
        endgame.tick().await;

        Self {
            checkpoint_poll,
            rate,
            bbr,
            endgame,
        }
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
    // C2-032 (`W2-T14`): Non-range / unknown-size downloads restart from byte 0; truncate any
    // leftover `.vortex` bytes from prior interrupted attempts before streaming byte 0!
    if !args.download.supports_range() || args.download.total_size().is_none() {
        sink.truncate_to_zero(args.trace_id).await?;
        args.download.reset_missing_partial_progress();
    }

    let (report_tx, mut report_rx) = mpsc::channel::<WorkerReport>(WORKER_EVENT_CAPACITY);
    let ledger = sink_factory.space_ledger();
    // Subscribe & snapshot live config BEFORE spawning workers so zero `ConfigPort` updates can
    // slip between `SessionState::initialize` and the main `select!` loop (`C2-024`).
    let mut config_rx = args.ctx.config_rx.clone();
    let mut live_cfg = Arc::clone(&config_rx.borrow_and_update());
    let (mut state, needs_zero, has_proven) =
        SessionState::initialize(&mut args, &live_cfg, &sink, report_tx);
    launch_initial_workers(&mut state, args.download, needs_zero, has_proven).await;

    let mut cp_coord = CheckpointCoordinator::new(
        args.download.segments().completed().clone(),
        args.ctx.clock.monotonic_ns(),
    );
    let mut tickers = SessionTickers::start().await;

    run_session_event_loop(
        &mut args,
        &mut state,
        &sink,
        &ledger,
        &mut report_rx,
        &mut config_rx,
        &mut live_cfg,
        &mut cp_coord,
        &mut tickers,
    )
    .await;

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

#[allow(clippy::too_many_arguments)]
async fn run_session_event_loop(
    args: &mut SessionArgs<'_>,
    state: &mut SessionState,
    sink: &Arc<dyn FileSink>,
    ledger: &Arc<dyn vortex_application::VolumeSpaceLedger>,
    report_rx: &mut mpsc::Receiver<WorkerReport>,
    config_rx: &mut watch::Receiver<Arc<AppConfig>>,
    live_cfg: &mut Arc<AppConfig>,
    cp_coord: &mut CheckpointCoordinator,
    tickers: &mut SessionTickers,
) {
    loop {
        if state.is_finished(args.download) {
            break;
        }
        if args.shutdown_token.is_cancelled() {
            state.os_shutdown_triggered = true;
            state.worker_env.cancel.cancel();
            break;
        }
        maybe_launch_wave1_probe(state, args.download, args.ctx);

        // Fair `tokio::select!` (no `biased;` checkpoint starvation) + guarded `if !*args.ctrl_closed`
        // (`C2-015` / `W2-T08`) + live `ConfigPort` watch (`C2-024`) + isolated `hedge_joins` (`C2-016`).
        tokio::select! {
            () = args.shutdown_token.cancelled() => {
                state.os_shutdown_triggered = true;
                state.worker_env.cancel.cancel();
                break;
            }
            ctrl_opt = args.ctrl_rx.recv(), if !*args.ctrl_closed => {
                if handle_ctrl_recv(ctrl_opt, args.ctrl_closed, state, args.download, args.ctx).is_break() {
                    break;
                }
            }
            Ok(()) = config_rx.changed() => {
                *live_cfg = Arc::clone(&config_rx.borrow_and_update());
                apply_live_config_update(state, args.download, live_cfg).await;
            }
            Some(join_res) = state.worker_joins.join_next(), if !state.worker_joins.is_empty() => {
                if handle_worker_join_outcome(join_res, state, args.download.id(), args.trace_id).is_break() {
                    break;
                }
            }
            Some(hedge_res) = state.hedge_joins.join_next(), if !state.hedge_joins.is_empty() => {
                handle_hedge_join_outcome(hedge_res, state, args.download, args.trace_id);
            }
            rep_opt = report_rx.recv() => {
                let Some(rep) = rep_opt else { break; };
                if handle_worker_report(rep, state, args.download, ledger, args.space_reservation, live_cfg, args.ctx).await.is_break() {
                    break;
                }
            }
            _ = tickers.bbr.tick() => evaluate_bbr_tick(state, args.download, live_cfg, args.ctx),
            _ = tickers.endgame.tick() => evaluate_endgame_and_rtt_tick(state, args.download, args.ctx).await,
            _ = tickers.rate.tick() => publish_rate_snapshot(state, args.download, live_cfg, args.ctx, args.snapshot_tx).await,
            cp_join = cp_coord.next_join() => {
                if let Err(err) = cp_coord.finish_join(cp_join, args.ctx.clock.monotonic_ns(), args.trace_id) {
                    state.fatal_worker_err = Some(err);
                    state.worker_env.cancel.cancel();
                    break;
                }
            }
            _ = tickers.checkpoint_poll.tick() => cp_coord.maybe_spawn_paced(args.download, sink, live_cfg, args.ctx, args.trace_id),
        }
    }
}

fn handle_ctrl_recv(
    ctrl_opt: Option<ActorControlMsg>,
    ctrl_closed: &mut bool,
    state: &mut SessionState,
    download: &mut Download,
    ctx: &EngineContext,
) -> std::ops::ControlFlow<()> {
    if let Some(ctrl) = ctrl_opt {
        apply_control_msg(state, download, ctx.clock.now_unix_ms(), ctrl)
    } else {
        *ctrl_closed = true;
        state.os_shutdown_triggered = true;
        state.worker_env.cancel.cancel();
        std::ops::ControlFlow::Break(())
    }
}

async fn launch_initial_workers(
    state: &mut SessionState,
    download: &Download,
    needs_offset_zero: bool,
    has_proven_workers: bool,
) {
    // C2-023 (`W2-R3-09`): ALWAYS reserve Worker #1's byte-0 lease synchronously BEFORE spawning
    // ANY parallel or Wave-2 workers so buffered probe bytes are NEVER overlapped or re-fetched!
    if state.scaling.effective_max_workers >= 1 && download.supports_range() && needs_offset_zero {
        let mut map = state.worker_env.shared_map.lock().await;
        let raw_span = compute_chunk_lease_bytes_for_protocol(
            1_048_576.0,
            state.scaling.saw_http2,
            WorkerId::new(1),
            true,
            download.total_size(),
        );
        let w1_span = vortex_domain::clamp_lease_span_to_ceiling(
            raw_span,
            state.worker_env.req.max_chunk_lease_bytes,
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

    state.launch_phase = if state.scaling.effective_max_workers == 0 {
        LaunchPhase::FullLaunched
    } else if state.scaling.effective_max_workers == 1 {
        let _ = state.spawn_one_worker();
        LaunchPhase::FullLaunched
    } else if has_proven_workers && state.scaling.hard_cap_active.is_none() {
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

async fn publish_rate_snapshot(
    state: &mut SessionState,
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
) {
    let env = &state.worker_env;
    // Flush any sub-64KiB local worker deltas before sampling `10 Hz` telemetry (`C2-026`)!
    for tracker in state.scaling.worker_trackers.values() {
        tracker.flush_live_bytes(&env.session_live_bytes);
    }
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
