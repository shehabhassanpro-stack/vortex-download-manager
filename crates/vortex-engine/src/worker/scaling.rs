//! Lock-free worker live telemetry, initial concurrency planning, `BBRv3/Gradient2 + AIMD`
//! auto-scaler, non-fatal host step-down, live `500ms` RTT aggregation, Slow-Edge IP Quarantine,
//! and `End-Game Mode` hedged racing (`P1.7-T06`, `P1.7-T07`, `P1.8-T08`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use bytes::BytesMut;
use vortex_application::{AppConfig, TransportMetrics};
use vortex_domain::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, ByteRange, ConcurrencyDecision,
    ConcurrencyObservation, Download, RttEwma, StepDownReason, WorkerId, extract_url_host,
    worth_hedging,
};
use vortex_error::ErrorCode;

use super::io_pipeline::{flush_coalesced_slab, read_chunk_paced};
use super::session::{LaunchPhase, SessionState, SharedWorkerEnv, WorkerReport};
use super::{
    EngineContext, MAX_CONCURRENT_HEDGES, SLOW_EDGE_MIN_MEDIAN_BPS, SLOW_EDGE_SPEED_RATIO,
    SLOW_EDGE_SUSTAINED_MS, WORKER_COALESCE_BYTES,
};

/// Lock-free per-worker live telemetry used by `End-Game` straggler detection, live `500ms`
/// `WSAIoctl` RTT aggregation, and Slow-Edge IP Quarantine (`P1.7-T07`, `P1.8-T08`).
#[derive(Debug, Default)]
pub(super) struct WorkerLiveTracker {
    cursor: AtomicU64,
    lease_end: AtomicU64,
    lease_bytes: AtomicU64,
    lease_start_ms: AtomicI64,
    latest_rtt_us: AtomicU64,
    min_rtt_us: AtomicU64,
}

impl WorkerLiveTracker {
    pub(super) fn reset_lease(&self, start: u64, end: u64, now_ms: i64) {
        self.cursor.store(start, Ordering::Release);
        self.lease_end.store(end, Ordering::Release);
        self.lease_bytes.store(0, Ordering::Release);
        self.lease_start_ms.store(now_ms, Ordering::Release);
    }

    pub(super) fn record_rx(&self, bytes: u64) {
        self.lease_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn advance_cursor(&self, new_cursor: u64) {
        self.cursor.store(new_cursor, Ordering::Release);
    }

    pub(super) fn clear_lease(&self) {
        self.lease_end.store(0, Ordering::Release);
    }

    pub(super) fn record_rtt(&self, rtt_us: Option<u64>, min_rtt_us: Option<u64>) {
        if let Some(r) = rtt_us.filter(|&v| v > 0) {
            self.latest_rtt_us.store(r, Ordering::Release);
        }
        if let Some(m) = min_rtt_us.filter(|&v| v > 0) {
            let prev = self.min_rtt_us.load(Ordering::Acquire);
            if prev == 0 || m < prev {
                self.min_rtt_us.store(m, Ordering::Release);
            }
        }
    }

    pub(super) fn rtt_snapshot(&self) -> (Option<u64>, Option<u64>) {
        let cur = self.latest_rtt_us.load(Ordering::Acquire);
        let min_v = self.min_rtt_us.load(Ordering::Acquire);
        ((cur > 0).then_some(cur), (min_v > 0).then_some(min_v))
    }

    /// Returns `(cursor, lease_end, live_speed_bps)` if the worker currently has an active lease.
    #[allow(clippy::cast_precision_loss)]
    pub(super) fn snapshot(&self, now_ms: i64) -> Option<(u64, u64, f64)> {
        let end = self.lease_end.load(Ordering::Acquire);
        let cur = self.cursor.load(Ordering::Acquire);
        if end == 0 || cur >= end {
            return None;
        }
        let start_ms = self.lease_start_ms.load(Ordering::Acquire);
        let elapsed_ms = now_ms.saturating_sub(start_ms).max(1);
        let rx = self.lease_bytes.load(Ordering::Relaxed);
        let speed_bps = (rx as f64) / (elapsed_ms as f64 / 1_000.0);
        Some((cur, end, speed_bps))
    }
}

/// Initial concurrency target & cached host-profile state computed before launching workers.
pub(super) struct ConcurrencyPlan {
    pub(super) origin_host: String,
    pub(super) auto_scale_ceiling: u16,
    pub(super) hard_cap_active: Option<u16>,
    pub(super) has_proven_workers: bool,
    pub(super) effective_max_workers: u16,
}

/// Cohesive concurrency, RTT, slow-edge, and `End-Game` hedging state owned by [`SessionState`].
pub(super) struct ScalingState {
    pub(super) origin_host: String,
    pub(super) auto_scale_ceiling: u16,
    pub(super) hard_cap_active: Option<u16>,
    pub(super) effective_max_workers: u16,
    pub(super) step_down_locked: bool,
    pub(super) saw_http2: bool,
    pub(super) rtt_ewma: RttEwma,
    pub(super) latest_rtt_us: Option<u64>,
    pub(super) min_rtt_us: Option<u64>,
    pub(super) interval_rate_limited: bool,
    pub(super) concurrency_ctrl: AdaptiveConcurrencyController,
    pub(super) worker_trackers: BTreeMap<WorkerId, Arc<WorkerLiveTracker>>,
    pub(super) worker_speeds: BTreeMap<WorkerId, f64>,
    pub(super) worker_ips: BTreeMap<WorkerId, IpAddr>,
    pub(super) slow_worker_since: BTreeMap<WorkerId, i64>,
    pub(super) quarantined_worker_ips: BTreeSet<IpAddr>,
    pub(super) hedged_victims: BTreeSet<WorkerId>,
    pub(super) active_hedges: usize,
}

impl ScalingState {
    pub(super) fn new(plan: ConcurrencyPlan, initial_metrics: TransportMetrics) -> Self {
        let mut rtt_ewma = RttEwma::default();
        if let Some(init_rtt) = initial_metrics.rtt_us {
            let _ = rtt_ewma.observe(init_rtt);
        }
        let concurrency_ctrl = AdaptiveConcurrencyController::new(
            plan.effective_max_workers.max(1),
            AdaptiveConcurrencyConfig {
                min_workers: 1,
                max_workers: plan.auto_scale_ceiling.max(1),
                ..AdaptiveConcurrencyConfig::default()
            },
        );
        Self {
            origin_host: plan.origin_host,
            auto_scale_ceiling: plan.auto_scale_ceiling,
            hard_cap_active: plan.hard_cap_active,
            effective_max_workers: plan.effective_max_workers,
            step_down_locked: false,
            saw_http2: initial_metrics.is_http2,
            rtt_ewma,
            latest_rtt_us: initial_metrics.rtt_us,
            min_rtt_us: initial_metrics.min_rtt_us.or(initial_metrics.rtt_us),
            interval_rate_limited: false,
            concurrency_ctrl,
            worker_trackers: BTreeMap::new(),
            worker_speeds: BTreeMap::new(),
            worker_ips: BTreeMap::new(),
            slow_worker_since: BTreeMap::new(),
            quarantined_worker_ips: BTreeSet::new(),
            hedged_victims: BTreeSet::new(),
            active_hedges: 0,
        }
    }

    pub(super) fn remove_worker(&mut self, worker_id: WorkerId) {
        self.worker_trackers.remove(&worker_id);
        self.worker_ips.remove(&worker_id);
        self.slow_worker_since.remove(&worker_id);
    }

    pub(super) fn record_rtt(&mut self, sample_rtt: Option<u64>, sample_min: Option<u64>) {
        update_rtt_bounds(
            &mut self.latest_rtt_us,
            &mut self.min_rtt_us,
            &mut self.rtt_ewma,
            sample_rtt,
            sample_min,
        );
    }
}

/// Computes initial target concurrency, hard ceiling (`<= 32`), and `SmartHostProfileCache` state (`P1.7-T06`).
pub(super) fn compute_initial_concurrency(
    download: &Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
) -> ConcurrencyPlan {
    let origin_host = extract_url_host(download.resource().effective_url()).unwrap_or_default();
    let max_by_size: u16 = match (download.supports_range(), download.total_size()) {
        (_, Some(0)) => 0,
        (true, Some(sz)) if sz > 0 => u16::try_from((sz / (1024 * 1024)).clamp(1, 32)).unwrap_or(1),
        _ => 1,
    };
    let user_initial_workers = u16::from(cfg.max_connections_per_download).min(max_by_size);
    let auto_scale_ceiling: u16 = if cfg.auto_scale_connections && download.supports_range() {
        max_by_size.min(32)
    } else {
        user_initial_workers
    };

    let mut hard_cap_active: Option<u16> = if origin_host.is_empty() || max_by_size <= 1 {
        None
    } else {
        ctx.host_capabilities.hard_cap(&origin_host)
    };
    let proven_workers: Option<u16> = if origin_host.is_empty() || !download.supports_range() {
        None
    } else {
        ctx.host_capabilities.proven_concurrency(&origin_host)
    };

    let effective_max_workers: u16 = if max_by_size == 0 {
        0
    } else if !download.supports_range() || max_by_size == 1 {
        1
    } else if let Some(cap) = hard_cap_active {
        if let Some(probe_cap) = ctx
            .host_capabilities
            .try_claim_half_open_probe(&origin_host)
        {
            hard_cap_active = None;
            probe_cap.min(auto_scale_ceiling).max(1)
        } else {
            user_initial_workers.min(cap).max(1)
        }
    } else if let Some(proven) = proven_workers {
        proven
            .max(user_initial_workers)
            .min(auto_scale_ceiling)
            .max(1)
    } else {
        user_initial_workers.max(1)
    };

    ConcurrencyPlan {
        origin_host,
        auto_scale_ceiling,
        hard_cap_active,
        has_proven_workers: proven_workers.is_some(),
        effective_max_workers,
    }
}

/// Applies non-fatal concurrency step-down on explicit `403`/`429`/`503` rejection & caches `hard_cap`
/// (`Host-Resilience Spec` §2.2 / `P1.6-T04` / `P1.7-T06`).
pub(super) fn apply_concurrency_step_down(
    state: &mut SessionState,
    worker_id: WorkerId,
    error_code: ErrorCode,
    ctx: &EngineContext,
) {
    let sc = &mut state.scaling;
    let env = &state.worker_env;
    if error_code == ErrorCode::NetRateLimited {
        sc.interval_rate_limited = true;
    }
    sc.step_down_locked = true;
    state.launch_phase = LaunchPhase::FullLaunched;
    let surviving = u16::try_from(state.active_workers_set.len())
        .unwrap_or(1)
        .max(1);
    let safe_cap = if error_code == ErrorCode::NetRateLimited && surviving > 2 {
        (surviving / 2).max(1)
    } else {
        surviving
    };
    sc.effective_max_workers = sc.effective_max_workers.min(safe_cap).max(1);
    sc.hard_cap_active = Some(sc.effective_max_workers);
    env.target_workers_atomic
        .store(sc.effective_max_workers, Ordering::Release);
    if !sc.origin_host.is_empty() {
        ctx.host_capabilities
            .record_concurrency_cap(&sc.origin_host, sc.effective_max_workers);
    }
    if sc.effective_max_workers <= 1 {
        env.hard_cap_single_stream.store(true, Ordering::Release);
    }
    tracing::info!(
        error_code = %ErrorCode::ResConcurrencyCapped,
        worker_id = worker_id.get(),
        original_code = %error_code,
        new_max_workers = sc.effective_max_workers,
        host = %sc.origin_host,
        "Non-fatal concurrency step-down applied; reclaimed aborted lease and continuing seamlessly"
    );
}

/// Evaluates one periodic `BBRv3 PROBE_CRUISE / Gradient2 + AIMD` concurrency tick (`1.5s`).
pub(super) fn evaluate_bbr_tick(
    state: &mut SessionState,
    download: &Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
) {
    if !download.supports_range()
        || download.total_size().is_none()
        || state.launch_phase != LaunchPhase::FullLaunched
        || state.scaling.step_down_locked
        || state.scaling.effective_max_workers < 1
    {
        return;
    }

    let active_cnt = u16::try_from(state.active_workers_set.len()).unwrap_or(1);
    let smoothed_throughput = if state.sliding_speed.is_initialized() {
        state.sliding_speed.bytes_per_sec()
    } else {
        state.ewma.speed_fast_bps()
    };
    let env = &state.worker_env;
    let sc = &mut state.scaling;
    let user_throttled = env
        .rate_limiter
        .is_throttled(download.queue_id(), download.id());
    let obs = ConcurrencyObservation {
        active_workers: active_cnt,
        throughput_bps: smoothed_throughput,
        rtt_us: sc.rtt_ewma.current_us().or(sc.latest_rtt_us),
        min_rtt_us: sc.min_rtt_us,
        rate_limited: sc.interval_rate_limited,
        hard_cap: sc.hard_cap_active,
        auto_scale_enabled: cfg.auto_scale_connections,
        user_throttled,
    };
    sc.interval_rate_limited = false;

    match sc.concurrency_ctrl.evaluate(obs) {
        ConcurrencyDecision::ScaleUp {
            target_workers,
            utility,
            gradient,
        } => {
            let bounded = target_workers.min(sc.auto_scale_ceiling);
            if bounded > sc.effective_max_workers {
                let to_add = bounded.saturating_sub(sc.effective_max_workers);
                sc.effective_max_workers = bounded;
                env.target_workers_atomic.store(bounded, Ordering::Release);
                tracing::info!(
                    new_target = bounded, utility, gradient, host = %sc.origin_host,
                    "BBRv3/Gradient2 scaled concurrency up cleanly"
                );
                for _ in 0..to_add {
                    let _ = state.spawn_one_worker();
                }
            }
        }
        ConcurrencyDecision::StepDown {
            target_workers,
            reason,
        } => {
            if reason == StepDownReason::ProbeSaturationRollback {
                ctx.bbr_saturation_rollbacks.fetch_add(1, Ordering::Relaxed);
            }
            let bounded = target_workers.max(1);
            if bounded < sc.effective_max_workers {
                sc.effective_max_workers = bounded;
                env.target_workers_atomic.store(bounded, Ordering::Release);
                tracing::info!(
                    new_target = bounded, ?reason, host = %sc.origin_host,
                    "BBRv3/Gradient2 stepped concurrency down cleanly"
                );
            }
        }
        ConcurrencyDecision::Hold { .. } => {}
    }
}

/// Evaluates the periodic `500ms` tick: kernel RTT aggregation, Slow-Edge IP Quarantine, and `End-Game Mode`.
pub(super) fn evaluate_endgame_and_rtt_tick(
    state: &mut SessionState,
    download: &Download,
    ctx: &EngineContext,
) {
    let now_ms = ctx.clock.now_unix_ms();
    aggregate_live_worker_rtts(&mut state.scaling);
    let median_bps = compute_live_peer_median(&state.scaling, now_ms);
    evaluate_slow_edge_quarantine(state, ctx, now_ms, median_bps);
    evaluate_endgame_hedging(state, download, now_ms, median_bps);
}

fn aggregate_live_worker_rtts(sc: &mut ScalingState) {
    let mut rtt_samples: Vec<u64> = Vec::with_capacity(sc.worker_trackers.len());
    for tracker in sc.worker_trackers.values() {
        let (w_rtt, w_min) = tracker.rtt_snapshot();
        if let Some(r) = w_rtt {
            rtt_samples.push(r);
        }
        if let Some(m) = w_min {
            sc.min_rtt_us = Some(sc.min_rtt_us.map_or(m, |cur| cur.min(m)));
        }
    }
    if !rtt_samples.is_empty() {
        rtt_samples.sort_unstable();
        if let Some(&med_rtt) = rtt_samples.get(rtt_samples.len() / 2) {
            sc.record_rtt(Some(med_rtt), None);
        }
    }
}

fn compute_live_peer_median(sc: &ScalingState, now_ms: i64) -> f64 {
    let mut live_peer_speeds: Vec<f64> = Vec::with_capacity(sc.worker_trackers.len());
    for tracker in sc.worker_trackers.values() {
        if let Some((_, _, live_s)) = tracker.snapshot(now_ms)
            && live_s.is_finite()
            && live_s > 0.0
        {
            live_peer_speeds.push(live_s);
        }
    }
    if live_peer_speeds.len() >= 2 {
        live_peer_speeds.sort_by(f64::total_cmp);
        live_peer_speeds
            .get(live_peer_speeds.len() / 2)
            .copied()
            .unwrap_or(0.0)
            .max(compute_median_speed(&sc.worker_speeds))
    } else {
        compute_median_speed(&sc.worker_speeds)
    }
}

fn evaluate_slow_edge_quarantine(
    state: &mut SessionState,
    ctx: &EngineContext,
    now_ms: i64,
    median_bps: f64,
) {
    let env = &state.worker_env;
    let qid = env.current_queue_id();
    if env.rate_limiter.is_throttled(&qid, env.download_id) {
        state.scaling.slow_worker_since.clear();
        return;
    }
    let sc = &mut state.scaling;
    if state.active_workers_set.len() < 3
        || sc.hard_cap_active == Some(1)
        || median_bps < SLOW_EDGE_MIN_MEDIAN_BPS
    {
        return;
    }

    let slow_threshold = median_bps * SLOW_EDGE_SPEED_RATIO;
    for (&vid, tracker) in &sc.worker_trackers {
        let Some((_, _, live_speed)) = tracker.snapshot(now_ms) else {
            sc.slow_worker_since.remove(&vid);
            continue;
        };
        let eff_speed = sc
            .worker_speeds
            .get(&vid)
            .copied()
            .map_or(live_speed, |hist| hist.min(live_speed.max(1.0)));
        if eff_speed < slow_threshold {
            let since = *sc.slow_worker_since.entry(vid).or_insert(now_ms);
            if now_ms.saturating_sub(since) >= SLOW_EDGE_SUSTAINED_MS
                && let Some(&ip) = sc.worker_ips.get(&vid)
                && sc.quarantined_worker_ips.insert(ip)
            {
                ctx.byte_source.report_slow_peer(ip);
                tracing::info!(
                    worker_id = vid.get(),
                    slow_ip = %ip,
                    worker_speed_bps = eff_speed,
                    median_speed_bps = median_bps,
                    "Quarantined degraded CDN Edge IP for 60s (P1.8-T08)"
                );
            }
        } else {
            sc.slow_worker_since.remove(&vid);
        }
    }
}

fn evaluate_endgame_hedging(
    state: &mut SessionState,
    download: &Download,
    now_ms: i64,
    median_bps: f64,
) {
    let sc = &mut state.scaling;
    if !download.supports_range()
        || sc.hard_cap_active == Some(1)
        || sc.effective_max_workers < 2
        || sc.active_hedges >= MAX_CONCURRENT_HEDGES
    {
        return;
    }
    let Some(total) = download.total_size() else {
        return;
    };

    let total_rem = total.saturating_sub(download.downloaded_bytes());
    #[allow(clippy::cast_precision_loss)]
    let rtt_secs = sc
        .rtt_ewma
        .current_us()
        .or(sc.latest_rtt_us)
        .map_or(0.05, |us| (us as f64) / 1_000_000.0);

    for (&vid, tracker) in &sc.worker_trackers {
        if sc.active_hedges >= MAX_CONCURRENT_HEDGES || sc.hedged_victims.contains(&vid) {
            continue;
        }
        let Some((cur, lease_end, live_speed)) = tracker.snapshot(now_ms) else {
            continue;
        };
        let worker_rem = lease_end.saturating_sub(cur);
        let effective_speed = sc
            .worker_speeds
            .get(&vid)
            .copied()
            .map_or(live_speed, |hist| hist.min(live_speed.max(1.0)));

        if worth_hedging(
            total,
            total_rem,
            worker_rem,
            effective_speed,
            median_bps,
            rtt_secs,
            sc.hard_cap_active,
        ) && let Some(race_range) = ByteRange::try_new(cur, lease_end)
        {
            sc.hedged_victims.insert(vid);
            sc.active_hedges += 1;
            let h_env = state.worker_env.clone();
            tracing::info!(
                victim_worker = vid.get(),
                start = race_range.start(),
                end = race_range.end(),
                worker_speed_bps = effective_speed,
                median_speed_bps = median_bps,
                "End-Game Mode: launching hedged request to rescue slow tail straggler"
            );
            state.worker_joins.spawn(async move {
                run_hedged_race_worker(vid, race_range, h_env).await;
            });
        }
    }
}

pub(super) fn update_rtt_bounds(
    latest_rtt_us: &mut Option<u64>,
    min_rtt_us: &mut Option<u64>,
    rtt_ewma: &mut RttEwma,
    sample_rtt: Option<u64>,
    sample_min: Option<u64>,
) {
    if let Some(r) = sample_rtt.filter(|&v| v > 0) {
        *latest_rtt_us = rtt_ewma.observe(r).or(Some(r));
        *min_rtt_us = Some(min_rtt_us.map_or(r, |cur| cur.min(r)));
    }
    if let Some(m) = sample_min.filter(|&v| v > 0) {
        *min_rtt_us = Some(min_rtt_us.map_or(m, |cur| cur.min(m)));
    }
}

pub(super) fn compute_median_speed(worker_speeds: &BTreeMap<WorkerId, f64>) -> f64 {
    let mut vals: Vec<f64> = worker_speeds
        .values()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    vals.get(vals.len() / 2).copied().unwrap_or(0.0)
}

/// Runs an `End-Game Mode` hedged request racing on a slow straggler's remaining range (`P1.7-T07`).
pub(super) async fn run_hedged_race_worker(
    victim_id: WorkerId,
    race_range: ByteRange,
    env: SharedWorkerEnv,
) {
    let send_done = |succeeded: bool| {
        let tx = env.report_tx.clone();
        async move {
            let msg = WorkerReport::HedgeFinished {
                victim_id,
                succeeded,
            };
            let _ = tx.send(msg).await;
        }
    };

    let open_res = tokio::select! {
        biased;
        () = env.cancel.cancelled() => { send_done(false).await; return; }
        r = env.byte_source.open_range(&env.req, race_range) => r,
    };
    let Ok((mut stream, _metrics)) = open_res else {
        send_done(false).await;
        return;
    };

    let mut coalesced = BytesMut::with_capacity(WORKER_COALESCE_BYTES);
    let (mut cursor, mut slab_start, end) =
        (race_range.start(), race_range.start(), race_range.end());
    let (t0, mut last_chunk_len) = (Instant::now(), 16_384_u64);

    while cursor < end {
        let rem = Some(end.saturating_sub(cursor));
        let Some(chunk_res) =
            read_chunk_paced(stream.as_mut(), &mut last_chunk_len, rem, &env).await
        else {
            send_done(false).await;
            return;
        };
        let Ok(Some(mut chunk)) = chunk_res else {
            if !coalesced.is_empty() {
                let _ =
                    flush_coalesced_slab(victim_id, slab_start, &mut coalesced, 0.0, true, &env)
                        .await;
            }
            send_done(cursor >= end).await;
            return;
        };
        if chunk.is_empty() {
            continue;
        }
        let max_take = usize::try_from(end - cursor).unwrap_or(usize::MAX);
        if chunk.len() > max_take {
            chunk = chunk.slice(..max_take);
        }
        let len = chunk.len() as u64;
        env.session_live_bytes.fetch_add(len, Ordering::Relaxed);
        if coalesced.is_empty() {
            slab_start = cursor;
        }
        coalesced.extend_from_slice(&chunk);
        cursor = cursor.saturating_add(len);

        if cursor >= end || coalesced.len() >= WORKER_COALESCE_BYTES {
            #[allow(clippy::cast_precision_loss)]
            let spd = (cursor.saturating_sub(race_range.start()) as f64)
                / t0.elapsed().as_secs_f64().max(0.001);
            if flush_coalesced_slab(victim_id, slab_start, &mut coalesced, spd, true, &env)
                .await
                .is_err()
            {
                send_done(false).await;
                return;
            }
            slab_start = cursor;
        }
    }

    send_done(true).await;
}
