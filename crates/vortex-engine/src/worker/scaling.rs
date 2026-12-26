//! Initial concurrency planning, `BBRv3/Gradient2 + AIMD` atomic CAS auto-scaler (`C2-021`),
//! Half-Open probe ceiling & live `ConfigPort` watch (`C2-024`), `60s` `WindowedMinFilter` live
//! RTT aggregation, and multi-IP Slow-Edge quarantine (`C2-025`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use vortex_application::{AppConfig, TransportMetrics};
use vortex_domain::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, ConcurrencyDecision,
    ConcurrencyObservation, Download, OriginKey, RttEwma, StepDownReason, WindowedMinFilter,
    WorkerId, extract_url_host,
};
use vortex_error::ErrorCode;

use super::EngineContext;
use super::adaptation::evaluate_slow_edge_quarantine;
use super::endgame::evaluate_endgame_hedging;
use super::env::LaunchPhase;
use super::session::SessionState;
pub(super) use super::tracker::{WorkerLiveTracker, compute_median_speed, update_rtt_bounds};

/// Minimum remaining bytes (`2 MiB`) required to justify replenishing a dropped worker deficit.
const DEFICIT_REPLENISH_MIN_BYTES: u64 = 2 * 1024 * 1024;

/// Initial concurrency target & cached host-profile state computed before launching workers.
pub(super) struct ConcurrencyPlan {
    pub(super) origin_host: String,
    pub(super) origin_scheme: String,
    pub(super) max_by_size: u16,
    pub(super) user_max_connections: u16,
    pub(super) auto_scale_ceiling: u16,
    pub(super) hard_cap_active: Option<u16>,
    pub(super) has_proven_workers: bool,
    pub(super) effective_max_workers: u16,
}

/// Cohesive concurrency, RTT, slow-edge, and `End-Game` hedging state owned by [`SessionState`].
pub(super) struct ScalingState {
    pub(super) origin_host: String,
    pub(super) origin_scheme: String,
    pub(super) max_by_size: u16,
    pub(super) user_max_connections: u16,
    pub(super) auto_scale_ceiling: u16,
    pub(super) hard_cap_active: Option<u16>,
    pub(super) effective_max_workers: u16,
    pub(super) step_down_locked: bool,
    pub(super) saw_http2: bool,
    pub(super) rtt_ewma: RttEwma,
    pub(super) rtt_min_filter: WindowedMinFilter,
    pub(super) latest_rtt_us: Option<u64>,
    pub(super) interval_rate_limited: bool,
    pub(super) concurrency_ctrl: AdaptiveConcurrencyController,
    pub(super) worker_trackers: BTreeMap<WorkerId, Arc<WorkerLiveTracker>>,
    pub(super) worker_speeds: BTreeMap<WorkerId, f64>,
    pub(super) recent_peer_median_bps: f64,
    pub(super) worker_ips: BTreeMap<WorkerId, IpAddr>,
    pub(super) observed_distinct_ips: BTreeSet<IpAddr>,
    pub(super) slow_worker_since_mono_ns: BTreeMap<WorkerId, u64>,
    pub(super) quarantined_edges: BTreeMap<IpAddr, u64>,
    pub(super) hedged_victims: BTreeSet<WorkerId>,
    pub(super) hedge_task_victims: HashMap<tokio::task::Id, WorkerId>,
    pub(super) active_hedges: usize,
}

impl ScalingState {
    pub(super) fn new(
        plan: ConcurrencyPlan,
        initial_metrics: TransportMetrics,
        start_mono_ns: u64,
    ) -> Self {
        let mut rtt_ewma = RttEwma::default();
        let mut rtt_min_filter = WindowedMinFilter::default();
        let mut latest_rtt_us = None;
        update_rtt_bounds(
            &mut latest_rtt_us,
            &mut rtt_min_filter,
            &mut rtt_ewma,
            initial_metrics.rtt_us,
            initial_metrics.min_rtt_us,
            start_mono_ns,
        );
        let mut observed_distinct_ips = BTreeSet::new();
        if let Some(ip) = initial_metrics.remote_ip {
            observed_distinct_ips.insert(ip);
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
            origin_scheme: plan.origin_scheme,
            max_by_size: plan.max_by_size,
            user_max_connections: plan.user_max_connections,
            auto_scale_ceiling: plan.auto_scale_ceiling,
            hard_cap_active: plan.hard_cap_active,
            effective_max_workers: plan.effective_max_workers,
            step_down_locked: false,
            saw_http2: initial_metrics.is_http2,
            rtt_ewma,
            rtt_min_filter,
            latest_rtt_us,
            interval_rate_limited: false,
            concurrency_ctrl,
            worker_trackers: BTreeMap::new(),
            worker_speeds: BTreeMap::new(),
            recent_peer_median_bps: 0.0,
            worker_ips: BTreeMap::new(),
            observed_distinct_ips,
            slow_worker_since_mono_ns: BTreeMap::new(),
            quarantined_edges: BTreeMap::new(),
            hedged_victims: BTreeSet::new(),
            hedge_task_victims: HashMap::new(),
            active_hedges: 0,
        }
    }

    /// Removes ALL per-worker map entries on worker exit (`C2-023`) while retaining the `O(1)`
    /// `recent_peer_median_bps` scalar so tail End-Game hedging retains peer speed context.
    pub(super) fn remove_worker(&mut self, worker_id: WorkerId) {
        if let Some(spd) = self.worker_speeds.remove(&worker_id)
            && spd.is_finite()
            && spd > 0.0
        {
            self.record_peer_speed_baseline(spd);
        }
        self.worker_trackers.remove(&worker_id);
        self.worker_ips.remove(&worker_id);
        self.slow_worker_since_mono_ns.remove(&worker_id);
    }

    pub(super) fn record_peer_speed_baseline(&mut self, speed_bps: f64) {
        if !speed_bps.is_finite() || speed_bps <= 0.0 {
            return;
        }
        if self.recent_peer_median_bps <= 0.0 {
            self.recent_peer_median_bps = speed_bps;
        } else {
            self.recent_peer_median_bps = 0.5 * self.recent_peer_median_bps + 0.5 * speed_bps;
        }
    }

    pub(super) fn record_rtt(
        &mut self,
        sample_rtt: Option<u64>,
        sample_min: Option<u64>,
        now_mono_ns: u64,
    ) {
        update_rtt_bounds(
            &mut self.latest_rtt_us,
            &mut self.rtt_min_filter,
            &mut self.rtt_ewma,
            sample_rtt,
            sample_min,
            now_mono_ns,
        );
    }

    pub(super) fn effective_hard_cap(&self) -> u16 {
        let cap = self
            .hard_cap_active
            .map_or(self.auto_scale_ceiling, |c| c.min(self.auto_scale_ceiling));
        cap.max(1)
    }

    /// Stream concurrency ceiling governing `active_workers + active_prefetches` (`C2-037`).
    ///
    /// When a host has an enforced concurrency cap (`hard_cap_active = Some(cap)`), prefetching
    /// MUST NEVER push `active_workers + active_prefetches` past `cap`. On uncapped HTTP/2 hosts
    /// (`hard_cap_active = None`), each worker may overlap 1 multiplexed lookahead stream (up to `32`).
    pub(super) fn effective_prefetch_stream_cap(&self) -> u16 {
        match self.hard_cap_active {
            Some(cap) => cap.min(self.auto_scale_ceiling).max(1),
            None => self.auto_scale_ceiling.saturating_mul(2).clamp(1, 32),
        }
    }
}

/// Atomically claims one retirement slot when `active_worker_count > target_workers_atomic` (`C2-021`).
///
/// Guarantees that if `N` workers finish leases simultaneously when desired drops `16 -> 15`,
/// strictly `1` worker succeeds (`16 -> 15`) and the remaining `15` stay active (zero `16 -> 1` collapse!).
pub(super) fn try_claim_retirement_slot(
    active_worker_count: &AtomicU16,
    target_workers_atomic: &AtomicU16,
) -> bool {
    active_worker_count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let desired = target_workers_atomic.load(Ordering::Acquire).max(1);
            (cur > desired).then_some(cur.saturating_sub(1))
        })
        .is_ok()
}

/// Computes initial target concurrency, hard ceiling (`<= 32`), canonical `(scheme, host, port)`
/// origin key, and `SmartHostProfileCache` Half-Open probe state bounded strictly by
/// `cfg.max_connections_per_download` (`C2-024` / `W2-R3-10`).
pub(super) fn compute_initial_concurrency(
    download: &Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
) -> ConcurrencyPlan {
    let effective_url = download.resource().effective_url();
    let origin_scheme = extract_url_scheme(effective_url);
    let origin_host = OriginKey::from_url(effective_url)
        .map(String::from)
        .or_else(|| extract_url_host(effective_url))
        .unwrap_or_default();

    let max_by_size: u16 = match (download.supports_range(), download.total_size()) {
        (_, Some(0)) => 0,
        (true, Some(sz)) if sz > 0 => u16::try_from((sz / (1024 * 1024)).clamp(1, 32)).unwrap_or(1),
        _ => 1,
    };
    let user_max_connections = u16::from(cfg.max_connections_per_download).clamp(1, 32);
    let user_initial_workers = user_max_connections.min(max_by_size);
    let auto_scale_ceiling: u16 = if cfg.auto_scale_connections && download.supports_range() {
        max_by_size.min(32)
    } else {
        user_initial_workers
    };

    let hard_cap_active: Option<u16> = if origin_host.is_empty() || max_by_size <= 1 {
        None
    } else {
        ctx.host_capabilities.hard_cap(&origin_host)
    };
    let proven_workers: Option<u16> = if origin_host.is_empty() || !download.supports_range() {
        None
    } else {
        ctx.host_capabilities.proven_concurrency(&origin_host)
    };

    let (effective_max_workers, auto_scale_ceiling, hard_cap_active) = resolve_initial_worker_cap(
        download.supports_range(),
        &origin_host,
        max_by_size,
        user_max_connections,
        user_initial_workers,
        auto_scale_ceiling,
        hard_cap_active,
        proven_workers,
        ctx,
    );

    ConcurrencyPlan {
        origin_host,
        origin_scheme,
        max_by_size,
        user_max_connections,
        auto_scale_ceiling,
        hard_cap_active,
        has_proven_workers: proven_workers.is_some(),
        effective_max_workers,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_initial_worker_cap(
    supports_range: bool,
    origin_host: &str,
    max_by_size: u16,
    user_max_connections: u16,
    user_initial_workers: u16,
    mut auto_scale_ceiling: u16,
    mut hard_cap_active: Option<u16>,
    proven_workers: Option<u16>,
    ctx: &EngineContext,
) -> (u16, u16, Option<u16>) {
    let effective = if max_by_size == 0 {
        0
    } else if !supports_range || max_by_size == 1 {
        1
    } else if let Some(cap) = hard_cap_active {
        if let Some(probe_cap) = ctx.host_capabilities.try_claim_half_open_probe(origin_host) {
            // C2-024 (`W2-R3-10`): Half-Open probe MUST NEVER exceed `max_connections_per_download`!
            let bounded_probe = probe_cap.min(user_max_connections).min(max_by_size).max(1);
            auto_scale_ceiling = auto_scale_ceiling.min(bounded_probe);
            hard_cap_active = None;
            bounded_probe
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
    (effective, auto_scale_ceiling, hard_cap_active)
}

/// Applies non-fatal concurrency step-down on explicit `429`/`ResConcurrencyCapped`/`ResQuotaOrCaptcha`
/// while keeping `AimdBackoff` recovery ticks unlocked on transient `429` (`C2-024`).
pub(super) fn apply_concurrency_step_down(
    state: &mut SessionState,
    download: &Download,
    worker_id: WorkerId,
    error_code: ErrorCode,
    cfg: &AppConfig,
    ctx: &EngineContext,
) {
    let sc = &mut state.scaling;
    let env = &state.worker_env;
    if error_code == ErrorCode::NetRateLimited {
        // C2-024: `429` feeds `AdaptiveConcurrencyController::AimdBackoff` instead of locking forever!
        sc.interval_rate_limited = true;
        state.launch_phase = LaunchPhase::FullLaunched;
        evaluate_bbr_tick(state, download, cfg, ctx);
        return;
    }

    sc.step_down_locked = true;
    state.launch_phase = LaunchPhase::FullLaunched;
    let surviving = u16::try_from(state.active_workers_set.len())
        .unwrap_or(1)
        .max(1);
    sc.effective_max_workers = sc.effective_max_workers.min(surviving).max(1);
    sc.hard_cap_active = Some(sc.effective_max_workers);
    env.target_workers_atomic
        .store(sc.effective_max_workers, Ordering::Release);
    env.effective_hard_cap
        .store(sc.effective_prefetch_stream_cap(), Ordering::Release);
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
        min_rtt_us: sc.rtt_min_filter.current_min(),
        rate_limited: sc.interval_rate_limited,
        hard_cap: Some(sc.effective_hard_cap()),
        auto_scale_enabled: cfg.auto_scale_connections && !sc.step_down_locked,
        user_throttled,
    };
    sc.interval_rate_limited = false;

    let decision = sc.concurrency_ctrl.evaluate(obs);
    apply_bbr_decision(state, ctx, decision);
}

fn apply_bbr_decision(
    state: &mut SessionState,
    ctx: &EngineContext,
    decision: ConcurrencyDecision,
) {
    match decision {
        ConcurrencyDecision::ScaleUp {
            target_workers,
            utility,
            gradient,
        } => {
            let sc = &mut state.scaling;
            let cap = sc.effective_hard_cap();
            let bounded = target_workers.min(cap).max(1);
            if bounded > sc.effective_max_workers {
                let to_add = bounded.saturating_sub(sc.effective_max_workers);
                sc.effective_max_workers = bounded;
                state
                    .worker_env
                    .target_workers_atomic
                    .store(bounded, Ordering::Release);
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
            let sc = &mut state.scaling;
            let bounded = target_workers.max(1);
            if bounded < sc.effective_max_workers {
                sc.effective_max_workers = bounded;
                state
                    .worker_env
                    .target_workers_atomic
                    .store(bounded, Ordering::Release);
                tracing::info!(
                    new_target = bounded, ?reason, host = %sc.origin_host,
                    "BBRv3/Gradient2 stepped concurrency down cleanly"
                );
            }
        }
        ConcurrencyDecision::Hold { .. } => {}
    }
}

/// Evaluates the periodic `500ms` tick: `60s` `WindowedMinFilter` RTT aggregation, deficit
/// worker replenishment (`C2-021`), multi-IP Slow-Edge quarantine (`C2-025`), and `End-Game` (`C2-016`).
pub(super) async fn evaluate_endgame_and_rtt_tick(
    state: &mut SessionState,
    download: &mut Download,
    ctx: &EngineContext,
) {
    let now_mono_ns = ctx.clock.monotonic_ns();
    aggregate_live_worker_rtts(&mut state.scaling, now_mono_ns);
    let median_bps = compute_live_peer_median(&mut state.scaling, now_mono_ns);
    replenish_worker_deficit(state, download);
    evaluate_slow_edge_quarantine(state, download, ctx, now_mono_ns, median_bps).await;
    evaluate_endgame_hedging(state, download, now_mono_ns, median_bps);
    state.worker_env.work_notify.notify_waiters();
}

fn aggregate_live_worker_rtts(sc: &mut ScalingState, now_mono_ns: u64) {
    let mut rtt_samples: Vec<u64> = Vec::with_capacity(sc.worker_trackers.len());
    let mut min_sample: Option<u64> = None;
    for tracker in sc.worker_trackers.values() {
        let (w_rtt, w_min) = tracker.rtt_snapshot();
        if let Some(r) = w_rtt {
            rtt_samples.push(r);
        }
        if let Some(m) = w_min {
            min_sample = Some(min_sample.map_or(m, |cur| cur.min(m)));
        }
    }
    let med_rtt = if rtt_samples.is_empty() {
        None
    } else {
        rtt_samples.sort_unstable();
        rtt_samples.get(rtt_samples.len() / 2).copied()
    };
    sc.record_rtt(med_rtt, min_sample, now_mono_ns);
}

fn compute_live_peer_median(sc: &mut ScalingState, now_mono_ns: u64) -> f64 {
    let mut live_peer_speeds: Vec<f64> = Vec::with_capacity(sc.worker_trackers.len());
    for tracker in sc.worker_trackers.values() {
        if let Some(snap) = tracker.snapshot_at_mono_ns(now_mono_ns)
            && snap.speed_bps.is_finite()
            && snap.speed_bps > 0.0
        {
            live_peer_speeds.push(snap.speed_bps);
        }
    }
    let live_med = if live_peer_speeds.len() >= 2 {
        live_peer_speeds.sort_by(f64::total_cmp);
        live_peer_speeds
            .get(live_peer_speeds.len() / 2)
            .copied()
            .unwrap_or(0.0)
            .max(compute_median_speed(&sc.worker_speeds))
    } else {
        compute_median_speed(&sc.worker_speeds)
    };
    if live_med > 0.0 {
        sc.record_peer_speed_baseline(live_med);
    }
    live_med.max(sc.recent_peer_median_bps)
}

/// Replenishes any worker deficit (`active < effective_max_workers`) on the `500ms` scaling tick
/// whenever sufficient remaining bytes exist (`C2-021` / `W2-R3-08`).
pub(super) fn replenish_worker_deficit(state: &mut SessionState, download: &Download) {
    if !download.supports_range()
        || state.launch_phase != LaunchPhase::FullLaunched
        || state.scaling.step_down_locked
    {
        return;
    }
    let Some(remaining) = download.segments().remaining_bytes() else {
        return;
    };
    if remaining < DEFICIT_REPLENISH_MIN_BYTES {
        return;
    }
    let desired = state.scaling.effective_max_workers;
    let active_now = u16::try_from(state.active_workers_set.len()).unwrap_or(u16::MAX);
    if active_now >= desired {
        return;
    }
    let max_useful = u16::try_from((remaining / (1024 * 1024)).clamp(1, 32)).unwrap_or(1);
    let target = desired.min(max_useful);
    let to_add = target.saturating_sub(active_now);
    for _ in 0..to_add {
        let _ = state.spawn_one_worker();
    }
}

fn extract_url_scheme(url: &str) -> String {
    url.split_once("://")
        .map_or_else(|| "https".to_owned(), |(s, _)| s.to_ascii_lowercase())
}
