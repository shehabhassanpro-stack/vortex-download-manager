//! Runtime `ConfigPort` hot-reload concurrency clamping (`C2-024`) and multi-IP Slow-Edge
//! quarantine with `60s` monotonic TTL & degraded-socket retirement (`C2-025` / `W2-R3-11`).

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use vortex_application::AppConfig;
use vortex_domain::{Download, WorkerId};

use super::env::LaunchPhase;
use super::session::SessionState;
use super::{
    EngineContext, SLOW_EDGE_MIN_MEDIAN_BPS, SLOW_EDGE_QUARANTINE_TTL_NS, SLOW_EDGE_SPEED_RATIO,
    SLOW_EDGE_SUSTAINED_NS,
};

/// Applies live `ConfigPort` updates (`max_connections_per_download` / `auto_scale_connections`)
/// to an active transfer session immediately (`C2-024` / `W2-R3-10`).
pub(super) async fn apply_live_config_update(
    state: &mut SessionState,
    download: &mut Download,
    live_cfg: &AppConfig,
) {
    if !download.supports_range() || state.scaling.max_by_size <= 1 {
        return;
    }
    let new_user_max = u16::from(live_cfg.max_connections_per_download).clamp(1, 32);
    let prev_user_max = state.scaling.user_max_connections;
    state.scaling.user_max_connections = new_user_max;

    let new_ceiling = if live_cfg.auto_scale_connections && new_user_max >= prev_user_max {
        state.scaling.max_by_size.clamp(1, 32)
    } else {
        new_user_max.min(state.scaling.max_by_size).max(1)
    };
    state.scaling.auto_scale_ceiling = new_ceiling;

    let hard_bound = state
        .scaling
        .hard_cap_active
        .map_or(new_ceiling, |c| c.min(new_ceiling))
        .max(1);
    state.worker_env.effective_hard_cap.store(
        state.scaling.effective_prefetch_stream_cap(),
        Ordering::Release,
    );

    if state.scaling.effective_max_workers > hard_bound {
        state.scaling.effective_max_workers = hard_bound;
        state
            .worker_env
            .target_workers_atomic
            .store(hard_bound, Ordering::Release);
        state
            .worker_env
            .hard_cap_single_stream
            .store(hard_bound <= 1, Ordering::Release);

        if new_user_max < prev_user_max && !live_cfg.auto_scale_connections {
            retire_excess_workers_for_config(state, download, hard_bound).await;
        }
    } else if !live_cfg.auto_scale_connections
        && state.launch_phase == LaunchPhase::FullLaunched
        && state.scaling.effective_max_workers < hard_bound
    {
        let add = hard_bound.saturating_sub(state.scaling.effective_max_workers);
        state.scaling.effective_max_workers = hard_bound;
        state
            .worker_env
            .target_workers_atomic
            .store(hard_bound, Ordering::Release);
        for _ in 0..add {
            let _ = state.spawn_one_worker();
        }
    }
}

async fn retire_excess_workers_for_config(
    state: &mut SessionState,
    download: &mut Download,
    target_cap: u16,
) {
    let excess = state
        .active_workers_set
        .len()
        .saturating_sub(usize::from(target_cap));
    // Single-step `N -> N-1` drops retire cleanly at the next lease boundary via CAS (`C2-021`);
    // larger drops (e.g. `6 -> 4` live config clamp) cancel excess non-primary workers promptly.
    if excess < 2 {
        return;
    }
    let victims: Vec<WorkerId> = state
        .active_workers_set
        .iter()
        .rev()
        .copied()
        .filter(|w| w.get() > 1)
        .take(excess)
        .collect();
    for vid in victims {
        if let Some(cancel) = state.worker_cancels.get(&vid) {
            cancel.cancel();
        }
        let mut map = state.worker_env.shared_map.lock().await;
        let _ = map.abort_and_reclaim_worker(vid);
        drop(map);
        state.worker_env.work_notify.notify_waiters();
        let _ = download.abort_and_reclaim_worker(vid);
    }
}

/// Multi-IP (`>= 2` distinct edge IPs) Slow-Edge IP quarantine with `60s` monotonic TTL expiry
/// and immediate degraded-socket retirement (`C2-025` / `W2-R3-11`).
pub(super) async fn evaluate_slow_edge_quarantine(
    state: &mut SessionState,
    download: &mut Download,
    ctx: &EngineContext,
    now_mono_ns: u64,
    median_bps: f64,
) {
    state
        .scaling
        .quarantined_edges
        .retain(|_, exp| now_mono_ns < *exp);

    let env = &state.worker_env;
    let qid = env.current_queue_id();
    if env.rate_limiter.is_throttled(&qid, env.download_id) {
        state.scaling.slow_worker_since_mono_ns.clear();
        return;
    }
    // C2-025: NEVER self-quarantine a single-IP origin (`observed_distinct_ips.len() >= 2` required)!
    if state.scaling.observed_distinct_ips.len() < 2
        || state.active_workers_set.len() < 2
        || state.scaling.hard_cap_active == Some(1)
        || median_bps < SLOW_EDGE_MIN_MEDIAN_BPS
    {
        return;
    }

    let to_retire = collect_slow_edge_retirements(state, now_mono_ns, median_bps);
    for (vid, ip, eff_speed) in to_retire {
        retire_degraded_worker(state, download, ctx, vid, ip, eff_speed, median_bps).await;
    }
}

fn collect_slow_edge_retirements(
    state: &mut SessionState,
    now_mono_ns: u64,
    median_bps: f64,
) -> Vec<(WorkerId, IpAddr, f64)> {
    let slow_threshold = median_bps * SLOW_EDGE_SPEED_RATIO;
    let mut to_retire = Vec::new();
    let sc = &mut state.scaling;
    for (&vid, tracker) in &sc.worker_trackers {
        let Some(snap) = tracker.snapshot_at_mono_ns(now_mono_ns) else {
            sc.slow_worker_since_mono_ns.remove(&vid);
            continue;
        };
        let eff_speed = sc
            .worker_speeds
            .get(&vid)
            .copied()
            .map_or(snap.speed_bps, |hist| hist.min(snap.speed_bps.max(1.0)));
        if eff_speed < slow_threshold {
            let since = *sc
                .slow_worker_since_mono_ns
                .entry(vid)
                .or_insert(now_mono_ns);
            if now_mono_ns.saturating_sub(since) >= SLOW_EDGE_SUSTAINED_NS
                && let Some(&ip) = sc.worker_ips.get(&vid)
                && !sc.quarantined_edges.contains_key(&ip)
            {
                sc.quarantined_edges
                    .insert(ip, now_mono_ns.saturating_add(SLOW_EDGE_QUARANTINE_TTL_NS));
                to_retire.push((vid, ip, eff_speed));
            }
        } else {
            sc.slow_worker_since_mono_ns.remove(&vid);
        }
    }
    to_retire
}

async fn retire_degraded_worker(
    state: &mut SessionState,
    download: &mut Download,
    ctx: &EngineContext,
    vid: WorkerId,
    ip: IpAddr,
    eff_speed: f64,
    median_bps: f64,
) {
    ctx.byte_source
        .quarantine_slow_peer(&state.scaling.origin_scheme, ip, Duration::from_secs(60));
    tracing::info!(
        worker_id = vid.get(),
        slow_ip = %ip,
        scheme = %state.scaling.origin_scheme,
        worker_speed_bps = eff_speed,
        median_speed_bps = median_bps,
        "Quarantined degraded CDN Edge IP for 60s and retiring slow socket (C2-025)"
    );
    if state.active_workers_set.len() > 1 {
        if let Some(cancel) = state.worker_cancels.get(&vid) {
            cancel.cancel();
        }
        let mut map = state.worker_env.shared_map.lock().await;
        let _ = map.abort_and_reclaim_worker(vid);
        drop(map);
        state.worker_env.work_notify.notify_waiters();
        let _ = download.abort_and_reclaim_worker(vid);
        state.remove_worker_tracking(vid, false);
        let _ = state.spawn_one_worker();
    }
}
