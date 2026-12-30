//! `10 Hz` progress telemetry snapshot publication for transfer sessions (`C2-026`, `C2-027`).

use std::sync::atomic::Ordering;

use tokio::sync::watch;
use vortex_application::{AppConfig, ProgressSnapshotDto};
use vortex_domain::Download;
use vortex_error::SafeJsUint;

use super::EngineContext;
use super::session::SessionState;

pub(super) async fn publish_rate_snapshot(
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
    let elapsed_ns = now_ns.saturating_sub(state.last_rate_ns);
    let dt_s = crate::numeric::u64_to_f64(elapsed_ns) / 1_000_000_000.0;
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
