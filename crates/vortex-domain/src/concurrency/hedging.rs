//! `End-Game Mode` Hedged Request predicate (`Vortex-Architecture-Design.md` §8.4 / `C1-058`).

#![allow(clippy::cast_precision_loss)]

/// Maximum remaining bytes threshold (`16 MiB`) for activating `End-Game` Hedged Requests (`§8.4`).
pub const ENDGAME_MAX_REMAINING_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum remaining fraction (`2%`) of total file size for activating `End-Game` mode (`§8.4`).
pub const ENDGAME_REMAINING_FRACTION: f64 = 0.02;

/// Minimum remaining bytes on a straggler worker (`64 KiB`) before hedging is worthwhile.
pub const ENDGAME_MIN_WORKER_REMAINING_BYTES: u64 = 64 * 1024;

/// Straggler speed ratio threshold (`30%` of peer median speed).
pub const ENDGAME_STRAGGLER_SPEED_RATIO: f64 = 0.30;

/// Minimum projected straggler stall time (`1.5s`) before issuing a hedged request.
pub const ENDGAME_MIN_STRAGGLER_ETA_SECS: f64 = 1.5;

/// Safety margin (`1.0s`) that a hedge worker must beat the victim's projected finish time by (`C1-058`).
const ENDGAME_HEDGE_TIME_SAVING_SECS: f64 = 1.0;

/// Evaluates the `End-Game Mode` Hedged Request predicate (`BP03 §2.1.1` / `C1-058`):
///
/// 1. Tail window: $B_{\text{total\_rem}} \le \min(0.02 \cdot S_{\text{total}},\; 16\text{ MiB})$.
/// 2. Straggler speed: $\hat{v}_i < 0.30 \cdot \operatorname{median}_j(\hat{v}_j)$ (with `v == 0`
///    treated as infinitely slow, while `NaN` or `+Inf` fail closed as `false`).
/// 3. Completion benefit:
///    $$\frac{B_{\text{rem}, i}}{\max(\hat{v}_i, 1)} > \max\!\left(1.5\text{ s},\; 3\cdot\text{RTT} + \frac{B_{\text{rem}, i}}{v_{\text{median}}} + 1.0\text{ s}\right)$$
///
/// Unconditionally returns `false` when `host_hard_cap <= Some(1)` (protects single-stream hosts).
#[must_use]
pub fn worth_hedging(
    total_size: u64,
    total_remaining: u64,
    worker_remaining: u64,
    worker_speed_bps: f64,
    median_speed_bps: f64,
    rtt_secs: f64,
    host_hard_cap: Option<u16>,
) -> bool {
    if host_hard_cap.is_some_and(|cap| cap <= 1) {
        return false;
    }
    if total_size == 0
        || total_remaining == 0
        || worker_remaining < ENDGAME_MIN_WORKER_REMAINING_BYTES
    {
        return false;
    }
    if !median_speed_bps.is_finite() || median_speed_bps <= 1.0 {
        return false;
    }
    if worker_speed_bps.is_nan() || worker_speed_bps.is_infinite() {
        return false;
    }

    let two_percent_capped = ((total_size as f64) * ENDGAME_REMAINING_FRACTION)
        .ceil()
        .min(ENDGAME_MAX_REMAINING_BYTES as f64);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let endgame_window = (two_percent_capped as u64).min(ENDGAME_MAX_REMAINING_BYTES);
    if total_remaining > endgame_window {
        return false;
    }

    // Stalled worker (`<= 0 B/s`) is infinitely slow and always beats the straggler inequality.
    if worker_speed_bps <= 0.0 {
        return true;
    }
    if worker_speed_bps >= ENDGAME_STRAGGLER_SPEED_RATIO * median_speed_bps {
        return false;
    }

    let clean_rtt = if rtt_secs.is_finite() && rtt_secs >= 0.0 {
        rtt_secs
    } else {
        0.05
    };
    let conn_est_secs = 3.0 * clean_rtt;
    let peer_transfer_secs = (worker_remaining as f64) / median_speed_bps;
    let min_eta = ENDGAME_MIN_STRAGGLER_ETA_SECS
        .max(conn_est_secs + peer_transfer_secs + ENDGAME_HEDGE_TIME_SAVING_SECS);
    let victim_eta = (worker_remaining as f64) / worker_speed_bps;
    victim_eta > min_eta
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;

    #[test]
    fn endgame_hedging_respects_pixeldrain_cap_tail_window_and_straggler_inequality() {
        let total = 200 * MIB;
        assert!(worth_hedging(
            total,
            2 * MIB,
            2 * MIB,
            100_000.0,
            10_000_000.0,
            0.03,
            None,
        ));
        // Stalled worker (0 B/s) inside tail window always hedges
        assert!(worth_hedging(
            total,
            2 * MIB,
            2 * MIB,
            0.0,
            10_000_000.0,
            0.03,
            None,
        ));
        // Disabled on single-stream capped host
        assert!(!worth_hedging(
            total,
            2 * MIB,
            2 * MIB,
            100_000.0,
            10_000_000.0,
            0.03,
            Some(1),
        ));
        // Healthy worker at 50% median -> no hedge
        assert!(!worth_hedging(
            total,
            2 * MIB,
            2 * MIB,
            5_000_000.0,
            10_000_000.0,
            0.03,
            None,
        ));
        // Too much remaining (> 16 MiB) -> not in End-Game window
        assert!(!worth_hedging(
            2 * 1024 * MIB,
            32 * MIB,
            4 * MIB,
            100_000.0,
            10_000_000.0,
            0.03,
            None,
        ));
        // 10 MiB file: 2% window is 205 KiB; 128 KiB is inside, 1 MiB is outside
        assert!(worth_hedging(
            10 * MIB,
            128 * KIB,
            128 * KIB,
            10_000.0,
            5_000_000.0,
            0.02,
            None,
        ));
        assert!(!worth_hedging(
            10 * MIB,
            MIB,
            MIB,
            10_000.0,
            5_000_000.0,
            0.02,
            None,
        ));
    }
}
