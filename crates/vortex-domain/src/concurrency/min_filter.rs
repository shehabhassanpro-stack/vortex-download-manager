//! Canonical Kathleen Nichols 3-point quarter-window `WindowedMinFilter`, outlier-capped
//! [`RttEwma`], and continuous delay-inflation / pressure functions (`C1-054`, `W1-R3-06`).

use crate::clock::Clock;
use crate::numeric::{f64_to_u64_round, u64_to_f64};

/// Default sliding window horizon (`60s` in nanoseconds) for propagation `RTT_min` tracking.
pub const DEFAULT_MIN_RTT_WINDOW_NS: u64 = 60_000_000_000;

/// Default EWMA smoothing factor (`alpha = 0.25`) for live kernel RTT telemetry (`P1.8-T02`).
const RTT_EWMA_ALPHA: f64 = 0.25;

/// Maximum single-sample outlier multiplier (`4x` baseline) applied by [`RttEwma`] (`C1-054`).
const RTT_OUTLIER_SPIKE_MULTIPLIER: f64 = 4.0;

/// Denominator floor (`5_000 µs` = `5 ms`) for normalized delay inflation so ultra-low-latency
/// LAN/loopback links smoothly absorb OS scheduling jitter without a discontinuous cliff (`C1-054`).
const MIN_QUEUEING_DELAY_JITTER_US: u64 = 5_000;

/// Lower normalized delay inflation threshold (`g_low = 0.15`) where congestion pressure begins.
const DELAY_INFLATION_LOW: f64 = 0.15;

/// Upper normalized delay inflation threshold (`g_high = 0.45`) where congestion pressure saturates.
const DELAY_INFLATION_HIGH: f64 = 0.45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MinSample {
    val: u64,
    mono_ns: u64,
}

/// Canonical Kathleen Nichols / Linux `win_minmax` 3-point quarter-window minimum filter (`C1-054`).
///
/// Tracks running minimum (`s[0]`), 2nd-choice (`s[1]`), and 3rd-choice (`s[2]`) estimates in
/// `O(1)` time and `O(1)` stack space with zero heap allocations. Unlike broken quarter-window
/// rotations, `s[0]` is promoted **only** when `t - s[0].mono_ns > window_ns`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowedMinFilter {
    window_ns: u64,
    last_mono_ns: u64,
    s: [Option<MinSample>; 3],
}

impl WindowedMinFilter {
    /// Creates a new [`WindowedMinFilter`] with horizon `window_ns` (`0` defaults to `60s`;
    /// non-zero horizons are floored at `4 ns` so quarter-windows remain strictly positive).
    #[must_use]
    pub const fn new(window_ns: u64) -> Self {
        let clean_window = if window_ns == 0 {
            DEFAULT_MIN_RTT_WINDOW_NS
        } else if window_ns < 4 {
            4
        } else {
            window_ns
        };
        Self {
            window_ns: clean_window,
            last_mono_ns: 0,
            s: [None, None, None],
        }
    }

    /// Configured window horizon in nanoseconds.
    #[must_use]
    pub const fn window_ns(&self) -> u64 {
        self.window_ns
    }

    /// Current windowed minimum value (`None` before the first non-zero sample).
    #[must_use]
    pub const fn current_min(&self) -> Option<u64> {
        let [s0, _, _] = self.s;
        match s0 {
            Some(sample) => Some(sample.val),
            None => None,
        }
    }

    /// Returns the active non-expired minimum as of `mono_ns` without mutating filter state.
    #[must_use]
    pub fn current_min_at(&self, mono_ns: u64) -> Option<u64> {
        let t = mono_ns.max(self.last_mono_ns);
        let [s0, s1, s2] = self.s;
        for candidate in [s0, s1, s2].into_iter().flatten() {
            if t.saturating_sub(candidate.mono_ns) <= self.window_ns {
                return Some(candidate.val);
            }
        }
        None
    }

    /// Clears all stored samples while preserving the configured `window_ns`.
    pub const fn reset(&mut self) {
        self.last_mono_ns = 0;
        self.s = [None, None, None];
    }

    /// Convenience wrapper sampling `clock.monotonic_ns()`.
    pub fn observe_with_clock(&mut self, val: u64, clock: &dyn Clock) -> u64 {
        self.observe(val, clock.monotonic_ns())
    }

    /// Canonical Kathleen Nichols 3-point quarter-window minimum update (`O(1)`, zero allocs).
    ///
    /// Zero values (`val == 0`) are ignored as invalid RTT telemetry. Out-of-order (non-monotonic)
    /// timestamps are safely clamped to `last_mono_ns` so they never underflow or prematurely expire
    /// valid baseline samples.
    pub fn observe(&mut self, val: u64, mono_ns: u64) -> u64 {
        if val == 0 {
            return self.current_min().unwrap_or(0);
        }
        let t = mono_ns.max(self.last_mono_ns);
        self.last_mono_ns = t;
        let sample = MinSample { val, mono_ns: t };

        let [Some(s0), Some(s1), Some(s2)] = self.s else {
            self.s = [Some(sample), Some(sample), Some(sample)];
            return val;
        };

        if val <= s0.val || t.saturating_sub(s2.mono_ns) > self.window_ns {
            self.s = [Some(sample), Some(sample), Some(sample)];
            return val;
        }

        let (mut next0, mut next1, mut next2) = (s0, s1, s2);
        if val <= next1.val {
            next1 = sample;
            next2 = sample;
        } else if val <= next2.val {
            next2 = sample;
        }

        let dt0 = t.saturating_sub(next0.mono_ns);
        if dt0 > self.window_ns {
            next0 = next1;
            next1 = next2;
            next2 = sample;
            if t.saturating_sub(next0.mono_ns) > self.window_ns {
                next0 = next1;
                next1 = next2;
                next2 = sample;
            }
        } else if next1.mono_ns == next0.mono_ns && dt0 > self.window_ns / 4 {
            next1 = sample;
            next2 = sample;
        } else if next2.mono_ns == next1.mono_ns && dt0 > self.window_ns / 2 {
            next2 = sample;
        }

        self.s = [Some(next0), Some(next1), Some(next2)];
        next0.val
    }
}

impl Default for WindowedMinFilter {
    fn default() -> Self {
        Self::new(DEFAULT_MIN_RTT_WINDOW_NS)
    }
}

/// Outlier-capped exponential moving average filter for live kernel RTT (`C1-054` / `P1.8-T02`).
///
/// Caps any single positive RTT outlier at `4x` the baseline (`max(smoothed_us, min_rtt_us)`)
/// so isolated OS scheduler pauses cannot trigger spurious congestion step-downs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RttEwma {
    alpha: f64,
    smoothed_us: Option<f64>,
}

impl RttEwma {
    /// Creates a new [`RttEwma`] with smoothing weight `alpha` (validated to `(0.05, 1.0]`,
    /// falling back to `0.25` for `NaN`, `±Inf`, or out-of-range inputs).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn new(alpha: f64) -> Self {
        Self::new_internal(alpha)
    }

    const fn new_internal(alpha: f64) -> Self {
        let clean = if alpha > 0.05 && alpha <= 1.0 {
            alpha
        } else {
            RTT_EWMA_ALPHA
        };
        Self {
            alpha: clean,
            smoothed_us: None,
        }
    }

    /// Configured EWMA smoothing factor.
    #[must_use]
    pub const fn alpha(&self) -> f64 {
        self.alpha
    }

    /// Clears smoothed state back to uninitialized.
    pub const fn reset(&mut self) {
        self.smoothed_us = None;
    }

    /// Incorporates a fresh RTT sample in microseconds (`0` ignored), capping single-tick spikes
    /// at `4x` the current smoothed baseline, and returns the updated smoothed RTT.
    pub fn observe(&mut self, sample_us: u64) -> Option<u64> {
        self.observe_with_baseline(sample_us, None)
    }

    /// Incorporates a fresh RTT sample with an explicit propagation `min_rtt_us` baseline,
    /// capping single-tick spikes at `4x * max(smoothed_us, min_rtt_us)` (`C1-054`).
    pub fn observe_with_baseline(
        &mut self,
        sample_us: u64,
        min_rtt_us: Option<u64>,
    ) -> Option<u64> {
        if sample_us == 0 {
            return self.current_us();
        }
        self.observe_f64(u64_to_f64(sample_us), min_rtt_us)
    }

    /// Incorporates a floating-point RTT sample in microseconds, safely ignoring `NaN`, `±Inf`,
    /// and non-positive values.
    pub fn observe_f64(&mut self, sample_us: f64, min_rtt_us: Option<u64>) -> Option<u64> {
        if !sample_us.is_finite() || sample_us <= 0.0 {
            return self.current_us();
        }
        let min_baseline = min_rtt_us.filter(|&m| m > 0).map(u64_to_f64);
        let next = match self.smoothed_us {
            None => match min_baseline {
                Some(min_b) => sample_us.min(min_b * RTT_OUTLIER_SPIKE_MULTIPLIER),
                None => sample_us,
            },
            Some(prev) => {
                let baseline = min_baseline.map_or(prev, |m| prev.max(m));
                let capped = sample_us.min(baseline * RTT_OUTLIER_SPIKE_MULTIPLIER);
                self.alpha * capped + (1.0 - self.alpha) * prev
            }
        };
        if next.is_finite() && next > 0.0 {
            self.smoothed_us = Some(next);
        }
        self.current_us()
    }

    /// Current smoothed RTT in microseconds (`None` before first valid sample).
    #[must_use]
    pub fn current_us(&self) -> Option<u64> {
        let v = self.smoothed_us?;
        if !v.is_finite() || v <= 0.0 {
            return None;
        }
        Some(f64_to_u64_round(v).max(1))
    }
}

impl Default for RttEwma {
    fn default() -> Self {
        Self::new_internal(RTT_EWMA_ALPHA)
    }
}

/// Computes continuous normalized queueing delay inflation (`C1-054`):
///
/// $$g = \frac{\max(\hat{R} - R_{\min}, 0)}{\max(R_{\min}, 5\_000\;\mu\text{s})}$$
///
/// Returns `0.0` when either RTT bound is unavailable or zero.
#[must_use]
pub fn compute_delay_inflation(min_rtt_us: Option<u64>, rtt_us: Option<u64>) -> f64 {
    match (min_rtt_us, rtt_us) {
        (Some(min_r), Some(cur_r)) if min_r > 0 && cur_r > 0 => {
            let excess = u64_to_f64(cur_r.saturating_sub(min_r));
            let denom = u64_to_f64(min_r.max(MIN_QUEUEING_DELAY_JITTER_US));
            excess / denom
        }
        _ => 0.0,
    }
}

/// Computes continuous congestion delay pressure $\psi(g) \in [0.0, 1.0]$ over
/// $g \in [g_{\text{low}}, g_{\text{high}}] = [0.15, 0.45]$ with zero step discontinuity (`C1-054`).
#[must_use]
pub fn compute_delay_pressure(delay_inflation: f64) -> f64 {
    if !delay_inflation.is_finite() || delay_inflation <= DELAY_INFLATION_LOW {
        return 0.0;
    }
    ((delay_inflation - DELAY_INFLATION_LOW) / (DELAY_INFLATION_HIGH - DELAY_INFLATION_LOW))
        .clamp(0.0, 1.0)
}

/// Computes the continuous BBR / Gradient2 queueing delay gradient (`clamp(1 / (1 + g), 0.1, 1.0)`),
/// eliminating the legacy `5 ms` discontinuous cliff (`C1-054`).
///
/// Equals exact `RTT_min / RTT_ewma` whenever `min_rtt_us >= 5 ms` and smoothly absorbs sub-`5 ms`
/// scheduling jitter on LAN/loopback links via the `5 ms` denominator floor.
#[must_use]
pub fn compute_delay_gradient(min_rtt_us: Option<u64>, rtt_us: Option<u64>) -> f64 {
    let inflation = compute_delay_inflation(min_rtt_us, rtt_us);
    (1.0 / (1.0 + inflation)).clamp(0.1, 1.0)
}

/// Computes the anti-Bufferbloat utility function (`U(N) = throughput_bps * sqrt(gradient)` — §8.5).
#[must_use]
pub fn compute_utility(throughput_bps: f64, gradient: f64) -> f64 {
    if !throughput_bps.is_finite() || throughput_bps <= 0.0 {
        return 0.0;
    }
    let g = if gradient.is_finite() {
        gradient.clamp(0.1, 1.0)
    } else {
        1.0
    };
    throughput_bps * g.sqrt()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;

    #[test]
    fn windowed_min_filter_holds_true_min_for_full_60s_and_handles_out_of_order_timestamps() {
        let clock = FakeClock::new(1_764_094_000_000);
        let mut filter = WindowedMinFilter::default();
        assert_eq!(filter.current_min(), None);
        assert_eq!(filter.observe(0, 0), 0);
        assert_eq!(filter.current_min(), None);

        // t = 0s: base propagation RTT = 20ms
        assert_eq!(filter.observe_with_clock(20_000, &clock), 20_000);

        // t = 1s..59s: queued 45ms samples cross 15s, 30s, 45s quarter-windows without resetting s[0]
        for _sec in 1..=59 {
            clock.advance_ms(1_000);
            assert_eq!(filter.observe_with_clock(45_000, &clock), 20_000);
            assert_eq!(filter.current_min(), Some(20_000));
        }

        // Backwards/non-monotonic timestamp must not corrupt or expire s[0]
        assert_eq!(filter.observe(50_000, 10_000_000_000), 20_000);

        // t = 61s (> 60s): promotes cleanly to 45ms
        clock.advance_ms(2_000);
        assert_eq!(filter.observe_with_clock(45_000, &clock), 45_000);
        assert_eq!(filter.current_min(), Some(45_000));
    }

    #[test]
    fn rtt_ewma_caps_4x_outliers_and_rejects_non_finite_inputs() {
        let mut ewma = RttEwma::new(f64::NAN);
        assert!((ewma.alpha() - RTT_EWMA_ALPHA).abs() < f64::EPSILON);
        assert_eq!(ewma.observe(0), None);
        assert_eq!(ewma.observe_f64(f64::NAN, None), None);
        assert_eq!(ewma.observe_f64(f64::INFINITY, None), None);
        assert_eq!(ewma.observe(20_000), Some(20_000));

        // Both 100ms and 500ms spikes cap at 4 * 20ms = 80ms -> 0.25*80 + 0.75*20 = 35ms
        assert_eq!(ewma.observe(500_000), Some(35_000));
        // Normal 20ms sample decays cleanly -> 0.25*20 + 0.75*35 = 31.25ms -> 31_250us
        assert_eq!(ewma.observe(20_000), Some(31_250));
    }

    #[test]
    fn delay_pressure_and_gradient_ramp_continuously_without_5ms_cliff() {
        let mut prev_psi = 0.0_f64;
        let mut prev_grad = 1.0_f64;
        for excess_us in (0..=15_000).step_by(250) {
            let cur = 20_000 + excess_us;
            let inflation = compute_delay_inflation(Some(20_000), Some(cur));
            let psi = compute_delay_pressure(inflation);
            let grad = compute_delay_gradient(Some(20_000), Some(cur));
            assert!(psi >= prev_psi - 1e-12);
            assert!(grad <= prev_grad + 1e-12);
            assert!((psi - prev_psi).abs() <= 0.05);
            assert!((prev_grad - grad).abs() <= 0.02);
            prev_psi = psi;
            prev_grad = grad;
        }
    }
}
