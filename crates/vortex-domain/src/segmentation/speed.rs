//! Time-windowed `SlidingWindowSpeed` (`2.5s` monotonic ring) and exact `exp_m1`
//! `DualHorizonEwma` speed & ETA estimators (`C1-050`, `Vortex-Architecture-Design.md` §8.6.1).

#![allow(clippy::cast_precision_loss)]

use std::collections::VecDeque;

/// Legacy bucket count constant preserved for public crate-root re-export compatibility.
pub const SLIDING_SPEED_BUCKETS: usize = 50;

/// Canonical sliding-window throughput horizon (`2.5s` = `2_500_000_000 ns` — `C1-050`).
pub const SLIDING_SPEED_WINDOW_NS: u64 = 2_500_000_000;

/// Minimum inter-sample coalescing quantum (`25 ms`) keeping ring memory `<= ~102` entries (`O(1)`)
/// even under `50,000 Hz` chunk bursts (`C1-050`).
const MIN_COALESCE_NS: u64 = 25_000_000;

/// Fast EWMA horizon (`1.5s` — `§8.6.1`).
pub const EWMA_TAU_FAST_SECS: f64 = 1.5;

/// Slow EWMA horizon (`8.0s` — `§8.6.1`) for jitter-free ETA estimation.
pub const EWMA_TAU_SLOW_SECS: f64 = 8.0;

/// Monotonic-nanosecond time-windowed rolling throughput estimator (`W = 2.5s`, `C1-050`).
///
/// Tracks `(mono_ns, cumulative_bytes)` over a strict wall-time window regardless of arrival
/// frequency (`2 Hz` or `50,000 Hz`), evicting samples older than `t_now - window_ns` in
/// `O(1)` amortized time and coalescing sub-`25ms` bursts so memory stays strictly bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlidingWindowSpeed {
    window_ns: u64,
    samples: VecDeque<(u64, u64)>,
    cumulative_bytes: u64,
    virtual_mono_ns: u64,
    observed_any: bool,
}

impl SlidingWindowSpeed {
    /// Creates an empty [`SlidingWindowSpeed`] with the canonical `2.5s` monotonic horizon.
    #[must_use]
    pub fn new() -> Self {
        Self::with_window_ns(SLIDING_SPEED_WINDOW_NS)
    }

    /// Creates a [`SlidingWindowSpeed`] anchored at monotonic timestamp `start_ns` (`0` bytes).
    #[must_use]
    pub fn new_at(start_ns: u64) -> Self {
        let mut sw = Self::new();
        sw.samples.push_back((start_ns, 0));
        sw.virtual_mono_ns = start_ns;
        sw
    }

    /// Creates an empty [`SlidingWindowSpeed`] with a custom positive nanosecond horizon.
    #[must_use]
    pub fn with_window_ns(window_ns: u64) -> Self {
        Self {
            window_ns: window_ns.max(1),
            samples: VecDeque::with_capacity(128),
            cumulative_bytes: 0,
            virtual_mono_ns: 0,
            observed_any: false,
        }
    }

    /// Records `delta_bytes` observed at monotonic nanosecond timestamp `mono_ns` (`O(1)` amortized).
    pub fn observe_at(&mut self, delta_bytes: u64, mono_ns: u64) {
        let last_t = self.samples.back().map_or(mono_ns, |&(t, _)| t);
        let t_now = mono_ns.max(last_t);
        self.virtual_mono_ns = t_now;
        self.cumulative_bytes = self.cumulative_bytes.saturating_add(delta_bytes);
        self.observed_any = true;

        // Coalesce ultra-high-frequency arrivals (`< 25 ms` since penultimate anchor) in-place
        // so memory stays strictly `O(1)` (`<= ~102` entries) even at `50,000 Hz`.
        let should_coalesce = if self.samples.len() >= 2
            && let Some(&(prev_t, _)) = self.samples.get(self.samples.len() - 2)
        {
            t_now.saturating_sub(prev_t) < MIN_COALESCE_NS
        } else {
            false
        };

        if should_coalesce && let Some(back) = self.samples.back_mut() {
            *back = (t_now, self.cumulative_bytes);
        } else if self.samples.back().is_some_and(|&(t, _)| t == t_now)
            && let Some(back) = self.samples.back_mut()
        {
            *back = (t_now, self.cumulative_bytes);
        } else {
            self.samples.push_back((t_now, self.cumulative_bytes));
        }

        let cutoff = t_now.saturating_sub(self.window_ns);
        while self.samples.len() > 2
            && self
                .samples
                .get(1)
                .is_some_and(|&(next_t, _)| next_t <= cutoff)
        {
            let _ = self.samples.pop_front();
        }
    }

    /// Records `delta_bytes` observed over relative elapsed duration `dt_secs` (`O(1)` amortized).
    pub fn observe(&mut self, delta_bytes: u64, dt_secs: f64) {
        if !dt_secs.is_finite() || dt_secs <= 1e-9 {
            return;
        }
        let dt_ns_f = (dt_secs * 1_000_000_000.0).round();
        if !dt_ns_f.is_finite() || dt_ns_f < 1.0 {
            return;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let dt_ns = if dt_ns_f >= (u64::MAX as f64) {
            u64::MAX
        } else {
            dt_ns_f as u64
        };
        if self.samples.is_empty() {
            self.samples.push_back((self.virtual_mono_ns, 0));
        }
        let next_ns = self.virtual_mono_ns.saturating_add(dt_ns);
        self.observe_at(delta_bytes, next_ns);
    }

    /// Returns the truthful sliding-window throughput in bytes/sec evaluated at `now_ns`
    /// (`0.0` if empty or if silent stall duration `>= window_ns`).
    #[must_use]
    pub fn bytes_per_sec_at(&self, now_ns: u64) -> f64 {
        let Some(&(last_t, last_cum)) = self.samples.back() else {
            return 0.0;
        };
        let eval_t = now_ns.max(last_t);
        if eval_t.saturating_sub(last_t) >= self.window_ns {
            return 0.0;
        }
        let cutoff = eval_t.saturating_sub(self.window_ns);
        let mut anchor_idx = 0_usize;
        while anchor_idx + 1 < self.samples.len()
            && self
                .samples
                .get(anchor_idx + 1)
                .is_some_and(|&(t, _)| t <= cutoff)
        {
            anchor_idx += 1;
        }
        let Some(&(anchor_t, anchor_cum)) = self.samples.get(anchor_idx) else {
            return 0.0;
        };
        let span_ns = eval_t.saturating_sub(anchor_t);
        if span_ns == 0 {
            return 0.0;
        }
        let delta_bytes = last_cum.saturating_sub(anchor_cum);
        (delta_bytes as f64) * 1_000_000_000.0 / (span_ns as f64)
    }

    /// Returns the truthful sliding-window throughput in bytes/sec at the latest recorded timestamp.
    #[must_use]
    pub fn bytes_per_sec(&self) -> f64 {
        let Some(&(last_t, _)) = self.samples.back() else {
            return 0.0;
        };
        self.bytes_per_sec_at(last_t)
    }

    /// Returns `true` once at least one sample has been observed.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.observed_any
    }

    /// Current number of retained monotonic ring anchors (bounded `O(1)` even at `50,000 Hz`).
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }
}

impl Default for SlidingWindowSpeed {
    fn default() -> Self {
        Self::new()
    }
}

/// Dual-Horizon Time-Continuous EWMA speed & ETA estimator (`§8.6.1`, `C1-050`):
///
/// $$\alpha(\Delta t, \tau) = -\operatorname{expm1}\!\left(-\frac{\Delta t}{\tau}\right), \qquad \hat{v}_t = \hat{v}_{t-1} + \alpha(\Delta t, \tau)\cdot\left(\frac{\Delta B}{\Delta t} - \hat{v}_{t-1}\right)$$
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DualHorizonEwma {
    fast_bps: f64,
    slow_bps: f64,
    initialized: bool,
}

impl DualHorizonEwma {
    /// Creates an uninitialized [`DualHorizonEwma`] at `0 B/s`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fast_bps: 0.0,
            slow_bps: 0.0,
            initialized: false,
        }
    }

    /// Feeds `delta_bytes` transferred over `dt_secs` seconds using cancellation-free `exp_m1`.
    pub fn observe(&mut self, delta_bytes: u64, dt_secs: f64) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return;
        }
        let sample_bps = (delta_bytes as f64) / dt_secs;
        if !sample_bps.is_finite() || sample_bps < 0.0 {
            return;
        }
        if !self.initialized {
            self.fast_bps = sample_bps;
            self.slow_bps = sample_bps;
            self.initialized = true;
            return;
        }
        let alpha_fast = -(-dt_secs / EWMA_TAU_FAST_SECS).exp_m1();
        let alpha_slow = -(-dt_secs / EWMA_TAU_SLOW_SECS).exp_m1();
        self.fast_bps += alpha_fast * (sample_bps - self.fast_bps);
        self.slow_bps += alpha_slow * (sample_bps - self.slow_bps);
    }

    /// Live speed estimate (`tau = 1.5s`, bytes/sec).
    #[must_use]
    pub const fn speed_fast_bps(&self) -> f64 {
        self.fast_bps
    }

    /// Stabilized speed estimate (`tau = 8.0s`, bytes/sec).
    #[must_use]
    pub const fn speed_slow_bps(&self) -> f64 {
        self.slow_bps
    }

    /// Stabilized ETA in seconds (`C1-050`), returning `None` when `slow_bps < 1.0 B/s` or
    /// the rounded quotient is `>= u64::MAX as f64` (`2^64`).
    #[must_use]
    pub fn eta_secs(&self, remaining_bytes: Option<u64>) -> Option<u64> {
        let rem = remaining_bytes?;
        if rem == 0 {
            return Some(0);
        }
        if !self.initialized || !self.slow_bps.is_finite() || self.slow_bps < 1.0 {
            return None;
        }
        let secs = ((rem as f64) / self.slow_bps).ceil();
        if secs.is_finite() && secs >= 0.0 && secs < (u64::MAX as f64) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some(secs as u64)
        } else {
            None
        }
    }
}

impl Default for DualHorizonEwma {
    fn default() -> Self {
        Self::new()
    }
}
