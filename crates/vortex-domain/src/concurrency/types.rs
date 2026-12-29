//! Types, phase enums, validated configuration, and telemetry observation payloads for
//! [`crate::concurrency::AdaptiveConcurrencyController`] (`C1-055`).

/// Periodic `ProbeBw` cadence (`12` ticks) inside `SteadyCruise` when delay pressure is low (`C1-055`).
pub(crate) const PROBE_BW_INTERVAL_TICKS: u8 = 12;

/// Cooldown ticks spent in `AimdBackoff` after HTTP `429`/`503` multiplicative decrease (`C1-055`).
pub(crate) const AIMD_COOLDOWN_TICKS: u8 = 6;

/// Minimum fractional throughput gain (`0.12` = `1.12x`) to stay in `SlowStart` (`C1-055`).
const SLOW_START_GAIN_MIN: f64 = 0.12;

/// Minimum fractional throughput gain (`0.06` = `1.06x`) to commit a `ProbeBw` step (`C1-055`).
const PROBE_BW_GAIN_MIN: f64 = 0.06;

/// Delay pressure threshold (`0.35`) above which `SlowStart` transitions into `SteadyCruise`.
pub(crate) const SLOW_START_MAX_DELAY_PSI: f64 = 0.35;

/// Maximum delay pressure (`0.25`) required to enter periodic `ProbeBw` from `SteadyCruise`.
pub(crate) const PROBE_BW_ENTER_MAX_DELAY_PSI: f64 = 0.25;

/// Maximum delay pressure (`0.40`) tolerated when committing a `ProbeBw` worker increase.
pub(crate) const PROBE_BW_COMMIT_MAX_DELAY_PSI: f64 = 0.40;

/// Sustained delay pressure threshold (`0.85` for 2 ticks) that brakes `SteadyCruise`.
pub(crate) const STEADY_CRUISE_BACKOFF_DELAY_PSI: f64 = 0.85;

/// Explicit `BBRv3` state-machine phase (`BP03 §2.1.7` / `C1-055`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrPhase {
    /// Initial aggressive ramp discovering line headroom.
    SlowStart,
    /// Stable cruise at optimal concurrency with periodic low-delay `ProbeBw` checks.
    SteadyCruise,
    /// Active `+1` bandwidth probe testing whether link capacity has increased.
    ProbeBw,
    /// Multiplicative backoff cooldown after `429`/`503` rate limiting or sustained bufferbloat.
    AimdBackoff,
}

/// Reason why [`crate::concurrency::AdaptiveConcurrencyController`] reduced the active worker target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepDownReason {
    /// Queueing delay pressure / gradient crossed the Bufferbloat threshold.
    Bufferbloat,
    /// Server emitted rate-limiting pressure (`429` / `503`) triggering AIMD multiplicative decrease.
    AimdRateLimit,
    /// Clamped to an explicit host concurrency ceiling (`SmartHostProfileCache::hard_cap`).
    HostHardCap,
    /// `BBRv3` rollback: `ScaleUp` yielded insufficient aggregate gain on a saturated pipe,
    /// so concurrency rolls back cleanly to `N_prev` and settles into `SteadyCruise`.
    ProbeSaturationRollback,
}

impl StepDownReason {
    /// Canonical lowercase `snake_case` diagnostic slug (`C1-059`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bufferbloat => "bufferbloat",
            Self::AimdRateLimit => "aimd_rate_limit",
            Self::HostHardCap => "host_hard_cap",
            Self::ProbeSaturationRollback => "probe_saturation_rollback",
        }
    }
}

/// Action returned by [`crate::concurrency::AdaptiveConcurrencyController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConcurrencyDecision {
    /// Increase worker target to `target_workers` (line not saturated, positive throughput gain).
    ScaleUp {
        /// New desired worker count (`<= max_workers`).
        target_workers: u16,
        /// Evaluated utility score `U(N) = V * sqrt(g)`.
        utility: f64,
        /// Queueing delay gradient `g`.
        gradient: f64,
    },
    /// Reduce worker target cleanly.
    StepDown {
        /// New desired worker count (`>= 1`).
        target_workers: u16,
        /// Root cause for the step-down.
        reason: StepDownReason,
    },
    /// Hold steady at `target_workers`.
    Hold {
        /// Current desired worker count.
        target_workers: u16,
        /// Evaluated utility score `U(N)`.
        utility: f64,
        /// Queueing delay gradient `g`.
        gradient: f64,
    },
}

impl ConcurrencyDecision {
    /// Returns the resulting target worker count for any decision variant.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn target_workers(self) -> u16 {
        match self {
            Self::ScaleUp { target_workers, .. }
            | Self::StepDown { target_workers, .. }
            | Self::Hold { target_workers, .. } => target_workers,
        }
    }
}

/// Configuration parameters for [`crate::concurrency::AdaptiveConcurrencyController`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveConcurrencyConfig {
    /// Lower bound on worker concurrency (always clamped to `1..=32`).
    pub min_workers: u16,
    /// Hard upper bound on worker concurrency (clamped to `min_workers..=32`).
    pub max_workers: u16,
    /// Delay gradient floor below which Bufferbloat braking activates (default `0.72`).
    pub bufferbloat_gradient_floor: f64,
    /// Minimum delay gradient required before scaling up (default `0.80`).
    pub scale_up_gradient_min: f64,
    /// Minimum fractional throughput improvement (`0.12` = `+12%`) to continue `SlowStart`.
    pub min_throughput_gain_ratio: f64,
    /// Minimum fractional throughput gain (`0.06` = `+6%`) required to keep a probe (`C1-055`).
    pub probe_rollback_gain_min: f64,
    /// Sustained fractional throughput drop (`0.18` = `-18%` for 2 ticks) exiting `SteadyCruise`.
    pub cruise_early_exit_drop_ratio: f64,
}

impl AdaptiveConcurrencyConfig {
    /// Sanitizes and clamps every field so non-finite or inverted parameters cannot corrupt math.
    #[must_use]
    pub fn normalized(self) -> Self {
        let min_workers = self.min_workers.clamp(1, 32);
        let max_workers = self.max_workers.clamp(min_workers, 32);
        let bufferbloat_gradient_floor = if self.bufferbloat_gradient_floor.is_finite() {
            self.bufferbloat_gradient_floor.clamp(0.15, 0.90)
        } else {
            0.72
        };
        let scale_up_gradient_min = if self.scale_up_gradient_min.is_finite() {
            self.scale_up_gradient_min
                .clamp(bufferbloat_gradient_floor, 0.98)
        } else {
            0.80_f64.max(bufferbloat_gradient_floor)
        };
        let min_throughput_gain_ratio = if self.min_throughput_gain_ratio.is_finite() {
            self.min_throughput_gain_ratio.clamp(0.01, 2.0)
        } else {
            SLOW_START_GAIN_MIN
        };
        let probe_rollback_gain_min = if self.probe_rollback_gain_min.is_finite() {
            self.probe_rollback_gain_min
                .clamp(0.01, min_throughput_gain_ratio)
        } else {
            PROBE_BW_GAIN_MIN.min(min_throughput_gain_ratio)
        };
        let cruise_early_exit_drop_ratio = if self.cruise_early_exit_drop_ratio.is_finite() {
            self.cruise_early_exit_drop_ratio.clamp(0.05, 0.80)
        } else {
            0.18
        };
        Self {
            min_workers,
            max_workers,
            bufferbloat_gradient_floor,
            scale_up_gradient_min,
            min_throughput_gain_ratio,
            probe_rollback_gain_min,
            cruise_early_exit_drop_ratio,
        }
    }
}

impl Default for AdaptiveConcurrencyConfig {
    fn default() -> Self {
        Self {
            min_workers: 1,
            max_workers: 32,
            bufferbloat_gradient_floor: 0.72,
            scale_up_gradient_min: 0.80,
            min_throughput_gain_ratio: SLOW_START_GAIN_MIN,
            probe_rollback_gain_min: PROBE_BW_GAIN_MIN,
            cruise_early_exit_drop_ratio: 0.18,
        }
    }
}

/// Periodic observation fed into [`crate::concurrency::AdaptiveConcurrencyController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConcurrencyObservation {
    /// Currently active streaming workers.
    pub active_workers: u16,
    /// Aggregate download throughput (`bytes/sec`).
    pub throughput_bps: f64,
    /// Smoothed/latest kernel or protocol RTT in microseconds (`WSAIoctl(SIO_TCP_INFO)`).
    pub rtt_us: Option<u64>,
    /// Windowed minimum baseline RTT in microseconds.
    pub min_rtt_us: Option<u64>,
    /// `true` if the host emitted `429` or `503` rate-limit pressure in this interval.
    pub rate_limited: bool,
    /// Optional discovered hard ceiling from `SmartHostProfileCache` (e.g. `Some(1)` on Pixeldrain).
    pub hard_cap: Option<u16>,
    /// Whether dynamic auto-scaling beyond the initial configured worker count is enabled.
    pub auto_scale_enabled: bool,
    /// `true` when any user-configured `HierarchicalRateLimiter` tier is actively throttling.
    pub user_throttled: bool,
}
