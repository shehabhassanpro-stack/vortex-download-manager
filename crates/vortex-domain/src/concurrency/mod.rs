//! Pure `BBRv3 / Gradient2 + AIMD` Adaptive Concurrency Controller, canonical Kathleen Nichols
//! `WindowedMinFilter`, outlier-capped [`RttEwma`], and `End-Game` Hedging predicate
//! (`P1.7-T01` / `P1.8-T02` / `C1-054` / `C1-055` / `C1-058`).
//!
//! Zero I/O, deterministic math, `#![forbid(unsafe_code)]`, and `proptest`-verified invariants.

pub mod controller;
pub mod hedging;
pub mod min_filter;
pub mod types;

pub use controller::AdaptiveConcurrencyController;
pub use hedging::{
    ENDGAME_MAX_REMAINING_BYTES, ENDGAME_MIN_STRAGGLER_ETA_SECS,
    ENDGAME_MIN_WORKER_REMAINING_BYTES, ENDGAME_REMAINING_FRACTION, ENDGAME_STRAGGLER_SPEED_RATIO,
    worth_hedging,
};
pub use min_filter::{
    DEFAULT_MIN_RTT_WINDOW_NS, DELAY_INFLATION_HIGH, DELAY_INFLATION_LOW,
    MIN_QUEUEING_DELAY_JITTER_US, RTT_EWMA_ALPHA, RTT_OUTLIER_SPIKE_MULTIPLIER, RttEwma,
    WindowedMinFilter, compute_delay_gradient, compute_delay_inflation, compute_delay_pressure,
    compute_utility,
};
pub use types::{
    AIMD_COOLDOWN_TICKS, AdaptiveConcurrencyConfig, BbrPhase, ConcurrencyDecision,
    ConcurrencyObservation, PROBE_BW_COMMIT_MAX_DELAY_PSI, PROBE_BW_ENTER_MAX_DELAY_PSI,
    PROBE_BW_GAIN_MIN, PROBE_BW_INTERVAL_TICKS, SLOW_START_GAIN_MIN, SLOW_START_MAX_DELAY_PSI,
    STEADY_CRUISE_BACKOFF_DELAY_PSI, STEADY_CRUISE_TICKS, StepDownReason,
};
