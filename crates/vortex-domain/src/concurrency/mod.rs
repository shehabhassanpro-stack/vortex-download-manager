//! Pure `BBRv3 / Gradient2 + AIMD` Adaptive Concurrency Controller, canonical Kathleen Nichols
//! `WindowedMinFilter`, outlier-capped [`RttEwma`], and `End-Game` Hedging predicate
//! (`P1.7-T01` / `P1.8-T02` / `C1-054` / `C1-055` / `C1-058`).
//!
//! Zero I/O, deterministic math, `#![forbid(unsafe_code)]`, and `proptest`-verified invariants.

mod controller;
mod hedging;
mod min_filter;
mod types;

pub use controller::AdaptiveConcurrencyController;
pub use hedging::worth_hedging;
#[cfg(any(test, feature = "test-utils"))]
pub use hedging::{
    ENDGAME_MAX_REMAINING_BYTES, ENDGAME_MIN_WORKER_REMAINING_BYTES, ENDGAME_REMAINING_FRACTION,
};
pub use min_filter::{DEFAULT_MIN_RTT_WINDOW_NS, RttEwma, WindowedMinFilter};
#[cfg(any(test, feature = "test-utils"))]
pub use min_filter::{
    compute_delay_gradient, compute_delay_inflation, compute_delay_pressure, compute_utility,
};
pub use types::{
    AdaptiveConcurrencyConfig, BbrPhase, ConcurrencyDecision, ConcurrencyObservation,
    StepDownReason,
};
