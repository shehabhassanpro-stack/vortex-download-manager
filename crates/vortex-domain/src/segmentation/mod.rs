//! Hybrid Lease-Based Dynamic Segmentation, Work Stealing, Split Worthiness Inequality,
//! Time-Windowed Rolling Speed, and Dual-Horizon Continuous EWMA
//! (`P1-T04`, `C1-049`, `C1-050` / `Vortex-Architecture-Design.md` §8.3 & §8.6).

mod lease;
mod policy;
mod speed;
#[cfg(test)]
mod tests;

pub use lease::{
    LEASE_ALIGN_BYTES, clamp_lease_span_to_ceiling, compute_chunk_lease_bytes_for_protocol,
    compute_proportional_split_offset, effective_lease_ceiling, initial_worker_stagger_ms,
};
#[cfg(any(test, feature = "test-utils"))]
pub use lease::{align_up_64kib, worker_phase_stagger, worth_splitting};
pub use policy::{LeaseDecision, SegmentationPolicy};
pub use speed::{DualHorizonEwma, SLIDING_SPEED_WINDOW_NS, SlidingWindowSpeed};
