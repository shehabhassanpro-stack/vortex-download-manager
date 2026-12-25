//! Hybrid Lease-Based Dynamic Segmentation, Work Stealing, Split Worthiness Inequality,
//! Time-Windowed Rolling Speed, and Dual-Horizon Continuous EWMA
//! (`P1-T04`, `C1-049`, `C1-050` / `Vortex-Architecture-Design.md` §8.3 & §8.6).

mod lease;
mod policy;
mod speed;
#[cfg(test)]
mod tests;

pub use lease::{
    HTTP2_MIN_CHUNK_LEASE_BYTES, HTTP2_TARGET_CHUNK_DURATION_SECS, LEASE_ALIGN_BYTES,
    MAX_CHUNK_LEASE_BYTES, MIN_CHUNK_LEASE_BYTES, MIN_SPLIT_REMAINING_BYTES,
    MIN_SPLIT_TIME_SAVING_SECS, TARGET_CHUNK_DURATION_SECS, align_down_64kib, align_up_64kib,
    clamp_lease_span_to_ceiling, compute_chunk_lease_bytes, compute_chunk_lease_bytes_for_protocol,
    compute_proportional_split_offset, effective_lease_ceiling, initial_worker_stagger_ms,
    worker_phase_stagger, worth_splitting,
};
pub use policy::{LeaseDecision, SegmentationPolicy};
pub use speed::{
    DualHorizonEwma, EWMA_TAU_FAST_SECS, EWMA_TAU_SLOW_SECS, SLIDING_SPEED_BUCKETS,
    SLIDING_SPEED_WINDOW_NS, SlidingWindowSpeed,
};
