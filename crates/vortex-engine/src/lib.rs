//! Actor-based download engine (`crates/vortex-engine` — Level 3, `P1-T18` → `P1-T20`, `R2-T03`).
//!
//! Zero `unsafe` code (`#![forbid(unsafe_code)]`), zero shared mutable download state, bounded MPSC
//! backpressure, Bulkhead panic isolation (`JoinError::is_panic`), Hybrid Adaptive Bounded Chunk
//! Leases (`100%` HTTP/1.1 Keep-Alive reuse + Work Stealing), Two-Tier Crash-Safe Checkpoints,
//! Dual-Plane `EventBus`, and deadlock-free `L1..L4` lock ordering.

#![forbid(unsafe_code)]

pub mod actors;
pub mod failpoints;
pub mod host_capability;
pub mod rate_limiter;
pub mod scheduler;
pub mod supervisor;
mod supervisor_scheduler;
pub mod worker;

pub use actors::{
    BroadcastEventBus, DEFAULT_LIFECYCLE_CAPACITY, DualPlaneEventBus, EventRecvOutcome,
    EventSubscription, PersistenceHandle, PersistenceMsg, PriorityQueueScheduler,
    build_sidecar_snapshot,
};
pub use host_capability::{
    DEFAULT_CAP_DECAY_TTL_MS, DEFAULT_HOST_CAPABILITY_TTL_MS, HALF_OPEN_PROBE_INTERVAL_MS,
    HostCapabilityCache, MAX_HOST_CAPABILITY_ENTRIES, SmartHostProfileCache, VERIFIED_PROBE_MIN_NS,
};
pub use rate_limiter::{
    HierarchicalRateLimiter, MIN_BURST_BYTES, RatePermitGuard, TokenBucket, burst_capacity_bytes,
};
pub use scheduler::{
    ActorExitDisposition, MultiQueueScheduler, RemoveQueueOutcome, SchedulerActions, SubmitDecision,
};
pub use supervisor::EngineSupervisor;
pub use worker::{ActorControlMsg, EngineContext, run_download_actor};

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-engine"
}
