//! Actor-based download engine (`crates/vortex-engine` — Level 3, `P1-T18` → `P1-T20`, `R2-T03`,
//! `R5-T06`).
//!
//! Zero `unsafe` code (`#![forbid(unsafe_code)]`), zero shared mutable download state, bounded MPSC
//! backpressure, Bulkhead panic isolation (`JoinError::is_panic`), Hybrid Adaptive Bounded Chunk
//! Leases (`100%` HTTP/1.1 Keep-Alive reuse + Work Stealing), Two-Tier Crash-Safe Checkpoints,
//! Dual-Plane `EventBus`, and deadlock-free `L1..L4` lock ordering behind a curated crate-root
//! facade (`C2-013`).

#![forbid(unsafe_code)]

mod actors;
#[cfg(any(feature = "failpoints", feature = "test-utils"))]
pub mod failpoints;
#[cfg(not(any(feature = "failpoints", feature = "test-utils")))]
mod failpoints;
mod host_capability;
mod numeric;
mod rate_limiter;
mod scheduler;
mod supervisor;
mod supervisor_scheduler;
mod worker;

pub use actors::{BroadcastEventBus, DualPlaneEventBus, EventRecvOutcome, EventSubscription};
pub use supervisor::{EngineSupervisor, SupervisorConfig};

#[cfg(any(test, feature = "test-utils"))]
pub use actors::PersistenceHandle;
#[cfg(any(test, feature = "test-utils"))]
pub use host_capability::{MAX_HOST_CAPABILITY_ENTRIES, SmartHostProfileCache};
#[cfg(any(test, feature = "test-utils"))]
pub use rate_limiter::{HierarchicalRateLimiter, RatePermitGuard};
#[cfg(any(test, feature = "test-utils"))]
pub use scheduler::{ActorExitDisposition, MultiQueueScheduler, SubmitDecision};
#[cfg(any(test, feature = "test-utils"))]
pub use worker::{ActorControlMsg, EngineContext, run_download_actor};

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-engine"
}
