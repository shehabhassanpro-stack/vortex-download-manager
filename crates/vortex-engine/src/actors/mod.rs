//! Actor infrastructure (`DualPlaneEventBus`, single-writer `PersistenceActor`, and
//! `PriorityQueueScheduler` — `P1-T18`, `ADR-004`, `C2-007`, `C2-009`).

mod event_bus;
mod persistence;
mod priority_queue;

use tokio_util::sync::CancellationToken;
use vortex_application::SidecarMetadata;
use vortex_domain::{Download, RangeSet};

pub use event_bus::{
    BroadcastEventBus, DEFAULT_LIFECYCLE_CAPACITY, DualPlaneEventBus, EventRecvOutcome,
    EventSubscription,
};
pub use persistence::{PersistenceHandle, PersistenceMsg};
pub use priority_queue::PriorityQueueScheduler;

/// Builds a [`SidecarMetadata`] snapshot from a [`Download`] and its durably flushed [`RangeSet`].
#[must_use]
pub fn build_sidecar_snapshot(
    download: &Download,
    durable_ranges: RangeSet,
    updated_at_ms: i64,
) -> SidecarMetadata {
    SidecarMetadata {
        version: 1,
        download_id: download.id(),
        url: vortex_observability::RedactedUrl::parse(&download.resource().url).to_string(),
        final_url: download
            .resource()
            .final_url
            .as_deref()
            .map(|u| vortex_observability::RedactedUrl::parse(u).to_string()),
        file_name: download.file_name().to_owned(),
        save_dir: download.save_dir().to_path_buf(),
        total_size: download.total_size(),
        supports_range: download.supports_range(),
        validators: download.resource().validators.clone(),
        completed_ranges: durable_ranges,
        expected_hash: download.expected_hash().cloned(),
        updated_at_ms,
    }
}

/// Cooperative cancellation helper token wrapper.
#[must_use]
pub fn child_token(parent: &CancellationToken) -> CancellationToken {
    parent.child_token()
}
