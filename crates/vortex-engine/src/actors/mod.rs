//! Actor infrastructure (`DualPlaneEventBus`, single-writer `PersistenceActor`, and
//! sidecar snapshot builder — `P1-T18`, `ADR-004`, `C2-007`, `C2-009`, `C2-013`).

mod event_bus;
mod persistence;

use vortex_application::SidecarMetadata;
use vortex_domain::{Download, RangeSet};

pub use event_bus::{BroadcastEventBus, DualPlaneEventBus, EventRecvOutcome, EventSubscription};
pub use persistence::PersistenceHandle;

/// Builds a [`SidecarMetadata`] snapshot from a [`Download`] and its durably flushed [`RangeSet`].
#[must_use]
pub(crate) fn build_sidecar_snapshot(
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use vortex_domain::{
        ByteRange, CategoryId, DownloadId, NewDownloadParams, Priority, QueueId, Resource,
    };
    use vortex_error::TraceId;

    use super::*;

    #[test]
    fn build_sidecar_snapshot_redacts_url_secrets_and_preserves_ranges() {
        let trace = TraceId::new();
        let (dl, _) = Download::new_pending(NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://user:pass@cdn.example.com/file.zip?token=SECRET123"),
            url_redacted: "https://cdn.example.com/file.zip".to_owned(),
            save_dir: PathBuf::from("C:/Downloads"),
            file_name: "file.zip".to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        let mut ranges = RangeSet::new();
        ranges.insert(ByteRange::new(0, 4096, trace).unwrap());

        let snap = build_sidecar_snapshot(&dl, ranges.clone(), 2_000);
        assert_eq!(snap.download_id, dl.id());
        assert_eq!(snap.completed_ranges, ranges);
        assert_eq!(snap.updated_at_ms, 2_000);
        assert!(!snap.url.contains("SECRET123"));
        assert!(!snap.url.contains("pass"));
    }
}
