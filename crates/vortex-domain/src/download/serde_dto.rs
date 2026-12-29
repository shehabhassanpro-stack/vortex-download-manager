//! Validated `Serialize` / `Deserialize` persistence DTO for [`Download`] (`C1-048`).
//!
//! Enforces strict [`SafeBasename`] containment, `total_size` and `supports_range` lockstep
//! between `Download` and `SegmentMap`, unique `WorkerId`s, cursor bounds, and finite non-negative
//! `NonNanF64` speeds across every JSON / serde boundary.

use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::clock::domain_validation_trace_id;
use crate::download::state::DownloadState;
use crate::download::{Download, Resource, SafeBasename};
use crate::range_set::{RawSegmentMap, SegmentMap};
use crate::value_objects::{CategoryId, Checksum, DownloadId, Priority, QueueId, Timestamps};

#[derive(Serialize)]
struct DownloadWireRef<'a> {
    id: DownloadId,
    resource: &'a Resource,
    save_dir: &'a PathBuf,
    file_name: &'a str,
    total_size: Option<u64>,
    state: &'a DownloadState,
    segments: &'a SegmentMap,
    priority: Priority,
    category_id: &'a CategoryId,
    queue_id: &'a QueueId,
    supports_range: bool,
    expected_hash: Option<&'a Checksum>,
    times: &'a Timestamps,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDownload {
    id: DownloadId,
    resource: Resource,
    save_dir: PathBuf,
    file_name: String,
    total_size: Option<u64>,
    state: DownloadState,
    segments: RawSegmentMap,
    priority: Priority,
    category_id: CategoryId,
    queue_id: QueueId,
    supports_range: bool,
    expected_hash: Option<Checksum>,
    times: Timestamps,
}

impl Serialize for Download {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = DownloadWireRef {
            id: self.id,
            resource: &self.resource,
            save_dir: &self.save_dir,
            file_name: self.file_name.as_str(),
            total_size: self.total_size(),
            state: &self.state,
            segments: &self.segments,
            priority: self.priority,
            category_id: &self.category_id,
            queue_id: &self.queue_id,
            supports_range: self.supports_range(),
            expected_hash: self.expected_hash.as_deref(),
            times: &self.times,
        };
        wire.serialize(serializer)
    }
}

impl TryFrom<RawDownload> for Download {
    type Error = String;

    fn try_from(raw: RawDownload) -> Result<Self, Self::Error> {
        let file_name = SafeBasename::try_new(&raw.file_name).map_err(|err| err.to_string())?;
        let segments = raw.segments.into_validated(Some(raw.supports_range))?;
        if raw.total_size != segments.total_size() {
            return Err(format!(
                "Download total_size ({:?}) contradicts SegmentMap total_size ({:?})",
                raw.total_size,
                segments.total_size()
            ));
        }
        Self::validate_state_vs_segments(&raw.state, &segments, domain_validation_trace_id())
            .map_err(|err| err.to_string())?;
        Ok(Self {
            id: raw.id,
            resource: Box::new(raw.resource),
            save_dir: raw.save_dir,
            file_name,
            state: raw.state,
            segments,
            priority: raw.priority,
            category_id: raw.category_id,
            queue_id: raw.queue_id,
            expected_hash: raw.expected_hash.map(Box::new),
            times: raw.times,
        })
    }
}

impl<'de> Deserialize<'de> for Download {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawDownload::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}
