//! `Download` aggregate root, `SafeBasename`, `Resource`, and explicit Type-State FSM
//! (`P1-T03`, `C1-045`..`C1-048` / `Vortex-Architecture-Design.md` §7.2–7.3).
//!
//! All `Download` fields are private and validated at construction and deserialization boundaries:
//! - `file_name` is guaranteed to be a validated [`SafeBasename`] (`TH-01`, `C1-048`).
//! - `segments` (`SegmentMap`) is the single source of truth for `total_size()`,
//!   `supports_range()`, and `downloaded_bytes()`.

mod fsm;
mod lifecycle;
mod link_refresh;
mod model;
mod serde_dto;
mod state;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use vortex_error::{ErrorCode, TraceId, VortexError};

pub use link_refresh::{LINK_REFRESH_PREFIX_BYTES, LinkRefreshUpdate, link_refresh_prefix_window};
pub use model::{PersistedDownload, Resource, SafeBasename};
pub use state::{DownloadCommand, DownloadState};

use crate::DomainResult;
use crate::events::{DomainEvent, DomainEventEnvelope, NonNanF64};
use crate::range_set::SegmentMap;
use crate::sanitization::FilenameSanitizer;
use crate::value_objects::{
    ByteRange, CategoryId, Checksum, DownloadId, Priority, QueueId, Timestamps, WorkerId,
};

/// `Download` Aggregate Root (`Vortex-Architecture-Design.md` §7.2, `C1-046`..`C1-048`).
///
/// All fields are strictly private; `segments` is the single source of truth for `total_size()`,
/// `supports_range()`, and `downloaded_bytes()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    id: DownloadId,
    resource: Resource,
    save_dir: PathBuf,
    file_name: SafeBasename,
    state: DownloadState,
    segments: SegmentMap,
    priority: Priority,
    category_id: CategoryId,
    queue_id: QueueId,
    expected_hash: Option<Checksum>,
    times: Timestamps,
}

impl Download {
    /// Creates a new `Download` in `Pending` state from a pre-validated [`SafeBasename`] and emits
    /// [`DomainEvent::DownloadAdded`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn try_new_pending(
        id: DownloadId,
        resource: Resource,
        url_redacted: String,
        save_dir: PathBuf,
        file_name: SafeBasename,
        category_id: CategoryId,
        queue_id: QueueId,
        priority: Priority,
        expected_hash: Option<Checksum>,
        now_ms: i64,
        trace_id: TraceId,
    ) -> (Self, DomainEventEnvelope) {
        let evt = DomainEventEnvelope::new(
            id,
            trace_id,
            now_ms,
            DomainEvent::DownloadAdded {
                url_redacted,
                file_name: file_name.as_str().to_owned(),
                category_id: category_id.clone(),
                queue_id: queue_id.clone(),
            },
        );
        let download = Self {
            id,
            resource,
            save_dir,
            file_name,
            state: DownloadState::Pending,
            segments: SegmentMap::new(None),
            priority,
            category_id,
            queue_id,
            expected_hash,
            times: Timestamps::new(now_ms),
        };
        (download, evt)
    }

    /// Creates a new `Download` in `Pending` state after strictly validating `file_name` (`C1-048`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `file_name` fails [`SafeBasename::try_new`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_pending(
        id: DownloadId,
        resource: Resource,
        url_redacted: String,
        save_dir: PathBuf,
        file_name: String,
        category_id: CategoryId,
        queue_id: QueueId,
        priority: Priority,
        expected_hash: Option<Checksum>,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<(Self, DomainEventEnvelope)> {
        let _ = FilenameSanitizer::validate_strict_filename(&file_name)?;
        let safe_name = SafeBasename(file_name);
        Ok(Self::try_new_pending(
            id,
            resource,
            url_redacted,
            save_dir,
            safe_name,
            category_id,
            queue_id,
            priority,
            expected_hash,
            now_ms,
            trace_id,
        ))
    }

    /// Rehydrates a persisted [`Download`] from SQLite or crash-recovery sidecar after validating
    /// basename containment and aggregate invariants (`C1-048`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid basename or `VTX-BUG-001` on state/segment contradiction.
    pub fn from_persisted(params: PersistedDownload, trace_id: TraceId) -> DomainResult<Self> {
        let file_name = SafeBasename::try_new(&params.file_name)?;
        Self::validate_state_vs_segments(&params.state, &params.segments, trace_id)?;
        Ok(Self {
            id: params.id,
            resource: params.resource,
            save_dir: params.save_dir,
            file_name,
            state: params.state,
            segments: params.segments,
            priority: params.priority,
            category_id: params.category_id,
            queue_id: params.queue_id,
            expected_hash: params.expected_hash,
            times: params.times,
        })
    }

    fn validate_state_vs_segments(
        state: &DownloadState,
        segments: &SegmentMap,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        match state {
            DownloadState::Downloading { supports_range, .. }
                if *supports_range != segments.supports_range() =>
            {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "DownloadState::Downloading supports_range disagrees with SegmentMap",
                ));
            }
            DownloadState::Paused {
                downloaded_bytes, ..
            } if segments.total_size().is_some_and(|t| *downloaded_bytes > t) => {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "DownloadState::Paused downloaded_bytes exceeds total_size",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Unique `UUIDv7` identifier.
    #[must_use]
    pub const fn id(&self) -> DownloadId {
        self.id
    }

    /// Borrows remote HTTP/FTP resource metadata.
    #[must_use]
    pub const fn resource(&self) -> &Resource {
        &self.resource
    }

    /// Mutably borrows remote resource metadata (e.g. setting MIME type or lease ceiling).
    pub const fn resource_mut(&mut self) -> &mut Resource {
        &mut self.resource
    }

    /// Target save directory (`save_dir`).
    #[must_use]
    pub fn save_dir(&self) -> &Path {
        &self.save_dir
    }

    /// Validated final file basename string slice.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.file_name.as_str()
    }

    /// Borrows the strongly typed [`SafeBasename`].
    #[must_use]
    pub const fn safe_file_name(&self) -> &SafeBasename {
        &self.file_name
    }

    /// Total file size in bytes (single source of truth from `segments`).
    #[must_use]
    pub const fn total_size(&self) -> Option<u64> {
        self.segments.total_size()
    }

    /// Whether server confirmed `206 Partial Content` range support (single source from `segments`).
    #[must_use]
    pub const fn supports_range(&self) -> bool {
        self.segments.supports_range()
    }

    /// Current Type-State FSM state.
    #[must_use]
    pub const fn state(&self) -> &DownloadState {
        &self.state
    }

    /// Borrows the coalesced completed `RangeSet` and active workers.
    #[must_use]
    pub const fn segments(&self) -> &SegmentMap {
        &self.segments
    }

    /// Queue scheduling priority.
    #[must_use]
    pub const fn priority(&self) -> Priority {
        self.priority
    }

    /// Automatic or user-selected category ID.
    #[must_use]
    pub const fn category_id(&self) -> &CategoryId {
        &self.category_id
    }

    /// Owning queue ID.
    #[must_use]
    pub const fn queue_id(&self) -> &QueueId {
        &self.queue_id
    }

    /// Optional expected cryptographic digest.
    #[must_use]
    pub const fn expected_hash(&self) -> Option<&Checksum> {
        self.expected_hash.as_ref()
    }

    /// Lifecycle timestamps.
    #[must_use]
    pub const fn times(&self) -> &Timestamps {
        &self.times
    }

    /// Path to the final destination file (`<save_dir>/<file_name>`).
    #[must_use]
    pub fn final_path(&self) -> PathBuf {
        self.save_dir.join(self.file_name.as_str())
    }

    /// Path to the active temporary file (`<save_dir>/<file_name>.vortex`).
    #[must_use]
    pub fn temp_path(&self) -> PathBuf {
        self.save_dir.join(format!("{}.vortex", self.file_name))
    }

    /// Path to the crash-recovery sidecar metadata file (`<save_dir>/<file_name>.vortex.meta`).
    #[must_use]
    pub fn meta_sidecar_path(&self) -> PathBuf {
        self.save_dir
            .join(format!("{}.vortex.meta", self.file_name))
    }

    /// Total durably/actively recorded bytes in `segments.completed`.
    #[must_use]
    pub const fn downloaded_bytes(&self) -> u64 {
        self.segments.completed_bytes()
    }

    /// Updates queue scheduling priority.
    pub fn set_priority(&mut self, priority: Priority, now_ms: i64) {
        self.priority = priority;
        self.times.touch_updated(now_ms);
    }

    /// Reassigns the owning queue ID.
    pub fn set_queue_id(&mut self, queue_id: QueueId, now_ms: i64) {
        self.queue_id = queue_id;
        self.times.touch_updated(now_ms);
    }

    /// Updates the assigned category ID.
    pub fn set_category_id(&mut self, category_id: CategoryId, now_ms: i64) {
        self.category_id = category_id;
        self.times.touch_updated(now_ms);
    }

    /// Updates the validated target filename (`SafeBasename`).
    pub fn set_file_name(&mut self, file_name: SafeBasename, now_ms: i64) {
        self.file_name = file_name;
        self.times.touch_updated(now_ms);
    }

    /// Updates the target save directory.
    pub fn set_save_dir(&mut self, save_dir: PathBuf, now_ms: i64) {
        self.save_dir = save_dir;
        self.times.touch_updated(now_ms);
    }

    /// Updates the expected cryptographic checksum.
    pub fn set_expected_hash(&mut self, expected_hash: Option<Checksum>, now_ms: i64) {
        self.expected_hash = expected_hash;
        self.times.touch_updated(now_ms);
    }

    /// Records a post-completion verified cryptographic checksum without mutating terminal state
    /// (`P2-T04`, `C1-046`).
    pub fn record_verified_checksum(&mut self, checksum: Checksum, now_ms: i64) {
        self.expected_hash = Some(checksum.clone());
        if let DownloadState::Completed {
            verified_checksum, ..
        } = &mut self.state
        {
            *verified_checksum = Some(checksum);
        }
        self.times.touch_updated(now_ms);
    }

    /// Reconciles an active download recovered after crash into a clean `Paused` state,
    /// preserving all durably committed `RangeSet` bytes.
    pub fn reconcile_crash_to_paused(&mut self, now_ms: i64) {
        if self.state.is_active() {
            self.segments.clear_active_workers();
            self.state = DownloadState::Paused {
                paused_at_ms: now_ms,
                downloaded_bytes: self.downloaded_bytes(),
            };
            self.times.touch_updated(now_ms);
        }
    }

    /// Places a non-terminal download into `Queued` state while awaiting a scheduler slot.
    pub fn mark_queued(&mut self, now_ms: i64) {
        if !matches!(self.state, DownloadState::Completed { .. }) {
            self.segments.clear_active_workers();
            self.state = DownloadState::Queued {
                queued_at_ms: now_ms,
            };
            self.times.touch_updated(now_ms);
        }
    }

    /// Locks in the actual byte length when an unknown-size stream finishes cleanly.
    ///
    /// # Errors
    /// Returns `VTX-RES-003` if `actual_total` is smaller than completed ranges.
    pub fn lock_unknown_total_size(
        &mut self,
        actual_total: u64,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if self.total_size().is_none() {
            self.segments.set_total_size(Some(actual_total), trace_id)?;
        }
        Ok(())
    }

    /// Resets completed and active progress when the partial `.vortex` file was removed externally
    /// (`UX-M03` anti-hole guard).
    pub fn reset_missing_partial_progress(&mut self) {
        self.segments.reset_progress();
    }

    /// Records a validated completed byte range directly into `segments.completed`.
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `chunk.end()` exceeds `total_size()`.
    pub fn record_completed_range(
        &mut self,
        chunk: ByteRange,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        self.segments.record_completed_range(chunk, trace_id)
    }

    /// Aborts a secondary worker and reclaims its uncovered subranges.
    pub fn abort_and_reclaim_worker(&mut self, worker_id: WorkerId) -> Vec<ByteRange> {
        self.segments.abort_and_reclaim_worker(worker_id)
    }

    /// Clears all transient active worker assignments.
    pub fn clear_active_workers(&mut self) {
        self.segments.clear_active_workers();
    }

    /// Mirrors live active worker segments from an authoritative worker [`SegmentMap`].
    pub fn sync_active_segments_from(&mut self, other: &SegmentMap) {
        self.segments.sync_active_from(other);
    }

    /// Updates live transfer metrics while in `Downloading` state (clamping speeds to [`NonNanF64`]).
    pub fn update_live_transfer_snapshot(
        &mut self,
        active_workers: u8,
        speed_fast_bps: f64,
        speed_slow_bps: f64,
        eta_secs: Option<u64>,
    ) {
        if matches!(
            self.state,
            DownloadState::Downloading { .. } | DownloadState::Probing { .. }
        ) {
            self.state = DownloadState::Downloading {
                active_workers,
                speed_fast_bps: NonNanF64::from_clamped(speed_fast_bps),
                speed_slow_bps: NonNanF64::from_clamped(speed_slow_bps),
                eta_secs,
                supports_range: self.supports_range(),
            };
        }
    }
}
