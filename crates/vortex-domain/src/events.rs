//! Immutable `DomainEvent` definitions (`P1-T03` / `C1-038` / `C1-042`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::clock::Clock;
use crate::value_objects::{
    ByteRange, CategoryId, Checksum, DownloadId, EventId, QueueId, WorkerId,
};

/// Finite, non-negative IEEE-754 `f64` (`>= 0.0`, rejecting `NaN` and `±Infinity`) with `-0.0`
/// canonicalized to `+0.0` so [`DomainEvent`] implements `Eq` and never emits JSON `null` (`C1-042`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[cfg_attr(feature = "specta", specta(transparent))]
pub struct NonNanF64(#[cfg_attr(feature = "specta", specta(type = f64))] u64);

impl NonNanF64 {
    /// Canonical `+0.0` value.
    pub const ZERO: Self = Self(0);

    /// Constructs a [`NonNanF64`] if `value` is finite and `>= 0.0` (`-0.0` normalizes to `+0.0`).
    #[must_use]
    pub fn try_new(value: f64) -> Option<Self> {
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let canonical = if value == 0.0 { 0.0_f64 } else { value };
        Some(Self(canonical.to_bits()))
    }

    /// Clamps any non-finite or negative value safely to [`Self::ZERO`].
    #[must_use]
    pub fn from_clamped(value: f64) -> Self {
        Self::try_new(value).unwrap_or(Self::ZERO)
    }

    /// Returns the underlying finite non-negative `f64`.
    #[must_use]
    pub const fn get(self) -> f64 {
        f64::from_bits(self.0)
    }
}

impl Default for NonNanF64 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl TryFrom<f64> for NonNanF64 {
    type Error = String;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::try_new(value)
            .ok_or_else(|| format!("NonNanF64 requires a finite non-negative number (got {value})"))
    }
}

impl From<NonNanF64> for f64 {
    fn from(value: NonNanF64) -> Self {
        value.get()
    }
}

impl fmt::Display for NonNanF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.get().fmt(f)
    }
}

impl Serialize for NonNanF64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.get())
    }
}

impl<'de> Deserialize<'de> for NonNanF64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = f64::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Sub-stage during `PostProcessing` (`FSCTL_SET_SPARSE` clear, MotW/AV scan, or Phase 2 media mux).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum PostProcessStage {
    /// Clearing sparse attribute (non-fatal) and performing atomic `.vortex` -> final rename.
    FinalizeFile,
    /// Writing Windows `:Zone.Identifier` (`MotW`) and running `IAttachmentExecute` AV check.
    SecurityScan,
    /// Remuxing audio/video/subtitle streams (`FFmpeg -c copy`).
    MediaMux,
}

/// Immutable envelope carrying correlation IDs and timestamp for every domain transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEventEnvelope {
    /// Unique time-sortable `UUIDv7` event ID.
    pub event_id: EventId,
    /// Aggregate root ID.
    pub download_id: DownloadId,
    /// Distributed correlation `TraceId`.
    pub trace_id: TraceId,
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: i64,
    /// Specific domain event payload.
    pub event: DomainEvent,
}

impl DomainEventEnvelope {
    /// Wraps `event` in a fresh [`DomainEventEnvelope`] with an `EventId` anchored to `timestamp_ms`.
    #[must_use]
    pub fn new(
        download_id: DownloadId,
        trace_id: TraceId,
        timestamp_ms: i64,
        event: DomainEvent,
    ) -> Self {
        Self {
            event_id: EventId::from_unix_ms(timestamp_ms),
            download_id,
            trace_id,
            timestamp_ms,
            event,
        }
    }

    /// Records `event` using a single deterministic timestamp sample from `clock` (`C1-038`).
    #[must_use]
    pub fn record_with_clock(
        download_id: DownloadId,
        trace_id: TraceId,
        clock: &dyn Clock,
        event: DomainEvent,
    ) -> Self {
        let timestamp_ms = clock.now_unix_ms();
        Self {
            event_id: EventId::from_unix_ms(timestamp_ms),
            download_id,
            trace_id,
            timestamp_ms,
            event,
        }
    }
}

/// Canonical domain events emitted by the `Download` aggregate root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DomainEvent {
    /// New download added in `Pending` state.
    DownloadAdded {
        /// Redacted source URL safe for audit logs.
        url_redacted: String,
        /// Sanitized file basename.
        file_name: String,
        /// Assigned category.
        category_id: CategoryId,
        /// Assigned queue.
        queue_id: QueueId,
    },
    /// Probe started against remote origin.
    ProbeStarted,
    /// Initial `GET bytes=0-` probe succeeded.
    ProbeCompleted {
        /// Total byte length if reported by origin.
        total_size: Option<u64>,
        /// Whether `206 Partial Content` range requests are supported.
        supports_range: bool,
        /// Redacted final URL after redirects.
        final_url_redacted: Option<String>,
    },
    /// Placed into queue waiting for a concurrency slot.
    DownloadQueued {
        /// Target queue ID.
        queue_id: QueueId,
    },
    /// Worker opened or leased a byte segment.
    SegmentStarted {
        /// Worker ID.
        worker_id: WorkerId,
        /// Assigned byte range.
        range: ByteRange,
    },
    /// Fast worker stole the unleased tail of a slower worker.
    SegmentSplit {
        /// Victim slow worker.
        from_worker: WorkerId,
        /// Stealing worker.
        new_worker: WorkerId,
        /// Stolen byte interval.
        stolen_range: ByteRange,
    },
    /// Periodic aggregated transfer progress update.
    ProgressTick {
        /// Completed bytes so far.
        downloaded_bytes: u64,
        /// Total expected bytes.
        total_size: Option<u64>,
        /// Fast-horizon speed (`tau = 1.5s`) in bytes/sec.
        speed_fast_bps: NonNanF64,
        /// Slow-horizon speed (`tau = 8.0s`) in bytes/sec.
        speed_slow_bps: NonNanF64,
        /// Stabilized ETA in seconds.
        eta_secs: Option<u64>,
        /// Active worker count.
        active_workers: u8,
    },
    /// User or disk-space monitor paused the download after durable flush.
    DownloadPaused {
        /// Durable bytes persisted on disk.
        downloaded_bytes: u64,
    },
    /// Download resumed (transitioning to `Probing` for RFC 9110 re-validation).
    DownloadResumed,
    /// Transient failure scheduled for Decorrelated Full-Jitter retry.
    RetryScheduled {
        /// 1-based retry attempt counter.
        attempt: u32,
        /// Delay before next attempt in milliseconds.
        retry_after_ms: u64,
        /// Error code that triggered backoff.
        code: ErrorCode,
    },
    /// Signed link expired (`403`/`410`) or remote validator mutated (`VTX-RES-002`/`003`).
    LinkExpired {
        /// Stable `VTX-RES-*` or `VTX-AUTH-*` code.
        code: ErrorCode,
        /// Sanitized reason detail.
        detail: String,
    },
    /// Expired URL replaced via Link Refresh after 64 KiB prefix sanity check.
    LinkRefreshed {
        /// Redacted new URL.
        new_url_redacted: String,
    },
    /// All bytes received; post-processing started.
    PostProcessingStarted {
        /// Active post-processing stage.
        stage: PostProcessStage,
    },
    /// Cryptographic hash verification started.
    VerificationStarted,
    /// File hash matched expected [`Checksum`].
    VerificationPassed {
        /// Verified checksum.
        checksum: Checksum,
    },
    /// File hash mismatched expected [`Checksum`].
    VerificationFailed {
        /// Expected checksum.
        expected: Checksum,
        /// Computed lowercase hex digest.
        actual_hex: String,
    },
    /// Download finalized atomically and ready for user.
    DownloadCompleted {
        /// Final file size in bytes.
        final_size_bytes: u64,
    },
    /// Download terminated with an unrecovered [`ApiError`].
    DownloadFailed {
        /// Boxed structured error contract keeping `DomainEvent` stack footprint compact (`C1-042`).
        error: Box<ApiError>,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn non_nan_f64_canonicalizes_neg_zero_orders_and_rejects_invalid() {
        assert_eq!(NonNanF64::try_new(-0.0), Some(NonNanF64::ZERO));
        assert_eq!(NonNanF64::try_new(0.0).unwrap().get().to_bits(), 0);
        assert!(NonNanF64::try_new(f64::NAN).is_none());
        assert!(NonNanF64::try_new(f64::INFINITY).is_none());
        assert!(NonNanF64::try_new(f64::NEG_INFINITY).is_none());
        assert!(NonNanF64::try_new(-0.0001).is_none());

        let a = NonNanF64::try_new(1.5).unwrap();
        let b = NonNanF64::try_new(1024.25).unwrap();
        assert!(a < b);
        assert_eq!(serde_json::to_string(&a).unwrap(), "1.5");
        assert_eq!(serde_json::from_str::<NonNanF64>("1.5").unwrap(), a);
        assert!(serde_json::from_str::<NonNanF64>("-1.0").is_err());
        assert!(serde_json::from_str::<NonNanF64>("null").is_err());
        assert!(
            std::mem::size_of::<DomainEvent>() <= 96,
            "DomainEvent must be <= 96 bytes, got {}",
            std::mem::size_of::<DomainEvent>()
        );
    }
}
