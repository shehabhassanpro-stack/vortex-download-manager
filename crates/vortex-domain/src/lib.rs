//! Pure domain model for Vortex Download Manager (`crates/vortex-domain` — Level 1, zero I/O).
//!
//! Organizes 12 private domain submodules behind a curated crate-root public surface (`C1-044`):
//! - `value_objects`: `DownloadId`, `EventId`, `QueueId`, `CategoryId`, `WorkerId`, invariant-checked
//!   `ByteRange`, `Checksum` / manifest parser, RFC 9110 `ResumeValidators`, `Priority`, `Timestamps`
//! - `clock`: deterministic [`Clock`] trait, [`SystemClock`], and feature-gated `FakeClock`
//! - `range_set`: coalescing [`RangeSet`] (`BTreeMap<u64, u64>`) and boxed [`SegmentMap`]
//! - `download`: compact (`< 320 B`) Type-State [`Download`] aggregate root & [`NewDownloadParams`]
//! - `events`: immutable [`DomainEvent`]s, [`DomainEventEnvelope`], and [`NonNanF64`]
//! - `segmentation`: hybrid lease-based [`SegmentationPolicy`], [`SlidingWindowSpeed`], [`DualHorizonEwma`]
//! - `concurrency`: `BBRv3` [`AdaptiveConcurrencyController`], [`WindowedMinFilter`], [`RttEwma`], `End-Game` hedging
//! - `queue`: DST-aware [`Queue`], [`QueueSchedule`], [`LocalTimezone`], and [`QueuePriorityHeap`]
//! - `security`: zero-I/O `4 KiB` magic-byte, HTML-trap, double-extension, and PSL [`ContentSecurityInspector`]
//! - `sanitization`: [`FilenameSanitizer`], [`CanonicalUrl`], [`OriginKey`], RFC 6890 SSRF IP policy, [`CategorizationPolicy`]
//! - `url_canonicalizer`: deterministic viewer-to-direct [`UrlCanonicalizer`]
//! - `clipboard`: pure [`ClipboardUrlClassifier`] for automatic clipboard monitoring.

#![forbid(unsafe_code)]

mod clipboard;
mod clock;
mod concurrency;
mod download;
mod events;
mod numeric;
mod queue;
mod range_set;
mod sanitization;
mod security;
mod segmentation;
mod url_canonicalizer;
mod value_objects;

/// Canonical result alias for pure domain transitions.
pub type DomainResult<T> = Result<T, vortex_error::VortexError>;

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    "vortex-domain"
}

pub use clipboard::{
    ClipboardClassifierPolicy, ClipboardMediaKind, ClipboardUrlClassifier, ClipboardUrlMatch,
    MAX_CLIPBOARD_INPUT_BYTES,
};
#[cfg(any(test, feature = "test-utils"))]
pub use clock::FakeClock;
pub use clock::{Clock, SystemClock};
pub use concurrency::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, BbrPhase, ConcurrencyDecision,
    ConcurrencyObservation, DEFAULT_MIN_RTT_WINDOW_NS, RttEwma, StepDownReason, WindowedMinFilter,
    worth_hedging,
};
#[cfg(any(test, feature = "test-utils"))]
pub use concurrency::{
    ENDGAME_MAX_REMAINING_BYTES, ENDGAME_MIN_WORKER_REMAINING_BYTES, ENDGAME_REMAINING_FRACTION,
    compute_delay_gradient, compute_delay_inflation, compute_delay_pressure, compute_utility,
};
pub use download::{
    Download, DownloadCommand, DownloadState, LINK_REFRESH_PREFIX_BYTES, LinkRefreshUpdate,
    NewDownloadParams, PersistedDownload, Resource, SafeBasename, link_refresh_prefix_window,
};
pub use events::{DomainEvent, DomainEventEnvelope, NonNanF64, PostProcessStage};
#[cfg(any(test, feature = "test-utils"))]
pub use queue::WEEKDAY_ALL_MASK;
pub use queue::{
    CivilScheduleTime, DstRule, DstTransitionPoint, LocalCivilTime, LocalTimezone,
    MAX_QUEUE_PARALLEL, POST_ACTION_COUNTDOWN_SECS, PostCompleteAction, Queue, QueuePriorityHeap,
    QueueSchedule, Weekday,
};
pub use range_set::{ActiveSegment, RangeSet, SegmentMap, UnassignedGapsIter};
#[cfg(any(test, feature = "test-utils"))]
pub use range_set::{BIN_COMPLETED, BIN_REMAINING, VISUAL_BIN_COUNT};
#[cfg(any(test, feature = "test-utils"))]
pub use sanitization::MAX_FILENAME_BYTES;
pub use sanitization::{
    CanonicalUrl, CategorizationPolicy, CategoryRule, DEFAULT_FALLBACK_FILENAME, FilenameSanitizer,
    MAX_COLLISION_PROBES, MAX_FILENAME_UTF16_UNITS, MAX_URL_BYTES, OriginKey, is_forbidden_ssrf_ip,
    is_forbidden_v4, is_forbidden_v6,
};
#[cfg(any(test, feature = "test-utils"))]
pub use security::is_cross_origin_host;
pub use security::{
    ContentSecurityAssessment, ContentSecurityInspector, HIGH_RISK_EXECUTABLE_EXTENSIONS,
    MAGIC_SNIFF_WINDOW_BYTES, RiskLevel, SecurityWarningKind, extract_url_host,
    is_high_risk_executable_extension, registrable_domain,
};
pub use segmentation::{
    DualHorizonEwma, LEASE_ALIGN_BYTES, LeaseDecision, SLIDING_SPEED_WINDOW_NS, SegmentationPolicy,
    SlidingWindowSpeed, clamp_lease_span_to_ceiling, compute_chunk_lease_bytes_for_protocol,
    compute_proportional_split_offset, effective_lease_ceiling, initial_worker_stagger_ms,
};
#[cfg(any(test, feature = "test-utils"))]
pub use segmentation::{align_up_64kib, worker_phase_stagger, worth_splitting};
pub use url_canonicalizer::{CanonicalUrlResult, UrlCanonicalizer};
pub use value_objects::{
    ByteRange, CategoryId, Checksum, DownloadId, EtagValidator, EventId, HashAlgorithm,
    HttpDateValidator, IfRangeDirective, LastModifiedValidator, Priority, QueueId,
    RFC9110_STRONG_LM_MIN_AGE_SECS, ResumeValidators, Timestamps, WorkerId,
    parse_checksum_manifest,
};
