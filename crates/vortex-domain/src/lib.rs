//! Pure domain model for Vortex Download Manager (`crates/vortex-domain` — Level 1, zero I/O).
//!
//! Implements `P1-T01` → `P1-T05`:
//! - Value objects (`DownloadId`, `EventId`, `QueueId`, `CategoryId`, `WorkerId`, `ByteRange`,
//!   `Checksum`, RFC 9110 `ResumeValidators`, `Priority`, `Timestamps`) and deterministic [`Clock`]
//! - Coalescing [`RangeSet`] (`BTreeMap<u64, u64>`) + `512`-bin `<canvas>` state projection
//! - Explicit Type-State [`Download`] aggregate root & immutable [`DomainEvent`]s
//! - Hybrid Lease-Based [`SegmentationPolicy`] + Work Stealing + [`DualHorizonEwma`]
//! - Security-hardened [`FilenameSanitizer`] & [`CategorizationPolicy`].

#![forbid(unsafe_code)]

pub mod clipboard;
pub mod clock;
pub mod concurrency;
pub mod download;
pub mod events;
pub mod queue;
pub mod range_set;
pub mod sanitization;
pub mod security;
pub mod segmentation;
pub mod url_canonicalizer;
pub mod value_objects;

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
pub use clock::{Clock, FakeClock, SystemClock};
pub use concurrency::{
    AIMD_COOLDOWN_TICKS, AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, BbrPhase,
    ConcurrencyDecision, ConcurrencyObservation, DEFAULT_MIN_RTT_WINDOW_NS, DELAY_INFLATION_HIGH,
    DELAY_INFLATION_LOW, ENDGAME_MAX_REMAINING_BYTES, ENDGAME_MIN_STRAGGLER_ETA_SECS,
    ENDGAME_MIN_WORKER_REMAINING_BYTES, ENDGAME_REMAINING_FRACTION, ENDGAME_STRAGGLER_SPEED_RATIO,
    MIN_QUEUEING_DELAY_JITTER_US, PROBE_BW_COMMIT_MAX_DELAY_PSI, PROBE_BW_ENTER_MAX_DELAY_PSI,
    PROBE_BW_GAIN_MIN, PROBE_BW_INTERVAL_TICKS, RTT_EWMA_ALPHA, RTT_OUTLIER_SPIKE_MULTIPLIER,
    RttEwma, SLOW_START_GAIN_MIN, SLOW_START_MAX_DELAY_PSI, STEADY_CRUISE_BACKOFF_DELAY_PSI,
    STEADY_CRUISE_TICKS, StepDownReason, WindowedMinFilter, compute_delay_gradient,
    compute_delay_inflation, compute_delay_pressure, compute_utility, worth_hedging,
};
pub use download::{
    Download, DownloadCommand, DownloadState, LINK_REFRESH_PREFIX_BYTES, LinkRefreshUpdate,
    PersistedDownload, Resource, SafeBasename, link_refresh_prefix_window,
};
pub use events::{DomainEvent, DomainEventEnvelope, NonNanF64, PostProcessStage};
pub use queue::{
    CivilScheduleTime, DstRule, DstTransitionPoint, LocalCivilTime, LocalTimezone,
    MAX_QUEUE_PARALLEL, MAX_UTC_OFFSET_MINUTES, MIN_UTC_OFFSET_MINUTES, MINUTES_PER_DAY,
    POST_ACTION_COUNTDOWN_SECS, PostCompleteAction, Queue, QueuePriorityHeap, QueueSchedule,
    WEEKDAY_ALL_MASK, Weekday, unix_ms_to_weekday_and_minute,
};
pub use range_set::{
    ActiveSegment, BIN_COMPLETED, BIN_REMAINING, RangeSet, SegmentMap, UnassignedGapsIter,
    VISUAL_BIN_COUNT,
};
pub use sanitization::{
    CanonicalUrl, CategorizationPolicy, CategoryRule, DEFAULT_FALLBACK_FILENAME, FilenameSanitizer,
    MAX_COLLISION_PROBES, MAX_FILENAME_BYTES, MAX_FILENAME_UTF16_UNITS, MAX_URL_BYTES, OriginKey,
    is_forbidden_ssrf_ip, is_forbidden_v4, is_forbidden_v6,
};
pub use security::{
    ContentSecurityAssessment, ContentSecurityInspector, HIGH_RISK_EXECUTABLE_EXTENSIONS,
    MAGIC_SNIFF_WINDOW_BYTES, RiskLevel, SecurityWarningKind, extract_url_host,
    is_cross_origin_host, is_high_risk_executable_extension, registrable_domain,
};
pub use segmentation::{
    DualHorizonEwma, EWMA_TAU_FAST_SECS, EWMA_TAU_SLOW_SECS, HTTP2_MIN_CHUNK_LEASE_BYTES,
    HTTP2_TARGET_CHUNK_DURATION_SECS, LEASE_ALIGN_BYTES, LeaseDecision, MAX_CHUNK_LEASE_BYTES,
    MIN_CHUNK_LEASE_BYTES, MIN_SPLIT_REMAINING_BYTES, MIN_SPLIT_TIME_SAVING_SECS,
    SLIDING_SPEED_BUCKETS, SLIDING_SPEED_WINDOW_NS, SegmentationPolicy, SlidingWindowSpeed,
    TARGET_CHUNK_DURATION_SECS, align_down_64kib, align_up_64kib, clamp_lease_span_to_ceiling,
    compute_chunk_lease_bytes, compute_chunk_lease_bytes_for_protocol,
    compute_proportional_split_offset, effective_lease_ceiling, initial_worker_stagger_ms,
    worker_phase_stagger, worth_splitting,
};
pub use url_canonicalizer::{CanonicalUrlResult, UrlCanonicalizer};
pub use value_objects::{
    ByteRange, CategoryId, Checksum, DownloadId, EtagValidator, EventId, HashAlgorithm,
    HttpDateValidator, IfRangeDirective, LastModifiedValidator, Priority, QueueId,
    RFC9110_STRONG_LM_MIN_AGE_SECS, ResumeValidators, Timestamps, WorkerId,
    parse_checksum_manifest,
};
