//! Structured logging, secret redaction, Flight Recorder, dynamic level reload,
//! global panic hook, and local metrics for Vortex (`crates/vortex-observability` — Level 1).
//!
//! Built in Phase 0 (`P0-T10`, `P0-T11`, `P0-T12`, `ADR-016`) and hardened in `R1-T02` / `R1-T03`
//! so every crate is observable, privacy-preserving, crash-safe, and Zero-Leakage verified.

#![forbid(unsafe_code)]

#[cfg(feature = "full")]
mod debug_timer;
#[cfg(feature = "full")]
mod flight_recorder;
#[cfg(feature = "full")]
mod logging;
mod metrics;
#[cfg(feature = "full")]
mod panic_hook;
mod redaction;
mod rotation;
mod sink_worker;

#[cfg(feature = "full")]
pub use flight_recorder::{
    DEFAULT_FLIGHT_RECORDER_CAPACITY, DEFAULT_FLIGHT_RECORDER_MAX_BYTES, FlightEvent,
    FlightRecorder, FlightRecorderLayer, MAX_FLIGHT_FIELD_BYTES,
};
#[cfg(feature = "full")]
pub use logging::{
    DEFAULT_DEBUG_MODE_DURATION, MAX_DEBUG_MODE_DURATION, ObservabilityConfig, ObservabilityError,
    ObservabilityHandle, build_subscriber, init_observability, install_panic_hook,
};
pub use metrics::{LatencyHistogram, LatencySnapshot, LocalMetrics, MetricsSnapshot};
pub use redaction::{
    RedactedUrl, SensitiveKeyScope, contains_residual_unredacted_secret, is_sensitive_key,
    is_sensitive_key_in_scope, might_contain_unredacted_secret, redact_sensitive_bytes,
    redact_sensitive_text, sanitize_path_for_export, secret_string_from_exact_utf8,
};
pub use rotation::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, DEFAULT_RETENTION_DAYS, RotatingFileConfig,
    SizeRotatingFile, WriteOutcome, is_numbered_archive_filename, is_storage_full_error,
};
pub use secrecy::{ExposeSecret, SecretBox, SecretString};
pub use sink_worker::{LogWorkerGuard, NonBlockingLogSink, SinkLineWriter};
pub use zeroize::Zeroize;
