//! Explicit 11-state Type-State FSM enum (`DownloadState`) and validated command surface
//! (`DownloadCommand`) for the `Download` aggregate root (`P1-T03`, `C1-046`..`C1-048`).

use serde::{Deserialize, Serialize};
use vortex_error::{ApiError, ErrorCode, TraceId};

#[cfg(any(test, feature = "test-utils"))]
use crate::download::link_refresh::LinkRefreshUpdate;
use crate::events::{NonNanF64, PostProcessStage};
#[cfg(any(test, feature = "test-utils"))]
use crate::value_objects::{ByteRange, WorkerId};
use crate::value_objects::{Checksum, HashAlgorithm, ResumeValidators};

/// Explicit Type-State Finite State Machine for `Download` (`Vortex-Architecture-Design.md` §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DownloadState {
    /// Newly added; awaiting user confirmation or immediate start.
    Pending,
    /// Performing `GET Range: bytes=0-` probe or resume re-validation.
    Probing {
        /// Probe start timestamp (ms).
        started_at_ms: i64,
    },
    /// Probe succeeded; waiting for an available concurrency slot in its `Queue`.
    Queued {
        /// Queue entry timestamp (ms).
        queued_at_ms: i64,
    },
    /// Actively transferring bytes via `1..=N` connection workers.
    Downloading {
        /// Number of currently running connection workers.
        active_workers: u8,
        /// Fast-horizon EWMA speed (`tau = 1.5s`, guaranteed finite non-negative `NonNanF64`).
        speed_fast_bps: NonNanF64,
        /// Slow-horizon EWMA speed (`tau = 8.0s`, guaranteed finite non-negative `NonNanF64`).
        speed_slow_bps: NonNanF64,
        /// Stabilized ETA in seconds.
        eta_secs: Option<u64>,
        /// Whether server confirmed `206 Partial Content` range support.
        supports_range: bool,
    },
    /// Cleanly paused after a durable checkpoint (`FlushFileBuffers` + `SQLite COMMIT`).
    Paused {
        /// Pause timestamp (ms).
        paused_at_ms: i64,
        /// Durable bytes persisted on disk.
        downloaded_bytes: u64,
    },
    /// Waiting out Decorrelated Full-Jitter backoff after transient network failure.
    Retrying {
        /// 1-based retry attempt count.
        attempt: u32,
        /// Scheduled wakeup Unix timestamp (ms).
        next_retry_at_ms: i64,
        /// Transient `ErrorCode` that caused retry.
        last_error: ErrorCode,
    },
    /// Requires user intervention (expired link `VTX-RES-002`, mutated validator `VTX-RES-003`, disk full `VTX-DISK-001`).
    NeedsAttention {
        /// Stable `ErrorCode` explaining required user action.
        reason_code: ErrorCode,
        /// Sanitized human/diagnostic context.
        detail: String,
        /// Persisted correlation `TraceId` captured when entering `NeedsAttention` (`C1-074`).
        #[serde(default = "TraceId::new")]
        trace_id: TraceId,
    },
    /// All bytes received; running post-processing (sparse clear + atomic rename + MotW/AV or mux).
    PostProcessing {
        /// Current post-processing stage.
        stage: PostProcessStage,
    },
    /// Computing cryptographic digest (`BLAKE3` / `SHA-256` / `SHA-1` / `MD5`) on blocking pool.
    Verifying {
        /// Hash algorithm in progress.
        algorithm: HashAlgorithm,
    },
    /// Terminal completed state; `.vortex` temp file atomically renamed to final target.
    Completed {
        /// Completion Unix timestamp (ms).
        completed_at_ms: i64,
        /// Final verified file size on disk.
        final_size_bytes: u64,
        /// Verified checksum if integrity check ran.
        verified_checksum: Option<Checksum>,
    },
    /// Failed state carrying full structured [`ApiError`] (retriable manually via `StartProbe`).
    Failed {
        /// Failure Unix timestamp (ms).
        failed_at_ms: i64,
        /// Boxed structured error contract keeping `DownloadState` stack footprint compact (`C1-052`).
        error: Box<ApiError>,
    },
}

impl DownloadState {
    /// Canonical lowercase status slug used in SQLite indices and UI filters.
    #[must_use]
    pub const fn as_slug(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Probing { .. } => "probing",
            Self::Queued { .. } => "queued",
            Self::Downloading { .. } => "downloading",
            Self::Paused { .. } => "paused",
            Self::Retrying { .. } => "retrying",
            Self::NeedsAttention { .. } => "needs_attention",
            Self::PostProcessing { .. } => "post_processing",
            Self::Verifying { .. } => "verifying",
            Self::Completed { .. } => "completed",
            Self::Failed { .. } => "failed",
        }
    }

    /// Returns `true` if the download occupies an active transfer slot.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Probing { .. }
                | Self::Downloading { .. }
                | Self::Retrying { .. }
                | Self::PostProcessing { .. }
                | Self::Verifying { .. }
        )
    }
}

/// Commands accepted by [`crate::Download::apply`] to drive validated state transitions.
#[derive(Debug, Clone)]
pub enum DownloadCommand {
    /// Start initial probe (`Pending | Failed | Queued | Retrying | NeedsAttention -> Probing`).
    StartProbe,
    /// Complete probe and move to `Queued` (if `queue_full`) or `Downloading`.
    CompleteProbe {
        /// Resolved content length.
        total_size: Option<u64>,
        /// Server range capability.
        supports_range: bool,
        /// Fresh resume validators.
        validators: ResumeValidators,
        /// Pinned final URL after redirects.
        final_url: Option<String>,
        /// Optional updated strictly validated filename from `Content-Disposition`.
        resolved_file_name: Option<String>,
        /// Whether the target queue has reached `max_parallel`.
        queue_full: bool,
        /// Redacted final URL for event logging.
        final_url_redacted: Option<String>,
    },
    /// Slot became available (`Queued -> Downloading`).
    PromoteFromQueue {
        /// Whether range requests are supported.
        supports_range: bool,
    },
    /// Register a new worker segment lease.
    #[cfg(any(test, feature = "test-utils"))]
    StartWorkerSegment {
        /// Worker ID.
        worker_id: WorkerId,
        /// Assigned byte interval.
        assigned_range: ByteRange,
        /// Initial bounded chunk lease end.
        lease_end: u64,
    },
    /// Record work-stealing split between two workers.
    #[cfg(any(test, feature = "test-utils"))]
    RecordSplit {
        /// Slow worker whose unleased tail was split.
        from_worker: WorkerId,
        /// Fast worker stealing `[stolen_range.start, stolen_range.end)`.
        new_worker: WorkerId,
        /// Stolen interval.
        stolen_range: ByteRange,
        /// Initial bounded chunk lease end for `new_worker`.
        lease_end: u64,
    },
    /// Record written chunk and EWMA speed snapshot (`Downloading`).
    #[cfg(any(test, feature = "test-utils"))]
    RecordProgress {
        /// Worker that wrote `chunk`.
        worker_id: WorkerId,
        /// Written byte interval.
        chunk: ByteRange,
        /// Fast-horizon EWMA speed (`tau = 1.5s`).
        speed_fast_bps: f64,
        /// Slow-horizon EWMA speed (`tau = 8.0s`).
        speed_slow_bps: f64,
        /// Stabilized ETA in seconds.
        eta_secs: Option<u64>,
    },
    /// Pause active/queued/retrying/needs-attention download (idempotent if already `Paused`).
    Pause,
    /// Resume from `Paused` or `NeedsAttention` (`-> Probing` for RFC 9110 validator check).
    Resume,
    /// Schedule transient retry (`Downloading | Probing | Retrying -> Retrying`).
    ScheduleRetry {
        /// 1-based attempt number.
        attempt: u32,
        /// Backoff delay in ms.
        retry_after_ms: u64,
        /// Transient error code.
        code: ErrorCode,
    },
    /// Backoff elapsed (`Retrying -> Downloading`).
    #[cfg(any(test, feature = "test-utils"))]
    BackoffElapsed {
        /// Whether range requests are supported.
        supports_range: bool,
    },
    /// Transition to `NeedsAttention` (link expired `403`/`410`, validator mismatch, or low disk).
    MarkNeedsAttention {
        /// Reason error code.
        reason_code: ErrorCode,
        /// Sanitized explanation.
        detail: String,
    },
    /// Unified verified Link Refresh command delegating directly to [`crate::Download::apply_link_refresh`] (`C1-047`).
    #[cfg(any(test, feature = "test-utils"))]
    RefreshLink(Box<LinkRefreshUpdate>),
    /// Transition `Downloading -> PostProcessing` once all bytes are written.
    BeginPostProcessing {
        /// Stage to enter.
        stage: PostProcessStage,
    },
    /// Transition `PostProcessing -> Verifying` (when `expected_hash` is present) or `PostProcessing -> Completed`.
    AdvanceAfterPostProcessing {
        /// Verified final size on disk (used when no hash check is configured).
        final_size_bytes: u64,
    },
    /// Record cryptographic hash verification outcome (`Verifying -> Completed | Failed`).
    CompleteVerification {
        /// Computed lowercase hex digest.
        actual_hex: String,
        /// Final file size on disk.
        final_size_bytes: u64,
    },
    /// Transition to `Failed` on unrecoverable error (strictly rejected from `Completed`).
    Fail {
        /// Structured `ApiError`.
        error: ApiError,
    },
}

impl DownloadCommand {
    /// Human-readable command name for diagnostic error messages.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::StartProbe => "StartProbe",
            Self::CompleteProbe { .. } => "CompleteProbe",
            Self::PromoteFromQueue { .. } => "PromoteFromQueue",
            #[cfg(any(test, feature = "test-utils"))]
            Self::StartWorkerSegment { .. } => "StartWorkerSegment",
            #[cfg(any(test, feature = "test-utils"))]
            Self::RecordSplit { .. } => "RecordSplit",
            #[cfg(any(test, feature = "test-utils"))]
            Self::RecordProgress { .. } => "RecordProgress",
            Self::Pause => "Pause",
            Self::Resume => "Resume",
            Self::ScheduleRetry { .. } => "ScheduleRetry",
            #[cfg(any(test, feature = "test-utils"))]
            Self::BackoffElapsed { .. } => "BackoffElapsed",
            Self::MarkNeedsAttention { .. } => "MarkNeedsAttention",
            #[cfg(any(test, feature = "test-utils"))]
            Self::RefreshLink(_) => "RefreshLink",
            Self::BeginPostProcessing { .. } => "BeginPostProcessing",
            Self::AdvanceAfterPostProcessing { .. } => "AdvanceAfterPostProcessing",
            Self::CompleteVerification { .. } => "CompleteVerification",
            Self::Fail { .. } => "Fail",
        }
    }
}
