//! Download read-model, progress, staged capture, and checksum DTOs (`C1-073`, `C1-074`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vortex_domain::{
    CategoryId, Checksum, ContentSecurityAssessment, Download, DownloadState, HashAlgorithm,
    Priority, QueueId,
};
use vortex_error::{ApiError, SafeJsInt, SafeJsUint};
use vortex_observability::RedactedUrl;

/// Clamps non-finite (`NaN`, `±Infinity`) or negative transfer speeds to `0.0` (`C1-074`).
#[must_use]
pub const fn sanitize_speed_bps(speed_bps: f64) -> f64 {
    if speed_bps.is_finite() && speed_bps >= 0.0 {
        speed_bps
    } else {
        0.0
    }
}

/// Compact read-model row rendered in the virtualized main downloads table (`60 FPS` at `10,000+` rows).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DownloadSummaryDto {
    /// Hyphenated `UUIDv7` string.
    pub id: String,
    /// Sanitized file basename.
    pub file_name: String,
    /// Save directory path string.
    pub save_dir: String,
    /// Redacted origin/CDN domain or URL safe for UI & logs.
    pub display_url: String,
    /// Total file size in bytes (`None` if unknown).
    pub total_size: Option<SafeJsUint>,
    /// Downloaded bytes so far.
    pub downloaded_bytes: SafeJsUint,
    /// Canonical state slug (`"downloading"`, `"paused"`, `"completed"`, `"needs_attention"`, ...).
    pub state_slug: String,
    /// Live fast-horizon speed (`bytes/sec`, guaranteed finite `>= 0.0`).
    pub speed_bps: f64,
    /// Stabilized ETA in seconds.
    pub eta_secs: Option<SafeJsUint>,
    /// Active worker count (`0` when not downloading).
    pub active_workers: u8,
    /// Server range support flag.
    pub supports_range: bool,
    /// Category slug.
    pub category_id: CategoryId,
    /// Queue slug.
    pub queue_id: QueueId,
    /// Scheduling priority.
    pub priority: Priority,
    /// Created Unix timestamp (ms).
    pub created_at_ms: SafeJsInt,
    /// Completed Unix timestamp (ms).
    pub completed_at_ms: Option<SafeJsInt>,
    /// Structured error or attention reason when `failed` or `needs_attention`.
    pub error: Option<ApiError>,
}

#[derive(Deserialize)]
struct DownloadSummaryWire {
    id: String,
    file_name: String,
    save_dir: String,
    display_url: String,
    total_size: Option<SafeJsUint>,
    downloaded_bytes: SafeJsUint,
    state_slug: String,
    speed_bps: f64,
    eta_secs: Option<SafeJsUint>,
    active_workers: u8,
    supports_range: bool,
    category_id: CategoryId,
    queue_id: QueueId,
    priority: Priority,
    created_at_ms: SafeJsInt,
    completed_at_ms: Option<SafeJsInt>,
    error: Option<ApiError>,
}

impl<'de> Deserialize<'de> for DownloadSummaryDto {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = DownloadSummaryWire::deserialize(deserializer)?;
        Ok(Self {
            id: w.id,
            file_name: w.file_name,
            save_dir: w.save_dir,
            display_url: w.display_url,
            total_size: w.total_size,
            downloaded_bytes: w.downloaded_bytes,
            state_slug: w.state_slug,
            speed_bps: sanitize_speed_bps(w.speed_bps),
            eta_secs: w.eta_secs,
            active_workers: w.active_workers,
            supports_range: w.supports_range,
            category_id: w.category_id,
            queue_id: w.queue_id,
            priority: w.priority,
            created_at_ms: w.created_at_ms,
            completed_at_ms: w.completed_at_ms,
            error: w.error,
        })
    }
}

impl DownloadSummaryDto {
    /// Projects a domain [`Download`] into a UI-ready [`DownloadSummaryDto`] (redacting URLs,
    /// clamping non-finite speeds, and preserving stable `NeedsAttention.trace_id`).
    #[must_use]
    pub fn from_domain(d: &Download) -> Self {
        let (speed_bps, eta_secs, active_workers, error) = match d.state() {
            DownloadState::Downloading {
                active_workers,
                speed_fast_bps,
                eta_secs,
                ..
            } => (
                sanitize_speed_bps(speed_fast_bps.get()),
                eta_secs.map(SafeJsUint::saturating_new),
                *active_workers,
                None,
            ),
            DownloadState::Failed { error, .. } => (0.0, None, 0, Some((**error).clone())),
            DownloadState::NeedsAttention {
                reason_code,
                detail,
                trace_id,
            } => {
                let err =
                    ApiError::new(*reason_code, *trace_id).with_technical_detail(detail.clone());
                (0.0, None, 0, Some(err))
            }
            _ => (0.0, None, 0, None),
        };

        Self {
            id: d.id().to_string(),
            file_name: d.file_name().to_owned(),
            save_dir: d.save_dir().display().to_string(),
            display_url: RedactedUrl::parse(d.resource().effective_url()).to_string(),
            total_size: d.total_size().map(SafeJsUint::saturating_new),
            downloaded_bytes: SafeJsUint::saturating_new(d.downloaded_bytes()),
            state_slug: d.state().as_slug().to_owned(),
            speed_bps,
            eta_secs,
            active_workers,
            supports_range: d.supports_range(),
            category_id: d.category_id().clone(),
            queue_id: d.queue_id().clone(),
            priority: d.priority(),
            created_at_ms: SafeJsInt::saturating_new(d.times().created_at_ms()),
            completed_at_ms: d.times().completed_at_ms().map(SafeJsInt::saturating_new),
            error,
        }
    }
}

/// Throttled (`<= 10Hz`) live progress delta pushed to the UI & Progress Dialog (`§10.2.5`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ProgressSnapshotDto {
    /// Hyphenated `DownloadId`.
    pub download_id: String,
    /// Canonical state slug.
    pub state_slug: String,
    /// Completed bytes.
    pub downloaded_bytes: SafeJsUint,
    /// Total expected bytes.
    pub total_size: Option<SafeJsUint>,
    /// Fast EWMA speed (`tau = 1.5s`, bytes/sec, finite `>= 0.0`).
    pub speed_fast_bps: f64,
    /// Slow EWMA speed (`tau = 8.0s`, bytes/sec, finite `>= 0.0`).
    pub speed_slow_bps: f64,
    /// Stabilized ETA in seconds.
    pub eta_secs: Option<SafeJsUint>,
    /// Active parallel workers.
    pub active_workers: u8,
    /// Active transport protocol (`"HTTP/2"` or `"HTTP/1.1"` — `P1.7-T09`).
    pub protocol: Option<String>,
    /// Live concurrency mode (`"auto"`, `"capped"`, or `"fixed"` — `P1.7-T09`).
    pub concurrency_mode: Option<String>,
    /// 512-bin visual segment bar state (`0 = rem`, `1 = done`, `2..=33 = worker k`).
    pub bins: Vec<u8>,
}

impl ProgressSnapshotDto {
    /// Returns a copy with non-finite or negative speed values clamped to `0.0` (`C1-074`).
    #[must_use]
    pub const fn sanitized(mut self) -> Self {
        self.speed_fast_bps = sanitize_speed_bps(self.speed_fast_bps);
        self.speed_slow_bps = sanitize_speed_bps(self.speed_slow_bps);
        self
    }
}

#[derive(Serialize)]
struct ProgressSnapshotSer<'a> {
    download_id: &'a str,
    state_slug: &'a str,
    downloaded_bytes: SafeJsUint,
    total_size: Option<SafeJsUint>,
    speed_fast_bps: f64,
    speed_slow_bps: f64,
    eta_secs: Option<SafeJsUint>,
    active_workers: u8,
    protocol: &'a Option<String>,
    concurrency_mode: &'a Option<String>,
    bins: &'a [u8],
}

impl Serialize for ProgressSnapshotDto {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ProgressSnapshotSer {
            download_id: &self.download_id,
            state_slug: &self.state_slug,
            downloaded_bytes: self.downloaded_bytes,
            total_size: self.total_size,
            speed_fast_bps: sanitize_speed_bps(self.speed_fast_bps),
            speed_slow_bps: sanitize_speed_bps(self.speed_slow_bps),
            eta_secs: self.eta_secs,
            active_workers: self.active_workers,
            protocol: &self.protocol,
            concurrency_mode: &self.concurrency_mode,
            bins: &self.bins,
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct ProgressSnapshotWire {
    download_id: String,
    state_slug: String,
    downloaded_bytes: SafeJsUint,
    total_size: Option<SafeJsUint>,
    speed_fast_bps: f64,
    speed_slow_bps: f64,
    eta_secs: Option<SafeJsUint>,
    active_workers: u8,
    protocol: Option<String>,
    concurrency_mode: Option<String>,
    bins: Vec<u8>,
}

impl<'de> Deserialize<'de> for ProgressSnapshotDto {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = ProgressSnapshotWire::deserialize(deserializer)?;
        Ok(Self {
            download_id: w.download_id,
            state_slug: w.state_slug,
            downloaded_bytes: w.downloaded_bytes,
            total_size: w.total_size,
            speed_fast_bps: sanitize_speed_bps(w.speed_fast_bps),
            speed_slow_bps: sanitize_speed_bps(w.speed_slow_bps),
            eta_secs: w.eta_secs,
            active_workers: w.active_workers,
            protocol: w.protocol,
            concurrency_mode: w.concurrency_mode,
            bins: w.bins,
        })
    }
}

/// Detailed view model for the Progress Dialog & Properties Drawer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DownloadDetailsDto {
    /// Summary fields.
    pub summary: DownloadSummaryDto,
    /// Redacted referrer URL.
    pub referrer: Option<String>,
    /// MIME type.
    pub mime_type: Option<String>,
    /// Expected or verified checksum.
    pub checksum: Option<Checksum>,
    /// `true` iff `checksum` has been cryptographically verified against disk bytes (`P2-T04`).
    pub checksum_verified: bool,
    /// 512-bin `<canvas>` array.
    pub bins: Vec<u8>,
}

impl DownloadDetailsDto {
    /// Projects a domain [`Download`] into [`DownloadDetailsDto`].
    #[must_use]
    pub fn from_domain(d: &Download) -> Self {
        let (checksum, checksum_verified) = match d.state() {
            DownloadState::Completed {
                verified_checksum: Some(cs),
                ..
            } => (Some(cs.clone()), true),
            _ => (d.expected_hash().cloned(), false),
        };
        Self {
            summary: DownloadSummaryDto::from_domain(d),
            referrer: d
                .resource()
                .referrer
                .as_deref()
                .map(|r| RedactedUrl::parse(r).to_string()),
            mime_type: d.resource().mime_type.clone(),
            checksum,
            checksum_verified,
            bins: d.segments().render_512_bins().to_vec(),
        }
    }
}

/// Result of on-demand cryptographic integrity verification on a completed download (`P2-T04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ChecksumVerificationDto {
    /// Hash algorithm used (`blake3`, `sha256`, `sha1`, `md5`).
    pub algorithm: HashAlgorithm,
    /// Normalized lowercase expected hexadecimal digest.
    pub expected_hex: String,
    /// Normalized lowercase computed hexadecimal digest from disk bytes.
    pub actual_hex: String,
    /// `true` iff `actual_hex` matches `expected_hex`.
    pub matched: bool,
}

/// Duplicate detection match returned by `AHashMap` O(1) lookup (`P1-T21` & `P1-T33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DuplicateMatchDto {
    /// Existing `DownloadId` string.
    pub existing_id: String,
    /// Existing sanitized filename.
    pub file_name: String,
    /// Save directory string.
    pub save_dir: String,
    /// Existing state slug (`"completed"`, `"downloading"`, `"paused"`, ...).
    pub state_slug: String,
    /// Whether the final file already exists on disk.
    pub file_exists_on_disk: bool,
}

/// Pre-probed metadata returned to the "Add Download" dialog while the `16 MiB` stream stays warm (`0ms` start — `§15.4` & `P1-T33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct AddDownloadPreviewDto {
    /// Staged `DownloadId` holding the pre-opened `ByteStream` in RAM.
    pub staged_id: String,
    /// Redacted origin/CDN URL.
    pub display_url: String,
    /// Suggested sanitized filename.
    pub suggested_file_name: String,
    /// Suggested category ID.
    pub category_id: CategoryId,
    /// Suggested save directory.
    pub suggested_save_dir: String,
    /// Discovered file size in bytes.
    pub total_size: Option<SafeJsUint>,
    /// Whether `206 Partial Content` is supported.
    pub supports_range: bool,
    /// Free bytes available on `suggested_save_dir` volume (`None` if unknown).
    pub free_disk_bytes: Option<SafeJsUint>,
    /// Magic-byte, HTML-trap, double-extension, and cross-origin assessment (`P1.5-T02`).
    pub security: ContentSecurityAssessment,
    /// Optional duplicate warning (`Replace` / `Auto-Rename` / `Open Existing`).
    pub duplicate: Option<DuplicateMatchDto>,
    /// `true` if `UrlCanonicalizer` rewrote a public viewer page URL into a direct download link (`UX-M01`).
    pub canonical_url_transformed: bool,
    /// Optional provider hint (`"pixeldrain"`, `"github_blob"`, `"dropbox"`, `"interactive_viewer"`).
    pub url_provider_hint: Option<String>,
    /// Optional server-advertised digest captured from `Repr-Digest` / `Digest` / `Content-MD5` (`P2-T04`).
    pub server_checksum: Option<Checksum>,
}

/// Pending staged browser/manual download awaiting explicit user confirmation (`P1.5-T03`, `C1-074`).
///
/// Omits raw unredacted URLs (zero secret leakage to UI); confirmation resolves the target URL
/// server-side via `staged_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct StagedDownloadDto {
    /// Staged `DownloadId` holding the live `16 MiB` RAM stream.
    pub staged_id: String,
    /// Redacted URL safe for display in the confirmation UI.
    pub display_url: String,
    /// Suggested sanitized filename.
    pub suggested_file_name: String,
    /// Auto-detected category ID.
    pub category_id: CategoryId,
    /// Auto-resolved save directory.
    pub suggested_save_dir: String,
    /// Discovered file size in bytes.
    pub total_size: Option<SafeJsUint>,
    /// Whether `206 Partial Content` is supported.
    pub supports_range: bool,
    /// Free disk bytes on `suggested_save_dir`'s volume.
    pub free_disk_bytes: Option<SafeJsUint>,
    /// Magic-byte & anti-deception assessment (`P1.5-T02`).
    pub security: ContentSecurityAssessment,
    /// Optional duplicate match warning.
    pub duplicate: Option<DuplicateMatchDto>,
    /// Trigger origin (`"determining-filename"`, `"context-menu"`, `"manual"`).
    pub source: String,
    /// `true` if queued during a rapid burst (`> 1` unsolicited handoffs within `4s` — `TH-20`).
    pub burst_quarantined: bool,
    /// Unix timestamp (ms) when staged.
    pub created_at_ms: SafeJsInt,
    /// Unix timestamp (ms) when the warm stream expires if untouched.
    pub expires_at_ms: SafeJsInt,
    /// Optional server-advertised digest captured from `Repr-Digest` / `Digest` / `Content-MD5` (`P2-T04`).
    pub server_checksum: Option<Checksum>,
}

impl fmt::Debug for StagedDownloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedDownloadDto")
            .field("staged_id", &self.staged_id)
            .field("display_url", &RedactedUrl::parse(&self.display_url))
            .field("suggested_file_name", &self.suggested_file_name)
            .field("category_id", &self.category_id)
            .field("total_size", &self.total_size)
            .field("supports_range", &self.supports_range)
            .field("source", &self.source)
            .field("burst_quarantined", &self.burst_quarantined)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Result of `HandoffFromBrowser` (`Protocol-Spec.md` §2.2 & §4 — `Probe-Before-Commit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct BrowserHandoffResultDto {
    /// Created or staged `DownloadId` (when `accepted == true`).
    pub download_id: Option<String>,
    /// `true` ONLY after `probe_and_stream` succeeded within the `1,400ms` budget!
    pub accepted: bool,
    /// Whether an identical URL or target filename was already recorded.
    pub duplicate_found: bool,
    /// `true` when Extension must call `suggest()` so browser finishes on its original open TCP stream!
    pub fallback_to_browser: bool,
    /// Canonical fallback reason (`"waf_tls_bound"`, `"single_use_token"`, `"probe_timeout"`, ...).
    pub fallback_reason: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_speed_clamps_non_finite_and_negative_values_to_zero() {
        assert!((sanitize_speed_bps(1234.5) - 1234.5).abs() < f64::EPSILON);
        assert!(sanitize_speed_bps(-10.0).abs() < f64::EPSILON);
        assert!(sanitize_speed_bps(f64::NAN).abs() < f64::EPSILON);
        assert!(sanitize_speed_bps(f64::INFINITY).abs() < f64::EPSILON);
        assert!(sanitize_speed_bps(f64::NEG_INFINITY).abs() < f64::EPSILON);

        let snap = ProgressSnapshotDto {
            download_id: "id".to_owned(),
            state_slug: "downloading".to_owned(),
            downloaded_bytes: SafeJsUint::from(10_u32),
            total_size: Some(SafeJsUint::from(100_u32)),
            speed_fast_bps: f64::NAN,
            speed_slow_bps: f64::INFINITY,
            eta_secs: None,
            active_workers: 1,
            protocol: None,
            concurrency_mode: None,
            bins: Vec::new(),
        };
        let sanitized = snap.sanitized();
        assert!(sanitized.speed_fast_bps.abs() < f64::EPSILON);
        assert!(sanitized.speed_slow_bps.abs() < f64::EPSILON);
    }
}
