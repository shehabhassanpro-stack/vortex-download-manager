//! Supporting value objects and persistence bundle for [`Download`] (`C1-048`):
//! [`SafeBasename`], [`Resource`], and [`PersistedDownload`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vortex_error::TraceId;

use crate::DomainResult;
use crate::download::DownloadState;
use crate::range_set::SegmentMap;
use crate::sanitization::FilenameSanitizer;
use crate::value_objects::{
    CategoryId, Checksum, DownloadId, Priority, QueueId, ResumeValidators, Timestamps,
};

/// Strict single-component filesystem basename validated by [`FilenameSanitizer::validate_strict_filename`]
/// (`TH-01`, `C1-048`).
///
/// Rejects path separators (`/`, `\`), parent traversal (`..`), NTFS ADS (`:`), Windows reserved
/// device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM*`, `LPT*`),
/// Bidi/invisible spoofing codepoints, trailing dots/whitespace, and byte/UTF-16 length overflows.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SafeBasename(pub(crate) String);

impl SafeBasename {
    /// Strictly validates `raw` as a safe single basename without silent mutation (`TH-01`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if `raw` fails strict basename policy.
    pub fn try_new(raw: impl AsRef<str>) -> DomainResult<Self> {
        let clean = FilenameSanitizer::validate_strict_filename(raw.as_ref())?;
        Ok(Self(clean))
    }

    /// Borrows the validated basename string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SafeBasename {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SafeBasename {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<Path> for SafeBasename {
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl From<SafeBasename> for String {
    fn from(value: SafeBasename) -> Self {
        value.0
    }
}

impl TryFrom<String> for SafeBasename {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_new(&raw).map_err(|err| err.to_string())
    }
}

impl PartialEq<str> for SafeBasename {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SafeBasename {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for SafeBasename {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Remote resource descriptor (secrets such as cookies are stored encrypted in `SecretStore`,
/// never in plaintext inside `Resource` — `TH-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// Original URL requested by user or browser handoff.
    pub url: String,
    /// Final pinned URL resolved after HTTP redirects.
    pub final_url: Option<String>,
    /// Optional HTTP `Referer` URL.
    pub referrer: Option<String>,
    /// Optional CHIPS `top_level_site` origin (`https://example.com`).
    pub top_level_site: Option<String>,
    /// Browser `User-Agent` preserved from handoff.
    pub user_agent: Option<String>,
    /// Detected MIME type.
    pub mime_type: Option<String>,
    /// Non-secret custom headers (secret headers/cookies are stored in `SecretStore` keyed by `DownloadId`).
    pub headers: BTreeMap<String, String>,
    /// Indicates whether encrypted cookies/credentials exist in `SecretStore` for this download.
    pub has_secret_credentials: bool,
    /// Validators (`ETag`, `Last-Modified`, `Content-Length`) used for safe RFC 9110 resume.
    pub validators: ResumeValidators,
    /// Optional per-request HTTP `Range` lease byte ceiling (e.g., `9 MiB` for `YouTube`
    /// `googlevideo.com` anti-throttle bypass — `P2-T08a`). `None` uses default adaptive sizing.
    #[serde(default)]
    pub max_chunk_lease_bytes: Option<u64>,
}

impl Resource {
    /// Creates a minimal [`Resource`] for `url`.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            final_url: None,
            referrer: None,
            top_level_site: None,
            user_agent: None,
            mime_type: None,
            headers: BTreeMap::new(),
            has_secret_credentials: false,
            validators: ResumeValidators::default(),
            max_chunk_lease_bytes: None,
        }
    }

    /// Active fetch URL (`final_url` if pinned, otherwise `url`).
    #[must_use]
    pub fn effective_url(&self) -> &str {
        self.final_url.as_deref().unwrap_or(&self.url)
    }
}

/// Parameter bundle for constructing a new `Pending` [`Download`](super::Download) (`C1-053`).
#[derive(Debug, Clone)]
pub struct NewDownloadParams {
    /// Unique `UUIDv7` identifier.
    pub id: DownloadId,
    /// Remote HTTP/FTP resource metadata.
    pub resource: Resource,
    /// Redacted source URL safe for audit logs and `DownloadAdded`.
    pub url_redacted: String,
    /// Target save directory.
    pub save_dir: PathBuf,
    /// Raw file basename (strictly validated by [`Download::new_pending`](super::Download::new_pending)).
    pub file_name: String,
    /// Assigned category ID.
    pub category_id: CategoryId,
    /// Owning queue ID.
    pub queue_id: QueueId,
    /// Queue scheduling priority.
    pub priority: Priority,
    /// Optional expected cryptographic digest.
    pub expected_hash: Option<Checksum>,
    /// Creation Unix epoch timestamp in milliseconds.
    pub now_ms: i64,
    /// Distributed correlation `TraceId`.
    pub trace_id: TraceId,
}

/// Validated restoration bundle for hydrating a persisted [`Download`](super::Download) from SQLite
/// or `.vortex.meta` (`C1-048`).
#[derive(Debug, Clone)]
pub struct PersistedDownload {
    /// Unique `UUIDv7` identifier.
    pub id: DownloadId,
    /// Remote HTTP/FTP resource metadata.
    pub resource: Resource,
    /// Target save directory.
    pub save_dir: PathBuf,
    /// Raw persisted file basename (validated via [`SafeBasename::try_new`]).
    pub file_name: String,
    /// Persisted Type-State FSM state.
    pub state: DownloadState,
    /// Persisted validated `SegmentMap` (single source of `total_size` and `supports_range`).
    pub segments: SegmentMap,
    /// Queue scheduling priority.
    pub priority: Priority,
    /// Assigned category ID.
    pub category_id: CategoryId,
    /// Owning queue ID.
    pub queue_id: QueueId,
    /// Optional expected cryptographic digest.
    pub expected_hash: Option<Checksum>,
    /// Lifecycle timestamps.
    pub times: Timestamps,
}
