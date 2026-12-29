//! Privacy-safe clipboard detection and Link Refresh DTOs (`P2-T14`, `P2-T15`, `C1-073`, `C1-074`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use vortex_domain::CanonicalUrl;
use vortex_error::{ErrorCode, SafeJsInt, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::AppResult;

/// Invariant boolean marker that serializes exclusively as `false` and rejects `true` on
/// deserialization (`C1-074` — clipboard detections NEVER auto-start).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AlwaysFalse;

impl AlwaysFalse {
    /// Always returns `false`.
    #[must_use]
    pub const fn as_bool(self) -> bool {
        false
    }
}

impl Serialize for AlwaysFalse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(false)
    }
}

impl<'de> Deserialize<'de> for AlwaysFalse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = bool::deserialize(deserializer)?;
        if value {
            return Err(de::Error::invalid_value(
                de::Unexpected::Bool(true),
                &"boolean `false` (clipboard detections must never auto-start)",
            ));
        }
        Ok(Self)
    }
}

#[cfg(feature = "specta")]
impl specta::Type for AlwaysFalse {
    fn definition(types: &mut specta::Types) -> specta::datatype::DataType {
        <bool as specta::Type>::definition(types)
    }
}

/// Launch mode reported when initiating Link Refresh (`SADD §8.7` / `P2-T14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum LinkRefreshLaunchMode {
    /// A `TH-03`-validated `http(s)://` referrer was opened in the browser and extension capture mode was armed.
    ReferrerOpened,
    /// Extension capture mode was armed without launching a browser page; user can paste a fresh URL directly.
    ArmedManual,
}

/// Active Link Refresh session metadata returned to the Desktop UI (`P2-T14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct LinkRefreshSessionDto {
    /// Target `DownloadId` UUID string.
    pub download_id: String,
    /// Whether a validated referrer page was opened in the browser or manual URL paste should be emphasized.
    pub mode: LinkRefreshLaunchMode,
    /// Redacted `http(s)://` referrer URL, if available and safe.
    pub referrer_url: Option<String>,
    /// Session expiry Unix timestamp in milliseconds (`now + 10 min`).
    pub expires_at_ms: SafeJsInt,
}

/// High-level category of a clipboard URL detected by the secure monitor (`P2-T15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ClipboardDetectedKind {
    /// Direct downloadable file URL (matching `capture_extensions` or `UX-M01` canonicalized link).
    DirectFile,
    /// Supported video/audio/manifest media URL (`YouTube`, `HLS`, `DASH`).
    MediaUrl,
}

/// Privacy-safe clipboard URL detection payload (`P2-T15`, `ADR-019`, `C1-073`, `C1-074`).
///
/// - Uses canonical `snake_case` matching all other IPC DTOs (`C1-073`).
/// - Serializes ONLY redacted `display_url` (zero raw secret leakage on wire).
/// - `auto_start` is strictly [`AlwaysFalse`] (deserializing `true` fails closed).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ClipboardUrlDetectedDto {
    /// Redacted URL safe for display in the calm banner (`RedactedUrl`).
    display_url: String,
    /// Match classification (`"direct_file"` or `"media_url"`).
    kind: ClipboardDetectedKind,
    /// Sanitized suggested filename for direct file URLs (`None` for media URLs).
    suggested_filename: Option<String>,
    /// Lowercase matched file extension without dot, if present in the URL path.
    extension: Option<String>,
    /// Specific `YouTube`/HLS/DASH media kind for media URLs (`None` for direct files).
    media_kind: Option<vortex_domain::ClipboardMediaKind>,
    /// Strictly `false` (`P1.5-T01` / `P2-T15` / `C1-074` invariant — explicit confirmation required).
    auto_start: AlwaysFalse,
    /// Unix timestamp (ms) when detected.
    detected_at_ms: SafeJsInt,
}

impl fmt::Debug for ClipboardUrlDetectedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardUrlDetectedDto")
            .field("display_url", &RedactedUrl::parse(&self.display_url))
            .field("kind", &self.kind)
            .field("suggested_filename", &self.suggested_filename)
            .field("extension", &self.extension)
            .field("media_kind", &self.media_kind)
            .field("auto_start", &false)
            .field("detected_at_ms", &self.detected_at_ms)
            .finish()
    }
}

#[derive(Deserialize)]
struct ClipboardUrlDetectedWire {
    display_url: String,
    kind: ClipboardDetectedKind,
    suggested_filename: Option<String>,
    extension: Option<String>,
    media_kind: Option<vortex_domain::ClipboardMediaKind>,
    auto_start: AlwaysFalse,
    detected_at_ms: SafeJsInt,
}

impl<'de> Deserialize<'de> for ClipboardUrlDetectedDto {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ClipboardUrlDetectedWire::deserialize(deserializer)?;
        let canonical =
            CanonicalUrl::parse_download(&wire.display_url, false).map_err(de::Error::custom)?;
        Ok(Self {
            display_url: RedactedUrl::parse(canonical.as_str()).to_string(),
            kind: wire.kind,
            suggested_filename: wire.suggested_filename,
            extension: wire.extension,
            media_kind: wire.media_kind,
            auto_start: wire.auto_start,
            detected_at_ms: wire.detected_at_ms,
        })
    }
}

impl ClipboardUrlDetectedDto {
    /// Validates `raw_url` via [`CanonicalUrl::parse_download`] (forbidding embedded userinfo)
    /// and constructs a redacted [`ClipboardUrlDetectedDto`] with `auto_start = false`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw_url` is malformed, uses a forbidden scheme, or embeds userinfo.
    pub fn try_new(
        raw_url: &str,
        kind: ClipboardDetectedKind,
        suggested_filename: Option<String>,
        extension: Option<String>,
        media_kind: Option<vortex_domain::ClipboardMediaKind>,
        detected_at_ms: SafeJsInt,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        let canonical = CanonicalUrl::parse_download(raw_url, false).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Clipboard URL rejected by canonical download URL policy (TH-03)",
            )
        })?;
        Ok(Self {
            display_url: RedactedUrl::parse(canonical.as_str()).to_string(),
            kind,
            suggested_filename,
            extension,
            media_kind,
            auto_start: AlwaysFalse,
            detected_at_ms,
        })
    }

    /// Returns the redacted URL safe for display and UI prefill.
    #[must_use]
    pub fn display_url(&self) -> &str {
        &self.display_url
    }

    /// Returns the detected candidate kind.
    #[must_use]
    pub const fn kind(&self) -> ClipboardDetectedKind {
        self.kind
    }

    /// Returns the suggested sanitized filename, if any.
    #[must_use]
    pub fn suggested_filename(&self) -> Option<&str> {
        self.suggested_filename.as_deref()
    }

    /// Returns the matched file extension, if any.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.extension.as_deref()
    }

    /// Returns the matched media kind, if any.
    #[must_use]
    pub const fn media_kind(&self) -> Option<vortex_domain::ClipboardMediaKind> {
        self.media_kind
    }

    /// Strictly constant `false` (`C1-074` invariant).
    #[must_use]
    pub const fn auto_start(&self) -> bool {
        self.auto_start.as_bool()
    }

    /// Returns the validated detection Unix timestamp in milliseconds.
    #[must_use]
    pub const fn detected_at_ms(&self) -> SafeJsInt {
        self.detected_at_ms
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn always_false_and_clipboard_dto_fail_closed_on_auto_start_true_and_userinfo() {
        assert!(!AlwaysFalse.as_bool());
        assert_eq!(serde_json::to_string(&AlwaysFalse).unwrap(), "false");
        assert!(serde_json::from_str::<AlwaysFalse>("false").is_ok());
        assert!(serde_json::from_str::<AlwaysFalse>("true").is_err());

        let tid = TraceId::new();
        let dto = ClipboardUrlDetectedDto::try_new(
            "https://cdn.example.com/pkg.zip?token=SECRET123",
            ClipboardDetectedKind::DirectFile,
            Some("pkg.zip".to_owned()),
            Some("zip".to_owned()),
            None,
            SafeJsInt::saturating_new(5_000),
            tid,
        )
        .unwrap();
        assert!(!dto.auto_start());
        assert!(!dto.display_url().contains("SECRET123"));
        assert!(!format!("{dto:?}").contains("SECRET123"));

        let err = ClipboardUrlDetectedDto::try_new(
            "https://user:pass@cdn.example.com/pkg.zip",
            ClipboardDetectedKind::DirectFile,
            None,
            None,
            None,
            SafeJsInt::saturating_new(5_000),
            tid,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}
