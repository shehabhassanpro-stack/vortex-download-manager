//! Permanent error codes (`VTX-*`), categories, recoverability classifications, and user actions.
//!
//! Single-source declarative registry (`define_error_codes!`) eliminating parallel tables (`C1-005`),
//! dead `"errors.net.*"` i18n keys (`C1-001`), and hot-path `Vec` allocations (`C1-008`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::safe_int::SafeJsUint;

/// Returned when parsing an unknown protocol string into an error taxonomy enum.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} value: `{value}`")]
pub struct UnknownEnumValueError {
    /// Name of the target enum type.
    pub kind: &'static str,
    /// Unrecognized wire string.
    pub value: String,
}

macro_rules! define_string_enum {
    ($(#[$em:meta])* pub enum $name:ident ($kind:literal) { $($v:ident => ($w:literal, $d:literal)),+ $(,)? }) => {
        $(#[$em])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "specta", derive(specta::Type))]
        pub enum $name { $(#[doc = $d] $v,)+ }

        impl $name {
            /// Canonical protocol identifier string.
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $w,)+ } }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
        impl FromStr for $name {
            type Err = UnknownEnumValueError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($w => Ok(Self::$v),)+
                    _ => Err(UnknownEnumValueError { kind: $kind, value: s.to_owned() }),
                }
            }
        }
    };
}

define_string_enum! {
    /// High-level error category matching `Vortex-Architecture-Design.md` §23.1 & `Protocol-Spec.md`.
    pub enum ErrorCategory ("ErrorCategory") {
        Network => ("Network", "Network transport, DNS, TLS, and rate-limiting errors (`VTX-NET-*`)."),
        Resource => ("Resource", "Remote HTTP/FTP resource or validator errors (`VTX-RES-*`)."),
        Auth => ("Auth", "Authentication or proxy authorization errors (`VTX-AUTH-*`)."),
        Disk => ("Disk", "Local filesystem, permissions, disk space, and AV locking errors (`VTX-DISK-*`)."),
        Integrity => ("Integrity", "Cryptographic checksum or length verification errors (`VTX-INTG-*`)."),
        Database => ("Database", "SQLite database, migration, or config persistence errors (`VTX-DB-*`)."),
        Ipc => ("Ipc", "Native Messaging, Named Pipe, or IPC framing/version errors (`VTX-IPC-*`)."),
        Security => ("Security", "Security policy rejections (Path Traversal, UNC, SSRF, DRM) (`VTX-SEC-*`)."),
        Internal => ("Internal", "Isolated internal invariants or caught actor panics (`VTX-BUG-*`)."),
    }
}

#[cfg(test)]
impl ErrorCategory {
    /// Expected `VTX-<PREFIX>-` prefix for codes in this category.
    #[must_use]
    pub(crate) const fn code_prefix(self) -> &'static str {
        match self {
            Self::Network => "VTX-NET-",
            Self::Resource => "VTX-RES-",
            Self::Auth => "VTX-AUTH-",
            Self::Disk => "VTX-DISK-",
            Self::Integrity => "VTX-INTG-",
            Self::Database => "VTX-DB-",
            Self::Ipc => "VTX-IPC-",
            Self::Security => "VTX-SEC-",
            Self::Internal => "VTX-BUG-",
        }
    }
}

/// Recoverability classification guiding automated retries vs. user intervention (`P0-T09` / `C1-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "PascalCase")]
pub enum Recoverability {
    /// Transient failure eligible for backoff/jitter retries (optionally respecting `Retry-After`).
    Transient {
        /// Suggested retry delay in milliseconds when supplied by server or policy.
        #[serde(rename = "retryAfterMs", skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "specta", specta(optional))]
        retry_after_ms: Option<SafeJsUint>,
    },
    /// Cannot proceed automatically; UI surfaces an actionable control (e.g. Refresh Link).
    UserActionRequired,
    /// Terminal failure for the current attempt (e.g. 404, policy rejection, hash mismatch).
    Permanent,
    /// Automatically mitigated by fallback or self-healing (e.g. single-stream fallback, DB backup restore).
    SelfHealed,
    /// Unexpected internal fault or caught Actor panic isolated from sibling downloads.
    IsolatedBug,
}

impl Recoverability {
    /// Canonical protocol discriminant string.
    #[must_use]
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::Transient { .. } => "Transient",
            Self::UserActionRequired => "UserActionRequired",
            Self::Permanent => "Permanent",
            Self::SelfHealed => "SelfHealed",
            Self::IsolatedBug => "IsolatedBug",
        }
    }

    /// Returns `true` if automated retry is permitted.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Transient { .. })
    }

    /// Returns the retry-after hint in milliseconds when present.
    #[must_use]
    pub const fn retry_after_ms(self) -> Option<u64> {
        match self {
            Self::Transient {
                retry_after_ms: Some(ms),
            } => Some(ms.get()),
            _ => None,
        }
    }

    /// Constructs a [`Recoverability`] from its protocol kind string and optional `retry_after_ms`.
    ///
    /// # Errors
    /// Returns [`UnknownEnumValueError`] if `kind` is unrecognized, if a non-`Transient` variant
    /// carries `retry_after_ms`, or if `retry_after_ms` exceeds [`SafeJsUint::MAX`].
    pub fn from_wire(
        kind: &str,
        retry_after_ms: Option<u64>,
    ) -> Result<Self, UnknownEnumValueError> {
        if kind == "Transient" {
            let bounded = match retry_after_ms {
                Some(raw) => {
                    Some(
                        SafeJsUint::try_new(raw).ok_or_else(|| UnknownEnumValueError {
                            kind: "Recoverability.retryAfterMs",
                            value: raw.to_string(),
                        })?,
                    )
                }
                None => None,
            };
            return Ok(Self::Transient {
                retry_after_ms: bounded,
            });
        }
        let unit = match kind {
            "UserActionRequired" => Self::UserActionRequired,
            "Permanent" => Self::Permanent,
            "SelfHealed" => Self::SelfHealed,
            "IsolatedBug" => Self::IsolatedBug,
            _ => {
                return Err(UnknownEnumValueError {
                    kind: "Recoverability",
                    value: kind.to_owned(),
                });
            }
        };
        if retry_after_ms.is_some() {
            return Err(UnknownEnumValueError {
                kind: "Recoverability.retryAfterMs",
                value: format!("{kind} cannot carry retryAfterMs"),
            });
        }
        Ok(unit)
    }
}

fn deserialize_present_safe_js_uint<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SafeJsUint>, D::Error> {
    SafeJsUint::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverabilityWire {
    kind: String,
    #[serde(
        rename = "retryAfterMs",
        default,
        deserialize_with = "deserialize_present_safe_js_uint"
    )]
    retry_after_ms: Option<SafeJsUint>,
}

impl<'de> Deserialize<'de> for Recoverability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RecoverabilityWire::deserialize(deserializer)?;
        Self::from_wire(&wire.kind, wire.retry_after_ms.map(SafeJsUint::get))
            .map_err(de::Error::custom)
    }
}

define_string_enum! {
    /// Concrete remediation actions rendered as buttons in the 3-tier Error UX (`Design-System.md` §4.3).
    pub enum SuggestedAction ("SuggestedAction") {
        Retry => ("Retry", "Retry the failed operation."),
        RefreshLink => ("RefreshLink", "Launch browser Link Refresh flow for expired signed URLs."),
        ChangeFolder => ("ChangeFolder", "Choose a different destination folder."),
        FreeDiskSpace => ("FreeDiskSpace", "Prompt the user to free space on the target drive."),
        EnterCredentials => ("EnterCredentials", "Open credentials / proxy authentication prompt."),
        ReconnectDrive => ("ReconnectDrive", "Reconnect external drive (USB/NAS) and resume."),
        RestartFromBeginning => ("RestartFromBeginning", "Restart the download from byte 0."),
        UpdateVortex => ("UpdateVortex", "Update Vortex Desktop / Extension to match protocol versions."),
        ExportDiagnostics => ("ExportDiagnostics", "Open diagnostics drawer to export a sanitized diagnostic bundle."),
        CopyDiagnostics => ("CopyDiagnostics", "Copy `code + trace_id` to clipboard."),
        CheckConnection => ("CheckConnection", "Check network connectivity or DNS settings."),
        InspectUrl => ("InspectUrl", "Inspect or verify the download URL."),
        RepairBrowserBridge => ("RepairBrowserBridge", "Re-register browser Native Messaging host manifests."),
        OpenReferrerInBrowser => ("OpenReferrerInBrowser", "Open the original source/referrer webpage in the browser."),
        SyncSystemClock => ("SyncSystemClock", "Guide the user to synchronize their Windows system clock (`VTX-AUTH-002`)."),
        OpenWindowsSecurity => ("OpenWindowsSecurity", "Guide the user to inspect Windows Security / Defender quarantine history (`VTX-SEC-003`)."),
    }
}

macro_rules! define_error_codes {
    ($($v:ident => ($wire:literal, $cat:ident, $rec:expr, $acts:expr, $doc:literal)),+ $(,)?) => {
        /// Stable, permanent error code registry (`Vortex-Architecture-Design.md` §30.3).
        ///
        /// Generated from a single declarative table so `serde`, `specta`, `ALL`, `COUNT`,
        /// `ordinal()`, `default_message_key()`, and `default_actions()` cannot drift (`C1-005`).
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "specta", derive(specta::Type))]
        pub enum ErrorCode { $(#[doc = concat!("`", $wire, "`: ", $doc)] #[serde(rename = $wire)] $v,)+ }

        impl ErrorCode {
            /// Complete slice of every registered error code.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// Total number of registered canonical error codes (`29`).
            pub const COUNT: usize = Self::ALL.len();

            /// Dense `0..COUNT` ordinal matching `Self::ALL` index for lock-free metrics indexing.
            #[must_use]
            pub const fn ordinal(self) -> usize { self as usize }

            /// Returns the permanent wire code string (e.g. `"VTX-DISK-001"`).
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $wire,)+ } }

            /// Returns the owning [`ErrorCategory`].
            #[must_use]
            pub const fn category(self) -> ErrorCategory {
                match self { $(Self::$v => ErrorCategory::$cat,)+ }
            }

            /// Returns the default [`Recoverability`] defined by the error registry.
            #[must_use]
            pub const fn default_recoverability(self) -> Recoverability {
                match self { $(Self::$v => $rec,)+ }
            }

            /// Returns the canonical i18n lookup key (`"errors.VTX-..."`) for user-facing messages.
            #[must_use]
            pub const fn default_message_key(self) -> &'static str {
                match self { $(Self::$v => concat!("errors.", $wire),)+ }
            }

            /// Returns static default suggested user actions with zero heap allocations (`C1-008`).
            #[must_use]
            pub const fn default_actions(self) -> &'static [SuggestedAction] {
                match self { $(Self::$v => $acts,)+ }
            }
        }

        impl fmt::Display for ErrorCode {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }

        impl FromStr for ErrorCode {
            type Err = UnknownEnumValueError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$v),)+
                    _ => Err(UnknownEnumValueError { kind: "ErrorCode", value: s.to_owned() }),
                }
            }
        }
    };
}

const TRANSIENT_DEFAULT: Recoverability = Recoverability::Transient {
    retry_after_ms: None,
};

define_error_codes! {
    NetDnsFailure => ("VTX-NET-001", Network, TRANSIENT_DEFAULT, &[SuggestedAction::Retry, SuggestedAction::CheckConnection], "DNS resolution failed."),
    NetConnectionLost => ("VTX-NET-002", Network, TRANSIENT_DEFAULT, &[SuggestedAction::Retry], "Connection dropped or timed out."),
    NetTlsCertificate => ("VTX-NET-003", Network, Recoverability::Permanent, &[SuggestedAction::CopyDiagnostics], "TLS certificate verification failed (never silently bypassed)."),
    NetRateLimited => ("VTX-NET-004", Network, TRANSIENT_DEFAULT, &[SuggestedAction::Retry], "Server rate-limited requests (`429 Too Many Requests`)."),
    NetMalformedResponse => ("VTX-NET-005", Network, TRANSIENT_DEFAULT, &[SuggestedAction::Retry], "Malformed HTTP response or invalid `Content-Length`/`Content-Range`."),
    ResNotFound => ("VTX-RES-001", Resource, Recoverability::Permanent, &[SuggestedAction::InspectUrl], "Remote resource not found (`404 Not Found`)."),
    ResLinkExpired => ("VTX-RES-002", Resource, Recoverability::UserActionRequired, &[SuggestedAction::RefreshLink, SuggestedAction::OpenReferrerInBrowser], "Download link expired (`403` / `410`)."),
    ResResourceChanged => ("VTX-RES-003", Resource, Recoverability::UserActionRequired, &[SuggestedAction::RestartFromBeginning], "Remote file changed during resume (validator mismatch)."),
    ResRangeUnsupported => ("VTX-RES-004", Resource, Recoverability::SelfHealed, &[], "Server does not support byte ranges (`200` instead of `206`)."),
    ResConcurrencyCapped => ("VTX-RES-005", Resource, Recoverability::SelfHealed, &[], "Server enforces per-IP concurrency cap; engine stepped down seamlessly (`SelfHealed`)."),
    ResQuotaOrCaptcha => ("VTX-RES-006", Resource, Recoverability::UserActionRequired, &[SuggestedAction::OpenReferrerInBrowser, SuggestedAction::Retry], "Host requires human CAPTCHA verification or free-tier quota was exceeded (`ADR-011`)."),
    AuthRequired => ("VTX-AUTH-001", Auth, Recoverability::UserActionRequired, &[SuggestedAction::EnterCredentials], "Authentication (`401`) or proxy authentication (`407`) required."),
    AuthClockSkew => ("VTX-AUTH-002", Auth, Recoverability::UserActionRequired, &[SuggestedAction::SyncSystemClock, SuggestedAction::Retry], "Local system clock skew invalidated signed URL (`RequestTimeTooSkewed` / `Date` delta)."),
    DiskInsufficientSpace => ("VTX-DISK-001", Disk, Recoverability::UserActionRequired, &[SuggestedAction::ChangeFolder, SuggestedAction::FreeDiskSpace, SuggestedAction::Retry], "Insufficient disk space (`ENOSPC` or < 256 MB safety reserve)."),
    DiskPermissionDenied => ("VTX-DISK-002", Disk, Recoverability::UserActionRequired, &[SuggestedAction::ChangeFolder], "Write permission denied on target folder (`EACCES`)."),
    DiskFileLocked => ("VTX-DISK-003", Disk, TRANSIENT_DEFAULT, &[SuggestedAction::Retry], "File temporarily locked by AV or another process (`ERROR_SHARING_VIOLATION`)."),
    DiskVolumeDisconnected => ("VTX-DISK-004", Disk, Recoverability::UserActionRequired, &[SuggestedAction::ReconnectDrive, SuggestedAction::Retry], "External storage volume disconnected during transfer."),
    DiskFilesystemLimit => ("VTX-DISK-005", Disk, Recoverability::UserActionRequired, &[SuggestedAction::ChangeFolder], "File exceeds destination filesystem max size (e.g. `> 4 GiB - 1` on `FAT32`)."),
    DiskPartialFileMissing => ("VTX-DISK-006", Disk, Recoverability::UserActionRequired, &[SuggestedAction::RestartFromBeginning, SuggestedAction::ChangeFolder], "Partial `.vortex` file was removed externally before resuming (`UX-M03`)."),
    IntgHashMismatch => ("VTX-INTG-001", Integrity, Recoverability::Permanent, &[SuggestedAction::RestartFromBeginning], "File cryptographic hash or final size verification mismatch."),
    DbCorruptOrIncompatible => ("VTX-DB-001", Database, Recoverability::UserActionRequired, &[SuggestedAction::UpdateVortex, SuggestedAction::ExportDiagnostics], "SQLite corruption, migration failure, or newer schema incompatibility."),
    IpcCoreUnreachable => ("VTX-IPC-001", Ipc, TRANSIENT_DEFAULT, &[SuggestedAction::RepairBrowserBridge, SuggestedAction::Retry], "Browser extension / CLI could not reach Vortex Core."),
    IpcVersionMismatch => ("VTX-IPC-002", Ipc, Recoverability::UserActionRequired, &[SuggestedAction::UpdateVortex], "Incompatible IPC protocol version between client and Core."),
    IpcFrameInvalid => ("VTX-IPC-003", Ipc, Recoverability::Permanent, &[SuggestedAction::ExportDiagnostics, SuggestedAction::CopyDiagnostics], "Invalid IPC frame length (`0` or exceeds `MAX_FRAME_BYTES`)."),
    IpcRateLimited => ("VTX-IPC-004", Ipc, TRANSIENT_DEFAULT, &[SuggestedAction::Retry], "IPC client exceeded message rate limit (`> 100 msg/s`)."),
    SecPolicyViolation => ("VTX-SEC-001", Security, Recoverability::Permanent, &[SuggestedAction::CopyDiagnostics], "Security policy violation (Path Traversal, Symlink TOCTOU, UNC, SSRF, header/URL limits)."),
    SecDrmUnsupported => ("VTX-SEC-002", Security, Recoverability::Permanent, &[SuggestedAction::CopyDiagnostics], "Unsupported DRM protection detected (`ADR-011`)."),
    SecAntivirusQuarantined => ("VTX-SEC-003", Security, Recoverability::Permanent, &[SuggestedAction::OpenWindowsSecurity, SuggestedAction::CopyDiagnostics], "File quarantined or removed by OS Antivirus / Windows Defender (`UX-M06`)."),
    BugInternalIsolated => ("VTX-BUG-001", Internal, Recoverability::IsolatedBug, &[SuggestedAction::ExportDiagnostics, SuggestedAction::CopyDiagnostics], "Unexpected internal error or isolated Actor panic."),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn all_error_codes_are_unique_match_prefix_and_match_serde_rename() {
        let mut seen = BTreeSet::new();
        for (idx, &code) in ErrorCode::ALL.iter().enumerate() {
            let wire = code.as_str();
            assert!(
                seen.insert(wire),
                "duplicate error code wire string: {wire}"
            );
            assert!(
                wire.starts_with(code.category().code_prefix()),
                "{wire} does not match expected prefix {}",
                code.category().code_prefix()
            );
            assert_eq!(code.ordinal(), idx);

            let parsed: ErrorCode = wire.parse().unwrap();
            assert_eq!(parsed, code);

            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            let from_json: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, code);

            assert_eq!(code.to_string(), wire);
        }
        assert_eq!(seen.len(), 29);
        assert_eq!(ErrorCode::COUNT, 29);
        assert!("VTX-INVALID-999".parse::<ErrorCode>().is_err());
        assert!(serde_json::from_str::<ErrorCode>("\"VTX-NOPE-000\"").is_err());
    }

    #[test]
    fn all_29_error_codes_emit_canonical_vtx_message_keys() {
        assert_eq!(ErrorCode::ALL.len(), 29);
        for &code in ErrorCode::ALL {
            let expected = format!("errors.{}", code.as_str());
            assert_eq!(
                code.default_message_key(),
                expected,
                "C1-001: error code {code} emitted orphaned message key"
            );
        }
    }

    #[test]
    fn recoverability_wire_round_trip() {
        let cases = [
            Recoverability::Transient {
                retry_after_ms: SafeJsUint::try_new(1_500),
            },
            Recoverability::Transient {
                retry_after_ms: None,
            },
            Recoverability::UserActionRequired,
            Recoverability::Permanent,
            Recoverability::SelfHealed,
            Recoverability::IsolatedBug,
        ];

        for rec in cases {
            let decoded = Recoverability::from_wire(rec.kind_str(), rec.retry_after_ms()).unwrap();
            assert_eq!(decoded, rec);

            let json = serde_json::to_string(&rec).unwrap();
            assert!(
                !json.contains("null"),
                "must omit None retryAfterMs: {json}"
            );
            let from_json: Recoverability = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, rec);
        }
        assert!(Recoverability::from_wire("Bogus", None).is_err());
    }

    #[test]
    fn recoverability_strict_wire_and_db_corrupt_default() {
        // C1-006: VTX-DB-001 must default to UserActionRequired (not SelfHealed).
        assert_eq!(
            ErrorCode::DbCorruptOrIncompatible.default_recoverability(),
            Recoverability::UserActionRequired
        );

        // C1-006: Non-Transient variants must reject retryAfterMs on wire & JSON.
        assert!(Recoverability::from_wire("Permanent", Some(1_000)).is_err());
        assert!(
            serde_json::from_str::<Recoverability>(r#"{"kind":"Permanent","retryAfterMs":1000}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<Recoverability>(r#"{"kind":"Transient","retryAfterMs":null}"#)
                .is_err()
        );

        // C1-006: retryAfterMs > 2^53 - 1 must be rejected.
        let over_safe: u64 = 1_u64 << 53;
        assert!(Recoverability::from_wire("Transient", Some(over_safe)).is_err());
        assert!(
            serde_json::from_str::<Recoverability>(&format!(
                r#"{{"kind":"Transient","retryAfterMs":{over_safe}}}"#
            ))
            .is_err()
        );

        // C1-009: legacy snake_case alias must be rejected.
        assert!(
            serde_json::from_str::<Recoverability>(r#"{"kind":"Transient","retry_after_ms":1000}"#)
                .is_err()
        );
    }

    #[test]
    fn category_and_action_round_trip() {
        let categories = [
            ErrorCategory::Network,
            ErrorCategory::Resource,
            ErrorCategory::Auth,
            ErrorCategory::Disk,
            ErrorCategory::Integrity,
            ErrorCategory::Database,
            ErrorCategory::Ipc,
            ErrorCategory::Security,
            ErrorCategory::Internal,
        ];
        for cat in categories {
            assert_eq!(cat.as_str().parse::<ErrorCategory>().unwrap(), cat);
            assert_eq!(cat.to_string(), cat.as_str());
        }
        assert!("UnknownCat".parse::<ErrorCategory>().is_err());

        let actions = [
            SuggestedAction::Retry,
            SuggestedAction::RefreshLink,
            SuggestedAction::ChangeFolder,
            SuggestedAction::FreeDiskSpace,
            SuggestedAction::EnterCredentials,
            SuggestedAction::ReconnectDrive,
            SuggestedAction::RestartFromBeginning,
            SuggestedAction::UpdateVortex,
            SuggestedAction::ExportDiagnostics,
            SuggestedAction::CopyDiagnostics,
            SuggestedAction::CheckConnection,
            SuggestedAction::InspectUrl,
            SuggestedAction::RepairBrowserBridge,
            SuggestedAction::OpenReferrerInBrowser,
            SuggestedAction::SyncSystemClock,
            SuggestedAction::OpenWindowsSecurity,
        ];
        for action in actions {
            assert_eq!(action.as_str().parse::<SuggestedAction>().unwrap(), action);
            assert_eq!(action.to_string(), action.as_str());
        }
        assert!("UnknownAction".parse::<SuggestedAction>().is_err());
    }
}
