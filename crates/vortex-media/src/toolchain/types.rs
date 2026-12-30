//! Core public data structures and configuration types for [`crate::MediaToolchainManager`]
//! (`P2-T07`, `C3-029`, `C3-030`, `C3-031`, `C3-042`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::manifest::{ED25519_PUBLIC_KEY_LEN, current_target_triple, is_all_zero_public_key};

/// Canonical directory/identifier name for the `yt-dlp` sidecar binary.
pub(crate) const YT_DLP_TOOL_NAME: &str = "yt-dlp";

/// Canonical directory/identifier name for the GPLv3-only `ffmpeg-min` sidecar binary.
pub(crate) const FFMPEG_MIN_TOOL_NAME: &str = "ffmpeg-min";

/// Selects which sidecar binary or binaries must be verified before invocation (`C3-029`, `C3-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredTool {
    /// Verify only `yt-dlp` (metadata & playlist extraction never requires `ffmpeg`).
    YtDlpOnly,
    /// Verify only `ffmpeg-min` (native HLS/DASH muxing never requires `yt-dlp`).
    FfmpegOnly,
    /// Verify both `yt-dlp` and `ffmpeg-min`.
    Both,
}

/// Returns the default per-user toolchain root (`%LOCALAPPDATA%\Vortex\toolchains` on Windows,
/// falling back cleanly when `XDG_DATA_HOME` is empty on Unix — `C3-030`).
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn default_toolchains_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        non_empty_env_path("LOCALAPPDATA").map(|base| base.join("Vortex").join("toolchains"))
    }
    #[cfg(not(windows))]
    {
        non_empty_env_path("XDG_DATA_HOME")
            .or_else(|| non_empty_env_path("HOME").map(|h| h.join(".local").join("share")))
            .map(|base| base.join("Vortex").join("toolchains"))
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let val = std::env::var_os(key)?;
    if val.to_string_lossy().trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(val))
    }
}

/// Configuration for [`crate::MediaToolchainManager`].
#[derive(Debug, Clone)]
pub struct MediaToolchainConfig {
    /// Root directory for installed sidecar binaries (production default: `%LOCALAPPDATA%\Vortex\toolchains`).
    pub toolchains_root: PathBuf,
    /// Pinned 32-byte `Ed25519` public key verifying signed release manifests.
    pub public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Hard minimum accepted manifest epoch floor (anti-downgrade rollback protection).
    pub min_accepted_epoch: u64,
    /// Target triple selected from signed manifests (defaults to [`current_target_triple`]).
    pub target_triple: String,
    /// Whether network fetches may follow redirects to private/loopback IPs (`false` in production).
    pub allow_private_redirect: bool,
}

impl MediaToolchainConfig {
    /// Constructs and validates a [`MediaToolchainConfig`], rejecting the all-zero `[0u8; 32]`
    /// placeholder `Ed25519` public key fail-closed (`C3-029`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `public_key` is all-zero.
    pub fn try_new(
        toolchains_root: PathBuf,
        public_key: [u8; ED25519_PUBLIC_KEY_LEN],
        min_accepted_epoch: u64,
    ) -> AppResult<Self> {
        if is_all_zero_public_key(&public_key) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Rejected all-zero Ed25519 public key placeholder (C3-029)",
            ));
        }
        Ok(Self {
            toolchains_root,
            public_key,
            min_accepted_epoch,
            target_triple: current_target_triple().to_owned(),
            allow_private_redirect: false,
        })
    }

    /// Creates a baseline configuration targeting [`current_target_triple`] with private redirects disabled.
    ///
    /// Note: all-zero public keys are still rejected fail-closed by every cryptographic verification
    /// and installation operation on [`crate::MediaToolchainManager`]. Prefer [`Self::try_new`].
    #[must_use]
    pub fn new(
        toolchains_root: PathBuf,
        public_key: [u8; ED25519_PUBLIC_KEY_LEN],
        min_accepted_epoch: u64,
    ) -> Self {
        Self {
            toolchains_root,
            public_key,
            min_accepted_epoch,
            target_triple: current_target_triple().to_owned(),
            allow_private_redirect: false,
        }
    }
}

/// Verified descriptor of a single installed sidecar executable on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledTool {
    /// Logical tool identifier (`"yt-dlp"` or `"ffmpeg-min"`).
    pub tool: String,
    /// Verified upstream version string.
    pub version: String,
    /// Absolute/resolved executable path inside `toolchains_root`.
    pub executable_path: PathBuf,
    /// Verified 64-char lowercase hex `SHA-256` digest.
    pub sha256: String,
    /// Verified exact executable byte length.
    pub size_bytes: u64,
    /// Verified SPDX license identifier.
    pub license: String,
}

/// Verified pair of installed `yt-dlp` and GPLv3-only `ffmpeg-min` sidecar binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledToolchains {
    /// Target triple these installed binaries match.
    pub target_triple: String,
    /// Verified manifest epoch from which these binaries were installed.
    pub manifest_epoch: u64,
    /// Verified `yt-dlp` sidecar descriptor.
    pub yt_dlp: InstalledTool,
    /// Verified `ffmpeg-min` sidecar descriptor.
    pub ffmpeg_min: InstalledTool,
}

impl InstalledToolchains {
    /// Returns the verified local path to the `yt-dlp` sidecar executable.
    #[must_use]
    pub fn yt_dlp_path(&self) -> &Path {
        &self.yt_dlp.executable_path
    }

    /// Returns the verified local path to the minimal GPLv3 `ffmpeg` sidecar executable.
    #[must_use]
    pub fn ffmpeg_path(&self) -> &Path {
        &self.ffmpeg_min.executable_path
    }
}

/// Snapshot of on-disk sidecar installation status returned by [`crate::MediaToolchainManager::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolchainStatus {
    /// No verified toolchains have been installed yet.
    NotInstalled {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded (`0` if never installed or unverified).
        highest_epoch: u64,
    },
    /// Authenticated state exists but one or both sidecar executables are missing or non-regular.
    PartiallyInstalled {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded.
        highest_epoch: u64,
        /// `true` if `yt-dlp` is present as a non-reparse regular file matching signed size.
        yt_dlp_present: bool,
        /// `true` if `ffmpeg-min` is present as a non-reparse regular file matching signed size.
        ffmpeg_min_present: bool,
    },
    /// Both `yt-dlp` and `ffmpeg-min` are installed and backed by an Ed25519-signed manifest.
    Installed {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded.
        highest_epoch: u64,
        /// Cryptographically derived installed toolchain descriptors.
        toolchains: Box<InstalledToolchains>,
    },
}

impl ToolchainStatus {
    /// Returns `true` when both `yt-dlp` and `ffmpeg-min` are installed.
    #[must_use]
    pub const fn is_installed(&self) -> bool {
        matches!(self, Self::Installed { .. })
    }

    /// Returns the highest verified manifest epoch persisted in authenticated `state.json`.
    #[must_use]
    pub const fn highest_epoch(&self) -> u64 {
        match self {
            Self::NotInstalled { highest_epoch, .. }
            | Self::PartiallyInstalled { highest_epoch, .. }
            | Self::Installed { highest_epoch, .. } => *highest_epoch,
        }
    }

    /// Returns the installed toolchain descriptors when in [`Self::Installed`].
    #[must_use]
    pub fn installed(&self) -> Option<&InstalledToolchains> {
        match self {
            Self::Installed { toolchains, .. } => Some(toolchains.as_ref()),
            Self::NotInstalled { .. } | Self::PartiallyInstalled { .. } => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn config_try_new_rejects_all_zero_key_and_accepts_nonzero_key() {
        let zero_err = MediaToolchainConfig::try_new(PathBuf::from("/tmp/tc"), [0_u8; 32], 1)
            .expect_err("all-zero key must be rejected");
        assert_eq!(zero_err.code(), ErrorCode::SecPolicyViolation);

        let mut key = [0_u8; 32];
        key[0] = 0x5A;
        let ok = MediaToolchainConfig::try_new(PathBuf::from("/tmp/tc"), key, 3).unwrap();
        assert_eq!(ok.min_accepted_epoch, 3);
        assert!(!ok.allow_private_redirect);
    }

    #[test]
    fn toolchain_status_accessors_reflect_variants() {
        let not_inst = ToolchainStatus::NotInstalled {
            toolchains_root: PathBuf::from("/tmp"),
            highest_epoch: 0,
        };
        assert!(!not_inst.is_installed());
        assert_eq!(not_inst.highest_epoch(), 0);
        assert!(not_inst.installed().is_none());

        let partial = ToolchainStatus::PartiallyInstalled {
            toolchains_root: PathBuf::from("/tmp"),
            highest_epoch: 7,
            yt_dlp_present: true,
            ffmpeg_min_present: false,
        };
        assert!(!partial.is_installed());
        assert_eq!(partial.highest_epoch(), 7);
        assert!(partial.installed().is_none());
    }
}
