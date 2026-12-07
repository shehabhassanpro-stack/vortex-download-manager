//! Single-flight, cryptographically verified on-demand [`MediaToolchainManager`] (`P2-T07`).

use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vortex_application::{
    AppResult, ByteSource, PlatformIntegration, ProbeOutcome, ResourceRequest,
};
use vortex_domain::DownloadId;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::manifest::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, MAX_ARTIFACT_SIZE_BYTES,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, current_target_triple, validate_allowed_license,
    validate_sha256_lower_hex, verify_and_parse_manifest,
};

/// Canonical directory/identifier name for the `yt-dlp` sidecar binary.
pub const YT_DLP_TOOL_NAME: &str = "yt-dlp";

/// Canonical directory/identifier name for the GPLv3-only `ffmpeg-min` sidecar binary.
pub const FFMPEG_MIN_TOOL_NAME: &str = "ffmpeg-min";

/// Atomic per-version receipt filename written alongside each verified tool binary.
const VERIFIED_RECEIPT_FILENAME: &str = ".verified.json";

/// Monotonic anti-downgrade epoch & installed toolchain state filename under `toolchains_root`.
const STATE_FILENAME: &str = "state.json";

/// Streaming buffer size (`512 KiB`) for on-disk `SHA-256` re-verification.
const HASH_READ_BUF_BYTES: usize = 512 * 1024;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (`0x0400`) checked via safe `MetadataExt`.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns the default per-user toolchain root (`%LOCALAPPDATA%\Vortex\toolchains` on Windows).
#[must_use]
pub fn default_toolchains_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|base| PathBuf::from(base).join("Vortex").join("toolchains"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .map(|base| base.join("Vortex").join("toolchains"))
    }
}

/// Configuration for [`MediaToolchainManager`].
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
    /// Creates a baseline configuration targeting [`current_target_triple`] with private redirects disabled.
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

/// Snapshot of on-disk sidecar installation status returned by [`MediaToolchainManager::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolchainStatus {
    /// No verified toolchains have been installed yet.
    NotInstalled {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded (`0` if never installed).
        highest_epoch: u64,
    },
    /// State exists but one or both sidecar executables are missing or non-regular on disk.
    PartiallyInstalled {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded.
        highest_epoch: u64,
        /// `true` if `yt-dlp` is present as a non-reparse regular file.
        yt_dlp_present: bool,
        /// `true` if `ffmpeg-min` is present as a non-reparse regular file.
        ffmpeg_min_present: bool,
    },
    /// Both `yt-dlp` and `ffmpeg-min` are installed and recorded in `state.json`.
    Installed {
        /// Configured toolchain storage root.
        toolchains_root: PathBuf,
        /// Highest verified manifest epoch recorded.
        highest_epoch: u64,
        /// Recorded installed toolchain descriptors.
        toolchains: Box<InstalledToolchains>,
    },
}

impl ToolchainStatus {
    /// Returns `true` when both `yt-dlp` and `ffmpeg-min` are installed.
    #[must_use]
    pub const fn is_installed(&self) -> bool {
        matches!(self, Self::Installed { .. })
    }

    /// Returns the highest verified manifest epoch persisted in `state.json`.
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

/// Persisted `<toolchains_root>/state.json` tracking anti-downgrade epoch & installed paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ToolchainStateFile {
    schema_version: u32,
    highest_epoch: u64,
    installed: Option<InstalledToolchains>,
}

/// Persisted `<toolchains_root>/<tool>/<version>/.verified.json` atomic verification receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VerifiedReceipt {
    schema_version: u32,
    tool: String,
    version: String,
    filename: String,
    sha256: String,
    size_bytes: u64,
    license: String,
    manifest_epoch: u64,
    verified_at_ms: u64,
}

/// Single-flight on-demand manager for signed `yt-dlp` and GPLv3-only `ffmpeg-min` binaries.
pub struct MediaToolchainManager {
    config: MediaToolchainConfig,
    byte_source: Arc<dyn ByteSource>,
    platform: Option<Arc<dyn PlatformIntegration>>,
    install_lock: Mutex<()>,
}

impl std::fmt::Debug for MediaToolchainManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaToolchainManager")
            .field("toolchains_root", &self.config.toolchains_root)
            .field("min_accepted_epoch", &self.config.min_accepted_epoch)
            .field("target_triple", &self.config.target_triple)
            .field(
                "allow_private_redirect",
                &self.config.allow_private_redirect,
            )
            .field("has_platform_acl", &self.platform.is_some())
            .finish_non_exhaustive()
    }
}

impl MediaToolchainManager {
    /// Creates a new [`MediaToolchainManager`] backed by `byte_source` and optional `platform`
    /// ACL hardening.
    #[must_use]
    pub fn new(
        config: MediaToolchainConfig,
        byte_source: Arc<dyn ByteSource>,
        platform: Option<Arc<dyn PlatformIntegration>>,
    ) -> Self {
        Self {
            config,
            byte_source,
            platform,
            install_lock: Mutex::new(()),
        }
    }

    /// Returns a reference to the active configuration.
    #[must_use]
    pub const fn config(&self) -> &MediaToolchainConfig {
        &self.config
    }

    /// Returns the optional OS platform integration handle used for `TH-31` owner-only ACLs.
    #[must_use]
    pub(crate) const fn platform(&self) -> Option<&Arc<dyn PlatformIntegration>> {
        self.platform.as_ref()
    }

    /// Ensures `yt-dlp` and `ffmpeg-min` from a cryptographically signed manifest are installed
    /// and verified on disk.
    ///
    /// Executes strictly under a single-flight async mutex so concurrent video extraction requests
    /// never race on staging files:
    /// 1. Verifies the detached `Ed25519` signature BEFORE parsing JSON or issuing any network I/O.
    /// 2. Rejects symlink/junction/reparse-point components (`TH-29`) and `manifest_epoch`
    ///    downgrades (`state.json`) with `VTX-SEC-001`.
    /// 3. Reuses already-installed binaries on disk when both `.verified.json` and live `SHA-256`
    ///    match (`0` redundant network fetches).
    /// 4. Streams missing binaries with strict `size_bytes` caps and incremental `SHA-256`
    ///    hashing into `<exe>.staging.<trace_id>`, committing atomically only on exact digest match.
    ///
    /// # Errors
    /// - `VTX-SEC-001` (`SecPolicyViolation`): invalid `Ed25519` signature, malformed manifest,
    ///   epoch downgrade, forbidden license/URL/filename, or detected symlink/reparse point.
    /// - `VTX-INTG-001` (`IntgHashMismatch`): streamed byte count or `SHA-256` digest mismatch
    ///   (staging file is always removed and the target path is never created).
    /// - `VTX-NET-*` / `VTX-DISK-*`: transport failure, cancellation, or local filesystem error.
    pub async fn ensure_installed(
        &self,
        signed_manifest_bytes: &[u8],
        signature_hex: &str,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        let _single_flight = self.install_lock.lock().await;

        // 1. Detached Ed25519 verification + manifest schema/policy validation BEFORE disk/network I/O.
        let manifest = verify_and_parse_manifest(
            signed_manifest_bytes,
            signature_hex,
            &self.config.public_key,
            self.config.min_accepted_epoch,
            trace_id,
        )?;

        // 2. Anti-reparse-point guard on toolchains_root BEFORE touching state.json or creating dirs.
        ensure_no_reparse_components(&self.config.toolchains_root, trace_id)?;

        // 3. Enforce persisted anti-downgrade floor (`state.json`).
        let persisted_state = load_state_file(&self.config.toolchains_root, trace_id)?;
        let persisted_epoch = persisted_state.as_ref().map_or(0, |s| s.highest_epoch);
        let effective_min_epoch = self.config.min_accepted_epoch.max(persisted_epoch);
        if manifest.manifest_epoch < effective_min_epoch {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Toolchain manifest epoch downgrade rejected: epoch {} < persisted floor {effective_min_epoch}",
                    manifest.manifest_epoch
                ),
            ));
        }

        let target_tools = manifest.for_target(&self.config.target_triple, trace_id)?;

        // 4. Safely create toolchains_root and apply optional owner-only NTFS DACL (`TH-31`).
        ensure_safe_directory(&self.config.toolchains_root, &[], trace_id)?;
        if let Some(platform) = &self.platform {
            platform.enforce_owner_only_dir_acl(&self.config.toolchains_root, trace_id)?;
        }

        // 5. Ensure both tools are installed & verified (fast-path or bounded streaming install).
        let yt_dlp = self
            .ensure_single_tool(
                YT_DLP_TOOL_NAME,
                &target_tools.yt_dlp,
                manifest.manifest_epoch,
                cancel,
                trace_id,
            )
            .await?;

        let ffmpeg_min = self
            .ensure_single_tool(
                FFMPEG_MIN_TOOL_NAME,
                &target_tools.ffmpeg_min,
                manifest.manifest_epoch,
                cancel,
                trace_id,
            )
            .await?;

        let installed = InstalledToolchains {
            target_triple: self.config.target_triple.clone(),
            manifest_epoch: manifest.manifest_epoch,
            yt_dlp,
            ffmpeg_min,
        };

        // 6. Atomically persist updated monotonic highest_epoch and installed descriptors.
        let new_state = ToolchainStateFile {
            schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
            highest_epoch: persisted_epoch.max(manifest.manifest_epoch),
            installed: Some(installed.clone()),
        };
        write_json_atomic(
            &self.config.toolchains_root.join(STATE_FILENAME),
            &new_state,
            trace_id,
        )
        .await?;

        info!(
            trace_id = %trace_id,
            manifest_epoch = manifest.manifest_epoch,
            target_triple = %self.config.target_triple,
            yt_dlp_version = %installed.yt_dlp.version,
            ffmpeg_version = %installed.ffmpeg_min.version,
            "Media toolchains verified and ready"
        );

        Ok(installed)
    }

    /// Re-verifies both installed binaries synchronously on disk (`TH-29` non-reparse + root
    /// containment + exact `size_bytes` + full `SHA-256`) strictly before process execution.
    ///
    /// # Errors
    /// - `VTX-SEC-001` (`SecPolicyViolation`): path escapes `toolchains_root`, symlink/reparse
    ///   point detected, or invalid license/digest metadata.
    /// - `VTX-INTG-001` (`IntgHashMismatch`): executable missing, size mismatch, or `SHA-256`
    ///   digest mismatch.
    /// - `VTX-DISK-*`: unexpected filesystem read error.
    pub fn verify_installed(
        &self,
        toolchains: &InstalledToolchains,
        trace_id: TraceId,
    ) -> AppResult<()> {
        ensure_no_reparse_components(&self.config.toolchains_root, trace_id)?;
        self.verify_single_installed_tool(&toolchains.yt_dlp, trace_id)?;
        self.verify_single_installed_tool(&toolchains.ffmpeg_min, trace_id)?;
        Ok(())
    }

    /// Returns the current on-disk installation status snapshot without performing network I/O.
    #[must_use]
    pub fn status(&self) -> ToolchainStatus {
        let trace_id = TraceId::new();
        if ensure_no_reparse_components(&self.config.toolchains_root, trace_id).is_err() {
            return ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: 0,
            };
        }

        let Ok(Some(state)) = load_state_file(&self.config.toolchains_root, trace_id) else {
            return ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: 0,
            };
        };

        let Some(installed) = state.installed else {
            return ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_epoch,
            };
        };

        let yt_dlp_present = is_safe_regular_file(
            &self.config.toolchains_root,
            &installed.yt_dlp.executable_path,
            installed.yt_dlp.size_bytes,
            trace_id,
        );
        let ffmpeg_min_present = is_safe_regular_file(
            &self.config.toolchains_root,
            &installed.ffmpeg_min.executable_path,
            installed.ffmpeg_min.size_bytes,
            trace_id,
        );

        match (yt_dlp_present, ffmpeg_min_present) {
            (true, true) => ToolchainStatus::Installed {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_epoch,
                toolchains: Box::new(installed),
            },
            (false, false) => ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_epoch,
            },
            _ => ToolchainStatus::PartiallyInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_epoch,
                yt_dlp_present,
                ffmpeg_min_present,
            },
        }
    }

    async fn ensure_single_tool(
        &self,
        tool_name: &str,
        spec: &ArtifactSpec,
        manifest_epoch: u64,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledTool> {
        let tool_dir = ensure_safe_directory(
            &self.config.toolchains_root,
            &[tool_name, &spec.version],
            trace_id,
        )?;
        let target_exe = tool_dir.join(&spec.filename);
        let receipt_path = tool_dir.join(VERIFIED_RECEIPT_FILENAME);

        // Reject pre-existing symlink/reparse points squatting on target or receipt paths.
        ensure_no_reparse_components(&target_exe, trace_id)?;
        ensure_no_reparse_components(&receipt_path, trace_id)?;

        // Verified fast-path: skip network download when receipt + on-disk SHA-256 match exactly.
        if self
            .try_verified_fast_path(tool_name, spec, &target_exe, &receipt_path, trace_id)
            .await?
        {
            info!(
                trace_id = %trace_id,
                tool = tool_name,
                version = %spec.version,
                "Media toolchain verified fast-path hit (0 network fetches)"
            );
            return Ok(InstalledTool {
                tool: tool_name.to_owned(),
                version: spec.version.clone(),
                executable_path: target_exe,
                sha256: spec.sha256.clone(),
                size_bytes: spec.size_bytes,
                license: spec.license.clone(),
            });
        }

        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("Cancelled installation of {tool_name} before transfer"),
            ));
        }

        self.download_verify_and_commit_tool(
            tool_name,
            spec,
            manifest_epoch,
            &tool_dir,
            &target_exe,
            &receipt_path,
            cancel,
            trace_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn download_verify_and_commit_tool(
        &self,
        tool_name: &str,
        spec: &ArtifactSpec,
        manifest_epoch: u64,
        tool_dir: &Path,
        target_exe: &Path,
        receipt_path: &Path,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledTool> {
        let staging_path = tool_dir.join(format!("{}.staging.{trace_id}", spec.filename));
        ensure_no_reparse_components(&staging_path, trace_id)?;

        let mut stream = self
            .open_verified_tool_stream(tool_name, spec, cancel, trace_id)
            .await?;

        let actual_digest = match stream_and_hash_to_staging(
            &mut *stream,
            &staging_path,
            spec.size_bytes,
            tool_name,
            cancel,
            trace_id,
        )
        .await
        {
            Ok(digest) => digest,
            Err(err) => {
                cleanup_staging_file(&staging_path, trace_id).await;
                return Err(err);
            }
        };

        let expected_digest = hex::decode(&spec.sha256).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Invalid expected sha256 hex for {tool_name}"),
            )
        })?;

        if !constant_time_eq(&actual_digest, &expected_digest) {
            cleanup_staging_file(&staging_path, trace_id).await;
            let actual_hex = hex::encode(actual_digest);
            warn!(
                trace_id = %trace_id,
                tool = tool_name,
                expected_sha256 = %spec.sha256,
                actual_sha256 = %actual_hex,
                "Toolchain binary SHA-256 mismatch; staging file purged"
            );
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "SHA-256 verification failed for {tool_name}: expected {}, computed {actual_hex}",
                    spec.sha256
                ),
            ));
        }

        // Re-check non-reparse invariant immediately before atomic commit (`TH-29`).
        if let Err(err) = ensure_no_reparse_components(tool_dir, trace_id)
            .and_then(|()| ensure_no_reparse_components(&staging_path, trace_id))
            .and_then(|()| ensure_no_reparse_components(target_exe, trace_id))
        {
            cleanup_staging_file(&staging_path, trace_id).await;
            return Err(err);
        }

        if let Err(err) = tokio::fs::rename(&staging_path, target_exe).await {
            cleanup_staging_file(&staging_path, trace_id).await;
            return Err(map_io_error(&err, target_exe, trace_id));
        }

        let receipt = VerifiedReceipt {
            schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
            tool: tool_name.to_owned(),
            version: spec.version.clone(),
            filename: spec.filename.clone(),
            sha256: spec.sha256.clone(),
            size_bytes: spec.size_bytes,
            license: spec.license.clone(),
            manifest_epoch,
            verified_at_ms: unix_now_ms(),
        };
        write_json_atomic(receipt_path, &receipt, trace_id).await?;

        Ok(InstalledTool {
            tool: tool_name.to_owned(),
            version: spec.version.clone(),
            executable_path: target_exe.to_path_buf(),
            sha256: spec.sha256.clone(),
            size_bytes: spec.size_bytes,
            license: spec.license.clone(),
        })
    }

    async fn open_verified_tool_stream(
        &self,
        tool_name: &str,
        spec: &ArtifactSpec,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ByteStream>> {
        let mut req = ResourceRequest::new(DownloadId::new(), spec.url.clone(), trace_id);
        req.allow_private_redirect = self.config.allow_private_redirect;

        let redacted_url = RedactedUrl::parse(&spec.url);
        info!(
            trace_id = %trace_id,
            tool = tool_name,
            version = %spec.version,
            url = %redacted_url,
            expected_bytes = spec.size_bytes,
            "Streaming signed media toolchain artifact"
        );

        let probe_outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("Cancelled download of {tool_name} while probing source"),
                ));
            }
            res = self.byte_source.probe_and_stream(&req) => res?,
        };

        match probe_outcome {
            ProbeOutcome::Transferable {
                info,
                initial_stream,
            } => {
                if let Some(reported_size) = info.total_size
                    && reported_size != spec.size_bytes
                {
                    return Err(VortexError::coded(
                        ErrorCode::IntgHashMismatch,
                        trace_id,
                        format!(
                            "Artifact {tool_name} server Content-Length {reported_size} mismatches signed manifest size_bytes {}",
                            spec.size_bytes
                        ),
                    ));
                }
                Ok(initial_stream)
            }
            ProbeOutcome::FallbackToBrowser {
                reason,
                status_code,
                detail,
            } => Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "Artifact {tool_name} download returned browser fallback ({}, HTTP {status_code}): {detail}",
                    reason.as_str()
                ),
            )),
        }
    }

    async fn try_verified_fast_path(
        &self,
        tool_name: &str,
        spec: &ArtifactSpec,
        target_exe: &Path,
        receipt_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        let Ok(exe_meta) = fs::symlink_metadata(target_exe) else {
            return Ok(false);
        };
        if is_reparse_or_symlink(&exe_meta) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Refused symlink/reparse point at existing toolchain binary {}",
                    target_exe.display()
                ),
            ));
        }
        if !exe_meta.is_file() || exe_meta.len() != spec.size_bytes {
            return Ok(false);
        }

        let Ok(receipt_meta) = fs::symlink_metadata(receipt_path) else {
            return Ok(false);
        };
        if is_reparse_or_symlink(&receipt_meta) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Refused symlink/reparse point at receipt {}",
                    receipt_path.display()
                ),
            ));
        }
        if !receipt_meta.is_file() {
            return Ok(false);
        }

        let Ok(receipt_bytes) = tokio::fs::read(receipt_path).await else {
            return Ok(false);
        };
        let Ok(receipt) = serde_json::from_slice::<VerifiedReceipt>(&receipt_bytes) else {
            return Ok(false);
        };

        let receipt_matches = receipt.schema_version == TOOLCHAIN_MANIFEST_SCHEMA_VERSION
            && receipt.tool == tool_name
            && receipt.version == spec.version
            && receipt.filename == spec.filename
            && receipt.sha256 == spec.sha256
            && receipt.size_bytes == spec.size_bytes
            && receipt.license == spec.license;
        if !receipt_matches {
            return Ok(false);
        }

        let owned_exe = target_exe.to_path_buf();
        let expected_sha = spec.sha256.clone();
        let expected_size = spec.size_bytes;
        let verified = tokio::task::spawn_blocking(move || {
            verify_file_bytes_and_sha256(&owned_exe, expected_size, &expected_sha, trace_id)
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Toolchain fast-path verification task panicked: {err}"),
            )
        })?;

        Ok(verified.is_ok())
    }

    fn verify_single_installed_tool(
        &self,
        tool: &InstalledTool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if !tool
            .executable_path
            .starts_with(&self.config.toolchains_root)
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Toolchain binary {} escapes configured toolchains_root {}",
                    tool.executable_path.display(),
                    self.config.toolchains_root.display()
                ),
            ));
        }

        validate_allowed_license(&tool.license, &tool.tool, trace_id)?;
        validate_sha256_lower_hex(&tool.sha256, &tool.tool, trace_id)?;
        if tool.size_bytes == 0 || tool.size_bytes > MAX_ARTIFACT_SIZE_BYTES {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Installed tool {} size_bytes {} is outside allowed ceiling",
                    tool.tool, tool.size_bytes
                ),
            ));
        }

        ensure_no_reparse_components(&tool.executable_path, trace_id)?;
        verify_file_bytes_and_sha256(
            &tool.executable_path,
            tool.size_bytes,
            &tool.sha256,
            trace_id,
        )
    }
}

async fn stream_and_hash_to_staging(
    stream: &mut dyn vortex_application::ByteStream,
    staging_path: &Path,
    expected_size: u64,
    tool_name: &str,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<[u8; 32]> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staging_path)
        .await
        .map_err(|err| map_io_error(&err, staging_path, trace_id))?;

    let mut hasher = Sha256::new();
    let mut bytes_written: u64 = 0;

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                drop(file);
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("Cancelled download of {tool_name} during streaming"),
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };

        let Some(chunk) = next else {
            break;
        };

        if chunk.is_empty() {
            continue;
        }

        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let Some(new_total) = bytes_written.checked_add(chunk_len) else {
            drop(file);
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!("Artifact {tool_name} byte counter overflowed"),
            ));
        };

        if new_total > expected_size {
            drop(file);
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "Artifact {tool_name} exceeded signed size_bytes cap ({new_total} > {expected_size})"
                ),
            ));
        }

        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|err| map_io_error(&err, staging_path, trace_id))?;
        bytes_written = new_total;
    }

    if bytes_written != expected_size {
        drop(file);
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Artifact {tool_name} truncated stream: received {bytes_written} bytes, expected {expected_size}"
            ),
        ));
    }

    file.sync_all()
        .await
        .map_err(|err| map_io_error(&err, staging_path, trace_id))?;
    drop(file);

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(digest)
}

fn verify_file_bytes_and_sha256(
    path: &Path,
    expected_size: u64,
    expected_sha256_hex: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!("Expected toolchain binary is missing: {}", path.display()),
            )
        } else {
            map_io_error(&err, path, trace_id)
        }
    })?;

    if is_reparse_or_symlink(&meta) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Refused symlink/reparse point at {}", path.display()),
        ));
    }

    if !meta.is_file() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Toolchain target is not a regular file: {}", path.display()),
        ));
    }

    if meta.len() != expected_size {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary size mismatch for {}: found {} bytes, expected {expected_size}",
                path.display(),
                meta.len()
            ),
        ));
    }

    let expected_digest = hex::decode(expected_sha256_hex).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Expected sha256 digest is not valid hex",
        )
    })?;

    let mut file = File::open(path).map_err(|err| map_io_error(&err, path, trace_id))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_READ_BUF_BYTES];
    let mut total_read: u64 = 0;

    loop {
        let read_n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_io_error(&err, path, trace_id)),
        };

        let Some(slice) = buf.get(..read_n) else {
            break;
        };
        let chunk_u64 = u64::try_from(read_n).unwrap_or(u64::MAX);
        total_read = total_read.saturating_add(chunk_u64);
        if total_read > expected_size {
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "Toolchain binary {} grew beyond expected {expected_size} bytes during verification",
                    path.display()
                ),
            ));
        }
        hasher.update(slice);
    }

    if total_read != expected_size {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary {} read length {total_read} != expected {expected_size}",
                path.display()
            ),
        ));
    }

    let actual_digest = hasher.finalize();
    if !constant_time_eq(actual_digest.as_slice(), &expected_digest) {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary SHA-256 mismatch for {}: expected {expected_sha256_hex}, computed {}",
                path.display(),
                hex::encode(actual_digest)
            ),
        ));
    }

    Ok(())
}

fn load_state_file(
    toolchains_root: &Path,
    trace_id: TraceId,
) -> AppResult<Option<ToolchainStateFile>> {
    let state_path = toolchains_root.join(STATE_FILENAME);
    ensure_no_reparse_components(&state_path, trace_id)?;

    let meta = match fs::symlink_metadata(&state_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(map_io_error(&err, &state_path, trace_id)),
    };

    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Refused unsafe toolchain state file {}",
                state_path.display()
            ),
        ));
    }

    let bytes = fs::read(&state_path).map_err(|err| map_io_error(&err, &state_path, trace_id))?;
    let state: ToolchainStateFile = serde_json::from_slice(&bytes).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Corrupt toolchain anti-downgrade state file {} (failing closed): {err}",
                state_path.display()
            ),
        )
    })?;

    if state.schema_version != TOOLCHAIN_MANIFEST_SCHEMA_VERSION {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Unsupported toolchain state.json schema_version {}",
                state.schema_version
            ),
        ));
    }

    Ok(Some(state))
}

async fn write_json_atomic<T: Serialize>(
    target_path: &Path,
    value: &T,
    trace_id: TraceId,
) -> AppResult<()> {
    ensure_no_reparse_components(target_path, trace_id)?;

    let Some(parent) = target_path.parent() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Target path {} has no parent directory",
                target_path.display()
            ),
        ));
    };
    let Some(file_name) = target_path.file_name().and_then(|n| n.to_str()) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Target path {} has invalid UTF-8 filename",
                target_path.display()
            ),
        ));
    };

    let staging_path = parent.join(format!("{file_name}.staging.{trace_id}"));
    ensure_no_reparse_components(&staging_path, trace_id)?;

    let json_bytes = serde_json::to_vec_pretty(value).map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Failed to serialize toolchain metadata JSON: {err}"),
        )
    })?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging_path)
        .await
        .map_err(|err| map_io_error(&err, &staging_path, trace_id))?;

    if let Err(err) = file.write_all(&json_bytes).await {
        drop(file);
        cleanup_staging_file(&staging_path, trace_id).await;
        return Err(map_io_error(&err, &staging_path, trace_id));
    }
    if let Err(err) = file.sync_all().await {
        drop(file);
        cleanup_staging_file(&staging_path, trace_id).await;
        return Err(map_io_error(&err, &staging_path, trace_id));
    }
    drop(file);

    if let Err(err) = ensure_no_reparse_components(target_path, trace_id) {
        cleanup_staging_file(&staging_path, trace_id).await;
        return Err(err);
    }

    if let Err(err) = tokio::fs::rename(&staging_path, target_path).await {
        cleanup_staging_file(&staging_path, trace_id).await;
        return Err(map_io_error(&err, target_path, trace_id));
    }

    Ok(())
}

async fn cleanup_staging_file(staging_path: &Path, trace_id: TraceId) {
    if let Err(err) = tokio::fs::remove_file(staging_path).await
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            trace_id = %trace_id,
            path = %staging_path.display(),
            error = %err,
            "Failed to remove toolchain staging file"
        );
    }
}

/// Walks every path component of `path`, rejecting `..` traversal and any existing symlink,
/// NTFS directory junction, or Windows reparse point (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`).
pub(crate) fn ensure_no_reparse_components(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!(
                        "Path traversal component `..` is prohibited in toolchain path {}",
                        path.display()
                    ),
                ));
            }
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => current.push("."),
            Component::Normal(segment) => {
                current.push(segment);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if is_reparse_or_symlink(&meta) {
                            return Err(VortexError::coded(
                                ErrorCode::SecPolicyViolation,
                                trace_id,
                                format!(
                                    "Refused symlink/junction/reparse-point component at {}",
                                    current.display()
                                ),
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(err) => return Err(map_io_error(&err, &current, trace_id)),
                }
            }
        }
    }
    Ok(())
}

/// Safely creates `root` and each nested relative segment while verifying every existing and
/// newly created directory component is a non-reparse real directory (`TH-29`).
pub(crate) fn ensure_safe_directory(
    root: &Path,
    relative_segments: &[&str],
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    ensure_no_reparse_components(root, trace_id)?;

    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!(
                        "Toolchain root {} is not a safe non-reparse directory",
                        root.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(|e| map_io_error(&e, root, trace_id))?;
            ensure_no_reparse_components(root, trace_id)?;
        }
        Err(err) => return Err(map_io_error(&err, root, trace_id)),
    }

    let mut current = root.to_path_buf();
    for segment in relative_segments {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        trace_id,
                        format!(
                            "Toolchain subdirectory {} is not a safe non-reparse directory",
                            current.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| map_io_error(&e, &current, trace_id))?;
                let created_meta = fs::symlink_metadata(&current)
                    .map_err(|e| map_io_error(&e, &current, trace_id))?;
                if is_reparse_or_symlink(&created_meta) || !created_meta.is_dir() {
                    return Err(VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        trace_id,
                        format!(
                            "Newly created toolchain subdirectory {} failed reparse verification",
                            current.display()
                        ),
                    ));
                }
            }
            Err(err) => return Err(map_io_error(&err, &current, trace_id)),
        }
    }

    Ok(current)
}

pub(crate) fn is_reparse_or_symlink(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_safe_regular_file(
    toolchains_root: &Path,
    path: &Path,
    expected_size: u64,
    trace_id: TraceId,
) -> bool {
    if !path.starts_with(toolchains_root) {
        return false;
    }
    if ensure_no_reparse_components(path, trace_id).is_err() {
        return false;
    }
    fs::symlink_metadata(path).is_ok_and(|meta| {
        !is_reparse_or_symlink(&meta) && meta.is_file() && meta.len() == expected_size
    })
}

pub(crate) fn map_io_error(err: &io::Error, path: &Path, trace_id: TraceId) -> VortexError {
    let code = match err.kind() {
        io::ErrorKind::PermissionDenied => ErrorCode::DiskPermissionDenied,
        io::ErrorKind::StorageFull => ErrorCode::DiskInsufficientSpace,
        _ => ErrorCode::DiskFileLocked,
    };
    VortexError::coded(
        code,
        trace_id,
        format!("Toolchain filesystem error at {}: {err}", path.display()),
    )
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
