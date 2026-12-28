//! Single-flight, cryptographically verified on-demand [`MediaToolchainManager`] (`P2-T07`, `C3-028`..`C3-030`).

use std::path::Path;
use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, ChildJobGuard, PlatformIntegration};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::open_verified_regular_file_if_exists;
pub(crate) use crate::fs_guard::{
    ensure_no_reparse_components, ensure_safe_directory, is_reparse_or_symlink, map_io_error,
};
use crate::manifest::{
    ArtifactSpec, MAX_ARTIFACT_SIZE_BYTES, validate_allowed_license, validate_sha256_lower_hex,
    verify_and_parse_manifest,
};
use crate::toolchain_install::{InstallToolCtx, ensure_single_tool};
pub use crate::toolchain_types::{
    FFMPEG_MIN_TOOL_NAME, InstalledTool, InstalledToolchains, MediaToolchainConfig, RequiredTool,
    ToolchainStatus, YT_DLP_TOOL_NAME, default_toolchains_root,
};
use crate::toolchain_verify::verify_open_file_bytes_and_sha256;
use crate::trust_state::{
    assert_tool_matches_signed, load_verified_trust_state, persist_authenticated_state_sync,
};

/// Optional embedded signed release manifest enabling on-demand single-flight install (`C3-029`).
#[derive(Debug, Clone)]
struct EmbeddedSignedManifest {
    raw_bytes: Vec<u8>,
    signature_hex: String,
}

/// Single-flight on-demand manager for signed `yt-dlp` and GPLv3-only `ffmpeg-min` binaries.
pub struct MediaToolchainManager {
    config: MediaToolchainConfig,
    byte_source: Arc<dyn ByteSource>,
    platform: Option<Arc<dyn PlatformIntegration>>,
    embedded_manifest: Option<EmbeddedSignedManifest>,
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
            .field("has_embedded_manifest", &self.embedded_manifest.is_some())
            .finish_non_exhaustive()
    }
}

impl MediaToolchainManager {
    /// Creates a new [`MediaToolchainManager`] backed by `byte_source` and optional `platform`.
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
            embedded_manifest: None,
            install_lock: Mutex::new(()),
        }
    }

    /// Attaches an Ed25519-signed release manifest enabling single-flight on-demand installation
    /// via [`Self::ensure_verified_tool`] (`C3-029`).
    #[must_use]
    pub fn with_signed_manifest(
        mut self,
        raw_manifest_bytes: Vec<u8>,
        signature_hex: String,
    ) -> Self {
        self.embedded_manifest = Some(EmbeddedSignedManifest {
            raw_bytes: raw_manifest_bytes,
            signature_hex,
        });
        self
    }

    /// Returns a reference to the active configuration.
    #[must_use]
    pub const fn config(&self) -> &MediaToolchainConfig {
        &self.config
    }

    /// Returns the optional OS platform integration handle used for `TH-29`/`TH-31`/Job Objects.
    #[must_use]
    pub(crate) const fn platform(&self) -> Option<&Arc<dyn PlatformIntegration>> {
        self.platform.as_ref()
    }

    /// Binds a spawned child PID to a kernel kill-on-close Job Object when platform support exists (`C3-033`).
    pub(crate) fn bind_child_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Option<Box<dyn ChildJobGuard>>> {
        match &self.platform {
            Some(plat) => plat.bind_pid_to_kill_on_close_job(pid, trace_id).map(Some),
            None => Ok(None),
        }
    }

    /// Ensures `yt-dlp` and `ffmpeg-min` from a cryptographically signed manifest are installed
    /// and verified on disk under a single-flight async mutex (`C3-028`..`C3-030`, `C3-035`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-INTG-001`, `VTX-NET-*`, or `VTX-DISK-*`.
    pub async fn ensure_installed(
        &self,
        signed_manifest_bytes: &[u8],
        signature_hex: &str,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        let _single_flight = self.install_lock.lock().await;
        self.ensure_installed_locked(signed_manifest_bytes, signature_hex, cancel, trace_id)
            .await
    }

    async fn ensure_installed_locked(
        &self,
        signed_manifest_bytes: &[u8],
        signature_hex: &str,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        let manifest = verify_and_parse_manifest(
            signed_manifest_bytes,
            signature_hex,
            &self.config.public_key,
            self.config.min_accepted_epoch,
            trace_id,
        )?;
        let target_tools = manifest.for_target(&self.config.target_triple, trace_id)?;
        let persisted_epoch = self.preflight_root_and_epoch(trace_id).await?;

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

        let yt_dlp = self
            .install_single_tool(
                YT_DLP_TOOL_NAME,
                &target_tools.yt_dlp,
                manifest.manifest_epoch,
                cancel,
                trace_id,
            )
            .await?;

        let ffmpeg_min = self
            .install_single_tool(
                FFMPEG_MIN_TOOL_NAME,
                &target_tools.ffmpeg_min,
                manifest.manifest_epoch,
                cancel,
                trace_id,
            )
            .await?;

        self.persist_authenticated_state_async(
            signed_manifest_bytes,
            signature_hex,
            persisted_epoch.max(manifest.manifest_epoch),
            trace_id,
        )
        .await?;

        let installed = InstalledToolchains {
            target_triple: self.config.target_triple.clone(),
            manifest_epoch: manifest.manifest_epoch,
            yt_dlp,
            ffmpeg_min,
        };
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

    async fn install_single_tool(
        &self,
        tool_name: &'static str,
        spec: &ArtifactSpec,
        manifest_epoch: u64,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledTool> {
        ensure_single_tool(
            &InstallToolCtx {
                config: &self.config,
                byte_source: &self.byte_source,
                platform: self.platform.as_ref(),
                tool_name,
                spec,
                manifest_epoch,
            },
            cancel,
            trace_id,
        )
        .await
    }

    async fn preflight_root_and_epoch(&self, trace_id: TraceId) -> AppResult<u64> {
        let cfg = self.config.clone();
        let plat = self.platform.clone();
        tokio::task::spawn_blocking(move || -> AppResult<u64> {
            ensure_no_reparse_components(&cfg.toolchains_root, trace_id)?;
            let state = load_verified_trust_state(&cfg, plat.as_ref(), trace_id)?;
            ensure_safe_directory(&cfg.toolchains_root, &[], trace_id)?;
            if let Some(p) = &plat {
                p.enforce_owner_only_dir_acl(&cfg.toolchains_root, trace_id)?;
            }
            Ok(state.map_or(0, |s| s.highest_seen_epoch))
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Toolchain preflight task panicked: {err}"),
            )
        })?
    }

    async fn persist_authenticated_state_async(
        &self,
        signed_manifest_bytes: &[u8],
        signature_hex: &str,
        highest_seen: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let root_clone = self.config.toolchains_root.clone();
        let raw_owned = signed_manifest_bytes.to_vec();
        let sig_owned = signature_hex.to_owned();
        let plat_clone = self.platform.clone();
        tokio::task::spawn_blocking(move || {
            persist_authenticated_state_sync(
                &root_clone,
                &raw_owned,
                &sig_owned,
                highest_seen,
                plat_clone.as_ref(),
                trace_id,
            )
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Toolchain state persist task panicked: {err}"),
            )
        })?
    }

    /// Single-flight async loader that re-verifies on-disk Ed25519 trust state and required tool
    /// binary on `spawn_blocking`, installing on-demand when an embedded signed manifest is present (`C3-029`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on tampered state/all-zero key, `VTX-RES-001` when not installed and
    /// no signed manifest is configured, or installer/integrity errors.
    pub async fn ensure_verified_tool(
        &self,
        required: RequiredTool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        let _single_flight = self.install_lock.lock().await;
        let cfg = self.config.clone();
        let plat = self.platform.clone();

        let existing =
            tokio::task::spawn_blocking(move || -> AppResult<Option<InstalledToolchains>> {
                let Some(state) = load_verified_trust_state(&cfg, plat.as_ref(), trace_id)? else {
                    return Ok(None);
                };
                verify_required_binaries_sync(
                    &cfg,
                    plat.as_ref(),
                    &state.expected,
                    required,
                    trace_id,
                )?;
                Ok(Some(state.expected))
            })
            .await
            .map_err(|err| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Toolchain verification task panicked: {err}"),
                )
            })?;

        match existing {
            Ok(Some(toolchains)) => Ok(toolchains),
            Ok(None) => self.install_embedded_or_missing(cancel, trace_id).await,
            Err(err) if err.code() == ErrorCode::IntgHashMismatch => {
                if let Some(embedded) = &self.embedded_manifest {
                    self.ensure_installed_locked(
                        &embedded.raw_bytes,
                        &embedded.signature_hex,
                        cancel,
                        trace_id,
                    )
                    .await
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    async fn install_embedded_or_missing(
        &self,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        if let Some(embedded) = &self.embedded_manifest {
            self.ensure_installed_locked(
                &embedded.raw_bytes,
                &embedded.signature_hex,
                cancel,
                trace_id,
            )
            .await
        } else {
            Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                "Verified media toolchain (yt-dlp & ffmpeg-min) is not installed yet",
            ))
        }
    }

    /// Synchronously re-verifies the Ed25519-signed trust state AND both installed binaries on disk
    /// strictly before execution (`C3-028`, `C3-029`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on path/reparse/signature/descriptor mismatch or `VTX-INTG-001` on hash mismatch.
    pub fn verify_installed(
        &self,
        toolchains: &InstalledToolchains,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.verify_required_tool(toolchains, RequiredTool::Both, trace_id)
    }

    /// Synchronously re-verifies the Ed25519 trust state and ONLY the required sidecar binary (`C3-029`, `C3-033`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on signature/path/descriptor mismatch or `VTX-INTG-001` on hash mismatch.
    pub fn verify_required_tool(
        &self,
        toolchains: &InstalledToolchains,
        required: RequiredTool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        verify_toolchains_against_trust_state(
            &self.config,
            self.platform.as_ref(),
            toolchains,
            required,
            trace_id,
        )
    }

    /// Offloads [`Self::verify_required_tool`] onto `tokio::task::spawn_blocking` (`C3-030`, `C3-033`).
    ///
    /// # Errors
    /// Propagates [`Self::verify_required_tool`] security or integrity errors.
    pub async fn verify_required_tool_async(
        &self,
        toolchains: &InstalledToolchains,
        required: RequiredTool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let cfg = self.config.clone();
        let plat = self.platform.clone();
        let owned = toolchains.clone();
        tokio::task::spawn_blocking(move || {
            verify_toolchains_against_trust_state(&cfg, plat.as_ref(), &owned, required, trace_id)
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Toolchain pre-exec verification task panicked: {err}"),
            )
        })?
    }

    /// Returns the authenticated on-disk installation status snapshot without performing network I/O (`C3-029`).
    #[must_use]
    pub fn status(&self) -> ToolchainStatus {
        let trace_id = TraceId::new();
        let Ok(Some(state)) =
            load_verified_trust_state(&self.config, self.platform.as_ref(), trace_id)
        else {
            return ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: 0,
            };
        };

        let yt_dlp_present = is_safe_regular_file(
            &self.config.toolchains_root,
            &state.expected.yt_dlp.executable_path,
            state.expected.yt_dlp.size_bytes,
            self.platform.as_ref(),
            trace_id,
        );
        let ffmpeg_min_present = is_safe_regular_file(
            &self.config.toolchains_root,
            &state.expected.ffmpeg_min.executable_path,
            state.expected.ffmpeg_min.size_bytes,
            self.platform.as_ref(),
            trace_id,
        );

        match (yt_dlp_present, ffmpeg_min_present) {
            (true, true) => ToolchainStatus::Installed {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_seen_epoch,
                toolchains: Box::new(state.expected),
            },
            (false, false) => ToolchainStatus::NotInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_seen_epoch,
            },
            _ => ToolchainStatus::PartiallyInstalled {
                toolchains_root: self.config.toolchains_root.clone(),
                highest_epoch: state.highest_seen_epoch,
                yt_dlp_present,
                ffmpeg_min_present,
            },
        }
    }
}

fn verify_toolchains_against_trust_state(
    config: &MediaToolchainConfig,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    toolchains: &InstalledToolchains,
    required: RequiredTool,
    trace_id: TraceId,
) -> AppResult<()> {
    ensure_no_reparse_components(&config.toolchains_root, trace_id)?;
    let state = load_verified_trust_state(config, platform, trace_id)?.ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Authenticated toolchain state.json is missing; refusing unverified binary execution (C3-029)",
        )
    })?;

    if toolchains.target_triple != state.expected.target_triple
        || toolchains.manifest_epoch != state.expected.manifest_epoch
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "InstalledToolchains target_triple or manifest_epoch mismatches Ed25519 trust state (C3-029)",
        ));
    }

    match required {
        RequiredTool::YtDlpOnly => {
            assert_tool_matches_signed(&toolchains.yt_dlp, &state.expected.yt_dlp, trace_id)?;
        }
        RequiredTool::FfmpegOnly => {
            assert_tool_matches_signed(
                &toolchains.ffmpeg_min,
                &state.expected.ffmpeg_min,
                trace_id,
            )?;
        }
        RequiredTool::Both => {
            assert_tool_matches_signed(&toolchains.yt_dlp, &state.expected.yt_dlp, trace_id)?;
            assert_tool_matches_signed(
                &toolchains.ffmpeg_min,
                &state.expected.ffmpeg_min,
                trace_id,
            )?;
        }
    }

    verify_required_binaries_sync(config, platform, toolchains, required, trace_id)
}

fn verify_required_binaries_sync(
    config: &MediaToolchainConfig,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    toolchains: &InstalledToolchains,
    required: RequiredTool,
    trace_id: TraceId,
) -> AppResult<()> {
    let check_one = |tool: &InstalledTool| -> AppResult<()> {
        validate_allowed_license(&tool.license, &tool.tool, trace_id)?;
        validate_sha256_lower_hex(&tool.sha256, &tool.tool, trace_id)?;
        if tool.size_bytes == 0 || tool.size_bytes > MAX_ARTIFACT_SIZE_BYTES {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Installed tool {} size_bytes outside ceiling", tool.tool),
            ));
        }
        verify_open_file_bytes_and_sha256(
            &config.toolchains_root,
            &tool.executable_path,
            tool.size_bytes,
            &tool.sha256,
            platform,
            trace_id,
        )
    };

    match required {
        RequiredTool::YtDlpOnly => check_one(&toolchains.yt_dlp),
        RequiredTool::FfmpegOnly => check_one(&toolchains.ffmpeg_min),
        RequiredTool::Both => {
            check_one(&toolchains.yt_dlp)?;
            check_one(&toolchains.ffmpeg_min)
        }
    }
}

fn is_safe_regular_file(
    toolchains_root: &Path,
    path: &Path,
    expected_size: u64,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> bool {
    let Ok(Some(file)) =
        open_verified_regular_file_if_exists(toolchains_root, path, platform, trace_id)
    else {
        return false;
    };
    file.metadata()
        .is_ok_and(|meta| meta.len() == expected_size)
}
