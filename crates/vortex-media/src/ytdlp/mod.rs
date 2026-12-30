//! Hardened `yt-dlp` metadata & playlist resolver (`P2-T08a`, `C3-032`, `C3-033`, `C3-041`, `C3-042`).

mod args;
mod process;
mod ssrf;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::info;
use url::Url;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::cookies::EphemeralCookieFile;
use crate::fs_guard::ensure_safe_directory;
use crate::models::{MediaAuthContext, ResolvedMedia};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use args::{build_hardened_ytdlp_command, handle_ytdlp_exit, prepare_validated_args};
use process::run_bounded_ytdlp_process;
use ssrf::{enforce_ssrf_precheck, validate_ytdlp_canonical_url};

#[cfg(any(test, feature = "test-utils"))]
pub use ssrf::HostResolverFn;
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use ssrf::HostResolverFn;

/// Maximum stdout payload accepted for single-video JSON resolution (`8 MiB` — `TH-27`).
const YTDLP_SINGLE_VIDEO_MAX_STDOUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum stdout payload accepted for playlist JSON resolution (`16 MiB` — `TH-27`).
const YTDLP_PLAYLIST_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum stderr diagnostic capture budget (`256 KiB` — `TH-27`).
const YTDLP_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Default wall-clock timeout for a `yt-dlp` metadata invocation (`45s`).
const YTDLP_DEFAULT_TIMEOUT_SECS: u64 = 45;

/// Metadata extraction mode controlling `--no-playlist` vs `--flat-playlist` and stdout cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// Extract a single video (`--no-playlist`, `8 MiB` stdout cap).
    SingleVideo,
    /// Enumerate playlist items without expanding each stream (`--flat-playlist`, `16 MiB` cap).
    Playlist,
}

/// Configurable limits for [`YtDlpResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YtDlpConfig {
    /// Hard wall-clock timeout before killing `yt-dlp`.
    pub timeout: Duration,
    /// Maximum stdout bytes allowed in [`ResolveMode::SingleVideo`].
    pub single_video_max_stdout_bytes: usize,
    /// Maximum stdout bytes allowed in [`ResolveMode::Playlist`].
    pub playlist_max_stdout_bytes: usize,
    /// Maximum stderr bytes retained for redacted diagnostics.
    pub max_stderr_bytes: usize,
}

impl Default for YtDlpConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(YTDLP_DEFAULT_TIMEOUT_SECS),
            single_video_max_stdout_bytes: YTDLP_SINGLE_VIDEO_MAX_STDOUT_BYTES,
            playlist_max_stdout_bytes: YTDLP_PLAYLIST_MAX_STDOUT_BYTES,
            max_stderr_bytes: YTDLP_MAX_STDERR_BYTES,
        }
    }
}

/// Hardened `yt-dlp` metadata and playlist resolver bound to a verified [`MediaToolchainManager`].
#[derive(Clone)]
pub struct YtDlpResolver {
    toolchain_manager: Arc<MediaToolchainManager>,
    config: YtDlpConfig,
    host_resolver: Option<HostResolverFn>,
}

impl std::fmt::Debug for YtDlpResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YtDlpResolver")
            .field("config", &self.config)
            .field("has_custom_host_resolver", &self.host_resolver.is_some())
            .finish_non_exhaustive()
    }
}

impl YtDlpResolver {
    /// Creates a new [`YtDlpResolver`] using `toolchain_manager` and `config`.
    #[must_use]
    pub const fn new(toolchain_manager: Arc<MediaToolchainManager>, config: YtDlpConfig) -> Self {
        Self {
            toolchain_manager,
            config,
            host_resolver: None,
        }
    }

    /// Overrides DNS pre-resolution for deterministic offline SSRF/rebinding tests (`C3-032`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_host_resolver(mut self, resolver: HostResolverFn) -> Self {
        self.host_resolver = Some(resolver);
        self
    }

    /// Resolves a validated HTTP(S) media URL into either a [`crate::ResolvedVideo`] or [`crate::ResolvedPlaylist`].
    ///
    /// # Errors
    /// - `VTX-SEC-001`: URL/header injection, SSRF target, non-HTTP(S) scheme, reparse tampering, or stdout cap exceeded.
    /// - `VTX-SEC-002`: DRM protection detected (`ADR-011`).
    /// - `VTX-INTG-001`: pre-exec `yt-dlp` binary integrity verification failed.
    /// - `VTX-NET-001` / `VTX-NET-002` / `VTX-NET-005`: DNS failure, cancelled, timed out, non-zero exit, or malformed JSON.
    pub async fn resolve_url(
        &self,
        toolchains: &InstalledToolchains,
        raw_url: &str,
        mode: ResolveMode,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedMedia> {
        let prepared = prepare_validated_args(raw_url, auth, trace_id)?;
        if !auth.allow_private_redirect {
            let canonical = validate_ytdlp_canonical_url(raw_url, trace_id)?;
            enforce_ssrf_precheck(&canonical, self.host_resolver.clone(), trace_id).await?;
        }
        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled media metadata resolution before spawn",
            ));
        }

        self.toolchain_manager
            .verify_required_tool_async(toolchains, RequiredTool::YtDlpOnly, trace_id)
            .await?;

        let (tmp_dir, cookie_guard) =
            prepare_sandbox_tmp_and_cookies(&self.toolchain_manager, &prepared.url, auth, trace_id)
                .await?;

        let max_stdout = match mode {
            ResolveMode::SingleVideo => self.config.single_video_max_stdout_bytes,
            ResolveMode::Playlist => self.config.playlist_max_stdout_bytes,
        };
        let mut cmd = build_hardened_ytdlp_command(
            toolchains.yt_dlp_path(),
            &tmp_dir,
            mode,
            &prepared,
            cookie_guard.as_ref().map(EphemeralCookieFile::path),
        );

        let redacted_url = RedactedUrl::parse(prepared.url.as_str());
        info!(
            trace_id = %trace_id,
            mode = ?mode,
            url = %redacted_url,
            has_cookies = cookie_guard.is_some(),
            "Spawning verified sandboxed yt-dlp for metadata resolution"
        );

        let run_result = run_bounded_ytdlp_process(
            &self.toolchain_manager,
            &mut cmd,
            max_stdout,
            self.config.max_stderr_bytes,
            self.config.timeout,
            cancel,
            trace_id,
        )
        .await;
        drop_cookies_off_worker(cookie_guard).await;
        let (stdout_bytes, stderr_bytes, exit_status) = run_result?;

        handle_ytdlp_exit(
            &stdout_bytes,
            &stderr_bytes,
            exit_status,
            prepared.url.as_str(),
            trace_id,
        )
    }
}

async fn prepare_sandbox_tmp_and_cookies(
    toolchain_manager: &MediaToolchainManager,
    validated_url: &Url,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<(PathBuf, Option<EphemeralCookieFile>)> {
    let root = toolchain_manager.config().toolchains_root.clone();
    let platform = toolchain_manager.platform().cloned();
    let url_clone = validated_url.clone();
    let auth_clone = auth.clone();
    tokio::task::spawn_blocking(move || {
        let tmp_dir = ensure_safe_directory(&root, &["tmp"], trace_id)?;
        if let Some(plat) = &platform {
            plat.enforce_owner_only_dir_acl(&tmp_dir, trace_id)?;
        }
        let cookie_guard = EphemeralCookieFile::create(
            &root,
            platform.as_ref(),
            &url_clone,
            &auth_clone,
            trace_id,
        )?;
        Ok((tmp_dir, cookie_guard))
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Ephemeral sandbox setup task panicked: {err}"),
        )
    })?
}

async fn drop_cookies_off_worker(cookie_guard: Option<EphemeralCookieFile>) {
    if let Some(guard) = cookie_guard {
        let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
    }
}
