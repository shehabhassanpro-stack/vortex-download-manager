//! Hardened `yt-dlp` metadata & playlist resolver (`P2-T08a` / `TH-19` / `TH-28` / `TH-31`).
//!
//! Security & reliability controls enforced on every invocation:
//! - Mandatory pre-exec `SHA-256` & `TH-29` reparse-point check via [`MediaToolchainManager::verify_installed`];
//! - Direct process spawn (zero shell / `cmd.exe` / `PowerShell`) with Windows `CREATE_NO_WINDOW`;
//! - Strict hardening flags (`--dump-single-json`, `--no-exec`, `--no-config-locations`,
//!   `--ignore-config`, `--no-warnings`, `--no-progress`, `--socket-timeout 20`) before `"--"`;
//! - Rejects leading-`-` argument injection and non-HTTP(S) URLs with `VTX-SEC-001`;
//! - RAII [`EphemeralCookieFile`] overwriting cookie bytes with zeros and unlinking on ALL exits;
//! - Bounded stdout (`8 MiB` single video / `16 MiB` playlist), timeout, and `CancellationToken`;
//! - Immediate `VTX-SEC-002` rejection on DRM-protected media (`ADR-011`).

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, redact_sensitive_text};

use crate::catalog::{drm_unsupported_err, parse_ytdlp_json, text_indicates_drm};
pub use crate::cookies::{EphemeralCookieFile, cookie_header_to_netscape};
use crate::models::{
    MediaAuthContext, ResolvedMedia, ResolvedPlaylist, ResolvedVideo, contains_ctl_or_crlf,
};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager};

/// Maximum stdout payload accepted for single-video JSON resolution (`8 MiB` — `TH-27`).
pub const YTDLP_SINGLE_VIDEO_MAX_STDOUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum stdout payload accepted for playlist JSON resolution (`16 MiB` — `TH-27`).
pub const YTDLP_PLAYLIST_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum stderr diagnostic capture budget (`256 KiB` — `TH-27`).
pub const YTDLP_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Default wall-clock timeout for a `yt-dlp` metadata invocation (`45s`).
pub const YTDLP_DEFAULT_TIMEOUT_SECS: u64 = 45;

/// Socket timeout passed via `--socket-timeout` to `yt-dlp` (`20s`).
pub const YTDLP_SOCKET_TIMEOUT_SECS: u64 = 20;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

/// Validates a target media URL before passing it after `"--"` to `yt-dlp` (`TH-19`).
///
/// Rejects leading `-` argument injection, CR/LF/NUL control characters, and any non-HTTP(S)
/// scheme with `VTX-SEC-001`.
///
/// # Errors
/// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if validation fails.
pub fn validate_ytdlp_target_url(raw_url: &str, trace_id: TraceId) -> AppResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || raw_url.starts_with('-')
        || trimmed.starts_with('-')
        || contains_ctl_or_crlf(raw_url)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected unsafe media URL containing leading `-` flag or control characters (TH-19)",
        ));
    }
    FilenameSanitizer::validate_http_url(trimmed).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected non-HTTP(S) or invalid media URL: {err}"),
        )
    })
}

/// Hardened `yt-dlp` metadata and playlist resolver bound to a verified [`MediaToolchainManager`].
#[derive(Debug, Clone)]
pub struct YtDlpResolver {
    toolchain_manager: Arc<MediaToolchainManager>,
    config: YtDlpConfig,
}

impl YtDlpResolver {
    /// Creates a new [`YtDlpResolver`] using `toolchain_manager` and `config`.
    #[must_use]
    pub const fn new(toolchain_manager: Arc<MediaToolchainManager>, config: YtDlpConfig) -> Self {
        Self {
            toolchain_manager,
            config,
        }
    }

    /// Resolves a validated HTTP(S) media URL into either a [`ResolvedVideo`] or [`ResolvedPlaylist`].
    ///
    /// # Errors
    /// - `VTX-SEC-001`: URL/header injection, non-HTTP(S) scheme, reparse-point tampering, or stdout cap exceeded.
    /// - `VTX-SEC-002`: DRM protection detected (`ADR-011`).
    /// - `VTX-INTG-001`: pre-exec `yt-dlp` binary integrity verification failed.
    /// - `VTX-NET-002` / `VTX-NET-005`: cancelled, timed out, non-zero exit, or malformed JSON.
    pub async fn resolve_url(
        &self,
        toolchains: &InstalledToolchains,
        raw_url: &str,
        mode: ResolveMode,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedMedia> {
        let validated_url = validate_ytdlp_target_url(raw_url, trace_id)?;
        let sanitized_ua = auth
            .user_agent
            .as_deref()
            .map(|ua| sanitize_header_value("User-Agent", ua, trace_id))
            .transpose()?;
        let sanitized_ref = auth
            .referrer
            .as_deref()
            .map(|r| {
                let valid_ref = validate_ytdlp_target_url(r, trace_id)?;
                sanitize_header_value("Referer", valid_ref.as_str(), trace_id)
            })
            .transpose()?;

        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled media metadata resolution before spawn",
            ));
        }

        // Mandatory pre-exec integrity verification (`P2-T07` / `TH-29`).
        self.toolchain_manager
            .verify_installed(toolchains, trace_id)?;

        // Zero-leak RAII ephemeral cookie file (`TH-28` / `TH-31`) — zeroed & unlinked on ALL exits.
        let cookie_guard = EphemeralCookieFile::create(
            &self.toolchain_manager.config().toolchains_root,
            self.toolchain_manager.platform(),
            &validated_url,
            auth,
            trace_id,
        )?;

        let max_stdout = match mode {
            ResolveMode::SingleVideo => self.config.single_video_max_stdout_bytes,
            ResolveMode::Playlist => self.config.playlist_max_stdout_bytes,
        };

        let mut cmd = build_hardened_ytdlp_command(
            toolchains.yt_dlp_path(),
            mode,
            sanitized_ua.as_deref(),
            sanitized_ref.as_deref(),
            cookie_guard.as_ref().map(EphemeralCookieFile::path),
            validated_url.as_str(),
        );

        let redacted_url = RedactedUrl::parse(validated_url.as_str());
        info!(
            trace_id = %trace_id,
            mode = ?mode,
            url = %redacted_url,
            has_cookies = cookie_guard.is_some(),
            "Spawning verified yt-dlp for hardened metadata resolution"
        );

        let (stdout_bytes, stderr_bytes, exit_status) = run_bounded_process(
            &mut cmd,
            max_stdout,
            self.config.max_stderr_bytes,
            self.config.timeout,
            cancel,
            trace_id,
        )
        .await?;

        drop(cookie_guard);

        let stderr_redacted = redact_sensitive_text(&String::from_utf8_lossy(&stderr_bytes));
        if !exit_status.success() {
            if text_indicates_drm(&stderr_redacted) {
                return Err(drm_unsupported_err(
                    trace_id,
                    format!("yt-dlp reported DRM-protected media: {stderr_redacted}"),
                ));
            }
            warn!(
                trace_id = %trace_id,
                exit_code = ?exit_status.code(),
                stderr = %stderr_redacted,
                "yt-dlp exited with non-zero status"
            );
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "yt-dlp metadata resolution failed (exit {:?}): {}",
                    exit_status.code(),
                    stderr_redacted.trim()
                ),
            ));
        }

        debug!(
            trace_id = %trace_id,
            stdout_bytes = stdout_bytes.len(),
            "yt-dlp metadata extraction succeeded"
        );
        parse_ytdlp_json(&stdout_bytes, validated_url.as_str(), trace_id)
    }

    /// Convenience wrapper resolving a single video URL (`--no-playlist`).
    ///
    /// # Errors
    /// Propagates [`Self::resolve_url`] errors or returns `VTX-NET-005` if the payload is a playlist.
    pub async fn resolve_video(
        &self,
        toolchains: &InstalledToolchains,
        raw_url: &str,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedVideo> {
        match self
            .resolve_url(
                toolchains,
                raw_url,
                ResolveMode::SingleVideo,
                auth,
                cancel,
                trace_id,
            )
            .await?
        {
            ResolvedMedia::Video(video) => Ok(*video),
            ResolvedMedia::Playlist(_) => Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Expected single video metadata but yt-dlp returned a playlist",
            )),
        }
    }

    /// Convenience wrapper resolving a playlist URL (`--flat-playlist`).
    ///
    /// # Errors
    /// Propagates [`Self::resolve_url`] errors or returns `VTX-NET-005` if the payload is not a playlist.
    pub async fn resolve_playlist(
        &self,
        toolchains: &InstalledToolchains,
        raw_url: &str,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedPlaylist> {
        match self
            .resolve_url(
                toolchains,
                raw_url,
                ResolveMode::Playlist,
                auth,
                cancel,
                trace_id,
            )
            .await?
        {
            ResolvedMedia::Playlist(pl) => Ok(*pl),
            ResolvedMedia::Video(_) => Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Expected playlist metadata but yt-dlp returned a single video",
            )),
        }
    }
}

fn build_hardened_ytdlp_command(
    exe_path: &Path,
    mode: ResolveMode,
    user_agent: Option<&str>,
    referrer: Option<&str>,
    cookies_path: Option<&Path>,
    validated_url: &str,
) -> Command {
    let mut cmd = Command::new(exe_path);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    cmd.args([
        "--dump-single-json",
        "--no-exec",
        "--no-config-locations",
        "--ignore-config",
        "--no-warnings",
        "--no-progress",
        "--socket-timeout",
        "20",
    ]);

    match mode {
        ResolveMode::SingleVideo => {
            cmd.arg("--no-playlist");
        }
        ResolveMode::Playlist => {
            cmd.arg("--flat-playlist");
        }
    }

    if let Some(ua) = user_agent {
        cmd.arg("--user-agent").arg(ua);
    }
    if let Some(ref_url) = referrer {
        cmd.arg("--add-header").arg(format!("Referer:{ref_url}"));
    }
    if let Some(cpath) = cookies_path {
        cmd.arg("--cookies").arg(cpath);
    }

    cmd.arg("--").arg(validated_url);
    cmd
}

async fn run_bounded_process(
    cmd: &mut Command,
    max_stdout: usize,
    max_stderr: usize,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, Vec<u8>, std::process::ExitStatus)> {
    let mut child = cmd.spawn().map_err(|err| {
        VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            format!("Failed to spawn verified yt-dlp process: {err}"),
        )
    })?;

    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill().await;
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "yt-dlp stdio pipes unavailable",
        ));
    };

    let stdout_task = tokio::spawn(read_bounded_pipe(stdout, max_stdout, true, trace_id));
    let stderr_task = tokio::spawn(read_bounded_pipe(stderr, max_stderr, false, trace_id));
    let (stdout_abort, stderr_abort) = (stdout_task.abort_handle(), stderr_task.abort_handle());

    let (stdout_join, stderr_join, status_res) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_abort.abort();
            stderr_abort.abort();
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled yt-dlp metadata extraction",
            ));
        }
        () = tokio::time::sleep(timeout) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_abort.abort();
            stderr_abort.abort();
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("yt-dlp metadata extraction timed out after {}s", timeout.as_secs()),
            ));
        }
        res = async { (stdout_task.await, stderr_task.await, child.wait().await) } => res,
    };

    let stdout_bytes = stdout_join.map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("yt-dlp stdout reader task panicked: {err}"),
        )
    })??;
    let stderr_bytes = stderr_join.map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("yt-dlp stderr reader task panicked: {err}"),
        )
    })??;
    let status = status_res.map_err(|err| {
        VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("Failed waiting for yt-dlp process: {err}"),
        )
    })?;

    Ok((stdout_bytes, stderr_bytes, status))
}

async fn read_bounded_pipe<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    fail_on_overflow: bool,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(|err| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("Failed reading yt-dlp pipe: {err}"),
            )
        })?;
        if n == 0 {
            break;
        }
        let Some(slice) = buf.get(..n) else {
            break;
        };
        let remaining = max_bytes.saturating_sub(out.len());
        if n > remaining {
            if fail_on_overflow {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("yt-dlp stdout exceeded bounded limit of {max_bytes} bytes (TH-27)"),
                ));
            }
            if let Some(head) = slice.get(..remaining) {
                out.extend_from_slice(head);
            }
            let mut sink = [0_u8; 8 * 1024];
            while reader.read(&mut sink).await.unwrap_or(0) > 0 {}
            break;
        }
        out.extend_from_slice(slice);
    }
    Ok(out)
}

fn sanitize_header_value(name: &str, value: &str, trace_id: TraceId) -> AppResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || contains_ctl_or_crlf(value) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected unsafe {name} header containing CR/LF or control characters (TH-19)"),
        ));
    }
    Ok(trimmed.to_owned())
}
