//! Hardened `yt-dlp` metadata & playlist resolver (`P2-T08a`, `C3-032`, `C3-033`, `W3-T02`).
//!
//! Security & reliability controls enforced on every invocation:
//! - Pre-spawn canonical URL + SSRF IP pre-resolution guard (`TH-26` / `C3-032`);
//! - Mandatory single-tool (`YtDlpOnly`) `spawn_blocking` Ed25519 + `SHA-256` + `TH-29` check;
//! - Direct process spawn (zero shell) with `CREATE_NO_WINDOW`, `env_clear()`, and Win32 Job Object
//!   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) terminating child + grandchild trees on exit/cancel/overflow;
//! - Strict isolation flags (`--no-plugin-dirs`, `--no-netrc`, `--compat-options no-external-downloader`);
//! - Validated `MediaAuthContext::headers` forwarding and RAII handle-wiped [`EphemeralCookieFile`].

use std::net::{IpAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use vortex_application::AppResult;
use vortex_domain::{CanonicalUrl, is_forbidden_ssrf_ip};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, redact_sensitive_text};

use crate::catalog::{drm_unsupported_err, parse_ytdlp_json, text_indicates_drm};
pub use crate::cookies::{EphemeralCookieFile, cookie_header_to_netscape};
use crate::fs_guard::ensure_safe_directory;
use crate::models::{
    MAX_HTTP_HEADER_VALUE_BYTES, MediaAuthContext, ResolvedMedia, ResolvedPlaylist, ResolvedVideo,
    contains_ctl_or_crlf, is_forbidden_cli_header, is_valid_http_header_name,
};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp_process::run_bounded_ytdlp_process;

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

/// Maximum time allowed for pre-spawn DNS SSRF resolution (`5s`).
const YTDLP_DNS_PRECHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Pluggable host resolver callback for deterministic offline DNS-rebinding & SSRF tests (`C3-032`).
pub type HostResolverFn = Arc<dyn Fn(&str, u16) -> AppResult<Vec<IpAddr>> + Send + Sync>;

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
/// Rejects leading `-` argument injection, CR/LF/NUL control characters, embedded userinfo,
/// backslash authority tricks, port `0`, and any non-HTTP(S) scheme with `VTX-SEC-001`.
///
/// # Errors
/// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if validation fails.
pub fn validate_ytdlp_target_url(raw_url: &str, trace_id: TraceId) -> AppResult<Url> {
    validate_ytdlp_canonical_url(raw_url, trace_id).map(CanonicalUrl::into_url)
}

fn validate_ytdlp_canonical_url(raw_url: &str, trace_id: TraceId) -> AppResult<CanonicalUrl> {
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
    CanonicalUrl::parse_http(trimmed).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected non-HTTP(S) or invalid media URL: {err}"),
        )
    })
}

struct PreparedYtDlpArgs {
    url: Url,
    user_agent: Option<String>,
    referrer: Option<String>,
    extra_headers: Vec<(String, String)>,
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
    #[must_use]
    pub fn with_host_resolver(mut self, resolver: HostResolverFn) -> Self {
        self.host_resolver = Some(resolver);
        self
    }

    /// Resolves a validated HTTP(S) media URL into either a [`ResolvedVideo`] or [`ResolvedPlaylist`].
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
            self.enforce_ssrf_precheck(&canonical, trace_id).await?;
        }
        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled media metadata resolution before spawn",
            ));
        }

        // Single-tool (`YtDlpOnly`) Ed25519 + SHA-256 verification on `spawn_blocking` (`C3-029`, `C3-033`).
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

    async fn enforce_ssrf_precheck(
        &self,
        canonical: &CanonicalUrl,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Some(ip) = canonical.host_ip() {
            if is_forbidden_ssrf_ip(ip) {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("Blocked yt-dlp SSRF target literal IP `{ip}` (TH-26 / C3-032)"),
                ));
            }
            return Ok(());
        }

        let host = canonical.normalized_host().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Media URL is missing a valid host (TH-26)",
            )
        })?;
        if is_local_reserved_hostname(&host) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Blocked yt-dlp SSRF local hostname `{host}` (TH-26 / C3-032)"),
            ));
        }

        let port = canonical.url().port_or_known_default().unwrap_or(443);
        let ips =
            resolve_host_ips(self.host_resolver.clone(), host.clone(), port, trace_id).await?;
        if ips.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("Pre-spawn DNS resolution returned no addresses for `{host}`"),
            ));
        }
        for ip in ips {
            if is_forbidden_ssrf_ip(ip) {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("Blocked yt-dlp SSRF resolved IP `{ip}` for `{host}` (TH-26 / C3-032)"),
                ));
            }
        }
        Ok(())
    }
}

async fn resolve_host_ips(
    custom: Option<HostResolverFn>,
    host: String,
    port: u16,
    trace_id: TraceId,
) -> AppResult<Vec<IpAddr>> {
    if let Some(resolver) = custom {
        return resolver(&host, port);
    }
    let host_for_err = host.clone();
    let task = tokio::task::spawn_blocking(move || -> AppResult<Vec<IpAddr>> {
        let addrs = (host.as_str(), port).to_socket_addrs().map_err(|err| {
            VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("Pre-spawn DNS resolution failed for `{host}`: {err}"),
            )
        })?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    });
    match tokio::time::timeout(YTDLP_DNS_PRECHECK_TIMEOUT, task).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("DNS precheck task panicked: {join_err}"),
        )),
        Err(_) => Err(VortexError::coded(
            ErrorCode::NetDnsFailure,
            trace_id,
            format!("Pre-spawn DNS resolution timed out for `{host_for_err}`"),
        )),
    }
}

fn is_local_reserved_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    matches!(
        labels.as_slice(),
        [.., "localhost" | "local" | "internal"] | [.., "home", "arpa"]
    )
}

fn prepare_validated_args(
    raw_url: &str,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<PreparedYtDlpArgs> {
    let url = validate_ytdlp_target_url(raw_url, trace_id)?;
    let user_agent = auth
        .user_agent
        .as_deref()
        .map(|ua| sanitize_header_value("User-Agent", ua, trace_id))
        .transpose()?;
    let referrer = auth
        .referrer
        .as_deref()
        .map(|r| {
            let valid_ref = validate_ytdlp_target_url(r, trace_id)?;
            sanitize_header_value("Referer", valid_ref.as_str(), trace_id)
        })
        .transpose()?;

    let mut extra_headers = Vec::with_capacity(auth.headers.len());
    for (name, value) in &auth.headers {
        if !is_valid_http_header_name(name) || is_forbidden_cli_header(name) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected unsafe or forbidden HTTP header name for yt-dlp (C3-032)",
            ));
        }
        if (name.eq_ignore_ascii_case("user-agent") && user_agent.is_some())
            || (name.eq_ignore_ascii_case("referer") && referrer.is_some())
        {
            continue;
        }
        let clean_val = sanitize_header_value(name, value, trace_id)?;
        extra_headers.push((name.clone(), clean_val));
    }

    Ok(PreparedYtDlpArgs {
        url,
        user_agent,
        referrer,
        extra_headers,
    })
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

fn build_hardened_ytdlp_command(
    exe_path: &Path,
    sandbox_tmp_dir: &Path,
    mode: ResolveMode,
    prepared: &PreparedYtDlpArgs,
    cookies_path: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(exe_path);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.env_clear();
    apply_minimal_sandbox_env(&mut cmd, sandbox_tmp_dir);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    cmd.args([
        "--dump-single-json",
        "--no-exec",
        "--no-config-locations",
        "--ignore-config",
        "--no-plugin-dirs",
        "--no-netrc",
        "--compat-options",
        "no-external-downloader",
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

    if let Some(ua) = &prepared.user_agent {
        cmd.arg("--user-agent").arg(ua);
    }
    if let Some(ref_url) = &prepared.referrer {
        cmd.arg("--add-header").arg(format!("Referer:{ref_url}"));
    }
    for (name, value) in &prepared.extra_headers {
        cmd.arg("--add-header").arg(format!("{name}:{value}"));
    }
    if let Some(cpath) = cookies_path {
        cmd.arg("--cookies").arg(cpath);
    }

    cmd.arg("--").arg(prepared.url.as_str());
    cmd
}

fn apply_minimal_sandbox_env(cmd: &mut Command, sandbox_tmp_dir: &Path) {
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "SYSTEMDRIVE", "WINDIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("TEMP", sandbox_tmp_dir);
        cmd.env("TMP", sandbox_tmp_dir);
    }
    #[cfg(not(windows))]
    {
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("LC_ALL", "C.UTF-8");
        cmd.env("TMPDIR", sandbox_tmp_dir);
    }
}

fn handle_ytdlp_exit(
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    exit_status: std::process::ExitStatus,
    validated_url: &str,
    trace_id: TraceId,
) -> AppResult<ResolvedMedia> {
    let stderr_redacted = redact_sensitive_text(&String::from_utf8_lossy(stderr_bytes));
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
    parse_ytdlp_json(stdout_bytes, validated_url, trace_id)
}

fn sanitize_header_value(name: &str, value: &str, trace_id: TraceId) -> AppResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HTTP_HEADER_VALUE_BYTES
        || contains_ctl_or_crlf(value)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Rejected unsafe {name} header value containing control chars or exceeding bounds (TH-19)"
            ),
        ));
    }
    Ok(trimmed.to_owned())
}
