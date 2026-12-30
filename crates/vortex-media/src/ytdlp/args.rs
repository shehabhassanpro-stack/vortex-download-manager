//! Argument sanitization, sandboxed CLI command construction, and exit handling for `yt-dlp`
//! (`C3-032`, `C3-033`, `C3-042`).

use std::path::Path;
use std::process::Stdio;

use tokio::process::Command;
use tracing::{debug, warn};
use url::Url;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::redact_sensitive_text;

use crate::catalog::{drm_unsupported_err, parse_ytdlp_json, text_indicates_drm};
use crate::models::{
    MAX_HTTP_HEADER_VALUE_BYTES, MediaAuthContext, ResolvedMedia, contains_ctl_or_crlf,
    is_forbidden_cli_header, is_valid_http_header_name,
};
use crate::ytdlp::ResolveMode;
use crate::ytdlp::ssrf::validate_ytdlp_target_url;

const YTDLP_SOCKET_TIMEOUT_ARG: &str = "20";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(crate) struct PreparedYtDlpArgs {
    pub(crate) url: Url,
    pub(crate) user_agent: Option<String>,
    pub(crate) referrer: Option<String>,
    pub(crate) extra_headers: Vec<(String, String)>,
}

pub(crate) fn prepare_validated_args(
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

pub(crate) fn build_hardened_ytdlp_command(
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
        YTDLP_SOCKET_TIMEOUT_ARG,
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

pub(crate) fn handle_ytdlp_exit(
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn prepare_validated_args_rejects_forbidden_headers_and_forwards_safe_ones() {
        let trace = TraceId::new();
        let mut bad_auth = MediaAuthContext::default();
        bad_auth
            .headers
            .insert("Cookie".to_owned(), "sid=secret".to_owned());
        let err = prepare_validated_args("https://example.test/v", &bad_auth, trace)
            .err()
            .expect("Cookie CLI header must be rejected");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

        let mut ok_auth = MediaAuthContext {
            user_agent: Some("Vortex/1.0".to_owned()),
            referrer: Some("https://example.test/watch".to_owned()),
            headers: BTreeMap::from([("X-Client".to_owned(), "vortex".to_owned())]),
            ..MediaAuthContext::default()
        };
        ok_auth
            .headers
            .insert("User-Agent".to_owned(), "IgnoredDup".to_owned());
        let prepared = prepare_validated_args("https://example.test/v", &ok_auth, trace).unwrap();
        assert_eq!(prepared.user_agent.as_deref(), Some("Vortex/1.0"));
        assert_eq!(
            prepared.extra_headers,
            vec![("X-Client".to_owned(), "vortex".to_owned())]
        );
    }
}
