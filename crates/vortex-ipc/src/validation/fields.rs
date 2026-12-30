//! Shared IPC field validators, RFC 9110 `tchar` checks, scheme-only error labels, and
//! zero-residue secret extraction/zeroization helpers (`C3-061`, `C3-062`, `C3-066`).

#[cfg(feature = "server")]
use std::collections::BTreeMap;

#[cfg(any(test, feature = "server", feature = "test-utils"))]
use vortex_error::{ErrorCode, TraceId, VortexError};
#[cfg(feature = "server")]
use vortex_observability::SecretString;
#[cfg(feature = "server")]
use zeroize::Zeroize;

#[cfg(feature = "server")]
use super::ValidatedUuidStr;
#[cfg(any(test, feature = "server", feature = "test-utils"))]
use super::{MAX_CLIENT_VERSION_BYTES, MAX_HELLO_CAPABILITIES, MAX_HELLO_CAPABILITY_BYTES};
use super::{MAX_ENVELOPE_ID_BYTES, MAX_HEADER_NAME_BYTES, MAX_URL_BYTES};
#[cfg(any(test, feature = "server", feature = "test-utils"))]
use crate::proto;

/// Sanitizes an untrusted pre-validation `message_id` before echoing it as `reply_to`:
/// permits `1..=64` printable ASCII (CTL-free) bytes, returning `""` otherwise (`P1 #8`).
#[must_use]
pub fn safe_reply_to(raw: &str) -> &str {
    if !raw.is_empty()
        && raw.len() <= MAX_ENVELOPE_ID_BYTES
        && raw.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        raw
    } else {
        ""
    }
}

/// Converts a plaintext `String` into a [`SecretString`] without leaving an un-zeroized heap
/// copy behind when `raw.capacity() > raw.len()` (`String::into_boxed_str` shrinks & frees).
#[cfg(feature = "server")]
pub(crate) fn string_to_secret_zeroizing(mut raw: String) -> SecretString {
    let boxed: Box<str> = if raw.len() == raw.capacity() {
        raw.into_boxed_str()
    } else {
        let exact: Box<str> = Box::from(raw.as_str());
        raw.zeroize();
        exact
    };
    SecretString::new(boxed)
}

/// Extracted sensitive request headers promoted out of plaintext `BTreeMap` into `SecretString`s (`C3-061`).
#[cfg(feature = "server")]
#[derive(Debug, Default)]
pub(crate) struct ExtractedHeaderSecrets {
    pub(crate) cookies: Option<SecretString>,
    pub(crate) authorization: Option<SecretString>,
    pub(crate) proxy_authorization: Option<SecretString>,
}

pub(crate) fn contains_ctl(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

/// Returns `true` iff `raw` is a strict RFC 9110 `tchar` token (`1..=256` bytes).
pub(crate) fn is_valid_header_name_tchar(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Extracts ONLY a short safe scheme label for error messages, never echoing `data:`/`file:` payloads (`C3-061`).
pub(crate) fn redacted_scheme_label(raw_url: &str) -> String {
    if raw_url.starts_with(r"\\") || raw_url.starts_with("//") {
        return "unc".to_owned();
    }
    let Some((scheme, _)) = raw_url.split_once(':') else {
        return "missing".to_owned();
    };
    if scheme.is_empty()
        || scheme.len() > 16
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return "invalid".to_owned();
    }
    scheme.to_ascii_lowercase()
}

/// Strictly validates `http://` or `https://` with NO leading/trailing whitespace, NO CTLs,
/// NO backslashes, and a valid non-empty host (plus non-zero port if specified) (`C3-061`).
pub(crate) fn is_allowed_http_url_strict(raw_url: &str) -> bool {
    if raw_url.is_empty() || raw_url.len() > MAX_URL_BYTES || contains_ctl(raw_url) {
        return false;
    }
    if raw_url
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_whitespace())
        || raw_url
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_whitespace())
        || raw_url.contains('\\')
    {
        return false;
    }
    let rest = if raw_url.len() >= 7
        && raw_url
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        raw_url.get(7..)
    } else if raw_url.len() >= 8
        && raw_url
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        raw_url.get(8..)
    } else {
        None
    };
    let Some(after_scheme) = rest else {
        return false;
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let Some(authority) = after_scheme.get(..authority_end) else {
        return false;
    };
    has_valid_host_and_port(authority)
}

fn has_valid_host_and_port(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return false;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() {
            return false;
        }
        return validate_optional_port(tail);
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        return !host.is_empty() && !host.contains(':') && parse_nonzero_port(port);
    }
    !authority.contains(':')
}

fn validate_optional_port(tail: &str) -> bool {
    if tail.is_empty() {
        return true;
    }
    tail.strip_prefix(':').is_some_and(parse_nonzero_port)
}

fn parse_nonzero_port(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| b.is_ascii_digit())
        && raw.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Validates a [`proto::HelloRequest`] (`C3-061`).
///
/// # Errors
/// Returns `VTX-IPC-003` on unknown `client_kind`, invalid `client_version`, or oversized `capabilities`.
#[cfg(any(test, feature = "server", feature = "test-utils"))]
pub fn validate_hello_request(
    hello: &proto::HelloRequest,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if !matches!(
        hello.client_kind.as_str(),
        "extension-brave"
            | "extension-chrome"
            | "extension-edge"
            | "extension-opera"
            | "extension-vivaldi"
            | "extension-firefox"
            | "cli"
            | "desktop"
    ) {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "HelloRequest.client_kind is not in allowlist",
        ));
    }
    if hello.client_version.is_empty()
        || hello.client_version.len() > MAX_CLIENT_VERSION_BYTES
        || contains_ctl(&hello.client_version)
    {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "HelloRequest.client_version empty, oversized, or contains control chars",
        ));
    }
    if hello.capabilities.len() > MAX_HELLO_CAPABILITIES {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "HelloRequest.capabilities exceeds maximum of 32 entries",
        ));
    }
    for cap in &hello.capabilities {
        if cap.is_empty() || cap.len() > MAX_HELLO_CAPABILITY_BYTES || contains_ctl(cap) {
            return Err(VortexError::coded(
                ErrorCode::IpcFrameInvalid,
                trace_id,
                "HelloRequest.capabilities entry empty, oversized, or contains control chars",
            ));
        }
    }
    Ok(())
}

/// Validates a [`proto::BringToFront`] message (`http(s)://` or `vortex://staged/<uuid>` — `C3-061`).
#[cfg(feature = "server")]
pub(crate) fn validate_bring_to_front(
    req: &proto::BringToFront,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    let Some(raw) = &req.open_url else {
        return Ok(());
    };
    if raw.len() > MAX_URL_BYTES || contains_ctl(raw) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "BringToFront.open_url exceeds 8192 bytes or contains control chars",
        ));
    }
    if is_allowed_http_url_strict(raw) {
        return Ok(());
    }
    if let Some(staged_id) = raw.strip_prefix("vortex://staged/")
        && ValidatedUuidStr::is_valid_rfc9562_non_nil(staged_id.as_bytes())
    {
        return Ok(());
    }
    let scheme = redacted_scheme_label(raw);
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        format!("BringToFront.open_url scheme rejected (scheme={scheme})"),
    ))
}

/// Validates an inbound [`proto::SettingsChanged`] frame (`C3-062`).
#[cfg(feature = "server")]
pub(crate) fn validate_settings_changed(
    settings: &proto::SettingsChanged,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    let Some(rules) = &settings.capture_rules else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "SettingsChanged.capture_rules must be populated",
        ));
    };
    if rules.extensions.len() > 256
        || rules.mime_types.len() > 256
        || rules.excluded_hosts.len() > 512
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "SettingsChanged.capture_rules list exceeds maximum bounds",
        ));
    }
    for (list, is_ext) in [
        (&rules.extensions, true),
        (&rules.mime_types, false),
        (&rules.excluded_hosts, false),
    ] {
        for item in list {
            let trimmed = item.trim();
            if trimmed.is_empty()
                || item.len() > 256
                || contains_ctl(item)
                || matches!(trimmed, "*" | "." | "*.")
                || (is_ext
                    && trimmed
                        .chars()
                        .any(|c| c == '*' || c == '/' || c == '\\' || c.is_whitespace()))
            {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "SettingsChanged.capture_rules contains invalid entry",
                ));
            }
        }
    }
    if let Some(lang) = &settings.language
        && !matches!(lang.as_str(), "en" | "ar")
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "SettingsChanged.language must be \"en\" or \"ar\"",
        ));
    }
    Ok(())
}

/// Removes `authorization`, `proxy-authorization`, and `cookie` case-insensitively from `headers`,
/// promotes them into zeroized [`SecretString`]s, and scrubs the removed plaintext strings (`C3-061`).
#[cfg(feature = "server")]
pub(crate) fn extract_sensitive_headers(
    existing_cookies: &mut String,
    headers: &mut BTreeMap<String, String>,
) -> ExtractedHeaderSecrets {
    let sensitive_keys: Vec<String> = headers
        .keys()
        .filter(|k| {
            k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("cookie")
        })
        .cloned()
        .collect();

    let mut cookie_parts: Vec<String> = Vec::new();
    if !existing_cookies.is_empty() {
        cookie_parts.push(std::mem::take(existing_cookies));
    }
    let mut authorization = None;
    let mut proxy_authorization = None;

    for key in sensitive_keys {
        if let Some(mut val) = headers.remove(&key) {
            if key.eq_ignore_ascii_case("cookie") {
                if val.is_empty() {
                    val.zeroize();
                } else {
                    cookie_parts.push(val);
                }
            } else if key.eq_ignore_ascii_case("authorization") {
                if val.is_empty() {
                    val.zeroize();
                } else {
                    authorization = Some(string_to_secret_zeroizing(val));
                }
            } else if val.is_empty() {
                val.zeroize();
            } else {
                proxy_authorization = Some(string_to_secret_zeroizing(val));
            }
        }
    }

    let cookies = if cookie_parts.is_empty() {
        None
    } else {
        let joined = cookie_parts.join("; ");
        for part in &mut cookie_parts {
            part.zeroize();
        }
        Some(string_to_secret_zeroizing(joined))
    };

    ExtractedHeaderSecrets {
        cookies,
        authorization,
        proxy_authorization,
    }
}

/// Volatile-zeroizes plaintext credential fields inside a [`proto::DownloadHandoff`] (`C3-061`).
#[cfg(feature = "server")]
pub(crate) fn zeroize_handoff_secrets(handoff: &mut proto::DownloadHandoff) {
    handoff.cookies.zeroize();
    for (k, v) in &mut handoff.headers {
        if k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("cookie")
        {
            v.zeroize();
        }
    }
    handoff.headers.retain(|k, _| {
        !(k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("cookie"))
    });
}

/// Volatile-zeroizes credential buffers carried on an inbound [`proto::Envelope`] (`C3-061`).
#[cfg(feature = "server")]
pub(crate) fn zeroize_envelope_secrets(env: &mut proto::Envelope) {
    let Some(body) = &mut env.body else {
        return;
    };
    match body {
        proto::envelope::Body::DownloadHandoff(h) => zeroize_handoff_secrets(h),
        proto::envelope::Body::DownloadBatch(b) => {
            for item in &mut b.items {
                zeroize_handoff_secrets(item);
            }
        }
        proto::envelope::Body::LinkRefreshCand(c) => {
            if let Some(h) = &mut c.candidate {
                zeroize_handoff_secrets(h);
            }
        }
        proto::envelope::Body::MediaInspect(m) => m.cookies.zeroize(),
        proto::envelope::Body::MediaDownload(m) => m.cookies.zeroize(),
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn safe_reply_to_blocks_oversized_ctl_and_non_ascii_ids() {
        assert_eq!(safe_reply_to("req-99"), "req-99");
        assert_eq!(safe_reply_to(&"a".repeat(64)), "a".repeat(64));
        assert_eq!(safe_reply_to(&"a".repeat(65)), "");
        assert_eq!(safe_reply_to(""), "");
        assert_eq!(safe_reply_to("bad\r\nid"), "");
        assert_eq!(safe_reply_to("bad\0id"), "");
        assert_eq!(safe_reply_to("non-ascii-\u{0627}"), "");
    }

    #[test]
    fn strict_http_url_rejects_embedded_whitespace_in_authority() {
        assert!(is_allowed_http_url_strict("https://example.com:8443/path"));
        assert!(!is_allowed_http_url_strict("https://exa mple.com/path"));
        assert!(!is_allowed_http_url_strict("https://example.com :80/path"));
        assert!(!is_allowed_http_url_strict("https://[::1 ]/path"));
    }

    #[cfg(feature = "server")]
    #[test]
    fn string_to_secret_zeroizing_handles_exact_and_excess_capacity() {
        use vortex_observability::ExposeSecret;

        let exact = "Bearer exact_token".to_owned();
        let exact_sec = string_to_secret_zeroizing(exact);
        assert_eq!(exact_sec.expose_secret(), "Bearer exact_token");

        let mut oversized = String::with_capacity(256);
        oversized.push_str("Bearer excess_cap_token");
        assert!(oversized.capacity() > oversized.len());
        let oversized_sec = string_to_secret_zeroizing(oversized);
        assert_eq!(oversized_sec.expose_secret(), "Bearer excess_cap_token");
    }
}
