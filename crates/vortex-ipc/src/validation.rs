//! Strict IPC input validation and Anti-DoS boundary guards (`Protocol-Spec.md` §5 / `TH-03`, `TH-05`, `TH-14`).

use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::proto;

/// Maximum URL / `final_url` / `referrer` length (`8,192` bytes).
pub const MAX_URL_BYTES: usize = 8_192;

/// Maximum suggested filename length (`512` bytes).
pub const MAX_SUGGESTED_NAME_BYTES: usize = 512;

/// Maximum number of custom HTTP headers per handoff (`64`).
pub const MAX_HEADER_COUNT: usize = 64;

/// Maximum length of any single HTTP header value (`8 KiB`).
pub const MAX_HEADER_VALUE_BYTES: usize = 8_192;

/// Maximum total size of transferred cookies string (`64 KiB`).
pub const MAX_COOKIES_BYTES: usize = 64 * 1024;

/// Maximum length of an HTTP header name (`256` bytes).
pub const MAX_HEADER_NAME_BYTES: usize = 256;

/// Maximum length of `Envelope` identifier strings (`message_id`, `reply_to`, `trace_id`).
pub const MAX_ENVELOPE_ID_BYTES: usize = 64;

/// Maximum length of a `media.download` format selector identifier (`TH-19`).
pub const MAX_MEDIA_FORMAT_ID_BYTES: usize = 128;

/// Maximum number of requested subtitle languages per media download (`TH-19`).
pub const MAX_SUBTITLE_LANGS: usize = 16;

/// Maximum length of a single `BCP-47` subtitle language tag.
pub const MAX_SUBTITLE_LANG_BYTES: usize = 32;

/// Validates [`proto::Envelope`] header metadata before dispatching its body (`Protocol-Spec.md` §2 & §5).
///
/// # Errors
/// Returns `VTX-IPC-003` if `protocol_version == 0` or identifier fields are empty/oversized/malformed.
pub fn validate_envelope_header(envelope: &proto::Envelope) -> Result<TraceId, VortexError> {
    let fallback_trace = TraceId::new();
    if envelope.protocol_version == 0 {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_trace,
            "Envelope.protocol_version must be >= 1",
        ));
    }
    if envelope.message_id.is_empty()
        || envelope.message_id.len() > MAX_ENVELOPE_ID_BYTES
        || envelope.message_id.chars().any(char::is_control)
    {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_trace,
            "Envelope.message_id empty, oversized, or contains control characters",
        ));
    }
    if envelope.reply_to.len() > MAX_ENVELOPE_ID_BYTES
        || envelope.reply_to.chars().any(char::is_control)
    {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_trace,
            "Envelope.reply_to oversized or contains control characters",
        ));
    }
    let trace_id = envelope.trace_id.parse::<TraceId>().map_err(|_| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_trace,
            "Envelope.trace_id must be a valid UUID",
        )
    })?;
    if envelope.body.is_none() {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "Envelope.body must be populated",
        ));
    }
    Ok(trace_id)
}

fn is_allowed_scheme(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    // Explicitly reject Windows UNC paths (`\\server\share`) and non-http(s) schemes (TH-03)
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Validates a [`proto::DownloadHandoff`] message against all `Protocol-Spec.md` §5 limits.
///
/// # Errors
/// Returns `VTX-SEC-001` if any protocol allowlist, UNC guard, or size cap is violated.
pub fn validate_download_handoff(
    handoff: &proto::DownloadHandoff,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if handoff.url.is_empty() || handoff.url.len() > MAX_URL_BYTES {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.url empty or exceeds 8192 bytes",
        ));
    }

    if !is_allowed_scheme(&handoff.url) {
        let safe = RedactedUrl::parse(&handoff.url);
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("handoff.url scheme rejected by allowlist: {safe}"),
        ));
    }

    if !handoff.final_url.is_empty()
        && (handoff.final_url.len() > MAX_URL_BYTES || !is_allowed_scheme(&handoff.final_url))
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.final_url rejected by scheme allowlist or length limit",
        ));
    }

    if !handoff.referrer.is_empty()
        && (handoff.referrer.len() > MAX_URL_BYTES || !is_allowed_scheme(&handoff.referrer))
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.referrer rejected by scheme allowlist or length limit",
        ));
    }

    if handoff.suggested_name.len() > MAX_SUGGESTED_NAME_BYTES
        || handoff.suggested_name.contains('\0')
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.suggested_name exceeds 512 bytes or contains NUL byte",
        ));
    }

    if handoff.headers.len() > MAX_HEADER_COUNT {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.headers exceeds maximum of 64 entries",
        ));
    }

    for (name, value) in &handoff.headers {
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME_BYTES
            || name.contains(['\r', '\n', '\0'])
            || value.len() > MAX_HEADER_VALUE_BYTES
            || value.contains(['\r', '\n', '\0'])
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "handoff.headers entry violates CRLF/NUL hygiene or 8 KiB cap",
            ));
        }
    }

    if handoff.cookies.len() > MAX_COOKIES_BYTES || handoff.cookies.contains(['\r', '\n', '\0']) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.cookies exceeds 64 KiB cap or contains control characters",
        ));
    }

    Ok(())
}

fn contains_ctl(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

fn validate_optional_http_url(
    raw: &str,
    field: &str,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.len() > MAX_URL_BYTES || contains_ctl(raw) || !is_allowed_scheme(raw) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{field} rejected by scheme allowlist, control hygiene, or 8192-byte limit"),
        ));
    }
    Ok(())
}

fn validate_required_http_url(
    raw: &str,
    field: &str,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES || contains_ctl(raw) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{field} empty, contains control characters, or exceeds 8192 bytes"),
        ));
    }
    if !is_allowed_scheme(raw) {
        let safe = RedactedUrl::parse(raw);
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{field} scheme rejected by allowlist: {safe}"),
        ));
    }
    Ok(())
}

fn validate_optional_media_kind(
    kind: Option<&str>,
    field: &str,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    let Some(raw) = kind else {
        return Ok(());
    };
    if matches!(raw, "" | "hls" | "dash" | "youtube" | "playlist" | "direct") {
        return Ok(());
    }
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        format!("{field} contains unrecognized media kind"),
    ))
}

fn validate_media_auth_fields(
    user_agent: &str,
    cookies: &str,
    top_level_site: &str,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if user_agent.len() > MAX_HEADER_VALUE_BYTES || user_agent.contains(['\r', '\n', '\0']) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media user_agent exceeds 8 KiB cap or contains control characters",
        ));
    }
    if cookies.len() > MAX_COOKIES_BYTES || cookies.contains(['\r', '\n', '\0']) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media cookies exceed 64 KiB cap or contain control characters",
        ));
    }
    validate_optional_http_url(top_level_site, "media.top_level_site", trace_id)
}

/// Validates a [`proto::MediaDetected`] notification against `Protocol-Spec.md` §5 limits.
///
/// # Errors
/// Returns `VTX-SEC-001` if URLs, title, or media kind fail strict allowlist/size validation.
pub fn validate_media_detected(
    detected: &proto::MediaDetected,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    validate_required_http_url(&detected.media_url, "media_detected.media_url", trace_id)?;
    validate_optional_http_url(&detected.page_url, "media_detected.page_url", trace_id)?;
    if detected.title.len() > MAX_SUGGESTED_NAME_BYTES || detected.title.contains('\0') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_detected.title exceeds 512 bytes or contains NUL byte",
        ));
    }
    validate_optional_media_kind(
        detected.media_kind.as_deref(),
        "media_detected.media_kind",
        trace_id,
    )
}

/// Validates a [`proto::MediaInspectRequest`] against `Protocol-Spec.md` §5 & `TH-19` limits.
///
/// # Errors
/// Returns `VTX-SEC-001` on invalid URL scheme, control characters, or oversized auth fields.
pub fn validate_media_inspect(
    req: &proto::MediaInspectRequest,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    validate_required_http_url(&req.media_url, "media_inspect.media_url", trace_id)?;
    validate_optional_http_url(&req.page_url, "media_inspect.page_url", trace_id)?;
    validate_optional_http_url(&req.referrer, "media_inspect.referrer", trace_id)?;
    validate_media_auth_fields(&req.user_agent, &req.cookies, &req.top_level_site, trace_id)?;
    validate_optional_media_kind(
        req.media_kind.as_deref(),
        "media_inspect.media_kind",
        trace_id,
    )
}

/// Validates a [`proto::MediaDownloadRequest`] against `Protocol-Spec.md` §5 & `TH-19` limits.
///
/// # Errors
/// Returns `VTX-SEC-001` on unsafe URL, flag-like `format_id`, invalid subtitle tags, or oversized cookies.
pub fn validate_media_download(
    req: &proto::MediaDownloadRequest,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    validate_required_http_url(&req.media_url, "media_download.media_url", trace_id)?;
    validate_optional_http_url(&req.page_url, "media_download.page_url", trace_id)?;
    if let Some(referrer) = &req.referrer {
        validate_optional_http_url(referrer, "media_download.referrer", trace_id)?;
    }
    if req.format_id.is_empty()
        || req.format_id.len() > MAX_MEDIA_FORMAT_ID_BYTES
        || req.format_id.starts_with('-')
        || contains_ctl(&req.format_id)
        || req.format_id.chars().any(char::is_whitespace)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_download.format_id is empty, starts with '-', or contains invalid characters",
        ));
    }
    if req.subtitle_langs.len() > MAX_SUBTITLE_LANGS {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_download.subtitle_langs exceeds maximum of 16 entries",
        ));
    }
    for lang in &req.subtitle_langs {
        if lang.is_empty()
            || lang.len() > MAX_SUBTITLE_LANG_BYTES
            || !lang
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "media_download.subtitle_langs contains invalid BCP-47 tag",
            ));
        }
    }
    if let Some(title) = &req.title
        && (title.len() > MAX_SUGGESTED_NAME_BYTES || title.contains('\0'))
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_download.title exceeds 512 bytes or contains NUL byte",
        ));
    }
    validate_media_auth_fields(&req.user_agent, &req.cookies, &req.top_level_site, trace_id)?;
    validate_optional_media_kind(
        req.media_kind.as_deref(),
        "media_download.media_kind",
        trace_id,
    )
}

/// Validated canonical 36-byte RFC 9562 hyphenated UUID string
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), normalized to lowercase and guaranteed non-nil
/// (`!= 00000000-0000-0000-0000-000000000000`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedUuidStr(String);

impl ValidatedUuidStr {
    /// Const-time 36-byte ASCII hyphenated UUID validator (`0` heap allocations on failure).
    #[must_use]
    pub const fn is_valid_rfc9562_non_nil(bytes: &[u8]) -> bool {
        if bytes.len() != 36 {
            return false;
        }
        let mut rem = bytes;
        let mut i = 0usize;
        let mut any_nonzero = false;
        while let [b, rest @ ..] = rem {
            let byte = *b;
            if i == 8 || i == 13 || i == 18 || i == 23 {
                if byte != b'-' {
                    return false;
                }
            } else {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
                if byte != b'0' {
                    any_nonzero = true;
                }
            }
            rem = rest;
            i += 1;
        }
        any_nonzero
    }

    /// Parses and normalizes a canonical 36-byte non-nil RFC 9562 UUID string.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw` is empty, nil, or not a valid hyphenated 36-byte UUID.
    pub fn parse(raw: &str, trace_id: TraceId) -> Result<Self, VortexError> {
        if !Self::is_valid_rfc9562_non_nil(raw.as_bytes()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Expected non-nil canonical 36-char RFC 9562 UUID",
            ));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    /// Returns the normalized lowercase canonical UUID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Converts this pre-validated UUID string into a [`uuid::Uuid`] (server feature only).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if parsing unexpectedly fails.
    #[cfg(feature = "server")]
    pub fn to_uuid(&self, trace_id: TraceId) -> Result<uuid::Uuid, VortexError> {
        uuid::Uuid::parse_str(&self.0).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Expected non-nil canonical 36-char RFC 9562 UUID",
            )
        })
    }
}

impl std::fmt::Display for ValidatedUuidStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ValidatedUuidStr {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Validates a [`proto::LinkRefreshCandidate`] message (`Protocol-Spec.md` §2.2 & §5 / `P2-T14`).
///
/// # Errors
/// Returns `VTX-SEC-001` if `download_id` is not a valid non-nil RFC 9562 UUID, `candidate` is
/// missing, or the nested [`proto::DownloadHandoff`] violates URL/header/cookie bounds.
pub fn validate_link_refresh_candidate(
    cand: &proto::LinkRefreshCandidate,
    trace_id: TraceId,
) -> Result<ValidatedUuidStr, VortexError> {
    if cand.download_id.len() > MAX_ENVELOPE_ID_BYTES || contains_ctl(&cand.download_id) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "link_refresh_candidate.download_id invalid length or control characters",
        ));
    }
    let parsed_id = ValidatedUuidStr::parse(&cand.download_id, trace_id)?;
    let Some(handoff) = &cand.candidate else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "link_refresh_candidate.candidate payload must be populated",
        ));
    };
    validate_download_handoff(handoff, trace_id)?;
    Ok(parsed_id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn valid_handoff() -> proto::DownloadHandoff {
        proto::DownloadHandoff {
            url: "https://example.com/archive.zip".to_owned(),
            final_url: "https://cdn.example.com/archive.zip".to_owned(),
            referrer: "https://example.com/downloads".to_owned(),
            suggested_name: "archive.zip".to_owned(),
            mime_type: "application/zip".to_owned(),
            size_bytes: Some(1_048_576),
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: String::new(),
            headers: BTreeMap::new(),
            incognito: false,
            source: "determining-filename".to_owned(),
            auto_start: false,
            top_level_site: "https://example.com".to_owned(),
        }
    }

    #[test]
    fn rejects_unc_file_and_javascript_schemes() {
        let tid = TraceId::new();
        for bad_url in [
            r"\\attacker\share\evil.exe",
            "file:///C:/Windows/System32/cmd.exe",
            "javascript:alert(1)",
            "data:text/plain;base64,SGVsbG8=",
            "smb://attacker/share/a.bin",
        ] {
            let mut h = valid_handoff();
            h.url = bad_url.to_owned();
            assert_eq!(
                validate_download_handoff(&h, tid).unwrap_err().code(),
                ErrorCode::SecPolicyViolation,
                "failed to reject `{bad_url}`"
            );
        }
    }

    #[test]
    fn rejects_oversized_headers_and_nul_filename() {
        let tid = TraceId::new();
        let mut h = valid_handoff();
        h.suggested_name = "bad\0name.zip".to_owned();
        assert_eq!(
            validate_download_handoff(&h, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let mut h2 = valid_handoff();
        for i in 0..=MAX_HEADER_COUNT {
            h2.headers.insert(format!("X-H-{i}"), "ok".to_owned());
        }
        assert_eq!(
            validate_download_handoff(&h2, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn accepts_valid_handoff_and_rejects_crlf_cookies_and_bad_final_or_referrer() {
        let tid = TraceId::new();
        assert!(validate_download_handoff(&valid_handoff(), tid).is_ok());

        let mut bad_final = valid_handoff();
        bad_final.final_url = "file:///etc/passwd".to_owned();
        assert_eq!(
            validate_download_handoff(&bad_final, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_ref = valid_handoff();
        bad_ref.referrer = "javascript:void(0)".to_owned();
        assert_eq!(
            validate_download_handoff(&bad_ref, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_hdr = valid_handoff();
        bad_hdr
            .headers
            .insert("X-Test".to_owned(), "bad\r\nInjected: 1".to_owned());
        assert_eq!(
            validate_download_handoff(&bad_hdr, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_cookie = valid_handoff();
        bad_cookie.cookies = "a=1\r\nb=2".to_owned();
        assert_eq!(
            validate_download_handoff(&bad_cookie, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn validates_media_inspect_download_and_rejects_flag_or_scheme_injection() {
        let tid = TraceId::new();

        let inspect = proto::MediaInspectRequest {
            page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            referrer: "https://www.youtube.com/".to_owned(),
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: "SID=abc; __Secure-1PSID=def".to_owned(),
            top_level_site: "https://youtube.com".to_owned(),
            is_playlist: false,
            media_kind: Some("youtube".to_owned()),
        };
        assert!(validate_media_inspect(&inspect, tid).is_ok());

        let mut bad_inspect = inspect.clone();
        bad_inspect.media_url = "file:///C:/Windows/win.ini".to_owned();
        assert_eq!(
            validate_media_inspect(&bad_inspect, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let dl = proto::MediaDownloadRequest {
            page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            format_id: "split-299+140".to_owned(),
            subtitle_langs: vec!["en".to_owned(), "ar".to_owned()],
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: "SID=abc".to_owned(),
            top_level_site: "https://youtube.com".to_owned(),
            is_playlist: false,
            referrer: Some("https://www.youtube.com/".to_owned()),
            title: Some("Sample Video".to_owned()),
            media_kind: Some("youtube".to_owned()),
        };
        assert!(validate_media_download(&dl, tid).is_ok());

        let mut bad_fmt = dl.clone();
        bad_fmt.format_id = "--exec=calc".to_owned();
        assert_eq!(
            validate_media_download(&bad_fmt, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_sub = dl;
        bad_sub.subtitle_langs = vec!["../etc/passwd".to_owned()];
        assert_eq!(
            validate_media_download(&bad_sub, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn validates_link_refresh_candidate_uuid_and_nested_handoff() {
        let tid = TraceId::new();
        let valid_id = "0192f3a4-7000-7000-8000-000000000001";
        let good = proto::LinkRefreshCandidate {
            download_id: valid_id.to_owned(),
            candidate: Some(valid_handoff()),
        };
        let parsed = validate_link_refresh_candidate(&good, tid).unwrap();
        assert_eq!(parsed.as_str(), valid_id);
        #[cfg(feature = "server")]
        assert_eq!(parsed.to_uuid(tid).unwrap().to_string(), valid_id);

        let nil_id = proto::LinkRefreshCandidate {
            download_id: "00000000-0000-0000-0000-000000000000".to_owned(),
            candidate: Some(valid_handoff()),
        };
        assert_eq!(
            validate_link_refresh_candidate(&nil_id, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let bad_id = proto::LinkRefreshCandidate {
            download_id: "not-a-uuid".to_owned(),
            candidate: Some(valid_handoff()),
        };
        assert_eq!(
            validate_link_refresh_candidate(&bad_id, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let missing_cand = proto::LinkRefreshCandidate {
            download_id: valid_id.to_owned(),
            candidate: None,
        };
        assert_eq!(
            validate_link_refresh_candidate(&missing_cand, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut evil = valid_handoff();
        evil.url = "javascript:alert(1)".to_owned();
        let bad_scheme = proto::LinkRefreshCandidate {
            download_id: valid_id.to_owned(),
            candidate: Some(evil),
        };
        assert_eq!(
            validate_link_refresh_candidate(&bad_scheme, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}
