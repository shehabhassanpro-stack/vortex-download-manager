//! Strict IPC input validation and Anti-DoS boundary guards (`Protocol-Spec.md` §5 /
//! `TH-03`, `TH-05`, `TH-14`, `C3-061`, `C3-062`).

use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::proto;
use crate::validation_fields::{
    contains_ctl, is_allowed_http_url_strict, is_valid_header_name_tchar, redacted_scheme_label,
};
pub use crate::validation_fields::{
    validate_bring_to_front, validate_hello_request, validate_settings_changed,
};

/// Maximum URL / `final_url` / `referrer` length (`8,192` bytes).
pub const MAX_URL_BYTES: usize = 8_192;

/// Maximum suggested filename length (`512` bytes).
pub const MAX_SUGGESTED_NAME_BYTES: usize = 512;

/// Maximum MIME type length (`256` bytes).
pub const MAX_MIME_TYPE_BYTES: usize = 256;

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

/// Maximum length of `HelloRequest.client_version` (`64` bytes).
pub const MAX_CLIENT_VERSION_BYTES: usize = 64;

/// Maximum number of capabilities declared in `HelloRequest` (`32`).
pub const MAX_HELLO_CAPABILITIES: usize = 32;

/// Maximum length of a single capability identifier (`64` bytes).
pub const MAX_HELLO_CAPABILITY_BYTES: usize = 64;

/// Maximum number of items accepted in a single `DownloadBatch` (`500` — `TH-14`).
pub const MAX_BATCH_LINKS: usize = 500;

/// Maximum number of stream options accepted in `MediaDetected` (`64`).
pub const MAX_MEDIA_DETECTED_OPTIONS: usize = 64;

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
        || contains_ctl(&envelope.message_id)
    {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_trace,
            "Envelope.message_id empty, oversized, or contains control characters",
        ));
    }
    if envelope.reply_to.len() > MAX_ENVELOPE_ID_BYTES || contains_ctl(&envelope.reply_to) {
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

/// Validates a [`proto::DownloadHandoff`] message against all `Protocol-Spec.md` §5 & `C3-061` limits.
///
/// Never echoes raw rejected URLs (e.g. `data:`/`javascript:`/`file:`) into `ApiError.technical_detail`.
///
/// # Errors
/// Returns `VTX-SEC-001` if any protocol allowlist, RFC 9110 `tchar`, CTL hygiene, or size cap fails.
pub fn validate_download_handoff(
    handoff: &proto::DownloadHandoff,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    validate_required_http_url(&handoff.url, "handoff.url", trace_id)?;
    validate_optional_http_url(&handoff.final_url, "handoff.final_url", trace_id)?;
    validate_optional_http_url(&handoff.referrer, "handoff.referrer", trace_id)?;
    validate_optional_http_url(&handoff.top_level_site, "handoff.top_level_site", trace_id)?;

    if handoff.suggested_name.len() > MAX_SUGGESTED_NAME_BYTES
        || contains_ctl(&handoff.suggested_name)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.suggested_name exceeds 512 bytes or contains control characters",
        ));
    }
    if handoff.mime_type.len() > MAX_MIME_TYPE_BYTES || contains_ctl(&handoff.mime_type) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.mime_type exceeds 256 bytes or contains control characters",
        ));
    }
    if handoff.user_agent.len() > MAX_HEADER_VALUE_BYTES || contains_ctl(&handoff.user_agent) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.user_agent exceeds 8 KiB or contains control characters",
        ));
    }
    if !matches!(
        handoff.source.as_str(),
        "determining-filename" | "context-menu" | "video-button" | "cli"
    ) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.source is not in allowlist",
        ));
    }
    validate_handoff_headers_and_cookies(handoff, trace_id)
}

fn validate_handoff_headers_and_cookies(
    handoff: &proto::DownloadHandoff,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if handoff.headers.len() > MAX_HEADER_COUNT {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.headers exceeds maximum of 64 entries",
        ));
    }
    for (name, value) in &handoff.headers {
        if !is_valid_header_name_tchar(name)
            || value.len() > MAX_HEADER_VALUE_BYTES
            || contains_ctl(value)
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "handoff.headers entry violates RFC 9110 tchar, CTL hygiene, or 8 KiB cap",
            ));
        }
    }
    if handoff.cookies.len() > MAX_COOKIES_BYTES || contains_ctl(&handoff.cookies) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "handoff.cookies exceeds 64 KiB cap or contains control characters",
        ));
    }
    Ok(())
}

/// Validates a [`proto::DownloadBatch`] message (`1..=500` validated handoff items — `C3-062`).
///
/// # Errors
/// Returns `VTX-SEC-001` if item count is outside `[1, 500]` or any item fails validation.
pub fn validate_download_batch(
    batch: &proto::DownloadBatch,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if batch.items.is_empty() || batch.items.len() > MAX_BATCH_LINKS {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("download_batch.items count must be in 1..={MAX_BATCH_LINKS}"),
        ));
    }
    for item in &batch.items {
        validate_download_handoff(item, trace_id)?;
    }
    Ok(())
}

fn validate_optional_http_url(
    raw: &str,
    field: &str,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    if raw.is_empty() {
        return Ok(());
    }
    if !is_allowed_http_url_strict(raw) {
        let scheme = redacted_scheme_label(raw);
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{field} rejected by strict http(s) URL policy (scheme={scheme})"),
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
    if !is_allowed_http_url_strict(raw) {
        let scheme = redacted_scheme_label(raw);
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{field} scheme rejected by allowlist (scheme={scheme})"),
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
    if user_agent.len() > MAX_HEADER_VALUE_BYTES || contains_ctl(user_agent) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media user_agent exceeds 8 KiB cap or contains control characters",
        ));
    }
    if cookies.len() > MAX_COOKIES_BYTES || contains_ctl(cookies) {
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
/// Returns `VTX-SEC-001` if URLs, title, MIME, options cap, or media kind fail validation.
pub fn validate_media_detected(
    detected: &proto::MediaDetected,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    validate_required_http_url(&detected.media_url, "media_detected.media_url", trace_id)?;
    validate_optional_http_url(&detected.page_url, "media_detected.page_url", trace_id)?;
    if detected.title.len() > MAX_SUGGESTED_NAME_BYTES || contains_ctl(&detected.title) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_detected.title exceeds 512 bytes or contains control characters",
        ));
    }
    if detected.mime_type.len() > MAX_MIME_TYPE_BYTES || contains_ctl(&detected.mime_type) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_detected.mime_type exceeds 256 bytes or contains control characters",
        ));
    }
    if detected.options.len() > MAX_MEDIA_DETECTED_OPTIONS {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_detected.options exceeds maximum of 64 entries",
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
            || lang.starts_with('-')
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
        && (title.len() > MAX_SUGGESTED_NAME_BYTES || contains_ctl(title))
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media_download.title exceeds 512 bytes or contains control characters",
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
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), normalized to lowercase and guaranteed non-nil.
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
    fn rejects_unc_file_javascript_data_and_scrubs_error_detail() {
        let tid = TraceId::new();
        for bad_url in [
            r"\\attacker\share\evil.exe",
            "file:///C:/Windows/System32/cmd.exe",
            "javascript:alert(1)",
            "data:text/plain;base64,SGVsbG8=",
            "smb://attacker/share/a.bin",
            " https://example.com/leading-space",
            "https://",
            "https://example.com:0/bad-port",
        ] {
            let mut h = valid_handoff();
            h.url = bad_url.to_owned();
            let err = validate_download_handoff(&h, tid).unwrap_err();
            assert_eq!(err.code(), ErrorCode::SecPolicyViolation, "`{bad_url}`");
            assert!(!err.as_api_error().technical_detail().contains("SGVsbG8"));
        }
    }

    #[test]
    fn validates_headers_batch_media_and_link_refresh() {
        let tid = TraceId::new();
        assert!(validate_download_handoff(&valid_handoff(), tid).is_ok());

        let mut bad_hdr = valid_handoff();
        bad_hdr
            .headers
            .insert("Bad Name".to_owned(), "v".to_owned());
        assert_eq!(
            validate_download_handoff(&bad_hdr, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let batch_empty = proto::DownloadBatch { items: vec![] };
        assert_eq!(
            validate_download_batch(&batch_empty, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        let batch_over = proto::DownloadBatch {
            items: vec![valid_handoff(); MAX_BATCH_LINKS + 1],
        };
        assert_eq!(
            validate_download_batch(&batch_over, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let bad_media = proto::MediaDownloadRequest {
            page_url: "https://example.com".to_owned(),
            media_url: "https://example.com/v".to_owned(),
            format_id: "best".to_owned(),
            subtitle_langs: vec!["--exec".to_owned()],
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: String::new(),
            top_level_site: String::new(),
            is_playlist: false,
            referrer: None,
            title: None,
            media_kind: Some("youtube".to_owned()),
        };
        assert_eq!(
            validate_media_download(&bad_media, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let valid_id = "0192f3a4-7000-7000-8000-000000000001";
        let good = proto::LinkRefreshCandidate {
            download_id: valid_id.to_owned(),
            candidate: Some(valid_handoff()),
        };
        assert_eq!(
            validate_link_refresh_candidate(&good, tid)
                .unwrap()
                .as_str(),
            valid_id
        );
    }
}
