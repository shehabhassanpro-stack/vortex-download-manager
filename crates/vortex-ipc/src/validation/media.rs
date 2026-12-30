//! Media IPC request/notification validation (`Protocol-Spec.md` §5, `TH-19`, `C3-061`, `C3-066`).

#[cfg(any(test, feature = "server", feature = "test-utils"))]
use vortex_error::{ErrorCode, TraceId, VortexError};

#[cfg(any(test, feature = "server"))]
use super::MAX_MIME_TYPE_BYTES;
#[cfg(any(test, feature = "server", feature = "test-utils"))]
use super::fields::contains_ctl;
#[cfg(any(test, feature = "server", feature = "test-utils"))]
use super::{
    MAX_COOKIES_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SUGGESTED_NAME_BYTES,
    validate_optional_http_url, validate_required_http_url,
};
#[cfg(any(test, feature = "server", feature = "test-utils"))]
use crate::proto;

/// Maximum number of stream options accepted in `MediaDetected` (`64`).
#[cfg(any(test, feature = "server"))]
const MAX_MEDIA_DETECTED_OPTIONS: usize = 64;

/// Maximum length of a `media.download` format selector identifier (`TH-19`).
#[cfg(any(test, feature = "server", feature = "test-utils"))]
const MAX_MEDIA_FORMAT_ID_BYTES: usize = 128;

/// Maximum number of requested subtitle languages per media download (`TH-19`).
#[cfg(any(test, feature = "server", feature = "test-utils"))]
const MAX_SUBTITLE_LANGS: usize = 16;

/// Maximum length of a single `BCP-47` subtitle language tag.
#[cfg(any(test, feature = "server", feature = "test-utils"))]
const MAX_SUBTITLE_LANG_BYTES: usize = 32;

#[cfg(any(test, feature = "server", feature = "test-utils"))]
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

#[cfg(any(test, feature = "server", feature = "test-utils"))]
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
#[cfg(any(test, feature = "server"))]
pub(crate) fn validate_media_detected(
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
#[cfg(any(test, feature = "server"))]
pub(crate) fn validate_media_inspect(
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
#[cfg(any(test, feature = "server", feature = "test-utils"))]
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rejects_flag_like_subtitle_and_format_ids() {
        let tid = TraceId::new();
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
    }
}
