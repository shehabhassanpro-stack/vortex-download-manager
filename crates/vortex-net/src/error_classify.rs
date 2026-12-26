//! HTTP response status classification, bounded error-body sniffing, and encoding checks
//! extracted from `client.rs` (`P1.6-T03` / `R3-T01`).

use std::time::Duration;

use http::header::{CONTENT_ENCODING, CONTENT_TYPE, DATE};
use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use vortex_application::{AppResult, FallbackReason, ProbeOutcome};
use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};

use crate::headers::{parse_http_date_epoch_secs, parse_retry_after_ms};

/// Maximum sanitized error-body bytes sniffed on `403`/`429`/`503` for accurate classification (`P1.6-T03`).
const MAX_ERROR_BODY_SNIFF_BYTES: usize = 1024;

/// Maximum time spent sniffing a non-2xx error body (`500ms`).
const ERROR_BODY_SNIFF_TIMEOUT: Duration = Duration::from_millis(500);

/// Clock skew delta threshold (`5 minutes`) flagging `VTX-AUTH-002` on `403` responses (`UX-M07`).
const CLOCK_SKEW_THRESHOLD_SECS: i64 = 300;

pub(crate) fn classify_handoff_fallback(
    status: StatusCode,
    headers: &HeaderMap,
) -> Option<ProbeOutcome> {
    match status {
        StatusCode::FORBIDDEN | StatusCode::SERVICE_UNAVAILABLE => {
            let is_waf = headers.contains_key("cf-mitigated")
                || headers
                    .get("server")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s.to_ascii_lowercase().contains("cloudflare"));
            let reason = if is_waf || status == StatusCode::SERVICE_UNAVAILABLE {
                FallbackReason::WafTlsBound
            } else {
                FallbackReason::SingleUseToken
            };
            Some(ProbeOutcome::FallbackToBrowser {
                reason,
                status_code: status.as_u16(),
                detail: format!(
                    "Origin returned {} during live handoff probe",
                    status.as_u16()
                ),
            })
        }
        StatusCode::GONE => Some(ProbeOutcome::FallbackToBrowser {
            reason: FallbackReason::SingleUseToken,
            status_code: status.as_u16(),
            detail: "Single-use token returned 410 Gone on secondary probe".to_owned(),
        }),
        StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            Some(ProbeOutcome::FallbackToBrowser {
                reason: FallbackReason::AuthChallenge,
                status_code: status.as_u16(),
                detail: format!("Origin requested authentication ({})", status.as_u16()),
            })
        }
        _ => None,
    }
}

/// Reads at most `MAX_ERROR_BODY_SNIFF_BYTES` (`1 KiB`) from a non-2xx HTTP error body within
/// `500ms` and strips control characters so error classifiers stay bounded and secret-safe (`P1.6-T03`).
pub(crate) async fn read_bounded_error_snippet(mut body: Incoming) -> String {
    let mut collected = Vec::with_capacity(MAX_ERROR_BODY_SNIFF_BYTES);
    let _ = tokio::time::timeout(ERROR_BODY_SNIFF_TIMEOUT, async {
        while collected.len() < MAX_ERROR_BODY_SNIFF_BYTES {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        let take = (MAX_ERROR_BODY_SNIFF_BYTES - collected.len()).min(data.len());
                        if let Some(slice) = data.get(..take) {
                            collected.extend_from_slice(slice);
                        }
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
    })
    .await;

    let raw = String::from_utf8_lossy(&collected);
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

pub(crate) fn map_http_status_error(
    status: StatusCode,
    headers: &HeaderMap,
    body_snippet: &str,
    now_unix_ms: i64,
    trace_id: TraceId,
) -> VortexError {
    let lower_body = body_snippet.to_ascii_lowercase();

    if let Some(err) = classify_clock_skew(status, headers, &lower_body, now_unix_ms, trace_id) {
        return err;
    }
    if let Some(err) = classify_host_quota_or_cap(status, headers, &lower_body, trace_id) {
        return err;
    }

    match status {
        StatusCode::NOT_FOUND => {
            VortexError::coded(ErrorCode::ResNotFound, trace_id, "HTTP 404 Not Found")
        }
        StatusCode::FORBIDDEN | StatusCode::GONE => VortexError::coded(
            ErrorCode::ResLinkExpired,
            trace_id,
            format!("HTTP {} link expired or forbidden", status.as_u16()),
        ),
        StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED => VortexError::coded(
            ErrorCode::AuthRequired,
            trace_id,
            format!("HTTP {} authentication required", status.as_u16()),
        ),
        StatusCode::TOO_MANY_REQUESTS => {
            let retry_ms = parse_retry_after_ms(headers, now_unix_ms);
            VortexError::new(
                ApiError::new(ErrorCode::NetRateLimited, trace_id)
                    .with_recoverability(Recoverability::Transient {
                        retry_after_ms: retry_ms.map(SafeJsUint::saturating_new),
                    })
                    .with_technical_detail(format!(
                        "HTTP 429 Too Many Requests (retry_after_ms={retry_ms:?})"
                    )),
            )
        }
        s if s.is_server_error() => {
            let retry_ms = parse_retry_after_ms(headers, now_unix_ms);
            VortexError::new(
                ApiError::new(ErrorCode::NetConnectionLost, trace_id)
                    .with_recoverability(Recoverability::Transient {
                        retry_after_ms: retry_ms.map(SafeJsUint::saturating_new),
                    })
                    .with_technical_detail(format!("HTTP {} server error", s.as_u16())),
            )
        }
        other => VortexError::coded(
            ErrorCode::ResNotFound,
            trace_id,
            format!("Unexpected HTTP status {}", other.as_u16()),
        ),
    }
}

fn classify_clock_skew(
    status: StatusCode,
    headers: &HeaderMap,
    lower_body: &str,
    now_unix_ms: i64,
    trace_id: TraceId,
) -> Option<VortexError> {
    if status != StatusCode::FORBIDDEN {
        return None;
    }
    let body_says_skew = lower_body.contains("requesttimetooskewed")
        || lower_body.contains("clock skew")
        || lower_body.contains("time too skewed");
    let date_skew_secs = headers
        .get(DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date_epoch_secs)
        .filter(|_| now_unix_ms > 1_500_000_000_000)
        .map(|srv_secs| (srv_secs - (now_unix_ms / 1_000)).abs())
        .filter(|&delta| delta > CLOCK_SKEW_THRESHOLD_SECS);

    if body_says_skew || date_skew_secs.is_some() {
        let mins = date_skew_secs.map_or(5, |s| (s / 60).max(5));
        return Some(VortexError::new(
            ApiError::new(ErrorCode::AuthClockSkew, trace_id)
                .with_param("skewMinutes", mins.to_string())
                .with_technical_detail(format!(
                    "HTTP 403 signed URL rejected due to system clock skew (~{mins} min)"
                )),
        ));
    }
    None
}

fn classify_host_quota_or_cap(
    status: StatusCode,
    headers: &HeaderMap,
    lower_body: &str,
    trace_id: TraceId,
) -> Option<VortexError> {
    if !matches!(
        status,
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) {
        return None;
    }
    if lower_body.contains("too_many_connections")
        || lower_body.contains("too many connections")
        || lower_body.contains("concurrent connection")
        || lower_body.contains("simultaneous connection")
        || lower_body.contains("parallel connection")
    {
        return Some(VortexError::coded(
            ErrorCode::ResConcurrencyCapped,
            trace_id,
            format!("HTTP {} host concurrency limit reached", status.as_u16()),
        ));
    }
    let has_cf_challenge = headers.contains_key("cf-mitigated");
    if has_cf_challenge
        || lower_body.contains("file_rate_limited_captcha_required")
        || lower_body.contains("captcha")
        || lower_body.contains("bandwidth_limit")
        || lower_body.contains("bandwidth limit")
        || lower_body.contains("transfer quota")
        || lower_body.contains("quota exceeded")
        || lower_body.contains("download limit")
    {
        return Some(VortexError::coded(
            ErrorCode::ResQuotaOrCaptcha,
            trace_id,
            format!(
                "HTTP {} host requested CAPTCHA verification or enforced free download quota",
                status.as_u16()
            ),
        ));
    }
    None
}

pub(crate) fn ensure_identity_encoding(headers: &HeaderMap, trace_id: TraceId) -> AppResult<()> {
    if let Some(enc) = headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()) {
        let trimmed = enc.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "Server forced Content-Encoding `{trimmed}` despite `Accept-Encoding: identity`"
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) fn clean_mime(headers: &HeaderMap) -> Option<String> {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}
