//! HTTP response status classification, bounded `8 KiB` gzip/deflate error-body decompression,
//! XML-scoped `AuthClockSkew` detection, and encoding checks (`P1.6-T03`, `C3-014` / `W3-R3-09`).

use std::io::Read;
use std::time::Duration;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, DATE};
use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use vortex_application::{AppResult, FallbackReason, ProbeOutcome};
use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};

use crate::headers::{parse_http_date_epoch_secs, parse_retry_after_ms};

/// Maximum raw and decompressed error-body bytes sniffed on non-2xx responses (`8 KiB` — `C3-014`).
const MAX_ERROR_BODY_SNIFF_BYTES: usize = 8 * 1024;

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

/// Reads at most [`MAX_ERROR_BODY_SNIFF_BYTES`] (`8 KiB`) of raw wire bytes from a non-2xx HTTP
/// error body within `500ms` so decompression and error classifiers remain strictly bounded.
pub(crate) async fn read_bounded_error_bytes(mut body: Incoming) -> Vec<u8> {
    let mut collected = Vec::with_capacity(MAX_ERROR_BODY_SNIFF_BYTES.min(2048));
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
    collected
}

/// Bounded (`<= 8 KiB`) decompression & control-char sanitization of a non-2xx error body
/// supporting `identity`, `gzip` / `x-gzip`, and `deflate` (`C3-014` / `TH-27` zip-bomb safe).
#[must_use]
pub(crate) fn decompress_error_body_bounded(headers: &HeaderMap, raw: &[u8]) -> String {
    let encoding = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .map(|s| s.trim().to_ascii_lowercase());

    let decoded = match encoding.as_deref() {
        None | Some("" | "identity") => raw
            .get(..raw.len().min(MAX_ERROR_BODY_SNIFF_BYTES))
            .unwrap_or_default()
            .to_vec(),
        Some("gzip" | "x-gzip") => read_bounded_from_reader(GzDecoder::new(raw)),
        Some("deflate") => {
            let zlib_out = read_bounded_from_reader(ZlibDecoder::new(raw));
            if zlib_out.is_empty() {
                read_bounded_from_reader(DeflateDecoder::new(raw))
            } else {
                zlib_out
            }
        }
        Some(_) => Vec::new(),
    };

    let text = String::from_utf8_lossy(&decoded);
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn read_bounded_from_reader<R: Read>(reader: R) -> Vec<u8> {
    let mut limited = reader.take(MAX_ERROR_BODY_SNIFF_BYTES as u64);
    let mut out = Vec::with_capacity(MAX_ERROR_BODY_SNIFF_BYTES.min(2048));
    let mut scratch = [0_u8; 1024];
    while out.len() < MAX_ERROR_BODY_SNIFF_BYTES {
        let want = (MAX_ERROR_BODY_SNIFF_BYTES - out.len()).min(scratch.len());
        let Some(buf) = scratch.get_mut(..want) else {
            break;
        };
        match limited.read(buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(chunk) = buf.get(..n) {
                    out.extend_from_slice(chunk);
                }
            }
        }
    }
    out
}

/// Classifies a non-2xx HTTP response (decompressing `gzip`/`deflate` up to `8 KiB`) into a
/// canonical [`VortexError`] (`C3-014` / `W3-R3-09`).
#[must_use]
pub(crate) fn classify_http_error_response(
    status: StatusCode,
    headers: &HeaderMap,
    raw_body: &[u8],
    now_unix_ms: i64,
    trace_id: TraceId,
) -> VortexError {
    let snippet = decompress_error_body_bounded(headers, raw_body);
    map_http_status_error(status, headers, &snippet, now_unix_ms, trace_id)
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
        StatusCode::RANGE_NOT_SATISFIABLE => VortexError::coded(
            ErrorCode::ResRangeUnsupported,
            trace_id,
            "HTTP 416 Range Not Satisfiable",
        ),
        s if s.is_redirection() => VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Unexpected non-redirect HTTP {} response", s.as_u16()),
        ),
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
    let body_says_xml_skew = is_xml_clock_skew_error(headers, lower_body);
    let date_skew_secs = headers
        .get(DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date_epoch_secs)
        .filter(|_| now_unix_ms > 1_500_000_000_000)
        .map(|srv_secs| (srv_secs - (now_unix_ms / 1_000)).abs())
        .filter(|&delta| delta > CLOCK_SKEW_THRESHOLD_SECS);

    if body_says_xml_skew || date_skew_secs.is_some() {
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

/// Returns `true` ONLY when the body is a structured XML error response whose `<Code>` element is
/// `RequestTimeTooSkewed` (`C3-014` / `W3-R3-09`), eliminating HTML false positives.
fn is_xml_clock_skew_error(headers: &HeaderMap, lower_body: &str) -> bool {
    let ct_is_xml = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("xml"));
    let trimmed = lower_body.trim_start();
    let looks_like_xml = ct_is_xml || trimmed.starts_with("<?xml") || trimmed.starts_with("<error");
    if !looks_like_xml {
        return false;
    }
    extract_xml_code_tag(lower_body).is_some_and(|code| code == "requesttimetooskewed")
}

fn extract_xml_code_tag(lower_body: &str) -> Option<&str> {
    let start_idx = lower_body.find("<code")?;
    let after_open = lower_body.get(start_idx + 5..)?;
    let (_, value_and_rest) = after_open.split_once('>')?;
    let (code_val, _) = value_and_rest.split_once("</code>")?;
    Some(code_val.trim())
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use http::HeaderValue;

    use super::*;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn w3_r3_09_decompresses_gzip_deflate_caps_zip_bomb_and_scopes_xml_clock_skew() {
        let trace = TraceId::new();

        // 1. Gzipped XML RequestTimeTooSkewed -> AuthClockSkew
        let mut h_gz = HeaderMap::new();
        h_gz.insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
        h_gz.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let gz_xml = gzip_bytes(b"<Error><Code>RequestTimeTooSkewed</Code></Error>");
        let err = classify_http_error_response(StatusCode::FORBIDDEN, &h_gz, &gz_xml, 0, trace);
        assert_eq!(err.code(), ErrorCode::AuthClockSkew);

        // 2. Deflate XML RequestTimeTooSkewed -> AuthClockSkew
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"<?xml version=\"1.0\"?><Error><Code>RequestTimeTooSkewed</Code></Error>")
            .unwrap();
        let def_xml = enc.finish().unwrap();
        let mut h_def = HeaderMap::new();
        h_def.insert(CONTENT_ENCODING, HeaderValue::from_static("deflate"));
        assert_eq!(
            classify_http_error_response(StatusCode::FORBIDDEN, &h_def, &def_xml, 0, trace).code(),
            ErrorCode::AuthClockSkew
        );

        // 3. HTML page mentioning "clock skew" -> ResLinkExpired (NOT AuthClockSkew)
        let mut h_html = HeaderMap::new();
        h_html.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        let html_err = classify_http_error_response(
            StatusCode::FORBIDDEN,
            &h_html,
            b"<html><body>Avoid clock skew errors</body></html>",
            0,
            trace,
        );
        assert_eq!(html_err.code(), ErrorCode::ResLinkExpired);

        // 4. 2 MiB gzip bomb strictly capped at <= 8 KiB decompressed bytes (TH-27)
        let bomb = gzip_bytes(&vec![b'A'; 2 * 1024 * 1024]);
        let decompressed = decompress_error_body_bounded(&h_gz, &bomb);
        assert_eq!(decompressed.len(), MAX_ERROR_BODY_SNIFF_BYTES);

        // 5. 416 -> ResRangeUnsupported, 304 -> NetMalformedResponse
        let empty_hdrs = HeaderMap::new();
        assert_eq!(
            classify_http_error_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                &empty_hdrs,
                b"",
                0,
                trace
            )
            .code(),
            ErrorCode::ResRangeUnsupported
        );
        assert_eq!(
            classify_http_error_response(StatusCode::NOT_MODIFIED, &empty_hdrs, b"", 0, trace)
                .code(),
            ErrorCode::NetMalformedResponse
        );
    }
}
