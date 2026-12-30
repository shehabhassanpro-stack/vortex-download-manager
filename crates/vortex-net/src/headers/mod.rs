//! RFC 9110 / RFC 6266 / RFC 5987 / RFC 8187 / RFC 2047 HTTP header parsers, managed/hop header
//! hygiene, and SSRF IP classification (`P1-T15`, `P1-T16`, `C3-006`, `C3-009`, `C3-013`, `C3-016`).

mod disposition;

use std::time::UNIX_EPOCH;

use http::HeaderMap;
use http::header::{CONTENT_LENGTH, DATE, ETAG, LAST_MODIFIED, RETRY_AFTER};
use url::Url;
use vortex_domain::{EtagValidator, LastModifiedValidator, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

pub use disposition::parse_disposition_raw_and_sanitized;
pub(crate) use vortex_domain::is_forbidden_ssrf_ip;

/// Maximum clamped `Retry-After` backoff (`86,400 s` = `24 hours` — `C3-013` / `W3-R3-08`).
pub(crate) const MAX_RETRY_AFTER_MS: u64 = 86_400_000;

/// Parses an HTTP-date (`Wed, 25 Nov 2026 12:00:00 GMT`) into Unix epoch seconds.
#[must_use]
pub fn parse_http_date_epoch_secs(raw: &str) -> Option<i64> {
    let sys_time = httpdate::parse_http_date(raw.trim()).ok()?;
    let dur = sys_time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(dur.as_secs()).ok()
}

/// Parses `Retry-After` (delta-seconds or HTTP-date) into milliseconds, strictly clamped to
/// `[0, MAX_RETRY_AFTER_MS]` (`0..=86,400s` — `C3-013` / `W3-R3-08`).
#[must_use]
pub fn parse_retry_after_ms(headers: &HeaderMap, now_unix_ms: i64) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.saturating_mul(1_000).min(MAX_RETRY_AFTER_MS));
    }
    let target_secs = parse_http_date_epoch_secs(raw)?;
    let target_ms = target_secs.saturating_mul(1_000);
    let diff_ms = target_ms.saturating_sub(now_unix_ms).max(0);
    u64::try_from(diff_ms)
        .ok()
        .map(|ms| ms.min(MAX_RETRY_AFTER_MS))
}

/// Returns `true` if a caller-supplied custom header MUST be stripped before transmission
/// (`C3-009` / `W3-R3-04` / RFC 9113 §8.2.2).
#[must_use]
pub(crate) fn is_stripped_caller_header(name: &str, value: &str, is_http2: bool) -> bool {
    if name.is_empty()
        || name.starts_with(':')
        || !name.bytes().all(|b| b > 0x20 && b < 0x7f)
        || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "host"
        | "content-length"
        | "transfer-encoding"
        | "range"
        | "if-range"
        | "cookie"
        | "authorization"
        | "proxy-authorization"
        | "accept-encoding"
        | "user-agent"
        | "referer"
        | "connection"
        | "keep-alive"
        | "proxy-connection"
        | "upgrade" => true,
        "te" => !(is_http2 && value.trim().eq_ignore_ascii_case("trailers")),
        _ => false,
    }
}

/// Extracts [`ResumeValidators`] (`ETag`, `Last-Modified` + origin `Date` strength, `Content-Length`).
#[must_use]
pub fn extract_resume_validators(headers: &HeaderMap, total_size: Option<u64>) -> ResumeValidators {
    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .and_then(EtagValidator::parse);

    let date_secs = headers
        .get(DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date_epoch_secs);

    let last_modified = headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw_lm| LastModifiedValidator {
            raw_http_date: raw_lm.to_owned(),
            last_modified_epoch_secs: parse_http_date_epoch_secs(raw_lm),
            response_date_epoch_secs: date_secs,
        });

    let content_length = total_size.or_else(|| {
        headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    });

    ResumeValidators {
        etag,
        last_modified,
        content_length,
    }
}

/// Parsed HTTP `Content-Range` header (`bytes start-end/total` or `bytes */total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedContentRange {
    /// Satisfied byte interval `bytes start-end/total_opt`.
    ByteInterval {
        /// Inclusive start offset.
        start: u64,
        /// Inclusive end offset (`start <= end < u64::MAX`).
        end_inclusive: u64,
        /// Total resource size (`None` if `*`).
        total: Option<u64>,
    },
    /// Unsatisfiable `416` range response `bytes */total`.
    Unsatisfied {
        /// Authoritative total size (`0` on strict 0-byte resources).
        total: u64,
    },
}

/// Strictly parses RFC 9110 `Content-Range` (`TH-10`, `P1-T16`, `C3-006`).
///
/// Rejects `end_inclusive == u64::MAX` (`checked_add(1)` overflow guard) as well as any
/// malformed syntax or `start > end` / `end >= total` violation.
///
/// # Errors
/// Returns `VTX-NET-005` (`NetMalformedResponse`) if syntax or numeric invariants fail.
pub fn parse_content_range(
    raw: &str,
    trace_id: TraceId,
) -> Result<ParsedContentRange, VortexError> {
    let trimmed = raw.trim();
    let Some(rest) = strip_bytes_unit(trimmed) else {
        return Err(malformed_range(
            trace_id,
            format!("Invalid Content-Range unit: `{}`", safe_snippet(trimmed)),
        ));
    };
    let Some((range_part, total_part)) = rest.trim().split_once('/') else {
        return Err(malformed_range(
            trace_id,
            format!(
                "Malformed Content-Range missing '/': `{}`",
                safe_snippet(trimmed)
            ),
        ));
    };

    if range_part.trim() == "*" {
        let total = total_part.trim().parse::<u64>().map_err(|_| {
            malformed_range(
                trace_id,
                format!(
                    "Invalid unsatisfied Content-Range total: `{}`",
                    safe_snippet(trimmed)
                ),
            )
        })?;
        return Ok(ParsedContentRange::Unsatisfied { total });
    }

    parse_range_interval(range_part.trim(), total_part.trim(), trimmed, trace_id)
}

fn strip_bytes_unit(trimmed: &str) -> Option<&str> {
    let prefix = trimmed.get(..6)?;
    if prefix.eq_ignore_ascii_case("bytes ") || prefix.eq_ignore_ascii_case("bytes=") {
        trimmed.get(6..)
    } else {
        None
    }
}

fn parse_range_interval(
    range_part: &str,
    total_part: &str,
    raw_trimmed: &str,
    trace_id: TraceId,
) -> Result<ParsedContentRange, VortexError> {
    let Some((start_s, end_s)) = range_part.split_once('-') else {
        return Err(malformed_range(
            trace_id,
            format!(
                "Invalid Content-Range bounds: `{}`",
                safe_snippet(raw_trimmed)
            ),
        ));
    };
    let start = start_s.trim().parse::<u64>().map_err(|_| {
        malformed_range(
            trace_id,
            format!(
                "Invalid Content-Range start: `{}`",
                safe_snippet(raw_trimmed)
            ),
        )
    })?;
    let end_inclusive = end_s.trim().parse::<u64>().map_err(|_| {
        malformed_range(
            trace_id,
            format!("Invalid Content-Range end: `{}`", safe_snippet(raw_trimmed)),
        )
    })?;
    if start > end_inclusive {
        return Err(malformed_range(
            trace_id,
            format!("Content-Range start ({start}) > end ({end_inclusive})"),
        ));
    }
    if end_inclusive.checked_add(1).is_none() {
        return Err(malformed_range(
            trace_id,
            format!("Content-Range end ({end_inclusive}) overflows u64 length (C3-006)"),
        ));
    }

    let total = if total_part == "*" {
        None
    } else {
        let tot = total_part.parse::<u64>().map_err(|_| {
            malformed_range(
                trace_id,
                format!(
                    "Invalid Content-Range total: `{}`",
                    safe_snippet(raw_trimmed)
                ),
            )
        })?;
        if end_inclusive >= tot {
            return Err(malformed_range(
                trace_id,
                format!("Content-Range end ({end_inclusive}) >= total ({tot})"),
            ));
        }
        Some(tot)
    };

    Ok(ParsedContentRange::ByteInterval {
        start,
        end_inclusive,
        total,
    })
}

fn safe_snippet(raw: &str) -> String {
    raw.chars()
        .take(96)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn malformed_range(trace_id: TraceId, detail: String) -> VortexError {
    VortexError::coded(ErrorCode::NetMalformedResponse, trace_id, detail)
}

/// Returns `true` if `a` and `b` share the exact same `(scheme, host, port)` origin.
#[must_use]
pub(crate) fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn w3_r3_08_retry_after_clamp_overflow_guard_and_stripped_headers() {
        let mut h_ra = HeaderMap::new();
        h_ra.insert(RETRY_AFTER, HeaderValue::from_static("9999999"));
        assert_eq!(parse_retry_after_ms(&h_ra, 0), Some(MAX_RETRY_AFTER_MS));

        let trace = TraceId::new();
        assert!(parse_content_range("bytes 0-18446744073709551615/*", trace).is_err());
        assert_eq!(
            parse_content_range("bytes 0-9/10", trace).unwrap(),
            ParsedContentRange::ByteInterval {
                start: 0,
                end_inclusive: 9,
                total: Some(10),
            }
        );
        assert_eq!(
            parse_content_range("bytes */0", trace).unwrap(),
            ParsedContentRange::Unsatisfied { total: 0 }
        );
        assert!(parse_content_range("items 0-1/2", trace).is_err());
        assert!(parse_content_range("bytes 10-5/20", trace).is_err());
        assert!(parse_content_range("bytes 0-10/10", trace).is_err());

        assert!(is_stripped_caller_header("Host", "evil.test", false));
        assert!(is_stripped_caller_header("Connection", "keep-alive", true));
        assert!(is_stripped_caller_header(":authority", "evil.test", true));
        assert!(is_stripped_caller_header("X-Bad", "a\r\nb", false));
        assert!(!is_stripped_caller_header("TE", "trailers", true));
        assert!(is_stripped_caller_header("TE", "trailers", false));
        assert!(!is_stripped_caller_header("X-Custom", "value", true));
    }

    #[test]
    fn extracts_resume_validators_and_compares_origins() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"abc123\""));
        headers.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2026 07:27:00 GMT"),
        );
        headers.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2026 07:28:00 GMT"),
        );
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("4096"));

        let validators = extract_resume_validators(&headers, None);
        assert!(
            validators
                .etag
                .as_ref()
                .is_some_and(EtagValidator::is_strong)
        );
        assert_eq!(validators.content_length, Some(4096));
        assert!(validators.last_modified.is_some());

        let origin_a = Url::parse("https://cdn.example:443/a").unwrap();
        let origin_b = Url::parse("https://cdn.example/b").unwrap();
        let origin_http = Url::parse("http://cdn.example/b").unwrap();
        assert!(is_same_origin(&origin_a, &origin_b));
        assert!(!is_same_origin(&origin_a, &origin_http));
    }
}
