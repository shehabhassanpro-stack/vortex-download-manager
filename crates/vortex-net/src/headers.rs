//! RFC 9110 / RFC 6266 / RFC 5987 / RFC 8187 / RFC 2047 HTTP header parsers, managed/hop header
//! hygiene, and SSRF IP classification (`P1-T15`, `P1-T16`, `C3-006`, `C3-009`, `C3-013`).

use std::time::UNIX_EPOCH;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use http::HeaderMap;
use http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, DATE, ETAG, LAST_MODIFIED, RETRY_AFTER};
use url::Url;
use vortex_domain::{EtagValidator, FilenameSanitizer, LastModifiedValidator, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Maximum clamped `Retry-After` backoff (`86,400 s` = `24 hours` — `C3-013` / `W3-R3-08`).
pub const MAX_RETRY_AFTER_MS: u64 = 86_400_000;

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
///
/// Strips:
/// - Empty, pseudo (`:authority`), control-character, or CRLF-containing headers.
/// - Managed protocol/auth headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Range`,
///   `If-Range`, `Cookie`, `Authorization`, `Proxy-Authorization`, `Accept-Encoding`,
///   `User-Agent`, `Referer`).
/// - Connection-specific hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Connection`,
///   `Upgrade`, and `TE` unless HTTP/2 with exact `"trailers"`).
#[must_use]
pub fn is_stripped_caller_header(name: &str, value: &str, is_http2: bool) -> bool {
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

/// Parses `Content-Disposition` returning `(raw_decoded_filename, sanitized_filename)` so
/// callers can inspect raw names for Unicode `RTLO`/bidi spoofing (`TH-30`) before sanitization.
#[must_use]
pub fn parse_disposition_raw_and_sanitized(
    headers: &HeaderMap,
) -> (Option<String>, Option<String>) {
    let Some(raw_hdr) = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    let Some(raw_decoded) = parse_disposition_raw_str(raw_hdr) else {
        return (None, None);
    };
    let sanitized = FilenameSanitizer::sanitize_untrusted(&raw_decoded);
    (Some(raw_decoded), Some(sanitized))
}

/// Parses `Content-Disposition` supporting RFC 8187/5987 (`filename*=UTF-8''...`), RFC 2047
/// (`=?UTF-8?B?...?=` / `=?UTF-8?Q?...?=`), and RFC 6266 quoted-pair `filename="..."`, then
/// sanitizes via [`FilenameSanitizer::sanitize_untrusted`] (`P1-T15`, `TH-01`, `C3-013`).
#[must_use]
pub fn parse_content_disposition_filename(headers: &HeaderMap) -> Option<String> {
    parse_disposition_raw_and_sanitized(headers).1
}

/// Parses raw `Content-Disposition` header text into a sanitized filename.
#[must_use]
pub fn parse_disposition_str(raw: &str) -> Option<String> {
    let chosen = parse_disposition_raw_str(raw)?;
    Some(FilenameSanitizer::sanitize_untrusted(&chosen))
}

fn parse_disposition_raw_str(raw: &str) -> Option<String> {
    let mut ext_filename_star: Option<String> = None;
    let mut plain_filename: Option<String> = None;

    for segment in split_disposition_params(raw).into_iter().skip(1) {
        let trimmed = segment.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = unquote_disposition_value(v.trim());

        if key == "filename*" {
            if let Some(decoded) = decode_rfc5987(&val) {
                ext_filename_star = Some(decoded);
            }
        } else if key == "filename" && plain_filename.is_none() {
            plain_filename = Some(decode_rfc2047_if_present(&val));
        }
    }

    // RFC 6266 §4.3: `filename*` MUST take precedence over `filename` when both are present.
    let chosen = ext_filename_star.or(plain_filename)?;
    if chosen.trim().is_empty() {
        return None;
    }
    Some(chosen)
}

/// Splits RFC 6266 / RFC 9110 `Content-Disposition` parameters on `;` outside quoted-strings,
/// honoring backslash `quoted-pair` escapes (`\"`, `\\`) inside quotes (`C3-013`).
fn split_disposition_params(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ';' => {
                if let Some(slice) = raw.get(start..idx) {
                    parts.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = raw.get(start..) {
        parts.push(tail);
    }
    parts
}

/// Strips outer RFC 9110 `quoted-string` quotes and unescapes backslash `quoted-pair` sequences.
fn unquote_disposition_value(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = val.get(1..val.len() - 1).unwrap_or("");
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    } else {
        val.to_owned()
    }
}

/// Decodes RFC 8187 / RFC 5987 `charset'lang'%XX...` with strict UTF-8 / ISO-8859-1 validation.
fn decode_rfc5987(val: &str) -> Option<String> {
    let (charset, after_charset) = val.split_once('\'')?;
    let (_, encoded) = after_charset.split_once('\'')?;
    let bytes = percent_decode_raw(encoded)?;
    let cs = charset.trim();
    if cs.eq_ignore_ascii_case("utf-8") || cs.eq_ignore_ascii_case("utf8") {
        String::from_utf8(bytes).ok()
    } else if cs.eq_ignore_ascii_case("iso-8859-1") || cs.eq_ignore_ascii_case("latin1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

/// Decodes RFC 2047 encoded-words (`=?UTF-8?B?...?=` or `=?UTF-8?Q?...?=`).
fn decode_rfc2047_if_present(val: &str) -> String {
    let trimmed = val.trim();
    if let Some(inner) = trimmed
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
    {
        let mut parts = inner.splitn(3, '?');
        if let (Some(_charset), Some(enc), Some(payload)) =
            (parts.next(), parts.next(), parts.next())
        {
            if enc.eq_ignore_ascii_case("B")
                && let Ok(bytes) = BASE64.decode(payload.as_bytes())
            {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            if enc.eq_ignore_ascii_case("Q") {
                let replaced = payload.replace('_', " ");
                return quoted_printable_decode(&replaced);
            }
        }
    }
    trimmed.to_owned()
}

fn percent_decode_raw(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'%') {
            let h = *bytes.get(idx + 1)?;
            let l = *bytes.get(idx + 2)?;
            let hv = hex_nibble(h)?;
            let lv = hex_nibble(l)?;
            out.push((hv << 4) | lv);
            idx += 3;
            continue;
        }
        if let Some(&b) = bytes.get(idx) {
            out.push(b);
        }
        idx += 1;
    }
    Some(out)
}

fn quoted_printable_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'=')
            && let (Some(&h), Some(&l)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(hv), Some(lv)) = (hex_nibble(h), hex_nibble(l))
        {
            out.push((hv << 4) | lv);
            idx += 3;
            continue;
        }
        if let Some(&b) = bytes.get(idx) {
            out.push(b);
        }
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns `true` if `a` and `b` share the exact same `(scheme, host, port)` origin.
#[must_use]
pub fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Canonical `TH-26` / `TH-04` SSRF IP classification policy re-exported from `vortex-domain`.
pub use vortex_domain::is_forbidden_ssrf_ip;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn w3_r3_08_quoted_disposition_retry_after_clamp_and_overflow_guard() {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"a; \\\"b\\\".zip\""),
        );
        let (raw, _) = parse_disposition_raw_and_sanitized(&h);
        assert_eq!(raw.as_deref(), Some("a; \"b\".zip"));

        // Invalid UTF-8 in filename* falls back cleanly to plain filename
        let mut h_bad_star = HeaderMap::new();
        h_bad_star.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"safe.bin\"; filename*=UTF-8''%FF%FE"),
        );
        assert_eq!(
            parse_content_disposition_filename(&h_bad_star).as_deref(),
            Some("safe.bin")
        );

        let mut h_ra = HeaderMap::new();
        h_ra.insert(RETRY_AFTER, HeaderValue::from_static("9999999"));
        assert_eq!(parse_retry_after_ms(&h_ra, 0), Some(MAX_RETRY_AFTER_MS));

        let trace = TraceId::new();
        assert!(parse_content_range("bytes 0-18446744073709551615/*", trace).is_err());
        assert!(is_stripped_caller_header("Host", "evil.test", false));
        assert!(is_stripped_caller_header("Connection", "keep-alive", true));
        assert!(is_stripped_caller_header(":authority", "evil.test", true));
        assert!(is_stripped_caller_header("X-Bad", "a\r\nb", false));
        assert!(!is_stripped_caller_header("TE", "trailers", true));
        assert!(is_stripped_caller_header("TE", "trailers", false));
        assert!(!is_stripped_caller_header("X-Custom", "value", true));
    }
}
