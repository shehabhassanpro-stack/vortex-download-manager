//! RFC 9110 `Range`, `If-Range`, `416 Range Not Satisfiable`, query parsing, and safe headers (`C5-022`).

use std::collections::HashMap;

use axum::http::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_RANGE, LAST_MODIFIED, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

/// Fixed RFC-7231 HTTP date used for deterministic `Last-Modified` testing.
pub const DEFAULT_LAST_MODIFIED: &str = "Wed, 25 Nov 2026 12:00:00 GMT";

/// Parsed common query parameters across `TestLabServer` routes.
#[derive(Debug, Default, Clone)]
pub(crate) struct SeedQuery {
    pub(crate) seed: Option<u64>,
    pub(crate) bps: Option<u64>,
    pub(crate) retry_after: Option<u64>,
    pub(crate) fail_first: Option<u64>,
    pub(crate) ttl_ms: Option<u64>,
    pub(crate) strict_zero_416: bool,
    pub(crate) cap_bytes: Option<u64>,
}

/// Parses typed common query options from an Axum query map.
#[must_use]
pub(crate) fn parse_query(raw: &HashMap<String, String>) -> SeedQuery {
    SeedQuery {
        seed: raw.get("seed").and_then(|s| s.parse().ok()),
        bps: raw.get("bps").and_then(|s| s.parse().ok()),
        retry_after: raw.get("retry_after").and_then(|s| s.parse().ok()),
        fail_first: raw.get("fail_first").and_then(|s| s.parse().ok()),
        ttl_ms: raw.get("ttl_ms").and_then(|s| s.parse().ok()),
        strict_zero_416: raw
            .get("strict_zero_416")
            .is_some_and(|v| v == "true" || v == "1"),
        cap_bytes: raw.get("cap_bytes").and_then(|s| s.parse().ok()),
    }
}

/// Sanitizes an optional `?name=` query value before inserting into `Content-Disposition`.
#[must_use]
pub(crate) fn sanitize_disposition_filename(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '"' | '\r' | '\n' | '\0' | '\\'))
        .collect()
}

/// Inserts a sanitized `Content-Disposition: attachment; filename="..."` header when `name` is non-empty.
pub(crate) fn attach_sanitized_filename(headers: &mut HeaderMap, raw_name: Option<&str>) {
    let Some(raw) = raw_name else {
        return;
    };
    let clean = sanitize_disposition_filename(raw);
    if clean.is_empty() {
        return;
    }
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{clean}\"")) {
        headers.insert(CONTENT_DISPOSITION, v);
    }
}

/// Parses an RFC 9110 single byte range (`bytes=start-end`, `bytes=start-`, or suffix `bytes=-N`),
/// accepting OWS and case-insensitive `bytes=` unit tokens (`C5-022`).
#[must_use]
pub(crate) fn parse_byte_range(header_val: &str, total_size: u64) -> Option<(u64, u64)> {
    let trimmed = header_val.trim();
    let unit = trimmed.get(..6)?;
    if !unit.eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = trimmed.get(6..)?.trim();
    if spec.contains(',') || total_size == 0 {
        return None;
    }
    let (raw_start, raw_end) = spec.split_once('-')?;
    let start_str = raw_start.trim();
    let end_str = raw_end.trim();

    if start_str.is_empty() {
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_size.saturating_sub(suffix);
        return Some((start, total_size - 1));
    }

    let start: u64 = start_str.parse().ok()?;
    if start >= total_size {
        return None;
    }
    let end = if end_str.is_empty() {
        total_size - 1
    } else {
        end_str.parse::<u64>().ok()?.min(total_size - 1)
    };
    (end >= start).then_some((start, end))
}

/// Strictly parses a bounded `Range: bytes=start-end` header, rejecting open-ended `bytes=0-`
/// and suffix ranges while accepting OWS and case-insensitive `bytes=`.
#[must_use]
pub(crate) fn parse_strict_bounded_range(header_val: &str) -> Option<(u64, u64)> {
    let trimmed = header_val.trim();
    let unit = trimmed.get(..6)?;
    if !unit.eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = trimmed.get(6..)?.trim();
    if spec.contains(',') {
        return None;
    }
    let (raw_start, raw_end) = spec.split_once('-')?;
    let start_str = raw_start.trim();
    let end_str = raw_end.trim();
    if start_str.is_empty() || end_str.is_empty() {
        return None;
    }
    let start: u64 = start_str.parse().ok()?;
    let end: u64 = end_str.parse().ok()?;
    (end >= start).then_some((start, end))
}

/// Evaluates `If-Range` per RFC 9110 §13.1.5 (Weak `ETag`s `W/"..."` MUST NEVER match).
#[must_use]
pub(crate) fn evaluate_if_range(headers: &HeaderMap, etag: &str, is_weak_etag: bool) -> bool {
    let Some(cond) = headers.get(IF_RANGE).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let cond_trimmed = cond.trim();
    if cond_trimmed.starts_with("W/") {
        false
    } else {
        (!is_weak_etag && cond_trimmed == etag) || cond_trimmed == DEFAULT_LAST_MODIFIED
    }
}

/// Resolved RFC 9110 range decision for a resource of `total_size` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedRange {
    /// Serve full entity `[0, size)` with `200 OK`.
    Full { len: u64 },
    /// Serve partial entity `[start, end]` with `206 Partial Content`.
    Partial { start: u64, end: u64, len: u64 },
    /// Reject with `416 Range Not Satisfiable` + `Content-Range: bytes */{total_size}`.
    Unsatisfiable { total_size: u64 },
}

/// Evaluates `Range` + `If-Range` against `size` and `etag` per RFC 9110 §13.1.5 & §14.2.
#[must_use]
pub(crate) fn resolve_range_request(
    headers: &HeaderMap,
    size: u64,
    etag: &str,
    is_weak_etag: bool,
    strict_zero_416: bool,
) -> ResolvedRange {
    let if_range_matches = evaluate_if_range(headers, etag, is_weak_etag);
    let range_header = headers.get(RANGE).and_then(|v| v.to_str().ok());
    if !if_range_matches {
        return ResolvedRange::Full { len: size };
    }
    let Some(raw_range) = range_header else {
        return ResolvedRange::Full { len: size };
    };
    if let Some((start, end)) = parse_byte_range(raw_range, size) {
        return ResolvedRange::Partial {
            start,
            end,
            len: end.saturating_sub(start).saturating_add(1),
        };
    }
    if size > 0 || strict_zero_416 {
        ResolvedRange::Unsatisfiable { total_size: size }
    } else {
        ResolvedRange::Full { len: 0 }
    }
}

/// Constructs a `416 Range Not Satisfiable` response with `Content-Range: bytes */{total_size}`.
#[must_use]
pub(crate) fn range_not_satisfiable_response(total_size: u64) -> Response {
    (
        StatusCode::RANGE_NOT_SATISFIABLE,
        [(CONTENT_RANGE, format!("bytes */{total_size}"))],
    )
        .into_response()
}

/// Applies standard range/entity headers onto a `200 OK` or `206 Partial Content` response.
pub(crate) fn apply_entity_headers(
    resp: &mut Response,
    resolved: ResolvedRange,
    total_size: u64,
    etag: &str,
) {
    let (status, len, content_range) = match resolved {
        ResolvedRange::Full { len } => (StatusCode::OK, len, None),
        ResolvedRange::Partial { start, end, len } => (
            StatusCode::PARTIAL_CONTENT,
            len,
            Some(format!("bytes {start}-{end}/{total_size}")),
        ),
        ResolvedRange::Unsatisfiable { .. } => return,
    };
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        h.insert(CONTENT_LENGTH, v);
    }
    if let Some(cr) = content_range
        && let Ok(v) = HeaderValue::from_str(&cr)
    {
        h.insert(CONTENT_RANGE, v);
    }
    if let Ok(v) = HeaderValue::from_str(etag) {
        h.insert(ETAG, v);
    }
    h.insert(
        LAST_MODIFIED,
        HeaderValue::from_static(DEFAULT_LAST_MODIFIED),
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_range_handles_suffix_case_insensitivity_and_ows() {
        assert_eq!(parse_byte_range("BYTES= 0 - 99 ", 1000), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=-500", 1000), Some((500, 999)));
        assert_eq!(parse_byte_range("bytes=-5000", 1000), Some((0, 999)));
        assert_eq!(parse_byte_range("bytes=-0", 1000), None);
        assert_eq!(parse_byte_range("bytes=1000-", 1000), None);
        assert_eq!(parse_byte_range("bytes=50-10", 1000), None);
        assert_eq!(parse_byte_range("bytes=0-10, 20-30", 1000), None);
        assert_eq!(parse_byte_range("items=0-10", 1000), None);
    }

    #[test]
    fn if_range_rejects_weak_etag_and_accepts_strong_etag_or_last_modified() {
        let mut h = HeaderMap::new();
        h.insert(IF_RANGE, HeaderValue::from_static("W/\"weak-1\""));
        assert!(!evaluate_if_range(&h, "W/\"weak-1\"", true));

        h.insert(IF_RANGE, HeaderValue::from_static("\"strong-1\""));
        assert!(evaluate_if_range(&h, "\"strong-1\"", false));
        assert!(!evaluate_if_range(&h, "\"strong-2\"", false));

        h.insert(IF_RANGE, HeaderValue::from_static(DEFAULT_LAST_MODIFIED));
        assert!(evaluate_if_range(&h, "\"strong-2\"", false));
    }

    #[test]
    fn sanitize_disposition_filename_strips_quotes_and_crlf() {
        assert_eq!(
            sanitize_disposition_filename("file\"evil\r\nX-Injected: 1\\foo.bin"),
            "fileevilX-Injected: 1foo.bin"
        );
    }
}
