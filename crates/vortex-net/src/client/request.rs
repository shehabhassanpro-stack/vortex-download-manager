//! HTTP request construction, strict header/URI scrubbing (`C3-003`, `C3-009`), header-size
//! accounting, and bounded `<= 64 KiB` redirect body draining (`C3-005`, `C3-006`).

use std::collections::HashSet;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, COOKIE, HOST, IF_RANGE,
    RANGE, REFERER, USER_AGENT,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use url::Url;
use vortex_application::{AppResult, ProbeOutcome, ResourceInfo, ResourceRequest};
use vortex_domain::ByteRange;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::ExposeSecret;

use super::MAX_RESPONSE_HEADERS;
use crate::connector::{ActiveHttpConn, MAX_HTTP1_HEADER_BUF_BYTES, OriginKey};
use crate::digest::extract_server_checksum;
use crate::error_classify::clean_mime;
use crate::headers::{
    ParsedContentRange, extract_resume_validators, is_stripped_caller_header, parse_content_range,
    parse_disposition_raw_and_sanitized,
};
use crate::lru_pin::normalize_fqdn;
use crate::redirect_policy::RedirectSessionState;
use crate::streams::EmptyByteStream;

/// Maximum time spent draining a `3xx` redirect body to reuse an HTTP/1.1 Keep-Alive socket (`C3-005`).
const REDIRECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Bundled wire-shaping options for [`build_http_request`].
#[derive(Clone, Copy)]
pub(crate) struct RequestBuildOptions<'a> {
    pub range_header: &'a str,
    pub if_range_header: Option<&'a str>,
    pub is_http2: bool,
}

pub(crate) fn origin_key_from_url(url: &Url, trace_id: TraceId) -> AppResult<OriginKey> {
    let Some(host) = url.host_str() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "URL missing host",
        ));
    };
    let Some(port) = url.port_or_known_default() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "URL missing known port",
        ));
    };
    Ok(OriginKey {
        scheme: url.scheme().to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        port,
    })
}

pub(crate) fn breaker_origin_key(origin: &OriginKey) -> String {
    format!(
        "{}://{}:{}",
        origin.scheme,
        normalize_fqdn(&origin.host),
        origin.port
    )
}

pub(crate) fn total_header_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| {
            name.as_str()
                .len()
                .saturating_add(value.len())
                .saturating_add(4)
        })
        .sum()
}

/// Drains up to `MAX_HTTP1_HEADER_BUF_BYTES` (`64 KiB`) of a redirect response body within
/// `250ms` (`C3-005`). Returns `true` ONLY when clean EOF is reached within budget so the caller
/// knows whether the HTTP/1.1 Keep-Alive socket may safely return to the idle pool.
pub(crate) async fn drain_redirect_body(mut body: Incoming) -> bool {
    let drain_fut = async {
        let mut drained_bytes = 0_usize;
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        drained_bytes = drained_bytes.saturating_add(data.len());
                        if drained_bytes > MAX_HTTP1_HEADER_BUF_BYTES {
                            return false;
                        }
                    }
                }
                Some(Err(_)) => return false,
                None => return true,
            }
        }
    };

    tokio::time::timeout(REDIRECT_DRAIN_TIMEOUT, drain_fut)
        .await
        .unwrap_or(false)
}

/// Builds a wire-safe request URI for HTTP/1.1 (`origin-form`) or HTTP/2 (`scheme://authority/path?query`),
/// strictly scrubbing `#fragment` and any residual userinfo (`C3-009` / `W3-R3-04`).
#[must_use]
pub(crate) fn sanitize_request_uri_for_wire(
    url: &Url,
    origin: &OriginKey,
    is_http2: bool,
) -> String {
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    if is_http2 {
        let authority = authority_for_origin(origin);
        format!("{}://{authority}{path_and_query}", origin.scheme)
    } else {
        path_and_query
    }
}

fn authority_for_origin(origin: &OriginKey) -> String {
    match (origin.scheme.as_str(), origin.port) {
        ("http", 80) | ("https", 443) => origin.host.clone(),
        _ => format!("{}:{}", origin.host, origin.port),
    }
}

pub(crate) fn build_http_request(
    session: &RedirectSessionState,
    origin: &OriginKey,
    req: &ResourceRequest,
    opts: RequestBuildOptions<'_>,
    trace_id: TraceId,
) -> AppResult<Request<Empty<Bytes>>> {
    let wire_uri = sanitize_request_uri_for_wire(session.current_url(), origin, opts.is_http2);
    let mut builder = Request::builder().method(Method::GET).uri(wire_uri);

    if !opts.is_http2 {
        builder = builder.header(HOST, authority_for_origin(origin));
    }

    builder = builder
        .header(RANGE, opts.range_header)
        .header(ACCEPT_ENCODING, "identity");

    let has_valid_custom_accept = session.send_custom_headers()
        && req.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("accept")
                && !is_stripped_caller_header(k, v, opts.is_http2)
                && HeaderValue::from_str(v).is_ok()
        });
    if !has_valid_custom_accept {
        builder = builder.header(ACCEPT, "*/*");
    }
    if let Some(if_range_val) = opts.if_range_header {
        builder = builder.header(IF_RANGE, if_range_val);
    }

    let ua = req
        .user_agent
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Vortex/0.1");
    builder = builder.header(USER_AGENT, ua);

    if let Some(refer) = session.effective_referer()
        && let Ok(hv) = HeaderValue::from_str(refer)
    {
        builder = builder.header(REFERER, hv);
    }

    builder = append_caller_and_secret_headers(builder, session, req, opts.is_http2);

    builder.body(Empty::new()).map_err(|e| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid HTTP request headers: {e}"),
        )
    })
}

fn append_caller_and_secret_headers(
    mut builder: http::request::Builder,
    session: &RedirectSessionState,
    req: &ResourceRequest,
    is_http2: bool,
) -> http::request::Builder {
    if session.send_custom_headers() {
        let mut seen = HashSet::with_capacity(req.headers.len());
        for (k, v) in &req.headers {
            if is_stripped_caller_header(k, v, is_http2) {
                continue;
            }
            let lower = k.to_ascii_lowercase();
            if !seen.insert(lower) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(hn, hv);
            }
        }
    }

    if session.send_credentials() {
        if let Some(cookie_sec) = &req.cookies
            && !cookie_sec.expose_secret().is_empty()
            && let Ok(hv) = HeaderValue::from_str(cookie_sec.expose_secret())
        {
            builder = builder.header(COOKIE, hv);
        }
        if let Some(auth_sec) = &req.authorization
            && !auth_sec.expose_secret().is_empty()
            && let Ok(hv) = HeaderValue::from_str(auth_sec.expose_secret())
        {
            builder = builder.header(AUTHORIZATION, hv);
        }
    }
    builder
}

#[derive(Clone, Copy)]
pub(crate) struct ProbeRangeMeta {
    pub supports_range: bool,
    pub total_size: Option<u64>,
    pub probe_body_len: Option<u64>,
    pub parsed_cr: Option<ParsedContentRange>,
}

pub(crate) fn validate_response_header_bounds(
    headers: &HeaderMap,
    trace_id: TraceId,
) -> AppResult<()> {
    let header_bytes = total_header_bytes(headers);
    if headers.len() > MAX_RESPONSE_HEADERS || header_bytes > MAX_HTTP1_HEADER_BUF_BYTES {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!(
                "HTTP response exceeded header bounds (count={} / max={}, bytes={header_bytes} / max={MAX_HTTP1_HEADER_BUF_BYTES}) (TH-27)",
                headers.len(),
                MAX_RESPONSE_HEADERS
            ),
        ));
    }
    Ok(())
}

pub(crate) fn parse_probe_size_and_range(
    status: StatusCode,
    headers: &HeaderMap,
    probe_range: &str,
    trace_id: TraceId,
) -> AppResult<ProbeRangeMeta> {
    if status == StatusCode::PARTIAL_CONTENT {
        let Some(cr_val) = headers.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()) else {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "206 Partial Content response missing Content-Range header",
            ));
        };
        return match parse_content_range(cr_val, trace_id)? {
            parsed @ ParsedContentRange::ByteInterval {
                start: 0,
                end_inclusive,
                total,
            } => {
                let body_len = end_inclusive.checked_add(1).ok_or_else(|| {
                    VortexError::coded(
                        ErrorCode::NetMalformedResponse,
                        trace_id,
                        "Probe 206 Content-Range overflows u64 length (C3-006)",
                    )
                })?;
                verify_206_content_length(headers, body_len, trace_id)?;
                Ok(ProbeRangeMeta {
                    supports_range: true,
                    total_size: total,
                    probe_body_len: Some(body_len),
                    parsed_cr: Some(parsed),
                })
            }
            other => Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Probe requested {probe_range}, but server returned {other:?}"),
            )),
        };
    }

    let len = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    Ok(ProbeRangeMeta {
        supports_range: false,
        total_size: len,
        probe_body_len: len,
        parsed_cr: None,
    })
}

/// Validates RFC 9110 `Content-Range` AND matching `Content-Length` on `206 Partial Content`
/// responses for `open_range` (`C3-006`).
pub(crate) fn verify_open_range_content_range(
    headers: &HeaderMap,
    range: ByteRange,
    trace_id: TraceId,
) -> AppResult<Option<u64>> {
    let Some(cr_raw) = headers.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()) else {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "206 Partial Content missing Content-Range header",
        ));
    };
    let total = match parse_content_range(cr_raw, trace_id)? {
        ParsedContentRange::ByteInterval {
            start,
            end_inclusive,
            total,
        } => {
            if start != range.start() || end_inclusive != range.last_inclusive() {
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    format!(
                        "Content-Range mismatch: requested bytes={}-{}, got bytes={start}-{end_inclusive}",
                        range.start(),
                        range.last_inclusive()
                    ),
                ));
            }
            total
        }
        ParsedContentRange::Unsatisfied { total } => {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Unsatisfied Content-Range bytes */{total} on 206"),
            ));
        }
    };

    verify_206_content_length(headers, range.len(), trace_id)?;
    Ok(total)
}

fn verify_206_content_length(
    headers: &HeaderMap,
    expected_len: u64,
    trace_id: TraceId,
) -> AppResult<()> {
    let Some(cl_raw) = headers.get(CONTENT_LENGTH) else {
        return Ok(());
    };
    let cl = cl_raw
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "206 Partial Content returned unparseable Content-Length header",
            )
        })?;
    if cl != expected_len {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("206 Content-Length ({cl}) mismatches requested range length ({expected_len})"),
        ));
    }
    Ok(())
}

pub(crate) fn try_empty_416_probe(
    final_url: &Url,
    status: StatusCode,
    headers: &HeaderMap,
    conn: &ActiveHttpConn,
    now_ms: i64,
    trace_id: TraceId,
) -> Option<ProbeOutcome> {
    if status != StatusCode::RANGE_NOT_SATISFIABLE {
        return None;
    }
    let cr_raw = headers.get(CONTENT_RANGE).and_then(|v| v.to_str().ok())?;
    if !matches!(
        parse_content_range(cr_raw, trace_id),
        Ok(ParsedContentRange::Unsatisfied { total: 0 })
    ) {
        return None;
    }
    let metrics = conn.metrics_probe().sample(now_ms);
    let (raw_suggested_filename, suggested_filename) = parse_disposition_raw_and_sanitized(headers);
    let server_checksum = extract_server_checksum(
        headers,
        status,
        Some(ParsedContentRange::Unsatisfied { total: 0 }),
    );
    let info = ResourceInfo {
        final_url: final_url.to_string(),
        total_size: Some(0),
        supports_range: true,
        mime_type: clean_mime(headers),
        suggested_filename,
        raw_suggested_filename,
        validators: extract_resume_validators(headers, Some(0)),
        server_checksum,
        transport_metrics: metrics,
    };
    Some(ProbeOutcome::Transferable {
        info: Box::new(info),
        initial_stream: Box::new(EmptyByteStream { metrics }),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::DownloadId;

    use super::*;

    #[test]
    fn w3_r3_04_http2_and_http1_requests_strip_fragments_managed_and_hop_headers() {
        let trace = TraceId::new();
        let mut req = ResourceRequest::new(
            DownloadId::new(),
            "https://cdn.example.com/file.bin?id=1#secret_frag",
            trace,
        );
        req.headers
            .insert("Host".to_owned(), "evil.test".to_owned());
        req.headers
            .insert("Range".to_owned(), "bytes=0-1".to_owned());
        req.headers
            .insert("Connection".to_owned(), "keep-alive".to_owned());
        req.headers
            .insert("Keep-Alive".to_owned(), "timeout=5".to_owned());
        req.headers
            .insert("Proxy-Connection".to_owned(), "keep-alive".to_owned());
        req.headers
            .insert("Transfer-Encoding".to_owned(), "chunked".to_owned());
        req.headers
            .insert("X-Allowed".to_owned(), "good".to_owned());

        let session = RedirectSessionState::try_new(&req, trace).unwrap();
        let origin = origin_key_from_url(session.current_url(), trace).unwrap();

        let h2_req = build_http_request(
            &session,
            &origin,
            &req,
            RequestBuildOptions {
                range_header: "bytes=0-",
                if_range_header: None,
                is_http2: true,
            },
            trace,
        )
        .unwrap();
        assert_eq!(
            h2_req.uri().to_string(),
            "https://cdn.example.com/file.bin?id=1"
        );
        assert!(h2_req.headers().get("host").is_none());
        assert!(h2_req.headers().get("connection").is_none());
        assert!(h2_req.headers().get("keep-alive").is_none());
        assert!(h2_req.headers().get("proxy-connection").is_none());
        assert!(h2_req.headers().get("transfer-encoding").is_none());
        assert_eq!(h2_req.headers().get(RANGE).unwrap(), "bytes=0-");
        assert_eq!(h2_req.headers().get("x-allowed").unwrap(), "good");

        let h1_req = build_http_request(
            &session,
            &origin,
            &req,
            RequestBuildOptions {
                range_header: "bytes=0-",
                if_range_header: None,
                is_http2: false,
            },
            trace,
        )
        .unwrap();
        assert_eq!(h1_req.uri().to_string(), "/file.bin?id=1");
        assert_eq!(h1_req.headers().get(HOST).unwrap(), "cdn.example.com");
        assert_eq!(h1_req.headers().get(RANGE).unwrap(), "bytes=0-");
    }

    #[test]
    fn validates_response_header_bounds_and_206_content_range_length_match() {
        let trace = TraceId::new();
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_RANGE,
            HeaderValue::from_static("bytes 100-199/1000"),
        );
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("100"));
        let range = ByteRange::new(100, 200, trace).unwrap();
        assert_eq!(
            verify_open_range_content_range(&h, range, trace).unwrap(),
            Some(1000)
        );

        h.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
        assert_eq!(
            verify_open_range_content_range(&h, range, trace)
                .unwrap_err()
                .code(),
            ErrorCode::NetMalformedResponse
        );

        let mut bomb = HeaderMap::new();
        for i in 0..=MAX_RESPONSE_HEADERS {
            bomb.insert(
                HeaderName::from_bytes(format!("x-h-{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        assert_eq!(
            validate_response_header_bounds(&bomb, trace)
                .unwrap_err()
                .code(),
            ErrorCode::NetMalformedResponse
        );
    }
}
