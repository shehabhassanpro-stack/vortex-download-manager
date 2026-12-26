//! HTTP request construction, header-size accounting, and bounded `<= 64 KiB` redirect body
//! draining (`C3-005` / `R3-T01`).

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

use crate::client::MAX_RESPONSE_HEADERS;
use crate::connector::{ActiveHttpConn, MAX_HTTP1_HEADER_BUF_BYTES, OriginKey};
use crate::digest::extract_server_checksum;
use crate::error_classify::clean_mime;
use crate::headers::{
    ParsedContentRange, extract_resume_validators, parse_content_range,
    parse_disposition_raw_and_sanitized,
};
use crate::streams::EmptyByteStream;

/// Maximum time spent draining a `3xx` redirect body to reuse an HTTP/1.1 Keep-Alive socket (`C3-005`).
const REDIRECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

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

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_http_request(
    url: &Url,
    origin: &OriginKey,
    req: &ResourceRequest,
    send_credentials: bool,
    range_header: &str,
    if_range_header: Option<&str>,
    is_http2: bool,
    trace_id: TraceId,
) -> AppResult<Request<Empty<Bytes>>> {
    let mut builder = Request::builder().method(Method::GET);

    if is_http2 {
        builder = builder.uri(url.as_str());
    } else {
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        let host_header = match (origin.scheme.as_str(), origin.port) {
            ("http", 80) | ("https", 443) => origin.host.clone(),
            _ => format!("{}:{}", origin.host, origin.port),
        };
        builder = builder.uri(path_and_query).header(HOST, host_header);
    }

    builder = builder
        .header(RANGE, range_header)
        .header(ACCEPT_ENCODING, "identity");

    let has_custom_accept = req.headers.keys().any(|k| k.eq_ignore_ascii_case("accept"));
    if !has_custom_accept {
        builder = builder.header(ACCEPT, "*/*");
    }
    if let Some(if_range_val) = if_range_header {
        builder = builder.header(IF_RANGE, if_range_val);
    }

    let ua = req
        .user_agent
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Vortex/0.1");
    builder = builder.header(USER_AGENT, ua);

    if let Some(refer) = req.referrer.as_deref().filter(|s| !s.is_empty()) {
        builder = builder.header(REFERER, refer);
    }

    builder = append_caller_and_secret_headers(builder, req, send_credentials);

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
    req: &ResourceRequest,
    send_credentials: bool,
) -> http::request::Builder {
    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if !send_credentials && (lower == "cookie" || lower == "authorization") {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    if send_credentials {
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
            } => Ok(ProbeRangeMeta {
                supports_range: true,
                total_size: total,
                probe_body_len: end_inclusive.checked_add(1),
                parsed_cr: Some(parsed),
            }),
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
    match parse_content_range(cr_raw, trace_id)? {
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
            Ok(total)
        }
        ParsedContentRange::Unsatisfied { total } => Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Unsatisfied Content-Range bytes */{total} on 206"),
        )),
    }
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
