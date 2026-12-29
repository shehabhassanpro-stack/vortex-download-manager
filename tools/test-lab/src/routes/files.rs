//! Standard virtual file, digest, gzip, chunked, weak-ETag, and framing anomaly routes (`C5-022`, `C5-023`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::range::{attach_sanitized_filename, parse_query};
use crate::state::{DEFAULT_MAX_HTTP_DIGEST_BYTES, DigestAlgo, LabState, LabTelemetrySnapshot};
use crate::streaming::{
    PacedVirtualStream, PacingMode, RangeResponseSpec, StreamFault, build_gzip_stream_body,
    deterministic_bytes, make_range_response,
};

pub(crate) async fn serve_stats(State(state): State<Arc<LabState>>) -> Json<LabTelemetrySnapshot> {
    Json(state.snapshot())
}

pub(crate) async fn serve_expected_sha256(
    State(state): State<Arc<LabState>>,
    Path((seed, size)): Path<(u64, u64)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let cap = parse_query(&q)
        .cap_bytes
        .unwrap_or(DEFAULT_MAX_HTTP_DIGEST_BYTES);
    if size > cap {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("digest size {size} exceeds cap_bytes {cap}"),
        )
            .into_response();
    }
    let digest = state
        .cached_digest_blocking(seed, size, DigestAlgo::Sha256)
        .await;
    hex::encode(digest).into_response()
}

pub(crate) async fn serve_standard_file(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let etag = format!("\"vtx-seed{seed}-size{size}\"");
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    );
    attach_sanitized_filename(resp.headers_mut(), q.get("name").map(String::as_str));
    resp
}

/// Serves a range-capable deterministic virtual file accompanied by an RFC 9530 `Repr-Digest`
/// header (`?algo=sha256|blake3`, `?seed=...`, `?tamper=1`, `?cap_bytes=...`) ONLY on `200`/`206`.
pub(crate) async fn serve_repr_digest_file(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let algo_name = q
        .get("algo")
        .map_or("sha256", String::as_str)
        .to_ascii_lowercase();
    let tamper = q.get("tamper").is_some_and(|v| v == "true" || v == "1");
    let cap = opts.cap_bytes.unwrap_or(DEFAULT_MAX_HTTP_DIGEST_BYTES);
    let etag = format!("\"vtx-repr-{algo_name}-{seed}-{size}\"");
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    );

    if !matches!(resp.status(), StatusCode::OK | StatusCode::PARTIAL_CONTENT) || size > cap {
        return resp;
    }

    let (sfv_key, algo) = if algo_name == "blake3" {
        ("blake3", DigestAlgo::Blake3)
    } else {
        ("sha-256", DigestAlgo::Sha256)
    };
    let mut digest_bytes = state.cached_digest_blocking(seed, size, algo).await;
    if tamper && let Some(first) = digest_bytes.first_mut() {
        *first ^= 0xFF;
    }
    let header_val = format!("{sfv_key}=:{}:", BASE64_STANDARD.encode(digest_bytes));
    if let Ok(val) = HeaderValue::from_str(&header_val) {
        resp.headers_mut()
            .insert(HeaderName::from_static("repr-digest"), val);
    }
    resp
}

pub(crate) async fn serve_no_range(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let seed = parse_query(&q).seed.unwrap_or(42);
    let body = PacedVirtualStream {
        seed,
        start: 0,
        len: size,
        pacing: PacingMode::Unpaced,
        fault: StreamFault::None,
        cancel: state.cancel.clone(),
        guard: None,
    }
    .into_body();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    if let Ok(v) = HeaderValue::from_str(&size.to_string()) {
        resp.headers_mut().insert(CONTENT_LENGTH, v);
    }
    resp.headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
    resp
}

pub(crate) async fn serve_weak_etag(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let weak = format!("W/\"weak-{seed}-{size}\"");
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: weak,
            is_weak_etag: true,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

pub(crate) async fn serve_bad_content_range(
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let seed = parse_query(&q).seed.unwrap_or(42);
    let data = deterministic_bytes(seed, 0, usize::try_from(size.min(1024)).unwrap_or(0));
    let mut resp = Response::new(Body::from(data));
    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
    resp.headers_mut().insert(
        CONTENT_RANGE,
        HeaderValue::from_static("bytes 999999-1000000/500"),
    );
    resp
}

pub(crate) async fn serve_chunked_unknown_len(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let seed = parse_query(&q).seed.unwrap_or(42);
    let body = PacedVirtualStream {
        seed,
        start: 0,
        len: size,
        pacing: PacingMode::Unpaced,
        fault: StreamFault::None,
        cancel: state.cancel.clone(),
        guard: None,
    }
    .into_body();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

pub(crate) async fn serve_forced_gzip(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let seed = parse_query(&q).seed.unwrap_or(42);
    let body = build_gzip_stream_body(seed, size, state.cancel.clone());
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    resp
}

/// Declares a `206 Partial Content` range of `size` bytes via `Content-Range` (without `Content-Length`)
/// while intentionally streaming `size * 3` bytes to trigger `TH-27` over-delivery abort (`VTX-NET-005`).
pub(crate) async fn serve_over_deliver(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
) -> Response {
    let declared = size.max(1024);
    let actual_stream = declared.saturating_mul(3);
    let body = PacedVirtualStream {
        seed: 99,
        start: 0,
        len: actual_stream,
        pacing: PacingMode::Unpaced,
        fault: StreamFault::None,
        cancel: state.cancel.clone(),
        guard: None,
    }
    .into_body();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
    let h = resp.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "bytes 0-{}/{}",
        declared - 1,
        declared.saturating_mul(2)
    )) {
        h.insert(CONTENT_RANGE, v);
    }
    resp
}
