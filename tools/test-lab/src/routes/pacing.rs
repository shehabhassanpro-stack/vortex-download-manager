//! Rate-throttled, concurrency-capped, aggregate-capped, and max-range-policed routes (`C5-022`, `C5-023`).

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::range::{
    attach_sanitized_filename, parse_query, parse_strict_bounded_range,
    range_not_satisfiable_response,
};
use crate::state::{AtomicCounterGuard, ConcurrencySlotGuard, LabState, SharedPipePacer};
use crate::streaming::{PacingMode, RangeResponseSpec, StreamFault, make_range_response};

pub(crate) async fn serve_throttled_file(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let bps = opts.bps.unwrap_or(256 * 1024);
    let etag = format!("\"vtx-throttled-{seed}-{size}\"");
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::PerConnection { bps },
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    );
    if resp.status() == StatusCode::PARTIAL_CONTENT {
        state
            .throttled_partial_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    attach_sanitized_filename(resp.headers_mut(), q.get("name").map(String::as_str));
    resp
}

/// Simulates strict concurrency-capped hosts like `pixeldrain.com` (`P1.6-T11`, `C5-022`).
pub(crate) async fn serve_concurrency_capped(
    State(state): State<Arc<LabState>>,
    Path((max_streams, size)): Path<(usize, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if max_streams == 0 {
        return (StatusCode::BAD_REQUEST, "max_streams must be at least 1").into_response();
    }
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let bps = opts.bps.unwrap_or(2 * 1024 * 1024);
    let bucket_key = q
        .get("id")
        .cloned()
        .unwrap_or_else(|| format!("cap-{max_streams}-{size}"));

    let acquired = state.active_capped_streams.lock().is_ok_and(|mut map| {
        let cur = map.get_or_insert_with(bucket_key.clone(), || 0);
        if *cur >= max_streams {
            false
        } else {
            *cur += 1;
            true
        }
    });

    if !acquired {
        state
            .concurrency_capped_rejections
            .fetch_add(1, Ordering::Relaxed);
        let mut resp = (
            StatusCode::FORBIDDEN,
            r#"{"success":false,"value":"too_many_connections","message":"Too many simultaneous connections"}"#,
        )
            .into_response();
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return resp;
    }

    let guard = ConcurrencySlotGuard {
        state: Arc::clone(&state),
        key: bucket_key,
    };
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: format!("\"vtx-cap-{seed}-{size}\""),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::PerConnection { bps },
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: Some(Box::new(guard)),
        },
    );
    attach_sanitized_filename(resp.headers_mut(), q.get("name").map(String::as_str));
    resp
}

/// Simulates a CDN/host that caps throughput per TCP connection (`bps` bytes/sec, min `1 KiB/s`).
pub(crate) async fn serve_per_conn_cap(
    State(state): State<Arc<LabState>>,
    Path((bps, size)): Path<(u64, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    state.per_conn_cap_requests.fetch_add(1, Ordering::Relaxed);
    let now_active = state.per_conn_cap_active.fetch_add(1, Ordering::Relaxed) + 1;
    let _ = state
        .per_conn_cap_peak_streams
        .fetch_max(now_active, Ordering::Relaxed);
    let guard = AtomicCounterGuard::new(Arc::clone(&state.per_conn_cap_active));

    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: format!("\"vtx-perconn-{seed}-{size}\""),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::PerConnection { bps },
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: Some(Box::new(guard)),
        },
    )
}

/// Simulates a fixed-bandwidth shared ISP pipe (`bps` aggregate bytes/sec across ALL concurrent
/// connections) with RAII slot refund on client disconnect (`P1.8-T09`, `C5-022`).
pub(crate) async fn serve_aggregate_cap(
    State(state): State<Arc<LabState>>,
    Path((bps, size)): Path<(u64, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let bucket_key = q
        .get("id")
        .cloned()
        .unwrap_or_else(|| format!("agg-{bps}-{size}"));
    state.aggregate_cap_requests.fetch_add(1, Ordering::Relaxed);
    let now_active = state.aggregate_cap_active.fetch_add(1, Ordering::Relaxed) + 1;
    let _ = state
        .aggregate_cap_peak_streams
        .fetch_max(now_active, Ordering::Relaxed);
    let guard = AtomicCounterGuard::new(Arc::clone(&state.aggregate_cap_active));

    let pacer = state.aggregate_pacers.lock().map_or_else(
        |_| {
            Arc::new(Mutex::new(SharedPipePacer {
                next_release: Instant::now(),
            }))
        },
        |mut map| {
            Arc::clone(map.get_or_insert_with(bucket_key, || {
                Arc::new(Mutex::new(SharedPipePacer {
                    next_release: Instant::now(),
                }))
            }))
        },
    );

    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: format!("\"vtx-aggcap-{seed}-{size}\""),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Aggregate { bps, pacer },
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: Some(Box::new(guard)),
        },
    )
}

/// Simulates `YouTube` (`googlevideo.com`) range-size policing (`P2-T08a`, `C5-022`):
/// validates `start < size` BEFORE incrementing `range_policed_requests` so `416` never pollutes counters.
pub(crate) async fn serve_max_range_policed(
    State(state): State<Arc<LabState>>,
    Path((max_range_bytes, size)): Path<(u64, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let throttle_mode = q.get("mode").is_some_and(|m| m == "throttle");
    let etag = format!("\"vtx-policed-{seed}-{size}\"");

    let valid_bounded = headers
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_strict_bounded_range)
        .filter(|&(start, end)| end.saturating_sub(start).saturating_add(1) <= max_range_bytes);

    let Some((start, _end)) = valid_bounded else {
        state
            .range_policy_violations
            .fetch_add(1, Ordering::Relaxed);
        if throttle_mode {
            return make_range_response(
                &headers,
                RangeResponseSpec {
                    size,
                    seed,
                    etag,
                    is_weak_etag: false,
                    strict_zero_416: opts.strict_zero_416,
                    is_head: false,
                    pacing: PacingMode::PerConnection { bps: 50 * 1024 },
                    fault: StreamFault::None,
                    cancel: state.cancel.clone(),
                    guard: None,
                },
            );
        }
        return (
            StatusCode::FORBIDDEN,
            format!(
                "Range request violates max_range_bytes policy ({max_range_bytes} bytes max; bounded Range required)"
            ),
        )
            .into_response();
    };

    if size == 0 || start >= size {
        return range_not_satisfiable_response(size);
    }

    state.range_policed_requests.fetch_add(1, Ordering::Relaxed);
    let pacing = opts
        .bps
        .map_or(PacingMode::Unpaced, |bps| PacingMode::PerConnection { bps });
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}
