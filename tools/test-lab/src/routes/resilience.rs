//! Resilience, drop-after, rate-limit, expiring token, mutating `ETag`, and tail-straggler routes (`C5-022`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::header::{COOKIE, RANGE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::range::{
    ResolvedRange, parse_byte_range, parse_query, range_not_satisfiable_response,
    resolve_range_request,
};
use crate::state::LabState;
use crate::streaming::{PacingMode, RangeResponseSpec, StreamFault, make_range_response};

pub(crate) async fn serve_drop_after(
    State(state): State<Arc<LabState>>,
    Path((drop_at, size)): Path<(u64, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let etag = format!("\"vtx-drop-{seed}-{size}\"");
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::DropAfterBytes {
                limit: drop_at,
                reason: "simulated abrupt connection drop",
            },
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

pub(crate) async fn serve_rate_limited(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let fail_first = opts.fail_first.unwrap_or(1);
    let retry_after = opts.retry_after.unwrap_or(2);
    let bucket_key = q
        .get("key")
        .cloned()
        .unwrap_or_else(|| format!("rl-{size}"));
    let hit = state.rate_limit_hits.lock().map_or(0, |mut map| {
        let entry = map.get_or_insert_with(bucket_key, || 0);
        let prev = *entry;
        *entry = prev.saturating_add(1);
        prev
    });
    if hit < fail_first {
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "Slow down").into_response();
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, v);
        }
        return resp;
    }
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: "\"rl-ok\"".to_owned(),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

pub(crate) async fn serve_expiring(
    State(state): State<Arc<LabState>>,
    Path((id, size)): Path<(String, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let ttl_ms = opts.ttl_ms.unwrap_or(100);
    let ttl = Duration::from_millis(ttl_ms);

    let (is_first, created) = state.expiring_created.lock().map_or_else(
        |_| (true, Instant::now()),
        |mut map| {
            if let Some(&existing) = map.get(&id) {
                (false, existing)
            } else {
                let now = Instant::now();
                map.insert(id, now);
                (true, now)
            }
        },
    );

    let expired = if ttl.is_zero() {
        !is_first
    } else {
        !is_first && created.elapsed() >= ttl
    };
    if expired {
        return (StatusCode::FORBIDDEN, "Signed URL expired").into_response();
    }

    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: "\"exp-v1\"".to_owned(),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

/// Programmable signed-token endpoint for deterministic Link Refresh (`P2-T14`, `C5-022`).
pub(crate) async fn serve_expiring_token(
    State(state): State<Arc<LabState>>,
    Path((token, size)): Path<(String, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok())
        && let Ok(mut map) = state.token_received_cookies.lock()
    {
        map.get_or_insert_with(token.clone(), Vec::new)
            .push(cookie_hdr.to_owned());
    }

    let expire_status = match q.get("status").and_then(|s| s.parse::<u16>().ok()) {
        Some(410) => StatusCode::GONE,
        _ => StatusCode::FORBIDDEN,
    };
    let is_expired = state
        .expired_tokens
        .lock()
        .is_ok_and(|set| set.contains(&token));
    if is_expired {
        return (expire_status, "Signed download token expired").into_response();
    }

    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(42);
    let etag = q
        .get("etag")
        .cloned()
        .unwrap_or_else(|| format!("\"tok-{token}-s{seed}\""));
    let resolved = resolve_range_request(&headers, size, &etag, false, opts.strict_zero_416);
    let (start, len) = match resolved {
        ResolvedRange::Unsatisfiable { total_size } => {
            return range_not_satisfiable_response(total_size);
        }
        ResolvedRange::Full { len } => (0, len),
        ResolvedRange::Partial { start, len, .. } => (start, len),
    };

    if let Ok(mut map) = state.token_requested_ranges.lock() {
        map.get_or_insert_with(token.clone(), Vec::new)
            .push((start, start.saturating_add(len)));
    }

    let fault = q
        .get("expire_after_bytes")
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(StreamFault::None, |limit| {
            StreamFault::ExpireTokenCumulative {
                state: Arc::clone(&state),
                token,
                limit,
            }
        });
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
            fault,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

pub(crate) async fn serve_mutating_etag(
    State(state): State<Arc<LabState>>,
    Path((id, size)): Path<(String, u64)>,
    headers: HeaderMap,
) -> Response {
    let ver = state
        .mutating_versions
        .lock()
        .map_or(1, |mut map| *map.get_or_insert_with(id, || 1));
    let etag = format!("\"mut-v{ver}\"");
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed: 100 + ver,
            etag,
            is_weak_etag: false,
            strict_zero_416: false,
            is_head: false,
            pacing: PacingMode::Unpaced,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

/// Simulates a single transient mid-stream TCP reset on the first secondary `Range` request (`P1.7-T10`).
pub(crate) async fn serve_transient_reset_once(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(55);
    let bucket = q.get("id").cloned().unwrap_or_else(|| format!("tr-{size}"));

    let parsed_range = headers
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| parse_byte_range(raw, size));
    let is_secondary_range = parsed_range.is_some_and(|(start, _)| start > 0);

    let should_drop = if is_secondary_range {
        state.transient_reset_seen.lock().is_ok_and(|mut map| {
            let cnt = map.get_or_insert_with(bucket, || 0);
            *cnt = cnt.saturating_add(1);
            *cnt == 1
        })
    } else {
        false
    };

    let fault = if should_drop {
        state.transient_reset_drops.fetch_add(1, Ordering::Relaxed);
        StreamFault::DropAfterBytes {
            limit: 64 * 1024,
            reason: "simulated transient secondary reset",
        }
    } else {
        if is_secondary_range {
            state
                .transient_reset_recoveries
                .fetch_add(1, Ordering::Relaxed);
        }
        StreamFault::None
    };

    let pacing = opts
        .bps
        .map_or(PacingMode::Unpaced, |bps| PacingMode::PerConnection { bps });
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: "\"vtx-tr-v1\"".to_owned(),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing,
            fault,
            cancel: state.cancel.clone(),
            guard: None,
        },
    )
}

/// Simulates an `End-Game` slow tail straggler (`P1.7-T10`, `C5-022`): triggers on the FIRST
/// non-zero-start range intersecting `[size * 3 / 4, size)` regardless of chunk length (`> 4 MiB` included).
pub(crate) async fn serve_tail_straggler(
    State(state): State<Arc<LabState>>,
    Path(size): Path<u64>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(88);
    let bucket = q
        .get("id")
        .cloned()
        .unwrap_or_else(|| format!("tail-{size}"));
    let parsed_range = headers
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| parse_byte_range(raw, size));

    let tail_start = size.saturating_mul(3) / 4;
    let is_tail_segment = parsed_range.is_some_and(|(s, e)| size > 0 && s > 0 && e >= tail_start);

    let bps = if is_tail_segment {
        let first_tail = state
            .tail_straggler_seen
            .lock()
            .is_ok_and(|mut set| set.insert(bucket));
        if first_tail {
            state
                .tail_straggler_slow_hits
                .fetch_add(1, Ordering::Relaxed);
            Some(16 * 1024)
        } else {
            state
                .tail_straggler_fast_rescues
                .fetch_add(1, Ordering::Relaxed);
            None
        }
    } else {
        opts.bps
    };

    let pacing = bps.map_or(PacingMode::Unpaced, |rate| PacingMode::PerConnection {
        bps: rate,
    });
    make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: format!("\"vtx-tail-{seed}-{size}\""),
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
