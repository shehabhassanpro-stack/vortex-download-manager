//! Security, WAF/JA4, single-use tokens, redirects/SSRF, filenames, CAPTCHA, clock skew, and header bomb (`C5-022`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, DATE, LOCATION};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::range::parse_query;
use crate::state::LabState;
use crate::streaming::{
    PacingMode, RangeResponseSpec, StreamFault, deterministic_bytes, make_range_response,
};

pub(crate) async fn serve_waf_ja4(Path(_size): Path<u64>) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        "Cloudflare JA4 TLS fingerprint mismatch challenge",
    )
        .into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("cf-mitigated"),
        HeaderValue::from_static("challenge"),
    );
    resp
}

pub(crate) async fn serve_browser_ja4(
    State(state): State<Arc<LabState>>,
    Path((id, size)): Path<(String, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(88);
    let first_session = state
        .consumed_ja4_sessions
        .lock()
        .is_ok_and(|mut set| set.insert(id.clone()));

    if !first_session {
        if let Ok(mut map) = state.browser_ja4_stats.lock() {
            let entry = map.get_or_insert_with(id, Default::default);
            entry.rejected_probes = entry.rejected_probes.saturating_add(1);
        }
        let mut resp = (
            StatusCode::FORBIDDEN,
            "Cloudflare JA4 TLS fingerprint mismatch challenge",
        )
            .into_response();
        resp.headers_mut().insert(
            HeaderName::from_static("cf-mitigated"),
            HeaderValue::from_static("challenge"),
        );
        return resp;
    }

    if let Ok(mut map) = state.browser_ja4_stats.lock() {
        let entry = map.get_or_insert_with(id, Default::default);
        entry.ok_streams = entry.ok_streams.saturating_add(1);
    }
    let pacing = opts
        .bps
        .map_or(PacingMode::Unpaced, |bps| PacingMode::PerConnection { bps });
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: "\"ja4-session-1\"".to_owned(),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    );
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"ja4-protected.bin\""),
    );
    resp
}

pub(crate) async fn serve_single_use(
    State(state): State<Arc<LabState>>,
    Path((token, size)): Path<(String, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    let seed = opts.seed.unwrap_or(77);
    let first_use = state
        .consumed_tokens
        .lock()
        .is_ok_and(|mut set| set.insert(token.clone()));
    if !first_use {
        if let Ok(mut map) = state.single_use_stats.lock() {
            let entry = map.get_or_insert_with(token, Default::default);
            entry.rejected_probes = entry.rejected_probes.saturating_add(1);
        }
        return (
            StatusCode::GONE,
            "Single-use download token already consumed",
        )
            .into_response();
    }
    if let Ok(mut map) = state.single_use_stats.lock() {
        let entry = map.get_or_insert_with(token, Default::default);
        entry.ok_streams = entry.ok_streams.saturating_add(1);
    }
    let pacing = opts
        .bps
        .map_or(PacingMode::Unpaced, |bps| PacingMode::PerConnection { bps });
    let mut resp = make_range_response(
        &headers,
        RangeResponseSpec {
            size,
            seed,
            etag: "\"single-use-1\"".to_owned(),
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head: false,
            pacing,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: None,
        },
    );
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"single-use.bin\""),
    );
    resp
}

pub(crate) async fn serve_redirect_chain(
    State(state): State<Arc<LabState>>,
    Path((hops, size)): Path<(u32, u64)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let opts = parse_query(&q);
    if hops == 0 {
        let seed = opts.seed.unwrap_or(42);
        return make_range_response(
            &headers,
            RangeResponseSpec {
                size,
                seed,
                etag: format!("\"vtx-seed{seed}-size{size}\""),
                is_weak_etag: false,
                strict_zero_416: opts.strict_zero_416,
                is_head: false,
                pacing: PacingMode::Unpaced,
                fault: StreamFault::None,
                cancel: state.cancel.clone(),
                guard: None,
            },
        );
    }
    let seed_suffix = opts.seed.map_or_else(String::new, |s| format!("?seed={s}"));
    let next = if hops == 1 {
        format!("/files/{size}{seed_suffix}")
    } else {
        format!("/redirect/chain/{}/{size}{seed_suffix}", hops - 1)
    };
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(&next) {
        resp.headers_mut().insert(LOCATION, v);
    }
    resp
}

pub(crate) async fn serve_redirect_loop() -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut()
        .insert(LOCATION, HeaderValue::from_static("/redirect/loop"));
    resp
}

pub(crate) async fn serve_redirect_ssrf() -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(
        LOCATION,
        HeaderValue::from_static("http://127.0.0.1:8080/admin"),
    );
    resp
}

pub(crate) async fn serve_redirect_ssrf_metadata() -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(
        LOCATION,
        HeaderValue::from_static("http://169.254.169.254/latest/meta-data/"),
    );
    resp
}

pub(crate) async fn serve_redirect_cross_origin(
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let target = q
        .get("target")
        .cloned()
        .unwrap_or_else(|| "https://cdn-other-origin.example.org/file.bin".to_owned());
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(&target) {
        resp.headers_mut().insert(LOCATION, v);
    }
    resp
}

pub(crate) async fn serve_filename_mode(Path(mode): Path<String>) -> Response {
    let disposition = match mode.as_str() {
        "rfc5987" => {
            "attachment; filename=\"fallback.pdf\"; filename*=UTF-8''%D8%AA%D9%82%D8%B1%D9%8A%D8%B1-2026.pdf"
        }
        "rfc2047" => "attachment; filename=\"=?UTF-8?B?2YXZhNmBLdi52LHYqNmKLnppcA==?=\"",
        "traversal" => {
            "attachment; filename=\"../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/evil.exe\""
        }
        _ => "attachment; filename=\"standard.bin\"",
    };

    let mut resp = Response::new(Body::from(deterministic_bytes(1, 0, 128)));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(v) = HeaderValue::from_str(disposition) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, v);
    }
    resp
}

/// Simulates Pixeldrain bandwidth quota / CAPTCHA rejection (`VTX-RES-006` — `P1.6-T11`).
pub(crate) async fn serve_quota_captcha() -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        r#"{"success":false,"value":"file_rate_limited_captcha_required","message":"Quota reached; complete CAPTCHA"}"#,
    )
        .into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// Simulates S3/CDN `403 RequestTimeTooSkewed` with a severely drifted `Date` header (`VTX-AUTH-002`).
pub(crate) async fn serve_clock_skew() -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        "<Error><Code>RequestTimeTooSkewed</Code><Message>Clock drift exceeds 5 minutes</Message></Error>",
    )
        .into_response();
    resp.headers_mut().insert(
        DATE,
        HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
    );
    resp
}

/// Emits 150 response headers exceeding `MAX_RESPONSE_HEADERS = 100` (`TH-27` — `P1.6-T11`).
pub(crate) async fn serve_header_bomb() -> Response {
    let mut resp = (StatusCode::OK, "header-bomb").into_response();
    let h = resp.headers_mut();
    for i in 0..150_u32 {
        if let Ok(name) = HeaderName::from_bytes(format!("x-vtx-bomb-{i}").as_bytes()) {
            h.insert(name, HeaderValue::from_static("1"));
        }
    }
    resp
}
