//! Axum route wiring aggregating all `35` HTTP/1.1 standard & hostile endpoints (`C5-023`).

pub(crate) mod files;
pub(crate) mod pacing;
pub(crate) mod resilience;
pub(crate) mod security;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;

use crate::state::LabState;

fn file_routes() -> Router<Arc<LabState>> {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/stats", get(files::serve_stats))
        .route("/sha256/{seed}/{size}", get(files::serve_expected_sha256))
        .route("/files/{size}", get(files::serve_standard_file))
        .route("/repr-digest/{size}", get(files::serve_repr_digest_file))
        .route("/no-range/{size}", get(files::serve_no_range))
        .route("/weak-etag/{size}", get(files::serve_weak_etag))
        .route(
            "/bad-content-range/{size}",
            get(files::serve_bad_content_range),
        )
        .route("/chunked/{size}", get(files::serve_chunked_unknown_len))
        .route("/forced-gzip/{size}", get(files::serve_forced_gzip))
        .route("/over-deliver/{size}", get(files::serve_over_deliver))
}

fn resilience_routes() -> Router<Arc<LabState>> {
    Router::new()
        .route(
            "/drop-after/{drop_at}/{size}",
            get(resilience::serve_drop_after),
        )
        .route("/rate-limit/{size}", get(resilience::serve_rate_limited))
        .route("/expiring/{id}/{size}", get(resilience::serve_expiring))
        .route(
            "/expiring-token/{token}/{size}",
            get(resilience::serve_expiring_token),
        )
        .route(
            "/mutating-etag/{id}/{size}",
            get(resilience::serve_mutating_etag),
        )
        .route(
            "/transient-reset-once/{size}",
            get(resilience::serve_transient_reset_once),
        )
        .route(
            "/tail-straggler/{size}",
            get(resilience::serve_tail_straggler),
        )
}

fn pacing_routes() -> Router<Arc<LabState>> {
    Router::new()
        .route("/throttled/{size}", get(pacing::serve_throttled_file))
        .route(
            "/concurrency-capped/{max_streams}/{size}",
            get(pacing::serve_concurrency_capped),
        )
        .route(
            "/per-conn-cap/{bps}/{size}",
            get(pacing::serve_per_conn_cap),
        )
        .route(
            "/aggregate-cap/{bps}/{size}",
            get(pacing::serve_aggregate_cap),
        )
        .route(
            "/max-range-policed/{max_range_bytes}/{size}",
            get(pacing::serve_max_range_policed),
        )
}

fn security_routes() -> Router<Arc<LabState>> {
    Router::new()
        .route("/waf-ja4/{size}", get(security::serve_waf_ja4))
        .route("/browser-ja4/{id}/{size}", get(security::serve_browser_ja4))
        .route(
            "/single-use/{token}/{size}",
            get(security::serve_single_use),
        )
        .route(
            "/redirect/chain/{hops}/{size}",
            get(security::serve_redirect_chain),
        )
        .route("/redirect/loop", get(security::serve_redirect_loop))
        .route("/redirect/ssrf", get(security::serve_redirect_ssrf))
        .route(
            "/redirect/ssrf-metadata",
            get(security::serve_redirect_ssrf_metadata),
        )
        .route(
            "/redirect/cross-origin",
            get(security::serve_redirect_cross_origin),
        )
        .route("/filename/{mode}", get(security::serve_filename_mode))
        .route("/quota-captcha", get(security::serve_quota_captcha))
        .route("/clock-skew", get(security::serve_clock_skew))
        .route("/header-bomb", get(security::serve_header_bomb))
}

/// Builds the full Axum [`Router`] with all `35` standard and hostile HTTP test endpoints.
pub(crate) fn build_router(state: Arc<LabState>) -> Router {
    file_routes()
        .merge(resilience_routes())
        .merge(pacing_routes())
        .merge(security_routes())
        .with_state(state)
}
