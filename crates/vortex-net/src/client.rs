//! `HttpByteSource` implementing `probe_and_stream` (`16 MiB` RAM buffer for `0ms` effective start,
//! WAF JA4 / single-use token auto-fallback), strict RFC 9110 `If-Range`, SSRF + Cross-Origin
//! credential stripping, transparent HTTP/2 `GOAWAY` failover (`C3-005`), and Keep-Alive `open_range`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::header::LOCATION;
use http::{HeaderMap, StatusCode};
use hyper::body::Incoming;
use url::Url;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest,
    TransportMetrics,
};
use vortex_domain::{ByteRange, Clock, FilenameSanitizer, IfRangeDirective};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::client_request::{
    build_http_request, drain_redirect_body, origin_key_from_url, parse_probe_size_and_range,
    try_empty_416_probe, validate_response_header_bounds, verify_open_range_content_range,
};
use crate::connector::{ActiveHttpConn, OriginKey, TransportPool};
use crate::digest::extract_server_checksum;
use crate::error_classify::{
    classify_handoff_fallback, clean_mime, ensure_identity_encoding, map_http_status_error,
    read_bounded_error_snippet,
};
use crate::headers::{
    extract_resume_validators, is_same_origin, parse_disposition_raw_and_sanitized,
};
use crate::resilience::{
    DEFAULT_CIRCUIT_FAILURE_THRESHOLD, DEFAULT_CIRCUIT_OPEN_MS, HostCircuitBreaker,
    WatchdogByteStream,
};
use crate::streams::{HyperBodyStream, spawn_probe_ram_pump};

/// Maximum HTTP redirect hops allowed before aborting (`§11.3` & `TH-14`).
pub const MAX_REDIRECT_HOPS: usize = 10;

/// Maximum HTTP response headers accepted per response (`TH-27` Header-Bomb defense).
pub const MAX_RESPONSE_HEADERS: usize = 100;

/// Maximum transparent retries when a reused pooled H2/H1 connection fails (`GOAWAY` / stale peer — `C3-005`).
const MAX_POOLED_FAILOVER_RETRIES: usize = 2;

/// Configuration options for [`HttpByteSource`].
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct HttpClientConfig {
    /// TCP + TLS handshake timeout (`default 10s`).
    pub connect_timeout: Duration,
    /// Stall watchdog per-chunk idle timeout (`default 30s` — `§30.2`).
    pub idle_read_timeout: Duration,
    /// Consecutive transient failures before opening host circuit (`default 5`).
    pub circuit_failure_threshold: u32,
    /// Circuit open cooldown (`default 15s`).
    pub circuit_open_cooldown_ms: u64,
    /// Allow direct dials to private/loopback networks (`false` by default — `TH-26` SSRF defense!).
    pub allow_private_network: bool,
    /// Enable High-BDP `HTTP/2` (`ALPN: ["h2", "http/1.1"]`, `16/64 MiB` windows — `P1.7-T04`).
    pub enable_http2: bool,
    /// Test-only cleartext HTTP/2 prior knowledge for local `tools/test-lab` H2 tests (always `false` in production!).
    pub http2_prior_knowledge_for_test: bool,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            idle_read_timeout: Duration::from_secs(30),
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_open_cooldown_ms: DEFAULT_CIRCUIT_OPEN_MS,
            allow_private_network: false,
            enable_http2: true,
            http2_prior_knowledge_for_test: false,
        }
    }
}

impl HttpClientConfig {
    /// Configuration for local `tools/test-lab` (`127.0.0.1`) integration tests; cross-origin
    /// SSRF redirects and public-to-private DNS rebinding remain strictly blocked (`TH-04` / `TH-26`)!
    #[must_use]
    pub fn for_local_testing() -> Self {
        Self {
            allow_private_network: true,
            ..Self::default()
        }
    }

    /// Configuration for local `tools/test-lab` cleartext HTTP/2 (`h2c`) integration tests (`P1.7-T04`).
    #[must_use]
    pub fn for_local_h2_testing() -> Self {
        Self {
            allow_private_network: true,
            enable_http2: true,
            http2_prior_knowledge_for_test: true,
            ..Self::default()
        }
    }
}

/// Production HTTP/1.1 & High-BDP HTTP/2 `ByteSource` adapter (`crates/vortex-net`).
#[derive(Debug, Clone)]
pub struct HttpByteSource {
    pool: TransportPool,
    breaker: HostCircuitBreaker,
    cfg: HttpClientConfig,
    clock: Arc<dyn Clock>,
}

type ExecutedResponse = (
    Url,
    StatusCode,
    HeaderMap,
    Incoming,
    ActiveHttpConn,
    OriginKey,
);

impl HttpByteSource {
    /// Constructs a new [`HttpByteSource`].
    ///
    /// # Errors
    /// Returns `VTX-NET-003` if OS TLS verifier initialization fails.
    pub fn new(clock: Arc<dyn Clock>, cfg: HttpClientConfig) -> AppResult<Self> {
        let pool = TransportPool::new_with_options(
            cfg.connect_timeout,
            cfg.enable_http2,
            cfg.http2_prior_knowledge_for_test,
        )?;
        let breaker = HostCircuitBreaker::new(
            Arc::clone(&clock),
            cfg.circuit_failure_threshold,
            cfg.circuit_open_cooldown_ms,
        );
        Ok(Self {
            pool,
            breaker,
            cfg,
            clock,
        })
    }

    /// Exposes the underlying [`TransportPool`] (e.g., to inspect Keep-Alive reuse metrics).
    #[must_use]
    pub const fn transport_pool(&self) -> &TransportPool {
        &self.pool
    }

    /// Exposes the per-host [`HostCircuitBreaker`].
    #[must_use]
    pub const fn circuit_breaker(&self) -> &HostCircuitBreaker {
        &self.breaker
    }

    async fn execute_with_redirects(
        &self,
        req: &ResourceRequest,
        range_header: &str,
        if_range_header: Option<&str>,
    ) -> AppResult<ExecutedResponse> {
        let initial_url = FilenameSanitizer::validate_download_url(&req.url)?;
        let mut current_url = initial_url.clone();
        let mut send_credentials = true;

        for hop in 0..=MAX_REDIRECT_HOPS {
            if hop == MAX_REDIRECT_HOPS {
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    req.trace_id,
                    format!("Exceeded maximum HTTP redirect limit ({MAX_REDIRECT_HOPS})"),
                ));
            }

            let origin = origin_key_from_url(&current_url, req.trace_id)?;
            self.breaker.check_permitted(&origin.host, req.trace_id)?;
            let crossed_origin = !is_same_origin(&initial_url, &current_url);
            let enforce_ssrf_public =
                (crossed_origin || !self.cfg.allow_private_network) && !req.allow_private_redirect;

            let (resp, conn) = self
                .send_with_pooled_failover(
                    &current_url,
                    &origin,
                    req,
                    send_credentials,
                    enforce_ssrf_public,
                    range_header,
                    if_range_header,
                )
                .await?;

            let (parts, body) = resp.into_parts();
            if let Err(err) = validate_response_header_bounds(&parts.headers, req.trace_id) {
                self.pool.release_aborted(&origin, conn);
                return Err(err);
            }

            if parts.status.is_redirection() {
                current_url = self
                    .follow_redirect_hop(
                        &current_url,
                        parts.status,
                        &parts.headers,
                        body,
                        conn,
                        origin,
                        &mut send_credentials,
                        req.trace_id,
                    )
                    .await?;
                continue;
            }

            self.record_breaker_outcome(&origin.host, parts.status, req.trace_id);
            return Ok((current_url, parts.status, parts.headers, body, conn, origin));
        }

        Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            req.trace_id,
            "Redirect loop exhausted",
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_with_pooled_failover(
        &self,
        url: &Url,
        origin: &OriginKey,
        req: &ResourceRequest,
        send_credentials: bool,
        enforce_ssrf_public: bool,
        range_header: &str,
        if_range_header: Option<&str>,
    ) -> AppResult<(http::Response<Incoming>, ActiveHttpConn)> {
        for attempt in 0..=MAX_POOLED_FAILOVER_RETRIES {
            let mut conn = self
                .checkout_or_record_failure(origin, enforce_ssrf_public, req.trace_id)
                .await?;
            let is_reused = conn.is_reused();
            let is_http2 = matches!(conn, ActiveHttpConn::Http2(_));
            let http_req = build_http_request(
                url,
                origin,
                req,
                send_credentials,
                range_header,
                if_range_header,
                is_http2,
                req.trace_id,
            )?;

            match tokio::time::timeout(self.cfg.idle_read_timeout, conn.send_request(http_req))
                .await
            {
                Ok(Ok(resp)) => return Ok((resp, conn)),
                Ok(Err(hyper_err)) => {
                    self.pool.evict_failed_conn(origin, conn);
                    let is_parse = is_hyper_parse_error(&hyper_err);
                    if is_reused && !is_parse && attempt < MAX_POOLED_FAILOVER_RETRIES {
                        continue;
                    }
                    return Err(self.map_send_error(origin, &hyper_err, is_parse, req.trace_id));
                }
                Err(_) => {
                    self.pool.evict_failed_conn(origin, conn);
                    let _ = self
                        .breaker
                        .record_transient_failure(&origin.host, req.trace_id);
                    return Err(VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        req.trace_id,
                        "Timed out awaiting HTTP response headers",
                    ));
                }
            }
        }

        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            req.trace_id,
            "Pooled HTTP failover retries exhausted",
        ))
    }

    async fn checkout_or_record_failure(
        &self,
        origin: &OriginKey,
        enforce_ssrf_public: bool,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        self.pool
            .checkout_or_connect(origin, enforce_ssrf_public, trace_id)
            .await
            .inspect_err(|err| {
                if err.as_api_error().recoverability().is_retryable() {
                    let _ = self
                        .breaker
                        .record_transient_failure(&origin.host, trace_id);
                }
            })
    }

    fn map_send_error(
        &self,
        origin: &OriginKey,
        hyper_err: &hyper::Error,
        is_parse: bool,
        trace_id: TraceId,
    ) -> VortexError {
        if is_parse {
            return VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "HTTP response violated parser or header count/size bounds (TH-27): {hyper_err}"
                ),
            );
        }
        let _ = self
            .breaker
            .record_transient_failure(&origin.host, trace_id);
        VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("HTTP request failed: {hyper_err}"),
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn follow_redirect_hop(
        &self,
        current_url: &Url,
        status: StatusCode,
        headers: &HeaderMap,
        body: Incoming,
        conn: ActiveHttpConn,
        origin: OriginKey,
        send_credentials: &mut bool,
        trace_id: TraceId,
    ) -> AppResult<Url> {
        let Some(loc_raw) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) else {
            self.pool.release_aborted(&origin, conn);
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Redirect {status} missing Location header"),
            ));
        };

        let next_url = current_url.join(loc_raw.trim()).map_err(|e| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Invalid redirect Location URL: {e}"),
            )
        })?;
        let _ = FilenameSanitizer::validate_download_url(next_url.as_str())?;

        if !is_same_origin(current_url, &next_url) {
            if *send_credentials {
                tracing::debug!(
                    trace_id = %trace_id,
                    from = %RedactedUrl::parse(current_url.as_str()),
                    to = %RedactedUrl::parse(next_url.as_str()),
                    "Cross-origin redirect detected; stripping Cookie and Authorization headers"
                );
            }
            *send_credentials = false;
        }

        if drain_redirect_body(body).await {
            self.pool.checkin(origin, conn);
        } else {
            self.pool.release_aborted(&origin, conn);
        }
        Ok(next_url)
    }

    fn record_breaker_outcome(&self, host: &str, status: StatusCode, trace_id: TraceId) {
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            let _ = self.breaker.record_transient_failure(host, trace_id);
        } else {
            self.breaker.record_success(host);
        }
    }
}

fn is_hyper_parse_error(err: &hyper::Error) -> bool {
    err.is_parse() || err.is_parse_too_large() || err.is_parse_status()
}

#[async_trait]
impl ByteSource for HttpByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let probe_cap = req
            .max_chunk_lease_bytes
            .map(vortex_domain::effective_lease_ceiling);
        let probe_range = probe_cap.map_or_else(
            || "bytes=0-".to_owned(),
            |cap| format!("bytes=0-{}", cap.saturating_sub(1)),
        );
        let (final_url, status, headers, body, conn, origin) =
            self.execute_with_redirects(req, &probe_range, None).await?;
        let now_ms = self.clock.now_unix_ms();

        if req.is_browser_handoff
            && let Some(fallback) = classify_handoff_fallback(status, &headers)
        {
            self.pool.release_aborted(&origin, conn);
            return Ok(fallback);
        }

        if let Some(empty_outcome) =
            try_empty_416_probe(&final_url, status, &headers, &conn, now_ms, req.trace_id)
        {
            self.pool.checkin(origin, conn);
            return Ok(empty_outcome);
        }

        if !status.is_success() {
            let snippet = read_bounded_error_snippet(body).await;
            self.pool.release_aborted(&origin, conn);
            return Err(map_http_status_error(
                status,
                &headers,
                &snippet,
                now_ms,
                req.trace_id,
            ));
        }

        ensure_identity_encoding(&headers, req.trace_id)?;
        let meta = parse_probe_size_and_range(status, &headers, &probe_range, req.trace_id)?;

        let initial_metrics = conn.metrics_probe().sample(now_ms);
        let (raw_suggested_filename, suggested_filename) =
            parse_disposition_raw_and_sanitized(&headers);
        let buffered_stream = spawn_probe_ram_pump(
            body,
            conn,
            origin,
            self.pool.clone(),
            Arc::clone(&self.clock),
            meta.probe_body_len,
            self.cfg.idle_read_timeout,
            req.trace_id,
        );
        if meta.supports_range
            && let Some(cap) = probe_cap
            && meta.probe_body_len.is_none_or(|len| len > cap)
        {
            buffered_stream.set_stop_offset(cap);
        }

        let info = ResourceInfo {
            final_url: final_url.to_string(),
            total_size: meta.total_size,
            supports_range: meta.supports_range,
            mime_type: clean_mime(&headers),
            suggested_filename,
            raw_suggested_filename,
            validators: extract_resume_validators(&headers, meta.total_size),
            server_checksum: extract_server_checksum(&headers, status, meta.parsed_cr),
            transport_metrics: initial_metrics,
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(buffered_stream),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let range_hdr = range.to_http_range_header();
        let directive = req.validators.select_if_range();
        let if_range_str = match &directive {
            IfRangeDirective::SendHeader(val) => Some(val.as_str()),
            IfRangeDirective::ManualValidate206 => None,
        };

        let (_, status, headers, body, conn, origin) = self
            .execute_with_redirects(req, &range_hdr, if_range_str)
            .await?;
        let now_ms = self.clock.now_unix_ms();

        if status == StatusCode::OK {
            self.pool.release_aborted(&origin, conn);
            if matches!(directive, IfRangeDirective::SendHeader(_)) {
                let fresh = extract_resume_validators(&headers, None);
                req.validators.validate_on_resume(&fresh)?;
            }
            return Err(VortexError::coded(
                ErrorCode::ResRangeUnsupported,
                req.trace_id,
                format!("Server returned 200 OK instead of 206 Partial Content for {range_hdr}"),
            ));
        }

        if !status.is_success() {
            let snippet = read_bounded_error_snippet(body).await;
            self.pool.release_aborted(&origin, conn);
            return Err(map_http_status_error(
                status,
                &headers,
                &snippet,
                now_ms,
                req.trace_id,
            ));
        }

        ensure_identity_encoding(&headers, req.trace_id)?;
        let total_from_cr = verify_open_range_content_range(&headers, range, req.trace_id)?;
        let fresh_validators = extract_resume_validators(&headers, total_from_cr);
        req.validators.validate_on_resume(&fresh_validators)?;

        let initial_metrics = conn.metrics_probe().sample(now_ms);
        let live_stream = HyperBodyStream {
            body: Some(body),
            conn: Some((origin, conn, self.pool.clone())),
            expected_remaining: Some(range.len()),
            clock: Arc::clone(&self.clock),
            trace_id: req.trace_id,
        };
        let guarded =
            WatchdogByteStream::new(live_stream, self.cfg.idle_read_timeout, req.trace_id);
        Ok((Box::new(guarded), initial_metrics))
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.pool.quarantine_ip(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, _ttl: Duration) {
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            self.pool.quarantine_ip(ip);
        }
    }
}
