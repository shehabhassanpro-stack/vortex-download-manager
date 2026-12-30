//! Redirect-loop driver, pooled `GOAWAY`/stale-socket failover, and probe stream assembly
//! (`C3-003`, `C3-005`, `C3-007`, `C3-016`).

use std::sync::Arc;

use http::{HeaderMap, StatusCode};
use hyper::body::Incoming;
use url::Url;
use vortex_application::{AppResult, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest};
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::request::{
    ProbeRangeMeta, RequestBuildOptions, breaker_origin_key, build_http_request,
    drain_redirect_body, origin_key_from_url, validate_response_header_bounds,
};
use super::{HttpByteSource, MAX_REDIRECT_HOPS};
use crate::connector::{ActiveHttpConn, OriginKey};
use crate::digest::extract_server_checksum;
use crate::error_classify::clean_mime;
use crate::headers::{extract_resume_validators, parse_disposition_raw_and_sanitized};
use crate::probe_pump::{ProbePumpInit, spawn_probe_ram_pump};
use crate::redirect_policy::{RedirectSessionState, RedirectStatusClass, classify_redirect_status};
use crate::resilience::HostCircuitBreaker;

/// Maximum transparent retries when a reused pooled H2/H1 connection fails (`GOAWAY` / stale peer — `C3-005`).
const MAX_POOLED_FAILOVER_RETRIES: usize = 2;

pub(super) type ExecutedResponse = (
    Url,
    StatusCode,
    HeaderMap,
    Incoming,
    ActiveHttpConn,
    OriginKey,
);

/// Cancel-safe RAII guard ensuring an abandoned `HalfOpen` trial slot is always released (`C3-010`).
struct BreakerTrialGuard<'a> {
    breaker: &'a HostCircuitBreaker,
    origin_key: String,
    settled: bool,
}

impl Drop for BreakerTrialGuard<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.breaker.release_half_open_trial(&self.origin_key);
        }
    }
}

struct HopSendInput<'a> {
    session: &'a RedirectSessionState,
    origin: &'a OriginKey,
    breaker_key: &'a str,
    req: &'a ResourceRequest,
    enforce_ssrf_public: bool,
    range_header: &'a str,
    if_range_header: Option<&'a str>,
}

struct RedirectHopPayload {
    status: StatusCode,
    headers: HeaderMap,
    body: Incoming,
    conn: ActiveHttpConn,
    origin: OriginKey,
}

pub(super) struct TransferableProbeInput<'a> {
    pub final_url: &'a Url,
    pub status: StatusCode,
    pub headers: &'a HeaderMap,
    pub body: Incoming,
    pub conn: ActiveHttpConn,
    pub origin: OriginKey,
    pub meta: ProbeRangeMeta,
    pub probe_cap: Option<u64>,
    pub now_ms: i64,
    pub trace_id: TraceId,
}

impl HttpByteSource {
    pub(super) async fn execute_with_redirects(
        &self,
        req: &ResourceRequest,
        range_header: &str,
        if_range_header: Option<&str>,
    ) -> AppResult<ExecutedResponse> {
        let mut session = RedirectSessionState::try_new(req, req.trace_id)?;

        for hop in 0..=MAX_REDIRECT_HOPS {
            let (parts, body, conn, origin) = self
                .execute_single_hop(&session, req, range_header, if_range_header)
                .await?;

            match classify_redirect_status(parts.status) {
                RedirectStatusClass::RejectProxy305 => {
                    self.pool.release_aborted(&origin, conn);
                    return Err(VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        req.trace_id,
                        "Blocked HTTP 305 Use Proxy redirect (INV-NET-03)",
                    ));
                }
                RedirectStatusClass::FollowRedirect => {
                    if hop == MAX_REDIRECT_HOPS {
                        self.pool.release_aborted(&origin, conn);
                        return Err(VortexError::coded(
                            ErrorCode::NetMalformedResponse,
                            req.trace_id,
                            format!("Exceeded maximum HTTP redirect limit ({MAX_REDIRECT_HOPS})"),
                        ));
                    }
                    let payload = RedirectHopPayload {
                        status: parts.status,
                        headers: parts.headers,
                        body,
                        conn,
                        origin,
                    };
                    self.follow_redirect_hop(&mut session, payload, req.trace_id)
                        .await?;
                }
                RedirectStatusClass::NotARedirect => {
                    return Ok((
                        session.current_url().clone(),
                        parts.status,
                        parts.headers,
                        body,
                        conn,
                        origin,
                    ));
                }
            }
        }

        Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            req.trace_id,
            "Redirect loop exhausted",
        ))
    }

    async fn execute_single_hop(
        &self,
        session: &RedirectSessionState,
        req: &ResourceRequest,
        range_header: &str,
        if_range_header: Option<&str>,
    ) -> AppResult<(http::response::Parts, Incoming, ActiveHttpConn, OriginKey)> {
        let origin = origin_key_from_url(session.current_url(), req.trace_id)?;
        let breaker_key = breaker_origin_key(&origin);
        self.breaker.check_permitted(&breaker_key, req.trace_id)?;
        let mut trial_guard = BreakerTrialGuard {
            breaker: &self.breaker,
            origin_key: breaker_key.clone(),
            settled: false,
        };

        let enforce_ssrf_public = (session.has_crossed_origin() || !self.cfg.allow_private_network)
            && !req.allow_private_redirect;

        let input = HopSendInput {
            session,
            origin: &origin,
            breaker_key: &breaker_key,
            req,
            enforce_ssrf_public,
            range_header,
            if_range_header,
        };
        let (resp, conn) = self.send_with_pooled_failover(&input).await?;

        let (parts, body) = resp.into_parts();
        if let Err(err) = validate_response_header_bounds(&parts.headers, req.trace_id) {
            self.pool.release_aborted(&origin, conn);
            return Err(err);
        }

        let _ = self
            .breaker
            .record_http_status(&breaker_key, parts.status, req.trace_id);
        trial_guard.settled = true;
        Ok((parts, body, conn, origin))
    }

    async fn send_with_pooled_failover(
        &self,
        input: &HopSendInput<'_>,
    ) -> AppResult<(http::Response<Incoming>, ActiveHttpConn)> {
        for attempt in 0..=MAX_POOLED_FAILOVER_RETRIES {
            let mut conn = self
                .checkout_or_record_failure(
                    input.origin,
                    input.breaker_key,
                    input.enforce_ssrf_public,
                    input.req.trace_id,
                )
                .await?;
            let is_reused = conn.is_reused();
            let is_http2 = matches!(conn, ActiveHttpConn::Http2(_));
            let http_req = build_http_request(
                input.session,
                input.origin,
                input.req,
                RequestBuildOptions {
                    range_header: input.range_header,
                    if_range_header: input.if_range_header,
                    is_http2,
                },
                input.req.trace_id,
            )?;

            match tokio::time::timeout(self.cfg.idle_read_timeout, conn.send_request(http_req))
                .await
            {
                Ok(Ok(resp)) => return Ok((resp, conn)),
                Ok(Err(hyper_err)) => {
                    self.pool.evict_failed_conn(input.origin, conn);
                    let is_parse = is_hyper_parse_error(&hyper_err);
                    if is_reused && !is_parse && attempt < MAX_POOLED_FAILOVER_RETRIES {
                        continue;
                    }
                    return Err(self.map_send_error(
                        input.breaker_key,
                        &hyper_err,
                        is_parse,
                        input.req.trace_id,
                    ));
                }
                Err(_) => {
                    self.pool.evict_failed_conn(input.origin, conn);
                    let _ = self
                        .breaker
                        .record_transient_failure(input.breaker_key, input.req.trace_id);
                    return Err(VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        input.req.trace_id,
                        "Timed out awaiting HTTP response headers",
                    ));
                }
            }
        }

        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            input.req.trace_id,
            "Pooled HTTP failover retries exhausted",
        ))
    }

    async fn checkout_or_record_failure(
        &self,
        origin: &OriginKey,
        breaker_key: &str,
        enforce_ssrf_public: bool,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        self.pool
            .checkout_or_connect(origin, enforce_ssrf_public, trace_id)
            .await
            .inspect_err(|err| {
                if err.as_api_error().recoverability().is_retryable() {
                    let _ = self.breaker.record_transient_failure(breaker_key, trace_id);
                }
            })
    }

    fn map_send_error(
        &self,
        breaker_key: &str,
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
        let _ = self.breaker.record_transient_failure(breaker_key, trace_id);
        VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("HTTP request failed: {hyper_err}"),
        )
    }

    async fn follow_redirect_hop(
        &self,
        session: &mut RedirectSessionState,
        payload: RedirectHopPayload,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Err(err) = session.advance_redirect(payload.status, &payload.headers, trace_id) {
            self.pool.release_aborted(&payload.origin, payload.conn);
            return Err(err);
        }
        if drain_redirect_body(payload.body).await {
            self.pool.checkin(payload.origin, payload.conn);
        } else {
            self.pool.release_aborted(&payload.origin, payload.conn);
        }
        Ok(())
    }

    pub(super) fn build_transferable_probe(
        &self,
        input: TransferableProbeInput<'_>,
    ) -> ProbeOutcome {
        let initial_metrics = input.conn.metrics_probe().sample(input.now_ms);
        let (raw_suggested_filename, suggested_filename) =
            parse_disposition_raw_and_sanitized(input.headers);
        let buffered_stream = spawn_probe_ram_pump(ProbePumpInit {
            body: input.body,
            conn: input.conn,
            origin: input.origin,
            pool: self.pool.clone(),
            clock: Arc::clone(&self.clock),
            expected_total_size: input.meta.probe_body_len,
            idle_timeout: self.cfg.idle_read_timeout,
            trace_id: input.trace_id,
        });
        if let Some(cap) = input.probe_cap
            && input.meta.probe_body_len.is_none_or(|len| len > cap)
        {
            buffered_stream.set_stop_offset(cap);
        }

        let info = ResourceInfo {
            final_url: input.final_url.to_string(),
            total_size: input.meta.total_size,
            supports_range: input.meta.supports_range,
            mime_type: clean_mime(input.headers),
            suggested_filename,
            raw_suggested_filename,
            validators: extract_resume_validators(input.headers, input.meta.total_size),
            server_checksum: extract_server_checksum(
                input.headers,
                input.status,
                input.meta.parsed_cr,
            ),
            transport_metrics: initial_metrics,
        };
        ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(buffered_stream),
        }
    }
}

fn is_hyper_parse_error(err: &hyper::Error) -> bool {
    // `hyper::Error::is_parse()` matches all `Kind::Parse(_)` variants (including
    // `Parse::TooLarge` and `Parse::UriTooLong`) without requiring `hyper/server`.
    err.is_parse() || err.is_parse_status()
}
