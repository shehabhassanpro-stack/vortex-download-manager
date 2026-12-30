//! `HttpByteSource` implementing `probe_and_stream` (`16 MiB` RAM buffer for `0ms` effective start,
//! WAF JA4 / single-use token auto-fallback), strict RFC 9110 `If-Range`, SSRF + Cross-Origin
//! credential/header/`Referer` isolation (`C3-003`), transparent HTTP/2 `GOAWAY` failover (`C3-005`),
//! `TH-27` bounds (`C3-006`), and Keep-Alive `open_range`.

mod config;
mod hop;
pub(crate) mod request;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, Clock, IfRangeDirective};
use vortex_error::{ErrorCode, VortexError};

pub use config::HttpClientConfig;

use self::hop::TransferableProbeInput;
use self::request::{
    parse_probe_size_and_range, try_empty_416_probe, verify_open_range_content_range,
};
use crate::connector::TransportPool;
use crate::error_classify::{
    classify_handoff_fallback, classify_http_error_response, ensure_identity_encoding,
    read_bounded_error_bytes,
};
use crate::headers::extract_resume_validators;
use crate::resilience::{HostCircuitBreaker, WatchdogByteStream};
use crate::streams::HyperBodyStream;

/// Maximum HTTP redirect hops allowed before aborting (`§11.3` & `TH-14`).
pub(crate) const MAX_REDIRECT_HOPS: usize = 10;

/// Maximum HTTP response headers accepted per response (`TH-27` Header-Bomb defense).
pub(crate) const MAX_RESPONSE_HEADERS: usize = 100;

/// Production HTTP/1.1 & High-BDP HTTP/2 `ByteSource` adapter (`crates/vortex-net`).
#[derive(Debug, Clone)]
pub struct HttpByteSource {
    pub(super) pool: TransportPool,
    pub(super) breaker: HostCircuitBreaker,
    pub(super) cfg: HttpClientConfig,
    pub(super) clock: Arc<dyn Clock>,
}

impl HttpByteSource {
    /// Constructs a new [`HttpByteSource`].
    ///
    /// # Errors
    /// Returns `VTX-NET-003` if OS TLS verifier initialization fails.
    pub fn new(clock: Arc<dyn Clock>, cfg: HttpClientConfig) -> AppResult<Self> {
        let pool = TransportPool::new_with_options(
            cfg.connect_timeout,
            cfg.enable_http2,
            #[cfg(any(test, feature = "test-utils"))]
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

    /// Exposes the underlying [`TransportPool`] for Keep-Alive & Anti-DNS-Rebinding tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn transport_pool(&self) -> &TransportPool {
        &self.pool
    }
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
            let raw_body = read_bounded_error_bytes(body).await;
            self.pool.release_aborted(&origin, conn);
            return Err(classify_http_error_response(
                status,
                &headers,
                &raw_body,
                now_ms,
                req.trace_id,
            ));
        }
        if status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
            self.pool.release_aborted(&origin, conn);
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                req.trace_id,
                format!(
                    "Expected 200 OK or 206 Partial Content on probe, got HTTP {}",
                    status.as_u16()
                ),
            ));
        }

        ensure_identity_encoding(&headers, req.trace_id)?;
        let meta = parse_probe_size_and_range(status, &headers, &probe_range, req.trace_id)?;
        Ok(self.build_transferable_probe(TransferableProbeInput {
            final_url: &final_url,
            status,
            headers: &headers,
            body,
            conn,
            origin,
            meta,
            probe_cap,
            now_ms,
            trace_id: req.trace_id,
        }))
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
            let raw_body = read_bounded_error_bytes(body).await;
            self.pool.release_aborted(&origin, conn);
            return Err(classify_http_error_response(
                status,
                &headers,
                &raw_body,
                now_ms,
                req.trace_id,
            ));
        }

        if status != StatusCode::PARTIAL_CONTENT {
            self.pool.release_aborted(&origin, conn);
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                req.trace_id,
                format!(
                    "Expected 206 Partial Content for {range_hdr}, got HTTP {}",
                    status.as_u16()
                ),
            ));
        }

        ensure_identity_encoding(&headers, req.trace_id)?;
        let total_from_cr = verify_open_range_content_range(&headers, range, req.trace_id)?;
        let fresh_validators = extract_resume_validators(&headers, total_from_cr);
        req.validators.validate_on_resume(&fresh_validators)?;

        let initial_metrics = conn.metrics_probe().sample(now_ms);
        let live_stream = HyperBodyStream::new(
            body,
            (origin, conn, self.pool.clone()),
            Some(range.len()),
            Arc::clone(&self.clock),
            req.trace_id,
        );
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fmt::Write as _;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vortex_domain::{DownloadId, SystemClock};
    use vortex_error::TraceId;

    use super::*;

    #[tokio::test]
    async fn client_only_hyper_parse_classification_rejects_header_bomb_without_server_feature() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                let pad = "H".repeat(1024);
                for i in 0..90 {
                    let _ = write!(resp, "X-Bomb-{i:02}: {pad}\r\n");
                }
                resp.push_str("Content-Length: 2\r\nConnection: close\r\n\r\nOK");
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig::for_local_testing(),
        )
        .unwrap();
        let req = ResourceRequest::new(
            DownloadId::new(),
            format!("http://127.0.0.1:{}/bomb", addr.port()),
            TraceId::new(),
        );
        let err = client
            .probe_and_stream(&req)
            .await
            .expect_err("90 KiB header bomb must classify as NetMalformedResponse");
        assert_eq!(err.code(), ErrorCode::NetMalformedResponse);
        server.abort();
    }

    #[tokio::test]
    async fn probe_rejects_unexpected_204_status_and_handles_empty_416() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for response in [
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut req_buf = [0_u8; 512];
                    let _ = stream.read(&mut req_buf).await;
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            }
        });

        let client = HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig::for_local_testing(),
        )
        .unwrap();

        let req_204 = ResourceRequest::new(
            DownloadId::new(),
            format!("http://127.0.0.1:{}/no-content", addr.port()),
            TraceId::new(),
        );
        assert_eq!(
            client.probe_and_stream(&req_204).await.unwrap_err().code(),
            ErrorCode::NetMalformedResponse
        );

        let req_empty = ResourceRequest::new(
            DownloadId::new(),
            format!("http://127.0.0.1:{}/empty", addr.port()),
            TraceId::new(),
        );
        let outcome = client.probe_and_stream(&req_empty).await.unwrap();
        assert!(matches!(
            outcome,
            ProbeOutcome::Transferable { ref info, .. } if info.total_size == Some(0) && info.supports_range
        ));
        server.abort();
    }
}
