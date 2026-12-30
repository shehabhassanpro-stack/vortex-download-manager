//! Cold TCP/TLS/HTTP/1.1/HTTP/2 dialing, TLS-failure edge-IP quarantine failover (`C3-015`),
//! `TrackedTcpStream` socket wrapping (`C3-002`), and OS DNS/TLS client configuration.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use hickory_resolver::TokioResolver;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::happy_eyeballs::race_happy_eyeballs_v2;
use super::{
    ActiveHttpConn, HTTP1_READ_BUF_BYTES, MAX_HTTP1_HEADER_BUF_BYTES, PoolKey, PooledHttp1Conn,
    TransportPool,
};
use crate::client::MAX_RESPONSE_HEADERS;
use crate::metrics::{SocketMetricsProbe, TrackedTcpStream};

/// Maximum TLS failover attempts across distinct resolved CDN edge IPs (`C3-015`).
const MAX_TLS_FAILOVER_ATTEMPTS: usize = 2;

enum TlsAttemptOutcome {
    Connected(ActiveHttpConn),
    FailedEdge { peer_ip: IpAddr, err: VortexError },
}

impl TransportPool {
    pub(super) async fn dial_fresh(
        &self,
        pool_key: &PoolKey,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        let ips = self
            .resolve_host_ips(&pool_key.origin.host, pool_key.enforce_public_ip, trace_id)
            .await?;

        if pool_key.origin.scheme == "https" {
            return self
                .dial_https_with_tls_failover(pool_key, ips, trace_id)
                .await;
        }

        let t0 = Instant::now();
        let (peer_ip, tcp_stream) = race_happy_eyeballs_v2(
            &ips,
            pool_key.origin.port,
            self.connect_timeout,
            trace_id,
            |bad_ip| self.quarantine_ip(bad_ip),
        )
        .await?;
        let connect_rtt_us = u64::try_from(t0.elapsed().as_micros()).ok();
        let min_filter = self.min_filter_for_host(&pool_key.origin.host);
        let (tracked_tcp, metrics_probe) =
            TrackedTcpStream::new(tcp_stream, false, false, min_filter, connect_rtt_us);

        #[cfg(any(test, feature = "test-utils"))]
        if self.enable_http2 && self.http2_prior_knowledge_for_test {
            let h2_conn = self
                .h2_pool
                .handshake_and_register(
                    pool_key,
                    TokioIo::new(tracked_tcp),
                    metrics_probe.with_http2(true),
                    peer_ip,
                    MAX_HTTP1_HEADER_BUF_BYTES,
                    trace_id,
                )
                .await?;
            return Ok(ActiveHttpConn::Http2(h2_conn));
        }

        handshake_http1(
            TokioIo::new(tracked_tcp),
            metrics_probe,
            peer_ip,
            pool_key.enforce_public_ip,
            trace_id,
        )
        .await
    }

    async fn dial_https_with_tls_failover(
        &self,
        pool_key: &PoolKey,
        mut candidates: Vec<IpAddr>,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        let sni_host = pool_key
            .origin
            .host
            .trim()
            .trim_matches(['[', ']'])
            .to_owned();
        let mut last_err: Option<VortexError> = None;

        for _ in 0..MAX_TLS_FAILOVER_ATTEMPTS {
            if candidates.is_empty() {
                break;
            }
            match self
                .try_single_tls_attempt(pool_key, &candidates, &sni_host, trace_id)
                .await?
            {
                TlsAttemptOutcome::Connected(conn) => return Ok(conn),
                TlsAttemptOutcome::FailedEdge { peer_ip, err } => {
                    self.quarantine_tls_failed_ip(peer_ip);
                    candidates.retain(|&ip| ip != peer_ip);
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                "TLS handshake failed across all candidate IPs",
            )
        }))
    }

    async fn try_single_tls_attempt(
        &self,
        pool_key: &PoolKey,
        candidates: &[IpAddr],
        sni_host: &str,
        trace_id: TraceId,
    ) -> AppResult<TlsAttemptOutcome> {
        let t0 = Instant::now();
        let (peer_ip, tcp_stream) = race_happy_eyeballs_v2(
            candidates,
            pool_key.origin.port,
            self.connect_timeout,
            trace_id,
            |bad_ip| self.quarantine_ip(bad_ip),
        )
        .await?;
        let connect_rtt_us = u64::try_from(t0.elapsed().as_micros()).ok();
        let min_filter = self.min_filter_for_host(&pool_key.origin.host);
        let (tracked_tcp, metrics_probe) =
            TrackedTcpStream::new(tcp_stream, false, false, min_filter, connect_rtt_us);

        let server_name = ServerName::try_from(sni_host.to_owned()).map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("Invalid TLS SNI host `{}`: {e}", pool_key.origin.host),
            )
        })?;

        match tokio::time::timeout(
            self.connect_timeout,
            self.tls_connector.connect(server_name, tracked_tcp),
        )
        .await
        {
            Ok(Ok(tls_stream)) => {
                let conn = self
                    .finish_https_handshake(pool_key, tls_stream, metrics_probe, peer_ip, trace_id)
                    .await?;
                Ok(TlsAttemptOutcome::Connected(conn))
            }
            Ok(Err(tls_err)) => Ok(TlsAttemptOutcome::FailedEdge {
                peer_ip,
                err: VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    trace_id,
                    format!("TLS handshake/certificate verification failed: {tls_err}"),
                ),
            }),
            Err(_) => Ok(TlsAttemptOutcome::FailedEdge {
                peer_ip,
                err: VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "TLS handshake timed out",
                ),
            }),
        }
    }

    async fn finish_https_handshake(
        &self,
        pool_key: &PoolKey,
        tls_stream: tokio_rustls::client::TlsStream<TrackedTcpStream>,
        metrics_probe: SocketMetricsProbe,
        peer_ip: IpAddr,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        let negotiated_h2 = self.enable_http2
            && tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|p| p == b"h2");

        if negotiated_h2 {
            let h2_conn = self
                .h2_pool
                .handshake_and_register(
                    pool_key,
                    TokioIo::new(tls_stream),
                    metrics_probe.with_http2(true),
                    peer_ip,
                    MAX_HTTP1_HEADER_BUF_BYTES,
                    trace_id,
                )
                .await?;
            return Ok(ActiveHttpConn::Http2(h2_conn));
        }

        if self.enable_http2 {
            self.h2_pool.mark_h1_only(pool_key);
        }
        handshake_http1(
            TokioIo::new(tls_stream),
            metrics_probe,
            peer_ip,
            pool_key.enforce_public_ip,
            trace_id,
        )
        .await
    }
}

pub(super) fn build_tokio_resolver() -> AppResult<TokioResolver> {
    let builder = TokioResolver::builder_tokio().map_err(|e| {
        VortexError::coded(
            ErrorCode::NetDnsFailure,
            TraceId::new(),
            format!("DNS system config init error: {e}"),
        )
    })?;
    builder.build().map_err(|e| {
        VortexError::coded(
            ErrorCode::NetDnsFailure,
            TraceId::new(),
            format!("DNS resolver build error: {e}"),
        )
    })
}

pub(super) fn build_tls_client_config(enable_http2: bool) -> AppResult<ClientConfig> {
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg: ClientConfig = ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                TraceId::new(),
                format!("TLS protocol config error: {e}"),
            )
        })?
        .with_platform_verifier()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                TraceId::new(),
                format!("Platform TLS certificate verifier init error: {e}"),
            )
        })?
        .with_no_client_auth();

    tls_cfg.alpn_protocols = if enable_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    tls_cfg.resumption = Resumption::in_memory_sessions(256);
    Ok(tls_cfg)
}

async fn handshake_http1<T>(
    io: TokioIo<T>,
    metrics_probe: SocketMetricsProbe,
    peer_ip: IpAddr,
    enforce_public_ip: bool,
    trace_id: TraceId,
) -> AppResult<ActiveHttpConn>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = http1::Builder::new()
        .preserve_header_case(true)
        .max_header_size(MAX_HTTP1_HEADER_BUF_BYTES)
        .max_headers(MAX_RESPONSE_HEADERS)
        .max_buf_size(HTTP1_READ_BUF_BYTES)
        .handshake(io)
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("HTTP/1.1 handshake failed: {e}"),
            )
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(ActiveHttpConn::Http1(PooledHttp1Conn {
        sender,
        metrics_probe,
        peer_ip,
        enforce_public_ip,
        reused: false,
    }))
}
