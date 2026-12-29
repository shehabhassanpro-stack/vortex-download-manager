//! Cleartext HTTP/2 (`h2c`) and optional TLS+ALPN `h2` high-BDP server with `JoinSet` drain (`C5-022`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::Method;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::range::{attach_sanitized_filename, parse_query};
use crate::routes::security::serve_header_bomb;
use crate::state::{AtomicCounterGuard, LabState};
use crate::streaming::{PacingMode, RangeResponseSpec, StreamFault, make_range_response};

/// Graceful `JoinSet` connection drain timeout before aborting remaining H2 tasks (`BP05 §2.4.3`).
pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Test-only loopback Root CA DER (`127.0.0.1` / `localhost`, Ed25519, valid 2025-2099).
const H2_TEST_CA_DER_B64: &str = "MIIBLDCB36ADAgECAgVWVFgAATAFBgMrZXAwKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWwgVGVzdCBSb290IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIwOTkxMjMxMDAwMDAwWjApMScwJQYDVQQDDB5Wb3J0ZXggRlRQUyBMb2NhbCBUZXN0IFJvb3QgQ0EwKjAFBgMrZXADIQDW0qmmYuTaQb0lHB0mA9JeVAINRMU1rweuMACCXPHQa6MmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwBQYDK2VwA0EACQ35g2r/IHM5e1mwN82ROkypuhnD07kXwhf3XRHxtSEjjGfthEfqRloXJZ5oTJU1roFFIZ/4XFs7uwndwlNZAA==";

/// Test-only loopback leaf certificate DER (`SAN: 127.0.0.1, localhost`).
const H2_TEST_LEAF_DER_B64: &str = "MIIBQjCB9aADAgECAgVWVFgAAjAFBgMrZXAwKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWwgVGVzdCBSb290IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIwOTkxMjMxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQAdVv135XxDing42z707Qv22AJB0H37TORHngwH4U5VF6NRME8wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAUGAytlcANBABVQkrwZkd02Hz8dYrN+ZCxzxk0e5gGRyRP7FzV/C/0KW+VlMny3kNApIpLj2wPiS73w8XzA53a70UhcAZ6L3wc=";

/// Test-only loopback leaf PKCS#8 Ed25519 private key DER.
const H2_TEST_LEAF_KEY_DER_B64: &str =
    "MC4CAQAwBQYDK2VwBCIEIM76Xj0xXLudnpVVNOwsGDQGs50Mf6e47nPwkNuEoOcK";

/// Builds a `rustls::ClientConfig` trusting the ephemeral loopback H2 TLS test CA with ALPN `h2`.
///
/// # Errors
/// Returns an I/O error if the embedded test certificate cannot be parsed.
pub fn h2_tls_client_config() -> std::io::Result<Arc<ClientConfig>> {
    let ca_der = BASE64
        .decode(H2_TEST_CA_DER_B64)
        .map_err(|e| std::io::Error::other(format!("decode test CA cert: {e}")))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der))
        .map_err(|e| std::io::Error::other(format!("add test CA cert: {e}")))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("rustls client versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

pub(crate) fn h2_tls_server_config() -> std::io::Result<Arc<ServerConfig>> {
    let ca_der = BASE64
        .decode(H2_TEST_CA_DER_B64)
        .map_err(|e| std::io::Error::other(format!("decode test CA cert: {e}")))?;
    let leaf_der = BASE64
        .decode(H2_TEST_LEAF_DER_B64)
        .map_err(|e| std::io::Error::other(format!("decode test leaf cert: {e}")))?;
    let key_der = BASE64
        .decode(H2_TEST_LEAF_KEY_DER_B64)
        .map_err(|e| std::io::Error::other(format!("decode test leaf key: {e}")))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("rustls server versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .map_err(|e| std::io::Error::other(format!("rustls server cert: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

async fn serve_h2_io<I>(io_stream: I, conn_state: Arc<LabState>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cancel = conn_state.cancel.clone();
    let io = hyper_util::rt::TokioIo::new(io_stream);
    let mut builder =
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .initial_stream_window_size(Some(16 * 1024 * 1024))
        .initial_connection_window_size(Some(64 * 1024 * 1024))
        .max_frame_size(Some(256 * 1024))
        .max_concurrent_streams(Some(128));
    let service =
        hyper::service::service_fn(move |req| handle_h2_request(Arc::clone(&conn_state), req));
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);
    tokio::select! {
        _ = &mut conn => {}
        () = cancel.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
        }
    }
}

async fn drain_join_set(conns: &mut JoinSet<()>) {
    let drain = async { while conns.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

pub(crate) async fn spawn_h2_task(
    bind_addr: &str,
    state: Arc<LabState>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<(SocketAddr, oneshot::Sender<()>, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let tls_acceptor = tls.map(TlsAcceptor::from);

    let handle = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                () = state.cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let _ = stream.set_nodelay(true);
                    let conn_state = Arc::clone(&state);
                    let acceptor = tls_acceptor.clone();
                    conns.spawn(async move {
                        if let Some(tls_acc) = acceptor {
                            if let Ok(tls_stream) = tls_acc.accept(stream).await {
                                serve_h2_io(tls_stream, conn_state).await;
                            }
                        } else {
                            serve_h2_io(stream, conn_state).await;
                        }
                    });
                }
            }
        }
        state.cancel.cancel();
        drain_join_set(&mut conns).await;
    });

    Ok((addr, shutdown_tx, handle))
}

fn parse_h2_query(req: &hyper::Request<hyper::body::Incoming>) -> HashMap<String, String> {
    req.uri().query().map_or_default(|q| {
        q.split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((k.to_owned(), v.to_owned()))
            })
            .collect()
    })
}

fn serve_h2_virtual_file(
    state: &Arc<LabState>,
    req: &hyper::Request<hyper::body::Incoming>,
    size: u64,
    query: &HashMap<String, String>,
    throttled: bool,
) -> Response {
    let opts = parse_query(query);
    let seed = opts.seed.unwrap_or(42);
    let is_head = req.method() == Method::HEAD;

    let active = state.h2_active_streams.fetch_add(1, Ordering::Relaxed) + 1;
    let _ = state.h2_peak_streams.fetch_max(active, Ordering::Relaxed);
    let guard = AtomicCounterGuard::new(Arc::clone(&state.h2_active_streams));

    let pacing = if throttled {
        PacingMode::PerConnection {
            bps: opts.bps.unwrap_or(256 * 1024),
        }
    } else if let Some(bps) = opts.bps {
        PacingMode::PerConnection { bps }
    } else {
        PacingMode::Unpaced
    };
    let etag = if throttled {
        format!("\"vtx-h2-throttled-{seed}-{size}\"")
    } else {
        format!("\"vtx-h2-{seed}-{size}\"")
    };

    let mut resp = make_range_response(
        req.headers(),
        RangeResponseSpec {
            size,
            seed,
            etag,
            is_weak_etag: false,
            strict_zero_416: opts.strict_zero_416,
            is_head,
            pacing,
            fault: StreamFault::None,
            cancel: state.cancel.clone(),
            guard: Some(Box::new(guard)),
        },
    );
    if throttled && resp.status() == StatusCode::PARTIAL_CONTENT {
        state
            .throttled_partial_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    attach_sanitized_filename(resp.headers_mut(), query.get("name").map(String::as_str));
    resp
}

async fn handle_h2_request(
    state: Arc<LabState>,
    req: hyper::Request<hyper::body::Incoming>,
) -> Result<Response, std::convert::Infallible> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response());
    }
    let path = req.uri().path();
    let query = parse_h2_query(&req);

    if path == "/header-bomb" {
        return Ok(serve_header_bomb().await);
    }
    if let Some(size_str) = path.strip_prefix("/files/")
        && let Ok(size) = size_str.parse::<u64>()
    {
        return Ok(serve_h2_virtual_file(&state, &req, size, &query, false));
    }
    if let Some(size_str) = path.strip_prefix("/throttled/")
        && let Ok(size) = size_str.parse::<u64>()
    {
        return Ok(serve_h2_virtual_file(&state, &req, size, &query, true));
    }
    Ok((StatusCode::NOT_FOUND, "not found").into_response())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn embedded_loopback_tls_configs_negotiate_h2_alpn() {
        let server = h2_tls_server_config().unwrap();
        let client = h2_tls_client_config().unwrap();
        assert_eq!(server.alpn_protocols, vec![b"h2".to_vec()]);
        assert_eq!(client.alpn_protocols, vec![b"h2".to_vec()]);
    }
}
