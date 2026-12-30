//! Isolated per-control-session FTPS TLS resumption (`ClientSessionMemoryCache`), keyed
//! credential fingerprinting, and deadlock-free concurrent `150` + data TLS handshake (`C3-020`).

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::client::{ClientSessionMemoryCache, Resumption};
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::ExposeSecret;

use crate::pool::ControlSession;
use crate::protocol::{FtpCredentials, map_ftp_reply_error};
use crate::transport::DataStream;

/// Per-control-session TLS session cache capacity (covers both TLS 1.2 IDs and TLS 1.3 PSK tickets).
const PER_SESSION_TLS_CACHE_CAPACITY: usize = 8;

/// Builds the base `rustls::ClientConfig` (OS platform verifier + `ring`, zero
/// `danger_accept_invalid_certs`), optionally honoring a test-only `custom_tls_config`.
///
/// # Errors
/// Returns `VTX-NET-003` if TLS protocol or platform verifier initialization fails.
#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn build_base_tls_config(
    custom: Option<&Arc<ClientConfig>>,
) -> AppResult<Arc<ClientConfig>> {
    if let Some(cfg) = custom {
        return Ok(Arc::clone(cfg));
    }
    build_platform_tls_config()
}

/// Builds the production `rustls::ClientConfig` strictly using OS platform verification (`ring`).
///
/// # Errors
/// Returns `VTX-NET-003` if TLS protocol or platform verifier initialization fails.
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) fn build_base_tls_config() -> AppResult<Arc<ClientConfig>> {
    build_platform_tls_config()
}

fn build_platform_tls_config() -> AppResult<Arc<ClientConfig>> {
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                TraceId::new(),
                format!("FTPS TLS protocol config error: {e}"),
            )
        })?
        .with_platform_verifier()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                TraceId::new(),
                format!("FTPS platform TLS verifier init error: {e}"),
            )
        })?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Per-control-session FTPS TLS connector owning an isolated [`ClientSessionMemoryCache`] so
/// parallel workers to the same origin never cross-wire or clobber TLS session tickets (`C3-020`).
#[derive(Clone)]
pub(crate) struct IsolatedFtpsConfig {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl std::fmt::Debug for IsolatedFtpsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IsolatedFtpsConfig")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl IsolatedFtpsConfig {
    /// Clones `base_config` with a fresh per-control-session `ClientSessionMemoryCache` (`C3-020`).
    ///
    /// # Errors
    /// Returns `VTX-NET-003` if `host` cannot form a valid TLS SNI [`ServerName`].
    pub fn new_for_control_session(
        base_config: &ClientConfig,
        host: &str,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        let server_name = ServerName::try_from(host.to_owned()).map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("Invalid FTPS TLS SNI host `{host}`: {e}"),
            )
        })?;
        let mut isolated = base_config.clone();
        isolated.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(
            PER_SESSION_TLS_CACHE_CAPACITY,
        )));
        Ok(Self {
            connector: TlsConnector::from(Arc::new(isolated)),
            server_name,
        })
    }

    /// Performs a bounded TLS client handshake over `stream` using this control session's isolated
    /// TLS resumption store.
    ///
    /// # Errors
    /// - `VTX-NET-002` on handshake timeout.
    /// - `VTX-NET-003` on certificate verification or TLS handshake failure.
    pub async fn connect(
        &self,
        stream: TcpStream,
        timeout: Duration,
        trace_id: TraceId,
    ) -> AppResult<TlsStream<TcpStream>> {
        tokio::time::timeout(
            timeout,
            self.connector.connect(self.server_name.clone(), stream),
        )
        .await
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "FTPS TLS handshake timed out",
            )
        })?
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("FTPS TLS handshake/certificate verification failed: {err}"),
            )
        })
    }
}

/// Computes a keyed 32-byte SHA-256 fingerprint over `(salt, username, password)` using workspace
/// `rustls`/`ring` so `FtpPoolKey` strictly partitions sessions by credentials without storing any
/// plaintext secret (`C3-025`, Zero-Leakage).
#[must_use]
pub(crate) fn credential_fingerprint(salt: &[u8; 32], creds: &FtpCredentials) -> [u8; 32] {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        return [0_u8; 32];
    };
    let mut ctx = suite.common.hash_provider.start();
    ctx.update(salt);
    ctx.update(&[0x00]);
    ctx.update(creds.username.expose_secret().as_bytes());
    ctx.update(&[0xFF]);
    ctx.update(creds.password.expose_secret().as_bytes());
    let digest = ctx.finish();
    let mut out = [0_u8; 32];
    let bytes = digest.as_ref();
    let copy_len = out.len().min(bytes.len());
    if let (Some(dst), Some(src)) = (out.get_mut(..copy_len), bytes.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    out
}

/// Drives `RETR` preliminary `125`/`150` reply reading AND `PROT P` data-channel TLS handshake
/// **concurrently** (`C3-020`), preventing deadlocks against both server orderings (`150` before
/// data TLS AND data TLS before `150`) while preserving canonical `550`/`522` error codes.
pub(crate) async fn open_transfer_data_stream(
    session: &mut ControlSession,
    data_tcp: TcpStream,
    connect_timeout: Duration,
    trace_id: TraceId,
) -> AppResult<DataStream> {
    if !session.data_tls_protected {
        let retr_reply = session.read_reply().await?;
        if !matches!(retr_reply.code, 125 | 150) {
            drop(data_tcp);
            return Err(map_ftp_reply_error("RETR", &retr_reply, trace_id));
        }
        return Ok(DataStream::Plain(data_tcp));
    }

    let tls_cfg = session.tls_session.clone().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetTlsCertificate,
            trace_id,
            "Missing isolated FTPS TLS session for PROT P data channel",
        )
    })?;

    let ctrl_fut = async {
        let reply = session.read_reply().await?;
        if !matches!(reply.code, 125 | 150) {
            return Err(map_ftp_reply_error("RETR", &reply, trace_id));
        }
        Ok(())
    };
    let data_fut = tls_cfg.connect(data_tcp, connect_timeout, trace_id);
    tokio::pin!(ctrl_fut);
    tokio::pin!(data_fut);

    let mut ctrl_ok = false;
    let mut data_tls: Option<TlsStream<TcpStream>> = None;

    while !ctrl_ok || data_tls.is_none() {
        tokio::select! {
            res = &mut ctrl_fut, if !ctrl_ok => {
                res?;
                ctrl_ok = true;
            }
            res = &mut data_fut, if data_tls.is_none() => {
                match res {
                    Ok(stream) => data_tls = Some(stream),
                    Err(tls_err) => {
                        if !ctrl_ok
                            && let Ok(Err(ftp_err)) = tokio::time::timeout(
                                Duration::from_millis(250),
                                &mut ctrl_fut,
                            ).await
                        {
                            return Err(ftp_err);
                        }
                        return Err(tls_err);
                    }
                }
            }
        }
    }

    let Some(stream) = data_tls else {
        return Err(VortexError::coded(
            ErrorCode::NetTlsCertificate,
            trace_id,
            "FTPS data TLS stream missing after handshake",
        ));
    };
    Ok(DataStream::Tls(Box::new(stream)))
}
