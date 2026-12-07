//! Async Passive FTP / Explicit & Implicit FTPS [`FtpByteSource`] implementation (`P2-T06`).
//!
//! Built directly on workspace `tokio` + `tokio-rustls 0.26` + `rustls-platform-verifier 0.7`
//! (`ring` crypto provider, zero `openssl` / `native-tls`, zero `danger_accept_invalid_certs`,
//! `#![forbid(unsafe_code)]`) with strict `TH-26` control & `PASV` Anti-FTP-Bounce guards.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use rustls::ClientConfig;
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest,
    TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::protocol::{
    FtpReply, FtpUrlTarget, FtpsMode, encode_pass_command, encode_user_command,
    map_ftp_reply_error, parse_mdtm_validator, parse_size_reply, read_ftp_reply,
};
use crate::ssrf::{
    FtpResolver, connect_configured_socket, parse_epsv_port, parse_pasv_addr,
    verify_passive_data_target,
};

/// Chunk size read per `next_chunk()` call (`64 KiB`, aligned with `vortex-io` coalescing).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Configuration for [`FtpByteSource`].
#[derive(Clone)]
pub struct FtpClientConfig {
    /// TCP & TLS handshake timeout (default `15s`).
    pub connect_timeout: Duration,
    /// Control-channel command/reply timeout (default `15s`).
    pub command_timeout: Duration,
    /// Data-channel idle stall timeout (`VTX-NET-002`, default `30s`).
    pub stall_timeout: Duration,
    /// Explicit opt-in allowing loopback/RFC1918 targets (strictly `false` in production — `TH-26`).
    pub allow_private_network: bool,
    /// TLS negotiation mode for `ftps://` URLs (`Auto`, `Explicit`, or `Implicit`).
    pub ftps_mode: FtpsMode,
    /// Optional custom `rustls::ClientConfig` (intended strictly for deterministic local FTPS
    /// integration tests using an ephemeral test root CA; production uses `rustls-platform-verifier`).
    pub custom_tls_config: Option<Arc<ClientConfig>>,
}

impl std::fmt::Debug for FtpClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpClientConfig")
            .field("connect_timeout", &self.connect_timeout)
            .field("command_timeout", &self.command_timeout)
            .field("stall_timeout", &self.stall_timeout)
            .field("allow_private_network", &self.allow_private_network)
            .field("ftps_mode", &self.ftps_mode)
            .field("has_custom_tls_config", &self.custom_tls_config.is_some())
            .finish()
    }
}

impl Default for FtpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            command_timeout: Duration::from_secs(15),
            stall_timeout: Duration::from_secs(30),
            allow_private_network: false,
            ftps_mode: FtpsMode::Auto,
            custom_tls_config: None,
        }
    }
}

impl FtpClientConfig {
    /// Local loopback testing configuration (`allow_private_network = true`, tight timeouts).
    #[must_use]
    pub fn for_local_testing() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            command_timeout: Duration::from_secs(5),
            stall_timeout: Duration::from_secs(5),
            allow_private_network: true,
            ftps_mode: FtpsMode::Auto,
            custom_tls_config: None,
        }
    }
}

/// Level 3 Passive FTP / Explicit & Implicit FTPS [`ByteSource`] adapter (`P2-T06`).
#[derive(Clone)]
pub struct FtpByteSource {
    resolver: FtpResolver,
    tls_connector: TlsConnector,
    config: FtpClientConfig,
}

impl std::fmt::Debug for FtpByteSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpByteSource")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl FtpByteSource {
    /// Initializes [`FtpByteSource`] with system DNS (`hickory-resolver`) and OS TLS certificate
    /// verification (`rustls-platform-verifier` + `ring`, zero `danger_accept_invalid_certs`).
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if DNS init fails or `VTX-NET-003` if OS TLS verifier init fails.
    pub fn new(config: FtpClientConfig) -> AppResult<Self> {
        let resolver = FtpResolver::new()?;
        let tls_cfg = if let Some(custom) = &config.custom_tls_config {
            Arc::clone(custom)
        } else {
            let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = ClientConfig::builder_with_provider(crypto_provider)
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
            // RFC 4217 FTPS servers frequently require TLS session resumption on PROT P data channels.
            cfg.resumption = Resumption::in_memory_sessions(256);
            Arc::new(cfg)
        };

        Ok(Self {
            resolver,
            tls_connector: TlsConnector::from(tls_cfg),
            config,
        })
    }

    /// Exposes the underlying [`FtpResolver`] for security / Anti-DNS-Rebinding tests.
    #[must_use]
    pub const fn resolver(&self) -> &FtpResolver {
        &self.resolver
    }

    #[allow(clippy::too_many_lines)]
    async fn open_control_session(
        &self,
        target: &FtpUrlTarget,
        req: &ResourceRequest,
    ) -> AppResult<ControlSession> {
        let allow_private = self.config.allow_private_network || req.allow_private_redirect;
        let ips = self
            .resolver
            .resolve_and_validate(&target.host, !allow_private, req.trace_id)
            .await?;

        let t0 = Instant::now();
        let (tcp, peer_ip) = self
            .dial_verified_ips(&ips, target.port, req.trace_id)
            .await?;
        let connect_rtt_us = u64::try_from(t0.elapsed().as_micros()).ok();

        let implicit_tls = target.is_implicit_tls(self.config.ftps_mode);
        let control_stream = if implicit_tls {
            let tls = self.upgrade_tls(&target.host, tcp, req.trace_id).await?;
            ControlStream::Tls(Box::new(tls))
        } else {
            ControlStream::Plain(tcp)
        };

        let mut session = ControlSession {
            reader: BufReader::new(control_stream),
            peer_ip,
            connect_rtt_us,
            command_timeout: self.config.command_timeout,
            data_tls_protected: false,
            trace_id: req.trace_id,
        };

        // 1. Server greeting (`220`)
        let greeting = session.read_reply().await?;
        if greeting.code != 220 {
            return Err(map_ftp_reply_error("GREETING", &greeting, req.trace_id));
        }

        // 2. Explicit FTPS (`AUTH TLS` -> `234` -> TLS handshake)
        if target.use_tls && !implicit_tls {
            let auth_reply = session.send_command("AUTH TLS").await?;
            if auth_reply.code != 234 {
                return Err(VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    req.trace_id,
                    format!(
                        "FTPS server rejected `AUTH TLS` with status {}",
                        auth_reply.code
                    ),
                ));
            }
            let raw_stream = session.reader.into_inner();
            let ControlStream::Plain(tcp_inner) = raw_stream else {
                return Err(VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    req.trace_id,
                    "Unexpected TLS state during AUTH TLS upgrade",
                ));
            };
            let tls = self
                .upgrade_tls(&target.host, tcp_inner, req.trace_id)
                .await?;
            session.reader = BufReader::new(ControlStream::Tls(Box::new(tls)));
        }

        // 3. Authenticate (`USER` + optional `PASS` via zeroized buffer — never logged!)
        let user_buf = encode_user_command(&target.credentials.username);
        let user_reply = session.send_raw_secret(&user_buf, "USER").await?;
        drop(user_buf);
        match user_reply.code {
            230 => {}
            331 => {
                let pass_buf = encode_pass_command(&target.credentials.password);
                let pass_reply = session.send_raw_secret(&pass_buf, "PASS").await?;
                drop(pass_buf);
                if pass_reply.code != 230 {
                    return Err(map_ftp_reply_error("PASS", &pass_reply, req.trace_id));
                }
            }
            _ => return Err(map_ftp_reply_error("USER", &user_reply, req.trace_id)),
        }

        // 4. Protect FTPS data channel (`PBSZ 0` + `PROT P` — RFC 4217 §5.2)
        if target.use_tls {
            let pbsz = session.send_command("PBSZ 0").await?;
            if pbsz.code != 200 {
                return Err(VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    req.trace_id,
                    format!("FTPS server rejected `PBSZ 0` with status {}", pbsz.code),
                ));
            }
            let prot = session.send_command("PROT P").await?;
            if prot.code != 200 {
                return Err(VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    req.trace_id,
                    format!("FTPS server rejected `PROT P` with status {}", prot.code),
                ));
            }
            session.data_tls_protected = true;
        }

        // 5. Binary transfer mode (`TYPE I`)
        let type_reply = session.send_command("TYPE I").await?;
        if type_reply.code != 200 {
            return Err(map_ftp_reply_error("TYPE I", &type_reply, req.trace_id));
        }

        Ok(session)
    }

    /// Negotiates passive data endpoint (`EPSV` preferred, falling back to `PASV`) and enforces
    /// `TH-26` Anti-FTP-Bounce BEFORE connecting the data TCP socket.
    async fn open_passive_data_tcp(
        &self,
        session: &mut ControlSession,
        allow_private: bool,
        trace_id: TraceId,
    ) -> AppResult<TcpStream> {
        let epsv_reply = session.send_command("EPSV").await?;
        let data_addr = if epsv_reply.code == 229 {
            let port = parse_epsv_port(epsv_reply.last_line(), trace_id)?;
            verify_passive_data_target(
                session.peer_ip,
                session.peer_ip,
                port,
                allow_private,
                trace_id,
            )?
        } else {
            let pasv_reply = session.send_command("PASV").await?;
            if pasv_reply.code != 227 {
                return Err(map_ftp_reply_error("PASV", &pasv_reply, trace_id));
            }
            let (data_ip, data_port) = parse_pasv_addr(pasv_reply.last_line(), trace_id)?;
            // CRITICAL (`TH-26`): Validate same-peer IP & SSRF policy BEFORE dialing TCP!
            verify_passive_data_target(
                session.peer_ip,
                data_ip,
                data_port,
                allow_private,
                trace_id,
            )?
        };

        connect_configured_socket(data_addr, self.config.connect_timeout)
            .await
            .map_err(|err| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("FTP passive data TCP connect to {data_addr} failed: {err}"),
                )
            })
    }

    async fn finalize_data_stream(
        &self,
        target: &FtpUrlTarget,
        data_tcp: TcpStream,
        tls_protected: bool,
        trace_id: TraceId,
    ) -> AppResult<DataStream> {
        if tls_protected {
            let tls = self.upgrade_tls(&target.host, data_tcp, trace_id).await?;
            Ok(DataStream::Tls(Box::new(tls)))
        } else {
            Ok(DataStream::Plain(data_tcp))
        }
    }

    async fn upgrade_tls(
        &self,
        host: &str,
        stream: TcpStream,
        trace_id: TraceId,
    ) -> AppResult<TlsStream<TcpStream>> {
        let server_name = ServerName::try_from(host.to_owned()).map_err(|e| {
            VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("Invalid FTPS TLS SNI host `{host}`: {e}"),
            )
        })?;
        tokio::time::timeout(
            self.config.connect_timeout,
            self.tls_connector.connect(server_name, stream),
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

    async fn dial_verified_ips(
        &self,
        ips: &[IpAddr],
        port: u16,
        trace_id: TraceId,
    ) -> AppResult<(TcpStream, IpAddr)> {
        let mut last_err = String::from("no candidate IP addresses");
        for &ip in ips.iter().take(6) {
            let addr = SocketAddr::new(ip, port);
            match connect_configured_socket(addr, self.config.connect_timeout).await {
                Ok(stream) => return Ok((stream, ip)),
                Err(err) => {
                    self.resolver.quarantine_ip(ip);
                    last_err = format!("{ip}:{port}: {err}");
                }
            }
        }
        Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("FTP control TCP connect failed: {last_err}"),
        ))
    }
}

#[async_trait]
impl ByteSource for FtpByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let target = FtpUrlTarget::from_request(req)?;
        let allow_private = self.config.allow_private_network || req.allow_private_redirect;

        tracing::debug!(
            trace_id = %req.trace_id,
            url = %target.redacted_url,
            ftps = target.use_tls,
            "Probing remote FTP/FTPS resource"
        );

        let mut session = self.open_control_session(&target, req).await?;

        // Query SIZE (RFC 3659)
        let total_size = {
            let reply = session
                .send_command(&format!("SIZE {}", target.remote_path))
                .await?;
            if reply.code == 213 {
                parse_size_reply(reply.message())
            } else {
                None
            }
        };

        // Query MDTM (RFC 3659 -> ResumeValidators::last_modified)
        let last_modified = {
            let reply = session
                .send_command(&format!("MDTM {}", target.remote_path))
                .await?;
            if reply.code == 213 {
                parse_mdtm_validator(reply.message())
            } else {
                None
            }
        };

        // Probe byte-range capability via `REST 0`
        let supports_range = {
            let reply = session.send_command("REST 0").await?;
            reply.code == 350
        };

        // Open passive data channel (`EPSV` -> `PASV` + `TH-26` anti-bounce verification)
        let data_tcp = self
            .open_passive_data_tcp(&mut session, allow_private, req.trace_id)
            .await?;

        // Issue `RETR <path>` and verify `150`/`125` before TLS data handshake (`550` -> `VTX-RES-001`)
        let retr_reply = session
            .send_command(&format!("RETR {}", target.remote_path))
            .await?;
        if !matches!(retr_reply.code, 125 | 150) {
            drop(data_tcp);
            return Err(map_ftp_reply_error("RETR", &retr_reply, req.trace_id));
        }

        let data_stream = self
            .finalize_data_stream(&target, data_tcp, session.data_tls_protected, req.trace_id)
            .await?;

        let metrics = session.transport_metrics();
        let validators = ResumeValidators {
            etag: None,
            last_modified,
            content_length: total_size,
        };
        let info = ResourceInfo {
            final_url: target.redacted_url,
            total_size,
            supports_range,
            mime_type: None,
            suggested_filename: Some(target.suggested_filename),
            raw_suggested_filename: target.raw_filename,
            validators,
            server_checksum: None,
            transport_metrics: metrics,
        };

        let stream = FtpByteStream::new(
            data_stream,
            session,
            total_size,
            false,
            self.config.stall_timeout,
            metrics,
            req.trace_id,
        );

        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(stream),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let target = FtpUrlTarget::from_request(req)?;
        let allow_private = self.config.allow_private_network || req.allow_private_redirect;

        tracing::debug!(
            trace_id = %req.trace_id,
            url = %target.redacted_url,
            start = range.start(),
            end = range.end(),
            "Opening ranged FTP/FTPS stream"
        );

        let mut session = self.open_control_session(&target, req).await?;

        // Re-verify `SIZE` against `req.validators` (`VTX-RES-003` on remote mutation!)
        let size_reply = session
            .send_command(&format!("SIZE {}", target.remote_path))
            .await?;
        if size_reply.code == 213
            && let Some(actual_size) = parse_size_reply(size_reply.message())
        {
            if let Some(expected_size) = req.validators.content_length
                && actual_size != expected_size
            {
                return Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    req.trace_id,
                    format!(
                        "FTP remote file size changed during resume (expected {expected_size}, actual {actual_size})"
                    ),
                ));
            }
            if actual_size < range.end() {
                return Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    req.trace_id,
                    format!(
                        "FTP remote file truncated below requested range end ({actual_size} < {})",
                        range.end()
                    ),
                ));
            }
        } else if size_reply.code == 550 {
            return Err(map_ftp_reply_error("SIZE", &size_reply, req.trace_id));
        }

        // Re-verify `MDTM` against `req.validators.last_modified` (`VTX-RES-003` on remote mutation!)
        if let Some(expected_lm) = &req.validators.last_modified {
            let mdtm_reply = session
                .send_command(&format!("MDTM {}", target.remote_path))
                .await?;
            if mdtm_reply.code == 213
                && let Some(actual_lm) = parse_mdtm_validator(mdtm_reply.message())
                && (actual_lm.last_modified_epoch_secs != expected_lm.last_modified_epoch_secs
                    || actual_lm.raw_http_date != expected_lm.raw_http_date)
            {
                return Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    req.trace_id,
                    "FTP remote MDTM modification timestamp changed during resume",
                ));
            }
        }

        // Open passive data channel (`EPSV` -> `PASV` + `TH-26` anti-bounce guard)
        let data_tcp = self
            .open_passive_data_tcp(&mut session, allow_private, req.trace_id)
            .await?;

        // Issue `REST <range.start>`
        let rest_reply = session
            .send_command(&format!("REST {}", range.start()))
            .await?;
        if rest_reply.code != 350 {
            drop(data_tcp);
            if matches!(rest_reply.code, 500 | 502 | 504) {
                return Err(VortexError::coded(
                    ErrorCode::ResRangeUnsupported,
                    req.trace_id,
                    format!(
                        "FTP server rejected `REST {}` with status {}",
                        range.start(),
                        rest_reply.code
                    ),
                ));
            }
            return Err(map_ftp_reply_error("REST", &rest_reply, req.trace_id));
        }

        // Issue `RETR <path>`
        let retr_reply = session
            .send_command(&format!("RETR {}", target.remote_path))
            .await?;
        if !matches!(retr_reply.code, 125 | 150) {
            drop(data_tcp);
            return Err(map_ftp_reply_error("RETR", &retr_reply, req.trace_id));
        }

        let data_stream = self
            .finalize_data_stream(&target, data_tcp, session.data_tls_protected, req.trace_id)
            .await?;

        let metrics = session.transport_metrics();
        let stream = FtpByteStream::new(
            data_stream,
            session,
            Some(range.len()),
            true,
            self.config.stall_timeout,
            metrics,
            req.trace_id,
        );

        Ok((Box::new(stream), metrics))
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        self.resolver.quarantine_ip(ip);
    }
}

/// Active FTP/FTPS control channel wrapper.
struct ControlSession {
    reader: BufReader<ControlStream>,
    peer_ip: IpAddr,
    connect_rtt_us: Option<u64>,
    command_timeout: Duration,
    data_tls_protected: bool,
    trace_id: TraceId,
}

impl ControlSession {
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: self.connect_rtt_us,
            min_rtt_us: self.connect_rtt_us,
            is_proxied: false,
            reused_connection: false,
            is_http2: false,
            remote_ip: Some(self.peer_ip),
        }
    }

    async fn read_reply(&mut self) -> AppResult<FtpReply> {
        read_ftp_reply(&mut self.reader, self.command_timeout, self.trace_id).await
    }

    async fn send_command(&mut self, cmd: &str) -> AppResult<FtpReply> {
        let mut wire = Vec::with_capacity(cmd.len() + 2);
        wire.extend_from_slice(cmd.as_bytes());
        wire.extend_from_slice(b"\r\n");
        self.write_all_timed(&wire, cmd).await?;
        self.read_reply().await
    }

    async fn send_raw_secret(&mut self, wire: &[u8], label: &str) -> AppResult<FtpReply> {
        self.write_all_timed(wire, label).await?;
        self.read_reply().await
    }

    async fn write_all_timed(&mut self, wire: &[u8], label: &str) -> AppResult<()> {
        tokio::time::timeout(self.command_timeout, async {
            let inner = self.reader.get_mut();
            inner.write_all(wire).await?;
            inner.flush().await
        })
        .await
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                self.trace_id,
                format!("FTP control channel timed out sending `{label}`"),
            )
        })?
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                self.trace_id,
                format!("FTP control channel write error on `{label}`: {err}"),
            )
        })
    }

    async fn finish_full_transfer(mut self) {
        let short_timeout = self.command_timeout.min(Duration::from_secs(2));
        let _ = read_ftp_reply(&mut self.reader, short_timeout, self.trace_id).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            let inner = self.reader.get_mut();
            let _ = inner.write_all(b"QUIT\r\n").await;
            let _ = inner.flush().await;
        })
        .await;
    }
}

/// Bounded FTP/FTPS data stream with `TH-27` exact over-delivery cap, `set_stop_offset` early
/// abort, and idle stall timeout (`VTX-NET-002`).
struct FtpByteStream {
    data: Option<DataStream>,
    control: Option<ControlSession>,
    read_buf: BytesMut,
    bytes_delivered: u64,
    max_bytes: Option<u64>,
    is_bounded_range: bool,
    stop_offset: Arc<AtomicU64>,
    stall_timeout: Duration,
    metrics: TransportMetrics,
    trace_id: TraceId,
}

impl FtpByteStream {
    fn new(
        data: DataStream,
        control: ControlSession,
        max_bytes: Option<u64>,
        is_bounded_range: bool,
        stall_timeout: Duration,
        metrics: TransportMetrics,
        trace_id: TraceId,
    ) -> Self {
        Self {
            data: Some(data),
            control: Some(control),
            read_buf: BytesMut::with_capacity(STREAM_CHUNK_BYTES),
            bytes_delivered: 0,
            max_bytes,
            is_bounded_range,
            stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            stall_timeout,
            metrics,
            trace_id,
        }
    }

    fn close_early(&mut self) {
        self.data = None;
        self.control = None;
    }
}

#[async_trait]
impl ByteStream for FtpByteStream {
    async fn next_chunk(&mut self) -> AppResult<Option<Bytes>> {
        let stop = self.stop_offset.load(Ordering::Acquire);
        let effective_cap = match self.max_bytes {
            Some(max) => max.min(stop),
            None => stop,
        };

        if self.bytes_delivered >= effective_cap {
            self.close_early();
            return Ok(None);
        }

        let Some(data) = self.data.as_mut() else {
            return Ok(None);
        };

        let remaining = effective_cap.saturating_sub(self.bytes_delivered);
        let read_limit =
            usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);

        if self.read_buf.capacity() < read_limit {
            self.read_buf.reserve(read_limit);
        }
        self.read_buf.clear();
        self.read_buf.resize(read_limit, 0);

        let n = tokio::time::timeout(self.stall_timeout, data.read(&mut self.read_buf))
            .await
            .map_err(|_| {
                self.close_early();
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    self.trace_id,
                    format!(
                        "FTP data stream stalled for {}ms",
                        self.stall_timeout.as_millis()
                    ),
                )
            })?
            .map_err(|err| {
                self.close_early();
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    self.trace_id,
                    format!("FTP data stream read error: {err}"),
                )
            })?;

        if n == 0 {
            self.data = None;
            if let Some(expected) = self.max_bytes
                && self.bytes_delivered < expected
                && self.bytes_delivered < stop
            {
                self.control = None;
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    self.trace_id,
                    format!(
                        "FTP data stream ended prematurely after {} of {expected} expected bytes",
                        self.bytes_delivered
                    ),
                ));
            }
            if !self.is_bounded_range
                && let Some(control) = self.control.take()
            {
                control.finish_full_transfer().await;
            }
            return Ok(None);
        }

        let chunk = self.read_buf.split_to(n).freeze();
        self.bytes_delivered = self.bytes_delivered.saturating_add(n as u64);

        if self.bytes_delivered >= effective_cap && self.is_bounded_range {
            // Bounded `REST` range satisfied cleanly — close data & control sockets immediately so
            // FTP server stops streaming the file tail!
            self.close_early();
        }

        Ok(Some(chunk))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        let _ = self.stop_offset.fetch_min(stop_offset, Ordering::Release);
    }
}

/// Control-channel transport (plain TCP or Explicit/Implicit TLS via `tokio-rustls`).
enum ControlStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ControlStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Data-channel transport (plain TCP or `PROT P` TLS via `tokio-rustls`).
enum DataStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for DataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}
