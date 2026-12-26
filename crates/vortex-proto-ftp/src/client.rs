//! Async Passive FTP / Explicit & Implicit FTPS [`FtpByteSource`] facade (`P2-T06` / `R3-T03`).
//!
//! Coordinates [`FtpResolver`] (`TH-26` + Happy Eyeballs v2), [`IsolatedFtpsConfig`] (`C3-020`),
//! [`FtpControlPool`] (`C3-025`), and [`FtpByteStream`] (`C3-019`) with `#![forbid(unsafe_code)]`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::ClientConfig;
use tokio::io::BufReader;
use tokio::net::TcpStream;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest,
    TransportMetrics,
};
use vortex_domain::{ByteRange, Clock, ResumeValidators, SystemClock};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::handshake::{handshake_and_login, verify_range_validators};
use crate::pool::{ControlSession, FtpControlPool, FtpPoolKey, FtpPoolStats};
use crate::protocol::{
    FtpSecurityMode, FtpUrlTarget, FtpsMode, MdtmTimestamp, map_ftp_reply_error,
    parse_mdtm_from_reply, parse_size_from_reply,
};
use crate::ssrf::{
    FtpResolver, connect_configured_socket, parse_epsv_port, parse_pasv_addr,
    race_happy_eyeballs_v2, verify_passive_data_target_for_control,
};
use crate::tls_session::{IsolatedFtpsConfig, build_base_tls_config, open_transfer_data_stream};
use crate::transfer_stream::{FtpByteStream, FtpStreamMode};
use crate::transport::ControlStream;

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
    /// TLS negotiation mode for FTP/FTPS URLs (`Auto`, `Explicit`, or `Implicit`).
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

/// Level 3 Passive FTP / Explicit & Implicit FTPS [`ByteSource`] adapter (`P2-T06` / `R3-T03`).
#[derive(Clone)]
pub struct FtpByteSource {
    resolver: FtpResolver,
    base_tls_config: Arc<ClientConfig>,
    pool: FtpControlPool,
    clock: Arc<dyn Clock>,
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
    /// Initializes [`FtpByteSource`] with system DNS (`hickory-resolver`), OS TLS certificate
    /// verification (`rustls-platform-verifier` + `ring`), and [`SystemClock`].
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if DNS init fails or `VTX-NET-003` if OS TLS verifier init fails.
    pub fn new(config: FtpClientConfig) -> AppResult<Self> {
        Self::with_clock(config, Arc::new(SystemClock::new()))
    }

    /// Initializes [`FtpByteSource`] with an explicit deterministic [`Clock`].
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if DNS init fails or `VTX-NET-003` if OS TLS verifier init fails.
    pub fn with_clock(config: FtpClientConfig, clock: Arc<dyn Clock>) -> AppResult<Self> {
        let resolver = FtpResolver::with_clock(Arc::clone(&clock))?;
        let base_tls_config = build_base_tls_config(config.custom_tls_config.as_ref())?;
        let pool = FtpControlPool::new(Arc::clone(&clock));
        Ok(Self {
            resolver,
            base_tls_config,
            pool,
            clock,
            config,
        })
    }

    /// Exposes the underlying [`FtpResolver`] for security / Anti-DNS-Rebinding tests.
    #[must_use]
    pub const fn resolver(&self) -> &FtpResolver {
        &self.resolver
    }

    /// Returns a snapshot of current [`FtpControlPool`] metrics.
    #[must_use]
    pub fn pool_stats(&self) -> FtpPoolStats {
        self.pool.stats()
    }

    async fn acquire_control_session(
        &self,
        target: &FtpUrlTarget,
        trace_id: TraceId,
    ) -> AppResult<ControlSession> {
        // CRITICAL (`C3-022`): Direct FTP dials MUST ignore HTTP `req.allow_private_redirect`!
        let allow_private = self.config.allow_private_network;
        let security_mode = target.resolve_security_mode(self.config.ftps_mode);
        let pool_key = self.pool.make_key(
            target.origin_key.clone(),
            security_mode,
            &target.credentials,
            !allow_private,
        );

        if let Some(pooled) = self
            .pool
            .checkout(&pool_key, &self.resolver, trace_id)
            .await
        {
            return Ok(pooled);
        }
        self.dial_and_authenticate_control(
            target,
            security_mode,
            pool_key,
            !allow_private,
            trace_id,
        )
        .await
    }

    async fn dial_and_authenticate_control(
        &self,
        target: &FtpUrlTarget,
        security_mode: FtpSecurityMode,
        pool_key: FtpPoolKey,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<ControlSession> {
        let ips = self
            .resolver
            .resolve_and_validate(&target.host, enforce_public_ip, trace_id)
            .await?;

        let t0_ns = self.clock.monotonic_ns();
        let (peer_ip, tcp) = race_happy_eyeballs_v2(
            &ips,
            target.port,
            self.config.connect_timeout,
            trace_id,
            |bad_ip| self.resolver.quarantine_ip(bad_ip),
        )
        .await?;
        let connect_rtt_us = (self.clock.monotonic_ns().saturating_sub(t0_ns) / 1_000).max(1);
        let min_rtt_us = self.pool.record_rtt(&target.origin_key, connect_rtt_us);

        let tls_session = if security_mode.uses_tls() {
            Some(IsolatedFtpsConfig::new_for_control_session(
                &self.base_tls_config,
                &target.host,
                trace_id,
            )?)
        } else {
            None
        };

        let control_stream = if security_mode == FtpSecurityMode::ImplicitTls {
            let Some(ref cfg) = tls_session else {
                return Err(VortexError::coded(
                    ErrorCode::NetTlsCertificate,
                    trace_id,
                    "Missing FTPS TLS config for Implicit TLS mode",
                ));
            };
            let tls = cfg
                .connect(tcp, self.config.connect_timeout, trace_id)
                .await?;
            ControlStream::Tls(Box::new(tls))
        } else {
            ControlStream::Plain(tcp)
        };

        let mut session = ControlSession {
            reader: BufReader::new(control_stream),
            peer_addr: SocketAddr::new(peer_ip, target.port),
            host: target.host.clone(),
            pool_key,
            tls_session,
            current_cwd: Vec::new(),
            cwd_supported: true,
            data_tls_protected: false,
            command_timeout: self.config.command_timeout,
            last_rtt_us: Some(connect_rtt_us),
            min_rtt_us: Some(min_rtt_us),
            reused_connection: false,
            trace_id,
        };

        handshake_and_login(
            &mut session,
            target,
            security_mode,
            &self.pool,
            self.config.connect_timeout,
        )
        .await?;
        Ok(session)
    }

    async fn open_passive_data_tcp(
        &self,
        session: &mut ControlSession,
        target: &FtpUrlTarget,
        allow_private: bool,
        trace_id: TraceId,
    ) -> AppResult<TcpStream> {
        let data_addr = if self.pool.origin_supports_epsv(&target.origin_key) {
            let epsv_reply = session.send_command("EPSV", Some(&self.pool)).await?;
            if epsv_reply.code == 229 {
                let port = parse_epsv_port(&epsv_reply.all_text(), trace_id)?;
                verify_passive_data_target_for_control(
                    session.peer_addr,
                    session.peer_addr.ip(),
                    port,
                    allow_private,
                    trace_id,
                )?
            } else {
                if matches!(epsv_reply.code, 500..=502) {
                    self.pool
                        .set_origin_epsv_supported(&target.origin_key, false);
                }
                self.negotiate_pasv_addr(session, allow_private, trace_id)
                    .await?
            }
        } else {
            self.negotiate_pasv_addr(session, allow_private, trace_id)
                .await?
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

    async fn negotiate_pasv_addr(
        &self,
        session: &mut ControlSession,
        allow_private: bool,
        trace_id: TraceId,
    ) -> AppResult<SocketAddr> {
        let pasv_reply = session.send_command("PASV", Some(&self.pool)).await?;
        if pasv_reply.code != 227 {
            return Err(map_ftp_reply_error("PASV", &pasv_reply, trace_id));
        }
        let (data_ip, data_port) = parse_pasv_addr(&pasv_reply.all_text(), trace_id)?;
        verify_passive_data_target_for_control(
            session.peer_addr,
            data_ip,
            data_port,
            allow_private,
            trace_id,
        )
    }

    async fn probe_with_session(
        &self,
        mut session: ControlSession,
        target: &FtpUrlTarget,
        trace_id: TraceId,
    ) -> AppResult<ProbeOutcome> {
        let allow_private = self.config.allow_private_network;
        let remote_arg = session.ensure_cwd(target, &self.pool).await?;
        let total_size = {
            let reply = session
                .send_command(&format!("SIZE {remote_arg}"), Some(&self.pool))
                .await?;
            (reply.code == 213)
                .then(|| parse_size_from_reply(&reply))
                .flatten()
        };
        let mdtm = {
            let reply = session
                .send_command(&format!("MDTM {remote_arg}"), Some(&self.pool))
                .await?;
            (reply.code == 213)
                .then(|| parse_mdtm_from_reply(&reply))
                .flatten()
        };
        let supports_range = session.send_command("REST 0", Some(&self.pool)).await?.code == 350;

        let data_tcp = self
            .open_passive_data_tcp(&mut session, target, allow_private, trace_id)
            .await?;
        session
            .write_command_only(&format!("RETR {remote_arg}"))
            .await?;
        let data_stream = open_transfer_data_stream(
            &mut session,
            data_tcp,
            self.config.connect_timeout,
            trace_id,
        )
        .await?;

        let metrics = session.transport_metrics();
        let validators = ResumeValidators {
            etag: mdtm.as_ref().map(MdtmTimestamp::strong_etag),
            last_modified: mdtm.map(|ts| ts.validator),
            content_length: total_size,
        };
        let info = ResourceInfo {
            final_url: target.redacted_url.clone(),
            total_size,
            supports_range,
            mime_type: None,
            suggested_filename: Some(target.suggested_filename.clone()),
            raw_suggested_filename: target.raw_filename.clone(),
            validators,
            server_checksum: None,
            transport_metrics: metrics,
        };
        let stream = FtpByteStream::new(
            data_stream,
            session,
            self.pool.downgrade(),
            FtpStreamMode::ToEof {
                expected_bytes: total_size,
            },
            self.config.stall_timeout,
            metrics,
            trace_id,
        );
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(stream),
        })
    }

    async fn open_range_with_session(
        &self,
        mut session: ControlSession,
        target: &FtpUrlTarget,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let allow_private = self.config.allow_private_network;
        let remote_arg = session.ensure_cwd(target, &self.pool).await?;
        let actual_size =
            verify_range_validators(&mut session, &remote_arg, req, range, &self.pool).await?;

        let data_tcp = self
            .open_passive_data_tcp(&mut session, target, allow_private, req.trace_id)
            .await?;
        let rest_reply = session
            .send_command(&format!("REST {}", range.start()), Some(&self.pool))
            .await?;
        if rest_reply.code != 350 {
            drop(data_tcp);
            if matches!(rest_reply.code, 500 | 502 | 504) {
                return Err(VortexError::coded(
                    ErrorCode::ResRangeUnsupported,
                    req.trace_id,
                    format!(
                        "FTP server rejected `REST {}` with {}",
                        range.start(),
                        rest_reply.code
                    ),
                ));
            }
            return Err(map_ftp_reply_error("REST", &rest_reply, req.trace_id));
        }

        session
            .write_command_only(&format!("RETR {remote_arg}"))
            .await?;
        let data_stream = open_transfer_data_stream(
            &mut session,
            data_tcp,
            self.config.connect_timeout,
            req.trace_id,
        )
        .await?;

        let metrics = session.transport_metrics();
        let mode = if actual_size == Some(range.end()) {
            FtpStreamMode::ToEof {
                expected_bytes: Some(range.len()),
            }
        } else {
            FtpStreamMode::BoundedLease {
                lease_len: range.len(),
            }
        };
        let stream = FtpByteStream::new(
            data_stream,
            session,
            self.pool.downgrade(),
            mode,
            self.config.stall_timeout,
            metrics,
            req.trace_id,
        );
        Ok((Box::new(stream), metrics))
    }
}

#[async_trait]
impl ByteSource for FtpByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let target = FtpUrlTarget::from_request(req)?;
        tracing::debug!(
            trace_id = %req.trace_id,
            url = %target.redacted_url,
            ftps = target.use_tls,
            "Probing remote FTP/FTPS resource"
        );
        let session = self.acquire_control_session(&target, req.trace_id).await?;
        let was_reused = session.reused_connection;
        match self
            .probe_with_session(session, &target, req.trace_id)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(err) if was_reused && err.code() == ErrorCode::NetConnectionLost => {
                let security_mode = target.resolve_security_mode(self.config.ftps_mode);
                let pool_key = self.pool.make_key(
                    target.origin_key.clone(),
                    security_mode,
                    &target.credentials,
                    !self.config.allow_private_network,
                );
                let fresh = self
                    .dial_and_authenticate_control(
                        &target,
                        security_mode,
                        pool_key,
                        !self.config.allow_private_network,
                        req.trace_id,
                    )
                    .await?;
                self.probe_with_session(fresh, &target, req.trace_id).await
            }
            Err(err) => Err(err),
        }
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let target = FtpUrlTarget::from_request(req)?;
        tracing::debug!(
            trace_id = %req.trace_id,
            url = %target.redacted_url,
            start = range.start(),
            end = range.end(),
            "Opening ranged FTP/FTPS stream"
        );
        let session = self.acquire_control_session(&target, req.trace_id).await?;
        let was_reused = session.reused_connection;
        match self
            .open_range_with_session(session, &target, req, range)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(err) if was_reused && err.code() == ErrorCode::NetConnectionLost => {
                let security_mode = target.resolve_security_mode(self.config.ftps_mode);
                let pool_key = self.pool.make_key(
                    target.origin_key.clone(),
                    security_mode,
                    &target.credentials,
                    !self.config.allow_private_network,
                );
                let fresh = self
                    .dial_and_authenticate_control(
                        &target,
                        security_mode,
                        pool_key,
                        !self.config.allow_private_network,
                        req.trace_id,
                    )
                    .await?;
                self.open_range_with_session(fresh, &target, req, range)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        self.resolver.quarantine_ip(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration) {
        if scheme.eq_ignore_ascii_case("ftp") || scheme.eq_ignore_ascii_case("ftps") {
            self.resolver.quarantine_ip_for(ip, ttl);
        }
    }
}
