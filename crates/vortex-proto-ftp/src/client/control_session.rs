//! FTP/FTPS control-channel checkout, Happy Eyeballs v2 dialing, and `EPSV`/`PASV` data-channel
//! negotiation (`C3-018`, `C3-020`, `C3-022`, `C3-025`, `C3-026`).

use std::net::SocketAddr;

use tokio::io::BufReader;
use tokio::net::TcpStream;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::FtpByteSource;
use crate::handshake::handshake_and_login;
use crate::pool::{ControlSession, FtpPoolKey};
use crate::protocol::{FtpSecurityMode, FtpUrlTarget, map_ftp_reply_error};
use crate::ssrf::{
    connect_configured_socket, parse_epsv_port, parse_pasv_addr, race_happy_eyeballs_v2,
    verify_passive_data_target_for_control,
};
use crate::tls_session::IsolatedFtpsConfig;
use crate::transport::ControlStream;

impl FtpByteSource {
    pub(super) async fn acquire_control_session(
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

    pub(super) async fn dial_fresh_for_target(
        &self,
        target: &FtpUrlTarget,
        trace_id: TraceId,
    ) -> AppResult<ControlSession> {
        let security_mode = target.resolve_security_mode(self.config.ftps_mode);
        let enforce_public = !self.config.allow_private_network;
        let pool_key = self.pool.make_key(
            target.origin_key.clone(),
            security_mode,
            &target.credentials,
            enforce_public,
        );
        self.dial_and_authenticate_control(
            target,
            security_mode,
            pool_key,
            enforce_public,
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

    pub(super) async fn open_passive_data_tcp(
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
}
