//! Active authenticated FTP/FTPS control-channel session and RFC 1738 `CWD` state
//! (`C3-018`, `C3-019`, `C3-021`, `C3-023`, `C3-025`, `C3-026`).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use vortex_application::{AppResult, TransportMetrics};
use vortex_domain::OriginKey;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::FtpControlPool;
use crate::protocol::{
    FtpReply, FtpSecurityMode, FtpUrlTarget, contains_forbidden_wire_byte, map_ftp_reply_error,
    read_ftp_reply,
};
use crate::tls_session::IsolatedFtpsConfig;
use crate::transport::ControlStream;

/// Pool partitioning key isolating origins, security modes, credentials, and SSRF policy (`C3-025`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FtpPoolKey {
    pub(crate) origin: OriginKey,
    pub(crate) security_mode: FtpSecurityMode,
    pub(crate) credential_fingerprint: [u8; 32],
    pub(crate) enforce_public_ip: bool,
}

/// Active authenticated FTP/FTPS control channel.
pub(crate) struct ControlSession {
    pub(crate) reader: BufReader<ControlStream>,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) host: String,
    pub(crate) pool_key: FtpPoolKey,
    pub(crate) tls_session: Option<IsolatedFtpsConfig>,
    pub(crate) current_cwd: Vec<String>,
    pub(crate) cwd_supported: bool,
    pub(crate) data_tls_protected: bool,
    pub(crate) command_timeout: Duration,
    pub(crate) last_rtt_us: Option<u64>,
    pub(crate) min_rtt_us: Option<u64>,
    pub(crate) reused_connection: bool,
    pub(crate) trace_id: TraceId,
}

impl ControlSession {
    /// Builds [`TransportMetrics`] from this session's live RTT & `WindowedMinFilter` state.
    #[must_use]
    pub(crate) fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: self.last_rtt_us,
            min_rtt_us: self.min_rtt_us.or(self.last_rtt_us),
            is_proxied: false,
            reused_connection: self.reused_connection,
            is_http2: false,
            remote_ip: Some(self.peer_addr.ip()),
        }
    }

    /// Asserts that zero pipelined plaintext bytes remain buffered before TLS upgrade (`C3-018`).
    pub(crate) fn assert_empty_buffer_before_tls(&self, context: &str) -> AppResult<()> {
        if !self.reader.buffer().is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                self.trace_id,
                format!(
                    "FTPS {context} pipelined plaintext bytes detected before TLS handshake (CVE-2011-0411)"
                ),
            ));
        }
        Ok(())
    }

    /// Reads one bounded, strict-CRLF control reply under a single monotonic deadline (`C3-021`).
    pub(crate) async fn read_reply(&mut self) -> AppResult<FtpReply> {
        read_ftp_reply(&mut self.reader, self.command_timeout, self.trace_id).await
    }

    /// Reads a control reply with an explicit bounded timeout.
    pub(crate) async fn read_reply_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> AppResult<FtpReply> {
        read_ftp_reply(&mut self.reader, timeout, self.trace_id).await
    }

    /// Writes an FTP command line (`<cmd>\r\n`) without yet reading the reply (used before
    /// concurrent `RETR` `150` + data TLS handshake — `C3-020`).
    pub(crate) async fn write_command_only(&mut self, cmd: &str) -> AppResult<()> {
        if contains_forbidden_wire_byte(cmd.as_bytes()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                self.trace_id,
                "FTP command rejected due to forbidden CR/LF/NUL/IAC bytes",
            ));
        }
        let mut wire = Vec::with_capacity(cmd.len() + 2);
        wire.extend_from_slice(cmd.as_bytes());
        wire.extend_from_slice(b"\r\n");
        self.write_all_timed(&wire, cmd).await
    }

    /// Sends a command, awaits its reply, and records live command RTT into `pool` (`C3-025`).
    pub(crate) async fn send_command(
        &mut self,
        cmd: &str,
        pool: Option<&FtpControlPool>,
    ) -> AppResult<FtpReply> {
        let start_ns = pool.map(|p| p.clock.monotonic_ns());
        self.write_command_only(cmd).await?;
        let reply = self.read_reply().await?;
        if let (Some(p), Some(t0)) = (pool, start_ns) {
            let elapsed_ns = p.clock.monotonic_ns().saturating_sub(t0);
            let rtt_us = (elapsed_ns / 1_000).max(1);
            let min_us = p.record_rtt(&self.pool_key.origin, rtt_us);
            self.last_rtt_us = Some(rtt_us);
            self.min_rtt_us = Some(min_us);
        }
        Ok(reply)
    }

    /// Sends a pre-encoded zeroized credential wire buffer (`USER` / `PASS`) without logging it.
    pub(crate) async fn send_raw_secret(
        &mut self,
        wire: &[u8],
        label: &str,
    ) -> AppResult<FtpReply> {
        self.write_all_timed(wire, label).await?;
        self.read_reply().await
    }

    /// Writes raw bytes on the control socket under `command_timeout`.
    pub(crate) async fn write_all_timed(&mut self, wire: &[u8], label: &str) -> AppResult<()> {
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

    /// Navigates directory segments via RFC 1738 `CWD` (`C3-023`), returning the exact file
    /// argument to pass to `SIZE`, `MDTM`, and `RETR`. Gracefully falls back to full `remote_path`
    /// only when the server does not implement `CWD` (`502`) AND `file_segment` has no `%2F`.
    pub(crate) async fn ensure_cwd(
        &mut self,
        target: &FtpUrlTarget,
        pool: &FtpControlPool,
    ) -> AppResult<String> {
        if target.cwd_segments.is_empty() {
            if !self.current_cwd.is_empty() && self.cwd_supported {
                let root_reply = self.send_command("CWD /", Some(pool)).await?;
                if root_reply.code == 250 {
                    self.current_cwd.clear();
                } else {
                    return Ok(target.remote_path.clone());
                }
            }
            return Ok(if self.cwd_supported {
                target.file_segment.clone()
            } else {
                target.remote_path.clone()
            });
        }

        if !self.cwd_supported && !target.requires_cwd_isolation() {
            return Ok(target.remote_path.clone());
        }
        if self.current_cwd == target.cwd_segments {
            return Ok(target.file_segment.clone());
        }
        if !self.current_cwd.is_empty() {
            let reset = self.send_command("CWD /", Some(pool)).await?;
            if reset.code != 250 {
                return self.handle_cwd_failure(&reset, target);
            }
            self.current_cwd.clear();
        }
        for seg in &target.cwd_segments {
            let reply = self.send_command(&format!("CWD {seg}"), Some(pool)).await?;
            if reply.code != 250 {
                return self.handle_cwd_failure(&reply, target);
            }
            self.current_cwd.push(seg.clone());
        }
        Ok(target.file_segment.clone())
    }

    fn handle_cwd_failure(&mut self, reply: &FtpReply, target: &FtpUrlTarget) -> AppResult<String> {
        if matches!(reply.code, 500 | 502) && !target.requires_cwd_isolation() {
            self.cwd_supported = false;
            self.current_cwd.clear();
            return Ok(target.remote_path.clone());
        }
        Err(map_ftp_reply_error("CWD", reply, self.trace_id))
    }

    /// Sends `QUIT\r\n`, drains an optional `221` within a tight timeout, and emits TLS
    /// `close_notify` cleanly before closing the socket (`C3-019`).
    pub(crate) async fn quit_gracefully(mut self) {
        let quit_budget = Duration::from_millis(500);
        let wrote = tokio::time::timeout(quit_budget, async {
            let inner = self.reader.get_mut();
            inner.write_all(b"QUIT\r\n").await?;
            inner.flush().await
        })
        .await;
        if matches!(wrote, Ok(Ok(()))) {
            let _ = self
                .read_reply_with_timeout(Duration::from_millis(300))
                .await;
        }
        self.reader.get_mut().shutdown_cleanly(quit_budget).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use vortex_domain::CanonicalUrl;

    use super::*;

    #[test]
    fn control_session_reports_metrics_and_empty_buffer_purity() {
        let origin = CanonicalUrl::parse_download("ftp://files.example.org/a.bin", true)
            .unwrap()
            .into_origin_key();
        let key = FtpPoolKey {
            origin,
            security_mode: FtpSecurityMode::Plain,
            credential_fingerprint: [0_u8; 32],
            enforce_public_ip: true,
        };
        let session = ControlSession {
            reader: BufReader::new(ControlStream::Closed),
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 21),
            host: "files.example.org".to_owned(),
            pool_key: key,
            tls_session: None,
            current_cwd: Vec::new(),
            cwd_supported: true,
            data_tls_protected: false,
            command_timeout: Duration::from_secs(5),
            last_rtt_us: Some(4_200),
            min_rtt_us: Some(3_100),
            reused_connection: true,
            trace_id: TraceId::new(),
        };
        session.assert_empty_buffer_before_tls("test").unwrap();
        let m = session.transport_metrics();
        assert_eq!(m.rtt_us, Some(4_200));
        assert_eq!(m.min_rtt_us, Some(3_100));
        assert!(m.reused_connection);
        assert_eq!(
            m.remote_ip,
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
    }
}
