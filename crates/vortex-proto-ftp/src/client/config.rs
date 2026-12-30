//! Configuration for [`super::FtpByteSource`] (`P2-T06`, `R3-T03`, `C3-026`, `C3-027`).

#[cfg(any(test, feature = "test-utils"))]
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(test, feature = "test-utils"))]
use rustls::ClientConfig;

use crate::protocol::FtpsMode;

/// Configuration for [`super::FtpByteSource`].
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
    /// Test-only custom `rustls::ClientConfig` for deterministic local FTPS integration tests
    /// using an ephemeral test root CA; production always uses `rustls-platform-verifier`.
    #[cfg(any(test, feature = "test-utils"))]
    pub custom_tls_config: Option<Arc<ClientConfig>>,
}

impl std::fmt::Debug for FtpClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("FtpClientConfig");
        s.field("connect_timeout", &self.connect_timeout)
            .field("command_timeout", &self.command_timeout)
            .field("stall_timeout", &self.stall_timeout)
            .field("allow_private_network", &self.allow_private_network)
            .field("ftps_mode", &self.ftps_mode);
        #[cfg(any(test, feature = "test-utils"))]
        s.field("has_custom_tls_config", &self.custom_tls_config.is_some());
        s.finish()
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
            #[cfg(any(test, feature = "test-utils"))]
            custom_tls_config: None,
        }
    }
}

impl FtpClientConfig {
    /// Local loopback testing configuration (`allow_private_network = true`, tight timeouts).
    #[cfg(any(test, feature = "test-utils"))]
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use vortex_application::ResourceRequest;
    use vortex_domain::DownloadId;
    use vortex_error::TraceId;

    use super::*;
    use crate::protocol::{FtpSecurityMode, FtpUrlTarget};

    #[test]
    fn default_config_enforces_production_ssrf_and_wires_all_ftps_modes() {
        let cfg = FtpClientConfig::default();
        assert!(!cfg.allow_private_network);
        assert_eq!(cfg.ftps_mode, FtpsMode::Auto);
        assert!(cfg.custom_tls_config.is_none());

        let local = FtpClientConfig::for_local_testing();
        assert!(local.allow_private_network);
        assert_eq!(local.connect_timeout, Duration::from_secs(5));

        let plain_req = ResourceRequest::new(
            DownloadId::new(),
            "ftp://files.example.org/pub/a.bin",
            TraceId::new(),
        );
        let plain_target = FtpUrlTarget::from_request(&plain_req).unwrap();
        assert_eq!(
            plain_target.resolve_security_mode(FtpsMode::Auto),
            FtpSecurityMode::Plain
        );
        assert_eq!(
            plain_target.resolve_security_mode(FtpsMode::Explicit),
            FtpSecurityMode::ExplicitTls
        );
        assert_eq!(
            plain_target.resolve_security_mode(FtpsMode::Implicit),
            FtpSecurityMode::ImplicitTls
        );

        let implicit_req = ResourceRequest::new(
            DownloadId::new(),
            "ftps://secure.example.org/pub/a.bin",
            TraceId::new(),
        );
        let implicit_target = FtpUrlTarget::from_request(&implicit_req).unwrap();
        assert_eq!(
            implicit_target.resolve_security_mode(FtpsMode::Auto),
            FtpSecurityMode::ImplicitTls
        );
        assert_eq!(
            implicit_target.resolve_security_mode(FtpsMode::Explicit),
            FtpSecurityMode::ExplicitTls
        );
    }
}
