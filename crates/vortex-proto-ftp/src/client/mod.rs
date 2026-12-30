//! Async Passive FTP / Explicit & Implicit FTPS [`FtpByteSource`] facade (`P2-T06` / `R3-T03`).
//!
//! Coordinates [`FtpResolver`] (`TH-26` + Happy Eyeballs v2), [`IsolatedFtpsConfig`] (`C3-020`),
//! [`FtpControlPool`] (`C3-025`), and [`FtpByteStream`] (`C3-019`) with `#![forbid(unsafe_code)]`.

mod config;
mod control_session;
mod transfer;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::ClientConfig;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, Clock, SystemClock};
use vortex_error::ErrorCode;

pub use config::FtpClientConfig;

use crate::pool::FtpControlPool;
#[cfg(any(test, feature = "test-utils"))]
use crate::pool::FtpPoolStats;
use crate::protocol::FtpUrlTarget;
use crate::ssrf::FtpResolver;
use crate::tls_session::build_base_tls_config;

/// Level 3 Passive FTP / Explicit & Implicit FTPS [`ByteSource`] adapter (`P2-T06` / `R3-T03`).
#[derive(Clone)]
pub struct FtpByteSource {
    pub(super) resolver: FtpResolver,
    pub(super) base_tls_config: Arc<ClientConfig>,
    pub(super) pool: FtpControlPool,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) config: FtpClientConfig,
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
        #[cfg(any(test, feature = "test-utils"))]
        let base_tls_config = build_base_tls_config(config.custom_tls_config.as_ref())?;
        #[cfg(not(any(test, feature = "test-utils")))]
        let base_tls_config = build_base_tls_config()?;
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
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn resolver(&self) -> &FtpResolver {
        &self.resolver
    }

    /// Returns a snapshot of current [`FtpControlPool`] metrics.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn pool_stats(&self) -> FtpPoolStats {
        self.pool.stats()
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
                let fresh = self.dial_fresh_for_target(&target, req.trace_id).await?;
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
                let fresh = self.dial_fresh_for_target(&target, req.trace_id).await?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::DownloadId;
    use vortex_error::TraceId;

    use super::*;

    #[tokio::test]
    async fn production_default_blocks_non_ftp_scheme_and_loopback_ignoring_http_redirect_flag() {
        let ftp = FtpByteSource::new(FtpClientConfig::default()).unwrap();
        let trace = TraceId::new();

        let http_req = ResourceRequest::new(DownloadId::new(), "https://example.org/a.bin", trace);
        assert_eq!(
            ftp.probe_and_stream(&http_req).await.unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let mut loopback_req =
            ResourceRequest::new(DownloadId::new(), "ftp://127.0.0.1:2121/a.bin", trace);
        loopback_req.allow_private_redirect = true;
        assert_eq!(
            ftp.probe_and_stream(&loopback_req)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(ftp.pool_stats().idle_sessions, 0);
    }
}
