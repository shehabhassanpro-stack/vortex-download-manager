//! Configuration types for [`super::HttpByteSource`] (`P1-T14`..`P1-T17`, `C3-016`, `C3-017`).

use std::time::Duration;

use crate::resilience::{DEFAULT_CIRCUIT_FAILURE_THRESHOLD, DEFAULT_CIRCUIT_OPEN_MS};

/// Configuration options for [`super::HttpByteSource`].
#[derive(Debug, Clone, Copy)]
pub struct HttpClientConfig {
    /// TCP + TLS handshake timeout (`default 10s`).
    pub connect_timeout: Duration,
    /// Stall watchdog per-chunk idle timeout (`default 30s` — `§30.2`).
    pub idle_read_timeout: Duration,
    /// Consecutive transient failures before opening host circuit (`default 5`).
    pub circuit_failure_threshold: u32,
    /// Circuit open cooldown (`default 15s`).
    pub circuit_open_cooldown_ms: u64,
    /// Allow direct dials to private/loopback networks (`false` by default — `TH-26` SSRF defense!).
    pub allow_private_network: bool,
    /// Enable High-BDP `HTTP/2` (`ALPN: ["h2", "http/1.1"]`, `16/64 MiB` windows — `P1.7-T04`).
    pub enable_http2: bool,
    /// Test-only cleartext HTTP/2 prior knowledge for local `tools/test-lab` H2 tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub http2_prior_knowledge_for_test: bool,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            idle_read_timeout: Duration::from_secs(30),
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_open_cooldown_ms: DEFAULT_CIRCUIT_OPEN_MS,
            allow_private_network: false,
            enable_http2: true,
            #[cfg(any(test, feature = "test-utils"))]
            http2_prior_knowledge_for_test: false,
        }
    }
}

impl HttpClientConfig {
    /// Configuration for local `tools/test-lab` (`127.0.0.1`) integration tests; cross-origin
    /// SSRF redirects and public-to-private DNS rebinding remain strictly blocked (`TH-04` / `TH-26`)!
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_local_testing() -> Self {
        Self {
            allow_private_network: true,
            ..Self::default()
        }
    }

    /// Configuration for local `tools/test-lab` cleartext HTTP/2 (`h2c`) integration tests (`P1.7-T04`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_local_h2_testing() -> Self {
        Self {
            allow_private_network: true,
            enable_http2: true,
            http2_prior_knowledge_for_test: true,
            ..Self::default()
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn http2_prior_knowledge(&self) -> bool {
        self.http2_prior_knowledge_for_test
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_enforces_production_ssrf_and_http2_defaults() {
        let cfg = HttpClientConfig::default();
        assert!(!cfg.allow_private_network);
        assert!(cfg.enable_http2);
        assert!(!cfg.http2_prior_knowledge());
        assert_eq!(cfg.connect_timeout, Duration::from_secs(10));
        assert_eq!(cfg.idle_read_timeout, Duration::from_secs(30));

        let local = HttpClientConfig::for_local_testing();
        assert!(local.allow_private_network);
        assert!(!local.http2_prior_knowledge());

        let local_h2 = HttpClientConfig::for_local_h2_testing();
        assert!(local_h2.allow_private_network);
        assert!(local_h2.enable_http2);
        assert!(local_h2.http2_prior_knowledge_for_test);
    }
}
