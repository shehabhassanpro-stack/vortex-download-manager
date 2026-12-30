//! `TH-26` SSRF, `O(1)` `BoundedLruMap` Anti-DNS-Rebinding, Anti-FTP-Bounce passive target
//! verification, hardened last-tuple `PASV`/`EPSV` parsers, and RFC 8305 Happy Eyeballs v2 dialing
//! (`C3-022`, `C3-023`, `C3-025`).

mod happy_eyeballs;
mod passive;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use vortex_application::AppResult;
#[cfg(test)]
use vortex_domain::SystemClock;
use vortex_domain::{Clock, is_forbidden_ssrf_ip};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::lru_pin::{
    BoundedLruMap, MAX_HOST_RR_CURSORS, MAX_PUBLIC_PINNED_HOSTS, MAX_QUARANTINED_IPS,
    normalize_fqdn,
};

#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use happy_eyeballs::interleave_rfc8305_families;
pub(crate) use happy_eyeballs::{
    connect_configured_socket, race_happy_eyeballs_v2, rotate_per_family_and_interleave,
};
#[cfg(any(test, feature = "test-utils"))]
pub use happy_eyeballs::{interleave_rfc8305_families, race_happy_eyeballs_with};
pub(crate) use passive::verify_passive_data_target_for_control;
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use passive::{parse_epsv_port, parse_pasv_addr};
#[cfg(any(test, feature = "test-utils"))]
pub use passive::{parse_epsv_port, parse_pasv_addr, verify_passive_data_target};

/// Duration (`60s`) a slow or failing peer IP is quarantined from round-robin selection.
const SLOW_IP_QUARANTINE_DURATION: Duration = Duration::from_secs(60);

/// DNS resolver & `TH-26` `O(1)` `BoundedLruMap` Anti-DNS-Rebinding guard (`C3-022`).
#[derive(Clone)]
pub struct FtpResolver {
    resolver: Arc<TokioResolver>,
    clock: Arc<dyn Clock>,
    public_pinned_hosts: Arc<Mutex<BoundedLruMap<String, bool>>>,
    host_rr_cursors: Arc<Mutex<BoundedLruMap<String, usize>>>,
    quarantined_ips: Arc<Mutex<BoundedLruMap<IpAddr, u64>>>,
}

impl std::fmt::Debug for FtpResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpResolver").finish_non_exhaustive()
    }
}

impl FtpResolver {
    /// Initializes [`FtpResolver`] using system DNS (`hickory-resolver`) and [`SystemClock`].
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if system DNS configuration cannot be initialized.
    #[cfg(test)]
    pub(crate) fn new() -> AppResult<Self> {
        Self::with_clock(Arc::new(SystemClock::new()))
    }

    /// Initializes [`FtpResolver`] with an explicit deterministic [`Clock`].
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if system DNS configuration cannot be initialized.
    pub fn with_clock(clock: Arc<dyn Clock>) -> AppResult<Self> {
        let builder = TokioResolver::builder_tokio().map_err(|e| {
            VortexError::coded(
                ErrorCode::NetDnsFailure,
                TraceId::new(),
                format!("FTP DNS resolver config init error: {e}"),
            )
        })?;
        let resolver = builder.build().map_err(|e| {
            VortexError::coded(
                ErrorCode::NetDnsFailure,
                TraceId::new(),
                format!("FTP DNS resolver build error: {e}"),
            )
        })?;
        Ok(Self {
            resolver: Arc::new(resolver),
            clock,
            public_pinned_hosts: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_PUBLIC_PINNED_HOSTS,
            ))),
            host_rr_cursors: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_HOST_RR_CURSORS,
            ))),
            quarantined_ips: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_QUARANTINED_IPS,
            ))),
        })
    }

    /// Resolves `host` and validates every returned IP against `TH-26` + Anti-DNS-Rebinding.
    ///
    /// # Errors
    /// - `VTX-SEC-001` if any resolved IP is forbidden by `TH-26` / Anti-DNS-Rebinding.
    /// - `VTX-NET-001` if DNS resolution fails or returns 0 records.
    pub async fn resolve_and_validate(
        &self,
        host: &str,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<Vec<IpAddr>> {
        let normalized = normalize_fqdn(host);
        if normalized.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "FTP DNS lookup rejected empty host",
            ));
        }

        let ips: Vec<IpAddr> = if let Ok(literal) = normalized.parse::<IpAddr>() {
            vec![literal]
        } else {
            let lookup = self
                .resolver
                .lookup_ip(normalized.as_str())
                .await
                .map_err(|e| {
                    VortexError::coded(
                        ErrorCode::NetDnsFailure,
                        trace_id,
                        format!("FTP DNS lookup failed for `{normalized}`: {e}"),
                    )
                })?;
            interleave_rfc8305_families(lookup.iter().collect())
        };

        self.validate_and_order_resolved_ips(&normalized, ips, enforce_public_ip, trace_id)
    }

    /// Validates pre-resolved `ips` for `host` against `TH-26` and `O(1)` LRU public pins, then
    /// orders healthy candidates per RFC 8305 family-interleaved Round-Robin (`C3-022`, `C3-025`).
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if `ips` is empty or `VTX-SEC-001` on SSRF / DNS rebinding.
    pub fn validate_and_order_resolved_ips(
        &self,
        host: &str,
        ips: Vec<IpAddr>,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<Vec<IpAddr>> {
        let normalized = normalize_fqdn(host);
        if ips.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("FTP DNS lookup returned 0 records for `{normalized}`"),
            ));
        }

        let was_pinned_public = self.is_host_pinned_public(&normalized);
        let must_be_public = enforce_public_ip || was_pinned_public;
        let all_public = ips.iter().all(|&ip| !is_forbidden_ssrf_ip(ip));

        if must_be_public
            && !all_public
            && let Some(&bad_ip) = ips.iter().find(|&&ip| is_forbidden_ssrf_ip(ip))
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "TH-26 FTP SSRF / Anti-DNS-Rebinding guard blocked non-global IP `{bad_ip}` for `{normalized}`"
                ),
            ));
        }

        if all_public && let Ok(mut pins) = self.public_pinned_hosts.lock() {
            let _ = pins.insert(normalized.clone(), true);
        }

        Ok(self.stripe_and_filter_ips(&normalized, ips))
    }

    /// Returns `true` when `host` (trailing-dot normalized) is currently pinned public (`C3-022`).
    #[must_use]
    pub fn is_host_pinned_public(&self, host: &str) -> bool {
        let normalized = normalize_fqdn(host);
        self.public_pinned_hosts
            .lock()
            .ok()
            .and_then(|mut pins| pins.get(&normalized).copied())
            .unwrap_or(false)
    }

    /// Current count of public-pinned host entries retained in LRU.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn public_pinned_host_count(&self) -> usize {
        self.public_pinned_hosts.lock().map_or(0, |pins| pins.len())
    }

    /// Current count of quarantined peer IPs retained in LRU.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn quarantined_ip_count(&self) -> usize {
        self.quarantined_ips.lock().map_or(0, |q| q.len())
    }

    /// Quarantines a slow or unreachable peer IP for `60s`.
    pub fn quarantine_ip(&self, ip: IpAddr) {
        self.quarantine_ip_for(ip, SLOW_IP_QUARANTINE_DURATION);
    }

    /// Quarantines a peer IP for `ttl` using bounded `O(1)` LRU eviction (`C3-022`).
    pub fn quarantine_ip_for(&self, ip: IpAddr, ttl: Duration) {
        let ttl_ns = u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX);
        let now_ns = self.clock.monotonic_ns();
        let until_ns = now_ns.saturating_add(ttl_ns);
        if let Ok(mut q) = self.quarantined_ips.lock() {
            if q.len() >= MAX_QUARANTINED_IPS {
                q.retain(|_, &mut exp| exp > now_ns);
            }
            let _ = q.insert(ip, until_ns);
        }
    }

    /// Pins `host` as public (normalizing trailing dots) for Anti-DNS-Rebinding verification.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn pin_host_as_public_for_test(&self, host: &str) {
        let normalized = normalize_fqdn(host);
        if let Ok(mut pins) = self.public_pinned_hosts.lock() {
            let _ = pins.insert(normalized, true);
        }
    }

    fn stripe_and_filter_ips(&self, normalized_host: &str, ips: Vec<IpAddr>) -> Vec<IpAddr> {
        if ips.len() <= 1 {
            return ips;
        }
        let now_ns = self.clock.monotonic_ns();
        let healthy: Vec<IpAddr> = if let Ok(mut q) = self.quarantined_ips.lock() {
            q.retain(|_, &mut exp| exp > now_ns);
            let filtered: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| !q.contains_key(ip))
                .collect();
            if filtered.is_empty() { ips } else { filtered }
        } else {
            ips
        };
        if healthy.len() <= 1 {
            return healthy;
        }
        let host_key = normalized_host.to_owned();
        let cursor = self.host_rr_cursors.lock().map_or(0, |mut cursors| {
            let current = cursors.get(&host_key).copied().unwrap_or(0);
            let _ = cursors.insert(host_key, current.wrapping_add(1));
            current
        });
        rotate_per_family_and_interleave(healthy, cursor)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn parses_epsv_and_pasv_and_enforces_anti_ftp_bounce_th26() {
        let trace = TraceId::new();
        assert_eq!(
            parse_epsv_port("229 Entering Extended Passive Mode (|||41234|)", trace).unwrap(),
            41234
        );
        assert_eq!(
            parse_epsv_port("229 Extended (1) (~~~2125~)", trace).unwrap(),
            2125
        );
        assert!(parse_epsv_port("229 Entering Extended Passive Mode (|||0|)", trace).is_err());

        let (ip, port) =
            parse_pasv_addr("227 Entering (1,2) Passive (93,184,216,34,19,136).", trace).unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(port, 19 * 256 + 136);

        let peer = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let verified = verify_passive_data_target(peer, ip, port, false, trace).unwrap();
        assert_eq!(verified, SocketAddr::new(peer, port));

        assert_eq!(
            verify_passive_data_target(peer, peer, 22, false, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            verify_passive_data_target_for_control(
                SocketAddr::new(peer, 2121),
                peer,
                2121,
                false,
                trace,
            )
            .unwrap_err()
            .code(),
            ErrorCode::SecPolicyViolation
        );

        let imds = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        assert_eq!(
            verify_passive_data_target(peer, imds, 8080, false, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[tokio::test]
    async fn resolver_blocks_loopback_imds_and_rebind_th26() {
        let resolver = FtpResolver::new().unwrap();
        let trace = TraceId::new();
        for forbidden in ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"] {
            let err = resolver
                .resolve_and_validate(forbidden, true, trace)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        }
        resolver.pin_host_as_public_for_test("127.0.0.1");
        let rebind_err = resolver
            .resolve_and_validate("127.0.0.1", false, trace)
            .await
            .unwrap_err();
        assert_eq!(rebind_err.code(), ErrorCode::SecPolicyViolation);
    }
}
