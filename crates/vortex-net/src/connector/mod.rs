//! DNS caching (`hickory-resolver`), Multi-IP CDN Striping + Slow/TLS-Failure IP Quarantine
//! (`C3-015`), Happy Eyeballs v2 (`RFC 8305`), `BoundedLruMap` anti-rebinding pins (`C3-008`),
//! warm-pool peer-IP SSRF re-verification (`C3-001`), lifetime-guarded [`TrackedTcpStream`]
//! (`C3-002`), and High-BDP Multi-Connection `HTTP/2` Pool (`16/64 MiB` windows — `C3-004`/`C3-005`).

mod dial;
pub mod h2_pool;
pub mod happy_eyeballs;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hickory_resolver::TokioResolver;
use http::Request;
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use tokio_rustls::TlsConnector;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

pub use h2_pool::{HTTP2_CONN_WINDOW_BYTES, HTTP2_MAX_FRAME_SIZE_BYTES, HTTP2_STREAM_WINDOW_BYTES};
pub use happy_eyeballs::{interleave_rfc8305_families, race_happy_eyeballs_with};

use dial::{build_tls_client_config, build_tokio_resolver};
use h2_pool::{CheckedOutHttp2Conn, H2PoolState};
use happy_eyeballs::{
    SLOW_IP_QUARANTINE_DURATION, TLS_FAIL_IP_QUARANTINE_DURATION, stripe_and_order_candidates,
};

use crate::headers::is_forbidden_ssrf_ip;
use crate::lru_pin::{
    BoundedLruMap, MAX_HOST_MIN_FILTERS, MAX_HOST_RR_CURSORS, MAX_IDLE_HTTP1_ORIGINS,
    MAX_PUBLIC_PINNED_HOSTS, MAX_QUARANTINED_IPS, normalize_fqdn,
};
use crate::metrics::{SocketMetricsProbe, WindowedMinFilter};

/// Maximum idle Keep-Alive HTTP/1.1 sockets retained per origin (`32`).
const MAX_IDLE_PER_ORIGIN: usize = 32;

/// Strict HTTP response header byte ceiling (`64 KiB` — `TH-27` Header-Bomb defense).
pub const MAX_HTTP1_HEADER_BUF_BYTES: usize = 64 * 1024;

/// High-throughput HTTP/1.1 socket read buffer (`512 KiB` — `P1.7-T03` / `ADR-021`).
pub const HTTP1_READ_BUF_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OriginKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    pub origin: OriginKey,
    pub enforce_public_ip: bool,
}

pub(crate) struct PooledHttp1Conn {
    pub sender: http1::SendRequest<Empty<Bytes>>,
    pub metrics_probe: SocketMetricsProbe,
    pub peer_ip: IpAddr,
    pub enforce_public_ip: bool,
    pub reused: bool,
}

/// Active checked-out HTTP/1.1 or HTTP/2 connection.
pub(crate) enum ActiveHttpConn {
    Http1(PooledHttp1Conn),
    Http2(CheckedOutHttp2Conn),
}

impl ActiveHttpConn {
    pub(crate) fn metrics_probe(&self) -> &SocketMetricsProbe {
        match self {
            Self::Http1(c) => &c.metrics_probe,
            Self::Http2(c) => &c.metrics_probe,
        }
    }

    pub(crate) const fn is_reused(&self) -> bool {
        match self {
            Self::Http1(c) => c.reused,
            Self::Http2(c) => c.reused,
        }
    }

    pub(crate) async fn send_request(
        &mut self,
        req: Request<Empty<Bytes>>,
    ) -> Result<http::Response<Incoming>, hyper::Error> {
        match self {
            Self::Http1(c) => c.sender.send_request(req).await,
            Self::Http2(c) => c.sender.send_request(req).await,
        }
    }
}

/// Shared connector + bounded HTTP/1.1 Keep-Alive & High-BDP Multi-Connection HTTP/2 pool.
#[derive(Clone)]
pub struct TransportPool {
    resolver: Arc<TokioResolver>,
    tls_connector: TlsConnector,
    enable_http2: bool,
    http2_prior_knowledge_for_test: bool,
    idle_http1_pool: Arc<Mutex<BoundedLruMap<PoolKey, Vec<PooledHttp1Conn>>>>,
    h2_pool: H2PoolState,
    host_min_filters: Arc<Mutex<BoundedLruMap<String, Arc<Mutex<WindowedMinFilter>>>>>,
    public_pinned_hosts: Arc<Mutex<BoundedLruMap<String, bool>>>,
    host_rr_cursors: Arc<Mutex<BoundedLruMap<String, usize>>>,
    quarantined_ips: Arc<Mutex<BoundedLruMap<IpAddr, Instant>>>,
    connect_timeout: Duration,
}

impl std::fmt::Debug for TransportPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportPool")
            .field("connect_timeout", &self.connect_timeout)
            .field("enable_http2", &self.enable_http2)
            .finish_non_exhaustive()
    }
}

impl TransportPool {
    /// Initializes [`TransportPool`] with High-BDP `HTTP/2` enabled (`ALPN: ["h2", "http/1.1"]`).
    ///
    /// # Errors
    /// Returns `VTX-NET-003` or `VTX-NET-001` if DNS or OS TLS certificate verifier init fails.
    pub fn new(connect_timeout: Duration) -> AppResult<Self> {
        Self::new_with_options(connect_timeout, true, false)
    }

    /// Initializes [`TransportPool`] with explicit `HTTP/2` and test prior-knowledge options.
    ///
    /// # Errors
    /// Returns `VTX-NET-003` or `VTX-NET-001` if DNS or OS TLS verifier init fails.
    pub fn new_with_options(
        connect_timeout: Duration,
        enable_http2: bool,
        http2_prior_knowledge_for_test: bool,
    ) -> AppResult<Self> {
        let resolver = build_tokio_resolver()?;
        let tls_cfg = build_tls_client_config(enable_http2)?;

        Ok(Self {
            resolver: Arc::new(resolver),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            enable_http2,
            http2_prior_knowledge_for_test,
            idle_http1_pool: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_IDLE_HTTP1_ORIGINS,
            ))),
            h2_pool: H2PoolState::new(),
            host_min_filters: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_HOST_MIN_FILTERS,
            ))),
            public_pinned_hosts: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_PUBLIC_PINNED_HOSTS,
            ))),
            host_rr_cursors: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_HOST_RR_CURSORS,
            ))),
            quarantined_ips: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_QUARANTINED_IPS,
            ))),
            connect_timeout,
        })
    }

    /// Validates a resolved IP set for `host` against SSRF & `BoundedLruMap` Anti-DNS-Rebinding
    /// pins (`TH-04` / `TH-26` / `C3-008`), returning RFC 8305 family-interleaved candidates.
    ///
    /// # Errors
    /// Returns `VTX-NET-001` on empty IP sets or `VTX-SEC-001` if a non-global IP is rejected.
    pub fn validate_and_order_resolved_ips(
        &self,
        host: &str,
        ips: Vec<IpAddr>,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<Vec<IpAddr>> {
        let normalized_host = normalize_fqdn(host);
        if ips.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("DNS returned 0 records for `{normalized_host}`"),
            ));
        }

        let was_pinned_public = self
            .public_pinned_hosts
            .lock()
            .ok()
            .and_then(|mut lru| lru.get(&normalized_host).copied())
            .unwrap_or(false);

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
                    "SSRF / Anti-DNS-Rebinding guard blocked non-global IP `{bad_ip}` for host `{normalized_host}` (TH-04 / TH-26)"
                ),
            ));
        }

        if all_public && let Ok(mut pins) = self.public_pinned_hosts.lock() {
            pins.insert(normalized_host.clone(), true);
        }

        Ok(self.stripe_and_filter_ips(&normalized_host, ips))
    }

    /// Resolves `host` via `hickory-resolver` and validates candidate IPs (`TH-04` / `TH-26`).
    pub(crate) async fn resolve_host_ips(
        &self,
        host: &str,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<Vec<IpAddr>> {
        let clean_host = host.trim().trim_matches(['[', ']']);
        let ips: Vec<IpAddr> = if let Ok(literal_ip) = clean_host.parse::<IpAddr>() {
            vec![literal_ip]
        } else {
            let lookup = self.resolver.lookup_ip(clean_host).await.map_err(|e| {
                VortexError::coded(
                    ErrorCode::NetDnsFailure,
                    trace_id,
                    format!(
                        "DNS lookup failed for `{}`: {e}",
                        normalize_fqdn(clean_host)
                    ),
                )
            })?;
            interleave_rfc8305_families(lookup.iter().collect())
        };
        self.validate_and_order_resolved_ips(host, ips, enforce_public_ip, trace_id)
    }

    /// Re-verifies a warm pooled socket's `peer_ip` against `is_forbidden_ssrf_ip` and
    /// `public_pinned_hosts` before reuse (`INV-NET-01` / `C3-001`).
    fn verify_pooled_peer_ip(
        &self,
        origin_host: &str,
        peer_ip: IpAddr,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let normalized = normalize_fqdn(origin_host);
        let pinned_public = self
            .public_pinned_hosts
            .lock()
            .ok()
            .and_then(|mut lru| lru.get(&normalized).copied())
            .unwrap_or(false);
        if (enforce_public_ip || pinned_public) && is_forbidden_ssrf_ip(peer_ip) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Blocked warm-pool connection reuse to non-global IP `{peer_ip}` for `{normalized}` (TH-04 / TH-26)"
                ),
            ));
        }
        Ok(())
    }

    /// Filters quarantined IPs and stripes healthy IPs per address family per RFC 8305 (`C3-015`).
    pub(crate) fn stripe_and_filter_ips(
        &self,
        normalized_host: &str,
        ips: Vec<IpAddr>,
    ) -> Vec<IpAddr> {
        if ips.len() <= 1 {
            return ips;
        }
        let now = Instant::now();
        let rr_cursor = self.next_rr_cursor(normalized_host);
        let mut q = self
            .quarantined_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.retain(|_, until| *until > now);
        stripe_and_order_candidates(ips, rr_cursor, |ip| q.contains_key(&ip))
    }

    fn next_rr_cursor(&self, normalized_host: &str) -> usize {
        let mut cursors = self
            .host_rr_cursors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = cursors.get_mut(&normalized_host.to_owned()) {
            let current = *entry;
            *entry = current.wrapping_add(1);
            current
        } else {
            cursors.insert(normalized_host.to_owned(), 1);
            0
        }
    }

    /// Quarantines a slow or TCP-failing Edge IP for `60s` (`P1.7-T05` / `C3-008`).
    pub fn quarantine_ip(&self, ip: IpAddr) {
        self.quarantine_ip_for(ip, SLOW_IP_QUARANTINE_DURATION);
    }

    /// Quarantines an Edge IP that failed a TLS handshake for `120s` (`C3-015`).
    pub fn quarantine_tls_failed_ip(&self, ip: IpAddr) {
        self.quarantine_ip_for(ip, TLS_FAIL_IP_QUARANTINE_DURATION);
    }

    fn quarantine_ip_for(&self, ip: IpAddr, ttl: Duration) {
        let now = Instant::now();
        let mut q = self
            .quarantined_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= MAX_QUARANTINED_IPS {
            q.retain(|_, until| *until > now);
        }
        q.insert(ip, now + ttl);
    }

    /// Marks `host` as public-pinned (normalized FQDN, used by Anti-DNS-Rebinding tests — `TH-26`).
    pub fn pin_host_as_public_for_test(&self, host: &str) {
        let mut pins = self
            .public_pinned_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pins.insert(normalize_fqdn(host), true);
    }

    /// Checks out a warm HTTP/2 or HTTP/1.1 connection (re-verifying `peer_ip` against SSRF/pins),
    /// or dials a fresh socket with single-flight cold-H2 coalescing (`C3-001`, `C3-005`).
    pub(crate) async fn checkout_or_connect(
        &self,
        origin: &OriginKey,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<ActiveHttpConn> {
        let pool_key = PoolKey {
            origin: origin.clone(),
            enforce_public_ip,
        };

        if let Some(conn) = self.try_checkout_warm(&pool_key, trace_id).await? {
            return Ok(conn);
        }

        let may_use_h2 =
            self.enable_http2 && (origin.scheme == "https" || self.http2_prior_knowledge_for_test);
        if may_use_h2 && let Some(dial_lock) = self.h2_pool.single_flight_lock(&pool_key) {
            let _guard = dial_lock.lock().await;
            if let Some(conn) = self.try_checkout_warm(&pool_key, trace_id).await? {
                return Ok(conn);
            }
            return self.dial_fresh(&pool_key, trace_id).await;
        }

        self.dial_fresh(&pool_key, trace_id).await
    }

    async fn try_checkout_warm(
        &self,
        pool_key: &PoolKey,
        trace_id: TraceId,
    ) -> AppResult<Option<ActiveHttpConn>> {
        if self.enable_http2 {
            while let Some(mut h2) = self.h2_pool.checkout_candidate(pool_key) {
                if let Err(err) = self.verify_pooled_peer_ip(
                    &pool_key.origin.host,
                    h2.peer_ip,
                    pool_key.enforce_public_ip,
                    trace_id,
                ) {
                    self.h2_pool.evict_conn(pool_key, h2.conn_id);
                    return Err(err);
                }
                if h2.sender.ready().await.is_ok() {
                    return Ok(Some(ActiveHttpConn::Http2(h2)));
                }
                self.h2_pool.evict_conn(pool_key, h2.conn_id);
            }
        }

        while let Some(mut h1) = self.pop_idle_http1(pool_key) {
            self.verify_pooled_peer_ip(
                &pool_key.origin.host,
                h1.peer_ip,
                pool_key.enforce_public_ip,
                trace_id,
            )?;
            if h1.sender.ready().await.is_ok() {
                h1.metrics_probe = h1.metrics_probe.mark_reused(None);
                h1.reused = true;
                return Ok(Some(ActiveHttpConn::Http1(h1)));
            }
        }
        Ok(None)
    }

    fn pop_idle_http1(&self, pool_key: &PoolKey) -> Option<PooledHttp1Conn> {
        let mut map = self
            .idle_http1_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let popped = map.get_mut(pool_key)?.pop();
        if map.peek(pool_key).is_some_and(Vec::is_empty) {
            let _ = map.remove(pool_key);
        }
        popped
    }

    /// Returns a healthy HTTP/1.1 Keep-Alive connection to the bounded idle pool or prunes dead H2.
    pub(crate) fn checkin(&self, origin: OriginKey, conn: ActiveHttpConn) {
        match conn {
            ActiveHttpConn::Http1(c) => {
                if c.sender.is_closed() {
                    return;
                }
                let key = PoolKey {
                    origin,
                    enforce_public_ip: c.enforce_public_ip,
                };
                let mut map = self
                    .idle_http1_pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(list) = map.get_mut(&key) {
                    if list.len() < MAX_IDLE_PER_ORIGIN {
                        list.push(c);
                    }
                } else {
                    map.insert(key, vec![c]);
                }
            }
            ActiveHttpConn::Http2(c) => {
                let key = PoolKey {
                    origin,
                    enforce_public_ip: c.enforce_public_ip,
                };
                if c.sender.is_closed() {
                    self.h2_pool.evict_conn(&key, c.conn_id);
                } else {
                    self.h2_pool.prune_closed(&key);
                }
            }
        }
    }

    /// Evicts a failed/aborted/`GOAWAY` connection cleanly (RAII lease decrements on drop).
    pub(crate) fn release_aborted(&self, origin: &OriginKey, conn: ActiveHttpConn) {
        if let ActiveHttpConn::Http2(c) = conn {
            let key = PoolKey {
                origin: origin.clone(),
                enforce_public_ip: c.enforce_public_ip,
            };
            if c.sender.is_closed() {
                self.h2_pool.evict_conn(&key, c.conn_id);
            } else {
                self.h2_pool.prune_closed(&key);
            }
        }
    }

    /// Force-evicts a pooled H2 handle after a `GOAWAY` or transport error before failover retry.
    pub(crate) fn evict_failed_conn(&self, origin: &OriginKey, conn: ActiveHttpConn) {
        if let ActiveHttpConn::Http2(c) = conn {
            let key = PoolKey {
                origin: origin.clone(),
                enforce_public_ip: c.enforce_public_ip,
            };
            self.h2_pool.evict_conn(&key, c.conn_id);
        }
    }

    /// Current count of warm idle HTTP/1.1 Keep-Alive or live HTTP/2 connections cached for origin.
    #[must_use]
    pub fn idle_connection_count(&self, scheme: &str, host: &str, port: u16) -> usize {
        let origin = OriginKey {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
        };
        let h1: usize = {
            let map = self
                .idle_http1_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            [false, true]
                .into_iter()
                .map(|enforce_public_ip| {
                    let key = PoolKey {
                        origin: origin.clone(),
                        enforce_public_ip,
                    };
                    map.peek(&key).map_or(0, Vec::len)
                })
                .sum()
        };
        h1 + self.h2_pool.live_conn_count_for_origin(&origin)
    }

    /// Active in-flight HTTP/2 stream count across live pooled connections for `(scheme, host, port)`.
    #[must_use]
    pub fn active_http2_streams(&self, scheme: &str, host: &str, port: u16) -> usize {
        let origin = OriginKey {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
        };
        self.h2_pool.active_streams_for_origin(&origin)
    }

    /// Current number of hosts retained in the bounded `public_pinned_hosts` LRU (`<= 4,096`).
    #[must_use]
    pub fn public_pinned_host_count(&self) -> usize {
        self.public_pinned_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Current number of quarantined edge IPs retained in the bounded LRU (`<= 2,048`).
    #[must_use]
    pub fn quarantined_ip_count(&self) -> usize {
        self.quarantined_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if `ip` is currently within its quarantine window.
    #[must_use]
    pub fn is_ip_quarantined(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let q = self
            .quarantined_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.peek(&ip).is_some_and(|&until| until > now)
    }

    pub(super) fn min_filter_for_host(&self, host: &str) -> Arc<Mutex<WindowedMinFilter>> {
        let key = normalize_fqdn(host);
        let mut map = self
            .host_min_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = map.get(&key) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(Mutex::new(WindowedMinFilter::default()));
        map.insert(key, Arc::clone(&fresh));
        fresh
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn stripes_multiple_cdn_ips_round_robin_and_quarantines_failed_ip() {
        let pool = TransportPool::new(Duration::from_secs(5)).unwrap();
        let ip1 = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 3));
        let all = vec![ip1, ip2, ip3];

        assert_eq!(
            pool.stripe_and_filter_ips("cdn.example", all.clone())
                .first(),
            Some(&ip1)
        );
        assert_eq!(
            pool.stripe_and_filter_ips("cdn.example", all.clone())
                .first(),
            Some(&ip2)
        );
        assert_eq!(
            pool.stripe_and_filter_ips("cdn.example", all.clone())
                .first(),
            Some(&ip3)
        );

        pool.quarantine_ip(ip2);
        let after = pool.stripe_and_filter_ips("cdn.example", all);
        assert_eq!(after.len(), 2);
        assert!(!after.contains(&ip2));
    }

    #[test]
    fn dual_stack_striping_preserves_rfc8305_family_interleaving() {
        let pool = TransportPool::new(Duration::from_secs(5)).unwrap();
        let v6a = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));
        let v6b = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2));
        let v4a = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1));
        let v4b = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 2));

        let first = pool.stripe_and_filter_ips("dual.example", vec![v6a, v6b, v4a, v4b]);
        assert_eq!(first, vec![v6a, v4a, v6b, v4b]);

        let second = pool.stripe_and_filter_ips("dual.example", vec![v6a, v6b, v4a, v4b]);
        assert_eq!(second, vec![v6b, v4b, v6a, v4a]);
    }
}
