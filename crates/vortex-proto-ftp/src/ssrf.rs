//! `TH-26` SSRF, Anti-DNS-Rebinding, and Anti-FTP-Bounce guards for `vortex-proto-ftp` (`P2-T06`).
//!
//! Uses the canonical pure `is_forbidden_ssrf_ip` classifier from `vortex-domain` (zero sibling
//! Level 3 dependencies!) so HTTP and FTP enforce identical IP security rules.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_resolver::TokioResolver;
use rustc_hash::FxHashMap;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpStream;
use vortex_application::AppResult;
use vortex_domain::is_forbidden_ssrf_ip;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Duration (`60s`) a slow or failing peer IP is quarantined from round-robin selection.
const SLOW_IP_QUARANTINE_DURATION: Duration = Duration::from_secs(60);

/// DNS resolver & `TH-26` Anti-DNS-Rebinding guard shared across FTP control/data sessions.
#[derive(Clone)]
pub struct FtpResolver {
    resolver: Arc<TokioResolver>,
    /// Hosts first resolved to global public IPs; a subsequent rebind to a private/loopback IP
    /// is unconditionally rejected with `VTX-SEC-001` (`TH-26`).
    public_pinned_hosts: Arc<Mutex<FxHashMap<String, bool>>>,
    /// Round-robin cursor per normalized hostname.
    host_rr_cursors: Arc<Mutex<FxHashMap<String, usize>>>,
    /// Temporarily quarantined slow/failing peer IPs.
    quarantined_ips: Arc<Mutex<FxHashMap<IpAddr, Instant>>>,
}

impl std::fmt::Debug for FtpResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpResolver").finish_non_exhaustive()
    }
}

impl FtpResolver {
    /// Initializes [`FtpResolver`] using system DNS configuration (`hickory-resolver`).
    ///
    /// # Errors
    /// Returns `VTX-NET-001` if system DNS configuration cannot be initialized.
    pub fn new() -> AppResult<Self> {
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
            public_pinned_hosts: Arc::new(Mutex::new(FxHashMap::default())),
            host_rr_cursors: Arc::new(Mutex::new(FxHashMap::default())),
            quarantined_ips: Arc::new(Mutex::new(FxHashMap::default())),
        })
    }

    /// Resolves `host` and validates **every** returned IP against `TH-26` when
    /// `enforce_public_ip` is `true` (or when `host` was previously pinned public).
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
        let clean_host = host.trim_matches(['[', ']']);
        let normalized = clean_host.to_ascii_lowercase();

        let ips: Vec<IpAddr> = if let Ok(literal) = clean_host.parse::<IpAddr>() {
            vec![literal]
        } else {
            let lookup = self.resolver.lookup_ip(clean_host).await.map_err(|e| {
                VortexError::coded(
                    ErrorCode::NetDnsFailure,
                    trace_id,
                    format!("FTP DNS lookup failed for `{clean_host}`: {e}"),
                )
            })?;
            interleave_v6_v4(lookup.iter().collect())
        };

        if ips.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("FTP DNS lookup returned 0 records for `{clean_host}`"),
            ));
        }

        let was_pinned_public = self
            .public_pinned_hosts
            .lock()
            .ok()
            .and_then(|pins| pins.get(&normalized).copied())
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
                    "TH-26 FTP SSRF / Anti-DNS-Rebinding guard blocked non-global control IP `{bad_ip}` for host `{clean_host}`"
                ),
            ));
        }

        if all_public && let Ok(mut pins) = self.public_pinned_hosts.lock() {
            if pins.len() > 2048 {
                pins.clear();
            }
            pins.insert(normalized.clone(), true);
        }

        Ok(self.stripe_and_filter_ips(&normalized, ips))
    }

    /// Quarantines a slow or unreachable peer IP for `60s`.
    pub fn quarantine_ip(&self, ip: IpAddr) {
        if let Ok(mut q) = self.quarantined_ips.lock() {
            if q.len() > 1024 {
                let now = Instant::now();
                q.retain(|_, &mut until| until > now);
            }
            q.insert(ip, Instant::now() + SLOW_IP_QUARANTINE_DURATION);
        }
    }

    /// Pins `host` as public (used in Anti-DNS-Rebinding security unit tests).
    pub fn pin_host_as_public_for_test(&self, host: &str) {
        if let Ok(mut pins) = self.public_pinned_hosts.lock() {
            pins.insert(host.trim().to_ascii_lowercase(), true);
        }
    }

    fn stripe_and_filter_ips(&self, normalized_host: &str, ips: Vec<IpAddr>) -> Vec<IpAddr> {
        if ips.len() <= 1 {
            return ips;
        }
        let now = Instant::now();
        let healthy: Vec<IpAddr> = if let Ok(mut q) = self.quarantined_ips.lock() {
            q.retain(|_, &mut until| until > now);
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

        let rot = self.host_rr_cursors.lock().map_or(0, |mut cursors| {
            if cursors.len() > 2048 {
                cursors.clear();
            }
            let entry = cursors.entry(normalized_host.to_owned()).or_insert(0);
            let current = *entry;
            *entry = current.wrapping_add(1);
            current % healthy.len()
        });

        let mut rotated = healthy;
        rotated.rotate_left(rot);
        rotated
    }
}

/// Strictly validates a passive (`EPSV` / `PASV`) data target **BEFORE** opening any data TCP
/// socket (`TH-26` Anti-FTP-Bounce & SSRF protection).
///
/// Rejects:
/// - Port `0` (`VTX-NET-005`)
/// - Any `data_ip` that does not match the verified `control_peer_ip` (`VTX-SEC-001` — blocks FTP
///   bounce attacks where a hostile server replies `227` pointing at `169.254.169.254` or another
///   internal host!)
/// - Any `data_ip` classified as forbidden by `TH-26` when `allow_private_network == false`
///   (`VTX-SEC-001`).
///
/// # Errors
/// Returns `VTX-SEC-001` on cross-IP FTP bounce or forbidden SSRF IP, or `VTX-NET-005` on port `0`.
pub fn verify_passive_data_target(
    control_peer_ip: IpAddr,
    data_ip: IpAddr,
    data_port: u16,
    allow_private_network: bool,
    trace_id: TraceId,
) -> AppResult<SocketAddr> {
    if data_port == 0 {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "FTP server advertised invalid passive data port 0",
        ));
    }

    let normalized_control = normalize_mapped_ip(control_peer_ip);
    let normalized_data = normalize_mapped_ip(data_ip);

    if normalized_data != normalized_control {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "TH-26 Anti-FTP-Bounce guard rejected PASV data IP `{data_ip}` differing from verified control peer `{control_peer_ip}`"
            ),
        ));
    }

    if !allow_private_network && is_forbidden_ssrf_ip(normalized_data) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("TH-26 FTP SSRF guard blocked non-global passive data IP `{data_ip}`"),
        ));
    }

    Ok(SocketAddr::new(control_peer_ip, data_port))
}

/// Parses an RFC 2428 `EPSV` reply (`229 Entering Extended Passive Mode (|||port|)`) into a TCP
/// port (`1..=65535`).
///
/// # Errors
/// Returns `VTX-NET-005` if the `229` reply syntax is malformed or port is `0`.
pub fn parse_epsv_port(reply_text: &str, trace_id: TraceId) -> AppResult<u16> {
    let start = reply_text.find('(').ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed EPSV 229 reply missing '('",
        )
    })?;
    let rest = reply_text.get(start + 1..).unwrap_or_default();
    let end = rest.find(')').ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed EPSV 229 reply missing ')'",
        )
    })?;
    let inner = rest.get(..end).unwrap_or_default();
    let bytes = inner.as_bytes();

    // RFC 2428 §3: `<d><d><d><tcp-port><d>` where `<d>` is ASCII 33..=126.
    let Some(&delim) = bytes.first() else {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Empty EPSV 229 parenthesized payload",
        ));
    };
    if !(33..=126).contains(&delim)
        || bytes.len() < 5
        || bytes.get(1) != Some(&delim)
        || bytes.get(2) != Some(&delim)
        || bytes.last() != Some(&delim)
    {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Invalid EPSV 229 delimiter format: `{inner}`"),
        ));
    }

    let port_str = inner.get(3..inner.len() - 1).unwrap_or_default();
    let port = port_str.parse::<u16>().map_err(|_| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Invalid EPSV 229 TCP port: `{port_str}`"),
        )
    })?;
    if port == 0 {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "EPSV 229 advertised TCP port 0",
        ));
    }
    Ok(port)
}

/// Parses an RFC 959 `PASV` reply (`227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`) into
/// `(IpAddr, u16)`.
///
/// # Errors
/// Returns `VTX-NET-005` if the `227` reply does not contain 6 valid `u8` octets or port is `0`.
pub fn parse_pasv_addr(reply_text: &str, trace_id: TraceId) -> AppResult<(IpAddr, u16)> {
    let start = reply_text.find('(').ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed PASV 227 reply missing '('",
        )
    })?;
    let rest = reply_text.get(start + 1..).unwrap_or_default();
    let end = rest.find(')').ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed PASV 227 reply missing ')'",
        )
    })?;
    let inner = rest.get(..end).unwrap_or_default();

    let mut octets = [0_u8; 6];
    let mut count = 0_usize;
    for part in inner.split(',') {
        if count >= 6 {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Malformed PASV 227 reply: too many tuple fields",
            ));
        }
        let val = part.trim().parse::<u8>().map_err(|_| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Malformed PASV 227 octet: `{part}`"),
            )
        })?;
        if let Some(slot) = octets.get_mut(count) {
            *slot = val;
        }
        count += 1;
    }

    if count != 6 {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Malformed PASV 227 reply: expected 6 fields, found {count}"),
        ));
    }

    let [h1, h2, h3, h4, p1, p2] = octets;
    let port = (u16::from(p1) << 8) | u16::from(p2);
    if port == 0 {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "PASV 227 advertised TCP port 0",
        ));
    }

    Ok((IpAddr::V4(Ipv4Addr::new(h1, h2, h3, h4)), port))
}

/// Connects a non-blocking TCP socket to a pre-verified [`SocketAddr`] with `TCP_NODELAY = true`,
/// keepalive enabled, and untouched `SO_RCVBUF` (preserving Windows TCP Auto-Tuning).
///
/// # Errors
/// Returns an `io::Error` if socket creation, connection, or timeout fails.
pub(crate) async fn connect_configured_socket(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    let _ = socket.set_keepalive(true);
    // CRITICAL (`Engineering-Standards.md` §2.3): NEVER call `socket.set_recv_buffer_size(...)`!

    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(err) if is_connect_in_progress(&err) => {}
        Err(err) => return Err(err),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;

    tokio::time::timeout(connect_timeout, stream.writable())
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "FTP TCP connect timed out")
        })??;

    if let Some(sock_err) = stream.take_error()? {
        return Err(sock_err);
    }
    Ok(stream)
}

fn is_connect_in_progress(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || matches!(err.raw_os_error(), Some(10035 | 115 | 36))
}

const fn normalize_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

fn interleave_v6_v4(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for ip in ips {
        if ip.is_ipv6() {
            v6.push(ip);
        } else {
            v4.push(ip);
        }
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_epsv_and_pasv_and_enforces_anti_ftp_bounce_th26() {
        let trace = TraceId::new();
        assert_eq!(
            parse_epsv_port("229 Entering Extended Passive Mode (|||41234|)", trace).unwrap(),
            41234
        );
        assert_eq!(
            parse_epsv_port("229 Entering Extended Passive Mode (###21000#)", trace).unwrap(),
            21000
        );
        assert!(parse_epsv_port("229 Entering Extended Passive Mode (|||0|)", trace).is_err());

        let (ip, port) =
            parse_pasv_addr("227 Entering Passive Mode (93,184,216,34,19,136).", trace).unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(port, 19 * 256 + 136);

        // Same public peer IP -> allowed
        let peer = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let verified = verify_passive_data_target(peer, ip, port, false, trace).unwrap();
        assert_eq!(verified, SocketAddr::new(peer, port));

        // Cross-IP FTP bounce targeting AWS IMDS 169.254.169.254 -> VTX-SEC-001!
        let imds = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let bounce_err = verify_passive_data_target(peer, imds, 80, false, trace).unwrap_err();
        assert_eq!(bounce_err.code(), ErrorCode::SecPolicyViolation);

        // Cross-IP FTP bounce even when allow_private_network == true -> STILL VTX-SEC-001!
        let local_peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let other_private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let bounce_private =
            verify_passive_data_target(local_peer, other_private, 8080, true, trace).unwrap_err();
        assert_eq!(bounce_private.code(), ErrorCode::SecPolicyViolation);

        // Loopback passive IP when allow_private_network == false -> VTX-SEC-001!
        let loopback_blocked =
            verify_passive_data_target(local_peer, local_peer, 21000, false, trace).unwrap_err();
        assert_eq!(loopback_blocked.code(), ErrorCode::SecPolicyViolation);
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
            assert_eq!(
                err.code(),
                ErrorCode::SecPolicyViolation,
                "expected VTX-SEC-001 for `{forbidden}`"
            );
        }

        // Anti-DNS-Rebinding: a host previously pinned public MUST reject private IP even if
        // `enforce_public_ip` is false on a subsequent call.
        resolver.pin_host_as_public_for_test("127.0.0.1");
        let rebind_err = resolver
            .resolve_and_validate("127.0.0.1", false, trace)
            .await
            .unwrap_err();
        assert_eq!(rebind_err.code(), ErrorCode::SecPolicyViolation);
    }
}
