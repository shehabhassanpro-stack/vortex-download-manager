//! Passive (`EPSV`/`PASV`) last-tuple parsing and `TH-26` Anti-FTP-Bounce target verification
//! (`C3-022`, `C3-023`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use vortex_application::AppResult;
use vortex_domain::is_forbidden_ssrf_ip;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Minimum non-privileged TCP port allowed for passive FTP data channels (`C3-022`).
const MIN_PASSIVE_DATA_PORT: u16 = 1024;

/// Validates a passive (`EPSV`/`PASV`) data target BEFORE dialing TCP (`TH-26` + `C3-022`),
/// rejecting port `0` (`VTX-NET-005`), privileged ports `1..=1023` (`VTX-SEC-001`), cross-IP
/// bounce (`VTX-SEC-001`), and forbidden non-global IPs when `!allow_private_network`.
///
/// # Errors
/// Returns `VTX-NET-005` on port `0` or `VTX-SEC-001` on policy violations.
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
    if data_port < MIN_PASSIVE_DATA_PORT {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "TH-26 Anti-FTP-Bounce guard rejected privileged passive data port {data_port} (< 1024)"
            ),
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

/// Validates a passive (`EPSV`/`PASV`) data target against both [`verify_passive_data_target`]
/// AND `data_port != control_peer.port()` (blocking control-port self-bounce even on high ports —
/// `C3-022`).
///
/// # Errors
/// Returns `VTX-NET-005` on port `0` or `VTX-SEC-001` on bounce / SSRF / privileged / control port.
pub fn verify_passive_data_target_for_control(
    control_peer: SocketAddr,
    data_ip: IpAddr,
    data_port: u16,
    allow_private_network: bool,
    trace_id: TraceId,
) -> AppResult<SocketAddr> {
    let verified = verify_passive_data_target(
        control_peer.ip(),
        data_ip,
        data_port,
        allow_private_network,
        trace_id,
    )?;
    if data_port == control_peer.port() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "TH-26 Anti-FTP-Bounce guard rejected passive data port {data_port} matching control port"
            ),
        ));
    }
    Ok(verified)
}

/// Parses an RFC 2428 `EPSV` reply (`229 ... (<d><d><d><port><d>)`), scanning from the final
/// parenthesized group across single- or multi-line replies and accepting any ASCII `33..=126`
/// delimiter (`C3-021`, `C3-023`).
///
/// # Errors
/// Returns `VTX-NET-005` if no valid non-zero RFC 2428 port tuple exists.
pub fn parse_epsv_port(reply_text: &str, trace_id: TraceId) -> AppResult<u16> {
    for inner in parenthesized_groups_rev(reply_text) {
        if let Some(port) = try_parse_epsv_inner(inner) {
            return Ok(port);
        }
    }
    Err(VortexError::coded(
        ErrorCode::NetMalformedResponse,
        trace_id,
        "Malformed EPSV 229 reply missing valid (<d><d><d><port><d>) tuple",
    ))
}

/// Parses an RFC 959 `PASV` reply (`227 ... (h1,h2,h3,h4,p1,p2)`), scanning from the final valid
/// parenthesized 6-octet tuple (immune to decoy parens like `227 Entering (1,2) Passive (...)`)
/// with bare-tuple fallback (`C3-023`).
///
/// # Errors
/// Returns `VTX-NET-005` if no valid 6-`u8` tuple with non-zero port exists.
pub fn parse_pasv_addr(reply_text: &str, trace_id: TraceId) -> AppResult<(IpAddr, u16)> {
    for inner in parenthesized_groups_rev(reply_text) {
        if let Some(parsed) = try_parse_pasv_tuple(inner) {
            return Ok(parsed);
        }
    }
    if let Some(parsed) = try_parse_bare_pasv_tuple(reply_text) {
        return Ok(parsed);
    }
    Err(VortexError::coded(
        ErrorCode::NetMalformedResponse,
        trace_id,
        "Malformed PASV 227 reply missing valid 6-octet (h1,h2,h3,h4,p1,p2) tuple",
    ))
}

fn parenthesized_groups_rev(text: &str) -> Vec<&str> {
    let mut groups = Vec::new();
    let bytes = text.as_bytes();
    let mut idx = bytes.len();
    while idx > 0 {
        idx -= 1;
        if bytes.get(idx) == Some(&b')')
            && let Some(open) = text.get(..idx).and_then(|prefix| prefix.rfind('('))
            && let Some(inner) = text.get(open + 1..idx)
        {
            groups.push(inner);
            idx = open;
        }
    }
    groups
}

fn try_parse_epsv_inner(inner: &str) -> Option<u16> {
    let bytes = inner.as_bytes();
    let &delim = bytes.first()?;
    if !(33..=126).contains(&delim)
        || bytes.len() < 5
        || bytes.get(1) != Some(&delim)
        || bytes.get(2) != Some(&delim)
        || bytes.last() != Some(&delim)
    {
        return None;
    }
    let port_str = inner.get(3..inner.len() - 1)?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn try_parse_pasv_tuple(inner: &str) -> Option<(IpAddr, u16)> {
    let mut octets = [0_u8; 6];
    let mut count = 0_usize;
    for part in inner.split(',') {
        if count >= 6 {
            return None;
        }
        let val = part.trim().parse::<u8>().ok()?;
        if let Some(slot) = octets.get_mut(count) {
            *slot = val;
        }
        count += 1;
    }
    if count != 6 {
        return None;
    }
    let [h1, h2, h3, h4, p1, p2] = octets;
    let port = (u16::from(p1) << 8) | u16::from(p2);
    (port != 0).then_some((IpAddr::V4(Ipv4Addr::new(h1, h2, h3, h4)), port))
}

fn try_parse_bare_pasv_tuple(text: &str) -> Option<(IpAddr, u16)> {
    for token in text.split_whitespace().rev() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_digit());
        if trimmed.contains(',')
            && let Some(parsed) = try_parse_pasv_tuple(trimmed)
        {
            return Some(parsed);
        }
    }
    None
}

const fn normalize_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}
