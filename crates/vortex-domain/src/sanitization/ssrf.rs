//! Complete RFC 6890 + IPv6-transition SSRF & Anti-DNS-Rebinding IP classifier (`TH-26` / `C1-063`).
//!
//! Pure `const fn` CIDR bitmask predicates with zero I/O and zero heap allocations, shared across
//! Level 3 protocol adapters (`vortex-net`, `vortex-proto-ftp`, `vortex-media`) and clipboard guards.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Canonical zero-I/O `TH-26` / `TH-04` SSRF & Anti-DNS-Rebinding IP classification policy.
///
/// Returns `true` if `ip` belongs to any non-global IPv4 or IPv6 range (including RFC 1918,
/// loopback, link-local / cloud IMDS `169.254.169.254`, CGNAT `100.64.0.0/10`, `0.0.0.0/8`,
/// IETF protocol assignments `192.0.0.0/24`, deprecated 6to4 relay `192.88.99.0/24`, benchmarking
/// `198.18.0.0/15`, documentation, multicast, reserved `240.0.0.0/4`, ULA `fc00::/7`, link-local
/// `fe80::/10`, deprecated site-local `fec0::/10`, discard `100::/64`, IPv6 documentation
/// `2001:db8::/32` & `3fff::/20`, IETF/Teredo/benchmarking `2001::/23`, deprecated `::/96`,
/// IPv4-mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`,
/// or 6to4 `2002::/16` embedding a forbidden IPv4).
#[must_use]
pub const fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

/// Returns `true` if an IPv4 address belongs to any non-global or special-purpose RFC 6890 block.
#[must_use]
pub const fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // "This network" `0.0.0.0/8` (RFC 791 / RFC 6890)
        || a == 0
        // Shared CGNAT space `100.64.0.0/10` (RFC 6598)
        || (a == 100 && (b & 0xC0) == 64)
        // IETF Protocol Assignments `192.0.0.0/24` (RFC 6890)
        || (a == 192 && b == 0 && c == 0)
        // Deprecated 6to4 Relay Anycast `192.88.99.0/24` (RFC 7526)
        || (a == 192 && b == 88 && c == 99)
        // Benchmarking `198.18.0.0/15` (RFC 2544)
        || (a == 198 && (b & 0xFE) == 18)
        // Reserved for Future Use `240.0.0.0/4` (RFC 1112)
        || a >= 240
}

/// Returns `true` if an IPv6 address is non-global or embeds a forbidden IPv4 transition target.
#[must_use]
pub const fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();

    // 1. Deprecated IPv4-compatible `::/96` (including `::` unspecified and `::1` loopback).
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return true;
    }

    // 2. IPv4-mapped `::ffff:0:0/96` (RFC 4291) & SIIT IPv4-translated `::ffff:0:0:0/96` (RFC 2765).
    if s0 == 0
        && s1 == 0
        && s2 == 0
        && s3 == 0
        && ((s4 == 0 && s5 == 0xffff) || (s4 == 0xffff && s5 == 0))
    {
        return is_forbidden_v4(segments_to_v4(s6, s7));
    }

    // 3. NAT64 Well-Known Prefix `64:ff9b::/96` (RFC 6052) & Local-Use `64:ff9b:1::/48` (RFC 8215).
    if s0 == 0x0064 && s1 == 0xff9b {
        if s2 == 0x0001 {
            return true;
        }
        if s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
            return is_forbidden_v4(segments_to_v4(s6, s7));
        }
    }

    // 4. 6to4 `2002::/16` (RFC 3056) embeds IPv4 in `s1, s2`.
    if s0 == 0x2002 {
        return is_forbidden_v4(segments_to_v4(s1, s2));
    }

    // 5. Teredo `2001:0000::/32` (RFC 4380) & IETF `2001::/23` (incl. Benchmarking `2001:2::/48`).
    if s0 == 0x2001 && (s1 & 0xfe00) == 0x0000 {
        return true;
    }

    // 6. Discard-Only `100::/64` (RFC 6666).
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return true;
    }

    // 7. Documentation `2001:db8::/32` (RFC 3849) & `3fff::/20` (RFC 9637).
    if (s0 == 0x2001 && s1 == 0x0db8) || (s0 == 0x3fff && (s1 & 0xf000) == 0) {
        return true;
    }

    // 8. Unique-Local `fc00::/7`, Link-Local `fe80::/10`, Deprecated Site-Local `fec0::/10`, Multicast `ff00::/8`.
    (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 & 0xff00) == 0xff00
}

const fn segments_to_v4(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_th26_ssrf_ip_classifier_blocks_private_loopback_imds_and_allows_global() {
        let forbidden = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::93.184.216.34",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "2001:2::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2002:7f00:0001::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.8",
            "::ffff:0:127.0.0.1",
        ];
        for raw in forbidden {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_forbidden_ssrf_ip(ip), "expected {ip} to be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700::1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "64:ff9b::93.184.216.34",
            "::ffff:93.184.216.34",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_forbidden_ssrf_ip(ip), "expected {ip} to be allowed");
        }
    }
}
