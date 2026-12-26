//! Passive FTP and Explicit/Implicit FTPS [`vortex_application::ByteSource`] adapter
//! (`crates/vortex-proto-ftp` — Level 3, `P2-T06` / `R3-T03`).
//!
//! Strictly `#![forbid(unsafe_code)]`, 100% decoupled from sibling Level 3 `vortex-net`, and
//! implemented directly on workspace `tokio`, `tokio-rustls 0.26`, `rustls-platform-verifier`,
//! and `hickory-resolver` (zero duplicate TLS stacks, zero `openssl` / `native-tls`, zero
//! `danger_accept_invalid_certs`).
//!
//! Security & Protocol Guarantees:
//! - CVE-2011-0411 STARTTLS buffer-purity guard before `AUTH TLS` TLS upgrade (`C3-018`).
//! - Mandatory `226`/`250` completion check, `+1 B` `TH-27` over-delivery probe, and `ABOR`/`QUIT`
//!   teardown (`C3-019`).
//! - Per-control-session isolated FTPS `ClientSessionMemoryCache` and concurrent `150` + data TLS
//!   handshake (`C3-020`).
//! - Single monotonic total-reply deadline, strict `\r\n` framing, `100..=599` status codes, and
//!   Telnet `IAC` (`0xFF`) rejection (`C3-021`).
//! - `O(1)` `BoundedLruMap` Anti-DNS-Rebinding pins, privileged/control-port passive bounce block,
//!   direct-FTP SSRF isolation, non-`Basic` auth rejection, and zeroized credential decoding (`C3-022`).
//! - RFC 1738 segment-wise `%2F` `CWD` + `;type=` stripping, last-tuple `PASV`/`EPSV` parsers,
//!   stateful `EPSV` fallback, and fractional `MDTM` resume continuity (`C3-023`).
//! - Authenticated `FtpControlPool` (`45s` TTL, `15s` `NOOP` probe), `WindowedMinFilter` RTT
//!   tracking, and RFC 8305 Happy Eyeballs v2 dialing (`C3-025`).

#![forbid(unsafe_code)]

pub mod client;
mod handshake;
pub mod lru_pin;
pub mod pool;
pub mod protocol;
pub mod ssrf;
pub mod tls_session;
pub mod transfer_stream;
mod transport;

pub use client::{FtpByteSource, FtpClientConfig};
pub use lru_pin::{
    BoundedLruMap, MAX_HOST_MIN_FILTERS, MAX_HOST_RR_CURSORS, MAX_ORIGIN_CAPABILITIES,
    MAX_POOL_ORIGINS, MAX_PUBLIC_PINNED_HOSTS, MAX_QUARANTINED_IPS, normalize_fqdn,
};
pub use pool::FtpPoolStats;
pub use protocol::{
    DEFAULT_FTP_PORT, FtpCredentials, FtpReply, FtpSecurityMode, FtpUrlTarget, FtpsMode,
    IMPLICIT_FTPS_PORT, MAX_CONTROL_LINE_BYTES, MAX_CONTROL_REPLY_LINES, MdtmTimestamp,
    map_ftp_reply_error, parse_mdtm_response, parse_mdtm_validator, parse_size_reply,
    read_ftp_reply,
};
pub use ssrf::{
    FtpResolver, interleave_rfc8305_families, parse_epsv_port, parse_pasv_addr,
    race_happy_eyeballs_with, verify_passive_data_target, verify_passive_data_target_for_control,
};
pub use tls_session::IsolatedFtpsConfig;
pub use vortex_application::ProtocolRouterByteSource;

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-proto-ftp"
}
