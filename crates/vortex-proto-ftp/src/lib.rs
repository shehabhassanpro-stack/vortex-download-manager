//! Passive FTP and Explicit/Implicit FTPS [`vortex_application::ByteSource`] adapter
//! (`crates/vortex-proto-ftp` — Level 3, `P2-T06`, `R3-T03`, `R5-T07`).
//!
//! Strictly `#![forbid(unsafe_code)]`, 100% decoupled from sibling Level 3 `vortex-net`, and
//! implemented directly on workspace `tokio`, `tokio-rustls 0.26`, `rustls-platform-verifier`,
//! and `hickory-resolver` (zero duplicate TLS stacks, zero `openssl` / `native-tls`, zero
//! `danger_accept_invalid_certs`, zero `time` / direct `secrecy` dependencies).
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
//!   stateful `EPSV` fallback, and pure-Rust Gregorian fractional `MDTM` resume continuity (`C3-023`, `C3-027`).
//! - Authenticated `FtpControlPool` (`45s` TTL, `15s` `NOOP` probe), `WindowedMinFilter` RTT
//!   tracking, and RFC 8305 Happy Eyeballs v2 dialing (`C3-025`).

#![forbid(unsafe_code)]

mod client;
mod handshake;
mod lru_pin;
mod pool;
mod protocol;
mod ssrf;
mod tls_session;
mod transfer_stream;
mod transport;

pub use client::{FtpByteSource, FtpClientConfig};
pub use protocol::FtpsMode;

#[cfg(any(test, feature = "test-utils"))]
pub use pool::FtpPoolStats;
#[cfg(any(test, feature = "test-utils"))]
pub use protocol::{FtpUrlTarget, IMPLICIT_FTPS_PORT, read_ftp_reply};
#[cfg(any(test, feature = "test-utils"))]
pub use ssrf::{
    FtpResolver, interleave_rfc8305_families, parse_epsv_port, parse_pasv_addr,
    race_happy_eyeballs_with, verify_passive_data_target,
};

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-proto-ftp"
}
