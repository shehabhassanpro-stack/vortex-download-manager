//! Passive FTP and Explicit/Implicit FTPS [`vortex_application::ByteSource`] adapter
//! (`crates/vortex-proto-ftp` — Level 3, `P2-T06`).
//!
//! Strictly `#![forbid(unsafe_code)]`, 100% decoupled from sibling Level 3 `vortex-net`, and
//! implemented directly on workspace `tokio`, `tokio-rustls 0.26`, `rustls-platform-verifier`,
//! and `hickory-resolver` (zero duplicate TLS stacks, zero `openssl` / `native-tls`, zero
//! `danger_accept_invalid_certs`).
//!
//! Security & Protocol Guarantees:
//! - Canonical `TH-26` control-socket SSRF + Anti-DNS-Rebinding guard via `vortex_domain::is_forbidden_ssrf_ip`.
//! - Strict `EPSV` (RFC 2428) with `PASV` (RFC 959) fallback and **Anti-FTP-Bounce** rejection
//!   (`VTX-SEC-001`) BEFORE opening any passive data TCP socket.
//! - RFC 3659 `SIZE` + `MDTM` + `REST` range verification (`VTX-RES-003` on remote mutation).
//! - RFC 4217 Explicit (`AUTH TLS` + `PBSZ 0` + `PROT P`) & Implicit FTPS with TLS session reuse.
//! - `TH-27` bounded control reply reader (`8 KiB`/line, `64` lines) and exact data over-delivery cap.
//! - Zero-Leakage credential redaction (`RedactedUrl`, `SecretString`, `Zeroizing` `PASS` buffer).

#![forbid(unsafe_code)]

pub mod client;
pub mod protocol;
pub mod ssrf;
mod transport;

pub use client::{FtpByteSource, FtpClientConfig};
pub use protocol::{
    DEFAULT_FTP_PORT, FtpCredentials, FtpReply, FtpUrlTarget, FtpsMode, IMPLICIT_FTPS_PORT,
    MAX_CONTROL_LINE_BYTES, MAX_CONTROL_REPLY_LINES, map_ftp_reply_error, parse_mdtm_validator,
    parse_size_reply, read_ftp_reply,
};
pub use ssrf::{FtpResolver, parse_epsv_port, parse_pasv_addr, verify_passive_data_target};
pub use vortex_application::ProtocolRouterByteSource;

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-proto-ftp"
}
