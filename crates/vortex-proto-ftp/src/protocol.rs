//! Pure RFC 959 / RFC 1738 / RFC 2428 / RFC 3659 / RFC 4217 FTP protocol facade
//! (`C3-020`, `C3-021`, `C3-022`, `C3-023`).

mod mdtm;
mod reply;
mod url;

use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub(crate) use mdtm::{
    MdtmTimestamp, extract_mdtm_etag_token, parse_mdtm_from_reply, parse_size_from_reply,
};
#[cfg(test)]
pub(crate) use mdtm::{parse_mdtm_response, parse_mdtm_validator};
pub(crate) use reply::FtpReply;
pub use reply::read_ftp_reply;
pub use url::FtpUrlTarget;

/// Default FTP control port (RFC 959 / RFC 4217 Explicit FTPS).
pub(crate) const DEFAULT_FTP_PORT: u16 = 21;

/// Standard Implicit FTPS control port (RFC 4217 legacy implicit TLS — default for `ftps://`).
pub const IMPLICIT_FTPS_PORT: u16 = 990;

/// Maximum bytes accepted in a single FTP control response line (`TH-27` memory-bomb defense).
pub(crate) const MAX_CONTROL_LINE_BYTES: usize = 8 * 1024;

/// Maximum lines accepted in a multi-line FTP control response (`TH-27` memory-bomb defense).
pub(crate) const MAX_CONTROL_REPLY_LINES: usize = 64;

/// Controls TLS negotiation mode for FTP/FTPS connections (`RFC 4217`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FtpsMode {
    /// Implicit TLS on `ftps://` port `990` (default for `ftps://`); Explicit `AUTH TLS` on
    /// `ftps://` with an explicit non-`990` port; plain FTP on `ftp://`.
    #[default]
    Auto,
    /// Always negotiate Explicit FTPS (`AUTH TLS` -> TLS handshake -> `PBSZ 0` -> `PROT P`).
    Explicit,
    /// Always initiate Implicit FTPS (TLS immediately on TCP connect, then `PBSZ 0` + `PROT P`).
    Implicit,
}

/// Resolved concrete transport security mode for an FTP/FTPS control connection (`C3-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FtpSecurityMode {
    /// Unencrypted FTP control and data channels.
    Plain,
    /// Explicit FTPS (`220` -> `AUTH TLS` `234` -> TLS upgrade -> `PBSZ 0` -> `PROT P`).
    ExplicitTls,
    /// Implicit FTPS (TLS immediately on TCP connect -> `220` -> `PBSZ 0` -> `PROT P`).
    ImplicitTls,
}

impl FtpSecurityMode {
    /// Returns `true` when both control and data channels are TLS-protected.
    #[must_use]
    pub const fn uses_tls(self) -> bool {
        !matches!(self, Self::Plain)
    }
}

/// Zeroized FTP login credentials (`Zero-Leakage`: never logged or displayed in plaintext).
#[derive(Clone)]
pub(crate) struct FtpCredentials {
    /// FTP username (`USER`), zeroized on drop.
    pub username: SecretString,
    /// FTP password (`PASS`), zeroized on drop.
    pub password: SecretString,
}

impl std::fmt::Debug for FtpCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpCredentials")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Maps an unexpected FTP reply code to the canonical Vortex [`ErrorCode`].
#[must_use]
pub(crate) fn map_ftp_reply_error(
    command: &str,
    reply: &FtpReply,
    trace_id: TraceId,
) -> VortexError {
    let code = match reply.code {
        332 | 530 | 532 => ErrorCode::AuthRequired,
        550 | 553 => ErrorCode::ResNotFound,
        452 => ErrorCode::DiskInsufficientSpace,
        400..=499 => ErrorCode::NetConnectionLost,
        522 | 534..=536 => ErrorCode::NetTlsCertificate,
        _ => ErrorCode::NetMalformedResponse,
    };
    VortexError::coded(
        code,
        trace_id,
        format!("FTP `{command}` failed with status {}", reply.code),
    )
}

/// Formats an FTP `PASS` command inside a [`Zeroizing`] byte buffer (`Zero-Leakage`).
#[must_use]
pub(crate) fn encode_pass_command(password: &SecretString) -> Zeroizing<Vec<u8>> {
    let secret = password.expose_secret().as_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(secret.len() + 7));
    buf.extend_from_slice(b"PASS ");
    buf.extend_from_slice(secret);
    buf.extend_from_slice(b"\r\n");
    buf
}

/// Formats an FTP `USER` command inside a [`Zeroizing`] byte buffer.
#[must_use]
pub(crate) fn encode_user_command(username: &SecretString) -> Zeroizing<Vec<u8>> {
    let user = username.expose_secret().as_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(user.len() + 7));
    buf.extend_from_slice(b"USER ");
    buf.extend_from_slice(user);
    buf.extend_from_slice(b"\r\n");
    buf
}

/// Checks whether a command argument or wire buffer contains `\r`, `\n`, `\0`, or Telnet `IAC` (`0xFF`).
#[must_use]
pub(crate) fn contains_forbidden_wire_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n' | b'\0' | 0xFF))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::BufReader;
    use vortex_application::ResourceRequest;
    use vortex_domain::DownloadId;

    use super::*;

    #[test]
    fn parses_ftp_url_redacts_credentials_defaults_ftps_990_and_blocks_crlf() {
        let mut req = ResourceRequest::new(
            DownloadId::new(),
            "ftp://alice:TopSecret99@files.example.org:2121/pub/archive%20v1.zip;type=i",
            TraceId::new(),
        );
        let target = FtpUrlTarget::from_request(&req).unwrap();
        assert!(!target.use_tls);
        assert_eq!(target.host, "files.example.org");
        assert_eq!(target.port, 2121);
        assert_eq!(target.cwd_segments, vec!["pub"]);
        assert_eq!(target.file_segment, "archive v1.zip");
        assert_eq!(target.remote_path, "/pub/archive v1.zip");
        assert_eq!(target.suggested_filename, "archive v1.zip");
        assert!(!target.redacted_url.contains("TopSecret99"));
        let dbg = format!("{target:?}");
        assert!(!dbg.contains("TopSecret99"));
        assert!(!dbg.contains("alice"));
        assert_eq!(target.credentials.username.expose_secret(), "alice");
        assert_eq!(target.credentials.password.expose_secret(), "TopSecret99");

        req.url = "ftps://secure.example.org/data.bin".to_owned();
        req.authorization = Some(SecretString::new(
            format!("Basic {}", BASE64.encode("bob:Pass123!")).into_boxed_str(),
        ));
        let auth_target = FtpUrlTarget::from_request(&req).unwrap();
        assert!(auth_target.use_tls);
        assert_eq!(auth_target.port, IMPLICIT_FTPS_PORT);
        assert!(auth_target.is_implicit_tls(FtpsMode::Auto));
        assert!(!auth_target.is_implicit_tls(FtpsMode::Explicit));
        assert_eq!(auth_target.credentials.username.expose_secret(), "bob");
        assert_eq!(auth_target.credentials.password.expose_secret(), "Pass123!");

        req.url = "ftps://secure.example.org:21/data.bin".to_owned();
        let explicit_target = FtpUrlTarget::from_request(&req).unwrap();
        assert_eq!(explicit_target.port, DEFAULT_FTP_PORT);
        assert!(!explicit_target.is_implicit_tls(FtpsMode::Auto));

        req.url = "ftp://files.example.org/pub/file%0D%0ADELE%20secret.bin".to_owned();
        let crlf_err = FtpUrlTarget::from_request(&req).unwrap_err();
        assert_eq!(crlf_err.code(), ErrorCode::SecPolicyViolation);
    }

    #[test]
    fn parses_fractional_mdtm_and_maps_ftp_error_codes() {
        let ts = parse_mdtm_response("20261125120000.789").unwrap();
        assert_eq!(ts.canonical_raw, "20261125120000.789");
        assert_eq!(ts.epoch_ms, 1_795_608_000_789);
        assert_eq!(ts.validator.raw_http_date, "Wed, 25 Nov 2026 12:00:00 GMT");
        assert_eq!(ts.validator.last_modified_epoch_secs, Some(1_795_608_000));
        assert_eq!(
            extract_mdtm_etag_token(&ts.strong_etag()),
            Some("20261125120000.789")
        );
        assert!(parse_mdtm_validator("not-a-timestamp").is_none());

        let trace = TraceId::new();
        for (code, expected) in [
            (530, ErrorCode::AuthRequired),
            (550, ErrorCode::ResNotFound),
            (452, ErrorCode::DiskInsufficientSpace),
            (421, ErrorCode::NetConnectionLost),
            (522, ErrorCode::NetTlsCertificate),
        ] {
            let r = FtpReply {
                code,
                lines: vec![format!("{code} msg")],
            };
            assert_eq!(map_ftp_reply_error("CMD", &r, trace).code(), expected);
        }
    }

    #[tokio::test]
    async fn reads_multiline_ftp_reply_and_rejects_oversized_line() {
        let trace = TraceId::new();
        let multi = b"220-Welcome to Vortex FTP\r\n  Authorized users only\r\n220 Ready\r\n";
        let mut reader = BufReader::new(&multi[..]);
        let reply = read_ftp_reply(&mut reader, Duration::from_secs(2), trace)
            .await
            .unwrap();
        assert_eq!(reply.code, 220);
        assert_eq!(reply.lines.len(), 3);
        assert_eq!(reply.message(), "Ready");

        let bomb = vec![b'A'; MAX_CONTROL_LINE_BYTES + 64];
        let mut bomb_reader = BufReader::new(&bomb[..]);
        let err = read_ftp_reply(&mut bomb_reader, Duration::from_secs(2), trace)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NetMalformedResponse);
    }
}
