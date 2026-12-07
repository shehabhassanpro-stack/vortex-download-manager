//! Pure RFC 959 / RFC 2428 / RFC 3659 / RFC 4217 FTP protocol parsing, credential extraction,
//! CRLF injection defense, bounded control-channel reply parsing, and error code mapping (`P2-T06`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::ExposeSecret;
use time::{Date, Month, PrimitiveDateTime, Time, Weekday};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use url::Url;
use vortex_application::{AppResult, ResourceRequest};
use vortex_domain::{FilenameSanitizer, LastModifiedValidator};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, SecretString};
use zeroize::Zeroizing;

/// Default FTP control port (RFC 959 / RFC 4217 Explicit FTPS).
pub const DEFAULT_FTP_PORT: u16 = 21;

/// Standard Implicit FTPS control port (RFC 4217 legacy implicit TLS).
pub const IMPLICIT_FTPS_PORT: u16 = 990;

/// Maximum bytes accepted in a single FTP control response line (`TH-27` memory-bomb defense).
pub const MAX_CONTROL_LINE_BYTES: usize = 8 * 1024;

/// Maximum lines accepted in a multi-line FTP control response (`TH-27` memory-bomb defense).
pub const MAX_CONTROL_REPLY_LINES: usize = 64;

/// Anonymous FTP fallback username.
const DEFAULT_ANON_USER: &str = "anonymous";

/// Anonymous FTP fallback password.
const DEFAULT_ANON_PASS: &str = "vortex@local";

/// Controls TLS negotiation mode for `ftps://` connections (`RFC 4217`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtpsMode {
    /// Implicit TLS on port `990`; Explicit `AUTH TLS` + `PBSZ 0` + `PROT P` on port `21` or any
    /// other port.
    #[default]
    Auto,
    /// Always negotiate Explicit FTPS (`AUTH TLS` -> TLS handshake -> `PBSZ 0` -> `PROT P`).
    Explicit,
    /// Always initiate Implicit FTPS (TLS handshake immediately upon TCP connect, then `PBSZ 0` +
    /// `PROT P`).
    Implicit,
}

/// Zeroized FTP login credentials (`Zero-Leakage`: never logged or displayed in plaintext).
#[derive(Clone)]
pub struct FtpCredentials {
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

/// Validated FTP/FTPS target extracted from a [`ResourceRequest`].
#[derive(Debug, Clone)]
pub struct FtpUrlTarget {
    /// `true` for `ftps://`, `false` for `ftp://`.
    pub use_tls: bool,
    /// Unbracketed hostname or IP literal (used for DNS lookup and TLS SNI).
    pub host: String,
    /// Target TCP control port (`21` default, or explicit port such as `990` / `2121`).
    pub port: u16,
    /// Decoded remote file path (verified free of `\r`, `\n`, `\0`).
    pub remote_path: String,
    /// Raw pre-sanitization basename (for `TH-30` RTLO/bidi spoofing inspection).
    pub raw_filename: Option<String>,
    /// Safe sanitized basename.
    pub suggested_filename: String,
    /// Redacted URL stripped of `user:pass@` (`Zero-Leakage`!).
    pub redacted_url: String,
    /// Zeroized authentication credentials.
    pub credentials: FtpCredentials,
}

impl FtpUrlTarget {
    /// Parses and validates an `ftp://` or `ftps://` target from `req`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if the URL scheme is not `ftp`/`ftps`, the host or file path is
    /// empty, or decoded path/credentials contain `\r`, `\n`, or `\0` (CRLF command injection).
    pub fn from_request(req: &ResourceRequest) -> AppResult<Self> {
        let parsed = FilenameSanitizer::validate_download_url(&req.url).map_err(|err| {
            VortexError::coded(ErrorCode::SecPolicyViolation, req.trace_id, err.to_string())
        })?;

        let use_tls = match parsed.scheme() {
            "ftp" => false,
            "ftps" => true,
            other => {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    req.trace_id,
                    format!("FtpByteSource rejected non-FTP URL scheme `{other}:`"),
                ));
            }
        };

        let host_raw = parsed.host_str().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "FTP URL missing host",
            )
        })?;
        let host = host_raw.trim_matches(['[', ']']).to_owned();
        if host.is_empty() || contains_control_break(&host) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "FTP URL host is empty or contains forbidden control characters",
            ));
        }

        let port = parsed.port().unwrap_or(DEFAULT_FTP_PORT);
        let decoded_path = percent_decode_utf8(parsed.path());
        if decoded_path.is_empty() || decoded_path == "/" {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "FTP URL must include a non-empty file path",
            ));
        }
        if contains_control_break(&decoded_path) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "FTP path contains forbidden CR/LF/NUL command-injection characters",
            ));
        }

        let raw_filename = decoded_path
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .map(str::to_owned);
        let suggested_filename = FilenameSanitizer::filename_from_url(&parsed);
        let redacted_url = RedactedUrl::from_url(&parsed).to_string();
        let credentials = extract_credentials(&parsed, req.authorization.as_ref(), req.trace_id)?;

        Ok(Self {
            use_tls,
            host,
            port,
            remote_path: decoded_path,
            raw_filename,
            suggested_filename,
            redacted_url,
            credentials,
        })
    }

    /// Returns `true` when this target should establish Implicit FTPS (TLS immediately on TCP
    /// connect before reading `220`) under the configured [`FtpsMode`].
    #[must_use]
    pub const fn is_implicit_tls(&self, mode: FtpsMode) -> bool {
        if !self.use_tls {
            return false;
        }
        match mode {
            FtpsMode::Auto => self.port == IMPLICIT_FTPS_PORT,
            FtpsMode::Implicit => true,
            FtpsMode::Explicit => false,
        }
    }
}

/// Structured RFC 959 FTP control-channel reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpReply {
    /// 3-digit numeric FTP reply code (`100..=599`).
    pub code: u16,
    /// Full reply lines (trimmed of `\r\n`).
    pub lines: Vec<String>,
}

impl FtpReply {
    /// Returns the final reply text (stripped of the 3-digit status code and separator).
    #[must_use]
    pub fn message(&self) -> &str {
        self.lines
            .last()
            .and_then(|line| line.get(4..))
            .unwrap_or("")
            .trim()
    }

    /// Returns the full final raw line (including the 3-digit status code).
    #[must_use]
    pub fn last_line(&self) -> &str {
        self.lines.last().map_or("", String::as_str)
    }
}

/// Reads one bounded RFC 959 single- or multi-line reply from an async buffered reader.
///
/// Enforces `MAX_CONTROL_LINE_BYTES` (`8 KiB`) per line and `MAX_CONTROL_REPLY_LINES` (`64`)
/// total lines to defeat control-channel memory-bomb attacks (`TH-27`).
///
/// # Errors
/// - `VTX-NET-002` on read timeout, premature EOF, or transport I/O error.
/// - `VTX-NET-005` on invalid status code syntax or line/line-count overflow.
pub async fn read_ftp_reply<R>(
    reader: &mut R,
    timeout: Duration,
    trace_id: TraceId,
) -> AppResult<FtpReply>
where
    R: AsyncBufRead + Unpin,
{
    let first_line = read_bounded_line(reader, timeout, trace_id).await?;
    let (code, is_multiline) = parse_status_prefix(&first_line, trace_id)?;
    let mut lines = vec![first_line];

    if is_multiline {
        let end_prefix = format!("{code:03}");
        loop {
            if lines.len() >= MAX_CONTROL_REPLY_LINES {
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    format!(
                        "FTP multi-line reply exceeded {MAX_CONTROL_REPLY_LINES}-line safety limit (TH-27)"
                    ),
                ));
            }
            let next_line = read_bounded_line(reader, timeout, trace_id).await?;
            let is_terminator = next_line.starts_with(&end_prefix)
                && matches!(next_line.as_bytes().get(3), None | Some(b' '));
            lines.push(next_line);
            if is_terminator {
                break;
            }
        }
    }

    Ok(FtpReply { code, lines })
}

async fn read_bounded_line<R>(
    reader: &mut R,
    timeout: Duration,
    trace_id: TraceId,
) -> AppResult<String>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = tokio::time::timeout(timeout, reader.fill_buf())
            .await
            .map_err(|_| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "FTP control channel timed out waiting for server reply",
                )
            })?
            .map_err(|err| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("FTP control channel read error: {err}"),
                )
            })?;

        if available.is_empty() {
            if buf.is_empty() {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "FTP server closed control channel unexpectedly",
                ));
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) > MAX_CONTROL_LINE_BYTES {
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    format!(
                        "FTP control reply line exceeded {MAX_CONTROL_LINE_BYTES}-byte safety limit (TH-27)"
                    ),
                ));
            }
            if let Some(slice) = available.get(..take) {
                buf.extend_from_slice(slice);
            }
            reader.consume(take);
            break;
        }

        let take = available.len();
        if buf.len().saturating_add(take) > MAX_CONTROL_LINE_BYTES {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "FTP control reply line exceeded {MAX_CONTROL_LINE_BYTES}-byte safety limit (TH-27)"
                ),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(take);
    }

    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        let _ = buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_status_prefix(line: &str, trace_id: TraceId) -> AppResult<(u16, bool)> {
    let bytes = line.as_bytes();
    let Some(code_bytes) = bytes.get(..3) else {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Malformed FTP reply shorter than 3 bytes: `{line}`"),
        ));
    };
    if !code_bytes.iter().all(u8::is_ascii_digit) {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Malformed FTP numeric status code: `{line}`"),
        ));
    }
    let code_str = line.get(..3).unwrap_or_default();
    let code = code_str.parse::<u16>().map_err(|_| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("Invalid FTP status code: `{code_str}`"),
        )
    })?;
    let sep = bytes.get(3).copied();
    let is_multiline = match sep {
        None | Some(b' ') => false,
        Some(b'-') => true,
        Some(_) => {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Malformed FTP status separator in `{line}`"),
            ));
        }
    };
    Ok((code, is_multiline))
}

/// Parses an RFC 3659 `MDTM` reply message (`YYYYMMDDHHMMSS[.fff]`) into a canonical
/// [`LastModifiedValidator`] for `ResumeValidators`.
#[must_use]
pub fn parse_mdtm_validator(mdtm_message: &str) -> Option<LastModifiedValidator> {
    let token = mdtm_message.split_whitespace().next()?.trim();
    let base = token.split('.').next()?;
    if base.len() != 14 || !base.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let year = base.get(0..4)?.parse::<i32>().ok()?;
    let month_num = base.get(4..6)?.parse::<u8>().ok()?;
    let day = base.get(6..8)?.parse::<u8>().ok()?;
    let hour = base.get(8..10)?.parse::<u8>().ok()?;
    let minute = base.get(10..12)?.parse::<u8>().ok()?;
    let second = base.get(12..14)?.parse::<u8>().ok()?.min(59);

    let month = Month::try_from(month_num).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hour, minute, second).ok()?;
    let dt = PrimitiveDateTime::new(date, time).assume_utc();
    let epoch_secs = dt.unix_timestamp();

    let weekday_str = match dt.weekday() {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    };
    let month_str = match month {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    let raw_http_date = format!(
        "{weekday_str}, {day:02} {month_str} {year:04} {hour:02}:{minute:02}:{second:02} GMT"
    );

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok());

    Some(LastModifiedValidator {
        raw_http_date,
        last_modified_epoch_secs: Some(epoch_secs),
        response_date_epoch_secs: now_secs,
    })
}

/// Parses an RFC 3659 `SIZE` `213` reply message into a byte length.
#[must_use]
pub fn parse_size_reply(size_message: &str) -> Option<u64> {
    size_message
        .split_whitespace()
        .next()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Maps an unexpected FTP reply code to the canonical Vortex [`ErrorCode`].
///
/// - `530` / `332` / `532` -> `VTX-AUTH-001` (`AuthRequired`)
/// - `550` / `553` -> `VTX-RES-001` (`ResourceNotFound`)
/// - `4xx` (`400..=499`) -> `VTX-NET-002` (`NetConnectionLost`, transient retryable)
/// - `534` / `535` / `536` -> `VTX-NET-003` (`NetTlsCertificate`)
/// - Other unexpected codes -> `VTX-NET-005` (`NetMalformedResponse`).
#[must_use]
pub fn map_ftp_reply_error(command: &str, reply: &FtpReply, trace_id: TraceId) -> VortexError {
    let code = match reply.code {
        332 | 530 | 532 => ErrorCode::AuthRequired,
        550 | 553 => ErrorCode::ResNotFound,
        400..=499 => ErrorCode::NetConnectionLost,
        534..=536 => ErrorCode::NetTlsCertificate,
        _ => ErrorCode::NetMalformedResponse,
    };
    VortexError::coded(
        code,
        trace_id,
        format!("FTP `{command}` failed with status {}", reply.code),
    )
}

/// Formats an FTP `PASS` command inside a [`Zeroizing`] byte buffer so credentials are scrubbed
/// from heap RAM immediately after socket write (`Zero-Leakage`).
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

fn extract_credentials(
    parsed: &Url,
    authorization: Option<&SecretString>,
    trace_id: TraceId,
) -> AppResult<FtpCredentials> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let user_raw = Zeroizing::new(percent_decode_utf8(parsed.username()));
        let pass_raw = Zeroizing::new(
            parsed
                .password()
                .map_or_else(String::new, percent_decode_utf8),
        );
        validate_credential_pair(&user_raw, &pass_raw, trace_id)?;
        return Ok(FtpCredentials {
            username: SecretString::new((*user_raw).clone().into_boxed_str()),
            password: SecretString::new((*pass_raw).clone().into_boxed_str()),
        });
    }

    if let Some(auth) = authorization {
        let raw = auth.expose_secret().trim();
        let decoded_pair = if let Some(b64) = strip_basic_prefix(raw) {
            let bytes = Zeroizing::new(BASE64.decode(b64.trim()).map_err(|_| {
                VortexError::coded(
                    ErrorCode::AuthRequired,
                    trace_id,
                    "Malformed Base64 Basic authorization header for FTP request",
                )
            })?);
            Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| {
                VortexError::coded(
                    ErrorCode::AuthRequired,
                    trace_id,
                    "Non-UTF-8 Basic authorization credentials for FTP request",
                )
            })?)
        } else {
            Zeroizing::new(raw.to_owned())
        };

        let (u, p) = decoded_pair
            .split_once(':')
            .map_or((decoded_pair.as_str(), ""), |(u, p)| (u, p));
        validate_credential_pair(u, p, trace_id)?;
        return Ok(FtpCredentials {
            username: SecretString::new(u.to_owned().into_boxed_str()),
            password: SecretString::new(p.to_owned().into_boxed_str()),
        });
    }

    Ok(FtpCredentials {
        username: SecretString::new(DEFAULT_ANON_USER.to_owned().into_boxed_str()),
        password: SecretString::new(DEFAULT_ANON_PASS.to_owned().into_boxed_str()),
    })
}

fn strip_basic_prefix(raw: &str) -> Option<&str> {
    let prefix = raw.get(..6)?;
    if prefix.eq_ignore_ascii_case("basic ") {
        raw.get(6..)
    } else {
        None
    }
}

fn validate_credential_pair(user: &str, pass: &str, trace_id: TraceId) -> AppResult<()> {
    if contains_control_break(user) || contains_control_break(pass) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FTP credentials contain forbidden CR/LF/NUL command-injection characters",
        ));
    }
    Ok(())
}

fn contains_control_break(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn percent_decode_utf8(input: &str) -> String {
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0;
    while idx < raw.len() {
        if raw.get(idx) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (raw.get(idx + 1), raw.get(idx + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            idx += 3;
            continue;
        }
        if let Some(&b) = raw.get(idx) {
            out.push(b);
        }
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::BufReader;
    use vortex_domain::DownloadId;

    use super::*;

    #[test]
    fn parses_ftp_url_redacts_credentials_and_blocks_crlf_injection() {
        let mut req = ResourceRequest::new(
            DownloadId::new(),
            "ftp://alice:TopSecret99@files.example.org:2121/pub/archive%20v1.zip",
            TraceId::new(),
        );
        let target = FtpUrlTarget::from_request(&req).unwrap();
        assert!(!target.use_tls);
        assert_eq!(target.host, "files.example.org");
        assert_eq!(target.port, 2121);
        assert_eq!(target.remote_path, "/pub/archive v1.zip");
        assert_eq!(target.suggested_filename, "archive v1.zip");
        // Zero-Leakage: credentials never appear in redacted_url or Debug output!
        assert_eq!(
            target.redacted_url,
            "ftp://files.example.org:2121/pub/archive%20v1.zip"
        );
        assert!(!target.redacted_url.contains("TopSecret99"));
        let dbg = format!("{target:?}");
        assert!(!dbg.contains("TopSecret99"));
        assert!(!dbg.contains("alice"));
        assert_eq!(target.credentials.username.expose_secret(), "alice");
        assert_eq!(target.credentials.password.expose_secret(), "TopSecret99");

        // Authorization Basic fallback when URL has no userinfo
        req.url = "ftps://secure.example.org/data.bin".to_owned();
        req.authorization = Some(SecretString::new(
            format!("Basic {}", BASE64.encode("bob:Pass123!")).into_boxed_str(),
        ));
        let auth_target = FtpUrlTarget::from_request(&req).unwrap();
        assert!(auth_target.use_tls);
        assert_eq!(auth_target.port, 21);
        assert!(!auth_target.is_implicit_tls(FtpsMode::Auto));
        assert_eq!(auth_target.credentials.username.expose_secret(), "bob");
        assert_eq!(auth_target.credentials.password.expose_secret(), "Pass123!");

        // Implicit TLS on port 990
        req.url = "ftps://secure.example.org:990/data.bin".to_owned();
        let implicit_target = FtpUrlTarget::from_request(&req).unwrap();
        assert!(implicit_target.is_implicit_tls(FtpsMode::Auto));

        // CRLF command injection in path -> VTX-SEC-001
        req.url = "ftp://files.example.org/pub/file%0D%0ADELE%20secret.bin".to_owned();
        let crlf_err = FtpUrlTarget::from_request(&req).unwrap_err();
        assert_eq!(crlf_err.code(), ErrorCode::SecPolicyViolation);
    }

    #[test]
    fn parses_mdtm_timestamp_and_maps_ftp_error_codes() {
        let lm = parse_mdtm_validator("20261125120000.123").unwrap();
        assert_eq!(lm.raw_http_date, "Wed, 25 Nov 2026 12:00:00 GMT");
        assert_eq!(lm.last_modified_epoch_secs, Some(1_795_608_000));
        assert!(parse_mdtm_validator("not-a-timestamp").is_none());

        let trace = TraceId::new();
        let r530 = FtpReply {
            code: 530,
            lines: vec!["530 Login incorrect".to_owned()],
        };
        assert_eq!(
            map_ftp_reply_error("PASS", &r530, trace).code(),
            ErrorCode::AuthRequired
        );
        let r550 = FtpReply {
            code: 550,
            lines: vec!["550 File not found".to_owned()],
        };
        assert_eq!(
            map_ftp_reply_error("RETR", &r550, trace).code(),
            ErrorCode::ResNotFound
        );
        let r421 = FtpReply {
            code: 421,
            lines: vec!["421 Service temporarily unavailable".to_owned()],
        };
        assert_eq!(
            map_ftp_reply_error("RETR", &r421, trace).code(),
            ErrorCode::NetConnectionLost
        );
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
