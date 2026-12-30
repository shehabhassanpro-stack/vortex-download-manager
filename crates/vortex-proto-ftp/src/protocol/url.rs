//! RFC 1738 / RFC 4217 FTP URL parsing, segment-wise `%2F` decoding, `;type=` stripping, and
//! zeroized `Zeroizing<Vec<u8>>` credential extraction (`C3-020`, `C3-021`, `C3-022`, `C3-023`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use url::Url;
use vortex_application::{AppResult, ResourceRequest};
use vortex_domain::{CanonicalUrl, FilenameSanitizer, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{
    ExposeSecret, RedactedUrl, SecretString, secret_string_from_exact_utf8,
};
use zeroize::Zeroizing;

use super::{
    DEFAULT_FTP_PORT, FtpCredentials, FtpSecurityMode, FtpsMode, IMPLICIT_FTPS_PORT,
    contains_forbidden_wire_byte,
};

const DEFAULT_ANON_USER: &str = "anonymous";
const DEFAULT_ANON_PASS: &str = "vortex@local";

/// Validated FTP/FTPS target extracted from a [`ResourceRequest`] (`RFC 1738` + `C3-020`/`C3-023`).
#[derive(Debug, Clone)]
pub struct FtpUrlTarget {
    /// Canonical lowercase `scheme://normalized_host:port` origin key (`TH-26` / `C3-025`).
    pub origin_key: OriginKey,
    /// `true` for `ftps://`, `false` for `ftp://`.
    pub use_tls: bool,
    /// Unbracketed hostname or IP literal (used for DNS lookup and TLS SNI).
    pub host: String,
    /// Target TCP control port (`21` for `ftp://`, `990` for `ftps://`, or explicit port).
    pub port: u16,
    /// RFC 1738 directory segments decoded segment-wise for `CWD` traversal (`C3-023`).
    pub cwd_segments: Vec<String>,
    /// RFC 1738 final file segment (with `%2F` decoded and `;type=` stripped — `C3-023`).
    pub file_segment: String,
    /// Canonical joined remote path (without `;type=` parameters, verified control-char-free).
    pub remote_path: String,
    /// Raw pre-sanitization basename (for `TH-30` RTLO/bidi spoofing inspection).
    pub raw_filename: Option<String>,
    /// Safe sanitized basename.
    pub suggested_filename: String,
    /// Redacted URL stripped of `user:pass@` (`Zero-Leakage`).
    pub redacted_url: String,
    /// Zeroized authentication credentials.
    pub(crate) credentials: FtpCredentials,
}

impl FtpUrlTarget {
    /// Parses and validates an `ftp://` or `ftps://` target from `req`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid scheme, missing host/path, non-`Basic` auth header, or
    /// forbidden `\r`, `\n`, `\0`, or Telnet `IAC` (`0xFF`) bytes; `VTX-AUTH-001` on malformed
    /// `Basic` Base64 credentials.
    pub fn from_request(req: &ResourceRequest) -> AppResult<Self> {
        let canonical = CanonicalUrl::parse_download(&req.url, true).map_err(|err| {
            VortexError::coded(ErrorCode::SecPolicyViolation, req.trace_id, err.to_string())
        })?;
        let parsed = canonical.url();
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
        if host.is_empty() || contains_forbidden_wire_byte(host.as_bytes()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "FTP URL host is empty or contains forbidden control/IAC bytes",
            ));
        }

        let default_port = if use_tls {
            IMPLICIT_FTPS_PORT
        } else {
            DEFAULT_FTP_PORT
        };
        let port = parsed.port().unwrap_or(default_port);
        let (cwd_segments, file_segment, remote_path) =
            parse_rfc1738_path(parsed.path(), req.trace_id)?;
        let raw_filename = Some(file_segment.clone());
        let suggested_filename = FilenameSanitizer::sanitize_untrusted(&file_segment);
        let redacted_url = RedactedUrl::from_url(parsed).to_string();
        let credentials = extract_credentials(parsed, req.authorization.as_ref(), req.trace_id)?;

        Ok(Self {
            origin_key: canonical.into_origin_key(),
            use_tls,
            host,
            port,
            cwd_segments,
            file_segment,
            remote_path,
            raw_filename,
            suggested_filename,
            redacted_url,
            credentials,
        })
    }

    /// Resolves the concrete [`FtpSecurityMode`] under the configured [`FtpsMode`].
    #[must_use]
    pub(crate) const fn resolve_security_mode(&self, mode: FtpsMode) -> FtpSecurityMode {
        match mode {
            FtpsMode::Auto => {
                if !self.use_tls {
                    FtpSecurityMode::Plain
                } else if self.port == IMPLICIT_FTPS_PORT {
                    FtpSecurityMode::ImplicitTls
                } else {
                    FtpSecurityMode::ExplicitTls
                }
            }
            FtpsMode::Explicit => FtpSecurityMode::ExplicitTls,
            FtpsMode::Implicit => FtpSecurityMode::ImplicitTls,
        }
    }

    /// Returns `true` when this target initiates Implicit FTPS (TLS on connect before `220`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_implicit_tls(&self, mode: FtpsMode) -> bool {
        matches!(
            self.resolve_security_mode(mode),
            FtpSecurityMode::ImplicitTls
        )
    }

    /// Returns `true` when `file_segment` contains an encoded `/` (`%2F`), requiring `CWD`
    /// directory isolation rather than a flat joined path (`C3-023`).
    #[must_use]
    pub fn requires_cwd_isolation(&self) -> bool {
        self.file_segment.contains('/')
    }
}

fn parse_rfc1738_path(
    raw_path: &str,
    trace_id: TraceId,
) -> AppResult<(Vec<String>, String, String)> {
    let stripped = strip_rfc1738_type_param(raw_path, trace_id)?;
    let trimmed = stripped.trim_start_matches('/');
    if trimmed.is_empty() || stripped.ends_with('/') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FTP URL must include a non-empty file path",
        ));
    }

    let mut decoded_segments = Vec::new();
    for raw_seg in trimmed.split('/') {
        let seg_bytes = percent_decode_bytes_zeroizing(raw_seg);
        if contains_forbidden_wire_byte(&seg_bytes) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "FTP path segment contains forbidden CR/LF/NUL/IAC injection bytes",
            ));
        }
        let seg = String::from_utf8_lossy(&seg_bytes).into_owned();
        if !seg.is_empty() {
            decoded_segments.push(seg);
        }
    }

    let Some(file_segment) = decoded_segments.pop() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FTP URL must include a non-empty file segment",
        ));
    };

    let remote_path = if decoded_segments.is_empty() {
        format!("/{file_segment}")
    } else {
        format!("/{}/{file_segment}", decoded_segments.join("/"))
    };
    Ok((decoded_segments, file_segment, remote_path))
}

fn strip_rfc1738_type_param(raw_path: &str, trace_id: TraceId) -> AppResult<&str> {
    let Some(semi_idx) = raw_path.rfind(';') else {
        return Ok(raw_path);
    };
    let tail = raw_path.get(semi_idx + 1..).unwrap_or("");
    let Some(prefix) = tail.get(..5) else {
        return Ok(raw_path);
    };
    if !prefix.eq_ignore_ascii_case("type=") {
        return Ok(raw_path);
    }
    let val = tail.get(5..).unwrap_or("");
    if val.len() == 1
        && matches!(
            val.as_bytes().first(),
            Some(b'i' | b'I' | b'a' | b'A' | b'd' | b'D')
        )
    {
        return Ok(raw_path.get(..semi_idx).unwrap_or(""));
    }
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        "Malformed RFC 1738 FTP `;type=` parameter",
    ))
}

fn extract_credentials(
    parsed: &Url,
    authorization: Option<&SecretString>,
    trace_id: TraceId,
) -> AppResult<FtpCredentials> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let username = percent_decode_to_secret(parsed.username(), trace_id)?;
        let password = match parsed.password() {
            Some(raw_pass) => percent_decode_to_secret(raw_pass, trace_id)?,
            None => SecretString::new(String::new().into_boxed_str()),
        };
        return Ok(FtpCredentials { username, password });
    }

    if let Some(auth) = authorization {
        let raw = auth.expose_secret().trim();
        let Some(b64) = strip_basic_prefix(raw) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "FTP rejected non-Basic Authorization header to prevent credential leakage",
            ));
        };
        let mut decoded = Zeroizing::new(BASE64.decode(b64.trim()).map_err(|_| {
            VortexError::coded(
                ErrorCode::AuthRequired,
                trace_id,
                "Malformed Base64 Basic authorization header for FTP request",
            )
        })?);
        if contains_forbidden_wire_byte(&decoded) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "FTP credentials contain forbidden CR/LF/NUL/IAC command-injection bytes",
            ));
        }
        let (user_bytes, pass_bytes) = split_basic_pair_zeroizing(&mut decoded);
        let username = secret_from_zeroizing_bytes(user_bytes, trace_id)?;
        let password = secret_from_zeroizing_bytes(pass_bytes, trace_id)?;
        return Ok(FtpCredentials { username, password });
    }

    Ok(FtpCredentials {
        username: SecretString::new(DEFAULT_ANON_USER.to_owned().into_boxed_str()),
        password: SecretString::new(DEFAULT_ANON_PASS.to_owned().into_boxed_str()),
    })
}

fn split_basic_pair_zeroizing(
    decoded: &mut Zeroizing<Vec<u8>>,
) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    if let Some(colon) = decoded.iter().position(|&b| b == b':') {
        let user = Zeroizing::new(decoded.get(..colon).unwrap_or_default().to_vec());
        let pass = Zeroizing::new(decoded.get(colon + 1..).unwrap_or_default().to_vec());
        (user, pass)
    } else {
        (
            Zeroizing::new(std::mem::take(&mut **decoded)),
            Zeroizing::new(Vec::new()),
        )
    }
}

fn percent_decode_to_secret(input: &str, trace_id: TraceId) -> AppResult<SecretString> {
    let bytes = percent_decode_bytes_zeroizing(input);
    if contains_forbidden_wire_byte(&bytes) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FTP credentials contain forbidden CR/LF/NUL/IAC command-injection bytes",
        ));
    }
    secret_from_zeroizing_bytes(bytes, trace_id)
}

fn secret_from_zeroizing_bytes(
    mut buf: Zeroizing<Vec<u8>>,
    trace_id: TraceId,
) -> AppResult<SecretString> {
    let owned = std::mem::take(&mut *buf);
    secret_string_from_exact_utf8(owned).map_err(|_| {
        VortexError::coded(
            ErrorCode::AuthRequired,
            trace_id,
            "Non-UTF-8 FTP credentials rejected",
        )
    })
}

fn percent_decode_bytes_zeroizing(input: &str) -> Zeroizing<Vec<u8>> {
    let raw = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len()));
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
    out
}

fn strip_basic_prefix(raw: &str) -> Option<&str> {
    let prefix = raw.get(..6)?;
    prefix
        .eq_ignore_ascii_case("basic ")
        .then(|| raw.get(6..))
        .flatten()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
