//! Canonical URL validator, `OriginKey`, and non-special `ftps://` shadow normalization (`C1-065`).
//!
//! Enforces `INV-DOM-02` (`TH-03`, `TH-26`, `TH-28`):
//! - Rejects empty URLs, `> 8,192` UTF-8 bytes, raw ASCII control characters (`0x00..=0x1F`, `0x7F`),
//!   UNC `\\` / protocol-relative `//`, backslash authority confusion (`\` before `?`/`#`), port `0`,
//!   and disallowed embedded userinfo.
//! - Shadow-parses non-special `ftps://` URLs via WHATWG special-scheme rules (`https://` / `http://`)
//!   so integer/hex/octal IPv4 obfuscations (`ftps://127.1`, `ftps://0x7f000001`), Punycode IDNA, and
//!   strict IPv6 brackets normalize identically to `http`/`https`/`ftp`.
//! - Strips all trailing DNS root dots when minting canonical [`OriginKey`] (`scheme://host:port`).

use core::fmt;
use core::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::{Host, Url};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::DomainResult;

const KEY_FORBIDDEN_URL: &str = "errors.security.forbidden_url";
const KEY_INVALID_URL: &str = "errors.security.invalid_url";
const KEY_FORBIDDEN_SCHEME: &str = "errors.security.forbidden_scheme";

/// Maximum accepted raw URL length in UTF-8 bytes (`8 KiB`).
pub const MAX_URL_BYTES: usize = 8_192;

/// Canonical lowercase origin identifier (`scheme://normalized_host_no_trailing_dot:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(try_from = "String", into = "String")]
pub struct OriginKey(String);

impl OriginKey {
    /// Extracts a canonical [`OriginKey`] from an `http`, `https`, `ftp`, or `ftps` URL (`TH-28`).
    #[must_use]
    pub fn from_url(raw_url: &str) -> Option<Self> {
        CanonicalUrl::parse_download(raw_url, true)
            .ok()
            .map(CanonicalUrl::into_origin_key)
    }

    /// Returns the canonical `scheme://host:port` string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OriginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for OriginKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<OriginKey> for String {
    fn from(value: OriginKey) -> Self {
        value.0
    }
}

impl TryFrom<String> for OriginKey {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let canonical = CanonicalUrl::parse_download(&raw, false).map_err(|err| err.to_string())?;
        if canonical.origin_key().as_str() == raw {
            Ok(canonical.into_origin_key())
        } else {
            Err("OriginKey must already be in canonical scheme://host:port form".to_owned())
        }
    }
}

/// Validated, WHATWG-normalized download URL with pre-computed [`OriginKey`] and literal IP host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrl {
    parsed: Url,
    origin: OriginKey,
    parsed_host_ip: Option<IpAddr>,
}

impl CanonicalUrl {
    /// Parses and normalizes an `http`, `https`, `ftp`, or `ftps` download URL (`INV-DOM-02`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) on malformed syntax, forbidden
    /// schemes, raw control characters, backslash authority tricks, port `0`, or disallowed userinfo.
    pub fn parse_download(raw: &str, allow_userinfo: bool) -> DomainResult<Self> {
        Self::parse_download_with_trace(
            raw,
            allow_userinfo,
            crate::clock::domain_validation_trace_id(),
        )
    }

    /// Parses and normalizes an `http`, `https`, `ftp`, or `ftps` download URL, propagating
    /// caller `trace_id` and distinct security i18n keys (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` with `errors.security.{forbidden_url,invalid_url,forbidden_scheme}`.
    pub fn parse_download_with_trace(
        raw: &str,
        allow_userinfo: bool,
        trace_id: TraceId,
    ) -> DomainResult<Self> {
        let trimmed = precheck_raw_url(raw, trace_id)?;
        let before_query_frag = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        if before_query_frag.contains('\\') {
            return Err(sec_err(
                KEY_FORBIDDEN_URL,
                trace_id,
                "Backslash characters are strictly prohibited in URL scheme/authority/path",
            ));
        }

        let Some(sep_idx) = before_query_frag.find("://") else {
            if let Some(scheme_prefix) = extract_rfc3986_scheme_prefix(before_query_frag) {
                return Err(sec_err(
                    KEY_FORBIDDEN_SCHEME,
                    trace_id,
                    format!(
                        "URL scheme `{scheme_prefix}:` is prohibited; only http/https/ftp/ftps allowed"
                    ),
                ));
            }
            return Err(sec_err(
                KEY_INVALID_URL,
                trace_id,
                "URL must include an explicit http/https/ftp/ftps scheme with `://`",
            ));
        };
        let scheme_raw = before_query_frag.get(..sep_idx).unwrap_or("");
        let scheme = scheme_raw.to_ascii_lowercase();
        let after_scheme = trimmed.get(sep_idx + 3..).unwrap_or("");

        match scheme.as_str() {
            "ftps" => parse_ftps_shadow(after_scheme, allow_userinfo, trace_id),
            "http" | "https" | "ftp" => {
                parse_special_scheme(trimmed, &scheme, allow_userinfo, trace_id)
            }
            other => Err(sec_err(
                KEY_FORBIDDEN_SCHEME,
                trace_id,
                format!("URL scheme `{other}:` is prohibited; only http/https/ftp/ftps allowed"),
            )),
        }
    }

    /// Strictly parses an `http` or `https` URL with embedded userinfo unconditionally forbidden.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if the URL is invalid, non-HTTP(S), or carries `user[:pass]@`.
    pub fn parse_http(raw: &str) -> DomainResult<Self> {
        Self::parse_http_with_trace(raw, crate::clock::domain_validation_trace_id())
    }

    /// Strictly parses an `http` or `https` URL propagating caller `trace_id` (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` with distinct i18n keys if invalid, non-HTTP(S), or carrying userinfo.
    pub fn parse_http_with_trace(raw: &str, trace_id: TraceId) -> DomainResult<Self> {
        let canonical = Self::parse_download_with_trace(raw, false, trace_id)?;
        if !matches!(canonical.parsed.scheme(), "http" | "https") {
            return Err(sec_err(
                KEY_FORBIDDEN_SCHEME,
                trace_id,
                format!(
                    "Browser URL scheme `{}:` is prohibited; only http/https allowed",
                    canonical.parsed.scheme()
                ),
            ));
        }
        Ok(canonical)
    }

    /// Returns the normalized URL string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.parsed.as_str()
    }

    /// Borrows the underlying normalized [`Url`].
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.parsed
    }

    /// Consumes this wrapper and returns the normalized [`Url`].
    #[must_use]
    pub fn into_url(self) -> Url {
        self.parsed
    }

    /// Borrows the pre-computed canonical [`OriginKey`].
    #[must_use]
    pub const fn origin_key(&self) -> &OriginKey {
        &self.origin
    }

    /// Consumes this wrapper and returns its canonical [`OriginKey`].
    #[must_use]
    pub fn into_origin_key(self) -> OriginKey {
        self.origin
    }

    /// Returns the literal [`IpAddr`] host when the URL targets an IPv4 or IPv6 literal.
    #[must_use]
    pub const fn host_ip(&self) -> Option<IpAddr> {
        self.parsed_host_ip
    }

    /// Returns the normalized lowercase hostname with trailing dots and IPv6 brackets removed.
    #[must_use]
    pub fn normalized_host(&self) -> Option<String> {
        let raw_host = self.parsed.host_str()?;
        let stripped = raw_host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if stripped.is_empty() {
            None
        } else {
            Some(stripped)
        }
    }
}

fn extract_rfc3986_scheme_prefix(before_query_frag: &str) -> Option<String> {
    let colon_idx = before_query_frag.find(':')?;
    let prefix = before_query_frag.get(..colon_idx)?;
    if prefix.is_empty() {
        return None;
    }
    let valid_scheme = prefix.bytes().enumerate().all(|(idx, b)| {
        if idx == 0 {
            b.is_ascii_alphabetic()
        } else {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
        }
    });
    valid_scheme.then(|| prefix.to_ascii_lowercase())
}

fn precheck_raw_url(raw: &str, trace_id: TraceId) -> DomainResult<&str> {
    if raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "URL contains forbidden ASCII control characters (TH-03)",
        ));
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
        return Err(sec_err(
            KEY_INVALID_URL,
            trace_id,
            "URL is empty or exceeds the 8,192-byte safety bound",
        ));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "UNC network paths and protocol-relative URLs are strictly prohibited (TH-03)",
        ));
    }
    Ok(trimmed)
}

fn parse_special_scheme(
    trimmed: &str,
    scheme: &str,
    allow_userinfo: bool,
    trace_id: TraceId,
) -> DomainResult<CanonicalUrl> {
    let parsed = Url::parse(trimmed).map_err(|err| {
        sec_err(
            KEY_INVALID_URL,
            trace_id,
            format!("Malformed download URL: {err}"),
        )
    })?;
    if parsed.scheme() != scheme {
        return Err(sec_err(
            KEY_INVALID_URL,
            trace_id,
            "Parsed URL scheme did not match declared scheme",
        ));
    }
    if !allow_userinfo && has_userinfo(&parsed) {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "Embedded URL userinfo credentials are prohibited (TH-03)",
        ));
    }
    if parsed.port() == Some(0) {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "URL port 0 is strictly prohibited",
        ));
    }

    let parsed_host_ip = extract_host_ip(&parsed);
    let origin_host = canonical_origin_host(&parsed, trace_id)?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => 21,
    };
    let port = parsed.port().unwrap_or(default_port);
    let origin = OriginKey(format!("{scheme}://{origin_host}:{port}"));

    Ok(CanonicalUrl {
        parsed,
        origin,
        parsed_host_ip,
    })
}

fn parse_ftps_shadow(
    after_scheme: &str,
    allow_userinfo: bool,
    trace_id: TraceId,
) -> DomainResult<CanonicalUrl> {
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let shadow_prefix = if explicit_authority_port(host_port) == Some(443) {
        "http://"
    } else {
        "https://"
    };

    let shadow_input = format!("{shadow_prefix}{after_scheme}");
    let shadow = Url::parse(&shadow_input).map_err(|err| {
        sec_err(
            KEY_INVALID_URL,
            trace_id,
            format!("Malformed ftps:// URL: {err}"),
        )
    })?;

    if !allow_userinfo && has_userinfo(&shadow) {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "Embedded ftps:// userinfo credentials are prohibited (TH-03)",
        ));
    }
    if shadow.port() == Some(0) {
        return Err(sec_err(
            KEY_FORBIDDEN_URL,
            trace_id,
            "URL port 0 is strictly prohibited",
        ));
    }

    let parsed_host_ip = extract_host_ip(&shadow);
    let origin_host = canonical_origin_host(&shadow, trace_id)?;
    let origin_port = shadow.port().unwrap_or(990);

    let rest = shadow.as_str().strip_prefix(shadow_prefix).ok_or_else(|| {
        sec_err(
            KEY_INVALID_URL,
            trace_id,
            "Failed to reconstruct canonical ftps:// URL",
        )
    })?;
    let rebuilt = format!("ftps://{rest}");
    let parsed = Url::parse(&rebuilt).map_err(|err| {
        sec_err(
            KEY_INVALID_URL,
            trace_id,
            format!("Failed to parse canonical ftps:// URL: {err}"),
        )
    })?;

    Ok(CanonicalUrl {
        parsed,
        origin: OriginKey(format!("ftps://{origin_host}:{origin_port}")),
        parsed_host_ip,
    })
}

fn explicit_authority_port(host_port: &str) -> Option<u16> {
    let port_str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split_once("]:")?.1
    } else {
        host_port.rsplit_once(':')?.1
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok()
}

fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

fn extract_host_ip(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
        Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
        Host::Domain(domain) => domain
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok(),
    }
}

fn canonical_origin_host(url: &Url, trace_id: TraceId) -> DomainResult<String> {
    let raw_host = url.host_str().ok_or_else(|| {
        sec_err(
            KEY_INVALID_URL,
            trace_id,
            "Download URL must include a non-empty host",
        )
    })?;
    let host = if raw_host.starts_with('[') && raw_host.ends_with(']') {
        raw_host.to_ascii_lowercase()
    } else {
        raw_host.trim_end_matches('.').to_ascii_lowercase()
    };
    if host.is_empty() || host == "[]" {
        return Err(sec_err(
            KEY_INVALID_URL,
            trace_id,
            "Download URL must include a non-empty host",
        ));
    }
    Ok(host)
}

fn sec_err(key: &'static str, trace_id: TraceId, detail: impl AsRef<str>) -> VortexError {
    VortexError::from(
        ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
            .with_user_message_key(key)
            .with_technical_detail(detail),
    )
}
