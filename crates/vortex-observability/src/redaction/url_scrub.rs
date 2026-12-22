//! URL credential, query, `#fragment`, percent-encoded key, nested URL, and multi-scheme scrubber (`C1-024`).

use std::fmt;

#[cfg(feature = "full")]
use url::Url;

use super::scanner::{
    SensitiveKeyScope, eq_ascii_ci, is_sensitive_key_in_scope, starts_with_ascii_ci,
};

/// URL schemes scrubbed inside free-form text and logs (`C1-024`).
pub(crate) const URL_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "ftps://",
    "ftp://",
    "sftp://",
    "socks5h://",
    "socks5://",
    "socks4://",
    "wss://",
    "ws://",
    "rtsps://",
    "rtsp://",
];

const MAX_NESTED_URL_DEPTH: u8 = 2;
const REDACTED_MARKER: &str = "[REDACTED]";

/// Wrapper that eagerly strips `user:pass@`, sensitive query parameters, and `#fragment`s from any URL.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] emit ONLY the redacted representation so raw URLs
/// containing signed tokens or credentials cannot leak into logs even at `TRACE` level.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RedactedUrl {
    sanitized: String,
}

impl RedactedUrl {
    /// Parses and redacts a raw URL string. Malformed URLs are still defensively scrubbed.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Self {
            sanitized: scrub_url_inner(raw, 0),
        }
    }

    /// Creates a [`RedactedUrl`] from an already-parsed [`Url`].
    #[cfg(feature = "full")]
    #[must_use]
    pub fn from_url(url: &Url) -> Self {
        Self {
            sanitized: redact_parsed_url(url, 0),
        }
    }

    /// Returns the redacted URL string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.sanitized
    }
}

#[cfg(feature = "full")]
impl From<&Url> for RedactedUrl {
    fn from(url: &Url) -> Self {
        Self::from_url(url)
    }
}

impl From<&str> for RedactedUrl {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl From<&String> for RedactedUrl {
    fn from(raw: &String) -> Self {
        Self::parse(raw)
    }
}

impl fmt::Display for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.sanitized)
    }
}

impl fmt::Debug for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedactedUrl({:?})", self.sanitized)
    }
}

fn strip_crlf_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let rest = bytes.get(idx..).unwrap_or_default();
        if matches!(rest.first(), Some(b'\r' | b'\n')) {
            idx += 1;
            continue;
        }
        if starts_with_ascii_ci(rest, b"%0d") || starts_with_ascii_ci(rest, b"%0a") {
            idx += 3;
            continue;
        }
        if let Some(ch) = raw.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_url_inner(raw: &str, depth: u8) -> String {
    let cleaned = strip_crlf_sequences(raw);
    #[cfg(feature = "full")]
    {
        Url::parse(&cleaned).map_or_else(
            |_| fallback_redact_raw_url(&cleaned, depth),
            |url| redact_parsed_url(&url, depth),
        )
    }
    #[cfg(not(feature = "full"))]
    {
        fallback_redact_raw_url(&cleaned, depth)
    }
}

#[cfg(feature = "full")]
fn redact_parsed_url(url: &Url, depth: u8) -> String {
    let mut out = String::with_capacity(url.as_str().len());
    out.push_str(url.scheme());
    out.push(':');

    if url.has_authority() {
        out.push_str("//");
        if let Some(host) = url.host_str() {
            out.push_str(host);
        }
        if let Some(port) = url.port() {
            out.push(':');
            out.push_str(&port.to_string());
        }
    }

    out.push_str(url.path());

    if let Some(query) = url.query() {
        out.push('?');
        out.push_str(&scrub_query_string(query, depth));
    }

    if let Some(fragment) = url.fragment()
        && !fragment.is_empty()
    {
        out.push('#');
        out.push_str(REDACTED_MARKER);
    }

    out
}

fn fallback_redact_raw_url(raw: &str, depth: u8) -> String {
    let (before_frag, frag_opt) = raw
        .split_once('#')
        .map_or((raw, None), |(head, frag)| (head, Some(frag)));
    let (base, query_opt) = before_frag
        .split_once('?')
        .map_or((before_frag, None), |(head, query)| (head, Some(query)));

    let mut out = String::with_capacity(raw.len());
    if let Some(scheme_pos) = base.find("://") {
        let after_scheme = base.get(scheme_pos + 3..).unwrap_or_default();
        let auth_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = after_scheme.get(..auth_end).unwrap_or_default();
        out.push_str(base.get(..scheme_pos + 3).unwrap_or_default());
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(authority.get(at_pos + 1..).unwrap_or_default());
        } else {
            out.push_str(authority);
        }
        out.push_str(after_scheme.get(auth_end..).unwrap_or_default());
    } else {
        out.push_str(base);
    }

    if let Some(query) = query_opt {
        out.push('?');
        out.push_str(&scrub_query_string(query, depth));
    }
    if let Some(frag) = frag_opt
        && !frag.is_empty()
    {
        out.push('#');
        out.push_str(REDACTED_MARKER);
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes.get(idx).copied().unwrap_or_default();
        if b == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(idx + 1).copied().and_then(hex_val),
                bytes.get(idx + 2).copied().and_then(hex_val),
            )
        {
            decoded.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        decoded.push(if b == b'+' { b' ' } else { b });
        idx += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn percent_decode_key(raw_key: &str) -> String {
    let first = percent_decode_once(raw_key);
    if first.contains('%') {
        percent_decode_once(&first)
    } else {
        first
    }
}

fn percent_encode_nested_url(url: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(url.len().saturating_add(16));
    for &b in url.as_bytes() {
        let keep =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'[' | b']');
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
        }
    }
    out
}

fn has_supported_scheme_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    URL_SCHEMES
        .iter()
        .any(|scheme| starts_with_ascii_ci(bytes, scheme.as_bytes()))
}

fn scrub_query_value(raw_val: &str, depth: u8) -> String {
    if depth >= MAX_NESTED_URL_DEPTH || eq_ascii_ci(raw_val.as_bytes(), b"[redacted]") {
        return raw_val.to_owned();
    }
    if has_supported_scheme_prefix(raw_val) {
        return scrub_url_inner(raw_val, depth + 1);
    }
    if raw_val.contains('%') {
        let decoded = percent_decode_once(raw_val);
        if has_supported_scheme_prefix(&decoded) {
            let scrubbed = scrub_url_inner(&decoded, depth + 1);
            return percent_encode_nested_url(&scrubbed);
        }
    }
    raw_val.to_owned()
}

fn scrub_query_string(query: &str, depth: u8) -> String {
    let mut out = String::with_capacity(query.len());
    let mut start = 0;
    for (idx, ch) in query.char_indices() {
        if ch == '&' || ch == ';' {
            scrub_single_pair(query.get(start..idx).unwrap_or_default(), depth, &mut out);
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    scrub_single_pair(query.get(start..).unwrap_or_default(), depth, &mut out);
    out
}

fn scrub_single_pair(pair: &str, depth: u8, out: &mut String) {
    if let Some((raw_k, raw_v)) = pair.split_once('=') {
        let decoded_k = percent_decode_key(raw_k);
        out.push_str(raw_k);
        out.push('=');
        if is_sensitive_key_in_scope(decoded_k.trim(), SensitiveKeyScope::UrlQueryOrFragment) {
            out.push_str(REDACTED_MARKER);
        } else {
            out.push_str(&scrub_query_value(raw_v, depth));
        }
    } else {
        out.push_str(&scrub_query_value(pair, depth));
    }
}

fn find_next_url_start(input: &str, cursor: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut pos = cursor;
    while pos < bytes.len() {
        let tail = bytes.get(pos..).unwrap_or_default();
        if URL_SCHEMES
            .iter()
            .any(|s| starts_with_ascii_ci(tail, s.as_bytes()))
        {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

fn scan_url_candidate_len(after_start: &str) -> usize {
    let mut bracket_depth: usize = 0;
    let mut paren_depth: usize = 0;
    for (idx, ch) in after_start.char_indices() {
        match ch {
            '[' => bracket_depth = bracket_depth.saturating_add(1),
            ']' => {
                if bracket_depth == 0 {
                    return idx;
                }
                bracket_depth -= 1;
            }
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => {
                if paren_depth == 0 {
                    return idx;
                }
                paren_depth -= 1;
            }
            c if c.is_whitespace() || matches!(c, '"' | '\'' | '>' | '<' | '\\') => return idx,
            _ => {}
        }
    }
    after_start.len()
}

/// Scrubs all embedded URLs (across all supported schemes) inside free-form text.
#[must_use]
pub(crate) fn redact_embedded_urls(input: &str) -> String {
    if !input.contains("://") {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while cursor < input.len() {
        let Some(url_start) = find_next_url_start(input, cursor) else {
            out.push_str(input.get(cursor..).unwrap_or_default());
            break;
        };
        out.push_str(input.get(cursor..url_start).unwrap_or_default());
        let after_start = input.get(url_start..).unwrap_or_default();
        let raw_len = scan_url_candidate_len(after_start);
        let candidate = after_start.get(..raw_len).unwrap_or_default();
        let trimmed = candidate.trim_end_matches([',', ';', '.']);
        out.push_str(RedactedUrl::parse(trimmed).as_str());
        cursor = url_start + trimmed.len();
    }

    out
}
