//! `HLS` `AES-128-CBC` decryption (sync & offloaded in-place `spawn_blocking`), strict `RFC 8216`
//! attribute/range helpers, and anti-downgrade safe stream `URL` resolution (`P2-T08b`, `C3-043`..`C3-045`).

use std::collections::BTreeMap;

use aes::Aes128;
use bytes::Bytes;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use url::Url;
use vortex_application::AppResult;
use vortex_domain::CanonicalUrl;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;
use zeroize::Zeroizing;

use crate::models::contains_ctl_or_crlf;

/// Required byte length of an `HLS` `AES-128` decryption key (`16` bytes).
pub const HLS_AES128_KEY_LEN: usize = 16;

/// Required byte length of an `HLS` `AES-128-CBC` initialization vector (`16` bytes).
pub const HLS_AES128_IV_LEN: usize = 16;

/// Computes the 16-byte `AES-128-CBC` `IV` for an `HLS` segment per `RFC 8216` §5.2.
#[must_use]
pub const fn resolve_hls_iv(
    explicit_iv: Option<[u8; HLS_AES128_IV_LEN]>,
    media_sequence: u64,
) -> [u8; HLS_AES128_IV_LEN] {
    if let Some(iv) = explicit_iv {
        return iv;
    }
    let [b0, b1, b2, b3, b4, b5, b6, b7] = media_sequence.to_be_bytes();
    [0, 0, 0, 0, 0, 0, 0, 0, b0, b1, b2, b3, b4, b5, b6, b7]
}

/// Decrypts an `HLS` `AES-128-CBC` segment with `PKCS#7` unpadding purely in memory.
///
/// # Errors
/// Returns `VTX-INTG-001` if ciphertext length is empty, not a multiple of 16 bytes, or fails
/// `PKCS#7` padding verification.
#[cfg(any(test, feature = "test-utils"))]
pub fn decrypt_aes128_cbc(
    ciphertext: &[u8],
    key: &[u8; HLS_AES128_KEY_LEN],
    iv: &[u8; HLS_AES128_IV_LEN],
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    validate_aes128_ciphertext_len(ciphertext.len(), trace_id)?;
    let mut buf = ciphertext.to_vec();
    decrypt_aes128_cbc_mut(&mut buf, key, iv, trace_id)?;
    Ok(buf)
}

/// Offloads in-place `AES-128-CBC` `PKCS#7` decryption onto `tokio::task::spawn_blocking` (`C3-044`).
///
/// # Errors
/// - `VTX-INTG-001`: ciphertext is empty, not a 16-byte multiple, or fails `PKCS#7` unpadding.
/// - `VTX-BUG-001`: blocking decryption task failed to join.
pub async fn decrypt_aes128_cbc_in_place(
    ciphertext: Bytes,
    key: Zeroizing<[u8; HLS_AES128_KEY_LEN]>,
    iv: [u8; HLS_AES128_IV_LEN],
    trace_id: TraceId,
) -> AppResult<Bytes> {
    validate_aes128_ciphertext_len(ciphertext.len(), trace_id)?;
    let mut owned: Vec<u8> = ciphertext.into();
    tokio::task::spawn_blocking(move || {
        decrypt_aes128_cbc_mut(&mut owned, &key, &iv, trace_id)?;
        Ok(Bytes::from(owned))
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Offloaded AES-128-CBC decryption task panicked or was cancelled",
        )
    })?
}

fn validate_aes128_ciphertext_len(len: usize, trace_id: TraceId) -> AppResult<()> {
    if len == 0 || !len.is_multiple_of(HLS_AES128_KEY_LEN) {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Invalid AES-128-CBC HLS segment length ({len} bytes; must be non-empty multiple of 16)"
            ),
        ));
    }
    Ok(())
}

fn decrypt_aes128_cbc_mut(
    buf: &mut Vec<u8>,
    key: &[u8; HLS_AES128_KEY_LEN],
    iv: &[u8; HLS_AES128_IV_LEN],
    trace_id: TraceId,
) -> AppResult<()> {
    let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Failed to initialize AES-128-CBC decryptor",
        )
    })?;
    let plain_len = decryptor
        .decrypt_padded::<Pkcs7>(buf)
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                "AES-128-CBC PKCS#7 unpadding failed for HLS segment (corrupt ciphertext or wrong key/IV)",
            )
        })?
        .len();
    buf.truncate(plain_len);
    Ok(())
}

/// Safely resolves a relative or absolute manifest `URI` against `base`, enforces canonical
/// `http`/`https`, and blocks `https -> http` downgrades (`C3-043`).
pub(crate) fn resolve_and_validate_stream_url(
    base: &Url,
    raw_uri: &str,
    trace_id: TraceId,
) -> AppResult<String> {
    let manifest_is_https = base.scheme().eq_ignore_ascii_case("https");
    resolve_and_validate_stream_url_with_policy(base, raw_uri, manifest_is_https, trace_id)
}

pub(crate) fn resolve_and_validate_stream_url_with_policy(
    base: &Url,
    raw_uri: &str,
    manifest_is_https: bool,
    trace_id: TraceId,
) -> AppResult<String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() || contains_ctl_or_crlf(trimmed) || trimmed.starts_with(r"\\") {
        return Err(sec_err(
            trace_id,
            "Rejected empty, UNC, or control-character stream URI (TH-19/TH-03)",
        ));
    }
    let before_query_frag = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if before_query_frag.contains('\\') {
        return Err(sec_err(
            trace_id,
            "Rejected stream URI containing forbidden backslash in authority/path (TH-03)",
        ));
    }
    let joined = base.join(trimmed).map_err(|err| {
        sec_err(
            trace_id,
            format!(
                "Failed to resolve stream URI `{}`: {err}",
                RedactedUrl::parse(trimmed)
            ),
        )
    })?;
    let canonical = CanonicalUrl::parse_http(joined.as_str()).map_err(|err| {
        sec_err(
            trace_id,
            format!(
                "Rejected unsafe stream URI `{}`: {err}",
                RedactedUrl::parse(joined.as_str())
            ),
        )
    })?;
    if manifest_is_https && canonical.url().scheme() != "https" {
        return Err(sec_err(
            trace_id,
            format!(
                "Blocked insecure https -> {} stream URI downgrade `{}` (TH-28)",
                canonical.url().scheme(),
                RedactedUrl::parse(canonical.as_str())
            ),
        ));
    }
    Ok(canonical.as_str().to_owned())
}

pub(crate) fn validate_base_url(raw_url: &str, trace_id: TraceId) -> AppResult<Url> {
    if contains_ctl_or_crlf(raw_url) {
        return Err(sec_err(
            trace_id,
            "Manifest base URL contains control characters",
        ));
    }
    CanonicalUrl::parse_http(raw_url)
        .map(CanonicalUrl::into_url)
        .map_err(|err| {
            sec_err(
                trace_id,
                format!(
                    "Invalid manifest base URL `{}`: {err}",
                    RedactedUrl::parse(raw_url)
                ),
            )
        })
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawByteRange {
    pub(crate) length: u64,
    pub(crate) offset: Option<u64>,
}

pub(crate) fn parse_raw_byterange(raw: &str, trace_id: TraceId) -> AppResult<RawByteRange> {
    let (len_s, off_s) = match raw.split_once('@') {
        Some((l, o)) => (l.trim(), Some(o.trim())),
        None => (raw.trim(), None),
    };
    let length = len_s
        .parse::<u64>()
        .map_err(|_| malformed_err(trace_id, format!("Invalid HLS BYTERANGE length `{len_s}`")))?;
    if length == 0 {
        return Err(malformed_err(
            trace_id,
            "HLS BYTERANGE length must be non-zero",
        ));
    }
    let offset =
        match off_s {
            Some(s) => Some(s.parse::<u64>().map_err(|_| {
                malformed_err(trace_id, format!("Invalid HLS BYTERANGE offset `{s}`"))
            })?),
            None => None,
        };
    Ok(RawByteRange { length, offset })
}

pub(crate) fn parse_hex_iv(raw: &str, trace_id: TraceId) -> AppResult<[u8; HLS_AES128_IV_LEN]> {
    let hex_digits = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .ok_or_else(|| {
            malformed_err(
                trace_id,
                "HLS AES-128 IV must start with 0x hexadecimal prefix",
            )
        })?;
    if hex_digits.is_empty() || hex_digits.len() > HLS_AES128_IV_LEN * 2 {
        return Err(malformed_err(
            trace_id,
            "HLS AES-128 IV hex length must be between 1 and 32 hex digits",
        ));
    }
    let padded = format!("{hex_digits:0>32}");
    let decoded = hex::decode(padded)
        .map_err(|_| malformed_err(trace_id, "HLS AES-128 IV contains invalid hex characters"))?;
    decoded
        .try_into()
        .map_err(|_| malformed_err(trace_id, "HLS AES-128 IV decoded length mismatch"))
}

/// Strict `RFC 8216 §4.2` attribute-list state-machine lexer (`C3-045`).
pub(crate) fn parse_attribute_list(
    raw: &str,
    trace_id: TraceId,
) -> AppResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut chars = raw.chars().peekable();
    while chars.peek().is_some() {
        skip_ascii_ws(&mut chars);
        if chars.peek().is_none() {
            break;
        }
        let key_clean = lex_attr_key(&mut chars, trace_id)?;
        let val = if chars.peek() == Some(&'"') {
            lex_quoted_attr_value(&mut chars, &key_clean, trace_id)?
        } else {
            lex_unquoted_attr_value(&mut chars, &key_clean, trace_id)?
        };
        if map.insert(key_clean.clone(), val).is_some() {
            return Err(malformed_err(
                trace_id,
                format!("Duplicate HLS attribute `{key_clean}` in attribute list"),
            ));
        }
    }
    Ok(map)
}

fn skip_ascii_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(char::is_ascii_whitespace) {
        chars.next();
    }
}

fn lex_attr_key(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut key = String::new();
    let mut saw_eq = false;
    while let Some(&ch) = chars.peek() {
        if ch == '=' {
            saw_eq = true;
            chars.next();
            break;
        }
        if ch == ',' {
            return Err(malformed_err(
                trace_id,
                "Malformed HLS attribute list entry missing `=`",
            ));
        }
        key.push(ch);
        chars.next();
    }
    let key_clean = key.trim().to_ascii_uppercase();
    let valid_chars = key_clean
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
    if !saw_eq || key_clean.is_empty() || !valid_chars {
        return Err(malformed_err(trace_id, "Malformed HLS attribute list key"));
    }
    Ok(key_clean)
}

fn lex_quoted_attr_value(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    key_clean: &str,
    trace_id: TraceId,
) -> AppResult<String> {
    chars.next();
    let mut quoted = String::new();
    let mut closed = false;
    for ch in chars.by_ref() {
        if ch == '"' {
            closed = true;
            break;
        }
        if matches!(ch, '\r' | '\n' | '\0') {
            return Err(malformed_err(
                trace_id,
                format!("Control character inside quoted HLS attribute `{key_clean}`"),
            ));
        }
        quoted.push(ch);
    }
    if !closed {
        return Err(malformed_err(
            trace_id,
            format!("Unterminated quoted value for HLS attribute `{key_clean}`"),
        ));
    }
    skip_ascii_ws(chars);
    match chars.peek() {
        Some(&',') => {
            chars.next();
            Ok(quoted)
        }
        None => Ok(quoted),
        Some(_) => Err(malformed_err(
            trace_id,
            format!("Unexpected trailing characters after quoted HLS attribute `{key_clean}`"),
        )),
    }
}

fn lex_unquoted_attr_value(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    key_clean: &str,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut unquoted = String::new();
    while let Some(&ch) = chars.peek() {
        if ch == ',' {
            chars.next();
            break;
        }
        if ch == '"' {
            return Err(malformed_err(
                trace_id,
                format!("Unexpected quote inside unquoted HLS attribute `{key_clean}`"),
            ));
        }
        unquoted.push(ch);
        chars.next();
    }
    let cleaned = unquoted.trim().to_owned();
    if cleaned.is_empty() {
        return Err(malformed_err(
            trace_id,
            format!("Empty unquoted value for HLS attribute `{key_clean}`"),
        ));
    }
    Ok(cleaned)
}

pub(crate) fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

pub(crate) fn malformed_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::NetMalformedResponse, trace_id, msg)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn attribute_lexer_preserves_quoted_commas_and_rejects_duplicates() {
        let trace = TraceId::new();
        let attrs = parse_attribute_list(
            r#"BANDWIDTH=5000000,CODECS="avc1.640028,mp4a.40.2",RESOLUTION=1920x1080"#,
            trace,
        )
        .unwrap();
        assert_eq!(
            attrs.get("CODECS").map(String::as_str),
            Some("avc1.640028,mp4a.40.2")
        );
        assert_eq!(
            parse_attribute_list("BANDWIDTH=1,BANDWIDTH=2", trace)
                .unwrap_err()
                .code(),
            ErrorCode::NetMalformedResponse
        );
    }
}
