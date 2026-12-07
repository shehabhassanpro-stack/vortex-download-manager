//! `HLS` `AES-128-CBC` decryption, `RFC 8216` attribute/range helpers, and safe stream `URL` resolution (`P2-T08b`).

use std::collections::BTreeMap;

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use url::Url;
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::contains_ctl_or_crlf;

/// Required byte length of an `HLS` `AES-128` decryption key (`16` bytes).
pub const HLS_AES128_KEY_LEN: usize = 16;

/// Required byte length of an `HLS` `AES-128-CBC` initialization vector (`16` bytes).
pub const HLS_AES128_IV_LEN: usize = 16;

/// Computes the 16-byte `AES-128-CBC` `IV` for an `HLS` segment per `RFC 8216` §5.2.
///
/// Uses `explicit_iv` when declared on `#EXT-X-KEY`, otherwise encodes `media_sequence`
/// as an unsigned 128-bit big-endian integer.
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
pub fn decrypt_aes128_cbc(
    ciphertext: &[u8],
    key: &[u8; HLS_AES128_KEY_LEN],
    iv: &[u8; HLS_AES128_IV_LEN],
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(HLS_AES128_KEY_LEN) {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Invalid AES-128-CBC HLS segment length ({} bytes; must be non-empty multiple of 16)",
                ciphertext.len()
            ),
        ));
    }
    let mut buf = ciphertext.to_vec();
    let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Failed to initialize AES-128-CBC decryptor",
        )
    })?;
    let plain_len = decryptor
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                "AES-128-CBC PKCS#7 unpadding failed for HLS segment (corrupt ciphertext or wrong key/IV)",
            )
        })?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Safely resolves a relative or absolute manifest `URI` against `base` and enforces `http`/`https`.
pub(crate) fn resolve_and_validate_stream_url(
    base: &Url,
    raw_uri: &str,
    trace_id: TraceId,
) -> AppResult<String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() || contains_ctl_or_crlf(trimmed) || trimmed.starts_with(r"\\") {
        return Err(sec_err(
            trace_id,
            "Rejected empty, UNC, or control-character stream URI (TH-19/TH-03)",
        ));
    }
    let joined = base.join(trimmed).map_err(|err| {
        sec_err(
            trace_id,
            format!("Failed to resolve stream URI `{trimmed}`: {err}"),
        )
    })?;
    let validated = FilenameSanitizer::validate_http_url(joined.as_str()).map_err(|err| {
        sec_err(
            trace_id,
            format!(
                "Rejected non-HTTP(S) stream URI `{}`: {err}",
                joined.as_str()
            ),
        )
    })?;
    Ok(validated.to_string())
}

pub(crate) fn validate_base_url(raw_url: &str, trace_id: TraceId) -> AppResult<Url> {
    if contains_ctl_or_crlf(raw_url) {
        return Err(sec_err(
            trace_id,
            "Manifest base URL contains control characters",
        ));
    }
    FilenameSanitizer::validate_http_url(raw_url).map_err(|err| {
        sec_err(
            trace_id,
            format!("Invalid manifest base URL `{raw_url}`: {err}"),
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

pub(crate) fn parse_attribute_list(
    raw: &str,
    trace_id: TraceId,
) -> AppResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut chars = raw.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ',' || c.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let mut key = String::new();
        let mut saw_eq = false;
        while let Some(&ch) = chars.peek() {
            if ch == '=' {
                saw_eq = true;
                chars.next();
                break;
            }
            key.push(ch);
            chars.next();
        }
        let key_clean = key.trim().to_ascii_uppercase();
        if !saw_eq || key_clean.is_empty() {
            return Err(malformed_err(trace_id, "Malformed HLS attribute list key"));
        }
        let val = if chars.peek() == Some(&'"') {
            chars.next();
            let mut quoted = String::new();
            let mut closed = false;
            for ch in chars.by_ref() {
                if ch == '"' {
                    closed = true;
                    break;
                }
                quoted.push(ch);
            }
            if !closed {
                return Err(malformed_err(
                    trace_id,
                    format!("Unterminated quoted value for HLS attribute `{key_clean}`"),
                ));
            }
            quoted
        } else {
            let mut unquoted = String::new();
            while let Some(&ch) = chars.peek() {
                if ch == ',' {
                    break;
                }
                unquoted.push(ch);
                chars.next();
            }
            unquoted.trim().to_owned()
        };
        map.insert(key_clean, val);
    }
    Ok(map)
}

pub(crate) fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

pub(crate) fn malformed_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::NetMalformedResponse, trace_id, msg)
}
