//! Pure safe-Rust (`0` `unsafe`) ADR-019 clipboard history flag & bounded two-pass UTF-16LE
//! decoder producing zero-reallocation [`SecretString`] payloads (`C3-077`).

use vortex_observability::SecretString;
use zeroize::{Zeroize, Zeroizing};

/// Evaluates the `CanIncludeInClipboardHistory` DWORD payload (`ADR-019`).
///
/// Fails closed (`false`) if payload is shorter than 4 bytes or its little-endian `u32` equals `0`.
#[must_use]
pub(crate) fn can_include_in_history_allows(raw_bytes: &[u8]) -> bool {
    let Some(first_four) = raw_bytes.get(..4) else {
        return false;
    };
    let Ok(arr) = <[u8; 4]>::try_from(first_four) else {
        return false;
    };
    u32::from_le_bytes(arr) != 0
}

/// Converts a `Zeroizing<Vec<u8>>` into a [`SecretString`] via an exact-sized `Box<[u8]>` so
/// `String::into_boxed_str()` performs zero `shrink_to_fit()` reallocation (`capacity == len`, `C3-077`).
fn secret_string_from_exact_zeroizing_utf8(mut raw: Zeroizing<Vec<u8>>) -> Option<SecretString> {
    if raw.is_empty() || std::str::from_utf8(&raw).is_err() {
        raw.zeroize();
        return None;
    }
    let mut exact: Box<[u8]> = vec![0_u8; raw.len()].into_boxed_slice();
    exact.copy_from_slice(&raw);
    raw.zeroize();

    match String::from_utf8(Vec::from(exact)) {
        Ok(s) => {
            debug_assert_eq!(s.len(), s.capacity());
            Some(SecretString::new(s.into_boxed_str()))
        }
        Err(err) => {
            let mut leaked = err.into_bytes();
            leaked.zeroize();
            None
        }
    }
}

/// Two-pass exact-length UTF-16LE decoder producing a zero-reallocation [`SecretString`] (`C3-077`).
///
/// Enforces:
/// - Rejects empty payloads and oversized payloads exceeding `max_utf16_units` before NUL (`None`)
///   so truncated URLs or split surrogate pairs are NEVER silently classified!
/// - Rejects any unpaired/split UTF-16 surrogate code unit (`0xD800..=0xDFFF`) as `None`.
/// - Transcodes into exact-capacity `Zeroizing<Vec<u8>>` -> exact-sized `Box<[u8]>` (`capacity == len`).
#[must_use]
pub fn decode_bounded_utf16le_secret(
    raw_bytes: &[u8],
    max_utf16_units: usize,
) -> Option<SecretString> {
    if max_utf16_units == 0 {
        return None;
    }
    let (pairs, trailing_odd_byte) = raw_bytes.as_chunks::<2>();
    let mut units = Zeroizing::new(Vec::with_capacity(
        pairs.len().min(max_utf16_units.saturating_add(1)),
    ));
    let mut hit_nul = false;
    for &pair in pairs.iter().take(max_utf16_units.saturating_add(1)) {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            hit_nul = true;
            break;
        }
        units.push(unit);
    }
    if units.is_empty() || units.len() > max_utf16_units {
        return None;
    }
    if !hit_nul && (pairs.len() > max_utf16_units || !trailing_odd_byte.is_empty()) {
        return None;
    }

    let mut exact_utf8_len = 0_usize;
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.ok()?;
        exact_utf8_len = exact_utf8_len.checked_add(ch.len_utf8())?;
    }
    if exact_utf8_len == 0 {
        return None;
    }

    let mut utf8 = Zeroizing::new(Vec::with_capacity(exact_utf8_len));
    let mut enc_buf = [0_u8; 4];
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.ok()?;
        let encoded = ch.encode_utf8(&mut enc_buf);
        utf8.extend_from_slice(encoded.as_bytes());
    }
    enc_buf.zeroize();
    debug_assert_eq!(utf8.len(), exact_utf8_len);
    debug_assert_eq!(utf8.capacity(), exact_utf8_len);

    secret_string_from_exact_zeroizing_utf8(utf8)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_observability::ExposeSecret;

    use super::*;

    #[test]
    fn history_flag_fails_closed_on_zero_or_short_bytes() {
        assert!(!can_include_in_history_allows(&[]));
        assert!(!can_include_in_history_allows(&[1, 0, 0]));
        assert!(!can_include_in_history_allows(&[0, 0, 0, 0]));
        assert!(can_include_in_history_allows(&[1, 0, 0, 0]));
    }

    #[test]
    fn decoder_handles_surrogates_bounds_and_embedded_nul() {
        let mut nul_bytes = Vec::new();
        for unit in "https://ok.test/a.zip\0TRAILING".encode_utf16() {
            nul_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            decode_bounded_utf16le_secret(&nul_bytes, 64)
                .unwrap()
                .expose_secret(),
            "https://ok.test/a.zip"
        );
        let mut split = Vec::new();
        for unit in [0x0061_u16, 0x0062, 0xD83D, 0xDE80, 0x0000] {
            split.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(decode_bounded_utf16le_secret(&split, 3).is_none());
        assert_eq!(
            decode_bounded_utf16le_secret(&split, 4)
                .unwrap()
                .expose_secret(),
            "ab\u{1F680}"
        );
    }
}
