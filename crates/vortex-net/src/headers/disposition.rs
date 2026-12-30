//! RFC 6266 / RFC 8187 / RFC 5987 / RFC 2047 `Content-Disposition` filename extraction
//! (`P1-T15`, `TH-01`, `TH-30`, `C3-013`, `C3-016`, `C3-017`).

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use http::HeaderMap;
use http::header::CONTENT_DISPOSITION;
use vortex_domain::FilenameSanitizer;

/// Parses `Content-Disposition` returning `(raw_decoded_filename, sanitized_filename)` so
/// callers can inspect raw names for Unicode `RTLO`/bidi spoofing (`TH-30`) before sanitization.
#[must_use]
pub fn parse_disposition_raw_and_sanitized(
    headers: &HeaderMap,
) -> (Option<String>, Option<String>) {
    let Some(raw_hdr) = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    let Some(raw_decoded) = parse_disposition_raw_str(raw_hdr) else {
        return (None, None);
    };
    let sanitized = FilenameSanitizer::sanitize_untrusted(&raw_decoded);
    (Some(raw_decoded), Some(sanitized))
}

fn parse_disposition_raw_str(raw: &str) -> Option<String> {
    let mut ext_filename_star: Option<String> = None;
    let mut plain_filename: Option<String> = None;

    for segment in split_disposition_params(raw).into_iter().skip(1) {
        let trimmed = segment.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = unquote_disposition_value(v.trim());

        if key == "filename*" {
            if let Some(decoded) = decode_rfc5987(&val) {
                ext_filename_star = Some(decoded);
            }
        } else if key == "filename" && plain_filename.is_none() {
            plain_filename = Some(decode_rfc2047_if_present(&val));
        }
    }

    // RFC 6266 §4.3: `filename*` MUST take precedence over `filename` when both are present.
    let chosen = ext_filename_star.or(plain_filename)?;
    if chosen.trim().is_empty() {
        return None;
    }
    Some(chosen)
}

/// Splits RFC 6266 / RFC 9110 `Content-Disposition` parameters on `;` outside quoted-strings,
/// honoring backslash `quoted-pair` escapes (`\"`, `\\`) inside quotes (`C3-013`).
fn split_disposition_params(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ';' => {
                if let Some(slice) = raw.get(start..idx) {
                    parts.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = raw.get(start..) {
        parts.push(tail);
    }
    parts
}

/// Strips outer RFC 9110 `quoted-string` quotes and unescapes backslash `quoted-pair` sequences.
fn unquote_disposition_value(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = val.get(1..val.len() - 1).unwrap_or("");
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    } else {
        val.to_owned()
    }
}

/// Decodes RFC 8187 / RFC 5987 `charset'lang'%XX...` with strict UTF-8 / ISO-8859-1 validation.
fn decode_rfc5987(val: &str) -> Option<String> {
    let (charset, after_charset) = val.split_once('\'')?;
    let (_, encoded) = after_charset.split_once('\'')?;
    let bytes = percent_decode_raw(encoded)?;
    let cs = charset.trim();
    if cs.eq_ignore_ascii_case("utf-8") || cs.eq_ignore_ascii_case("utf8") {
        String::from_utf8(bytes).ok()
    } else if cs.eq_ignore_ascii_case("iso-8859-1") || cs.eq_ignore_ascii_case("latin1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

/// Decodes RFC 2047 encoded-words (`=?UTF-8?B?...?=` or `=?UTF-8?Q?...?=`).
fn decode_rfc2047_if_present(val: &str) -> String {
    let trimmed = val.trim();
    if let Some(inner) = trimmed
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
    {
        let mut parts = inner.splitn(3, '?');
        if let (Some(_charset), Some(enc), Some(payload)) =
            (parts.next(), parts.next(), parts.next())
        {
            if enc.eq_ignore_ascii_case("B")
                && let Ok(bytes) = BASE64.decode(payload.as_bytes())
            {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            if enc.eq_ignore_ascii_case("Q") {
                let replaced = payload.replace('_', " ");
                return quoted_printable_decode(&replaced);
            }
        }
    }
    trimmed.to_owned()
}

fn percent_decode_raw(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'%') {
            let h = *bytes.get(idx + 1)?;
            let l = *bytes.get(idx + 2)?;
            let hv = hex_nibble(h)?;
            let lv = hex_nibble(l)?;
            out.push((hv << 4) | lv);
            idx += 3;
            continue;
        }
        if let Some(&b) = bytes.get(idx) {
            out.push(b);
        }
        idx += 1;
    }
    Some(out)
}

fn quoted_printable_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'=')
            && let (Some(&h), Some(&l)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(hv), Some(lv)) = (hex_nibble(h), hex_nibble(l))
        {
            out.push((hv << 4) | lv);
            idx += 3;
            continue;
        }
        if let Some(&b) = bytes.get(idx) {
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
#[allow(clippy::unwrap_used)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn parses_quoted_pairs_rfc5987_precedence_and_rfc2047_q_encoding() {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"a; \\\"b\\\".zip\""),
        );
        let (raw, _) = parse_disposition_raw_and_sanitized(&h);
        assert_eq!(raw.as_deref(), Some("a; \"b\".zip"));

        // Invalid UTF-8 in filename* falls back cleanly to plain filename
        let mut h_bad_star = HeaderMap::new();
        h_bad_star.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"safe.bin\"; filename*=UTF-8''%FF%FE"),
        );
        assert_eq!(
            parse_disposition_raw_and_sanitized(&h_bad_star)
                .1
                .as_deref(),
            Some("safe.bin")
        );

        // RFC 5987 UTF-8 takes precedence over plain filename
        let mut h_star = HeaderMap::new();
        h_star.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static(
                "attachment; filename=\"fallback.pdf\"; filename*=UTF-8''report%202026.pdf",
            ),
        );
        assert_eq!(
            parse_disposition_raw_and_sanitized(&h_star).1.as_deref(),
            Some("report 2026.pdf")
        );

        // RFC 2047 Q-encoding
        let mut h_q = HeaderMap::new();
        h_q.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"=?UTF-8?Q?hello=20world_v2.bin?=\""),
        );
        assert_eq!(
            parse_disposition_raw_and_sanitized(&h_q).1.as_deref(),
            Some("hello world v2.bin")
        );
    }
}
