//! RFC 9530 `Repr-Digest` & `Content-Digest`, legacy RFC 3230 `Digest`, and `Content-MD5`
//! response digest extraction (`P2-T04`, `C3-012` / `W3-R3-07`).
//!
//! Enforces strict header & algorithm precedence (`Repr-Digest > Content-Digest > Digest > Content-MD5`
//! and `BLAKE3 > SHA-256 > SHA-1 > MD5`), supports both padded and unpadded RFC 8941 Base64 byte
//! sequences, tolerates malformed server headers via `tracing::debug!`, and ignores all digests on
//! partial `206 Partial Content` sub-ranges so partial-range hashes never corrupt full-file checksums.

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
};
use http::{HeaderMap, StatusCode};
use vortex_domain::{Checksum, HashAlgorithm};

use crate::headers::ParsedContentRange;

const REPR_DIGEST_HEADER: &str = "repr-digest";
const CONTENT_DIGEST_HEADER: &str = "content-digest";
const LEGACY_DIGEST_HEADER: &str = "digest";
const CONTENT_MD5_HEADER: &str = "content-md5";

/// Extracts the strongest valid full-representation [`Checksum`] advertised by an HTTP response.
///
/// Header precedence (`C3-012` / `W3-R3-07`):
/// 1. `Repr-Digest` (RFC 9530): `blake3=:b64:` > `sha-256=:b64:` > `sha-1=:b64:` > `md5=:b64:`
/// 2. `Content-Digest` (RFC 9530): full-entity responses only.
/// 3. Legacy `Digest` (RFC 3230): `BLAKE3=<b64>` > `SHA-256=<b64>` > `SHA=<b64>` > `MD5=<b64>`.
/// 4. `Content-MD5` (RFC 1864): full-entity responses only.
///
/// Partial `206 Partial Content` responses (any range other than `0-(total-1)/total`) return
/// `None` so partial-range digests can never corrupt full-representation integrity checks.
#[must_use]
pub fn extract_server_checksum(
    headers: &HeaderMap,
    status: StatusCode,
    content_range: Option<ParsedContentRange>,
) -> Option<Checksum> {
    let is_full = is_full_entity_for_content_md5(status, content_range);
    if status == StatusCode::PARTIAL_CONTENT && !is_full {
        tracing::debug!(
            ?content_range,
            "Skipping response digests on partial 206 sub-range (C3-012)"
        );
        return None;
    }

    if let Some(cs) = parse_sfv_digest_headers(headers, REPR_DIGEST_HEADER) {
        return Some(cs);
    }
    if is_full && let Some(cs) = parse_sfv_digest_headers(headers, CONTENT_DIGEST_HEADER) {
        return Some(cs);
    }
    if let Some(cs) = parse_legacy_digest_headers(headers) {
        return Some(cs);
    }
    parse_content_md5_header(headers, status, content_range)
}

/// Returns `true` iff `status` and `content_range` prove that the payload covers the entire file.
#[must_use]
pub fn is_full_entity_for_content_md5(
    status: StatusCode,
    content_range: Option<ParsedContentRange>,
) -> bool {
    if status == StatusCode::OK {
        return true;
    }
    if status == StatusCode::PARTIAL_CONTENT
        && let Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive,
            total: Some(total),
        }) = content_range
    {
        return total > 0 && end_inclusive.checked_add(1) == Some(total);
    }
    false
}

const fn algorithm_priority(algo: HashAlgorithm) -> u8 {
    match algo {
        HashAlgorithm::Blake3 => 4,
        HashAlgorithm::Sha256 => 3,
        HashAlgorithm::Sha1 => 2,
        HashAlgorithm::Md5 => 1,
    }
}

fn parse_sfv_digest_headers(headers: &HeaderMap, header_name: &'static str) -> Option<Checksum> {
    let mut best: Option<(u8, Checksum)> = None;

    for raw_val in headers.get_all(header_name) {
        let Ok(header_str) = raw_val.to_str() else {
            tracing::debug!(header = header_name, "Ignoring non-UTF8 SFV digest header");
            continue;
        };
        for member in split_sfv_members(header_str) {
            if let Some(cs) = parse_single_sfv_member(member, header_name) {
                let rank = algorithm_priority(cs.algorithm());
                if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                    best = Some((rank, cs));
                }
            }
        }
    }

    best.map(|(_, cs)| cs)
}

fn parse_single_sfv_member(member: &str, header_name: &'static str) -> Option<Checksum> {
    let trimmed = member.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some((algo_raw, val_raw)) = trimmed.split_once('=') else {
        tracing::debug!(
            header = header_name,
            entry = trimmed,
            "Ignoring malformed SFV digest entry"
        );
        return None;
    };
    let Some(algo) = parse_repr_digest_algo(algo_raw) else {
        tracing::debug!(
            header = header_name,
            algorithm = algo_raw.trim(),
            "Skipping unsupported SFV digest algorithm"
        );
        return None;
    };
    let Some(b64_payload) = extract_sfv_byte_sequence(val_raw) else {
        tracing::debug!(
            header = header_name,
            algorithm = algo.as_str(),
            "Ignoring SFV digest entry with invalid RFC 8941 byte sequence"
        );
        return None;
    };
    decode_base64_checksum(algo, b64_payload, header_name)
}

fn parse_legacy_digest_headers(headers: &HeaderMap) -> Option<Checksum> {
    let mut best: Option<(u8, Checksum)> = None;

    for raw_val in headers.get_all(LEGACY_DIGEST_HEADER) {
        let Ok(header_str) = raw_val.to_str() else {
            tracing::debug!("Ignoring non-UTF8 Digest header");
            continue;
        };
        for member in header_str.split(',') {
            let trimmed = member.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((algo_raw, b64_raw)) = trimmed.split_once('=') else {
                tracing::debug!(entry = trimmed, "Ignoring malformed legacy Digest entry");
                continue;
            };
            let Some(algo) = parse_legacy_digest_algo(algo_raw) else {
                tracing::debug!(
                    algorithm = algo_raw.trim(),
                    "Skipping unsupported legacy Digest algorithm"
                );
                continue;
            };
            let Some(cs) = decode_base64_checksum(algo, b64_raw.trim(), LEGACY_DIGEST_HEADER)
            else {
                continue;
            };
            let rank = algorithm_priority(algo);
            if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                best = Some((rank, cs));
            }
        }
    }

    best.map(|(_, cs)| cs)
}

fn parse_content_md5_header(
    headers: &HeaderMap,
    status: StatusCode,
    content_range: Option<ParsedContentRange>,
) -> Option<Checksum> {
    let raw_val = headers.get(CONTENT_MD5_HEADER)?;
    if !is_full_entity_for_content_md5(status, content_range) {
        tracing::debug!(
            status = status.as_u16(),
            ?content_range,
            "Skipping Content-MD5 on non-full-entity response to prevent partial-range hash corruption"
        );
        return None;
    }
    let Ok(b64_str) = raw_val.to_str() else {
        tracing::debug!("Ignoring non-UTF8 Content-MD5 header");
        return None;
    };
    decode_base64_checksum(HashAlgorithm::Md5, b64_str.trim(), CONTENT_MD5_HEADER)
}

fn parse_repr_digest_algo(raw: &str) -> Option<HashAlgorithm> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "blake3" => Some(HashAlgorithm::Blake3),
        "sha-256" => Some(HashAlgorithm::Sha256),
        "sha-1" => Some(HashAlgorithm::Sha1),
        "md5" => Some(HashAlgorithm::Md5),
        _ => None,
    }
}

fn parse_legacy_digest_algo(raw: &str) -> Option<HashAlgorithm> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "blake3" => Some(HashAlgorithm::Blake3),
        "sha-256" | "sha256" => Some(HashAlgorithm::Sha256),
        "sha" | "sha-1" | "sha1" => Some(HashAlgorithm::Sha1),
        "md5" => Some(HashAlgorithm::Md5),
        _ => None,
    }
}

/// Extracts `<b64>` from an RFC 8941 Byte Sequence `:<b64>:` (ignoring optional trailing `;params`).
fn extract_sfv_byte_sequence(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let after_open = trimmed.strip_prefix(':')?;
    let (b64_part, remainder) = after_open.split_once(':')?;
    let rem_trimmed = remainder.trim();
    if !rem_trimmed.is_empty() && !rem_trimmed.starts_with(';') {
        return None;
    }
    let b64_trimmed = b64_part.trim();
    if b64_trimmed.is_empty() {
        return None;
    }
    Some(b64_trimmed)
}

/// Decodes either padded or unpadded RFC 8941 Base64 into a length-validated [`Checksum`].
fn decode_base64_checksum(
    algo: HashAlgorithm,
    b64: &str,
    header_name: &'static str,
) -> Option<Checksum> {
    let decoded_res = if b64.contains('=') {
        BASE64_STANDARD.decode(b64)
    } else {
        BASE64_STANDARD_NO_PAD.decode(b64)
    };
    let decoded = match decoded_res {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::debug!(
                header = header_name,
                algorithm = algo.as_str(),
                error = %err,
                "Ignoring malformed Base64 digest header"
            );
            return None;
        }
    };
    match Checksum::from_raw_bytes(algo, &decoded) {
        Ok(cs) => Some(cs),
        Err(err) => {
            tracing::debug!(
                header = header_name,
                algorithm = algo.as_str(),
                byte_len = decoded.len(),
                detail = %err.as_api_error().technical_detail(),
                "Ignoring digest header with unexpected decoded byte length"
            );
            None
        }
    }
}

/// Splits an RFC 8941 Structured Field dictionary header on commas outside quotes/colons.
fn split_sfv_members(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_byte_seq = false;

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
            '"' if !in_byte_seq => in_quotes = true,
            ':' => in_byte_seq = !in_byte_seq,
            ',' if !in_byte_seq => {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

    use super::*;

    fn b64(bytes: &[u8]) -> String {
        BASE64_STANDARD.encode(bytes)
    }

    #[test]
    fn repr_digest_enforces_strict_algorithm_priority_on_full_entity_and_ignores_partial_206() {
        let md5_bytes = [0x11_u8; 16];
        let sha1_bytes = [0x22_u8; 20];
        let sha256_bytes = [0x33_u8; 32];
        let blake3_bytes = [0x44_u8; 32];

        let mut headers = HeaderMap::new();
        let val = format!(
            "md5=:{}:, sha-1=:{}:, sha-256=:{}:;sfv=1, blake3=:{}:",
            b64(&md5_bytes),
            b64(&sha1_bytes),
            b64(&sha256_bytes),
            b64(&blake3_bytes),
        );
        headers.insert(
            HeaderName::from_static("repr-digest"),
            HeaderValue::from_str(&val).unwrap(),
        );

        // Full-representation `206` (`0..4095/4096`) accepts Repr-Digest priority!
        let full_206 = Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive: 4095,
            total: Some(4096),
        });
        let cs = extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, full_206).unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Blake3);
        assert_eq!(cs.hex_digest(), "44".repeat(32));

        // Partial sub-range `206` (`0..1023/4096`) returns `None` (`C3-012` / `W3-R3-07`)!
        let partial = Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive: 1023,
            total: Some(4096),
        });
        assert!(extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, partial).is_none());

        // Without blake3, sha-256 beats sha-1 across multiple Repr-Digest header lines
        let mut h2 = HeaderMap::new();
        h2.append(
            HeaderName::from_static("repr-digest"),
            HeaderValue::from_str(&format!("sha-1=:{}:", b64(&sha1_bytes))).unwrap(),
        );
        h2.append(
            HeaderName::from_static("repr-digest"),
            HeaderValue::from_str(&format!("sha-256=:{}:", b64(&sha256_bytes))).unwrap(),
        );
        let cs2 = extract_server_checksum(&h2, StatusCode::PARTIAL_CONTENT, full_206).unwrap();
        assert_eq!(cs2.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(cs2.hex_digest(), "33".repeat(32));
    }

    #[test]
    fn legacy_digest_header_acts_as_fallback_with_priority() {
        let sha1_bytes = [0xAA_u8; 20];
        let sha256_bytes = [0xBB_u8; 32];
        let md5_bytes = [0xCC_u8; 16];

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("digest"),
            HeaderValue::from_str(&format!(
                "MD5={}, SHA={}, SHA-256={}",
                b64(&md5_bytes),
                b64(&sha1_bytes),
                b64(&sha256_bytes)
            ))
            .unwrap(),
        );
        headers.insert(
            HeaderName::from_static("content-md5"),
            HeaderValue::from_str(&b64(&md5_bytes)).unwrap(),
        );

        let cs = extract_server_checksum(&headers, StatusCode::OK, None).unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(cs.hex_digest(), "bb".repeat(32));

        let mut h_sha1 = HeaderMap::new();
        h_sha1.insert(
            HeaderName::from_static("digest"),
            HeaderValue::from_str(&format!("SHA={}", b64(&sha1_bytes))).unwrap(),
        );
        let cs_sha1 = extract_server_checksum(&h_sha1, StatusCode::OK, None).unwrap();
        assert_eq!(cs_sha1.algorithm(), HashAlgorithm::Sha1);
        assert_eq!(cs_sha1.hex_digest(), "aa".repeat(20));
    }

    #[test]
    fn content_md5_enforces_range_safety_rule() {
        let md5_bytes = [0x5A_u8; 16];
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("content-md5"),
            HeaderValue::from_str(&b64(&md5_bytes)).unwrap(),
        );

        let ok_cs = extract_server_checksum(&headers, StatusCode::OK, None).unwrap();
        assert_eq!(ok_cs.algorithm(), HashAlgorithm::Md5);
        assert_eq!(ok_cs.hex_digest(), "5a".repeat(16));

        let full_206 = Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive: 999,
            total: Some(1000),
        });
        assert!(extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, full_206).is_some());

        let partial_206 = Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive: 511,
            total: Some(1000),
        });
        assert!(
            extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, partial_206).is_none()
        );

        let unknown_total_206 = Some(ParsedContentRange::ByteInterval {
            start: 0,
            end_inclusive: 511,
            total: None,
        });
        assert!(
            extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, unknown_total_206)
                .is_none()
        );

        let empty_416 = Some(ParsedContentRange::Unsatisfied { total: 0 });
        assert!(
            extract_server_checksum(&headers, StatusCode::RANGE_NOT_SATISFIABLE, empty_416)
                .is_none()
        );
    }

    #[test]
    fn malformed_digest_headers_return_none_or_skip_gracefully() {
        let valid_sha256 = [0x99_u8; 32];

        let mut bad = HeaderMap::new();
        bad.insert(
            HeaderName::from_static("repr-digest"),
            HeaderValue::from_static("sha-256=missing_colons, blake3=:!!!not_b64!:, md5=:AAAA:"),
        );
        bad.insert(
            HeaderName::from_static("digest"),
            HeaderValue::from_static("SHA-256=short, garbage_no_equals"),
        );
        bad.insert(
            HeaderName::from_static("content-md5"),
            HeaderValue::from_static("not-base64!!!"),
        );
        assert!(extract_server_checksum(&bad, StatusCode::OK, None).is_none());

        let mut mixed = HeaderMap::new();
        mixed.insert(
            HeaderName::from_static("repr-digest"),
            HeaderValue::from_str(&format!("blake3=:AAAA:, sha-256=:{}:", b64(&valid_sha256)))
                .unwrap(),
        );
        let recovered = extract_server_checksum(&mixed, StatusCode::OK, None).unwrap();
        assert_eq!(recovered.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(recovered.hex_digest(), "99".repeat(32));
    }
}
