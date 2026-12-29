//! Cryptographic [`HashAlgorithm`] & [`Checksum`] parsing and branchless constant-time equality
//! (`C1-034`, `C1-037`, `C1-041`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::manifest::{parse_bsd_tag_line, split_algo_prefix};
use crate::DomainResult;
use crate::clock::domain_validation_trace_id;

/// Maximum lowercase hex digest length across supported algorithms (`BLAKE3` / `SHA-256` = 64).
pub(super) const MAX_HEX_DIGEST_LEN: usize = 64;

/// Supported file integrity hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    /// BLAKE3 (256-bit / 64 hex chars, SIMD Merkle tree).
    Blake3,
    /// SHA-256 (256-bit / 64 hex chars, SHA-NI hardware accelerated).
    Sha256,
    /// Legacy SHA-1 (160-bit / 40 hex chars — compatibility only).
    Sha1,
    /// Legacy MD5 (128-bit / 32 hex chars — compatibility only).
    Md5,
}

impl HashAlgorithm {
    /// Expected raw digest length in bytes (`32` for `BLAKE3`/`SHA-256`, `20` for `SHA-1`, `16` for `MD5`).
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Blake3 | Self::Sha256 => 32,
            Self::Sha1 => 20,
            Self::Md5 => 16,
        }
    }

    /// Expected lowercase hexadecimal digest character length.
    #[must_use]
    pub(crate) const fn hex_len(self) -> usize {
        self.byte_len() * 2
    }

    /// Canonical prefix name (`"blake3"`, `"sha256"`, `"sha1"`, `"md5"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
        }
    }

    /// Parses a case-insensitive algorithm identifier without heap allocation
    /// (`"blake3"`, `"sha256"`, `"sha-256"`, `"sha2-256"`, `"sha1"`, `"sha-1"`, `"md5"`).
    #[must_use]
    pub(crate) fn parse_name(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("blake3") {
            Some(Self::Blake3)
        } else if t.eq_ignore_ascii_case("sha256")
            || t.eq_ignore_ascii_case("sha-256")
            || t.eq_ignore_ascii_case("sha2-256")
        {
            Some(Self::Sha256)
        } else if t.eq_ignore_ascii_case("sha1") || t.eq_ignore_ascii_case("sha-1") {
            Some(Self::Sha1)
        } else if t.eq_ignore_ascii_case("md5") {
            Some(Self::Md5)
        } else {
            None
        }
    }

    /// Infers the default [`HashAlgorithm`] from a bare hex digest length (`64`/`40`/`32`).
    #[must_use]
    pub(crate) const fn infer_from_hex_len(hex_len: usize) -> Option<Self> {
        match hex_len {
            64 => Some(Self::Sha256),
            40 => Some(Self::Sha1),
            32 => Some(Self::Md5),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChecksumWire {
    algorithm: HashAlgorithm,
    hex_digest: String,
}

/// Validated expected file digest (`algorithm` + normalized lowercase hex string).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct Checksum {
    /// Hash algorithm.
    algorithm: HashAlgorithm,
    /// Normalized lowercase hexadecimal digest.
    hex_digest: String,
}

impl Checksum {
    /// Returns the hash algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Returns the canonical lowercase hexadecimal digest string.
    #[must_use]
    pub fn hex_digest(&self) -> &str {
        &self.hex_digest
    }

    /// Creates a validated [`Checksum`], folding ASCII hex on the stack before allocating.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `hex_digest` length or hex characters are invalid for `algorithm`.
    pub fn new(algorithm: HashAlgorithm, raw_hex: &str) -> DomainResult<Self> {
        Self::new_inner(algorithm, raw_hex, domain_validation_trace_id())
    }

    /// Creates a validated [`Checksum`] from raw digest bytes (`32`/`20`/`16`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `bytes.len()` does not match `algorithm.byte_len()`.
    pub fn from_raw_bytes(algorithm: HashAlgorithm, bytes: &[u8]) -> DomainResult<Self> {
        const HEX_CHARS: [char; 16] = [
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        ];
        if bytes.len() != algorithm.byte_len() {
            return Err(sec_err(
                domain_validation_trace_id(),
                format!(
                    "Expected {} raw digest bytes for {}, got {}",
                    algorithm.byte_len(),
                    algorithm.as_str(),
                    bytes.len()
                ),
            ));
        }
        let mut hex_digest = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            if let Some(&hi) = HEX_CHARS.get(usize::from(byte >> 4)) {
                hex_digest.push(hi);
            }
            if let Some(&lo) = HEX_CHARS.get(usize::from(byte & 0x0F)) {
                hex_digest.push(lo);
            }
        }
        Ok(Self {
            algorithm,
            hex_digest,
        })
    }

    /// Parses `"<algo>:<hex>"` or `"<algo>=<hex>"`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unknown algorithm prefix or malformed hex digest.
    pub fn parse_prefixed(spec: &str) -> DomainResult<Self> {
        Self::parse_prefixed_inner(spec, domain_validation_trace_id())
    }

    /// Parses strictly single-line user-pasted checksum inputs (`C1-034`): rejects embedded
    /// `\r`/`\n` with `VTX-SEC-001`; accepts raw hex, `<algo>:<hex>`, `<algo>=<hex>`,
    /// BSD/OpenSSL (`SHA256 (f) = <hex>`, `SHA2-256(f)= <hex>`), and GNU `<hex> [* ]file`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if input is empty, multi-line, or cannot be parsed as a valid digest.
    pub fn parse_user_input(raw: &str) -> DomainResult<Self> {
        Self::parse_user_input_with_trace(raw, domain_validation_trace_id())
    }

    /// Parses a strictly single-line user checksum input propagating `trace_id` (`C1-034`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if input is empty, multi-line, or cannot be parsed as a valid digest.
    pub fn parse_user_input_with_trace(raw: &str, trace_id: TraceId) -> DomainResult<Self> {
        let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return Err(sec_err(trace_id, "Checksum input cannot be empty"));
        }
        if trimmed.contains(['\r', '\n']) {
            return Err(sec_err(
                trace_id,
                "Multi-line checksum manifests are not allowed in single-file input",
            ));
        }
        let unescaped = trimmed.strip_prefix('\\').unwrap_or(trimmed);
        if let Some((algo, _, hex_str)) = parse_bsd_tag_line(unescaped) {
            return Self::new_inner(algo, hex_str, trace_id);
        }
        if let Some((prefix, _)) = split_algo_prefix(trimmed)
            && !prefix.is_empty()
            && !prefix.chars().any(char::is_whitespace)
        {
            return Self::parse_prefixed_inner(trimmed, trace_id);
        }
        let Some(first) = unescaped.split_whitespace().next() else {
            return Err(sec_err(trace_id, "Checksum input cannot be empty"));
        };
        let Some(algo) = HashAlgorithm::infer_from_hex_len(first.len()) else {
            return Err(sec_err(
                trace_id,
                format!("Unrecognized checksum format or length ({})", first.len()),
            ));
        };
        Self::new_inner(algo, first, trace_id)
    }

    /// Branchless constant-time digest equality across algorithm and normalized hex bytes (`C1-041`).
    #[must_use]
    pub fn ct_eq(&self, computed: &Self) -> bool {
        self.algorithm == computed.algorithm
            && ct_eq_bytes(self.hex_digest.as_bytes(), computed.hex_digest.as_bytes())
    }

    /// Compares `computed_hex` against `self.hex_digest` in branchless constant time (`C1-041`).
    #[must_use]
    pub fn matches_hex(&self, computed_hex: &str) -> bool {
        let (candidate, expected) = (computed_hex.trim().as_bytes(), self.hex_digest.as_bytes());
        if candidate.len() != expected.len() {
            return false;
        }
        let mut diff = 0_u8;
        for (&a, &b) in candidate.iter().zip(expected.iter()) {
            diff |= fold_ascii_hex_lower(a) ^ b;
        }
        std::hint::black_box(diff) == 0
    }

    fn new_inner(algorithm: HashAlgorithm, raw_hex: &str, trace_id: TraceId) -> DomainResult<Self> {
        let trimmed = raw_hex.trim();
        let expected_len = algorithm.hex_len();
        let Some(buf) = fold_hex_to_stack(trimmed, expected_len) else {
            return Err(sec_err(
                trace_id,
                format!(
                    "Expected {expected_len} hex characters for {}, got {}",
                    algorithm.as_str(),
                    trimmed.len()
                ),
            ));
        };
        let hex_digest = std::str::from_utf8(buf.get(..expected_len).unwrap_or_default())
            .unwrap_or_default()
            .to_owned();
        Ok(Self {
            algorithm,
            hex_digest,
        })
    }

    fn parse_prefixed_inner(spec: &str, trace_id: TraceId) -> DomainResult<Self> {
        let Some((algo_raw, hex_part)) = split_algo_prefix(spec.trim()) else {
            return Err(sec_err(
                trace_id,
                "Checksum must use `<algo>:<hex>` or `<algo>=<hex>` format",
            ));
        };
        let Some(algorithm) = HashAlgorithm::parse_name(algo_raw) else {
            return Err(sec_err(
                trace_id,
                format!(
                    "Unsupported hash algorithm `{}`",
                    algo_raw.trim().to_ascii_lowercase()
                ),
            ));
        };
        Self::new_inner(algorithm, hex_part, trace_id)
    }
}

impl TryFrom<ChecksumWire> for Checksum {
    type Error = String;
    fn try_from(wire: ChecksumWire) -> Result<Self, Self::Error> {
        let len = wire.algorithm.hex_len();
        if wire.hex_digest.len() != len
            || !wire
                .hex_digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(format!(
                "Checksum hex_digest must be {len} lowercase hex chars for {}",
                wire.algorithm.as_str()
            ));
        }
        Ok(Self {
            algorithm: wire.algorithm,
            hex_digest: wire.hex_digest,
        })
    }
}

impl<'de> Deserialize<'de> for Checksum {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(ChecksumWire::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl fmt::Display for Checksum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.hex_digest)
    }
}

fn sec_err(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, detail)
}

#[inline]
pub(super) const fn fold_ascii_hex_lower(b: u8) -> u8 {
    b | ((((b >= b'A') as u8) & ((b <= b'Z') as u8)) << 5)
}

pub(super) fn fold_hex_to_stack(
    raw: &str,
    expected_len: usize,
) -> Option<[u8; MAX_HEX_DIGEST_LEN]> {
    let bytes = raw.as_bytes();
    if bytes.len() != expected_len || expected_len > MAX_HEX_DIGEST_LEN {
        return None;
    }
    let mut buf = [0_u8; MAX_HEX_DIGEST_LEN];
    for (slot, &b) in buf.iter_mut().zip(bytes.iter()) {
        let lower = fold_ascii_hex_lower(b);
        if !matches!(lower, b'0'..=b'9' | b'a'..=b'f') {
            return None;
        }
        *slot = lower;
    }
    Some(buf)
}

#[inline]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn checksum_parses_compares_ct_and_handles_raw_bytes() {
        let hex64 = "a".repeat(64);
        let cs = Checksum::parse_prefixed(&format!("SHA256:{hex64}")).unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert!(cs.matches_hex(&"A".repeat(64)));
        assert!(!cs.matches_hex(&"b".repeat(64)));
        assert!(cs.ct_eq(&Checksum::new(HashAlgorithm::Sha256, &hex64).unwrap()));
        assert!(!cs.ct_eq(&Checksum::new(HashAlgorithm::Blake3, &hex64).unwrap()));
        assert!(Checksum::parse_prefixed("sha256:nothex").is_err());

        let b3 = Checksum::from_raw_bytes(HashAlgorithm::Blake3, &[0xAB; 32]).unwrap();
        assert_eq!(b3.algorithm(), HashAlgorithm::Blake3);
        assert_eq!(b3.hex_digest(), "ab".repeat(32));
        assert_eq!(
            Checksum::from_raw_bytes(HashAlgorithm::Sha1, &[0; 16])
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}
