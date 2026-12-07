//! Core domain value objects (`P1-T01`): `DownloadId`, `EventId`, `QueueId`, `CategoryId`,
//! `WorkerId`, invariant-checked `ByteRange`, `Checksum`, `ResumeValidators` (RFC 9110 §13.1.5),
//! `Priority`, and `Timestamps`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;

/// Time-sortable `UUIDv7` primary identifier for a `Download` aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DownloadId(Uuid);

impl DownloadId {
    /// Generates a fresh time-ordered `UUIDv7`.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    /// Parses a canonical hyphenated UUID string.
    ///
    /// # Errors
    /// Returns [`VortexError`] (`VTX-SEC-001`) if `raw` is not a valid UUID.
    pub fn parse(raw: &str) -> DomainResult<Self> {
        Uuid::parse_str(raw).map(Self).map_err(|err| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!("Invalid DownloadId UUID: {err}"),
            )
        })
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl Default for DownloadId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for DownloadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for DownloadId {
    type Err = VortexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Time-sortable `UUIDv7` identifier for an immutable `DomainEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(Uuid);

impl EventId {
    /// Generates a fresh time-ordered `UUIDv7`.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }
}

impl Default for EventId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Identifier of a download scheduling queue (e.g., `"main"`, `"night"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(transparent)]
pub struct QueueId(String);

impl QueueId {
    /// Built-in default queue identifier (`"main"`).
    pub const MAIN_ID: &'static str = "main";

    /// Returns the default main queue identifier.
    #[must_use]
    pub fn main_queue() -> Self {
        Self(Self::MAIN_ID.to_owned())
    }

    /// Creates a validated non-empty [`QueueId`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if trimmed identifier is empty or exceeds 64 chars.
    pub fn new(raw: impl Into<String>) -> DomainResult<Self> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "QueueId must be 1..=64 non-whitespace characters",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Borrows the raw string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for QueueId {
    fn default() -> Self {
        Self::main_queue()
    }
}

impl fmt::Display for QueueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of a download file category (e.g., `"video"`, `"compressed"`, `"programs"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(transparent)]
pub struct CategoryId(String);

impl CategoryId {
    /// Canonical category IDs matching `Vortex-Architecture-Design.md` §15.3.
    pub const VIDEO: &'static str = "video";
    /// Audio files category ID.
    pub const AUDIO: &'static str = "audio";
    /// Archives and disk images category ID.
    pub const COMPRESSED: &'static str = "compressed";
    /// Executables and installers category ID.
    pub const PROGRAMS: &'static str = "programs";
    /// Office and text documents category ID.
    pub const DOCUMENTS: &'static str = "documents";
    /// Raster and vector images category ID.
    pub const IMAGES: &'static str = "images";
    /// Fallback category ID.
    pub const OTHER: &'static str = "other";

    /// Creates a validated [`CategoryId`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if empty or longer than 64 characters.
    pub fn new(raw: impl Into<String>) -> DomainResult<Self> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "CategoryId must be 1..=64 non-whitespace characters",
            ));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Creates one of the built-in category IDs infallibly.
    #[must_use]
    pub fn builtin(id: &'static str) -> Self {
        Self(id.to_owned())
    }

    /// Borrows the category slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for CategoryId {
    fn default() -> Self {
        Self::builtin(Self::OTHER)
    }
}

impl fmt::Display for CategoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 1-based identifier of a concurrent connection worker (`1..=32` typically).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(transparent)]
pub struct WorkerId(u16);

impl WorkerId {
    /// Creates a [`WorkerId`] (`0` is normalized to `1`).
    #[must_use]
    pub const fn new(index: u16) -> Self {
        if index == 0 { Self(1) } else { Self(index) }
    }

    /// Underlying 1-based worker number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Encodes this worker into the `2..=33` visual bin state byte (`Design-System.md` §4.2).
    #[must_use]
    pub const fn as_bin_marker(self) -> u8 {
        let zero_based = self.0.saturating_sub(1) % 32;
        #[allow(clippy::cast_possible_truncation)]
        let marker = 2_u8 + (zero_based as u8);
        marker
    }
}

impl fmt::Display for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "W{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
struct RawByteRange {
    start: u64,
    end: u64,
}

/// Half-open byte interval `[start, end)` guaranteed by type invariant to satisfy `start < end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(try_from = "RawByteRange", into = "RawByteRange")]
pub struct ByteRange {
    start: u64,
    end: u64,
}

impl ByteRange {
    /// Constructs a validated half-open byte interval `[start, end)`.
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `start >= end`.
    pub fn new(start: u64, end: u64) -> DomainResult<Self> {
        if start >= end {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                TraceId::new(),
                format!("ByteRange invariant violated: start ({start}) must be < end ({end})"),
            ));
        }
        Ok(Self { start, end })
    }

    /// Inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Exclusive end byte offset (`end > start`).
    #[must_use]
    pub const fn end(self) -> u64 {
        self.end
    }

    /// Inclusive last byte offset (`end - 1`), guaranteed overflow-free by `start < end`.
    #[must_use]
    pub const fn last_inclusive(self) -> u64 {
        self.end - 1
    }

    /// Strictly positive length in bytes (`>= 1`).
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(self) -> u64 {
        self.end - self.start
    }

    /// Formats as an RFC 9110 HTTP `Range` header value (`bytes=start-last_inclusive`).
    #[must_use]
    pub fn to_http_range_header(self) -> String {
        format!("bytes={}-{}", self.start, self.last_inclusive())
    }

    /// Returns `true` if `offset` lies inside `[start, end)`.
    #[must_use]
    pub const fn contains_offset(self, offset: u64) -> bool {
        offset >= self.start && offset < self.end
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` if `self` and `other` overlap or are immediately adjacent (`end == other.start`).
    #[must_use]
    pub const fn touches_or_overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Splits `[start, end)` at `mid` into `([start, mid), [mid, end))` if `start < mid < end`.
    #[must_use]
    pub const fn split_at(self, mid: u64) -> Option<(Self, Self)> {
        if self.start < mid && mid < self.end {
            Some((
                Self {
                    start: self.start,
                    end: mid,
                },
                Self {
                    start: mid,
                    end: self.end,
                },
            ))
        } else {
            None
        }
    }

    /// Computes the exact midpoint if `len() >= 2`.
    #[must_use]
    pub const fn midpoint(self) -> Option<u64> {
        if self.end - self.start >= 2 {
            Some(self.start + (self.end - self.start) / 2)
        } else {
            None
        }
    }
}

impl TryFrom<RawByteRange> for ByteRange {
    type Error = VortexError;

    fn try_from(raw: RawByteRange) -> Result<Self, Self::Error> {
        Self::new(raw.start, raw.end)
    }
}

impl From<ByteRange> for RawByteRange {
    fn from(range: ByteRange) -> Self {
        Self {
            start: range.start,
            end: range.end,
        }
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.start, self.end)
    }
}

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
    pub const fn hex_len(self) -> usize {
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

    /// Parses a case-insensitive algorithm identifier (`"blake3"`, `"sha256"`, `"sha-256"`, `"sha1"`, `"sha-1"`, `"md5"`).
    #[must_use]
    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blake3" => Some(Self::Blake3),
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha1" | "sha-1" => Some(Self::Sha1),
            "md5" => Some(Self::Md5),
            _ => None,
        }
    }

    /// Infers the default [`HashAlgorithm`] from a bare hexadecimal digest character length
    /// (`64` -> `SHA-256`, `40` -> `SHA-1`, `32` -> `MD5`).
    #[must_use]
    pub const fn infer_from_hex_len(hex_len: usize) -> Option<Self> {
        match hex_len {
            64 => Some(Self::Sha256),
            40 => Some(Self::Sha1),
            32 => Some(Self::Md5),
            _ => None,
        }
    }
}

/// Validated expected file digest (`algorithm` + normalized lowercase hex string).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct Checksum {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Normalized lowercase hexadecimal digest.
    pub hex_digest: String,
}

impl Checksum {
    /// Creates a validated [`Checksum`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `hex_digest` length or hex characters are invalid for `algorithm`.
    pub fn new(algorithm: HashAlgorithm, raw_hex: &str) -> DomainResult<Self> {
        let cleaned = raw_hex.trim().to_ascii_lowercase();
        if cleaned.len() != algorithm.hex_len() || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "Expected {} hex characters for {}, got {}",
                    algorithm.hex_len(),
                    algorithm.as_str(),
                    cleaned.len()
                ),
            ));
        }
        Ok(Self {
            algorithm,
            hex_digest: cleaned,
        })
    }

    /// Creates a validated [`Checksum`] from raw digest bytes (`32` for `BLAKE3`/`SHA-256`,
    /// `20` for `SHA-1`, `16` for `MD5`), normalizing into lowercase hexadecimal.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `bytes.len()` does not match `algorithm.byte_len()`.
    pub fn from_raw_bytes(algorithm: HashAlgorithm, bytes: &[u8]) -> DomainResult<Self> {
        use std::fmt::Write as _;

        if bytes.len() != algorithm.byte_len() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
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
            let _ = write!(hex_digest, "{byte:02x}");
        }
        Ok(Self {
            algorithm,
            hex_digest,
        })
    }

    /// Parses `"sha256:<hex>"`, `"blake3:<hex>"`, `"sha1:<hex>"`, or `"md5:<hex>"`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unknown algorithm prefix or malformed hex digest.
    pub fn parse_prefixed(spec: &str) -> DomainResult<Self> {
        let Some((algo_raw, hex_part)) = spec.trim().split_once(':') else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Checksum must use `<algo>:<hex>` format",
            ));
        };
        let Some(algorithm) = HashAlgorithm::parse_name(algo_raw) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "Unsupported hash algorithm `{}`",
                    algo_raw.trim().to_ascii_lowercase()
                ),
            ));
        };
        Self::new(algorithm, hex_part)
    }

    /// Parses flexible single-line user-pasted checksum inputs:
    /// - Prefixed: `"sha256:<hex>"`, `"blake3:<hex>"`, `"sha-1:<hex>"`, `"md5:<hex>"`
    /// - Bare hex auto-detected by length: `64` -> `SHA-256`, `40` -> `SHA-1`, `32` -> `MD5`
    /// - GNU/coreutils lines: `"<hex>  filename"` or `"<hex> *filename"`
    /// - BSD tag lines: `"SHA256 (file) = <hex>"`, `"BLAKE3 (file) = <hex>"`
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if the input cannot be parsed as a valid supported digest.
    pub fn parse_user_input(raw: &str) -> DomainResult<Self> {
        let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Checksum input cannot be empty",
            ));
        }

        // 1. BSD tag format: `SHA256 (file) = <hex>` / `BLAKE3 (file) = <hex>`
        if let Some((algo, _, hex_str)) = parse_bsd_tag_line(trimmed) {
            return Self::new(algo, hex_str);
        }

        // 2. Prefixed `<algo>:<hex>` (only when prefix before `:` contains no whitespace, so
        //    GNU lines referencing Windows drive paths like `<hex>  C:\foo\bar` fall through cleanly)
        if let Some((prefix, _)) = trimmed.split_once(':')
            && !prefix.trim().is_empty()
            && !prefix.trim().chars().any(char::is_whitespace)
        {
            return Self::parse_prefixed(trimmed);
        }

        // 3. Bare hex or GNU/coreutils `<hex>  filename` / `<hex> *filename`
        let unescaped = trimmed.strip_prefix('\\').unwrap_or(trimmed);
        let Some(first_token) = unescaped.split_whitespace().next() else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Checksum input cannot be empty",
            ));
        };

        let Some(algorithm) = HashAlgorithm::infer_from_hex_len(first_token.len()) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "Unrecognized checksum format or digest length ({} chars); expected 64 (SHA-256), 40 (SHA-1), 32 (MD5), or `<algo>:<hex>`",
                    first_token.len()
                ),
            ));
        };

        Self::new(algorithm, first_token)
    }

    /// Compares `computed_hex` against `self.hex_digest` in fixed-length XOR loop.
    #[must_use]
    pub fn matches_hex(&self, computed_hex: &str) -> bool {
        let candidate = computed_hex.trim().as_bytes();
        let expected = self.hex_digest.as_bytes();
        if candidate.len() != expected.len() {
            return false;
        }
        let mut diff = 0_u8;
        for (&a, &b) in candidate.iter().zip(expected.iter()) {
            diff |= a.to_ascii_lowercase() ^ b;
        }
        diff == 0
    }
}

/// Parses a multi-line `.sha256`, `SHA256SUMS`, `.b3sum`, or BSD checksum manifest and returns the
/// [`Checksum`] matching `target_filename`'s basename (case-insensitive on Windows).
///
/// When `default_algo` is provided (e.g., `Some(HashAlgorithm::Blake3)` for `.b3sum` files) and a
/// GNU line's digest length matches `default_algo.hex_len()`, `default_algo` takes precedence over
/// length-based inference.
#[must_use]
pub fn parse_checksum_manifest(
    contents: &str,
    target_filename: &str,
    default_algo: Option<HashAlgorithm>,
) -> Option<Checksum> {
    let target_base = extract_manifest_basename(target_filename)?;
    let cleaned = contents.strip_prefix('\u{feff}').unwrap_or(contents);

    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // 1. BSD tag format: `ALGO (path/to/file) = <hex>`
        if let Some((algo, raw_path, hex_str)) = parse_bsd_tag_line(line) {
            if let Some(entry_base) = extract_manifest_basename(raw_path)
                && manifest_basenames_match(entry_base, target_base)
                && let Ok(cs) = Checksum::new(algo, hex_str)
            {
                return Some(cs);
            }
            continue;
        }

        // 2. GNU/coreutils format: `<hex>  path` / `<hex> *path` / `<algo>:<hex>  path`
        let unescaped = line.strip_prefix('\\').unwrap_or(line);
        let Some((digest_token, rest)) = split_first_whitespace(unescaped) else {
            continue;
        };
        let raw_path = rest.trim_start();
        let raw_path = raw_path.strip_prefix('*').unwrap_or(raw_path).trim();
        let Some(entry_base) = extract_manifest_basename(raw_path) else {
            continue;
        };
        if !manifest_basenames_match(entry_base, target_base) {
            continue;
        }

        if digest_token.contains(':') {
            if let Ok(cs) = Checksum::parse_prefixed(digest_token) {
                return Some(cs);
            }
            continue;
        }

        let algo = match default_algo {
            Some(explicit) if digest_token.len() == explicit.hex_len() => explicit,
            _ => match HashAlgorithm::infer_from_hex_len(digest_token.len()) {
                Some(inferred) => inferred,
                None => continue,
            },
        };
        if let Ok(cs) = Checksum::new(algo, digest_token) {
            return Some(cs);
        }
    }

    None
}

fn parse_bsd_tag_line(line: &str) -> Option<(HashAlgorithm, &str, &str)> {
    let (lhs, rhs) = line.rsplit_once('=')?;
    let lhs_trimmed = lhs.trim();
    let without_close = lhs_trimmed.strip_suffix(')')?;
    let (algo_raw, path_raw) = without_close.split_once('(')?;
    let algo = HashAlgorithm::parse_name(algo_raw)?;
    let path_trimmed = path_raw.trim();
    let hex_trimmed = rhs.trim();
    if path_trimmed.is_empty() || hex_trimmed.is_empty() {
        return None;
    }
    Some((algo, path_trimmed, hex_trimmed))
}

fn split_first_whitespace(s: &str) -> Option<(&str, &str)> {
    let split_idx = s.find(char::is_whitespace)?;
    let (head, tail) = s.split_at(split_idx);
    if head.is_empty() {
        return None;
    }
    Some((head, tail))
}

fn extract_manifest_basename(raw_path: &str) -> Option<&str> {
    let trimmed = raw_path.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
}

fn manifest_basenames_match(candidate: &str, target: &str) -> bool {
    #[cfg(windows)]
    {
        candidate.to_lowercase() == target.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        candidate == target
    }
}

impl fmt::Display for Checksum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.hex_digest)
    }
}

/// HTTP `ETag` validator explicitly distinguishing Strong (`"..."`) from Weak (`W/"..."`)
/// per RFC 9110 §8.8.3 & §13.1.5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub enum EtagValidator {
    /// Strong entity-tag safe for `If-Range` (`"xyz"`).
    Strong(String),
    /// Weak entity-tag (`W/"xyz"`) — MUST NEVER be sent in `If-Range`!
    Weak(String),
}

impl EtagValidator {
    /// Parses an HTTP `ETag` header value into [`Strong`](Self::Strong) or [`Weak`](Self::Weak).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(rest) = trimmed
            .strip_prefix("W/")
            .or_else(|| trimmed.strip_prefix("w/"))
        {
            let tag = rest.trim();
            if tag.is_empty() {
                return None;
            }
            let normalized = if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 {
                format!("W/{tag}")
            } else {
                format!("W/\"{tag}\"")
            };
            Some(Self::Weak(normalized))
        } else {
            let normalized =
                if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
                    trimmed.to_owned()
                } else {
                    format!("\"{trimmed}\"")
                };
            Some(Self::Strong(normalized))
        }
    }

    /// Raw wire representation (`"..."` or `W/"..."`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Strong(s) | Self::Weak(s) => s,
        }
    }

    /// Returns `true` only if this `ETag` is Strong (allowed in `If-Range`).
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        matches!(self, Self::Strong(_))
    }
}

/// HTTP `Last-Modified` validator paired with optional origin `Date` for RFC 9110 §8.8.2.2
/// strong-validator verification (`Date - Last-Modified >= 1s`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct LastModifiedValidator {
    /// Exact HTTP-date string from `Last-Modified` header.
    pub raw_http_date: String,
    /// Parsed `Last-Modified` Unix timestamp in seconds, if parseable.
    pub last_modified_epoch_secs: Option<i64>,
    /// Parsed origin `Date` header Unix timestamp in seconds from the same response.
    pub response_date_epoch_secs: Option<i64>,
}

impl LastModifiedValidator {
    /// Returns `true` iff `response_date - last_modified >= 1` second per RFC 9110 §8.8.2.2.
    #[must_use]
    pub const fn is_strong_per_rfc9110(&self) -> bool {
        match (self.response_date_epoch_secs, self.last_modified_epoch_secs) {
            (Some(date_s), Some(lm_s)) => date_s.saturating_sub(lm_s) >= 1,
            _ => false,
        }
    }
}

/// Action instructed by RFC 9110 §13.1.5 when building a resume `Range` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfRangeDirective {
    /// Send `If-Range: <value>` using a verified Strong `ETag` or Strong `Last-Modified`.
    SendHeader(String),
    /// Only weak/absent validators exist: omit `If-Range`, send `Range`, and validate `206`
    /// response headers programmatically before writing any byte (`VTX-Architecture` §8.6.3).
    ManualValidate206,
}

/// Resource validators persisted across checkpoints to prevent mixed-version file corruption (`TH-10`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ResumeValidators {
    /// Parsed Strong or Weak `ETag`.
    pub etag: Option<EtagValidator>,
    /// Parsed `Last-Modified` + origin `Date` strength metadata.
    pub last_modified: Option<LastModifiedValidator>,
    /// Expected total resource length in bytes.
    pub content_length: Option<u64>,
}

impl ResumeValidators {
    /// Implements the strict 3-branch `If-Range` selector from `Vortex-Architecture-Design.md` §8.6.3:
    /// 1. Strong `ETag` -> `If-Range: "<etag>"`
    /// 2. Weak/missing `ETag` + Strong `Last-Modified` (`Date - LM >= 1s`) -> `If-Range: <HTTP-date>`
    /// 3. Weak validators only -> omit `If-Range` and perform `ManualValidate206`.
    #[must_use]
    pub fn select_if_range(&self) -> IfRangeDirective {
        if let Some(EtagValidator::Strong(strong_etag)) = &self.etag {
            return IfRangeDirective::SendHeader(strong_etag.clone());
        }
        if let Some(lm) = &self.last_modified
            && lm.is_strong_per_rfc9110()
            && !lm.raw_http_date.trim().is_empty()
        {
            return IfRangeDirective::SendHeader(lm.raw_http_date.clone());
        }
        IfRangeDirective::ManualValidate206
    }

    /// Verifies that `fresh` response headers on resume match previously recorded validators.
    ///
    /// # Errors
    /// Returns `VTX-RES-003` (`ResResourceChanged`) if size, `ETag`, or `Last-Modified` mutated.
    pub fn validate_on_resume(&self, fresh: &Self) -> DomainResult<()> {
        if let (Some(expected_len), Some(actual_len)) = (self.content_length, fresh.content_length)
            && expected_len != actual_len
        {
            return Err(Self::mismatch_error(format!(
                "Content-Length changed from {expected_len} to {actual_len}"
            )));
        }
        if let (Some(expected_etag), Some(actual_etag)) = (&self.etag, &fresh.etag)
            && expected_etag != actual_etag
        {
            return Err(Self::mismatch_error(format!(
                "ETag changed from {} to {}",
                expected_etag.as_str(),
                actual_etag.as_str()
            )));
        }
        if let (Some(expected_lm), Some(actual_lm)) = (&self.last_modified, &fresh.last_modified)
            && expected_lm.raw_http_date != actual_lm.raw_http_date
        {
            return Err(Self::mismatch_error(format!(
                "Last-Modified changed from `{}` to `{}`",
                expected_lm.raw_http_date, actual_lm.raw_http_date
            )));
        }
        Ok(())
    }

    fn mismatch_error(detail: String) -> VortexError {
        VortexError::coded(ErrorCode::ResResourceChanged, TraceId::new(), detail)
    }
}

/// Scheduling priority inside a `Queue` (`Critical > High > Normal > Low`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// Background / lowest priority.
    Low = 1,
    /// Default user download priority.
    #[default]
    Normal = 2,
    /// Elevated priority scheduled ahead of `Normal`.
    High = 3,
    /// Immediate top-of-queue priority.
    Critical = 4,
}

impl Priority {
    /// Numeric priority weight (`1..=4`) for SQLite storage.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Restores [`Priority`] from its numeric weight (`<=1` -> `Low`, `2` -> `Normal`, `3` -> `High`, `>=4` -> `Critical`).
    #[must_use]
    pub const fn from_i32(val: i32) -> Self {
        match val {
            ..=1 => Self::Low,
            2 => Self::Normal,
            3 => Self::High,
            4.. => Self::Critical,
        }
    }
}

/// Lifecycle Unix millisecond timestamps attached to a `Download`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct Timestamps {
    /// Creation Unix timestamp (ms).
    pub created_at_ms: i64,
    /// First active byte transfer timestamp (ms).
    pub started_at_ms: Option<i64>,
    /// Last state mutation timestamp (ms).
    pub updated_at_ms: i64,
    /// Completion Unix timestamp (ms).
    pub completed_at_ms: Option<i64>,
}

impl Timestamps {
    /// Initializes timestamps at `now_ms`.
    #[must_use]
    pub const fn new(now_ms: i64) -> Self {
        Self {
            created_at_ms: now_ms,
            started_at_ms: None,
            updated_at_ms: now_ms,
            completed_at_ms: None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn byte_range_enforces_start_lt_end_even_via_serde() {
        assert!(ByteRange::new(10, 10).is_err());
        assert!(ByteRange::new(20, 10).is_err());

        let r = ByteRange::new(100, 200).unwrap();
        assert_eq!(r.len(), 100);
        assert_eq!(r.last_inclusive(), 199);
        assert_eq!(r.to_http_range_header(), "bytes=100-199");
        assert!(r.contains_offset(100));
        assert!(!r.contains_offset(200));
        assert_eq!(r.midpoint(), Some(150));

        let corrupted_json = r#"{"start":500,"end":500}"#;
        assert!(serde_json::from_str::<ByteRange>(corrupted_json).is_err());
    }

    #[test]
    fn rfc9110_if_range_never_emits_weak_etag() {
        let weak_only = ResumeValidators {
            etag: EtagValidator::parse(r#"W/"nginx-weak-1""#),
            last_modified: Some(LastModifiedValidator {
                raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
                last_modified_epoch_secs: Some(1_000),
                response_date_epoch_secs: Some(1_000), // delta = 0s < 1s -> NOT strong!
            }),
            content_length: Some(4096),
        };
        assert_eq!(
            weak_only.select_if_range(),
            IfRangeDirective::ManualValidate206
        );

        let weak_etag_with_strong_lm = ResumeValidators {
            etag: EtagValidator::parse(r#"w/"cf-tag""#),
            last_modified: Some(LastModifiedValidator {
                raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
                last_modified_epoch_secs: Some(1_000),
                response_date_epoch_secs: Some(1_005), // delta = 5s >= 1s -> strong!
            }),
            content_length: Some(4096),
        };
        assert_eq!(
            weak_etag_with_strong_lm.select_if_range(),
            IfRangeDirective::SendHeader("Wed, 25 Nov 2026 22:00:00 GMT".to_owned())
        );

        let strong_etag = ResumeValidators {
            etag: EtagValidator::parse(r#""strong-v1""#),
            last_modified: None,
            content_length: Some(4096),
        };
        assert_eq!(
            strong_etag.select_if_range(),
            IfRangeDirective::SendHeader(r#""strong-v1""#.to_owned())
        );

        let mutated = ResumeValidators {
            etag: EtagValidator::parse(r#""strong-v2""#),
            last_modified: None,
            content_length: Some(4096),
        };
        let err = strong_etag.validate_on_resume(&mutated).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResResourceChanged);
    }

    #[test]
    fn checksum_parses_and_compares_case_insensitively() {
        let hex64 = "a".repeat(64);
        let cs = Checksum::parse_prefixed(&format!("SHA256:{hex64}")).unwrap();
        assert_eq!(cs.algorithm, HashAlgorithm::Sha256);
        assert!(cs.matches_hex(&"A".repeat(64)));
        assert!(!cs.matches_hex(&"b".repeat(64)));
        assert!(Checksum::parse_prefixed("sha256:nothex").is_err());
    }

    #[test]
    fn checksum_from_raw_bytes_validates_exact_lengths() {
        let b3 = Checksum::from_raw_bytes(HashAlgorithm::Blake3, &[0xAB; 32]).unwrap();
        assert_eq!(b3.algorithm, HashAlgorithm::Blake3);
        assert_eq!(b3.hex_digest, "ab".repeat(32));

        let sha256 = Checksum::from_raw_bytes(HashAlgorithm::Sha256, &[0x0F; 32]).unwrap();
        assert_eq!(sha256.hex_digest, "0f".repeat(32));

        let sha1 = Checksum::from_raw_bytes(HashAlgorithm::Sha1, &[0x12; 20]).unwrap();
        assert_eq!(sha1.hex_digest, "12".repeat(20));

        let md5 = Checksum::from_raw_bytes(HashAlgorithm::Md5, &[0xFE; 16]).unwrap();
        assert_eq!(md5.hex_digest, "fe".repeat(16));

        // Wrong byte lengths rejected with VTX-SEC-001
        assert_eq!(
            Checksum::from_raw_bytes(HashAlgorithm::Blake3, &[0; 31])
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            Checksum::from_raw_bytes(HashAlgorithm::Sha256, &[0; 33])
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            Checksum::from_raw_bytes(HashAlgorithm::Sha1, &[0; 16])
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            Checksum::from_raw_bytes(HashAlgorithm::Md5, &[0; 20])
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn checksum_parse_user_input_supports_prefixed_bare_gnu_and_bsd() {
        let h64 = "0123456789abcdef".repeat(4);
        let h40 = "a1b2c3d4e5".repeat(4);
        let h32 = "deadbeef".repeat(4);

        // Prefixed
        let p_b3 = Checksum::parse_user_input(&format!("BLAKE3:{}", h64.to_uppercase())).unwrap();
        assert_eq!(p_b3.algorithm, HashAlgorithm::Blake3);
        assert_eq!(p_b3.hex_digest, h64);

        let p_s256 = Checksum::parse_user_input(&format!("sha-256:{h64}")).unwrap();
        assert_eq!(p_s256.algorithm, HashAlgorithm::Sha256);

        // Bare hex auto-detection (64 -> SHA-256, 40 -> SHA-1, 32 -> MD5)
        assert_eq!(
            Checksum::parse_user_input(&h64).unwrap().algorithm,
            HashAlgorithm::Sha256
        );
        assert_eq!(
            Checksum::parse_user_input(&h40).unwrap().algorithm,
            HashAlgorithm::Sha1
        );
        assert_eq!(
            Checksum::parse_user_input(&h32).unwrap().algorithm,
            HashAlgorithm::Md5
        );

        // GNU / coreutils lines (two-space, `*` binary marker, Windows drive colon in path)
        let gnu_two_space =
            Checksum::parse_user_input(&format!("{h64}  ubuntu-26.04.iso")).unwrap();
        assert_eq!(gnu_two_space.algorithm, HashAlgorithm::Sha256);
        assert_eq!(gnu_two_space.hex_digest, h64);

        let gnu_star =
            Checksum::parse_user_input(&format!("{h40} *C:\\Users\\Alice\\My Archive.zip"))
                .unwrap();
        assert_eq!(gnu_star.algorithm, HashAlgorithm::Sha1);
        assert_eq!(gnu_star.hex_digest, h40);

        // BSD tag lines
        let bsd_sha256 = Checksum::parse_user_input(&format!(
            "SHA256 (ubuntu-26.04.iso) = {}",
            h64.to_uppercase()
        ))
        .unwrap();
        assert_eq!(bsd_sha256.algorithm, HashAlgorithm::Sha256);
        assert_eq!(bsd_sha256.hex_digest, h64);

        let bsd_b3 =
            Checksum::parse_user_input(&format!("BLAKE3 (release.tar.zst) = {h64}")).unwrap();
        assert_eq!(bsd_b3.algorithm, HashAlgorithm::Blake3);
        assert_eq!(bsd_b3.hex_digest, h64);

        // Invalid inputs rejected
        assert!(Checksum::parse_user_input("   ").is_err());
        assert!(Checksum::parse_user_input("crc32:deadbeef").is_err());
        assert!(Checksum::parse_user_input("123456").is_err());
    }

    #[test]
    fn parse_checksum_manifest_matches_gnu_bsd_and_b3sum_basenames() {
        let h_iso = "1".repeat(64);
        let h_zip = "2".repeat(64);
        let h_b3 = "3".repeat(64);
        let h_bsd = "4".repeat(64);

        let sha256sums = format!(
            "\u{feff}# Official release checksums\n\
             {h_iso}  ./releases/Ubuntu-26.04-Desktop.ISO\n\
             {h_zip} *sub/dir/tools.zip\n\
             BLAKE3 (pkg/kernel.tar.zst) = {h_bsd}\n"
        );

        let matched_zip = parse_checksum_manifest(&sha256sums, "tools.zip", None).unwrap();
        assert_eq!(matched_zip.algorithm, HashAlgorithm::Sha256);
        assert_eq!(matched_zip.hex_digest, h_zip);

        let matched_bsd =
            parse_checksum_manifest(&sha256sums, "C:\\Downloads\\kernel.tar.zst", None).unwrap();
        assert_eq!(matched_bsd.algorithm, HashAlgorithm::Blake3);
        assert_eq!(matched_bsd.hex_digest, h_bsd);

        // Windows case-insensitive basename match
        #[cfg(windows)]
        {
            let matched_ci =
                parse_checksum_manifest(&sha256sums, "ubuntu-26.04-desktop.iso", None).unwrap();
            assert_eq!(matched_ci.hex_digest, h_iso);
        }

        // `.b3sum` manifest with explicit `default_algo = Some(HashAlgorithm::Blake3)`
        let b3sums = format!("{h_b3}  vortex-setup.exe\n");
        let matched_b3 =
            parse_checksum_manifest(&b3sums, "vortex-setup.exe", Some(HashAlgorithm::Blake3))
                .unwrap();
        assert_eq!(matched_b3.algorithm, HashAlgorithm::Blake3);
        assert_eq!(matched_b3.hex_digest, h_b3);

        // Missing file returns None
        assert!(parse_checksum_manifest(&sha256sums, "nonexistent.bin", None).is_none());
    }

    #[test]
    fn ids_priorities_and_worker_markers_behave_as_specified() {
        let d1 = DownloadId::new();
        let parsed: DownloadId = d1.to_string().parse().unwrap();
        assert_eq!(d1, parsed);
        assert!(DownloadId::parse("bad").is_err());

        assert!(Priority::Critical > Priority::High);
        assert!(Priority::High > Priority::Normal);
        assert!(Priority::Normal > Priority::Low);
        assert_eq!(Priority::from_i32(Priority::High.as_i32()), Priority::High);

        assert_eq!(WorkerId::new(1).as_bin_marker(), 2);
        assert_eq!(WorkerId::new(32).as_bin_marker(), 33);
        assert_eq!(WorkerId::new(33).as_bin_marker(), 2);
    }
}
