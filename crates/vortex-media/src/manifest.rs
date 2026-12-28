//! Signed toolchain manifest schema, detached `Ed25519` verification, and anti-downgrade policy (`P2-T07`, `C3-029`, `C3-035`).

use std::collections::BTreeMap;
use std::path::{Component, Path};

use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use vortex_application::AppResult;
use vortex_domain::{CanonicalUrl, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Supported [`ToolchainManifest`] schema version.
pub const TOOLCHAIN_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Windows `x86_64` MSVC target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_X86_64_WINDOWS_MSVC: &str = "x86_64-pc-windows-msvc";

/// Windows ARM64 MSVC target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_AARCH64_WINDOWS_MSVC: &str = "aarch64-pc-windows-msvc";

/// Linux `x86_64` GNU target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_X86_64_UNKNOWN_LINUX_GNU: &str = "x86_64-unknown-linux-gnu";

/// Linux ARM64 GNU target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_AARCH64_UNKNOWN_LINUX_GNU: &str = "aarch64-unknown-linux-gnu";

/// macOS `x86_64` target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_X86_64_APPLE_DARWIN: &str = "x86_64-apple-darwin";

/// macOS ARM64 target triple key in [`ToolchainManifest::artifacts`].
pub const TARGET_AARCH64_APPLE_DARWIN: &str = "aarch64-apple-darwin";

/// Hard upper bound for a single toolchain artifact (`64 MiB` — `TH-27`).
pub const MAX_ARTIFACT_SIZE_BYTES: u64 = 67_108_864;

/// Hard upper bound for raw signed manifest JSON payloads (`256 KiB` — `TH-27`).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Expected `Ed25519` public key byte length (`32` bytes).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Expected detached `Ed25519` signature byte length (`64` bytes).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Expected detached `Ed25519` signature hexadecimal string length (`128` hex chars).
pub const ED25519_SIGNATURE_HEX_LEN: usize = ED25519_SIGNATURE_LEN * 2;

/// Strictly allowed SPDX license identifiers for on-demand sidecar binaries (`ADR-013` / `ADR-020`).
pub const ALLOWED_ARTIFACT_LICENSES: &[&str] =
    &["GPL-3.0-or-later", "Unlicense", "MIT", "Apache-2.0"];

/// Supported target triples for signed media toolchain releases (`C3-035`).
const SUPPORTED_TARGET_TRIPLES: &[&str] = &[
    TARGET_X86_64_WINDOWS_MSVC,
    TARGET_AARCH64_WINDOWS_MSVC,
    TARGET_X86_64_UNKNOWN_LINUX_GNU,
    TARGET_AARCH64_UNKNOWN_LINUX_GNU,
    TARGET_X86_64_APPLE_DARWIN,
    TARGET_AARCH64_APPLE_DARWIN,
];

/// Maximum length of a sanitized artifact version token.
const MAX_VERSION_LEN: usize = 64;

/// Maximum length of a sanitized artifact executable basename.
const MAX_FILENAME_LEN: usize = 128;

/// Windows reserved device basenames rejected in manifest versions and filenames (`C3-035`).
const WINDOWS_RESERVED_BASENAMES: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
];

/// Returns `true` when `public_key` is the invalid all-zero placeholder `[0u8; 32]` (`C3-029`).
#[must_use]
pub fn is_all_zero_public_key(public_key: &[u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
    public_key.iter().all(|&b| b == 0)
}

/// Derives the non-colliding per-executable receipt filename (`{exe_filename}.verified.json` — `C3-035`).
#[must_use]
pub(crate) fn receipt_filename_for(exe_filename: &str) -> String {
    format!("{exe_filename}.verified.json")
}

/// Returns the target triple matching the compiled OS and CPU architecture (`C3-035`).
#[must_use]
pub const fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        TARGET_AARCH64_WINDOWS_MSVC
    }
    #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
    {
        TARGET_X86_64_WINDOWS_MSVC
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        TARGET_AARCH64_APPLE_DARWIN
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        TARGET_X86_64_APPLE_DARWIN
    }
    #[cfg(all(
        not(target_os = "windows"),
        not(target_os = "macos"),
        target_arch = "aarch64"
    ))]
    {
        TARGET_AARCH64_UNKNOWN_LINUX_GNU
    }
    #[cfg(all(
        not(target_os = "windows"),
        not(target_os = "macos"),
        not(target_arch = "aarch64")
    ))]
    {
        TARGET_X86_64_UNKNOWN_LINUX_GNU
    }
}

/// Cryptographically signed release manifest describing on-demand media sidecar binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainManifest {
    /// Manifest format schema version (must equal [`TOOLCHAIN_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Strictly monotonic release epoch used for anti-downgrade rollback protection.
    pub manifest_epoch: u64,
    /// Manifest publication timestamp in Unix milliseconds.
    pub published_at_ms: u64,
    /// Target-keyed artifact specifications.
    pub artifacts: BTreeMap<String, TargetToolchains>,
}

/// Target-specific pair of required sidecar tools (`yt-dlp` + GPLv3-only `ffmpeg-min`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetToolchains {
    /// `yt-dlp` extraction binary specification.
    pub yt_dlp: ArtifactSpec,
    /// Minimal GPLv3-only `ffmpeg-min` binary specification.
    pub ffmpeg_min: ArtifactSpec,
}

/// Single verifiable toolchain binary specification inside a signed [`ToolchainManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSpec {
    /// Upstream release version identifier (single safe path segment).
    pub version: String,
    /// Sanitized executable basename only (no path separators, leading `.`, `..`, or drive letters).
    pub filename: String,
    /// Strictly validated `https://` download URL (`C3-035`).
    pub url: String,
    /// Lowercase 64-character hex `SHA-256` digest of the exact binary payload.
    pub sha256: String,
    /// Exact byte length of the artifact (`1..=67_108_864`).
    pub size_bytes: u64,
    /// SPDX license identifier from [`ALLOWED_ARTIFACT_LICENSES`].
    pub license: String,
}

impl ToolchainManifest {
    /// Validates manifest schema version, anti-downgrade epoch floor, target triples, and every
    /// contained [`ArtifactSpec`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if any field violates security,
    /// anti-downgrade, URL, path, size, digest, or licensing policy.
    pub fn validate(&self, min_accepted_epoch: u64, trace_id: TraceId) -> AppResult<()> {
        if self.schema_version != TOOLCHAIN_MANIFEST_SCHEMA_VERSION {
            return Err(sec_err(
                trace_id,
                format!(
                    "Unsupported toolchain manifest schema_version {} (expected {TOOLCHAIN_MANIFEST_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }

        if self.manifest_epoch < min_accepted_epoch {
            return Err(sec_err(
                trace_id,
                format!(
                    "Toolchain manifest epoch downgrade rejected: epoch {} < minimum accepted epoch {min_accepted_epoch}",
                    self.manifest_epoch
                ),
            ));
        }

        if self.artifacts.is_empty() {
            return Err(sec_err(
                trace_id,
                "Toolchain manifest contains no target artifacts",
            ));
        }

        for (triple, target_tools) in &self.artifacts {
            if !SUPPORTED_TARGET_TRIPLES.contains(&triple.as_str()) {
                return Err(sec_err(
                    trace_id,
                    format!("Unsupported toolchain manifest target triple `{triple}`"),
                ));
            }
            target_tools.yt_dlp.validate("yt-dlp", trace_id)?;
            target_tools.ffmpeg_min.validate("ffmpeg-min", trace_id)?;
        }

        Ok(())
    }

    /// Selects the [`TargetToolchains`] entry for `target_triple`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `target_triple` is missing from this manifest.
    pub fn for_target(
        &self,
        target_triple: &str,
        trace_id: TraceId,
    ) -> AppResult<&TargetToolchains> {
        self.artifacts.get(target_triple).ok_or_else(|| {
            sec_err(
                trace_id,
                format!("Toolchain manifest does not contain target `{target_triple}`"),
            )
        })
    }
}

impl ArtifactSpec {
    /// Validates every field of this artifact specification against Vortex security & license policies.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if any field fails validation.
    pub fn validate(&self, tool_label: &str, trace_id: TraceId) -> AppResult<()> {
        validate_version_segment(&self.version, tool_label, trace_id)?;
        validate_safe_basename(&self.filename, tool_label, trace_id)?;

        let canonical = CanonicalUrl::parse_http(&self.url).map_err(|err| {
            sec_err(
                trace_id,
                format!("Rejected unsafe {tool_label} artifact URL: {err}"),
            )
        })?;
        if canonical.url().scheme() != "https" {
            return Err(sec_err(
                trace_id,
                format!("Artifact {tool_label} URL must strictly use https:// (C3-035)"),
            ));
        }

        validate_sha256_lower_hex(&self.sha256, tool_label, trace_id)?;

        if self.size_bytes == 0 || self.size_bytes > MAX_ARTIFACT_SIZE_BYTES {
            return Err(sec_err(
                trace_id,
                format!(
                    "Artifact {tool_label} size_bytes {} is outside allowed bounds 1..={MAX_ARTIFACT_SIZE_BYTES}",
                    self.size_bytes
                ),
            ));
        }

        validate_allowed_license(&self.license, tool_label, trace_id)?;

        Ok(())
    }
}

/// Verifies a detached `Ed25519` hex signature over exact raw manifest JSON bytes using `ring`
/// strictly BEFORE any JSON deserialization or network I/O.
///
/// # Errors
/// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if the public key is all-zero, the
/// manifest payload size is invalid, the signature hex is malformed, or signature verification fails.
pub fn verify_detached_ed25519_signature(
    raw_manifest_bytes: &[u8],
    signature_hex: &str,
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    trace_id: TraceId,
) -> AppResult<()> {
    if is_all_zero_public_key(public_key) {
        return Err(sec_err(
            trace_id,
            "Rejected all-zero Ed25519 public key placeholder (C3-029)",
        ));
    }

    if raw_manifest_bytes.is_empty() || raw_manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(sec_err(
            trace_id,
            format!(
                "Signed toolchain manifest size {} is outside allowed bounds 1..={MAX_MANIFEST_BYTES}",
                raw_manifest_bytes.len()
            ),
        ));
    }

    if signature_hex.len() != ED25519_SIGNATURE_HEX_LEN {
        return Err(sec_err(
            trace_id,
            format!(
                "Invalid Ed25519 signature hex length {} (expected {ED25519_SIGNATURE_HEX_LEN})",
                signature_hex.len()
            ),
        ));
    }

    let signature_bytes = hex::decode(signature_hex)
        .map_err(|_| sec_err(trace_id, "Ed25519 signature is not valid hexadecimal"))?;

    if signature_bytes.len() != ED25519_SIGNATURE_LEN {
        return Err(sec_err(
            trace_id,
            "Decoded Ed25519 signature does not equal 64 bytes",
        ));
    }

    let verifier = UnparsedPublicKey::new(&ED25519, public_key);
    verifier
        .verify(raw_manifest_bytes, &signature_bytes)
        .map_err(|_| {
            sec_err(
                trace_id,
                "Ed25519 signature verification failed for toolchain manifest",
            )
        })
}

/// Verifies the detached `Ed25519` signature over `raw_manifest_bytes`, parses the JSON into a
/// [`ToolchainManifest`], and enforces anti-downgrade, license, URL, basename, size, and digest
/// constraints.
///
/// # Errors
/// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if signature verification fails, the
/// JSON payload is malformed, `manifest_epoch < min_accepted_epoch`, or any artifact policy check
/// fails.
pub fn verify_and_parse_manifest(
    raw_manifest_bytes: &[u8],
    signature_hex: &str,
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    min_accepted_epoch: u64,
    trace_id: TraceId,
) -> AppResult<ToolchainManifest> {
    verify_detached_ed25519_signature(raw_manifest_bytes, signature_hex, public_key, trace_id)?;

    let manifest: ToolchainManifest =
        serde_json::from_slice(raw_manifest_bytes).map_err(|err| {
            sec_err(
                trace_id,
                format!("Malformed signed toolchain manifest JSON: {err}"),
            )
        })?;

    manifest.validate(min_accepted_epoch, trace_id)?;
    Ok(manifest)
}

/// Validates that `license` is strictly within [`ALLOWED_ARTIFACT_LICENSES`].
pub(crate) fn validate_allowed_license(
    license: &str,
    tool_label: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    if ALLOWED_ARTIFACT_LICENSES.contains(&license) {
        return Ok(());
    }
    Err(sec_err(
        trace_id,
        format!(
            "Artifact {tool_label} license `{license}` is prohibited; allowed SPDX licenses: {}",
            ALLOWED_ARTIFACT_LICENSES.join(", ")
        ),
    ))
}

/// Validates that `sha256` is an exact 64-character lowercase hexadecimal string.
pub(crate) fn validate_sha256_lower_hex(
    sha256: &str,
    tool_label: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    let valid = sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if valid {
        return Ok(());
    }
    Err(sec_err(
        trace_id,
        format!("Artifact {tool_label} sha256 must be a 64-character lowercase hex digest"),
    ))
}

/// Returns `true` when `segment`'s trimmed stem matches any reserved Windows device (`C3-035`).
pub(crate) fn is_windows_reserved_device(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed).trim();
    WINDOWS_RESERVED_BASENAMES
        .iter()
        .any(|&dev| stem.eq_ignore_ascii_case(dev) || stem.to_uppercase() == dev)
}

/// Validates that `version` is a safe single path segment (no traversal, separators, control chars,
/// or reserved Windows device names — `C3-035`).
pub(crate) fn validate_version_segment(
    version: &str,
    tool_label: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(sec_err(
            trace_id,
            format!("Artifact {tool_label} version length is invalid"),
        ));
    }
    if version == "."
        || version == ".."
        || version.contains("..")
        || version.starts_with('.')
        || version.ends_with('.')
        || is_windows_reserved_device(version)
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(sec_err(
            trace_id,
            format!(
                "Artifact {tool_label} version `{version}` contains forbidden characters or reserved device name"
            ),
        ));
    }
    Ok(())
}

/// Validates that `filename` is strictly a safe single non-dotfile basename (rejecting leading `.`,
/// separators, `..`, drive colons, bidi/RTLO spoofing, control chars, and Windows reserved devices).
pub(crate) fn validate_safe_basename(
    filename: &str,
    tool_label: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    if filename.is_empty() || filename.len() > MAX_FILENAME_LEN {
        return Err(sec_err(
            trace_id,
            format!("Artifact {tool_label} filename length is invalid"),
        ));
    }

    if filename != filename.trim() || filename.starts_with('.') || filename.ends_with('.') {
        return Err(sec_err(
            trace_id,
            format!(
                "Artifact {tool_label} filename `{filename}` has forbidden leading/trailing dot or whitespace"
            ),
        ));
    }

    if filename == "." || filename == ".." || filename.contains("..") {
        return Err(sec_err(
            trace_id,
            format!("Artifact {tool_label} filename `{filename}` contains path traversal token"),
        ));
    }

    if filename.chars().any(is_forbidden_filename_char)
        || FilenameSanitizer::contains_bidi_or_spoofing_chars(filename)
    {
        return Err(sec_err(
            trace_id,
            format!("Artifact {tool_label} filename `{filename}` contains forbidden characters"),
        ));
    }

    if is_windows_reserved_device(filename) {
        return Err(sec_err(
            trace_id,
            format!(
                "Artifact {tool_label} filename `{filename}` is a reserved Windows device name"
            ),
        ));
    }

    let mut components = Path::new(filename).components();
    let single_normal =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if !single_normal {
        return Err(sec_err(
            trace_id,
            format!("Artifact {tool_label} filename `{filename}` is not a single path segment"),
        ));
    }

    Ok(())
}

fn is_forbidden_filename_char(ch: char) -> bool {
    ch == '/'
        || ch == '\\'
        || ch == ':'
        || ch == '\0'
        || ch.is_control()
        || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*')
}

fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;

    fn test_keypair() -> (Ed25519KeyPair, [u8; ED25519_PUBLIC_KEY_LEN]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pub_bytes = [0_u8; ED25519_PUBLIC_KEY_LEN];
        pub_bytes.copy_from_slice(kp.public_key().as_ref());
        (kp, pub_bytes)
    }

    fn valid_manifest(epoch: u64) -> ToolchainManifest {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            TARGET_X86_64_WINDOWS_MSVC.to_owned(),
            TargetToolchains {
                yt_dlp: ArtifactSpec {
                    version: "2026.05.01".to_owned(),
                    filename: "yt-dlp.exe".to_owned(),
                    url: "https://releases.vortex.invalid/toolchains/yt-dlp.exe".to_owned(),
                    sha256: "a".repeat(64),
                    size_bytes: 1_024,
                    license: "Unlicense".to_owned(),
                },
                ffmpeg_min: ArtifactSpec {
                    version: "7.1.1".to_owned(),
                    filename: "ffmpeg.exe".to_owned(),
                    url: "https://releases.vortex.invalid/toolchains/ffmpeg.exe".to_owned(),
                    sha256: "b".repeat(64),
                    size_bytes: 2_048,
                    license: "GPL-3.0-or-later".to_owned(),
                },
            },
        );
        ToolchainManifest {
            schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
            manifest_epoch: epoch,
            published_at_ms: 1_765_000_000_000,
            artifacts,
        }
    }

    #[test]
    fn rejects_nonfree_license_oversize_and_non_http_url_with_sec_policy_violation() {
        let (kp, pub_key) = test_keypair();
        let trace = TraceId::new();

        let mut nonfree = valid_manifest(1);
        nonfree
            .artifacts
            .get_mut(TARGET_X86_64_WINDOWS_MSVC)
            .unwrap()
            .ffmpeg_min
            .license = "nonfree".to_owned();
        let raw = serde_json::to_vec(&nonfree).unwrap();
        let sig = hex::encode(kp.sign(&raw).as_ref());
        let err = verify_and_parse_manifest(&raw, &sig, &pub_key, 1, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

        let mut huge = valid_manifest(1);
        huge.artifacts
            .get_mut(TARGET_X86_64_WINDOWS_MSVC)
            .unwrap()
            .ffmpeg_min
            .size_bytes = MAX_ARTIFACT_SIZE_BYTES + 1;
        let raw = serde_json::to_vec(&huge).unwrap();
        let sig = hex::encode(kp.sign(&raw).as_ref());
        let err = verify_and_parse_manifest(&raw, &sig, &pub_key, 1, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

        let mut file_url = valid_manifest(1);
        file_url
            .artifacts
            .get_mut(TARGET_X86_64_WINDOWS_MSVC)
            .unwrap()
            .yt_dlp
            .url = "file:///C:/Windows/System32/calc.exe".to_owned();
        let raw = serde_json::to_vec(&file_url).unwrap();
        let sig = hex::encode(kp.sign(&raw).as_ref());
        let err = verify_and_parse_manifest(&raw, &sig, &pub_key, 1, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

        let mut upper_sha = valid_manifest(1);
        upper_sha
            .artifacts
            .get_mut(TARGET_X86_64_WINDOWS_MSVC)
            .unwrap()
            .yt_dlp
            .sha256 = "A".repeat(64);
        let raw = serde_json::to_vec(&upper_sha).unwrap();
        let sig = hex::encode(kp.sign(&raw).as_ref());
        let err = verify_and_parse_manifest(&raw, &sig, &pub_key, 1, trace).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}
