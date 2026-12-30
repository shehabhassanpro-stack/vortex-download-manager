//! Artifact field validation, SPDX license allowlist, reserved Windows device checks, and
//! safe basename enforcement for [`crate::manifest`] (`C3-035`).

use std::path::{Component, Path};

use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::TraceId;

use crate::manifest::{
    TARGET_AARCH64_APPLE_DARWIN, TARGET_AARCH64_UNKNOWN_LINUX_GNU, TARGET_AARCH64_WINDOWS_MSVC,
    TARGET_X86_64_APPLE_DARWIN, TARGET_X86_64_UNKNOWN_LINUX_GNU, TARGET_X86_64_WINDOWS_MSVC,
    sec_err,
};

/// Hard upper bound for a single toolchain artifact (`64 MiB` — `TH-27`).
pub(crate) const MAX_ARTIFACT_SIZE_BYTES: u64 = 67_108_864;

/// Hard upper bound for raw signed manifest JSON payloads (`256 KiB` — `TH-27`).
pub(crate) const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Strictly allowed SPDX license identifiers for on-demand sidecar binaries (`ADR-013` / `ADR-020`).
pub(crate) const ALLOWED_ARTIFACT_LICENSES: &[&str] =
    &["GPL-3.0-or-later", "Unlicense", "MIT", "Apache-2.0"];

/// Supported target triples for signed media toolchain releases (`C3-035`).
pub(crate) const SUPPORTED_TARGET_TRIPLES: &[&str] = &[
    TARGET_X86_64_WINDOWS_MSVC,
    TARGET_AARCH64_WINDOWS_MSVC,
    TARGET_X86_64_UNKNOWN_LINUX_GNU,
    TARGET_AARCH64_UNKNOWN_LINUX_GNU,
    TARGET_X86_64_APPLE_DARWIN,
    TARGET_AARCH64_APPLE_DARWIN,
];

const MAX_VERSION_LEN: usize = 64;
const MAX_FILENAME_LEN: usize = 128;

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

/// Derives the non-colliding per-executable receipt filename (`{exe_filename}.verified.json` — `C3-035`).
#[must_use]
pub(crate) fn receipt_filename_for(exe_filename: &str) -> String {
    format!("{exe_filename}.verified.json")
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

/// Validates that `version` is a safe single path segment (`C3-035`).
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

/// Validates that `filename` is strictly a safe single non-dotfile basename (`C3-035`).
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
