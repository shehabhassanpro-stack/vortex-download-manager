//! Tamper-resistant Native Messaging manifest grammar, schema serialization, and verification (`C3-071`).

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::manifest_io::verify_regular_non_reparse_file;

/// Canonical Native Messaging Host identifier (`Protocol-Spec.md` §1 & `P1-T29`).
pub const NATIVE_HOST_NAME: &str = "com.vortex.bridge";

/// Deterministic Chromium/Brave MV3 Extension ID derived from `extension/wxt.config.ts` `manifest.key`.
pub const OFFICIAL_EXTENSION_ID: &str = "mpmpknhplomcjbdkbaopakoihjmhpbop";

/// Official Mozilla Firefox Gecko add-on ID (`extension/wxt.config.ts` `browser_specific_settings.gecko.id`).
pub const OFFICIAL_FIREFOX_EXTENSION_ID: &str = "vortex@vortex-dm.org";

/// Dedicated Firefox Native Messaging manifest filename (`allowed_extensions` schema only).
pub const FIREFOX_NATIVE_HOST_MANIFEST_FILE: &str = "com.vortex.bridge.firefox.json";

const MAX_MANIFEST_FILE_BYTES: u64 = 65_536;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChromiumNativeHostManifest {
    name: String,
    description: String,
    path: String,
    #[serde(rename = "type")]
    host_type: String,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FirefoxNativeHostManifest {
    name: String,
    description: String,
    path: String,
    #[serde(rename = "type")]
    host_type: String,
    allowed_extensions: Vec<String>,
}

/// Validates a Chromium MV3 extension ID against strict `^[a-p]{32}$` grammar (`C3-071`).
#[must_use]
pub fn is_valid_chromium_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

fn is_valid_braced_uuid(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 38 || b.first() != Some(&b'{') || b.last() != Some(&b'}') {
        return false;
    }
    let inner = id.get(1..37).unwrap_or("");
    for (idx, byte) in inner.bytes().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validates a Firefox Gecko add-on ID against strict `local@domain` or canonical `{UUID}` grammar (`C3-071`).
#[must_use]
pub fn is_valid_firefox_extension_id(id: &str) -> bool {
    if is_valid_braced_uuid(id) {
        return true;
    }
    let Some((local, domain)) = id.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 128
        || domain.contains('@')
        || !domain.contains('.')
    {
        return false;
    }
    let local_ok = local
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    let domain_ok = domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    local_ok && domain_ok
}

/// Builds a validated Chromium Native Messaging JSON manifest (`allowed_origins` schema, `C3-071`).
///
/// # Errors
/// Returns `VTX-BUG-001` on JSON serialization failure.
pub fn build_chromium_manifest_json(
    bridge_exe: &Path,
    allowed_extension_ids: &[String],
    trace_id: TraceId,
) -> AppResult<String> {
    let mut origins: Vec<String> = Vec::new();
    for raw in allowed_extension_ids {
        let trimmed = raw.trim();
        if is_valid_chromium_extension_id(trimmed) {
            let origin = format!("chrome-extension://{trimmed}/");
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
    }
    if origins.is_empty() {
        origins.push(format!("chrome-extension://{OFFICIAL_EXTENSION_ID}/"));
    }

    let manifest = ChromiumNativeHostManifest {
        name: NATIVE_HOST_NAME.to_owned(),
        description: "Vortex Download Manager Native Messaging Bridge".to_owned(),
        path: bridge_exe.display().to_string(),
        host_type: "stdio".to_owned(),
        allowed_origins: origins,
    };
    serde_json::to_string_pretty(&manifest).map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Failed serializing Chromium Native Host manifest: {e}"),
        )
    })
}

/// Builds a validated Firefox Native Messaging JSON manifest (`allowed_extensions` schema, `C3-071`).
///
/// # Errors
/// Returns `VTX-BUG-001` on JSON serialization failure.
pub fn build_firefox_manifest_json(
    bridge_exe: &Path,
    allowed_extension_ids: &[String],
    trace_id: TraceId,
) -> AppResult<String> {
    let mut extensions: Vec<String> = Vec::new();
    for raw in allowed_extension_ids {
        let trimmed = raw.trim();
        if is_valid_firefox_extension_id(trimmed) && !extensions.iter().any(|e| e == trimmed) {
            extensions.push(trimmed.to_owned());
        }
    }
    if extensions.is_empty() {
        extensions.push(OFFICIAL_FIREFOX_EXTENSION_ID.to_owned());
    }

    let manifest = FirefoxNativeHostManifest {
        name: NATIVE_HOST_NAME.to_owned(),
        description: "Vortex Download Manager Native Messaging Bridge".to_owned(),
        path: bridge_exe.display().to_string(),
        host_type: "stdio".to_owned(),
        allowed_extensions: extensions,
    };
    serde_json::to_string_pretty(&manifest).map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Failed serializing Firefox Native Host manifest: {e}"),
        )
    })
}

fn read_bounded_manifest_json(manifest_path: &Path, trace_id: TraceId) -> Option<String> {
    verify_regular_non_reparse_file(manifest_path, trace_id).ok()?;
    let meta = std::fs::metadata(manifest_path).ok()?;
    if meta.len() > MAX_MANIFEST_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(manifest_path).ok()
}

fn resolve_manifest_bridge_path(manifest_path: &Path, raw_bridge_path: &str) -> Option<PathBuf> {
    let trimmed = raw_bridge_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Some(candidate.to_path_buf());
    }
    let mut has_normal = false;
    for comp in candidate.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return None,
        }
    }
    if !has_normal {
        return None;
    }
    Some(manifest_path.parent()?.join(candidate))
}

pub(super) fn verify_chromium_manifest_file(
    manifest_path: &Path,
    trace_id: TraceId,
) -> Option<PathBuf> {
    let official_origin = format!("chrome-extension://{OFFICIAL_EXTENSION_ID}/");
    let m = read_bounded_manifest_json(manifest_path, trace_id)
        .and_then(|s| serde_json::from_str::<ChromiumNativeHostManifest>(&s).ok())?;
    let bridge = resolve_manifest_bridge_path(manifest_path, &m.path)?;
    verify_regular_non_reparse_file(&bridge, trace_id).ok()?;
    let origins_valid = !m.allowed_origins.is_empty()
        && m.allowed_origins.iter().all(|o| {
            o.strip_prefix("chrome-extension://")
                .and_then(|r| r.strip_suffix('/'))
                .is_some_and(is_valid_chromium_extension_id)
        })
        && m.allowed_origins.iter().any(|o| o == &official_origin);
    (m.name == NATIVE_HOST_NAME && m.host_type == "stdio" && origins_valid).then_some(bridge)
}

pub(super) fn verify_firefox_manifest_file(
    manifest_path: &Path,
    trace_id: TraceId,
) -> Option<PathBuf> {
    let m = read_bounded_manifest_json(manifest_path, trace_id)
        .and_then(|s| serde_json::from_str::<FirefoxNativeHostManifest>(&s).ok())?;
    let bridge = resolve_manifest_bridge_path(manifest_path, &m.path)?;
    verify_regular_non_reparse_file(&bridge, trace_id).ok()?;
    let exts_valid = !m.allowed_extensions.is_empty()
        && m.allowed_extensions
            .iter()
            .all(|e| is_valid_firefox_extension_id(e))
        && m.allowed_extensions
            .iter()
            .any(|e| e == OFFICIAL_FIREFOX_EXTENSION_ID);
    (m.name == NATIVE_HOST_NAME && m.host_type == "stdio" && exts_valid).then_some(bridge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_id_validators_enforce_strict_grammars() {
        assert!(is_valid_chromium_extension_id(OFFICIAL_EXTENSION_ID));
        assert!(!is_valid_chromium_extension_id("invalid"));
        assert!(is_valid_firefox_extension_id(OFFICIAL_FIREFOX_EXTENSION_ID));
        assert!(is_valid_firefox_extension_id(
            "{12345678-1234-1234-1234-1234567890ab}"
        ));
        assert!(!is_valid_firefox_extension_id("bad@-domain.org"));
    }

    #[test]
    fn relative_bridge_path_blocks_traversal_and_resolves_against_manifest_dir() {
        let m = Path::new(r"C:\Program Files\Vortex\com.vortex.bridge.json");
        assert_eq!(
            resolve_manifest_bridge_path(m, "vortex-bridge.exe"),
            Some(PathBuf::from(r"C:\Program Files\Vortex\vortex-bridge.exe"))
        );
        assert!(resolve_manifest_bridge_path(m, r"..\evil.exe").is_none());
    }
}
