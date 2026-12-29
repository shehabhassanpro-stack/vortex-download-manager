//! Tamper-resistant Native Messaging manifest grammar & verification (`C3-071`, `C3-079`).

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use vortex_application::{AppResult, BrowserIntegrationStatusDto};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::sanitize_path_for_export;

pub use crate::native_hosts_reg::{
    HkcuTestKeyGuard, TEST_REGISTRY_PREFIX_ROOT, read_hkcu_default_sz, write_hkcu_default_expand_sz,
};
use crate::native_hosts_reg::{
    canonical_path_eq, verify_regular_non_reparse_file, write_hkcu_default_sz,
    write_manifest_atomically,
};

/// Canonical Native Messaging Host identifier (`Protocol-Spec.md` §1 & `P1-T29`).
pub const NATIVE_HOST_NAME: &str = "com.vortex.bridge";

/// Deterministic Chromium/Brave MV3 Extension ID derived from `extension/wxt.config.ts` `manifest.key`.
pub const OFFICIAL_EXTENSION_ID: &str = "mpmpknhplomcjbdkbaopakoihjmhpbop";

/// Official Mozilla Firefox Gecko add-on ID (`extension/wxt.config.ts` `browser_specific_settings.gecko.id`).
pub const OFFICIAL_FIREFOX_EXTENSION_ID: &str = "vortex@vortex-dm.org";

/// Dedicated Firefox Native Messaging manifest filename (`allowed_extensions` schema only).
pub const FIREFOX_NATIVE_HOST_MANIFEST_FILE: &str = "com.vortex.bridge.firefox.json";

const CHROMIUM_BROWSER_TARGETS: [(&str, &str); 3] = [
    (
        "Brave",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
    ("Chrome", r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Edge", r"Software\Microsoft\Edge\NativeMessagingHosts"),
];

const FIREFOX_BROWSER_TARGET: (&str, &str) = ("Firefox", r"Software\Mozilla\NativeMessagingHosts");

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

const MAX_MANIFEST_FILE_BYTES: u64 = 65_536;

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
    // Relative manifest paths (used by NSIS/WiX `$INSTDIR` manifests) resolve strictly
    // against `manifest_path.parent()` (never process CWD) and forbid any `..` traversal (`C5-016`).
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

fn verify_chromium_manifest_file(manifest_path: &Path, trace_id: TraceId) -> Option<PathBuf> {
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

fn verify_firefox_manifest_file(manifest_path: &Path, trace_id: TraceId) -> Option<PathBuf> {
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

fn subkey_for(prefix_override: Option<&str>, base_subkey: &str) -> String {
    match prefix_override {
        Some(prefix) => format!(r"{prefix}\{base_subkey}\{NATIVE_HOST_NAME}"),
        None => format!(r"{base_subkey}\{NATIVE_HOST_NAME}"),
    }
}

pub(crate) fn register_native_hosts_impl(
    manifest_dir: &Path,
    prefix_override: Option<&str>,
    bridge_exe: &Path,
    allowed_extension_ids: &[String],
    trace_id: TraceId,
) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
    if !bridge_exe.is_absolute() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Bridge executable path must be absolute (C3-071)",
        ));
    }
    verify_regular_non_reparse_file(bridge_exe, trace_id)?;

    let chromium_json = build_chromium_manifest_json(bridge_exe, allowed_extension_ids, trace_id)?;
    let firefox_json = build_firefox_manifest_json(bridge_exe, allowed_extension_ids, trace_id)?;
    let chromium_path = write_manifest_atomically(
        manifest_dir,
        &format!("{NATIVE_HOST_NAME}.json"),
        &chromium_json,
        trace_id,
    )?;
    let firefox_path = write_manifest_atomically(
        manifest_dir,
        FIREFOX_NATIVE_HOST_MANIFEST_FILE,
        &firefox_json,
        trace_id,
    )?;

    let chromium_str = chromium_path.display().to_string();
    let sanitized_chromium = sanitize_path_for_export(&chromium_str, None);
    let firefox_str = firefox_path.display().to_string();
    let sanitized_firefox = sanitize_path_for_export(&firefox_str, None);

    let mut results = Vec::with_capacity(CHROMIUM_BROWSER_TARGETS.len() + 1);
    for (browser_name, base_key) in CHROMIUM_BROWSER_TARGETS {
        write_hkcu_default_sz(
            &subkey_for(prefix_override, base_key),
            &chromium_str,
            trace_id,
        )?;
        results.push(BrowserIntegrationStatusDto {
            browser: browser_name.to_owned(),
            registered: true,
            manifest_path: sanitized_chromium.clone(),
        });
    }
    let (firefox_name, firefox_base_key) = FIREFOX_BROWSER_TARGET;
    write_hkcu_default_sz(
        &subkey_for(prefix_override, firefox_base_key),
        &firefox_str,
        trace_id,
    )?;
    results.push(BrowserIntegrationStatusDto {
        browser: firefox_name.to_owned(),
        registered: true,
        manifest_path: sanitized_firefox,
    });
    Ok(results)
}

fn collect_allowed_manifest_paths(
    manifest_dir: &Path,
    installer_dirs: &[PathBuf],
    file_name: &str,
) -> Vec<PathBuf> {
    let mut allowed = vec![manifest_dir.join(file_name)];
    for dir in installer_dirs {
        allowed.push(dir.join(file_name));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        allowed.push(exe_dir.join(file_name));
    }
    allowed
}

fn verified_browser_registration(
    subkey: &str,
    allowed_paths: &[PathBuf],
    is_firefox: bool,
    trace_id: TraceId,
) -> Option<(String, PathBuf)> {
    let reg_val = read_hkcu_default_sz(subkey)?;
    let reg_path = Path::new(&reg_val);
    if !allowed_paths
        .iter()
        .any(|cand| canonical_path_eq(reg_path, cand))
    {
        return None;
    }
    let resolved_bridge = if is_firefox {
        verify_firefox_manifest_file(reg_path, trace_id)?
    } else {
        verify_chromium_manifest_file(reg_path, trace_id)?
    };
    Some((reg_val, resolved_bridge))
}

pub(crate) fn check_native_hosts_impl(
    manifest_dir: &Path,
    installer_dirs: &[PathBuf],
    prefix_override: Option<&str>,
) -> Vec<BrowserIntegrationStatusDto> {
    let trace_id = TraceId::new();
    let chromium_file = format!("{NATIVE_HOST_NAME}.json");
    let sanitized_chromium = sanitize_path_for_export(
        &manifest_dir.join(&chromium_file).display().to_string(),
        None,
    );
    let sanitized_firefox = sanitize_path_for_export(
        &manifest_dir
            .join(FIREFOX_NATIVE_HOST_MANIFEST_FILE)
            .display()
            .to_string(),
        None,
    );

    let allowed_chromium =
        collect_allowed_manifest_paths(manifest_dir, installer_dirs, &chromium_file);
    let allowed_firefox = collect_allowed_manifest_paths(
        manifest_dir,
        installer_dirs,
        FIREFOX_NATIVE_HOST_MANIFEST_FILE,
    );

    let mut statuses = Vec::with_capacity(CHROMIUM_BROWSER_TARGETS.len() + 1);
    for (browser_name, base_key) in CHROMIUM_BROWSER_TARGETS {
        let verified = verified_browser_registration(
            &subkey_for(prefix_override, base_key),
            &allowed_chromium,
            false,
            trace_id,
        );
        let (registered, manifest_path) = match verified {
            Some((reg_val, _)) => (true, sanitize_path_for_export(&reg_val, None)),
            None => (false, sanitized_chromium.clone()),
        };
        statuses.push(BrowserIntegrationStatusDto {
            browser: browser_name.to_owned(),
            registered,
            manifest_path,
        });
    }
    let (firefox_name, firefox_base_key) = FIREFOX_BROWSER_TARGET;
    let verified_ff = verified_browser_registration(
        &subkey_for(prefix_override, firefox_base_key),
        &allowed_firefox,
        true,
        trace_id,
    );
    let (firefox_registered, firefox_path) = match verified_ff {
        Some((reg_val, _)) => (true, sanitize_path_for_export(&reg_val, None)),
        None => (false, sanitized_firefox),
    };
    statuses.push(BrowserIntegrationStatusDto {
        browser: firefox_name.to_owned(),
        registered: firefox_registered,
        manifest_path: firefox_path,
    });
    statuses
}

/// Returns `true` when all 4 `HKCU` browser keys already point to valid allowed manifests
/// whose resolved bridge executable canonically matches `expected_bridge_exe` (`C5-016`).
pub(crate) fn native_hosts_match_bridge_exe_impl(
    manifest_dir: &Path,
    installer_dirs: &[PathBuf],
    prefix_override: Option<&str>,
    expected_bridge_exe: &Path,
) -> bool {
    let trace_id = TraceId::new();
    let chromium_file = format!("{NATIVE_HOST_NAME}.json");
    let allowed_chromium =
        collect_allowed_manifest_paths(manifest_dir, installer_dirs, &chromium_file);
    let allowed_firefox = collect_allowed_manifest_paths(
        manifest_dir,
        installer_dirs,
        FIREFOX_NATIVE_HOST_MANIFEST_FILE,
    );

    let chromium_ok = CHROMIUM_BROWSER_TARGETS.iter().all(|(_, base_key)| {
        verified_browser_registration(
            &subkey_for(prefix_override, base_key),
            &allowed_chromium,
            false,
            trace_id,
        )
        .is_some_and(|(_, bridge)| canonical_path_eq(&bridge, expected_bridge_exe))
    });
    let (_, firefox_base_key) = FIREFOX_BROWSER_TARGET;
    let firefox_ok = verified_browser_registration(
        &subkey_for(prefix_override, firefox_base_key),
        &allowed_firefox,
        true,
        trace_id,
    )
    .is_some_and(|(_, bridge)| canonical_path_eq(&bridge, expected_bridge_exe));

    chromium_ok && firefox_ok
}
