//! Tamper-verified `HKCU` Native Messaging registration and health-check orchestration (`C3-071`, `C5-016`).

use std::path::{Path, PathBuf};

use vortex_application::{AppResult, BrowserIntegrationStatusDto};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::sanitize_path_for_export;

use super::manifest::{
    FIREFOX_NATIVE_HOST_MANIFEST_FILE, NATIVE_HOST_NAME, build_chromium_manifest_json,
    build_firefox_manifest_json, verify_chromium_manifest_file, verify_firefox_manifest_file,
};
use super::manifest_io::{
    canonical_path_eq, verify_regular_non_reparse_file, write_manifest_atomically,
};
use super::registry_io::{read_hkcu_default_sz, write_hkcu_default_sz};

const CHROMIUM_BROWSER_TARGETS: [(&str, &str); 3] = [
    (
        "Brave",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
    ("Chrome", r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Edge", r"Software\Microsoft\Edge\NativeMessagingHosts"),
];

const FIREFOX_BROWSER_TARGET: (&str, &str) = ("Firefox", r"Software\Mozilla\NativeMessagingHosts");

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
