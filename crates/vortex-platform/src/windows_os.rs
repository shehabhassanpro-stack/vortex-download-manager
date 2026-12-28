//! Windows OS integration: `HKCU` Native Messaging Manifest registration, [`WindowsPlatform`],
//! and re-exported Win32 security/shell adapters (`P1-T22`, `P1-T24`, `P1-T29`).

#![allow(unsafe_code)]

use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ChildJobGuard, PlatformIntegration, SleepInhibitorGuard,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{SecretString, sanitize_path_for_export};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

use crate::motw::apply_motw_and_av;
use crate::windows_os_security::to_wide_nul;
pub use crate::windows_os_security::{
    SingleInstanceGuard, SingleInstanceOutcome, WindowsSleepGuard, create_owner_only_pipe_server,
    enforce_owner_only_directory_acl, query_current_user_sid, user_named_pipe_path,
    verify_connected_pipe_owner_sid,
};
pub use crate::windows_os_shell::query_free_disk_bytes;
use crate::windows_os_shell::{
    open_file_with_shell_execute, open_safe_url_with_shell_execute, pick_folder_com_sta,
    reveal_in_windows_explorer,
};

/// Canonical Native Messaging Host identifier (`Protocol-Spec.md` §1 & `P1-T29`).
pub const NATIVE_HOST_NAME: &str = "com.vortex.bridge";

/// Deterministic Chromium/Brave MV3 Extension ID derived from `extension/wxt.config.ts` `manifest.key`.
pub const OFFICIAL_EXTENSION_ID: &str = "mpmpknhplomcjbdkbaopakoihjmhpbop";

/// Official Mozilla Firefox Gecko add-on ID (`extension/wxt.config.ts` `browser_specific_settings.gecko.id`).
pub const OFFICIAL_FIREFOX_EXTENSION_ID: &str = "vortex@vortex-dm.org";

/// Dedicated Firefox Native Messaging manifest filename (`allowed_extensions` schema only).
pub const FIREFOX_NATIVE_HOST_MANIFEST_FILE: &str = "com.vortex.bridge.firefox.json";

#[derive(Debug, Serialize, Deserialize)]
struct ChromiumNativeHostManifest {
    name: String,
    description: String,
    path: String,
    #[serde(rename = "type")]
    host_type: String,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FirefoxNativeHostManifest {
    name: String,
    description: String,
    path: String,
    #[serde(rename = "type")]
    host_type: String,
    allowed_extensions: Vec<String>,
}

const CHROMIUM_BROWSER_TARGETS: [(&str, &str); 3] = [
    (
        "Brave",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
    ("Chrome", r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Edge", r"Software\Microsoft\Edge\NativeMessagingHosts"),
];

const FIREFOX_BROWSER_TARGET: (&str, &str) = ("Firefox", r"Software\Mozilla\NativeMessagingHosts");

fn is_firefox_extension_id(id: &str) -> bool {
    id.contains('@') || (id.starts_with('{') && id.ends_with('}'))
}

fn build_chromium_manifest_json(
    bridge_exe: &Path,
    allowed_extension_ids: &[String],
    trace_id: TraceId,
) -> AppResult<String> {
    let origins: Vec<String> = allowed_extension_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty() && !is_firefox_extension_id(id))
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();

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

fn build_firefox_manifest_json(
    bridge_exe: &Path,
    allowed_extension_ids: &[String],
    trace_id: TraceId,
) -> AppResult<String> {
    let mut extensions: Vec<String> = allowed_extension_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty() && is_firefox_extension_id(id))
        .map(ToOwned::to_owned)
        .collect();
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

fn write_hkcu_default_sz(subkey_path: &str, value: &str, trace_id: TraceId) -> AppResult<()> {
    let wide_subkey = to_wide_nul(subkey_path);
    let wide_val = to_wide_nul(value);
    let mut hkey: HKEY = ptr::null_mut();

    // SAFETY: `wide_subkey` is NUL-terminated UTF-16; `HKEY_CURRENT_USER` requires zero Admin rights!
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &raw mut hkey,
            ptr::null_mut(),
        )
    };
    if status != 0 || hkey.is_null() {
        return Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("RegCreateKeyExW failed for HKCU\\{subkey_path}: Win32 {status}"),
        ));
    }

    let byte_len = u32::try_from(wide_val.len() * 2).unwrap_or(0);
    // SAFETY: `hkey` is open with `KEY_WRITE`, `ptr::null()` sets `(Default)`, `wide_val` is UTF-16 `REG_SZ`.
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            ptr::null(),
            0,
            REG_SZ,
            wide_val.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    // SAFETY: Always close `hkey`.
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if set_status != 0 {
        return Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("RegSetValueExW failed for HKCU\\{subkey_path}: Win32 {set_status}"),
        ));
    }
    Ok(())
}

fn read_hkcu_default_sz(subkey_path: &str) -> Option<String> {
    let wide_subkey = to_wide_nul(subkey_path);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: Opens `HKCU\<subkey_path>` read-only.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &raw mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return None;
    }

    let mut buf: Vec<u16> = vec![0; 1024];
    let mut byte_len: u32 = u32::try_from(buf.len() * 2).unwrap_or(2048);
    let mut kind: u32 = 0;
    // SAFETY: `buf` holds `byte_len` bytes; queries `(Default)` value.
    let q_status = unsafe {
        RegQueryValueExW(
            hkey,
            ptr::null(),
            ptr::null(),
            &raw mut kind,
            buf.as_mut_ptr().cast::<u8>(),
            &raw mut byte_len,
        )
    };
    // SAFETY: Close `hkey`.
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if q_status != 0 || kind != REG_SZ || byte_len < 2 {
        return None;
    }
    let u16_len = (byte_len as usize / 2).min(buf.len());
    let slice = buf.get(..u16_len)?;
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(slice.get(..trimmed_len)?))
}

/// Production Windows [`PlatformIntegration`] adapter (`P1-T22`).
#[derive(Debug, Clone)]
pub struct WindowsPlatform {
    manifest_dir: PathBuf,
    registry_prefix_override: Option<String>,
    online_flag: Arc<AtomicBool>,
    /// `0` = query Windows `INetworkCostManager` live, `1` = force unmetered, `2` = force metered (tests).
    metered_override: Arc<AtomicU8>,
}

impl WindowsPlatform {
    /// Creates a new [`WindowsPlatform`] storing Native Host manifests inside `manifest_dir`.
    #[must_use]
    pub fn new(manifest_dir: PathBuf) -> Self {
        Self {
            manifest_dir,
            registry_prefix_override: None,
            online_flag: Arc::new(AtomicBool::new(true)),
            metered_override: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Overrides metered-network detection deterministically for automated tests.
    #[must_use]
    pub fn with_metered_override_for_test(self, metered: bool) -> Self {
        self.metered_override
            .store(if metered { 2 } else { 1 }, Ordering::Relaxed);
        self
    }

    /// Redirects `HKCU` registry writes under an isolated test prefix (e.g. `Software\VortexTest\<uuid>`)
    /// so automated tests exercise real Win32 Registry calls without touching live browser keys!
    #[must_use]
    pub fn with_registry_prefix_for_test(mut self, prefix: impl Into<String>) -> Self {
        self.registry_prefix_override = Some(prefix.into());
        self
    }

    /// Shared atomic connectivity flag updated by [`crate::lifecycle::spawn_connectivity_monitor`].
    #[must_use]
    pub fn online_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.online_flag)
    }

    fn subkey_for(&self, base_subkey: &str) -> String {
        match &self.registry_prefix_override {
            Some(prefix) => format!(r"{prefix}\{base_subkey}\{NATIVE_HOST_NAME}"),
            None => format!(r"{base_subkey}\{NATIVE_HOST_NAME}"),
        }
    }

    fn manifest_file_path(&self) -> PathBuf {
        self.manifest_dir.join(format!("{NATIVE_HOST_NAME}.json"))
    }

    fn firefox_manifest_file_path(&self) -> PathBuf {
        self.manifest_dir.join(FIREFOX_NATIVE_HOST_MANIFEST_FILE)
    }
}

#[async_trait]
impl PlatformIntegration for WindowsPlatform {
    fn current_user_sid(&self, trace_id: TraceId) -> AppResult<String> {
        query_current_user_sid(trace_id)
    }

    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(WindowsSleepGuard::acquire()))
    }

    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        apply_motw_and_av(file_path, source_url, referrer_url, trace_id).await
    }

    fn register_native_hosts(
        &self,
        bridge_exe: &Path,
        allowed_extension_ids: &[String],
        trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        std::fs::create_dir_all(&self.manifest_dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create manifest dir: {e}"),
            )
        })?;

        let chromium_manifest_path = self.manifest_file_path();
        let chromium_json =
            build_chromium_manifest_json(bridge_exe, allowed_extension_ids, trace_id)?;
        std::fs::write(&chromium_manifest_path, chromium_json).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing {}: {e}", chromium_manifest_path.display()),
            )
        })?;

        let firefox_manifest_path = self.firefox_manifest_file_path();
        let firefox_json =
            build_firefox_manifest_json(bridge_exe, allowed_extension_ids, trace_id)?;
        std::fs::write(&firefox_manifest_path, firefox_json).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing {}: {e}", firefox_manifest_path.display()),
            )
        })?;

        let chromium_manifest_str = chromium_manifest_path.display().to_string();
        let sanitized_chromium_manifest = sanitize_path_for_export(&chromium_manifest_str, None);
        let firefox_manifest_str = firefox_manifest_path.display().to_string();
        let sanitized_firefox_manifest = sanitize_path_for_export(&firefox_manifest_str, None);

        let mut results = Vec::with_capacity(CHROMIUM_BROWSER_TARGETS.len() + 1);
        for (browser_name, base_key) in CHROMIUM_BROWSER_TARGETS {
            let full_subkey = self.subkey_for(base_key);
            write_hkcu_default_sz(&full_subkey, &chromium_manifest_str, trace_id)?;
            results.push(BrowserIntegrationStatusDto {
                browser: browser_name.to_owned(),
                registered: true,
                manifest_path: sanitized_chromium_manifest.clone(),
            });
        }

        let (firefox_name, firefox_base_key) = FIREFOX_BROWSER_TARGET;
        let firefox_subkey = self.subkey_for(firefox_base_key);
        write_hkcu_default_sz(&firefox_subkey, &firefox_manifest_str, trace_id)?;
        results.push(BrowserIntegrationStatusDto {
            browser: firefox_name.to_owned(),
            registered: true,
            manifest_path: sanitized_firefox_manifest,
        });

        Ok(results)
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        let expected_chromium = self.manifest_file_path();
        let expected_chromium_str = expected_chromium.display().to_string();
        let sanitized_chromium = sanitize_path_for_export(&expected_chromium_str, None);

        let chromium_manifest_valid = std::fs::read_to_string(&expected_chromium)
            .ok()
            .and_then(|s| serde_json::from_str::<ChromiumNativeHostManifest>(&s).ok())
            .is_some_and(|m| {
                m.name == NATIVE_HOST_NAME && m.host_type == "stdio" && Path::new(&m.path).exists()
            });

        let expected_firefox = self.firefox_manifest_file_path();
        let expected_firefox_str = expected_firefox.display().to_string();
        let sanitized_firefox = sanitize_path_for_export(&expected_firefox_str, None);

        let firefox_manifest_valid = std::fs::read_to_string(&expected_firefox)
            .ok()
            .and_then(|s| serde_json::from_str::<FirefoxNativeHostManifest>(&s).ok())
            .is_some_and(|m| {
                m.name == NATIVE_HOST_NAME
                    && m.host_type == "stdio"
                    && !m.allowed_extensions.is_empty()
                    && Path::new(&m.path).exists()
            });

        let mut statuses = Vec::with_capacity(CHROMIUM_BROWSER_TARGETS.len() + 1);
        for (browser_name, base_key) in CHROMIUM_BROWSER_TARGETS {
            let subkey = self.subkey_for(base_key);
            let reg_matches = read_hkcu_default_sz(&subkey)
                .is_some_and(|v| Path::new(&v) == expected_chromium && chromium_manifest_valid);
            statuses.push(BrowserIntegrationStatusDto {
                browser: browser_name.to_owned(),
                registered: reg_matches,
                manifest_path: sanitized_chromium.clone(),
            });
        }

        let (firefox_name, firefox_base_key) = FIREFOX_BROWSER_TARGET;
        let firefox_subkey = self.subkey_for(firefox_base_key);
        let firefox_matches = read_hkcu_default_sz(&firefox_subkey)
            .is_some_and(|v| Path::new(&v) == expected_firefox && firefox_manifest_valid);
        statuses.push(BrowserIntegrationStatusDto {
            browser: firefox_name.to_owned(),
            registered: firefox_matches,
            manifest_path: sanitized_firefox,
        });
        statuses
    }

    fn is_internet_available(&self) -> bool {
        self.online_flag.load(Ordering::Relaxed)
    }

    fn is_metered_connection(&self) -> bool {
        match self.metered_override.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => crate::power_network::query_windows_metered_connection(),
        }
    }

    fn request_system_sleep(&self, trace_id: TraceId) -> AppResult<()> {
        crate::power_network::request_windows_sleep(trace_id)
    }

    fn request_system_shutdown(&self, trace_id: TraceId) -> AppResult<()> {
        crate::power_network::request_windows_shutdown(trace_id)
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn free_disk_bytes(&self, target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        query_free_disk_bytes(target_dir)
    }

    fn pick_folder(
        &self,
        initial_dir: Option<&Path>,
        trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        let initial = initial_dir.map(Path::to_path_buf);
        let handle = std::thread::spawn(move || pick_folder_com_sta(initial.as_deref(), trace_id));
        handle.join().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Folder picker STA thread panicked",
            )
        })?
    }

    fn reveal_in_file_manager(&self, path: &Path, trace_id: TraceId) -> AppResult<()> {
        reveal_in_windows_explorer(path, trace_id)
    }

    fn open_file_safely(&self, path: &Path, trace_id: TraceId) -> AppResult<()> {
        open_file_with_shell_execute(path, trace_id)
    }

    fn open_url_in_browser(&self, url: &str, trace_id: TraceId) -> AppResult<()> {
        open_safe_url_with_shell_execute(url, trace_id)
    }

    fn enforce_owner_only_dir_acl(&self, dir: &Path, trace_id: TraceId) -> AppResult<()> {
        enforce_owner_only_directory_acl(dir, trace_id)
    }

    fn verify_open_file_handle(
        &self,
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        crate::handle_guard::verify_open_file_handle(file, anchor_dir, trace_id)
    }

    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>> {
        crate::job_object::bind_pid_to_kill_on_close_job(pid, trace_id)
    }

    fn clipboard_sequence_number(&self) -> u32 {
        crate::clipboard::get_windows_clipboard_sequence_number()
    }

    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString> {
        crate::clipboard::read_windows_clipboard_unprotected_text(max_utf16_units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_host_manifests_enforce_distinct_chromium_and_firefox_schemas()
    -> Result<(), Box<dyn std::error::Error>> {
        let trace = TraceId::new();
        let bridge_exe = Path::new(r"C:\Users\Demo\AppData\Local\Vortex\vortex-bridge.exe");
        let ids = vec![OFFICIAL_EXTENSION_ID.to_owned()];

        let chromium_raw = build_chromium_manifest_json(bridge_exe, &ids, trace)?;
        let chromium_val: serde_json::Value = serde_json::from_str(&chromium_raw)?;
        assert_eq!(
            chromium_val.get("name").and_then(serde_json::Value::as_str),
            Some(NATIVE_HOST_NAME)
        );
        assert_eq!(
            chromium_val.get("type").and_then(serde_json::Value::as_str),
            Some("stdio")
        );
        assert!(chromium_val.get("allowed_origins").is_some());
        assert!(chromium_val.get("allowed_extensions").is_none());
        let origins = chromium_val
            .get("allowed_origins")
            .and_then(serde_json::Value::as_array)
            .ok_or("missing allowed_origins array")?;
        assert_eq!(
            origins.first().and_then(serde_json::Value::as_str),
            Some("chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/")
        );

        let firefox_raw = build_firefox_manifest_json(bridge_exe, &ids, trace)?;
        let firefox_val: serde_json::Value = serde_json::from_str(&firefox_raw)?;
        assert_eq!(
            firefox_val.get("name").and_then(serde_json::Value::as_str),
            Some(NATIVE_HOST_NAME)
        );
        assert_eq!(
            firefox_val.get("type").and_then(serde_json::Value::as_str),
            Some("stdio")
        );
        assert!(firefox_val.get("allowed_extensions").is_some());
        assert!(
            firefox_val.get("allowed_origins").is_none(),
            "Firefox strictly rejects allowed_origins in Native Messaging manifests"
        );
        let allowed_ext = firefox_val
            .get("allowed_extensions")
            .and_then(serde_json::Value::as_array)
            .ok_or("missing allowed_extensions array")?;
        assert_eq!(
            allowed_ext.first().and_then(serde_json::Value::as_str),
            Some(OFFICIAL_FIREFOX_EXTENSION_ID)
        );

        let mixed_ids = vec![
            OFFICIAL_EXTENSION_ID.to_owned(),
            "custom-nightly@vortex-dm.org".to_owned(),
        ];
        let mixed_chromium: ChromiumNativeHostManifest = serde_json::from_str(
            &build_chromium_manifest_json(bridge_exe, &mixed_ids, trace)?,
        )?;
        assert_eq!(
            mixed_chromium.allowed_origins,
            vec!["chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/".to_owned()]
        );
        let mixed_firefox: FirefoxNativeHostManifest =
            serde_json::from_str(&build_firefox_manifest_json(bridge_exe, &mixed_ids, trace)?)?;
        assert_eq!(
            mixed_firefox.allowed_extensions,
            vec!["custom-nightly@vortex-dm.org".to_owned()]
        );

        Ok(())
    }
}
