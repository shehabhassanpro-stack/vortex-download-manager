//! Windows OS integration facade implementing [`PlatformIntegration`] (`P1-T22`, `P1-T29`, `R3-T10`).
//!
//! Pure safe Rust facade delegating Win32 security primitives to [`crate::win32_security`],
//! dedicated STA COM/Shell operations to [`crate::com_sta`], fail-closed MotW/AV scanning to
//! [`crate::motw`], and tamper-verified Native Host registration to [`crate::native_hosts`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use async_trait::async_trait;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ChildJobGuard, PlatformIntegration, SleepInhibitorGuard,
};
use vortex_error::TraceId;
use vortex_observability::SecretString;

pub use crate::com_sta::query_free_disk_bytes;
use crate::com_sta::{
    open_file_with_shell_execute, open_safe_url_with_shell_execute, pick_folder_com_sta,
    reveal_in_windows_explorer,
};
use crate::motw::apply_motw_and_av;
pub use crate::native_hosts::{
    FIREFOX_NATIVE_HOST_MANIFEST_FILE, NATIVE_HOST_NAME, OFFICIAL_EXTENSION_ID,
    OFFICIAL_FIREFOX_EXTENSION_ID,
};
use crate::native_hosts::{check_native_hosts_impl, register_native_hosts_impl};
pub use crate::win32_security::{
    SingleInstanceGuard, SingleInstanceOutcome, ValidatedSid, WindowsSleepGuard,
    enforce_owner_only_directory_acl, query_current_user_sid, try_to_wide_nul,
    user_named_pipe_path,
};
#[cfg(windows)]
pub use crate::win32_security::{create_owner_only_pipe_server, verify_connected_pipe_owner_sid};

/// Production Windows [`PlatformIntegration`] adapter (`P1-T22`).
#[derive(Debug, Clone)]
pub struct WindowsPlatform {
    manifest_dir: PathBuf,
    installer_manifest_dirs: Vec<PathBuf>,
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
            installer_manifest_dirs: Vec::new(),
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

    /// Redirects `HKCU` registry writes under an isolated test prefix (e.g. `Software\VortexAutomatedTest\<uuid>`).
    #[must_use]
    pub fn with_registry_prefix_for_test(mut self, prefix: impl Into<String>) -> Self {
        self.registry_prefix_override = Some(prefix.into());
        self
    }

    /// Registers an additional approved MSI/NSIS installer manifest directory (`C3-071`).
    #[must_use]
    pub fn with_installer_manifest_dir(mut self, dir: PathBuf) -> Self {
        self.installer_manifest_dirs.push(dir);
        self
    }

    /// Shared atomic connectivity flag updated by [`crate::lifecycle::spawn_connectivity_monitor`].
    #[must_use]
    pub fn online_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.online_flag)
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
        register_native_hosts_impl(
            &self.manifest_dir,
            self.registry_prefix_override.as_deref(),
            bridge_exe,
            allowed_extension_ids,
            trace_id,
        )
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        check_native_hosts_impl(
            &self.manifest_dir,
            &self.installer_manifest_dirs,
            self.registry_prefix_override.as_deref(),
        )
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
        pick_folder_com_sta(initial_dir, None, trace_id)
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::native_hosts::{build_chromium_manifest_json, build_firefox_manifest_json};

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
        assert!(firefox_val.get("allowed_extensions").is_some());
        assert!(firefox_val.get("allowed_origins").is_none());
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
        let mixed_chromium: serde_json::Value = serde_json::from_str(
            &build_chromium_manifest_json(bridge_exe, &mixed_ids, trace)?,
        )?;
        assert_eq!(
            mixed_chromium.get("allowed_origins"),
            Some(&serde_json::json!([
                "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/"
            ]))
        );
        let mixed_firefox: serde_json::Value =
            serde_json::from_str(&build_firefox_manifest_json(bridge_exe, &mixed_ids, trace)?)?;
        assert_eq!(
            mixed_firefox.get("allowed_extensions"),
            Some(&serde_json::json!(["custom-nightly@vortex-dm.org"]))
        );

        Ok(())
    }
}
