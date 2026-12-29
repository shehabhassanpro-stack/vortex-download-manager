//! Windows OS integration facade implementing [`PlatformIntegration`] (`P1-T22`, `P1-T29`, `R3-T10`, `R3-T11`).
//!
//! Pure safe Rust facade (`0` `unsafe`) delegating Win32 security primitives to [`crate::win32_security`],
//! dedicated STA COM/Shell operations to [`crate::com_sta`], dedicated `vortex-win32-power` sleep
//! inhibition to [`crate::power_worker`], dedicated `vortex-win32-mta` metered-network polling &
//! scoped-privilege power actions to [`crate::power_network`], fail-closed MotW/AV scanning to
//! [`crate::motw`], and tamper-verified Native Host registration to [`crate::native_hosts`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use tokio::sync::watch;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ChildJobGuard, ClipboardPollOutcome, DesktopShellPort,
    NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, SleepInhibitorGuard,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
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
use crate::native_hosts::{
    check_native_hosts_impl, native_hosts_match_bridge_exe_impl, register_native_hosts_impl,
};
use crate::power_network::{
    MTA_METERED_POLL_INTERVAL, MtaNetworkCostWorker, is_nlm_connectivity_online,
};
use crate::power_worker::PowerExecutionWorker;
pub use crate::win32_security::{
    SingleInstanceGuard, SingleInstanceOutcome, ValidatedSid, WindowsSleepGuard,
    enforce_owner_only_directory_acl, query_current_user_sid, try_to_wide_nul,
    user_named_pipe_path,
};
#[cfg(windows)]
pub use crate::win32_security::{create_owner_only_pipe_server, verify_connected_pipe_owner_sid};

type PowerHookFn = Arc<dyn Fn(TraceId) -> AppResult<()> + Send + Sync>;

/// Production Windows [`PlatformIntegration`] adapter (`P1-T22`, `R3-T10`, `R3-T11`).
#[derive(Clone)]
pub struct WindowsPlatform {
    manifest_dir: PathBuf,
    installer_manifest_dirs: Vec<PathBuf>,
    registry_prefix_override: Option<String>,
    online_flag: Arc<AtomicBool>,
    /// `0` = live `vortex-win32-mta` watch channel, `1` = force unmetered, `2` = force metered (tests).
    metered_override: Arc<AtomicU8>,
    power_worker: Arc<OnceLock<PowerExecutionWorker>>,
    mta_worker: Arc<OnceLock<MtaNetworkCostWorker>>,
    pre_power_flush_hook: Arc<OnceLock<PowerHookFn>>,
    app_exit_hook: Arc<OnceLock<PowerHookFn>>,
}

impl fmt::Debug for WindowsPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsPlatform")
            .field("manifest_dir", &self.manifest_dir)
            .field("online", &self.online_flag.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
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
            power_worker: Arc::new(OnceLock::new()),
            mta_worker: Arc::new(OnceLock::new()),
            pre_power_flush_hook: Arc::new(OnceLock::new()),
            app_exit_hook: Arc::new(OnceLock::new()),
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

    /// Returns `true` when all 4 `HKCU` browser keys already point to valid allowed manifests
    /// resolving to `bridge_exe`, avoiding installer-vs-runtime registry churn (`C5-016`).
    #[must_use]
    pub fn native_hosts_match_bridge_exe(&self, bridge_exe: &Path) -> bool {
        native_hosts_match_bridge_exe_impl(
            &self.manifest_dir,
            &self.installer_manifest_dirs,
            self.registry_prefix_override.as_deref(),
            bridge_exe,
        )
    }

    /// Registers a pre-power flush hook invoked strictly BEFORE sleep/shutdown OS syscalls (`C3-075`).
    pub fn register_pre_power_flush_hook(&self, hook: PowerHookFn) {
        let _ = self.pre_power_flush_hook.set(hook);
    }

    /// Registers the graceful application exit callback invoked by [`PlatformIntegration::request_app_exit`] (`C3-075`).
    pub fn register_app_exit_hook(&self, hook: PowerHookFn) {
        let _ = self.app_exit_hook.set(hook);
    }

    /// Shared atomic connectivity flag updated by [`crate::lifecycle::spawn_connectivity_monitor`].
    #[must_use]
    pub fn online_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.online_flag)
    }

    /// Subscribes to the dedicated `vortex-win32-mta` metered-network `watch::Receiver<bool>` (`C3-075`).
    #[must_use]
    pub fn subscribe_metered_network(&self) -> watch::Receiver<bool> {
        match self.metered_override.load(Ordering::Relaxed) {
            1 => watch::channel(false).1,
            2 => watch::channel(true).1,
            _ => self
                .get_or_spawn_mta_worker()
                .map_or_else(|| watch::channel(false).1, MtaNetworkCostWorker::subscribe),
        }
    }

    /// Returns a lock-free OS connectivity probe backed by `vortex-win32-mta`'s live
    /// `INetworkListManager::GetConnectivity` watcher (`C4-005`, `0` COM calls on Tokio threads).
    #[must_use]
    pub fn connectivity_probe(
        &self,
        allow_private_network: Arc<AtomicBool>,
    ) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let conn_rx = self
            .get_or_spawn_mta_worker()
            .map(MtaNetworkCostWorker::subscribe_connectivity);
        Arc::new(move || {
            let allow_local = allow_private_network.load(Ordering::Relaxed);
            conn_rx
                .as_ref()
                .is_none_or(|rx| is_nlm_connectivity_online(*rx.borrow(), allow_local))
        })
    }

    /// Executes the registered pre-power flush hook strictly BEFORE invoking `power_action` (`C3-075`, `W3-T10`).
    ///
    /// # Errors
    /// Aborts without invoking `power_action` if the pre-power flush hook returns an error.
    pub fn execute_power_action_with_pre_flush<F>(
        &self,
        trace_id: TraceId,
        power_action: F,
    ) -> AppResult<()>
    where
        F: FnOnce(TraceId) -> AppResult<()>,
    {
        if let Some(flush_hook) = self.pre_power_flush_hook.get() {
            flush_hook(trace_id)?;
        }
        power_action(trace_id)
    }

    fn get_or_spawn_power_worker(&self, trace_id: TraceId) -> AppResult<&PowerExecutionWorker> {
        if let Some(existing) = self.power_worker.get() {
            return Ok(existing);
        }
        let spawned = PowerExecutionWorker::spawn(trace_id)?;
        let _ = self.power_worker.set(spawned);
        self.power_worker.get().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Failed initializing vortex-win32-power worker",
            )
        })
    }

    fn get_or_spawn_mta_worker(&self) -> Option<&MtaNetworkCostWorker> {
        if let Some(existing) = self.mta_worker.get() {
            return Some(existing);
        }
        let spawned =
            MtaNetworkCostWorker::spawn(MTA_METERED_POLL_INTERVAL, TraceId::from_unix_ms(0))
                .ok()?;
        let _ = self.mta_worker.set(spawned);
        self.mta_worker.get()
    }
}

impl OsIdentityPort for WindowsPlatform {
    fn current_user_sid(&self, trace_id: TraceId) -> AppResult<String> {
        query_current_user_sid(trace_id)
    }
}

impl OsPowerPort for WindowsPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        let guard = self
            .get_or_spawn_power_worker(trace_id)?
            .acquire_guard(trace_id)?;
        Ok(Box::new(guard))
    }

    fn request_system_sleep(&self, trace_id: TraceId) -> AppResult<()> {
        self.execute_power_action_with_pre_flush(
            trace_id,
            crate::power_network::request_windows_sleep,
        )
    }

    fn request_system_shutdown(&self, trace_id: TraceId) -> AppResult<()> {
        self.execute_power_action_with_pre_flush(
            trace_id,
            crate::power_network::request_windows_shutdown,
        )
    }

    fn request_app_exit(&self, trace_id: TraceId) -> AppResult<()> {
        if let Some(hook) = self.app_exit_hook.get() {
            return hook(trace_id);
        }
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "WindowsPlatform::request_app_exit invoked before app_exit_hook was wired",
        ))
    }
}

#[async_trait]
impl OsSecurityPort for WindowsPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        apply_motw_and_av(file_path, source_url, referrer_url, trace_id).await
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
}

impl NativeHostRegistryPort for WindowsPlatform {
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
}

impl OsNetworkProbePort for WindowsPlatform {
    fn is_internet_available(&self) -> bool {
        self.online_flag.load(Ordering::Relaxed)
    }

    fn is_metered_connection(&self) -> bool {
        match self.metered_override.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => self
                .get_or_spawn_mta_worker()
                .is_some_and(MtaNetworkCostWorker::is_metered),
        }
    }
}

impl DesktopShellPort for WindowsPlatform {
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
}

impl OsClipboardPort for WindowsPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        crate::clipboard::get_windows_clipboard_sequence_number()
    }

    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString> {
        crate::clipboard::read_windows_clipboard_unprotected_text(max_utf16_units)
    }

    fn poll_clipboard_if_changed(
        &self,
        last_seq: Option<u32>,
        max_utf16_units: usize,
    ) -> ClipboardPollOutcome {
        crate::clipboard::poll_windows_clipboard_if_changed(last_seq, max_utf16_units)
    }

    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        crate::clipboard::fill_windows_clipboard_salt(dest)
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
