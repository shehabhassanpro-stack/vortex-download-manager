//! Windows OS integration facade implementing [`PlatformIntegration`] (`P1-T22`, `P1-T29`, `R3-T10`, `R3-T11`, `C3-080`).
//!
//! Pure safe Rust facade (`0` `unsafe`) delegating all Win32 primitives to [`crate::win32`],
//! ADR-019 clipboard protection to [`crate::clipboard`], fail-closed MotW/AV scanning to
//! [`crate::motw`], `TH-29` handle guards to [`crate::handle_guard`], and kill-on-close Job
//! Objects to [`crate::job_object`].

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::watch;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ChildJobGuard, ClipboardPollOutcome, DesktopShellPort,
    NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, SleepInhibitorGuard,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::SecretString;

use crate::motw::apply_motw_and_av;
use crate::win32::acl::enforce_owner_only_directory_acl;
use crate::win32::file_dialog::pick_folder_com_sta;
use crate::win32::path::{normalize_volume_root, query_volume_space_stats};
use crate::win32::power_com::is_nlm_connectivity_online;
use crate::win32::power_mta::{MTA_METERED_POLL_INTERVAL, MtaNetworkCostWorker};
use crate::win32::power_privilege::{request_windows_shutdown, request_windows_sleep};
use crate::win32::registry::{
    check_native_hosts_impl, native_hosts_match_bridge_exe_impl, register_native_hosts_impl,
};
use crate::win32::shell::{
    open_file_with_shell_execute, open_safe_url_with_shell_execute, query_free_disk_bytes,
};
use crate::win32::shell_explorer::reveal_in_windows_explorer;
use crate::win32::sid::query_current_user_sid;
use crate::win32::sleep::PowerExecutionWorker;

type PowerHookFn = Arc<dyn Fn(TraceId) -> AppResult<()> + Send + Sync>;

/// Cache TTL for per-volume `(free_bytes, total_bytes)` queries (`UI-03`).
const VOLUME_SPACE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Single cached volume-space sample (`(free_bytes, total_bytes)` + timestamp).
#[derive(Debug, Clone, Copy)]
struct CachedVolumeSpace {
    cached_at: Instant,
    stats: (u64, u64),
}

/// Bounded `5s` TTL cache keyed by normalized volume root (`"C:\\"`).
#[derive(Debug, Default)]
struct VolumeSpaceCache {
    entries: Mutex<HashMap<String, CachedVolumeSpace>>,
}

impl VolumeSpaceCache {
    fn get_or_query<F>(
        &self,
        root_key: &str,
        now: Instant,
        ttl: Duration,
        query: F,
    ) -> Option<(u64, u64)>
    where
        F: FnOnce() -> Option<(u64, u64)>,
    {
        {
            let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(&entry) = guard.get(root_key)
                && now.saturating_duration_since(entry.cached_at) < ttl
            {
                return Some(entry.stats);
            }
        }
        // Run OS query without holding the cache mutex.
        let fresh = query()?;
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= 32 {
            guard.retain(|_, entry| now.saturating_duration_since(entry.cached_at) < ttl);
        }
        guard.insert(
            root_key.to_owned(),
            CachedVolumeSpace {
                cached_at: now,
                stats: fresh,
            },
        );
        Some(fresh)
    }
}

/// Production Windows [`PlatformIntegration`] adapter (`P1-T22`, `R3-T10`, `R3-T11`).
#[derive(Clone)]
pub struct WindowsPlatform {
    manifest_dir: PathBuf,
    installer_manifest_dirs: Vec<PathBuf>,
    registry_prefix_override: Option<String>,
    online_flag: Arc<AtomicBool>,
    power_worker: Arc<OnceLock<PowerExecutionWorker>>,
    mta_worker: Arc<OnceLock<MtaNetworkCostWorker>>,
    pre_power_flush_hook: Arc<OnceLock<PowerHookFn>>,
    app_exit_hook: Arc<OnceLock<PowerHookFn>>,
    volume_space_cache: Arc<VolumeSpaceCache>,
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
            power_worker: Arc::new(OnceLock::new()),
            mta_worker: Arc::new(OnceLock::new()),
            pre_power_flush_hook: Arc::new(OnceLock::new()),
            app_exit_hook: Arc::new(OnceLock::new()),
            volume_space_cache: Arc::new(VolumeSpaceCache::default()),
        }
    }

    /// Redirects `HKCU` registry writes under an isolated test prefix (e.g. `Software\VortexAutomatedTest\<uuid>`).
    #[cfg(any(test, feature = "test-utils"))]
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

    /// Registers the graceful application exit callback invoked by [`OsPowerPort::request_app_exit`] (`C3-075`).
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
        self.get_or_spawn_mta_worker()
            .map_or_else(|| watch::channel(false).1, MtaNetworkCostWorker::subscribe)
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
        self.execute_power_action_with_pre_flush(trace_id, request_windows_sleep)
    }

    fn request_system_shutdown(&self, trace_id: TraceId) -> AppResult<()> {
        self.execute_power_action_with_pre_flush(trace_id, request_windows_shutdown)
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
        self.get_or_spawn_mta_worker()
            .is_some_and(MtaNetworkCostWorker::is_metered)
    }
}

impl DesktopShellPort for WindowsPlatform {
    fn free_disk_bytes(&self, target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        query_free_disk_bytes(target_dir)
    }

    fn volume_space_stats(&self, path: &Path) -> Option<(u64, u64)> {
        #[cfg(windows)]
        if crate::win32::path::validate_local_path_lexical(path, TraceId::new()).is_err() {
            return None;
        }
        let root = normalize_volume_root(path);
        if root.is_empty() {
            return None;
        }
        self.volume_space_cache
            .get_or_query(&root, Instant::now(), VOLUME_SPACE_CACHE_TTL, || {
                query_volume_space_stats(path)
            })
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
    use crate::win32::manifest::{
        NATIVE_HOST_NAME, OFFICIAL_EXTENSION_ID, OFFICIAL_FIREFOX_EXTENSION_ID,
        build_chromium_manifest_json, build_firefox_manifest_json,
    };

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

    #[test]
    fn volume_space_stats_caches_for_five_seconds_per_normalized_root_and_returns_free_and_total() {
        use std::sync::atomic::AtomicUsize;

        let cache = VolumeSpaceCache::default();
        let calls = AtomicUsize::new(0);
        let t0 = std::time::Instant::now();

        let first = cache.get_or_query("C:\\", t0, VOLUME_SPACE_CACHE_TTL, || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            Some((100_000 + n as u64, 500_000))
        });
        assert_eq!(first, Some((100_000, 500_000)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Within 5s TTL: must hit cache without re-invoking Win32 query.
        let cached = cache.get_or_query(
            "C:\\",
            t0 + std::time::Duration::from_secs(4),
            VOLUME_SPACE_CACHE_TTL,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Some((999, 999))
            },
        );
        assert_eq!(cached, Some((100_000, 500_000)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Different volume root caches independently.
        let d_drive = cache.get_or_query(
            "D:\\",
            t0 + std::time::Duration::from_secs(4),
            VOLUME_SPACE_CACHE_TTL,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Some((200_000, 1_000_000))
            },
        );
        assert_eq!(d_drive, Some((200_000, 1_000_000)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // At/past 5s TTL: must refresh.
        let refreshed = cache.get_or_query(
            "C:\\",
            t0 + std::time::Duration::from_secs(5),
            VOLUME_SPACE_CACHE_TTL,
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                Some((100_000 + n as u64, 500_000))
            },
        );
        assert_eq!(refreshed, Some((100_002, 500_000)));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Live WindowsPlatform integration check (free <= total, total > 0; rejects UNC/relative).
        let platform = WindowsPlatform::new(std::env::temp_dir());
        assert_eq!(
            platform.volume_space_stats(Path::new(r"\\evil\share")),
            None
        );
        assert_eq!(platform.volume_space_stats(Path::new(r"..\relative")), None);
        #[cfg(windows)]
        {
            let live = platform.volume_space_stats(&std::env::temp_dir());
            let (free, total) = live.expect("temp_dir volume stats must succeed on Windows");
            assert!(total > 0);
            assert!(free <= total);
        }
    }
}
