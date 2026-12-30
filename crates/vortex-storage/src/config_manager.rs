//! Mutex-serialized atomic `ConfigManager` (`config.toml.<epoch>.tmp -> sync_all -> .bak -> rename`)
//! preserving healthy `.bak` files during recovery, rejecting `schema_version > CURRENT` with
//! `ErrorCode::DbCorruptOrIncompatible`, persisting all 21 `AppConfig` keys, and broadcasting live
//! `watch` Hot-Reload updates (`P1-T09`, `C2-058`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::{Mutex as AsyncMutex, watch};
use vortex_application::{
    AppConfig, AppResult, CURRENT_CONFIG_SCHEMA_VERSION, CaptureRulesConfig, ConfigPort,
    FeatureFlags, ThemePreference,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};

const CONFIG_HEADER_BANNER: &str =
    "# Vortex Download Manager configuration (managed atomically by ConfigManager)\n\n";

const KNOWN_TOP_LEVEL_CONFIG_KEYS: &[&str] = &[
    "schema_version",
    "max_connections_per_download",
    "auto_scale_connections",
    "enable_http2",
    "max_concurrent_downloads",
    "checkpoint_interval_secs",
    "idle_timeout_secs",
    "max_retries",
    "min_free_disk_bytes",
    "default_download_dir",
    "auto_start_handoff",
    "warm_instant_webview",
    "prevent_sleep_while_active",
    "clipboard_monitor_enabled",
    "theme",
    "language",
    "global_speed_limit_bps",
    "allow_private_network",
    "pause_on_metered_network",
    "capture_rules",
    "feature_flags",
];

enum ConfigParseFailure {
    FutureSchema(VortexError),
    Corrupt(VortexError),
}

/// Partial-default TOML wire schema for forward/backward compatibility on disk (`C1-072`),
/// decoupled from strict IPC [`AppConfig`] deserialization.
#[derive(Deserialize)]
#[serde(default)]
struct ExtendedFeatureFlagsTomlWire {
    enable_wasm_plugins: bool,
    enable_youtube_hybrid: bool,
}

impl Default for ExtendedFeatureFlagsTomlWire {
    fn default() -> Self {
        let d = FeatureFlags::default();
        Self {
            enable_wasm_plugins: d.enable_wasm_plugins,
            enable_youtube_hybrid: d.enable_youtube_hybrid,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct FeatureFlagsTomlWire {
    enable_http3: bool,
    enable_ledbat: bool,
    #[serde(flatten)]
    extended: ExtendedFeatureFlagsTomlWire,
}

impl Default for FeatureFlagsTomlWire {
    fn default() -> Self {
        let d = FeatureFlags::default();
        Self {
            enable_http3: d.enable_http3,
            enable_ledbat: d.enable_ledbat,
            extended: ExtendedFeatureFlagsTomlWire::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct CaptureRulesTomlWire {
    enabled: bool,
    min_file_size_bytes: SafeJsUint,
    extensions: Vec<String>,
    mime_types: Vec<String>,
    excluded_hosts: Vec<String>,
    capture_in_incognito: bool,
}

impl Default for CaptureRulesTomlWire {
    fn default() -> Self {
        let d = CaptureRulesConfig::default();
        Self {
            enabled: d.enabled,
            min_file_size_bytes: d.min_file_size_bytes,
            extensions: d.extensions,
            mime_types: d.mime_types,
            excluded_hosts: d.excluded_hosts,
            capture_in_incognito: d.capture_in_incognito,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct NetworkFlagsTomlWire {
    auto_scale_connections: bool,
    enable_http2: bool,
    allow_private_network: bool,
}

impl Default for NetworkFlagsTomlWire {
    fn default() -> Self {
        let d = AppConfig::default();
        Self {
            auto_scale_connections: d.auto_scale_connections,
            enable_http2: d.enable_http2,
            allow_private_network: d.allow_private_network,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct BehaviorFlagsTomlWire {
    auto_start_handoff: bool,
    warm_instant_webview: bool,
    prevent_sleep_while_active: bool,
}

impl Default for BehaviorFlagsTomlWire {
    fn default() -> Self {
        let d = AppConfig::default();
        Self {
            auto_start_handoff: d.auto_start_handoff,
            warm_instant_webview: d.warm_instant_webview,
            prevent_sleep_while_active: d.prevent_sleep_while_active,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct MonitorFlagsTomlWire {
    clipboard_monitor_enabled: bool,
    pause_on_metered_network: bool,
}

impl Default for MonitorFlagsTomlWire {
    fn default() -> Self {
        let d = AppConfig::default();
        Self {
            clipboard_monitor_enabled: d.clipboard_monitor_enabled,
            pause_on_metered_network: d.pause_on_metered_network,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct AppConfigTomlWire {
    schema_version: u32,
    max_connections_per_download: u8,
    max_concurrent_downloads: u8,
    checkpoint_interval_secs: SafeJsUint,
    idle_timeout_secs: SafeJsUint,
    max_retries: u32,
    min_free_disk_bytes: SafeJsUint,
    default_download_dir: PathBuf,
    theme: ThemePreference,
    language: String,
    global_speed_limit_bps: Option<SafeJsUint>,
    #[serde(flatten)]
    network_flags: NetworkFlagsTomlWire,
    #[serde(flatten)]
    behavior_flags: BehaviorFlagsTomlWire,
    #[serde(flatten)]
    monitor_flags: MonitorFlagsTomlWire,
    capture_rules: CaptureRulesTomlWire,
    feature_flags: FeatureFlagsTomlWire,
}

impl Default for AppConfigTomlWire {
    fn default() -> Self {
        let d = AppConfig::default();
        Self {
            schema_version: d.schema_version,
            max_connections_per_download: d.max_connections_per_download,
            max_concurrent_downloads: d.max_concurrent_downloads,
            checkpoint_interval_secs: d.checkpoint_interval_secs,
            idle_timeout_secs: d.idle_timeout_secs,
            max_retries: d.max_retries,
            min_free_disk_bytes: d.min_free_disk_bytes,
            default_download_dir: d.default_download_dir,
            theme: d.theme,
            language: d.language,
            global_speed_limit_bps: d.global_speed_limit_bps,
            network_flags: NetworkFlagsTomlWire::default(),
            behavior_flags: BehaviorFlagsTomlWire::default(),
            monitor_flags: MonitorFlagsTomlWire::default(),
            capture_rules: CaptureRulesTomlWire::default(),
            feature_flags: FeatureFlagsTomlWire::default(),
        }
    }
}

impl From<AppConfigTomlWire> for AppConfig {
    fn from(w: AppConfigTomlWire) -> Self {
        Self {
            schema_version: w.schema_version,
            max_connections_per_download: w.max_connections_per_download,
            auto_scale_connections: w.network_flags.auto_scale_connections,
            enable_http2: w.network_flags.enable_http2,
            max_concurrent_downloads: w.max_concurrent_downloads,
            checkpoint_interval_secs: w.checkpoint_interval_secs,
            idle_timeout_secs: w.idle_timeout_secs,
            max_retries: w.max_retries,
            min_free_disk_bytes: w.min_free_disk_bytes,
            default_download_dir: w.default_download_dir,
            auto_start_handoff: w.behavior_flags.auto_start_handoff,
            warm_instant_webview: w.behavior_flags.warm_instant_webview,
            prevent_sleep_while_active: w.behavior_flags.prevent_sleep_while_active,
            clipboard_monitor_enabled: w.monitor_flags.clipboard_monitor_enabled,
            theme: w.theme,
            language: w.language,
            global_speed_limit_bps: w.global_speed_limit_bps,
            allow_private_network: w.network_flags.allow_private_network,
            pause_on_metered_network: w.monitor_flags.pause_on_metered_network,
            capture_rules: CaptureRulesConfig {
                enabled: w.capture_rules.enabled,
                min_file_size_bytes: w.capture_rules.min_file_size_bytes,
                extensions: w.capture_rules.extensions,
                mime_types: w.capture_rules.mime_types,
                excluded_hosts: w.capture_rules.excluded_hosts,
                capture_in_incognito: w.capture_rules.capture_in_incognito,
            },
            feature_flags: FeatureFlags {
                enable_http3: w.feature_flags.enable_http3,
                enable_ledbat: w.feature_flags.enable_ledbat,
                enable_wasm_plugins: w.feature_flags.extended.enable_wasm_plugins,
                enable_youtube_hybrid: w.feature_flags.extended.enable_youtube_hybrid,
            },
        }
    }
}

/// Mutex-serialized atomic configuration manager implementing [`ConfigPort`] (`C2-058`).
#[derive(Debug, Clone)]
pub struct ConfigManager {
    config_path: PathBuf,
    backup_path: PathBuf,
    sender: Arc<watch::Sender<Arc<AppConfig>>>,
    update_lock: Arc<AsyncMutex<()>>,
    write_epoch: Arc<AtomicU64>,
}

impl ConfigManager {
    /// Loads `config.toml` (recovering automatically from `config.toml.bak` or clean defaults
    /// without overwriting a healthy `.bak`, while failing closed with `VTX-DB-001` if
    /// `schema_version > CURRENT_CONFIG_SCHEMA_VERSION`), persists defaults if absent, and
    /// initializes Hot-Reload (`C2-058`).
    ///
    /// # Errors
    /// Returns `VTX-DB-001` if `schema_version` belongs to a newer Vortex release or if the
    /// parent config directory / file cannot be written.
    pub fn load_or_init(config_path: &Path, trace_id: TraceId) -> AppResult<(Self, bool)> {
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    trace_id,
                    format!("Failed creating config directory: {e}"),
                )
            })?;
        }
        let backup_path = config_path.with_extension("toml.bak");
        let (initial_cfg, recovered_from_backup) =
            load_or_recover_config(config_path, &backup_path, trace_id)?;

        let shared = Arc::new(initial_cfg);
        let (tx, _) = watch::channel(Arc::clone(&shared));
        let mgr = Self {
            config_path: config_path.to_path_buf(),
            backup_path,
            sender: Arc::new(tx),
            update_lock: Arc::new(AsyncMutex::new(())),
            write_epoch: Arc::new(AtomicU64::new(0)),
        };

        if !config_path.exists() || recovered_from_backup {
            // Never overwrite a healthy `.bak` during initial creation or corruption recovery (`INV-CFG-1`).
            mgr.write_atomic_sync(&shared, false, trace_id)?;
        }

        Ok((mgr, recovered_from_backup))
    }

    fn write_atomic_sync(
        &self,
        cfg: &AppConfig,
        rotate_backup: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let body = toml::to_string_pretty(cfg).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed serializing AppConfig to TOML: {e}"),
            )
        })?;
        let mut serialized = String::with_capacity(CONFIG_HEADER_BANNER.len() + body.len());
        serialized.push_str(CONFIG_HEADER_BANNER);
        serialized.push_str(&body);

        let epoch = self.write_epoch.fetch_add(1, Ordering::AcqRel);
        let tmp_path = self.config_path.with_extension(format!("toml.{epoch}.tmp"));
        write_and_sync_file(&tmp_path, serialized.as_bytes(), trace_id)?;

        if rotate_backup && self.config_path.exists() {
            let bak_tmp = self
                .config_path
                .with_extension(format!("toml.bak.{epoch}.tmp"));
            if let Ok(existing_bytes) = fs::read(&self.config_path)
                && write_and_sync_file(&bak_tmp, &existing_bytes, trace_id).is_ok()
                && fs::rename(&bak_tmp, &self.backup_path).is_err()
            {
                let _ = fs::remove_file(&bak_tmp);
            }
        }

        fs::rename(&tmp_path, &self.config_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed atomic rename into config.toml: {e}"),
            )
        })
    }
}

#[async_trait]
impl ConfigPort for ConfigManager {
    fn current(&self) -> Arc<AppConfig> {
        Arc::clone(&self.sender.borrow())
    }

    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.sender.subscribe()
    }

    async fn update(&self, new_config: AppConfig, trace_id: TraceId) -> AppResult<Arc<AppConfig>> {
        new_config.validate(trace_id)?;
        let shared = Arc::new(new_config);

        // Serialize concurrent updates end-to-end so disk state & watch channel never diverge (`C2-058`).
        let _guard = self.update_lock.lock().await;
        let mgr = self.clone();
        let to_write = Arc::clone(&shared);
        tokio::task::spawn_blocking(move || mgr.write_atomic_sync(&to_write, true, trace_id))
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Config atomic write panicked: {e}"),
                )
            })??;
        let _ = self.sender.send_replace(Arc::clone(&shared));
        tracing::info!(%trace_id, "AppConfig updated atomically and hot-reloaded");
        Ok(shared)
    }
}

fn load_or_recover_config(
    config_path: &Path,
    backup_path: &Path,
    trace_id: TraceId,
) -> AppResult<(AppConfig, bool)> {
    if !config_path.exists() {
        return Ok((AppConfig::default(), false));
    }
    match parse_and_validate_file(config_path, trace_id) {
        Ok(cfg) => Ok((cfg, false)),
        Err(ConfigParseFailure::FutureSchema(err)) => Err(err),
        Err(ConfigParseFailure::Corrupt(primary_err)) => {
            tracing::warn!(
                error_code = %ErrorCode::DbCorruptOrIncompatible,
                %trace_id,
                detail = %primary_err,
                "Primary config.toml is corrupt; attempting recovery from config.toml.bak"
            );
            if backup_path.exists()
                && let Ok(bak_cfg) = parse_and_validate_file(backup_path, trace_id)
            {
                return Ok((bak_cfg, true));
            }
            let corrupt_dest = config_path.with_extension(format!("toml.corrupt.{trace_id}"));
            let _ = fs::rename(config_path, &corrupt_dest);
            Ok((AppConfig::default(), true))
        }
    }
}

fn parse_and_validate_file(
    path: &Path,
    trace_id: TraceId,
) -> Result<AppConfig, ConfigParseFailure> {
    let raw = fs::read_to_string(path).map_err(|e| {
        ConfigParseFailure::Corrupt(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed reading config file: {e}"),
        ))
    })?;

    let table: toml::Table = toml::from_str(&raw).map_err(|e| {
        ConfigParseFailure::Corrupt(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Malformed TOML in config file: {e}"),
        ))
    })?;

    if let Some(ver) = table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        && ver > i64::from(CURRENT_CONFIG_SCHEMA_VERSION)
    {
        return Err(ConfigParseFailure::FutureSchema(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!(
                "config.toml schema_version ({ver}) is newer than supported version ({CURRENT_CONFIG_SCHEMA_VERSION}); please update Vortex"
            ),
        )));
    }
    warn_unknown_top_level_keys(&table, trace_id);

    let wire: AppConfigTomlWire = toml::from_str(&raw).map_err(|e| {
        ConfigParseFailure::Corrupt(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Schema mismatch in config file: {e}"),
        ))
    })?;
    let cfg = AppConfig::from(wire);
    cfg.validate(trace_id)
        .map_err(ConfigParseFailure::Corrupt)?;
    Ok(cfg)
}

fn warn_unknown_top_level_keys(table: &toml::map::Map<String, toml::Value>, trace_id: TraceId) {
    let known: BTreeSet<&str> = KNOWN_TOP_LEVEL_CONFIG_KEYS.iter().copied().collect();
    for key in table.keys() {
        if !known.contains(key.as_str()) {
            tracing::warn!(
                %trace_id,
                unknown_key = %key,
                "Ignoring unknown key in config.toml for forward/backward compatibility"
            );
        }
    }
}

fn write_and_sync_file(path: &Path, bytes: &[u8], trace_id: TraceId) -> AppResult<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed opening temporary config file: {e}"),
            )
        })?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(VortexError::coded(
            ErrorCode::DiskInsufficientSpace,
            trace_id,
            format!("Failed writing temporary config file: {e}"),
        ));
    }
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed fsync on temporary config file: {e}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn known_top_level_config_keys_match_serialized_app_config_with_zero_drift() {
        let cfg = AppConfig {
            global_speed_limit_bps: Some(SafeJsUint::saturating_new(1024)),
            ..AppConfig::default()
        };
        let serialized = toml::to_string(&cfg).unwrap();
        let table: toml::Table = toml::from_str(&serialized).unwrap();
        let known: BTreeSet<&str> = KNOWN_TOP_LEVEL_CONFIG_KEYS.iter().copied().collect();
        let actual: BTreeSet<&str> = table.keys().map(String::as_str).collect();

        assert_eq!(
            actual, known,
            "KNOWN_TOP_LEVEL_CONFIG_KEYS drifted from serialized AppConfig keys (W1-R4-04)"
        );
        for key in [
            "auto_scale_connections",
            "enable_http2",
            "allow_private_network",
            "pause_on_metered_network",
        ] {
            assert!(
                known.contains(key),
                "missing key `{key}` in KNOWN_TOP_LEVEL_CONFIG_KEYS"
            );
        }
    }

    #[test]
    fn config_manager_loads_partial_toml_with_synced_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(
            &path,
            "auto_scale_connections = false\nenable_http2 = false\nallow_private_network = true\npause_on_metered_network = false\n",
        )
        .unwrap();

        let (mgr, recovered) = ConfigManager::load_or_init(&path, TraceId::new()).unwrap();
        assert!(!recovered);
        let cfg = mgr.current();
        assert!(!cfg.auto_scale_connections);
        assert!(!cfg.enable_http2);
        assert!(cfg.allow_private_network);
        assert!(!cfg.pause_on_metered_network);
    }
}
