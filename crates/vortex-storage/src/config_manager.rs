//! Atomic `ConfigManager` (`config.toml` -> `tmp -> fsync -> .bak -> rename`) with automatic
//! `.bak` recovery, unknown-field `WARN` tolerance, JSON export/import, and live `watch` Hot-Reload (`P1-T09`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::watch;
use vortex_application::{
    AppConfig, AppResult, CaptureRulesConfig, ConfigPort, FeatureFlags, ThemePreference,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};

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

/// Partial-default TOML wire schema for forward/backward compatibility on disk (`C1-072`),
/// decoupled from strict IPC [`AppConfig`] deserialization.
#[derive(Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
struct FeatureFlagsTomlWire {
    enable_http3: bool,
    enable_ledbat: bool,
    enable_wasm_plugins: bool,
    enable_youtube_hybrid: bool,
}

impl Default for FeatureFlagsTomlWire {
    fn default() -> Self {
        let d = FeatureFlags::default();
        Self {
            enable_http3: d.enable_http3,
            enable_ledbat: d.enable_ledbat,
            enable_wasm_plugins: d.enable_wasm_plugins,
            enable_youtube_hybrid: d.enable_youtube_hybrid,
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
#[allow(clippy::struct_excessive_bools)]
struct AppConfigTomlWire {
    schema_version: u32,
    max_connections_per_download: u8,
    auto_scale_connections: bool,
    enable_http2: bool,
    max_concurrent_downloads: u8,
    checkpoint_interval_secs: SafeJsUint,
    idle_timeout_secs: SafeJsUint,
    max_retries: u32,
    min_free_disk_bytes: SafeJsUint,
    default_download_dir: PathBuf,
    auto_start_handoff: bool,
    warm_instant_webview: bool,
    prevent_sleep_while_active: bool,
    clipboard_monitor_enabled: bool,
    theme: ThemePreference,
    language: String,
    global_speed_limit_bps: Option<SafeJsUint>,
    allow_private_network: bool,
    pause_on_metered_network: bool,
    capture_rules: CaptureRulesTomlWire,
    feature_flags: FeatureFlagsTomlWire,
}

impl Default for AppConfigTomlWire {
    fn default() -> Self {
        let d = AppConfig::default();
        Self {
            schema_version: d.schema_version,
            max_connections_per_download: d.max_connections_per_download,
            auto_scale_connections: d.auto_scale_connections,
            enable_http2: d.enable_http2,
            max_concurrent_downloads: d.max_concurrent_downloads,
            checkpoint_interval_secs: d.checkpoint_interval_secs,
            idle_timeout_secs: d.idle_timeout_secs,
            max_retries: d.max_retries,
            min_free_disk_bytes: d.min_free_disk_bytes,
            default_download_dir: d.default_download_dir,
            auto_start_handoff: d.auto_start_handoff,
            warm_instant_webview: d.warm_instant_webview,
            prevent_sleep_while_active: d.prevent_sleep_while_active,
            clipboard_monitor_enabled: d.clipboard_monitor_enabled,
            theme: d.theme,
            language: d.language,
            global_speed_limit_bps: d.global_speed_limit_bps,
            allow_private_network: d.allow_private_network,
            pause_on_metered_network: d.pause_on_metered_network,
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
            auto_scale_connections: w.auto_scale_connections,
            enable_http2: w.enable_http2,
            max_concurrent_downloads: w.max_concurrent_downloads,
            checkpoint_interval_secs: w.checkpoint_interval_secs,
            idle_timeout_secs: w.idle_timeout_secs,
            max_retries: w.max_retries,
            min_free_disk_bytes: w.min_free_disk_bytes,
            default_download_dir: w.default_download_dir,
            auto_start_handoff: w.auto_start_handoff,
            warm_instant_webview: w.warm_instant_webview,
            prevent_sleep_while_active: w.prevent_sleep_while_active,
            clipboard_monitor_enabled: w.clipboard_monitor_enabled,
            theme: w.theme,
            language: w.language,
            global_speed_limit_bps: w.global_speed_limit_bps,
            allow_private_network: w.allow_private_network,
            pause_on_metered_network: w.pause_on_metered_network,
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
                enable_wasm_plugins: w.feature_flags.enable_wasm_plugins,
                enable_youtube_hybrid: w.feature_flags.enable_youtube_hybrid,
            },
        }
    }
}

/// Atomic configuration manager implementing [`ConfigPort`].
#[derive(Debug, Clone)]
pub struct ConfigManager {
    config_path: PathBuf,
    backup_path: PathBuf,
    sender: Arc<watch::Sender<Arc<AppConfig>>>,
}

impl ConfigManager {
    /// Loads `config.toml` (recovering automatically from `config.toml.bak` or clean defaults if
    /// missing/corrupted, per `ADR-017` & `§24.2`), persists defaults if absent, and initializes Hot-Reload.
    ///
    /// # Errors
    /// Returns `VTX-DB-001` only if the parent config directory cannot be created.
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
        let mut recovered_from_backup = false;

        let initial_cfg = if config_path.exists() {
            match Self::parse_and_validate_file(config_path, trace_id) {
                Ok(cfg) => cfg,
                Err(primary_err) => {
                    tracing::warn!(
                        error_code = %ErrorCode::DbCorruptOrIncompatible,
                        %trace_id,
                        detail = %primary_err,
                        "Primary config.toml is corrupt; attempting recovery from config.toml.bak"
                    );
                    recovered_from_backup = true;
                    if backup_path.exists()
                        && let Ok(bak_cfg) = Self::parse_and_validate_file(&backup_path, trace_id)
                    {
                        bak_cfg
                    } else {
                        AppConfig::default()
                    }
                }
            }
        } else {
            AppConfig::default()
        };

        let shared = Arc::new(initial_cfg);
        let (tx, _) = watch::channel(Arc::clone(&shared));
        let mgr = Self {
            config_path: config_path.to_path_buf(),
            backup_path,
            sender: Arc::new(tx),
        };

        if !config_path.exists() || recovered_from_backup {
            mgr.write_atomic_sync(&shared, trace_id)?;
        }

        Ok((mgr, recovered_from_backup))
    }

    /// Exports sanitized JSON configuration string (contains zero secrets by design — `§24.4`).
    ///
    /// # Errors
    /// Returns `VTX-DB-001` on JSON serialization error.
    pub fn export_clean_json(&self, trace_id: TraceId) -> AppResult<String> {
        let snap = self.current();
        serde_json::to_string_pretty(&*snap).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed exporting config JSON: {e}"),
            )
        })
    }

    /// Validates, atomically saves, and hot-reloads an imported JSON configuration.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if JSON is malformed or violates bounds.
    pub async fn import_clean_json(
        &self,
        json_text: &str,
        trace_id: TraceId,
    ) -> AppResult<Arc<AppConfig>> {
        let parsed: AppConfig = serde_json::from_str(json_text).map_err(|e| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Invalid config JSON: {e}"),
            )
        })?;
        self.update(parsed, trace_id).await
    }

    fn parse_and_validate_file(path: &Path, trace_id: TraceId) -> AppResult<AppConfig> {
        let raw = fs::read_to_string(path).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed reading {}: {e}", path.display()),
            )
        })?;

        // Warn on unknown keys without failing startup (`§30.4`)
        let value: toml::Value = raw.parse().map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Malformed TOML in {}: {e}", path.display()),
            )
        })?;
        if let Some(table) = value.as_table() {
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

        let wire: AppConfigTomlWire = toml::from_str(&raw).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Schema mismatch in {}: {e}", path.display()),
            )
        })?;
        let cfg = AppConfig::from(wire);
        cfg.validate(trace_id)?;
        Ok(cfg)
    }

    fn write_atomic_sync(&self, cfg: &AppConfig, trace_id: TraceId) -> AppResult<()> {
        let serialized = toml::to_string_pretty(cfg).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed serializing AppConfig to TOML: {e}"),
            )
        })?;

        let tmp_path = self.config_path.with_extension("toml.tmp");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| {
                    VortexError::coded(
                        ErrorCode::DiskPermissionDenied,
                        trace_id,
                        format!("Failed opening config.toml.tmp: {e}"),
                    )
                })?;
            file.write_all(serialized.as_bytes()).map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace_id,
                    format!("Failed writing config.toml.tmp: {e}"),
                )
            })?;
            file.sync_all().map_err(|e| {
                VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    trace_id,
                    format!("Failed fsync on config.toml.tmp: {e}"),
                )
            })?;
        }

        if self.config_path.exists() {
            let _ = fs::copy(&self.config_path, &self.backup_path);
        }

        fs::rename(&tmp_path, &self.config_path).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed atomic rename config.toml.tmp -> config.toml: {e}"),
            )
        })?;

        Ok(())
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
        let mgr = self.clone();
        let to_write = Arc::clone(&shared);
        tokio::task::spawn_blocking(move || mgr.write_atomic_sync(&to_write, trace_id))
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
        let value: toml::Value = serialized.parse().unwrap();
        let table = value.as_table().unwrap();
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
