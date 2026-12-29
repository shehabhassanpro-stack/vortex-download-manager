//! Typed application configuration (`AppConfig`), `CaptureRulesConfig`, and local `FeatureFlags`
//! (`P1-T06` / `P1-T09` / `C1-072` / `C1-073` / `Vortex-Architecture-Design.md` §24.4 & §30.2).

use std::path::{Component, Path, PathBuf, Prefix};

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};

use crate::AppResult;

/// Current configuration schema version (`config.toml`).
pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default safety reserve on target volumes (`256 MiB` — `§23.4` & `§30.2`).
pub(crate) const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 256 * 1024 * 1024;

/// Default minimum browser-captured file size (`1 MiB` — `§30.2`).
pub(crate) const DEFAULT_MIN_CAPTURE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted `capture_rules.min_file_size_bytes` (`10 GiB` — `C1-072`).
pub(crate) const MAX_CAPTURE_MIN_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Maximum entries permitted in `capture_rules.extensions` (`C1-072`).
pub(crate) const MAX_CAPTURE_EXTENSIONS: usize = 256;

/// Maximum entries permitted in `capture_rules.mime_types` (`C1-072`).
pub(crate) const MAX_CAPTURE_MIME_TYPES: usize = 256;

/// Maximum entries permitted in `capture_rules.excluded_hosts` (`C1-072`).
pub(crate) const MAX_CAPTURE_EXCLUDED_HOSTS: usize = 512;

/// Minimum required free disk reserve (`64 MiB`).
const MIN_FREE_DISK_RESERVE_BYTES: u64 = 64 * 1024 * 1024;

/// UI color theme preference.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    /// Follow OS light/dark mode.
    #[default]
    System,
    /// Calm OKLCH Light mode.
    Light,
    /// Calm OKLCH Dark mode.
    Dark,
}

/// Local feature flags for Trunk-Based Development & kill-switches (`§24.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Frozen flat boolean tauri-specta wire contract in apps/desktop/ui/src/bindings/generated.ts"
)]
pub struct FeatureFlags {
    /// Reserved kill-switch; read by `feature_enabled()` (experimental HTTP/3 QUIC — Phase 3).
    pub enable_http3: bool,
    /// Reserved kill-switch; read by `feature_enabled()` (polite `LEDBAT++` mode — Phase 4).
    pub enable_ledbat: bool,
    /// Reserved kill-switch; read by `feature_enabled()` (WASM plugin sandbox — Phase 3).
    pub enable_wasm_plugins: bool,
    /// Kill-switch enabling the YouTube/HLS/DASH hybrid media pipeline (default `true`).
    pub enable_youtube_hybrid: bool,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        Self {
            enable_http3: false,
            enable_ledbat: false,
            enable_wasm_plugins: false,
            enable_youtube_hybrid: true,
        }
    }
}

impl FeatureFlags {
    /// Evaluates a named kill-switch flag (`C1-072`).
    #[must_use]
    pub fn feature_enabled(&self, flag_name: &str) -> bool {
        match flag_name {
            "enable_http3" => self.enable_http3,
            "enable_ledbat" => self.enable_ledbat,
            "enable_wasm_plugins" => self.enable_wasm_plugins,
            "enable_youtube_hybrid" => self.enable_youtube_hybrid,
            _ => false,
        }
    }
}

/// Browser extension capture rules pushed via `HelloAck` and `SettingsChanged` (`Protocol-Spec.md` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct CaptureRulesConfig {
    /// Master toggle for automatic browser download interception.
    pub enabled: bool,
    /// Minimum file size in bytes before capturing (`1..=10 GiB`, `1 MiB` default).
    pub min_file_size_bytes: SafeJsUint,
    /// Lowercase file extensions automatically captured (`<= 256` entries).
    pub extensions: Vec<String>,
    /// MIME types automatically captured (`<= 256` entries).
    pub mime_types: Vec<String>,
    /// Excluded host patterns (`<= 512` entries, e.g., `"localhost"`, `"*.internal.corp"`).
    pub excluded_hosts: Vec<String>,
    /// Capture downloads started in Incognito/Private windows (`false` by default for privacy).
    pub capture_in_incognito: bool,
}

#[derive(Deserialize)]
struct CaptureRulesWire {
    enabled: bool,
    min_file_size_bytes: SafeJsUint,
    extensions: Vec<String>,
    mime_types: Vec<String>,
    excluded_hosts: Vec<String>,
    capture_in_incognito: bool,
}

impl<'de> Deserialize<'de> for CaptureRulesConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CaptureRulesWire::deserialize(deserializer)?;
        let rules = Self {
            enabled: wire.enabled,
            min_file_size_bytes: wire.min_file_size_bytes,
            extensions: wire.extensions,
            mime_types: wire.mime_types,
            excluded_hosts: wire.excluded_hosts,
            capture_in_incognito: wire.capture_in_incognito,
        };
        rules.validate(TraceId::new()).map_err(de::Error::custom)?;
        Ok(rules)
    }
}

impl Default for CaptureRulesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_file_size_bytes: SafeJsUint::saturating_new(DEFAULT_MIN_CAPTURE_BYTES),
            extensions: [
                "zip", "rar", "7z", "iso", "img", "tar", "gz", "xz", "zst", "exe", "msi", "msix",
                "apk", "dmg", "pkg", "deb", "rpm", "mp4", "mkv", "webm", "avi", "mov", "mp3",
                "m4a", "flac", "wav", "opus", "pdf", "epub", "bin",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            mime_types: [
                "application/zip",
                "application/x-7z-compressed",
                "application/vnd.rar",
                "application/x-iso9660-image",
                "application/x-msdownload",
                "application/x-msi",
                "application/octet-stream",
                "application/pdf",
                "video/mp4",
                "video/x-matroska",
                "audio/mpeg",
                "audio/flac",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            excluded_hosts: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
            capture_in_incognito: false,
        }
    }
}

impl CaptureRulesConfig {
    /// Validates capture rule bounds, list ceilings, control characters, and wildcards (`C1-072`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` carrying caller `trace_id` on any invalid capture rule.
    pub fn validate(&self, trace_id: TraceId) -> AppResult<()> {
        let min_bytes = self.min_file_size_bytes.get();
        if !(1..=MAX_CAPTURE_MIN_FILE_SIZE_BYTES).contains(&min_bytes) {
            return Err(sec_err(
                trace_id,
                format!(
                    "capture_rules.min_file_size_bytes must be in 1..={MAX_CAPTURE_MIN_FILE_SIZE_BYTES} (got {min_bytes})"
                ),
            ));
        }
        validate_rule_list(
            &self.extensions,
            MAX_CAPTURE_EXTENSIONS,
            "extensions",
            true,
            trace_id,
        )?;
        validate_rule_list(
            &self.mime_types,
            MAX_CAPTURE_MIME_TYPES,
            "mime_types",
            false,
            trace_id,
        )?;
        validate_rule_list(
            &self.excluded_hosts,
            MAX_CAPTURE_EXCLUDED_HOSTS,
            "excluded_hosts",
            false,
            trace_id,
        )?;
        Ok(())
    }
}

/// Root strongly-typed configuration persisted atomically in `config.toml` (`§24.4` & `§30.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Frozen flat boolean tauri-specta wire contract in apps/desktop/ui/src/bindings/generated.ts"
)]
pub struct AppConfig {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Maximum concurrent connections per download (`1..=32`, default `8`; auto-scales up to `32` when enabled).
    pub max_connections_per_download: u8,
    /// Enable BBR/Gradient2 dynamic connection auto-scaling up to `32` on uncapped hosts (`P1.7-T07`).
    pub auto_scale_connections: bool,
    /// Enable High-BDP `HTTP/2` (`ALPN: ["h2", "http/1.1"]`) with automatic `HTTP/1.1` fallback (`P1.7-T04`).
    pub enable_http2: bool,
    /// Maximum simultaneous downloads in the main queue (`1..=16`, default `3`).
    pub max_concurrent_downloads: u8,
    /// Durable disk checkpoint interval in seconds (`5..=120`, default `20`).
    pub checkpoint_interval_secs: SafeJsUint,
    /// Stall watchdog idle socket timeout in seconds (`5..=300`, default `30`).
    pub idle_timeout_secs: SafeJsUint,
    /// Maximum transient retry attempts (`0..=50`, default `10`).
    pub max_retries: u32,
    /// Minimum free disk space reserve before auto-pausing (`>= 64 MiB`, default `256 MiB`).
    pub min_free_disk_bytes: SafeJsUint,
    /// Root destination directory for categorized downloads (strictly absolute, non-UNC, no `..`).
    pub default_download_dir: PathBuf,
    /// Start browser-handed-off downloads immediately without showing the Add Dialog.
    pub auto_start_handoff: bool,
    /// Keep a warm hidden `WebView2` instance on high-RAM machines (`false` by default so Idle < 45 MB).
    pub warm_instant_webview: bool,
    /// Call `SetThreadExecutionState` while active downloads are running.
    pub prevent_sleep_while_active: bool,
    /// Enable password-manager-safe clipboard URL detection.
    pub clipboard_monitor_enabled: bool,
    /// Active UI theme.
    pub theme: ThemePreference,
    /// UI language (`"en"` or `"ar"`, default `"en"`).
    pub language: String,
    /// Optional global bandwidth cap in bytes/sec (`None` = unlimited; `Some(0)` forbidden).
    pub global_speed_limit_bps: Option<SafeJsUint>,
    /// Allow direct downloads from private/loopback networks (`false` by default for `TH-26` SSRF defense;
    /// advanced users downloading from a local NAS or test harness may explicitly enable it).
    pub allow_private_network: bool,
    /// Automatically pause active/scheduled downloads on Windows Metered Connections and resume when unmetered (`SADD §8.10`).
    pub pause_on_metered_network: bool,
    /// Browser extension capture rules.
    pub capture_rules: CaptureRulesConfig,
    /// Local feature flags.
    pub feature_flags: FeatureFlags,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct WireBool(bool);

#[derive(Deserialize)]
struct AppConfigWire {
    schema_version: u32,
    max_connections_per_download: u8,
    auto_scale_connections: WireBool,
    enable_http2: WireBool,
    max_concurrent_downloads: u8,
    checkpoint_interval_secs: SafeJsUint,
    idle_timeout_secs: SafeJsUint,
    max_retries: u32,
    min_free_disk_bytes: SafeJsUint,
    default_download_dir: PathBuf,
    auto_start_handoff: WireBool,
    warm_instant_webview: WireBool,
    prevent_sleep_while_active: WireBool,
    clipboard_monitor_enabled: WireBool,
    theme: ThemePreference,
    language: String,
    global_speed_limit_bps: Option<SafeJsUint>,
    allow_private_network: WireBool,
    pause_on_metered_network: WireBool,
    capture_rules: CaptureRulesConfig,
    feature_flags: FeatureFlags,
}

impl TryFrom<AppConfigWire> for AppConfig {
    type Error = VortexError;

    fn try_from(wire: AppConfigWire) -> Result<Self, Self::Error> {
        let cfg = Self {
            schema_version: wire.schema_version,
            max_connections_per_download: wire.max_connections_per_download,
            auto_scale_connections: wire.auto_scale_connections.0,
            enable_http2: wire.enable_http2.0,
            max_concurrent_downloads: wire.max_concurrent_downloads,
            checkpoint_interval_secs: wire.checkpoint_interval_secs,
            idle_timeout_secs: wire.idle_timeout_secs,
            max_retries: wire.max_retries,
            min_free_disk_bytes: wire.min_free_disk_bytes,
            default_download_dir: wire.default_download_dir,
            auto_start_handoff: wire.auto_start_handoff.0,
            warm_instant_webview: wire.warm_instant_webview.0,
            prevent_sleep_while_active: wire.prevent_sleep_while_active.0,
            clipboard_monitor_enabled: wire.clipboard_monitor_enabled.0,
            theme: wire.theme,
            language: wire.language,
            global_speed_limit_bps: wire.global_speed_limit_bps,
            allow_private_network: wire.allow_private_network.0,
            pause_on_metered_network: wire.pause_on_metered_network.0,
            capture_rules: wire.capture_rules,
            feature_flags: wire.feature_flags,
        };
        cfg.validate(TraceId::new())?;
        Ok(cfg)
    }
}

impl<'de> Deserialize<'de> for AppConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = AppConfigWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(de::Error::custom)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        let default_dir = resolve_default_download_dir();

        Self {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            max_connections_per_download: 8,
            auto_scale_connections: true,
            enable_http2: true,
            max_concurrent_downloads: 3,
            checkpoint_interval_secs: SafeJsUint::from(20_u32),
            idle_timeout_secs: SafeJsUint::from(30_u32),
            max_retries: 10,
            min_free_disk_bytes: SafeJsUint::saturating_new(DEFAULT_MIN_FREE_DISK_BYTES),
            default_download_dir: default_dir,
            auto_start_handoff: false,
            warm_instant_webview: false,
            prevent_sleep_while_active: true,
            clipboard_monitor_enabled: true,
            theme: ThemePreference::System,
            language: "en".to_owned(),
            global_speed_limit_bps: None,
            allow_private_network: false,
            pause_on_metered_network: false,
            capture_rules: CaptureRulesConfig::default(),
            feature_flags: FeatureFlags::default(),
        }
    }
}

impl AppConfig {
    /// Enforces all numeric, schema, path, and capture-rule bounds on `AppConfig` (`C1-072`),
    /// propagating caller `trace_id` into every returned [`VortexError`].
    ///
    /// # Errors
    /// Returns `VTX-DB-001` on unsupported `schema_version` or `VTX-SEC-001` on any out-of-bounds
    /// numeric, path, language, or capture-rule invariant.
    pub fn validate(&self, trace_id: TraceId) -> AppResult<()> {
        if self.schema_version != CURRENT_CONFIG_SCHEMA_VERSION {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!(
                    "Unsupported config schema_version {} (expected {CURRENT_CONFIG_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        self.validate_numeric_bounds(trace_id)?;
        validate_download_dir(&self.default_download_dir, trace_id)?;
        if !matches!(self.language.as_str(), "ar" | "en") {
            return Err(sec_err(
                trace_id,
                format!("Unsupported UI language `{}`", self.language),
            ));
        }
        if self.global_speed_limit_bps.is_some_and(|v| v.get() == 0) {
            return Err(sec_err(
                trace_id,
                "global_speed_limit_bps must be None (unlimited) or >= 1 byte/sec",
            ));
        }
        self.capture_rules.validate(trace_id)
    }

    fn validate_numeric_bounds(&self, trace_id: TraceId) -> AppResult<()> {
        if !(1..=32).contains(&self.max_connections_per_download) {
            return Err(sec_err(
                trace_id,
                format!(
                    "max_connections_per_download must be in 1..=32 (got {})",
                    self.max_connections_per_download
                ),
            ));
        }
        if !(1..=16).contains(&self.max_concurrent_downloads) {
            return Err(sec_err(
                trace_id,
                format!(
                    "max_concurrent_downloads must be in 1..=16 (got {})",
                    self.max_concurrent_downloads
                ),
            ));
        }
        if !(5..=120).contains(&self.checkpoint_interval_secs.get()) {
            return Err(sec_err(
                trace_id,
                format!(
                    "checkpoint_interval_secs must be in 5..=120 (got {})",
                    self.checkpoint_interval_secs
                ),
            ));
        }
        if !(5..=300).contains(&self.idle_timeout_secs.get()) {
            return Err(sec_err(
                trace_id,
                format!(
                    "idle_timeout_secs must be in 5..=300 (got {})",
                    self.idle_timeout_secs
                ),
            ));
        }
        if self.max_retries > 50 {
            return Err(sec_err(trace_id, "max_retries must be <= 50"));
        }
        if self.min_free_disk_bytes.get() < MIN_FREE_DISK_RESERVE_BYTES {
            return Err(sec_err(trace_id, "min_free_disk_bytes must be >= 64 MiB"));
        }
        Ok(())
    }
}

fn resolve_default_download_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|home| PathBuf::from(home).join("Downloads"))
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("LOCALAPPDATA")
                .map(|local| PathBuf::from(local).join("Vortex").join("Downloads"))
                .filter(|p| p.is_absolute())
        })
        .unwrap_or_else(|| std::env::temp_dir().join("VortexDownloads"))
}

pub(crate) fn validate_download_dir(dir: &Path, trace_id: TraceId) -> AppResult<()> {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(sec_err(trace_id, "default_download_dir must not be empty"));
    }
    if raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(sec_err(
            trace_id,
            "default_download_dir contains forbidden ASCII control characters",
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(sec_err(
            trace_id,
            "default_download_dir forbids UNC and Win32 device prefixes",
        ));
    }
    if !dir.is_absolute() {
        return Err(sec_err(
            trace_id,
            "default_download_dir must be an absolute path",
        ));
    }
    for comp in dir.components() {
        match comp {
            Component::ParentDir => {
                return Err(sec_err(
                    trace_id,
                    "default_download_dir must not contain parent directory (`..`) traversal",
                ));
            }
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) => {}
                Prefix::UNC(..)
                | Prefix::VerbatimUNC(..)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_)
                | Prefix::VerbatimDisk(_) => {
                    return Err(sec_err(
                        trace_id,
                        "default_download_dir forbids UNC, verbatim, and Win32 device prefixes",
                    ));
                }
            },
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn validate_rule_list(
    entries: &[String],
    max_len: usize,
    field: &'static str,
    is_extension: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    if entries.len() > max_len {
        return Err(sec_err(
            trace_id,
            format!(
                "capture_rules.{field} exceeds maximum length {max_len} (got {})",
                entries.len()
            ),
        ));
    }
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() || entry.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(sec_err(
                trace_id,
                format!("capture_rules.{field} contains empty or control-character entry"),
            ));
        }
        if matches!(trimmed, "*" | "." | "*.") {
            return Err(sec_err(
                trace_id,
                format!("capture_rules.{field} rejects bare wildcard/dot entry `{trimmed}`"),
            ));
        }
        if is_extension
            && trimmed
                .chars()
                .any(|c| c == '*' || c == '/' || c == '\\' || c.is_whitespace())
        {
            return Err(sec_err(
                trace_id,
                format!(
                    "capture_rules.extensions contains invalid wildcard/path entry `{trimmed}`"
                ),
            ));
        }
    }
    Ok(())
}

fn sec_err(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, detail)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn feature_flags_and_download_dir_validation_enforce_bounds() {
        let flags = FeatureFlags::default();
        assert!(flags.feature_enabled("enable_youtube_hybrid"));
        assert!(!flags.feature_enabled("enable_http3"));
        assert!(!flags.feature_enabled("unknown_flag"));

        let tid = TraceId::new();
        for bad in [
            "",
            "relative/path",
            r"\\attacker\share\dl",
            "//attacker/share/dl",
            "C:/Downloads/../Windows",
            "C:/Downloads\nEvil",
        ] {
            assert_eq!(
                validate_download_dir(Path::new(bad), tid)
                    .unwrap_err()
                    .code(),
                ErrorCode::SecPolicyViolation,
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn capture_rules_and_app_config_validate_reject_wildcards_and_zero_caps() {
        let tid = TraceId::new();
        let mut rules = CaptureRulesConfig::default();
        rules.validate(tid).unwrap();

        rules.extensions.push("*".to_owned());
        assert_eq!(
            rules.validate(tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        let cfg_zero_cap = AppConfig {
            global_speed_limit_bps: Some(SafeJsUint::from(0_u32)),
            ..AppConfig::default()
        };
        assert_eq!(
            cfg_zero_cap.validate(tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
        let cfg_bad_ver = AppConfig {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION + 1,
            ..AppConfig::default()
        };
        assert_eq!(
            cfg_bad_ver.validate(tid).unwrap_err().code(),
            ErrorCode::DbCorruptOrIncompatible
        );
    }
}
