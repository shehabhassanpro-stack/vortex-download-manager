//! Self-Health Check & Hardened Zero-Leakage `.zip` [`DiagnosticBundleBuilder`] (`P1-T23`, `C3-076`, `C3-078`).
//!
//! Pure safe Rust (`0` `unsafe`):
//! - Streams bounded `<= 1,000`-line / `<= 2 MiB` log tails on `spawn_blocking` via `TH-29`
//!   handle-verified opens (rejecting symlinks/junctions).
//! - Scrubs JSON-escaped user paths (`C:\\Users\\...`), signed query parameters, Bearer/Cookie
//!   headers, and `recent_logs` `target`/`trace_id`.
//! - Enforces fail-closed [`assert_entry_zero_leakage`] (`contains_residual_unredacted_secret` +
//!   residual user-profile path check) before PKZIP serialization.
//! - Freezes the previewed snapshot (`60s` monotonic TTL) so `export_bundle` writes the exact
//!   bytes reviewed by the user, while blocking UNC/device/non-`.zip`/protected/reparse targets.
//! - Delegates `is_debug_mode_active()` live to `ObservabilityHandle` (`C3-078` / `W3-T11`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use vortex_application::{
    AppResult, ConfigPort, DatabaseHealthPort, DiagnosticBundleReportDto, DiagnosticFilePreviewDto,
    DiagnosticsPort, DownloadRepository, HealthStatusDto, LogEntryDto, PlatformIntegration,
    VolumeSpaceLedger,
};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::{
    DEFAULT_DEBUG_MODE_DURATION, FlightRecorder, MetricsSnapshot, ObservabilityHandle,
    contains_residual_unredacted_secret, redact_sensitive_text, sanitize_path_for_export,
};

use crate::diagnostics_io::{
    MAX_LOG_TAIL_BYTES, MAX_LOG_TAIL_LINES, atomic_write_verified_zip, read_verified_tail_lines,
    validate_export_destination,
};
use crate::diagnostics_zip::{PreparedArchiveEntry, build_pkzip_archive};

pub use crate::diagnostics_io::{
    MAX_LOG_TAIL_BYTES as DIAGNOSTIC_LOG_TAIL_MAX_BYTES,
    MAX_LOG_TAIL_LINES as DIAGNOSTIC_LOG_TAIL_MAX_LINES,
};
pub use crate::diagnostics_zip::{
    MAX_DIAGNOSTIC_ARCHIVE_ENTRIES, MAX_DIAGNOSTIC_ARCHIVE_UNCOMPRESSED_BYTES, crc32_ieee,
};

/// Monotonic TTL for a frozen diagnostic bundle preview snapshot (`60s` — `C3-076`).
pub const DIAGNOSTIC_PREVIEW_TTL_NS: u64 = 60_000_000_000;

/// Opaque token identifying a frozen preview snapshot returned by [`DiagnosticBundleBuilder::preview_bundle_with_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticPreviewToken(String);

impl DiagnosticPreviewToken {
    /// Constructs a [`DiagnosticPreviewToken`] from a wire/IPC token string (`C4-006`).
    #[must_use]
    pub const fn from_raw(token: String) -> Self {
        Self(token)
    }

    /// Returns the opaque preview token identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Serialize)]
struct SanitizedSystemInfo {
    app_version: &'static str,
    os: &'static str,
    arch: &'static str,
    cpu_parallelism: usize,
    db_quick_check_ok: bool,
    pipe_listener_ok: bool,
    free_disk_bytes: u64,
    quarantined_records: u64,
    generated_at_unix_ms: i64,
    browsers: Vec<vortex_application::BrowserIntegrationStatusDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics_snapshot: Option<MetricsSnapshot>,
}

#[derive(Debug, Serialize)]
struct SanitizedDownloadDiagnosticRow {
    id: String,
    state: String,
    total_size: Option<u64>,
    downloaded_bytes: u64,
    supports_range: bool,
    redacted_url: String,
    category: String,
}

#[derive(Clone)]
struct CachedDiagnosticPreview {
    token: String,
    created_monotonic_ns: u64,
    files: Vec<DiagnosticFilePreviewDto>,
    zip_bytes: Vec<u8>,
}

/// System Self-Health & Sanitized `.zip` Diagnostic Bundle service (`P1-T23`, `C3-076`, `C3-078`).
pub struct DiagnosticBundleBuilder {
    config_port: Arc<dyn ConfigPort>,
    download_repo: Arc<dyn DownloadRepository>,
    db_health: Arc<dyn DatabaseHealthPort>,
    space_ledger: Arc<dyn VolumeSpaceLedger>,
    platform: Arc<dyn PlatformIntegration>,
    flight_recorder: FlightRecorder,
    observability: Option<Arc<ObservabilityHandle>>,
    log_dir: PathBuf,
    protected_dirs: Vec<PathBuf>,
    pipe_active_flag: Arc<AtomicBool>,
    debug_fallback_flag: AtomicBool,
    cached_preview: Mutex<Option<CachedDiagnosticPreview>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DiagnosticBundleBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnosticBundleBuilder")
            .field("log_dir", &self.log_dir)
            .finish_non_exhaustive()
    }
}

impl DiagnosticBundleBuilder {
    /// Constructs a new [`DiagnosticBundleBuilder`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config_port: Arc<dyn ConfigPort>,
        download_repo: Arc<dyn DownloadRepository>,
        db_health: Arc<dyn DatabaseHealthPort>,
        space_ledger: Arc<dyn VolumeSpaceLedger>,
        platform: Arc<dyn PlatformIntegration>,
        flight_recorder: FlightRecorder,
        observability: Option<Arc<ObservabilityHandle>>,
        log_dir: PathBuf,
        pipe_active_flag: Arc<AtomicBool>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let protected_dirs = vec![log_dir.clone()];
        Self {
            config_port,
            download_repo,
            db_health,
            space_ledger,
            platform,
            flight_recorder,
            observability,
            log_dir,
            protected_dirs,
            pipe_active_flag,
            debug_fallback_flag: AtomicBool::new(false),
            cached_preview: Mutex::new(None),
            clock,
        }
    }

    /// Registers an additional protected runtime directory where diagnostic ZIP exports are blocked.
    #[must_use]
    pub fn with_protected_dir(mut self, dir: PathBuf) -> Self {
        self.protected_dirs.push(dir);
        self
    }

    /// Enables/disables debug mode with an explicit duration (enabling deterministic `W3-T11` tests).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if reloading the tracing filter fails.
    pub fn set_debug_mode_with_duration(
        &self,
        enabled: bool,
        duration: Duration,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        if let Some(obs) = &self.observability {
            if enabled {
                obs.enable_debug_mode(duration).map_err(|e| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Failed enabling DEBUG mode: {e}"),
                    )
                })?;
            } else {
                obs.set_filter("info").map_err(|e| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Failed reverting log level to INFO: {e}"),
                    )
                })?;
            }
            return Ok(obs.is_debug_mode_active());
        }
        self.debug_fallback_flag.store(enabled, Ordering::Release);
        Ok(enabled)
    }

    /// Builds and freezes a preview snapshot, returning both the DTO and its explicit [`DiagnosticPreviewToken`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on any residual secret leak or `TH-29` violation.
    pub async fn preview_bundle_with_token(
        &self,
        trace_id: TraceId,
    ) -> AppResult<(DiagnosticBundleReportDto, DiagnosticPreviewToken)> {
        let snapshot = self.build_frozen_snapshot(trace_id).await?;
        let token = DiagnosticPreviewToken(snapshot.token.clone());
        let report = DiagnosticBundleReportDto {
            bundle_path: format!("vortex-diagnostics-{}.zip", self.clock.now_unix_ms()),
            files: snapshot.files.clone(),
            total_zip_bytes: SafeJsUint::saturating_new(snapshot.zip_bytes.len() as u64),
        };
        self.store_cached_preview(snapshot);
        Ok((report, token))
    }

    /// Exports strictly the frozen snapshot matching `token` (failing closed if expired or mismatched).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `dest_zip_path` violates safety policy or `token` is stale/mismatched.
    pub async fn export_bundle_with_token(
        &self,
        token: &DiagnosticPreviewToken,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        self.validate_destination_async(dest_zip_path, trace_id)
            .await?;
        let snapshot = self
            .take_valid_cached_preview(Some(token.as_str()))
            .ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Diagnostic preview token is missing, mismatched, or expired (> 60s TTL)",
                )
            })?;
        self.write_snapshot_to_disk(snapshot, dest_zip_path, trace_id)
            .await
    }

    async fn validate_destination_async(
        &self,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let dest = dest_zip_path.to_path_buf();
        let protected = self.protected_dirs.clone();
        tokio::task::spawn_blocking(move || {
            validate_export_destination(&dest, &protected, trace_id)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Diagnostic destination validation panicked: {join_err}"),
            )
        })?
    }

    async fn build_frozen_snapshot(&self, trace_id: TraceId) -> AppResult<CachedDiagnosticPreview> {
        let entries = self.collect_sanitized_entries(trace_id).await?;
        let zip_bytes = build_pkzip_archive(&entries, trace_id)?;
        let files = entries
            .into_iter()
            .map(|e| DiagnosticFilePreviewDto {
                name: e.name,
                size_bytes: SafeJsUint::saturating_new(e.uncompressed.len() as u64),
                preview_excerpt: e.preview_excerpt,
            })
            .collect();
        Ok(CachedDiagnosticPreview {
            token: TraceId::new().to_string(),
            created_monotonic_ns: self.clock.monotonic_ns(),
            files,
            zip_bytes,
        })
    }

    fn store_cached_preview(&self, snapshot: CachedDiagnosticPreview) {
        let mut guard = self
            .cached_preview
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(snapshot);
    }

    fn take_valid_cached_preview(
        &self,
        expected_token: Option<&str>,
    ) -> Option<CachedDiagnosticPreview> {
        let now_ns = self.clock.monotonic_ns();
        let mut guard = self
            .cached_preview
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.as_ref()?;
        if now_ns.saturating_sub(entry.created_monotonic_ns) > DIAGNOSTIC_PREVIEW_TTL_NS {
            *guard = None;
            return None;
        }
        if let Some(tok) = expected_token
            && entry.token != tok
        {
            return None;
        }
        guard.take()
    }

    async fn write_snapshot_to_disk(
        &self,
        snapshot: CachedDiagnosticPreview,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        let dest = dest_zip_path.to_path_buf();
        let protected = self.protected_dirs.clone();
        let zip_bytes = snapshot.zip_bytes;
        let total_zip_bytes = SafeJsUint::saturating_new(zip_bytes.len() as u64);

        tokio::task::spawn_blocking(move || {
            atomic_write_verified_zip(&dest, &zip_bytes, &protected, trace_id)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Diagnostic export blocking write task panicked: {join_err}"),
            )
        })??;

        Ok(DiagnosticBundleReportDto {
            bundle_path: sanitize_path_for_export(&dest_zip_path.display().to_string(), None),
            files: snapshot.files,
            total_zip_bytes,
        })
    }

    fn build_system_info_json(&self, health: HealthStatusDto) -> String {
        let sys_info = SanitizedSystemInfo {
            app_version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            cpu_parallelism: std::thread::available_parallelism().map_or(1, usize::from),
            db_quick_check_ok: health.db_ok,
            pipe_listener_ok: health.pipe_ok,
            free_disk_bytes: health.free_disk_bytes.get(),
            quarantined_records: health.quarantined_records.get(),
            generated_at_unix_ms: self.clock.now_unix_ms(),
            browsers: health.browsers,
            metrics_snapshot: self
                .observability
                .as_ref()
                .map(|obs| obs.metrics().snapshot()),
        };
        scrub_for_export(
            &serde_json::to_string_pretty(&sys_info).unwrap_or_else(|_| "{}".to_owned()),
        )
    }

    fn build_config_and_flight_entries(
        &self,
        sys_json: &str,
        dl_json: &str,
        trace_id: TraceId,
    ) -> AppResult<Vec<PreparedArchiveEntry>> {
        let cfg = self.config_port.current();
        let mut clean_cfg = (*cfg).clone();
        clean_cfg.default_download_dir = PathBuf::from(sanitize_path_for_export(
            &clean_cfg.default_download_dir.display().to_string(),
            None,
        ));
        let cfg_json = scrub_for_export(
            &serde_json::to_string_pretty(&clean_cfg).unwrap_or_else(|_| "{}".to_owned()),
        );

        let mut flight_lines = String::new();
        for ev in self.flight_recorder.snapshot() {
            if let Ok(line) = serde_json::to_string(&ev) {
                flight_lines.push_str(&scrub_for_export(&line));
                flight_lines.push('\n');
            }
        }

        Ok(vec![
            make_entry("system_info.json", sys_json, false, trace_id)?,
            make_entry("config_redacted.json", &cfg_json, false, trace_id)?,
            make_entry("downloads_summary.json", dl_json, false, trace_id)?,
            make_entry("logs/flight_recorder.jsonl", &flight_lines, true, trace_id)?,
        ])
    }

    async fn read_disk_log_tails_async(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Vec<(String, String)>> {
        let log_dir = self.log_dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut tails = Vec::with_capacity(2);
            for stem in ["core.jsonl", "bridge.jsonl"] {
                let log_file = log_dir.join(stem);
                if let Some(tail) = read_verified_tail_lines(
                    &log_file,
                    &log_dir,
                    MAX_LOG_TAIL_LINES,
                    MAX_LOG_TAIL_BYTES,
                    scrub_for_export,
                    trace_id,
                )? {
                    tails.push((format!("logs/{stem}"), tail));
                }
            }
            Ok::<_, VortexError>(tails)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Diagnostic log-tail reader panicked: {join_err}"),
            )
        })?
    }

    async fn collect_sanitized_entries(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Vec<PreparedArchiveEntry>> {
        let health = self.check_health(trace_id).await?;
        let sys_json = self.build_system_info_json(health);

        let downloads = self.download_repo.list_all(trace_id).await?;
        let rows: Vec<SanitizedDownloadDiagnosticRow> = downloads
            .iter()
            .take(500)
            .map(|d| SanitizedDownloadDiagnosticRow {
                id: d.id().to_string(),
                state: d.state().as_slug().to_owned(),
                total_size: d.total_size(),
                downloaded_bytes: d.downloaded_bytes(),
                supports_range: d.supports_range(),
                redacted_url: vortex_observability::RedactedUrl::parse(
                    d.resource().effective_url(),
                )
                .to_string(),
                category: d.category_id().as_str().to_owned(),
            })
            .collect();
        let dl_json = scrub_for_export(
            &serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned()),
        );

        let mut entries = self.build_config_and_flight_entries(&sys_json, &dl_json, trace_id)?;
        for (entry_name, tail_text) in self.read_disk_log_tails_async(trace_id).await? {
            entries.push(make_entry(&entry_name, &tail_text, true, trace_id)?);
        }
        Ok(entries)
    }
}

fn scrub_for_export(text: &str) -> String {
    let pass1 = redact_sensitive_text(text);
    let pass2 = sanitize_path_for_export(&pass1, None);
    redact_sensitive_text(&pass2)
}

fn has_residual_user_path_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(r"\users\")
        || lower.contains(r"\\users\\")
        || lower.contains("/users/")
        || lower.contains("/home/")
}

/// Fail-closed Zero-Leakage verification gate executed on every diagnostic bundle entry (`C3-076`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `text` still contains any residual secret,
/// credential, or unredacted user/UNC path.
pub fn assert_entry_zero_leakage(
    name: &str,
    text: &str,
    is_jsonl: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    if has_residual_user_path_marker(text) || sanitize_path_for_export(text, None) != text {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Zero-Leakage path guard blocked diagnostic entry {name}"),
        ));
    }
    if is_jsonl {
        for line in text.lines() {
            if contains_residual_unredacted_secret(line.as_bytes()) {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("Zero-Leakage prefilter blocked diagnostic JSONL entry {name}"),
                ));
            }
        }
    } else if contains_residual_unredacted_secret(text.as_bytes()) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Zero-Leakage prefilter blocked diagnostic entry {name}"),
        ));
    }
    Ok(())
}

fn make_entry(
    name: &str,
    scrubbed_text: &str,
    is_jsonl: bool,
    trace_id: TraceId,
) -> AppResult<PreparedArchiveEntry> {
    let final_scrubbed = if is_jsonl {
        scrubbed_text
            .lines()
            .map(scrub_for_export)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        scrub_for_export(scrubbed_text)
    };
    assert_entry_zero_leakage(name, &final_scrubbed, is_jsonl, trace_id)?;

    let preview_excerpt: String = final_scrubbed
        .lines()
        .take(6)
        .collect::<Vec<_>>()
        .join("\n")
        .chars()
        .take(400)
        .collect();
    Ok(PreparedArchiveEntry {
        name: name.to_owned(),
        uncompressed: final_scrubbed.into_bytes(),
        preview_excerpt,
    })
}

#[async_trait]
impl DiagnosticsPort for DiagnosticBundleBuilder {
    async fn check_health(&self, trace_id: TraceId) -> AppResult<HealthStatusDto> {
        let db_ok = self.db_health.quick_check(trace_id).await.unwrap_or(false);
        let dl_dir = self.config_port.current().default_download_dir.clone();
        let log_dir = self.log_dir.clone();
        let ledger = Arc::clone(&self.space_ledger);
        let platform = Arc::clone(&self.platform);

        let (free_disk_bytes, browsers) = tokio::task::spawn_blocking(move || {
            let probe_dir = if dl_dir.exists() {
                dl_dir
            } else {
                dl_dir.parent().map_or(log_dir, Path::to_path_buf)
            };
            let free = ledger.available_bytes(&probe_dir, trace_id).unwrap_or(0);
            let browsers = platform.check_native_hosts();
            (free, browsers)
        })
        .await
        .unwrap_or_else(|_| (0, Vec::new()));

        Ok(HealthStatusDto {
            core_ok: true,
            db_ok,
            pipe_ok: self.pipe_active_flag.load(Ordering::Relaxed),
            free_disk_bytes: SafeJsUint::saturating_new(free_disk_bytes),
            quarantined_records: SafeJsUint::saturating_new(self.download_repo.quarantined_count()),
            debug_mode_active: self.is_debug_mode_active(),
            browsers,
        })
    }

    async fn preview_bundle(&self, trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto> {
        let (report, _token) = self.preview_bundle_with_token(trace_id).await?;
        Ok(report)
    }

    async fn export_bundle(
        &self,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        self.validate_destination_async(dest_zip_path, trace_id)
            .await?;
        let snapshot = match self.take_valid_cached_preview(None) {
            Some(cached) => cached,
            None => self.build_frozen_snapshot(trace_id).await?,
        };
        self.write_snapshot_to_disk(snapshot, dest_zip_path, trace_id)
            .await
    }

    fn recent_logs(&self, limit: usize) -> Vec<LogEntryDto> {
        let snap = self.flight_recorder.snapshot();
        snap.into_iter()
            .rev()
            .take(limit.max(1))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|ev| LogEntryDto {
                timestamp: ev.timestamp,
                level: ev.level,
                target: scrub_for_export(&ev.target),
                message: scrub_for_export(&ev.message),
                trace_id: ev.fields.get("trace_id").map(|t| scrub_for_export(t)),
            })
            .collect()
    }

    fn set_debug_mode(&self, enabled: bool, trace_id: TraceId) -> AppResult<bool> {
        self.set_debug_mode_with_duration(enabled, DEFAULT_DEBUG_MODE_DURATION, trace_id)
    }

    fn is_debug_mode_active(&self) -> bool {
        self.observability.as_ref().map_or_else(
            || self.debug_fallback_flag.load(Ordering::Acquire),
            |obs| obs.is_debug_mode_active(),
        )
    }
}
