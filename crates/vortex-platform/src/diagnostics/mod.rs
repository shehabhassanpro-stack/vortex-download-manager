//! Self-Health Check & Hardened Zero-Leakage `.zip` [`DiagnosticBundleBuilder`] (`P1-T23`, `C3-076`, `C3-078`, `C3-080`).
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

mod collector;
mod io;
mod zip_writer;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use vortex_application::{
    AppResult, ConfigPort, DatabaseHealthPort, DiagnosticBundleReportDto, DiagnosticFilePreviewDto,
    DiagnosticsPort, DownloadRepository, HealthStatusDto, LogEntryDto, PlatformIntegration,
    VolumeSpaceLedger,
};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::{
    DEFAULT_DEBUG_MODE_DURATION, FlightRecorder, ObservabilityHandle, sanitize_path_for_export,
};

use self::collector::{
    CachedDiagnosticPreview, DIAGNOSTIC_PREVIEW_TTL_NS, build_config_and_flight_entries,
    build_downloads_summary_json, build_system_info_json, make_entry, read_disk_log_tails_async,
    scrub_for_export,
};
use self::io::{atomic_write_verified_zip, validate_export_destination};
use self::zip_writer::{PreparedArchiveEntry, build_pkzip_archive};

#[cfg(any(test, feature = "test-utils"))]
pub use self::collector::assert_entry_zero_leakage;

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

/// Dependency bundle constructing a [`DiagnosticBundleBuilder`] (`C3-080` — replaces 10-arg constructor).
pub struct DiagnosticsDeps {
    /// Live application configuration port.
    pub config_port: Arc<dyn ConfigPort>,
    /// Download repository used for sanitized summaries and quarantined count.
    pub download_repo: Arc<dyn DownloadRepository>,
    /// SQLite health check port.
    pub db_health: Arc<dyn DatabaseHealthPort>,
    /// Volume free-space ledger.
    pub space_ledger: Arc<dyn VolumeSpaceLedger>,
    /// OS platform integration (checked for native host status).
    pub platform: Arc<dyn PlatformIntegration>,
    /// In-memory structured flight recorder.
    pub flight_recorder: FlightRecorder,
    /// Optional live observability handle for debug-mode reloading and metrics snapshots.
    pub observability: Option<Arc<ObservabilityHandle>>,
    /// Protected directory containing `core.jsonl` and `bridge.jsonl`.
    pub log_dir: PathBuf,
    /// Shared flag reflecting whether the IPC Named Pipe listener is active.
    pub pipe_active_flag: Arc<AtomicBool>,
    /// Monotonic and wall-clock time source.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DiagnosticsDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnosticsDeps")
            .field("log_dir", &self.log_dir)
            .finish_non_exhaustive()
    }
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
    /// Constructs a new [`DiagnosticBundleBuilder`] from [`DiagnosticsDeps`].
    #[must_use]
    pub fn new(deps: DiagnosticsDeps) -> Self {
        let protected_dirs = vec![deps.log_dir.clone()];
        Self {
            config_port: deps.config_port,
            download_repo: deps.download_repo,
            db_health: deps.db_health,
            space_ledger: deps.space_ledger,
            platform: deps.platform,
            flight_recorder: deps.flight_recorder,
            observability: deps.observability,
            log_dir: deps.log_dir,
            protected_dirs,
            pipe_active_flag: deps.pipe_active_flag,
            debug_fallback_flag: AtomicBool::new(false),
            cached_preview: Mutex::new(None),
            clock: deps.clock,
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

    async fn collect_sanitized_entries(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Vec<PreparedArchiveEntry>> {
        let health = self.check_health(trace_id).await?;
        let sys_json =
            build_system_info_json(health, self.clock.as_ref(), self.observability.as_ref());
        let dl_json = build_downloads_summary_json(self.download_repo.as_ref(), trace_id).await?;
        let mut entries = build_config_and_flight_entries(
            self.config_port.as_ref(),
            &self.flight_recorder,
            &sys_json,
            &dl_json,
            trace_id,
        )?;
        for (entry_name, tail_text) in
            read_disk_log_tails_async(self.log_dir.clone(), trace_id).await?
        {
            entries.push(make_entry(&entry_name, &tail_text, true, trace_id)?);
        }
        Ok(entries)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_token_round_trips_raw_string() {
        let tok = DiagnosticPreviewToken::from_raw("tok-123".to_owned());
        assert_eq!(tok.as_str(), "tok-123");
    }
}
