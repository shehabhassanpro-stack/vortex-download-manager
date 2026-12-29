//! Self-Health Check, live redacted logs, 30-minute `DEBUG` mode, and sanitized `.zip`
//! diagnostic bundle port (`P1-T23`, `P1-T34`, `C1-075`).

use std::path::Path;

use async_trait::async_trait;
use vortex_error::TraceId;

use crate::AppResult;
use crate::dto::{DiagnosticBundleReportDto, HealthStatusDto, LogEntryDto};

/// Self-Health Check, Live Redacted Logs, 30m Debug Mode, and Sanitized `.zip` Diagnostic Bundle port (`P1-T23` & `P1-T34`).
#[async_trait]
pub trait DiagnosticsPort: Send + Sync {
    /// Runs the system-wide Self-Health Check (`Core` + `SQLite` + `Named Pipe` + `Browser Registry` + `Disk`).
    async fn check_health(&self, trace_id: TraceId) -> AppResult<HealthStatusDto>;

    /// Builds an in-memory preview manifest of the sanitized diagnostic bundle without writing to disk yet.
    async fn preview_bundle(&self, trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto>;

    /// Generates and writes the sanitized `.zip` diagnostic bundle to `dest_zip_path`.
    async fn export_bundle(
        &self,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto>;

    /// Returns the most recent `limit` redacted events from the in-memory `FlightRecorder`.
    fn recent_logs(&self, limit: usize) -> Vec<LogEntryDto>;

    /// Enables or disables live `DEBUG` mode (auto-reverting after 30 minutes when enabled).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the tracing filter cannot be reloaded.
    fn set_debug_mode(&self, enabled: bool, trace_id: TraceId) -> AppResult<bool>;

    /// Returns whether live `DEBUG` mode is currently active.
    fn is_debug_mode_active(&self) -> bool;
}
