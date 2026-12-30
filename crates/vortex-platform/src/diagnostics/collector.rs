//! Diagnostic entry collection, secret/path scrubbing, and fail-closed Zero-Leakage verification
//! for [`super::DiagnosticBundleBuilder`] (`C3-076`, `C3-078`).

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use vortex_application::{
    AppResult, ConfigPort, DiagnosticFilePreviewDto, DownloadRepository, HealthStatusDto,
};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{
    FlightRecorder, MetricsSnapshot, ObservabilityHandle, RedactedUrl,
    contains_residual_unredacted_secret, redact_sensitive_text, sanitize_path_for_export,
};

use super::io::{MAX_LOG_TAIL_BYTES, MAX_LOG_TAIL_LINES, read_verified_tail_lines};
use super::zip_writer::PreparedArchiveEntry;

/// Monotonic TTL for a frozen diagnostic bundle preview snapshot (`60s` — `C3-076`).
pub(crate) const DIAGNOSTIC_PREVIEW_TTL_NS: u64 = 60_000_000_000;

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
pub(crate) struct CachedDiagnosticPreview {
    pub(crate) token: String,
    pub(crate) created_monotonic_ns: u64,
    pub(crate) files: Vec<DiagnosticFilePreviewDto>,
    pub(crate) zip_bytes: Vec<u8>,
}

pub(crate) fn scrub_for_export(text: &str) -> String {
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

pub(crate) fn make_entry(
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

pub(crate) fn build_system_info_json(
    health: HealthStatusDto,
    clock: &dyn Clock,
    observability: Option<&Arc<ObservabilityHandle>>,
) -> String {
    let sys_info = SanitizedSystemInfo {
        app_version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        cpu_parallelism: std::thread::available_parallelism().map_or(1, usize::from),
        db_quick_check_ok: health.db_ok,
        pipe_listener_ok: health.pipe_ok,
        free_disk_bytes: health.free_disk_bytes.get(),
        quarantined_records: health.quarantined_records.get(),
        generated_at_unix_ms: clock.now_unix_ms(),
        browsers: health.browsers,
        metrics_snapshot: observability.map(|obs| obs.metrics().snapshot()),
    };
    scrub_for_export(&serde_json::to_string_pretty(&sys_info).unwrap_or_else(|_| "{}".to_owned()))
}

pub(crate) async fn build_downloads_summary_json(
    download_repo: &dyn DownloadRepository,
    trace_id: TraceId,
) -> AppResult<String> {
    let downloads = download_repo.list_all(trace_id).await?;
    let rows: Vec<SanitizedDownloadDiagnosticRow> = downloads
        .iter()
        .take(500)
        .map(|d| SanitizedDownloadDiagnosticRow {
            id: d.id().to_string(),
            state: d.state().as_slug().to_owned(),
            total_size: d.total_size(),
            downloaded_bytes: d.downloaded_bytes(),
            supports_range: d.supports_range(),
            redacted_url: RedactedUrl::parse(d.resource().effective_url()).to_string(),
            category: d.category_id().as_str().to_owned(),
        })
        .collect();
    Ok(scrub_for_export(
        &serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned()),
    ))
}

pub(crate) fn build_config_and_flight_entries(
    config_port: &dyn ConfigPort,
    flight_recorder: &FlightRecorder,
    sys_json: &str,
    dl_json: &str,
    trace_id: TraceId,
) -> AppResult<Vec<PreparedArchiveEntry>> {
    let cfg = config_port.current();
    let mut clean_cfg = (*cfg).clone();
    clean_cfg.default_download_dir = PathBuf::from(sanitize_path_for_export(
        &clean_cfg.default_download_dir.display().to_string(),
        None,
    ));
    let cfg_json = scrub_for_export(
        &serde_json::to_string_pretty(&clean_cfg).unwrap_or_else(|_| "{}".to_owned()),
    );

    let mut flight_lines = String::new();
    for ev in flight_recorder.snapshot() {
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

pub(crate) async fn read_disk_log_tails_async(
    log_dir: PathBuf,
    trace_id: TraceId,
) -> AppResult<Vec<(String, String)>> {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_leakage_blocks_secrets_and_user_paths_and_accepts_scrubbed_output() {
        let tid = TraceId::new();
        assert_eq!(
            assert_entry_zero_leakage("a.json", r"C:\Users\Alice\f.zip", false, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            assert_entry_zero_leakage("b.jsonl", "Authorization: Bearer tok123", true, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        let scrubbed = scrub_for_export(r"C:\Users\Alice\Downloads?token=SECRET");
        assert!(assert_entry_zero_leakage("c.json", &scrubbed, false, tid).is_ok());
    }
}
