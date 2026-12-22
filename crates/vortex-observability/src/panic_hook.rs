//! Idempotent (`Once`-guarded) global panic hook with path/secret scrubbing, bounded rotation,
//! re-entry protection, and worker-thread Flight Recorder dump isolation (`C1-014`, `C1-032`).

use std::backtrace::Backtrace;
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once};
use std::thread::{self, ThreadId};

use vortex_error::TraceId;

use crate::flight_recorder::FlightRecorder;
use crate::redaction::{redact_sensitive_text, sanitize_path_for_export};
use crate::rotation::{DEFAULT_RETENTION_DAYS, RotatingFileConfig, SizeRotatingFile};

/// Bounded per-file limit (`2 MiB`) for `panic-report.jsonl` rotation (`C1-014`).
const PANIC_REPORT_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Bounded file count (`3` files total = active + `2` compressed archives: `2 MiB × 2`).
const PANIC_REPORT_MAX_FILES: usize = 3;

static PANIC_HOOK_INSTALLED: Once = Once::new();

thread_local! {
    static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct PanicReentryGuard;

impl PanicReentryGuard {
    fn try_enter() -> Option<Self> {
        IN_PANIC_HOOK.with(|flag| if flag.replace(true) { None } else { Some(Self) })
    }
}

impl Drop for PanicReentryGuard {
    fn drop(&mut self) {
        IN_PANIC_HOOK.with(|flag| flag.set(false));
    }
}

fn scrub_panic_text(raw: &str) -> String {
    let pass1 = redact_sensitive_text(raw);
    let pass2 = sanitize_path_for_export(&pass1, None);
    redact_sensitive_text(&pass2)
}

/// Returns `true` for caught actor/runtime worker threads so caught unwinds never amplify into
/// repeated Flight Recorder disk dumps (`C1-014`).
fn is_isolated_worker_thread(installer_thread: ThreadId) -> bool {
    let current = thread::current();
    if current.id() == installer_thread {
        return false;
    }
    current.name().is_some_and(|name| {
        let lower = name.to_ascii_lowercase();
        lower.contains("worker") || lower.contains("actor")
    })
}

fn write_scrubbed_panic_report(
    writer_slot: &Mutex<Option<SizeRotatingFile>>,
    log_dir: &Path,
    record: &serde_json::Value,
) {
    let Ok(mut line) = serde_json::to_string(record) else {
        return;
    };
    line.push('\n');
    let Ok(mut guard) = writer_slot.lock() else {
        return;
    };
    if guard.is_none() {
        let cfg = RotatingFileConfig {
            log_dir: log_dir.to_path_buf(),
            file_stem: "panic-report".to_owned(),
            max_file_bytes: PANIC_REPORT_MAX_BYTES,
            max_files: PANIC_REPORT_MAX_FILES,
            retention_days: DEFAULT_RETENTION_DAYS,
        };
        if let Ok(file) = SizeRotatingFile::open(cfg) {
            *guard = Some(file);
        }
    }
    if let Some(ref mut file) = *guard {
        let _ = file.write_record(line.as_bytes());
        let _ = file.flush();
    }
}

fn build_scrubbed_panic_record(panic_info: &std::panic::PanicHookInfo<'_>) -> serde_json::Value {
    let trace_id = TraceId::new();
    let raw_location = panic_info.location().map_or_else(
        || "unknown".to_owned(),
        |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
    );
    let raw_msg = panic_info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| panic_info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned());
    let backtrace = Backtrace::force_capture();

    serde_json::json!({
        "level": "FATAL_PANIC",
        "error_code": "VTX-BUG-001",
        "trace_id": trace_id.to_string(),
        "location": scrub_panic_text(&raw_location),
        "message": scrub_panic_text(&raw_msg),
        "backtrace": scrub_panic_text(&backtrace.to_string()),
    })
}

/// Installs an idempotent (`Once`-guarded) global panic hook recording a redacted, path-scrubbed
/// backtrace + `trace_id` into bounded rotating `panic-report.jsonl` (`2 MiB × 2` archives) and
/// atomically dumping the [`FlightRecorder`] into `panic-flight-latest.jsonl` for non-worker
/// fatal panics (`P0-T11`, `R1-T02`, `R1-T03`, `C1-014`, `ADR-015`).
pub fn install_panic_hook(flight_recorder: FlightRecorder, log_dir: PathBuf) {
    PANIC_HOOK_INSTALLED.call_once(move || {
        let installer_thread = thread::current().id();
        let previous = std::panic::take_hook();
        let report_writer: Mutex<Option<SizeRotatingFile>> = Mutex::new(None);
        std::panic::set_hook(Box::new(move |panic_info| {
            if let Some(_reentry_guard) = PanicReentryGuard::try_enter() {
                let record = build_scrubbed_panic_record(panic_info);
                write_scrubbed_panic_report(&report_writer, &log_dir, &record);

                if !is_isolated_worker_thread(installer_thread) {
                    let dump_path = log_dir.join("panic-flight-latest.jsonl");
                    let _ = flight_recorder.dump_sanitized_jsonl_sync(&dump_path, None);
                }
            }
            previous(panic_info);
        }));
    });
}
