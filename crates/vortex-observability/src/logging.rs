//! Multi-layer `tracing` initialization, live dynamic reload (`INFO ↔ DEBUG` with generation-fenced
//! auto-revert timer), Flight Recorder integration, and console redaction (`P0-T11`, `R1-T03`).

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use tracing::{Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{EnvFilter, LevelFilter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;
use zeroize::Zeroize;

pub use crate::debug_timer::{DEFAULT_DEBUG_MODE_DURATION, MAX_DEBUG_MODE_DURATION};
use crate::debug_timer::{DebugTimer, ReloadFn};
use crate::flight_recorder::{
    DEFAULT_FLIGHT_RECORDER_CAPACITY, FlightRecorder, FlightRecorderLayer,
};
use crate::metrics::LocalMetrics;
pub use crate::panic_hook::install_panic_hook;
use crate::redaction::{
    might_contain_unredacted_secret, redact_sensitive_bytes, redact_sensitive_text,
};
use crate::rotation::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, DEFAULT_RETENTION_DAYS, RotatingFileConfig,
};
use crate::sink_worker::{LogWorkerGuard, NonBlockingLogSink};

/// Initialization errors returned by [`init_observability`].
#[derive(Debug, thiserror::Error)]
pub enum ObservabilityError {
    /// Failed to open or initialize rotating log files or worker threads.
    #[error("failed to initialize log sink: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid `tracing` filter directive.
    #[error("invalid log filter directive `{directive}`: {reason}")]
    InvalidFilter {
        /// Filter string that failed parsing.
        directive: String,
        /// Parser error description.
        reason: String,
    },
    /// Failed to install the global tracing subscriber (already initialized).
    #[error("tracing subscriber already initialized: {0}")]
    SubscriberInit(String),
}

/// Configuration for initializing Vortex observability in Core, Bridge, or CLI.
#[derive(Debug, Clone)]
pub struct ObservabilityConfig {
    /// Directory where rotating JSONL logs and flight-recorder dumps are stored.
    pub log_dir: PathBuf,
    /// Log file stem (e.g. `"core"`, `"bridge"`, `"cli"`).
    pub file_stem: String,
    /// Enables redacted, filter-bound pretty console output for local development (`false` in production).
    pub dev_pretty_console: bool,
    /// Base file filter directive (default: `"info"`).
    pub default_filter: String,
    /// Per-file rotation size threshold (default: `10 MiB`).
    pub max_file_bytes: u64,
    /// Maximum rotated files retained including active file (default: `5`).
    pub max_files: usize,
    /// Retention days for rotated `.jsonl.gz` archives (default: `14`).
    pub retention_days: u64,
    /// Ring-buffer slot count for the in-memory [`FlightRecorder`] (default: `2_000`).
    pub flight_recorder_capacity: usize,
    /// Installs the global panic hook that dumps the Flight Recorder on fatal panic.
    pub install_panic_hook: bool,
}

impl ObservabilityConfig {
    /// Creates a production-ready JSONL observability configuration.
    #[must_use]
    pub fn production(log_dir: PathBuf, file_stem: impl Into<String>) -> Self {
        Self {
            log_dir,
            file_stem: file_stem.into(),
            dev_pretty_console: false,
            default_filter: "info".to_owned(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            retention_days: DEFAULT_RETENTION_DAYS,
            flight_recorder_capacity: DEFAULT_FLIGHT_RECORDER_CAPACITY,
            install_panic_hook: true,
        }
    }
}

/// Live handle returned by [`init_observability`].
///
/// Must be kept alive for the duration of the process so debug timer and logs shut down cleanly.
pub struct ObservabilityHandle {
    debug_timer: DebugTimer,
    flight_recorder: FlightRecorder,
    metrics: Arc<LocalMetrics>,
    log_dir: PathBuf,
    active_log_path: PathBuf,
    guard: LogWorkerGuard,
}

impl ObservabilityHandle {
    /// Dynamically reloads the log filter without restarting the process and disarms any active
    /// timed `DEBUG` revert window (`C1-013`).
    ///
    /// # Errors
    /// Returns [`ObservabilityError::InvalidFilter`] if `directive` is invalid.
    pub fn set_filter(&self, directive: &str) -> Result<(), ObservabilityError> {
        self.debug_timer.set_filter(directive)
    }

    /// Activates live `DEBUG` diagnostic mode for `duration` (clamped to `<= 24h`) and arms a
    /// single generation-fenced `vortex-debug-timer` thread to revert automatically (`C1-012`, `C1-013`).
    ///
    /// # Errors
    /// Returns [`ObservabilityError`] if thread spawn or filter reload fails (leaving filter unchanged).
    pub fn enable_debug_mode(&self, duration: Duration) -> Result<(), ObservabilityError> {
        self.debug_timer.enable_debug_mode(duration)
    }

    /// Reverts the live filter back to the base filter immediately if `now >= deadline`.
    ///
    /// Returns `true` if a revert was performed.
    #[must_use]
    pub fn revert_debug_if_expired(&self, now: Instant) -> bool {
        self.debug_timer.revert_debug_if_expired(now)
    }

    /// Lock-free check returning `true` while live debug diagnostic mode is active (`C1-013`).
    #[must_use]
    pub fn is_debug_mode_active(&self) -> bool {
        self.debug_timer.is_debug_mode_active()
    }

    /// Accesses the in-memory [`FlightRecorder`].
    #[must_use]
    pub const fn flight_recorder(&self) -> &FlightRecorder {
        &self.flight_recorder
    }

    /// Accesses the shared local-only [`LocalMetrics`] registry (`C1-019`).
    #[must_use]
    pub const fn metrics(&self) -> &Arc<LocalMetrics> {
        &self.metrics
    }

    /// Path to the active JSONL log file.
    #[must_use]
    pub const fn active_log_path(&self) -> &PathBuf {
        &self.active_log_path
    }

    /// Directory containing all logs and flight-recorder dumps.
    #[must_use]
    pub const fn log_dir(&self) -> &PathBuf {
        &self.log_dir
    }

    /// Synchronously flushes buffered JSONL logs to disk (bounded non-blocking signal).
    pub fn flush(&self) {
        self.guard.flush();
    }
}

fn parse_config_filter(directive: &str) -> Result<EnvFilter, ObservabilityError> {
    EnvFilter::try_new(directive).map_err(|e| ObservabilityError::InvalidFilter {
        directive: directive.to_owned(),
        reason: e.to_string(),
    })
}

fn rotating_config_from(config: &ObservabilityConfig) -> RotatingFileConfig {
    RotatingFileConfig {
        log_dir: config.log_dir.clone(),
        file_stem: config.file_stem.clone(),
        max_file_bytes: config.max_file_bytes,
        max_files: config.max_files,
        retention_days: config.retention_days,
    }
}

/// `MakeWriter` wrapper scrubbing every console event before forwarding (`C1-020`).
#[derive(Clone)]
struct RedactingMakeWriter<M> {
    inner: M,
}

impl RedactingMakeWriter<fn() -> io::Stdout> {
    fn stdout() -> Self {
        Self { inner: io::stdout }
    }
}

impl<M> RedactingMakeWriter<M> {
    #[cfg(test)]
    const fn new(inner: M) -> Self {
        Self { inner }
    }
}

struct RedactingConsoleWriter<W: io::Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: io::Write> io::Write for RedactingConsoleWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: io::Write> Drop for RedactingConsoleWriter<W> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        if !might_contain_unredacted_secret(&self.buf) {
            let _ = self.inner.write_all(&self.buf);
            let _ = self.inner.flush();
            return;
        }
        let had_newline = self.buf.ends_with(b"\n");
        let mut scrubbed = match std::str::from_utf8(&self.buf) {
            Ok(valid) => redact_sensitive_text(valid),
            Err(_) => redact_sensitive_bytes(&self.buf),
        };
        if had_newline && !scrubbed.ends_with('\n') {
            scrubbed.push('\n');
        }
        let _ = self.inner.write_all(scrubbed.as_bytes());
        let _ = self.inner.flush();
        self.buf.zeroize();
    }
}

impl<'a, M> tracing_subscriber::fmt::MakeWriter<'a> for RedactingMakeWriter<M>
where
    M: tracing_subscriber::fmt::MakeWriter<'a>,
{
    type Writer = RedactingConsoleWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingConsoleWriter {
            inner: self.inner.make_writer(),
            buf: Vec::with_capacity(256),
        }
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        RedactingConsoleWriter {
            inner: self.inner.make_writer_for(meta),
            buf: Vec::with_capacity(256),
        }
    }
}

/// Builds a composable tracing subscriber + [`ObservabilityHandle`] without binding globally.
///
/// # Errors
/// Returns [`ObservabilityError`] if log files or filters cannot be initialized.
pub fn build_subscriber(
    config: &ObservabilityConfig,
) -> Result<(impl Subscriber + Send + Sync, ObservabilityHandle), ObservabilityError> {
    build_subscriber_with_console(config, RedactingMakeWriter::stdout())
}

fn build_subscriber_with_console<M>(
    config: &ObservabilityConfig,
    console_writer: RedactingMakeWriter<M>,
) -> Result<(impl Subscriber + Send + Sync, ObservabilityHandle), ObservabilityError>
where
    M: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    let rotating_cfg = rotating_config_from(config);
    let active_log_path = rotating_cfg.active_path();
    let file_env_filter = parse_config_filter(&config.default_filter)?;
    let console_env_filter = parse_config_filter(&config.default_filter)?;

    let dropped_counter = Arc::new(AtomicU64::new(0));
    let metrics = Arc::new(LocalMetrics::new(Arc::clone(&dropped_counter)));
    let (sink, guard) = NonBlockingLogSink::spawn(rotating_cfg, dropped_counter)?;

    let flight_dump_path = config
        .log_dir
        .join(format!("{}-flight-recorder.jsonl", config.file_stem));
    let flight_recorder =
        FlightRecorder::new(config.flight_recorder_capacity, Some(flight_dump_path));
    let flight_layer =
        FlightRecorderLayer::new(flight_recorder.clone()).with_filter(LevelFilter::DEBUG);

    let (file_filter_layer, file_reload_handle) = reload::Layer::new(file_env_filter);
    let filtered_file_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(true)
        .with_span_list(true)
        .with_target(true)
        .with_writer(sink)
        .with_filter(file_filter_layer);

    let (console_filter_layer, console_reload_handle) = reload::Layer::new(console_env_filter);
    let console_layer = config.dev_pretty_console.then(|| {
        tracing_subscriber::fmt::layer()
            .pretty()
            .with_target(true)
            .with_writer(console_writer)
            .with_filter(console_filter_layer)
    });

    let subscriber = tracing_subscriber::registry()
        .with(flight_layer)
        .with(filtered_file_layer)
        .with(console_layer);

    let console_enabled = config.dev_pretty_console;
    let reload_fn: ReloadFn = Arc::new(move |new_filter| {
        let console_clone = console_enabled
            .then(|| EnvFilter::try_new(new_filter.to_string()).ok())
            .flatten();
        file_reload_handle
            .reload(new_filter)
            .map_err(|err| err.to_string())?;
        if let Some(cf) = console_clone {
            let _ = console_reload_handle.reload(cf);
        }
        Ok(())
    });

    Ok((
        subscriber,
        ObservabilityHandle {
            debug_timer: DebugTimer::new(reload_fn, config.default_filter.clone()),
            flight_recorder,
            metrics,
            log_dir: config.log_dir.clone(),
            active_log_path,
            guard,
        },
    ))
}

/// Initializes global structured logging, Flight Recorder, dynamic reload, and optional panic hook.
///
/// # Errors
/// Returns [`ObservabilityError`] if initialization or global subscriber registration fails.
pub fn init_observability(
    config: &ObservabilityConfig,
) -> Result<ObservabilityHandle, ObservabilityError> {
    let (subscriber, handle) = build_subscriber(config)?;
    subscriber
        .try_init()
        .map_err(|e| ObservabilityError::SubscriberInit(e.to_string()))?;

    if config.install_panic_hook {
        install_panic_hook(handle.flight_recorder.clone(), config.log_dir.clone());
    }

    Ok(handle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io;
    use std::sync::Mutex;
    use std::thread;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBufMakeWriter(Arc<Mutex<Vec<u8>>>);

    struct SharedBufWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedBufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBufMakeWriter {
        type Writer = SharedBufWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SharedBufWriter(Arc::clone(&self.0))
        }
    }

    #[test]
    fn dynamic_reload_enables_and_automatically_reverts_debug_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "core");
        cfg.install_panic_hook = false;

        let (subscriber, handle) = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("hidden-at-info");
            tracing::info!("visible-at-info");

            handle.enable_debug_mode(Duration::from_millis(25)).unwrap();
            assert!(handle.is_debug_mode_active());
            tracing::debug!("visible-during-debug-window");

            let deadline = Instant::now() + Duration::from_secs(2);
            while handle.is_debug_mode_active() && Instant::now() < deadline {
                thread::yield_now();
            }
            assert!(!handle.is_debug_mode_active());
            tracing::debug!("hidden-after-auto-revert");
        });

        handle.flush();
        let content = std::fs::read_to_string(handle.active_log_path()).unwrap();
        assert!(!content.contains("hidden-at-info"));
        assert!(content.contains("visible-at-info"));
        assert!(content.contains("visible-during-debug-window"));
        assert!(!content.contains("hidden-after-auto-revert"));

        let snap = handle.flight_recorder().snapshot();
        assert!(snap.iter().any(|e| e.message.contains("hidden-at-info")));
        assert!(
            snap.iter()
                .any(|e| e.message.contains("hidden-after-auto-revert"))
        );
    }

    #[test]
    fn w1_t02_debug_timer_generation_fence_clamps_max_duration_and_joins_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "w1_t02");
        cfg.install_panic_hook = false;

        let (subscriber, handle) = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            // Duration::MAX clamps cleanly to 24h without overflow panic!
            handle.enable_debug_mode(Duration::MAX).unwrap();
            assert!(handle.is_debug_mode_active());

            // Arm generation-1 timer for 80ms, wait 45ms, then renew to generation-2 for 500ms.
            handle.enable_debug_mode(Duration::from_millis(80)).unwrap();
            thread::sleep(Duration::from_millis(45));
            handle
                .enable_debug_mode(Duration::from_millis(500))
                .unwrap();

            // Wait 65ms (now at 110ms > generation-1's 80ms deadline, but < generation-2's 545ms).
            thread::sleep(Duration::from_millis(65));
            assert!(
                handle.is_debug_mode_active(),
                "stale generation-1 timer reverted freshly renewed generation-2 DEBUG window!"
            );
            tracing::debug!("still-debug-after-gen1-deadline");
        });

        handle.flush();
        let content = std::fs::read_to_string(handle.active_log_path()).unwrap();
        assert!(content.contains("still-debug-after-gen1-deadline"));

        // Dropping handle while a 500ms timer is sleeping must wake Condvar and join cleanly fast!
        let drop_start = Instant::now();
        drop(handle);
        let drop_elapsed = drop_start.elapsed();
        assert!(
            drop_elapsed < Duration::from_millis(150),
            "ObservabilityHandle::drop took too long joining vortex-debug-timer: {drop_elapsed:?}"
        );
    }

    #[test]
    fn w1_t03_set_filter_disarms_debug_timer_and_spawn_failure_rolls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "w1_t03");
        cfg.install_panic_hook = false;

        let (subscriber, handle) = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            // Part 1: Simulated thread-spawn failure leaves filter unchanged and debug inactive!
            handle.debug_timer.inject_next_spawn_failure();
            assert!(
                handle
                    .enable_debug_mode(DEFAULT_DEBUG_MODE_DURATION)
                    .is_err()
            );
            assert!(
                !handle.is_debug_mode_active(),
                "failed timer spawn must leave is_debug_mode_active() == false"
            );
            tracing::debug!("must-stay-hidden-after-spawn-fail");

            // Part 2: Enable debug (30m), immediately call set_filter("info"), and check from 8 readers.
            handle
                .enable_debug_mode(DEFAULT_DEBUG_MODE_DURATION)
                .unwrap();
            assert!(handle.is_debug_mode_active());
            handle.set_filter("info").unwrap();
            assert!(!handle.is_debug_mode_active());

            let handle_ref = &handle;
            thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(move || {
                        for _ in 0..500 {
                            assert!(!handle_ref.is_debug_mode_active());
                        }
                    });
                }
            });
            tracing::debug!("hidden-after-manual-set-filter-info");
        });

        handle.flush();
        let content = std::fs::read_to_string(handle.active_log_path()).unwrap();
        assert!(!content.contains("must-stay-hidden-after-spawn-fail"));
        assert!(!content.contains("hidden-after-manual-set-filter-info"));
    }

    #[test]
    fn c1_020_dev_pretty_console_filters_and_redacts_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "console_c1020");
        cfg.install_panic_hook = false;
        cfg.dev_pretty_console = true;
        cfg.default_filter = "info".to_owned();

        let captured = SharedBufMakeWriter::default();
        let (subscriber, handle) =
            build_subscriber_with_console(&cfg, RedactingMakeWriter::new(captured.clone()))
                .unwrap();

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("console-debug-must-be-filtered-at-info");
            tracing::info!(
                "console info leak Bearer CONSOLE_SECRET_JWT_1 https://u:CONSOLE_PW_2@cdn.test/a?token=CONSOLE_TOK_3"
            );

            handle.enable_debug_mode(Duration::from_mins(1)).unwrap();
            tracing::debug!("console-debug-visible-after-reload");
            handle.set_filter("info").unwrap();
            tracing::debug!("console-debug-hidden-again");
        });

        let raw = captured.0.lock().unwrap().clone();
        let out = String::from_utf8_lossy(&raw);
        assert!(
            !out.contains("console-debug-must-be-filtered-at-info"),
            "dev_pretty_console leaked DEBUG event under info filter: `{out}`"
        );
        assert!(
            out.contains("console-debug-visible-after-reload"),
            "dev_pretty_console failed to reload filter to DEBUG: `{out}`"
        );
        assert!(
            !out.contains("console-debug-hidden-again"),
            "dev_pretty_console failed to revert filter to INFO: `{out}`"
        );
        for secret in ["CONSOLE_SECRET_JWT_1", "CONSOLE_PW_2", "CONSOLE_TOK_3"] {
            assert!(
                !out.contains(secret),
                "dev_pretty_console leaked secret `{secret}`: `{out}`"
            );
        }
        assert!(out.contains("[REDACTED]"));
    }
}
