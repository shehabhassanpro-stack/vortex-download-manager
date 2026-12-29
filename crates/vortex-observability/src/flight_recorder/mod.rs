//! In-Memory Flight Recorder (`P0-T11`, `R1-T02`, `C1-028`, `C1-029`, `C1-033`, `ADR-016`).
//!
//! Retains the most recent `DEBUG+` events within BOTH a slot cap (default `2,000`) AND a hard
//! heap-byte cap (default `2 MiB`) with per-field `2,048` B clamping, leaf-to-root span field
//! precedence, dynamic `on_record` capture, and sanitized atomic temp-rename dumps.

mod layer;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

use serde::{Deserialize, Serialize};
use vortex_error::TraceId;

pub(crate) use layer::FlightRecorderLayer;

use crate::redaction::{redact_sensitive_text, sanitize_path_for_export};

/// Default slot capacity of the in-memory Flight Recorder ring buffer (`P0-T11`).
pub(crate) const DEFAULT_FLIGHT_RECORDER_CAPACITY: usize = 2_000;

/// Default total heap-byte ceiling for the in-memory Flight Recorder (`2 MiB`, `C1-028`).
pub const DEFAULT_FLIGHT_RECORDER_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Hard per-field / per-message UTF-8 byte ceiling (`2,048` B, `C1-028`).
pub const MAX_FLIGHT_FIELD_BYTES: usize = 2_048;

/// Conservative per-entry `BTreeMap` node overhead included in heap-byte accounting.
const FIELD_NODE_OVERHEAD_BYTES: usize = 64;

/// Single structured event captured inside the [`FlightRecorder`] ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightEvent {
    /// RFC-3339 UTC timestamp.
    pub timestamp: String,
    /// Log severity (`TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR`).
    pub level: String,
    /// Rust module target.
    pub target: String,
    /// Redacted message string.
    pub message: String,
    /// Structured span and event fields (redacted).
    pub fields: BTreeMap<String, String>,
}

struct FlightRecorderInner {
    events: VecDeque<FlightEvent>,
    current_bytes: usize,
}

/// Thread-safe dual-bounded (`capacity` slots AND `<= max_bytes` RAM) ring buffer capturing
/// recent `DEBUG+` diagnostic events.
#[derive(Clone)]
pub struct FlightRecorder {
    inner: Arc<Mutex<FlightRecorderInner>>,
    capacity: usize,
    max_bytes: usize,
    auto_dump_path: Option<PathBuf>,
}

impl fmt::Debug for FlightRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlightRecorder")
            .field("capacity", &self.capacity)
            .field("max_bytes", &self.max_bytes)
            .field("len", &self.len())
            .field("current_bytes", &self.current_bytes())
            .finish_non_exhaustive()
    }
}

pub(super) fn floor_char_boundary(s: &str, max: usize) -> usize {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

pub(super) fn truncate_utf8_capped(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        if text.capacity() > max_bytes.saturating_add(64)
            && text.capacity() > text.len().saturating_mul(2)
        {
            text.shrink_to_fit();
        }
        return;
    }
    if max_bytes <= 3 {
        text.truncate(floor_char_boundary(text, max_bytes));
    } else {
        text.truncate(floor_char_boundary(text, max_bytes - 3));
        text.push_str("...");
    }
    text.shrink_to_fit();
}

fn entry_heap_bytes(event: &FlightEvent) -> usize {
    let fields_bytes: usize = event
        .fields
        .iter()
        .map(|(k, v)| {
            k.len()
                .saturating_add(v.len())
                .saturating_add(FIELD_NODE_OVERHEAD_BYTES)
        })
        .sum();
    std::mem::size_of::<FlightEvent>()
        .saturating_add(event.timestamp.len())
        .saturating_add(event.level.len())
        .saturating_add(event.target.len())
        .saturating_add(event.message.len())
        .saturating_add(fields_bytes)
}

fn clamp_event_for_budget(event: &mut FlightEvent, max_bytes: usize) {
    truncate_utf8_capped(&mut event.message, MAX_FLIGHT_FIELD_BYTES);
    truncate_utf8_capped(&mut event.target, MAX_FLIGHT_FIELD_BYTES);
    for val in event.fields.values_mut() {
        truncate_utf8_capped(val, MAX_FLIGHT_FIELD_BYTES);
    }
    while entry_heap_bytes(event) > max_bytes && !event.fields.is_empty() {
        let _ = event.fields.pop_last();
    }
    if entry_heap_bytes(event) > max_bytes {
        let overhead = entry_heap_bytes(event).saturating_sub(event.message.len());
        let allowed_msg = max_bytes.saturating_sub(overhead);
        truncate_utf8_capped(&mut event.message, allowed_msg);
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn build_unique_temp_path(dest_path: &Path) -> PathBuf {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("flight-recorder.jsonl");
    let nonce = TraceId::new();
    parent.join(format!("{stem}.{nonce}.tmp"))
}

struct DumpShared {
    result: Option<io::Result<usize>>,
    waker: Option<Waker>,
}

struct FlightDumpFuture {
    shared: Arc<Mutex<DumpShared>>,
}

impl FlightDumpFuture {
    fn spawn<F>(work: F) -> Self
    where
        F: FnOnce() -> io::Result<usize> + Send + 'static,
    {
        let shared = Arc::new(Mutex::new(DumpShared {
            result: None,
            waker: None,
        }));
        let worker_shared = Arc::clone(&shared);
        let spawn_res = std::thread::Builder::new()
            .name("vortex-flight-dump".to_owned())
            .spawn(move || {
                let outcome = work();
                if let Ok(mut guard) = worker_shared.lock() {
                    guard.result = Some(outcome);
                    if let Some(waker) = guard.waker.take() {
                        waker.wake();
                    }
                }
            });
        if let Err(err) = spawn_res
            && let Ok(mut guard) = shared.lock()
        {
            guard.result = Some(Err(err));
        }
        Self { shared }
    }
}

impl Future for FlightDumpFuture {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let Ok(mut guard) = self.shared.lock() else {
            return Poll::Ready(Err(io::Error::other(
                "flight recorder dump synchronization lock poisoned",
            )));
        };
        if let Some(res) = guard.result.take() {
            return Poll::Ready(res);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl FlightRecorder {
    /// Creates a new in-memory [`FlightRecorder`] bounded by `capacity` slots and `2 MiB` RAM.
    #[must_use]
    pub fn new(capacity: usize, auto_dump_path: Option<PathBuf>) -> Self {
        Self::with_limits(capacity, DEFAULT_FLIGHT_RECORDER_MAX_BYTES, auto_dump_path)
    }

    /// Creates a new in-memory [`FlightRecorder`] with explicit slot and heap-byte ceilings.
    #[must_use]
    pub fn with_limits(capacity: usize, max_bytes: usize, auto_dump_path: Option<PathBuf>) -> Self {
        let cap = capacity.max(1);
        let min_bytes = std::mem::size_of::<FlightEvent>().saturating_add(128);
        let byte_cap = max_bytes.max(min_bytes);
        Self {
            inner: Arc::new(Mutex::new(FlightRecorderInner {
                events: VecDeque::with_capacity(cap.min(2_048)),
                current_bytes: 0,
            })),
            capacity: cap,
            max_bytes: byte_cap,
            auto_dump_path,
        }
    }

    /// Appends an event after clamping oversized fields, evicting oldest entries to satisfy
    /// BOTH slot `capacity` and `max_bytes` (`<= 2 MiB` by default).
    pub fn record(&self, mut event: FlightEvent) {
        let is_error = event.level == "ERROR";
        clamp_event_for_budget(&mut event, self.max_bytes);
        let entry_bytes = entry_heap_bytes(&event);

        if let Ok(mut guard) = self.inner.lock() {
            while guard.events.len() >= self.capacity
                || (guard.current_bytes.saturating_add(entry_bytes) > self.max_bytes
                    && !guard.events.is_empty())
            {
                if let Some(evicted) = guard.events.pop_front() {
                    guard.current_bytes = guard
                        .current_bytes
                        .saturating_sub(entry_heap_bytes(&evicted));
                }
            }
            if guard.current_bytes.saturating_add(entry_bytes) <= self.max_bytes {
                guard.events.push_back(event);
                guard.current_bytes = guard.current_bytes.saturating_add(entry_bytes);
            }
        }

        if is_error && let Some(ref dump_path) = self.auto_dump_path {
            let _ = self.dump_sanitized_jsonl_sync(dump_path, None);
        }
    }

    /// Returns the number of events currently stored in the ring buffer (`C1-033`).
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.events.len())
    }

    /// Returns the tracked retained heap bytes currently held in the ring buffer (`<= max_bytes`).
    #[must_use]
    pub fn current_bytes(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.current_bytes)
    }

    /// Returns the configured maximum retained heap-byte ceiling.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns a chronological snapshot of all buffered events.
    #[must_use]
    pub fn snapshot(&self) -> Vec<FlightEvent> {
        self.inner
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.events.iter().cloned().collect())
    }

    /// Snapshots buffered events under a brief lock, scrubs every JSONL line through secret and
    /// path redaction, writes to a unique sibling `.tmp` file, calls `sync_all()`, and atomically
    /// renames into `dest_path` (`C1-029`).
    ///
    /// # Errors
    /// Returns an I/O error if directory creation, temp-file writing, `sync_all`, or rename fails.
    pub fn dump_sanitized_jsonl_sync(
        &self,
        dest_path: &Path,
        user_home: Option<&str>,
    ) -> io::Result<usize> {
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let events = self.snapshot();
        let tmp_path = build_unique_temp_path(dest_path);
        let mut guard = TempFileGuard::new(tmp_path.clone());

        let written = {
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::new(file);
            let mut count = 0_usize;
            for evt in &events {
                if let Ok(raw_line) = serde_json::to_string(evt) {
                    let secrets_scrubbed = redact_sensitive_text(&raw_line);
                    let paths_scrubbed = sanitize_path_for_export(&secrets_scrubbed, user_home);
                    let final_line = redact_sensitive_text(&paths_scrubbed);
                    writeln!(writer, "{final_line}")?;
                    count += 1;
                }
            }
            let file = writer
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            count
        };

        fs::rename(&tmp_path, dest_path)?;
        guard.disarm();
        Ok(written)
    }

    /// Offloads [`Self::dump_sanitized_jsonl_sync`] onto a dedicated background OS thread so
    /// async callers (e.g. Tokio workers) never execute blocking disk I/O (`C1-029`).
    ///
    /// # Errors
    /// Returns an I/O error if thread spawning or the sanitized atomic dump fails.
    pub async fn dump_sanitized_jsonl_async(
        &self,
        dest_path: PathBuf,
        user_home: Option<String>,
    ) -> io::Result<usize> {
        let recorder = self.clone();
        FlightDumpFuture::spawn(move || {
            recorder.dump_sanitized_jsonl_sync(&dest_path, user_home.as_deref())
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Condvar;
    use std::task::Wake;

    use tracing_subscriber::Layer as _;

    use super::*;

    struct TestWaker {
        ready: Mutex<bool>,
        cv: Condvar,
    }

    impl Wake for TestWaker {
        fn wake(self: Arc<Self>) {
            if let Ok(mut flag) = self.ready.lock() {
                *flag = true;
                self.cv.notify_all();
            }
        }
    }

    fn block_on_std<F: Future>(future: F) -> F::Output {
        let wake_state = Arc::new(TestWaker {
            ready: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&wake_state));
        let mut cx = TaskContext::from_waker(&waker);
        let mut pinned = Box::pin(future);
        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => {
                    let mut flag = wake_state.ready.lock().unwrap();
                    while !*flag {
                        flag = wake_state.cv.wait(flag).unwrap();
                    }
                    *flag = false;
                }
            }
        }
    }

    #[test]
    fn ring_buffer_evicts_oldest_and_auto_dumps_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dump_path = tmp.path().join("flight-dump.jsonl");
        let recorder = FlightRecorder::new(3, Some(dump_path.clone()));

        for idx in 0..5 {
            recorder.record(FlightEvent {
                timestamp: "2026-11-25T20:00:00Z".to_owned(),
                level: if idx == 4 { "ERROR" } else { "DEBUG" }.to_owned(),
                target: "vortex::test".to_owned(),
                message: format!("event-{idx}"),
                fields: BTreeMap::new(),
            });
        }

        let snap = recorder.snapshot();
        assert_eq!(snap.len(), 3);
        assert_eq!(snap.first().unwrap().message, "event-2");
        assert_eq!(snap.last().unwrap().message, "event-4");

        assert!(dump_path.is_file());
        let dumped = fs::read_to_string(&dump_path).unwrap();
        assert!(dumped.contains("event-2"));
        assert!(dumped.contains("event-4"));
    }

    #[test]
    fn w1_t07_flight_recorder_enforces_2mib_cap_filters_trace_leaf_precedence_and_on_record() {
        use tracing_subscriber::layer::SubscriberExt;

        let recorder = FlightRecorder::new(DEFAULT_FLIGHT_RECORDER_CAPACITY, None);
        let layer = FlightRecorderLayer::new(recorder.clone());
        let layer_probe = layer.clone();
        let subscriber = tracing_subscriber::registry()
            .with(layer.with_filter(tracing_subscriber::filter::LevelFilter::DEBUG));

        let big_payload = "A".repeat(64 * 1024);
        tracing::subscriber::with_default(subscriber, || {
            for idx in 0..2_000 {
                tracing::debug!(idx = idx, blob = %big_payload, "flood event");
            }

            let before_trace = layer_probe.on_event_invocations();
            tracing::trace!("must never be captured in flight recorder");
            assert_eq!(
                layer_probe.on_event_invocations(),
                before_trace,
                "TRACE event must be filtered before on_event"
            );

            let outer = tracing::info_span!("outer", trace_id = "TRACE_OUTER");
            let _outer_guard = outer.enter();
            let inner = tracing::info_span!(
                "inner",
                trace_id = "TRACE_INNER",
                stage = tracing::field::Empty
            );
            let _inner_guard = inner.enter();
            inner.record("stage", "probe");
            tracing::info!("span precedence event");
        });

        assert!(
            recorder.current_bytes() <= DEFAULT_FLIGHT_RECORDER_MAX_BYTES,
            "tracked bytes {} exceeded 2 MiB",
            recorder.current_bytes()
        );

        let snap = recorder.snapshot();
        let retained_bytes: usize = snap.iter().map(entry_heap_bytes).sum();
        assert!(
            retained_bytes <= DEFAULT_FLIGHT_RECORDER_MAX_BYTES,
            "retained bytes {retained_bytes} exceeded 2 MiB budget"
        );
        assert!(
            !snap.iter().any(|e| e.level == "TRACE"),
            "TRACE events must never be captured"
        );

        let precedence_evt = snap
            .iter()
            .find(|e| e.message == "span precedence event")
            .expect("precedence event missing");
        assert_eq!(
            precedence_evt.fields.get("trace_id").map(String::as_str),
            Some("TRACE_INNER"),
            "inner leaf span must override outer root span"
        );
        assert_eq!(
            precedence_evt.fields.get("stage").map(String::as_str),
            Some("probe"),
            "on_record dynamic field must be captured"
        );
        for evt in &snap {
            assert!(evt.message.len() <= MAX_FLIGHT_FIELD_BYTES);
            for v in evt.fields.values() {
                assert!(v.len() <= MAX_FLIGHT_FIELD_BYTES);
            }
        }
    }

    #[test]
    fn w1_t08_flight_recorder_sanitizes_dump_and_records_primitives() {
        use tracing_subscriber::layer::SubscriberExt;

        let tmp = tempfile::tempdir().unwrap();
        let dump_path = tmp.path().join("sanitized-flight.jsonl");
        let recorder = FlightRecorder::new(16, None);
        let subscriber =
            tracing_subscriber::registry().with(FlightRecorderLayer::new(recorder.clone()));

        let caller_tid = std::thread::current().id();
        let worker_tid_slot = Arc::new(Mutex::new(None));
        let worker_tid_probe = Arc::clone(&worker_tid_slot);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                bytes = 42_u64,
                signed = -7_i64,
                ok = true,
                ratio = 1.5_f64,
                local_path = r"C:\Users\Alice\Downloads\secret.zip",
                raw_url = "https://cdn.example/secret.zip?token=XYZ_SECRET_77",
                "dump check"
            );
        });

        let rec_clone = recorder.clone();
        let dump_clone = dump_path.clone();
        let written = block_on_std(FlightDumpFuture::spawn(move || {
            *worker_tid_probe.lock().unwrap() = Some(std::thread::current().id());
            rec_clone.dump_sanitized_jsonl_sync(&dump_clone, Some(r"C:\Users\Alice"))
        }))
        .unwrap();
        assert_eq!(written, 1);
        assert_ne!(
            *worker_tid_slot.lock().unwrap(),
            Some(caller_tid),
            "async dump must run off the calling thread"
        );

        let async_path = tmp.path().join("sanitized-flight-async.jsonl");
        let async_written = block_on_std(
            recorder
                .dump_sanitized_jsonl_async(async_path.clone(), Some(r"C:\Users\Alice".to_owned())),
        )
        .unwrap();
        assert_eq!(async_written, 1);

        for target in [&dump_path, &async_path] {
            let dumped = fs::read_to_string(target).unwrap();
            assert!(!dumped.contains("Alice"), "leaked username: {dumped}");
            assert!(!dumped.contains("XYZ_SECRET_77"), "leaked token: {dumped}");
            assert!(
                dumped.contains("<USERPROFILE>"),
                "missing placeholder: {dumped}"
            );
            assert!(
                dumped.contains("[REDACTED]"),
                "missing [REDACTED]: {dumped}"
            );
            let parsed: serde_json::Value = serde_json::from_str(dumped.trim()).unwrap();
            let fields = parsed.get("fields").unwrap();
            assert_eq!(fields.get("bytes"), Some(&serde_json::json!("42")));
            assert_eq!(fields.get("signed"), Some(&serde_json::json!("-7")));
            assert_eq!(fields.get("ok"), Some(&serde_json::json!("true")));
            assert_eq!(fields.get("ratio"), Some(&serde_json::json!("1.5")));
        }

        let leftover_tmp = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .any(|e| e.path().extension().is_some_and(|ext| ext == "tmp"));
        assert!(!leftover_tmp, "leftover .tmp file found");
    }
}
