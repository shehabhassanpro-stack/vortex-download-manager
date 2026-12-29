//! Zero-idle-wakeup non-blocking log sink and pooled-buffer `SinkLineWriter`
//! (`R1-T03`, `C1-015`, `C1-017`, `C1-018`, `C1-021`, `C1-023`).

mod worker;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::{Level, Metadata};
use zeroize::Zeroize;

use crate::rotation::{RotatingFileConfig, SizeRotatingFile};
use worker::{LogTarget, LogWorkerCmd, run_log_worker};

/// Bounded queue depth for non-blocking log delivery (`4,096` slots, `C1-015`).
const DEFAULT_QUEUE_CAPACITY: usize = 4_096;

/// Reserve head-room slots exclusively for `ERROR`/`WARN` events under flood pressure.
const PRIORITY_RESERVE_THRESHOLD: usize = 512;

/// Maximum log lines drained per worker wake before re-checking flush/shutdown (`C1-015`).
const MAX_BATCH_LINES: usize = 256;

/// Maximum number of reusable `Vec<u8>` buffers kept in the lock-free-on-contention pool (`C1-018`).
const BUFFER_POOL_CAPACITY: usize = 128;

/// Initial capacity for newly allocated line buffers.
const DEFAULT_LINE_BUF_CAPACITY: usize = 512;

/// Upper capacity cap for pooled buffers so an unusually large line is never retained forever.
const MAX_POOLED_BUF_CAPACITY: usize = 16 * 1024;

/// Maximum time [`LogWorkerGuard::drop`] spends waiting on pending log flush (`<= 250ms`).
const DROP_FLUSH_BUDGET: Duration = Duration::from_millis(250);

/// Maximum time [`LogWorkerGuard::drop`] waits for the worker thread to exit after shutdown signal.
const DROP_EXIT_BUDGET: Duration = Duration::from_millis(40);

/// Non-blocking bounded `Vec<u8>` buffer pool achieving zero steady-state allocations on callers.
#[derive(Clone)]
pub(super) struct BufferPool {
    free: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl BufferPool {
    fn new() -> Self {
        Self {
            free: Arc::new(Mutex::new(Vec::with_capacity(BUFFER_POOL_CAPACITY))),
        }
    }

    fn checkout(&self) -> Vec<u8> {
        if let Ok(mut guard) = self.free.try_lock()
            && let Some(mut buf) = guard.pop()
        {
            buf.clear();
            return buf;
        }
        Vec::with_capacity(DEFAULT_LINE_BUF_CAPACITY)
    }

    pub(super) fn checkin(&self, mut buf: Vec<u8>, wipe_secrets: bool) {
        if wipe_secrets {
            buf.zeroize();
        }
        buf.clear();
        if buf.capacity() > MAX_POOLED_BUF_CAPACITY {
            return;
        }
        if let Ok(mut guard) = self.free.try_lock()
            && guard.len() < BUFFER_POOL_CAPACITY
        {
            guard.push(buf);
        }
    }
}

pub(super) struct FlushSyncState {
    pub(super) requested_seq: AtomicU64,
    pub(super) completed_seq: AtomicU64,
    pub(super) urgent_flush_seq: AtomicU64,
    pub(super) shutdown_flag: AtomicBool,
    pub(super) worker_exited: AtomicBool,
    cv_lock: Mutex<()>,
    cv: Condvar,
    #[cfg(test)]
    pub(super) worker_wakes: AtomicU64,
}

impl FlushSyncState {
    fn new() -> Self {
        Self {
            requested_seq: AtomicU64::new(0),
            completed_seq: AtomicU64::new(0),
            urgent_flush_seq: AtomicU64::new(0),
            shutdown_flag: AtomicBool::new(false),
            worker_exited: AtomicBool::new(false),
            cv_lock: Mutex::new(()),
            cv: Condvar::new(),
            #[cfg(test)]
            worker_wakes: AtomicU64::new(0),
        }
    }

    pub(super) fn mark_flushed(&self, seq: u64) {
        let _guard = self.cv_lock.lock();
        self.completed_seq.fetch_max(seq, Ordering::AcqRel);
        self.cv.notify_all();
    }

    pub(super) fn mark_exited(&self) {
        let req = self.requested_seq.load(Ordering::Acquire);
        let _guard = self.cv_lock.lock();
        self.completed_seq.fetch_max(req, Ordering::AcqRel);
        self.worker_exited.store(true, Ordering::Release);
        self.cv.notify_all();
    }
}

fn saturating_atomic_inc(atom: &AtomicU64) {
    let _ = atom.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_add(1))
    });
}

/// Non-blocking bounded log sink ensuring logging never stalls Tokio or hot-path download loops.
///
/// Uses a single unified `4,096`-slot channel with zero idle wakeups, reserves `512` slots for
/// `ERROR`/`WARN` under flood pressure, pools line buffers, and executes all redaction exclusively
/// on the dedicated `vortex-log-sink` worker thread (`C1-015`, `C1-017`, `C1-018`, `C1-023`).
#[derive(Clone)]
pub struct NonBlockingLogSink {
    cmd_tx: SyncSender<LogWorkerCmd>,
    queued_count: Arc<AtomicUsize>,
    dropped_counter: Arc<AtomicU64>,
    pool: BufferPool,
}

/// RAII guard coordinating bounded non-blocking flush and clean teardown of `vortex-log-sink`.
pub struct LogWorkerGuard {
    cmd_tx: SyncSender<LogWorkerCmd>,
    flush_state: Arc<FlushSyncState>,
    worker: Option<JoinHandle<()>>,
}

impl LogWorkerGuard {
    /// Requests a non-blocking flush and waits at most `timeout` for completion (`C1-015`).
    ///
    /// Never blocks on a full log channel; returns `true` if the flush completed within `timeout`.
    #[must_use]
    pub fn flush_bounded(&self, timeout: Duration) -> bool {
        if self.flush_state.worker_exited.load(Ordering::Acquire) {
            return true;
        }
        let target = self
            .flush_state
            .requested_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if self
            .cmd_tx
            .try_send(LogWorkerCmd::WakeFlush(target))
            .is_err()
        {
            self.flush_state
                .urgent_flush_seq
                .fetch_max(target, Ordering::AcqRel);
        }

        let deadline = Instant::now().checked_add(timeout);
        let Ok(mut guard) = self.flush_state.cv_lock.lock() else {
            return false;
        };
        loop {
            if self.flush_state.completed_seq.load(Ordering::Acquire) >= target
                || self.flush_state.worker_exited.load(Ordering::Acquire)
            {
                return true;
            }
            let remaining = deadline.map_or(Duration::ZERO, |dl| {
                dl.saturating_duration_since(Instant::now())
            });
            if remaining.is_zero() {
                return false;
            }
            let Ok((next_guard, wait_res)) = self.flush_state.cv.wait_timeout(guard, remaining)
            else {
                return false;
            };
            guard = next_guard;
            if wait_res.timed_out() {
                return self.flush_state.completed_seq.load(Ordering::Acquire) >= target
                    || self.flush_state.worker_exited.load(Ordering::Acquire);
            }
        }
    }

    /// Flushes pending log entries to disk within a `2s` upper bound.
    pub fn flush(&self) {
        let _ = self.flush_bounded(Duration::from_secs(2));
    }

    #[cfg(test)]
    pub(crate) fn worker_wake_count(&self) -> u64 {
        self.flush_state.worker_wakes.load(Ordering::Relaxed)
    }
}

impl Drop for LogWorkerGuard {
    fn drop(&mut self) {
        let flushed = self.flush_bounded(DROP_FLUSH_BUDGET);
        self.flush_state
            .shutdown_flag
            .store(true, Ordering::Release);
        let _ = self.cmd_tx.try_send(LogWorkerCmd::Shutdown);

        if flushed {
            let deadline = Instant::now().checked_add(DROP_EXIT_BUDGET);
            if let Ok(mut guard) = self.flush_state.cv_lock.lock() {
                while !self.flush_state.worker_exited.load(Ordering::Acquire) {
                    let remaining = deadline.map_or(Duration::ZERO, |dl| {
                        dl.saturating_duration_since(Instant::now())
                    });
                    if remaining.is_zero() {
                        break;
                    }
                    match self.flush_state.cv.wait_timeout(guard, remaining) {
                        Ok((next, res)) => {
                            guard = next;
                            if res.timed_out() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        if self.flush_state.worker_exited.load(Ordering::Acquire)
            && let Some(handle) = self.worker.take()
        {
            let _ = handle.join();
        }
    }
}

impl NonBlockingLogSink {
    /// Spawns a dedicated `vortex-log-sink` background I/O thread backed by [`SizeRotatingFile`].
    ///
    /// # Errors
    /// Returns an I/O error if the log file cannot be opened or the thread cannot be spawned.
    pub fn spawn(
        config: RotatingFileConfig,
        dropped_counter: Arc<AtomicU64>,
    ) -> io::Result<(Self, LogWorkerGuard)> {
        let rotating = SizeRotatingFile::open(config)?;
        Self::spawn_with_target(rotating, dropped_counter)
    }

    pub(crate) fn spawn_with_target<T: LogTarget>(
        target: T,
        dropped_counter: Arc<AtomicU64>,
    ) -> io::Result<(Self, LogWorkerGuard)> {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<LogWorkerCmd>(DEFAULT_QUEUE_CAPACITY);
        let queued_count = Arc::new(AtomicUsize::new(0));
        let pool = BufferPool::new();
        let flush_state = Arc::new(FlushSyncState::new());

        let w_queued = Arc::clone(&queued_count);
        let w_pool = pool.clone();
        let w_flush = Arc::clone(&flush_state);

        let worker = thread::Builder::new()
            .name("vortex-log-sink".to_owned())
            .spawn(move || {
                run_log_worker(&cmd_rx, target, &w_queued, &w_pool, &w_flush);
            })?;

        let sink = Self {
            cmd_tx: cmd_tx.clone(),
            queued_count,
            dropped_counter,
            pool,
        };
        let guard = LogWorkerGuard {
            cmd_tx,
            flush_state,
            worker: Some(worker),
        };
        Ok((sink, guard))
    }

    /// Enqueues a single log line without ever blocking the caller.
    pub fn send_line(&self, line: Vec<u8>, high_priority: bool) {
        let low_prio_cap = DEFAULT_QUEUE_CAPACITY.saturating_sub(PRIORITY_RESERVE_THRESHOLD);
        if !high_priority && self.queued_count.load(Ordering::Relaxed) >= low_prio_cap {
            self.pool.checkin(line, true);
            saturating_atomic_inc(&self.dropped_counter);
            return;
        }
        match self.cmd_tx.try_send(LogWorkerCmd::Line(line)) {
            Ok(()) => {
                self.queued_count.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(cmd) | TrySendError::Disconnected(cmd)) => {
                if let LogWorkerCmd::Line(dropped_buf) = cmd {
                    self.pool.checkin(dropped_buf, true);
                }
                saturating_atomic_inc(&self.dropped_counter);
            }
        }
    }

    /// Creates a pooled [`SinkLineWriter`] for writing one formatted record into this sink.
    #[must_use]
    pub fn line_writer(&self, high_priority: bool) -> SinkLineWriter {
        SinkLineWriter {
            sink: self.clone(),
            high_priority,
            buf: self.pool.checkout(),
        }
    }

    /// Total number of log events dropped due to bounded queue saturation.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped_counter.load(Ordering::Relaxed)
    }
}

/// Pooled line-buffering writer forwarding formatted log lines into [`NonBlockingLogSink`].
///
/// Performs zero regex/JSON redaction or `String` allocation on caller threads; all scrubbing
/// (including fail-closed non-UTF-8 scrubbing) runs on the `vortex-log-sink` worker thread.
pub struct SinkLineWriter {
    sink: NonBlockingLogSink,
    high_priority: bool,
    buf: Vec<u8>,
}

impl io::Write for SinkLineWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SinkLineWriter {
    fn drop(&mut self) {
        let payload = std::mem::take(&mut self.buf);
        if payload.is_empty() {
            self.sink.pool.checkin(payload, false);
            return;
        }
        self.sink.send_line(payload, self.high_priority);
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for NonBlockingLogSink {
    type Writer = SinkLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.line_writer(false)
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        self.line_writer(*meta.level() <= Level::WARN)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Write;
    use std::sync::Barrier;

    use super::*;

    struct StallingTarget {
        entered: Arc<Barrier>,
        release: Arc<Mutex<bool>>,
        release_cv: Arc<Condvar>,
        stalled_once: bool,
    }

    impl LogTarget for StallingTarget {
        fn write_record(&mut self, _bytes: &[u8]) -> io::Result<()> {
            if !self.stalled_once {
                self.stalled_once = true;
                self.entered.wait();
                let guard = self.release.lock().unwrap();
                let _released_guard = self
                    .release_cv
                    .wait_while(guard, |released| !*released)
                    .unwrap();
            }
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn w1_t04_idle_zero_wakeups_and_bounded_drop_under_stalled_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig::production_defaults(tmp.path().to_path_buf(), "idle");
        let (idle_sink, idle_guard) =
            NonBlockingLogSink::spawn(cfg, Arc::new(AtomicU64::new(0))).unwrap();
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            idle_guard.worker_wake_count(),
            0,
            "idle log sink must perform 0 wakeups"
        );
        drop(idle_sink);
        drop(idle_guard);

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Mutex::new(false));
        let release_cv = Arc::new(Condvar::new());
        let target = StallingTarget {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            release_cv: Arc::clone(&release_cv),
            stalled_once: false,
        };
        let dropped = Arc::new(AtomicU64::new(0));
        let (sink, guard) = NonBlockingLogSink::spawn_with_target(target, dropped).unwrap();

        sink.send_line(b"{\"msg\":\"stall-trigger\"}\n".to_vec(), true);
        entered.wait();

        let mut producers = Vec::new();
        for tid in 0..4_u32 {
            let s = sink.clone();
            producers.push(thread::spawn(move || {
                let mut worst_us = 0_u128;
                for i in 0..1_600_u32 {
                    let start = Instant::now();
                    let mut w = s.line_writer(tid == 0);
                    let _ = writeln!(w, "{{\"t\":{tid},\"i\":{i}}}");
                    drop(w);
                    let elapsed_us = start.elapsed().as_micros();
                    if elapsed_us > worst_us {
                        worst_us = elapsed_us;
                    }
                }
                worst_us
            }));
        }
        for p in producers {
            let _ = p.join().unwrap();
        }
        assert!(
            sink.dropped_count() > 0,
            "saturating 6,400 lines into 4,096 stalled slots must increment dropped_count"
        );

        let drop_start = Instant::now();
        drop(guard);
        let drop_elapsed = drop_start.elapsed();
        assert!(
            drop_elapsed <= Duration::from_millis(300),
            "LogWorkerGuard::drop hung on full channel / stalled sink: {drop_elapsed:?}"
        );

        {
            let mut rel = release.lock().unwrap();
            *rel = true;
            release_cv.notify_all();
        }
    }
}
