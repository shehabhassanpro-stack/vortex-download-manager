//! Dedicated background I/O worker loop and worker-side secret redaction for
//! [`super::NonBlockingLogSink`] (`R1-T03`, `C1-015`, `C1-017`, `C1-018`, `C1-023`).

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};

use zeroize::Zeroize;

use super::{BufferPool, DEFAULT_QUEUE_CAPACITY, FlushSyncState, MAX_BATCH_LINES};
use crate::redaction::{
    might_contain_unredacted_secret, redact_sensitive_bytes, redact_sensitive_text,
};
use crate::rotation::SizeRotatingFile;

/// Abstract log output target enabling deterministic barrier-stall testing (`W1-T04`).
pub(crate) trait LogTarget: Send + 'static {
    fn write_record(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
}

impl LogTarget for SizeRotatingFile {
    fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        Self::write_record(self, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Self::flush(self)
    }
}

pub(super) enum LogWorkerCmd {
    Line(Vec<u8>),
    WakeFlush(u64),
    Shutdown,
}

struct WorkerExitGuard<'a> {
    state: &'a FlushSyncState,
}

impl Drop for WorkerExitGuard<'_> {
    fn drop(&mut self) {
        self.state.mark_exited();
    }
}

/// Scrubs suspected secrets or invalid UTF-8 exclusively on the `vortex-log-sink` worker thread,
/// returning `true` when scrubbing ran (so the caller buffer is zeroized before pool reuse).
fn write_line_with_worker_redaction<T: LogTarget>(
    target: &mut T,
    payload: &[u8],
    scratch: &mut Vec<u8>,
) -> bool {
    if !might_contain_unredacted_secret(payload) {
        let _ = target.write_record(payload);
        return false;
    }

    scratch.clear();
    let had_trailing_newline = payload.ends_with(b"\n");
    let scrubbed = match std::str::from_utf8(payload) {
        Ok(valid_utf8) => redact_sensitive_text(valid_utf8),
        Err(_) => redact_sensitive_bytes(payload),
    };
    scratch.extend_from_slice(scrubbed.as_bytes());
    if had_trailing_newline && !scratch.ends_with(b"\n") {
        scratch.push(b'\n');
    }
    let _ = target.write_record(scratch);
    scratch.zeroize();
    scratch.clear();
    true
}

fn handle_one_line<T: LogTarget>(
    target: &mut T,
    buf: Vec<u8>,
    queued_count: &AtomicUsize,
    pool: &BufferPool,
    scratch: &mut Vec<u8>,
) {
    let _ = queued_count.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_sub(1))
    });
    let had_secret = write_line_with_worker_redaction(target, &buf, scratch);
    pool.checkin(buf, had_secret);
}

fn final_bounded_drain<T: LogTarget>(
    cmd_rx: &Receiver<LogWorkerCmd>,
    target: &mut T,
    queued_count: &AtomicUsize,
    pool: &BufferPool,
    scratch: &mut Vec<u8>,
) {
    for _ in 0..DEFAULT_QUEUE_CAPACITY {
        match cmd_rx.try_recv() {
            Ok(LogWorkerCmd::Line(buf)) => {
                handle_one_line(target, buf, queued_count, pool, scratch);
            }
            Ok(LogWorkerCmd::WakeFlush(_) | LogWorkerCmd::Shutdown) => {}
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    let _ = target.flush();
}

#[derive(Default)]
struct BatchSummary {
    max_flush_seq: u64,
    saw_shutdown: bool,
    channel_empty: bool,
}

fn drain_worker_batch<T: LogTarget>(
    first_cmd: LogWorkerCmd,
    cmd_rx: &Receiver<LogWorkerCmd>,
    target: &mut T,
    queued_count: &AtomicUsize,
    pool: &BufferPool,
    scratch: &mut Vec<u8>,
) -> BatchSummary {
    let mut summary = BatchSummary::default();
    let mut drained = 0_usize;

    match first_cmd {
        LogWorkerCmd::Line(buf) => {
            handle_one_line(target, buf, queued_count, pool, scratch);
            drained = 1;
        }
        LogWorkerCmd::WakeFlush(seq) => summary.max_flush_seq = seq,
        LogWorkerCmd::Shutdown => summary.saw_shutdown = true,
    }

    while !summary.saw_shutdown && drained < MAX_BATCH_LINES {
        match cmd_rx.try_recv() {
            Ok(LogWorkerCmd::Line(buf)) => {
                handle_one_line(target, buf, queued_count, pool, scratch);
                drained += 1;
            }
            Ok(LogWorkerCmd::WakeFlush(seq)) => {
                summary.max_flush_seq = summary.max_flush_seq.max(seq);
            }
            Ok(LogWorkerCmd::Shutdown) => summary.saw_shutdown = true,
            Err(TryRecvError::Empty) => {
                summary.channel_empty = true;
                break;
            }
            Err(TryRecvError::Disconnected) => {
                summary.saw_shutdown = true;
                break;
            }
        }
    }
    summary
}

pub(super) fn run_log_worker<T: LogTarget>(
    cmd_rx: &Receiver<LogWorkerCmd>,
    mut target: T,
    queued_count: &AtomicUsize,
    pool: &BufferPool,
    flush_state: &FlushSyncState,
) {
    let _exit_guard = WorkerExitGuard { state: flush_state };
    let mut scratch = Vec::with_capacity(4 * 1024);

    loop {
        if flush_state.shutdown_flag.load(Ordering::Acquire) {
            final_bounded_drain(cmd_rx, &mut target, queued_count, pool, &mut scratch);
            return;
        }

        // Block indefinitely until at least one command arrives (0 idle wakeups!).
        let Ok(first_cmd) = cmd_rx.recv() else {
            let _ = target.flush();
            return;
        };
        #[cfg(test)]
        flush_state.worker_wakes.fetch_add(1, Ordering::Relaxed);

        let batch = drain_worker_batch(
            first_cmd,
            cmd_rx,
            &mut target,
            queued_count,
            pool,
            &mut scratch,
        );
        if batch.saw_shutdown || flush_state.shutdown_flag.load(Ordering::Acquire) {
            final_bounded_drain(cmd_rx, &mut target, queued_count, pool, &mut scratch);
            return;
        }

        let urgent_seq = flush_state.urgent_flush_seq.load(Ordering::Acquire);
        let flush_to = batch.max_flush_seq.max(urgent_seq);
        if flush_to > flush_state.completed_seq.load(Ordering::Acquire) {
            let _ = target.flush();
            flush_state.mark_flushed(flush_to);
        } else if batch.channel_empty {
            let _ = target.flush();
        }
    }
}
