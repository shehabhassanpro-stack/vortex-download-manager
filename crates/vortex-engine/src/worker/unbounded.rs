//! Unbounded / non-range single-stream worker and zero-copy [`SinglePrefixStream`] wrapper
//! (extracted from `io_pipeline.rs` for `<= 450` Prod LOC modularity & monotonic `Clock` pacing — `C2-038`).

#![forbid(unsafe_code)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use bytes::Bytes;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::WorkerId;
use vortex_error::VortexError;

use super::LIVE_RTT_POLL_INTERVAL_NS;
use super::env::{SharedWorkerEnv, WorkerReport};
use super::io_pipeline::{WorkerWriteQueue, read_chunk_paced};
use super::tracker::WorkerLiveTracker;

const MIN_READ_PERMIT_BYTES: u64 = 16_384;

/// Drains a non-range or unknown-size `initial_stream` sequentially from byte `0` to EOF on Worker #1.
pub(super) async fn run_unbounded_worker(
    worker_id: WorkerId,
    tracker: Arc<WorkerLiveTracker>,
    env: SharedWorkerEnv,
) {
    let Some(mut stream) = take_unbounded_stream(worker_id, &env).await else {
        return;
    };
    let mut writes = WorkerWriteQueue::new();
    let mut slab_start = 0_u64;
    let now_ns = env.clock.monotonic_ns();
    let mut last_flush_ns = now_ns;
    let mut last_rtt_poll_ns = now_ns;
    let mut announced_open = false;
    let mut last_chunk_len = MIN_READ_PERMIT_BYTES;

    loop {
        let Some(chunk_res) =
            read_chunk_paced(stream.as_mut(), &mut last_chunk_len, None, &env).await
        else {
            finish_unbounded_exit(worker_id, slab_start, &mut writes, None, &env).await;
            return;
        };
        match chunk_res {
            Ok(Some(bytes)) => {
                if bytes.is_empty() {
                    continue;
                }
                let tick_ns = env.clock.monotonic_ns();
                poll_unbounded_metrics(
                    worker_id,
                    stream.as_ref(),
                    &tracker,
                    &env,
                    &mut announced_open,
                    &mut last_rtt_poll_ns,
                    tick_ns,
                );
                if !append_unbounded_bytes(
                    worker_id,
                    &bytes,
                    &mut writes,
                    &mut slab_start,
                    &mut last_flush_ns,
                    tick_ns,
                    &env,
                )
                .await
                {
                    return;
                }
            }
            Ok(None) => {
                finish_unbounded_eof(worker_id, slab_start, &mut writes, &env).await;
                return;
            }
            Err(err) => {
                finish_unbounded_exit(worker_id, slab_start, &mut writes, Some(err), &env).await;
                return;
            }
        }
    }
}

async fn take_unbounded_stream(
    worker_id: WorkerId,
    env: &SharedWorkerEnv,
) -> Option<Box<dyn ByteStream>> {
    if worker_id.get() == 1
        && let Some(stream) = env.preopened_holder.lock().await.take()
    {
        return Some(stream);
    }
    env.send_report(WorkerReport::WorkerExited {
        worker_id,
        retired_via_cas: false,
    })
    .await;
    None
}

async fn finish_unbounded_eof(
    worker_id: WorkerId,
    slab_start: u64,
    writes: &mut WorkerWriteQueue,
    env: &SharedWorkerEnv,
) {
    let res = match writes.enqueue(worker_id, slab_start, 0.0, false, env).await {
        Ok(()) => writes.drain(worker_id, env).await,
        Err(err) => Err(err),
    };
    let report = match res {
        Ok(()) => WorkerReport::WorkerExited {
            worker_id,
            retired_via_cas: false,
        },
        Err(error) => WorkerReport::WorkerError { worker_id, error },
    };
    env.send_report(report).await;
}

async fn append_unbounded_bytes(
    worker_id: WorkerId,
    bytes: &Bytes,
    writes: &mut WorkerWriteQueue,
    slab_start: &mut u64,
    last_flush_ns: &mut u64,
    now_ns: u64,
    env: &SharedWorkerEnv,
) -> bool {
    let total_len = bytes.len() as u64;
    env.session_live_bytes
        .fetch_add(total_len, Ordering::Relaxed);
    env.worker_one_live_bytes
        .fetch_add(total_len, Ordering::Relaxed);

    let mut offset = 0_usize;
    while offset < bytes.len() {
        if writes.is_staged_empty() {
            *last_flush_ns = now_ns;
        }
        let room = writes.remaining_slab_capacity().max(1);
        let step = (bytes.len() - offset).min(room);
        let Some(slice) = bytes.get(offset..offset + step) else {
            break;
        };
        if let Err(err) = writes.append_staged(slice, &env.cancel, env).await {
            writes.poison_and_abort().await;
            env.send_report(WorkerReport::WorkerError {
                worker_id,
                error: err,
            })
            .await;
            return false;
        }
        offset += step;
        if writes.should_flush(false, *last_flush_ns, now_ns) {
            let written_len = writes.staged_len() as u64;
            if let Err(err) = writes
                .enqueue(worker_id, *slab_start, 0.0, false, env)
                .await
            {
                writes.poison_and_abort().await;
                env.send_report(WorkerReport::WorkerError {
                    worker_id,
                    error: err,
                })
                .await;
                return false;
            }
            *slab_start = slab_start.saturating_add(written_len);
            *last_flush_ns = now_ns;
        }
    }
    true
}

fn poll_unbounded_metrics(
    worker_id: WorkerId,
    stream: &dyn ByteStream,
    tracker: &WorkerLiveTracker,
    env: &SharedWorkerEnv,
    announced_open: &mut bool,
    last_rtt_poll_ns: &mut u64,
    now_ns: u64,
) {
    if !*announced_open {
        *announced_open = true;
        let m = stream.transport_metrics();
        tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        let _ = env.report_tx.try_send(WorkerReport::StreamOpened {
            worker_id,
            is_http2: m.is_http2,
            rtt_us: m.rtt_us,
            min_rtt_us: m.min_rtt_us,
            remote_ip: m.remote_ip,
        });
    } else if now_ns.saturating_sub(*last_rtt_poll_ns) >= LIVE_RTT_POLL_INTERVAL_NS {
        let m = stream.transport_metrics();
        tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        *last_rtt_poll_ns = now_ns;
    }
}

async fn finish_unbounded_exit(
    worker_id: WorkerId,
    slab_start: u64,
    writes: &mut WorkerWriteQueue,
    err_opt: Option<VortexError>,
    env: &SharedWorkerEnv,
) {
    let _ = writes.enqueue(worker_id, slab_start, 0.0, false, env).await;
    let _ = writes.drain(worker_id, env).await;
    let report = match err_opt {
        Some(error) => WorkerReport::WorkerError { worker_id, error },
        None => WorkerReport::WorkerExited {
            worker_id,
            retired_via_cas: false,
        },
    };
    env.send_report(report).await;
}

/// Prepends one leftover `Bytes` prefix slice ahead of an existing [`ByteStream`] with zero copies.
pub(super) struct SinglePrefixStream {
    pub(super) prefix: Option<Bytes>,
    pub(super) inner: Box<dyn ByteStream>,
}

impl ByteStream for SinglePrefixStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if let Some(chunk) = self.prefix.take() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        Pin::new(&mut *self.inner).poll_next_chunk(cx)
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.inner.transport_metrics()
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}
