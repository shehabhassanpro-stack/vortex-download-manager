//! Byte-accounted `16 MiB` [`BufferedProbeStream`] with `AbortOnDropHandle` and exact consumer-side
//! `stop_offset` enforcement (`C3-007` / `W3-R3-03`).

use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::Incoming;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use vortex_application::{AppResult, ByteStream, ByteStreamExt, TransportMetrics};
use vortex_domain::Clock;
use vortex_error::TraceId;

use crate::connector::{ActiveHttpConn, OriginKey, TransportPool};
use crate::metrics::SocketMetricsProbe;
use crate::resilience::WatchdogByteStream;
use crate::streams::HyperBodyStream;

/// Strict RAM budget (`16 MiB`) across all queued probe stream chunks (`C3-007` / `W3-R3-03`).
pub(crate) const PROBE_RAM_PUMP_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum single chunk slice (`1 MiB`) acquired against the `16 MiB` byte semaphore so oversized
/// upstream frames never deadlock semaphore acquisition (`C3-007`).
const PROBE_CHUNK_SLICE_MAX_BYTES: usize = 1024 * 1024;

/// Channel slot cap preventing unbounded metadata growth on pathological 1-byte chunk floods.
const PROBE_CHANNEL_SLOTS: usize = 4_096;

struct AbortOnDropHandle(JoinHandle<()>);

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct PermittedChunk {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
    #[cfg(test)]
    buffered_bytes: Arc<AtomicUsize>,
    #[cfg(test)]
    accounted_len: usize,
}

#[cfg(test)]
impl Drop for PermittedChunk {
    fn drop(&mut self) {
        self.buffered_bytes
            .fetch_sub(self.accounted_len, Ordering::AcqRel);
    }
}

/// Decoupled initial probe stream bounded strictly by a `16 MiB` byte [`Semaphore`],
/// immediate `AbortOnDropHandle` task teardown, and exact consumer-side `stop_offset` clipping.
pub struct BufferedProbeStream {
    rx: mpsc::Receiver<AppResult<PermittedChunk>>,
    metrics_probe: SocketMetricsProbe,
    clock: Arc<dyn Clock>,
    delivered_offset: u64,
    stop_at_offset: Arc<AtomicU64>,
    #[cfg(test)]
    buffered_bytes: Arc<AtomicUsize>,
    pump_abort: Option<AbortOnDropHandle>,
}

impl BufferedProbeStream {
    /// Current number of unread payload bytes buffered in RAM (`<= 16 MiB`).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes.load(Ordering::Acquire)
    }

    /// Spawns a bounded `16 MiB` RAM pump over any [`ByteStream`] (`C3-007` / `W3-R3-03`).
    #[must_use]
    pub fn spawn_from_stream<S>(
        stream: S,
        metrics_probe: SocketMetricsProbe,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        S: ByteStream + 'static,
    {
        let (tx, rx) = mpsc::channel::<AppResult<PermittedChunk>>(PROBE_CHANNEL_SLOTS);
        let stop_at_offset = Arc::new(AtomicU64::new(u64::MAX));
        #[cfg(test)]
        let buffered_bytes = Arc::new(AtomicUsize::new(0));
        let byte_sem = Arc::new(Semaphore::new(PROBE_RAM_PUMP_MAX_BYTES));

        let pump_stop = Arc::clone(&stop_at_offset);
        #[cfg(test)]
        let pump_buffered = Arc::clone(&buffered_bytes);
        let handle = tokio::spawn(run_probe_pump(
            stream,
            tx,
            byte_sem,
            pump_stop,
            #[cfg(test)]
            pump_buffered,
        ));

        Self {
            rx,
            metrics_probe,
            clock,
            delivered_offset: 0,
            stop_at_offset,
            #[cfg(test)]
            buffered_bytes,
            pump_abort: Some(AbortOnDropHandle(handle)),
        }
    }

    fn halt_pump(&mut self) {
        self.pump_abort = None;
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }
}

impl ByteStream for BufferedProbeStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        let limit = this.stop_at_offset.load(Ordering::Acquire);
        if this.delivered_offset >= limit {
            this.halt_pump();
            return Poll::Ready(Ok(None));
        }

        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(permitted))) => {
                let live_limit = this.stop_at_offset.load(Ordering::Acquire);
                if this.delivered_offset >= live_limit {
                    this.halt_pump();
                    return Poll::Ready(Ok(None));
                }
                let remaining = live_limit.saturating_sub(this.delivered_offset);
                let max_take = usize::try_from(remaining).unwrap_or(usize::MAX);
                let out = if permitted.bytes.len() > max_take {
                    let clipped = permitted.bytes.slice(..max_take);
                    this.delivered_offset = live_limit;
                    this.halt_pump();
                    clipped
                } else {
                    let len = permitted.bytes.len() as u64;
                    this.delivered_offset = this.delivered_offset.saturating_add(len);
                    permitted.bytes.clone()
                };
                // `permitted` drops here, releasing its byte permits and decrementing `buffered_bytes`.
                Poll::Ready(Ok(Some(out)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.halt_pump();
                Poll::Ready(Err(err))
            }
            Poll::Ready(None) => Poll::Ready(Ok(None)),
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics_probe.sample(self.clock.now_unix_ms())
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.stop_at_offset.fetch_min(stop_offset, Ordering::SeqCst);
    }
}

pub(crate) struct ProbePumpInit {
    pub body: Incoming,
    pub conn: ActiveHttpConn,
    pub origin: OriginKey,
    pub pool: TransportPool,
    pub clock: Arc<dyn Clock>,
    pub expected_total_size: Option<u64>,
    pub idle_timeout: Duration,
    pub trace_id: TraceId,
}

pub(crate) fn spawn_probe_ram_pump(init: ProbePumpInit) -> BufferedProbeStream {
    let metrics_probe = init.conn.metrics_probe().clone();
    let raw_stream = HyperBodyStream::new(
        init.body,
        (init.origin, init.conn, init.pool),
        init.expected_total_size,
        Arc::clone(&init.clock),
        init.trace_id,
    );
    let watchdog = WatchdogByteStream::new(raw_stream, init.idle_timeout, init.trace_id);
    BufferedProbeStream::spawn_from_stream(watchdog, metrics_probe, init.clock)
}

async fn run_probe_pump<S: ByteStream>(
    mut stream: S,
    tx: mpsc::Sender<AppResult<PermittedChunk>>,
    byte_sem: Arc<Semaphore>,
    stop_at_offset: Arc<AtomicU64>,
    #[cfg(test)] buffered_bytes: Arc<AtomicUsize>,
) {
    let mut pumped_bytes = 0_u64;
    loop {
        let stop_limit = stop_at_offset.load(Ordering::Acquire);
        if pumped_bytes >= stop_limit {
            break;
        }
        match stream.next_chunk().await {
            Ok(Some(mut chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                let live_limit = stop_at_offset.load(Ordering::Acquire);
                if pumped_bytes >= live_limit {
                    break;
                }
                let max_take =
                    usize::try_from(live_limit.saturating_sub(pumped_bytes)).unwrap_or(usize::MAX);
                let hit_stop = chunk.len() > max_take;
                if hit_stop {
                    chunk = chunk.slice(..max_take);
                }
                if !enqueue_chunk_slices(
                    chunk,
                    &tx,
                    &byte_sem,
                    &stop_at_offset,
                    #[cfg(test)]
                    &buffered_bytes,
                    &mut pumped_bytes,
                )
                .await
                    || hit_stop
                {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let _ = tx.send(Err(err)).await;
                break;
            }
        }
    }
}

async fn enqueue_chunk_slices(
    mut chunk: Bytes,
    tx: &mpsc::Sender<AppResult<PermittedChunk>>,
    byte_sem: &Arc<Semaphore>,
    stop_at_offset: &Arc<AtomicU64>,
    #[cfg(test)] buffered_bytes: &Arc<AtomicUsize>,
    pumped_bytes: &mut u64,
) -> bool {
    while !chunk.is_empty() {
        let live_limit = stop_at_offset.load(Ordering::Acquire);
        if *pumped_bytes >= live_limit {
            return false;
        }
        let slice_len = chunk
            .len()
            .min(PROBE_CHUNK_SLICE_MAX_BYTES)
            .min(usize::try_from(live_limit.saturating_sub(*pumped_bytes)).unwrap_or(usize::MAX));
        if slice_len == 0 {
            return false;
        }
        let piece = chunk.split_to(slice_len);
        let permits_needed = u32::try_from(slice_len).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(byte_sem)
            .acquire_many_owned(permits_needed)
            .await
        else {
            return false;
        };
        #[cfg(test)]
        buffered_bytes.fetch_add(slice_len, Ordering::AcqRel);
        let item = PermittedChunk {
            bytes: piece,
            _permit: permit,
            #[cfg(test)]
            buffered_bytes: Arc::clone(buffered_bytes),
            #[cfg(test)]
            accounted_len: slice_len,
        };
        *pumped_bytes = pumped_bytes.saturating_add(slice_len as u64);
        if tx.send(Ok(item)).await.is_err() {
            return false;
        }
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use vortex_domain::SystemClock;

    use super::*;
    use crate::metrics::WindowedMinFilter;

    struct SyntheticLargeStream {
        remaining_chunks: usize,
        chunk_size: usize,
        produced_chunks: Arc<AtomicUsize>,
        dropped_flag: Arc<AtomicBool>,
    }

    impl Drop for SyntheticLargeStream {
        fn drop(&mut self) {
            self.dropped_flag.store(true, Ordering::SeqCst);
        }
    }

    impl ByteStream for SyntheticLargeStream {
        fn poll_next_chunk(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            if self.remaining_chunks == 0 {
                return Poll::Ready(Ok(None));
            }
            self.remaining_chunks -= 1;
            self.produced_chunks.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(Some(Bytes::from(vec![0xAB_u8; self.chunk_size]))))
        }

        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }

        fn set_stop_offset(&self, _stop_offset: u64) {}
    }

    #[tokio::test]
    async fn w3_r3_03_semaphore_caps_128mib_at_16mib_clips_2mib_and_aborts_on_drop() {
        let produced = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let upstream = SyntheticLargeStream {
            remaining_chunks: 128,
            chunk_size: 1024 * 1024, // 128 MiB in 1 MiB chunks
            produced_chunks: Arc::clone(&produced),
            dropped_flag: Arc::clone(&dropped),
        };
        let probe = SocketMetricsProbe::new_protocol_only(
            None,
            true,
            false,
            Arc::new(Mutex::new(WindowedMinFilter::default())),
            None,
        );
        let mut buffered =
            BufferedProbeStream::spawn_from_stream(upstream, probe, Arc::new(SystemClock::new()));

        // Read chunk 0 (1 MiB), then pause so background pump fills strictly up to 16 MiB!
        let c0 = buffered.next_chunk().await.unwrap().unwrap();
        assert_eq!(c0.len(), 1024 * 1024);

        for _ in 0..40 {
            if buffered.buffered_bytes() >= PROBE_RAM_PUMP_MAX_BYTES {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            buffered.buffered_bytes() <= PROBE_RAM_PUMP_MAX_BYTES,
            "buffered bytes must never exceed 16 MiB, got {}",
            buffered.buffered_bytes()
        );
        assert!(
            produced.load(Ordering::SeqCst) <= 18,
            "pump must block at 16 MiB permits instead of reading all 128 MiB, produced={}",
            produced.load(Ordering::SeqCst)
        );

        // Set exact 2 MiB stop_offset -> delivers exactly 1 more MiB (total 2,097,152 B) and halts!
        buffered.set_stop_offset(2 * 1024 * 1024);
        let c1 = buffered.next_chunk().await.unwrap().unwrap();
        assert_eq!(c1.len(), 1024 * 1024);
        assert!(buffered.next_chunk().await.unwrap().is_none());

        // Dropping stream guarantees pump task is aborted and upstream stream drops immediately.
        drop(buffered);
        for _ in 0..20 {
            if dropped.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            dropped.load(Ordering::SeqCst),
            "AbortOnDropHandle must abort pump and drop upstream stream immediately"
        );
    }
}
