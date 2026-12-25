//! Zero-box HTTP [`ByteStream`] adapters and bounded `16 MiB` RAM probe pump (`C1-076`).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Incoming};
use tokio::sync::mpsc;
use vortex_application::{AppResult, ByteStream, ByteStreamExt, TransportMetrics};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::connector::{ActiveHttpConn, OriginKey, TransportPool};
use crate::metrics::SocketMetricsProbe;
use crate::resilience::WatchdogByteStream;

/// Bounded `16 MiB` probe stream RAM buffer (`256 * 64 KiB` slots) for `0ms` effective start (`§8.2`).
const PROBE_CHANNEL_SLOTS: usize = 256;

pub(crate) struct EmptyByteStream {
    pub(crate) metrics: TransportMetrics,
}

impl ByteStream for EmptyByteStream {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(None))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

pub(crate) struct HyperBodyStream {
    pub(crate) body: Option<Incoming>,
    pub(crate) conn: Option<(OriginKey, ActiveHttpConn, TransportPool)>,
    pub(crate) expected_remaining: Option<u64>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) trace_id: TraceId,
}

impl HyperBodyStream {
    fn abort_conn(&mut self) {
        self.body = None;
        if let Some((origin, conn, pool)) = self.conn.take() {
            pool.release_aborted(&origin, conn);
        }
    }
}

impl Drop for HyperBodyStream {
    fn drop(&mut self) {
        self.abort_conn();
    }
}

impl ByteStream for HyperBodyStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        loop {
            let Some(body) = this.body.as_mut() else {
                return Poll::Ready(Ok(None));
            };
            match Pin::new(body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        if let Some(rem) = &mut this.expected_remaining {
                            let len = data.len() as u64;
                            if len > *rem {
                                let expected = *rem;
                                this.abort_conn();
                                return Poll::Ready(Err(VortexError::coded(
                                    ErrorCode::NetMalformedResponse,
                                    this.trace_id,
                                    format!(
                                        "Server over-delivered {len} bytes exceeding expected remaining {expected} bytes (TH-27)"
                                    ),
                                )));
                            }
                            *rem -= len;
                        }
                        return Poll::Ready(Ok(Some(data)));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.abort_conn();
                    return Poll::Ready(Err(VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        this.trace_id,
                        format!("Mid-stream HTTP read error: {err}"),
                    )));
                }
                Poll::Ready(None) => {
                    this.body = None;
                    if let Some(rem) = this.expected_remaining
                        && rem > 0
                    {
                        this.abort_conn();
                        return Poll::Ready(Err(VortexError::coded(
                            ErrorCode::NetConnectionLost,
                            this.trace_id,
                            format!("Premature EOF: {rem} bytes missing from HTTP body"),
                        )));
                    }
                    if let Some((origin, conn, pool)) = this.conn.take() {
                        pool.checkin(origin, conn);
                    }
                    return Poll::Ready(Ok(None));
                }
            }
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.conn
            .as_ref()
            .map_or_else(TransportMetrics::default, |(_, c, _)| {
                c.metrics_probe().sample(self.clock.now_unix_ms())
            })
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

pub(crate) struct BufferedProbeStream {
    rx: mpsc::Receiver<AppResult<Bytes>>,
    metrics_probe: SocketMetricsProbe,
    clock: Arc<dyn Clock>,
    stop_at_offset: Arc<AtomicU64>,
}

impl ByteStream for BufferedProbeStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Ok(Some(bytes))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(err)),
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_probe_ram_pump(
    body: Incoming,
    conn: ActiveHttpConn,
    origin: OriginKey,
    pool: TransportPool,
    clock: Arc<dyn Clock>,
    expected_total_size: Option<u64>,
    idle_timeout: Duration,
    trace_id: TraceId,
) -> BufferedProbeStream {
    let (tx, rx) = mpsc::channel::<AppResult<Bytes>>(PROBE_CHANNEL_SLOTS);
    let metrics_probe = conn.metrics_probe().clone();
    let pump_clock = Arc::clone(&clock);
    let stop_at_offset = Arc::new(AtomicU64::new(u64::MAX));
    let pump_stop = Arc::clone(&stop_at_offset);

    tokio::spawn(async move {
        let raw_stream = HyperBodyStream {
            body: Some(body),
            conn: Some((origin, conn, pool)),
            expected_remaining: expected_total_size,
            clock: pump_clock,
            trace_id,
        };
        let mut watchdog = WatchdogByteStream::new(raw_stream, idle_timeout, trace_id);
        let mut pumped_bytes = 0_u64;
        loop {
            let stop_limit = pump_stop.load(Ordering::Acquire);
            if pumped_bytes >= stop_limit {
                // Zero-waste stop (`P1.7-T03`): stop pumping past Worker #1's stolen split boundary!
                break;
            }
            match watchdog.next_chunk().await {
                Ok(Some(mut chunk)) => {
                    let live_limit = pump_stop.load(Ordering::Acquire);
                    if pumped_bytes >= live_limit {
                        break;
                    }
                    let max_take = usize::try_from(live_limit - pumped_bytes).unwrap_or(usize::MAX);
                    let hit_stop = chunk.len() > max_take;
                    if hit_stop {
                        chunk = chunk.slice(..max_take);
                    }
                    pumped_bytes = pumped_bytes.saturating_add(chunk.len() as u64);
                    if tx.send(Ok(chunk)).await.is_err() || hit_stop || pumped_bytes >= live_limit {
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
    });

    BufferedProbeStream {
        rx,
        metrics_probe,
        clock,
        stop_at_offset,
    }
}
