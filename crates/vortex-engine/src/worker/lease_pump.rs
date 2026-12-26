//! Active lease chunk pumping, `100%` HTTP/1.1 Keep-Alive trailing-EOF drain & `TH-27`
//! over-delivery rejection (`C2-033`), End-Game pre-takeover cancel flush (`C2-016`), `HTTP/2 85%`
//! lookahead trigger (`C2-037`), monotonic `Clock` pacing (`C2-038`), and continuous `bytes=0-`
//! stream carry-over.

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use vortex_application::{AppResult, ByteStream, TransportMetrics, next_stream_chunk};
use vortex_domain::ByteRange;
use vortex_error::{ErrorCode, VortexError};

use super::env::WorkerReport;
use super::io_pipeline::read_chunk_paced_draining_writes;
use super::prefetch::{abort_prefetch_if_any, try_spawn_h2_prefetch};
use super::range_loop::{OpenedLease, RangeWorkerState};
use super::unbounded::SinglePrefixStream;
use super::{
    EARLY_SPEED_MIN_BYTES, EARLY_SPEED_MIN_MS, H2_LOOKAHEAD_TRIGGER_DEN, H2_LOOKAHEAD_TRIGGER_NUM,
    LIVE_RTT_POLL_INTERVAL_NS,
};

const HTTP1_EOF_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_EMPTY_EOF_POLLS: usize = 8;

struct ActiveLeaseCursor {
    lease_t0_ns: u64,
    last_flush_ns: u64,
    last_rtt_poll_ns: u64,
    cursor: u64,
    slab_start: u64,
    lease_end: u64,
    h2_trigger: u64,
    lease_bytes_read: u64,
    using_continuous_probe: bool,
    leftover_from_probe: Option<Bytes>,
}

enum ReadAction {
    Continue,
    BreakLease,
    AbortWorker,
}

impl RangeWorkerState {
    pub(super) async fn pump_active_lease(
        &mut self,
        (http_lease, mut stream, using_continuous_probe): OpenedLease,
    ) -> bool {
        let now_mono_ns = self.env.clock.monotonic_ns();
        let mut lc = ActiveLeaseCursor {
            lease_t0_ns: now_mono_ns,
            last_flush_ns: now_mono_ns,
            last_rtt_poll_ns: now_mono_ns,
            cursor: http_lease.start(),
            slab_start: http_lease.start(),
            lease_end: http_lease.end(),
            h2_trigger: http_lease.start().saturating_add(
                (http_lease.len().saturating_mul(H2_LOOKAHEAD_TRIGGER_NUM))
                    / H2_LOOKAHEAD_TRIGGER_DEN,
            ),
            lease_bytes_read: 0,
            using_continuous_probe,
            leftover_from_probe: None,
        };
        let mut last_applied_stop = u64::MAX;
        let mut last_chunk_len = 16_384_u64;

        self.tracker
            .reset_lease(lc.cursor, lc.lease_end, now_mono_ns);
        self.writes.clear_staged();

        while lc.cursor < lc.lease_end {
            if lc.using_continuous_probe {
                let stop = self.env.probe_stop_offset.load(Ordering::Acquire);
                if stop < last_applied_stop {
                    stream.set_stop_offset(stop);
                    last_applied_stop = stop;
                }
            }
            let rem = Some(lc.lease_end.saturating_sub(lc.cursor));
            let Some(next_res) = read_chunk_paced_draining_writes(
                self.worker_id,
                stream.as_mut(),
                &mut last_chunk_len,
                rem,
                &mut self.writes,
                &self.env,
                &self.worker_cancel,
            )
            .await
            else {
                self.exit_on_cancel(lc.slab_start).await;
                return false;
            };

            let tick_ns = self.env.clock.monotonic_ns();
            let live_m = matches!(&next_res, Ok(Some(c)) if !c.is_empty())
                .then(|| tick_ns.saturating_sub(lc.last_rtt_poll_ns) >= LIVE_RTT_POLL_INTERVAL_NS)
                .filter(|&due| due)
                .map(|_| stream.transport_metrics());

            match self
                .dispatch_lease_read(next_res, live_m, tick_ns, &mut lc)
                .await
            {
                ReadAction::Continue => {}
                ReadAction::BreakLease => break,
                ReadAction::AbortWorker => return false,
            }
        }

        // C2-033 (`W2-R3-12`): On bounded HTTP `206` leases, drain the trailing `None` EOF frame
        // BEFORE dropping `stream` so `hyper::Incoming` returns the socket to the Keep-Alive pool!
        if !lc.using_continuous_probe
            && lc.cursor == lc.lease_end
            && !self.drain_bounded_lease_eof(stream.as_mut(), &lc).await
        {
            return false;
        }

        self.finalize_completed_lease(http_lease, &mut lc, stream)
            .await;
        true
    }

    async fn drain_bounded_lease_eof(
        &mut self,
        stream: &mut dyn ByteStream,
        lc: &ActiveLeaseCursor,
    ) -> bool {
        for _ in 0..MAX_EMPTY_EOF_POLLS {
            let poll_res = tokio::select! {
                biased;
                () = self.worker_cancel.cancelled() => {
                    self.exit_on_cancel(lc.slab_start).await;
                    return false;
                }
                r = tokio::time::timeout(HTTP1_EOF_DRAIN_TIMEOUT, next_stream_chunk(stream)) => r,
            };
            match poll_res {
                Ok(Ok(Some(extra))) if extra.is_empty() => {}
                Ok(Ok(Some(extra))) => {
                    // C2-033 / TH-27: Server over-delivered beyond the bounded `206` lease!
                    self.writes.poison_and_abort().await;
                    self.fail_cleanly(VortexError::coded(
                        ErrorCode::NetMalformedResponse,
                        self.env.trace_id,
                        format!(
                            "Worker {} received {} unexpected trailing bytes beyond bounded lease_end {}",
                            self.worker_id,
                            extra.len(),
                            lc.lease_end
                        ),
                    ))
                    .await;
                    return false;
                }
                Ok(Ok(None) | Err(_)) | Err(_) => return true,
            }
        }
        true
    }

    async fn dispatch_lease_read(
        &mut self,
        next_res: AppResult<Option<Bytes>>,
        live_m: Option<TransportMetrics>,
        now_ns: u64,
        lc: &mut ActiveLeaseCursor,
    ) -> ReadAction {
        match next_res {
            Ok(Some(chunk)) => {
                if self.handle_lease_chunk(chunk, lc, live_m, now_ns).await {
                    ReadAction::Continue
                } else {
                    ReadAction::AbortWorker
                }
            }
            Ok(None) => {
                if self.handle_lease_eof(lc).await {
                    ReadAction::BreakLease
                } else {
                    ReadAction::AbortWorker
                }
            }
            Err(err) => {
                let _ = self.flush_slab(lc.slab_start).await;
                self.fail_cleanly(err).await;
                ReadAction::AbortWorker
            }
        }
    }

    async fn exit_on_cancel(&mut self, slab_start: u64) {
        abort_prefetch_if_any(&mut self.prefetched_next, self.worker_id, &self.env).await;
        let _ = self.flush_slab(slab_start).await;
        let _ = self.writes.drain(self.worker_id, &self.env).await;
        self.tracker.flush_live_bytes(&self.env.session_live_bytes);
        self.tracker.clear_lease();
        self.env
            .send_report(WorkerReport::WorkerExited {
                worker_id: self.worker_id,
                retired_via_cas: false,
            })
            .await;
    }

    async fn handle_lease_eof(&mut self, lc: &ActiveLeaseCursor) -> bool {
        match self.flush_slab(lc.slab_start).await {
            Ok(true) => {}
            Ok(false) => {
                self.exit_on_cancel(lc.slab_start).await;
                return false;
            }
            Err(err) => {
                self.fail_cleanly(err).await;
                return false;
            }
        }
        if lc.cursor < lc.lease_end {
            self.fail_cleanly(VortexError::coded(
                ErrorCode::NetConnectionLost,
                self.env.trace_id,
                format!(
                    "Worker {} premature EOF at {} before lease_end {}",
                    self.worker_id, lc.cursor, lc.lease_end
                ),
            ))
            .await;
            return false;
        }
        true
    }

    async fn handle_lease_chunk(
        &mut self,
        mut chunk: Bytes,
        lc: &mut ActiveLeaseCursor,
        live_metrics: Option<TransportMetrics>,
        now_ns: u64,
    ) -> bool {
        if chunk.is_empty() {
            return true;
        }
        let max_take =
            usize::try_from(lc.lease_end.saturating_sub(lc.cursor)).unwrap_or(usize::MAX);
        if chunk.len() > max_take {
            if lc.using_continuous_probe {
                lc.leftover_from_probe = Some(chunk.slice(max_take..));
                chunk = chunk.slice(..max_take);
            } else {
                // C2-033 / TH-27: Bounded `206` lease over-delivered -> fail closed immediately!
                self.writes.poison_and_abort().await;
                self.fail_cleanly(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    self.env.trace_id,
                    format!(
                        "Worker {} received {} bytes exceeding remaining lease window {} (TH-27)",
                        self.worker_id,
                        chunk.len(),
                        max_take
                    ),
                ))
                .await;
                return false;
            }
        }

        let chunk_len = chunk.len() as u64;
        if !self.append_and_flush_chunk(&chunk, lc, now_ns).await {
            return false;
        }
        self.update_chunk_telemetry_and_prefetch(chunk_len, lc, live_metrics, now_ns)
            .await;
        true
    }

    async fn append_and_flush_chunk(
        &mut self,
        chunk: &Bytes,
        lc: &mut ActiveLeaseCursor,
        now_ns: u64,
    ) -> bool {
        let mut offset = 0_usize;
        while offset < chunk.len() {
            if self.writes.is_staged_empty() {
                lc.slab_start = lc.cursor;
                lc.last_flush_ns = now_ns;
            }
            let room = self.writes.remaining_slab_capacity().max(1);
            let step = (chunk.len() - offset).min(room);
            let Some(slice) = chunk.get(offset..offset + step) else {
                break;
            };
            if let Err(err) = self
                .writes
                .append_staged(slice, &self.worker_cancel, &self.env)
                .await
            {
                if self.worker_cancel.is_cancelled() {
                    self.exit_on_cancel(lc.slab_start).await;
                } else {
                    self.fail_cleanly(err).await;
                }
                return false;
            }
            offset += step;
            lc.cursor = lc.cursor.saturating_add(step as u64);

            if self
                .writes
                .should_flush(lc.cursor >= lc.lease_end, lc.last_flush_ns, now_ns)
            {
                match self.flush_slab(lc.slab_start).await {
                    Ok(true) => {
                        lc.slab_start = lc.cursor;
                        lc.last_flush_ns = now_ns;
                    }
                    Ok(false) => {
                        self.exit_on_cancel(lc.slab_start).await;
                        return false;
                    }
                    Err(err) => {
                        self.fail_cleanly(err).await;
                        return false;
                    }
                }
            }
        }
        true
    }

    async fn update_chunk_telemetry_and_prefetch(
        &mut self,
        chunk_len: u64,
        lc: &mut ActiveLeaseCursor,
        live_metrics: Option<TransportMetrics>,
        now_mono_ns: u64,
    ) {
        self.tracker
            .add_live_bytes(chunk_len, &self.env.session_live_bytes);
        if self.worker_id.get() == 1 {
            self.env
                .worker_one_live_bytes
                .fetch_add(chunk_len, Ordering::Relaxed);
        }
        lc.lease_bytes_read = lc.lease_bytes_read.saturating_add(chunk_len);

        let elapsed_ns = now_mono_ns.saturating_sub(lc.lease_t0_ns);
        if lc.lease_bytes_read >= EARLY_SPEED_MIN_BYTES
            && elapsed_ns >= EARLY_SPEED_MIN_MS.saturating_mul(1_000_000)
        {
            #[allow(clippy::cast_precision_loss)]
            {
                self.worker_speed_bps =
                    (lc.lease_bytes_read as f64) / ((elapsed_ns as f64 / 1e9).max(0.001));
            }
        }
        if let Some(live_m) = live_metrics {
            self.tracker.record_rtt(live_m.rtt_us, live_m.min_rtt_us);
            lc.last_rtt_poll_ns = now_mono_ns;
        }
        self.tracker.record_bytes(chunk_len, lc.cursor, now_mono_ns);

        if self.proto.using_http2
            && !lc.using_continuous_probe
            && self.prefetched_next.is_none()
            && lc.cursor >= lc.h2_trigger
            && lc.cursor < lc.lease_end
        {
            let next_span = self.clamped_lease_span(true, false);
            self.prefetched_next =
                try_spawn_h2_prefetch(self.worker_id, self.worker_speed_bps, next_span, &self.env)
                    .await;
        }
    }

    async fn finalize_completed_lease(
        &mut self,
        http_lease: ByteRange,
        lc: &mut ActiveLeaseCursor,
        stream: Box<dyn ByteStream>,
    ) {
        self.is_first_lease = false;
        self.tracker.flush_live_bytes(&self.env.session_live_bytes);
        self.tracker.clear_lease();
        let elapsed_ns = self.env.clock.monotonic_ns().saturating_sub(lc.lease_t0_ns);
        #[allow(clippy::cast_precision_loss)]
        {
            self.worker_speed_bps =
                (http_lease.len() as f64) / ((elapsed_ns as f64 / 1e9).max(0.001));
        }
        let m = stream.transport_metrics();
        self.tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        let probe_limit = self
            .env
            .probe_stop_offset
            .load(Ordering::Acquire)
            .min(self.probe_cap());
        if lc.using_continuous_probe
            && self.env.known_total.is_none_or(|tot| lc.cursor < tot)
            && lc.cursor < probe_limit
        {
            let carried: Box<dyn ByteStream> = if let Some(rem) = lc.leftover_from_probe.take() {
                Box::new(SinglePrefixStream {
                    prefix: Some(rem),
                    inner: stream,
                })
            } else {
                stream
            };
            self.carried_preopened = Some((carried, lc.cursor));
        }
        self.env.work_notify.notify_waiters();
        self.env
            .send_report(WorkerReport::LeaseFinished {
                worker_id: self.worker_id,
                rtt_us: m.rtt_us,
                min_rtt_us: m.min_rtt_us,
                is_http2: m.is_http2,
                reused_conn: m.reused_connection,
                speed_bps: self.worker_speed_bps,
            })
            .await;
    }
}
