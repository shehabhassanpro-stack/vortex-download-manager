//! Active lease chunk pumping, End-Game pre-takeover cancel flush (`C2-016`), `HTTP/2 85%`
//! lookahead trigger, and continuous `bytes=0-` stream carry-over (extracted from `range_loop.rs`
//! to keep every worker module `<= 450` Prod LOC and every function `<= 80` LOC).

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::ByteRange;
use vortex_error::ErrorCode;

use super::env::WorkerReport;
use super::io_pipeline::{SinglePrefixStream, read_chunk_paced_draining_writes};
use super::prefetch::{abort_prefetch_if_any, try_spawn_h2_prefetch};
use super::range_loop::{OpenedLease, RangeWorkerState};
use super::{
    EARLY_SPEED_MIN_BYTES, EARLY_SPEED_MIN_MS, H2_LOOKAHEAD_TRIGGER_DEN, H2_LOOKAHEAD_TRIGGER_NUM,
    LIVE_RTT_POLL_INTERVAL_MS,
};

struct ActiveLeaseCursor {
    lease_t0_ns: u64,
    last_flush: Instant,
    last_rtt_poll: Instant,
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
        let now = Instant::now();
        let now_mono_ns = self.env.clock.monotonic_ns();
        let mut lc = ActiveLeaseCursor {
            lease_t0_ns: now_mono_ns,
            last_flush: now,
            last_rtt_poll: now,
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
        self.writes.coalesced.clear();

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

            let live_m = matches!(&next_res, Ok(Some(c)) if !c.is_empty())
                .then(|| {
                    lc.last_rtt_poll.elapsed() >= Duration::from_millis(LIVE_RTT_POLL_INTERVAL_MS)
                })
                .filter(|&due| due)
                .map(|_| stream.transport_metrics());

            match self.dispatch_lease_read(next_res, live_m, &mut lc).await {
                ReadAction::Continue => {}
                ReadAction::BreakLease => break,
                ReadAction::AbortWorker => return false,
            }
        }

        self.finalize_completed_lease(http_lease, &mut lc, stream)
            .await;
        true
    }

    async fn dispatch_lease_read(
        &mut self,
        next_res: AppResult<Option<Bytes>>,
        live_m: Option<TransportMetrics>,
        lc: &mut ActiveLeaseCursor,
    ) -> ReadAction {
        match next_res {
            Ok(Some(chunk)) => {
                if self.handle_lease_chunk(chunk, lc, live_m).await {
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
        // Flush ONLY bytes strictly `< takeover` (bytes `>= takeover` are trimmed/discarded
        // by `EndGameHedgeState::victim_claim_write` inside `flush_slab` — zero overlap/hole!).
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
            self.fail_cleanly(vortex_error::VortexError::coded(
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
    ) -> bool {
        if chunk.is_empty() {
            return true;
        }
        let max_take =
            usize::try_from(lc.lease_end.saturating_sub(lc.cursor)).unwrap_or(usize::MAX);
        if chunk.len() > max_take {
            if lc.using_continuous_probe {
                lc.leftover_from_probe = Some(chunk.slice(max_take..));
            }
            chunk = chunk.slice(..max_take);
        }
        let chunk_len = chunk.len() as u64;
        if self.writes.coalesced.is_empty() {
            lc.slab_start = lc.cursor;
        }
        self.writes.coalesced.extend_from_slice(&chunk);
        lc.cursor = lc.cursor.saturating_add(chunk_len);

        self.update_chunk_telemetry_and_prefetch(chunk_len, lc, live_metrics)
            .await;

        if self
            .writes
            .should_flush(lc.cursor >= lc.lease_end, lc.last_flush)
        {
            match self.flush_slab(lc.slab_start).await {
                Ok(true) => {
                    lc.slab_start = lc.cursor;
                    lc.last_flush = Instant::now();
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
        true
    }

    async fn update_chunk_telemetry_and_prefetch(
        &mut self,
        chunk_len: u64,
        lc: &mut ActiveLeaseCursor,
        live_metrics: Option<TransportMetrics>,
    ) {
        self.tracker
            .add_live_bytes(chunk_len, &self.env.session_live_bytes);
        if self.worker_id.get() == 1 {
            self.env
                .worker_one_live_bytes
                .fetch_add(chunk_len, Ordering::Relaxed);
        }
        lc.lease_bytes_read = lc.lease_bytes_read.saturating_add(chunk_len);

        let now_mono_ns = self.env.clock.monotonic_ns();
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
            lc.last_rtt_poll = Instant::now();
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
