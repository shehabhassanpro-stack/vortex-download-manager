//! Range-capable worker loop, protocol-aware long desynchronized leases, `HTTP/2 85%` lookahead
//! stream prefetch (`0.0 ms` RTT renewal gap — `P1.8-T07` / `ADR-022`), and continuous `bytes=0-`
//! probe stream reuse (`P1.7-T03`).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::{
    ByteRange, LEASE_ALIGN_BYTES, LeaseDecision, SegmentationPolicy, WorkerId,
    clamp_lease_span_to_ceiling, compute_chunk_lease_bytes_for_protocol, effective_lease_ceiling,
};
use vortex_error::{ErrorCode, VortexError};

use super::io_pipeline::{
    PendingDiskWrite, SinglePrefixStream, WorkerWriteQueue, drain_inflight_writes,
    read_chunk_paced, run_unbounded_worker,
};
use super::scaling::WorkerLiveTracker;
use super::session::{SharedWorkerEnv, WorkerReport};
use super::{
    EARLY_SPEED_MIN_BYTES, EARLY_SPEED_MIN_MS, H2_LOOKAHEAD_TRIGGER_DEN, H2_LOOKAHEAD_TRIGGER_NUM,
    LIVE_RTT_POLL_INTERVAL_MS,
};

/// Background `HTTP/2 85%` lookahead stream-open handle (`P1.8-T07` / `ADR-022`).
pub(super) type PrefetchedStreamHandle =
    tokio::task::JoinHandle<AppResult<(Box<dyn ByteStream>, TransportMetrics)>>;

/// Aborts any pending `HTTP/2 85%` lookahead stream open and rolls back its unused lease tail.
pub(super) async fn abort_prefetch_if_any(
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    worker_id: WorkerId,
    env: &SharedWorkerEnv,
) {
    if let Some((pf_range, pf_handle)) = prefetched.take() {
        pf_handle.abort();
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
    }
}

/// Cleanly aborts any prefetched handle, drains all in-flight writes, clears the live tracker,
/// and reports `err` to `DownloadActor`.
pub(super) async fn fail_worker_cleanly(
    worker_id: WorkerId,
    err: VortexError,
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    inflight: &mut VecDeque<PendingDiskWrite>,
    tracker: &WorkerLiveTracker,
    env: &SharedWorkerEnv,
) {
    abort_prefetch_if_any(prefetched, worker_id, env).await;
    let _ = drain_inflight_writes(worker_id, inflight, env).await;
    tracker.clear_lease();
    let msg = WorkerReport::WorkerError {
        worker_id,
        error: err,
    };
    let _ = env.report_tx.send(msg).await;
}

/// Entrypoint for every spawned transfer worker (dispatches non-range/unknown-size streams to
/// [`run_unbounded_worker`] and range-capable downloads to the adaptive lease loop).
pub(super) async fn run_worker_loop(
    worker_id: WorkerId,
    tracker: Arc<WorkerLiveTracker>,
    env: SharedWorkerEnv,
) {
    if !env.supports_range || env.known_total.is_none() {
        run_unbounded_worker(worker_id, tracker, env).await;
        return;
    }
    RangeWorkerState::new(worker_id, tracker, env).run().await;
}

enum Step<T> {
    Ready(T),
    Continue,
    Break,
    Return,
}

type OpenedLease = (ByteRange, Box<dyn ByteStream>, bool);

#[derive(Default)]
struct ProtoState {
    warm_conn: bool,
    using_http2: bool,
}

struct ActiveLeaseCursor {
    lease_t0: Instant,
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

struct RangeWorkerState {
    worker_id: WorkerId,
    tracker: Arc<WorkerLiveTracker>,
    env: SharedWorkerEnv,
    worker_speed_bps: f64,
    rtt_secs: f64,
    proto: ProtoState,
    is_first_lease: bool,
    has_active_assignment: bool,
    carried_preopened: Option<(Box<dyn ByteStream>, u64)>,
    writes: WorkerWriteQueue,
    prefetched_next: Option<(ByteRange, PrefetchedStreamHandle)>,
}

impl RangeWorkerState {
    fn new(worker_id: WorkerId, tracker: Arc<WorkerLiveTracker>, env: SharedWorkerEnv) -> Self {
        Self {
            worker_id,
            tracker,
            env,
            worker_speed_bps: 1_048_576.0,
            rtt_secs: 0.025,
            proto: ProtoState::default(),
            is_first_lease: true,
            has_active_assignment: false,
            carried_preopened: None,
            writes: WorkerWriteQueue::new(),
            prefetched_next: None,
        }
    }

    async fn flush_slab(&mut self, slab_start: u64) -> AppResult<()> {
        let (wid, spd) = (self.worker_id, self.worker_speed_bps);
        self.writes
            .enqueue(wid, slab_start, spd, true, &self.env)
            .await
    }

    async fn fail_cleanly(&mut self, err: VortexError) {
        let wid = self.worker_id;
        let (pf, inf) = (&mut self.prefetched_next, &mut self.writes.inflight);
        fail_worker_cleanly(wid, err, pf, inf, &self.tracker, &self.env).await;
    }

    fn emit_stream_opened(&self, m: &TransportMetrics) {
        self.tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        let opened = WorkerReport::StreamOpened {
            worker_id: self.worker_id,
            is_http2: m.is_http2,
            rtt_us: m.rtt_us,
            min_rtt_us: m.min_rtt_us,
            remote_ip: m.remote_ip,
        };
        let _ = self.env.report_tx.try_send(opened);
    }

    fn record_opened_metrics(&mut self, metrics: TransportMetrics) {
        self.proto.warm_conn = metrics.reused_connection;
        self.proto.using_http2 = metrics.is_http2;
        if let Some(us) = metrics.rtt_us {
            #[allow(clippy::cast_precision_loss)]
            {
                self.rtt_secs = (us as f64 / 1_000_000.0).clamp(0.000_1, 5.0);
            }
        }
        self.emit_stream_opened(&metrics);
    }

    async fn run(&mut self) {
        loop {
            if self.env.cancel.is_cancelled() {
                break;
            }
            // Graceful `BBRv3` / `AIMD` step-down retirement at lease boundary (never retire Worker #1!)
            let desired = self.env.target_workers_atomic.load(Ordering::Acquire);
            let current_active = self.env.active_worker_count.load(Ordering::Acquire);
            if self.worker_id.get() > 1 && current_active > desired {
                abort_prefetch_if_any(&mut self.prefetched_next, self.worker_id, &self.env).await;
                let _ = self.writes.drain(self.worker_id, &self.env).await;
                let mut map = self.env.shared_map.lock().await;
                let _ = map.abort_and_reclaim_worker(self.worker_id);
                break;
            }

            let step = if let Some((pf_range, pf_handle)) = self.prefetched_next.take() {
                self.consume_prefetched_stream(pf_range, pf_handle).await
            } else {
                match self.acquire_next_lease().await {
                    Step::Ready((lease, w1_split)) => {
                        self.open_or_reuse_stream(lease, w1_split).await
                    }
                    Step::Continue => Step::Continue,
                    Step::Break => Step::Break,
                    Step::Return => Step::Return,
                }
            };
            let opened = match step {
                Step::Ready(lease) => lease,
                Step::Continue => continue,
                Step::Break => break,
                Step::Return => return,
            };
            if !self.pump_active_lease(opened).await {
                return;
            }
        }

        abort_prefetch_if_any(&mut self.prefetched_next, self.worker_id, &self.env).await;
        if let Err(err) = self.writes.drain(self.worker_id, &self.env).await {
            self.fail_cleanly(err).await;
            return;
        }
        self.tracker.clear_lease();
        let exited = WorkerReport::WorkerExited {
            worker_id: self.worker_id,
        };
        let _ = self.env.report_tx.send(exited).await;
    }

    async fn consume_prefetched_stream(
        &mut self,
        pf_range: ByteRange,
        mut pf_handle: PrefetchedStreamHandle,
    ) -> Step<OpenedLease> {
        let join_res = tokio::select! {
            biased;
            () = self.env.cancel.cancelled() => {
                pf_handle.abort();
                let mut map = self.env.shared_map.lock().await;
                SegmentationPolicy::rollback_prefetched_lease(&mut map, self.worker_id, pf_range);
                return Step::Break;
            }
            r = &mut pf_handle => r,
        };
        let opened = join_res.unwrap_or_else(|e| {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                self.env.trace_id,
                format!("H2 lookahead prefetch task panicked: {e}"),
            ))
        });
        match opened {
            Ok((stream, metrics)) => {
                self.record_opened_metrics(metrics);
                Step::Ready((pf_range, stream, false))
            }
            Err(err) => {
                {
                    let mut map = self.env.shared_map.lock().await;
                    SegmentationPolicy::rollback_prefetched_lease(
                        &mut map,
                        self.worker_id,
                        pf_range,
                    );
                }
                self.fail_cleanly(err).await;
                Step::Return
            }
        }
    }

    fn probe_cap(&self) -> u64 {
        self.env
            .req
            .max_chunk_lease_bytes
            .map_or(u64::MAX, effective_lease_ceiling)
    }

    fn clamped_lease_span(&self, is_http2: bool, is_first_lease: bool) -> u64 {
        let raw = compute_chunk_lease_bytes_for_protocol(
            self.worker_speed_bps,
            is_http2,
            self.worker_id,
            is_first_lease,
            self.env.known_total,
        );
        clamp_lease_span_to_ceiling(raw, self.env.req.max_chunk_lease_bytes)
    }

    async fn acquire_next_lease(&mut self) -> Step<(ByteRange, Option<u64>)> {
        let mut lease_span = self.clamped_lease_span(self.proto.using_http2, self.is_first_lease);
        let cap = self.probe_cap();
        if let Some((_, pos)) = self.carried_preopened
            && cap < u64::MAX
            && pos < cap
        {
            lease_span = lease_span.min(cap.saturating_sub(pos).max(LEASE_ALIGN_BYTES));
        }
        let mut exhausted_assignment = false;

        if self.has_active_assignment {
            let mut map = self.env.shared_map.lock().await;
            if map.is_complete() {
                return Step::Break;
            }
            let (wid, spd) = (self.worker_id, self.worker_speed_bps);
            if let Some(next_range) =
                SegmentationPolicy::advance_active_lease(&mut map, wid, lease_span, spd)
            {
                return Step::Ready((next_range, None));
            }
            exhausted_assignment = true;
        }

        // Only drain in-flight writes when transitioning to a completely new gap/stolen segment!
        if exhausted_assignment {
            if let Err(err) = self.writes.drain(self.worker_id, &self.env).await {
                self.fail_cleanly(err).await;
                return Step::Return;
            }
            self.has_active_assignment = false;
        }

        let decision = {
            let mut map = self.env.shared_map.lock().await;
            if map.is_complete() {
                return Step::Break;
            }
            SegmentationPolicy::acquire_next_lease_with_span(
                &mut map,
                self.worker_id,
                lease_span,
                self.worker_speed_bps,
                self.rtt_secs,
                self.proto.warm_conn,
            )
        };
        match decision {
            LeaseDecision::ContinuedExisting { http_lease }
            | LeaseDecision::ClaimedUnassigned { http_lease, .. } => {
                self.has_active_assignment = true;
                return Step::Ready((http_lease, None));
            }
            LeaseDecision::StoleUnleasedTail {
                victim_worker,
                stolen_range,
                http_lease,
            } => {
                self.has_active_assignment = true;
                let w1_split = (victim_worker.get() == 1).then_some(stolen_range.start());
                return Step::Ready((http_lease, w1_split));
            }
            LeaseDecision::NoWorkAvailable => {}
        }

        if let Err(err) = self.writes.drain(self.worker_id, &self.env).await {
            self.fail_cleanly(err).await;
            return Step::Return;
        }
        tokio::select! {
            () = self.env.cancel.cancelled() => Step::Break,
            () = tokio::time::sleep(Duration::from_millis(15)) => {
                if self.env.shared_map.lock().await.is_complete() { Step::Break } else { Step::Continue }
            }
        }
    }

    async fn open_or_reuse_stream(
        &mut self,
        http_lease: ByteRange,
        stolen_from_w1_start: Option<u64>,
    ) -> Step<OpenedLease> {
        // Reuse continuous `probe_and_stream` whenever `http_lease` lies within its bounded span.
        let probe_cap = self.probe_cap();
        if let Some((carried, stream_pos)) = self.carried_preopened.take()
            && stream_pos == http_lease.start()
            && http_lease.end() <= probe_cap
        {
            self.proto.warm_conn = true;
            return Step::Ready((http_lease, carried, true));
        }

        if self.worker_id.get() == 1
            && http_lease.start() == 0
            && http_lease.end() <= probe_cap
            && !self.env.first_stream_taken.swap(true, Ordering::SeqCst)
            && let Some(stream) = self.env.preopened_holder.lock().await.take()
        {
            let m = stream.transport_metrics();
            self.proto.using_http2 = m.is_http2;
            self.emit_stream_opened(&m);
            return Step::Ready((http_lease, stream, true));
        }

        let open_res = tokio::select! {
            biased;
            () = self.env.cancel.cancelled() => return Step::Break,
            r = self.env.byte_source.open_range(&self.env.req, http_lease) => r,
        };
        match open_res {
            Ok((stream, metrics)) => {
                if let Some(split) = stolen_from_w1_start {
                    self.env
                        .probe_stop_offset
                        .fetch_min(split, Ordering::Release);
                }
                self.record_opened_metrics(metrics);
                Step::Ready((http_lease, stream, false))
            }
            Err(err) => {
                self.fail_cleanly(err).await;
                Step::Return
            }
        }
    }

    /// Pumps `opened` until `lease_end`. Returns `true` to continue outer loop or `false` if worker exited/failed.
    async fn pump_active_lease(
        &mut self,
        (http_lease, mut stream, using_continuous_probe): OpenedLease,
    ) -> bool {
        let now = Instant::now();
        let mut lc = ActiveLeaseCursor {
            lease_t0: now,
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
            .reset_lease(lc.cursor, lc.lease_end, self.env.clock.now_unix_ms());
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
            let Some(next_res) =
                read_chunk_paced(stream.as_mut(), &mut last_chunk_len, rem, &self.env).await
            else {
                abort_prefetch_if_any(&mut self.prefetched_next, self.worker_id, &self.env).await;
                let _ = self.flush_slab(lc.slab_start).await;
                let _ = self.writes.drain(self.worker_id, &self.env).await;
                self.tracker.clear_lease();
                let msg = WorkerReport::WorkerExited {
                    worker_id: self.worker_id,
                };
                let _ = self.env.report_tx.send(msg).await;
                return false;
            };

            match next_res {
                Ok(Some(chunk)) => {
                    let live_m = (!chunk.is_empty()
                        && lc.last_rtt_poll.elapsed()
                            >= Duration::from_millis(LIVE_RTT_POLL_INTERVAL_MS))
                    .then(|| stream.transport_metrics());
                    if !self.handle_lease_chunk(chunk, &mut lc, live_m).await {
                        return false;
                    }
                }
                Ok(None) => {
                    if let Err(err) = self.flush_slab(lc.slab_start).await {
                        self.fail_cleanly(err).await;
                        return false;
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
                    break;
                }
                Err(err) => {
                    let _ = self.flush_slab(lc.slab_start).await;
                    self.fail_cleanly(err).await;
                    return false;
                }
            }
        }

        self.finalize_completed_lease(http_lease, &mut lc, stream)
            .await;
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
        let max_take = usize::try_from(lc.lease_end - lc.cursor).unwrap_or(usize::MAX);
        if chunk.len() > max_take {
            if lc.using_continuous_probe {
                lc.leftover_from_probe = Some(chunk.slice(max_take..));
            }
            chunk = chunk.slice(..max_take);
        }
        let chunk_len = chunk.len() as u64;
        self.env
            .session_live_bytes
            .fetch_add(chunk_len, Ordering::Relaxed);
        if self.worker_id.get() == 1 {
            self.env
                .worker_one_live_bytes
                .fetch_add(chunk_len, Ordering::Relaxed);
        }
        self.tracker.record_rx(chunk_len);
        lc.lease_bytes_read = lc.lease_bytes_read.saturating_add(chunk_len);

        if lc.lease_bytes_read >= EARLY_SPEED_MIN_BYTES
            && lc.lease_t0.elapsed() >= Duration::from_millis(EARLY_SPEED_MIN_MS)
        {
            #[allow(clippy::cast_precision_loss)]
            {
                self.worker_speed_bps =
                    (lc.lease_bytes_read as f64) / lc.lease_t0.elapsed().as_secs_f64().max(0.001);
            }
        }
        if let Some(live_m) = live_metrics {
            self.tracker.record_rtt(live_m.rtt_us, live_m.min_rtt_us);
            lc.last_rtt_poll = Instant::now();
        }

        if self.writes.coalesced.is_empty() {
            lc.slab_start = lc.cursor;
        }
        self.writes.coalesced.extend_from_slice(&chunk);
        lc.cursor = lc.cursor.saturating_add(chunk_len);
        self.tracker.advance_cursor(lc.cursor);

        self.maybe_spawn_h2_prefetch(lc).await;

        if self
            .writes
            .should_flush(lc.cursor >= lc.lease_end, lc.last_flush)
        {
            if let Err(err) = self.flush_slab(lc.slab_start).await {
                self.fail_cleanly(err).await;
                return false;
            }
            lc.slab_start = lc.cursor;
            lc.last_flush = Instant::now();
        }
        true
    }

    async fn maybe_spawn_h2_prefetch(&mut self, lc: &ActiveLeaseCursor) {
        let active_cnt = self.env.active_worker_count.load(Ordering::Acquire);
        let desired = self.env.target_workers_atomic.load(Ordering::Acquire);
        if !self.proto.using_http2
            || lc.using_continuous_probe
            || self.prefetched_next.is_some()
            || lc.cursor < lc.h2_trigger
            || lc.cursor >= lc.lease_end
            || self.env.hard_cap_single_stream.load(Ordering::Acquire)
            || active_cnt > desired
        {
            return;
        }
        let next_span = self.clamped_lease_span(true, false);
        let next_lease_opt = {
            let mut map = self.env.shared_map.lock().await;
            let (wid, spd) = (self.worker_id, self.worker_speed_bps);
            SegmentationPolicy::advance_active_lease(&mut map, wid, next_span, spd)
        };
        if let Some(next_lease) = next_lease_opt {
            let pf_source = Arc::clone(&self.env.byte_source);
            let pf_req = self.env.req.clone();
            let pf_handle =
                tokio::spawn(async move { pf_source.open_range(&pf_req, next_lease).await });
            self.prefetched_next = Some((next_lease, pf_handle));
        }
    }

    async fn finalize_completed_lease(
        &mut self,
        http_lease: ByteRange,
        lc: &mut ActiveLeaseCursor,
        stream: Box<dyn ByteStream>,
    ) {
        self.is_first_lease = false;
        self.tracker.clear_lease();
        let elapsed_s = lc.lease_t0.elapsed().as_secs_f64().max(0.001);
        #[allow(clippy::cast_precision_loss)]
        {
            self.worker_speed_bps = (http_lease.len() as f64) / elapsed_s;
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
        let fin = WorkerReport::LeaseFinished {
            worker_id: self.worker_id,
            rtt_us: m.rtt_us,
            min_rtt_us: m.min_rtt_us,
            is_http2: m.is_http2,
            reused_conn: m.reused_connection,
            speed_bps: self.worker_speed_bps,
        };
        let _ = self.env.report_tx.send(fin).await;
    }
}
