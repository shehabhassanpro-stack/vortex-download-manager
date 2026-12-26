//! Range-capable worker loop, atomic CAS step-down retirement (`C2-021`), End-Game victim
//! single-write gating (`C2-016`), event-driven idle-worker wakeup (`C2-038`), `HTTP/2 85%`
//! lookahead stream prefetch (`C2-037`), and continuous `bytes=0-` probe stream reuse.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::{
    ByteRange, LEASE_ALIGN_BYTES, LeaseDecision, SegmentationPolicy, WorkerId,
    clamp_lease_span_to_ceiling, compute_chunk_lease_bytes_for_protocol, effective_lease_ceiling,
};
use vortex_error::VortexError;

use super::env::{SharedWorkerEnv, WorkerReport};
use super::io_pipeline::WorkerWriteQueue;
use super::prefetch::{
    PrefetchedStreamHandle, abort_prefetch_if_any, await_prefetched_stream, fail_worker_cleanly,
};
use super::scaling::try_claim_retirement_slot;
use super::tracker::WorkerLiveTracker;
use super::unbounded::run_unbounded_worker;

/// Entrypoint for every spawned transfer worker (dispatches non-range/unknown-size streams to
/// [`run_unbounded_worker`] and range-capable downloads to the adaptive lease loop).
pub(super) async fn run_worker_loop(
    worker_id: WorkerId,
    worker_cancel: CancellationToken,
    tracker: Arc<WorkerLiveTracker>,
    env: SharedWorkerEnv,
) {
    if !env.supports_range || env.known_total.is_none() {
        run_unbounded_worker(worker_id, tracker, env).await;
        return;
    }
    RangeWorkerState::new(worker_id, worker_cancel, tracker, env)
        .run()
        .await;
}

enum Step<T> {
    Ready(T),
    Continue,
    Break,
    Return,
}

pub(super) type OpenedLease = (ByteRange, Box<dyn ByteStream>, bool);

#[derive(Default)]
pub(super) struct ProtoState {
    pub(super) warm_conn: bool,
    pub(super) using_http2: bool,
}

pub(super) struct RangeWorkerState {
    pub(super) worker_id: WorkerId,
    pub(super) worker_cancel: CancellationToken,
    pub(super) tracker: Arc<WorkerLiveTracker>,
    pub(super) env: SharedWorkerEnv,
    pub(super) worker_speed_bps: f64,
    rtt_secs: f64,
    pub(super) proto: ProtoState,
    pub(super) is_first_lease: bool,
    has_active_assignment: bool,
    pub(super) carried_preopened: Option<(Box<dyn ByteStream>, u64)>,
    pub(super) writes: WorkerWriteQueue,
    pub(super) prefetched_next: Option<(ByteRange, PrefetchedStreamHandle)>,
}

impl RangeWorkerState {
    fn new(
        worker_id: WorkerId,
        worker_cancel: CancellationToken,
        tracker: Arc<WorkerLiveTracker>,
        env: SharedWorkerEnv,
    ) -> Self {
        Self {
            worker_id,
            worker_cancel,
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

    /// Flushes coalesced slab respecting any active `End-Game` victim takeover fence (`C2-016`).
    /// Returns `Ok(true)` if normal, `Ok(false)` if hedge already took over and victim must stop.
    pub(super) async fn flush_slab(&mut self, slab_start: u64) -> AppResult<bool> {
        if self.writes.is_staged_empty() {
            return Ok(true);
        }
        if let Some(hedge) = self.env.active_hedge_for(self.worker_id) {
            let slab_end = slab_start.saturating_add(self.writes.staged_len() as u64);
            match hedge.victim_claim_write(slab_start, slab_end) {
                None => {
                    self.writes.clear_staged();
                    return Ok(false);
                }
                Some(allowed_end) if allowed_end < slab_end => {
                    let keep = usize::try_from(allowed_end.saturating_sub(slab_start)).unwrap_or(0);
                    self.writes.truncate_staged(keep);
                    if self.writes.is_staged_empty() {
                        return Ok(false);
                    }
                    let (wid, spd) = (self.worker_id, self.worker_speed_bps);
                    self.writes
                        .enqueue(wid, slab_start, spd, true, &self.env)
                        .await?;
                    return Ok(false);
                }
                Some(_) => {}
            }
        }
        let (wid, spd) = (self.worker_id, self.worker_speed_bps);
        self.writes
            .enqueue(wid, slab_start, spd, true, &self.env)
            .await?;
        Ok(true)
    }

    pub(super) async fn fail_cleanly(&mut self, err: VortexError) {
        let wid = self.worker_id;
        let (pf, inf) = (&mut self.prefetched_next, &mut self.writes.inflight);
        fail_worker_cleanly(wid, err, pf, inf, &self.tracker, &self.env).await;
    }

    fn emit_stream_opened(&self, m: &TransportMetrics) {
        self.tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        if let Some(ip) = m.remote_ip {
            self.tracker
                .record_peer_ip(ip, self.env.clock.monotonic_ns());
        }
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
        let mut retired_via_cas = false;
        loop {
            if self.worker_cancel.is_cancelled() {
                break;
            }
            if self.worker_id.get() > 1
                && try_claim_retirement_slot(
                    &self.env.active_worker_count,
                    &self.env.target_workers_atomic,
                )
            {
                retired_via_cas = true;
                abort_prefetch_if_any(&mut self.prefetched_next, self.worker_id, &self.env).await;
                let _ = self.writes.drain(self.worker_id, &self.env).await;
                let mut map = self.env.shared_map.lock().await;
                let _ = map.abort_and_reclaim_worker(self.worker_id);
                drop(map);
                self.env.work_notify.notify_waiters();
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
        self.tracker.flush_live_bytes(&self.env.session_live_bytes);
        self.tracker.clear_lease();
        self.env
            .send_report(WorkerReport::WorkerExited {
                worker_id: self.worker_id,
                retired_via_cas,
            })
            .await;
    }

    async fn consume_prefetched_stream(
        &mut self,
        pf_range: ByteRange,
        pf_handle: PrefetchedStreamHandle,
    ) -> Step<OpenedLease> {
        let Some(opened) = await_prefetched_stream(
            self.worker_id,
            pf_range,
            pf_handle,
            &self.worker_cancel,
            &self.env,
        )
        .await
        else {
            return Step::Break;
        };
        match opened {
            Ok((stream, metrics)) => {
                self.record_opened_metrics(metrics);
                Step::Ready((pf_range, stream, false))
            }
            Err(err) => {
                self.fail_cleanly(err).await;
                Step::Return
            }
        }
    }

    pub(super) fn probe_cap(&self) -> u64 {
        self.env
            .req
            .max_chunk_lease_bytes
            .map_or(u64::MAX, effective_lease_ceiling)
    }

    pub(super) fn clamped_lease_span(&self, is_http2: bool, is_first_lease: bool) -> u64 {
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

        if let Some(step) = self.try_continue_active_assignment(lease_span).await {
            return step;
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
        self.await_event_driven_work().await
    }

    async fn try_continue_active_assignment(
        &mut self,
        lease_span: u64,
    ) -> Option<Step<(ByteRange, Option<u64>)>> {
        if !self.has_active_assignment {
            return None;
        }
        {
            let mut map = self.env.shared_map.lock().await;
            if map.is_complete() {
                return Some(Step::Break);
            }
            let (wid, spd) = (self.worker_id, self.worker_speed_bps);
            if let Some(next_range) =
                SegmentationPolicy::advance_active_lease(&mut map, wid, lease_span, spd)
            {
                return Some(Step::Ready((next_range, None)));
            }
        }
        if let Err(err) = self.writes.drain(self.worker_id, &self.env).await {
            self.fail_cleanly(err).await;
            return Some(Step::Return);
        }
        self.has_active_assignment = false;
        None
    }

    /// Event-driven idle-worker wakeup replacing the legacy `15ms` spin sleep (`C2-038` / `BP03 §2.2.6`).
    async fn await_event_driven_work(&mut self) -> Step<(ByteRange, Option<u64>)> {
        let notified = self.env.work_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.env.shared_map.lock().await.is_complete() {
            return Step::Break;
        }
        tokio::select! {
            biased;
            () = self.worker_cancel.cancelled() => Step::Break,
            () = &mut notified => {
                if self.env.shared_map.lock().await.is_complete() {
                    Step::Break
                } else {
                    Step::Continue
                }
            }
        }
    }

    async fn open_or_reuse_stream(
        &mut self,
        http_lease: ByteRange,
        stolen_from_w1_start: Option<u64>,
    ) -> Step<OpenedLease> {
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
            () = self.worker_cancel.cancelled() => return Step::Break,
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
}
