//! Victim-cancelling `End-Game Mode` hedged racing with strict single-write invariant and
//! isolated hedge panic recovery (`C2-016` / `W2-R3-05`, `BP03 §2.2.5`).

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex as SyncMutex, PoisonError};

use bytes::BytesMut;
use tokio_util::sync::CancellationToken;
use vortex_domain::{ByteRange, Download, WorkerId, worth_hedging};

use super::env::{SharedWorkerEnv, WorkerReport};
use super::io_pipeline::{flush_coalesced_slab, read_chunk_paced_with_cancel};
use super::session::SessionState;
use super::{MAX_CONCURRENT_HEDGES, WORKER_COALESCE_BYTES};

#[derive(Debug)]
struct HedgeCoord {
    victim_committed_end: u64,
    hedge_takeover_offset: Option<u64>,
    victim_finished: bool,
}

/// Synchronous takeover coordinator guaranteeing the `End-Game` Single-Write Invariant (`C2-016`):
///
/// Every byte written by `victim` lies strictly in `[..., takeover)` and every byte written by
/// `hedge` lies strictly in `[takeover, hedged_range.end())`, making duplicate `FileSink::write_at`
/// overlaps and `VolumeSpaceLedger` double-deductions mathematically impossible.
#[derive(Debug)]
pub(super) struct EndGameHedgeState {
    pub(super) victim_worker: WorkerId,
    pub(super) hedge_worker: WorkerId,
    pub(super) victim_cancel: CancellationToken,
    pub(super) hedge_cancel: CancellationToken,
    pub(super) hedged_range: ByteRange,
    coord: SyncMutex<HedgeCoord>,
}

impl EndGameHedgeState {
    pub(super) fn new(
        victim_worker: WorkerId,
        hedge_worker: WorkerId,
        victim_cancel: CancellationToken,
        hedge_cancel: CancellationToken,
        hedged_range: ByteRange,
    ) -> Arc<Self> {
        Arc::new(Self {
            victim_worker,
            hedge_worker,
            victim_cancel,
            hedge_cancel,
            hedged_range,
            coord: SyncMutex::new(HedgeCoord {
                victim_committed_end: hedged_range.start(),
                hedge_takeover_offset: None,
                victim_finished: false,
            }),
        })
    }

    /// Called by `victim` strictly BEFORE enqueuing `[slab_start, slab_end)` to `FileSink`.
    ///
    /// Returns `Some(allowed_end)` (`<= slab_end`) that `victim` is exclusively authorized to write,
    /// or `None` if `hedge` already claimed takeover at or before `slab_start`.
    pub(super) fn victim_claim_write(&self, slab_start: u64, slab_end: u64) -> Option<u64> {
        let mut cancel_hedge = false;
        let allowed = {
            let mut guard = self.coord.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(takeover) = guard.hedge_takeover_offset {
                (slab_start < takeover).then_some(slab_end.min(takeover))
            } else {
                guard.victim_committed_end = guard.victim_committed_end.max(slab_end);
                if slab_end >= self.hedged_range.end() {
                    guard.victim_finished = true;
                    cancel_hedge = true;
                }
                Some(slab_end)
            }
        };
        if cancel_hedge {
            self.hedge_cancel.cancel();
        }
        allowed
    }

    /// Called by `hedge` upon receiving its first non-empty `206` chunk.
    ///
    /// Atomically locks `takeover = max(victim_committed_end, hedged_range.start())` and
    /// immediately fires `victim_cancel.cancel()` so `victim` stops reading/writing past `takeover`.
    /// Returns `None` if `victim` already finished the entire hedged range.
    pub(super) fn hedge_try_takeover(&self) -> Option<u64> {
        let (result, should_cancel_victim) = {
            let mut guard = self.coord.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.victim_finished {
                return None;
            }
            if let Some(existing) = guard.hedge_takeover_offset {
                (Some(existing), false)
            } else {
                let takeover = guard.victim_committed_end.max(self.hedged_range.start());
                if takeover >= self.hedged_range.end() {
                    guard.victim_finished = true;
                    return None;
                }
                guard.hedge_takeover_offset = Some(takeover);
                (Some(takeover), true)
            }
        };
        if should_cancel_victim {
            self.victim_cancel.cancel();
        }
        result
    }
}

/// Evaluates `End-Game Mode` straggler candidates and spawns victim-cancelling hedges into the
/// isolated `state.hedge_joins` set (`C2-016` / `W2-R3-05`).
pub(super) fn evaluate_endgame_hedging(
    state: &mut SessionState,
    download: &Download,
    now_mono_ns: u64,
    median_bps: f64,
) {
    let sc = &state.scaling;
    if !download.supports_range()
        || sc.hard_cap_active == Some(1)
        || sc.effective_max_workers < 2
        || sc.active_hedges >= MAX_CONCURRENT_HEDGES
    {
        return;
    }
    let Some(total) = download.total_size() else {
        return;
    };
    let candidates = collect_endgame_candidates(state, download, total, now_mono_ns, median_bps);
    for (vid, race_range, effective_speed) in candidates {
        if state.scaling.active_hedges >= MAX_CONCURRENT_HEDGES {
            break;
        }
        spawn_endgame_hedge(state, vid, race_range, effective_speed, median_bps);
    }
}

fn collect_endgame_candidates(
    state: &SessionState,
    download: &Download,
    total: u64,
    now_mono_ns: u64,
    median_bps: f64,
) -> Vec<(WorkerId, ByteRange, f64)> {
    let sc = &state.scaling;
    let total_rem = total.saturating_sub(download.downloaded_bytes());
    #[allow(clippy::cast_precision_loss)]
    let rtt_secs = sc
        .rtt_ewma
        .current_us()
        .or(sc.latest_rtt_us)
        .map_or(0.05, |us| (us as f64) / 1_000_000.0);

    sc.worker_trackers
        .iter()
        .filter_map(|(&vid, tracker)| {
            if sc.hedged_victims.contains(&vid) {
                return None;
            }
            let snap = tracker.snapshot_at_mono_ns(now_mono_ns)?;
            let worker_rem = snap.lease_end.saturating_sub(snap.cursor);
            let effective_speed = sc
                .worker_speeds
                .get(&vid)
                .copied()
                .map_or(snap.speed_bps, |hist| hist.min(snap.speed_bps));
            if !worth_hedging(
                total,
                total_rem,
                worker_rem,
                effective_speed,
                median_bps,
                rtt_secs,
                sc.hard_cap_active,
            ) {
                return None;
            }
            let race_range = ByteRange::try_new(snap.cursor, snap.lease_end)?;
            Some((vid, race_range, effective_speed))
        })
        .collect()
}

fn spawn_endgame_hedge(
    state: &mut SessionState,
    vid: WorkerId,
    race_range: ByteRange,
    effective_speed: f64,
    median_bps: f64,
) {
    let Some(victim_cancel) = state.worker_cancels.get(&vid).cloned() else {
        return;
    };
    let hedge_worker = state.alloc_worker_id();
    let hedge_cancel = state.worker_env.cancel.child_token();
    let hedge_state =
        EndGameHedgeState::new(vid, hedge_worker, victim_cancel, hedge_cancel, race_range);
    state
        .worker_env
        .register_hedge(vid, Arc::clone(&hedge_state));
    state.scaling.hedged_victims.insert(vid);
    state.scaling.active_hedges += 1;

    let h_env = state.worker_env.clone();
    tracing::info!(
        victim_worker = vid.get(),
        hedge_worker = hedge_worker.get(),
        start = race_range.start(),
        end = race_range.end(),
        worker_speed_bps = effective_speed,
        median_speed_bps = median_bps,
        "End-Game Mode: launching victim-cancelling hedged request"
    );
    let abort_handle = state.hedge_joins.spawn(async move {
        run_hedged_race_worker(hedge_state, h_env).await;
    });
    state
        .scaling
        .hedge_task_victims
        .insert(abort_handle.id(), vid);
}

/// Runs a victim-cancelling `End-Game Mode` hedged request (`C2-016` / `W2-R3-05`).
pub(super) async fn run_hedged_race_worker(hedge: Arc<EndGameHedgeState>, env: SharedWorkerEnv) {
    let victim_id = hedge.victim_worker;
    let race_range = hedge.hedged_range;
    let open_res = tokio::select! {
        biased;
        () = hedge.hedge_cancel.cancelled() => {
            finish_hedge(victim_id, hedge.hedge_worker, false, &env).await;
            return;
        }
        r = env.byte_source.open_range(&env.req, race_range) => r,
    };
    let Ok((mut stream, _metrics)) = open_res else {
        finish_hedge(victim_id, hedge.hedge_worker, false, &env).await;
        return;
    };

    let succeeded = pump_hedged_stream(stream.as_mut(), &hedge, &env).await;
    finish_hedge(victim_id, hedge.hedge_worker, succeeded, &env).await;
}

async fn pump_hedged_stream(
    stream: &mut dyn vortex_application::ByteStream,
    hedge: &EndGameHedgeState,
    env: &SharedWorkerEnv,
) -> bool {
    let end = hedge.hedged_range.end();
    let start_ns = env.clock.monotonic_ns();
    let mut coalesced = BytesMut::with_capacity(WORKER_COALESCE_BYTES);
    let mut cursor = hedge.hedged_range.start();
    let mut slab_start = cursor;
    let mut takeover_offset: Option<u64> = None;
    let mut last_chunk_len = 16_384_u64;

    while cursor < end {
        let rem = Some(end.saturating_sub(cursor));
        let Some(chunk_res) = read_chunk_paced_with_cancel(
            stream,
            &mut last_chunk_len,
            rem,
            env,
            &hedge.hedge_cancel,
        )
        .await
        else {
            return false;
        };
        let Ok(Some(chunk)) = chunk_res else {
            if !coalesced.is_empty() {
                let _ = flush_hedge_slab(hedge, slab_start, &mut coalesced, 0.0, env).await;
            }
            return takeover_offset.is_some() && cursor >= end;
        };
        if chunk.is_empty() {
            continue;
        }
        let Some(takeover) = ensure_hedge_takeover(hedge, &mut takeover_offset, env).await else {
            return false;
        };
        let Some(clipped) =
            clip_chunk_to_takeover(chunk, takeover, end, &mut cursor, &mut slab_start)
        else {
            continue;
        };
        let len = clipped.len() as u64;
        env.session_live_bytes
            .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
        if coalesced.is_empty() {
            slab_start = cursor;
        }
        coalesced.extend_from_slice(&clipped);
        cursor = cursor.saturating_add(len);

        if cursor >= end || coalesced.len() >= WORKER_COALESCE_BYTES {
            let spd = compute_hedge_speed(cursor.saturating_sub(takeover), start_ns, env);
            if flush_hedge_slab(hedge, slab_start, &mut coalesced, spd, env)
                .await
                .is_err()
            {
                return false;
            }
            slab_start = cursor;
        }
    }
    takeover_offset.is_some()
}

async fn ensure_hedge_takeover(
    hedge: &EndGameHedgeState,
    takeover_offset: &mut Option<u64>,
    env: &SharedWorkerEnv,
) -> Option<u64> {
    if let Some(off) = *takeover_offset {
        return Some(off);
    }
    let off = hedge.hedge_try_takeover()?;
    reclaim_victim_segment_above(hedge, off, env).await;
    *takeover_offset = Some(off);
    Some(off)
}

fn clip_chunk_to_takeover(
    mut chunk: bytes::Bytes,
    takeover: u64,
    end: u64,
    cursor: &mut u64,
    slab_start: &mut u64,
) -> Option<bytes::Bytes> {
    let max_take = usize::try_from(end.saturating_sub(*cursor)).unwrap_or(usize::MAX);
    if chunk.len() > max_take {
        chunk = chunk.slice(..max_take);
    }
    let chunk_start = *cursor;
    let chunk_end = chunk_start.saturating_add(chunk.len() as u64);
    if chunk_end <= takeover {
        *cursor = chunk_end;
        *slab_start = chunk_end;
        return None;
    }
    if chunk_start < takeover {
        let skip = usize::try_from(takeover.saturating_sub(chunk_start)).unwrap_or(chunk.len());
        chunk = chunk.slice(skip..);
        *cursor = takeover;
        *slab_start = takeover;
    }
    Some(chunk)
}

async fn reclaim_victim_segment_above(
    hedge: &EndGameHedgeState,
    takeover: u64,
    env: &SharedWorkerEnv,
) {
    let mut map = env.shared_map.lock().await;
    let end = hedge.hedged_range.end();
    let victim_info = map
        .active_segments()
        .iter()
        .find(|s| s.worker_id() == hedge.victim_worker)
        .map(|s| {
            (
                s.assigned_range().start(),
                s.assigned_range().end(),
                s.cursor(),
            )
        });
    if let Some((v_start, v_end, v_cursor)) = victim_info
        && v_end > takeover
    {
        if takeover > v_start && takeover >= v_cursor {
            // Atomically transfer `[takeover, v_end)` to `hedge_worker` while keeping
            // `[v_start, takeover)` protected for `victim`'s pre-takeover slab flush (`C2-016`)!
            let _ = map.split_worker_segment(
                hedge.victim_worker,
                hedge.hedge_worker,
                takeover,
                end.min(v_end),
                env.trace_id,
            );
        } else {
            let _ = map.abort_and_reclaim_worker(hedge.victim_worker);
            if let Some(hedge_seg) = ByteRange::try_new(takeover, end) {
                let _ = map.assign_segment(hedge.hedge_worker, hedge_seg, end, env.trace_id);
            }
        }
    }
}

async fn flush_hedge_slab(
    hedge: &EndGameHedgeState,
    slab_start: u64,
    coalesced: &mut BytesMut,
    speed_bps: f64,
    env: &SharedWorkerEnv,
) -> vortex_application::AppResult<()> {
    let len = coalesced.len() as u64;
    flush_coalesced_slab(
        hedge.hedge_worker,
        slab_start,
        coalesced,
        speed_bps,
        false,
        env,
    )
    .await?;
    if let Some(range) = ByteRange::try_new(slab_start, slab_start.saturating_add(len)) {
        let mut map = env.shared_map.lock().await;
        if map.record_written(hedge.hedge_worker, range).is_err() {
            let _ = map.record_completed_range(range, env.trace_id);
        }
    }
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn compute_hedge_speed(bytes: u64, start_ns: u64, env: &SharedWorkerEnv) -> f64 {
    let elapsed_s = (env.clock.monotonic_ns().saturating_sub(start_ns) as f64 / 1e9).max(0.001);
    (bytes as f64) / elapsed_s
}

async fn finish_hedge(
    victim_id: WorkerId,
    hedge_worker: WorkerId,
    succeeded: bool,
    env: &SharedWorkerEnv,
) {
    if !succeeded {
        let mut map = env.shared_map.lock().await;
        let _ = map.abort_and_reclaim_worker(hedge_worker);
    }
    env.unregister_hedge(victim_id);
    env.send_report(WorkerReport::HedgeFinished {
        victim_id,
        succeeded,
    })
    .await;
}
