//! Cache-line-isolated, seqlock-protected per-worker live telemetry (`C2-022`, `C2-025`, `C2-026`).
//!
//! - `#[repr(align(64))]` eliminates false sharing across up to 32 concurrent workers (`C2-026`).
//! - Seqlock (`seq: AtomicU64`) gives tear-free lock-free reader snapshots (`~3 ns`) with zero
//!   mutexes on the hot data path (`C2-022`).
//! - `Clock::monotonic_ns()` delta math (`>= 25 ms` EWMA updates) is 100% immune to NTP
//!   wall-clock jumps (`C2-022` / `W2-T11`).
//! - Lock-free `AtomicU64::fetch_min` tracks true `min_rtt_us` (initialized to `u64::MAX`).
//! - Local `unflushed_live_bytes` batches `session_live_bytes` increments in `>= 64 KiB` quanta (`C2-026`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use vortex_domain::{RttEwma, WindowedMinFilter, WorkerId};

/// Minimum monotonic elapsed window (`25 ms`) between per-worker EWMA speed updates (`BP02 §2.2.11`).
pub(super) const TRACKER_EWMA_MIN_DELTA_NS: u64 = 25_000_000;

/// Idle grace period (`250 ms`) before a stalled worker's snapshot speed decays toward its
/// elapsed-time average so End-Game and Slow-Edge detectors recognize stalls promptly.
const TRACKER_STALL_GRACE_NS: u64 = 250_000_000;

/// Local batching threshold (`64 KiB`) before flushing into shared `session_live_bytes` (`C2-026`).
pub(super) const LIVE_BYTES_BATCH_THRESHOLD: u64 = 64 * 1024;

/// Maximum reader retries on a seqlock before returning `None` (writer is single-threaded per worker).
const SEQLOCK_MAX_SPINS: usize = 64;

/// Consistent tear-free snapshot returned by [`WorkerLiveTracker::snapshot_at_mono_ns`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct WorkerLiveSnapshot {
    pub(super) cursor: u64,
    pub(super) lease_end: u64,
    pub(super) speed_bps: f64,
    pub(super) lease_bytes: u64,
    pub(super) elapsed_mono_ns: u64,
}

/// Cache-line-isolated (`64 B`), seqlock-protected per-worker live telemetry (`C2-022`, `C2-026`).
#[repr(align(64))]
#[derive(Debug)]
pub(super) struct WorkerLiveTracker {
    seq: AtomicU64,
    cursor: AtomicU64,
    lease_end: AtomicU64,
    ewma_speed_bits: AtomicU64,
    lease_bytes: AtomicU64,
    window_bytes: AtomicU64,
    lease_start_mono_ns: AtomicU64,
    last_mono_ns: AtomicU64,
    latest_rtt_us: AtomicU64,
    min_rtt_us: AtomicU64,
    peer_ip_hash: AtomicU64,
    unflushed_live_bytes: AtomicU64,
}

impl Default for WorkerLiveTracker {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(0),
            cursor: AtomicU64::new(0),
            lease_end: AtomicU64::new(0),
            ewma_speed_bits: AtomicU64::new(0.0_f64.to_bits()),
            lease_bytes: AtomicU64::new(0),
            window_bytes: AtomicU64::new(0),
            lease_start_mono_ns: AtomicU64::new(0),
            last_mono_ns: AtomicU64::new(0),
            latest_rtt_us: AtomicU64::new(0),
            min_rtt_us: AtomicU64::new(u64::MAX),
            peer_ip_hash: AtomicU64::new(0),
            unflushed_live_bytes: AtomicU64::new(0),
        }
    }
}

impl WorkerLiveTracker {
    #[inline]
    fn seqlock_write(&self, writer: impl FnOnce(&Self)) {
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Release);
        fence(Ordering::SeqCst);
        writer(self);
        fence(Ordering::Release);
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }

    /// Starts tracking a new active lease `[start, end)` at monotonic timestamp `now_mono_ns`.
    pub(super) fn reset_lease(&self, start: u64, end: u64, now_mono_ns: u64) {
        self.seqlock_write(|t| {
            t.cursor.store(start, Ordering::Relaxed);
            t.lease_end.store(end, Ordering::Relaxed);
            t.ewma_speed_bits
                .store(0.0_f64.to_bits(), Ordering::Relaxed);
            t.lease_bytes.store(0, Ordering::Relaxed);
            t.window_bytes.store(0, Ordering::Relaxed);
            t.lease_start_mono_ns.store(now_mono_ns, Ordering::Relaxed);
            t.last_mono_ns.store(now_mono_ns, Ordering::Relaxed);
        });
    }

    /// Atomically updates `cursor`, cumulative `lease_bytes`, and monotonic EWMA speed (`C2-022`).
    #[allow(clippy::cast_precision_loss)]
    pub(super) fn record_bytes(&self, delta_bytes: u64, new_cursor: u64, now_mono_ns: u64) {
        self.seqlock_write(|t| {
            let prev_rx = t.lease_bytes.load(Ordering::Relaxed);
            let next_rx = prev_rx.saturating_add(delta_bytes);
            let prev_win = t.window_bytes.load(Ordering::Relaxed);
            let accum = prev_win.saturating_add(delta_bytes);
            let last_ns = t.last_mono_ns.load(Ordering::Relaxed);
            let dt_ns = now_mono_ns.saturating_sub(last_ns);

            t.cursor.store(new_cursor, Ordering::Relaxed);
            t.lease_bytes.store(next_rx, Ordering::Relaxed);

            if dt_ns >= TRACKER_EWMA_MIN_DELTA_NS {
                let inst_bps = (accum as f64) * 1_000_000_000.0 / (dt_ns as f64);
                let prev_ewma = f64::from_bits(t.ewma_speed_bits.load(Ordering::Relaxed));
                let next_ewma = if prev_ewma.is_finite() && prev_ewma > 0.0 {
                    0.35 * inst_bps + 0.65 * prev_ewma
                } else {
                    inst_bps
                };
                if next_ewma.is_finite() && next_ewma >= 0.0 {
                    t.ewma_speed_bits
                        .store(next_ewma.to_bits(), Ordering::Relaxed);
                }
                t.window_bytes.store(0, Ordering::Relaxed);
                t.last_mono_ns.store(now_mono_ns, Ordering::Relaxed);
            } else {
                t.window_bytes.store(accum, Ordering::Relaxed);
            }
        });
    }

    /// Clears the active lease so readers see `None`.
    pub(super) fn clear_lease(&self) {
        self.seqlock_write(|t| {
            t.lease_end.store(0, Ordering::Relaxed);
        });
    }

    /// Records the connected peer IP; when a worker switches to a different CDN edge IP,
    /// resets its EWMA speed baseline so Slow-Edge evaluation reflects the new IP cleanly (`C2-025`).
    pub(super) fn record_peer_ip(&self, ip: IpAddr, now_mono_ns: u64) {
        let next_hash = hash_peer_ip(ip);
        let prev = self.peer_ip_hash.swap(next_hash, Ordering::AcqRel);
        if prev != 0 && prev != next_hash {
            self.seqlock_write(|t| {
                t.ewma_speed_bits
                    .store(0.0_f64.to_bits(), Ordering::Relaxed);
                t.lease_bytes.store(0, Ordering::Relaxed);
                t.window_bytes.store(0, Ordering::Relaxed);
                t.lease_start_mono_ns.store(now_mono_ns, Ordering::Relaxed);
                t.last_mono_ns.store(now_mono_ns, Ordering::Relaxed);
            });
        }
    }

    /// Accumulates received bytes locally and flushes into `session_live_bytes` in `>= 64 KiB`
    /// batches to prevent cross-core atomic cache-line contention (`C2-026`).
    pub(super) fn add_live_bytes(&self, bytes: u64, session_live_bytes: &AtomicU64) {
        if bytes == 0 {
            return;
        }
        let prev = self
            .unflushed_live_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        if prev.saturating_add(bytes) >= LIVE_BYTES_BATCH_THRESHOLD {
            self.flush_live_bytes(session_live_bytes);
        }
    }

    /// Flushes any buffered local byte delta into `session_live_bytes` (called on lease end / `10 Hz` tick).
    pub(super) fn flush_live_bytes(&self, session_live_bytes: &AtomicU64) {
        let pending = self.unflushed_live_bytes.swap(0, Ordering::AcqRel);
        if pending > 0 {
            session_live_bytes.fetch_add(pending, Ordering::Relaxed);
        }
    }

    /// Records live RTT telemetry using lock-free `AtomicU64::fetch_min` for `min_rtt_us` (`C2-022`).
    pub(super) fn record_rtt(&self, rtt_us: Option<u64>, min_rtt_us: Option<u64>) {
        if let Some(r) = rtt_us.filter(|&v| v > 0) {
            self.latest_rtt_us.store(r, Ordering::Release);
            self.min_rtt_us.fetch_min(r, Ordering::AcqRel);
        }
        if let Some(m) = min_rtt_us.filter(|&v| v > 0) {
            self.min_rtt_us.fetch_min(m, Ordering::AcqRel);
        }
    }

    /// Returns `(latest_rtt_us, min_rtt_us)` mapping unset sentinels (`0` / `u64::MAX`) to `None`.
    pub(super) fn rtt_snapshot(&self) -> (Option<u64>, Option<u64>) {
        let cur = self.latest_rtt_us.load(Ordering::Acquire);
        let min_v = self.min_rtt_us.load(Ordering::Acquire);
        (
            (cur > 0).then_some(cur),
            (min_v != u64::MAX).then_some(min_v),
        )
    }

    /// Returns a tear-free seqlock snapshot evaluated strictly at monotonic `now_mono_ns` (`C2-022`).
    #[allow(clippy::cast_precision_loss)]
    pub(super) fn snapshot_at_mono_ns(&self, now_mono_ns: u64) -> Option<WorkerLiveSnapshot> {
        for _ in 0..SEQLOCK_MAX_SPINS {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let cur = self.cursor.load(Ordering::Relaxed);
            let end = self.lease_end.load(Ordering::Relaxed);
            let ewma_bits = self.ewma_speed_bits.load(Ordering::Relaxed);
            let rx = self.lease_bytes.load(Ordering::Relaxed);
            let start_ns = self.lease_start_mono_ns.load(Ordering::Relaxed);
            let last_ns = self.last_mono_ns.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                if end == 0 || cur >= end {
                    return None;
                }
                let elapsed_ns = now_mono_ns.saturating_sub(start_ns);
                let idle_ns = now_mono_ns.saturating_sub(last_ns);
                let ewma_bps = f64::from_bits(ewma_bits);
                let speed_bps = compute_effective_speed(ewma_bps, rx, elapsed_ns, idle_ns);
                return Some(WorkerLiveSnapshot {
                    cursor: cur,
                    lease_end: end,
                    speed_bps,
                    lease_bytes: rx,
                    elapsed_mono_ns: elapsed_ns,
                });
            }
            std::hint::spin_loop();
        }
        None
    }
}

#[allow(clippy::cast_precision_loss)]
fn compute_effective_speed(ewma_bps: f64, rx: u64, elapsed_ns: u64, idle_ns: u64) -> f64 {
    let avg_bps = if rx == 0 {
        0.0
    } else {
        (rx as f64) * 1_000_000_000.0 / (elapsed_ns.max(1_000_000) as f64)
    };
    let clean_ewma = if ewma_bps.is_finite() && ewma_bps > 0.0 {
        ewma_bps
    } else {
        avg_bps
    };
    if idle_ns > TRACKER_STALL_GRACE_NS {
        clean_ewma.min(avg_bps)
    } else {
        clean_ewma
    }
}

fn hash_peer_ip(ip: IpAddr) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |state: &mut u64, byte: u8| {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(0x0100_0000_01b3);
    };
    match ip {
        IpAddr::V4(v4) => {
            feed(&mut h, 4);
            for b in v4.octets() {
                feed(&mut h, b);
            }
        }
        IpAddr::V6(v6) => {
            feed(&mut h, 6);
            for b in v6.octets() {
                feed(&mut h, b);
            }
        }
    }
    if h == 0 { 1 } else { h }
}

/// Incorporates fresh RTT telemetry into the `60s` Kathleen Nichols [`WindowedMinFilter`] and
/// outlier-capped [`RttEwma`] (`C2-024`).
pub(super) fn update_rtt_bounds(
    latest_rtt_us: &mut Option<u64>,
    rtt_min_filter: &mut WindowedMinFilter,
    rtt_ewma: &mut RttEwma,
    sample_rtt: Option<u64>,
    sample_min: Option<u64>,
    now_mono_ns: u64,
) {
    if let Some(m) = sample_min.filter(|&v| v > 0) {
        let _ = rtt_min_filter.observe(m, now_mono_ns);
    }
    if let Some(r) = sample_rtt.filter(|&v| v > 0) {
        let _ = rtt_min_filter.observe(r, now_mono_ns);
        *latest_rtt_us = rtt_ewma
            .observe_with_baseline(r, rtt_min_filter.current_min())
            .or(Some(r));
    }
}

/// Computes the median finite positive speed across active workers (`0.0` if empty).
pub(super) fn compute_median_speed(worker_speeds: &BTreeMap<WorkerId, f64>) -> f64 {
    let mut vals: Vec<f64> = worker_speeds
        .values()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    vals.get(vals.len() / 2).copied().unwrap_or(0.0)
}
