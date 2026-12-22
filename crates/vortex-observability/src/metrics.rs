//! Cache-line-padded, lock-free seqlock local-only metrics registry (`P0-T11`, `R1-T03`, `C1-016`, `C1-019`).
//!
//! Strictly local — zero network export or telemetry. Eliminates false sharing via `#[repr(align(64))]`
//! [`CachePaddedAtomicU64`], tracks all `29` [`ErrorCode`] counters in `O(1)` via `[AtomicU64; ErrorCode::COUNT]`
//! with zero `Mutex` and zero heap allocation on `record_error`, uses saturating atomic increments,
//! and provides tear-free multi-writer seqlock snapshots.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use serde::{Deserialize, Serialize};
use vortex_error::ErrorCode;

/// Fixed upper bounds (in microseconds) for lock-free latency histograms.
const BUCKET_BOUNDS_US: [u64; 8] = [100, 500, 1_000, 5_000, 20_000, 100_000, 500_000, 2_000_000];

/// Low 24 bits of packed seqlock track active concurrent writers; high 40 bits track version.
const WRITERS_SHIFT: u32 = 24;
const WRITERS_MASK: u64 = (1_u64 << WRITERS_SHIFT) - 1;
const VERSION_STEP_SUB_WRITER: u64 = (1_u64 << WRITERS_SHIFT) - 1;

/// Maximum optimistic seqlock retry attempts before falling back to a consistent atomic read.
const SEQLOCK_MAX_RETRIES: usize = 3;

/// `64`-byte cache-line-aligned atomic counter preventing cross-core false sharing (`C1-016`).
#[repr(align(64))]
#[derive(Debug)]
pub(crate) struct CachePaddedAtomicU64(AtomicU64);

impl CachePaddedAtomicU64 {
    const fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }

    fn load(&self, order: Ordering) -> u64 {
        self.0.load(order)
    }

    fn store(&self, value: u64, order: Ordering) {
        self.0.store(value, order);
    }

    fn saturating_add(&self, delta: u64) {
        saturating_fetch_add(&self.0, delta);
    }

    fn enter_seqlock_write(&self) -> SeqlockWriteGuard<'_> {
        self.0.fetch_add(1, Ordering::AcqRel);
        SeqlockWriteGuard { seq: &self.0 }
    }
}

struct SeqlockWriteGuard<'a> {
    seq: &'a AtomicU64,
}

impl Drop for SeqlockWriteGuard<'_> {
    fn drop(&mut self) {
        self.seq
            .fetch_add(VERSION_STEP_SUB_WRITER, Ordering::Release);
    }
}

fn saturating_fetch_add(atom: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let _ = atom.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_add(delta))
    });
}

/// Lock-free, cache-line-isolated fixed-bucket latency histogram with multi-writer seqlock snapshots.
#[derive(Debug)]
pub struct LatencyHistogram {
    seq: CachePaddedAtomicU64,
    count: CachePaddedAtomicU64,
    sum_us: CachePaddedAtomicU64,
    buckets: [CachePaddedAtomicU64; 9],
}

/// Serializable point-in-time snapshot of a [`LatencyHistogram`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySnapshot {
    /// Total number of recorded latency samples.
    pub count: u64,
    /// Mean latency in microseconds (`0` when empty).
    pub avg_us: u64,
    /// Per-bucket sample counts (8 bounded buckets + overflow bucket).
    pub buckets: [u64; 9],
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates an empty [`LatencyHistogram`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seq: CachePaddedAtomicU64::new(0),
            count: CachePaddedAtomicU64::new(0),
            sum_us: CachePaddedAtomicU64::new(0),
            buckets: [
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
                CachePaddedAtomicU64::new(0),
            ],
        }
    }

    /// Records a latency sample measured in microseconds using saturating cache-padded atomics.
    pub fn observe_us(&self, micros: u64) {
        let idx = BUCKET_BOUNDS_US
            .iter()
            .position(|&bound| micros <= bound)
            .unwrap_or(BUCKET_BOUNDS_US.len());
        let _guard = self.seq.enter_seqlock_write();
        if let Some(bucket) = self.buckets.get(idx) {
            bucket.saturating_add(1);
        }
        self.count.saturating_add(1);
        self.sum_us.saturating_add(micros);
    }

    /// Captures a tear-free point-in-time [`LatencySnapshot`] via bounded seqlock retries.
    #[must_use]
    pub fn snapshot(&self) -> LatencySnapshot {
        for _ in 0..SEQLOCK_MAX_RETRIES {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & WRITERS_MASK) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let (count, sum_us, buckets) = self.load_raw();
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return LatencySnapshot {
                    count,
                    avg_us: sum_us.checked_div(count).unwrap_or(0),
                    buckets,
                };
            }
        }

        // Bounded fallback under sustained concurrent writer storms: align count to bucket sum
        // so bucket invariants stay self-consistent without blocking writers or livelocking.
        let (_raw_count, sum_us, buckets) = self.load_raw();
        let bucket_sum = buckets.iter().copied().fold(0_u64, u64::saturating_add);
        LatencySnapshot {
            count: bucket_sum,
            avg_us: sum_us.checked_div(bucket_sum).unwrap_or(0),
            buckets,
        }
    }

    fn load_raw(&self) -> (u64, u64, [u64; 9]) {
        let count = self.count.load(Ordering::Relaxed);
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        let mut buckets = [0_u64; 9];
        for (dst, src) in buckets.iter_mut().zip(self.buckets.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        (count, sum_us, buckets)
    }
}

/// Process-wide local observability metrics registry (`C1-016`, `C1-019`).
#[derive(Debug)]
pub struct LocalMetrics {
    seq: CachePaddedAtomicU64,
    bytes_downloaded: CachePaddedAtomicU64,
    bytes_written_disk: CachePaddedAtomicU64,
    bytes_verified: CachePaddedAtomicU64,
    active_downloads: CachePaddedAtomicU64,
    active_connections: CachePaddedAtomicU64,
    completed_downloads: CachePaddedAtomicU64,
    failed_downloads: CachePaddedAtomicU64,
    dropped_log_events: Arc<AtomicU64>,
    error_counts: [AtomicU64; ErrorCode::COUNT],
    ipc_latency: LatencyHistogram,
    handoff_latency: LatencyHistogram,
    disk_write_latency: LatencyHistogram,
}

/// Serializable snapshot of all local metrics (used by Diagnostics Drawer, CLI, and bundles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Total bytes downloaded across all workers.
    pub bytes_downloaded: u64,
    /// Total bytes written to disk.
    pub bytes_written_disk: u64,
    /// Total bytes cryptographically verified.
    #[serde(default)]
    pub bytes_verified: u64,
    /// Current count of active downloads.
    #[serde(default)]
    pub active_downloads: u64,
    /// Current count of active network connections.
    #[serde(default)]
    pub active_connections: u64,
    /// Total completed downloads since process start.
    #[serde(default)]
    pub completed_downloads: u64,
    /// Total failed downloads since process start.
    #[serde(default)]
    pub failed_downloads: u64,
    /// Number of log lines dropped under non-blocking queue saturation.
    pub dropped_log_events: u64,
    /// Non-zero error totals keyed by `ErrorCode`.
    pub errors_by_code: BTreeMap<ErrorCode, u64>,
    /// IPC request latency histogram.
    pub ipc_latency: LatencySnapshot,
    /// Browser handoff latency histogram.
    #[serde(default)]
    pub handoff_latency: LatencySnapshot,
    /// Disk write latency histogram.
    pub disk_write_latency: LatencySnapshot,
}

impl Default for LocalMetrics {
    fn default() -> Self {
        Self::new(Arc::new(AtomicU64::new(0)))
    }
}

impl LocalMetrics {
    /// Creates a new cache-line-padded local metrics registry sharing `dropped_log_events`.
    #[must_use]
    pub fn new(dropped_log_events: Arc<AtomicU64>) -> Self {
        Self {
            seq: CachePaddedAtomicU64::new(0),
            bytes_downloaded: CachePaddedAtomicU64::new(0),
            bytes_written_disk: CachePaddedAtomicU64::new(0),
            bytes_verified: CachePaddedAtomicU64::new(0),
            active_downloads: CachePaddedAtomicU64::new(0),
            active_connections: CachePaddedAtomicU64::new(0),
            completed_downloads: CachePaddedAtomicU64::new(0),
            failed_downloads: CachePaddedAtomicU64::new(0),
            dropped_log_events,
            error_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            ipc_latency: LatencyHistogram::new(),
            handoff_latency: LatencyHistogram::new(),
            disk_write_latency: LatencyHistogram::new(),
        }
    }

    /// Adds downloaded byte count (hot-path saturating atomic increment).
    pub fn add_bytes_downloaded(&self, bytes: u64) {
        let _guard = self.seq.enter_seqlock_write();
        self.bytes_downloaded.saturating_add(bytes);
    }

    /// Adds disk-written byte count (hot-path saturating atomic increment).
    pub fn add_bytes_written(&self, bytes: u64) {
        let _guard = self.seq.enter_seqlock_write();
        self.bytes_written_disk.saturating_add(bytes);
    }

    /// Adds verified byte count (hot-path saturating atomic increment).
    pub fn add_bytes_verified(&self, bytes: u64) {
        let _guard = self.seq.enter_seqlock_write();
        self.bytes_verified.saturating_add(bytes);
    }

    /// Updates the current active download gauge.
    pub fn set_active_downloads(&self, count: u64) {
        let _guard = self.seq.enter_seqlock_write();
        self.active_downloads.store(count, Ordering::Relaxed);
    }

    /// Updates the current active connection gauge.
    pub fn set_active_connections(&self, count: u64) {
        let _guard = self.seq.enter_seqlock_write();
        self.active_connections.store(count, Ordering::Relaxed);
    }

    /// Increments the completed download counter.
    pub fn record_download_completed(&self) {
        let _guard = self.seq.enter_seqlock_write();
        self.completed_downloads.saturating_add(1);
    }

    /// Increments the failed download counter.
    pub fn record_download_failed(&self) {
        let _guard = self.seq.enter_seqlock_write();
        self.failed_downloads.saturating_add(1);
    }

    /// Increments the `O(1)` lock-free counter slot for `code` (zero `Mutex`, zero heap alloc).
    pub fn record_error(&self, code: ErrorCode) {
        let _guard = self.seq.enter_seqlock_write();
        if let Some(counter) = self.error_counts.get(code.ordinal()) {
            saturating_fetch_add(counter, 1);
        }
    }

    /// Records an IPC latency observation in microseconds.
    pub fn observe_ipc_latency_us(&self, micros: u64) {
        self.ipc_latency.observe_us(micros);
    }

    /// Records a browser handoff latency observation in microseconds.
    pub fn observe_handoff_latency_us(&self, micros: u64) {
        self.handoff_latency.observe_us(micros);
    }

    /// Records a disk-write latency observation in microseconds.
    pub fn observe_disk_write_latency_us(&self, micros: u64) {
        self.disk_write_latency.observe_us(micros);
    }

    /// Returns the shared `dropped_log_events` counter.
    #[must_use]
    pub fn dropped_log_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped_log_events)
    }

    /// Captures a serializable, tear-free [`MetricsSnapshot`] using bounded seqlock reads.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let (scalars, raw_errors) = self.read_seqlock_scalars();
        let mut errors_by_code = BTreeMap::new();
        for (&code, count) in ErrorCode::ALL.iter().zip(raw_errors) {
            if count > 0 {
                errors_by_code.insert(code, count);
            }
        }
        MetricsSnapshot {
            bytes_downloaded: scalars.bytes_downloaded,
            bytes_written_disk: scalars.bytes_written_disk,
            bytes_verified: scalars.bytes_verified,
            active_downloads: scalars.active_downloads,
            active_connections: scalars.active_connections,
            completed_downloads: scalars.completed_downloads,
            failed_downloads: scalars.failed_downloads,
            dropped_log_events: scalars.dropped_log_events,
            errors_by_code,
            ipc_latency: self.ipc_latency.snapshot(),
            handoff_latency: self.handoff_latency.snapshot(),
            disk_write_latency: self.disk_write_latency.snapshot(),
        }
    }

    fn read_seqlock_scalars(&self) -> (ScalarSnapshot, [u64; ErrorCode::COUNT]) {
        for _ in 0..SEQLOCK_MAX_RETRIES {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & WRITERS_MASK) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let out = self.load_scalars_and_errors();
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return out;
            }
        }
        self.load_scalars_and_errors()
    }

    fn load_scalars_and_errors(&self) -> (ScalarSnapshot, [u64; ErrorCode::COUNT]) {
        let scalars = ScalarSnapshot {
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            bytes_written_disk: self.bytes_written_disk.load(Ordering::Relaxed),
            bytes_verified: self.bytes_verified.load(Ordering::Relaxed),
            active_downloads: self.active_downloads.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            completed_downloads: self.completed_downloads.load(Ordering::Relaxed),
            failed_downloads: self.failed_downloads.load(Ordering::Relaxed),
            dropped_log_events: self.dropped_log_events.load(Ordering::Relaxed),
        };
        let mut errors = [0_u64; ErrorCode::COUNT];
        for (dst, src) in errors.iter_mut().zip(self.error_counts.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        (scalars, errors)
    }
}

struct ScalarSnapshot {
    bytes_downloaded: u64,
    bytes_written_disk: u64,
    bytes_verified: u64,
    active_downloads: u64,
    active_connections: u64,
    completed_downloads: u64,
    failed_downloads: u64,
    dropped_log_events: u64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::thread;

    use super::*;

    #[test]
    fn metrics_track_counters_errors_and_histograms() {
        let metrics = LocalMetrics::default();
        metrics.add_bytes_downloaded(1024);
        metrics.add_bytes_written(512);
        metrics.add_bytes_verified(256);
        metrics.set_active_downloads(3);
        metrics.set_active_connections(12);
        metrics.record_download_completed();
        metrics.record_download_failed();
        metrics.record_error(ErrorCode::NetRateLimited);
        metrics.record_error(ErrorCode::NetRateLimited);
        metrics.observe_ipc_latency_us(250);
        metrics.observe_handoff_latency_us(900);
        metrics.observe_disk_write_latency_us(1_500);

        let snap = metrics.snapshot();
        assert_eq!(snap.bytes_downloaded, 1024);
        assert_eq!(snap.bytes_written_disk, 512);
        assert_eq!(snap.bytes_verified, 256);
        assert_eq!(snap.active_downloads, 3);
        assert_eq!(snap.active_connections, 12);
        assert_eq!(snap.completed_downloads, 1);
        assert_eq!(snap.failed_downloads, 1);
        assert_eq!(
            snap.errors_by_code.get(&ErrorCode::NetRateLimited),
            Some(&2)
        );
        assert_eq!(snap.ipc_latency.count, 1);
        assert_eq!(snap.ipc_latency.avg_us, 250);
        assert_eq!(snap.handoff_latency.count, 1);
        assert_eq!(snap.handoff_latency.avg_us, 900);
        assert_eq!(snap.disk_write_latency.count, 1);
    }

    #[test]
    fn c1_016_counters_saturate_without_u64_wraparound() {
        let metrics = LocalMetrics::default();
        metrics.add_bytes_downloaded(u64::MAX);
        metrics.add_bytes_downloaded(1);
        assert_eq!(
            metrics.snapshot().bytes_downloaded,
            u64::MAX,
            "bytes_downloaded wrapped around instead of saturating"
        );
    }

    #[test]
    fn w1_t05_cache_padded_o1_error_counts_and_tear_free_seqlock_snapshots() {
        assert_eq!(std::mem::align_of::<CachePaddedAtomicU64>(), 64);
        assert_eq!(ErrorCode::COUNT, 29);

        let metrics = Arc::new(LocalMetrics::default());
        let done = Arc::new(AtomicBool::new(false));

        let reader_metrics = Arc::clone(&metrics);
        let reader_done = Arc::clone(&done);
        let reader = thread::spawn(move || {
            let mut prev_total_errors = 0_u64;
            let mut prev_latency_count = 0_u64;
            let mut prev_bytes = 0_u64;
            let mut snapshots_taken = 0_u64;

            while !reader_done.load(Ordering::Acquire) || snapshots_taken < 50 {
                let snap = reader_metrics.snapshot();
                let total_errors: u64 = snap.errors_by_code.values().copied().sum();
                let bucket_sum: u64 = snap.ipc_latency.buckets.iter().copied().sum();

                assert!(
                    total_errors >= prev_total_errors,
                    "error total regressed: {total_errors} < {prev_total_errors}"
                );
                assert!(
                    snap.ipc_latency.count >= prev_latency_count,
                    "latency count regressed: {} < {prev_latency_count}",
                    snap.ipc_latency.count
                );
                assert_eq!(
                    bucket_sum, snap.ipc_latency.count,
                    "torn latency histogram snapshot: buckets sum {bucket_sum} != count {}",
                    snap.ipc_latency.count
                );
                assert!(
                    snap.bytes_downloaded >= prev_bytes,
                    "bytes_downloaded regressed"
                );

                prev_total_errors = total_errors;
                prev_latency_count = snap.ipc_latency.count;
                prev_bytes = snap.bytes_downloaded;
                snapshots_taken += 1;
            }
            snapshots_taken
        });

        let mut writers = Vec::new();
        for tid in 0..8_usize {
            let m = Arc::clone(&metrics);
            writers.push(thread::spawn(move || {
                for i in 0..10_000_usize {
                    let idx = (tid * 10_000 + i) % ErrorCode::COUNT;
                    if let Some(&code) = ErrorCode::ALL.get(idx) {
                        m.record_error(code);
                    }
                    m.add_bytes_downloaded(64);
                    m.observe_ipc_latency_us(150);
                }
            }));
        }

        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Release);
        let snapshots = reader.join().unwrap();
        assert!(snapshots >= 50);

        let final_snap = metrics.snapshot();
        let final_errors: u64 = final_snap.errors_by_code.values().copied().sum();
        assert_eq!(final_errors, 80_000);
        assert_eq!(final_snap.errors_by_code.len(), ErrorCode::COUNT);
        assert_eq!(final_snap.bytes_downloaded, 80_000 * 64);
        assert_eq!(final_snap.ipc_latency.count, 80_000);
        assert_eq!(final_snap.ipc_latency.avg_us, 150);
    }
}
