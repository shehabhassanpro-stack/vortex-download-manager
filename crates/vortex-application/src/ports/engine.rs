//! Segregated engine orchestration capability ports (`ISP` — `C1-075`, `INV-MOD03`).
//!
//! Splits the former monolithic `21`-method `EngineControlPort` into `4` orthogonal capability
//! traits ([`DownloadLifecyclePort`], [`BandwidthControlPort`], [`QueueSchedulingPort`],
//! [`DiskInspectionPort`]) composed via a zero-cost blanket supertrait [`EngineControlPort`].

use std::path::Path;

use async_trait::async_trait;
use bytes::Bytes;
use vortex_domain::{Download, DownloadId, HashAlgorithm, Priority, Queue, QueueId};
use vortex_error::TraceId;

use crate::AppResult;
use crate::dto::ProgressSnapshotDto;
use crate::ports::network::{ByteStream, ResourceInfo};

/// Download transfer lifecycle orchestration port (`C1-075`).
#[async_trait]
pub trait DownloadLifecyclePort: Send + Sync {
    /// Starts or enqueues a `Download` (optionally reusing an already-opened `ProbeOutcome::Transferable` stream for `0ms` start!).
    async fn start_download(
        &self,
        download: Download,
        preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Durably flushes and pauses an active download.
    async fn pause_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()>;

    /// Durably flushes and pauses all active downloads.
    async fn pause_all(&self, trace_id: TraceId) -> AppResult<()>;

    /// Resumes a paused/failed/refreshed download.
    async fn resume_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()>;

    /// Cancels an active download and optionally deletes its temporary `.vortex` / `.vortex.meta` files.
    async fn cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Returns latest live progress snapshots for active downloads.
    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto>;

    /// Executes Graceful Shutdown (`<= 5s` budget: flush all actors + checkpoints).
    async fn shutdown_gracefully(&self, trace_id: TraceId) -> AppResult<()>;
}

/// Live hierarchical bandwidth-cap control port (synchronous — zero `#[async_trait]`, `C1-075`).
pub trait BandwidthControlPort: Send + Sync {
    /// Updates or clears the live per-download bandwidth limit (`P2-T03`).
    fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>);

    /// Updates or clears the live per-queue bandwidth limit (`P2-T03`).
    fn set_queue_speed_limit(&self, queue_id: QueueId, limit_bps: Option<u64>);
}

/// Multi-queue scheduling, priority assignment, and post-action countdown port (`P2-T13`, `C1-075`).
#[async_trait]
pub trait QueueSchedulingPort: Send + Sync {
    /// Synchronizes a [`Queue`] definition into the live `MultiQueueScheduler` and `HierarchicalRateLimiter` (`P2-T13`).
    async fn sync_queue(&self, queue: Queue, trace_id: TraceId) -> AppResult<()>;

    /// Removes a deleted custom queue from the live scheduler and rate limiter (`P2-T13`).
    async fn remove_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<()>;

    /// Starts or resumes queued/paused downloads belonging to `queue_id` (`P2-T13`).
    async fn start_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize>;

    /// Stops/pauses all active and waiting downloads in `queue_id` and cancels any pending post-action (`P2-T13`).
    async fn stop_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize>;

    /// Reassigns a download to `new_queue_id` inside the live scheduler (`P2-T13`).
    async fn move_download_to_queue(
        &self,
        id: DownloadId,
        new_queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Updates a download's scheduling priority inside the live scheduler (`P2-T13`).
    async fn set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Immediately cancels any active 30-second post-completion countdown for `queue_id` (`P2-T13`).
    async fn cancel_post_action(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<bool>;

    /// Evaluates queue time windows, metered-network guard, and 30-second post-action timers against `Clock` (`P2-T13`).
    async fn tick_scheduler(&self, trace_id: TraceId) -> AppResult<()>;

    /// Returns live per-queue `(active_count, queued_count, pending_post_action_secs)` counters (`P2-T13`).
    async fn queue_runtime_stats(&self, queue_id: &QueueId) -> (u32, u32, Option<u32>);
}

/// On-disk integrity hashing and partial `.vortex` prefix inspection port (`P2-T04`, `P2-T14`, `C1-075`).
#[async_trait]
pub trait DiskInspectionPort: Send + Sync {
    /// Computes the cryptographic lowercase hex digest of an existing downloaded file on disk (`P2-T04`).
    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String>;

    /// Reads `[offset, offset + len)` from an existing `.vortex` partial file for the `64 KiB`
    /// Link Refresh byte-prefix sanity check (`SADD §8.7` / `P2-T14`).
    async fn read_partial_file_slice(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes>;
}

/// Zero-cost composite engine orchestration facade aggregating all `4` ISP capability ports
/// (`Hexagonal DIP`, `C1-071`, `C1-075`, `INV-MOD03`).
pub trait EngineControlPort:
    DownloadLifecyclePort + BandwidthControlPort + QueueSchedulingPort + DiskInspectionPort
{
}

impl<T> EngineControlPort for T where
    T: DownloadLifecyclePort
        + BandwidthControlPort
        + QueueSchedulingPort
        + DiskInspectionPort
        + ?Sized
{
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn bandwidth_control_port_is_purely_synchronous_and_object_safe() {
        struct RecordingLimiter(Mutex<Vec<(Option<DownloadId>, Option<u64>)>>);

        impl BandwidthControlPort for RecordingLimiter {
            fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>) {
                self.0.lock().unwrap().push((Some(id), limit_bps));
            }
            fn set_queue_speed_limit(&self, _queue_id: QueueId, limit_bps: Option<u64>) {
                self.0.lock().unwrap().push((None, limit_bps));
            }
        }

        let limiter = RecordingLimiter(Mutex::new(Vec::new()));
        let dyn_port: &dyn BandwidthControlPort = &limiter;
        let dl = DownloadId::new();
        dyn_port.set_download_speed_limit(dl, Some(1_024));
        dyn_port.set_queue_speed_limit(QueueId::main_queue(), None);
        assert_eq!(limiter.0.lock().unwrap().len(), 2);
    }
}
