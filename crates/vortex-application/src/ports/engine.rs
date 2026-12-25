//! Engine orchestration and diagnostic health ports (`vortex-engine`, `vortex-platform`, `C1-071`).

use std::path::Path;

use async_trait::async_trait;
use bytes::Bytes;
use vortex_domain::{Download, DownloadId, HashAlgorithm, Priority, Queue, QueueId};
use vortex_error::TraceId;

use crate::AppResult;
use crate::dto::{
    DiagnosticBundleReportDto, HealthStatusDto, LogEntryDto, PostActionCountdownDto,
    ProgressSnapshotDto,
};
use crate::ports::network::{ByteStream, ResourceInfo};

/// Port implemented by `vortex-engine`'s `Supervisor` so `vortex-application` commands orchestrate
/// active downloads without Level 2 depending on Level 3 (`Hexagonal DIP`, `C1-071`).
///
/// Zero silent no-op defaults: every engine lifecycle and scheduler method MUST be implemented explicitly.
#[async_trait]
pub trait EngineControlPort: Send + Sync {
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

    /// Updates or clears the live per-download bandwidth limit (`P2-T03`).
    fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>);

    /// Updates or clears the live per-queue bandwidth limit (`P2-T03`).
    fn set_queue_speed_limit(&self, queue_id: QueueId, limit_bps: Option<u64>);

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

    /// Returns all currently ticking post-completion action countdowns (`P2-T13`).
    async fn active_post_action_countdowns(&self) -> Vec<PostActionCountdownDto>;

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

    /// Executes Graceful Shutdown (`<= 5s` budget: flush all actors + checkpoints).
    async fn shutdown_gracefully(&self, trace_id: TraceId) -> AppResult<()>;
}

/// Self-Health Check, Live Redacted Logs, 30m Debug Mode, and Sanitized `.zip` Diagnostic Bundle port (`P1-T23` & `P1-T34`).
#[async_trait]
pub trait DiagnosticsPort: Send + Sync {
    /// Runs the system-wide Self-Health Check (`Core` + `SQLite` + `Named Pipe` + `Browser Registry` + `Disk`).
    async fn check_health(&self, trace_id: TraceId) -> AppResult<HealthStatusDto>;

    /// Builds an in-memory preview manifest of the sanitized diagnostic bundle without writing to disk yet.
    async fn preview_bundle(&self, trace_id: TraceId) -> AppResult<DiagnosticBundleReportDto>;

    /// Generates and writes the sanitized `.zip` diagnostic bundle to `dest_zip_path`.
    async fn export_bundle(
        &self,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto>;

    /// Returns the most recent `limit` redacted events from the in-memory `FlightRecorder`.
    fn recent_logs(&self, limit: usize) -> Vec<LogEntryDto>;

    /// Enables or disables live `DEBUG` mode (auto-reverting after 30 minutes when enabled).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the tracing filter cannot be reloaded.
    fn set_debug_mode(&self, enabled: bool, trace_id: TraceId) -> AppResult<bool>;

    /// Returns whether live `DEBUG` mode is currently active.
    fn is_debug_mode_active(&self) -> bool;
}
