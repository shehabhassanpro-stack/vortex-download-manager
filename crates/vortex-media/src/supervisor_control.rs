//! Composite [`EngineControlPort`] adapter bridging [`MediaJobSupervisor`] into unified
//! pause/cancel/shutdown/snapshot controls (`C3-036`, `W3-R3-14`).

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use vortex_application::{
    AppResult, BandwidthControlPort, ByteStream, DiskInspectionPort, DownloadLifecyclePort,
    EngineControlPort, ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo,
};
use vortex_domain::{Download, DownloadId, HashAlgorithm, Priority, Queue, QueueId};
use vortex_error::TraceId;

use crate::supervisor_bridge::MediaJobSupervisor;

/// Wraps an inner [`EngineControlPort`] (`EngineSupervisor`) alongside a [`MediaJobSupervisor`]
/// so `pause_download`, `cancel_download`, `pause_all`, `active_snapshots`, and
/// `shutdown_gracefully` control both HTTP/FTP and first-class media downloads uniformly (`C3-036`).
pub struct MediaAwareEngineControl {
    inner: Arc<dyn EngineControlPort>,
    media: Arc<MediaJobSupervisor>,
}

impl std::fmt::Debug for MediaAwareEngineControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaAwareEngineControl")
            .field("media", &self.media)
            .finish_non_exhaustive()
    }
}

impl MediaAwareEngineControl {
    /// Creates a composite [`EngineControlPort`] delegating media job IDs to `media`.
    #[must_use]
    pub const fn new(inner: Arc<dyn EngineControlPort>, media: Arc<MediaJobSupervisor>) -> Self {
        Self { inner, media }
    }

    /// Returns a reference to the wrapped [`MediaJobSupervisor`].
    #[must_use]
    pub const fn media_supervisor(&self) -> &Arc<MediaJobSupervisor> {
        &self.media
    }
}

#[async_trait]
impl DownloadLifecyclePort for MediaAwareEngineControl {
    async fn start_download(
        &self,
        download: Download,
        preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner
            .start_download(download, preopened_probe, trace_id)
            .await
    }

    async fn pause_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        if self.media.pause_job(id, trace_id).await? {
            return Ok(());
        }
        self.inner.pause_download(id, trace_id).await
    }

    async fn pause_all(&self, trace_id: TraceId) -> AppResult<()> {
        let media_res = self.media.pause_all_jobs(trace_id).await;
        let inner_res = self.inner.pause_all(trace_id).await;
        media_res?;
        inner_res
    }

    async fn resume_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.inner.resume_download(id, trace_id).await
    }

    async fn cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if self
            .media
            .cancel_job(id, delete_partial_files, trace_id)
            .await?
        {
            return Ok(());
        }
        self.inner
            .cancel_download(id, delete_partial_files, trace_id)
            .await
    }

    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        let mut snaps = self.inner.active_snapshots().await;
        snaps.extend(self.media.active_snapshots());
        snaps
    }

    async fn shutdown_gracefully(&self, trace_id: TraceId) -> AppResult<()> {
        let media_res = self.media.shutdown_gracefully(trace_id).await;
        let inner_res = self.inner.shutdown_gracefully(trace_id).await;
        media_res?;
        inner_res
    }
}

impl BandwidthControlPort for MediaAwareEngineControl {
    fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>) {
        self.inner.set_download_speed_limit(id, limit_bps);
    }

    fn set_queue_speed_limit(&self, queue_id: QueueId, limit_bps: Option<u64>) {
        self.inner.set_queue_speed_limit(queue_id, limit_bps);
    }
}

#[async_trait]
impl QueueSchedulingPort for MediaAwareEngineControl {
    async fn sync_queue(&self, queue: Queue, trace_id: TraceId) -> AppResult<()> {
        self.inner.sync_queue(queue, trace_id).await
    }

    async fn remove_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<()> {
        self.inner.remove_queue(queue_id, trace_id).await
    }

    async fn start_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.inner.start_queue(queue_id, trace_id).await
    }

    async fn stop_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.inner.stop_queue(queue_id, trace_id).await
    }

    async fn move_download_to_queue(
        &self,
        id: DownloadId,
        new_queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner
            .move_download_to_queue(id, new_queue_id, trace_id)
            .await
    }

    async fn set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.inner
            .set_download_priority(id, priority, trace_id)
            .await
    }

    async fn cancel_post_action(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<bool> {
        self.inner.cancel_post_action(queue_id, trace_id).await
    }

    async fn tick_scheduler(&self, trace_id: TraceId) -> AppResult<()> {
        self.inner.tick_scheduler(trace_id).await
    }

    async fn queue_runtime_stats(&self, queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        self.inner.queue_runtime_stats(queue_id).await
    }
}

#[async_trait]
impl DiskInspectionPort for MediaAwareEngineControl {
    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        self.inner
            .compute_file_hash(path, algorithm, trace_id)
            .await
    }

    async fn read_partial_file_slice(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        self.inner
            .read_partial_file_slice(temp_path, meta_path, offset, len, trace_id)
            .await
    }
}
