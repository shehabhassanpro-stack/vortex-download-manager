//! Multi-queue CRUD, download queue/priority assignment, queue lifecycle, and post-action
//! cancellation use cases (`P2-T13` / `SADD §8.10`).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use vortex_domain::{DownloadId, Priority, Queue, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::dto::{DownloadSummaryDto, QueueDto, UpsertQueueCommand};
use crate::ports::{QueueRecord, QueueRepository};
use crate::use_cases::ApplicationService;

/// Fallback in-memory [`QueueRepository`] seeded with the built-in Main Queue so legacy tests that
/// do not attach `SqliteQueueRepository` still have a valid default queue store.
#[derive(Debug)]
pub(crate) struct InMemoryQueueRepository {
    queues: AsyncMutex<BTreeMap<QueueId, QueueRecord>>,
}

impl InMemoryQueueRepository {
    pub(crate) fn new_with_main() -> Self {
        let mut map = BTreeMap::new();
        let main = Queue::main_default();
        map.insert(main.id.clone(), QueueRecord::from_domain(&main));
        Self {
            queues: AsyncMutex::new(map),
        }
    }
}

#[async_trait]
impl QueueRepository for InMemoryQueueRepository {
    async fn list_all(&self, _trace_id: TraceId) -> AppResult<Vec<QueueRecord>> {
        let guard = self.queues.lock().await;
        Ok(guard.values().cloned().collect())
    }

    async fn upsert(&self, record: &QueueRecord, _trace_id: TraceId) -> AppResult<()> {
        let mut guard = self.queues.lock().await;
        guard.insert(record.id.clone(), record.clone());
        Ok(())
    }

    async fn find(&self, id: &QueueId, _trace_id: TraceId) -> AppResult<Option<QueueRecord>> {
        let guard = self.queues.lock().await;
        Ok(guard.get(id).cloned())
    }

    async fn delete(&self, id: &QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Queue::ensure_deletable(id)?;
        let mut guard = self.queues.lock().await;
        Ok(guard.remove(id).is_some())
    }
}

impl ApplicationService {
    /// Attaches a persistent [`QueueRepository`] (e.g., `SqliteQueueRepository`) for multi-queue CRUD (`P2-T13`).
    #[must_use]
    pub fn with_queue_repo(mut self, queue_repo: Arc<dyn QueueRepository>) -> Self {
        self.queue_repo = queue_repo;
        self
    }

    /// Loads all persisted queues from [`QueueRepository`] and synchronizes their schedules,
    /// concurrency caps, post-actions, and per-queue speed limits into [`EngineControlPort`] (`P2-T13`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if querying SQLite or syncing to the engine fails.
    pub async fn sync_queues_to_engine(&self, trace_id: TraceId) -> AppResult<usize> {
        let records = self.queue_repo.list_all(trace_id).await?;
        let mut synced = 0_usize;
        for rec in records {
            let queue = rec.to_domain();
            self.engine
                .set_queue_speed_limit(queue.id.clone(), queue.speed_limit_bps);
            self.engine.sync_queue(queue, trace_id).await?;
            synced += 1;
        }
        Ok(synced)
    }

    /// Lists all configured queues with live runtime counters (`Main Queue` first, then alphabetical `id`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if querying SQLite fails.
    pub async fn list_queues(&self, trace_id: TraceId) -> AppResult<Vec<QueueDto>> {
        let records = self.queue_repo.list_all(trace_id).await?;
        let now_ms = self.clock.now_unix_ms();
        let mut queues: Vec<Queue> = records.iter().map(QueueRecord::to_domain).collect();
        queues.sort_by(|a, b| match (a.is_main(), b.is_main()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.id.cmp(&b.id),
        });

        let mut out = Vec::with_capacity(queues.len());
        for q in queues {
            out.push(self.project_queue_dto(&q, now_ms).await);
        }
        Ok(out)
    }

    /// Creates or updates a scheduling queue, persists it, and immediately syncs concurrency,
    /// schedule, post-action, and per-queue rate limit into the live engine (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if validation fails or `VTX-DB-001` on persistence error.
    pub async fn upsert_queue(
        &self,
        cmd: UpsertQueueCommand,
        trace_id: TraceId,
    ) -> AppResult<QueueDto> {
        let queue = Queue {
            id: cmd.id,
            name: cmd.name.trim().to_owned(),
            max_parallel: cmd.max_parallel,
            speed_limit_bps: cmd.speed_limit_bps.filter(|&v| v > 0),
            enabled: cmd.enabled,
            schedule: cmd.schedule,
            post_action: cmd.post_action,
        };
        queue.validate()?;

        let rec = QueueRecord::from_domain(&queue);
        self.queue_repo.upsert(&rec, trace_id).await?;
        self.engine
            .set_queue_speed_limit(queue.id.clone(), queue.speed_limit_bps);
        self.engine.sync_queue(queue.clone(), trace_id).await?;
        let _ = self.engine.tick_scheduler(trace_id).await;

        let now_ms = self.clock.now_unix_ms();
        Ok(self.project_queue_dto(&queue, now_ms).await)
    }

    /// Deletes a custom queue (protecting the built-in Main Queue) and reassigns any member
    /// downloads back to `"main"` atomically (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if attempting to delete `"main"`, or `VTX-DB-001` on SQLite failure.
    pub async fn delete_queue(&self, id: &QueueId, trace_id: TraceId) -> AppResult<bool> {
        Queue::ensure_deletable(id)?;
        self.engine.set_queue_speed_limit(id.clone(), None);
        self.engine.remove_queue(id.clone(), trace_id).await?;
        self.queue_repo.delete(id, trace_id).await
    }

    /// Reassigns download `id` to target `queue_id`, persisting the change and updating the live scheduler (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if either `id` or `queue_id` does not exist.
    pub async fn assign_download_queue(
        &self,
        id: DownloadId,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        if self.queue_repo.find(&queue_id, trace_id).await?.is_none() {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Queue `{queue_id}` does not exist"),
            ));
        }
        let Some(mut dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        dl.queue_id = queue_id.clone();
        dl.times.updated_at_ms = self.clock.now_unix_ms();
        self.download_repo.save(&dl, trace_id).await?;
        self.engine
            .move_download_to_queue(id, queue_id, trace_id)
            .await?;
        Ok(DownloadSummaryDto::from_domain(&dl))
    }

    /// Updates download `id`'s scheduling [`Priority`], persisting it and reordering the live queue heap (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `id` does not exist.
    pub async fn set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let Some(mut dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        dl.priority = priority;
        dl.times.updated_at_ms = self.clock.now_unix_ms();
        self.download_repo.save(&dl, trace_id).await?;
        self.engine
            .set_download_priority(id, priority, trace_id)
            .await?;
        Ok(DownloadSummaryDto::from_domain(&dl))
    }

    /// Starts all queued/paused/pending downloads in `queue_id` in `(Priority DESC, FIFO)` order (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `queue_id` does not exist.
    pub async fn start_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<u32> {
        let Some(rec) = self.queue_repo.find(&queue_id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Queue `{queue_id}` does not exist"),
            ));
        };
        let queue = rec.to_domain();
        self.engine
            .set_queue_speed_limit(queue.id.clone(), queue.speed_limit_bps);
        self.engine.sync_queue(queue, trace_id).await?;
        let started = self.engine.start_queue(queue_id, trace_id).await?;
        Ok(u32::try_from(started).unwrap_or(u32::MAX))
    }

    /// Durably pauses all active and queued downloads in `queue_id` and cancels any pending post-action (`P2-T13`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `queue_id` does not exist.
    pub async fn stop_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<u32> {
        if self.queue_repo.find(&queue_id, trace_id).await?.is_none() {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Queue `{queue_id}` does not exist"),
            ));
        }
        let stopped = self.engine.stop_queue(queue_id, trace_id).await?;
        Ok(u32::try_from(stopped).unwrap_or(u32::MAX))
    }

    /// Immediately cancels a ticking 30-second post-completion countdown for `queue_id` (`0ms` abort — `P2-T13`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if engine cancellation fails.
    pub async fn cancel_post_action(
        &self,
        queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        self.engine.cancel_post_action(queue_id, trace_id).await
    }

    /// Drives one deterministic scheduler evaluation cycle (time windows, metered-network guard, and 30s countdowns).
    ///
    /// # Errors
    /// Returns [`VortexError`] if scheduler evaluation fails.
    pub async fn tick_scheduler(&self, trace_id: TraceId) -> AppResult<()> {
        self.engine.tick_scheduler(trace_id).await
    }

    async fn project_queue_dto(&self, q: &Queue, now_ms: i64) -> QueueDto {
        let (active_count, queued_count, pending_post_action_secs) =
            self.engine.queue_runtime_stats(&q.id).await;
        QueueDto {
            id: q.id.clone(),
            name: q.name.clone(),
            max_parallel: q.max_parallel,
            speed_limit_bps: q.speed_limit_bps,
            enabled: q.enabled,
            schedule: q.schedule,
            post_action: q.post_action,
            is_main: q.is_main(),
            window_open: q.is_window_open_at(now_ms),
            active_count,
            queued_count,
            pending_post_action_secs,
        }
    }
}
