//! Supervised single-writer [`PersistenceActor`] with FIFO `FlushAll` & graceful `Shutdown`
//! drain (`P1-T18`, `ADR-004`, `C2-007`).

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppEvent, AppResult, DownloadRepository, EventBus, EventLogRepository};
use vortex_domain::{
    DomainEventEnvelope, Download, DownloadId, DownloadState, Priority, QueueId, RangeSet,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Commands processed sequentially by [`PersistenceActor`] (single SQLite writer — `§10.1`).
pub enum PersistenceMsg {
    /// Persist full `Download` aggregate + optional emitted domain events.
    SaveDownload {
        /// Aggregate snapshot.
        download: Box<Download>,
        /// Emitted events to append to audit trail.
        events: Vec<DomainEventEnvelope>,
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Optional completion acknowledgement.
        ack: Option<oneshot::Sender<AppResult<()>>>,
    },
    /// Step 2 of Durable Checkpoint Protocol (strictly AFTER `FlushFileBuffers`!).
    CommitCheckpoint {
        /// Download ID.
        id: DownloadId,
        /// Durably flushed completed `RangeSet`.
        completed: RangeSet,
        /// Current state snapshot.
        state: DownloadState,
        /// Checkpoint timestamp (ms).
        updated_at_ms: i64,
        /// Optional events to log.
        events: Vec<DomainEventEnvelope>,
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Mandatory ack awaited on `Pause`, `Shutdown`, and `Complete`.
        ack: oneshot::Sender<AppResult<()>>,
    },
    /// Narrow atomic `queue_id` / `priority` column update preserving live `SegmentMap` checkpoints (`C1-089`).
    UpdateQueueAndPriority {
        /// Download ID.
        id: DownloadId,
        /// Optional replacement queue ID.
        queue_id: Option<QueueId>,
        /// Optional replacement priority.
        priority: Option<Priority>,
        /// Update timestamp (ms).
        updated_at_ms: i64,
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Completion acknowledgement.
        ack: oneshot::Sender<AppResult<bool>>,
    },
    /// FIFO fence acknowledging once all prior queued writes have committed (`C2-007`).
    FlushAll {
        /// Completion barrier.
        ack: oneshot::Sender<()>,
    },
    /// Drains all prior queued writes, closes the ingress queue, and terminates cleanly (`C2-007`).
    Shutdown {
        /// Optional completion acknowledgement fired immediately before loop exit.
        ack: Option<oneshot::Sender<()>>,
    },
}

/// Handle to the supervised single-writer [`PersistenceActor`].
#[derive(Debug, Clone)]
pub struct PersistenceHandle {
    tx: mpsc::Sender<PersistenceMsg>,
    stop_token: CancellationToken,
}

impl PersistenceHandle {
    /// Spawns [`PersistenceActor`] with a bounded MPSC queue (`capacity = 256`).
    #[must_use]
    pub fn spawn(
        download_repo: Arc<dyn DownloadRepository>,
        event_repo: Arc<dyn EventLogRepository>,
        event_bus: Arc<dyn EventBus>,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<PersistenceMsg>(256);
        let stop_token = CancellationToken::new();
        let actor_stop = stop_token.clone();
        let join = tokio::spawn(run_persistence_loop(
            rx,
            actor_stop,
            download_repo,
            event_repo,
            event_bus,
        ));
        (Self { tx, stop_token }, join)
    }

    /// Saves `download` and publishes `events`, awaiting SQLite commit.
    ///
    /// # Errors
    /// Returns an error if the persistence channel closed or SQLite failed.
    pub async fn save_and_wait(
        &self,
        download: Download,
        events: Vec<DomainEventEnvelope>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(PersistenceMsg::SaveDownload {
                download: Box::new(download),
                events,
                trace_id,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor channel closed"))?;
        ack_rx
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor dropped ack"))?
    }

    /// Commits a durable checkpoint to SQLite and awaits ACID completion.
    ///
    /// # Errors
    /// Returns an error if SQLite commit fails.
    pub async fn commit_checkpoint(
        &self,
        id: DownloadId,
        completed: RangeSet,
        state: DownloadState,
        updated_at_ms: i64,
        events: Vec<DomainEventEnvelope>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(PersistenceMsg::CommitCheckpoint {
                id,
                completed,
                state,
                updated_at_ms,
                events,
                trace_id,
                ack: ack_tx,
            })
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor channel closed"))?;
        ack_rx
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor dropped checkpoint ack"))?
    }

    /// Atomically updates ONLY `queue_id` and/or `priority` through the single SQLite writer
    /// without touching `segments` or `state_json` (`C1-089`).
    ///
    /// # Errors
    /// Returns an error if the persistence channel closed or SQLite failed.
    pub async fn update_queue_and_priority(
        &self,
        id: DownloadId,
        queue_id: Option<QueueId>,
        priority: Option<Priority>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(PersistenceMsg::UpdateQueueAndPriority {
                id,
                queue_id,
                priority,
                updated_at_ms,
                trace_id,
                ack: ack_tx,
            })
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor channel closed"))?;
        ack_rx
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor dropped queue/priority ack"))?
    }

    /// Awaits completion of all writes enqueued prior to this barrier (`C2-007`).
    ///
    /// # Errors
    /// Returns `DbCorruptOrIncompatible` if `PersistenceActor` already exited.
    pub async fn flush_all(&self, trace_id: TraceId) -> AppResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(PersistenceMsg::FlushAll { ack: ack_tx })
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor channel closed during flush"))?;
        ack_rx
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor dropped flush ack"))
    }

    /// Sends a graceful FIFO `Shutdown` command that commits every previously queued command
    /// before terminating the persistence task (`C2-007`).
    ///
    /// # Errors
    /// Returns `DbCorruptOrIncompatible` if the actor already closed before acknowledging.
    pub async fn shutdown_and_flush(&self, trace_id: TraceId) -> AppResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .tx
            .send(PersistenceMsg::Shutdown { ack: Some(ack_tx) })
            .await
            .is_err()
        {
            return Ok(());
        }
        ack_rx
            .await
            .map_err(|_| closed_err(trace_id, "PersistenceActor dropped shutdown ack"))
    }

    /// Non-blocking immediate cancellation used by `EngineSupervisor::drop` and timeout fallbacks
    /// (`C2-008`).
    pub(crate) fn signal_stop_immediate(&self) {
        self.stop_token.cancel();
    }
}

fn closed_err(trace_id: TraceId, detail: &str) -> VortexError {
    VortexError::coded(ErrorCode::DbCorruptOrIncompatible, trace_id, detail)
}

async fn run_persistence_loop(
    mut rx: mpsc::Receiver<PersistenceMsg>,
    stop_token: CancellationToken,
    download_repo: Arc<dyn DownloadRepository>,
    event_repo: Arc<dyn EventLogRepository>,
    event_bus: Arc<dyn EventBus>,
) {
    loop {
        let msg = tokio::select! {
            biased;
            () = stop_token.cancelled() => break,
            maybe = rx.recv() => match maybe {
                Some(m) => m,
                None => break,
            },
        };
        if let Some(shutdown_ack) = dispatch_msg(msg, &download_repo, &event_repo, &event_bus).await
        {
            // Close ingress and drain any commands already queued before returning ack (`C2-007`).
            rx.close();
            while let Some(rem) = rx.recv().await {
                let extra = dispatch_msg(rem, &download_repo, &event_repo, &event_bus).await;
                if let Some(Some(tx)) = extra {
                    let _ = tx.send(());
                }
            }
            if let Some(tx) = shutdown_ack {
                let _ = tx.send(());
            }
            break;
        }
    }
}

async fn dispatch_msg(
    msg: PersistenceMsg,
    download_repo: &Arc<dyn DownloadRepository>,
    event_repo: &Arc<dyn EventLogRepository>,
    event_bus: &Arc<dyn EventBus>,
) -> Option<Option<oneshot::Sender<()>>> {
    match msg {
        PersistenceMsg::SaveDownload {
            download,
            events,
            trace_id,
            ack,
        } => {
            let res = download_repo.save(&download, trace_id).await;
            publish_if_ok(&res, events, trace_id, event_repo, event_bus).await;
            if let Some(reply) = ack {
                let _ = reply.send(res);
            }
            None
        }
        PersistenceMsg::CommitCheckpoint {
            id,
            completed,
            state,
            updated_at_ms,
            events,
            trace_id,
            ack,
        } => {
            let res = download_repo
                .checkpoint(id, &completed, &state, updated_at_ms, trace_id)
                .await;
            publish_if_ok(&res, events, trace_id, event_repo, event_bus).await;
            let _ = ack.send(res);
            None
        }
        PersistenceMsg::UpdateQueueAndPriority {
            id,
            queue_id,
            priority,
            updated_at_ms,
            trace_id,
            ack,
        } => {
            let res = download_repo
                .update_queue_and_priority(id, queue_id.as_ref(), priority, updated_at_ms, trace_id)
                .await;
            let _ = ack.send(res);
            None
        }
        PersistenceMsg::FlushAll { ack } => {
            let _ = ack.send(());
            None
        }
        PersistenceMsg::Shutdown { ack } => Some(ack),
    }
}

async fn publish_if_ok(
    res: &AppResult<()>,
    events: Vec<DomainEventEnvelope>,
    trace_id: TraceId,
    event_repo: &Arc<dyn EventLogRepository>,
    event_bus: &Arc<dyn EventBus>,
) {
    if res.is_ok() && !events.is_empty() {
        if let Err(err) = event_repo.append(&events, trace_id).await {
            tracing::warn!(
                %trace_id,
                error_code = %err.code(),
                "Failed appending domain event audit log after download commit"
            );
        }
        for env in events {
            event_bus.publish(AppEvent::Domain(Box::new(env)));
        }
    }
}
