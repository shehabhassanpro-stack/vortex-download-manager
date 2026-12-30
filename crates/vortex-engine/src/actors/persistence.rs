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
pub(crate) enum PersistenceMsg {
    /// Persist full `Download` aggregate + optional emitted domain events.
    SaveDownload {
        /// Aggregate snapshot.
        download: Box<Download>,
        /// Emitted events to append to audit trail.
        events: Vec<DomainEventEnvelope>,
        /// Correlation trace ID.
        trace_id: TraceId,
        /// Mandatory completion acknowledgement (`C2-013`).
        ack: oneshot::Sender<AppResult<()>>,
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
                ack: ack_tx,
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
            let _ = ack.send(res);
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use vortex_application::{AppResult, DownloadListFilter};
    use vortex_domain::{
        ByteRange, CategoryId, Download, DownloadId, DownloadState, NewDownloadParams, Priority,
        QueueId, RangeSet, Resource,
    };
    use vortex_error::TraceId;

    use super::*;
    use crate::actors::BroadcastEventBus;

    struct StubDownloadRepo {
        saves: AtomicUsize,
        checkpoints: AtomicUsize,
    }

    #[async_trait]
    impl DownloadRepository for StubDownloadRepo {
        async fn save(&self, _dl: &Download, _t: TraceId) -> AppResult<()> {
            self.saves.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn checkpoint(
            &self,
            _id: DownloadId,
            _c: &RangeSet,
            _s: &DownloadState,
            _u: i64,
            _t: TraceId,
        ) -> AppResult<()> {
            self.checkpoints.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn update_verified_checksum(
            &self,
            _id: DownloadId,
            _v: Option<&vortex_domain::Checksum>,
            _u: i64,
            _t: TraceId,
        ) -> AppResult<bool> {
            Ok(true)
        }
        async fn update_queue_and_priority(
            &self,
            _id: DownloadId,
            _q: Option<&QueueId>,
            _p: Option<Priority>,
            _u: i64,
            _t: TraceId,
        ) -> AppResult<bool> {
            Ok(true)
        }
        async fn find(&self, _id: DownloadId, _t: TraceId) -> AppResult<Option<Download>> {
            Ok(None)
        }
        async fn exists_non_terminal_with_url(&self, _u: &str, _t: TraceId) -> AppResult<bool> {
            Ok(false)
        }
        async fn find_active_or_completed_by_normalized_url(
            &self,
            _u: &str,
            _f: Option<&str>,
            _t: TraceId,
        ) -> AppResult<Option<Download>> {
            Ok(None)
        }
        async fn list_filtered_page(
            &self,
            _f: &DownloadListFilter,
            _t: TraceId,
        ) -> AppResult<Vec<Download>> {
            Ok(Vec::new())
        }
        async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
            Ok(Vec::new())
        }
        async fn delete(&self, _id: DownloadId, _t: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        fn quarantined_count(&self) -> u64 {
            0
        }
    }

    struct StubEventRepo {
        appended: AtomicUsize,
    }

    #[async_trait]
    impl EventLogRepository for StubEventRepo {
        async fn append(&self, events: &[DomainEventEnvelope], _t: TraceId) -> AppResult<()> {
            self.appended.fetch_add(events.len(), Ordering::SeqCst);
            Ok(())
        }
        async fn list_for_download(
            &self,
            _id: DownloadId,
            _limit: usize,
            _t: TraceId,
        ) -> AppResult<Vec<DomainEventEnvelope>> {
            Ok(Vec::new())
        }
        async fn prune_before(&self, _cutoff: i64, _t: TraceId) -> AppResult<u64> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn persistence_actor_commits_saves_checkpoints_and_drains_on_shutdown() {
        let dl_repo = Arc::new(StubDownloadRepo {
            saves: AtomicUsize::new(0),
            checkpoints: AtomicUsize::new(0),
        });
        let ev_repo = Arc::new(StubEventRepo {
            appended: AtomicUsize::new(0),
        });
        let bus = Arc::new(BroadcastEventBus::default());
        let (handle, join) = PersistenceHandle::spawn(dl_repo.clone(), ev_repo.clone(), bus);

        let trace = TraceId::new();
        let (dl, ev) = Download::new_pending(NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/a.bin"),
            url_redacted: "https://cdn.example.com/a.bin".to_owned(),
            save_dir: PathBuf::from("C:/Downloads"),
            file_name: "a.bin".to_owned(),
            category_id: CategoryId::other(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();

        handle
            .save_and_wait(dl.clone(), vec![ev], trace)
            .await
            .unwrap();
        let mut ranges = RangeSet::new();
        ranges.insert(ByteRange::new(0, 1024, trace).unwrap());
        handle
            .commit_checkpoint(dl.id(), ranges, dl.state().clone(), 2_000, vec![], trace)
            .await
            .unwrap();
        assert!(
            handle
                .update_queue_and_priority(dl.id(), None, Some(Priority::High), 3_000, trace)
                .await
                .unwrap()
        );
        handle.flush_all(trace).await.unwrap();
        handle.shutdown_and_flush(trace).await.unwrap();
        join.await.unwrap();

        assert_eq!(dl_repo.saves.load(Ordering::SeqCst), 1);
        assert_eq!(dl_repo.checkpoints.load(Ordering::SeqCst), 1);
        assert_eq!(ev_repo.appended.load(Ordering::SeqCst), 1);
    }
}
