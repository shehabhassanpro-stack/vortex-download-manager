//! Escalated `3s` actor control dispatch (`Pause` / `Cancel`), offloaded non-active
//! `.vortex`/`.vortex.meta` cancel cleanup (`C2-020`), and pre-flushed `30s` post-action
//! execution (`C2-018`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use vortex_application::AppResult;
use vortex_domain::{
    Download, DownloadCommand, DownloadId, DownloadState, PersistedDownload, PostCompleteAction,
    QueueId,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::supervisor::{ActorSlot, SupervisorCore};
use crate::worker::ActorControlMsg;

const ACTOR_CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const REAPER_EXIT_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
const HARD_ABORT_EXIT_WAIT: Duration = Duration::from_millis(200);

pub(super) enum LiveControlTarget {
    Active {
        ctrl_tx: mpsc::Sender<ActorControlMsg>,
        cancel: CancellationToken,
        abort_handle: tokio::task::AbortHandle,
        done: Arc<Notify>,
    },
    Spawning {
        cancel: CancellationToken,
        done: Arc<Notify>,
    },
}

enum ControlFail {
    ChannelClosed,
}

pub(super) fn extract_live_target(slot: Option<&ActorSlot>) -> Option<LiveControlTarget> {
    match slot? {
        ActorSlot::Spawning { cancel, done } => Some(LiveControlTarget::Spawning {
            cancel: cancel.clone(),
            done: Arc::clone(done),
        }),
        ActorSlot::Active {
            ctrl_tx,
            cancel,
            abort_handle,
            done,
            ..
        } => Some(LiveControlTarget::Active {
            ctrl_tx: ctrl_tx.clone(),
            cancel: cancel.clone(),
            abort_handle: abort_handle.clone(),
            done: Arc::clone(done),
        }),
    }
}

impl SupervisorCore {
    /// Executes `PersistenceActor::flush_all` + optional `DatabaseHealthPort::wal_checkpoint_truncate`
    /// strictly BEFORE invoking OS power/exit APIs offloaded onto `spawn_blocking` (`C2-018`).
    pub(super) async fn execute_post_action_safely(
        &self,
        queue_id: &QueueId,
        action: PostCompleteAction,
        trace_id: TraceId,
    ) {
        if !action.is_actionable() {
            return;
        }
        if let Err(err) = self.ctx.persistence.flush_all(trace_id).await {
            tracing::warn!(
                %trace_id,
                queue_id = %queue_id,
                error_code = %err.code(),
                "PersistenceActor flush failed prior to post-action execution"
            );
        }
        if let Some(db_health) = self.db_health.get()
            && let Err(err) = db_health.wal_checkpoint_truncate(trace_id).await
        {
            tracing::warn!(
                %trace_id,
                queue_id = %queue_id,
                error_code = %err.code(),
                "SQLite WAL checkpoint failed prior to post-action execution"
            );
        }
        let platform = Arc::clone(&self.ctx.platform);
        let join_res = tokio::task::spawn_blocking(move || match action {
            PostCompleteAction::None => Ok(()),
            PostCompleteAction::ExitVortex => platform.request_app_exit(trace_id),
            PostCompleteAction::SleepSystem => platform.request_system_sleep(trace_id),
            PostCompleteAction::ShutdownSystem => platform.request_system_shutdown(trace_id),
        })
        .await;

        let res = match join_res {
            Ok(inner) => inner,
            Err(join_err) => Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Post-action blocking task panicked: {join_err}"),
            )),
        };
        if let Err(err) = res {
            tracing::error!(
                %trace_id,
                queue_id = %queue_id,
                action = action.as_str(),
                error_code = %err.code(),
                detail = %err.as_api_error().technical_detail(),
                "Post-completion action failed cleanly without panicking"
            );
        }
    }

    pub(super) async fn send_pause_to_target(
        &self,
        id: DownloadId,
        target: LiveControlTarget,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.send_control_with_escalation(
            id,
            "Pause",
            target,
            |ack| ActorControlMsg::Pause { trace_id, ack },
            trace_id,
        )
        .await
    }

    pub(super) async fn send_cancel_to_target(
        &self,
        id: DownloadId,
        target: LiveControlTarget,
        delete_partial: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.send_control_with_escalation(
            id,
            "Cancel",
            target,
            |ack| ActorControlMsg::Cancel {
                delete_partial,
                trace_id,
                ack,
            },
            trace_id,
        )
        .await
    }

    async fn send_control_with_escalation(
        &self,
        id: DownloadId,
        op: &'static str,
        target: LiveControlTarget,
        build_msg: impl FnOnce(oneshot::Sender<AppResult<()>>) -> ActorControlMsg,
        trace_id: TraceId,
    ) -> AppResult<()> {
        match target {
            LiveControlTarget::Spawning { cancel, done } => {
                let notified = done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                cancel.cancel();
                let _ = tokio::time::timeout(REAPER_EXIT_WAIT_TIMEOUT, notified).await;
                Ok(())
            }
            LiveControlTarget::Active {
                ctrl_tx,
                cancel,
                abort_handle,
                done,
            } => {
                let notified = done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (ack_tx, ack_rx) = oneshot::channel();
                let msg = build_msg(ack_tx);
                let send_wait = tokio::time::timeout(ACTOR_CONTROL_TIMEOUT, async {
                    ctrl_tx
                        .send(msg)
                        .await
                        .map_err(|_| ControlFail::ChannelClosed)?;
                    ack_rx.await.map_err(|_| ControlFail::ChannelClosed)
                })
                .await;

                match send_wait {
                    Ok(Ok(inner_res)) => {
                        let _ = tokio::time::timeout(REAPER_EXIT_WAIT_TIMEOUT, notified).await;
                        inner_res
                    }
                    Ok(Err(ControlFail::ChannelClosed)) => {
                        if self.lock_inner().has_live_slot(id) {
                            let _ =
                                tokio::time::timeout(Duration::from_millis(100), notified).await;
                        }
                        Ok(())
                    }
                    Err(_elapsed) => {
                        self.escalate_hung_actor(id, op, cancel, abort_handle, notified, trace_id)
                            .await
                    }
                }
            }
        }
    }

    async fn escalate_hung_actor(
        &self,
        id: DownloadId,
        op: &'static str,
        cancel: CancellationToken,
        abort_handle: tokio::task::AbortHandle,
        notified: Pin<&mut tokio::sync::futures::Notified<'_>>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        tracing::warn!(
            %trace_id,
            download_id = %id,
            operation = op,
            "Actor control timed out after 3s; escalating to cancellation and abort"
        );
        cancel.cancel();
        let waited = tokio::time::timeout(REAPER_EXIT_WAIT_TIMEOUT, notified).await;
        if waited.is_err() || self.lock_inner().has_live_slot(id) {
            abort_handle.abort();
            let done_after_abort = self
                .lock_inner()
                .actors
                .get(&id)
                .map(|s| Arc::clone(s.done_notify()));
            if let Some(done) = done_after_abort {
                let _ = tokio::time::timeout(HARD_ABORT_EXIT_WAIT, done.notified()).await;
            }
        }
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Actor control `{op}` timed out after 3s for download {id}"),
        ))
    }

    pub(super) async fn finalize_non_live_cancel(
        &self,
        mut download: Download,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if matches!(download.state(), DownloadState::Completed { .. }) {
            return Ok(());
        }
        let now_ms = self.ctx.clock.now_unix_ms();
        if delete_partial_files {
            unlink_partial_files_blocking(
                download.temp_path(),
                download.meta_sidecar_path(),
                trace_id,
            )
            .await?;
            download.reset_missing_partial_progress();
            let reset_dl = rebuild_as_paused_zero(&download, now_ms, trace_id)?;
            self.ctx
                .persistence
                .save_and_wait(reset_dl, Vec::new(), trace_id)
                .await?;
        } else if !matches!(
            download.state(),
            DownloadState::Paused { .. } | DownloadState::Failed { .. }
        ) && let Ok(evs) = download.apply(DownloadCommand::Pause, now_ms, trace_id)
        {
            self.ctx
                .persistence
                .save_and_wait(download, evs, trace_id)
                .await?;
        }
        Ok(())
    }
}

async fn unlink_partial_files_blocking(
    temp_path: PathBuf,
    meta_path: PathBuf,
    trace_id: TraceId,
) -> AppResult<()> {
    tokio::task::spawn_blocking(move || {
        for path in [temp_path, meta_path] {
            if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    %trace_id,
                    error = %err,
                    "Failed unlinking partial file during cancel cleanup"
                );
            }
        }
    })
    .await
    .map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Cancel file cleanup task panicked: {e}"),
        )
    })
}

fn rebuild_as_paused_zero(dl: &Download, now_ms: i64, trace_id: TraceId) -> AppResult<Download> {
    let mut times = *dl.times();
    times.touch_updated(now_ms);
    Download::from_persisted(
        PersistedDownload {
            id: dl.id(),
            resource: dl.resource().clone(),
            save_dir: dl.save_dir().to_path_buf(),
            file_name: dl.file_name().to_owned(),
            state: DownloadState::Paused {
                paused_at_ms: now_ms,
                downloaded_bytes: 0,
            },
            segments: dl.segments().clone(),
            priority: dl.priority(),
            category_id: dl.category_id().clone(),
            queue_id: dl.queue_id().clone(),
            expected_hash: dl.expected_hash().cloned(),
            times,
        },
        trace_id,
    )
}
