//! Monotonic `6-second` Undo deletion coordinator with actor-termination barrier, filename path
//! reservation, and strict DB -> `SecretStore` -> offloaded disk commit order (`C1-080`, `C1-082`).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::PoisonError;

use vortex_domain::{Download, DownloadCommand, DownloadId, DownloadState, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::dto::DownloadSummaryDto;
use crate::use_cases::filename_reservation::FilenameReservationGuard;
use crate::use_cases::{ApplicationService, UNDO_DELETE_WINDOW_NS, run_blocking_io};

pub(crate) struct PendingDeletionEntry {
    pub(crate) download: Download,
    pub(crate) delete_completed_file: bool,
    pub(crate) expires_mono_ns: u64,
    pub(crate) filename_guard: FilenameReservationGuard,
}

struct InFlightDeletionGuard<'a> {
    set: &'a std::sync::Mutex<HashSet<DownloadId>>,
    id: DownloadId,
}

impl Drop for InFlightDeletionGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.remove(&self.id);
    }
}

impl ApplicationService {
    fn claim_deletion_in_flight(
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<InFlightDeletionGuard<'_>> {
        let mut guard = self
            .in_flight_deletions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !guard.insert(id) {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} removal is already in progress"),
            ));
        }
        drop(guard);
        Ok(InFlightDeletionGuard {
            set: &self.in_flight_deletions,
            id,
        })
    }

    /// Stages a download in the monotonic **`6-second` Undo Trash Buffer** (`C1-080`).
    ///
    /// Strictly awaits `engine.cancel_download` *before* staging deletion, keeps the target
    /// filename reserved during the Undo window, and defers permanent DB -> `SecretStore` -> disk
    /// removal until [`Self::purge_expired_deletions`] or shutdown flush commits it atomically.
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `id` does not exist or is already pending deletion, or propagates
    /// engine cancellation / repository errors.
    pub async fn remove_download(
        &self,
        id: DownloadId,
        delete_completed_file: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let _in_flight = self.claim_deletion_in_flight(id, trace_id)?;
        let _ = self.purge_expired_deletions(trace_id).await;
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} is already pending deletion"),
            ));
        }

        let Some(existing) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found for removal"),
            ));
        };

        // C1-080: Actor-termination barrier strictly BEFORE staging deletion.
        self.engine.cancel_download(id, false, trace_id).await?;

        let filename_guard = match self.take_active_filename_guard(id) {
            Some(guard) => guard,
            None => {
                self.filename_registry
                    .reserve_exact(
                        existing.save_dir().to_path_buf(),
                        existing.file_name().to_owned(),
                        trace_id,
                    )
                    .await?
            }
        };

        let expires_mono_ns = self
            .clock
            .monotonic_ns()
            .saturating_add(UNDO_DELETE_WINDOW_NS);
        self.undo_trash.lock().await.insert(
            id,
            PendingDeletionEntry {
                download: existing,
                delete_completed_file,
                expires_mono_ns,
                filename_guard,
            },
        );
        Ok(())
    }

    /// Restores a recently removed download from the monotonic `6-second` Undo buffer (`C1-080`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if the Undo window has elapsed or `id` is not in the buffer.
    pub async fn undo_remove_download(
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let entry_opt = self.undo_trash.lock().await.remove(&id);
        let Some(mut entry) = entry_opt else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Undo window expired or download {id} not in trash"),
            ));
        };

        if self.clock.monotonic_ns() >= entry.expires_mono_ns {
            let _ = self.commit_permanent_deletion(id, entry, trace_id).await;
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Undo window expired for download {id}"),
            ));
        }

        if entry.download.state().is_active() {
            if let Err(err) =
                entry
                    .download
                    .apply(DownloadCommand::Pause, self.clock.now_unix_ms(), trace_id)
            {
                tracing::warn!(
                    %trace_id,
                    download_id = %id,
                    error_code = %err.code(),
                    "Undo restore could not transition active state to Paused"
                );
            }
            if let Err(err) = self.download_repo.save(&entry.download, trace_id).await {
                self.undo_trash.lock().await.insert(id, entry);
                return Err(err);
            }
        }

        let summary = DownloadSummaryDto::from_domain(&entry.download);
        if !matches!(entry.download.state(), DownloadState::Completed { .. }) {
            self.record_active_filename_guard(id, entry.filename_guard);
        }
        Ok(summary)
    }

    /// Permanently purges any deleted downloads whose monotonic `6-second` Undo window has elapsed.
    pub async fn purge_expired_deletions(&self, trace_id: TraceId) -> usize {
        self.purge_deletions(false, trace_id).await
    }

    /// Permanently purges expired deletions (or ALL pending deletions when `flush_all_for_shutdown`
    /// is `true` during graceful shutdown — `C1-080`).
    pub async fn purge_deletions(&self, flush_all_for_shutdown: bool, trace_id: TraceId) -> usize {
        let now_mono = self.clock.monotonic_ns();
        let due: Vec<(DownloadId, PendingDeletionEntry)> = {
            let mut guard = self.undo_trash.lock().await;
            let keys: Vec<DownloadId> = guard
                .iter()
                .filter_map(|(k, v)| {
                    (flush_all_for_shutdown || now_mono >= v.expires_mono_ns).then_some(*k)
                })
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| (k, v)))
                .collect()
        };

        let mut purged = 0_usize;
        for (id, entry) in due {
            if self.commit_permanent_deletion(id, entry, trace_id).await {
                purged += 1;
            }
        }
        purged
    }

    async fn commit_permanent_deletion(
        &self,
        id: DownloadId,
        entry: PendingDeletionEntry,
        trace_id: TraceId,
    ) -> bool {
        // Step 1 (Authoritative DB Delete): On transient failure, re-queue entry preserving secrets & files!
        if let Err(err) = self.download_repo.delete(id, trace_id).await {
            tracing::warn!(
                %trace_id,
                download_id = %id,
                error_code = %err.code(),
                "Transient DB delete failure during permanent purge; retaining undo entry & secrets for retry"
            );
            self.undo_trash.lock().await.insert(id, entry);
            return false;
        }

        // Step 2 (SecretStore Cleanup): Strictly AFTER DB row deletion committed.
        if let Err(err) = self.secret_store.delete(id, trace_id).await {
            tracing::warn!(
                %trace_id,
                download_id = %id,
                error_code = %err.code(),
                "SecretStore cleanup failed after permanent download DB deletion"
            );
        }

        // Step 3 (Offloaded Disk Cleanup): Strictly on spawn_blocking, anchored via safe_join.
        let save_dir = entry.download.save_dir().to_path_buf();
        let file_name = entry.download.file_name().to_owned();
        let delete_final = entry.delete_completed_file;
        if let Err(err) =
            remove_download_files_blocking(save_dir, file_name, delete_final, trace_id).await
        {
            tracing::warn!(
                %trace_id,
                download_id = %id,
                error_code = %err.code(),
                "Background file cleanup task failed during permanent deletion"
            );
        }

        // Release filename reservation ONLY after disk files are removed.
        drop(entry.filename_guard);
        true
    }

    pub(crate) async fn is_pending_deletion(&self, id: DownloadId) -> bool {
        self.undo_trash.lock().await.contains_key(&id)
    }

    pub(crate) async fn pending_deletion_ids(&self) -> HashSet<DownloadId> {
        self.undo_trash.lock().await.keys().copied().collect()
    }
}

async fn remove_download_files_blocking(
    save_dir: PathBuf,
    file_name: String,
    delete_completed_file: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    run_blocking_io(trace_id, move || {
        let mut candidates = vec![
            format!("{file_name}.vortex"),
            format!("{file_name}.vortex.meta"),
        ];
        if delete_completed_file {
            candidates.push(file_name);
        }
        for name in candidates {
            if let Ok(path) = FilenameSanitizer::safe_join(&save_dir, &name)
                && let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    %trace_id,
                    error = %err,
                    "Could not remove download artifact file during permanent purge"
                );
            }
        }
        Ok(())
    })
    .await
}
