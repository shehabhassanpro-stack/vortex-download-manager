//! Monotonic epoch-fenced `.vortex.meta` sidecar coordinator (`C2-046` / `BP02 §2.3.2` / `INV-IO-2`).
//!
//! Serializes concurrent sidecar commits under an async `tokio::sync::Mutex<SidecarFenceState>`,
//! drops stale out-of-order epochs (`epoch <= last_epoch`) and post-`finalize()` commits
//! (`finalized == true`), writes each epoch to a unique `<meta>.{epoch}.tmp` file via `fs_guard`
//! with `sync_all()`, and atomically renames with bounded `ERROR_SHARING_VIOLATION` retry.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use tokio::sync::{Mutex, MutexGuard};
use vortex_application::{AppResult, SidecarMetadata};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    RenamePolicy, SafeOpenMode, open_verified_regular_file, remove_verified_regular_file,
    rename_verified_no_overwrite,
};
use crate::space::map_disk_io_error;

/// Hard upper bound for `FileSink::read_at` and `read_existing_slice` allocations (`16 MiB` — `C2-046`).
pub const MAX_SINK_READ_AT_BYTES: usize = 16 * 1024 * 1024;

const SIDECAR_RETRY_DELAYS_MS: &[u64] = &[15, 30, 60, 90, 120];

/// Fenced epoch & finalization state shared by sidecar writes, `verify_hash`, and `finalize`.
#[derive(Debug, Default)]
pub struct SidecarFenceState {
    last_epoch: u64,
    finalized: bool,
}

impl SidecarFenceState {
    /// Highest committed sidecar epoch.
    #[must_use]
    pub const fn last_epoch(&self) -> u64 {
        self.last_epoch
    }

    /// Whether `finalize()` has permanently fenced this sink against further sidecar commits.
    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.finalized
    }

    /// Marks the sink as permanently finalized so delayed checkpoints cannot resurrect `.vortex.meta`.
    pub const fn mark_finalized(&mut self) {
        self.finalized = true;
    }
}

/// Per-sink epoch-fenced sidecar coordinator (`C2-046`).
#[derive(Debug)]
pub struct SidecarCoordinator {
    anchor_dir: PathBuf,
    meta_path: PathBuf,
    state: Mutex<SidecarFenceState>,
}

impl SidecarCoordinator {
    /// Creates a new [`SidecarCoordinator`] anchored to `anchor_dir` for `meta_path`.
    #[must_use]
    pub fn new(anchor_dir: PathBuf, meta_path: PathBuf) -> Self {
        Self {
            anchor_dir,
            meta_path,
            state: Mutex::new(SidecarFenceState::default()),
        }
    }

    /// Acquires the async fence gate shared by sidecar writes, `verify_hash`, and `finalize`.
    pub async fn lock_fence(&self) -> MutexGuard<'_, SidecarFenceState> {
        self.state.lock().await
    }

    /// Writes `sidecar` strictly if `!finalized && epoch > last_epoch`, using a unique
    /// `<meta>.{epoch}.tmp` staging file + `sync_all()` + verified AV-retry atomic rename (`C2-046`).
    ///
    /// # Errors
    /// Returns `VTX-DB-001` on JSON serialization failure, `VTX-SEC-001` on `TH-29` violation,
    /// or `VTX-DISK-*` on disk failure.
    pub async fn write_sidecar_fenced(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut guard = self.state.lock().await;
        if guard.finalized || epoch <= guard.last_epoch {
            return Ok(());
        }
        let payload = serialize_sidecar(sidecar, trace_id)?;
        let anchor = self.anchor_dir.clone();
        let meta = self.meta_path.clone();
        run_atomic_sidecar_commit(anchor, meta, epoch, payload, trace_id).await?;
        guard.last_epoch = epoch;
        Ok(())
    }

    /// Writes `sidecar` assigning the next monotonic epoch (`last_epoch + 1`) under the fence lock.
    ///
    /// # Errors
    /// Returns `VTX-DB-001`, `VTX-SEC-001`, or `VTX-DISK-*` on failure.
    pub async fn write_sidecar_auto(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<u64> {
        let mut guard = self.state.lock().await;
        if guard.finalized {
            return Ok(guard.last_epoch);
        }
        let next_epoch = guard.last_epoch.saturating_add(1);
        let payload = serialize_sidecar(sidecar, trace_id)?;
        let anchor = self.anchor_dir.clone();
        let meta = self.meta_path.clone();
        run_atomic_sidecar_commit(anchor, meta, next_epoch, payload, trace_id).await?;
        guard.last_epoch = next_epoch;
        Ok(next_epoch)
    }

    /// Permanently fences this coordinator against any further sidecar writes (used by `finalize`).
    pub async fn mark_finalized(&self) {
        let mut guard = self.state.lock().await;
        guard.mark_finalized();
    }
}

fn serialize_sidecar(sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<Vec<u8>> {
    serde_json::to_vec_pretty(sidecar).map_err(|e| {
        VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed serializing .vortex.meta: {e}"),
        )
    })
}

fn build_epoch_tmp_path(meta_path: &Path, epoch: u64) -> PathBuf {
    let mut os = OsString::from(meta_path.as_os_str());
    os.push(format!(".{epoch}.tmp"));
    PathBuf::from(os)
}

async fn run_atomic_sidecar_commit(
    anchor_dir: PathBuf,
    meta_path: PathBuf,
    epoch: u64,
    payload: Vec<u8>,
    trace_id: TraceId,
) -> AppResult<()> {
    tokio::task::spawn_blocking(move || {
        let tmp_meta = build_epoch_tmp_path(&meta_path, epoch);
        let write_res = (|| -> AppResult<()> {
            let mut tmp_file = open_verified_regular_file(
                &anchor_dir,
                &tmp_meta,
                SafeOpenMode::ReadWriteCreate {
                    truncate_after_verify: true,
                    overlapped: false,
                },
                false,
                trace_id,
            )?;
            tmp_file
                .write_all(&payload)
                .map_err(|e| map_disk_io_error(&e, &meta_path, trace_id))?;
            tmp_file
                .sync_all()
                .map_err(|e| map_disk_io_error(&e, &meta_path, trace_id))?;
            drop(tmp_file);
            rename_verified_no_overwrite(
                &anchor_dir,
                &tmp_meta,
                &meta_path,
                RenamePolicy {
                    overwrite_existing: true,
                    allow_unc: false,
                    retry_access_denied: true,
                    delays_ms: SIDECAR_RETRY_DELAYS_MS,
                },
                trace_id,
            )
        })();
        if write_res.is_err() {
            let _ = remove_verified_regular_file(&anchor_dir, &tmp_meta, trace_id);
        }
        write_res
    })
    .await
    .map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("sidecar commit blocking task panicked: {e}"),
        )
    })?
}
