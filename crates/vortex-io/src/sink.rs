//! Sparse positional `FileSink` (`FSCTL_SET_SPARSE`), Win32 IOCP overlapped writes (`C2-044`),
//! handle-anchored `TH-29` `fs_guard` (`C2-045`), epoch-fenced `SidecarCoordinator` (`C2-046`),
//! and `4 KiB`-aligned zero-copy `AlignedSlabPool` staging (`C2-051`).

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::RwLock as AsyncRwLock;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, FileSink, SidecarMetadata};
use vortex_domain::HashAlgorithm;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::failpoints::check_failpoint;
use crate::fs_guard::{
    SafeOpenMode, ensure_verified_dir, open_verified_regular_file, remove_verified_regular_file,
    rename_verified_no_overwrite, validate_lexical_containment, validate_lexical_path,
};
use crate::integrity::IntegrityVerifier;
use crate::iocp::{IocpDispatcher, allocated_bytes_on_disk};
use crate::sidecar_io::SidecarCoordinator;
use crate::sink_factory::{derive_anchor_dir, validate_read_bounds};
use crate::slab::{AlignedSlabPool, SECTOR_ALIGN_BYTES};
use crate::space::{map_disk_io_error, sanitize_path, to_os_extended_path};

pub use crate::sink_factory::SparseFileSinkFactory;

const FINALIZE_RETRY_DELAYS_MS: &[u64] = &[45, 95, 180, 310, 480];

struct SinkFileState {
    file: Option<Arc<File>>,
    is_sparse: bool,
}

/// Positional sparse file sink writing directly to `<file>.vortex` via Win32 IOCP overlapped I/O,
/// `TH-29` verified handles, epoch-fenced `.vortex.meta` commits, and `4 KiB`-aligned staging slabs.
pub struct SparseFileSink {
    anchor_dir: PathBuf,
    temp_path: PathBuf,
    meta_path: PathBuf,
    pool: Arc<AlignedSlabPool>,
    iocp: Arc<IocpDispatcher>,
    sidecar: Arc<SidecarCoordinator>,
    io_gate: Arc<AsyncRwLock<()>>,
    inner: Arc<RwLock<SinkFileState>>,
    write_syscalls: Arc<AtomicU64>,
    written_bytes: Arc<AtomicU64>,
}

impl std::fmt::Debug for SparseFileSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseFileSink")
            .field("temp_path", &sanitize_path(&self.temp_path))
            .field("meta_path", &sanitize_path(&self.meta_path))
            .field(
                "write_syscalls",
                &self.write_syscalls.load(Ordering::Relaxed),
            )
            .field("written_bytes", &self.written_bytes.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl SparseFileSink {
    /// Opens or creates a `.vortex` sink anchored at `temp_path.parent()`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on `TH-29` violation, `VTX-DISK-*` on OS failure, or `VTX-BUG-001`.
    pub fn open_sync(
        temp_path: &Path,
        meta_path: &Path,
        pool: Arc<AlignedSlabPool>,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        let iocp = Arc::new(IocpDispatcher::new(trace_id)?);
        let anchor_dir = derive_anchor_dir(temp_path, trace_id)?;
        Self::open_in_anchor(&anchor_dir, temp_path, meta_path, pool, iocp, trace_id)
    }

    /// Opens or creates a `.vortex` sink strictly contained within `anchor_dir` bound to `iocp`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on `TH-29` reparse/escape violation or `VTX-DISK-*` on disk failure.
    pub fn open_in_anchor(
        anchor_dir: &Path,
        temp_path: &Path,
        meta_path: &Path,
        pool: Arc<AlignedSlabPool>,
        iocp: Arc<IocpDispatcher>,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        validate_lexical_path(anchor_dir, false, false, trace_id)?;
        validate_lexical_path(temp_path, false, true, trace_id)?;
        validate_lexical_path(meta_path, false, true, trace_id)?;
        validate_lexical_containment(anchor_dir, temp_path, true, trace_id)?;
        validate_lexical_containment(anchor_dir, meta_path, true, trace_id)?;

        let parent = derive_anchor_dir(temp_path, trace_id)?;
        ensure_verified_dir(anchor_dir, &parent, false, trace_id)?;
        if let Some(meta_parent) = meta_path.parent() {
            ensure_verified_dir(anchor_dir, meta_parent, false, trace_id)?;
        }

        let file = open_verified_regular_file(
            anchor_dir,
            temp_path,
            SafeOpenMode::ReadWriteCreate {
                truncate_after_verify: false,
                overlapped: true,
            },
            false,
            trace_id,
        )?;
        iocp.bind_handle(&file, temp_path, trace_id)?;

        Ok(Self {
            anchor_dir: anchor_dir.to_path_buf(),
            temp_path: temp_path.to_path_buf(),
            meta_path: meta_path.to_path_buf(),
            pool,
            iocp,
            sidecar: Arc::new(SidecarCoordinator::new(
                anchor_dir.to_path_buf(),
                meta_path.to_path_buf(),
            )),
            io_gate: Arc::new(AsyncRwLock::new(())),
            inner: Arc::new(RwLock::new(SinkFileState {
                file: Some(Arc::new(file)),
                is_sparse: false,
            })),
            write_syscalls: Arc::new(AtomicU64::new(0)),
            written_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Accesses the shared [`AlignedSlabPool`] backing this sink.
    #[must_use]
    pub const fn slab_pool(&self) -> &Arc<AlignedSlabPool> {
        &self.pool
    }

    /// Accesses the epoch-fenced [`SidecarCoordinator`] for this sink (`C2-046`).
    #[must_use]
    pub const fn sidecar_coordinator(&self) -> &Arc<SidecarCoordinator> {
        &self.sidecar
    }

    /// Flushes `File::sync_data()` barrier and commits `sidecar` strictly at monotonic `epoch` (`C2-046`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-*`, `VTX-SEC-001`, or `VTX-BUG-001`.
    pub async fn flush_durable_with_epoch(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        check_failpoint("io.before_flush", trace_id)?;
        {
            let _barrier = self.io_gate.write().await;
            let file = self.clone_open_file(trace_id)?;
            sync_file_data(file, self.temp_path.clone(), trace_id).await?;
        }
        check_failpoint("io.after_flush_before_sidecar", trace_id)?;
        self.sidecar
            .write_sidecar_fenced(sidecar, epoch, trace_id)
            .await
    }

    /// Finalizes `.vortex` -> `final_path` strictly inside `anchor_dir` (`C2-044` & `C2-045`):
    /// keeps `SinkFileState::file` populated until `FlushFileBuffers` succeeds, drops `Arc<File>`,
    /// fences sidecar permanently, and executes per-retry verified `rename_verified_no_overwrite`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-DISK-002`, `VTX-DISK-003`, or `VTX-DISK-*`.
    pub async fn finalize_verified(
        &self,
        anchor_dir: &Path,
        final_path: &Path,
        overwrite_existing: bool,
        trace_id: TraceId,
    ) -> AppResult<u64> {
        let mut fence = self.sidecar.lock_fence().await;
        let _barrier = self.io_gate.write().await;

        let (file_opt, is_sparse) = self.snapshot_file_and_sparse(trace_id)?;
        if let Some(file) = file_opt {
            sync_file_data(Arc::clone(&file), self.temp_path.clone(), trace_id).await?;
            if is_sparse {
                self.try_clear_sparse_non_fatal(Arc::clone(&file), trace_id)
                    .await;
            }
            drop(file);
            self.release_open_handle(trace_id)?;
        }

        fence.mark_finalized();
        let anchor = anchor_dir.to_path_buf();
        let temp_path = self.temp_path.clone();
        let meta_path = self.meta_path.clone();
        let dest_path = final_path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            rename_verified_no_overwrite(
                &anchor,
                &temp_path,
                &dest_path,
                overwrite_existing,
                false,
                false,
                FINALIZE_RETRY_DELAYS_MS,
                trace_id,
            )?;
            let _ = remove_verified_regular_file(&anchor, &meta_path, trace_id);
            let ext_dest = to_os_extended_path(&dest_path);
            let final_len = fs::metadata(&ext_dest)
                .map_err(|e| map_disk_io_error(&e, &dest_path, trace_id))?
                .len();
            Ok(final_len)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("finalize blocking task panicked: {e}"),
            )
        })?
    }

    /// Total OS positional write syscalls executed by this sink (verifies `Per-Worker Coalescing`).
    #[must_use]
    pub fn write_syscall_count(&self) -> u64 {
        self.write_syscalls.load(Ordering::Relaxed)
    }

    /// Total payload bytes written by this sink across `write_at` calls.
    #[must_use]
    pub fn total_bytes_written(&self) -> u64 {
        self.written_bytes.load(Ordering::Relaxed)
    }

    fn clone_open_file(&self, trace_id: TraceId) -> AppResult<Arc<File>> {
        let guard = self.inner.read().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "FileSink rwlock poisoned",
            )
        })?;
        guard.file.as_ref().map(Arc::clone).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "FileSink handle already closed",
            )
        })
    }

    fn snapshot_file_and_sparse(&self, trace_id: TraceId) -> AppResult<(Option<Arc<File>>, bool)> {
        let guard = self.inner.read().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "FileSink rwlock poisoned",
            )
        })?;
        Ok((guard.file.as_ref().map(Arc::clone), guard.is_sparse))
    }

    fn release_open_handle(&self, trace_id: TraceId) -> AppResult<()> {
        let mut guard = self.inner.write().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "FileSink rwlock poisoned",
            )
        })?;
        guard.file = None;
        Ok(())
    }

    async fn try_clear_sparse_non_fatal(&self, file: Arc<File>, trace_id: TraceId) {
        let simulated_refusal = check_failpoint("io.set_sparse_false_refused", trace_id).is_err();
        let fully_allocated = if simulated_refusal {
            false
        } else {
            let path_clone = self.temp_path.clone();
            let file_clone = Arc::clone(&file);
            tokio::task::spawn_blocking(move || {
                let Ok(meta) = file_clone.metadata() else {
                    return false;
                };
                let logical_len = meta.len();
                if logical_len == 0 {
                    return true;
                }
                allocated_bytes_on_disk(&path_clone, trace_id)
                    .is_ok_and(|allocated| allocated >= logical_len)
            })
            .await
            .unwrap_or(false)
        };
        let cleared = fully_allocated && self.iocp.set_sparse_flag(file, false).await;
        if !cleared {
            tracing::warn!(
                %trace_id,
                path = %sanitize_path(&self.temp_path),
                "NTFS declined clearing sparse flag (SetSparse=FALSE); proceeding safely with atomic rename"
            );
        }
    }

    async fn write_aligned_via_pool(
        &self,
        file: Arc<File>,
        offset: u64,
        data: Bytes,
        trace_id: TraceId,
    ) -> AppResult<u64> {
        if (data.as_ptr() as usize).is_multiple_of(SECTOR_ALIGN_BYTES) {
            return self
                .iocp
                .write_all(file, offset, data, &self.temp_path, trace_id)
                .await;
        }
        let slab_cap = self.pool.slab_bytes();
        let cancel = CancellationToken::new();
        let mut cursor = 0_usize;
        let mut syscalls = 0_u64;
        while cursor < data.len() {
            let cur_offset = offset.checked_add(cursor as u64).ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "write_at offset overflow",
                )
            })?;
            let step = (data.len() - cursor).min(slab_cap);
            let mut slab = self.pool.acquire_slab(&cancel, trace_id).await?;
            let Some(chunk) = data.get(cursor..cursor + step) else {
                break;
            };
            if !slab.try_append(chunk) {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "Aligned slab staging copy exceeded capacity",
                ));
            }
            let frozen = slab.freeze();
            syscalls += self
                .iocp
                .write_all(
                    Arc::clone(&file),
                    cur_offset,
                    frozen,
                    &self.temp_path,
                    trace_id,
                )
                .await?;
            cursor += step;
        }
        Ok(syscalls)
    }
}

#[async_trait]
impl FileSink for SparseFileSink {
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool> {
        check_failpoint("io.prepare", trace_id)?;
        let _barrier = self.io_gate.write().await;
        let file = self.clone_open_file(trace_id)?;
        let sparse_supported = self
            .iocp
            .enable_sparse_if_supported(Arc::clone(&file))
            .await;

        if sparse_supported
            && let Some(sz) = total_size
            && sz > 0
        {
            let temp_path = self.temp_path.clone();
            tokio::task::spawn_blocking(move || -> AppResult<()> {
                let current_len = file.metadata().map_or(0, |m| m.len());
                if current_len < sz {
                    file.set_len(sz)
                        .map_err(|e| map_disk_io_error(&e, &temp_path, trace_id))?;
                }
                Ok(())
            })
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("prepare set_len task panicked: {e}"),
                )
            })??;
        }

        let mut guard = self.inner.write().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "FileSink rwlock poisoned",
            )
        })?;
        guard.is_sparse = sparse_supported;
        Ok(sparse_supported)
    }

    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()> {
        let _barrier = self.io_gate.write().await;
        let file = self.clone_open_file(trace_id)?;
        let temp_path = self.temp_path.clone();
        tokio::task::spawn_blocking(move || -> AppResult<()> {
            file.set_len(0)
                .map_err(|e| map_disk_io_error(&e, &temp_path, trace_id))?;
            file.sync_data()
                .map_err(|e| map_disk_io_error(&e, &temp_path, trace_id))
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("truncate_to_zero blocking task panicked: {e}"),
            )
        })?
    }

    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if offset.checked_add(data.len() as u64).is_none() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "write_at offset + len overflowed u64",
            ));
        }
        check_failpoint("io.write_at", trace_id)?;

        let _shared = self.io_gate.read().await;
        let file = self.clone_open_file(trace_id)?;
        let len = data.len() as u64;
        let calls = self
            .write_aligned_via_pool(file, offset, data, trace_id)
            .await?;
        self.write_syscalls.fetch_add(calls, Ordering::Relaxed);
        self.written_bytes.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()> {
        check_failpoint("io.before_flush", trace_id)?;
        {
            let _barrier = self.io_gate.write().await;
            let file = self.clone_open_file(trace_id)?;
            sync_file_data(file, self.temp_path.clone(), trace_id).await?;
        }
        check_failpoint("io.after_flush_before_sidecar", trace_id)?;
        let _ = self.sidecar.write_sidecar_auto(sidecar, trace_id).await?;
        Ok(())
    }

    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        check_failpoint("io.before_flush", trace_id)?;
        {
            let _shared = self.io_gate.read().await;
            let file = self.clone_open_file(trace_id)?;
            sync_file_data(file, self.temp_path.clone(), trace_id).await?;
        }
        check_failpoint("io.after_flush_before_sidecar", trace_id)?;
        let _ = self.sidecar.write_sidecar_auto(sidecar, trace_id).await?;
        Ok(())
    }

    async fn flush_durable_fenced(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        concurrent: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        check_failpoint("io.before_flush", trace_id)?;
        if concurrent {
            let _shared = self.io_gate.read().await;
            let file = self.clone_open_file(trace_id)?;
            sync_file_data(file, self.temp_path.clone(), trace_id).await?;
        } else {
            let _barrier = self.io_gate.write().await;
            let file = self.clone_open_file(trace_id)?;
            sync_file_data(file, self.temp_path.clone(), trace_id).await?;
        }
        check_failpoint("io.after_flush_before_sidecar", trace_id)?;
        self.sidecar
            .write_sidecar_fenced(sidecar, epoch, trace_id)
            .await
    }

    async fn fence_cancelled(&self) {
        self.sidecar.mark_finalized().await;
    }

    async fn close_for_scan(&self, trace_id: TraceId) -> AppResult<()> {
        let _barrier = self.io_gate.write().await;
        let (file_opt, is_sparse) = self.snapshot_file_and_sparse(trace_id)?;
        if let Some(file) = file_opt {
            sync_file_data(Arc::clone(&file), self.temp_path.clone(), trace_id).await?;
            if is_sparse {
                self.try_clear_sparse_non_fatal(Arc::clone(&file), trace_id)
                    .await;
            }
            drop(file);
            self.release_open_handle(trace_id)?;
        }
        Ok(())
    }

    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes> {
        validate_read_bounds(offset, len, trace_id)?;
        if len == 0 {
            return Ok(Bytes::new());
        }
        let _barrier = self.io_gate.write().await;
        let file = self.clone_open_file(trace_id)?;
        self.iocp
            .read_at(file, offset, len, &self.temp_path, trace_id)
            .await
    }

    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String> {
        let fence = self.sidecar.lock_fence().await;
        if fence.is_finalized() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Cannot verify_hash after FileSink has finalized",
            ));
        }
        let _barrier = self.io_gate.write().await;
        IntegrityVerifier::compute_file_digest(&self.temp_path, algorithm, trace_id).await
    }

    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64> {
        self.finalize_verified(&self.anchor_dir, final_path, false, trace_id)
            .await
    }
}

async fn sync_file_data(file: Arc<File>, temp_path: PathBuf, trace_id: TraceId) -> AppResult<()> {
    tokio::task::spawn_blocking(move || {
        file.sync_data()
            .map_err(|e| map_disk_io_error(&e, &temp_path, trace_id))
    })
    .await
    .map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("sync_data blocking task panicked: {e}"),
        )
    })?
}
