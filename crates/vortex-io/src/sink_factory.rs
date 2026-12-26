//! [`SparseFileSinkFactory`] and read-only non-creating `read_existing_slice` helper (`C2-045`, `C2-046`).

#![forbid(unsafe_code)]

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use vortex_application::{AppResult, FileSink, FileSinkFactory, VolumeSpaceLedger, WriteSlabPort};
use vortex_domain::HashAlgorithm;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{SafeOpenMode, open_verified_regular_file, validate_lexical_path};
use crate::integrity::IntegrityVerifier;
use crate::iocp::IocpDispatcher;
use crate::sidecar_io::MAX_SINK_READ_AT_BYTES;
use crate::sink::SparseFileSink;
use crate::slab::AlignedSlabPool;
use crate::space::{VolumeSpaceManager, map_disk_io_error};

/// Default [`FileSinkFactory`] sharing a [`VolumeSpaceManager`], [`AlignedSlabPool`], and lazy
/// [`IocpDispatcher`].
#[derive(Debug, Clone)]
pub struct SparseFileSinkFactory {
    space_manager: Arc<VolumeSpaceManager>,
    slab_pool: Arc<AlignedSlabPool>,
    iocp: Arc<Mutex<Option<Arc<IocpDispatcher>>>>,
}

impl SparseFileSinkFactory {
    /// Creates a new [`SparseFileSinkFactory`].
    #[must_use]
    pub fn new(space_manager: Arc<VolumeSpaceManager>, slab_pool: Arc<AlignedSlabPool>) -> Self {
        Self {
            space_manager,
            slab_pool,
            iocp: Arc::new(Mutex::new(None)),
        }
    }

    /// Accesses the concrete [`VolumeSpaceManager`].
    #[must_use]
    pub const fn volume_space_manager(&self) -> &Arc<VolumeSpaceManager> {
        &self.space_manager
    }

    /// Accesses the shared [`AlignedSlabPool`].
    #[must_use]
    pub const fn slab_pool(&self) -> &Arc<AlignedSlabPool> {
        &self.slab_pool
    }

    /// Opens a concrete [`SparseFileSink`] strictly contained inside `anchor_dir` (`C2-045`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-DISK-*`, or `VTX-BUG-001`.
    pub async fn open_concrete_in_anchor(
        &self,
        anchor_dir: &Path,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<SparseFileSink>> {
        let anchor = anchor_dir.to_path_buf();
        let t_path = temp_path.to_path_buf();
        let m_path = meta_path.to_path_buf();
        let pool = Arc::clone(&self.slab_pool);
        let iocp = self.get_or_init_iocp(trace_id)?;
        let sink = tokio::task::spawn_blocking(move || {
            SparseFileSink::open_in_anchor(&anchor, &t_path, &m_path, pool, iocp, trace_id)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("open sink task panicked: {e}"),
            )
        })??;
        Ok(Arc::new(sink))
    }

    fn get_or_init_iocp(&self, trace_id: TraceId) -> AppResult<Arc<IocpDispatcher>> {
        let mut guard = self.iocp.lock().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "IOCP dispatcher lock poisoned",
            )
        })?;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let created = Arc::new(IocpDispatcher::new(trace_id)?);
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }
}

impl Default for SparseFileSinkFactory {
    fn default() -> Self {
        Self::new(
            Arc::new(VolumeSpaceManager::new()),
            Arc::new(AlignedSlabPool::default()),
        )
    }
}

#[async_trait]
impl FileSinkFactory for SparseFileSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        let anchor = derive_anchor_dir(temp_path, trace_id)?;
        let sink = self
            .open_concrete_in_anchor(&anchor, temp_path, meta_path, trace_id)
            .await?;
        Ok(sink as Arc<dyn FileSink>)
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::clone(&self.space_manager) as Arc<dyn VolumeSpaceLedger>
    }

    fn slab_port(&self) -> Option<Arc<dyn WriteSlabPort>> {
        Some(Arc::clone(&self.slab_pool) as Arc<dyn WriteSlabPort>)
    }

    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        IntegrityVerifier::compute_file_digest(path, algorithm, trace_id).await
    }

    async fn read_existing_slice(
        &self,
        temp_path: &Path,
        _meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        validate_read_bounds(offset, len, trace_id)?;
        let owned_path = temp_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            read_existing_slice_sync(&owned_path, offset, len, trace_id)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("read_existing_slice task panicked: {e}"),
            )
        })?
    }
}

pub(crate) fn derive_anchor_dir(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
    validate_lexical_path(path, false, true, trace_id)?;
    path.parent().map(Path::to_path_buf).ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Target path has no parent directory (TH-29)",
        )
    })
}

pub(crate) fn validate_read_bounds(offset: u64, len: usize, trace_id: TraceId) -> AppResult<()> {
    if len > MAX_SINK_READ_AT_BYTES {
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("read_at length {len} exceeds 16 MiB cap ({MAX_SINK_READ_AT_BYTES})"),
        ));
    }
    if offset.checked_add(len as u64).is_none() {
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "read_at offset + len overflowed u64",
        ));
    }
    Ok(())
}

fn read_existing_slice_sync(
    temp_path: &Path,
    offset: u64,
    len: usize,
    trace_id: TraceId,
) -> AppResult<Bytes> {
    let anchor = derive_anchor_dir(temp_path, trace_id)?;
    let mut reader = open_verified_regular_file(
        &anchor,
        temp_path,
        SafeOpenMode::ReadExisting,
        false,
        trace_id,
    )?;
    if len == 0 {
        return Ok(Bytes::new());
    }
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| map_disk_io_error(&e, temp_path, trace_id))?;
    let mut buf = vec![0_u8; len];
    let mut total_read = 0_usize;
    while total_read < len {
        let Some(slot) = buf.get_mut(total_read..) else {
            break;
        };
        match reader.read(slot) {
            Ok(0) => break,
            Ok(n) => total_read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(map_disk_io_error(&err, temp_path, trace_id)),
        }
    }
    buf.truncate(total_read);
    Ok(Bytes::from(buf))
}
