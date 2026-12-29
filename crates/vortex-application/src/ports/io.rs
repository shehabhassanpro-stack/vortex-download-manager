//! Disk I/O, sparse file sink, and logical volume space ledger ports (`vortex-io`, `C1-071`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use vortex_domain::{Checksum, DownloadId, HashAlgorithm, RangeSet, ResumeValidators};
use vortex_error::TraceId;

use crate::AppResult;

/// Crash-recovery `.vortex.meta` sidecar schema (`§12.2` & `P1-T12` — never contains secrets!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarMetadata {
    /// Schema version (`1`).
    pub version: u32,
    /// Download ID.
    pub download_id: DownloadId,
    /// Redacted or public source URL (stripped of sensitive query params if needed).
    pub url: String,
    /// Pinned final URL.
    pub final_url: Option<String>,
    /// Final sanitized basename.
    pub file_name: String,
    /// Target directory.
    pub save_dir: PathBuf,
    /// Total file size in bytes.
    pub total_size: Option<u64>,
    /// Whether server supports `Range`.
    pub supports_range: bool,
    /// Resume validators (`ETag`, `Last-Modified`, `Content-Length`).
    pub validators: ResumeValidators,
    /// Durably flushed `RangeSet` (strictly after `FlushFileBuffers`!).
    pub completed_ranges: RangeSet,
    /// Expected checksum.
    pub expected_hash: Option<Checksum>,
    /// Last durable checkpoint Unix timestamp (ms).
    pub updated_at_ms: i64,
}

/// Handle to an active logical disk-space reservation inside [`VolumeSpaceLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceReservationId(pub u64);

/// Logical disk space ledger preventing concurrent sparse downloads from exceeding real free space (`§12.1.2`).
pub trait VolumeSpaceLedger: Send + Sync {
    /// Reserves `bytes` logically on the volume containing `target_dir`, failing with `VTX-DISK-001`
    /// if `(physical_free - total_reserved - bytes) < min_free_reserve`.
    ///
    /// # Errors
    /// Returns `VTX-DISK-001` (`DiskInsufficientSpace`) or `VTX-DISK-004` (`DiskVolumeDisconnected`).
    fn reserve(
        &self,
        target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId>;

    /// Decrements remaining logical reservation as physical sparse extents are written on disk.
    fn record_written(&self, id: SpaceReservationId, written_bytes: u64);

    /// Releases any remaining logical reservation when a download pauses, finishes, or aborts.
    fn release(&self, id: SpaceReservationId);

    /// Queries physical free bytes available to the current user (`GetDiskFreeSpaceExW` on Windows).
    ///
    /// # Errors
    /// Returns `VTX-DISK-004` or `VTX-DISK-002` if the volume cannot be queried.
    fn available_bytes(&self, target_dir: &Path, trace_id: TraceId) -> AppResult<u64>;

    /// Verifies that the destination volume's filesystem supports a file of `total_size` bytes
    /// (e.g. blocks `> 4 GiB - 1` files on `FAT32` upfront with `VTX-DISK-005` — `UX-M02` / `C1-071`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-005` (`DiskFilesystemLimit`) if `total_size` exceeds the filesystem limit.
    fn check_file_size_supported(
        &self,
        target_dir: &Path,
        total_size: u64,
        trace_id: TraceId,
    ) -> AppResult<()>;
}

/// Mutable `4 KiB`-aligned staging slab leased from the process-global `32–64 MiB`
/// `EngineWriteBudget` (`C2-038`, `C2-051`).
pub trait WriteSlabMut: Send {
    /// Total slab capacity in bytes (multiple of `4,096`).
    fn capacity(&self) -> usize;

    /// Currently populated byte count.
    fn len(&self) -> usize;

    /// Returns `true` when `len() == 0`.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remaining writable bytes in this slab.
    fn remaining_capacity(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    /// Appends `src` if it fits within `capacity()`, returning `true` on success.
    fn try_append(&mut self, src: &[u8]) -> bool;

    /// Truncates the populated length to at most `new_len` bytes.
    fn truncate(&mut self, new_len: usize);

    /// Resets `len()` to `0` while keeping the underlying aligned allocation intact.
    fn clear(&mut self);

    /// Freezes the populated prefix into a zero-copy [`Bytes`] (`Bytes::from_owner` in `vortex-io`),
    /// automatically returning both the `4 KiB`-aligned block and its global budget permit on drop.
    fn freeze(self: Box<Self>) -> Bytes;
}

/// Process-global `32–64 MiB` `EngineWriteBudget` slab allocator port (`C2-038`, `C2-051`).
#[async_trait]
pub trait WriteSlabPort: Send + Sync {
    /// Bytes per aligned staging slab (typically `2 MiB`).
    fn slab_bytes(&self) -> usize;

    /// Total staging RAM ceiling across all concurrent downloads (`32–64 MiB`).
    fn total_budget_bytes(&self) -> usize;

    /// Currently available budget slab permits.
    fn available_slabs(&self) -> usize;

    /// Acquires one `4 KiB`-aligned mutable slab, awaiting clean backpressure or aborting promptly
    /// if `cancel` fires.
    async fn acquire_slab(
        &self,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn WriteSlabMut>>;
}

/// Positional sparse file writer port (`FSCTL_SET_SPARSE` + coalescing + durable flush — `P1-T11`..`T12`).
#[async_trait]
pub trait FileSink: Send + Sync {
    /// Prepares `.vortex` file: enables `FSCTL_SET_SPARSE` on NTFS/ReFS before setting EOF (or
    /// sequential fallback on exFAT/FAT32). Returns `true` if sparse mode is active.
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool>;

    /// Truncates `.vortex` to `0` bytes and flushes metadata (mandatory before restarting an
    /// unknown-size or non-range single-stream download from byte `0` — `C2-032`).
    async fn truncate_to_zero(&self, trace_id: TraceId) -> AppResult<()>;

    /// Writes `data` at exact byte `offset` (coalescing aligned blocks internally).
    async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()>;

    /// Executes Two-Tier Durable Checkpoint Step 1 with an exclusive Flush Barrier: drains all
    /// in-flight writes, calls OS `FlushFileBuffers` (`sync_data`), and atomically writes `sidecar`
    /// to `.vortex.meta` (mandatory on `Pause` / `Shutdown` / `Finalize` — `ADR-008`).
    async fn flush_durable(&self, sidecar: &SidecarMetadata, trace_id: TraceId) -> AppResult<()>;

    /// Executes a non-blocking periodic checkpoint flush while concurrent overlapped `write_at`
    /// operations proceed unhindered (`RwLock::read()` in `SparseFileSink` — `P1.8-T03` / `ADR-022` / `C1-071`).
    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Executes a monotonic epoch-fenced checkpoint flush (`C2-035`, `C2-046`): writes `.vortex.meta`
    /// strictly if `!finalized && epoch > last_epoch` so stale background checkpoints can never
    /// overwrite `S_final` or resurrect `.vortex.meta` after `Cancel` / `Finalize`.
    async fn flush_durable_fenced(
        &self,
        sidecar: &SidecarMetadata,
        epoch: u64,
        concurrent: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let _ = epoch;
        if concurrent {
            self.flush_durable_concurrent(sidecar, trace_id).await
        } else {
            self.flush_durable(sidecar, trace_id).await
        }
    }

    /// Permanently fences sidecar writes on `Cancel` / quarantine purge so no delayed background
    /// checkpoint can resurrect `.vortex.meta` after unlink (`C2-035`, `C2-046`).
    async fn fence_cancelled(&self) {}

    /// Flushes remaining data, clears `SetSparse = FALSE` non-fatally, and closes the active write
    /// handle on `.vortex` strictly BEFORE pre-rename MotW/AV scan (`C2-034`).
    async fn close_for_scan(&self, trace_id: TraceId) -> AppResult<()> {
        let _ = trace_id;
        Ok(())
    }

    /// Reads up to `len` bytes from `offset` (used for 64 KiB Link Refresh prefix sanity check).
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes>;

    /// Computes full-file digest on blocking pool (`BLAKE3` / `SHA-256` / `SHA-1` / `MD5`).
    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String>;

    /// Flushes remaining coalesced data, attempts non-fatal `SetSparse = FALSE` (`WARN` only on
    /// NTFS refusal), closes handle, retries `ERROR_SHARING_VIOLATION` with jitter, atomically
    /// renames `.vortex` -> `final_path`, deletes `.vortex.meta`, and returns final file size.
    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64>;
}

/// Factory creating [`FileSink`] instances and exposing the shared [`VolumeSpaceLedger`].
#[async_trait]
pub trait FileSinkFactory: Send + Sync {
    /// Opens or creates a `.vortex` temporary file sink paired with `meta_path`.
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>>;

    /// Shared logical volume space ledger.
    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger>;

    /// Optional process-global `4 KiB`-aligned `EngineWriteBudget` slab pool (`C2-038`, `C2-051`).
    fn slab_port(&self) -> Option<Arc<dyn WriteSlabPort>> {
        None
    }

    /// Computes the cryptographic lowercase hex digest of an existing file on disk (`P2-T04` / `C1-071`).
    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String>;

    /// Reads `[offset, offset + len)` from an existing `.vortex` partial file strictly WITHOUT
    /// creating it (`SADD §8.7` `64 KiB` Link Refresh byte-prefix sanity check & `UX-M03` / `C1-071`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-006` (`DiskPartialFileMissing`) if `temp_path` does not exist on disk.
    async fn read_existing_slice(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes>;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct VecSlab {
        cap: usize,
        buf: Vec<u8>,
    }

    impl WriteSlabMut for VecSlab {
        fn capacity(&self) -> usize {
            self.cap
        }
        fn len(&self) -> usize {
            self.buf.len()
        }
        fn try_append(&mut self, src: &[u8]) -> bool {
            if src.len() > self.remaining_capacity() {
                return false;
            }
            self.buf.extend_from_slice(src);
            true
        }
        fn truncate(&mut self, new_len: usize) {
            self.buf.truncate(new_len);
        }
        fn clear(&mut self) {
            self.buf.clear();
        }
        fn freeze(self: Box<Self>) -> Bytes {
            Bytes::from(self.buf)
        }
    }

    #[test]
    fn write_slab_defaults_and_sidecar_serde_roundtrip() {
        let mut slab = Box::new(VecSlab {
            cap: 8,
            buf: Vec::new(),
        });
        assert!(slab.is_empty());
        assert_eq!(slab.remaining_capacity(), 8);
        assert!(slab.try_append(b"abcd"));
        assert!(!slab.is_empty());
        assert_eq!(slab.remaining_capacity(), 4);
        assert!(!slab.try_append(b"12345"));
        assert_eq!(slab.freeze(), Bytes::from_static(b"abcd"));

        let sidecar = SidecarMetadata {
            version: 1,
            download_id: DownloadId::new(),
            url: "https://cdn.example.com/file.bin".to_owned(),
            final_url: None,
            file_name: "file.bin".to_owned(),
            save_dir: PathBuf::from("C:/Downloads"),
            total_size: Some(4096),
            supports_range: true,
            validators: ResumeValidators::default(),
            completed_ranges: RangeSet::new(),
            expected_hash: None,
            updated_at_ms: 1_000,
        };
        let encoded = serde_json::to_string(&sidecar).unwrap();
        let decoded: SidecarMetadata = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, sidecar);
    }
}
