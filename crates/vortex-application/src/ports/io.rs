//! Disk I/O, sparse file sink, and logical volume space ledger ports (`vortex-io`, `C1-071`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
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

/// Positional sparse file writer port (`FSCTL_SET_SPARSE` + coalescing + durable flush — `P1-T11`..`T12`).
#[async_trait]
pub trait FileSink: Send + Sync {
    /// Prepares `.vortex` file: enables `FSCTL_SET_SPARSE` on NTFS/ReFS before setting EOF (or
    /// sequential fallback on exFAT/FAT32). Returns `true` if sparse mode is active.
    async fn prepare(&self, total_size: Option<u64>, trace_id: TraceId) -> AppResult<bool>;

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

    /// Reads up to `len` bytes from `offset` (used for 64 KiB Link Refresh prefix sanity check).
    async fn read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes>;

    /// Computes full-file digest on blocking pool (`BLAKE3` / `SHA-256` / `SHA-1` / `MD5`).
    async fn verify_hash(&self, algorithm: HashAlgorithm, trace_id: TraceId) -> AppResult<String>;

    /// Flushes remaining coalesced data, attempts non-fatal `SetSparse = FALSE` (`WARN` only on
    /// NTFS refusal), closes handle, retries `ERROR_SHARING_VIOLATION` with jitter, atomically
    /// renames `.vortex` -> `final_path`, deletes `.vortex.meta`, and returns final file size.
    async fn finalize(&self, final_path: &Path, trace_id: TraceId) -> AppResult<u64>;

    /// Total OS positional write syscalls executed by this sink (verifies `Per-Worker Coalescing` — `P1.7-T02`).
    fn write_syscall_count(&self) -> u64;

    /// Total payload bytes written by this sink across `write_at` calls (`P1.7-T02`).
    fn total_bytes_written(&self) -> u64;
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
