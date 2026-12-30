//! Mount-point-accurate logical disk-space ledger (`VolumeSpaceManager`), RAII
//! [`SpaceReservationGuard`], and non-blocking live disk watchdog (`C2-047` / `ADR-007` / `INV-IO-3`).

use std::collections::HashMap;
use std::path::Path;
#[cfg(any(test, feature = "test-utils"))]
use std::path::PathBuf;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(test, feature = "test-utils"))]
use std::time::Duration;

#[cfg(any(test, feature = "test-utils"))]
use vortex_application::{AppEvent, EventBus};
use vortex_application::{AppResult, SpaceReservationId, VolumeSpaceLedger};
#[cfg(any(test, feature = "test-utils"))]
use vortex_error::VortexError;
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::failpoints::check_failpoint;
use crate::space_os::{query_os_filesystem_name, query_os_free_space};

pub(crate) use crate::space_os::sanitize_path;
pub use crate::space_os::{map_disk_io_error, to_os_extended_path, volume_key};

/// Maximum file size supported by FAT / FAT16 filesystems (`2 GiB - 1` = `2,147,483,647` bytes — `C2-047`).
const FAT16_MAX_FILE_BYTES: u64 = i32::MAX as u64;

/// Maximum file size supported by FAT32 filesystems (`4 GiB - 1` = `4,294,967,295` bytes — `UX-M02`).
const FAT32_MAX_FILE_BYTES: u64 = u32::MAX as u64;

#[derive(Debug)]
struct ReservationEntry {
    vol_key: String,
    remaining_bytes: u64,
}

/// RAII disk-space reservation guard automatically restoring unconsumed bytes on `Drop` (`C2-047`).
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug)]
pub struct SpaceReservationGuard {
    manager: Arc<VolumeSpaceManager>,
    id: SpaceReservationId,
    remaining: AtomicU64,
}

#[cfg(any(test, feature = "test-utils"))]
impl SpaceReservationGuard {
    /// Underlying logical reservation identifier.
    #[must_use]
    pub const fn id(&self) -> SpaceReservationId {
        self.id
    }

    /// Bytes still logically reserved by this guard.
    #[must_use]
    pub fn remaining_bytes(&self) -> u64 {
        self.remaining.load(Ordering::Acquire)
    }

    /// Consumes `flushed_bytes` as physical extents commit to disk, decrementing both this guard
    /// and the volume ledger atomically (`C2-047`).
    pub fn consume(&self, flushed_bytes: u64) {
        let mut actual_delta = 0_u64;
        let _ = self
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                actual_delta = flushed_bytes.min(cur);
                Some(cur - actual_delta)
            });
        if actual_delta > 0 {
            self.manager.record_written(self.id, actual_delta);
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Drop for SpaceReservationGuard {
    fn drop(&mut self) {
        let _ = self.remaining.swap(0, Ordering::AcqRel);
        self.manager.release(self.id);
    }
}

/// Thread-safe mount-point-accurate logical disk-space ledger (`C2-047` / `INV-IO-3`).
#[derive(Debug)]
pub struct VolumeSpaceManager {
    next_id: AtomicU64,
    per_volume_reserved: Mutex<HashMap<String, std::sync::Arc<AtomicU64>>>,
    reservations: Mutex<HashMap<u64, ReservationEntry>>,
    #[cfg(any(test, feature = "test-utils"))]
    simulated_free_override: AtomicU64,
    #[cfg(any(test, feature = "test-utils"))]
    simulated_fs_override: Mutex<Option<String>>,
}

impl Default for VolumeSpaceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeSpaceManager {
    /// Creates a new [`VolumeSpaceManager`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            per_volume_reserved: Mutex::new(HashMap::new()),
            reservations: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-utils"))]
            simulated_free_override: AtomicU64::new(u64::MAX),
            #[cfg(any(test, feature = "test-utils"))]
            simulated_fs_override: Mutex::new(None),
        }
    }

    /// Sets a simulated physical free byte count for deterministic unit/fault tests (`None` disables).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulated_free_bytes(&self, free_bytes: Option<u64>) {
        self.simulated_free_override
            .store(free_bytes.unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// Sets a simulated filesystem name (e.g., `"FAT16"`, `"FAT32"`, `"NTFS"`) for tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulated_fs_name(&self, fs_name: Option<String>) {
        let mut guard = self
            .simulated_fs_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = fs_name;
    }

    /// Returns the filesystem name hosting `target_dir` (e.g., `"NTFS"`, `"exFAT"`, `"FAT32"`, `"FAT16"`).
    #[cfg(any(test, feature = "test-utils"))]
    fn filesystem_name(&self, target_dir: &Path) -> Option<String> {
        let override_name = self
            .simulated_fs_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if override_name.is_some() {
            return override_name;
        }
        query_os_filesystem_name(target_dir)
    }

    /// Returns total logically reserved bytes currently outstanding on `target_dir`'s volume.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn reserved_on_volume(&self, target_dir: &Path) -> u64 {
        let key = volume_key(target_dir);
        self.per_volume_reserved
            .lock()
            .ok()
            .and_then(|m| m.get(&key).map(|c| c.load(Ordering::Acquire)))
            .unwrap_or(0)
    }

    /// Atomically reserves `bytes` and returns an RAII [`SpaceReservationGuard`] (`C2-047`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-001` (`DiskInsufficientSpace`) or `VTX-DISK-004` on volume error.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn reserve_guarded(
        self: &Arc<Self>,
        target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationGuard> {
        let id = self.reserve(target_dir, bytes, min_free_reserve, trace_id)?;
        Ok(SpaceReservationGuard {
            manager: Arc::clone(self),
            id,
            remaining: AtomicU64::new(bytes),
        })
    }

    /// Offloads [`Self::reserve_guarded`] onto Tokio's blocking pool so Win32 volume syscalls
    /// never block async workers (`C2-047` / `INV-IO-3`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-001`, `VTX-DISK-004`, or `VTX-BUG-001` on blocking panic.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn reserve_guarded_async(
        self: &Arc<Self>,
        target_dir: PathBuf,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationGuard> {
        let mgr = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            mgr.reserve_guarded(&target_dir, bytes, min_free_reserve, trace_id)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("reserve_guarded_async blocking task panicked: {e}"),
            )
        })?
    }

    fn volume_counter(&self, key: &str) -> std::sync::Arc<AtomicU64> {
        let mut guard = self
            .per_volume_reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::sync::Arc::clone(
            guard
                .entry(key.to_owned())
                .or_insert_with(|| std::sync::Arc::new(AtomicU64::new(0))),
        )
    }
}

impl VolumeSpaceLedger for VolumeSpaceManager {
    fn reserve(
        &self,
        target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        check_failpoint!("io.reserve_space", trace_id)?;
        let key = volume_key(target_dir);
        let counter = self.volume_counter(&key);

        // Lock BEFORE querying `available_bytes` so concurrent reservations evaluate physical
        // free space and commit reservations atomically (`C2-047` / `INV-IO-3`).
        let mut res_map = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let physical_free = self.available_bytes(target_dir, trace_id)?;
        let already_reserved = counter.load(Ordering::Acquire);
        let required_total = bytes.checked_add(min_free_reserve).ok_or_else(|| {
            vortex_error::VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                "Disk space reservation arithmetic overflow",
            )
        })?;
        let effective_free = physical_free.saturating_sub(already_reserved);

        if effective_free < required_total {
            return Err(vortex_error::VortexError::new(
                ApiError::new(ErrorCode::DiskInsufficientSpace, trace_id)
                    .with_param("drive", key)
                    .with_param("needed", required_total.to_string())
                    .with_technical_detail(format!(
                        "Insufficient space: physical_free={physical_free}, reserved={already_reserved}, requested={bytes}, safety_reserve={min_free_reserve}"
                    )),
            ));
        }

        counter.fetch_add(bytes, Ordering::AcqRel);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        res_map.insert(
            id,
            ReservationEntry {
                vol_key: key,
                remaining_bytes: bytes,
            },
        );
        Ok(SpaceReservationId(id))
    }

    fn record_written(&self, id: SpaceReservationId, written_bytes: u64) {
        let mut res_map = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = res_map.get_mut(&id.0) {
            let delta = written_bytes.min(entry.remaining_bytes);
            entry.remaining_bytes -= delta;
            let counter = self.volume_counter(&entry.vol_key);
            counter.fetch_sub(delta, Ordering::AcqRel);
        }
    }

    fn release(&self, id: SpaceReservationId) {
        let mut res_map = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = res_map.remove(&id.0)
            && entry.remaining_bytes > 0
        {
            let counter = self.volume_counter(&entry.vol_key);
            counter.fetch_sub(entry.remaining_bytes, Ordering::AcqRel);
        }
    }

    fn available_bytes(&self, target_dir: &Path, trace_id: TraceId) -> AppResult<u64> {
        #[cfg(any(test, feature = "test-utils"))]
        {
            let sim = self.simulated_free_override.load(Ordering::Acquire);
            if sim != u64::MAX {
                return Ok(sim);
            }
        }
        query_os_free_space(target_dir, trace_id)
    }

    fn check_file_size_supported(
        &self,
        target_dir: &Path,
        total_size: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        #[cfg(any(test, feature = "test-utils"))]
        let fs_name = self.filesystem_name(target_dir);
        #[cfg(not(any(test, feature = "test-utils")))]
        let fs_name = query_os_filesystem_name(target_dir);
        let Some(fs_name) = fs_name else {
            return Ok(());
        };
        let upper = fs_name.trim().to_ascii_uppercase();
        let max_bytes = match upper.as_str() {
            "FAT16" | "FAT" | "FAT12" => Some(FAT16_MAX_FILE_BYTES),
            "FAT32" => Some(FAT32_MAX_FILE_BYTES),
            _ => None,
        };
        if let Some(limit) = max_bytes
            && total_size > limit
        {
            return Err(vortex_error::VortexError::new(
                ApiError::new(ErrorCode::DiskFilesystemLimit, trace_id)
                    .with_param("drive", volume_key(target_dir))
                    .with_param("filesystem", upper)
                    .with_param("size", total_size.to_string())
                    .with_technical_detail(format!(
                        "Target volume {} ({fs_name}) has a {limit}-byte max file size limit (requested {total_size} bytes)",
                        volume_key(target_dir)
                    )),
            ));
        }
        Ok(())
    }
}

/// Spawns the disk space watchdog with a custom polling interval (used by deterministic tests).
#[cfg(any(test, feature = "test-utils"))]
pub fn spawn_disk_space_monitor_with_interval(
    ledger: Arc<dyn VolumeSpaceLedger>,
    monitored_dir: PathBuf,
    min_free_bytes: u64,
    poll_interval: Duration,
    event_bus: Arc<dyn EventBus>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let check_ledger = Arc::clone(&ledger);
                    let check_dir = monitored_dir.clone();
                    let free_res = tokio::task::spawn_blocking(move || {
                        check_ledger.available_bytes(&check_dir, TraceId::new())
                    }).await;
                    if let Ok(Ok(free)) = free_res
                        && free < min_free_bytes
                    {
                        tracing::warn!(
                            error_code = %ErrorCode::DiskInsufficientSpace,
                            dir = %sanitize_path(&monitored_dir),
                            free_bytes = free,
                            "Live disk monitor detected free space below safety threshold"
                        );
                        event_bus.publish(AppEvent::LowDiskSpace {
                            target_dir: monitored_dir.clone(),
                            free_bytes: free,
                        });
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    })
}
