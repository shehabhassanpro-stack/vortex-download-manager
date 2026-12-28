//! Dynamic `2x` volume space ledger guard with overflow-safe arithmetic, `64 MiB` growth quanta,
//! and off-worker filesystem limit enforcement (`C3-052` / `BP03 §2.5.1, §2.5.6`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use vortex_application::{AppResult, SpaceReservationId, VolumeSpaceLedger};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Initial logical reservation quantum for unknown-size media streams (`64 MiB` — `BP03 §2.5.1`).
pub const UNKNOWN_SIZE_INITIAL_RESERVE_BYTES: u64 = 64 * 1024 * 1024;

/// Incremental dynamic reservation growth quantum (`64 MiB` — `BP03 §2.5.1, §2.5.6`).
pub const DYNAMIC_SPACE_GROWTH_QUANTUM_BYTES: u64 = 64 * 1024 * 1024;

struct ReservationBook {
    ids: Vec<SpaceReservationId>,
    reserved_bytes: u64,
    checked_file_size_bytes: u64,
}

/// RAII dynamic disk-space reservation guard owning one or more [`SpaceReservationId`]s and
/// releasing every byte automatically on [`Drop`] (`C3-052`).
pub struct SpaceReservationGuard {
    ledger: Arc<dyn VolumeSpaceLedger>,
    target_dir: PathBuf,
    safety_floor_bytes: u64,
    requires_muxing: bool,
    growth_quantum_bytes: u64,
    reserved_atomic: AtomicU64,
    written_atomic: AtomicU64,
    discovered_known_atomic: AtomicU64,
    book: Mutex<ReservationBook>,
}

impl std::fmt::Debug for SpaceReservationGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceReservationGuard")
            .field("requires_muxing", &self.requires_muxing)
            .field(
                "reserved_bytes",
                &self.reserved_atomic.load(Ordering::Acquire),
            )
            .field(
                "written_bytes",
                &self.written_atomic.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl SpaceReservationGuard {
    /// Reserves initial upfront space (`2x` for muxed jobs, `1x` for direct single-track jobs,
    /// or [`UNKNOWN_SIZE_INITIAL_RESERVE_BYTES`] for unknown-size streams) off the Tokio worker (`C3-052`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-001` (`DiskInsufficientSpace`), `VTX-DISK-005` (`DiskFilesystemLimit`),
    /// or `VTX-DISK-004` on volume query failure.
    pub async fn reserve_initial_async(
        ledger: Arc<dyn VolumeSpaceLedger>,
        target_dir: PathBuf,
        known_single_pass_bytes: u64,
        safety_floor_bytes: u64,
        requires_muxing: bool,
        trace_id: TraceId,
    ) -> AppResult<Arc<Self>> {
        tokio::task::spawn_blocking(move || {
            Self::reserve_initial_sync(
                ledger,
                target_dir,
                known_single_pass_bytes,
                safety_floor_bytes,
                requires_muxing,
                trace_id,
            )
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Media disk reservation task panicked: {err}"),
            )
        })?
    }

    fn reserve_initial_sync(
        ledger: Arc<dyn VolumeSpaceLedger>,
        target_dir: PathBuf,
        known_single_pass_bytes: u64,
        safety_floor_bytes: u64,
        requires_muxing: bool,
        trace_id: TraceId,
    ) -> AppResult<Arc<Self>> {
        if known_single_pass_bytes > 0 {
            ledger.check_file_size_supported(&target_dir, known_single_pass_bytes, trace_id)?;
        }
        let initial_reserve = if known_single_pass_bytes > 0 {
            peak_bytes_checked(known_single_pass_bytes, requires_muxing, trace_id)?
        } else {
            UNKNOWN_SIZE_INITIAL_RESERVE_BYTES
        };

        let id = ledger.reserve(&target_dir, initial_reserve, safety_floor_bytes, trace_id)?;
        Ok(Arc::new(Self {
            ledger,
            target_dir,
            safety_floor_bytes,
            requires_muxing,
            growth_quantum_bytes: DYNAMIC_SPACE_GROWTH_QUANTUM_BYTES,
            reserved_atomic: AtomicU64::new(initial_reserve),
            written_atomic: AtomicU64::new(0),
            discovered_known_atomic: AtomicU64::new(0),
            book: Mutex::new(ReservationBook {
                ids: vec![id],
                reserved_bytes: initial_reserve,
                checked_file_size_bytes: known_single_pass_bytes,
            }),
        }))
    }

    /// Returns total bytes currently reserved by this guard.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_atomic.load(Ordering::Acquire)
    }

    /// Atomically grows this guard's logical reservation by `extra_bytes` (`BP03 §2.5.6`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-001` (`DiskInsufficientSpace`) on insufficient free space or overflow.
    pub fn try_grow_reservation(&self, extra_bytes: u64, trace_id: TraceId) -> AppResult<()> {
        if extra_bytes == 0 {
            return Ok(());
        }
        let mut book = self
            .book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new_total = book
            .reserved_bytes
            .checked_add(extra_bytes)
            .ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace_id,
                    "Media dynamic space reservation arithmetic overflow",
                )
            })?;
        let id = self.ledger.reserve(
            &self.target_dir,
            extra_bytes,
            self.safety_floor_bytes,
            trace_id,
        )?;
        book.ids.push(id);
        book.reserved_bytes = new_total;
        self.reserved_atomic.store(new_total, Ordering::Release);
        Ok(())
    }

    /// Ensures sufficient `2x` headroom and filesystem file-size support once a track probe
    /// discovers its authoritative byte length (`C3-052`).
    pub(crate) async fn ensure_discovered_track_size_async(
        self: &Arc<Self>,
        track_total_bytes: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if track_total_bytes == 0 {
            return Ok(());
        }
        let new_discovered = checked_atomic_add(&self.discovered_known_atomic, track_total_bytes)
            .ok_or_else(|| overflow_space_err(trace_id))?;
        let needed_peak = peak_bytes_checked(new_discovered, self.requires_muxing, trace_id)?;
        if needed_peak <= self.reserved_atomic.load(Ordering::Acquire)
            && new_discovered <= u64::from(u32::MAX) / 2
        {
            return Ok(());
        }
        self.ensure_capacity_blocking(new_discovered, needed_peak, trace_id)
            .await
    }

    /// Accounts for `delta_bytes` about to be written to staging tracks and dynamically grows the
    /// `2x` reservation in `64 MiB` quanta before disk exhaustion (`C3-052` / `W3-R3-23`).
    pub(crate) async fn record_written_and_grow_async(
        self: &Arc<Self>,
        delta_bytes: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if delta_bytes == 0 {
            return Ok(());
        }
        let new_written = checked_atomic_add(&self.written_atomic, delta_bytes)
            .ok_or_else(|| overflow_space_err(trace_id))?;
        let needed_peak = peak_bytes_checked(new_written, self.requires_muxing, trace_id)?;
        if needed_peak <= self.reserved_atomic.load(Ordering::Acquire) {
            return Ok(());
        }
        self.ensure_capacity_blocking(new_written, needed_peak, trace_id)
            .await
    }

    async fn ensure_capacity_blocking(
        self: &Arc<Self>,
        single_pass_bytes: u64,
        needed_peak: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let guard = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            guard.ensure_capacity_sync(single_pass_bytes, needed_peak, trace_id)
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Media space growth task panicked: {err}"),
            )
        })?
    }

    fn ensure_capacity_sync(
        &self,
        single_pass_bytes: u64,
        needed_peak: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut book = self
            .book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if single_pass_bytes > book.checked_file_size_bytes {
            self.ledger
                .check_file_size_supported(&self.target_dir, single_pass_bytes, trace_id)?;
            book.checked_file_size_bytes = single_pass_bytes;
        }

        if needed_peak <= book.reserved_bytes {
            return Ok(());
        }

        let deficit = needed_peak.saturating_sub(book.reserved_bytes);
        let quantum_extra = round_up_to_quantum(deficit, self.growth_quantum_bytes);
        let (id, granted) = match self.ledger.reserve(
            &self.target_dir,
            quantum_extra,
            self.safety_floor_bytes,
            trace_id,
        ) {
            Ok(id) => (id, quantum_extra),
            Err(err)
                if err.code() == ErrorCode::DiskInsufficientSpace && deficit < quantum_extra =>
            {
                let id = self.ledger.reserve(
                    &self.target_dir,
                    deficit,
                    self.safety_floor_bytes,
                    trace_id,
                )?;
                (id, deficit)
            }
            Err(err) => return Err(err),
        };

        let new_total = book
            .reserved_bytes
            .checked_add(granted)
            .ok_or_else(|| overflow_space_err(trace_id))?;
        book.ids.push(id);
        book.reserved_bytes = new_total;
        self.reserved_atomic.store(new_total, Ordering::Release);
        Ok(())
    }
}

impl Drop for SpaceReservationGuard {
    fn drop(&mut self) {
        let mut book = self
            .book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for id in book.ids.drain(..) {
            self.ledger.release(id);
        }
        book.reserved_bytes = 0;
        self.reserved_atomic.store(0, Ordering::Release);
    }
}

fn peak_bytes_checked(
    single_pass_bytes: u64,
    requires_muxing: bool,
    trace_id: TraceId,
) -> AppResult<u64> {
    if requires_muxing {
        single_pass_bytes
            .checked_mul(2)
            .ok_or_else(|| overflow_space_err(trace_id))
    } else {
        Ok(single_pass_bytes)
    }
}

fn round_up_to_quantum(deficit: u64, quantum: u64) -> u64 {
    if quantum == 0 {
        return deficit;
    }
    let rem = deficit % quantum;
    if rem == 0 {
        deficit
    } else {
        deficit.checked_add(quantum - rem).unwrap_or(deficit)
    }
}

fn checked_atomic_add(counter: &AtomicU64, delta: u64) -> Option<u64> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        let next = current.checked_add(delta)?;
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(actual) => current = actual,
        }
    }
}

fn overflow_space_err(trace_id: TraceId) -> VortexError {
    VortexError::coded(
        ErrorCode::DiskInsufficientSpace,
        trace_id,
        "Media disk space calculation overflowed u64 bounds",
    )
}
