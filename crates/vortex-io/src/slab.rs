//! 4 KiB-Aligned Reusable Slab Pool with `Semaphore`-backed `EngineWriteBudget` (`32–64 MiB`)
//! and zero-copy `Bytes::from_owner(AlignedSlabOwner)` (`C2-051` / `BP03 §2.2.6`).
//!
//! Guarantees every staging slab is hardware-page aligned (`4,096` bytes), caps total in-flight
//! staging memory across all downloads strictly at `max_slabs * slab_bytes` (`32 MiB` default,
//! up to `64 MiB` hard ceiling), and returns frozen slabs to the pool automatically on `Bytes`
//! drop with zero copies and zero steady-state allocations.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, WriteSlabMut, WriteSlabPort};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Hardware sector / OS page alignment unit (`4 KiB`).
pub const SECTOR_ALIGN_BYTES: usize = 4096;

/// Default coalescing threshold (`2 MiB = 512 * 4 KiB`, within the `1–4 MiB` spec window).
pub const DEFAULT_COALESCE_BYTES: usize = 2 * 1024 * 1024;

/// Default process-global slab budget count (`16 × 2 MiB = 32 MiB` — `C2-051`).
pub const DEFAULT_MAX_SLABS: usize = 16;

/// Hard upper slab count ceiling (`32 × 2 MiB = 64 MiB` — `C2-051`).
pub const MAX_CONFIGURED_SLABS: usize = 32;

struct RawAlignedBlock {
    ptr: NonNull<u8>,
    cap: usize,
}

#[allow(unsafe_code)]
// SAFETY: `RawAlignedBlock` uniquely owns a heap allocation from the global allocator of `cap`
// bytes aligned to `SECTOR_ALIGN_BYTES` (`4096`) and is safe to move across threads.
unsafe impl Send for RawAlignedBlock {}

#[allow(unsafe_code)]
// SAFETY: Immutable shared reads (`&[u8]`) through `RawAlignedBlock` after freezing are thread-safe.
unsafe impl Sync for RawAlignedBlock {}

impl RawAlignedBlock {
    #[allow(unsafe_code)]
    fn try_alloc(cap_bytes: usize) -> Option<Self> {
        let aligned_cap = cap_bytes
            .div_ceil(SECTOR_ALIGN_BYTES)
            .max(1)
            .checked_mul(SECTOR_ALIGN_BYTES)?;
        let layout = Layout::from_size_align(aligned_cap, SECTOR_ALIGN_BYTES).ok()?;
        // SAFETY: `layout` has non-zero size (`>= 4096`) and power-of-two alignment `4096`.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)?;
        Some(Self {
            ptr,
            cap: aligned_cap,
        })
    }

    fn is_4k_aligned(&self) -> bool {
        (self.ptr.as_ptr() as usize).is_multiple_of(SECTOR_ALIGN_BYTES)
    }

    #[allow(unsafe_code)]
    fn as_slice(&self, len: usize) -> &[u8] {
        let bounded = len.min(self.cap);
        // SAFETY: `self.ptr` points to `self.cap` zero-initialized bytes valid for `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), bounded) }
    }

    #[allow(unsafe_code)]
    fn copy_at(&mut self, offset: usize, src: &[u8]) -> bool {
        let Some(end) = offset.checked_add(src.len()) else {
            return false;
        };
        if end > self.cap {
            return false;
        }
        // SAFETY: `offset + src.len() <= self.cap` and `&mut self` guarantees exclusive access.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.as_ptr().add(offset), src.len());
        }
        true
    }
}

impl Drop for RawAlignedBlock {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Ok(layout) = Layout::from_size_align(self.cap, SECTOR_ALIGN_BYTES) {
            // SAFETY: `self.ptr` was allocated by `alloc_zeroed` with the exact same `layout`.
            unsafe {
                dealloc(self.ptr.as_ptr(), layout);
            }
        }
    }
}

#[derive(Debug)]
struct AlignedSlabPoolInner {
    slab_bytes: usize,
    max_slabs: usize,
    budget: Arc<Semaphore>,
    free_list: Mutex<Vec<RawAlignedBlock>>,
    allocations: AtomicU64,
}

impl std::fmt::Debug for RawAlignedBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawAlignedBlock")
            .field("cap", &self.cap)
            .field("aligned_4k", &self.is_4k_aligned())
            .finish_non_exhaustive()
    }
}

impl AlignedSlabPoolInner {
    fn checkout_block(&self) -> Option<RawAlignedBlock> {
        if let Ok(mut guard) = self.free_list.lock()
            && let Some(block) = guard.pop()
        {
            return Some(block);
        }
        let block = RawAlignedBlock::try_alloc(self.slab_bytes)?;
        self.allocations.fetch_add(1, Ordering::Relaxed);
        Some(block)
    }

    fn return_block(&self, block: RawAlignedBlock) {
        if block.cap != self.slab_bytes {
            return;
        }
        if let Ok(mut guard) = self.free_list.lock()
            && guard.len() < self.max_slabs
        {
            guard.push(block);
        }
    }
}

struct AlignedSlabOwner {
    block: Option<RawAlignedBlock>,
    len: usize,
    pool: Arc<AlignedSlabPoolInner>,
    _budget_permit: OwnedSemaphorePermit,
}

#[allow(unsafe_code)]
// SAFETY: `AlignedSlabOwner` owns a `RawAlignedBlock` whose bytes are immutable once frozen into
// `Bytes::from_owner`, plus thread-safe `Arc<AlignedSlabPoolInner>` and `OwnedSemaphorePermit`.
unsafe impl Send for AlignedSlabOwner {}

#[allow(unsafe_code)]
// SAFETY: After freezing into `Bytes::from_owner`, `AlignedSlabOwner` exposes only immutable `&[u8]`
// slices (`AsRef<[u8]>`) and returns the block only in `Drop` when the last reference disappears.
unsafe impl Sync for AlignedSlabOwner {}

impl AsRef<[u8]> for AlignedSlabOwner {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.block
            .as_ref()
            .map_or(&[], |block| block.as_slice(self.len))
    }
}

impl Drop for AlignedSlabOwner {
    fn drop(&mut self) {
        if let Some(block) = self.block.take() {
            self.pool.return_block(block);
        }
    }
}

/// Mutable `4 KiB`-aligned write slab leased from [`AlignedSlabPool`]'s `EngineWriteBudget`.
///
/// Calling [`AlignedWriteSlabMut::freeze`] yields a zero-copy `Bytes` backed by
/// `Bytes::from_owner(AlignedSlabOwner)` that automatically returns both the `4 KiB`-aligned
/// block and its `Semaphore` budget permit when all `Bytes` clones drop (`C2-051`).
pub struct AlignedWriteSlabMut {
    block: Option<RawAlignedBlock>,
    len: usize,
    pool: Arc<AlignedSlabPoolInner>,
    budget_permit: Option<OwnedSemaphorePermit>,
}

impl std::fmt::Debug for AlignedWriteSlabMut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedWriteSlabMut")
            .field("capacity_bytes", &self.capacity())
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl AlignedWriteSlabMut {
    /// Total slab capacity in bytes (always a multiple of `4,096`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.block.as_ref().map_or(0, |b| b.cap)
    }

    /// Current occupied byte count.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Remaining writable bytes in this slab.
    #[must_use]
    pub fn remaining_capacity(&self) -> usize {
        self.capacity().saturating_sub(self.len)
    }

    /// Returns `true` when `len() == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Verifies base pointer alignment (`addr % 4096 == 0`).
    #[must_use]
    pub fn is_4k_aligned(&self) -> bool {
        self.block
            .as_ref()
            .is_some_and(RawAlignedBlock::is_4k_aligned)
    }

    /// Appends `src` if it fits within `capacity()`, returning `true` on success.
    pub fn try_append(&mut self, src: &[u8]) -> bool {
        let Some(block) = self.block.as_mut() else {
            return false;
        };
        if !block.copy_at(self.len, src) {
            return false;
        }
        self.len += src.len();
        true
    }

    /// Immutable view of the currently populated bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.block
            .as_ref()
            .map_or(&[], |block| block.as_slice(self.len))
    }

    /// Truncates the occupied length to at most `new_len` bytes.
    pub fn truncate(&mut self, new_len: usize) {
        self.len = self.len.min(new_len);
    }

    /// Resets `len` to `0` while keeping the `4 KiB`-aligned allocation intact.
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Freezes this slab into a zero-copy `Bytes` via `Bytes::from_owner` (`C2-051`).
    ///
    /// When the returned `Bytes` (and any slices/clones) drop, the `4 KiB`-aligned block returns
    /// to [`AlignedSlabPool`] and its `EngineWriteBudget` permit is released automatically.
    #[must_use]
    pub fn freeze(mut self) -> Bytes {
        if self.len == 0 {
            return Bytes::new();
        }
        let Some(block) = self.block.take() else {
            return Bytes::new();
        };
        let Some(permit) = self.budget_permit.take() else {
            self.pool.return_block(block);
            return Bytes::new();
        };
        let owner = AlignedSlabOwner {
            block: Some(block),
            len: self.len,
            pool: Arc::clone(&self.pool),
            _budget_permit: permit,
        };
        Bytes::from_owner(owner)
    }
}

impl Drop for AlignedWriteSlabMut {
    fn drop(&mut self) {
        if let Some(block) = self.block.take() {
            self.pool.return_block(block);
        }
    }
}

/// Backwards-compatible `4 KiB`-aligned staging buffer leased via [`AlignedSlabPool::checkout`].
pub struct AlignedStagingBuffer {
    block: RawAlignedBlock,
    len: usize,
}

impl std::fmt::Debug for AlignedStagingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedStagingBuffer")
            .field("capacity_bytes", &self.capacity())
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl AlignedStagingBuffer {
    /// Total capacity in bytes (always a multiple of `4,096`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.block.cap
    }

    /// Current occupied byte count.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len() == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Memory address alignment check (`addr % 4096 == 0`).
    #[must_use]
    pub fn is_4k_aligned(&self) -> bool {
        self.block.is_4k_aligned()
    }

    /// Appends `src` if it fits within `capacity()`, returning `true` on success.
    pub fn try_append(&mut self, src: &[u8]) -> bool {
        if !self.block.copy_at(self.len, src) {
            return false;
        }
        self.len += src.len();
        true
    }

    /// Truncates the occupied length to at most `new_len` bytes.
    pub fn truncate(&mut self, new_len: usize) {
        self.len = self.len.min(new_len);
    }

    /// Resets `len` to `0` while keeping the `4 KiB`-aligned allocation intact.
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Returns the occupied bytes as a contiguous `4 KiB`-aligned slice.
    #[must_use]
    pub fn as_contiguous_bytes(&self) -> &[u8] {
        self.block.as_slice(self.len)
    }
}

/// Bounded `Semaphore`-governed pool of `4 KiB`-aligned staging slabs (`EngineWriteBudget` — `C2-051`).
#[derive(Debug, Clone)]
pub struct AlignedSlabPool {
    inner: Arc<AlignedSlabPoolInner>,
}

impl AlignedSlabPool {
    /// Creates a new [`AlignedSlabPool`] with `slab_bytes` (rounded up to `4 KiB`) per slab and
    /// `max_pooled` permits clamped to `1..=32` (`32–64 MiB` budget at `2 MiB` slabs).
    #[must_use]
    pub fn new(slab_bytes: usize, max_pooled: usize) -> Self {
        let aligned_slab = slab_bytes
            .div_ceil(SECTOR_ALIGN_BYTES)
            .max(1)
            .saturating_mul(SECTOR_ALIGN_BYTES);
        let max_slabs = max_pooled.clamp(1, MAX_CONFIGURED_SLABS);
        Self {
            inner: Arc::new(AlignedSlabPoolInner {
                slab_bytes: aligned_slab,
                max_slabs,
                budget: Arc::new(Semaphore::new(max_slabs)),
                free_list: Mutex::new(Vec::with_capacity(max_slabs)),
                allocations: AtomicU64::new(0),
            }),
        }
    }

    /// Bytes per aligned slab.
    #[must_use]
    pub fn slab_bytes(&self) -> usize {
        self.inner.slab_bytes
    }

    /// Maximum concurrent in-flight slabs permitted by `EngineWriteBudget`.
    #[must_use]
    pub fn max_slabs(&self) -> usize {
        self.inner.max_slabs
    }

    /// Total staging RAM ceiling (`max_slabs * slab_bytes`).
    #[must_use]
    pub fn total_budget_bytes(&self) -> usize {
        self.inner.max_slabs.saturating_mul(self.inner.slab_bytes)
    }

    /// Currently available budget permits.
    #[must_use]
    pub fn available_slabs(&self) -> usize {
        self.inner.budget.available_permits()
    }

    /// Number of reusable `4 KiB`-aligned blocks currently cached in the free list.
    #[must_use]
    pub fn pooled_free_count(&self) -> usize {
        self.inner.free_list.lock().map_or(0, |g| g.len())
    }

    /// Cumulative heap allocations performed by this pool (proves `0` steady-state allocations).
    #[must_use]
    pub fn total_allocations(&self) -> u64 {
        self.inner.allocations.load(Ordering::Relaxed)
    }

    /// Acquires a `4 KiB`-aligned mutable write slab from `EngineWriteBudget`, awaiting clean
    /// backpressure when all slabs are in flight and aborting promptly if `cancel` triggers.
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if cancelled, semaphore closed, or allocator fails.
    pub async fn acquire_slab(
        &self,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<AlignedWriteSlabMut> {
        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Slab acquisition cancelled",
            ));
        }
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "Slab acquisition cancelled while awaiting write budget",
                ));
            }
            acquired = Arc::clone(&self.inner.budget).acquire_owned() => {
                acquired.map_err(|_| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        "EngineWriteBudget semaphore closed",
                    )
                })?
            }
        };
        let block = self.inner.checkout_block().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Failed allocating 4 KiB-aligned write slab",
            )
        })?;
        Ok(AlignedWriteSlabMut {
            block: Some(block),
            len: 0,
            pool: Arc::clone(&self.inner),
            budget_permit: Some(permit),
        })
    }

    /// Non-blocking slab acquisition returning `None` when `EngineWriteBudget` is exhausted.
    #[must_use]
    pub fn try_acquire_slab(&self) -> Option<AlignedWriteSlabMut> {
        let permit = Arc::clone(&self.inner.budget).try_acquire_owned().ok()?;
        let block = self.inner.checkout_block()?;
        Some(AlignedWriteSlabMut {
            block: Some(block),
            len: 0,
            pool: Arc::clone(&self.inner),
            budget_permit: Some(permit),
        })
    }

    /// Checks out a clean `4 KiB`-aligned staging buffer (legacy synchronous helper).
    #[must_use]
    pub fn checkout(&self) -> AlignedStagingBuffer {
        let block = self
            .inner
            .checkout_block()
            .or_else(|| RawAlignedBlock::try_alloc(SECTOR_ALIGN_BYTES))
            .unwrap_or_else(|| RawAlignedBlock {
                ptr: NonNull::dangling(),
                cap: 0,
            });
        AlignedStagingBuffer { block, len: 0 }
    }

    /// Returns a staging buffer to the pool (dropping it if the pool is already at capacity).
    pub fn checkin(&self, buf: AlignedStagingBuffer) {
        self.inner.return_block(buf.block);
    }
}

impl Default for AlignedSlabPool {
    fn default() -> Self {
        Self::new(DEFAULT_COALESCE_BYTES, DEFAULT_MAX_SLABS)
    }
}

impl WriteSlabMut for AlignedWriteSlabMut {
    fn capacity(&self) -> usize {
        Self::capacity(self)
    }

    fn len(&self) -> usize {
        Self::len(self)
    }

    fn try_append(&mut self, src: &[u8]) -> bool {
        Self::try_append(self, src)
    }

    fn truncate(&mut self, new_len: usize) {
        Self::truncate(self, new_len);
    }

    fn clear(&mut self) {
        Self::clear(self);
    }

    fn freeze(self: Box<Self>) -> Bytes {
        Self::freeze(*self)
    }
}

#[async_trait]
impl WriteSlabPort for AlignedSlabPool {
    fn slab_bytes(&self) -> usize {
        Self::slab_bytes(self)
    }

    fn total_budget_bytes(&self) -> usize {
        Self::total_budget_bytes(self)
    }

    fn available_slabs(&self) -> usize {
        Self::available_slabs(self)
    }

    async fn acquire_slab(
        &self,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn WriteSlabMut>> {
        let slab = Self::acquire_slab(self, cancel, trace_id).await?;
        Ok(Box::new(slab))
    }
}
