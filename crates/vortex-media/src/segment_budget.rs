//! Shared `32 MiB` byte-semaphore window budget and single-flight ranged validator cache
//! extracted from `segment_http.rs` to keep every file `<= 450` Prod LOC (`C3-043`, `C3-044`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::{Mutex, Notify, OnceCell, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, ProbeOutcome};
use vortex_domain::ResumeValidators;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::lru_map::BoundedLruMap;
use crate::models::MediaAuthContext;
use crate::segment_http::{build_stream_request, verify_final_url_no_downgrade};
use crate::segment_key_cache::StreamFetchScope;

const RANGED_PROBE_CAP_BYTES: u64 = 64 * 1024;
const MAX_RANGED_CACHE_ENTRIES: usize = 64;

/// Shared `32 MiB` byte-semaphore budget tracking live buffered segment bytes with head priority.
pub(crate) struct SegmentWindowBudget {
    sem: Arc<Semaphore>,
    pub(crate) max_bytes: usize,
    pub(crate) head_idx: Arc<AtomicUsize>,
    head_waiting: Arc<AtomicBool>,
    head_pressure: Arc<Notify>,
}

struct HeadWaitingGuard<'a>(&'a AtomicBool);

impl Drop for HeadWaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl SegmentWindowBudget {
    pub(crate) fn new(
        max_bytes: usize,
        head_idx: Arc<AtomicUsize>,
        head_pressure: Arc<Notify>,
    ) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(max_bytes)),
            max_bytes,
            head_idx,
            head_waiting: Arc::new(AtomicBool::new(false)),
            head_pressure,
        }
    }

    pub(crate) fn available_permits(&self) -> usize {
        self.sem.available_permits()
    }

    pub(crate) fn is_head_waiting(&self) -> bool {
        self.head_waiting.load(Ordering::Acquire)
    }

    pub(crate) async fn acquire_chunk_permits(
        &self,
        seg_idx: usize,
        chunk_len: usize,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Vec<OwnedSemaphorePermit>> {
        let mut permits = Vec::new();
        let mut remaining = chunk_len;
        while remaining > 0 {
            let step = remaining.min(self.max_bytes).min(u32::MAX as usize);
            let step_u32 = u32::try_from(step).unwrap_or(u32::MAX);
            if let Ok(p) = Arc::clone(&self.sem).try_acquire_many_owned(step_u32) {
                permits.push(p);
                remaining -= step;
                continue;
            }
            let _wait_guard = if self.head_idx.load(Ordering::Acquire) == seg_idx {
                self.head_waiting.store(true, Ordering::Release);
                self.head_pressure.notify_one();
                Some(HeadWaitingGuard(&self.head_waiting))
            } else {
                None
            };
            let acquired = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        trace_id,
                        "Cancelled while awaiting segment window memory budget",
                    ));
                }
                res = Arc::clone(&self.sem).acquire_many_owned(step_u32) => res,
            };
            let permit = acquired.map_err(|_| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "Segment window memory semaphore unexpectedly closed",
                )
            })?;
            permits.push(permit);
            remaining -= step;
        }
        Ok(permits)
    }
}

/// Cached post-probe metadata for a byte-ranged resource URL (`#EXT-X-BYTERANGE` / DASH `SegmentList`).
#[derive(Debug, Clone)]
pub(crate) struct CachedRangedResource {
    pub(crate) final_url: String,
    pub(crate) validators: ResumeValidators,
}

/// Bounded `O(1)` LRU single-flight cache probing ranged URLs once for RFC 9110 validators.
pub(crate) struct RangedResourceCache {
    entries: Mutex<BoundedLruMap<String, Arc<OnceCell<CachedRangedResource>>>>,
}

impl Default for RangedResourceCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(BoundedLruMap::with_capacity(MAX_RANGED_CACHE_ENTRIES)),
        }
    }
}

impl RangedResourceCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn get_or_probe(
        &self,
        raw_url: &str,
        byte_source: &Arc<dyn ByteSource>,
        auth: &MediaAuthContext,
        scope: Option<&StreamFetchScope>,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<CachedRangedResource> {
        let mut probe_req = build_stream_request(raw_url, auth, scope, trace_id)?;
        probe_req.max_chunk_lease_bytes = Some(RANGED_PROBE_CAP_BYTES);
        let key = probe_req.url.clone();
        let require_https =
            scope.is_some_and(|s| s.manifest_is_https) || key.starts_with("https://");

        let cell = {
            let mut guard = self.entries.lock().await;
            if let Some(existing) = guard.get(&key) {
                Arc::clone(existing)
            } else {
                let fresh = Arc::new(OnceCell::new());
                guard.insert(key.clone(), Arc::clone(&fresh));
                fresh
            }
        };

        let res = cell
            .get_or_try_init(|| {
                probe_ranged_validators(byte_source, &probe_req, require_https, cancel, trace_id)
            })
            .await;

        match res {
            Ok(meta) => Ok(meta.clone()),
            Err(err) => {
                let mut guard = self.entries.lock().await;
                if guard
                    .peek(&key)
                    .is_some_and(|stored| Arc::ptr_eq(stored, &cell))
                {
                    let _ = guard.remove(&key);
                }
                Err(err)
            }
        }
    }
}

async fn probe_ranged_validators(
    byte_source: &Arc<dyn ByteSource>,
    probe_req: &vortex_application::ResourceRequest,
    require_https: bool,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<CachedRangedResource> {
    let probe = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled ranged resource validator probe",
            ));
        }
        r = byte_source.probe_and_stream(probe_req) => r?,
    };
    match probe {
        ProbeOutcome::Transferable {
            info,
            initial_stream,
        } => {
            drop(initial_stream);
            let _ = verify_final_url_no_downgrade(&info.final_url, require_https, trace_id)?;
            Ok(CachedRangedResource {
                final_url: info.final_url,
                validators: info.validators,
            })
        }
        ProbeOutcome::FallbackToBrowser {
            reason,
            status_code,
            detail,
        } => Err(VortexError::coded(
            ErrorCode::ResLinkExpired,
            trace_id,
            format!(
                "Ranged segment probe fell back to browser ({}, HTTP {status_code}): {detail}",
                reason.as_str()
            ),
        )),
    }
}
