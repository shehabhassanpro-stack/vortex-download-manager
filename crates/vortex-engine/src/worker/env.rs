//! Shared transfer worker environment (`SharedWorkerEnv`), live queue-ID migration handle
//! (`C2-019`), active `End-Game` hedge registry (`C2-016`), cancel-safe report dispatch
//! (`C2-030`), event-driven `work_notify` (`C2-038`), bounded H2 prefetch cap atomics (`C2-037`),
//! worker telemetry report enum (`WorkerReport`), and staggered launch phase.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64};
use std::sync::{Arc, Mutex as SyncMutex, PoisonError, RwLock};

use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use vortex_application::{ByteSource, ByteStream, FileSink, ResourceRequest, WriteSlabPort};
use vortex_domain::{ByteRange, Clock, DownloadId, QueueId, SegmentMap, WorkerId};
use vortex_error::{TraceId, VortexError};

use crate::rate_limiter::HierarchicalRateLimiter;

use super::endgame::EndGameHedgeState;

#[derive(Debug)]
pub(super) enum WorkerReport {
    StreamOpened {
        worker_id: WorkerId,
        is_http2: bool,
        rtt_us: Option<u64>,
        min_rtt_us: Option<u64>,
        remote_ip: Option<IpAddr>,
    },
    ChunkWritten {
        worker_id: WorkerId,
        range: ByteRange,
        speed_bps: f64,
    },
    LeaseFinished {
        worker_id: WorkerId,
        rtt_us: Option<u64>,
        min_rtt_us: Option<u64>,
        is_http2: bool,
        reused_conn: bool,
        speed_bps: f64,
    },
    WorkerExited {
        worker_id: WorkerId,
        /// `true` when the worker already atomically decremented `active_worker_count` via CAS (`C2-021`).
        retired_via_cas: bool,
    },
    HedgeFinished {
        victim_id: WorkerId,
        succeeded: bool,
    },
    WorkerError {
        worker_id: WorkerId,
        error: VortexError,
    },
}

/// Shared session state passed to every worker task (zero per-16KiB mutex overhead!).
#[derive(Clone)]
pub(super) struct SharedWorkerEnv {
    pub(super) req: ResourceRequest,
    pub(super) byte_source: Arc<dyn ByteSource>,
    pub(super) sink: Arc<dyn FileSink>,
    /// Optional process-global `4 KiB`-aligned `EngineWriteBudget` slab allocator (`C2-038`, `C2-051`).
    pub(super) slab_port: Option<Arc<dyn WriteSlabPort>>,
    /// Process-global `32 MiB` fallback semaphore when `slab_port` is absent (`C2-038`).
    pub(super) write_permits: Arc<Semaphore>,
    pub(super) shared_map: Arc<AsyncMutex<SegmentMap>>,
    /// Event-driven wakeup for idle workers awaiting reclaimed/splittable work (`C2-038`).
    pub(super) work_notify: Arc<Notify>,
    pub(super) report_tx: mpsc::Sender<WorkerReport>,
    pub(super) cancel: CancellationToken,
    pub(super) preopened_holder: Arc<AsyncMutex<Option<Box<dyn ByteStream>>>>,
    pub(super) first_stream_taken: Arc<AtomicBool>,
    pub(super) probe_stop_offset: Arc<AtomicU64>,
    pub(super) session_live_bytes: Arc<AtomicU64>,
    pub(super) worker_one_live_bytes: Arc<AtomicU64>,
    pub(super) target_workers_atomic: Arc<AtomicU16>,
    pub(super) active_worker_count: Arc<AtomicU16>,
    /// Active concurrent `HTTP/2 85%` lookahead prefetch dials (`C2-037`).
    pub(super) active_prefetch_count: Arc<AtomicU16>,
    /// Hard concurrency ceiling bounding `active_worker_count + active_prefetch_count` (`C2-037`).
    pub(super) effective_hard_cap: Arc<AtomicU16>,
    pub(super) hard_cap_single_stream: Arc<AtomicBool>,
    pub(super) active_hedges: Arc<SyncMutex<BTreeMap<WorkerId, Arc<EndGameHedgeState>>>>,
    pub(super) rate_limiter: Arc<HierarchicalRateLimiter>,
    pub(super) queue_id: Arc<RwLock<QueueId>>,
    pub(super) download_id: DownloadId,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) supports_range: bool,
    pub(super) known_total: Option<u64>,
    pub(super) trace_id: TraceId,
}

impl SharedWorkerEnv {
    /// Reads the live queue ID for `HierarchicalRateLimiter` bucket selection (`C2-019`).
    #[inline]
    pub(super) fn current_queue_id(&self) -> QueueId {
        self.queue_id
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Atomically updates the live queue ID upon `ActorControlMsg::MigrateQueue` (`C2-019`).
    #[inline]
    pub(super) fn set_queue_id(&self, new_queue_id: QueueId) {
        *self
            .queue_id
            .write()
            .unwrap_or_else(PoisonError::into_inner) = new_queue_id;
    }

    /// Registers an active `End-Game` hedge coordinator for `victim_id` (`C2-016`).
    pub(super) fn register_hedge(&self, victim_id: WorkerId, hedge: Arc<EndGameHedgeState>) {
        self.active_hedges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(victim_id, hedge);
    }

    /// Removes the `End-Game` hedge coordinator for `victim_id` once finished or panicked (`C2-016`).
    pub(super) fn unregister_hedge(&self, victim_id: WorkerId) {
        self.active_hedges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&victim_id);
    }

    /// Looks up the active `End-Game` hedge coordinator for `victim_id`, if any (`C2-016`).
    pub(super) fn active_hedge_for(&self, victim_id: WorkerId) -> Option<Arc<EndGameHedgeState>> {
        self.active_hedges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&victim_id)
            .cloned()
    }

    /// Sends a control/lifecycle [`WorkerReport`] cancel-safely so workers can never block forever
    /// on a saturated `report_tx` when `self.cancel` fires (`C2-030` / `W2-T12`).
    pub(super) async fn send_report(&self, report: WorkerReport) {
        if self.cancel.is_cancelled() {
            let _ = self.report_tx.try_send(report);
            return;
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                let _ = self.report_tx.try_send(report);
            }
            res = self.report_tx.reserve() => {
                if let Ok(permit) = res {
                    permit.send(report);
                }
            }
        }
    }

    /// Sends a committed `ChunkWritten` notification (concurrently drained by session teardown so
    /// zero written ranges are lost and zero join deadlock can occur — `C2-030`).
    pub(super) async fn send_chunk_written(&self, report: WorkerReport) {
        let _ = self.report_tx.send(report).await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LaunchPhase {
    FullLaunched,
    AwaitingWave1Probe,
    AwaitingWave2Burst,
}
