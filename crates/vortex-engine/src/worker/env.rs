//! Shared transfer worker environment (`SharedWorkerEnv`), live queue-ID migration handle
//! (`C2-019`), worker telemetry report enum (`WorkerReport`), and staggered launch phase.

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64};
use std::sync::{Arc, PoisonError, RwLock};

use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use vortex_application::{ByteSource, ByteStream, FileSink, ResourceRequest};
use vortex_domain::{ByteRange, Clock, DownloadId, QueueId, SegmentMap, WorkerId};
use vortex_error::{TraceId, VortexError};

use crate::rate_limiter::HierarchicalRateLimiter;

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
    pub(super) write_permits: Arc<Semaphore>,
    pub(super) shared_map: Arc<AsyncMutex<SegmentMap>>,
    pub(super) report_tx: mpsc::Sender<WorkerReport>,
    pub(super) cancel: CancellationToken,
    pub(super) preopened_holder: Arc<AsyncMutex<Option<Box<dyn ByteStream>>>>,
    pub(super) first_stream_taken: Arc<AtomicBool>,
    pub(super) probe_stop_offset: Arc<AtomicU64>,
    pub(super) session_live_bytes: Arc<AtomicU64>,
    pub(super) worker_one_live_bytes: Arc<AtomicU64>,
    pub(super) target_workers_atomic: Arc<AtomicU16>,
    pub(super) active_worker_count: Arc<AtomicU16>,
    pub(super) hard_cap_single_stream: Arc<AtomicBool>,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LaunchPhase {
    FullLaunched,
    AwaitingWave1Probe,
    AwaitingWave2Burst,
}
