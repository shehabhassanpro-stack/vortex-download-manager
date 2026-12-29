//! First-class `Download` aggregate supervision for `vortex-media` (`C3-036`, `BP03 §2.5.3`).
//!
//! Persists every dispatched media job in [`DownloadRepository`] before network I/O begins,
//! bounds active concurrent media orchestrations with a `Semaphore` (`DEFAULT_MAX_CONCURRENT_MEDIA_JOBS = 4`),
//! emits canonical [`DomainEvent`] transitions plus `10 Hz` [`ProgressSnapshotDto`] frames on
//! [`EventBus`], and binds per-job [`CancellationToken`]s + isolated `.vortex_media_<id>/`
//! staging cleanup to pause, cancel, and graceful shutdown.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, AppResult, DownloadRepository, EventBus, EventLogRepository, ProgressSnapshotDto,
};
use vortex_domain::{
    CategoryId, Clock, DomainEventEnvelope, Download, DownloadCommand, DownloadId, QueueId,
    ResumeValidators, SystemClock,
};
use vortex_error::TraceId;

use crate::orchestrator::MediaDownloadResult;
use crate::supervisor_runner::{TaskRunContext, build_media_download, remove_staging_dir};

/// Default maximum concurrent media download/mux orchestrations (`BP03 §2.5.1` / `C3-036`).
pub const DEFAULT_MAX_CONCURRENT_MEDIA_JOBS: usize = 4;

/// Progress snapshot broadcast cadence for active media jobs (`100ms` = `10 Hz`).
pub const MEDIA_PROGRESS_TICK_MS: u64 = 100;

pub(crate) const INTENT_RUNNING: u8 = 0;
pub(crate) const INTENT_PAUSING: u8 = 1;
pub(crate) const INTENT_CANCELLING: u8 = 2;

/// Job registration metadata submitted to [`MediaJobSupervisor::submit_job`].
pub(crate) struct SupervisedMediaJobSpec {
    pub(crate) media_url: String,
    pub(crate) referrer: Option<String>,
    pub(crate) top_level_site: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) has_secrets: bool,
    pub(crate) file_name: String,
    pub(crate) save_dir: PathBuf,
    pub(crate) category_id: CategoryId,
    pub(crate) queue_id: QueueId,
    pub(crate) estimated_total_bytes: Option<u64>,
    pub(crate) label: &'static str,
}

pub(crate) struct MediaJobProgressState {
    pub(crate) download_id: String,
    pub(crate) downloaded_bytes: AtomicU64,
    pub(crate) total_size: AtomicU64,
    pub(crate) has_total: AtomicBool,
    pub(crate) speed_bps: AtomicU64,
    pub(crate) is_muxing: AtomicBool,
    pub(crate) is_queued: AtomicBool,
}

impl MediaJobProgressState {
    fn new(id: DownloadId, total_size: Option<u64>, is_queued: bool) -> Self {
        Self {
            download_id: id.to_string(),
            downloaded_bytes: AtomicU64::new(0),
            total_size: AtomicU64::new(total_size.unwrap_or(0)),
            has_total: AtomicBool::new(total_size.is_some()),
            speed_bps: AtomicU64::new(0),
            is_muxing: AtomicBool::new(false),
            is_queued: AtomicBool::new(is_queued),
        }
    }
}

pub(crate) struct ActiveMediaHandle {
    pub(crate) cancel: CancellationToken,
    pub(crate) intent: Arc<AtomicU8>,
    pub(crate) running: Arc<AtomicBool>,
    pub(crate) progress: Arc<MediaJobProgressState>,
    pub(crate) staging_dir: PathBuf,
    pub(crate) join: Mutex<Option<JoinHandle<()>>>,
}

/// First-class supervisor tracking every dispatched media job in [`DownloadRepository`],
/// enforcing bounded concurrency, publishing `10 Hz` telemetry & lifecycle transitions onto
/// [`EventBus`], and supporting fast `< 100ms` cancellation with staging cleanup (`C3-036`).
pub struct MediaJobSupervisor {
    max_concurrent: usize,
    pub(crate) concurrency_sem: Arc<Semaphore>,
    active_jobs: RwLock<HashMap<DownloadId, Arc<ActiveMediaHandle>>>,
    download_repo: Option<Arc<dyn DownloadRepository>>,
    event_repo: Option<Arc<dyn EventLogRepository>>,
    event_bus: Option<Arc<dyn EventBus>>,
    pub(crate) clock: Arc<dyn Clock>,
    shutdown_token: CancellationToken,
}

impl std::fmt::Debug for MediaJobSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaJobSupervisor")
            .field("max_concurrent", &self.max_concurrent)
            .field("tracked_jobs", &self.tracked_job_count())
            .finish_non_exhaustive()
    }
}

impl MediaJobSupervisor {
    /// Creates a fully-wired [`MediaJobSupervisor`] backed by [`DownloadRepository`],
    /// [`EventBus`] (`DualPlaneEventBus`), and [`Clock`] (`C3-036`).
    #[must_use]
    pub fn new(
        download_repo: Arc<dyn DownloadRepository>,
        event_bus: Arc<dyn EventBus>,
        clock: Arc<dyn Clock>,
        shutdown_token: CancellationToken,
    ) -> Self {
        Self::with_max_concurrent(
            download_repo,
            event_bus,
            clock,
            shutdown_token,
            DEFAULT_MAX_CONCURRENT_MEDIA_JOBS,
        )
    }

    /// Creates a [`MediaJobSupervisor`] with an explicit bounded concurrency limit (`>= 1`).
    #[must_use]
    pub fn with_max_concurrent(
        download_repo: Arc<dyn DownloadRepository>,
        event_bus: Arc<dyn EventBus>,
        clock: Arc<dyn Clock>,
        shutdown_token: CancellationToken,
        max_concurrent: usize,
    ) -> Self {
        let cap = max_concurrent.max(1);
        Self {
            max_concurrent: cap,
            concurrency_sem: Arc::new(Semaphore::new(cap)),
            active_jobs: RwLock::new(HashMap::new()),
            download_repo: Some(download_repo),
            event_repo: None,
            event_bus: Some(event_bus),
            clock,
            shutdown_token,
        }
    }

    /// Creates a standalone bounded supervisor (`DEFAULT_MAX_CONCURRENT_MEDIA_JOBS = 4`) used when
    /// `VortexMediaEngineAdapter::new` is constructed without an external repository/bus.
    #[must_use]
    pub(crate) fn standalone(shutdown_token: CancellationToken) -> Self {
        Self {
            max_concurrent: DEFAULT_MAX_CONCURRENT_MEDIA_JOBS,
            concurrency_sem: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_MEDIA_JOBS)),
            active_jobs: RwLock::new(HashMap::new()),
            download_repo: None,
            event_repo: None,
            event_bus: None,
            clock: Arc::new(SystemClock::new()),
            shutdown_token,
        }
    }

    /// Attaches an optional [`EventLogRepository`] for audit-log persistence of media transitions.
    #[must_use]
    pub fn with_event_repo(mut self, event_repo: Arc<dyn EventLogRepository>) -> Self {
        self.event_repo = Some(event_repo);
        self
    }

    /// Configured maximum concurrent media jobs (`4` by default).
    #[must_use]
    pub const fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Number of currently tracked (running + queued) media jobs.
    #[must_use]
    pub fn tracked_job_count(&self) -> usize {
        self.active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Number of media jobs currently executing (holding a concurrency permit).
    #[must_use]
    pub fn active_running_count(&self) -> usize {
        self.active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|h| h.running.load(Ordering::Acquire))
            .count()
    }

    /// Returns `true` if `id` is currently supervised by this media supervisor.
    #[must_use]
    pub fn contains_job(&self, id: DownloadId) -> bool {
        self.active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&id)
    }

    /// Returns live [`ProgressSnapshotDto`] frames for all tracked media jobs.
    #[must_use]
    pub fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        self.active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|h| h.progress.snapshot())
            .collect()
    }

    /// Returns the isolated per-job staging directory path `<save_dir>/.vortex_media_<id>`.
    #[must_use]
    pub fn staging_dir_for(save_dir: &Path, id: DownloadId) -> PathBuf {
        save_dir.join(format!(".vortex_media_{id}"))
    }

    /// Pauses an active or queued media job if owned by this supervisor.
    ///
    /// Returns `Ok(true)` if handled by this supervisor, `Ok(false)` if `id` is unknown here.
    ///
    /// # Errors
    /// Propagates repository persistence errors.
    pub async fn pause_job(&self, id: DownloadId, _trace_id: TraceId) -> AppResult<bool> {
        let Some(handle) = self.lookup_handle(id) else {
            return Ok(false);
        };
        handle.intent.store(INTENT_PAUSING, Ordering::Release);
        handle.cancel.cancel();
        await_handle_completion(&handle).await;
        Ok(true)
    }

    /// Cancels an active or queued media job in `< 100ms`, purges its staging directory, and
    /// releases its concurrency permit immediately (`C3-036`).
    ///
    /// Returns `Ok(true)` if handled by this supervisor, `Ok(false)` if `id` is unknown here.
    ///
    /// # Errors
    /// Propagates cleanup/persistence errors if fatal.
    pub async fn cancel_job(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        let Some(handle) = self.lookup_handle(id) else {
            return Ok(false);
        };
        handle.intent.store(INTENT_CANCELLING, Ordering::Release);
        handle.cancel.cancel();
        await_handle_completion(&handle).await;
        if delete_partial_files {
            remove_staging_dir(&handle.staging_dir, trace_id).await;
        }
        self.remove_handle(id);
        Ok(true)
    }

    /// Pauses all active and queued media jobs.
    ///
    /// # Errors
    /// Propagates errors from individual job pauses.
    pub async fn pause_all_jobs(&self, trace_id: TraceId) -> AppResult<()> {
        let ids: Vec<DownloadId> = self
            .active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        for id in ids {
            let _ = self.pause_job(id, trace_id).await?;
        }
        Ok(())
    }

    /// Cancels and drains all supervised media jobs cleanly on graceful shutdown.
    ///
    /// # Errors
    /// Always returns `Ok(())` after best-effort draining.
    pub async fn shutdown_gracefully(&self, trace_id: TraceId) -> AppResult<()> {
        let handles: Vec<(DownloadId, Arc<ActiveMediaHandle>)> = self
            .active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (*k, Arc::clone(v)))
            .collect();
        for (_, h) in &handles {
            h.intent.store(INTENT_CANCELLING, Ordering::Release);
            h.cancel.cancel();
        }
        for (id, h) in handles {
            await_handle_completion(&h).await;
            remove_staging_dir(&h.staging_dir, trace_id).await;
            self.remove_handle(id);
        }
        Ok(())
    }

    /// Persists a first-class [`Download`] aggregate immediately in [`DownloadRepository`],
    /// acquires a concurrency permit if available (else parks cleanly in `Queued`), and spawns
    /// the supervised execution task (`C3-036`).
    pub(crate) async fn submit_job<F, Fut>(
        self: &Arc<Self>,
        spec: SupervisedMediaJobSpec,
        trace_id: TraceId,
        work_fn: F,
    ) -> AppResult<DownloadId>
    where
        F: FnOnce(PathBuf, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = AppResult<MediaDownloadResult>> + Send + 'static,
    {
        let immediate_permit = Arc::clone(&self.concurrency_sem).try_acquire_owned().ok();
        let (id, download) = self
            .register_persisted_download(&spec, immediate_permit.is_none(), trace_id)
            .await?;
        let staging_dir = Self::staging_dir_for(&spec.save_dir, id);
        let job_cancel = self.shutdown_token.child_token();
        let handle = self.insert_active_handle(
            id,
            &job_cancel,
            immediate_permit.is_some(),
            spec.estimated_total_bytes,
            staging_dir.clone(),
        );

        let ctx = TaskRunContext {
            id,
            download,
            handle: Arc::clone(&handle),
            immediate_permit,
            staging_dir,
            dest_dir: spec.save_dir,
            cancel: job_cancel,
            label: spec.label,
            trace_id,
        };
        let sup = Arc::clone(self);
        let join = tokio::spawn(async move { sup.run_supervised_task(ctx, work_fn).await });
        *handle.join.lock().unwrap_or_else(PoisonError::into_inner) = Some(join);
        Ok(id)
    }

    async fn register_persisted_download(
        &self,
        spec: &SupervisedMediaJobSpec,
        queue_full: bool,
        trace_id: TraceId,
    ) -> AppResult<(DownloadId, Download)> {
        let now_ms = self.clock.now_unix_ms();
        let id = DownloadId::from_clock(self.clock.as_ref());
        let (mut download, mut events) = build_media_download(spec, id, now_ms, trace_id)?;
        events.extend(download.apply(DownloadCommand::StartProbe, now_ms, trace_id)?);
        events.extend(download.apply(
            DownloadCommand::CompleteProbe {
                total_size: None,
                supports_range: false,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full,
                final_url_redacted: None,
            },
            now_ms,
            trace_id,
        )?);
        self.persist_and_publish(&download, &events, trace_id)
            .await?;
        Ok((id, download))
    }

    fn insert_active_handle(
        &self,
        id: DownloadId,
        cancel: &CancellationToken,
        has_permit: bool,
        estimated_total_bytes: Option<u64>,
        staging_dir: PathBuf,
    ) -> Arc<ActiveMediaHandle> {
        let handle = Arc::new(ActiveMediaHandle {
            cancel: cancel.clone(),
            intent: Arc::new(AtomicU8::new(INTENT_RUNNING)),
            running: Arc::new(AtomicBool::new(has_permit)),
            progress: Arc::new(MediaJobProgressState::new(
                id,
                estimated_total_bytes,
                !has_permit,
            )),
            staging_dir,
            join: Mutex::new(None),
        });
        let mut map = self
            .active_jobs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        map.insert(id, Arc::clone(&handle));
        handle
    }

    pub(crate) async fn persist_and_publish(
        &self,
        download: &Download,
        events: &[DomainEventEnvelope],
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Some(repo) = &self.download_repo {
            repo.save(download, trace_id).await?;
        }
        if let Some(ev_repo) = &self.event_repo
            && !events.is_empty()
        {
            let _ = ev_repo.append(events, trace_id).await;
        }
        if let Some(bus) = &self.event_bus {
            for ev in events {
                bus.publish(AppEvent::Domain(Box::new(ev.clone())));
            }
        }
        Ok(())
    }

    pub(crate) fn publish_progress(&self, state: &MediaJobProgressState) {
        if let Some(bus) = &self.event_bus {
            bus.publish(AppEvent::ProgressBatch(vec![state.snapshot()]));
        }
    }

    fn lookup_handle(&self, id: DownloadId) -> Option<Arc<ActiveMediaHandle>> {
        self.active_jobs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    pub(crate) fn remove_handle(&self, id: DownloadId) {
        let mut map = self
            .active_jobs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = map.remove(&id);
    }
}

async fn await_handle_completion(handle: &ActiveMediaHandle) {
    let join_opt = handle
        .join
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(mut jh) = join_opt
        && tokio::time::timeout(Duration::from_millis(80), &mut jh)
            .await
            .is_err()
    {
        jh.abort();
        let _ = jh.await;
    }
}
