//! Hardened `Download::apply` dispatch & probe/transfer FSM transitions (`C1-045`, `C1-046`, `C1-047`).
//!
//! Enforces strict `Completed` terminal immutability (`ErrorCode::SecPolicyViolation`),
//! synchronized `supports_range`/`total_size` updates, and `<= 80` LOC per handler.

use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::download::state::{DownloadCommand, DownloadState};
use crate::download::{Download, SafeBasename};
use crate::events::{DomainEvent, DomainEventEnvelope, NonNanF64};
use crate::value_objects::ResumeValidators;
#[cfg(any(test, feature = "test-utils"))]
use crate::value_objects::{ByteRange, WorkerId};

#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Copy)]
struct ProgressUpdate {
    worker_id: WorkerId,
    chunk: ByteRange,
    speed_fast_bps: f64,
    speed_slow_bps: f64,
    eta_secs: Option<u64>,
}

struct ProbeOutcome {
    total_size: Option<u64>,
    supports_range: bool,
    validators: ResumeValidators,
    final_url: Option<String>,
    resolved_file_name: Option<String>,
    queue_full: bool,
    final_url_redacted: Option<String>,
}

impl Download {
    /// Applies a validated [`DownloadCommand`], mutating state and returning emitted
    /// [`DomainEventEnvelope`]s (`C1-046`).
    ///
    /// # Errors
    /// - Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if `self` is in terminal `Completed`.
    /// - Returns `VTX-BUG-001` (`ErrorCode::BugInternalIsolated`) on illegal state transitions or
    ///   contiguous-cursor violations.
    /// - Returns `VTX-RES-003` / `VTX-RES-004` / `VTX-INTG-001` on resource or completeness checks.
    pub fn apply(
        &mut self,
        cmd: DownloadCommand,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if matches!(self.state, DownloadState::Completed { .. }) {
            return Err(Self::completed_immutable_err(cmd.name(), trace_id));
        }

        match cmd {
            DownloadCommand::StartProbe => self.apply_start_probe(now_ms, trace_id),
            DownloadCommand::CompleteProbe {
                total_size,
                supports_range,
                validators,
                final_url,
                resolved_file_name,
                queue_full,
                final_url_redacted,
            } => {
                let probe = ProbeOutcome {
                    total_size,
                    supports_range,
                    validators,
                    final_url,
                    resolved_file_name,
                    queue_full,
                    final_url_redacted,
                };
                self.apply_complete_probe(probe, now_ms, trace_id)
            }
            DownloadCommand::PromoteFromQueue { supports_range } => {
                self.apply_promote_from_queue(supports_range, now_ms, trace_id)
            }
            #[cfg(any(test, feature = "test-utils"))]
            DownloadCommand::StartWorkerSegment {
                worker_id,
                assigned_range,
                lease_end,
            } => self.apply_start_worker(worker_id, assigned_range, lease_end, now_ms, trace_id),
            #[cfg(any(test, feature = "test-utils"))]
            DownloadCommand::RecordSplit {
                from_worker,
                new_worker,
                stolen_range,
                lease_end,
            } => self.apply_record_split(
                from_worker,
                new_worker,
                stolen_range,
                lease_end,
                now_ms,
                trace_id,
            ),
            #[cfg(any(test, feature = "test-utils"))]
            DownloadCommand::RecordProgress {
                worker_id,
                chunk,
                speed_fast_bps,
                speed_slow_bps,
                eta_secs,
            } => self.apply_record_progress(
                ProgressUpdate {
                    worker_id,
                    chunk,
                    speed_fast_bps,
                    speed_slow_bps,
                    eta_secs,
                },
                now_ms,
                trace_id,
            ),
            other => self.apply_lifecycle_command(other, now_ms, trace_id),
        }
    }

    fn apply_start_probe(
        &mut self,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match &self.state {
            DownloadState::Pending
            | DownloadState::Failed { .. }
            | DownloadState::Queued { .. }
            | DownloadState::Retrying { .. }
            | DownloadState::NeedsAttention { .. } => {
                self.state = DownloadState::Probing {
                    started_at_ms: now_ms,
                };
                self.times.touch_updated(now_ms);
                Ok(vec![DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::ProbeStarted,
                )])
            }
            DownloadState::Probing { .. } => Ok(Vec::new()),
            other => Err(Self::illegal_transition("StartProbe", other, trace_id)),
        }
    }

    fn apply_complete_probe(
        &mut self,
        probe: ProbeOutcome,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Probing { .. }) {
            return Err(Self::illegal_transition(
                "CompleteProbe",
                &self.state,
                trace_id,
            ));
        }
        if probe
            .total_size
            .is_some_and(|t| t < self.segments.completed().max_end())
        {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Probed total_size ({:?}) is smaller than completed byte end ({})",
                    probe.total_size,
                    self.segments.completed().max_end()
                ),
            ));
        }
        let validated_name = if self.downloaded_bytes() == 0 {
            probe
                .resolved_file_name
                .as_deref()
                .map(SafeBasename::try_new)
                .transpose()?
        } else {
            None
        };

        if let Some(attention_events) = self.check_resume_probe_continuity(&probe, now_ms, trace_id)
        {
            return Ok(attention_events);
        }

        if !probe.supports_range {
            self.segments.clear_active_workers();
        }
        self.segments.set_total_size(probe.total_size, trace_id)?;
        self.segments.set_supports_range(probe.supports_range);
        self.resource.validators = probe.validators;
        if let Some(f_url) = probe.final_url {
            self.resource.final_url = Some(f_url);
        }
        if let Some(clean_name) = validated_name {
            self.file_name = clean_name;
        }
        self.times.touch_updated(now_ms);

        Ok(self.finalize_probe_transition(
            probe.total_size,
            probe.supports_range,
            probe.queue_full,
            probe.final_url_redacted,
            now_ms,
            trace_id,
        ))
    }

    fn check_resume_probe_continuity(
        &mut self,
        probe: &ProbeOutcome,
        now_ms: i64,
        trace_id: TraceId,
    ) -> Option<Vec<DomainEventEnvelope>> {
        if self.downloaded_bytes() == 0 {
            return None;
        }
        if !probe.supports_range {
            let code = ErrorCode::ResRangeUnsupported;
            self.segments.set_supports_range(false);
            self.segments.clear_active_workers();
            self.state = DownloadState::NeedsAttention {
                reason_code: code,
                detail: "Origin server no longer supports HTTP Range on resume".to_owned(),
                trace_id,
            };
            self.times.touch_updated(now_ms);
            return Some(vec![DomainEventEnvelope::new(
                self.id,
                trace_id,
                now_ms,
                DomainEvent::LinkExpired {
                    code,
                    detail: "Server returned 200 instead of 206 on resume".to_owned(),
                },
            )]);
        }
        if let Err(mismatch_err) = self.resource.validators.verify_resume_continuity(
            &probe.validators,
            now_ms / 1_000,
            trace_id,
        ) {
            let detail = mismatch_err.as_api_error().technical_detail().to_owned();
            self.segments.clear_active_workers();
            self.state = DownloadState::NeedsAttention {
                reason_code: ErrorCode::ResResourceChanged,
                detail: detail.clone(),
                trace_id,
            };
            self.times.touch_updated(now_ms);
            return Some(vec![DomainEventEnvelope::new(
                self.id,
                trace_id,
                now_ms,
                DomainEvent::LinkExpired {
                    code: ErrorCode::ResResourceChanged,
                    detail,
                },
            )]);
        }
        None
    }

    fn finalize_probe_transition(
        &mut self,
        total_size: Option<u64>,
        supports_range: bool,
        queue_full: bool,
        final_url_redacted: Option<String>,
        now_ms: i64,
        trace_id: TraceId,
    ) -> Vec<DomainEventEnvelope> {
        let mut events = Vec::with_capacity(2);
        events.push(DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::ProbeCompleted {
                total_size,
                supports_range,
                final_url_redacted,
            },
        ));
        if queue_full {
            self.state = DownloadState::Queued {
                queued_at_ms: now_ms,
            };
            events.push(DomainEventEnvelope::new(
                self.id,
                trace_id,
                now_ms,
                DomainEvent::DownloadQueued {
                    queue_id: self.queue_id.clone(),
                },
            ));
        } else {
            self.times.mark_started(now_ms);
            self.state = DownloadState::Downloading {
                active_workers: 1,
                speed_fast_bps: NonNanF64::ZERO,
                speed_slow_bps: NonNanF64::ZERO,
                eta_secs: None,
                supports_range,
            };
        }
        events
    }

    fn apply_promote_from_queue(
        &mut self,
        supports_range: bool,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Queued { .. }) {
            return Err(Self::illegal_transition(
                "PromoteFromQueue",
                &self.state,
                trace_id,
            ));
        }
        self.times.mark_started(now_ms);
        self.segments.set_supports_range(supports_range);
        if !supports_range {
            self.segments.clear_active_workers();
        }
        self.state = DownloadState::Downloading {
            active_workers: 1,
            speed_fast_bps: NonNanF64::ZERO,
            speed_slow_bps: NonNanF64::ZERO,
            eta_secs: None,
            supports_range,
        };
        Ok(Vec::new())
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn apply_start_worker(
        &mut self,
        worker_id: WorkerId,
        assigned_range: ByteRange,
        lease_end: u64,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Downloading { .. }) {
            return Err(Self::illegal_transition(
                "StartWorkerSegment",
                &self.state,
                trace_id,
            ));
        }
        self.segments
            .assign_segment(worker_id, assigned_range, lease_end, trace_id)?;
        if let DownloadState::Downloading { active_workers, .. } = &mut self.state {
            *active_workers =
                u8::try_from(self.segments.active_segments().len()).unwrap_or(u8::MAX);
        }
        self.times.touch_updated(now_ms);
        Ok(vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::SegmentStarted {
                worker_id,
                range: assigned_range,
            },
        )])
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn apply_record_split(
        &mut self,
        from_worker: WorkerId,
        new_worker: WorkerId,
        stolen_range: ByteRange,
        lease_end: u64,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Downloading { .. }) {
            return Err(Self::illegal_transition(
                "RecordSplit",
                &self.state,
                trace_id,
            ));
        }
        let victim_end = self
            .segments
            .active_segments()
            .iter()
            .find(|s| s.worker_id() == from_worker)
            .map(|s| s.assigned_range().end());
        if victim_end != Some(stolen_range.end()) {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!(
                    "RecordSplit stolen_range {stolen_range} does not match active tail of {from_worker}"
                ),
            ));
        }
        let actual_stolen = self.segments.split_worker_segment(
            from_worker,
            new_worker,
            stolen_range.start(),
            lease_end,
            trace_id,
        )?;
        if let DownloadState::Downloading { active_workers, .. } = &mut self.state {
            *active_workers =
                u8::try_from(self.segments.active_segments().len()).unwrap_or(u8::MAX);
        }
        self.times.touch_updated(now_ms);
        Ok(vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::SegmentSplit {
                from_worker,
                new_worker,
                stolen_range: actual_stolen,
            },
        )])
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn apply_record_progress(
        &mut self,
        update: ProgressUpdate,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Downloading { .. }) {
            return Err(Self::illegal_transition(
                "RecordProgress",
                &self.state,
                trace_id,
            ));
        }
        self.segments
            .commit_chunk(update.worker_id, update.chunk, trace_id)?;
        let active_count = u8::try_from(self.segments.active_segments().len()).unwrap_or(u8::MAX);
        let fast = NonNanF64::from_clamped(update.speed_fast_bps);
        let slow = NonNanF64::from_clamped(update.speed_slow_bps);
        self.state = DownloadState::Downloading {
            active_workers: active_count,
            speed_fast_bps: fast,
            speed_slow_bps: slow,
            eta_secs: update.eta_secs,
            supports_range: self.supports_range(),
        };
        self.times.touch_updated(now_ms);
        Ok(vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::ProgressTick {
                downloaded_bytes: self.downloaded_bytes(),
                total_size: self.total_size(),
                speed_fast_bps: fast,
                speed_slow_bps: slow,
                eta_secs: update.eta_secs,
                active_workers: active_count,
            },
        )])
    }
}
