//! Lifecycle, retry, post-processing, verification, and failure transitions for [`Download`]
//! (`C1-046`, `C1-047`).

use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::download::Download;
use crate::download::state::{DownloadCommand, DownloadState};
#[cfg(any(test, feature = "test-utils"))]
use crate::events::NonNanF64;
use crate::events::{DomainEvent, DomainEventEnvelope, PostProcessStage};

impl Download {
    pub(crate) fn apply_lifecycle_command(
        &mut self,
        cmd: DownloadCommand,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match cmd {
            DownloadCommand::Pause => self.apply_pause(now_ms, trace_id),
            DownloadCommand::Resume => self.apply_resume(now_ms, trace_id),
            DownloadCommand::ScheduleRetry {
                attempt,
                retry_after_ms,
                code,
            } => self.apply_schedule_retry(attempt, retry_after_ms, code, now_ms, trace_id),
            #[cfg(any(test, feature = "test-utils"))]
            DownloadCommand::BackoffElapsed { supports_range } => {
                self.apply_backoff_elapsed(supports_range, now_ms, trace_id)
            }
            DownloadCommand::MarkNeedsAttention {
                reason_code,
                detail,
            } => self.apply_mark_needs_attention(reason_code, detail, now_ms, trace_id),
            #[cfg(any(test, feature = "test-utils"))]
            DownloadCommand::RefreshLink(update) => {
                self.apply_link_refresh(*update, now_ms, trace_id)
            }
            DownloadCommand::BeginPostProcessing { stage } => {
                self.apply_begin_post_processing(stage, now_ms, trace_id)
            }
            DownloadCommand::AdvanceAfterPostProcessing { final_size_bytes } => {
                self.apply_advance_after_post_processing(final_size_bytes, now_ms, trace_id)
            }
            DownloadCommand::CompleteVerification {
                actual_hex,
                final_size_bytes,
            } => self.apply_complete_verification(actual_hex, final_size_bytes, now_ms, trace_id),
            DownloadCommand::Fail { error } => Ok(self.apply_fail(error, now_ms, trace_id)),
            other => Err(Self::illegal_transition(
                other.name(),
                &self.state,
                trace_id,
            )),
        }
    }

    fn apply_pause(
        &mut self,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match &self.state {
            DownloadState::Paused { .. } => Ok(Vec::new()),
            DownloadState::Pending
            | DownloadState::Probing { .. }
            | DownloadState::Queued { .. }
            | DownloadState::Downloading { .. }
            | DownloadState::Retrying { .. }
            | DownloadState::NeedsAttention { .. } => {
                self.segments.clear_active_workers();
                let downloaded = self.downloaded_bytes();
                self.state = DownloadState::Paused {
                    paused_at_ms: now_ms,
                    downloaded_bytes: downloaded,
                };
                self.times.touch_updated(now_ms);
                Ok(vec![DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::DownloadPaused {
                        downloaded_bytes: downloaded,
                    },
                )])
            }
            other => Err(Self::illegal_transition("Pause", other, trace_id)),
        }
    }

    fn apply_resume(
        &mut self,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match &self.state {
            DownloadState::Paused { .. } | DownloadState::NeedsAttention { .. } => {
                self.state = DownloadState::Probing {
                    started_at_ms: now_ms,
                };
                self.times.touch_updated(now_ms);
                Ok(vec![DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::DownloadResumed,
                )])
            }
            DownloadState::Probing { .. } | DownloadState::Downloading { .. } => Ok(Vec::new()),
            other => Err(Self::illegal_transition("Resume", other, trace_id)),
        }
    }

    fn apply_schedule_retry(
        &mut self,
        attempt: u32,
        retry_after_ms: u64,
        code: ErrorCode,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match &self.state {
            DownloadState::Probing { .. }
            | DownloadState::Downloading { .. }
            | DownloadState::Retrying { .. }
            | DownloadState::PostProcessing { .. } => {
                self.segments.clear_active_workers();
                let signed_delay = i64::try_from(retry_after_ms).unwrap_or(i64::MAX);
                self.state = DownloadState::Retrying {
                    attempt,
                    next_retry_at_ms: now_ms.saturating_add(signed_delay),
                    last_error: code,
                };
                self.times.touch_updated(now_ms);
                Ok(vec![DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::RetryScheduled {
                        attempt,
                        retry_after_ms,
                        code,
                    },
                )])
            }
            other => Err(Self::illegal_transition("ScheduleRetry", other, trace_id)),
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn apply_backoff_elapsed(
        &mut self,
        supports_range: bool,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Retrying { .. }) {
            return Err(Self::illegal_transition(
                "BackoffElapsed",
                &self.state,
                trace_id,
            ));
        }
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
        self.times.touch_updated(now_ms);
        Ok(Vec::new())
    }

    fn apply_mark_needs_attention(
        &mut self,
        reason_code: ErrorCode,
        detail: String,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        match &self.state {
            DownloadState::Probing { .. }
            | DownloadState::Downloading { .. }
            | DownloadState::Retrying { .. }
            | DownloadState::Paused { .. }
            | DownloadState::PostProcessing { .. } => {
                self.segments.clear_active_workers();
                self.state = DownloadState::NeedsAttention {
                    reason_code,
                    detail: detail.clone(),
                    trace_id,
                };
                self.times.touch_updated(now_ms);
                Ok(vec![DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::LinkExpired {
                        code: reason_code,
                        detail,
                    },
                )])
            }
            other => Err(Self::illegal_transition(
                "MarkNeedsAttention",
                other,
                trace_id,
            )),
        }
    }

    fn apply_begin_post_processing(
        &mut self,
        stage: PostProcessStage,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(
            self.state,
            DownloadState::Downloading { .. } | DownloadState::PostProcessing { .. }
        ) {
            return Err(Self::illegal_transition(
                "BeginPostProcessing",
                &self.state,
                trace_id,
            ));
        }
        if let Some(total) = self.total_size()
            && !self.segments.completed().is_complete(total)
        {
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "Cannot finalize download: completed {} of {total} bytes",
                    self.downloaded_bytes()
                ),
            ));
        }
        self.segments.clear_active_workers();
        self.state = DownloadState::PostProcessing { stage };
        self.times.touch_updated(now_ms);
        Ok(vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::PostProcessingStarted { stage },
        )])
    }

    fn apply_advance_after_post_processing(
        &mut self,
        final_size_bytes: u64,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::PostProcessing { .. }) {
            return Err(Self::illegal_transition(
                "AdvanceAfterPostProcessing",
                &self.state,
                trace_id,
            ));
        }
        self.times.touch_updated(now_ms);
        if let Some(expected) = &self.expected_hash {
            self.state = DownloadState::Verifying {
                algorithm: expected.algorithm(),
            };
            Ok(vec![DomainEventEnvelope::new(
                self.id,
                trace_id,
                now_ms,
                DomainEvent::VerificationStarted,
            )])
        } else {
            self.times.mark_completed(now_ms);
            self.state = DownloadState::Completed {
                completed_at_ms: now_ms,
                final_size_bytes,
                verified_checksum: None,
            };
            Ok(vec![DomainEventEnvelope::new(
                self.id,
                trace_id,
                now_ms,
                DomainEvent::DownloadCompleted { final_size_bytes },
            )])
        }
    }

    fn apply_complete_verification(
        &mut self,
        actual_hex: String,
        final_size_bytes: u64,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if !matches!(self.state, DownloadState::Verifying { .. }) {
            return Err(Self::illegal_transition(
                "CompleteVerification",
                &self.state,
                trace_id,
            ));
        }
        let Some(expected) = self.expected_hash.as_deref().cloned() else {
            return Err(Self::illegal_transition(
                "CompleteVerification(no expected_hash)",
                &self.state,
                trace_id,
            ));
        };
        self.times.touch_updated(now_ms);

        if expected.matches_hex(&actual_hex) {
            self.times.mark_completed(now_ms);
            self.state = DownloadState::Completed {
                completed_at_ms: now_ms,
                final_size_bytes,
                verified_checksum: Some(expected.clone()),
            };
            Ok(vec![
                DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::VerificationPassed { checksum: expected },
                ),
                DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::DownloadCompleted { final_size_bytes },
                ),
            ])
        } else {
            let err = ApiError::new(ErrorCode::IntgHashMismatch, trace_id)
                .with_technical_detail(format!("Expected {expected}, computed {actual_hex}"));
            let events = vec![
                DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::VerificationFailed {
                        expected,
                        actual_hex,
                    },
                ),
                DomainEventEnvelope::new(
                    self.id,
                    trace_id,
                    now_ms,
                    DomainEvent::DownloadFailed {
                        error: Box::new(err.clone()),
                    },
                ),
            ];
            self.state = DownloadState::Failed {
                failed_at_ms: now_ms,
                error: Box::new(err),
            };
            Ok(events)
        }
    }

    fn apply_fail(
        &mut self,
        error: ApiError,
        now_ms: i64,
        trace_id: TraceId,
    ) -> Vec<DomainEventEnvelope> {
        self.segments.clear_active_workers();
        self.times.touch_updated(now_ms);
        let events = vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::DownloadFailed {
                error: Box::new(error.clone()),
            },
        )];
        self.state = DownloadState::Failed {
            failed_at_ms: now_ms,
            error: Box::new(error),
        };
        events
    }

    pub(crate) fn completed_immutable_err(
        cmd_name: &'static str,
        trace_id: TraceId,
    ) -> VortexError {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Terminal `completed` download is immutable; command `{cmd_name}` rejected"),
        )
    }

    pub(crate) fn illegal_transition(
        cmd_name: &'static str,
        state: &DownloadState,
        trace_id: TraceId,
    ) -> VortexError {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!(
                "Illegal FSM command `{cmd_name}` while download is in `{}` state",
                state.as_slug()
            ),
        )
    }
}
