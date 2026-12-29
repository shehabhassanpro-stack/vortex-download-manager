//! Browser handoff (`< 1,350ms` cumulative SLA) with `TH-28` initial-origin pinning, race-free
//! filename/space reservation, and `final_url` deduplication (`C1-079`, `C1-081`, `C1-083`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use vortex_domain::{
    CanonicalUrl, CategorizationPolicy, CategoryId, ContentSecurityAssessment,
    ContentSecurityInspector, DEFAULT_FALLBACK_FILENAME, DownloadId, FilenameSanitizer, OriginKey,
    Priority, QueueId, Resource,
};
use vortex_error::TraceId;
use vortex_observability::RedactedUrl;

use crate::AppResult;
use crate::dto::{BrowserHandoffResultDto, DuplicateMatchDto};
use crate::ports::{
    AppEvent, ByteStream, OriginPinnedCredentials, ProbeOutcome, ResourceInfo, ResourceRequest,
};
use crate::use_cases::add::CommitDownloadPlan;
use crate::use_cases::filename_reservation::{
    FilenameReservationGuard, SpaceReservationGuard, reserve_staged_space,
};
use crate::use_cases::staging::{StagedProbeEntry, summarize_browser_staged};
use crate::use_cases::{
    ApplicationService, BURST_WINDOW_NS, BrowserHandoffCommand, HANDOFF_TOTAL_BUDGET,
    MAGIC_PEEK_BYTES, MAGIC_PEEK_TIMEOUT, MAX_RECENT_HANDOFF_TIMESTAMPS, MAX_STAGED_PROBES,
    STAGED_PROBE_TTL_MS, STAGED_PROBE_TTL_NS, basename_from_url, peek_stream_header,
};

struct ProbedHandoff {
    id: DownloadId,
    initial_origin: OriginKey,
    info: Box<ResourceInfo>,
    header_bytes: Vec<u8>,
    stream: Box<dyn ByteStream>,
}

enum HandoffProbeStep {
    Transferable {
        info: Box<ResourceInfo>,
        header_bytes: Vec<u8>,
        stream: Box<dyn ByteStream>,
    },
    Fallback(BrowserHandoffResultDto),
}

struct AssessedHandoff {
    id: DownloadId,
    initial_origin: OriginKey,
    file_name: String,
    category_id: CategoryId,
    save_dir: PathBuf,
    free_disk_bytes: Option<u64>,
    security: ContentSecurityAssessment,
    duplicate: Option<DuplicateMatchDto>,
    filename_guard: FilenameReservationGuard,
    info: Box<ResourceInfo>,
    stream: Box<dyn ByteStream>,
}

impl ApplicationService {
    /// Executes `Probe-Before-Commit` browser handoff under a single cumulative `< 1,400ms` budget
    /// (`HANDOFF_TOTAL_BUDGET = 1,350ms`), preserving `TH-28` initial-origin pinning (`C1-079`),
    /// race-free filename/space reservations (`C1-081`), and `final_url` deduplication (`C1-083`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on URL policy violations, `VTX-DISK-001` on staged volume over-commit,
    /// or transport errors raised while peeking stream headers.
    pub async fn handoff_from_browser(
        &self,
        cmd: BrowserHandoffCommand,
        trace_id: TraceId,
    ) -> AppResult<BrowserHandoffResultDto> {
        let cfg = self.config_port.current();
        if cmd.incognito && !cfg.capture_rules.capture_in_incognito {
            return Ok(fallback_dto(true, "incognito_disabled"));
        }

        let _ = FilenameSanitizer::validate_download_url(&cmd.url)?;
        let initial_origin = CanonicalUrl::parse_download(&cmd.url, true)?.into_origin_key();
        let probe_target = cmd
            .final_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&cmd.url);
        let _ = FilenameSanitizer::validate_download_url(probe_target)?;
        let probe_canonical = CanonicalUrl::parse_download(probe_target, true)?;

        let _ = self.evict_expired_staged_probes().await;
        let wants_auto_start = cmd.auto_start || cfg.auto_start_handoff;
        if !wants_auto_start && self.staged_probes.lock().await.len() >= MAX_STAGED_PROBES {
            return Ok(fallback_dto(false, "burst_limit_reached"));
        }

        let id = DownloadId::from_clock(self.clock.as_ref());
        let (info, header_bytes, stream) = match self
            .probe_and_peek_for_handoff(id, &cmd, &initial_origin, &probe_canonical, trace_id)
            .await?
        {
            HandoffProbeStep::Transferable {
                info,
                header_bytes,
                stream,
            } => (info, header_bytes, stream),
            HandoffProbeStep::Fallback(dto) => return Ok(dto),
        };

        let assessed = self
            .assess_handoff_candidate(
                &cmd,
                ProbedHandoff {
                    id,
                    initial_origin,
                    info,
                    header_bytes,
                    stream,
                },
                trace_id,
            )
            .await?;
        let should_auto_start = wants_auto_start && !assessed.security.block_auto_start;
        if should_auto_start {
            self.auto_start_handoff(cmd, assessed, trace_id).await
        } else {
            self.stage_handoff_candidate(cmd, assessed, trace_id).await
        }
    }

    async fn probe_and_peek_for_handoff(
        &self,
        id: DownloadId,
        cmd: &BrowserHandoffCommand,
        initial_origin: &OriginKey,
        probe_canonical: &CanonicalUrl,
        trace_id: TraceId,
    ) -> AppResult<HandoffProbeStep> {
        let deadline = tokio::time::Instant::now() + HANDOFF_TOTAL_BUDGET;
        let mut req = ResourceRequest::new(id, probe_canonical.as_str().to_owned(), trace_id);
        req.referrer.clone_from(&cmd.referrer);
        req.top_level_site.clone_from(&cmd.top_level_site);
        req.user_agent.clone_from(&cmd.user_agent);
        req.headers.clone_from(&cmd.headers);
        // C1-079 / C3-061: Never forward Origin A cookies or Authorization if browser final_url crossed origins.
        if probe_canonical.origin_key() == initial_origin {
            req.cookies.clone_from(&cmd.cookies);
            req.authorization.clone_from(&cmd.authorization);
        }
        req.is_browser_handoff = true;

        let (info, raw_stream) = match tokio::time::timeout_at(
            deadline,
            self.byte_source.probe_and_stream(&req),
        )
        .await
        {
            Ok(Ok(ProbeOutcome::Transferable {
                info,
                initial_stream,
            })) => (info, initial_stream),
            Ok(Ok(ProbeOutcome::FallbackToBrowser { reason, .. })) => {
                return Ok(HandoffProbeStep::Fallback(fallback_dto(
                    true,
                    reason.as_str(),
                )));
            }
            Ok(Err(_)) => {
                return Ok(HandoffProbeStep::Fallback(fallback_dto(
                    true,
                    "probe_error",
                )));
            }
            Err(_) => {
                return Ok(HandoffProbeStep::Fallback(fallback_dto(
                    true,
                    "probe_timeout",
                )));
            }
        };

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let peek_budget = remaining.min(MAGIC_PEEK_TIMEOUT);
        let (header_bytes, stream) =
            peek_stream_header(raw_stream, MAGIC_PEEK_BYTES, peek_budget).await?;
        Ok(HandoffProbeStep::Transferable {
            info,
            header_bytes,
            stream,
        })
    }

    async fn assess_handoff_candidate(
        &self,
        cmd: &BrowserHandoffCommand,
        probed: ProbedHandoff,
        trace_id: TraceId,
    ) -> AppResult<AssessedHandoff> {
        let ProbedHandoff {
            id,
            initial_origin,
            info,
            header_bytes,
            stream,
        } = probed;
        let raw_name = info
            .raw_suggested_filename
            .clone()
            .or_else(|| info.suggested_filename.clone())
            .or_else(|| cmd.suggested_name.clone().filter(|s| !s.is_empty()))
            .or_else(|| basename_from_url(&info.final_url))
            .unwrap_or_else(|| DEFAULT_FALLBACK_FILENAME.to_owned());
        let clean_base = FilenameSanitizer::sanitize_untrusted(&raw_name);
        let duplicate = self
            .check_duplicate_with_fallback(&info.final_url, &cmd.url, Some(&clean_base), trace_id)
            .await?;

        let mime_ref = info.mime_type.as_deref().or(cmd.mime_type.as_deref());
        let category_id = CategorizationPolicy::classify(&clean_base, mime_ref).id;
        let save_dir = self.resolve_category_dir(&category_id, trace_id).await;
        let free_disk_bytes = self.free_disk_bytes_for_dir(&save_dir, trace_id).await;
        let referrer_or_site = cmd.referrer.as_deref().or(cmd.top_level_site.as_deref());
        let security = ContentSecurityInspector::inspect_with_raw_name(
            &raw_name,
            &clean_base,
            mime_ref,
            &info.final_url,
            referrer_or_site,
            &header_bytes,
        );
        let (file_name, filename_guard) = self
            .filename_registry
            .reserve_unique(save_dir.clone(), clean_base, false, trace_id)
            .await?;

        Ok(AssessedHandoff {
            id,
            initial_origin,
            file_name,
            category_id,
            save_dir,
            free_disk_bytes,
            security,
            duplicate,
            filename_guard,
            info,
            stream,
        })
    }

    async fn stage_handoff_candidate(
        &self,
        cmd: BrowserHandoffCommand,
        a: AssessedHandoff,
        trace_id: TraceId,
    ) -> AppResult<BrowserHandoffResultDto> {
        let min_reserve = self.config_port.current().min_free_disk_bytes.get();
        let space_guard = reserve_staged_space(
            self.sink_factory.clone(),
            a.save_dir.clone(),
            a.info.total_size,
            min_reserve,
            trace_id,
        )
        .await?;
        let now_ms = self.clock.now_unix_ms();
        let now_mono = self.clock.monotonic_ns();
        let recent_burst_count = self.record_handoff_burst_tick(now_mono).await;
        let id = a.id;
        let duplicate_found = a.duplicate.is_some();

        let (inserted, snapshot) = {
            let mut guard = self.staged_probes.lock().await;
            if guard.len() >= MAX_STAGED_PROBES {
                (false, None)
            } else {
                let existing = guard.values().filter(|e| e.is_browser_capture()).count();
                let burst_quarantined = existing > 0 || recent_burst_count > 1;
                let seq = self.staged_seq.fetch_add(1, Ordering::Relaxed);
                let entry = build_browser_staged_entry(
                    cmd,
                    a,
                    space_guard,
                    seq,
                    now_ms,
                    now_mono,
                    burst_quarantined,
                );
                guard.insert(id, entry);
                (true, Some(summarize_browser_staged(&guard)))
            }
        };

        if !inserted {
            return Ok(BrowserHandoffResultDto {
                download_id: None,
                accepted: false,
                duplicate_found,
                fallback_to_browser: false,
                fallback_reason: Some("burst_limit_reached".to_owned()),
            });
        }
        if let Some((pending_count, latest_staged_id, burst_detected)) = snapshot {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
        self.event_bus.publish(AppEvent::BringToFront {
            open_url: Some(format!("vortex://staged/{id}")),
        });
        Ok(BrowserHandoffResultDto {
            download_id: Some(id.to_string()),
            accepted: true,
            duplicate_found,
            fallback_to_browser: false,
            fallback_reason: None,
        })
    }

    async fn auto_start_handoff(
        &self,
        cmd: BrowserHandoffCommand,
        a: AssessedHandoff,
        trace_id: TraceId,
    ) -> AppResult<BrowserHandoffResultDto> {
        Self::ensure_dir_exists(a.save_dir.clone(), trace_id).await?;
        let duplicate_found = a.duplicate.is_some();
        let creds = OriginPinnedCredentials::with_verified_origin(
            a.initial_origin,
            cmd.cookies,
            cmd.authorization,
        );
        let mut resource = Resource::new(cmd.url);
        resource.final_url = Some(a.info.final_url.clone());
        resource.referrer = cmd.referrer;
        resource.top_level_site = cmd.top_level_site;
        resource.user_agent = cmd.user_agent;
        resource.mime_type = a.info.mime_type.clone().or(cmd.mime_type);
        resource.headers = cmd.headers;
        resource.has_secret_credentials = creds.is_some();
        resource.validators.clone_from(&a.info.validators);
        let expected_hash = a.info.server_checksum.clone();

        let plan = CommitDownloadPlan {
            id: a.id,
            resource,
            save_dir: a.save_dir,
            file_name: a.file_name,
            category_id: a.category_id,
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash,
            creds,
            auto_start: true,
            preopened: Some((a.info, a.stream)),
        };
        let _ = self.commit_and_maybe_start_download(plan, trace_id).await?;
        self.record_active_filename_guard(a.id, a.filename_guard);
        Ok(BrowserHandoffResultDto {
            download_id: Some(a.id.to_string()),
            accepted: true,
            duplicate_found,
            fallback_to_browser: false,
            fallback_reason: None,
        })
    }

    async fn record_handoff_burst_tick(&self, now_mono: u64) -> usize {
        let mut recent = self.recent_handoff_mono_ns.lock().await;
        while let Some(&front) = recent.front() {
            if now_mono.saturating_sub(front) > BURST_WINDOW_NS {
                let _ = recent.pop_front();
            } else {
                break;
            }
        }
        while recent.len() >= MAX_RECENT_HANDOFF_TIMESTAMPS {
            let _ = recent.pop_front();
        }
        recent.push_back(now_mono);
        recent.len()
    }
}

fn build_browser_staged_entry(
    cmd: BrowserHandoffCommand,
    a: AssessedHandoff,
    space_guard: Option<SpaceReservationGuard>,
    seq: u64,
    now_ms: i64,
    now_mono: u64,
    burst_quarantined: bool,
) -> StagedProbeEntry {
    let display_url = RedactedUrl::parse(&a.info.final_url).to_string();
    let creds = OriginPinnedCredentials::with_verified_origin(
        a.initial_origin.clone(),
        cmd.cookies,
        cmd.authorization,
    );
    StagedProbeEntry {
        seq,
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(STAGED_PROBE_TTL_MS),
        expires_mono_ns: now_mono.saturating_add(STAGED_PROBE_TTL_NS),
        initial_origin: a.initial_origin,
        url: cmd.url,
        display_url,
        suggested_file_name: a.file_name,
        category_id: a.category_id,
        suggested_save_dir: a.save_dir,
        free_disk_bytes: a.free_disk_bytes,
        security: a.security,
        duplicate: a.duplicate,
        source: cmd.source,
        burst_quarantined,
        referrer: cmd.referrer,
        top_level_site: cmd.top_level_site,
        user_agent: cmd.user_agent,
        headers: cmd.headers,
        creds,
        info: a.info,
        stream: a.stream,
        filename_guard: Some(a.filename_guard),
        space_guard,
    }
}

fn fallback_dto(fallback_to_browser: bool, reason: &str) -> BrowserHandoffResultDto {
    BrowserHandoffResultDto {
        download_id: None,
        accepted: false,
        duplicate_found: false,
        fallback_to_browser,
        fallback_reason: Some(reason.to_owned()),
    }
}
