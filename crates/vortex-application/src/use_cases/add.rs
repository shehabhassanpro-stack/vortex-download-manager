//! Direct & staged `add_download` command orchestration with atomic compensation rollback,
//! `TH-28` initial-origin pinning, and canonical direct URL rewrites (`C1-079`, `C1-081`, `C1-083`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::PoisonError;

use vortex_domain::{
    CanonicalUrl, CategorizationPolicy, CategoryId, Checksum, DEFAULT_FALLBACK_FILENAME, Download,
    DownloadCommand, DownloadId, FilenameSanitizer, OriginKey, Priority, QueueId, Resource,
    UrlCanonicalizer,
};
use vortex_error::TraceId;
use vortex_observability::RedactedUrl;

use crate::AppResult;
use crate::config::validate_download_dir;
use crate::dto::DownloadSummaryDto;
use crate::ports::{AppEvent, ByteStream, OriginPinnedCredentials, ResourceInfo};
use crate::use_cases::filename_reservation::FilenameReservationGuard;
use crate::use_cases::staging::{StagedProbeEntry, summarize_browser_staged};
use crate::use_cases::{AddDownloadCommand, ApplicationService, basename_from_url};

pub(crate) struct CommitDownloadPlan {
    pub(crate) id: DownloadId,
    pub(crate) resource: Resource,
    pub(crate) save_dir: PathBuf,
    pub(crate) file_name: String,
    pub(crate) category_id: CategoryId,
    pub(crate) queue_id: QueueId,
    pub(crate) priority: Priority,
    pub(crate) expected_hash: Option<Checksum>,
    pub(crate) creds: Option<OriginPinnedCredentials>,
    pub(crate) auto_start: bool,
    pub(crate) preopened: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
}

impl ApplicationService {
    /// Creates and persists a new [`Download`], optionally consuming a warm `staged_id` stream
    /// (`0ms` start), preserving browser `suggested_file_name`, canonicalizing direct URLs
    /// (`C1-083`), pinning `TH-28` secrets to initial origin (`C1-079`), and rolling back atomically
    /// on partial failure.
    ///
    /// # Errors
    /// Returns [`VortexError`] on URL/path policy violation, persistence failure, or engine error.
    pub async fn add_download(
        &self,
        cmd: AddDownloadCommand,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let mut staged_opt = self.take_staged_for_add(cmd.staged_id).await;
        let (initial_origin, effective_url, effective_referrer) =
            resolve_add_url_and_origin(&cmd, staged_opt.as_ref())?;

        let raw_name = resolve_add_raw_filename(&cmd, staged_opt.as_ref(), &effective_url);
        let base_sanitized = FilenameSanitizer::sanitize_untrusted(&raw_name);
        let mime_hint = staged_opt
            .as_ref()
            .and_then(|s| s.info.mime_type.as_deref());
        let category_id = cmd
            .category_id
            .clone()
            .unwrap_or_else(|| CategorizationPolicy::classify(&base_sanitized, mime_hint).id);

        let save_dir = self
            .resolve_validated_save_dir(cmd.save_dir.clone(), &category_id, trace_id)
            .await?;
        let (final_file_name, filename_guard) = self
            .resolve_add_filename_reservation(
                staged_opt.as_mut(),
                save_dir.clone(),
                base_sanitized,
                cmd.overwrite_existing,
                trace_id,
            )
            .await?;

        let plan = build_commit_plan(
            cmd,
            staged_opt,
            ResolvedAddTarget {
                initial_origin,
                effective_url,
                effective_referrer,
                save_dir,
                file_name: final_file_name,
                category_id,
            },
            self.clock.as_ref(),
        );
        let id = plan.id;
        let download = self.commit_and_maybe_start_download(plan, trace_id).await?;
        self.record_active_filename_guard(id, filename_guard);
        Ok(DownloadSummaryDto::from_domain(&download))
    }

    async fn resolve_validated_save_dir(
        &self,
        explicit_dir: Option<PathBuf>,
        category_id: &CategoryId,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        let save_dir = match explicit_dir {
            Some(dir) => {
                validate_download_dir(&dir, trace_id)?;
                dir
            }
            None => self.resolve_category_dir(category_id, trace_id).await,
        };
        Self::ensure_dir_exists(save_dir.clone(), trace_id).await?;
        Ok(save_dir)
    }

    async fn take_staged_for_add(&self, staged_id: Option<DownloadId>) -> Option<StagedProbeEntry> {
        let sid = staged_id?;
        let (removed, notify_snap) = {
            let mut guard = self.staged_probes.lock().await;
            let entry = guard.remove(&sid);
            let snap = entry
                .as_ref()
                .is_some_and(StagedProbeEntry::is_browser_capture)
                .then(|| summarize_browser_staged(&guard));
            (entry, snap)
        };
        if let Some((pending_count, latest_staged_id, burst_detected)) = notify_snap {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
        removed
    }

    async fn resolve_add_filename_reservation(
        &self,
        staged_opt: Option<&mut StagedProbeEntry>,
        save_dir: PathBuf,
        base_sanitized: String,
        overwrite_existing: bool,
        trace_id: TraceId,
    ) -> AppResult<(String, FilenameReservationGuard)> {
        if let Some(st) = staged_opt
            && let Some(guard) = st.filename_guard.take()
        {
            if guard
                .matches_target(save_dir.clone(), base_sanitized.clone(), trace_id)
                .await?
            {
                return Ok((base_sanitized, guard));
            }
            drop(guard);
        }
        self.filename_registry
            .reserve_unique(save_dir, base_sanitized, overwrite_existing, trace_id)
            .await
    }

    pub(crate) async fn commit_and_maybe_start_download(
        &self,
        plan: CommitDownloadPlan,
        trace_id: TraceId,
    ) -> AppResult<Download> {
        let now_ms = self.clock.now_unix_ms();
        let redacted = RedactedUrl::parse(plan.resource.effective_url()).to_string();
        let (mut download, added_ev) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: plan.id,
            resource: plan.resource,
            url_redacted: redacted,
            save_dir: plan.save_dir,
            file_name: plan.file_name,
            category_id: plan.category_id,
            queue_id: plan.queue_id,
            priority: plan.priority,
            expected_hash: plan.expected_hash,
            now_ms,
            trace_id,
        })?;
        let mut events = vec![added_ev];
        if !plan.auto_start {
            events.extend(download.apply(DownloadCommand::Pause, now_ms, trace_id)?);
        }

        // Atomic commit with compensating rollback: DB row -> SecretStore -> EventLog -> Engine.
        self.download_repo.save(&download, trace_id).await?;
        if let Some(pinned) = plan.creds.as_ref()
            && let Err(err) = self.secret_store.store(plan.id, pinned, trace_id).await
        {
            self.compensate_failed_commit(plan.id, false, trace_id)
                .await;
            return Err(err);
        }
        if let Err(err) = self.event_repo.append(&events, trace_id).await {
            self.compensate_failed_commit(plan.id, plan.creds.is_some(), trace_id)
                .await;
            return Err(err);
        }
        if plan.auto_start
            && let Err(err) = self
                .engine
                .start_download(download.clone(), plan.preopened, trace_id)
                .await
        {
            self.compensate_failed_commit(plan.id, plan.creds.is_some(), trace_id)
                .await;
            return Err(err);
        }
        for ev in events {
            self.event_bus.publish(AppEvent::Domain(Box::new(ev)));
        }
        Ok(download)
    }

    async fn compensate_failed_commit(
        &self,
        id: DownloadId,
        delete_secrets: bool,
        trace_id: TraceId,
    ) {
        if delete_secrets && let Err(rb_err) = self.secret_store.delete(id, trace_id).await {
            tracing::warn!(
                %trace_id,
                download_id = %id,
                error_code = %rb_err.code(),
                "Compensating secret_store.delete failed after commit rollback"
            );
        }
        if let Err(rb_err) = self.download_repo.delete(id, trace_id).await {
            tracing::warn!(
                %trace_id,
                download_id = %id,
                error_code = %rb_err.code(),
                "Compensating download_repo.delete failed after commit rollback"
            );
        }
    }

    pub(crate) fn record_active_filename_guard(
        &self,
        id: DownloadId,
        guard: FilenameReservationGuard,
    ) {
        let mut map = self
            .active_reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.insert(id, guard);
    }

    pub(crate) fn take_active_filename_guard(
        &self,
        id: DownloadId,
    ) -> Option<FilenameReservationGuard> {
        self.active_reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
    }
}

struct ResolvedAddTarget {
    initial_origin: OriginKey,
    effective_url: String,
    effective_referrer: Option<String>,
    save_dir: PathBuf,
    file_name: String,
    category_id: CategoryId,
}

fn build_commit_plan(
    cmd: AddDownloadCommand,
    staged_opt: Option<StagedProbeEntry>,
    target: ResolvedAddTarget,
    clock: &dyn vortex_domain::Clock,
) -> CommitDownloadPlan {
    let creds = build_add_credentials(&cmd, staged_opt.as_ref(), target.initial_origin);
    let id = cmd
        .staged_id
        .unwrap_or_else(|| DownloadId::from_clock(clock));
    let resource = build_add_resource(
        &cmd,
        staged_opt.as_ref(),
        target.effective_url,
        target.effective_referrer,
        creds.is_some(),
    );
    let expected_hash = cmd.expected_hash.or_else(|| {
        staged_opt
            .as_ref()
            .and_then(|s| s.info.server_checksum.clone())
    });
    // Release staged space guard right before handing off to engine so ledger never double-counts.
    let preopened = staged_opt.map(|mut s| {
        drop(s.space_guard.take());
        (s.info, s.stream)
    });
    CommitDownloadPlan {
        id,
        resource,
        save_dir: target.save_dir,
        file_name: target.file_name,
        category_id: target.category_id,
        queue_id: cmd.queue_id.unwrap_or_else(QueueId::main_queue),
        priority: cmd.priority,
        expected_hash,
        creds,
        auto_start: cmd.auto_start,
        preopened,
    }
}

fn resolve_add_url_and_origin(
    cmd: &AddDownloadCommand,
    staged_opt: Option<&StagedProbeEntry>,
) -> AppResult<(OriginKey, String, Option<String>)> {
    if let Some(st) = staged_opt {
        let _ = FilenameSanitizer::validate_download_url(&st.url)?;
        let referrer = cmd.referrer.clone().or_else(|| st.referrer.clone());
        return Ok((st.initial_origin.clone(), st.url.clone(), referrer));
    }
    let _ = FilenameSanitizer::validate_download_url(&cmd.url)?;
    let initial_canonical = CanonicalUrl::parse_download(&cmd.url, true)?;
    let initial_origin = initial_canonical.origin_key().clone();
    // C1-083: Run UrlCanonicalizer on direct adds while pinning secrets to initial_origin (C1-079).
    let canonical = UrlCanonicalizer::canonicalize_url(&initial_canonical);
    let referrer = cmd.referrer.clone().or_else(|| {
        canonical
            .transformed
            .then(|| canonical.original_url.clone())
    });
    Ok((initial_origin, canonical.resolved_url, referrer))
}

fn resolve_add_raw_filename(
    cmd: &AddDownloadCommand,
    staged_opt: Option<&StagedProbeEntry>,
    effective_url: &str,
) -> String {
    // C1-083: Preserve staged browser suggested_file_name before Content-Disposition / URL basename.
    cmd.file_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| staged_opt.map(|s| s.suggested_file_name.clone()))
        .or_else(|| staged_opt.and_then(|s| s.info.suggested_filename.clone()))
        .or_else(|| basename_from_url(effective_url))
        .unwrap_or_else(|| DEFAULT_FALLBACK_FILENAME.to_owned())
}

fn build_add_credentials(
    cmd: &AddDownloadCommand,
    staged_opt: Option<&StagedProbeEntry>,
    initial_origin: OriginKey,
) -> Option<OriginPinnedCredentials> {
    let cookies = cmd
        .cookies
        .clone()
        .or_else(|| staged_opt.and_then(|s| s.creds.as_ref()?.cookies().cloned()));
    let authorization = cmd
        .authorization
        .clone()
        .or_else(|| staged_opt.and_then(|s| s.creds.as_ref()?.authorization().cloned()));
    OriginPinnedCredentials::with_verified_origin(initial_origin, cookies, authorization)
}

fn build_add_resource(
    cmd: &AddDownloadCommand,
    staged_opt: Option<&StagedProbeEntry>,
    effective_url: String,
    effective_referrer: Option<String>,
    has_secrets: bool,
) -> Resource {
    let mut resource = Resource::new(effective_url);
    resource.referrer = effective_referrer;
    resource.top_level_site = staged_opt.and_then(|s| s.top_level_site.clone());
    resource.user_agent = cmd
        .user_agent
        .clone()
        .or_else(|| staged_opt.and_then(|s| s.user_agent.clone()));
    resource.headers = if cmd.headers.is_empty() {
        staged_opt.map_or_else(BTreeMap::new, |s| s.headers.clone())
    } else {
        cmd.headers.clone()
    };
    resource.has_secret_credentials = has_secrets;
    if let Some(st) = staged_opt {
        resource.final_url = Some(st.info.final_url.clone());
        resource.mime_type.clone_from(&st.info.mime_type);
        resource.validators.clone_from(&st.info.validators);
    }
    resource
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn minimal_add_cmd(url: &str) -> AddDownloadCommand {
        AddDownloadCommand {
            staged_id: None,
            url: url.to_owned(),
            referrer: None,
            user_agent: None,
            headers: BTreeMap::new(),
            cookies: None,
            authorization: None,
            file_name: None,
            save_dir: None,
            category_id: None,
            queue_id: None,
            priority: Priority::Normal,
            expected_hash: None,
            auto_start: false,
            overwrite_existing: false,
        }
    }

    #[test]
    fn resolve_add_url_pins_initial_origin_and_canonicalizes_direct_adds() {
        let cmd = minimal_add_cmd("https://github.com/org/repo/blob/main/release.zip");
        let (origin, effective, referrer) = resolve_add_url_and_origin(&cmd, None).unwrap();
        assert_eq!(origin.as_str(), "https://github.com:443");
        assert!(effective.contains("raw.githubusercontent.com"));
        assert_eq!(
            referrer.as_deref(),
            Some("https://github.com/org/repo/blob/main/release.zip")
        );

        let fallback = resolve_add_raw_filename(
            &minimal_add_cmd("https://example.com/"),
            None,
            "https://example.com/",
        );
        assert_eq!(fallback, DEFAULT_FALLBACK_FILENAME);
    }
}
