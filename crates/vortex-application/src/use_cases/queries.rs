//! Indexed CQRS read queries, pooled `nucleo-matcher` fuzzy search, `O(1)` live telemetry
//! projection (`HashMap<DownloadId, ProgressSnapshotDto>`), and diagnostics (`C1-082`, `C1-085`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex as SyncMutex, PoisonError};

use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as NucleoConfig, Matcher, Utf32Str};
use vortex_domain::{CategoryId, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::dto::{
    DiagnosticBundleReportDto, DownloadDetailsDto, DownloadSummaryDto, DuplicateMatchDto,
    HealthStatusDto, LogEntryDto, ProgressSnapshotDto,
};
use crate::ports::DownloadListFilter;
use crate::use_cases::{
    ApplicationService, DownloadFilterDto, MAX_MATCHER_POOL, normalize_url_key, run_blocking_io,
};

struct PooledMatcherGuard<'a> {
    pool: &'a SyncMutex<Vec<Matcher>>,
    matcher: Option<Matcher>,
}

impl<'a> PooledMatcherGuard<'a> {
    fn acquire(pool: &'a SyncMutex<Vec<Matcher>>) -> Self {
        let matcher = pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| Matcher::new(NucleoConfig::DEFAULT.match_paths()));
        Self {
            pool,
            matcher: Some(matcher),
        }
    }

    fn as_mut(&mut self) -> Option<&mut Matcher> {
        self.matcher.as_mut()
    }
}

impl Drop for PooledMatcherGuard<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.matcher.take() {
            let mut guard = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.len() < MAX_MATCHER_POOL {
                guard.push(m);
            }
        }
    }
}

impl ApplicationService {
    /// Lists downloads via indexed repository queries, overlaying `O(1)` live `EngineControlPort`
    /// snapshots and excluding items staged in the `6s` Undo Trash Buffer (`C1-080`, `C1-085`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if repository query fails.
    pub async fn list_downloads(
        &self,
        filter: Option<DownloadFilterDto>,
        trace_id: TraceId,
    ) -> AppResult<Vec<DownloadSummaryDto>> {
        let _ = self.purge_expired_deletions(trace_id).await;
        let pending_deletes = self.pending_deletion_ids().await;
        let live_snaps = self.live_snapshot_map().await;

        let repo_filter = DownloadListFilter {
            state_slug: filter.as_ref().and_then(|f| f.state_slug.clone()),
            category_id: filter.as_ref().and_then(|f| f.category_id.clone()),
            queue_id: filter.as_ref().and_then(|f| f.queue_id.clone()),
            limit: None,
            offset: None,
        };
        let mut rows = self
            .download_repo
            .list_filtered_page(&repo_filter, trace_id)
            .await?;

        // Include any active download whose live state matches `filter.state_slug` before DB flush.
        if let Some(target_state) = filter.as_ref().and_then(|f| f.state_slug.as_deref()) {
            let mut seen: HashSet<DownloadId> =
                rows.iter().map(vortex_domain::Download::id).collect();
            for (&live_id, snap) in &live_snaps {
                if snap.state_slug == target_state
                    && !pending_deletes.contains(&live_id)
                    && seen.insert(live_id)
                    && let Some(dl) = self.download_repo.find(live_id, trace_id).await?
                {
                    rows.push(dl);
                }
            }
        }

        let mut out = Vec::with_capacity(rows.len());
        for dl in &rows {
            if pending_deletes.contains(&dl.id()) {
                continue;
            }
            let mut dto = DownloadSummaryDto::from_domain(dl);
            if let Some(snap) = live_snaps.get(&dl.id()) {
                overlay_summary_snapshot(&mut dto, snap);
            }
            if matches_filter(&dto, filter.as_ref()) {
                out.push(dto);
            }
        }
        Ok(out)
    }

    /// Retrieves full [`DownloadDetailsDto`] using `O(1)` live snapshot lookup (`C1-085`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `id` is not found or is pending deletion.
    pub async fn get_download_details(
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<DownloadDetailsDto> {
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        }
        let Some(dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        let mut details = DownloadDetailsDto::from_domain(&dl);
        let live_snaps = self.live_snapshot_map().await;
        if let Some(snap) = live_snaps.get(&id) {
            overlay_summary_snapshot(&mut details.summary, snap);
            details.bins.clone_from(&snap.bins);
        }
        Ok(details)
    }

    /// SIMD-accelerated fuzzy search across `file_name` and `display_url` using a pooled
    /// `nucleo_matcher::Matcher` (capped at `4` reusable instances — `C1-085`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if listing downloads fails.
    pub async fn search_downloads(
        &self,
        query: &str,
        trace_id: TraceId,
    ) -> AppResult<Vec<DownloadSummaryDto>> {
        let all = self.list_downloads(None, trace_id).await?;
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(all);
        }

        let mut pooled = PooledMatcherGuard::acquire(&self.matcher_pool);
        let Some(matcher) = pooled.as_mut() else {
            return Ok(all);
        };
        let pattern = Pattern::parse(trimmed, CaseMatching::Ignore, Normalization::Smart);
        let mut utf32_buf = Vec::new();
        let mut scored: Vec<(u32, DownloadSummaryDto)> = Vec::new();

        for item in all {
            let file_score = pattern.score(Utf32Str::new(&item.file_name, &mut utf32_buf), matcher);
            utf32_buf.clear();
            let url_score =
                pattern.score(Utf32Str::new(&item.display_url, &mut utf32_buf), matcher);
            utf32_buf.clear();

            if let Some(best) = file_score.map(|s| s.saturating_mul(2)).max(url_score) {
                scored.push((best, item));
            }
        }
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        Ok(scored.into_iter().map(|(_, dto)| dto).collect())
    }

    /// Checks whether `url` or `file_name` duplicates an existing non-deleted download via indexed
    /// repository lookup (`C1-085`) and `spawn_blocking` disk existence check (`C1-082`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if reading repository fails.
    pub async fn check_duplicate(
        &self,
        url: &str,
        file_name: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<Option<DuplicateMatchDto>> {
        let target_key = normalize_url_key(url);
        let Some(matched) = self
            .download_repo
            .find_active_or_completed_by_normalized_url(&target_key, file_name, trace_id)
            .await?
        else {
            return Ok(None);
        };
        if self.is_pending_deletion(matched.id()).await {
            return Ok(None);
        }

        let final_path = matched.final_path();
        let file_exists_on_disk =
            run_blocking_io(trace_id, move || Ok(final_path.exists())).await?;
        Ok(Some(DuplicateMatchDto {
            existing_id: matched.id().to_string(),
            file_name: matched.file_name().to_owned(),
            save_dir: matched.save_dir().display().to_string(),
            state_slug: matched.state().as_slug().to_owned(),
            file_exists_on_disk,
        }))
    }

    /// Runs the system-wide Self-Health Check (`P1-T21` & `P1-T23`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if diagnostics fail.
    pub async fn get_health_status(&self, trace_id: TraceId) -> AppResult<HealthStatusDto> {
        self.diagnostics.check_health(trace_id).await
    }

    /// Builds a preview manifest of the sanitized `.zip` diagnostic bundle (`P1-T21` & `P1-T23`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if preview generation fails.
    pub async fn get_diagnostic_summary(
        &self,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        self.diagnostics.preview_bundle(trace_id).await
    }

    /// Exports the sanitized `.zip` diagnostic bundle to `dest_zip_path` (`P1-T23` & `P1-T34`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if bundle writing fails.
    pub async fn export_diagnostic_bundle(
        &self,
        dest_zip_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<DiagnosticBundleReportDto> {
        self.diagnostics
            .export_bundle(dest_zip_path, trace_id)
            .await
    }

    /// Returns recent redacted `FlightRecorder` log lines (`P1-T34`).
    #[must_use]
    pub fn recent_logs(&self, limit: usize) -> Vec<LogEntryDto> {
        self.diagnostics.recent_logs(limit)
    }

    /// Toggles 30-minute live `DEBUG` diagnostic mode (`P1-T34`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if filter reload fails.
    pub fn set_debug_mode(&self, enabled: bool, trace_id: TraceId) -> AppResult<bool> {
        self.diagnostics.set_debug_mode(enabled, trace_id)
    }

    pub(crate) async fn resolve_category_dir(
        &self,
        category_id: &CategoryId,
        trace_id: TraceId,
    ) -> PathBuf {
        if let Ok(Some(rec)) = self.category_repo.find(category_id, trace_id).await
            && !rec.folder.as_os_str().is_empty()
        {
            return rec.folder;
        }
        let base = &self.config_port.current().default_download_dir;
        let sub = match category_id.as_str() {
            CategoryId::VIDEO => "Video",
            CategoryId::AUDIO => "Music",
            CategoryId::COMPRESSED => "Compressed",
            CategoryId::PROGRAMS => "Programs",
            CategoryId::DOCUMENTS => "Documents",
            CategoryId::IMAGES => "Images",
            _ => "",
        };
        if sub.is_empty() {
            base.clone()
        } else {
            base.join(sub)
        }
    }

    async fn live_snapshot_map(&self) -> HashMap<DownloadId, ProgressSnapshotDto> {
        let snaps = self.engine.active_snapshots().await;
        let mut map = HashMap::with_capacity(snaps.len());
        for snap in snaps {
            if let Ok(id) = DownloadId::parse(&snap.download_id) {
                map.insert(id, snap);
            }
        }
        map
    }
}

fn overlay_summary_snapshot(dto: &mut DownloadSummaryDto, snap: &ProgressSnapshotDto) {
    dto.downloaded_bytes = snap.downloaded_bytes;
    dto.total_size = snap.total_size.or(dto.total_size);
    dto.speed_bps = snap.speed_fast_bps;
    dto.eta_secs = snap.eta_secs;
    dto.active_workers = snap.active_workers;
    dto.state_slug.clone_from(&snap.state_slug);
}

fn matches_filter(dto: &DownloadSummaryDto, filter: Option<&DownloadFilterDto>) -> bool {
    let Some(f) = filter else {
        return true;
    };
    if let Some(st) = &f.state_slug
        && &dto.state_slug != st
    {
        return false;
    }
    if let Some(cat) = &f.category_id
        && dto.category_id.as_str() != cat
    {
        return false;
    }
    if let Some(q) = &f.queue_id
        && dto.queue_id.as_str() != q
    {
        return false;
    }
    true
}
