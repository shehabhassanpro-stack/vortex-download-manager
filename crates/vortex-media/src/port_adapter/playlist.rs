//! Bounded playlist batch dispatch with non-colliding filename generation and first-class
//! [`crate::MediaJobSupervisor`] tracking (`C3-038`, `W3-R3-15`).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, MediaBatchDispatchRequestDto, MediaDownloadDispatchAckDto, MediaSourceKind,
};
use vortex_domain::{CanonicalUrl, CategoryId, FilenameSanitizer, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{MediaAuthContext, PlaylistEntry, ResolvedMedia, ResolvedPlaylist};
use crate::orchestrator::{MediaDownloadOrchestrator, MediaDownloadRequest, MediaDownloadResult};
use crate::supervisor_bridge::SupervisedMediaJobSpec;
use crate::toolchain::{InstalledToolchains, RequiredTool};
use crate::ytdlp::ResolveMode;

use super::VortexMediaEngineAdapter;
use super::cache::CachedCatalog;
use super::mapping::select_video_profile;
use super::subtitles::{predict_target_path, select_video_subtitles};

/// Hard maximum playlist items accepted in a single batch dispatch (`TH-14` / `C3-038`).
pub const MAX_PLAYLIST_BATCH_ITEMS: usize = 500;

impl VortexMediaEngineAdapter {
    /// Validates `selected_indices` (`1..=500`), resolves non-colliding sanitized titles,
    /// persists a first-class [`vortex_domain::Download`] aggregate per selected entry, and
    /// enqueues them through [`crate::MediaJobSupervisor`] (`C3-038`, `W3-R3-15`).
    ///
    /// # Errors
    /// - `VTX-SEC-001`: invalid URL, empty or `> 500` batch selection, out-of-range index, or unsafe `save_dir`.
    /// - `VTX-SEC-002`: DRM-protected playlist entry.
    pub async fn dispatch_media_playlist_batch(
        &self,
        req: MediaBatchDispatchRequestDto,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<Vec<MediaDownloadDispatchAckDto>> {
        let canonical = CanonicalUrl::parse_http(&req.source_url)?;
        validate_batch_indices(&req.selected_indices, trace_id)?;
        let save_dir = resolve_batch_save_dir(req.save_dir.as_deref(), trace_id)?;

        let cancel = self.shutdown_token().child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::Both, &cancel, trace_id)
            .await?;
        let playlist = self
            .load_or_resolve_playlist(&toolchains, canonical.as_str(), &auth, &cancel, trace_id)
            .await?;

        let selected = select_playlist_entries(&playlist.entries, &req.selected_indices, trace_id)?;
        let format_id = req.format_choice.to_format_id();
        let category_id = if req.format_choice.is_audio_only() {
            CategoryId::audio()
        } else {
            CategoryId::video()
        };
        let queue_id = req
            .queue_id
            .as_deref()
            .filter(|q| !q.trim().is_empty())
            .map(QueueId::new)
            .transpose()?
            .unwrap_or_else(QueueId::main_queue);

        let batch_ctx = PlaylistItemDispatchCtx {
            toolchains: &toolchains,
            save_dir: &save_dir,
            format_id: &format_id,
            is_audio_only: req.format_choice.is_audio_only(),
            subtitle_langs: &req.subtitle_languages,
            category_id: &category_id,
            queue_id: &queue_id,
            auth: &auth,
            trace_id,
        };
        let mut used_stems = HashSet::with_capacity(selected.len());
        let mut acks = Vec::with_capacity(selected.len());
        for entry in selected {
            let unique_title = allocate_unique_title(&entry.sanitized_title, &mut used_stems);
            acks.push(
                self.dispatch_single_playlist_entry(entry, unique_title, &batch_ctx)
                    .await?,
            );
        }

        Ok(acks)
    }

    async fn dispatch_single_playlist_entry(
        &self,
        entry: &PlaylistEntry,
        unique_title: String,
        ctx: &PlaylistItemDispatchCtx<'_>,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let ext_hint = if ctx.is_audio_only { "opus" } else { "mp4" };
        let target_path = predict_target_path(ctx.save_dir, &unique_title, ext_hint);
        let spec = SupervisedMediaJobSpec {
            media_url: entry.url.clone(),
            referrer: ctx.auth.referrer.clone(),
            top_level_site: ctx.auth.top_level_site.clone(),
            user_agent: ctx.auth.user_agent.clone(),
            has_secrets: ctx.auth.cookies.is_some() || ctx.auth.netscape_cookies.is_some(),
            file_name: format!("{unique_title}.{ext_hint}"),
            save_dir: ctx.save_dir.to_path_buf(),
            category_id: ctx.category_id.clone(),
            queue_id: ctx.queue_id.clone(),
            estimated_total_bytes: None,
            label: "playlist item",
        };
        let job = PlaylistEntryRunJob {
            orch: Arc::clone(self.orchestrator()),
            toolchains: ctx.toolchains.clone(),
            entry_url: entry.url.clone(),
            entry_title: unique_title.clone(),
            format_id: ctx.format_id.to_owned(),
            sub_langs: ctx.subtitle_langs.to_vec(),
            auth: ctx.auth.clone(),
            trace_id: ctx.trace_id,
        };

        let job_id =
            self.supervisor()
                .submit_job(
                    spec,
                    ctx.trace_id,
                    move |staging_dir, job_cancel| async move {
                        job.execute(staging_dir, job_cancel).await
                    },
                )
                .await?;

        Ok(MediaDownloadDispatchAckDto {
            job_id: job_id.to_string(),
            accepted: true,
            format_id: ctx.format_id.to_owned(),
            title: unique_title,
            target_path,
        })
    }

    async fn load_or_resolve_playlist(
        &self,
        toolchains: &InstalledToolchains,
        source_url: &str,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedPlaylist> {
        let key =
            self.inspection_cache()
                .make_key(source_url, auth, MediaSourceKind::Playlist, true);
        if let Some(cached) = self.inspection_cache().get_playlist(&key) {
            return Ok(cached);
        }
        let resolved = self
            .orchestrator()
            .resolve_url(
                toolchains,
                source_url,
                ResolveMode::Playlist,
                auth,
                cancel,
                trace_id,
            )
            .await?;
        match resolved {
            ResolvedMedia::Playlist(pl) => {
                self.inspection_cache()
                    .insert(key, CachedCatalog::Playlist(pl.clone()));
                Ok(*pl)
            }
            ResolvedMedia::Video(_) => Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Expected playlist metadata for batch playlist dispatch",
            )),
        }
    }
}

fn validate_batch_indices(indices: &[u32], trace_id: TraceId) -> AppResult<()> {
    if indices.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Playlist batch dispatch requires at least one selected index",
        ));
    }
    if indices.len() > MAX_PLAYLIST_BATCH_ITEMS {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Playlist batch size ({}) exceeds maximum {MAX_PLAYLIST_BATCH_ITEMS} items (TH-14)",
                indices.len()
            ),
        ));
    }
    Ok(())
}

fn resolve_batch_save_dir(raw: Option<&str>, trace_id: TraceId) -> AppResult<PathBuf> {
    let raw_str = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Playlist batch dispatch requires a non-empty local save_dir",
            )
        })?;
    if raw_str.starts_with(r"\\") || raw_str.starts_with("//") {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Playlist batch save_dir forbids UNC/network paths (TH-03)",
        ));
    }
    let path = PathBuf::from(raw_str);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Playlist batch save_dir forbids parent traversal (`..`)",
        ));
    }
    Ok(path)
}

fn select_playlist_entries<'a>(
    entries: &'a [PlaylistEntry],
    indices: &[u32],
    trace_id: TraceId,
) -> AppResult<Vec<&'a PlaylistEntry>> {
    let zero_based = indices.contains(&0);
    let mut seen = HashSet::with_capacity(indices.len());
    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        if !seen.insert(idx) {
            continue;
        }
        let pos = if zero_based {
            usize::try_from(idx).ok()
        } else {
            usize::try_from(idx).ok().and_then(|v| v.checked_sub(1))
        };
        let entry = pos.and_then(|p| entries.get(p)).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Playlist index {idx} out of bounds for {}-entry playlist",
                    entries.len()
                ),
            )
        })?;
        out.push(entry);
    }
    Ok(out)
}

fn allocate_unique_title(sanitized_base: &str, used_lower: &mut HashSet<String>) -> String {
    let base = FilenameSanitizer::sanitize_untrusted(sanitized_base);
    if used_lower.insert(base.to_ascii_lowercase()) {
        return base;
    }
    for n in 1..=1000_u32 {
        let candidate = format!("{base} ({n})");
        if used_lower.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
    let fallback = format!("{base}_{}", vortex_domain::DownloadId::new());
    used_lower.insert(fallback.to_ascii_lowercase());
    fallback
}

struct PlaylistItemDispatchCtx<'a> {
    toolchains: &'a InstalledToolchains,
    save_dir: &'a std::path::Path,
    format_id: &'a str,
    is_audio_only: bool,
    subtitle_langs: &'a [String],
    category_id: &'a CategoryId,
    queue_id: &'a QueueId,
    auth: &'a MediaAuthContext,
    trace_id: TraceId,
}

struct PlaylistEntryRunJob {
    orch: Arc<MediaDownloadOrchestrator>,
    toolchains: InstalledToolchains,
    entry_url: String,
    entry_title: String,
    format_id: String,
    sub_langs: Vec<String>,
    auth: MediaAuthContext,
    trace_id: TraceId,
}

impl PlaylistEntryRunJob {
    async fn execute(
        self,
        staging_dir: PathBuf,
        job_cancel: CancellationToken,
    ) -> AppResult<MediaDownloadResult> {
        let resolved = self
            .orch
            .resolve_url(
                &self.toolchains,
                &self.entry_url,
                ResolveMode::SingleVideo,
                &self.auth,
                &job_cancel,
                self.trace_id,
            )
            .await?;
        let ResolvedMedia::Video(video) = resolved else {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                self.trace_id,
                "Expected single video when resolving playlist entry",
            ));
        };
        let profile = select_video_profile(&video.profiles, &self.format_id).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::ResNotFound,
                self.trace_id,
                format!(
                    "Requested format `{}` not found for playlist item",
                    self.format_id
                ),
            )
        })?;
        let selected_subtitles = select_video_subtitles(&video.subtitles, &self.sub_langs);
        let dl_req = MediaDownloadRequest {
            video_title: self.entry_title,
            profile,
            selected_subtitles,
            chapters: video.chapters,
            save_dir: staging_dir,
            output_filename: None,
            auth: self.auth,
        };
        self.orch
            .download_profile(&self.toolchains, dl_req, &job_cancel, self.trace_id)
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn batch_helpers_enforce_bounds_unc_rejection_and_unique_titles() {
        let trace = TraceId::new();
        assert_eq!(
            validate_batch_indices(&[], trace).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            resolve_batch_save_dir(Some(r"\\server\share"), trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            resolve_batch_save_dir(Some("../escape"), trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut used = HashSet::new();
        assert_eq!(allocate_unique_title("Track", &mut used), "Track");
        assert_eq!(allocate_unique_title("track", &mut used), "track (1)");
        assert_eq!(allocate_unique_title("Track", &mut used), "Track (2)");
    }
}
