//! Per-protocol media download dispatch (`HLS`/`DASH`, `yt-dlp`, direct) for [`VortexMediaEngineAdapter`].

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaSourceKind,
};
use vortex_domain::{CategoryId, DownloadId, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{MediaAuthContext, QualityProfileKind, ResolvedMedia, ResolvedVideo};
use crate::orchestrator::{MediaDownloadOrchestrator, MediaDownloadRequest, MediaDownloadResult};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::supervisor_bridge::SupervisedMediaJobSpec;
use crate::toolchain::{InstalledToolchains, RequiredTool};
use crate::ytdlp::ResolveMode;

use super::VortexMediaEngineAdapter;
use super::cache::{CachedCatalog, InspectionCache, InspectionCacheKey};
use super::mapping::{
    select_stream_profile, select_video_profile, title_from_url, validate_direct_media_ext,
};
use super::subtitles::{
    build_direct_quality_profile, predict_target_path, resolve_sanitized_title,
    select_stream_subtitles, select_video_subtitles, unused_toolchains_placeholder,
};

impl VortexMediaEngineAdapter {
    pub(super) async fn dispatch_stream_job(
        &self,
        kind: MediaSourceKind,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token().child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::FfmpegOnly, &cancel, trace_id)
            .await?;
        let cache_key =
            self.inspection_cache()
                .make_key(&cmd.media_url, &auth, kind, cmd.is_playlist);
        let manifest = self
            .load_or_fetch_stream_manifest(&cmd.media_url, &cache_key, &auth, &cancel, trace_id)
            .await?;

        let profile =
            select_stream_profile(&manifest.profiles, &cmd.format_id).ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::ResNotFound,
                    trace_id,
                    format!("Requested stream format `{}` was not found", cmd.format_id),
                )
            })?;
        let selected_subtitles = select_stream_subtitles(&manifest.subtitles, &cmd.subtitle_langs);
        let title =
            resolve_sanitized_title(cmd.title.as_deref(), || manifest.sanitized_title.clone());
        let target_path = predict_target_path(&cmd.save_dir, &title, &profile.container_ext);
        let confirmed_format = profile.id.clone();
        let category_id = if profile.video.is_none() && profile.audio.is_some() {
            CategoryId::audio()
        } else {
            CategoryId::video()
        };
        let spec = build_supervised_spec(
            &cmd.media_url,
            &auth,
            format!("{title}.{}", profile.container_ext),
            cmd.save_dir,
            category_id,
            profile.estimated_size_bytes,
            "HLS/DASH",
        );

        let orch = Arc::clone(&self.orchestrator);
        let cache = Arc::clone(&self.cache);
        let job_title = title.clone();
        let job_id = self
            .supervisor
            .submit_job(spec, trace_id, move |staging_dir, job_cancel| async move {
                let mut req = StreamDownloadRequest::new(job_title, profile, staging_dir);
                req.selected_subtitles = selected_subtitles;
                req.auth = auth;
                let res = orch
                    .download_stream_profile(&toolchains, req, &job_cancel, trace_id)
                    .await;
                if let Err(ref err) = res
                    && is_auth_or_expiry_error(err.code())
                {
                    cache.remove(&cache_key);
                }
                res
            })
            .await?;

        Ok(MediaDownloadDispatchAckDto {
            job_id: job_id.to_string(),
            accepted: true,
            format_id: confirmed_format,
            title,
            target_path,
        })
    }

    async fn load_or_fetch_stream_manifest(
        &self,
        media_url: &str,
        cache_key: &InspectionCacheKey,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedStreamManifest> {
        if let Some(cached) = self.cache.get_stream(cache_key) {
            return Ok(cached);
        }
        let fetched = self
            .orchestrator
            .inspect_stream_manifest(media_url, auth, cancel, trace_id)
            .await?;
        self.cache
            .insert(cache_key.clone(), CachedCatalog::Stream(fetched.clone()));
        Ok(fetched)
    }

    pub(super) async fn dispatch_ytdlp_job(
        &self,
        kind: MediaSourceKind,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token().child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::Both, &cancel, trace_id)
            .await?;
        let cache_key =
            self.inspection_cache()
                .make_key(&cmd.media_url, &auth, kind, cmd.is_playlist);
        let video = self
            .resolve_or_load_cached_video(
                &toolchains,
                &cmd.media_url,
                &cache_key,
                &auth,
                &cancel,
                trace_id,
            )
            .await?;
        let profile = select_video_profile(&video.profiles, &cmd.format_id).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Requested media format `{}` was not found", cmd.format_id),
            )
        })?;
        let selected_subtitles = select_video_subtitles(&video.subtitles, &cmd.subtitle_langs);
        let title = resolve_sanitized_title(cmd.title.as_deref(), || video.sanitized_title.clone());
        let target_path = predict_target_path(&cmd.save_dir, &title, &profile.container_ext);
        let confirmed_format = profile.id.clone();
        let spec = build_supervised_spec(
            &cmd.media_url,
            &auth,
            format!("{title}.{}", profile.container_ext),
            cmd.save_dir,
            category_for_profile(profile.kind),
            profile.total_size_bytes,
            "hybrid media",
        );
        let req_template = MediaDownloadRequest {
            video_title: title.clone(),
            profile,
            selected_subtitles,
            chapters: video.chapters,
            save_dir: std::path::PathBuf::new(),
            output_filename: None,
            auth,
        };
        let job_id = self
            .submit_ytdlp_profile_job(spec, cache_key, toolchains, req_template, trace_id)
            .await?;

        Ok(MediaDownloadDispatchAckDto {
            job_id: job_id.to_string(),
            accepted: true,
            format_id: confirmed_format,
            title,
            target_path,
        })
    }

    async fn submit_ytdlp_profile_job(
        &self,
        spec: SupervisedMediaJobSpec,
        cache_key: InspectionCacheKey,
        toolchains: InstalledToolchains,
        mut req: MediaDownloadRequest,
        trace_id: TraceId,
    ) -> AppResult<DownloadId> {
        let orch = Arc::clone(&self.orchestrator);
        let cache = Arc::clone(&self.cache);
        self.supervisor
            .submit_job(spec, trace_id, move |staging_dir, job_cancel| async move {
                req.save_dir = staging_dir;
                run_profile_with_cache_evict(
                    orch, cache, cache_key, toolchains, req, job_cancel, trace_id,
                )
                .await
            })
            .await
    }

    async fn resolve_or_load_cached_video(
        &self,
        toolchains: &InstalledToolchains,
        media_url: &str,
        cache_key: &InspectionCacheKey,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedVideo> {
        if let Some(cached) = self.cache.get_video(cache_key) {
            return Ok(cached);
        }
        match self
            .orchestrator
            .resolve_url(
                toolchains,
                media_url,
                ResolveMode::SingleVideo,
                auth,
                cancel,
                trace_id,
            )
            .await?
        {
            ResolvedMedia::Video(v) => {
                self.cache
                    .insert(cache_key.clone(), CachedCatalog::Video(v.clone()));
                Ok(*v)
            }
            ResolvedMedia::Playlist(_) => Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Select an individual video entry from the playlist to dispatch download",
            )),
        }
    }

    pub(super) async fn dispatch_direct_job(
        &self,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let ext = validate_direct_media_ext(&cmd.media_url, trace_id)?;
        let title =
            resolve_sanitized_title(cmd.title.as_deref(), || title_from_url(&cmd.media_url));
        let profile = build_direct_quality_profile(&cmd.media_url, &ext);
        let target_path = predict_target_path(&cmd.save_dir, &title, &ext);
        let spec = build_supervised_spec(
            &cmd.media_url,
            &auth,
            format!("{title}.{ext}"),
            cmd.save_dir,
            category_for_profile(profile.kind),
            None,
            "direct media stream",
        );

        let orch = Arc::clone(&self.orchestrator);
        let job_title = title.clone();
        let job_id = self
            .supervisor
            .submit_job(spec, trace_id, move |staging_dir, job_cancel| async move {
                let req = MediaDownloadRequest {
                    video_title: job_title,
                    profile,
                    selected_subtitles: Vec::new(),
                    chapters: Vec::new(),
                    save_dir: staging_dir,
                    output_filename: None,
                    auth,
                };
                orch.download_profile(&unused_toolchains_placeholder(), req, &job_cancel, trace_id)
                    .await
            })
            .await?;

        Ok(MediaDownloadDispatchAckDto {
            job_id: job_id.to_string(),
            accepted: true,
            format_id: "direct".to_owned(),
            title,
            target_path,
        })
    }
}

fn build_supervised_spec(
    media_url: &str,
    auth: &MediaAuthContext,
    file_name: String,
    save_dir: std::path::PathBuf,
    category_id: CategoryId,
    estimated_total_bytes: Option<u64>,
    label: &'static str,
) -> SupervisedMediaJobSpec {
    SupervisedMediaJobSpec {
        media_url: media_url.to_owned(),
        referrer: auth.referrer.clone(),
        top_level_site: auth.top_level_site.clone(),
        user_agent: auth.user_agent.clone(),
        has_secrets: auth.cookies.is_some() || auth.netscape_cookies.is_some(),
        file_name,
        save_dir,
        category_id,
        queue_id: QueueId::main_queue(),
        estimated_total_bytes,
        label,
    }
}

async fn run_profile_with_cache_evict(
    orch: Arc<MediaDownloadOrchestrator>,
    cache: Arc<InspectionCache>,
    cache_key: InspectionCacheKey,
    toolchains: InstalledToolchains,
    req: MediaDownloadRequest,
    job_cancel: CancellationToken,
    trace_id: TraceId,
) -> AppResult<MediaDownloadResult> {
    let res = orch
        .download_profile(&toolchains, req, &job_cancel, trace_id)
        .await;
    if let Err(ref err) = res
        && is_auth_or_expiry_error(err.code())
    {
        cache.remove(&cache_key);
    }
    res
}

fn category_for_profile(kind: QualityProfileKind) -> CategoryId {
    if kind == QualityProfileKind::AudioOnly {
        CategoryId::audio()
    } else {
        CategoryId::video()
    }
}

const fn is_auth_or_expiry_error(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::ResLinkExpired | ErrorCode::AuthRequired)
}
