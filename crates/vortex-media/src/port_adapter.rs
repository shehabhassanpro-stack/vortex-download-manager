//! Hexagonal Level 3 Adapter implementing [`vortex_application::MediaEnginePort`]
//! (`P2-T09`, `C3-029`, `C3-034`, `C3-036`, `C3-037`, `C3-038`).
//!
//! Bridges `vortex-application` / `vortex-ipc` `media.*` RPC calls directly to
//! [`MediaDownloadOrchestrator`] under first-class [`MediaJobSupervisor`] governance and an
//! auth-partitioned `O(1)` LRU [`InspectionCache`] (`<= 16` entries, `10m` TTL, zero raw secrets).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaEnginePort,
    MediaInspectCommand, MediaInspectResultDto, MediaSourceKind,
};
use vortex_domain::{CanonicalUrl, CategoryId, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::SecretString;

use crate::cookies::purge_orphaned_cookie_files;
use crate::inspection_cache::{CachedCatalog, InspectionCache, InspectionCacheKey};
use crate::models::{MediaAuthContext, QualityProfileKind, ResolvedMedia, ResolvedVideo};
use crate::orchestrator::{MediaDownloadOrchestrator, MediaDownloadRequest};
use crate::port_mapping::{
    build_direct_quality_profile, classify_source_kind, inspect_direct_stream, predict_target_path,
    resolve_sanitized_title, resolved_playlist_to_dto, resolved_video_to_dto,
    select_stream_profile, select_stream_subtitles, select_video_profile, select_video_subtitles,
    stream_manifest_to_dto, title_from_url, unused_toolchains_placeholder,
    validate_direct_media_ext, validate_optional_http_url,
};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::supervisor_bridge::{MediaJobSupervisor, SupervisedMediaJobSpec};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp::ResolveMode;

/// Level 3 [`MediaEnginePort`] adapter wrapping [`MediaDownloadOrchestrator`],
/// [`MediaToolchainManager`], and [`MediaJobSupervisor`].
pub struct VortexMediaEngineAdapter {
    toolchain_manager: Arc<MediaToolchainManager>,
    orchestrator: Arc<MediaDownloadOrchestrator>,
    supervisor: Arc<MediaJobSupervisor>,
    shutdown_token: CancellationToken,
    allow_private_redirect: bool,
    installed_toolchains_override: Option<InstalledToolchains>,
    cache: Arc<InspectionCache>,
}

impl std::fmt::Debug for VortexMediaEngineAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VortexMediaEngineAdapter")
            .field("allow_private_redirect", &self.allow_private_redirect)
            .field("supervisor", &self.supervisor)
            .finish_non_exhaustive()
    }
}

impl VortexMediaEngineAdapter {
    /// Creates a new [`VortexMediaEngineAdapter`] backed by `toolchain_manager` and `orchestrator`,
    /// bounded by a default [`MediaJobSupervisor`] (`MAX_CONCURRENT_MEDIA_JOBS = 4`) and purging
    /// any crash-orphaned ephemeral cookie files on startup (`C3-034`, `C3-036`).
    #[must_use]
    pub fn new(
        toolchain_manager: Arc<MediaToolchainManager>,
        orchestrator: Arc<MediaDownloadOrchestrator>,
        shutdown_token: CancellationToken,
        allow_private_redirect: bool,
    ) -> Self {
        let _ = purge_orphaned_cookie_files(
            &toolchain_manager.config().toolchains_root,
            toolchain_manager.platform(),
            TraceId::new(),
        );
        let supervisor = Arc::new(MediaJobSupervisor::standalone(shutdown_token.child_token()));
        Self {
            toolchain_manager,
            orchestrator,
            supervisor,
            shutdown_token,
            allow_private_redirect,
            installed_toolchains_override: None,
            cache: Arc::new(InspectionCache::new()),
        }
    }

    /// Wires a first-class [`MediaJobSupervisor`] backed by `DownloadRepository` and `EventBus` (`C3-036`).
    #[must_use]
    pub fn with_supervisor(mut self, supervisor: Arc<MediaJobSupervisor>) -> Self {
        self.supervisor = supervisor;
        self
    }

    /// Overrides resolved [`InstalledToolchains`] (for deterministic offline integration tests).
    #[must_use]
    pub fn with_installed_toolchains_override(mut self, toolchains: InstalledToolchains) -> Self {
        self.installed_toolchains_override = Some(toolchains);
        self
    }

    /// Returns the attached [`MediaJobSupervisor`].
    #[must_use]
    pub const fn supervisor(&self) -> &Arc<MediaJobSupervisor> {
        &self.supervisor
    }

    pub(crate) const fn orchestrator(&self) -> &Arc<MediaDownloadOrchestrator> {
        &self.orchestrator
    }

    pub(crate) const fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown_token
    }

    pub(crate) fn inspection_cache(&self) -> &InspectionCache {
        &self.cache
    }

    pub(crate) async fn resolve_toolchains(
        &self,
        required: RequiredTool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains> {
        if let Some(overridden) = &self.installed_toolchains_override {
            return Ok(overridden.clone());
        }
        self.toolchain_manager
            .ensure_verified_tool(required, cancel, trace_id)
            .await
    }

    fn build_validated_auth(
        &self,
        referrer: Option<&str>,
        page_url: Option<&str>,
        top_level_site: Option<&str>,
        user_agent: Option<String>,
        cookies: Option<SecretString>,
        trace_id: TraceId,
    ) -> AppResult<(Option<String>, MediaAuthContext)> {
        let valid_page = validate_optional_http_url(page_url, "page_url", trace_id)?;
        let valid_ref = validate_optional_http_url(referrer, "referrer", trace_id)?;
        let valid_top = validate_optional_http_url(top_level_site, "top_level_site", trace_id)?;

        // C3-037: NEVER fabricate Referer from signed `media_url`; use only explicit validated
        // `referrer` or `page_url`.
        let effective_ref = valid_ref.or_else(|| valid_page.clone());
        let auth = MediaAuthContext {
            user_agent: user_agent.filter(|s| !s.trim().is_empty()),
            referrer: effective_ref,
            top_level_site: valid_top,
            cookies,
            netscape_cookies: None,
            headers: BTreeMap::new(),
            allow_private_redirect: self.allow_private_redirect,
        };
        Ok((valid_page, auth))
    }
}

#[async_trait]
impl MediaEnginePort for VortexMediaEngineAdapter {
    async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        let _ = CanonicalUrl::parse_http(&cmd.media_url)?;
        let (valid_page, auth) = self.build_validated_auth(
            cmd.referrer.as_deref(),
            cmd.page_url.as_deref(),
            cmd.top_level_site.as_deref(),
            cmd.user_agent,
            cmd.cookies,
            trace_id,
        )?;
        let kind = classify_source_kind(&cmd.media_url, cmd.media_kind, cmd.is_playlist);
        let cancel = self.shutdown_token.child_token();

        match kind {
            MediaSourceKind::Hls | MediaSourceKind::Dash => {
                let manifest = self
                    .orchestrator
                    .inspect_stream_manifest(&cmd.media_url, &auth, &cancel, trace_id)
                    .await?;
                let dto = stream_manifest_to_dto(&manifest, valid_page.as_deref());
                let key = self
                    .cache
                    .make_key(&cmd.media_url, &auth, kind, cmd.is_playlist);
                self.cache.insert(key, CachedCatalog::Stream(manifest));
                Ok(dto)
            }
            MediaSourceKind::Direct => {
                inspect_direct_stream(&cmd.media_url, valid_page.as_deref(), trace_id)
            }
            MediaSourceKind::Youtube | MediaSourceKind::Playlist => {
                let toolchains = self
                    .resolve_toolchains(RequiredTool::YtDlpOnly, &cancel, trace_id)
                    .await?;
                let mode = if cmd.is_playlist || kind == MediaSourceKind::Playlist {
                    ResolveMode::Playlist
                } else {
                    ResolveMode::SingleVideo
                };
                let resolved = self
                    .orchestrator
                    .resolve_url(&toolchains, &cmd.media_url, mode, &auth, &cancel, trace_id)
                    .await?;
                match resolved {
                    ResolvedMedia::Video(video) => {
                        let dto = resolved_video_to_dto(&video, valid_page.as_deref());
                        let key = self.cache.make_key(&cmd.media_url, &auth, kind, false);
                        self.cache.insert(key, CachedCatalog::Video(video));
                        Ok(dto)
                    }
                    ResolvedMedia::Playlist(playlist) => {
                        let dto = resolved_playlist_to_dto(&playlist, valid_page.as_deref());
                        let key = self.cache.make_key(
                            &cmd.media_url,
                            &auth,
                            MediaSourceKind::Playlist,
                            true,
                        );
                        self.cache.insert(key, CachedCatalog::Playlist(playlist));
                        Ok(dto)
                    }
                }
            }
        }
    }

    async fn dispatch_media_download(
        &self,
        mut cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let _ = CanonicalUrl::parse_http(&cmd.media_url)?;
        let (_, auth) = self.build_validated_auth(
            cmd.referrer.take().as_deref(),
            cmd.page_url.as_deref(),
            cmd.top_level_site.take().as_deref(),
            cmd.user_agent.take(),
            cmd.cookies.take(),
            trace_id,
        )?;
        let kind = classify_source_kind(&cmd.media_url, cmd.media_kind, cmd.is_playlist);

        match kind {
            MediaSourceKind::Hls | MediaSourceKind::Dash => {
                self.dispatch_stream_job(kind, cmd, auth, trace_id).await
            }
            MediaSourceKind::Direct => self.dispatch_direct_job(cmd, auth, trace_id).await,
            MediaSourceKind::Youtube | MediaSourceKind::Playlist => {
                self.dispatch_ytdlp_job(kind, cmd, auth, trace_id).await
            }
        }
    }
}

impl VortexMediaEngineAdapter {
    async fn dispatch_stream_job(
        &self,
        kind: MediaSourceKind,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token.child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::FfmpegOnly, &cancel, trace_id)
            .await?;
        let cache_key = self
            .cache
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

    async fn dispatch_ytdlp_job(
        &self,
        kind: MediaSourceKind,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token.child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::Both, &cancel, trace_id)
            .await?;
        let cache_key = self
            .cache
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
    ) -> AppResult<vortex_domain::DownloadId> {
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

    async fn dispatch_direct_job(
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
) -> AppResult<crate::orchestrator::MediaDownloadResult> {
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
