//! Hexagonal Level 3 Adapter implementing [`vortex_application::MediaEnginePort`] (`P2-T09`, `C3-029`, `C3-034`).
//!
//! Bridges `vortex-application` / `vortex-ipc` `media.*` RPC calls directly to
//! [`MediaDownloadOrchestrator`], supporting native `HLS`/`DASH`, `YouTube` hybrid, and direct
//! progressive streams with a bounded secret-free inspection cache (`<= 16` entries, `10m` TTL).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vortex_application::{
    AppResult, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaEnginePort,
    MediaInspectCommand, MediaInspectResultDto, MediaSourceKind,
};
use vortex_domain::{DownloadId, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::cookies::purge_orphaned_cookie_files;
use crate::models::{
    AudioTranscodeTarget, MediaAuthContext, QualityProfile, QualityProfileKind, ResolvedMedia,
    ResolvedVideo, StreamSource,
};
use crate::orchestrator::{MediaDownloadOrchestrator, MediaDownloadRequest};
use crate::port_mapping::{
    classify_source_kind, infer_media_ext, inspect_direct_stream, predict_target_path,
    resolved_playlist_to_dto, resolved_video_to_dto, select_stream_profile,
    select_stream_subtitles, select_video_profile, select_video_subtitles, stream_manifest_to_dto,
    title_from_url, unused_toolchains_placeholder,
};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp::ResolveMode;

/// Maximum cached inspection catalogs retained in RAM (`TH-27` / `TH-28`: zero cookies stored).
const MAX_CACHED_INSPECTIONS: usize = 16;

/// Lifetime for cached inspection catalogs before re-inspection (`10 minutes`).
const INSPECTION_CACHE_TTL: Duration = Duration::from_secs(600);

enum CachedCatalog {
    Stream(ResolvedStreamManifest),
    Video(Box<ResolvedVideo>),
}

struct CacheEntry {
    key: String,
    inserted_at: Instant,
    catalog: CachedCatalog,
}

#[derive(Default)]
struct InspectionCache {
    entries: VecDeque<CacheEntry>,
}

impl InspectionCache {
    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|e| now.saturating_duration_since(e.inserted_at) < INSPECTION_CACHE_TTL);
    }

    fn insert(&mut self, key: String, catalog: CachedCatalog) {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries.retain(|e| e.key != key);
        if self.entries.len() >= MAX_CACHED_INSPECTIONS {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(CacheEntry {
            key,
            inserted_at: now,
            catalog,
        });
    }

    fn get_stream(&mut self, key: &str) -> Option<ResolvedStreamManifest> {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries.iter().find_map(|e| match &e.catalog {
            CachedCatalog::Stream(m) if e.key == key => Some(m.clone()),
            _ => None,
        })
    }

    fn get_video(&mut self, key: &str) -> Option<ResolvedVideo> {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries.iter().find_map(|e| match &e.catalog {
            CachedCatalog::Video(v) if e.key == key => Some((**v).clone()),
            _ => None,
        })
    }
}

/// Level 3 [`MediaEnginePort`] adapter wrapping [`MediaDownloadOrchestrator`] & [`MediaToolchainManager`].
pub struct VortexMediaEngineAdapter {
    toolchain_manager: Arc<MediaToolchainManager>,
    orchestrator: Arc<MediaDownloadOrchestrator>,
    shutdown_token: CancellationToken,
    allow_private_redirect: bool,
    installed_toolchains_override: Option<InstalledToolchains>,
    cache: Mutex<InspectionCache>,
}

impl std::fmt::Debug for VortexMediaEngineAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VortexMediaEngineAdapter")
            .field("allow_private_redirect", &self.allow_private_redirect)
            .finish_non_exhaustive()
    }
}

impl VortexMediaEngineAdapter {
    /// Creates a new [`VortexMediaEngineAdapter`] backed by `toolchain_manager` and `orchestrator`,
    /// purging any crash-orphaned ephemeral cookie files on startup (`C3-034`).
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
        Self {
            toolchain_manager,
            orchestrator,
            shutdown_token,
            allow_private_redirect,
            installed_toolchains_override: None,
            cache: Mutex::new(InspectionCache::default()),
        }
    }

    /// Overrides resolved [`InstalledToolchains`] (for deterministic offline integration tests).
    #[must_use]
    pub fn with_installed_toolchains_override(mut self, toolchains: InstalledToolchains) -> Self {
        self.installed_toolchains_override = Some(toolchains);
        self
    }

    async fn resolve_toolchains(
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

    fn build_auth(
        &self,
        referrer: Option<String>,
        page_url: Option<&str>,
        user_agent: Option<String>,
        cookies: Option<vortex_observability::SecretString>,
    ) -> MediaAuthContext {
        let effective_ref = referrer
            .filter(|s| !s.is_empty())
            .or_else(|| page_url.filter(|s| !s.is_empty()).map(str::to_owned));
        MediaAuthContext {
            user_agent: user_agent.filter(|s| !s.is_empty()),
            referrer: effective_ref,
            cookies,
            netscape_cookies: None,
            headers: BTreeMap::new(),
            allow_private_redirect: self.allow_private_redirect,
        }
    }

    fn insert_cache(&self, key: String, catalog: CachedCatalog) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(key, catalog);
        }
    }

    fn cached_stream(&self, key: &str) -> Option<ResolvedStreamManifest> {
        self.cache
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_stream(key))
    }

    fn cached_video(&self, key: &str) -> Option<ResolvedVideo> {
        self.cache
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_video(key))
    }
}

#[async_trait]
impl MediaEnginePort for VortexMediaEngineAdapter {
    async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        let _ = FilenameSanitizer::validate_http_url(&cmd.media_url)?;
        let kind = classify_source_kind(&cmd.media_url, cmd.media_kind, cmd.is_playlist);
        let page_url = cmd
            .page_url
            .clone()
            .unwrap_or_else(|| cmd.media_url.clone());
        let auth = self.build_auth(cmd.referrer, Some(&page_url), cmd.user_agent, cmd.cookies);
        let cancel = self.shutdown_token.child_token();

        match kind {
            MediaSourceKind::Hls | MediaSourceKind::Dash => {
                let manifest = self
                    .orchestrator
                    .inspect_stream_manifest(&cmd.media_url, &auth, &cancel, trace_id)
                    .await?;
                let dto = stream_manifest_to_dto(&manifest, &page_url);
                self.insert_cache(cmd.media_url, CachedCatalog::Stream(manifest));
                Ok(dto)
            }
            MediaSourceKind::Direct => Ok(inspect_direct_stream(&cmd.media_url, &page_url)),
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
                        let dto = resolved_video_to_dto(&video, &page_url);
                        self.insert_cache(cmd.media_url, CachedCatalog::Video(video));
                        Ok(dto)
                    }
                    ResolvedMedia::Playlist(playlist) => {
                        Ok(resolved_playlist_to_dto(&playlist, &page_url))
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
        let _ = FilenameSanitizer::validate_http_url(&cmd.media_url)?;
        let kind = classify_source_kind(&cmd.media_url, cmd.media_kind, cmd.is_playlist);
        let page_url = cmd
            .page_url
            .clone()
            .unwrap_or_else(|| cmd.media_url.clone());
        let auth = self.build_auth(
            cmd.referrer.take(),
            Some(&page_url),
            cmd.user_agent.take(),
            cmd.cookies.take(),
        );
        let job_id = DownloadId::new().to_string();

        match kind {
            MediaSourceKind::Hls | MediaSourceKind::Dash => {
                self.dispatch_stream_job(job_id, cmd, auth, trace_id).await
            }
            MediaSourceKind::Direct => Ok(self.dispatch_direct_job(job_id, cmd, auth, trace_id)),
            MediaSourceKind::Youtube | MediaSourceKind::Playlist => {
                self.dispatch_ytdlp_job(job_id, cmd, auth, trace_id).await
            }
        }
    }
}

impl VortexMediaEngineAdapter {
    async fn dispatch_stream_job(
        &self,
        job_id: String,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token.child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::FfmpegOnly, &cancel, trace_id)
            .await?;
        let manifest = if let Some(cached) = self.cached_stream(&cmd.media_url) {
            cached
        } else {
            let fetched = self
                .orchestrator
                .inspect_stream_manifest(&cmd.media_url, &auth, &cancel, trace_id)
                .await?;
            self.insert_cache(
                cmd.media_url.clone(),
                CachedCatalog::Stream(fetched.clone()),
            );
            fetched
        };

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

        let mut req = StreamDownloadRequest::new(title.clone(), profile, cmd.save_dir);
        req.selected_subtitles = selected_subtitles;
        req.auth = auth;

        spawn_stream_download_job(
            Arc::clone(&self.orchestrator),
            toolchains,
            req,
            cancel,
            job_id.clone(),
            trace_id,
        );

        Ok(MediaDownloadDispatchAckDto {
            job_id,
            accepted: true,
            format_id: confirmed_format,
            title,
            target_path,
        })
    }

    async fn dispatch_ytdlp_job(
        &self,
        job_id: String,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let cancel = self.shutdown_token.child_token();
        let toolchains = self
            .resolve_toolchains(RequiredTool::Both, &cancel, trace_id)
            .await?;
        let video = self
            .resolve_or_load_cached_video(&toolchains, &cmd.media_url, &auth, &cancel, trace_id)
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

        let req = MediaDownloadRequest {
            video_title: title.clone(),
            profile,
            selected_subtitles,
            chapters: video.chapters,
            save_dir: cmd.save_dir,
            output_filename: None,
            auth,
        };
        spawn_profile_download_job(
            Arc::clone(&self.orchestrator),
            toolchains,
            req,
            cancel,
            job_id.clone(),
            trace_id,
            "hybrid media",
        );

        Ok(MediaDownloadDispatchAckDto {
            job_id,
            accepted: true,
            format_id: confirmed_format,
            title,
            target_path,
        })
    }

    async fn resolve_or_load_cached_video(
        &self,
        toolchains: &InstalledToolchains,
        media_url: &str,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedVideo> {
        if let Some(cached) = self.cached_video(media_url) {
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
                self.insert_cache(media_url.to_owned(), CachedCatalog::Video(v.clone()));
                Ok(*v)
            }
            ResolvedMedia::Playlist(_) => Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Select an individual video entry from the playlist to dispatch download",
            )),
        }
    }

    fn dispatch_direct_job(
        &self,
        job_id: String,
        cmd: MediaDownloadDispatchCommand,
        auth: MediaAuthContext,
        trace_id: TraceId,
    ) -> MediaDownloadDispatchAckDto {
        let ext = infer_media_ext(&cmd.media_url);
        let title =
            resolve_sanitized_title(cmd.title.as_deref(), || title_from_url(&cmd.media_url));
        let profile = build_direct_quality_profile(&cmd.media_url, &ext);
        let target_path = predict_target_path(&cmd.save_dir, &title, &ext);
        let req = MediaDownloadRequest {
            video_title: title.clone(),
            profile,
            selected_subtitles: Vec::new(),
            chapters: Vec::new(),
            save_dir: cmd.save_dir,
            output_filename: None,
            auth,
        };

        spawn_profile_download_job(
            Arc::clone(&self.orchestrator),
            unused_toolchains_placeholder(),
            req,
            self.shutdown_token.child_token(),
            job_id.clone(),
            trace_id,
            "direct media stream",
        );

        MediaDownloadDispatchAckDto {
            job_id,
            accepted: true,
            format_id: "direct".to_owned(),
            title,
            target_path,
        }
    }
}

fn resolve_sanitized_title(
    override_title: Option<&str>,
    fallback: impl FnOnce() -> String,
) -> String {
    override_title
        .filter(|t| !t.trim().is_empty())
        .map_or_else(fallback, FilenameSanitizer::sanitize_untrusted)
}

fn build_direct_quality_profile(media_url: &str, ext: &str) -> QualityProfile {
    let is_audio = matches!(ext, "mp3" | "m4a" | "opus" | "flac" | "wav" | "ogg");
    let stream_src = StreamSource {
        format_id: "direct".to_owned(),
        url: media_url.to_owned(),
        ext: ext.to_owned(),
        vcodec: None,
        acodec: None,
        width: None,
        height: None,
        fps: None,
        tbr_kbps: None,
        filesize_bytes: None,
        is_estimated_size: true,
        http_headers: BTreeMap::new(),
    };
    QualityProfile {
        id: "direct".to_owned(),
        label: if is_audio {
            format!("Original Audio ({})", ext.to_ascii_uppercase())
        } else {
            format!("Original Stream ({})", ext.to_ascii_uppercase())
        },
        container_ext: ext.to_owned(),
        kind: if is_audio {
            QualityProfileKind::AudioOnly
        } else {
            QualityProfileKind::Progressive
        },
        height: None,
        fps: None,
        video: (!is_audio).then(|| stream_src.clone()),
        audio: is_audio.then_some(stream_src),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: None,
        is_estimated_size: true,
    }
}

fn spawn_stream_download_job(
    orchestrator: Arc<MediaDownloadOrchestrator>,
    toolchains: InstalledToolchains,
    req: StreamDownloadRequest,
    cancel: CancellationToken,
    bg_job_id: String,
    trace_id: TraceId,
) {
    tokio::spawn(async move {
        match orchestrator
            .download_stream_profile(&toolchains, req, &cancel, trace_id)
            .await
        {
            Ok(res) => {
                info!(
                    %trace_id,
                    job_id = %bg_job_id,
                    final_size = res.final_size_bytes,
                    "Completed HLS/DASH media download job"
                );
            }
            Err(err) => {
                warn!(
                    %trace_id,
                    job_id = %bg_job_id,
                    error_code = %err.code(),
                    "HLS/DASH media download job failed"
                );
            }
        }
    });
}

fn spawn_profile_download_job(
    orchestrator: Arc<MediaDownloadOrchestrator>,
    toolchains: InstalledToolchains,
    req: MediaDownloadRequest,
    cancel: CancellationToken,
    bg_job_id: String,
    trace_id: TraceId,
    label: &'static str,
) {
    tokio::spawn(async move {
        match orchestrator
            .download_profile(&toolchains, req, &cancel, trace_id)
            .await
        {
            Ok(res) => {
                info!(
                    %trace_id,
                    job_id = %bg_job_id,
                    final_size = res.final_size_bytes,
                    "Completed {label} download job"
                );
            }
            Err(err) => {
                warn!(
                    %trace_id,
                    job_id = %bg_job_id,
                    error_code = %err.code(),
                    "{label} download job failed"
                );
            }
        }
    });
}
