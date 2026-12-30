//! Hexagonal Level 3 Adapter implementing [`vortex_application::MediaEnginePort`]
//! (`P2-T09`, `C3-029`, `C3-034`, `C3-036`, `C3-037`, `C3-038`).
//!
//! Bridges `vortex-application` / `vortex-ipc` `media.*` RPC calls directly to
//! [`MediaDownloadOrchestrator`] under first-class [`MediaJobSupervisor`] governance and an
//! auth-partitioned `O(1)` LRU [`InspectionCache`] (`<= 16` entries, `10m` TTL, zero raw secrets).

mod cache;
mod dispatch;
mod mapping;
mod playlist;
mod subtitles;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaEnginePort,
    MediaInspectCommand, MediaInspectResultDto, MediaSourceKind,
};
use vortex_domain::CanonicalUrl;
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::cookies::purge_orphaned_cookie_files;
use crate::models::{MediaAuthContext, ResolvedMedia};
use crate::orchestrator::MediaDownloadOrchestrator;
use crate::supervisor_bridge::MediaJobSupervisor;
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp::ResolveMode;

use cache::{CachedCatalog, InspectionCache};
use mapping::{
    classify_source_kind, inspect_direct_stream, resolved_video_to_dto, stream_manifest_to_dto,
};
use subtitles::validate_optional_http_url;

pub use mapping::{
    ALLOWED_DIRECT_MEDIA_EXTENSIONS, is_direct_media_ext, resolved_playlist_to_dto,
    validate_direct_media_ext,
};
pub use playlist::MAX_PLAYLIST_BATCH_ITEMS;
pub use subtitles::{select_stream_subtitles, select_video_subtitles};

/// Level 3 [`MediaEnginePort`] adapter wrapping [`MediaDownloadOrchestrator`],
/// [`MediaToolchainManager`], and [`MediaJobSupervisor`].
pub struct VortexMediaEngineAdapter {
    toolchain_manager: Arc<MediaToolchainManager>,
    orchestrator: Arc<MediaDownloadOrchestrator>,
    supervisor: Arc<MediaJobSupervisor>,
    shutdown_token: CancellationToken,
    allow_private_redirect: bool,
    #[cfg(any(test, feature = "test-utils"))]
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
            #[cfg(any(test, feature = "test-utils"))]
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
    #[cfg(any(test, feature = "test-utils"))]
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
        #[cfg(any(test, feature = "test-utils"))]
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
