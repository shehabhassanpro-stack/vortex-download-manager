//! Application-layer `media.*` orchestration commands (`P2-T09`).
//!
//! Validates inbound URLs (`TH-03`), resolves category save directories, publishes passive
//! `media.detected` events, and delegates inspection/dispatch cleanly through [`MediaEnginePort`].

use vortex_domain::{CategoryId, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::media_port::{
    MediaDetectedNoticeDto, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand,
    MediaInspectCommand, MediaInspectResultDto,
};
use crate::ports::AppEvent;
use crate::use_cases::ApplicationService;

impl ApplicationService {
    /// Records a passive `media.detected` event from the browser extension onto the event bus.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `media_url` (or non-empty `page_url`) violates the HTTP(S) allowlist.
    pub fn record_media_detected(
        &self,
        mut notice: MediaDetectedNoticeDto,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        let _ = FilenameSanitizer::validate_http_url(&notice.media_url)?;
        if !notice.page_url.is_empty() {
            let _ = FilenameSanitizer::validate_http_url(&notice.page_url)?;
        }
        notice.title = FilenameSanitizer::sanitize_untrusted(&notice.title);
        self.event_bus.publish(AppEvent::MediaDetected(notice));
        Ok(())
    }

    /// Inspects a detected media page, `HLS` (`.m3u8`), `DASH` (`.mpd`), or direct stream URL
    /// via the wired Level 3 [`crate::MediaEnginePort`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid URL, `VTX-SEC-002` on DRM streams, or media engine errors.
    pub async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        let _ = FilenameSanitizer::validate_http_url(&cmd.media_url)?;
        if let Some(page_url) = &cmd.page_url
            && !page_url.is_empty()
        {
            let _ = FilenameSanitizer::validate_http_url(page_url)?;
        }
        if let Some(referrer) = &cmd.referrer
            && !referrer.is_empty()
        {
            let _ = FilenameSanitizer::validate_http_url(referrer)?;
        }

        let engine = self.media_engine.as_ref().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "MediaEnginePort is not wired in this ApplicationService instance",
            )
        })?;
        engine.inspect_media(cmd, trace_id).await
    }

    /// Validates and dispatches a user-selected media quality profile download through
    /// [`crate::MediaEnginePort`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unsafe URL/parameters, `VTX-DISK-*` on directory creation failure,
    /// or media engine dispatch errors.
    pub async fn dispatch_media_download(
        &self,
        mut cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let _ = FilenameSanitizer::validate_http_url(&cmd.media_url)?;
        if let Some(page_url) = &cmd.page_url
            && !page_url.is_empty()
        {
            let _ = FilenameSanitizer::validate_http_url(page_url)?;
        }
        if let Some(referrer) = &cmd.referrer
            && !referrer.is_empty()
        {
            let _ = FilenameSanitizer::validate_http_url(referrer)?;
        }
        if cmd.format_id.trim().is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "media.download format_id must not be empty",
            ));
        }

        if cmd.save_dir.as_os_str().is_empty() {
            let lower_fmt = cmd.format_id.to_ascii_lowercase();
            let category_id = if lower_fmt.contains("audio")
                || lower_fmt.contains("mp3")
                || lower_fmt.contains("m4a")
                || lower_fmt.contains("opus")
            {
                CategoryId::new("music")?
            } else {
                CategoryId::new("video")?
            };
            cmd.save_dir = self.resolve_category_dir(&category_id, trace_id).await;
        }
        if let Err(err) = std::fs::create_dir_all(&cmd.save_dir) {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!(
                    "Cannot create media save directory {}: {err}",
                    cmd.save_dir.display()
                ),
            ));
        }

        let engine = self.media_engine.as_ref().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "MediaEnginePort is not wired in this ApplicationService instance",
            )
        })?;
        engine.dispatch_media_download(cmd, trace_id).await
    }
}
