//! Application-layer `media.*` orchestration commands (`P2-T09`, `C1-090`, `C1-092`).
//!
//! Validates inbound URLs (`TH-03`), `TH-28` origin pinning, and `save_dir` UNC/traversal bounds
//! (`SecPolicyViolation`), routes audio formats strictly to `CategoryId::audio()` (`Music/`),
//! creates directories via `spawn_blocking` (`C1-082`), and persists a first-class [`Download`]
//! aggregate in [`crate::DownloadRepository`] prior to dispatching to [`MediaEnginePort`].

use std::path::{Path, PathBuf};

use vortex_domain::{
    CanonicalUrl, CategoryId, DomainEventEnvelope, Download, DownloadId, FilenameSanitizer,
    Priority, QueueId, Resource,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::AppResult;
use crate::config::validate_download_dir;
use crate::dto::DownloadSummaryDto;
use crate::media_port::{
    MediaDetectedNoticeDto, MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand,
    MediaInspectCommand, MediaInspectResultDto,
};
use crate::ports::AppEvent;
use crate::use_cases::{ApplicationService, basename_from_url};

/// Returns `true` when `format_id` represents an audio-only media selection (`C1-090`).
#[must_use]
pub(crate) fn is_audio_format_id(format_id: &str) -> bool {
    let lower = format_id.trim().to_ascii_lowercase();
    lower.contains("audio")
        || lower.contains("mp3")
        || lower.contains("m4a")
        || lower.contains("opus")
        || lower.contains("flac")
        || lower.contains("wav")
        || lower.contains("aac")
        || lower.contains("ogg")
}

/// Resolves the canonical media [`CategoryId`] (`CategoryId::audio()` -> `Music/`, else `Video/`).
#[must_use]
pub(crate) fn resolve_media_category_id(format_id: &str) -> CategoryId {
    if is_audio_format_id(format_id) {
        CategoryId::audio()
    } else {
        CategoryId::video()
    }
}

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
        self.event_bus
            .publish(AppEvent::MediaDetected(Box::new(notice)));
        Ok(())
    }

    /// Inspects a detected media page, `HLS` (`.m3u8`), `DASH` (`.mpd`), or direct stream URL
    /// via the wired Level 3 [`crate::MediaEnginePort`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid URL/origin, `VTX-SEC-002` on DRM streams, or media errors.
    pub async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto> {
        validate_media_urls_and_origin(
            &cmd.media_url,
            cmd.page_url.as_deref(),
            cmd.referrer.as_deref(),
            &cmd.origin_key,
            cmd.cookies.is_some(),
            trace_id,
        )?;
        let engine = self.require_media_engine(trace_id)?;
        engine.inspect_media(cmd, trace_id).await
    }

    /// Validates URLs, `save_dir` UNC/traversal policy, resolves `CategoryId::audio()` (`Music/`)
    /// vs `CategoryId::video()` (`Video/`), persists a first-class [`Download`] aggregate in
    /// [`crate::DownloadRepository`] (rolling back on dispatch failure), and dispatches to
    /// [`crate::MediaEnginePort`] (`C1-090`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unsafe URL/path/parameters, `VTX-DISK-*` on directory creation
    /// failure, or media engine dispatch errors.
    pub async fn dispatch_media_download(
        &self,
        cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto> {
        let (ack, _) = self.dispatch_media_download_inner(cmd, trace_id).await?;
        Ok(ack)
    }

    /// Dispatches a media download from the Desktop UI and returns the persisted
    /// [`DownloadSummaryDto`] for immediate grid projection (`UI-03`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unsafe URL/path/parameters, `VTX-DISK-*` on directory creation
    /// failure, or media engine dispatch errors.
    pub async fn start_media_download(
        &self,
        cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let (_, summary) = self.dispatch_media_download_inner(cmd, trace_id).await?;
        Ok(summary)
    }

    async fn dispatch_media_download_inner(
        &self,
        mut cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<(MediaDownloadDispatchAckDto, DownloadSummaryDto)> {
        validate_media_urls_and_origin(
            &cmd.media_url,
            cmd.page_url.as_deref(),
            cmd.referrer.as_deref(),
            &cmd.origin_key,
            cmd.cookies.is_some(),
            trace_id,
        )?;
        validate_media_format_id(&cmd.format_id, trace_id)?;

        let category_id = resolve_media_category_id(&cmd.format_id);
        cmd.save_dir = self
            .resolve_and_prepare_media_save_dir(&cmd.save_dir, &category_id, trace_id)
            .await?;

        let engine = self.require_media_engine(trace_id)?;
        let (download, added_ev) =
            self.build_tracked_media_download(&cmd, category_id, trace_id)?;
        let download_id = download.id();
        let summary = DownloadSummaryDto::from_domain(&download);

        self.download_repo.save(&download, trace_id).await?;
        if let Err(err) = self
            .event_repo
            .append(std::slice::from_ref(&added_ev), trace_id)
            .await
        {
            if let Err(rb_err) = self.download_repo.delete(download_id, trace_id).await {
                tracing::warn!(
                    %trace_id,
                    %download_id,
                    error_code = %rb_err.code(),
                    "Compensating media download_repo.delete failed after event append error"
                );
            }
            return Err(err);
        }

        match engine.dispatch_media_download(cmd, trace_id).await {
            Ok(ack) => {
                self.event_bus.publish(AppEvent::Domain(Box::new(added_ev)));
                Ok((ack, summary))
            }
            Err(err) => {
                if let Err(rb_err) = self.download_repo.delete(download_id, trace_id).await {
                    tracing::warn!(
                        %trace_id,
                        %download_id,
                        error_code = %rb_err.code(),
                        "Compensating media download_repo.delete failed after dispatch error"
                    );
                }
                Err(err)
            }
        }
    }

    fn require_media_engine(
        &self,
        trace_id: TraceId,
    ) -> AppResult<&std::sync::Arc<dyn crate::MediaEnginePort>> {
        self.media_engine.as_ref().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "MediaEnginePort is not wired in this ApplicationService instance",
            )
        })
    }

    async fn resolve_and_prepare_media_save_dir(
        &self,
        raw_dir: &Path,
        category_id: &CategoryId,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        let save_dir = if raw_dir.as_os_str().is_empty() {
            self.resolve_category_dir(category_id, trace_id).await
        } else {
            raw_dir.to_path_buf()
        };
        validate_download_dir(&save_dir, trace_id)?;
        Self::ensure_dir_exists(save_dir.clone(), trace_id).await?;
        Ok(save_dir)
    }

    fn build_tracked_media_download(
        &self,
        cmd: &MediaDownloadDispatchCommand,
        category_id: CategoryId,
        trace_id: TraceId,
    ) -> AppResult<(Download, DomainEventEnvelope)> {
        let now_ms = self.clock.now_unix_ms();
        let id = DownloadId::from_clock(self.clock.as_ref());
        let mut resource = Resource::new(cmd.media_url.clone());
        resource.referrer.clone_from(&cmd.referrer);
        resource.top_level_site.clone_from(&cmd.top_level_site);
        resource.user_agent.clone_from(&cmd.user_agent);
        resource.has_secret_credentials = cmd.cookies.is_some();

        let raw_title = cmd
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| basename_from_url(&cmd.media_url))
            .unwrap_or_else(|| "media.bin".to_owned());
        let sanitized_name = FilenameSanitizer::sanitize_untrusted(&raw_title);
        let redacted = RedactedUrl::parse(&cmd.media_url).to_string();

        Download::new_pending(vortex_domain::NewDownloadParams {
            id,
            resource,
            url_redacted: redacted,
            save_dir: cmd.save_dir.clone(),
            file_name: sanitized_name,
            category_id,
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms,
            trace_id,
        })
    }
}

fn validate_media_urls_and_origin(
    media_url: &str,
    page_url: Option<&str>,
    referrer: Option<&str>,
    origin_key: &vortex_domain::OriginKey,
    has_cookies: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    let _ = FilenameSanitizer::validate_http_url(media_url)?;
    if let Some(p) = page_url
        && !p.is_empty()
    {
        let _ = FilenameSanitizer::validate_http_url(p)?;
    }
    if let Some(r) = referrer
        && !r.is_empty()
    {
        let _ = FilenameSanitizer::validate_http_url(r)?;
    }
    if has_cookies {
        let canonical = CanonicalUrl::parse_download(media_url, true)?;
        if canonical.origin_key() != origin_key {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Media cookies origin_key does not match target media_url origin (TH-28)",
            ));
        }
    }
    Ok(())
}

fn validate_media_format_id(format_id: &str, trace_id: TraceId) -> AppResult<()> {
    let trimmed = format_id.trim();
    if trimmed.is_empty() || format_id.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media.download format_id must be non-empty without control characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::OriginKey;

    use super::*;
    use crate::media_port::MediaFormatChoice;

    #[test]
    fn audio_format_classification_routes_all_audio_choices_to_audio_category() {
        assert_eq!(
            resolve_media_category_id(&MediaFormatChoice::AudioOnlyOpus.to_format_id()),
            CategoryId::audio()
        );
        assert_eq!(
            resolve_media_category_id(&MediaFormatChoice::AudioOnlyM4a.to_format_id()),
            CategoryId::audio()
        );
        assert_eq!(
            resolve_media_category_id(&MediaFormatChoice::Mp3Best.to_format_id()),
            CategoryId::audio()
        );
        assert_eq!(
            resolve_media_category_id(&MediaFormatChoice::BestVideo.to_format_id()),
            CategoryId::video()
        );
        assert_eq!(
            resolve_media_category_id(
                &MediaFormatChoice::MaxHeight { max_height: 1080 }.to_format_id()
            ),
            CategoryId::video()
        );
    }

    #[test]
    fn media_url_and_origin_validation_rejects_cookie_origin_mismatch_and_ctl_format() {
        let tid = TraceId::new();
        let other = OriginKey::from_url("https://other.example.com/v").unwrap();
        let err = validate_media_urls_and_origin(
            "https://www.youtube.com/watch?v=abc",
            None,
            None,
            &other,
            true,
            tid,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

        assert_eq!(
            validate_media_format_id("best\r\n", tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_media_format_id("   ", tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }
}
