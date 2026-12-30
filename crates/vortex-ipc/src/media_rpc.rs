//! Server-side `media.*` IPC RPC handlers (`P2-T09`, `C3-061`).
//!
//! Validates all untrusted extension inputs (`VTX-SEC-001`), wraps `cookies` immediately into
//! zeroized [`SecretString`] (`TH-28`), zeroizes rejected buffers, and dispatches to [`ApplicationService`].

use vortex_application::{
    ApplicationService, MediaDetectedNoticeDto, MediaDownloadDispatchCommand, MediaInspectCommand,
    MediaSourceKind, MediaStreamOptionDto, MediaSubtitleOptionDto, OriginPinnedCredentials,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use zeroize::Zeroize;

use crate::proto;
use crate::server::{make_error_reply, make_reply, unix_now_ms};
use crate::validation::fields::string_to_secret_zeroizing;
use crate::validation::{validate_media_detected, validate_media_download, validate_media_inspect};

pub(crate) fn handle_media_detected(
    req_msg_id: &str,
    trace_id: TraceId,
    detected: proto::MediaDetected,
    app: &ApplicationService,
) -> proto::Envelope {
    if let Err(err) = validate_media_detected(&detected, trace_id) {
        return make_error_reply(req_msg_id, err.as_api_error());
    }

    let notice = MediaDetectedNoticeDto {
        page_url: detected.page_url,
        media_url: detected.media_url,
        title: detected.title,
        mime_type: detected.mime_type,
        media_kind: detected
            .media_kind
            .as_deref()
            .and_then(MediaSourceKind::from_wire),
        size_bytes: detected.size_bytes.map(SafeJsUint::saturating_new),
        tab_id: detected.tab_id,
    };

    match app.record_media_detected(notice, trace_id) {
        Ok(()) => make_reply(
            req_msg_id,
            trace_id,
            proto::envelope::Body::Pong(proto::Pong {
                echo_sent_at_ms: unix_now_ms(),
            }),
        ),
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

pub(crate) async fn handle_media_inspect(
    req_msg_id: &str,
    trace_id: TraceId,
    mut req: proto::MediaInspectRequest,
    app: &ApplicationService,
) -> proto::Envelope {
    if let Err(err) = validate_media_inspect(&req, trace_id) {
        req.cookies.zeroize();
        return make_error_reply(req_msg_id, err.as_api_error());
    }

    let Some(origin_key) = OriginPinnedCredentials::origin_key_from_url(&req.media_url) else {
        req.cookies.zeroize();
        let err = VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media.inspect media_url lacks a valid canonical origin (TH-28)",
        );
        return make_error_reply(req_msg_id, err.as_api_error());
    };
    let secret_cookies = (!req.cookies.is_empty()).then(|| string_to_secret_zeroizing(req.cookies));
    let cmd = MediaInspectCommand {
        page_url: (!req.page_url.is_empty()).then_some(req.page_url),
        media_url: req.media_url,
        origin_key,
        referrer: (!req.referrer.is_empty()).then_some(req.referrer),
        user_agent: (!req.user_agent.is_empty()).then_some(req.user_agent),
        cookies: secret_cookies,
        top_level_site: (!req.top_level_site.is_empty()).then_some(req.top_level_site),
        is_playlist: req.is_playlist,
        media_kind: req
            .media_kind
            .as_deref()
            .and_then(MediaSourceKind::from_wire),
    };

    match app.inspect_media(cmd, trace_id).await {
        Ok(res) => {
            let wire = proto::MediaInspectResp {
                page_url: res.page_url,
                media_url: res.media_url,
                title: res.title,
                duration_secs: res.duration_secs.map(SafeJsUint::get),
                uploader: res.uploader,
                thumbnail_url: res.thumbnail_url,
                is_playlist: res.is_playlist,
                playlist_count: res.playlist_count,
                options: res
                    .options
                    .into_iter()
                    .map(stream_option_to_proto)
                    .collect(),
                subtitles: res
                    .subtitles
                    .into_iter()
                    .map(subtitle_option_to_proto)
                    .collect(),
                resolved_kind: res.resolved_kind.as_str().to_owned(),
            };
            make_reply(
                req_msg_id,
                trace_id,
                proto::envelope::Body::MediaInspectResp(wire),
            )
        }
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

pub(crate) async fn handle_media_download(
    req_msg_id: &str,
    trace_id: TraceId,
    mut req: proto::MediaDownloadRequest,
    app: &ApplicationService,
) -> proto::Envelope {
    if let Err(err) = validate_media_download(&req, trace_id) {
        req.cookies.zeroize();
        return make_error_reply(req_msg_id, err.as_api_error());
    }

    let Some(origin_key) = OriginPinnedCredentials::origin_key_from_url(&req.media_url) else {
        req.cookies.zeroize();
        let err = VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "media.download media_url lacks a valid canonical origin (TH-28)",
        );
        return make_error_reply(req_msg_id, err.as_api_error());
    };
    let secret_cookies = (!req.cookies.is_empty()).then(|| string_to_secret_zeroizing(req.cookies));
    let cmd = MediaDownloadDispatchCommand {
        page_url: (!req.page_url.is_empty()).then_some(req.page_url),
        media_url: req.media_url,
        origin_key,
        format_id: req.format_id,
        subtitle_langs: req.subtitle_langs,
        referrer: req.referrer.filter(|s| !s.is_empty()),
        user_agent: (!req.user_agent.is_empty()).then_some(req.user_agent),
        cookies: secret_cookies,
        top_level_site: (!req.top_level_site.is_empty()).then_some(req.top_level_site),
        is_playlist: req.is_playlist,
        title: req.title.filter(|s| !s.is_empty()),
        media_kind: req
            .media_kind
            .as_deref()
            .and_then(MediaSourceKind::from_wire),
        save_dir: std::path::PathBuf::new(),
    };

    match app.dispatch_media_download(cmd, trace_id).await {
        Ok(ack) => {
            let wire = proto::MediaDownloadAck {
                job_id: ack.job_id,
                accepted: ack.accepted,
                format_id: ack.format_id,
                title: ack.title,
                target_path: ack.target_path,
            };
            make_reply(
                req_msg_id,
                trace_id,
                proto::envelope::Body::MediaDownloadAck(wire),
            )
        }
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

fn stream_option_to_proto(opt: MediaStreamOptionDto) -> proto::MediaStreamOption {
    proto::MediaStreamOption {
        format_id: opt.format_id,
        label: opt.label,
        container: opt.container,
        approx_size_bytes: opt.approx_size_bytes.map(SafeJsUint::get),
        audio_only: opt.audio_only,
        height: opt.height,
        fps: opt.fps,
    }
}

fn subtitle_option_to_proto(sub: MediaSubtitleOptionDto) -> proto::MediaSubtitleOption {
    proto::MediaSubtitleOption {
        language: sub.language,
        label: sub.label,
        is_auto_generated: sub.is_auto_generated,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn stream_and_subtitle_option_mappers_preserve_wire_fields() {
        let stream = stream_option_to_proto(MediaStreamOptionDto {
            format_id: "split-315+140".to_owned(),
            label: "2160p60".to_owned(),
            container: "mp4".to_owned(),
            approx_size_bytes: Some(SafeJsUint::from(1024_u32)),
            audio_only: false,
            height: Some(2160),
            fps: Some(60),
        });
        assert_eq!(stream.format_id, "split-315+140");
        assert_eq!(stream.approx_size_bytes, Some(1024));
        assert_eq!(stream.height, Some(2160));
        assert_eq!(stream.fps, Some(60));

        let sub = subtitle_option_to_proto(MediaSubtitleOptionDto {
            language: "ar".to_owned(),
            label: "Arabic".to_owned(),
            is_auto_generated: true,
        });
        assert_eq!(sub.language, "ar");
        assert!(sub.is_auto_generated);
    }
}
