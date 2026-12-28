//! Channel A JSON (`camelCase`) ↔ Protobuf v3 codecs for `media.*` IPC messages (`P2-T09`, `C4-034`, `C3-062`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::json_bridge::deserialize_present_non_null;
use crate::proto;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaStreamOptionJson {
    format_id: String,
    label: String,
    container: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    approx_size_bytes: Option<u64>,
    audio_only: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    height: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    fps: Option<u32>,
}

impl From<MediaStreamOptionJson> for proto::MediaStreamOption {
    fn from(j: MediaStreamOptionJson) -> Self {
        Self {
            format_id: j.format_id,
            label: j.label,
            container: j.container,
            approx_size_bytes: j.approx_size_bytes,
            audio_only: j.audio_only,
            height: j.height,
            fps: j.fps,
        }
    }
}

impl From<proto::MediaStreamOption> for MediaStreamOptionJson {
    fn from(p: proto::MediaStreamOption) -> Self {
        Self {
            format_id: p.format_id,
            label: p.label,
            container: p.container,
            approx_size_bytes: p.approx_size_bytes,
            audio_only: p.audio_only,
            height: p.height,
            fps: p.fps,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaSubtitleOptionJson {
    language: String,
    label: String,
    is_auto_generated: bool,
}

impl From<MediaSubtitleOptionJson> for proto::MediaSubtitleOption {
    fn from(j: MediaSubtitleOptionJson) -> Self {
        Self {
            language: j.language,
            label: j.label,
            is_auto_generated: j.is_auto_generated,
        }
    }
}

impl From<proto::MediaSubtitleOption> for MediaSubtitleOptionJson {
    fn from(p: proto::MediaSubtitleOption) -> Self {
        Self {
            language: p.language,
            label: p.label,
            is_auto_generated: p.is_auto_generated,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaDetectedJson {
    page_url: String,
    media_url: String,
    title: String,
    mime_type: String,
    #[serde(default)]
    options: Vec<MediaStreamOptionJson>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    media_kind: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    size_bytes: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    tab_id: Option<i32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaInspectRequestJson {
    page_url: String,
    media_url: String,
    referrer: String,
    user_agent: String,
    cookies: String,
    top_level_site: String,
    is_playlist: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    media_kind: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaInspectRespJson {
    page_url: String,
    media_url: String,
    title: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    duration_secs: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    uploader: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    thumbnail_url: Option<String>,
    is_playlist: bool,
    playlist_count: u32,
    #[serde(default)]
    options: Vec<MediaStreamOptionJson>,
    #[serde(default)]
    subtitles: Vec<MediaSubtitleOptionJson>,
    resolved_kind: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaDownloadRequestJson {
    page_url: String,
    media_url: String,
    format_id: String,
    #[serde(default)]
    subtitle_langs: Vec<String>,
    user_agent: String,
    cookies: String,
    top_level_site: String,
    is_playlist: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    referrer: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    title: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    media_kind: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaDownloadAckJson {
    job_id: String,
    accepted: bool,
    format_id: String,
    title: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    target_path: Option<String>,
}

fn parse_media_payload<T: serde::de::DeserializeOwned>(
    val: Value,
    tid: TraceId,
) -> Result<T, VortexError> {
    serde_json::from_value(val).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("Invalid Channel A media payload fields: {e}"),
        )
    })
}

fn to_media_value<T: Serialize>(value: &T, tid: TraceId) -> Result<Value, VortexError> {
    serde_json::to_value(value).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("Channel A media JSON serialize error: {e}"),
        )
    })
}

/// Decodes `media.*` Channel A JSON message payloads into [`proto::envelope::Body`].
///
/// Returns `Ok(None)` when `msg_type` is not a `media.*` message.
pub(crate) fn decode_media_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<Option<proto::envelope::Body>, VortexError> {
    let body = match msg_type {
        "media.detected" => {
            let m: MediaDetectedJson = parse_media_payload(payload, tid)?;
            proto::envelope::Body::MediaDetected(proto::MediaDetected {
                page_url: m.page_url,
                media_url: m.media_url,
                title: m.title,
                mime_type: m.mime_type,
                options: m.options.into_iter().map(Into::into).collect(),
                media_kind: m.media_kind,
                size_bytes: m.size_bytes,
                tab_id: m.tab_id,
            })
        }
        "media.inspect" => {
            let req: MediaInspectRequestJson = parse_media_payload(payload, tid)?;
            proto::envelope::Body::MediaInspect(proto::MediaInspectRequest {
                page_url: req.page_url,
                media_url: req.media_url,
                referrer: req.referrer,
                user_agent: req.user_agent,
                cookies: req.cookies,
                top_level_site: req.top_level_site,
                is_playlist: req.is_playlist,
                media_kind: req.media_kind,
            })
        }
        "media.inspectResp" => {
            let resp: MediaInspectRespJson = parse_media_payload(payload, tid)?;
            proto::envelope::Body::MediaInspectResp(proto::MediaInspectResp {
                page_url: resp.page_url,
                media_url: resp.media_url,
                title: resp.title,
                duration_secs: resp.duration_secs,
                uploader: resp.uploader,
                thumbnail_url: resp.thumbnail_url,
                is_playlist: resp.is_playlist,
                playlist_count: resp.playlist_count,
                options: resp.options.into_iter().map(Into::into).collect(),
                subtitles: resp.subtitles.into_iter().map(Into::into).collect(),
                resolved_kind: resp.resolved_kind,
            })
        }
        "media.download" => {
            let req: MediaDownloadRequestJson = parse_media_payload(payload, tid)?;
            proto::envelope::Body::MediaDownload(proto::MediaDownloadRequest {
                page_url: req.page_url,
                media_url: req.media_url,
                format_id: req.format_id,
                subtitle_langs: req.subtitle_langs,
                user_agent: req.user_agent,
                cookies: req.cookies,
                top_level_site: req.top_level_site,
                is_playlist: req.is_playlist,
                referrer: req.referrer,
                title: req.title,
                media_kind: req.media_kind,
            })
        }
        "media.downloadAck" => {
            let ack: MediaDownloadAckJson = parse_media_payload(payload, tid)?;
            proto::envelope::Body::MediaDownloadAck(proto::MediaDownloadAck {
                job_id: ack.job_id,
                accepted: ack.accepted,
                format_id: ack.format_id,
                title: ack.title,
                target_path: ack.target_path,
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(body))
}

/// Encodes `media.*` [`proto::envelope::Body`] variants into `(msg_type, json_payload)`.
///
/// Never swallows serialization errors into `Value::Null` (`C4-034` / `C3-062`).
pub(crate) fn encode_media_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::MediaDetected(m) => {
            let wire = MediaDetectedJson {
                page_url: m.page_url.clone(),
                media_url: m.media_url.clone(),
                title: m.title.clone(),
                mime_type: m.mime_type.clone(),
                options: m.options.iter().cloned().map(Into::into).collect(),
                media_kind: m.media_kind.clone(),
                size_bytes: m.size_bytes,
                tab_id: m.tab_id,
            };
            Ok(Some(("media.detected", to_media_value(&wire, tid)?)))
        }
        proto::envelope::Body::MediaInspect(req) => {
            let wire = MediaInspectRequestJson {
                page_url: req.page_url.clone(),
                media_url: req.media_url.clone(),
                referrer: req.referrer.clone(),
                user_agent: req.user_agent.clone(),
                cookies: req.cookies.clone(),
                top_level_site: req.top_level_site.clone(),
                is_playlist: req.is_playlist,
                media_kind: req.media_kind.clone(),
            };
            Ok(Some(("media.inspect", to_media_value(&wire, tid)?)))
        }
        proto::envelope::Body::MediaInspectResp(resp) => {
            let wire = MediaInspectRespJson {
                page_url: resp.page_url.clone(),
                media_url: resp.media_url.clone(),
                title: resp.title.clone(),
                duration_secs: resp.duration_secs,
                uploader: resp.uploader.clone(),
                thumbnail_url: resp.thumbnail_url.clone(),
                is_playlist: resp.is_playlist,
                playlist_count: resp.playlist_count,
                options: resp.options.iter().cloned().map(Into::into).collect(),
                subtitles: resp.subtitles.iter().cloned().map(Into::into).collect(),
                resolved_kind: resp.resolved_kind.clone(),
            };
            Ok(Some(("media.inspectResp", to_media_value(&wire, tid)?)))
        }
        proto::envelope::Body::MediaDownload(req) => {
            let wire = MediaDownloadRequestJson {
                page_url: req.page_url.clone(),
                media_url: req.media_url.clone(),
                format_id: req.format_id.clone(),
                subtitle_langs: req.subtitle_langs.clone(),
                user_agent: req.user_agent.clone(),
                cookies: req.cookies.clone(),
                top_level_site: req.top_level_site.clone(),
                is_playlist: req.is_playlist,
                referrer: req.referrer.clone(),
                title: req.title.clone(),
                media_kind: req.media_kind.clone(),
            };
            Ok(Some(("media.download", to_media_value(&wire, tid)?)))
        }
        proto::envelope::Body::MediaDownloadAck(ack) => {
            let wire = MediaDownloadAckJson {
                job_id: ack.job_id.clone(),
                accepted: ack.accepted,
                format_id: ack.format_id.clone(),
                title: ack.title.clone(),
                target_path: ack.target_path.clone(),
            };
            Ok(Some(("media.downloadAck", to_media_value(&wire, tid)?)))
        }
        _ => Ok(None),
    }
}
