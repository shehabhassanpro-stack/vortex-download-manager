//! Channel A JSON (`camelCase`) ↔ Protobuf v3 codecs for `linkRefresh.*` IPC messages (`P2-T14`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::json_bridge::DownloadHandoffJson;
use crate::proto;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LinkRefreshBeginJson {
    download_id: String,
    referrer_url: String,
    expected_name: String,
    expected_mime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_size_bytes: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LinkRefreshCandidateJson {
    download_id: String,
    candidate: Option<DownloadHandoffJson>,
}

fn parse_link_refresh_payload<T: serde::de::DeserializeOwned>(
    val: Value,
    tid: TraceId,
) -> Result<T, VortexError> {
    serde_json::from_value(val).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("Invalid Channel A linkRefresh payload fields: {e}"),
        )
    })
}

/// Decodes `linkRefresh.*` Channel A JSON message payloads into [`proto::envelope::Body`].
///
/// Returns `Ok(None)` when `msg_type` is not a `linkRefresh.*` message.
pub(crate) fn decode_link_refresh_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<Option<proto::envelope::Body>, VortexError> {
    let body = match msg_type {
        "linkRefresh.begin" => {
            let b: LinkRefreshBeginJson = parse_link_refresh_payload(payload, tid)?;
            proto::envelope::Body::LinkRefreshBegin(proto::LinkRefreshBegin {
                download_id: b.download_id,
                referrer_url: b.referrer_url,
                expected_name: b.expected_name,
                expected_mime: b.expected_mime,
                expected_size_bytes: b.expected_size_bytes,
            })
        }
        "linkRefresh.candidate" => {
            let c: LinkRefreshCandidateJson = parse_link_refresh_payload(payload, tid)?;
            proto::envelope::Body::LinkRefreshCand(proto::LinkRefreshCandidate {
                download_id: c.download_id,
                candidate: c.candidate.map(Into::into),
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(body))
}

/// Encodes `linkRefresh.*` [`proto::envelope::Body`] variants into `(msg_type, json_payload)`.
///
/// Returns `None` for non-linkRefresh body variants.
pub(crate) fn encode_link_refresh_json(
    body: &proto::envelope::Body,
) -> Option<(&'static str, Value)> {
    match body {
        proto::envelope::Body::LinkRefreshBegin(b) => {
            let mut obj = json!({
                "downloadId": b.download_id,
                "referrerUrl": b.referrer_url,
                "expectedName": b.expected_name,
                "expectedMime": b.expected_mime,
            });
            if let Some(sz) = b.expected_size_bytes
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("expectedSizeBytes".to_owned(), Value::from(sz));
            }
            Some(("linkRefresh.begin", obj))
        }
        proto::envelope::Body::LinkRefreshCand(c) => Some((
            "linkRefresh.candidate",
            json!({
                "downloadId": c.download_id,
                "candidate": c.candidate.clone().map(DownloadHandoffJson::from),
            }),
        )),
        _ => None,
    }
}
