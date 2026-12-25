//! Channel A JSON (`camelCase`) ↔ Protobuf v3 codecs for `linkRefresh.*` IPC messages (`P2-T14`, `C4-034`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::json_bridge::{DownloadHandoffJson, deserialize_present_non_null};
use crate::proto;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkRefreshBeginJson {
    download_id: String,
    referrer_url: String,
    expected_name: String,
    expected_mime: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    expected_size_bytes: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkRefreshCandidateJson {
    download_id: String,
    candidate: DownloadHandoffJson,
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

fn to_link_refresh_value<T: Serialize>(value: &T, tid: TraceId) -> Result<Value, VortexError> {
    serde_json::to_value(value).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("Channel A linkRefresh JSON serialize error: {e}"),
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
                candidate: Some(c.candidate.into()),
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(body))
}

/// Encodes `linkRefresh.*` [`proto::envelope::Body`] variants into `(msg_type, json_payload)`.
///
/// Rejects `LinkRefreshCandidate { candidate: None }` with `VTX-IPC-003` (`C4-034`) rather than
/// emitting JSON `"candidate": null`. Returns `Ok(None)` for non-linkRefresh body variants.
pub(crate) fn encode_link_refresh_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::LinkRefreshBegin(b) => {
            let wire = LinkRefreshBeginJson {
                download_id: b.download_id.clone(),
                referrer_url: b.referrer_url.clone(),
                expected_name: b.expected_name.clone(),
                expected_mime: b.expected_mime.clone(),
                expected_size_bytes: b.expected_size_bytes,
            };
            Ok(Some((
                "linkRefresh.begin",
                to_link_refresh_value(&wire, tid)?,
            )))
        }
        proto::envelope::Body::LinkRefreshCand(c) => {
            let Some(cand) = &c.candidate else {
                return Err(VortexError::coded(
                    ErrorCode::IpcFrameInvalid,
                    tid,
                    "LinkRefreshCandidate.candidate must be populated on Channel A JSON",
                ));
            };
            let wire = LinkRefreshCandidateJson {
                download_id: c.download_id.clone(),
                candidate: DownloadHandoffJson::from(cand.clone()),
            };
            Ok(Some((
                "linkRefresh.candidate",
                to_link_refresh_value(&wire, tid)?,
            )))
        }
        _ => Ok(None),
    }
}
