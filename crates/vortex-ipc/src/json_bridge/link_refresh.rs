//! Channel A JSON (`camelCase`) ↔ Protobuf v3 codecs for `linkRefresh.*` messages (`P2-T14`, `C4-034`).

use serde_json::Value;
use vortex_error::{TraceId, VortexError};

use super::codec::{
    JsonObj, into_obj, ipc_invalid, opt_u64, put_opt_u64, put_str, req_obj, req_str,
};
use super::decode::decode_download_handoff;
use super::encode::encode_download_handoff;
use crate::proto;

/// Decodes `linkRefresh.*` Channel A JSON message payloads into [`proto::envelope::Body`].
pub(crate) fn decode_link_refresh_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<Option<proto::envelope::Body>, VortexError> {
    if !matches!(msg_type, "linkRefresh.begin" | "linkRefresh.candidate") {
        return Ok(None);
    }
    let mut obj = into_obj(payload, msg_type, tid)?;
    let body = match msg_type {
        "linkRefresh.begin" => proto::envelope::Body::LinkRefreshBegin(proto::LinkRefreshBegin {
            download_id: req_str(&mut obj, "downloadId", tid)?,
            referrer_url: req_str(&mut obj, "referrerUrl", tid)?,
            expected_name: req_str(&mut obj, "expectedName", tid)?,
            expected_mime: req_str(&mut obj, "expectedMime", tid)?,
            expected_size_bytes: opt_u64(&mut obj, "expectedSizeBytes", tid)?,
        }),
        "linkRefresh.candidate" => {
            let cand_obj = req_obj(&mut obj, "candidate", tid)?;
            proto::envelope::Body::LinkRefreshCand(proto::LinkRefreshCandidate {
                download_id: req_str(&mut obj, "downloadId", tid)?,
                candidate: Some(decode_download_handoff(cand_obj, tid)?),
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(body))
}

/// Encodes `linkRefresh.*` [`proto::envelope::Body`] variants into `(msg_type, json_payload)`.
///
/// Rejects `LinkRefreshCandidate { candidate: None }` with `VTX-IPC-003` (`C4-034`).
pub(crate) fn encode_link_refresh_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::LinkRefreshBegin(b) => {
            let mut obj = JsonObj::with_capacity(5);
            put_str(&mut obj, "downloadId", &b.download_id);
            put_str(&mut obj, "referrerUrl", &b.referrer_url);
            put_str(&mut obj, "expectedName", &b.expected_name);
            put_str(&mut obj, "expectedMime", &b.expected_mime);
            put_opt_u64(&mut obj, "expectedSizeBytes", b.expected_size_bytes);
            Ok(Some(("linkRefresh.begin", Value::Object(obj))))
        }
        proto::envelope::Body::LinkRefreshCand(c) => {
            let Some(cand) = &c.candidate else {
                return Err(ipc_invalid(
                    tid,
                    "LinkRefreshCandidate.candidate must be populated on Channel A JSON",
                ));
            };
            let mut obj = JsonObj::with_capacity(2);
            put_str(&mut obj, "downloadId", &c.download_id);
            obj.insert("candidate".to_owned(), encode_download_handoff(cand));
            Ok(Some(("linkRefresh.candidate", Value::Object(obj))))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn link_refresh_candidate_rejects_missing_candidate_and_explicit_null_size() {
        let tid = TraceId::new();
        let none_cand = proto::envelope::Body::LinkRefreshCand(proto::LinkRefreshCandidate {
            download_id: "0192f3a4-7000-7000-8000-000000000001".to_owned(),
            candidate: None,
        });
        assert_eq!(
            encode_link_refresh_json(&none_cand, tid)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );

        let null_size = json!({
            "downloadId": "id-1",
            "referrerUrl": "https://example.com",
            "expectedName": "a.bin",
            "expectedMime": "application/octet-stream",
            "expectedSizeBytes": null
        });
        assert_eq!(
            decode_link_refresh_json("linkRefresh.begin", null_size, tid)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
    }
}
