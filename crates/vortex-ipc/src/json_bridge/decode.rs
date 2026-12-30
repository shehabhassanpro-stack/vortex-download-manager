//! Channel A JSON decoders for core control, transfer, health, and error envelopes (`C3-066`, `C3-067`).

use std::str::FromStr;

use serde_json::Value;
use vortex_error::{
    ApiError, ErrorCategory, ErrorCode, MAX_API_ERROR_ACTIONS, MAX_API_ERROR_PARAMS,
    Recoverability, SuggestedAction, TraceId, VortexError,
};

use super::codec::{
    JsonObj, default_str_vec, into_obj, ipc_invalid, opt_str, opt_u64, req_arr, req_bool, req_i64,
    req_obj, req_str, req_str_map, req_str_vec, req_u32, req_u64,
};
use crate::framing::proto_error_from_api;
use crate::proto;

#[inline(never)]
fn decode_api_error_json(payload: Value, tid: TraceId) -> Result<proto::ApiError, VortexError> {
    let mut obj = into_obj(payload, "error", tid)?;
    let code_raw = req_str(&mut obj, "code", tid)?;
    let code = ErrorCode::from_str(&code_raw)
        .map_err(|e| ipc_invalid(tid, format!("Invalid Channel A error.code: {e}")))?;
    let cat_raw = req_str(&mut obj, "category", tid)?;
    let cat = ErrorCategory::from_str(&cat_raw)
        .map_err(|e| ipc_invalid(tid, format!("Invalid Channel A error.category: {e}")))?;
    if cat != code.category() {
        return Err(ipc_invalid(
            tid,
            "Channel A error.category does not match error.code",
        ));
    }
    let mut rec_obj = req_obj(&mut obj, "recoverability", tid)?;
    let rec_kind = req_str(&mut rec_obj, "kind", tid)?;
    let retry_after = opt_u64(&mut rec_obj, "retryAfterMs", tid)?;
    if !rec_obj.is_empty() {
        return Err(ipc_invalid(tid, "Unknown field in error.recoverability"));
    }
    let rec = Recoverability::from_wire(&rec_kind, retry_after)
        .map_err(|e| ipc_invalid(tid, format!("Invalid error.recoverability: {e}")))?;

    let user_msg_key = req_str(&mut obj, "userMessageKey", tid)?;
    let msg_params = req_str_map(&mut obj, "messageParams", tid)?;
    if msg_params.len() > MAX_API_ERROR_PARAMS {
        return Err(ipc_invalid(
            tid,
            "Channel A error.messageParams exceeds cap",
        ));
    }
    let raw_actions = req_str_vec(&mut obj, "suggestedActions", tid)?;
    if raw_actions.len() > MAX_API_ERROR_ACTIONS {
        return Err(ipc_invalid(
            tid,
            "Channel A error.suggestedActions exceeds cap",
        ));
    }
    let mut actions = Vec::with_capacity(raw_actions.len());
    for a in raw_actions {
        actions.push(
            SuggestedAction::from_str(&a)
                .map_err(|e| ipc_invalid(tid, format!("Invalid suggestedAction: {e}")))?,
        );
    }
    let tech_detail = req_str(&mut obj, "technicalDetail", tid)?;
    let err_tid_raw = req_str(&mut obj, "traceId", tid)?;
    let err_tid = TraceId::from_str(&err_tid_raw)
        .map_err(|e| ipc_invalid(tid, format!("Invalid error.traceId: {e}")))?;
    if !obj.is_empty() {
        return Err(ipc_invalid(tid, "Unknown field in Channel A error payload"));
    }
    if user_msg_key.trim().is_empty() {
        return Err(ipc_invalid(tid, "Channel A error.userMessageKey is empty"));
    }
    let mut api = ApiError::new(code, err_tid)
        .with_recoverability(rec)
        .with_user_message_key(user_msg_key)
        .with_actions(actions)
        .with_technical_detail(tech_detail);
    for (k, v) in msg_params {
        api = api.with_param(k, v);
    }
    Ok(proto_error_from_api(&api))
}

#[inline(never)]
pub(crate) fn decode_capture_rules(
    mut obj: JsonObj,
    tid: TraceId,
) -> Result<proto::CaptureRules, VortexError> {
    Ok(proto::CaptureRules {
        enabled: req_bool(&mut obj, "enabled", tid)?,
        min_file_size_bytes: req_u64(&mut obj, "minFileSizeBytes", tid)?,
        extensions: req_str_vec(&mut obj, "extensions", tid)?,
        mime_types: req_str_vec(&mut obj, "mimeTypes", tid)?,
        excluded_hosts: req_str_vec(&mut obj, "excludedHosts", tid)?,
        capture_in_incognito: req_bool(&mut obj, "captureInIncognito", tid)?,
    })
}

#[inline(never)]
pub(crate) fn decode_download_handoff(
    mut obj: JsonObj,
    tid: TraceId,
) -> Result<proto::DownloadHandoff, VortexError> {
    Ok(proto::DownloadHandoff {
        url: req_str(&mut obj, "url", tid)?,
        final_url: req_str(&mut obj, "finalUrl", tid)?,
        referrer: req_str(&mut obj, "referrer", tid)?,
        suggested_name: req_str(&mut obj, "suggestedName", tid)?,
        mime_type: req_str(&mut obj, "mimeType", tid)?,
        size_bytes: opt_u64(&mut obj, "sizeBytes", tid)?,
        user_agent: req_str(&mut obj, "userAgent", tid)?,
        cookies: req_str(&mut obj, "cookies", tid)?,
        headers: req_str_map(&mut obj, "headers", tid)?,
        incognito: req_bool(&mut obj, "incognito", tid)?,
        source: req_str(&mut obj, "source", tid)?,
        auto_start: req_bool(&mut obj, "autoStart", tid)?,
        top_level_site: req_str(&mut obj, "topLevelSite", tid)?,
    })
}

#[inline(never)]
pub(crate) fn decode_control_or_error_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<proto::envelope::Body, VortexError> {
    if msg_type == "error" {
        return Ok(proto::envelope::Body::Error(decode_api_error_json(
            payload, tid,
        )?));
    }
    let mut obj = into_obj(payload, msg_type, tid)?;
    match msg_type {
        "hello" => Ok(proto::envelope::Body::Hello(proto::HelloRequest {
            client_kind: req_str(&mut obj, "clientKind", tid)?,
            client_version: req_str(&mut obj, "clientVersion", tid)?,
            min_supported_v: req_u32(&mut obj, "minSupportedV", tid)?,
            max_supported_v: req_u32(&mut obj, "maxSupportedV", tid)?,
            capabilities: default_str_vec(&mut obj, "capabilities", tid)?,
        })),
        "hello.ack" => Ok(proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: req_u32(&mut obj, "negotiatedVersion", tid)?,
            core_version: req_str(&mut obj, "coreVersion", tid)?,
            capabilities: default_str_vec(&mut obj, "capabilities", tid)?,
            capture_rules: Some(decode_capture_rules(
                req_obj(&mut obj, "captureRules", tid)?,
                tid,
            )?),
            language: opt_str(&mut obj, "language", tid)?,
        })),
        "ping" => Ok(proto::envelope::Body::Ping(proto::Ping {
            sent_at_ms: req_i64(&mut obj, "sentAtMs", tid)?,
        })),
        "pong" => Ok(proto::envelope::Body::Pong(proto::Pong {
            echo_sent_at_ms: req_i64(&mut obj, "echoSentAtMs", tid)?,
        })),
        "settings.changed" => Ok(proto::envelope::Body::SettingsChanged(
            proto::SettingsChanged {
                capture_rules: Some(decode_capture_rules(
                    req_obj(&mut obj, "captureRules", tid)?,
                    tid,
                )?),
                language: opt_str(&mut obj, "language", tid)?,
            },
        )),
        "bringToFront" => Ok(proto::envelope::Body::BringToFront(proto::BringToFront {
            open_url: opt_str(&mut obj, "openUrl", tid)?,
        })),
        _ => Err(ipc_invalid(tid, "Unexpected control message dispatch")),
    }
}

#[inline(never)]
pub(crate) fn decode_transfer_or_diag_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<proto::envelope::Body, VortexError> {
    let mut obj = into_obj(payload, msg_type, tid)?;
    match msg_type {
        "download.handoff" => Ok(proto::envelope::Body::DownloadHandoff(
            decode_download_handoff(obj, tid)?,
        )),
        "download.handoffAck" => Ok(proto::envelope::Body::DownloadHandoffAck(
            proto::DownloadHandoffAck {
                download_id: req_str(&mut obj, "downloadId", tid)?,
                accepted: req_bool(&mut obj, "accepted", tid)?,
                duplicate_found: req_bool(&mut obj, "duplicateFound", tid)?,
                fallback_to_browser: req_bool(&mut obj, "fallbackToBrowser", tid)?,
                fallback_reason: req_str(&mut obj, "fallbackReason", tid)?,
            },
        )),
        "download.batch" => {
            let raw_items = req_arr(&mut obj, "items", tid)?;
            let mut items = Vec::with_capacity(raw_items.len());
            for item in raw_items {
                items.push(decode_download_handoff(
                    into_obj(item, "download.batch.item", tid)?,
                    tid,
                )?);
            }
            Ok(proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                items,
            }))
        }
        "diagnostics.dumpReq" => Ok(proto::envelope::Body::DiagnosticsReq(
            proto::DiagnosticsDumpReq {
                max_entries: req_u32(&mut obj, "maxEntries", tid)?,
            },
        )),
        "diagnostics.dumpResp" => Ok(proto::envelope::Body::DiagnosticsResp(
            proto::DiagnosticsDumpResp {
                extension_logs_jsonl: req_str(&mut obj, "extensionLogsJsonl", tid)?,
            },
        )),
        "health.checkReq" => {
            if obj.is_empty() {
                Ok(proto::envelope::Body::HealthReq(proto::HealthCheckReq {}))
            } else {
                Err(ipc_invalid(
                    tid,
                    "health.checkReq payload must be an empty JSON object",
                ))
            }
        }
        "health.checkResp" => Ok(proto::envelope::Body::HealthResp(proto::HealthCheckResp {
            core_ok: req_bool(&mut obj, "coreOk", tid)?,
            db_ok: req_bool(&mut obj, "dbOk", tid)?,
            pipe_ok: req_bool(&mut obj, "pipeOk", tid)?,
            free_disk_bytes: req_u64(&mut obj, "freeDiskBytes", tid)?,
        })),
        _ => Err(ipc_invalid(
            tid,
            "Unexpected transfer/diagnostic message dispatch",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn health_check_req_rejects_non_empty_object_and_accepts_empty() {
        let tid = TraceId::new();
        assert!(matches!(
            decode_transfer_or_diag_json("health.checkReq", json!({}), tid).unwrap(),
            proto::envelope::Body::HealthReq(_)
        ));
        assert_eq!(
            decode_transfer_or_diag_json("health.checkReq", json!({ "extra": 1 }), tid)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
    }
}
