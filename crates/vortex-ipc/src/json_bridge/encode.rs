//! Channel A JSON encoders for core control, transfer, health, and error envelopes (`C3-066`, `C3-067`).

use serde_json::Value;
use vortex_error::{ApiError, TraceId, VortexError};

use super::codec::{
    JsonObj, ipc_invalid, put_bool, put_i64, put_opt_str, put_opt_u64, put_str, put_str_map,
    put_str_vec, put_u64,
};
use crate::framing::proto_error_to_api_with_fallback;
use crate::proto;

#[inline(never)]
fn encode_api_error_json(api: &ApiError) -> Value {
    let mut rec = JsonObj::with_capacity(2);
    put_str(&mut rec, "kind", api.recoverability().kind_str());
    put_opt_u64(
        &mut rec,
        "retryAfterMs",
        api.recoverability().retry_after_ms(),
    );

    let mut params = JsonObj::with_capacity(api.message_params().len());
    for (k, v) in api.message_params() {
        params.insert(k.clone(), Value::String(v.clone()));
    }
    let actions = api
        .suggested_actions()
        .iter()
        .map(|a| Value::String(a.as_str().to_owned()))
        .collect();

    let mut obj = JsonObj::with_capacity(8);
    put_str(&mut obj, "code", api.code().as_str());
    put_str(&mut obj, "category", api.category().as_str());
    obj.insert("recoverability".to_owned(), Value::Object(rec));
    put_str(&mut obj, "userMessageKey", api.user_message_key());
    obj.insert("messageParams".to_owned(), Value::Object(params));
    obj.insert("suggestedActions".to_owned(), Value::Array(actions));
    put_str(&mut obj, "technicalDetail", api.technical_detail());
    put_str(&mut obj, "traceId", &api.trace_id().to_string());
    Value::Object(obj)
}

#[inline(never)]
pub(crate) fn encode_capture_rules(r: &proto::CaptureRules) -> Value {
    let mut obj = JsonObj::with_capacity(6);
    put_bool(&mut obj, "enabled", r.enabled);
    put_u64(&mut obj, "minFileSizeBytes", r.min_file_size_bytes);
    put_str_vec(&mut obj, "extensions", &r.extensions);
    put_str_vec(&mut obj, "mimeTypes", &r.mime_types);
    put_str_vec(&mut obj, "excludedHosts", &r.excluded_hosts);
    put_bool(&mut obj, "captureInIncognito", r.capture_in_incognito);
    Value::Object(obj)
}

#[inline(never)]
pub(crate) fn encode_download_handoff(h: &proto::DownloadHandoff) -> Value {
    let mut obj = JsonObj::with_capacity(13);
    put_str(&mut obj, "url", &h.url);
    put_str(&mut obj, "finalUrl", &h.final_url);
    put_str(&mut obj, "referrer", &h.referrer);
    put_str(&mut obj, "suggestedName", &h.suggested_name);
    put_str(&mut obj, "mimeType", &h.mime_type);
    put_opt_u64(&mut obj, "sizeBytes", h.size_bytes);
    put_str(&mut obj, "userAgent", &h.user_agent);
    put_str(&mut obj, "cookies", &h.cookies);
    put_str_map(&mut obj, "headers", &h.headers);
    put_bool(&mut obj, "incognito", h.incognito);
    put_str(&mut obj, "source", &h.source);
    put_bool(&mut obj, "autoStart", h.auto_start);
    put_str(&mut obj, "topLevelSite", &h.top_level_site);
    Value::Object(obj)
}

#[inline(never)]
pub(crate) fn encode_control_or_error_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::Hello(h) => {
            let mut obj = JsonObj::with_capacity(5);
            put_str(&mut obj, "clientKind", &h.client_kind);
            put_str(&mut obj, "clientVersion", &h.client_version);
            put_u64(&mut obj, "minSupportedV", u64::from(h.min_supported_v));
            put_u64(&mut obj, "maxSupportedV", u64::from(h.max_supported_v));
            put_str_vec(&mut obj, "capabilities", &h.capabilities);
            Ok(Some(("hello", Value::Object(obj))))
        }
        proto::envelope::Body::HelloAck(ack) => {
            let rules = ack
                .capture_rules
                .as_ref()
                .ok_or_else(|| ipc_invalid(tid, "HelloAck.captureRules must be populated"))?;
            let mut obj = JsonObj::with_capacity(5);
            put_u64(
                &mut obj,
                "negotiatedVersion",
                u64::from(ack.negotiated_version),
            );
            put_str(&mut obj, "coreVersion", &ack.core_version);
            put_str_vec(&mut obj, "capabilities", &ack.capabilities);
            obj.insert("captureRules".to_owned(), encode_capture_rules(rules));
            put_opt_str(&mut obj, "language", ack.language.as_deref());
            Ok(Some(("hello.ack", Value::Object(obj))))
        }
        proto::envelope::Body::Ping(p) => {
            let mut obj = JsonObj::with_capacity(1);
            put_i64(&mut obj, "sentAtMs", p.sent_at_ms);
            Ok(Some(("ping", Value::Object(obj))))
        }
        proto::envelope::Body::Pong(p) => {
            let mut obj = JsonObj::with_capacity(1);
            put_i64(&mut obj, "echoSentAtMs", p.echo_sent_at_ms);
            Ok(Some(("pong", Value::Object(obj))))
        }
        proto::envelope::Body::SettingsChanged(s) => {
            let rules = s.capture_rules.as_ref().ok_or_else(|| {
                ipc_invalid(tid, "SettingsChanged.captureRules must be populated")
            })?;
            let mut obj = JsonObj::with_capacity(2);
            obj.insert("captureRules".to_owned(), encode_capture_rules(rules));
            put_opt_str(&mut obj, "language", s.language.as_deref());
            Ok(Some(("settings.changed", Value::Object(obj))))
        }
        proto::envelope::Body::BringToFront(b) => {
            let mut obj = JsonObj::with_capacity(1);
            put_opt_str(&mut obj, "openUrl", b.open_url.as_deref());
            Ok(Some(("bringToFront", Value::Object(obj))))
        }
        proto::envelope::Body::Error(e) => {
            let api = proto_error_to_api_with_fallback(e, tid)?;
            Ok(Some(("error", encode_api_error_json(&api))))
        }
        _ => Ok(None),
    }
}

#[inline(never)]
pub(crate) fn encode_transfer_or_diag_json(
    body: &proto::envelope::Body,
) -> Option<(&'static str, Value)> {
    match body {
        proto::envelope::Body::DownloadHandoff(h) => {
            Some(("download.handoff", encode_download_handoff(h)))
        }
        proto::envelope::Body::DownloadHandoffAck(a) => {
            let mut obj = JsonObj::with_capacity(5);
            put_str(&mut obj, "downloadId", &a.download_id);
            put_bool(&mut obj, "accepted", a.accepted);
            put_bool(&mut obj, "duplicateFound", a.duplicate_found);
            put_bool(&mut obj, "fallbackToBrowser", a.fallback_to_browser);
            put_str(&mut obj, "fallbackReason", &a.fallback_reason);
            Some(("download.handoffAck", Value::Object(obj)))
        }
        proto::envelope::Body::DownloadBatch(b) => {
            let mut obj = JsonObj::with_capacity(1);
            obj.insert(
                "items".to_owned(),
                Value::Array(b.items.iter().map(encode_download_handoff).collect()),
            );
            Some(("download.batch", Value::Object(obj)))
        }
        proto::envelope::Body::DiagnosticsReq(r) => {
            let mut obj = JsonObj::with_capacity(1);
            put_u64(&mut obj, "maxEntries", u64::from(r.max_entries));
            Some(("diagnostics.dumpReq", Value::Object(obj)))
        }
        proto::envelope::Body::DiagnosticsResp(r) => {
            let mut obj = JsonObj::with_capacity(1);
            put_str(&mut obj, "extensionLogsJsonl", &r.extension_logs_jsonl);
            Some(("diagnostics.dumpResp", Value::Object(obj)))
        }
        proto::envelope::Body::HealthReq(_) => {
            Some(("health.checkReq", Value::Object(JsonObj::new())))
        }
        proto::envelope::Body::HealthResp(h) => {
            let mut obj = JsonObj::with_capacity(4);
            put_bool(&mut obj, "coreOk", h.core_ok);
            put_bool(&mut obj, "dbOk", h.db_ok);
            put_bool(&mut obj, "pipeOk", h.pipe_ok);
            put_u64(&mut obj, "freeDiskBytes", h.free_disk_bytes);
            Some(("health.checkResp", Value::Object(obj)))
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn hello_ack_and_settings_changed_reject_missing_capture_rules() {
        let tid = TraceId::new();
        let missing_ack = proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: 1,
            core_version: "0.1.1".to_owned(),
            capabilities: vec![],
            capture_rules: None,
            language: None,
        });
        assert_eq!(
            encode_control_or_error_json(&missing_ack, tid)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        let missing_cfg = proto::envelope::Body::SettingsChanged(proto::SettingsChanged {
            capture_rules: None,
            language: Some("en".to_owned()),
        });
        assert_eq!(
            encode_control_or_error_json(&missing_cfg, tid)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
    }
}
