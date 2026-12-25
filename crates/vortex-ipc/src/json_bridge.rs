//! Bidirectional Channel A (Native Messaging UTF-8 JSON `camelCase`) ↔ Channel B (`proto::Envelope`)
//! codec and `stdio` binary length-delimited framing (`Protocol-Spec.md` §2.1 & §2.2 / `P1-T25`, `C4-034`).

use std::collections::BTreeMap;
use std::io::{Read, Write};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use vortex_error::{
    ApiError, ErrorCategory, ErrorCode, MAX_API_ERROR_ACTIONS, MAX_API_ERROR_PARAMS,
    Recoverability, SuggestedAction, TraceId, VortexError,
};

use crate::framing::{MAX_NATIVE_HOST_TO_EXT_BYTES, MAX_PIPE_FRAME_BYTES, proto_error_from_api};
use crate::json_bridge_link_refresh::{decode_link_refresh_json, encode_link_refresh_json};
use crate::json_bridge_media::{decode_media_json, encode_media_json};
use crate::proto;

/// Rejects explicit JSON `null` on optional properties while allowing absent keys (`#[serde(default)]`).
pub(crate) fn deserialize_present_non_null<'de, T, D>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn ipc_invalid(tid: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::IpcFrameInvalid, tid, msg)
}

fn ipc_unreachable(msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::IpcCoreUnreachable, TraceId::new(), msg)
}

macro_rules! define_bi_json {
    ($(#[$meta:meta])* $vis:vis struct $name:ident <=> $proto:ty {
        $($(#[$fmeta:meta])* $field:ident: $ty:ty),+ $(,)?
    }) => {
        #[derive(Debug, Serialize, Deserialize)]
        $(#[$meta])*
        $vis struct $name { $($(#[$fmeta])* $field: $ty,)+ }
        impl From<$proto> for $name {
            fn from(v: $proto) -> Self { Self { $($field: v.$field,)+ } }
        }
        impl From<$name> for $proto {
            fn from(v: $name) -> Self { Self { $($field: v.$field,)+ } }
        }
    };
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsonEnvelope {
    v: u32,
    id: String,
    #[serde(default)]
    reply_to: String,
    trace_id: String,
    timestamp_ms: i64,
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    payload: Value,
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    struct CaptureRulesJson <=> proto::CaptureRules {
        enabled: bool,
        min_file_size_bytes: u64,
        extensions: Vec<String>,
        mime_types: Vec<String>,
        excluded_hosts: Vec<String>,
        capture_in_incognito: bool,
    }
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    struct HelloRequestJson <=> proto::HelloRequest {
        client_kind: String,
        client_version: String,
        min_supported_v: u32,
        max_supported_v: u32,
        #[serde(default)]
        capabilities: Vec<String>,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelloAckJson {
    negotiated_version: u32,
    core_version: String,
    #[serde(default)]
    capabilities: Vec<String>,
    capture_rules: CaptureRulesJson,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    language: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsChangedJson {
    capture_rules: CaptureRulesJson,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    language: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BringToFrontJson {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    open_url: Option<String>,
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct DownloadHandoffJson <=> proto::DownloadHandoff {
        url: String,
        final_url: String,
        referrer: String,
        suggested_name: String,
        mime_type: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_present_non_null"
        )]
        size_bytes: Option<u64>,
        user_agent: String,
        cookies: String,
        headers: BTreeMap<String, String>,
        incognito: bool,
        source: String,
        auto_start: bool,
        top_level_site: String,
    }
}

define_bi_json! {
    #[derive(Default)]
    #[serde(rename_all = "camelCase", default)]
    struct DownloadHandoffAckJson <=> proto::DownloadHandoffAck {
        download_id: String,
        accepted: bool,
        duplicate_found: bool,
        fallback_to_browser: bool,
        fallback_reason: String,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DownloadBatchJson {
    items: Vec<DownloadHandoffJson>,
}

define_bi_json! {
    #[derive(Default)]
    #[serde(rename_all = "camelCase", default)]
    struct HealthCheckRespJson <=> proto::HealthCheckResp {
        core_ok: bool,
        db_ok: bool,
        pipe_ok: bool,
        free_disk_bytes: u64,
    }
}

/// Converts a Channel A UTF-8 JSON Native Messaging payload into a [`proto::Envelope`].
///
/// # Errors
/// Returns `VTX-IPC-003` (`IpcFrameInvalid`) if JSON syntax, required fields, `ApiError`
/// invariants, or message discriminant are malformed.
pub fn json_bytes_to_proto_envelope(json_bytes: &[u8]) -> Result<proto::Envelope, VortexError> {
    let fallback_tid = TraceId::new();
    let raw: RawJsonEnvelope = serde_json::from_slice(json_bytes).map_err(|e| {
        ipc_invalid(
            fallback_tid,
            format!("Invalid Channel A JSON envelope: {e}"),
        )
    })?;
    let tid = raw.trace_id.parse::<TraceId>().unwrap_or(fallback_tid);

    let body = match raw.msg_type.as_str() {
        "hello" | "hello.ack" | "ping" | "pong" | "settings.changed" | "bringToFront" | "error" => {
            decode_control_or_error_json(&raw.msg_type, raw.payload, raw.timestamp_ms, tid)?
        }
        "download.handoff"
        | "download.handoffAck"
        | "download.batch"
        | "diagnostics.dumpReq"
        | "diagnostics.dumpResp"
        | "health.checkReq"
        | "health.checkResp" => decode_transfer_or_diag_json(&raw.msg_type, raw.payload, tid)?,
        "linkRefresh.begin" | "linkRefresh.candidate" => {
            decode_link_refresh_json(&raw.msg_type, raw.payload, tid)?
                .ok_or_else(|| ipc_invalid(tid, "Unsupported Channel A linkRefresh message type"))?
        }
        "media.detected" | "media.inspect" | "media.inspectResp" | "media.download"
        | "media.downloadAck" => decode_media_json(&raw.msg_type, raw.payload, tid)?
            .ok_or_else(|| ipc_invalid(tid, "Unsupported Channel A media message type"))?,
        other => {
            return Err(ipc_invalid(
                tid,
                format!("Unsupported Channel A message type `{other}`"),
            ));
        }
    };

    Ok(proto::Envelope {
        protocol_version: raw.v,
        message_id: raw.id,
        reply_to: raw.reply_to,
        trace_id: raw.trace_id,
        timestamp_ms: raw.timestamp_ms,
        body: Some(body),
    })
}

fn decode_control_or_error_json(
    msg_type: &str,
    payload: Value,
    timestamp_ms: i64,
    tid: TraceId,
) -> Result<proto::envelope::Body, VortexError> {
    match msg_type {
        "hello" => Ok(proto::envelope::Body::Hello(
            parse_payload::<HelloRequestJson>(payload, tid)?.into(),
        )),
        "hello.ack" => {
            let a: HelloAckJson = parse_payload(payload, tid)?;
            Ok(proto::envelope::Body::HelloAck(proto::HelloAck {
                negotiated_version: a.negotiated_version,
                core_version: a.core_version,
                capabilities: a.capabilities,
                capture_rules: Some(a.capture_rules.into()),
                language: a.language,
            }))
        }
        "ping" => {
            let sent = payload
                .get("sentAtMs")
                .and_then(Value::as_i64)
                .unwrap_or(timestamp_ms);
            Ok(proto::envelope::Body::Ping(proto::Ping {
                sent_at_ms: sent,
            }))
        }
        "pong" => {
            let echo = payload
                .get("echoSentAtMs")
                .and_then(Value::as_i64)
                .unwrap_or(timestamp_ms);
            Ok(proto::envelope::Body::Pong(proto::Pong {
                echo_sent_at_ms: echo,
            }))
        }
        "settings.changed" => {
            let s: SettingsChangedJson = parse_payload(payload, tid)?;
            Ok(proto::envelope::Body::SettingsChanged(
                proto::SettingsChanged {
                    capture_rules: Some(s.capture_rules.into()),
                    language: s.language,
                },
            ))
        }
        "bringToFront" => {
            let b: BringToFrontJson = parse_payload(payload, tid)?;
            Ok(proto::envelope::Body::BringToFront(proto::BringToFront {
                open_url: b.open_url,
            }))
        }
        "error" => {
            let api: ApiError = parse_payload(payload, tid)?;
            Ok(proto::envelope::Body::Error(proto_error_from_api(&api)))
        }
        _ => Err(ipc_invalid(tid, "Unexpected control message dispatch")),
    }
}

fn decode_transfer_or_diag_json(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<proto::envelope::Body, VortexError> {
    match msg_type {
        "download.handoff" => Ok(proto::envelope::Body::DownloadHandoff(
            parse_payload::<DownloadHandoffJson>(payload, tid)?.into(),
        )),
        "download.handoffAck" => Ok(proto::envelope::Body::DownloadHandoffAck(
            parse_payload::<DownloadHandoffAckJson>(payload, tid)?.into(),
        )),
        "download.batch" => {
            let b: DownloadBatchJson = parse_payload(payload, tid)?;
            Ok(proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                items: b.items.into_iter().map(Into::into).collect(),
            }))
        }
        "diagnostics.dumpReq" => {
            let max_entries = payload
                .get("maxEntries")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(500);
            Ok(proto::envelope::Body::DiagnosticsReq(
                proto::DiagnosticsDumpReq { max_entries },
            ))
        }
        "diagnostics.dumpResp" => {
            let logs = payload
                .get("extensionLogsJsonl")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(proto::envelope::Body::DiagnosticsResp(
                proto::DiagnosticsDumpResp {
                    extension_logs_jsonl: logs,
                },
            ))
        }
        "health.checkReq" => Ok(proto::envelope::Body::HealthReq(proto::HealthCheckReq {})),
        "health.checkResp" => Ok(proto::envelope::Body::HealthResp(
            parse_payload::<HealthCheckRespJson>(payload, tid)?.into(),
        )),
        _ => Err(ipc_invalid(
            tid,
            "Unexpected transfer/diagnostic message dispatch",
        )),
    }
}

/// Converts a [`proto::Envelope`] into Channel A UTF-8 JSON bytes (`<= 1 MiB` enforced on write).
///
/// # Errors
/// Returns `VTX-IPC-003` if `env.body` or required nested structs (`captureRules`, `candidate`)
/// are missing, `ApiError` discriminants are invalid, or JSON serialization fails.
pub fn proto_envelope_to_json_bytes(env: &proto::Envelope) -> Result<Vec<u8>, VortexError> {
    let tid = env
        .trace_id
        .parse::<TraceId>()
        .unwrap_or_else(|_| TraceId::new());
    let Some(body) = &env.body else {
        return Err(ipc_invalid(
            tid,
            "Cannot serialize empty Envelope.body to Channel A JSON",
        ));
    };

    let (msg_type, payload) = if let Some(encoded) = encode_control_or_error_json(body, tid)? {
        encoded
    } else if let Some(encoded) = encode_transfer_or_diag_json(body, tid)? {
        encoded
    } else if let Some(encoded) = encode_link_refresh_json(body, tid)? {
        encoded
    } else if let Some(encoded) = encode_media_json(body) {
        encoded
    } else {
        return Err(ipc_invalid(
            tid,
            "Unsupported Envelope.body variant for Channel A JSON",
        ));
    };

    let wire = RawJsonEnvelope {
        v: env.protocol_version,
        id: env.message_id.clone(),
        reply_to: env.reply_to.clone(),
        trace_id: env.trace_id.clone(),
        timestamp_ms: env.timestamp_ms,
        msg_type: msg_type.to_owned(),
        payload,
    };

    serde_json::to_vec(&wire)
        .map_err(|e| ipc_invalid(tid, format!("Channel A JSON serialize error: {e}")))
}

fn encode_control_or_error_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::Hello(h) => Ok(Some((
            "hello",
            to_payload_value(&HelloRequestJson::from(h.clone()), tid)?,
        ))),
        proto::envelope::Body::HelloAck(ack) => {
            let rules = ack
                .capture_rules
                .clone()
                .ok_or_else(|| ipc_invalid(tid, "HelloAck.captureRules must be populated"))?;
            let wire = HelloAckJson {
                negotiated_version: ack.negotiated_version,
                core_version: ack.core_version.clone(),
                capabilities: ack.capabilities.clone(),
                capture_rules: rules.into(),
                language: ack.language.clone(),
            };
            Ok(Some(("hello.ack", to_payload_value(&wire, tid)?)))
        }
        proto::envelope::Body::Ping(p) => Ok(Some(("ping", json!({ "sentAtMs": p.sent_at_ms })))),
        proto::envelope::Body::Pong(p) => {
            Ok(Some(("pong", json!({ "echoSentAtMs": p.echo_sent_at_ms }))))
        }
        proto::envelope::Body::SettingsChanged(s) => {
            let rules = s.capture_rules.clone().ok_or_else(|| {
                ipc_invalid(tid, "SettingsChanged.captureRules must be populated")
            })?;
            let wire = SettingsChangedJson {
                capture_rules: rules.into(),
                language: s.language.clone(),
            };
            Ok(Some(("settings.changed", to_payload_value(&wire, tid)?)))
        }
        proto::envelope::Body::BringToFront(b) => {
            let wire = BringToFrontJson {
                open_url: b.open_url.clone(),
            };
            Ok(Some(("bringToFront", to_payload_value(&wire, tid)?)))
        }
        proto::envelope::Body::Error(e) => {
            let api = proto_api_error_to_domain(e, tid)?;
            Ok(Some(("error", to_payload_value(&api, tid)?)))
        }
        _ => Ok(None),
    }
}

fn encode_transfer_or_diag_json(
    body: &proto::envelope::Body,
    tid: TraceId,
) -> Result<Option<(&'static str, Value)>, VortexError> {
    match body {
        proto::envelope::Body::DownloadHandoff(h) => Ok(Some((
            "download.handoff",
            to_payload_value(&DownloadHandoffJson::from(h.clone()), tid)?,
        ))),
        proto::envelope::Body::DownloadHandoffAck(a) => Ok(Some((
            "download.handoffAck",
            to_payload_value(&DownloadHandoffAckJson::from(a.clone()), tid)?,
        ))),
        proto::envelope::Body::DownloadBatch(b) => {
            let wire = DownloadBatchJson {
                items: b.items.iter().cloned().map(Into::into).collect(),
            };
            Ok(Some(("download.batch", to_payload_value(&wire, tid)?)))
        }
        proto::envelope::Body::DiagnosticsReq(r) => Ok(Some((
            "diagnostics.dumpReq",
            json!({ "maxEntries": r.max_entries }),
        ))),
        proto::envelope::Body::DiagnosticsResp(r) => Ok(Some((
            "diagnostics.dumpResp",
            json!({ "extensionLogsJsonl": r.extension_logs_jsonl }),
        ))),
        proto::envelope::Body::HealthReq(_) => Ok(Some(("health.checkReq", json!({})))),
        proto::envelope::Body::HealthResp(h) => Ok(Some((
            "health.checkResp",
            to_payload_value(&HealthCheckRespJson::from(*h), tid)?,
        ))),
        _ => Ok(None),
    }
}

fn proto_api_error_to_domain(
    wire: &proto::ApiError,
    fallback_tid: TraceId,
) -> Result<ApiError, VortexError> {
    let tid: TraceId = wire.trace_id.parse().map_err(|_| {
        ipc_invalid(
            fallback_tid,
            "ApiError.trace_id must be a valid non-nil UUID",
        )
    })?;
    let code: ErrorCode = wire
        .code
        .parse()
        .map_err(|e| ipc_invalid(tid, format!("invalid ApiError.code: {e}")))?;
    let category: ErrorCategory = wire
        .category
        .parse()
        .map_err(|e| ipc_invalid(tid, format!("invalid ApiError.category: {e}")))?;
    if category != code.category() {
        return Err(ipc_invalid(
            tid,
            format!("ApiError.category `{category}` does not match code `{code}`"),
        ));
    }
    let recoverability = Recoverability::from_wire(&wire.recoverability, wire.retry_after_ms)
        .map_err(|e| ipc_invalid(tid, format!("invalid ApiError.recoverability: {e}")))?;
    if wire.user_message_key.trim().is_empty()
        || wire.user_message_key.chars().any(char::is_control)
        || wire.suggested_actions.len() > MAX_API_ERROR_ACTIONS
        || wire.message_params.len() > MAX_API_ERROR_PARAMS
    {
        return Err(ipc_invalid(
            tid,
            "ApiError key, actions, or message_params out of bounds",
        ));
    }
    let actions = wire
        .suggested_actions
        .iter()
        .map(|raw| {
            raw.parse::<SuggestedAction>()
                .map_err(|e| ipc_invalid(tid, format!("invalid ApiError.suggestedActions: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut api = ApiError::new(code, tid)
        .with_recoverability(recoverability)
        .with_user_message_key(&wire.user_message_key)
        .with_actions(actions)
        .with_technical_detail(&wire.technical_detail);
    for (k, v) in &wire.message_params {
        api = api.with_param(k, v);
    }
    Ok(api)
}

fn parse_payload<T: serde::de::DeserializeOwned>(
    val: Value,
    tid: TraceId,
) -> Result<T, VortexError> {
    serde_json::from_value(val)
        .map_err(|e| ipc_invalid(tid, format!("Invalid Channel A payload fields: {e}")))
}

fn to_payload_value<T: Serialize>(value: &T, tid: TraceId) -> Result<Value, VortexError> {
    serde_json::to_value(value)
        .map_err(|e| ipc_invalid(tid, format!("Channel A payload JSON serialize error: {e}")))
}

/// Reads a single 4-byte LE length-prefixed Native Messaging JSON frame from `reader` (`Ok(None)` on clean EOF).
///
/// Enforces `1 <= len <= 4 MiB` (`Protocol-Spec.md` §1).
///
/// # Errors
/// Returns `VTX-IPC-003` on oversized/zero frame or truncated stream.
pub fn read_native_json_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, VortexError> {
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(ipc_unreachable(format!(
                "Native Messaging stdin read failed: {e}"
            )));
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PIPE_FRAME_BYTES {
        return Err(ipc_invalid(
            TraceId::new(),
            format!(
                "Inbound Native Messaging frame size {len} out of bounds [1, {MAX_PIPE_FRAME_BYTES}]"
            ),
        ));
    }

    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        ipc_invalid(
            TraceId::new(),
            format!("Truncated Native Messaging payload: {e}"),
        )
    })?;
    Ok(Some(payload))
}

/// Writes a single 4-byte LE length-prefixed Native Messaging JSON frame to `writer`,
/// enforcing Chromium's strict **`1 MiB` (`MAX_NATIVE_HOST_TO_EXT_BYTES`)** Host → Extension cap!
///
/// # Errors
/// Returns `VTX-IPC-003` if `json_payload` is empty or exceeds `1 MiB`, or on I/O failure.
pub fn write_native_json_frame<W: Write>(
    writer: &mut W,
    json_payload: &[u8],
) -> Result<(), VortexError> {
    let len = json_payload.len();
    if len == 0 || len > MAX_NATIVE_HOST_TO_EXT_BYTES {
        return Err(ipc_invalid(
            TraceId::new(),
            format!(
                "Outbound Host->Ext JSON frame {len} out of bounds [1, {MAX_NATIVE_HOST_TO_EXT_BYTES}]"
            ),
        ));
    }
    let len_u32 = u32::try_from(len).unwrap_or(0);
    writer.write_all(&len_u32.to_le_bytes()).map_err(|e| {
        ipc_unreachable(format!("Native Messaging stdout header write failed: {e}"))
    })?;
    writer.write_all(json_payload).map_err(|e| {
        ipc_unreachable(format!("Native Messaging stdout payload write failed: {e}"))
    })?;
    writer
        .flush()
        .map_err(|e| ipc_unreachable(format!("Native Messaging stdout flush failed: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::{Value, json};
    use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, SuggestedAction, TraceId};

    use super::*;
    use crate::framing::{PROTOCOL_VERSION, proto_error_from_api};

    fn sample_capture_rules() -> proto::CaptureRules {
        proto::CaptureRules {
            enabled: true,
            min_file_size_bytes: 1_048_576,
            extensions: vec!["zip".to_owned()],
            mime_types: vec!["application/zip".to_owned()],
            excluded_hosts: vec!["localhost".to_owned()],
            capture_in_incognito: false,
        }
    }

    fn make_envelope(body: proto::envelope::Body) -> proto::Envelope {
        proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "0192f3a4-7000-7000-8000-000000000010".to_owned(),
            reply_to: String::new(),
            trace_id: "0192f3a4-7000-7000-8000-000000000001".to_owned(),
            timestamp_ms: 1_764_094_000_000,
            body: Some(body),
        }
    }

    #[test]
    fn channel_a_json_omits_absent_optionals_and_unifies_recoverability() {
        let trace_id: TraceId = "0192f3a4-7000-7000-8000-000000000001".parse().unwrap();

        // 1. HelloAck with language: None must omit "language" and never emit null.
        let hello_ack = make_envelope(proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: 1,
            core_version: "0.1.1".to_owned(),
            capabilities: vec!["handoff".to_owned()],
            capture_rules: Some(sample_capture_rules()),
            language: None,
        }));
        let hello_bytes = proto_envelope_to_json_bytes(&hello_ack).unwrap();
        let hello_str = std::str::from_utf8(&hello_bytes).unwrap();
        assert!(
            !hello_str.contains("null"),
            "HelloAck emitted JSON null: {hello_str}"
        );
        assert_eq!(
            json_bytes_to_proto_envelope(&hello_bytes).unwrap(),
            hello_ack
        );

        // 2. HelloAck / SettingsChanged with missing capture_rules must fail with VTX-IPC-003.
        let hello_no_rules = make_envelope(proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: 1,
            core_version: "0.1.1".to_owned(),
            capabilities: vec!["handoff".to_owned()],
            capture_rules: None,
            language: None,
        }));
        assert_eq!(
            proto_envelope_to_json_bytes(&hello_no_rules)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );

        let settings_no_rules = make_envelope(proto::envelope::Body::SettingsChanged(
            proto::SettingsChanged {
                capture_rules: None,
                language: None,
            },
        ));
        assert_eq!(
            proto_envelope_to_json_bytes(&settings_no_rules)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );

        // 3. BringToFront with open_url: None must omit "openUrl" (never emit "openUrl": null).
        let btf = make_envelope(proto::envelope::Body::BringToFront(proto::BringToFront {
            open_url: None,
        }));
        let btf_bytes = proto_envelope_to_json_bytes(&btf).unwrap();
        let btf_str = std::str::from_utf8(&btf_bytes).unwrap();
        assert!(
            !btf_str.contains("openUrl") && !btf_str.contains("null"),
            "BringToFront emitted null openUrl: {btf_str}"
        );
        assert_eq!(json_bytes_to_proto_envelope(&btf_bytes).unwrap(), btf);

        // 4. ApiError with Permanent, Transient(None), Transient(Some(1500)) matches Channel C verbatim.
        let permanent = ApiError::new(ErrorCode::ResNotFound, trace_id)
            .with_recoverability(Recoverability::Permanent)
            .with_technical_detail("HTTP 404");
        let transient_none = ApiError::new(ErrorCode::NetConnectionLost, trace_id)
            .with_recoverability(Recoverability::Transient {
                retry_after_ms: None,
            })
            .with_technical_detail("connection reset");
        let transient_some = ApiError::new(ErrorCode::NetRateLimited, trace_id)
            .with_recoverability(Recoverability::Transient {
                retry_after_ms: SafeJsUint::try_new(1_500),
            })
            .with_param("host", "cdn.example.com")
            .with_actions(vec![SuggestedAction::Retry])
            .with_technical_detail("HTTP 429");

        for api_err in [permanent, transient_none, transient_some] {
            let env = make_envelope(proto::envelope::Body::Error(proto_error_from_api(&api_err)));
            let bytes = proto_envelope_to_json_bytes(&env).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(
                !text.contains("null"),
                "Channel A ApiError emitted JSON null: {text}"
            );
            let parsed: Value = serde_json::from_slice(&bytes).unwrap();
            let payload = parsed.get("payload").unwrap();
            let channel_c = serde_json::to_value(&api_err).unwrap();
            assert_eq!(
                payload, &channel_c,
                "Channel A ApiError JSON must match Channel C verbatim"
            );
            assert!(payload.get("retryAfterMs").is_none());
            assert_eq!(json_bytes_to_proto_envelope(&bytes).unwrap(), env);
        }

        // 5. LinkRefreshCandidate with candidate: None returns Err(IpcFrameInvalid), never null.
        let bad_cand = make_envelope(proto::envelope::Body::LinkRefreshCand(
            proto::LinkRefreshCandidate {
                download_id: "0192f3a4-7000-7000-8000-000000000099".to_owned(),
                candidate: None,
            },
        ));
        assert_eq!(
            proto_envelope_to_json_bytes(&bad_cand).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );
    }

    fn wrap_channel_a(msg_type: &str, payload: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "v": 1,
            "id": "0192f3a4-7000-7000-8000-000000000020",
            "replyTo": "",
            "traceId": "0192f3a4-7000-7000-8000-000000000001",
            "timestampMs": 1_764_094_000_000_i64,
            "type": msg_type,
            "payload": payload,
        }))
        .unwrap()
    }

    #[test]
    fn channel_a_json_rejects_legacy_flat_error_and_unsafe_uint_or_invalid_enums() {
        let trace = "0192f3a4-7000-7000-8000-000000000001";
        let bad_payloads = [
            json!({
                "code": "VTX-NET-004", "category": "Network",
                "recoverability": "Transient", "retryAfterMs": 1500,
                "userMessageKey": "errors.VTX-NET-004", "messageParams": {},
                "suggestedActions": ["Retry"], "technicalDetail": "429", "traceId": trace
            }),
            json!({
                "code": "VTX-NET-004", "category": "Network",
                "recoverability": { "kind": "Transient", "retryAfterMs": null },
                "userMessageKey": "errors.VTX-NET-004", "messageParams": {},
                "suggestedActions": ["Retry"], "technicalDetail": "429", "traceId": trace
            }),
            json!({
                "code": "VTX-NET-004", "category": "Network",
                "recoverability": { "kind": "Transient", "retryAfterMs": 9_007_199_254_740_992_u64 },
                "userMessageKey": "errors.VTX-NET-004", "messageParams": {},
                "suggestedActions": ["Retry"], "technicalDetail": "429", "traceId": trace
            }),
            json!({
                "code": "VTX-RES-001", "category": "Resource",
                "recoverability": { "kind": "Permanent", "retryAfterMs": 500 },
                "userMessageKey": "errors.VTX-RES-001", "messageParams": {},
                "suggestedActions": ["InspectUrl"], "technicalDetail": "404", "traceId": trace
            }),
            json!({
                "code": "VTX-DISK-001", "category": "Network",
                "recoverability": { "kind": "UserActionRequired" },
                "userMessageKey": "errors.VTX-DISK-001", "messageParams": {},
                "suggestedActions": ["ChangeFolder"], "technicalDetail": "full", "traceId": trace
            }),
            json!({
                "code": "VTX-RES-002", "category": "Resource",
                "recoverability": { "kind": "UserActionRequired" },
                "user_message_key": "errors.VTX-RES-002", "message_params": {},
                "suggested_actions": ["RefreshLink"], "technical_detail": "old", "trace_id": trace
            }),
        ];

        for bad in &bad_payloads {
            let bytes = wrap_channel_a("error", bad);
            assert_eq!(
                json_bytes_to_proto_envelope(&bytes).unwrap_err().code(),
                ErrorCode::IpcFrameInvalid
            );
        }
    }

    #[test]
    fn channel_a_json_rejects_null_optionals_scrubs_secrets_and_roundtrips_frozen_v1_api_error() {
        let trace = "0192f3a4-7000-7000-8000-000000000001";

        let invalid_frames = [
            wrap_channel_a(
                "hello.ack",
                &json!({
                    "negotiatedVersion": 1, "coreVersion": "0.1.1",
                    "capabilities": ["handoff"], "captureRules": null
                }),
            ),
            wrap_channel_a(
                "linkRefresh.candidate",
                &json!({
                    "downloadId": "0192f3a4-7000-7000-8000-000000000099", "candidate": null
                }),
            ),
            wrap_channel_a("bringToFront", &json!({ "openUrl": null })),
            wrap_channel_a("download.handoff", &json!({})),
        ];
        for frame in invalid_frames {
            assert_eq!(
                json_bytes_to_proto_envelope(&frame).unwrap_err().code(),
                ErrorCode::IpcFrameInvalid
            );
        }

        let secret_err = wrap_channel_a(
            "error",
            &json!({
                "code": "VTX-NET-002", "category": "Network",
                "recoverability": { "kind": "Transient" },
                "userMessageKey": "errors.VTX-NET-002",
                "messageParams": { "url": "https://user:pass@cdn.test/f?token=RAW_SECRET" },
                "suggestedActions": ["Retry"],
                "technicalDetail": "Authorization: Bearer SUPER_SECRET_JWT",
                "traceId": trace
            }),
        );
        let decoded = json_bytes_to_proto_envelope(&secret_err).unwrap();
        let Some(proto::envelope::Body::Error(e)) = decoded.body else {
            panic!("expected Error body");
        };
        assert!(!e.technical_detail.contains("SUPER_SECRET_JWT"));
        assert!(!e.message_params.get("url").unwrap().contains("RAW_SECRET"));

        let frozen_bin = include_bytes!("../tests/golden/v1_api_error.bin");
        let frozen_env = crate::framing::decode_frame(frozen_bin, MAX_PIPE_FRAME_BYTES).unwrap();
        let frozen_json = proto_envelope_to_json_bytes(&frozen_env).unwrap();
        let frozen_str = std::str::from_utf8(&frozen_json).unwrap();
        assert!(
            !frozen_str.contains("null"),
            "Frozen v1_api_error JSON emitted null: {frozen_str}"
        );
        assert!(frozen_str.contains(r#""recoverability":{"kind":"UserActionRequired"}"#));
        assert_eq!(
            json_bytes_to_proto_envelope(&frozen_json).unwrap(),
            frozen_env
        );
    }
}
