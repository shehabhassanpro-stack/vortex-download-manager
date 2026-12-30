//! Bidirectional Channel A (Native Messaging UTF-8 JSON `camelCase`) ↔ Channel B (`proto::Envelope`)
//! codec and `stdio` binary length-delimited framing (`Protocol-Spec.md` §2.1 & §2.2 / `C3-066`, `C4-034`).

mod codec;
mod decode;
mod encode;
mod link_refresh;
mod media;

use std::io::{Read, Write};

use serde_json::Value;
use vortex_error::{ErrorCode, TraceId, VortexError};
use zeroize::Zeroizing;

use self::codec::{
    JsonObj, default_str, into_obj, ipc_invalid, put_i64, put_str, put_u64, req_i64, req_str,
    req_u32,
};
use self::decode::{decode_control_or_error_json, decode_transfer_or_diag_json};
use self::encode::{encode_control_or_error_json, encode_transfer_or_diag_json};
use self::link_refresh::{decode_link_refresh_json, encode_link_refresh_json};
use self::media::{decode_media_json, encode_media_json};
use crate::framing::{
    MAX_NATIVE_HOST_TO_EXT_BYTES, MAX_PIPE_FRAME_BYTES, read_header_or_clean_eof,
};
use crate::proto;

fn ipc_unreachable(msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::IpcCoreUnreachable, TraceId::new(), msg)
}

/// Converts a Channel A UTF-8 JSON Native Messaging payload into a [`proto::Envelope`].
///
/// # Errors
/// Returns `VTX-IPC-003` (`IpcFrameInvalid`) if JSON syntax, required fields, `ApiError`
/// invariants, or message discriminant are malformed.
pub fn json_bytes_to_proto_envelope(json_bytes: &[u8]) -> Result<proto::Envelope, VortexError> {
    let fallback_tid = TraceId::new();
    let parsed: Value = serde_json::from_slice(json_bytes).map_err(|e| {
        ipc_invalid(
            fallback_tid,
            format!("Invalid Channel A JSON envelope: {e}"),
        )
    })?;
    let mut env_obj = into_obj(parsed, "envelope", fallback_tid)?;
    let trace_id = req_str(&mut env_obj, "traceId", fallback_tid)?;
    let tid = trace_id.parse::<TraceId>().unwrap_or(fallback_tid);

    let v = req_u32(&mut env_obj, "v", tid)?;
    let id = req_str(&mut env_obj, "id", tid)?;
    let reply_to = default_str(&mut env_obj, "replyTo", tid)?;
    let timestamp_ms = req_i64(&mut env_obj, "timestampMs", tid)?;
    let msg_type = req_str(&mut env_obj, "type", tid)?;
    let payload = env_obj
        .remove("payload")
        .ok_or_else(|| ipc_invalid(tid, "Missing Channel A `payload`"))?;

    let body = dispatch_decode(&msg_type, payload, tid)?;
    Ok(proto::Envelope {
        protocol_version: v,
        message_id: id,
        reply_to,
        trace_id,
        timestamp_ms,
        body: Some(body),
    })
}

fn dispatch_decode(
    msg_type: &str,
    payload: Value,
    tid: TraceId,
) -> Result<proto::envelope::Body, VortexError> {
    match msg_type {
        "hello" | "hello.ack" | "ping" | "pong" | "settings.changed" | "bringToFront" | "error" => {
            decode_control_or_error_json(msg_type, payload, tid)
        }
        "download.handoff"
        | "download.handoffAck"
        | "download.batch"
        | "diagnostics.dumpReq"
        | "diagnostics.dumpResp"
        | "health.checkReq"
        | "health.checkResp" => decode_transfer_or_diag_json(msg_type, payload, tid),
        "linkRefresh.begin" | "linkRefresh.candidate" => {
            decode_link_refresh_json(msg_type, payload, tid)?
                .ok_or_else(|| ipc_invalid(tid, "Unsupported Channel A linkRefresh message type"))
        }
        "media.detected" | "media.inspect" | "media.inspectResp" | "media.download"
        | "media.downloadAck" => decode_media_json(msg_type, payload, tid)?
            .ok_or_else(|| ipc_invalid(tid, "Unsupported Channel A media message type")),
        other => Err(ipc_invalid(
            tid,
            format!("Unsupported Channel A message type `{other}`"),
        )),
    }
}

/// Converts a [`proto::Envelope`] into zeroizing Channel A UTF-8 JSON bytes (`<= 1 MiB` enforced on write).
///
/// # Errors
/// Returns `VTX-IPC-003` if `env.body` or required nested structs are missing, `ApiError`
/// discriminants are invalid, or JSON serialization fails.
pub fn proto_envelope_to_json_bytes(
    env: &proto::Envelope,
) -> Result<Zeroizing<Vec<u8>>, VortexError> {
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
    } else if let Some(encoded) = encode_transfer_or_diag_json(body) {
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

    let mut wire = JsonObj::with_capacity(7);
    put_u64(&mut wire, "v", u64::from(env.protocol_version));
    put_str(&mut wire, "id", &env.message_id);
    put_str(&mut wire, "replyTo", &env.reply_to);
    put_str(&mut wire, "traceId", &env.trace_id);
    put_i64(&mut wire, "timestampMs", env.timestamp_ms);
    put_str(&mut wire, "type", msg_type);
    wire.insert("payload".to_owned(), payload);

    serde_json::to_vec(&Value::Object(wire))
        .map(Zeroizing::new)
        .map_err(|e| ipc_invalid(tid, format!("Channel A JSON serialize error: {e}")))
}

/// Reads a single 4-byte LE length-prefixed Native Messaging JSON frame from `reader` into a
/// [`Zeroizing`] buffer (`Ok(None)` strictly on clean `0`-byte EOF; rejects `1..=3` truncated
/// header bytes with `VTX-IPC-003`).
///
/// # Errors
/// Returns `VTX-IPC-003` on truncated/oversized/zero frame or `VTX-IPC-001` on I/O failure.
pub fn read_native_json_frame<R: Read>(
    reader: &mut R,
) -> Result<Option<Zeroizing<Vec<u8>>>, VortexError> {
    let tid = TraceId::new();
    let Some(len_buf) = read_header_or_clean_eof(reader, tid)? else {
        return Ok(None);
    };

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PIPE_FRAME_BYTES {
        return Err(ipc_invalid(
            tid,
            format!(
                "Inbound Native Messaging frame size {len} out of bounds [1, {MAX_PIPE_FRAME_BYTES}]"
            ),
        ));
    }

    let mut payload = Zeroizing::new(vec![0_u8; len]);
    reader
        .read_exact(payload.as_mut_slice())
        .map_err(|e| ipc_invalid(tid, format!("Truncated Native Messaging payload: {e}")))?;
    Ok(Some(payload))
}

/// Writes a single 4-byte LE length-prefixed Native Messaging JSON frame to `writer`,
/// enforcing Chromium's strict **`1 MiB` (`MAX_NATIVE_HOST_TO_EXT_BYTES`)** Host → Extension cap.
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
    use std::io::Cursor;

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
    fn channel_a_json_omits_absent_optionals_rejects_empty_and_truncated_headers() {
        let trace_id: TraceId = "0192f3a4-7000-7000-8000-000000000001".parse().unwrap();

        let hello_ack = make_envelope(proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: 1,
            core_version: "0.1.1".to_owned(),
            capabilities: vec!["handoff".to_owned()],
            capture_rules: Some(sample_capture_rules()),
            language: None,
        }));
        let hello_bytes = proto_envelope_to_json_bytes(&hello_ack).unwrap();
        assert!(!std::str::from_utf8(&hello_bytes).unwrap().contains("null"));
        assert_eq!(
            json_bytes_to_proto_envelope(&hello_bytes).unwrap(),
            hello_ack
        );

        let transient_some = ApiError::new(ErrorCode::NetRateLimited, trace_id)
            .with_recoverability(Recoverability::Transient {
                retry_after_ms: SafeJsUint::try_new(1_500),
            })
            .with_param("host", "cdn.example.com")
            .with_actions(vec![SuggestedAction::Retry])
            .with_technical_detail("HTTP 429");
        let env = make_envelope(proto::envelope::Body::Error(proto_error_from_api(
            &transient_some,
        )));
        let bytes = proto_envelope_to_json_bytes(&env).unwrap();
        assert_eq!(json_bytes_to_proto_envelope(&bytes).unwrap(), env);

        for bad in [
            wrap_channel_a("ping", &json!({})),
            wrap_channel_a("pong", &json!({})),
            wrap_channel_a("diagnostics.dumpReq", &json!({})),
            wrap_channel_a("diagnostics.dumpResp", &json!({})),
            wrap_channel_a("download.handoff", &json!({})),
            wrap_channel_a("bringToFront", &json!({ "openUrl": null })),
        ] {
            assert_eq!(
                json_bytes_to_proto_envelope(&bad).unwrap_err().code(),
                ErrorCode::IpcFrameInvalid
            );
        }

        for n in 1..=3 {
            assert_eq!(
                read_native_json_frame(&mut Cursor::new(vec![0x10_u8; n]))
                    .unwrap_err()
                    .code(),
                ErrorCode::IpcFrameInvalid
            );
        }

        let frozen_bin = include_bytes!("../../tests/golden/v1_api_error.bin");
        let frozen_env = crate::framing::decode_frame(frozen_bin, MAX_PIPE_FRAME_BYTES).unwrap();
        let frozen_json = proto_envelope_to_json_bytes(&frozen_env).unwrap();
        let frozen_str = std::str::from_utf8(&frozen_json).unwrap();
        assert!(
            frozen_str.contains(r#""recoverability":{"kind":"Transient","retryAfterMs":1500}"#),
            "expected frozen Transient retryAfterMs=1500 in {frozen_str}"
        );
        assert_eq!(
            json_bytes_to_proto_envelope(&frozen_json).unwrap(),
            frozen_env
        );
    }
}
