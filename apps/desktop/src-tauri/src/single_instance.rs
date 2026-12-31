//! Owner-SID verified Single-Instance IPC forwarding (`C4-002`, `C4-014`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vortex_error::TraceId;
use vortex_ipc::{PROTOCOL_VERSION, SyncPipeClient, proto};
use vortex_platform::{
    query_current_user_validated_sid, user_named_pipe_path, verify_connected_pipe_owner_sid,
};

use crate::runtime_adapters::resolve_runtime_env_overrides;

pub(crate) fn resolve_instance_sid(trace_id: TraceId) -> Option<String> {
    if let Some(override_sid) = resolve_runtime_env_overrides().pipe_sid_override {
        return Some(override_sid);
    }
    query_current_user_validated_sid(trace_id)
        .ok()
        .map(|s| s.as_str().to_owned())
}

pub(crate) fn forward_to_existing_instance_and_exit(sid: &str, cli_url: Option<String>) {
    let tid = TraceId::new();
    let pipe = user_named_pipe_path(sid);
    let Ok(mut client) = SyncPipeClient::connect_verified_with_timeout(
        &pipe,
        Duration::from_millis(500),
        tid,
        |raw_pipe| verify_connected_pipe_owner_sid(raw_pipe, tid),
    ) else {
        tracing::debug!(%tid, "Could not connect to existing Vortex desktop instance pipe");
        return;
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let hello = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: now_ms,
        body: Some(proto::envelope::Body::Hello(proto::HelloRequest {
            client_kind: "desktop".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            min_supported_v: PROTOCOL_VERSION,
            max_supported_v: PROTOCOL_VERSION,
            capabilities: vec!["bring-to-front".to_owned()],
        })),
    };
    if client.send_envelope(&hello).is_err()
        || !matches!(
            client.recv_envelope(),
            Ok(Some(proto::Envelope {
                body: Some(proto::envelope::Body::HelloAck(_)),
                ..
            }))
        )
    {
        tracing::debug!(%tid, "Existing Vortex desktop instance rejected Hello handshake");
        return;
    }
    let env = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: now_ms,
        body: Some(proto::envelope::Body::BringToFront(proto::BringToFront {
            open_url: cli_url,
        })),
    };
    if let Err(err) = client.send_envelope(&env) {
        tracing::debug!(%tid, error_code = %err.code(), "Failed sending BringToFront to existing instance");
        return;
    }
    if let Err(err) = client.recv_envelope() {
        tracing::debug!(%tid, error_code = %err.code(), "No BringToFront ack received from existing instance");
    }
}
