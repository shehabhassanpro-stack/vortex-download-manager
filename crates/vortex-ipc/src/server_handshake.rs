//! IPC async `LengthDelimitedCodec` framing, cumulative `2.0s` `Hello` handshake, and timeout
//! writer helpers extracted from `server.rs` (`C3-056`, `C3-060`, `C3-063`).

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_core::Stream;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ApplicationService, EventBus};
use vortex_error::{ApiError, ErrorCode, SuggestedAction, TraceId, VortexError};
use zeroize::{Zeroize, Zeroizing};

use crate::framing::{
    MAX_PIPE_FRAME_BYTES, MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION, encode_frame,
    negotiate_capabilities, negotiate_version,
};
use crate::proto;
use crate::rate_limit::{GlobalPipeFloodBudget, IpcRateLimiter};
use crate::server::{
    CORE_CAPABILITIES, make_error_reply, make_reply, proto_capture_rules_from_config,
};
use crate::server_rpc::IpcConnectionContext;
use crate::validation::{validate_envelope_header, validate_hello_request};
use crate::validation_fields::zeroize_envelope_secrets;

/// Per-frame write timeout preventing stalled peers from pinning server tasks (`C3-063`).
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Cumulative pre-handshake deadline covering the entire unauthenticated lifetime (`C3-060`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn ipc_length_codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .little_endian()
        .length_field_length(4)
        .max_frame_length(MAX_PIPE_FRAME_BYTES)
        .new_codec()
}

pub(crate) fn consume_budgets(
    client_limiter: &mut IpcRateLimiter,
    global_budget: &GlobalPipeFloodBudget,
    now: std::time::Instant,
    trace_id: TraceId,
) -> AppResult<()> {
    client_limiter.check_and_consume(now, trace_id)?;
    global_budget.check_and_consume(now, trace_id)
}

pub(crate) async fn next_decoded_envelope<R: AsyncRead + Unpin>(
    framed: &mut FramedRead<R, LengthDelimitedCodec>,
) -> Result<Option<proto::Envelope>, VortexError> {
    let item = std::future::poll_fn(|cx| Pin::new(&mut *framed).poll_next(cx)).await;
    let Some(res) = item else {
        return Ok(None);
    };
    let mut bytes = res.map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            TraceId::new(),
            format!("IPC framed read failed: {e}"),
        )
    })?;
    if bytes.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            TraceId::new(),
            "IPC frame length must be >= 1 byte",
        ));
    }
    let copied = Zeroizing::new(bytes.to_vec());
    bytes.as_mut().zeroize();
    proto::Envelope::decode(copied.as_slice())
        .map(Some)
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::IpcFrameInvalid,
                TraceId::new(),
                format!("IPC protobuf decode failed: {e}"),
            )
        })
}

pub(crate) async fn run_hello_handshake<R, W>(
    framed: &mut FramedRead<R, LengthDelimitedCodec>,
    writer: &mut W,
    limiter: &mut IpcRateLimiter,
    global_budget: &Arc<GlobalPipeFloodBudget>,
    app: &Arc<ApplicationService>,
    event_bus: &Arc<dyn EventBus>,
    cancel: &CancellationToken,
) -> Option<IpcConnectionContext>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let read_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        () = tokio::time::sleep_until(deadline) => {
            tracing::warn!("IPC client exceeded 2.0s cumulative Hello handshake deadline");
            return None;
        }
        r = next_decoded_envelope(framed) => r,
    };

    let mut env = match read_res {
        Ok(Some(e)) => e,
        Ok(None) => return None,
        Err(err) => {
            let _ = write_async_frame_timeout(
                writer,
                &make_error_reply("", TraceId::new(), err.as_api_error()),
            )
            .await;
            return None;
        }
    };

    let now = tokio::time::Instant::now().into_std();
    if let Err(rate_err) = consume_budgets(limiter, global_budget, now, TraceId::new()) {
        zeroize_envelope_secrets(&mut env);
        let reply = make_error_reply(
            &env.message_id,
            rate_err.trace_id(),
            rate_err.as_api_error(),
        );
        let _ = write_async_frame_timeout(writer, &reply).await;
        return None;
    }

    let trace_id = match validate_envelope_header(&env) {
        Ok(tid) => tid,
        Err(err) => {
            zeroize_envelope_secrets(&mut env);
            let _ = write_async_frame_timeout(
                writer,
                &make_error_reply("", TraceId::new(), err.as_api_error()),
            )
            .await;
            return None;
        }
    };

    let req_msg_id = env.message_id.clone();
    let Some(proto::envelope::Body::Hello(hello)) = env.body.take() else {
        zeroize_envelope_secrets(&mut env);
        let api = ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)
            .with_technical_detail("HelloRequest handshake must be the first frame");
        let _ =
            write_async_frame_timeout(writer, &make_error_reply(&req_msg_id, trace_id, &api)).await;
        return None;
    };

    negotiate_hello_reply(writer, &req_msg_id, trace_id, hello, app, event_bus).await
}

async fn negotiate_hello_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req_msg_id: &str,
    trace_id: TraceId,
    hello: proto::HelloRequest,
    app: &Arc<ApplicationService>,
    event_bus: &Arc<dyn EventBus>,
) -> Option<IpcConnectionContext> {
    if let Err(err) = validate_hello_request(&hello, trace_id) {
        let _ = write_async_frame_timeout(
            writer,
            &make_error_reply(req_msg_id, trace_id, err.as_api_error()),
        )
        .await;
        return None;
    }

    let Ok(negotiated) = negotiate_version(
        hello.min_supported_v,
        hello.max_supported_v,
        MIN_SUPPORTED_PROTOCOL_VERSION,
        PROTOCOL_VERSION,
        trace_id,
    ) else {
        let api = ApiError::new(ErrorCode::IpcVersionMismatch, trace_id)
            .with_actions(vec![SuggestedAction::UpdateVortex])
            .with_technical_detail("Incompatible IPC protocol version");
        let _ =
            write_async_frame_timeout(writer, &make_error_reply(req_msg_id, trace_id, &api)).await;
        return None;
    };

    let caps = negotiate_capabilities(&hello.capabilities, CORE_CAPABILITIES);
    let cap_set: BTreeSet<String> = caps.iter().cloned().collect();
    let cfg = app.current_config();
    let ack = make_reply(
        req_msg_id,
        trace_id,
        proto::envelope::Body::HelloAck(proto::HelloAck {
            negotiated_version: negotiated,
            core_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: caps,
            capture_rules: Some(proto_capture_rules_from_config(&cfg.capture_rules)),
            language: Some(cfg.language.clone()),
        }),
    );
    if write_async_frame_timeout(writer, &ack).await.is_err() {
        return None;
    }

    Some(IpcConnectionContext {
        negotiated_version: negotiated,
        negotiated_caps: Arc::new(cap_set),
        app: Arc::clone(app),
        event_bus: Arc::clone(event_bus),
    })
}

pub(crate) async fn write_async_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    env: &proto::Envelope,
) -> AppResult<()> {
    let bytes = Zeroizing::new(encode_frame(env, MAX_PIPE_FRAME_BYTES)?);
    let write_fut = async {
        writer.write_all(bytes.as_slice()).await.map_err(|e| {
            VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                TraceId::new(),
                format!("IPC async write failed: {e}"),
            )
        })?;
        writer.flush().await.map_err(|e| {
            VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                TraceId::new(),
                format!("IPC async flush failed: {e}"),
            )
        })
    };
    tokio::time::timeout(WRITE_TIMEOUT, write_fut)
        .await
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                TraceId::new(),
                "IPC async write timed out after 5s",
            )
        })?
}
