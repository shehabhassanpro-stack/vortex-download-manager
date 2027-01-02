//! IPC async `LengthDelimitedCodec` framing, cumulative `2.0s` `Hello` handshake, and timeout
//! writer helpers (`C3-056`, `C3-060`, `C3-063`, `C3-066`).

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

use super::rpc::IpcConnectionContext;
use super::{
    CORE_CAPABILITIES_INTERNAL, ConnectedClientGuard, IpcServerState, make_error_reply, make_reply,
    proto_capture_rules_from_config,
};
use crate::framing::{
    MAX_PIPE_FRAME_BYTES, MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION, encode_frame,
    negotiate_capabilities, negotiate_version,
};
use crate::proto;
use crate::rate_limit::{GlobalPipeFloodBudget, IpcRateLimiter};
use crate::validation::fields::{safe_reply_to, zeroize_envelope_secrets};
use crate::validation::{validate_envelope_header, validate_hello_request};

/// Per-frame write timeout preventing stalled peers from pinning server tasks (`C3-063`).
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Cumulative pre-handshake deadline covering the entire unauthenticated lifetime (`C3-060`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct HandshakeCtx<'a> {
    pub(crate) global_budget: &'a Arc<GlobalPipeFloodBudget>,
    pub(crate) app: &'a Arc<ApplicationService>,
    pub(crate) event_bus: &'a Arc<dyn EventBus>,
    pub(crate) server_state: &'a Arc<IpcServerState>,
    pub(crate) cancel: &'a CancellationToken,
}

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

async fn write_best_effort_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply_to: &str,
    api: &ApiError,
) {
    if let Err(err) = write_async_frame_timeout(writer, &make_error_reply(reply_to, api)).await {
        tracing::debug!(error_code = %err.code(), "IPC handshake error reply write aborted");
    }
}

pub(crate) async fn run_hello_handshake<R, W>(
    framed: &mut FramedRead<R, LengthDelimitedCodec>,
    writer: &mut W,
    limiter: &mut IpcRateLimiter,
    ctx: &HandshakeCtx<'_>,
) -> Option<(IpcConnectionContext, ConnectedClientGuard)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let read_res = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return None,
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
            write_best_effort_error(writer, "", err.as_api_error()).await;
            return None;
        }
    };

    let now = tokio::time::Instant::now().into_std();
    if let Err(rate_err) = consume_budgets(limiter, ctx.global_budget, now, TraceId::new()) {
        zeroize_envelope_secrets(&mut env);
        write_best_effort_error(
            writer,
            safe_reply_to(&env.message_id),
            rate_err.as_api_error(),
        )
        .await;
        return None;
    }

    let trace_id = match validate_envelope_header(&env) {
        Ok(tid) => tid,
        Err(err) => {
            zeroize_envelope_secrets(&mut env);
            write_best_effort_error(writer, safe_reply_to(&env.message_id), err.as_api_error())
                .await;
            return None;
        }
    };

    let req_msg_id = env.message_id.clone();
    let Some(proto::envelope::Body::Hello(hello)) = env.body.take() else {
        zeroize_envelope_secrets(&mut env);
        let api = ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)
            .with_technical_detail("HelloRequest handshake must be the first frame");
        write_best_effort_error(writer, &req_msg_id, &api).await;
        return None;
    };

    negotiate_hello_reply(writer, &req_msg_id, trace_id, hello, ctx).await
}

async fn negotiate_hello_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req_msg_id: &str,
    trace_id: TraceId,
    hello: proto::HelloRequest,
    ctx: &HandshakeCtx<'_>,
) -> Option<(IpcConnectionContext, ConnectedClientGuard)> {
    if let Err(err) = validate_hello_request(&hello, trace_id) {
        write_best_effort_error(writer, req_msg_id, err.as_api_error()).await;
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
        write_best_effort_error(writer, req_msg_id, &api).await;
        return None;
    };

    let caps = negotiate_capabilities(&hello.capabilities, CORE_CAPABILITIES_INTERNAL);
    let cap_set: BTreeSet<String> = caps.iter().cloned().collect();
    let cfg = ctx.app.current_config();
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

    let client_guard = ctx
        .server_state
        .register_authenticated_client(&hello.client_kind);
    Some((
        IpcConnectionContext {
            negotiated_version: negotiated,
            negotiated_caps: Arc::new(cap_set),
            app: Arc::clone(ctx.app),
            event_bus: Arc::clone(ctx.event_bus),
        },
        client_guard,
    ))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn next_decoded_envelope_rejects_zero_length_frame_and_reads_valid_ping() {
        let zero_frame: &[u8] = &[0, 0, 0, 0];
        let mut framed_zero = FramedRead::new(zero_frame, ipc_length_codec());
        assert_eq!(
            next_decoded_envelope(&mut framed_zero)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );

        let ping = make_reply(
            "",
            TraceId::new(),
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 42 }),
        );
        let raw = encode_frame(&ping, MAX_PIPE_FRAME_BYTES).unwrap();
        let mut framed_ok = FramedRead::new(raw.as_slice(), ipc_length_codec());
        assert_eq!(
            next_decoded_envelope(&mut framed_ok).await.unwrap(),
            Some(ping)
        );
        assert_eq!(next_decoded_envelope(&mut framed_ok).await.unwrap(), None);
    }

    #[test]
    fn connected_client_guard_never_leaks_on_drop_or_unwind() {
        let state = Arc::new(IpcServerState::new());
        assert_eq!(state.ipc_client_snapshot(), (0, None));

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state.register_authenticated_client("extension-chrome");
            assert_eq!(
                state.ipc_client_snapshot(),
                (1, Some("extension-chrome".to_owned()))
            );
            panic!("simulated task unwind");
        }));
        assert!(res.is_err());
        assert_eq!(state.ipc_client_snapshot(), (0, None));
    }
}
