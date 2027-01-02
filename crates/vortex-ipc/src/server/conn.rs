//! Per-connection multiplexed IPC stream driver, push events, and inbound frame guard (`C3-060`, `C3-063`, `C3-066`).

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio::task::JoinSet;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use vortex_application::{AppConfig, AppEvent, AppResult, ApplicationService, EventBus};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use super::handshake::{
    HandshakeCtx, consume_budgets, ipc_length_codec, next_decoded_envelope, run_hello_handshake,
    write_async_frame_timeout,
};
use super::rpc::{IpcConnectionContext, dispatch_rpc_envelope, rpc_kind_label};
use super::{IpcServerState, make_error_reply, proto_capture_rules_from_config, unix_now_ms};
use crate::framing::PROTOCOL_VERSION;
use crate::link_refresh_rpc::build_link_refresh_begin_push;
use crate::proto;
use crate::rate_limit::{GlobalPipeFloodBudget, IpcRateLimiter};
use crate::validation::fields::{safe_reply_to, zeroize_envelope_secrets};
use crate::validation::validate_envelope_header;

/// Maximum concurrent in-flight multiplexed RPC tasks per connection (`C3-063`).
const MAX_INFLIGHT_RPCS_PER_CONN: usize = 8;

/// Outbound reply queue depth per connection (`C3-063`).
const OUTBOUND_CHANNEL_CAPACITY: usize = 64;

/// Services a single bidirectional framed Protobuf IPC connection using a standalone flood budget.
///
/// # Errors
/// Returns [`VortexError`] if framing or I/O fails.
#[cfg(any(test, feature = "test-utils"))]
pub async fn serve_ipc_stream<S>(
    stream: S,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    cancel: CancellationToken,
) -> AppResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let budget = Arc::new(GlobalPipeFloodBudget::new(
        tokio::time::Instant::now().into_std(),
    ));
    serve_ipc_stream_with_budget(
        stream,
        app,
        event_bus,
        budget,
        Arc::new(IpcServerState::new()),
        cancel,
    )
    .await
}

/// Services a single bidirectional framed Protobuf IPC connection sharing `global_budget` (`C3-060`).
///
/// # Errors
/// Returns [`VortexError`] if framing or I/O fails.
pub(crate) async fn serve_ipc_stream_with_budget<S>(
    stream: S,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    global_budget: Arc<GlobalPipeFloodBudget>,
    server_state: Arc<IpcServerState>,
    cancel: CancellationToken,
) -> AppResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut framed = FramedRead::new(read_half, ipc_length_codec());
    let mut limiter = IpcRateLimiter::protocol_default(tokio::time::Instant::now().into_std());
    let cfg_rx = event_bus.subscribe();

    let hs_ctx = HandshakeCtx {
        global_budget: &global_budget,
        app: &app,
        event_bus: &event_bus,
        server_state: &server_state,
        cancel: &cancel,
    };
    let Some((ctx, _client_guard)) =
        run_hello_handshake(&mut framed, &mut write_half, &mut limiter, &hs_ctx).await
    else {
        return Ok(());
    };

    let (outbound_tx, outbound_rx) = mpsc::channel::<proto::Envelope>(OUTBOUND_CHANNEL_CAPACITY);
    let mut session = MultiplexSession {
        framed,
        write_half,
        limiter,
        global_budget,
        cfg_rx,
        outbound_tx,
        outbound_rx,
        rpc_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS_PER_CONN)),
        rpc_tasks: JoinSet::new(),
        ctx,
        cancel,
        bus_open: true,
    };
    session.run().await;
    Ok(())
}

struct MultiplexSession<R, W> {
    framed: FramedRead<R, LengthDelimitedCodec>,
    write_half: W,
    limiter: IpcRateLimiter,
    global_budget: Arc<GlobalPipeFloodBudget>,
    cfg_rx: broadcast::Receiver<AppEvent>,
    outbound_tx: mpsc::Sender<proto::Envelope>,
    outbound_rx: mpsc::Receiver<proto::Envelope>,
    rpc_sem: Arc<Semaphore>,
    rpc_tasks: JoinSet<()>,
    ctx: IpcConnectionContext,
    cancel: CancellationToken,
    bus_open: bool,
}

impl<R, W> MultiplexSession<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    async fn run(&mut self) {
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => break,
                Some(reply) = self.outbound_rx.recv() => {
                    if write_async_frame_timeout(&mut self.write_half, &reply).await.is_err() {
                        break;
                    }
                }
                Some(_) = self.rpc_tasks.join_next(), if !self.rpc_tasks.is_empty() => {}
                ev_res = self.cfg_rx.recv(), if self.bus_open => {
                    if matches!(ev_res, Err(broadcast::error::RecvError::Closed)) {
                        self.bus_open = false;
                    } else if !handle_bus_event(ev_res, &self.ctx, &mut self.write_half).await {
                        break;
                    }
                }
                frame_res = next_decoded_envelope(&mut self.framed) => {
                    if !self.handle_inbound_frame(frame_res).await {
                        break;
                    }
                }
            }
        }

        self.rpc_tasks.abort_all();
        while self.rpc_tasks.join_next().await.is_some() {}
    }

    async fn handle_inbound_frame(
        &mut self,
        frame_res: Result<Option<proto::Envelope>, VortexError>,
    ) -> bool {
        let mut env = match frame_res {
            Ok(Some(e)) => e,
            Ok(None) => return false,
            Err(err) => {
                tracing::warn!(error_code = %err.code(), "Closing IPC client on invalid frame");
                if let Err(write_err) = write_async_frame_timeout(
                    &mut self.write_half,
                    &make_error_reply("", err.as_api_error()),
                )
                .await
                {
                    tracing::debug!(error_code = %write_err.code(), "Failed writing IPC frame error reply");
                }
                return false;
            }
        };

        let now = tokio::time::Instant::now().into_std();
        // Rate-limit FIRST before envelope header validation (`C3-060`); sanitize `reply_to` (`P1 #8`).
        if let Err(rate_err) =
            consume_budgets(&mut self.limiter, &self.global_budget, now, TraceId::new())
        {
            zeroize_envelope_secrets(&mut env);
            let disconnect = self.limiter.record_violation(now);
            let reply = make_error_reply(safe_reply_to(&env.message_id), rate_err.as_api_error());
            let write_ok = write_async_frame_timeout(&mut self.write_half, &reply)
                .await
                .is_ok();
            if disconnect {
                tracing::warn!(
                    error_code = %ErrorCode::IpcRateLimited,
                    strikes = self.limiter.strike_points(),
                    "Disconnecting persistent IPC flooder after decaying strike threshold (TH-32)"
                );
                return false;
            }
            return write_ok;
        }

        let trace_id = match self.validate_post_handshake_header(&mut env, now).await {
            Ok(tid) => tid,
            Err(keep_going) => return keep_going,
        };

        self.spawn_rpc_if_permitted(env, trace_id).await
    }

    async fn validate_post_handshake_header(
        &mut self,
        env: &mut proto::Envelope,
        now: std::time::Instant,
    ) -> Result<TraceId, bool> {
        match validate_envelope_header(env) {
            Ok(tid) if env.protocol_version == self.ctx.negotiated_version => Ok(tid),
            Ok(tid) => {
                zeroize_envelope_secrets(env);
                let disconnect = self.limiter.record_violation(now);
                let api = ApiError::new(ErrorCode::IpcFrameInvalid, tid).with_technical_detail(
                    "Envelope.protocol_version does not match negotiated version",
                );
                let write_ok = write_async_frame_timeout(
                    &mut self.write_half,
                    &make_error_reply(safe_reply_to(&env.message_id), &api),
                )
                .await
                .is_ok();
                Err(!disconnect && write_ok)
            }
            Err(err) => {
                zeroize_envelope_secrets(env);
                let disconnect = self.limiter.record_violation(now);
                let write_ok = write_async_frame_timeout(
                    &mut self.write_half,
                    &make_error_reply(safe_reply_to(&env.message_id), err.as_api_error()),
                )
                .await
                .is_ok();
                Err(!disconnect && write_ok)
            }
        }
    }

    async fn spawn_rpc_if_permitted(
        &mut self,
        mut env: proto::Envelope,
        trace_id: TraceId,
    ) -> bool {
        let Ok(permit) = Arc::clone(&self.rpc_sem).try_acquire_owned() else {
            zeroize_envelope_secrets(&mut env);
            let api = ApiError::new(ErrorCode::IpcRateLimited, trace_id)
                .with_technical_detail("Too many concurrent in-flight IPC RPCs on this connection");
            return write_async_frame_timeout(
                &mut self.write_half,
                &make_error_reply(&env.message_id, &api),
            )
            .await
            .is_ok();
        };

        let kind = env.body.as_ref().map_or("empty", rpc_kind_label);
        let rpc_span = tracing::info_span!(
            "ipc_rpc",
            %trace_id,
            msg_id = %env.message_id,
            kind
        );
        let tx = self.outbound_tx.clone();
        let task_ctx = self.ctx.clone();
        let task_cancel = self.cancel.child_token();
        self.rpc_tasks.spawn(
            async move {
                let _permit = permit;
                let reply = dispatch_rpc_envelope(env, trace_id, task_ctx, task_cancel).await;
                if tx.send(reply).await.is_err() {
                    tracing::debug!(%trace_id, "IPC outbound channel closed before RPC reply");
                }
            }
            .instrument(rpc_span),
        );
        true
    }
}

async fn handle_bus_event<W: AsyncWrite + Unpin>(
    ev_res: Result<AppEvent, broadcast::error::RecvError>,
    ctx: &IpcConnectionContext,
    write_half: &mut W,
) -> bool {
    match ev_res {
        Ok(AppEvent::ConfigChanged(new_cfg)) if ctx.can_receive_settings_push() => {
            write_async_frame_timeout(write_half, &build_settings_changed_push(&new_cfg))
                .await
                .is_ok()
        }
        Ok(AppEvent::LinkRefreshRequested(req)) if ctx.has_cap("link-refresh") => {
            write_async_frame_timeout(write_half, &build_link_refresh_begin_push(&req))
                .await
                .is_ok()
        }
        Ok(_) | Err(broadcast::error::RecvError::Closed) => true,
        Err(broadcast::error::RecvError::Lagged(skipped)) => {
            tracing::warn!(
                skipped,
                "IPC subscriber lagged; pushing state resync signal"
            );
            if ctx.can_receive_settings_push() {
                let cfg = ctx.app.current_config();
                return write_async_frame_timeout(write_half, &build_settings_changed_push(&cfg))
                    .await
                    .is_ok();
            }
            true
        }
    }
}

fn build_settings_changed_push(cfg: &AppConfig) -> proto::Envelope {
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: uuid::Uuid::now_v7().to_string(),
        reply_to: String::new(),
        trace_id: TraceId::new().to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::SettingsChanged(
            proto::SettingsChanged {
                capture_rules: Some(proto_capture_rules_from_config(&cfg.capture_rules)),
                language: Some(cfg.language.clone()),
            },
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn settings_changed_push_carries_protocol_version_and_language() {
        let cfg = AppConfig {
            language: "ar".to_owned(),
            ..AppConfig::default()
        };
        let env = build_settings_changed_push(&cfg);
        assert_eq!(env.protocol_version, PROTOCOL_VERSION);
        assert_eq!(env.reply_to, "");
        match env.body {
            Some(proto::envelope::Body::SettingsChanged(s)) => {
                assert_eq!(s.language.as_deref(), Some("ar"));
                assert!(s.capture_rules.is_some());
            }
            other => panic!("expected SettingsChanged push, got {other:?}"),
        }
    }
}
