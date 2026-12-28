//! Async Named Pipe IPC Server (`server` feature — `P1-T24`, `C3-056`, `C3-060`, `C3-061`, `C3-062`, `C3-063`).
//!
//! Zero `unsafe` inside `vortex-ipc`: delegates Owner-SID DACL (`D:P(A;;GA;;;<USER_SID>)`) +
//! `PIPE_REJECT_REMOTE_CLIENTS` creation to [`PipeServerInstanceFactory`] implemented by `vortex-platform`.

use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio::task::JoinSet;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use vortex_application::{
    AppConfig, AppEvent, AppResult, ApplicationService, CaptureRulesConfig, EventBus,
};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::framing::{PROTOCOL_VERSION, proto_error_from_api};
use crate::link_refresh_rpc::build_link_refresh_begin_push;
use crate::proto;
use crate::rate_limit::{GlobalPipeFloodBudget, IpcRateLimiter};
use crate::server_handshake::{
    consume_budgets, ipc_length_codec, next_decoded_envelope, run_hello_handshake,
    write_async_frame_timeout,
};
use crate::server_rpc::{IpcConnectionContext, dispatch_rpc_envelope, rpc_kind_label};
use crate::validation::validate_envelope_header;
use crate::validation_fields::{safe_reply_to, zeroize_envelope_secrets};

/// Core capability strings advertised during `HelloAck` negotiation (`Protocol-Spec.md` §3).
pub const CORE_CAPABILITIES: &[&str] = &[
    "handoff",
    "media",
    "link-refresh",
    "batch-grabber",
    "diag-dump",
    "health-check",
    "bring-to-front",
    "settings-sync",
];

/// Maximum simultaneous Named Pipe client connections allowed (`TH-32` `DoS` defense).
pub const MAX_CONCURRENT_PIPE_CLIENTS: usize = 16;

/// Persistent flooder threshold: after this many strike points, disconnect (`TH-32`, `C3-060`).
pub const MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS: u32 = crate::rate_limit::MAX_STRIKE_POINTS;

/// Maximum concurrent in-flight multiplexed RPC tasks per connection (`C3-063`).
const MAX_INFLIGHT_RPCS_PER_CONN: usize = 8;

/// Outbound reply queue depth per connection (`C3-063`).
const OUTBOUND_CHANNEL_CAPACITY: usize = 64;

/// Bounded graceful client-handler drain window on server shutdown (`P1 #10`).
#[cfg(windows)]
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Safe factory port producing Owner-SID-hardened [`NamedPipeServer`] instances (`ADR-006`).
#[cfg(windows)]
pub trait PipeServerInstanceFactory: Send + Sync {
    /// Creates a new [`NamedPipeServer`] instance (`first_instance == true` on initial bind).
    ///
    /// # Errors
    /// Returns [`VortexError`] if SDDL creation or `CreateNamedPipeW` fails.
    fn create_instance(
        &self,
        first_instance: bool,
        trace_id: TraceId,
    ) -> AppResult<NamedPipeServer>;
}

/// Converts [`CaptureRulesConfig`] into wire [`proto::CaptureRules`].
#[must_use]
pub fn proto_capture_rules_from_config(cfg: &CaptureRulesConfig) -> proto::CaptureRules {
    proto::CaptureRules {
        enabled: cfg.enabled,
        min_file_size_bytes: cfg.min_file_size_bytes.get(),
        extensions: cfg.extensions.clone(),
        mime_types: cfg.mime_types.clone(),
        excluded_hosts: cfg.excluded_hosts.clone(),
        capture_in_incognito: cfg.capture_in_incognito,
    }
}

/// Spawns the resilient multi-client Named Pipe IPC server loop (`P1-T24`, `C3-060`, `C3-063`).
///
/// Dispatches each connected client BEFORE recreating the next pipe instance (so transient
/// `create_instance` backoff never stalls active clients) and drains tracked handlers on shutdown.
///
/// # Errors
/// Returns [`VortexError`] immediately if binding the initial `FILE_FLAG_FIRST_PIPE_INSTANCE` pipe fails.
#[cfg(windows)]
pub fn spawn_ipc_server(
    pipe_factory: Arc<dyn PipeServerInstanceFactory>,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    pipe_active_flag: Arc<AtomicBool>,
    shutdown_token: CancellationToken,
    trace_id: TraceId,
) -> AppResult<tokio::task::JoinHandle<()>> {
    let initial_server = pipe_factory.create_instance(true, trace_id)?;
    pipe_active_flag.store(true, Ordering::SeqCst);

    let client_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_PIPE_CLIENTS));
    let global_budget = Arc::new(GlobalPipeFloodBudget::new(
        tokio::time::Instant::now().into_std(),
    ));

    let handle = tokio::spawn(async move {
        let mut current_server = initial_server;
        let mut client_tasks = JoinSet::<()>::new();
        loop {
            let connect_res = tokio::select! {
                biased;
                () = shutdown_token.cancelled() => break,
                Some(_) = client_tasks.join_next(), if !client_tasks.is_empty() => continue,
                r = current_server.connect() => r,
            };

            dispatch_connected_pipe_client(
                current_server,
                connect_res,
                &client_slots,
                &mut client_tasks,
                &app,
                &event_bus,
                &global_budget,
                &shutdown_token,
            );

            let Some(next_server) =
                recreate_pipe_with_backoff(&pipe_factory, &pipe_active_flag, &shutdown_token).await
            else {
                break;
            };
            current_server = next_server;
        }
        pipe_active_flag.store(false, Ordering::SeqCst);
        drain_client_tasks(&mut client_tasks, SHUTDOWN_DRAIN_TIMEOUT).await;
    });

    Ok(handle)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn dispatch_connected_pipe_client(
    connected_stream: NamedPipeServer,
    connect_res: std::io::Result<()>,
    client_slots: &Arc<Semaphore>,
    client_tasks: &mut JoinSet<()>,
    app: &Arc<ApplicationService>,
    event_bus: &Arc<dyn EventBus>,
    global_budget: &Arc<GlobalPipeFloodBudget>,
    shutdown_token: &CancellationToken,
) {
    if let Err(err) = connect_res {
        tracing::warn!(detail = %err, "Named Pipe client connect aborted");
        return;
    }
    let Ok(permit) = Arc::clone(client_slots).try_acquire_owned() else {
        tracing::warn!(
            error_code = %ErrorCode::IpcRateLimited,
            max_clients = MAX_CONCURRENT_PIPE_CLIENTS,
            "Rejecting excess Named Pipe client connection (TH-32 cap reached)"
        );
        drop(connected_stream);
        return;
    };

    let client_app = Arc::clone(app);
    let client_bus = Arc::clone(event_bus);
    let client_budget = Arc::clone(global_budget);
    let client_cancel = shutdown_token.child_token();
    client_tasks.spawn(async move {
        let _permit = permit;
        let _ = serve_ipc_stream_with_budget(
            connected_stream,
            client_app,
            client_bus,
            client_budget,
            client_cancel,
        )
        .await;
    });
}

#[cfg(windows)]
async fn drain_client_tasks(client_tasks: &mut JoinSet<()>, timeout: Duration) {
    let drain_fut = async { while client_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(timeout, drain_fut).await.is_err() {
        client_tasks.abort_all();
        while client_tasks.join_next().await.is_some() {}
    }
}

#[cfg(windows)]
async fn recreate_pipe_with_backoff(
    pipe_factory: &Arc<dyn PipeServerInstanceFactory>,
    pipe_active_flag: &Arc<AtomicBool>,
    shutdown: &CancellationToken,
) -> Option<NamedPipeServer> {
    let mut backoff = Duration::from_millis(50);
    loop {
        match pipe_factory.create_instance(false, TraceId::new()) {
            Ok(srv) => {
                pipe_active_flag.store(true, Ordering::SeqCst);
                return Some(srv);
            }
            Err(err) => {
                pipe_active_flag.store(false, Ordering::SeqCst);
                tracing::error!(
                    error_code = %err.code(),
                    retry_ms = backoff.as_millis(),
                    "Transient failure creating next Named Pipe instance; backing off"
                );
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return None,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Services a single bidirectional framed Protobuf IPC connection using a standalone flood budget.
///
/// # Errors
/// Returns [`VortexError`] if framing or I/O fails.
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
    serve_ipc_stream_with_budget(stream, app, event_bus, budget, cancel).await
}

/// Services a single bidirectional framed Protobuf IPC connection sharing `global_budget` (`C3-060`).
///
/// # Errors
/// Returns [`VortexError`] if framing or I/O fails.
pub async fn serve_ipc_stream_with_budget<S>(
    stream: S,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    global_budget: Arc<GlobalPipeFloodBudget>,
    cancel: CancellationToken,
) -> AppResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut framed = FramedRead::new(read_half, ipc_length_codec());
    let mut limiter = IpcRateLimiter::protocol_default(tokio::time::Instant::now().into_std());
    let cfg_rx = event_bus.subscribe();

    let Some(ctx) = run_hello_handshake(
        &mut framed,
        &mut write_half,
        &mut limiter,
        &global_budget,
        &app,
        &event_bus,
        &cancel,
    )
    .await
    else {
        return Ok(());
    };

    run_multiplexed_loop(
        framed,
        write_half,
        limiter,
        global_budget,
        cfg_rx,
        ctx,
        cancel,
    )
    .await;
    Ok(())
}

async fn run_multiplexed_loop<R, W>(
    mut framed: FramedRead<R, LengthDelimitedCodec>,
    mut write_half: W,
    mut limiter: IpcRateLimiter,
    global_budget: Arc<GlobalPipeFloodBudget>,
    mut cfg_rx: broadcast::Receiver<AppEvent>,
    ctx: IpcConnectionContext,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (outbound_tx, mut outbound_rx) =
        mpsc::channel::<proto::Envelope>(OUTBOUND_CHANNEL_CAPACITY);
    let rpc_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS_PER_CONN));
    let mut rpc_tasks = JoinSet::<()>::new();
    let mut bus_open = true;

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(reply) = outbound_rx.recv() => {
                if write_async_frame_timeout(&mut write_half, &reply).await.is_err() {
                    break;
                }
            }
            Some(_) = rpc_tasks.join_next(), if !rpc_tasks.is_empty() => {}
            ev_res = cfg_rx.recv(), if bus_open => {
                if matches!(ev_res, Err(broadcast::error::RecvError::Closed)) {
                    bus_open = false;
                } else if !handle_bus_event(ev_res, &ctx, &mut write_half).await {
                    break;
                }
            }
            frame_res = next_decoded_envelope(&mut framed) => {
                let keep_going = handle_inbound_frame(
                    frame_res,
                    &mut limiter,
                    &global_budget,
                    &rpc_sem,
                    &mut rpc_tasks,
                    &outbound_tx,
                    &mut write_half,
                    &ctx,
                    &cancel,
                )
                .await;
                if !keep_going {
                    break;
                }
            }
        }
    }

    rpc_tasks.abort_all();
    while rpc_tasks.join_next().await.is_some() {}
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

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_frame<W: AsyncWrite + Unpin>(
    frame_res: Result<Option<proto::Envelope>, VortexError>,
    limiter: &mut IpcRateLimiter,
    global_budget: &Arc<GlobalPipeFloodBudget>,
    rpc_sem: &Arc<Semaphore>,
    rpc_tasks: &mut JoinSet<()>,
    outbound_tx: &mpsc::Sender<proto::Envelope>,
    write_half: &mut W,
    ctx: &IpcConnectionContext,
    cancel: &CancellationToken,
) -> bool {
    let mut env = match frame_res {
        Ok(Some(e)) => e,
        Ok(None) => return false,
        Err(err) => {
            tracing::warn!(error_code = %err.code(), "Closing IPC client on invalid frame");
            let _ =
                write_async_frame_timeout(write_half, &make_error_reply("", err.as_api_error()))
                    .await;
            return false;
        }
    };

    let now = tokio::time::Instant::now().into_std();
    // Rate-limit FIRST before envelope header validation (`C3-060`); sanitize `reply_to` (`P1 #8`).
    if let Err(rate_err) = consume_budgets(limiter, global_budget, now, TraceId::new()) {
        zeroize_envelope_secrets(&mut env);
        let disconnect = limiter.record_violation(now);
        let reply = make_error_reply(safe_reply_to(&env.message_id), rate_err.as_api_error());
        let write_ok = write_async_frame_timeout(write_half, &reply).await.is_ok();
        if disconnect {
            tracing::warn!(
                error_code = %ErrorCode::IpcRateLimited,
                strikes = limiter.strike_points(),
                "Disconnecting persistent IPC flooder after decaying strike threshold (TH-32)"
            );
            return false;
        }
        return write_ok;
    }

    let trace_id = match validate_post_handshake_header(
        &mut env,
        ctx.negotiated_version,
        limiter,
        now,
        write_half,
    )
    .await
    {
        Ok(tid) => tid,
        Err(keep_going) => return keep_going,
    };

    spawn_rpc_if_permitted(
        env,
        trace_id,
        rpc_sem,
        rpc_tasks,
        outbound_tx,
        write_half,
        ctx,
        cancel,
    )
    .await
}

async fn validate_post_handshake_header<W: AsyncWrite + Unpin>(
    env: &mut proto::Envelope,
    negotiated_version: u32,
    limiter: &mut IpcRateLimiter,
    now: std::time::Instant,
    write_half: &mut W,
) -> Result<TraceId, bool> {
    match validate_envelope_header(env) {
        Ok(tid) if env.protocol_version == negotiated_version => Ok(tid),
        Ok(tid) => {
            zeroize_envelope_secrets(env);
            let disconnect = limiter.record_violation(now);
            let api = ApiError::new(ErrorCode::IpcFrameInvalid, tid).with_technical_detail(
                "Envelope.protocol_version does not match negotiated version",
            );
            let write_ok = write_async_frame_timeout(
                write_half,
                &make_error_reply(safe_reply_to(&env.message_id), &api),
            )
            .await
            .is_ok();
            Err(!disconnect && write_ok)
        }
        Err(err) => {
            zeroize_envelope_secrets(env);
            let disconnect = limiter.record_violation(now);
            let write_ok = write_async_frame_timeout(
                write_half,
                &make_error_reply(safe_reply_to(&env.message_id), err.as_api_error()),
            )
            .await
            .is_ok();
            Err(!disconnect && write_ok)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_rpc_if_permitted<W: AsyncWrite + Unpin>(
    mut env: proto::Envelope,
    trace_id: TraceId,
    rpc_sem: &Arc<Semaphore>,
    rpc_tasks: &mut JoinSet<()>,
    outbound_tx: &mpsc::Sender<proto::Envelope>,
    write_half: &mut W,
    ctx: &IpcConnectionContext,
    cancel: &CancellationToken,
) -> bool {
    let Ok(permit) = Arc::clone(rpc_sem).try_acquire_owned() else {
        zeroize_envelope_secrets(&mut env);
        let api = ApiError::new(ErrorCode::IpcRateLimited, trace_id)
            .with_technical_detail("Too many concurrent in-flight IPC RPCs on this connection");
        return write_async_frame_timeout(write_half, &make_error_reply(&env.message_id, &api))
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
    let tx = outbound_tx.clone();
    let task_ctx = ctx.clone();
    let task_cancel = cancel.child_token();
    rpc_tasks.spawn(
        async move {
            let _permit = permit;
            let reply = dispatch_rpc_envelope(env, trace_id, task_ctx, task_cancel).await;
            let _ = tx.send(reply).await;
        }
        .instrument(rpc_span),
    );
    true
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

pub(crate) fn make_reply(
    reply_to: &str,
    trace_id: TraceId,
    body: proto::envelope::Body,
) -> proto::Envelope {
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: uuid::Uuid::now_v7().to_string(),
        reply_to: reply_to.to_owned(),
        trace_id: trace_id.to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(body),
    }
}

/// Builds an error reply envelope whose outer `trace_id` ALWAYS matches `api.trace_id()` (`P1 #8`).
pub(crate) fn make_error_reply(reply_to: &str, api: &ApiError) -> proto::Envelope {
    make_reply(
        reply_to,
        api.trace_id(),
        proto::envelope::Body::Error(proto_error_from_api(api)),
    )
}

pub(crate) fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
