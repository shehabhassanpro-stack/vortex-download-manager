//! Async Named Pipe IPC Server (`server` feature — `P1-T24`, `C3-060`, `C3-063`, `C3-066`).
//!
//! Zero `unsafe` inside `vortex-ipc`: delegates Owner-SID DACL (`D:P(A;;GA;;;<USER_SID>)`) +
//! `PIPE_REJECT_REMOTE_CLIENTS` creation to [`PipeServerInstanceFactory`] implemented by `vortex-platform`.

mod conn;
mod handshake;
mod rpc;

#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
use tokio::sync::Semaphore;
#[cfg(windows)]
use tokio::task::JoinSet;
#[cfg(windows)]
use tokio_util::sync::CancellationToken;
use vortex_application::CaptureRulesConfig;
#[cfg(windows)]
use vortex_application::{AppResult, ApplicationService, EventBus};
#[cfg(windows)]
use vortex_error::ErrorCode;
use vortex_error::{ApiError, TraceId};

#[cfg(any(test, feature = "test-utils"))]
pub use self::conn::serve_ipc_stream;
#[cfg(windows)]
use self::conn::serve_ipc_stream_with_budget;
use crate::framing::{PROTOCOL_VERSION, proto_error_from_api};
use crate::proto;
#[cfg(windows)]
use crate::rate_limit::GlobalPipeFloodBudget;

/// Core capability strings advertised during `HelloAck` negotiation (`Protocol-Spec.md` §3).
pub(crate) const CORE_CAPABILITIES_INTERNAL: &[&str] = &[
    "handoff",
    "media",
    "link-refresh",
    "batch-grabber",
    "diag-dump",
    "health-check",
    "bring-to-front",
    "settings-sync",
];

/// Core capability strings exported for integration test verification (`test-utils`).
#[cfg(any(test, feature = "test-utils"))]
pub const CORE_CAPABILITIES: &[&str] = CORE_CAPABILITIES_INTERNAL;

/// Maximum simultaneous Named Pipe client connections allowed (`TH-32` `DoS` defense).
#[cfg(windows)]
const MAX_CONCURRENT_PIPE_CLIENTS: usize = 16;

/// Persistent flooder threshold exported for integration tests (`TH-32`, `C3-060`).
#[cfg(any(test, feature = "test-utils"))]
pub const MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS: u32 = crate::rate_limit::MAX_STRIKE_POINTS;

/// Bounded graceful client-handler drain window on server shutdown (`P1 #10`).
#[cfg(windows)]
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Safe factory port producing Owner-SID-hardened [`NamedPipeServer`] instances (`ADR-006`).
#[cfg(windows)]
pub trait PipeServerInstanceFactory: Send + Sync {
    /// Creates a new [`NamedPipeServer`] instance (`first_instance == true` on initial bind).
    ///
    /// # Errors
    /// Returns [`vortex_error::VortexError`] if SDDL creation or `CreateNamedPipeW` fails.
    fn create_instance(
        &self,
        first_instance: bool,
        trace_id: TraceId,
    ) -> AppResult<NamedPipeServer>;
}

/// Converts [`CaptureRulesConfig`] into wire [`proto::CaptureRules`].
#[must_use]
pub(crate) fn proto_capture_rules_from_config(cfg: &CaptureRulesConfig) -> proto::CaptureRules {
    proto::CaptureRules {
        enabled: cfg.enabled,
        min_file_size_bytes: cfg.min_file_size_bytes.get(),
        extensions: cfg.extensions.clone(),
        mime_types: cfg.mime_types.clone(),
        excluded_hosts: cfg.excluded_hosts.clone(),
        capture_in_incognito: cfg.capture_in_incognito,
    }
}

/// Shared observable state of live authenticated Named Pipe IPC clients (`UI-03`).
///
/// Tracks the active client count (`0..=16`) via an atomic counter paired with an RAII
/// [`ConnectedClientGuard`] and records the most recent authenticated `client_kind` without
/// ever holding a lock across `.await`.
#[derive(Debug, Default)]
pub struct IpcServerState {
    connected_clients: AtomicU32,
    last_client_kind: RwLock<Option<String>>,
}

impl IpcServerState {
    /// Creates an empty [`IpcServerState`] with zero connected clients.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connected_clients: AtomicU32::new(0),
            last_client_kind: RwLock::new(None),
        }
    }

    /// Registers a newly authenticated IPC client session, returning an RAII guard that
    /// decrements `connected_clients` unconditionally on drop (`UI-03`).
    #[must_use]
    pub fn register_authenticated_client(
        self: &Arc<Self>,
        client_kind: &str,
    ) -> ConnectedClientGuard {
        let mut kind_guard = self
            .last_client_kind
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let preserve_existing_ext = kind_guard
            .as_deref()
            .is_some_and(|k| k.starts_with("extension-"))
            && !client_kind.starts_with("extension-");
        if !preserve_existing_ext {
            *kind_guard = Some(client_kind.to_owned());
        }
        self.connected_clients.fetch_add(1, Ordering::AcqRel);
        drop(kind_guard);
        ConnectedClientGuard {
            state: Arc::clone(self),
        }
    }

    /// Returns a lock-light snapshot of `(connected_ipc_clients, active_extension_kind)`.
    #[must_use]
    pub fn ipc_client_snapshot(&self) -> (u32, Option<String>) {
        let count = self.connected_clients.load(Ordering::Acquire);
        if count == 0 {
            return (0, None);
        }
        let kind = self
            .last_client_kind
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        (count, kind)
    }
}

/// RAII session guard ensuring `connected_ipc_clients` always decrements cleanly on exit,
/// error, cancellation, or unwind (`UI-03`).
#[derive(Debug)]
pub struct ConnectedClientGuard {
    state: Arc<IpcServerState>,
}

impl Drop for ConnectedClientGuard {
    fn drop(&mut self) {
        let prev = self.state.connected_clients.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            let mut kind_guard = self
                .state
                .last_client_kind
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if self.state.connected_clients.load(Ordering::Acquire) == 0 {
                *kind_guard = None;
            }
        }
    }
}

#[cfg(windows)]
struct AcceptServices {
    client_slots: Arc<Semaphore>,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    global_budget: Arc<GlobalPipeFloodBudget>,
    server_state: Arc<IpcServerState>,
    shutdown_token: CancellationToken,
}

/// Spawns the resilient multi-client Named Pipe IPC server loop (`P1-T24`, `C3-060`, `C3-063`).
///
/// Dispatches each connected client BEFORE recreating the next pipe instance (so transient
/// `create_instance` backoff never stalls active clients) and drains tracked handlers on shutdown.
///
/// # Errors
/// Returns [`vortex_error::VortexError`] immediately if binding the initial
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` pipe fails.
#[cfg(windows)]
pub fn spawn_ipc_server(
    pipe_factory: Arc<dyn PipeServerInstanceFactory>,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    pipe_active_flag: Arc<AtomicBool>,
    shutdown_token: CancellationToken,
    trace_id: TraceId,
) -> AppResult<tokio::task::JoinHandle<()>> {
    spawn_ipc_server_with_state(
        pipe_factory,
        app,
        event_bus,
        pipe_active_flag,
        Arc::new(IpcServerState::new()),
        shutdown_token,
        trace_id,
    )
}

/// Spawns the multi-client Named Pipe IPC server loop publishing live client telemetry to
/// `server_state` (`UI-03`).
///
/// # Errors
/// Returns [`vortex_error::VortexError`] immediately if binding the initial
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` pipe fails.
#[cfg(windows)]
pub fn spawn_ipc_server_with_state(
    pipe_factory: Arc<dyn PipeServerInstanceFactory>,
    app: Arc<ApplicationService>,
    event_bus: Arc<dyn EventBus>,
    pipe_active_flag: Arc<AtomicBool>,
    server_state: Arc<IpcServerState>,
    shutdown_token: CancellationToken,
    trace_id: TraceId,
) -> AppResult<tokio::task::JoinHandle<()>> {
    let initial_server = pipe_factory.create_instance(true, trace_id)?;
    pipe_active_flag.store(true, Ordering::SeqCst);

    let services = AcceptServices {
        client_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PIPE_CLIENTS)),
        app,
        event_bus,
        global_budget: Arc::new(GlobalPipeFloodBudget::new(
            tokio::time::Instant::now().into_std(),
        )),
        server_state,
        shutdown_token,
    };

    let handle = tokio::spawn(async move {
        let mut current_server = initial_server;
        let mut client_tasks = JoinSet::<()>::new();
        loop {
            let connect_res = tokio::select! {
                biased;
                () = services.shutdown_token.cancelled() => break,
                Some(_) = client_tasks.join_next(), if !client_tasks.is_empty() => continue,
                r = current_server.connect() => r,
            };

            dispatch_connected_pipe_client(
                current_server,
                connect_res,
                &services,
                &mut client_tasks,
            );

            let Some(next_server) = recreate_pipe_with_backoff(
                &pipe_factory,
                &pipe_active_flag,
                &services.shutdown_token,
            )
            .await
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
fn dispatch_connected_pipe_client(
    connected_stream: NamedPipeServer,
    connect_res: std::io::Result<()>,
    services: &AcceptServices,
    client_tasks: &mut JoinSet<()>,
) {
    if let Err(err) = connect_res {
        tracing::warn!(detail = %err, "Named Pipe client connect aborted");
        return;
    }
    let Ok(permit) = Arc::clone(&services.client_slots).try_acquire_owned() else {
        tracing::warn!(
            error_code = %ErrorCode::IpcRateLimited,
            max_clients = MAX_CONCURRENT_PIPE_CLIENTS,
            "Rejecting excess Named Pipe client connection (TH-32 cap reached)"
        );
        drop(connected_stream);
        return;
    };

    let client_app = Arc::clone(&services.app);
    let client_bus = Arc::clone(&services.event_bus);
    let client_budget = Arc::clone(&services.global_budget);
    let client_state = Arc::clone(&services.server_state);
    let client_cancel = services.shutdown_token.child_token();
    client_tasks.spawn(async move {
        let _permit = permit;
        if let Err(err) = serve_ipc_stream_with_budget(
            connected_stream,
            client_app,
            client_bus,
            client_budget,
            client_state,
            client_cancel,
        )
        .await
        {
            tracing::warn!(
                error_code = %err.code(),
                trace_id = %err.trace_id(),
                "Named Pipe client session ended with error"
            );
        }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn make_error_reply_aligns_outer_trace_id_and_capture_rules_maps_fields() {
        let tid = TraceId::new();
        let api = ApiError::new(ErrorCode::IpcFrameInvalid, tid);
        let env = make_error_reply("req-7", &api);
        assert_eq!(env.reply_to, "req-7");
        assert_eq!(env.trace_id, tid.to_string());
        match env.body {
            Some(proto::envelope::Body::Error(e)) => assert_eq!(e.trace_id, tid.to_string()),
            other => panic!("expected Error body, got {other:?}"),
        }

        let cfg = CaptureRulesConfig::default();
        let wire = proto_capture_rules_from_config(&cfg);
        assert_eq!(wire.enabled, cfg.enabled);
        assert_eq!(wire.min_file_size_bytes, cfg.min_file_size_bytes.get());
    }

    #[test]
    fn ipc_server_state_tracks_live_clients_and_raii_guard_decrements_on_drop() {
        let state = Arc::new(IpcServerState::new());
        assert_eq!(state.ipc_client_snapshot(), (0, None));

        let g1 = state.register_authenticated_client("extension-brave");
        assert_eq!(
            state.ipc_client_snapshot(),
            (1, Some("extension-brave".to_owned()))
        );

        let g2 = state.register_authenticated_client("extension-firefox");
        assert_eq!(
            state.ipc_client_snapshot(),
            (2, Some("extension-firefox".to_owned()))
        );

        // Transient non-extension client (e.g. secondary desktop single-instance forward) must not
        // clobber the active extension kind while an extension remains connected.
        let g3 = state.register_authenticated_client("desktop");
        assert_eq!(
            state.ipc_client_snapshot(),
            (3, Some("extension-firefox".to_owned()))
        );

        drop(g3);
        assert_eq!(
            state.ipc_client_snapshot(),
            (2, Some("extension-firefox".to_owned()))
        );

        drop(g2);
        assert_eq!(
            state.ipc_client_snapshot(),
            (1, Some("extension-firefox".to_owned()))
        );

        drop(g1);
        assert_eq!(state.ipc_client_snapshot(), (0, None));
    }
}
