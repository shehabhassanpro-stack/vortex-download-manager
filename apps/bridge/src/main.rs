//! Lightweight Native Messaging Host (`vortex-bridge.exe` — `< 1 MB`, `P1-T25`, `C3-057`, `C3-058`, `C3-061`, `C3-064`).
//!
//! Translates Channel A (`stdin`/`stdout` 4B LE UTF-8 JSON) ↔ Channel B (`Named Pipe` 4B LE
//! Protobuf v3) with:
//! - Win32 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, Owner-SID verification, single-flight
//!   auto-spawn, manual-reset `exit_event` + `CancelIoEx` `< 20ms` shutdown in [`win32_pipe`].
//! - Symmetric reconnectable pipe reader thread replaying `Hello -> HelloAck` on Core restart and
//!   emitting `VTX-IPC-001` for orphaned RPCs.
//! - Outbound `> 1 MiB` Native Messaging `ApiError` (`VTX-IPC-003`) reply synthesis with aligned
//!   `trace_id` and sanitized `reply_to`.
//! - Truncated & redacted `bridge.jsonl` identifiers (`<= 128` control-free ASCII bytes).

mod pipe_policy;
mod win32_pipe;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mimalloc::MiMalloc;
use serde_json::json;
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};
use vortex_ipc::{
    MAX_NATIVE_HOST_TO_EXT_BYTES, PROTOCOL_VERSION, json_bytes_to_proto_envelope, proto,
    proto_envelope_to_json_bytes, proto_error_from_api, proto_error_to_api, read_native_json_frame,
    recv_envelope_from, safe_reply_to, send_envelope_to, write_native_json_frame,
};
use vortex_observability::{
    RotatingFileConfig, SizeRotatingFile, redact_sensitive_text, sanitize_path_for_export,
};

use crate::pipe_policy::{
    OverlappedPipeReader, OverlappedPipeWriter, connect_or_autospawn_pipe, current_user_sid,
};
use crate::win32_pipe::{OwnedEvent, SharedPipeHandle, cancel_pipe_io};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

const MAX_LOG_ID_BYTES: usize = 128;

struct BridgeLogger {
    inner: Option<Mutex<SizeRotatingFile>>,
}

impl BridgeLogger {
    fn init() -> Self {
        let log_dir = std::env::var_os("VORTEX_LOG_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(|base| PathBuf::from(base).join("Vortex").join("logs"))
            });
        let inner = log_dir.and_then(|dir| {
            SizeRotatingFile::open(RotatingFileConfig::production_defaults(dir, "bridge"))
                .ok()
                .map(Mutex::new)
        });
        Self { inner }
    }

    fn log(&self, level: &str, trace_id: &str, msg_id: &str, message: &str) {
        let Some(lock) = &self.inner else {
            return;
        };
        let clean_trace = scrub_log_id(trace_id);
        let clean_msg_id = scrub_log_id(msg_id);
        let clean_msg = redact_sensitive_text(&sanitize_path_for_export(message, None));
        let line = json!({
            "ts_ms": unix_now_ms(),
            "level": level,
            "target": "vortex_bridge",
            "trace_id": clean_trace,
            "msg_id": clean_msg_id,
            "message": clean_msg,
        });
        if let Ok(mut file) = lock.lock()
            && let Ok(mut bytes) = serde_json::to_vec(&line)
        {
            bytes.push(b'\n');
            let _ = file.write_record(&bytes);
        }
    }
}

fn scrub_log_id(raw: &str) -> String {
    let redacted = redact_sensitive_text(&sanitize_path_for_export(raw, None));
    let mut out = String::with_capacity(redacted.len().min(MAX_LOG_ID_BYTES));
    for b in redacted.bytes() {
        if out.len() >= MAX_LOG_ID_BYTES {
            break;
        }
        if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        }
    }
    out
}

struct ReaderMailboxState {
    exiting: bool,
    pending_reader: Option<OverlappedPipeReader>,
    active_pipe: Option<Arc<SharedPipeHandle>>,
}

struct ReaderMailbox {
    state: Mutex<ReaderMailboxState>,
    wake: Condvar,
    exit_event: Arc<OwnedEvent>,
    pending_rpcs: Mutex<BTreeMap<String, TraceId>>,
}

impl ReaderMailbox {
    fn try_new(mut initial_reader: OverlappedPipeReader) -> io::Result<Self> {
        let exit_event = Arc::new(OwnedEvent::new_manual_reset()?);
        initial_reader.attach_exit_event(Arc::clone(&exit_event));
        let shared = initial_reader.shared_handle();
        Ok(Self {
            state: Mutex::new(ReaderMailboxState {
                exiting: false,
                pending_reader: Some(initial_reader),
                active_pipe: Some(shared),
            }),
            wake: Condvar::new(),
            exit_event,
            pending_rpcs: Mutex::new(BTreeMap::new()),
        })
    }

    fn exit_event(&self) -> Arc<OwnedEvent> {
        Arc::clone(&self.exit_event)
    }

    fn install_reader(&self, mut reader: OverlappedPipeReader) {
        reader.attach_exit_event(Arc::clone(&self.exit_event));
        let shared = reader.shared_handle();
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if g.exiting {
            return;
        }
        g.active_pipe = Some(shared);
        g.pending_reader = Some(reader);
        self.wake.notify_one();
    }

    fn mark_disconnected_and_wait(&self) -> Option<OverlappedPipeReader> {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        g.active_pipe = None;
        loop {
            if g.exiting {
                return None;
            }
            if let Some(next) = g.pending_reader.take() {
                g.active_pipe = Some(next.shared_handle());
                return Some(next);
            }
            g = self.wake.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn signal_exit_and_cancel(&self) {
        let pipe_to_cancel = {
            let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            g.exiting = true;
            g.pending_reader = None;
            let p = g.active_pipe.take();
            self.exit_event.signal();
            self.wake.notify_all();
            p
        };
        if let Some(pipe) = pipe_to_cancel {
            cancel_pipe_io(&pipe);
        }
    }

    fn record_outbound_rpc(&self, msg_id: &str, trace_id: TraceId) {
        if !msg_id.is_empty() {
            let mut g = self
                .pending_rpcs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if g.len() < 128 {
                g.insert(msg_id.to_owned(), trace_id);
            }
        }
    }

    fn complete_rpc(&self, reply_to: &str) {
        if !reply_to.is_empty() {
            let mut g = self
                .pending_rpcs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.remove(reply_to);
        }
    }

    fn drain_orphaned_rpcs(&self) -> Vec<(String, TraceId)> {
        let mut g = self
            .pending_rpcs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let items: Vec<(String, TraceId)> = g.iter().map(|(k, v)| (k.clone(), *v)).collect();
        g.clear();
        items
    }
}

fn write_envelope_to_stdout<W: Write>(
    writer: &mut W,
    env: &proto::Envelope,
) -> Result<(), VortexError> {
    let tid = env
        .trace_id
        .parse::<TraceId>()
        .unwrap_or_else(|_| TraceId::new());
    let json_bytes = proto_envelope_to_json_bytes(env)?;
    if json_bytes.len() <= MAX_NATIVE_HOST_TO_EXT_BYTES {
        return write_native_json_frame(writer, &json_bytes);
    }

    // C3-064: Synthesize compact `< 512B` VTX-IPC-003 error reply instead of silent drop!
    let reply_target = if env.reply_to.is_empty() {
        env.message_id.as_str()
    } else {
        env.reply_to.as_str()
    };
    let err = VortexError::new(
        ApiError::new(ErrorCode::IpcFrameInvalid, tid)
            .with_technical_detail("Core response exceeded 1 MiB Native Messaging limit"),
    );
    let err_env = make_error_envelope(reply_target, &err);
    let small_bytes = proto_envelope_to_json_bytes(&err_env)?;
    write_native_json_frame(writer, &small_bytes)
}

fn make_error_envelope(reply_to: &str, err: &VortexError) -> proto::Envelope {
    let api = err.as_api_error();
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: safe_reply_to(reply_to).to_owned(),
        trace_id: api.trace_id().to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::Error(proto_error_from_api(api))),
    }
}

fn write_ipc_error_to_stdout<W: Write>(stdout_lock: &Mutex<W>, reply_to: &str, err: &VortexError) {
    let err_env = make_error_envelope(reply_to, err);
    if let Ok(mut out) = stdout_lock.lock() {
        let _ = write_envelope_to_stdout(&mut *out, &err_env);
    }
}

fn spawn_pipe_reader_worker<W: Write + Send + 'static>(
    mailbox: Arc<ReaderMailbox>,
    stdout_shared: Arc<Mutex<W>>,
    logger: Arc<BridgeLogger>,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("vortex-bridge-pipe-rx".to_owned())
        .spawn(move || {
            let mut active = mailbox.mark_disconnected_and_wait();
            while let Some(mut pipe_reader) = active {
                while let Ok(Some(env)) = recv_envelope_from(&mut pipe_reader) {
                    mailbox.complete_rpc(&env.reply_to);
                    logger.log(
                        "DEBUG",
                        &env.trace_id,
                        &env.message_id,
                        "Forwarding Core -> Extension frame",
                    );
                    if let Ok(mut out) = stdout_shared.lock()
                        && write_envelope_to_stdout(&mut *out, &env).is_err()
                    {
                        return;
                    }
                }
                // Core disconnected: fail orphaned RPCs immediately with VTX-IPC-001 and wait for reconnect!
                for (orphaned_id, tid) in mailbox.drain_orphaned_rpcs() {
                    let err = VortexError::new(ApiError::new(ErrorCode::IpcCoreUnreachable, tid));
                    write_ipc_error_to_stdout(&stdout_shared, &orphaned_id, &err);
                }
                active = mailbox.mark_disconnected_and_wait();
            }
        })
}

fn replay_hello_handshake(
    tx: &mut OverlappedPipeWriter,
    rx: &mut OverlappedPipeReader,
    cached_hello: &proto::Envelope,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    let mut replay = cached_hello.clone();
    replay.message_id = TraceId::new().to_string();
    replay.reply_to.clear();
    replay.trace_id = trace_id.to_string();
    replay.timestamp_ms = unix_now_ms();
    send_envelope_to(tx, &replay)?;
    match recv_envelope_from(rx)? {
        Some(proto::Envelope {
            body: Some(proto::envelope::Body::HelloAck(_)),
            ..
        }) => Ok(()),
        Some(proto::Envelope {
            body: Some(proto::envelope::Body::Error(e)),
            ..
        }) => {
            let api = proto_error_to_api(&e)
                .unwrap_or_else(|_| ApiError::new(ErrorCode::IpcCoreUnreachable, trace_id));
            Err(VortexError::new(api))
        }
        _ => Err(VortexError::coded(
            ErrorCode::IpcCoreUnreachable,
            trace_id,
            "Core reconnect Hello replay did not return HelloAck",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn send_with_reconnect(
    pipe_writer: &mut OverlappedPipeWriter,
    pipe_path: &str,
    sid: &str,
    mailbox: &ReaderMailbox,
    logger: &BridgeLogger,
    cached_hello: Option<&proto::Envelope>,
    env: &proto::Envelope,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    mailbox.record_outbound_rpc(&env.message_id, trace_id);
    if send_envelope_to(pipe_writer, env).is_ok() {
        return Ok(());
    }
    let tid_str = trace_id.to_string();
    let (mut new_rx, mut new_tx) =
        match connect_or_autospawn_pipe(pipe_path, sid, trace_id, |msg| {
            logger.log("INFO", &tid_str, &env.message_id, msg);
        }) {
            Ok(pair) => pair,
            Err(err) => {
                mailbox.complete_rpc(&env.message_id);
                return Err(err);
            }
        };
    new_rx.attach_exit_event(mailbox.exit_event());

    if !matches!(env.body, Some(proto::envelope::Body::Hello(_)))
        && let Some(hello_env) = cached_hello
        && let Err(err) = replay_hello_handshake(&mut new_tx, &mut new_rx, hello_env, trace_id)
    {
        mailbox.complete_rpc(&env.message_id);
        return Err(err);
    }

    mailbox.install_reader(new_rx);
    let res = send_envelope_to(&mut new_tx, env);
    *pipe_writer = new_tx;
    if res.is_err() {
        mailbox.complete_rpc(&env.message_id);
    }
    res
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn read_initial_envelope(
    stdin: &mut io::StdinLock<'_>,
    stdout_shared: &Mutex<io::Stdout>,
    logger: &BridgeLogger,
    boot_tid: TraceId,
) -> Result<Option<(proto::Envelope, TraceId)>, ExitCode> {
    let first_raw = match read_native_json_frame(stdin) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(err) => {
            logger.log(
                "WARN",
                &boot_tid.to_string(),
                "",
                &format!("Invalid initial Native Messaging frame: {err}"),
            );
            return Err(ExitCode::from(2));
        }
    };
    let first_env = match json_bytes_to_proto_envelope(&first_raw) {
        Ok(env) => env,
        Err(err) => {
            write_ipc_error_to_stdout(stdout_shared, "", &err);
            return Err(ExitCode::from(2));
        }
    };
    let first_tid = first_env.trace_id.parse::<TraceId>().unwrap_or(boot_tid);
    Ok(Some((first_env, first_tid)))
}

fn main() -> ExitCode {
    let logger = Arc::new(BridgeLogger::init());
    let boot_tid = TraceId::new();
    let Some(sid) = current_user_sid() else {
        logger.log(
            "ERROR",
            &boot_tid.to_string(),
            "",
            "Failed resolving Windows process Owner SID",
        );
        return ExitCode::from(1);
    };
    let pipe_path = format!(r"\\.\pipe\vortex-core-{sid}");
    let stdout_shared = Arc::new(Mutex::new(io::stdout()));
    let mut stdin = io::stdin().lock();

    let (first_env, first_tid) =
        match read_initial_envelope(&mut stdin, &stdout_shared, &logger, boot_tid) {
            Ok(Some(pair)) => pair,
            Ok(None) => return ExitCode::SUCCESS,
            Err(code) => return code,
        };
    let first_tid_str = first_tid.to_string();
    let (pipe_reader, mut pipe_writer) =
        match connect_or_autospawn_pipe(&pipe_path, &sid, first_tid, |msg| {
            logger.log("INFO", &first_tid_str, &first_env.message_id, msg);
        }) {
            Ok(pair) => pair,
            Err(err) => {
                logger.log(
                    "WARN",
                    &first_tid_str,
                    &first_env.message_id,
                    &format!("Core Named Pipe unreachable: {err}"),
                );
                let unreachable =
                    VortexError::new(ApiError::new(ErrorCode::IpcCoreUnreachable, first_tid));
                write_ipc_error_to_stdout(&stdout_shared, &first_env.message_id, &unreachable);
                return ExitCode::SUCCESS;
            }
        };

    let Ok(mailbox) = ReaderMailbox::try_new(pipe_reader).map(Arc::new) else {
        logger.log(
            "ERROR",
            &first_tid_str,
            &first_env.message_id,
            "Failed creating bridge exit event",
        );
        return ExitCode::from(1);
    };
    let reader_join = spawn_pipe_reader_worker(
        Arc::clone(&mailbox),
        Arc::clone(&stdout_shared),
        Arc::clone(&logger),
    );
    run_stdin_pump(
        &mut stdin,
        &mut pipe_writer,
        &pipe_path,
        &sid,
        &first_env,
        first_tid,
        &mailbox,
        &stdout_shared,
        &logger,
        boot_tid,
    );

    mailbox.signal_exit_and_cancel();
    drop(pipe_writer);
    if let Ok(j) = reader_join {
        let _ = j.join();
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
fn run_stdin_pump(
    stdin: &mut io::StdinLock<'_>,
    pipe_writer: &mut OverlappedPipeWriter,
    pipe_path: &str,
    sid: &str,
    first_env: &proto::Envelope,
    first_tid: TraceId,
    mailbox: &ReaderMailbox,
    stdout_shared: &Mutex<io::Stdout>,
    logger: &BridgeLogger,
    boot_tid: TraceId,
) {
    let mut cached_hello =
        matches!(first_env.body, Some(proto::envelope::Body::Hello(_))).then(|| first_env.clone());

    logger.log(
        "INFO",
        &first_env.trace_id,
        &first_env.message_id,
        "Forwarding initial Extension -> Core frame",
    );
    mailbox.record_outbound_rpc(&first_env.message_id, first_tid);
    if let Err(err) = send_envelope_to(pipe_writer, first_env) {
        mailbox.complete_rpc(&first_env.message_id);
        write_ipc_error_to_stdout(stdout_shared, &first_env.message_id, &err);
        return;
    }

    loop {
        match read_native_json_frame(stdin) {
            Ok(Some(raw)) => match json_bytes_to_proto_envelope(&raw) {
                Ok(env) => {
                    if matches!(env.body, Some(proto::envelope::Body::Hello(_))) {
                        cached_hello = Some(env.clone());
                    }
                    let tid = env.trace_id.parse::<TraceId>().unwrap_or(boot_tid);
                    if let Err(err) = send_with_reconnect(
                        pipe_writer,
                        pipe_path,
                        sid,
                        mailbox,
                        logger,
                        cached_hello.as_ref(),
                        &env,
                        tid,
                    ) {
                        write_ipc_error_to_stdout(stdout_shared, &env.message_id, &err);
                    }
                }
                Err(err) => write_ipc_error_to_stdout(stdout_shared, "", &err),
            },
            Ok(None) => break,
            Err(err) => {
                logger.log(
                    "WARN",
                    &boot_tid.to_string(),
                    "",
                    &format!("Closing bridge on invalid stdin frame: {err}"),
                );
                break;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample_hello_env() -> proto::Envelope {
        proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "hello-1".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 100,
            body: Some(proto::envelope::Body::Hello(proto::HelloRequest {
                client_kind: "extension-brave".to_owned(),
                client_version: "0.1.1".to_owned(),
                min_supported_v: PROTOCOL_VERSION,
                max_supported_v: PROTOCOL_VERSION,
                capabilities: vec!["handoff".to_owned()],
            })),
        }
    }

    #[test]
    fn scrub_log_id_bounds_length_strips_ctls_and_redacts_secrets() {
        let dirty = format!("Bearer BRIDGE_SEC\r\n{}", "x".repeat(200));
        let clean = scrub_log_id(&dirty);
        assert!(clean.len() <= MAX_LOG_ID_BYTES);
        assert!(!clean.contains("BRIDGE_SEC"));
        assert!(!clean.contains(['\r', '\n']));
    }

    #[test]
    fn oversized_outbound_envelope_synthesizes_compact_vtx_ipc_003_reply() {
        let tid = TraceId::new();
        let big = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "resp-1".to_owned(),
            reply_to: "req-99".to_owned(),
            trace_id: tid.to_string(),
            timestamp_ms: 100,
            body: Some(proto::envelope::Body::DiagnosticsResp(
                proto::DiagnosticsDumpResp {
                    extension_logs_jsonl: "a".repeat(MAX_NATIVE_HOST_TO_EXT_BYTES + 2048),
                },
            )),
        };
        let mut out = Vec::new();
        write_envelope_to_stdout(&mut out, &big).unwrap();
        let mut cursor = io::Cursor::new(out);
        let json_frame = read_native_json_frame(&mut cursor).unwrap().unwrap();
        assert!(json_frame.len() < 512);
        let parsed = json_bytes_to_proto_envelope(&json_frame).unwrap();
        assert_eq!(parsed.reply_to, "req-99");
        assert_eq!(parsed.trace_id, tid.to_string());
        assert!(matches!(
            parsed.body,
            Some(proto::envelope::Body::Error(e))
                if e.code == ErrorCode::IpcFrameInvalid.as_str() && e.trace_id == parsed.trace_id
        ));
    }

    #[test]
    fn make_error_envelope_aligns_trace_id_and_sanitizes_oversized_reply_to() {
        let err = VortexError::coded(ErrorCode::IpcFrameInvalid, TraceId::new(), "bad json");
        let env = make_error_envelope(&"Z".repeat(256), &err);
        assert_eq!(env.reply_to, "");
        assert_eq!(env.trace_id, err.trace_id().to_string());
        match env.body {
            Some(proto::envelope::Body::Error(e)) => assert_eq!(e.trace_id, env.trace_id),
            other => panic!("expected Error body, got {other:?}"),
        }
    }

    #[test]
    fn w3_t04_reader_mailbox_worker_joins_under_100ms_on_signal_exit_and_cancel() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let pipe_name = format!(r"\\.\pipe\vortex-core-mailbox-exit-{}", TraceId::new());
        let srv = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let srv_thread = std::thread::spawn(move || {
            srv.wait_for_client();
            let _ = ready_tx.send(());
            let _ = release_rx.recv();
            drop(srv);
        });

        let (reader, writer) = crate::pipe_policy::open_overlapped_pipe_pair(
            &pipe_name,
            Duration::from_secs(2),
            TraceId::new(),
        )
        .unwrap();
        let _ = ready_rx.recv_timeout(Duration::from_secs(1));
        let _keep_writer = writer;

        let mailbox = Arc::new(ReaderMailbox::try_new(reader).unwrap());
        let stdout_shared = Arc::new(Mutex::new(Vec::<u8>::new()));
        let logger = Arc::new(BridgeLogger { inner: None });
        let worker = spawn_pipe_reader_worker(Arc::clone(&mailbox), stdout_shared, logger).unwrap();

        std::thread::sleep(Duration::from_millis(35));

        let (done_tx, done_rx) = mpsc::channel();
        let join_watcher = std::thread::spawn(move || {
            let _ = worker.join();
            let _ = done_tx.send(Instant::now());
        });

        let t0 = Instant::now();
        mailbox.signal_exit_and_cancel();
        let joined = done_rx.recv_timeout(Duration::from_millis(250));
        drop(release_tx);
        let _ = srv_thread.join();
        assert!(
            joined.is_ok(),
            "C3-057 ZOMBIE HANG: ReaderMailbox worker failed to join within 250ms after signal_exit_and_cancel()"
        );
        let elapsed = joined.unwrap().saturating_duration_since(t0);
        assert!(
            elapsed < Duration::from_millis(100),
            "W3-T04 worker join took {elapsed:?}, expected < 100ms"
        );
        let _ = join_watcher.join();
    }

    #[test]
    fn w3_t04_pre_readfile_race_window_returns_eof_immediately() {
        use std::io::Read;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let pipe_name = format!(r"\\.\pipe\vortex-core-prerace-{}", TraceId::new());
        let srv = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let srv_thread = std::thread::spawn(move || {
            srv.wait_for_client();
            let _ = ready_tx.send(());
            let _ = release_rx.recv();
            drop(srv);
        });

        let (reader, _writer) = crate::pipe_policy::open_overlapped_pipe_pair(
            &pipe_name,
            Duration::from_secs(2),
            TraceId::new(),
        )
        .unwrap();
        let _ = ready_rx.recv_timeout(Duration::from_secs(1));

        let mailbox = ReaderMailbox::try_new(reader).unwrap();
        // Worker obtains reader BEFORE ReadFile starts; signal_exit_and_cancel fires in the race window!
        let mut active_reader = mailbox.mark_disconnected_and_wait().unwrap();
        mailbox.signal_exit_and_cancel();

        let t0 = Instant::now();
        let mut buf = [0_u8; 32];
        let n = active_reader.read(&mut buf).unwrap();
        assert_eq!(n, 0);
        assert!(t0.elapsed() < Duration::from_millis(50));

        drop(release_tx);
        let _ = srv_thread.join();
    }

    #[test]
    fn send_with_reconnect_clears_pending_rpc_on_connect_failure() {
        use std::time::Duration;

        let pipe_name = format!(r"\\.\pipe\vortex-core-dead-reconnect-{}", TraceId::new());
        let srv = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let srv_thread = std::thread::spawn(move || {
            srv.wait_for_client();
            drop(srv);
        });

        let (reader, mut writer) = crate::pipe_policy::open_overlapped_pipe_pair(
            &pipe_name,
            Duration::from_secs(2),
            TraceId::new(),
        )
        .unwrap();
        srv_thread.join().unwrap();
        let mailbox = ReaderMailbox::try_new(reader).unwrap();
        let logger = BridgeLogger { inner: None };
        let env = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "orphan-check-1".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 100,
            body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 1 })),
        };
        let missing = format!(r"\\.\pipe\vortex-core-missing-{}", TraceId::new());
        let err = send_with_reconnect(
            &mut writer,
            &missing,
            "S-1-5-21-1000-2000-3000-1001",
            &mailbox,
            &logger,
            Some(&sample_hello_env()),
            &env,
            TraceId::new(),
        );
        assert!(err.is_err());
        assert_eq!(
            mailbox.drain_orphaned_rpcs(),
            Vec::new(),
            "pending_rpcs leaked after failed reconnect!"
        );
    }

    fn spawn_hello_enforcing_pipe_server(
        pipe_name: &str,
        done_tx: std::sync::mpsc::Sender<()>,
    ) -> std::thread::JoinHandle<()> {
        let srv2 = crate::win32_pipe::test_support::TestPipeServer::create(pipe_name);
        std::thread::spawn(move || {
            srv2.wait_for_client();
            let mut file = srv2.into_file();
            let first = recv_envelope_from(&mut file).unwrap().unwrap();
            assert!(
                matches!(first.body, Some(proto::envelope::Body::Hello(_))),
                "P1 #6: Core reconnect MUST receive Hello first, got {:?}",
                first.body
            );
            let ack = proto::Envelope {
                protocol_version: PROTOCOL_VERSION,
                message_id: TraceId::new().to_string(),
                reply_to: first.message_id,
                trace_id: first.trace_id,
                timestamp_ms: 200,
                body: Some(proto::envelope::Body::HelloAck(proto::HelloAck {
                    negotiated_version: PROTOCOL_VERSION,
                    core_version: "0.1.1".to_owned(),
                    capabilities: vec!["handoff".to_owned()],
                    capture_rules: Some(proto::CaptureRules {
                        enabled: true,
                        min_file_size_bytes: 1_048_576,
                        extensions: vec![],
                        mime_types: vec![],
                        excluded_hosts: vec![],
                        capture_in_incognito: false,
                    }),
                    language: Some("en".to_owned()),
                })),
            };
            send_envelope_to(&mut file, &ack).unwrap();

            let second = recv_envelope_from(&mut file).unwrap().unwrap();
            let sent_at = match second.body {
                Some(proto::envelope::Body::Ping(p)) => p.sent_at_ms,
                other => panic!("expected post-restart Ping after HelloAck, got {other:?}"),
            };
            let pong = proto::Envelope {
                protocol_version: PROTOCOL_VERSION,
                message_id: TraceId::new().to_string(),
                reply_to: second.message_id,
                trace_id: second.trace_id,
                timestamp_ms: 201,
                body: Some(proto::envelope::Body::Pong(proto::Pong {
                    echo_sent_at_ms: sent_at,
                })),
            };
            send_envelope_to(&mut file, &pong).unwrap();
            let _ = done_tx.send(());
        })
    }

    #[test]
    fn send_with_reconnect_replays_hello_before_post_restart_rpc() {
        use std::sync::mpsc;
        use std::time::Duration;

        let pipe_name = format!(r"\\.\pipe\vortex-core-restart-replay-{}", TraceId::new());
        let srv1 = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let srv1_thread = std::thread::spawn(move || {
            srv1.wait_for_client();
            drop(srv1);
        });

        let (reader1, mut writer) = crate::pipe_policy::open_overlapped_pipe_pair(
            &pipe_name,
            Duration::from_secs(2),
            TraceId::new(),
        )
        .unwrap();
        srv1_thread.join().unwrap();

        let (done_tx, done_rx) = mpsc::channel();
        let srv2_thread = spawn_hello_enforcing_pipe_server(&pipe_name, done_tx);

        let mailbox = Arc::new(ReaderMailbox::try_new(reader1).unwrap());
        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let logger = Arc::new(BridgeLogger { inner: None });
        let worker = spawn_pipe_reader_worker(
            Arc::clone(&mailbox),
            Arc::clone(&stdout_buf),
            Arc::clone(&logger),
        )
        .unwrap();

        let hello = sample_hello_env();
        let ping = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "ping-after-restart".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 200,
            body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 909 })),
        };
        send_with_reconnect(
            &mut writer,
            &pipe_name,
            "S-1-5-21-1000-2000-3000-1001",
            &mailbox,
            &logger,
            Some(&hello),
            &ping,
            TraceId::new(),
        )
        .unwrap();

        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        mailbox.signal_exit_and_cancel();
        drop(writer);
        worker.join().unwrap();
        srv2_thread.join().unwrap();

        let out_bytes = stdout_buf.lock().unwrap().clone();
        let mut cursor = io::Cursor::new(out_bytes);
        let mut saw_pong = false;
        while let Some(frame) = read_native_json_frame(&mut cursor).unwrap() {
            let env = json_bytes_to_proto_envelope(&frame).unwrap();
            if env.reply_to == "ping-after-restart"
                && matches!(env.body, Some(proto::envelope::Body::Pong(p)) if p.echo_sent_at_ms == 909)
            {
                saw_pong = true;
            }
        }
        assert!(saw_pong, "post-restart Ping did not yield Pong on stdout");
    }
}
