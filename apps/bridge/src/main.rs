//! Lightweight Native Messaging Host (`vortex-bridge.exe` — `< 1 MB`, `P1-T25`, `C3-057`, `C3-058`, `C3-061`, `C3-064`).
//!
//! Translates Channel A (`stdin`/`stdout` 4B LE UTF-8 JSON) ↔ Channel B (`Named Pipe` 4B LE
//! Protobuf v3) with:
//! - Win32 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, Owner-SID verification, single-flight
//!   auto-spawn, and `CancelIoEx` `< 20ms` shutdown in [`win32_pipe`].
//! - Symmetric reconnectable pipe reader thread emitting `VTX-IPC-001` for orphaned RPCs on Core restart.
//! - Outbound `> 1 MiB` Native Messaging `ApiError` (`VTX-IPC-003`) reply synthesis instead of silent drop.
//! - Truncated & redacted `bridge.jsonl` identifiers (`<= 128` control-free ASCII bytes).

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
    proto_envelope_to_json_bytes, proto_error_from_api, read_native_json_frame, recv_envelope_from,
    send_envelope_to, write_native_json_frame,
};
use vortex_observability::{
    RotatingFileConfig, SizeRotatingFile, redact_sensitive_text, sanitize_path_for_export,
};

use crate::win32_pipe::{
    OverlappedPipeReader, OverlappedPipeWriter, SharedPipeHandle, cancel_pipe_io,
    connect_or_autospawn_pipe, current_user_sid,
};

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
    pending_rpcs: Mutex<BTreeMap<String, TraceId>>,
}

impl ReaderMailbox {
    fn new(initial_reader: OverlappedPipeReader) -> Self {
        let shared = initial_reader.shared_handle();
        Self {
            state: Mutex::new(ReaderMailboxState {
                exiting: false,
                pending_reader: Some(initial_reader),
                active_pipe: Some(shared),
            }),
            wake: Condvar::new(),
            pending_rpcs: Mutex::new(BTreeMap::new()),
        }
    }

    fn install_reader(&self, reader: OverlappedPipeReader) {
        let shared = reader.shared_handle();
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
    let err_env = make_error_envelope(reply_target, tid, &err);
    let small_bytes = proto_envelope_to_json_bytes(&err_env)?;
    write_native_json_frame(writer, &small_bytes)
}

fn make_error_envelope(reply_to: &str, trace_id: TraceId, err: &VortexError) -> proto::Envelope {
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: reply_to.to_owned(),
        trace_id: trace_id.to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::Error(proto_error_from_api(
            err.as_api_error(),
        ))),
    }
}

fn write_ipc_error_to_stdout(
    stdout_lock: &Mutex<io::Stdout>,
    reply_to: &str,
    trace_id: TraceId,
    err: &VortexError,
) {
    let err_env = make_error_envelope(reply_to, trace_id, err);
    if let Ok(mut out) = stdout_lock.lock() {
        let _ = write_envelope_to_stdout(&mut *out, &err_env);
    }
}

fn spawn_pipe_reader_worker(
    mailbox: Arc<ReaderMailbox>,
    stdout_shared: Arc<Mutex<io::Stdout>>,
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
                    write_ipc_error_to_stdout(&stdout_shared, &orphaned_id, tid, &err);
                }
                active = mailbox.mark_disconnected_and_wait();
            }
        })
}

fn send_with_reconnect(
    pipe_writer: &mut OverlappedPipeWriter,
    pipe_path: &str,
    sid: &str,
    mailbox: &ReaderMailbox,
    logger: &BridgeLogger,
    env: &proto::Envelope,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    mailbox.record_outbound_rpc(&env.message_id, trace_id);
    if send_envelope_to(pipe_writer, env).is_ok() {
        return Ok(());
    }
    let tid_str = trace_id.to_string();
    let (new_rx, mut new_tx) = connect_or_autospawn_pipe(pipe_path, sid, trace_id, |msg| {
        logger.log("INFO", &tid_str, &env.message_id, msg);
    })?;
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
            write_ipc_error_to_stdout(stdout_shared, "", boot_tid, &err);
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
                write_ipc_error_to_stdout(
                    &stdout_shared,
                    &first_env.message_id,
                    first_tid,
                    &unreachable,
                );
                return ExitCode::SUCCESS;
            }
        };

    let mailbox = Arc::new(ReaderMailbox::new(pipe_reader));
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
    logger.log(
        "INFO",
        &first_env.trace_id,
        &first_env.message_id,
        "Forwarding initial Extension -> Core frame",
    );
    mailbox.record_outbound_rpc(&first_env.message_id, first_tid);
    if let Err(err) = send_envelope_to(pipe_writer, first_env) {
        mailbox.complete_rpc(&first_env.message_id);
        write_ipc_error_to_stdout(stdout_shared, &first_env.message_id, first_tid, &err);
        return;
    }

    loop {
        match read_native_json_frame(stdin) {
            Ok(Some(raw)) => match json_bytes_to_proto_envelope(&raw) {
                Ok(env) => {
                    let tid = env.trace_id.parse::<TraceId>().unwrap_or(boot_tid);
                    if let Err(err) =
                        send_with_reconnect(pipe_writer, pipe_path, sid, mailbox, logger, &env, tid)
                    {
                        write_ipc_error_to_stdout(stdout_shared, &env.message_id, tid, &err);
                    }
                }
                Err(err) => write_ipc_error_to_stdout(stdout_shared, "", boot_tid, &err),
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
        assert!(matches!(
            parsed.body,
            Some(proto::envelope::Body::Error(e)) if e.code == ErrorCode::IpcFrameInvalid.as_str()
        ));
    }
}
