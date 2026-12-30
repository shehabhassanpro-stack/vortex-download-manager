//! Lightweight Native Messaging Host (`vortex-bridge.exe` — `< 760 KB`, `P1-T25`, `C3-057`, `C3-058`, `C3-061`, `C3-064`, `C3-066`).
//!
//! Translates Channel A (`stdin`/`stdout` 4B LE UTF-8 JSON) ↔ Channel B (`Named Pipe` 4B LE
//! Protobuf v3), isolating all Win32 FFI strictly inside [`win32_pipe`] (`0` `unsafe` elsewhere).

mod autospawn;
mod mailbox;
mod native_stdio;
mod pipe_policy;
mod win32_pipe;

use std::io;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use mimalloc::MiMalloc;
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};
use vortex_ipc::{
    PROTOCOL_VERSION, json_bytes_to_proto_envelope, proto, proto_error_to_api,
    read_native_json_frame, recv_envelope_from, send_envelope_to,
};

use crate::autospawn::connect_or_autospawn_pipe;
use crate::mailbox::{ReaderMailbox, spawn_pipe_reader_worker};
use crate::native_stdio::{
    BridgeLogger, read_initial_envelope, unix_now_ms, write_ipc_error_to_stdout,
};
use crate::pipe_policy::{OverlappedPipeReader, OverlappedPipeWriter, current_user_sid};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

struct BridgeSession<'a> {
    pipe_writer: OverlappedPipeWriter,
    pipe_path: &'a str,
    sid: &'a str,
    mailbox: &'a ReaderMailbox,
    logger: &'a BridgeLogger,
    cached_hello: Option<proto::HelloRequest>,
}

impl BridgeSession<'_> {
    fn send_with_reconnect(
        &mut self,
        env: &proto::Envelope,
        trace_id: TraceId,
    ) -> Result<(), VortexError> {
        self.mailbox.record_outbound_rpc(&env.message_id, trace_id);
        if send_envelope_to(&mut self.pipe_writer, env).is_ok() {
            return Ok(());
        }
        let tid_str = trace_id.to_string();
        let (mut new_rx, mut new_tx) =
            match connect_or_autospawn_pipe(self.pipe_path, self.sid, trace_id, |msg| {
                self.logger.log("INFO", &tid_str, &env.message_id, msg);
            }) {
                Ok(pair) => pair,
                Err(err) => {
                    self.mailbox.complete_rpc(&env.message_id);
                    return Err(err);
                }
            };
        new_rx.attach_exit_event(self.mailbox.exit_event());

        if !matches!(env.body, Some(proto::envelope::Body::Hello(_)))
            && let Some(hello_req) = self.cached_hello.as_ref()
            && let Err(err) = replay_hello_handshake(&mut new_tx, &mut new_rx, hello_req, trace_id)
        {
            self.mailbox.complete_rpc(&env.message_id);
            return Err(err);
        }

        self.mailbox.install_reader(new_rx);
        let res = send_envelope_to(&mut new_tx, env);
        self.pipe_writer = new_tx;
        if res.is_err() {
            self.mailbox.complete_rpc(&env.message_id);
        }
        res
    }

    fn run_stdin_pump(
        &mut self,
        stdin: &mut io::StdinLock<'_>,
        first_env: &proto::Envelope,
        first_tid: TraceId,
        stdout_shared: &Mutex<io::Stdout>,
        boot_tid: TraceId,
    ) {
        if let Some(proto::envelope::Body::Hello(h)) = &first_env.body {
            self.cached_hello = Some(h.clone());
        }
        self.logger.log(
            "INFO",
            &first_env.trace_id,
            &first_env.message_id,
            "Forwarding initial Extension -> Core frame",
        );
        self.mailbox
            .record_outbound_rpc(&first_env.message_id, first_tid);
        if let Err(err) = send_envelope_to(&mut self.pipe_writer, first_env) {
            self.mailbox.complete_rpc(&first_env.message_id);
            write_ipc_error_to_stdout(stdout_shared, self.logger, &first_env.message_id, &err);
            return;
        }

        loop {
            match read_native_json_frame(stdin) {
                Ok(Some(raw)) => match json_bytes_to_proto_envelope(&raw) {
                    Ok(env) => {
                        if let Some(proto::envelope::Body::Hello(h)) = &env.body {
                            self.cached_hello = Some(h.clone());
                        }
                        let tid = env.trace_id.parse::<TraceId>().unwrap_or(boot_tid);
                        if let Err(err) = self.send_with_reconnect(&env, tid) {
                            write_ipc_error_to_stdout(
                                stdout_shared,
                                self.logger,
                                &env.message_id,
                                &err,
                            );
                        }
                    }
                    Err(err) => write_ipc_error_to_stdout(stdout_shared, self.logger, "", &err),
                },
                Ok(None) => break,
                Err(err) => {
                    self.logger.log(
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
}

fn replay_hello_handshake(
    tx: &mut OverlappedPipeWriter,
    rx: &mut OverlappedPipeReader,
    cached_hello: &proto::HelloRequest,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    let replay = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: trace_id.to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::Hello(cached_hello.clone())),
    };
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

struct BridgeBootCtx<'a> {
    pipe_path: &'a str,
    sid: &'a str,
    first_env: &'a proto::Envelope,
    first_tid: TraceId,
    stdout_shared: &'a Arc<Mutex<io::Stdout>>,
    logger: &'a Arc<BridgeLogger>,
    boot_tid: TraceId,
}

fn run_connected_bridge(
    pipe_reader: OverlappedPipeReader,
    pipe_writer: OverlappedPipeWriter,
    stdin: &mut io::StdinLock<'_>,
    ctx: &BridgeBootCtx<'_>,
) -> ExitCode {
    let first_tid_str = ctx.first_tid.to_string();
    let Ok(mailbox) = ReaderMailbox::try_new(pipe_reader).map(Arc::new) else {
        ctx.logger.log(
            "ERROR",
            &first_tid_str,
            &ctx.first_env.message_id,
            "Failed creating bridge exit event",
        );
        return ExitCode::from(1);
    };
    let reader_join = spawn_pipe_reader_worker(
        Arc::clone(&mailbox),
        Arc::clone(ctx.stdout_shared),
        Arc::clone(ctx.logger),
    );
    let mut session = BridgeSession {
        pipe_writer,
        pipe_path: ctx.pipe_path,
        sid: ctx.sid,
        mailbox: &mailbox,
        logger: ctx.logger,
        cached_hello: None,
    };
    session.run_stdin_pump(
        stdin,
        ctx.first_env,
        ctx.first_tid,
        ctx.stdout_shared,
        ctx.boot_tid,
    );

    mailbox.signal_exit_and_cancel();
    drop(session);
    if let Ok(j) = reader_join
        && j.join().is_err()
    {
        ctx.logger.log(
            "WARN",
            &ctx.boot_tid.to_string(),
            "",
            "Bridge pipe reader worker panicked during shutdown",
        );
    }
    ExitCode::SUCCESS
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
    let (pipe_reader, pipe_writer) =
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
                    &logger,
                    &first_env.message_id,
                    &unreachable,
                );
                return ExitCode::SUCCESS;
            }
        };

    let ctx = BridgeBootCtx {
        pipe_path: &pipe_path,
        sid: &sid,
        first_env: &first_env,
        first_tid,
        stdout_shared: &stdout_shared,
        logger: &logger,
        boot_tid,
    };
    run_connected_bridge(pipe_reader, pipe_writer, &mut stdin, &ctx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    fn sample_hello_req() -> proto::HelloRequest {
        proto::HelloRequest {
            client_kind: "extension-brave".to_owned(),
            client_version: "0.1.1".to_owned(),
            min_supported_v: PROTOCOL_VERSION,
            max_supported_v: PROTOCOL_VERSION,
            capabilities: vec!["handoff".to_owned()],
        }
    }

    #[test]
    fn send_with_reconnect_clears_pending_rpc_on_connect_failure() {
        let pipe_name = format!(r"\\.\pipe\vortex-core-dead-reconnect-{}", TraceId::new());
        let srv = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let srv_thread = std::thread::spawn(move || {
            srv.wait_for_client();
            drop(srv);
        });

        let (reader, writer) = crate::pipe_policy::open_overlapped_pipe_pair(
            &pipe_name,
            Duration::from_secs(2),
            TraceId::new(),
        )
        .unwrap();
        srv_thread.join().unwrap();
        let mailbox = ReaderMailbox::try_new(reader).unwrap();
        let logger = BridgeLogger::disabled();
        let env = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "orphan-check-1".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 100,
            body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 1 })),
        };
        let missing = format!(r"\\.\pipe\vortex-core-missing-{}", TraceId::new());
        let mut session = BridgeSession {
            pipe_writer: writer,
            pipe_path: &missing,
            sid: "S-1-5-21-1000-2000-3000-1001",
            mailbox: &mailbox,
            logger: &logger,
            cached_hello: Some(sample_hello_req()),
        };
        assert!(session.send_with_reconnect(&env, TraceId::new()).is_err());
        assert_eq!(
            mailbox.drain_orphaned_rpcs(),
            Vec::new(),
            "pending_rpcs leaked after failed reconnect!"
        );
    }

    fn spawn_hello_enforcing_pipe_server(
        pipe_name: &str,
        done_tx: mpsc::Sender<()>,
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
        let pipe_name = format!(r"\\.\pipe\vortex-core-restart-replay-{}", TraceId::new());
        let srv1 = crate::win32_pipe::test_support::TestPipeServer::create(&pipe_name);
        let srv1_thread = std::thread::spawn(move || {
            srv1.wait_for_client();
            drop(srv1);
        });

        let (reader1, writer) = crate::pipe_policy::open_overlapped_pipe_pair(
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
        let logger = Arc::new(BridgeLogger::disabled());
        let worker = spawn_pipe_reader_worker(
            Arc::clone(&mailbox),
            Arc::clone(&stdout_buf),
            Arc::clone(&logger),
        )
        .unwrap();

        let ping = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "ping-after-restart".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 200,
            body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 909 })),
        };
        let mut session = BridgeSession {
            pipe_writer: writer,
            pipe_path: &pipe_name,
            sid: "S-1-5-21-1000-2000-3000-1001",
            mailbox: &mailbox,
            logger: &logger,
            cached_hello: Some(sample_hello_req()),
        };
        session.send_with_reconnect(&ping, TraceId::new()).unwrap();

        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        mailbox.signal_exit_and_cancel();
        drop(session);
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
