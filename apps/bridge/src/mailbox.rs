//! Symmetric reconnectable Named Pipe reader mailbox and worker thread (`C3-057`, `C3-066`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};
use vortex_ipc::recv_envelope_from;

use crate::native_stdio::{BridgeLogger, write_envelope_to_stdout, write_ipc_error_to_stdout};
use crate::pipe_policy::OverlappedPipeReader;
use crate::win32_pipe::{OwnedEvent, SharedPipeHandle, cancel_pipe_io};

struct ReaderMailboxState {
    exiting: bool,
    pending_reader: Option<OverlappedPipeReader>,
    active_pipe: Option<Arc<SharedPipeHandle>>,
}

pub(crate) struct ReaderMailbox {
    state: Mutex<ReaderMailboxState>,
    wake: Condvar,
    exit_event: Arc<OwnedEvent>,
    pending_rpcs: Mutex<BTreeMap<String, TraceId>>,
}

impl ReaderMailbox {
    pub(crate) fn try_new(mut initial_reader: OverlappedPipeReader) -> io::Result<Self> {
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

    pub(crate) fn exit_event(&self) -> Arc<OwnedEvent> {
        Arc::clone(&self.exit_event)
    }

    pub(crate) fn install_reader(&self, mut reader: OverlappedPipeReader) {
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

    pub(crate) fn mark_disconnected_and_wait(&self) -> Option<OverlappedPipeReader> {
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

    pub(crate) fn signal_exit_and_cancel(&self) {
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

    pub(crate) fn record_outbound_rpc(&self, msg_id: &str, trace_id: TraceId) {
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

    pub(crate) fn complete_rpc(&self, reply_to: &str) {
        if !reply_to.is_empty() {
            let mut g = self
                .pending_rpcs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.remove(reply_to);
        }
    }

    pub(crate) fn drain_orphaned_rpcs(&self) -> Vec<(String, TraceId)> {
        let mut g = self
            .pending_rpcs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let items: Vec<(String, TraceId)> = g.iter().map(|(k, v)| (k.clone(), *v)).collect();
        g.clear();
        items
    }
}

pub(crate) fn spawn_pipe_reader_worker<W: Write + Send + 'static>(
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
                    write_ipc_error_to_stdout(&stdout_shared, &logger, &orphaned_id, &err);
                }
                active = mailbox.mark_disconnected_and_wait();
            }
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn w3_t04_reader_mailbox_worker_joins_under_100ms_on_signal_exit_and_cancel() {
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
        let logger = Arc::new(BridgeLogger::disabled());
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
            "C3-057 ZOMBIE HANG: ReaderMailbox worker failed to join within 250ms"
        );
        assert!(joined.unwrap().saturating_duration_since(t0) < Duration::from_millis(100));
        let _ = join_watcher.join();
    }

    #[test]
    fn w3_t04_pre_readfile_race_window_returns_eof_immediately() {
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
        let mut active_reader = mailbox.mark_disconnected_and_wait().unwrap();
        mailbox.signal_exit_and_cancel();

        let t0 = Instant::now();
        let mut buf = [0_u8; 32];
        assert_eq!(active_reader.read(&mut buf).unwrap(), 0);
        assert!(t0.elapsed() < Duration::from_millis(50));

        drop(release_tx);
        let _ = srv_thread.join();
    }
}
