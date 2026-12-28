//! Bounded, cancel-safe, Job-Object-contained `yt-dlp` subprocess execution (`C3-033` / `W3-T02`).

use std::pin::Pin;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ChildJobGuard};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::toolchain::MediaToolchainManager;

/// RAII wrapper ensuring spawned pipe reader tasks are aborted on early return or future drop (`C3-033`).
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn run_bounded_ytdlp_process(
    toolchain_manager: &MediaToolchainManager,
    cmd: &mut Command,
    max_stdout: usize,
    max_stderr: usize,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, Vec<u8>, ExitStatus)> {
    let mut child = cmd.spawn().map_err(|err| {
        VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            format!("Failed to spawn verified yt-dlp process: {err}"),
        )
    })?;

    let mut job_guard = bind_child_job_or_kill(toolchain_manager, &mut child, trace_id).await?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        terminate_process_tree(&mut child, job_guard.take()).await;
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "yt-dlp stdio pipes unavailable",
        ));
    };

    let mut stdout_task = AbortOnDrop(tokio::spawn(read_bounded_pipe(
        stdout, max_stdout, true, trace_id,
    )));
    let mut stderr_task = AbortOnDrop(tokio::spawn(read_bounded_pipe(
        stderr, max_stderr, false, trace_id,
    )));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let stdout_bytes = await_stdout_stage(
        &mut child,
        &mut job_guard,
        &mut stdout_task,
        deadline.as_mut(),
        timeout,
        cancel,
        trace_id,
    )
    .await?;

    let (stderr_bytes, status) = await_stderr_and_exit_stage(
        &mut child,
        &mut job_guard,
        &mut stderr_task,
        deadline.as_mut(),
        timeout,
        cancel,
        trace_id,
    )
    .await?;

    Ok((stdout_bytes, stderr_bytes, status))
}

async fn await_stdout_stage(
    child: &mut Child,
    job_guard: &mut Option<Box<dyn ChildJobGuard>>,
    stdout_task: &mut AbortOnDrop<AppResult<Vec<u8>>>,
    deadline: Pin<&mut Sleep>,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let stdout_res = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            terminate_process_tree(child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled yt-dlp metadata extraction",
            ));
        }
        () = deadline => {
            terminate_process_tree(child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("yt-dlp metadata extraction timed out after {}s", timeout.as_secs()),
            ));
        }
        res = &mut stdout_task.0 => res,
    };

    match unwrap_pipe_join(stdout_res, "stdout", trace_id) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            terminate_process_tree(child, job_guard.take()).await;
            Err(err)
        }
    }
}

async fn await_stderr_and_exit_stage(
    child: &mut Child,
    job_guard: &mut Option<Box<dyn ChildJobGuard>>,
    stderr_task: &mut AbortOnDrop<AppResult<Vec<u8>>>,
    deadline: Pin<&mut Sleep>,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, ExitStatus)> {
    let (stderr_res, wait_res) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            terminate_process_tree(child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled yt-dlp metadata extraction while draining stderr",
            ));
        }
        () = deadline => {
            terminate_process_tree(child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("yt-dlp metadata extraction timed out after {}s", timeout.as_secs()),
            ));
        }
        pair = async { tokio::join!(&mut stderr_task.0, child.wait()) } => pair,
    };

    drop(job_guard.take());
    let stderr_bytes = unwrap_pipe_join(stderr_res, "stderr", trace_id)?;
    let status = wait_res.map_err(|err| {
        VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("Failed waiting for yt-dlp process: {err}"),
        )
    })?;
    Ok((stderr_bytes, status))
}

async fn bind_child_job_or_kill(
    toolchain_manager: &MediaToolchainManager,
    child: &mut Child,
    trace_id: TraceId,
) -> AppResult<Option<Box<dyn ChildJobGuard>>> {
    let Some(pid) = child.id() else {
        return Ok(None);
    };
    match toolchain_manager.bind_child_job(pid, trace_id) {
        Ok(guard) => Ok(guard),
        Err(err) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(err)
        }
    }
}

async fn terminate_process_tree(child: &mut Child, job_guard: Option<Box<dyn ChildJobGuard>>) {
    let _ = child.kill().await;
    drop(job_guard);
    let _ = child.wait().await;
}

fn unwrap_pipe_join(
    res: Result<AppResult<Vec<u8>>, tokio::task::JoinError>,
    stream_name: &str,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    res.map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("yt-dlp {stream_name} reader task panicked: {err}"),
        )
    })?
}

async fn read_bounded_pipe<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    fail_on_overflow: bool,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(|err| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("Failed reading yt-dlp pipe: {err}"),
            )
        })?;
        if n == 0 {
            break;
        }
        let Some(slice) = buf.get(..n) else {
            break;
        };
        let remaining = max_bytes.saturating_sub(out.len());
        if n > remaining {
            if fail_on_overflow {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("yt-dlp stdout exceeded bounded limit of {max_bytes} bytes (TH-27)"),
                ));
            }
            if let Some(head) = slice.get(..remaining) {
                out.extend_from_slice(head);
            }
            let mut sink = [0_u8; 8 * 1024];
            while reader.read(&mut sink).await.unwrap_or(0) > 0 {}
            break;
        }
        out.extend_from_slice(slice);
    }
    Ok(out)
}
