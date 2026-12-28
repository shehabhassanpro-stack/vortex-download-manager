//! Cancel-safe, Job-Object-contained `FFmpeg` subprocess runner with `AbortOnDrop` stderr
//! draining and zero-leakage diagnostics (`C3-049`, `C3-051`).

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use vortex_application::{AppResult, ChildJobGuard};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::redact_sensitive_text;

use crate::toolchain::MediaToolchainManager;

/// RAII wrapper ensuring spawned pipe reader tasks are aborted on early return or future drop (`C3-049`).
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Spawns `cmd`, binds its PID to a kill-on-close Win32 Job Object (`C3-049`), drains stderr
/// without pipe deadlock up to `max_stderr` retained bytes, and enforces `cancel` & `timeout`.
pub(crate) async fn run_sandboxed_ffmpeg_process(
    toolchain_manager: &MediaToolchainManager,
    cmd: &mut Command,
    max_stderr: usize,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<()> {
    let mut child = cmd.spawn().map_err(|err| map_spawn_error(&err, trace_id))?;
    let mut job_guard = bind_child_job_or_kill(toolchain_manager, &mut child, trace_id).await?;

    let Some(stderr) = child.stderr.take() else {
        terminate_process_tree(&mut child, job_guard.take()).await;
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "FFmpeg stderr pipe unavailable",
        ));
    };

    let mut stderr_task = AbortOnDrop(tokio::spawn(read_capped_stderr(stderr, max_stderr)));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let (err_join, status_res) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            terminate_process_tree(&mut child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled FFmpeg muxing",
            ));
        }
        () = deadline => {
            terminate_process_tree(&mut child, job_guard.take()).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("FFmpeg muxing timed out after {}s", timeout.as_secs()),
            ));
        }
        pair = async { tokio::join!(&mut stderr_task.0, child.wait()) } => pair,
    };

    drop(job_guard.take());
    let status = status_res.map_err(|err| map_spawn_error(&err, trace_id))?;
    if !status.success() {
        let stderr_bytes = err_join.unwrap_or_default();
        let stderr_redacted = redact_sensitive_text(&String::from_utf8_lossy(&stderr_bytes));
        warn!(
            trace_id = %trace_id,
            exit_code = ?status.code(),
            stderr = %stderr_redacted,
            "FFmpeg failed; staging purged"
        );
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!(
                "FFmpeg muxing failed (exit {:?}): {}",
                status.code(),
                stderr_redacted.trim()
            ),
        ));
    }
    Ok(())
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

/// Drains child stderr to EOF while retaining at most `max_bytes` so noisy children never deadlock.
async fn read_capped_stderr<R: AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 16 * 1024];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let rem = max_bytes.saturating_sub(out.len());
        if rem > 0
            && let Some(head) = buf.get(..n.min(rem))
        {
            out.extend_from_slice(head);
        }
    }
    out
}

fn map_spawn_error(err: &io::Error, trace_id: TraceId) -> VortexError {
    let code = match err.kind() {
        io::ErrorKind::PermissionDenied => ErrorCode::DiskPermissionDenied,
        io::ErrorKind::StorageFull => ErrorCode::DiskInsufficientSpace,
        _ => ErrorCode::DiskFileLocked,
    };
    VortexError::coded(code, trace_id, format!("FFmpeg subprocess OS error: {err}"))
}
