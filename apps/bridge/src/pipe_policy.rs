//! Safe, zero-`unsafe` policy helpers for `vortex-bridge.exe` Named Pipe open, retry
//! classification, SID validation, and UTF-16 encoding (`C3-058`, `C3-066`).

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_ipc::validate_pipe_path;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY,
};

use crate::win32_pipe::{
    OwnedEvent, SharedPipeHandle, create_overlapped_pipe_handle, overlapped_read, overlapped_write,
    query_current_user_sid_os, verify_pipe_owner, wait_named_pipe_raw,
};

pub(crate) struct OverlappedPipeReader {
    pipe: Arc<SharedPipeHandle>,
    event: OwnedEvent,
    exit_event: Option<Arc<OwnedEvent>>,
}

impl OverlappedPipeReader {
    pub(crate) fn shared_handle(&self) -> Arc<SharedPipeHandle> {
        Arc::clone(&self.pipe)
    }

    pub(crate) fn attach_exit_event(&mut self, exit_event: Arc<OwnedEvent>) {
        self.exit_event = Some(exit_event);
    }
}

impl Read for OverlappedPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.exit_event.as_ref().is_some_and(|e| e.is_signaled()) {
            return Ok(0);
        }
        overlapped_read(&self.pipe, &self.event, self.exit_event.as_deref(), buf)
    }
}

pub(crate) struct OverlappedPipeWriter {
    pipe: Arc<SharedPipeHandle>,
    event: OwnedEvent,
}

impl Write for OverlappedPipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        overlapped_write(&self.pipe, &self.event, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Retry classification for `CreateFileW` Named Pipe open failures (`P2 #13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PipeOpenAction {
    FailAccessDenied,
    WaitPipeBusy,
    RetrySleep,
}

pub(crate) fn classify_pipe_open_error(last_err: u32) -> PipeOpenAction {
    if last_err == ERROR_ACCESS_DENIED {
        PipeOpenAction::FailAccessDenied
    } else if last_err == ERROR_PIPE_BUSY {
        PipeOpenAction::WaitPipeBusy
    } else {
        PipeOpenAction::RetrySleep
    }
}

pub(crate) fn compute_wait_named_pipe_ms(remaining: Duration) -> u32 {
    u32::try_from(remaining.as_millis())
        .unwrap_or(100)
        .clamp(1, 250)
}

pub(crate) fn pipe_unreachable(pipe_path: &str, last_err: u32, trace_id: TraceId) -> VortexError {
    VortexError::coded(
        ErrorCode::IpcCoreUnreachable,
        trace_id,
        format!("Could not connect to Named Pipe {pipe_path}: Win32 {last_err}"),
    )
}

pub(crate) fn pipe_sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

pub(crate) fn pipe_ipc_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::IpcCoreUnreachable, trace_id, msg)
}

/// Validates a canonical Windows SID (`^S-1-\d+(-\d+){1,15}$`) with zero NUL or path chars.
pub(crate) fn validate_sid_str(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("S-1-") else {
        return false;
    };
    if raw.len() > 128 || rest.is_empty() {
        return false;
    }
    let mut parts = rest.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sub_count = 0_usize;
    for sub in parts {
        sub_count = sub_count.saturating_add(1);
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub_count > 15 {
            return false;
        }
    }
    true
}

/// Resolves the current Windows user SID string (`VORTEX_PIPE_SID_OVERRIDE` is debug/test-only, `C3-058`).
pub(crate) fn current_user_sid() -> Option<String> {
    #[cfg(any(test, debug_assertions))]
    if let Ok(override_sid) = std::env::var("VORTEX_PIPE_SID_OVERRIDE")
        && validate_sid_str(&override_sid)
    {
        return Some(override_sid);
    }
    query_current_user_sid_os().filter(|s| validate_sid_str(s))
}

/// Encodes `raw` as NUL-terminated UTF-16, rejecting strings with embedded NUL characters.
pub(crate) fn try_to_wide_nul(raw: &str) -> Option<Vec<u16>> {
    if raw.contains('\0') {
        return None;
    }
    Some(
        OsStr::new(raw)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect(),
    )
}

/// Maps overlapped Win32 error codes into clean EOF (`Ok(0)`) for reads or `io::Error`.
pub(crate) fn map_overlapped_err(err: u32, is_read: bool) -> io::Result<usize> {
    if is_read
        && matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF | ERROR_OPERATION_ABORTED
        )
    {
        return Ok(0);
    }
    Err(io::Error::from_raw_os_error(
        i32::try_from(err).unwrap_or(1),
    ))
}

/// Opens a validated, impersonation-safe, Owner-SID-verified overlapped Named Pipe pair (`C3-058`).
pub(crate) fn open_overlapped_pipe_pair(
    pipe_path: &str,
    timeout: Duration,
    trace_id: TraceId,
) -> Result<(OverlappedPipeReader, OverlappedPipeWriter), VortexError> {
    validate_pipe_path(pipe_path, trace_id)?;
    let wide = try_to_wide_nul(pipe_path)
        .ok_or_else(|| pipe_sec_err(trace_id, "Named Pipe path contains embedded NUL"))?;
    let deadline = Instant::now() + timeout;
    let raw_pipe = loop {
        match create_overlapped_pipe_handle(&wide) {
            Ok(owned) => break owned,
            Err(last_err) => match classify_pipe_open_error(last_err) {
                PipeOpenAction::FailAccessDenied => {
                    return Err(pipe_sec_err(
                        trace_id,
                        format!("Access denied opening Named Pipe {pipe_path} (Win32 {last_err})"),
                    ));
                }
                PipeOpenAction::WaitPipeBusy => {
                    if Instant::now() >= deadline {
                        return Err(pipe_unreachable(pipe_path, last_err, trace_id));
                    }
                    let rem_ms = compute_wait_named_pipe_ms(
                        deadline.saturating_duration_since(Instant::now()),
                    );
                    wait_named_pipe_raw(&wide, rem_ms);
                }
                PipeOpenAction::RetrySleep => {
                    if Instant::now() >= deadline {
                        return Err(pipe_unreachable(pipe_path, last_err, trace_id));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            },
        }
    };
    verify_pipe_owner(&raw_pipe, trace_id)?;
    let shared = Arc::new(SharedPipeHandle::from_owned(raw_pipe));
    let make_ev = || {
        OwnedEvent::new_manual_reset()
            .map_err(|_| pipe_ipc_err(trace_id, "CreateEventW failed for overlapped pipe"))
    };
    Ok((
        OverlappedPipeReader {
            pipe: Arc::clone(&shared),
            event: make_ev()?,
            exit_event: None,
        },
        OverlappedPipeWriter {
            pipe: shared,
            event: make_ev()?,
        },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sid_validator_blocks_injection_and_traversal() {
        assert!(validate_sid_str("S-1-5-21-1000-2000-3000-1001"));
        for bad in [
            "",
            r"..\evil",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-21\0evil",
            "S-2-5-21",
        ] {
            assert!(!validate_sid_str(bad), "expected rejection for `{bad}`");
        }
    }

    #[test]
    fn classify_pipe_open_error_fails_fast_on_access_denied() {
        assert_eq!(
            classify_pipe_open_error(ERROR_ACCESS_DENIED),
            PipeOpenAction::FailAccessDenied
        );
        assert_eq!(
            classify_pipe_open_error(ERROR_PIPE_BUSY),
            PipeOpenAction::WaitPipeBusy
        );
        assert_eq!(classify_pipe_open_error(2), PipeOpenAction::RetrySleep);
        assert!(try_to_wide_nul("ok").is_some());
        assert!(try_to_wide_nul("bad\0nul").is_none());
    }
}
