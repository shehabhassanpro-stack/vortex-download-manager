//! Owner-SID hardened Windows Named Pipe server factory and connected-pipe Owner-SID verification (`C3-068`).

use super::sid::ValidatedSid;
#[cfg(windows)]
use vortex_application::AppResult;
#[cfg(windows)]
use vortex_error::TraceId;

/// Canonical per-user Named Pipe path (`\\.\pipe\vortex-core-<USER_SID>` — `Protocol-Spec.md` §1).
#[must_use]
pub fn user_named_pipe_path(user_sid: &str) -> String {
    format!(r"\\.\pipe\vortex-core-{user_sid}")
}

#[cfg(windows)]
mod win_impl {
    use std::os::windows::io::RawHandle;
    use std::ptr;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_USER,
    };

    use super::super::sid::{
        LocalAllocGuard, ValidatedSid, compile_sddl_sd, current_process_token_user_buf, sec_err,
        try_to_wide_nul,
    };

    #[allow(unsafe_code)]
    pub(super) fn verify_connected_pipe_owner_sid(
        raw_pipe: RawHandle,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let pipe_handle: HANDLE = raw_pipe.cast();
        if pipe_handle.is_null() || pipe_handle == INVALID_HANDLE_VALUE {
            return Err(sec_err(trace_id, "Connected Named Pipe handle is null"));
        }
        let aligned_buf = current_process_token_user_buf(trace_id)?;
        // SAFETY: `aligned_buf` holds a verified `TOKEN_USER` structure.
        let user_sid: PSID = unsafe { (*aligned_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: Validates process token SID structure before `EqualSid`.
        if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == FALSE {
            return Err(sec_err(trace_id, "Process token user SID invalid"));
        }
        let mut pipe_owner_sid: PSID = ptr::null_mut();
        let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: Queries `OWNER_SECURITY_INFORMATION` on open kernel pipe handle.
        let status = unsafe {
            GetSecurityInfo(
                pipe_handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &raw mut pipe_owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut sd_ptr,
            )
        };
        let _sd_guard = LocalAllocGuard::from_ptr(sd_ptr);
        let owner_ok = if status == 0 && !pipe_owner_sid.is_null() {
            // SAFETY: Both SIDs are backed by live buffers (`aligned_buf` and `_sd_guard`).
            unsafe {
                IsValidSid(pipe_owner_sid) != FALSE && EqualSid(user_sid, pipe_owner_sid) != FALSE
            }
        } else {
            false
        };
        if !owner_ok {
            return Err(sec_err(
                trace_id,
                format!("Connected Named Pipe server Owner SID mismatch (Win32 {status})"),
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn create_owner_only_pipe_server_validated(
        pipe_name: &str,
        user_sid: &ValidatedSid,
        first_instance: bool,
        trace_id: TraceId,
    ) -> AppResult<NamedPipeServer> {
        let _ = try_to_wide_nul(pipe_name, trace_id)?;
        if !pipe_name.starts_with(r"\\.\pipe\") {
            return Err(sec_err(
                trace_id,
                "Named Pipe path must start with \\\\.\\pipe\\",
            ));
        }
        let sd_guard = compile_sddl_sd(&format!("D:P(A;;GA;;;{})", user_sid.as_str()), trace_id)?;
        let mut sec_attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: sd_guard.as_ptr(),
            bInheritHandle: FALSE,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(65_536)
            .out_buffer_size(65_536);
        // SAFETY: `sec_attrs` and `sd_guard` remain live across pipe creation.
        let res = unsafe {
            opts.create_with_security_attributes_raw(pipe_name, (&raw mut sec_attrs).cast())
        };
        res.map_err(|e| {
            VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                format!("CreateNamedPipeW failed: {e}"),
            )
        })
    }
}

/// Verifies that a connected Windows Named Pipe server handle's Owner SID equals the current user (`C3-068`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying either SID fails or the pipe owner differs from current user.
#[cfg(windows)]
pub fn verify_connected_pipe_owner_sid(
    raw_pipe: std::os::windows::io::RawHandle,
    trace_id: TraceId,
) -> AppResult<()> {
    win_impl::verify_connected_pipe_owner_sid(raw_pipe, trace_id)
}

/// Creates an Owner-SID hardened Named Pipe server (`D:P(A;;GA;;;<SID>)` + `PIPE_REJECT_REMOTE_CLIENTS`).
///
/// # Errors
/// Returns `VTX-SEC-001` on invalid SID/pipe name or `VTX-IPC-001` if pipe creation fails.
#[cfg(windows)]
pub fn create_owner_only_pipe_server(
    pipe_name: &str,
    user_sid: &str,
    first_instance: bool,
    trace_id: TraceId,
) -> AppResult<tokio::net::windows::named_pipe::NamedPipeServer> {
    let validated = ValidatedSid::parse(user_sid, trace_id)?;
    win_impl::create_owner_only_pipe_server_validated(
        pipe_name,
        &validated,
        first_instance,
        trace_id,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn user_named_pipe_path_formats_validated_sid() {
        let sid = ValidatedSid::parse("S-1-5-18", TraceId::new()).unwrap();
        assert_eq!(
            user_named_pipe_path(sid.as_str()),
            r"\\.\pipe\vortex-core-S-1-5-18"
        );
    }
}
