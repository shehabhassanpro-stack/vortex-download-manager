//! Windows OS security primitives extracted from `windows_os.rs`: Owner SID query,
//! Owner-SID Named Pipe server, Single-Instance Named Mutex, Sleep Guard, and Directory DACL.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use vortex_application::{AppResult, SleepInhibitorGuard};
use vortex_error::{ErrorCode, TraceId, VortexError};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, FALSE, GetLastError, HANDLE, HLOCAL, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation,
    IsValidSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Power::{
    ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};

pub(crate) fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[allow(unsafe_code)]
fn read_token_user_buffer(token: HANDLE, trace_id: TraceId) -> AppResult<Vec<usize>> {
    let mut needed: u32 = 0;
    // SAFETY: First call with null buffer and `0` length queries exact byte size into `needed`.
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "GetTokenInformation(TokenUser) returned 0 size",
        ));
    }
    let word_len = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut aligned_buf: Vec<usize> = vec![0; word_len];
    // SAFETY: `aligned_buf` is pointer-aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            aligned_buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == FALSE {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "GetTokenInformation(TokenUser) failed",
        ));
    }
    Ok(aligned_buf)
}

#[allow(unsafe_code)]
fn current_process_token_user_buf(trace_id: TraceId) -> AppResult<Vec<usize>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the lifetime of the process,
    // and `token` is a valid stack pointer receiving the opened `TOKEN_QUERY` handle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if opened == FALSE || token.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "OpenProcessToken(TOKEN_QUERY) failed",
        ));
    }

    let buf_res = read_token_user_buffer(token, trace_id);
    // SAFETY: `token` was opened successfully above and is always closed here.
    unsafe {
        let _ = CloseHandle(token);
    }
    buf_res
}

/// Queries the current Windows process token's Owner SID string (e.g., `"S-1-5-21-..."`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying the process token fails.
#[allow(unsafe_code)]
pub fn query_current_user_sid(trace_id: TraceId) -> AppResult<String> {
    let aligned_buf = current_process_token_user_buf(trace_id)?;

    // SAFETY: `GetTokenInformation` populated a valid `TOKEN_USER` at the start of `aligned_buf`.
    let sid_ptr = unsafe { (*aligned_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid_ptr` points to a valid `SID` within `aligned_buf`; Windows allocates `wide_sid_ptr`.
    let conv_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut wide_sid_ptr) };
    if conv_ok == FALSE || wide_sid_ptr.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "ConvertSidToStringSidW failed",
        ));
    }

    // SAFETY: `wide_sid_ptr` is a NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
    let sid_string = unsafe {
        let mut len = 0_usize;
        while *wide_sid_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_sid_ptr, len);
        let s = String::from_utf16_lossy(slice);
        let _ = LocalFree(wide_sid_ptr.cast::<core::ffi::c_void>() as HLOCAL);
        s
    };

    Ok(sid_string)
}

/// Verifies that a connected Windows Named Pipe server kernel handle's Owner SID equals the
/// current process user SID (`GetSecurityInfo` + `EqualSid`, `BP01 §2.6.1` / `INV-IPC-01`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying either SID fails or the pipe owner differs from current user.
#[allow(unsafe_code)]
pub fn verify_connected_pipe_owner_sid(
    raw_pipe: std::os::windows::io::RawHandle,
    trace_id: TraceId,
) -> AppResult<()> {
    let pipe_handle: HANDLE = raw_pipe.cast();
    if pipe_handle.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Connected Named Pipe handle is null",
        ));
    }

    let aligned_buf = current_process_token_user_buf(trace_id)?;
    // SAFETY: `read_token_user_buffer` populated a valid `TOKEN_USER` at the start of `aligned_buf`.
    let user_sid: PSID = unsafe { (*aligned_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: Validates process token SID structure before passing to `EqualSid`.
    if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == FALSE {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Process token user SID invalid",
        ));
    }

    let mut pipe_owner_sid: PSID = ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: Queries `OWNER_SECURITY_INFORMATION` on the caller-supplied open kernel pipe handle.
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
    let owner_ok = if status == 0 && !pipe_owner_sid.is_null() {
        // SAFETY: Both `user_sid` (backed by `aligned_buf`) and `pipe_owner_sid` (backed by `sd_ptr`) are checked valid.
        unsafe {
            IsValidSid(pipe_owner_sid) != FALSE && EqualSid(user_sid, pipe_owner_sid) != FALSE
        }
    } else {
        false
    };
    if !sd_ptr.is_null() {
        // SAFETY: Releases `LocalAlloc` security descriptor allocated by `GetSecurityInfo`.
        unsafe {
            let _ = LocalFree(sd_ptr as HLOCAL);
        }
    }

    if !owner_ok {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Connected Named Pipe server Owner SID mismatch (Win32 {status})"),
        ));
    }
    Ok(())
}

/// Canonical per-user Named Pipe path (`\\.\pipe\vortex-core-<USER_SID>` — `Protocol-Spec.md` §1).
#[must_use]
pub fn user_named_pipe_path(user_sid: &str) -> String {
    format!(r"\\.\pipe\vortex-core-{user_sid}")
}

/// Creates a Windows Named Pipe server instance hardened with an **Owner-SID DACL**
/// (`D:P(A;;GA;;;<USER_SID>)`) and **`PIPE_REJECT_REMOTE_CLIENTS`** (`ADR-006` & `P1-T24`).
///
/// # Errors
/// Returns `VTX-IPC-001` or `VTX-SEC-001` if SDDL creation or pipe binding fails.
#[allow(unsafe_code)]
pub fn create_owner_only_pipe_server(
    pipe_name: &str,
    user_sid: &str,
    first_instance: bool,
    trace_id: TraceId,
) -> AppResult<NamedPipeServer> {
    let sddl = format!("D:P(A;;GA;;;{user_sid})");
    let wide_sddl = to_wide_nul(&sddl);
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 SDDL string; on success Windows
    // allocates `sd_ptr` via `LocalAlloc`, which we always release via `LocalFree` below.
    let sddl_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd_ptr,
            ptr::null_mut(),
        )
    };
    if sddl_ok == FALSE || sd_ptr.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Failed compiling SDDL DACL for SID {user_sid}"),
        ));
    }

    let mut sec_attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: FALSE,
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true)
        .in_buffer_size(65_536)
        .out_buffer_size(65_536);

    // SAFETY: `sec_attrs` and `sd_ptr` remain valid across `create_with_security_attributes_raw`.
    let create_res = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&raw mut sec_attrs).cast::<core::ffi::c_void>(),
        )
    };

    // SAFETY: `sd_ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        let _ = LocalFree(sd_ptr as HLOCAL);
    }

    create_res.map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcCoreUnreachable,
            trace_id,
            format!("CreateNamedPipeW failed for {pipe_name}: {e}"),
        )
    })
}

/// Outcome of attempting to acquire the OS Single-Instance Named Mutex (`§24.1` & `P1-T22`).
#[derive(Debug)]
pub enum SingleInstanceOutcome {
    /// This process is the primary instance and holds the OS mutex until [`SingleInstanceGuard`] drops.
    Primary(SingleInstanceGuard),
    /// Another Vortex instance is already running for this Windows user!
    SecondaryAlreadyRunning,
}

/// RAII handle holding `Local\VortexDownloadManager_SingleInstance_<USER_SID>`.
#[derive(Debug)]
pub struct SingleInstanceGuard {
    handle: isize,
}

impl SingleInstanceGuard {
    /// Attempts to acquire `Local\VortexDownloadManager_SingleInstance_<suffix>`.
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if `CreateMutexW` fails unexpectedly.
    #[allow(unsafe_code)]
    pub fn try_acquire(mutex_suffix: &str, trace_id: TraceId) -> AppResult<SingleInstanceOutcome> {
        let name = format!(r"Local\VortexDownloadManager_SingleInstance_{mutex_suffix}");
        let wide = to_wide_nul(&name);

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; `CreateMutexW` is thread-safe.
        let (handle, last_err) = unsafe {
            let h = CreateMutexW(ptr::null(), FALSE, wide.as_ptr());
            let err = GetLastError();
            (h, err)
        };

        if handle.is_null() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("CreateMutexW failed with Win32 error {last_err}"),
            ));
        }

        if last_err == ERROR_ALREADY_EXISTS {
            // SAFETY: Close duplicate handle immediately so the primary owner retains sole ownership.
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(SingleInstanceOutcome::SecondaryAlreadyRunning);
        }

        Ok(SingleInstanceOutcome::Primary(Self {
            handle: handle as isize,
        }))
    }
}

impl Drop for SingleInstanceGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: `self.handle` is a valid Win32 Mutex `HANDLE` created by `CreateMutexW`.
            unsafe {
                let _ = CloseHandle(self.handle as HANDLE);
            }
        }
    }
}

/// RAII sleep-prevention token calling `SetThreadExecutionState` (`§24.3` & `P1-T22`).
#[derive(Debug)]
pub struct WindowsSleepGuard {
    active: bool,
}

impl WindowsSleepGuard {
    #[allow(unsafe_code)]
    pub(crate) fn acquire() -> Self {
        // SAFETY: `SetThreadExecutionState` is a pure Win32 power flag API with no pointer arguments.
        unsafe {
            let _ = SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        }
        Self { active: true }
    }
}

impl Drop for WindowsSleepGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Clears `ES_SYSTEM_REQUIRED` while keeping `ES_CONTINUOUS`.
            unsafe {
                let _ = SetThreadExecutionState(ES_CONTINUOUS);
            }
        }
    }
}

impl SleepInhibitorGuard for WindowsSleepGuard {}

#[allow(unsafe_code)]
fn compile_directory_dacl(
    user_sid: &str,
    trace_id: TraceId,
) -> AppResult<(PSECURITY_DESCRIPTOR, *mut ACL)> {
    let sddl = format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let wide_sddl = to_wide_nul(&sddl);
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 SDDL string; released by caller via `LocalFree`.
    let sddl_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd_ptr,
            ptr::null_mut(),
        )
    };
    if sddl_ok == FALSE || sd_ptr.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Failed compiling directory SDDL for SID {user_sid}"),
        ));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl_ptr: *mut ACL = ptr::null_mut();
    // SAFETY: `sd_ptr` is a valid security descriptor allocated above; `dacl_ptr` borrows into `sd_ptr`.
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(
            sd_ptr,
            &raw mut dacl_present,
            &raw mut dacl_ptr,
            &raw mut dacl_defaulted,
        )
    };
    if dacl_ok == FALSE || dacl_present == FALSE || dacl_ptr.is_null() {
        // SAFETY: Always release `sd_ptr` on error exit.
        unsafe {
            let _ = LocalFree(sd_ptr as HLOCAL);
        }
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Failed extracting DACL from compiled SDDL security descriptor",
        ));
    }
    Ok((sd_ptr, dacl_ptr))
}

/// Applies an Owner-Only Protected NTFS DACL (`D:P(A;OICI;FA;;;<USER_SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`)
/// to `%LOCALAPPDATA%\Vortex` (`TH-31`) so other non-admin users on shared PCs cannot read SQLite/logs/secrets!
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-DISK-002` if compiling SDDL or applying `SetNamedSecurityInfoW` fails.
#[allow(unsafe_code)]
pub fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
    std::fs::create_dir_all(dir).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed creating protected directory {}: {e}", dir.display()),
        )
    })?;

    let user_sid = query_current_user_sid(trace_id)?;
    let (sd_ptr, dacl_ptr) = compile_directory_dacl(&user_sid, trace_id)?;
    let mut wide_path = to_wide_nul(&dir.display().to_string());

    // SAFETY: `wide_path` is writable NUL-terminated UTF-16 and `dacl_ptr` stays valid inside `sd_ptr`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl_ptr,
            ptr::null_mut(),
        )
    };
    // SAFETY: Release `sd_ptr` after `SetNamedSecurityInfoW` completes.
    unsafe {
        let _ = LocalFree(sd_ptr as HLOCAL);
    }

    if status != 0 {
        return Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!(
                "SetNamedSecurityInfoW failed on {} (Win32 {status})",
                dir.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use super::*;

    #[tokio::test]
    async fn verify_connected_pipe_owner_sid_accepts_owner_pipe_and_rejects_null_handle() {
        let tid = TraceId::new();
        assert_eq!(
            verify_connected_pipe_owner_sid(ptr::null_mut(), tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let sid = query_current_user_sid(tid).unwrap();
        let pipe_name = format!(r"\\.\pipe\vortex-core-plat-sid-{}", TraceId::new());
        let server = create_owner_only_pipe_server(&pipe_name, &sid, true, tid).unwrap();
        let connect_task = tokio::spawn(async move {
            let _ = server.connect().await;
            server
        });

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0x0010_0000 | 0x0001_0000)
            .open(&pipe_name)
            .unwrap();
        verify_connected_pipe_owner_sid(file.as_raw_handle(), tid).unwrap();
        drop(file);
        let _ = connect_task.await;
    }
}
