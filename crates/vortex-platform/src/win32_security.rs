//! Hardened Win32 security primitives (`C3-068`, `C3-079`, `BP01 §2.4`).
//!
//! Enforces strict [`ValidatedSid`] grammar (`^S-1-\d{1,15}(-\d{1,10}){1,15}$`), interior-NUL-
//! rejecting [`try_to_wide_nul`], RAII [`OwnedWin32Handle`]/[`LocalAllocGuard`], verified token
//! SID queries, Owner-SID Named Pipe server/client checks, and re-exported guards/DACL tools.

use std::ffi::OsStr;
use std::fmt;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

pub use crate::win32_dacl::{
    KernelDaclAudit, enforce_owner_only_directory_acl, inspect_path_kernel_dacl,
};
#[cfg(windows)]
pub use crate::win32_dacl::{inspect_handle_kernel_dacl, run_with_excluded_clipboard_for_test};
pub use crate::win32_guards::{SingleInstanceGuard, SingleInstanceOutcome, WindowsSleepGuard};

/// Validated canonical Windows SID string (`^S-1-\d{1,15}(-\d{1,10}){1,15}$`, `<= 184` ASCII bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedSid(String);

impl ValidatedSid {
    /// Parses and validates a Windows Security Identifier, blocking SDDL ACE injection (`C3-068`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `raw` violates canonical SID grammar.
    pub fn parse(raw: &str, trace_id: TraceId) -> AppResult<Self> {
        let bytes = raw.as_bytes();
        if bytes.len() < 6 || bytes.len() > 184 || !raw.starts_with("S-1-") {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Invalid Windows SID prefix or length",
            ));
        }
        let tail = raw.get(4..).unwrap_or("");
        let mut sub_count = 0_usize;
        for (idx, part) in tail.split('-').enumerate() {
            let max_len = if idx == 0 { 15 } else { 10 };
            if part.is_empty() || part.len() > max_len || !part.bytes().all(|c| c.is_ascii_digit())
            {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Malformed Windows SID authority or RID component",
                ));
            }
            sub_count += 1;
        }
        if !(2..=16).contains(&sub_count) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Windows SID sub-authority count out of bounds",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated canonical SID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ValidatedSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ValidatedSid {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Rejects embedded NUL (`\0`) characters before UTF-16 encoding for Win32 C-string APIs (`C3-068`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `s` contains an interior NUL character.
pub fn try_to_wide_nul(s: &str, trace_id: TraceId) -> AppResult<Vec<u16>> {
    if s.contains('\0') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected string containing embedded NUL byte at Win32 FFI boundary",
        ));
    }
    Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
}

/// Rejects embedded NUL (`0_u16`) units before UTF-16 encoding an [`OsStr`] (`C3-068`).
pub(crate) fn try_os_to_wide_nul(s: &OsStr, trace_id: TraceId) -> AppResult<Vec<u16>> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut wide: Vec<u16> = s.encode_wide().collect();
        if wide.contains(&0) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected OS string containing embedded NUL at Win32 FFI boundary",
            ));
        }
        wide.push(0);
        Ok(wide)
    }
    #[cfg(not(windows))]
    {
        try_to_wide_nul(&s.to_string_lossy(), trace_id)
    }
}

/// Canonical per-user Named Pipe path (`\\.\pipe\vortex-core-<USER_SID>` — `Protocol-Spec.md` §1).
#[must_use]
pub fn user_named_pipe_path(user_sid: &str) -> String {
    format!(r"\\.\pipe\vortex-core-{user_sid}")
}

/// Canonical per-user Named Pipe path from a pre-validated [`ValidatedSid`].
#[must_use]
pub fn user_named_pipe_path_validated(user_sid: &ValidatedSid) -> String {
    format!(r"\\.\pipe\vortex-core-{}", user_sid.as_str())
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::os::windows::io::RawHandle;
    use std::ptr;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, FALSE, GetLastError, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{ValidatedSid, try_to_wide_nul};

    /// RAII wrapper ensuring a Win32 kernel `HANDLE` is closed on every exit path.
    pub(crate) struct OwnedWin32Handle(HANDLE);

    impl OwnedWin32Handle {
        pub(crate) fn from_raw(h: HANDLE) -> Option<Self> {
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(h))
            }
        }

        pub(crate) const fn raw(&self) -> HANDLE {
            self.0
        }

        pub(crate) fn into_raw(self) -> HANDLE {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for OwnedWin32Handle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an exclusively owned valid Win32 kernel `HANDLE`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII wrapper ensuring `LocalAlloc` memory is released via `LocalFree` on every exit path.
    pub(crate) struct LocalAllocGuard(*mut c_void);

    impl LocalAllocGuard {
        pub(crate) fn from_ptr(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        pub(crate) const fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for LocalAllocGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by Win32 `LocalAlloc` (`GetSecurityInfo`/`Convert*`).
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    pub(crate) fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
        VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
    }

    #[allow(unsafe_code)]
    fn read_token_user_buffer(token: HANDLE, trace_id: TraceId) -> AppResult<Vec<usize>> {
        let mut needed: u32 = 0;
        // SAFETY: Probe call with null buffer and `0` length queries exact byte size into `needed`.
        let (probe_ok, probe_err) = unsafe {
            let ok = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
            (ok, GetLastError())
        };
        if probe_ok != FALSE
            || probe_err != ERROR_INSUFFICIENT_BUFFER
            || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
        {
            return Err(sec_err(
                trace_id,
                format!("GetTokenInformation(TokenUser) probe failed (Win32 {probe_err})"),
            ));
        }
        let mut aligned_buf =
            vec![0_usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let mut written: u32 = 0;
        // SAFETY: `aligned_buf` is pointer-aligned and holds at least `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                aligned_buf.as_mut_ptr().cast(),
                needed,
                &raw mut written,
            )
        };
        if ok == FALSE || (written as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(sec_err(trace_id, "GetTokenInformation(TokenUser) failed"));
        }
        Ok(aligned_buf)
    }

    #[allow(unsafe_code)]
    fn current_process_token_user_buf(trace_id: TraceId) -> AppResult<Vec<usize>> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a valid process pseudo-handle.
        let opened =
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
        let Some(token) = OwnedWin32Handle::from_raw(raw_token) else {
            return Err(sec_err(trace_id, "OpenProcessToken(TOKEN_QUERY) failed"));
        };
        if opened == FALSE {
            return Err(sec_err(trace_id, "OpenProcessToken(TOKEN_QUERY) failed"));
        }
        read_token_user_buffer(token.raw(), trace_id)
    }

    #[allow(unsafe_code)]
    pub(crate) fn sid_ptr_to_string(sid_ptr: PSID, trace_id: TraceId) -> AppResult<String> {
        // SAFETY: Validates non-null `sid_ptr` before converting to string form.
        if sid_ptr.is_null() || unsafe { IsValidSid(sid_ptr) } == FALSE {
            return Err(sec_err(trace_id, "Invalid Windows SID pointer"));
        }
        let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sid_ptr` passed `IsValidSid`; `wide_sid_ptr` is freed by `LocalAllocGuard`.
        let conv_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut wide_sid_ptr) };
        let Some(guard) = LocalAllocGuard::from_ptr(wide_sid_ptr.cast::<c_void>()) else {
            return Err(sec_err(trace_id, "ConvertSidToStringSidW returned null"));
        };
        if conv_ok == FALSE {
            return Err(sec_err(trace_id, "ConvertSidToStringSidW failed"));
        }
        let ptr_u16 = guard.as_ptr().cast::<u16>();
        // SAFETY: `ptr_u16` is NUL-terminated UTF-16 owned by live `guard`.
        Ok(unsafe {
            let mut len = 0_usize;
            while len < 256 && *ptr_u16.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr_u16, len))
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn query_current_user_validated_sid(trace_id: TraceId) -> AppResult<ValidatedSid> {
        let aligned_buf = current_process_token_user_buf(trace_id)?;
        // SAFETY: `aligned_buf` is >= `size_of::<TOKEN_USER>()` and pointer-aligned.
        let sid_ptr = unsafe { (*aligned_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let canonical_sid = sid_ptr_to_string(sid_ptr, trace_id)?;
        ValidatedSid::parse(&canonical_sid, trace_id)
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify_connected_pipe_owner_sid(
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
    pub(crate) fn compile_sddl_sd(sddl: &str, trace_id: TraceId) -> AppResult<LocalAllocGuard> {
        let wide_sddl = try_to_wide_nul(sddl, trace_id)?;
        let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide_sddl` is NUL-terminated UTF-16; `sd_ptr` is wrapped in `LocalAllocGuard`.
        let (ok, last_err) = unsafe {
            let res = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd_ptr,
                ptr::null_mut(),
            );
            (res, GetLastError())
        };
        let Some(guard) = LocalAllocGuard::from_ptr(sd_ptr) else {
            return Err(sec_err(
                trace_id,
                format!("SDDL compilation failed (Win32 {last_err})"),
            ));
        };
        if ok == FALSE {
            return Err(sec_err(
                trace_id,
                format!("SDDL compilation failed (Win32 {last_err})"),
            ));
        }
        Ok(guard)
    }

    #[allow(unsafe_code)]
    pub(crate) fn create_owner_only_pipe_server_validated(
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

#[cfg(windows)]
pub(crate) use crate::win32_path::{
    reject_ancestor_reparse_points, to_extended_os_path, to_extended_wide_nul,
    validate_local_path_lexical,
};
#[cfg(windows)]
pub(crate) use win_impl::{
    LocalAllocGuard, OwnedWin32Handle, compile_sddl_sd, sec_err, sid_ptr_to_string,
};

/// Queries and validates the current Windows process token's Owner SID (`C3-068`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying or validating the process token SID fails.
pub fn query_current_user_validated_sid(trace_id: TraceId) -> AppResult<ValidatedSid> {
    #[cfg(windows)]
    {
        win_impl::query_current_user_validated_sid(trace_id)
    }
    #[cfg(not(windows))]
    {
        ValidatedSid::parse("S-1-5-21-0-0-0-1000", trace_id)
    }
}

/// Queries the current Windows process token's validated Owner SID string (`C3-068`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying the process token fails.
pub fn query_current_user_sid(trace_id: TraceId) -> AppResult<String> {
    query_current_user_validated_sid(trace_id).map(|sid| sid.as_str().to_owned())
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

/// Creates an Owner-SID hardened Named Pipe server from a pre-validated [`ValidatedSid`] (`C3-068`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-IPC-001` if SDDL compilation or pipe binding fails.
#[cfg(windows)]
pub fn create_owner_only_pipe_server_validated(
    pipe_name: &str,
    user_sid: &ValidatedSid,
    first_instance: bool,
    trace_id: TraceId,
) -> AppResult<tokio::net::windows::named_pipe::NamedPipeServer> {
    win_impl::create_owner_only_pipe_server_validated(pipe_name, user_sid, first_instance, trace_id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn validated_sid_enforces_strict_grammar_and_blocks_sddl_injection() {
        let tid = TraceId::new();
        assert!(ValidatedSid::parse("S-1-5-18", tid).is_ok());
        assert!(ValidatedSid::parse("S-1-5-21-3623811015-3361044348-30300820-1013", tid).is_ok());
        for bad in [
            "",
            "S-1-5",
            "S-2-5-18",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-18\0",
            "S-1-5-abc",
            "S-1-5--18",
        ] {
            assert_eq!(
                ValidatedSid::parse(bad, tid).unwrap_err().code(),
                ErrorCode::SecPolicyViolation,
                "must reject `{bad}`"
            );
        }
        assert_eq!(
            try_to_wide_nul("foo\0bar", tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }
}
