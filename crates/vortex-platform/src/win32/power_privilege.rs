//! Scoped `SeShutdownPrivilege` (`SE_SHUTDOWN_NAME`) RAII guard and OS sleep/shutdown actions
//! (`SetSuspendState` & `InitiateSystemShutdownExW` — `C3-075`, `BP02 §2.6.4`, `W3-T10`).

use vortex_application::AppResult;
use vortex_error::TraceId;

#[cfg(windows)]
mod win_impl {
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{
        ERROR_NOT_ALL_ASSIGNED, FALSE, GetLastError, HANDLE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Power::SetSuspendState;
    use windows_sys::Win32::System::Shutdown::{
        InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
        SHTDN_REASON_MINOR_OTHER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::win32::sid::{OwnedWin32Handle, try_to_wide_nul};

    #[allow(unsafe_code)]
    pub(super) fn lookup_shutdown_luid(trace_id: TraceId) -> AppResult<LUID> {
        let priv_name = try_to_wide_nul("SeShutdownPrivilege", trace_id)?;
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: `priv_name` is a validated NUL-terminated UTF-16 privilege name on local machine.
        let ok = unsafe { LookupPrivilegeValueW(ptr::null(), priv_name.as_ptr(), &raw mut luid) };
        if ok == FALSE {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "LookupPrivilegeValueW(SeShutdownPrivilege) failed",
            ));
        }
        Ok(luid)
    }

    #[allow(unsafe_code)]
    pub(super) fn open_current_process_token(
        access: u32,
        trace_id: TraceId,
    ) -> AppResult<OwnedWin32Handle> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `raw_token` receives the opened token.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut raw_token) };
        let Some(token) = OwnedWin32Handle::from_raw(raw_token) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "OpenProcessToken returned null handle",
            ));
        };
        if opened == FALSE {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "OpenProcessToken failed",
            ));
        }
        Ok(token)
    }

    /// RAII guard enabling `SeShutdownPrivilege` (`SE_SHUTDOWN_NAME`) on the process token and
    /// reverting it to its exact prior state in [`Drop`] (`C3-075`, `W3-T10`).
    pub(crate) struct ScopedShutdownPrivilegeGuard {
        token: OwnedWin32Handle,
        previous_state: TOKEN_PRIVILEGES,
        modified_privilege: bool,
    }

    impl std::fmt::Debug for ScopedShutdownPrivilegeGuard {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ScopedShutdownPrivilegeGuard")
                .field("modified_privilege", &self.modified_privilege)
                .finish_non_exhaustive()
        }
    }

    impl ScopedShutdownPrivilegeGuard {
        #[allow(unsafe_code)]
        pub(crate) fn acquire(trace_id: TraceId) -> AppResult<Self> {
            let token =
                open_current_process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, trace_id)?;
            let luid = lookup_shutdown_luid(trace_id)?;
            let new_state = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let mut previous_state = TOKEN_PRIVILEGES {
                PrivilegeCount: 0,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: 0,
                        HighPart: 0,
                    },
                    Attributes: 0,
                }],
            };
            let mut return_len: u32 = 0;
            let prev_buf_len = u32::try_from(std::mem::size_of::<TOKEN_PRIVILEGES>()).unwrap_or(16);

            // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`; `new_state` and
            // `previous_state` are valid stack `TOKEN_PRIVILEGES` structs of `PrivilegeCount = 1`.
            let (ok, err) = unsafe {
                let res = AdjustTokenPrivileges(
                    token.raw(),
                    FALSE,
                    &raw const new_state,
                    prev_buf_len,
                    &raw mut previous_state,
                    &raw mut return_len,
                );
                (res, GetLastError())
            };

            if ok == FALSE || err == ERROR_NOT_ALL_ASSIGNED || err != 0 {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("SE_SHUTDOWN_NAME privilege unavailable (Win32 error {err})"),
                ));
            }

            let modified_privilege = previous_state.PrivilegeCount > 0;
            Ok(Self {
                token,
                previous_state,
                modified_privilege,
            })
        }
    }

    impl Drop for ScopedShutdownPrivilegeGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.modified_privilege {
                // SAFETY: Restores the exact `PreviousState` captured by `AdjustTokenPrivileges`
                // while `self.token` is still open.
                unsafe {
                    let _ = AdjustTokenPrivileges(
                        self.token.raw(),
                        FALSE,
                        &raw const self.previous_state,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
        let _priv_guard = ScopedShutdownPrivilegeGuard::acquire(trace_id)?;
        // SAFETY: `SetSuspendState` takes three booleans with no pointers; `_priv_guard` reverts privilege on drop.
        let ok = unsafe { SetSuspendState(false, false, false) };
        if !ok {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error slot.
            let err = unsafe { GetLastError() };
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("SetSuspendState(sleep) failed with Win32 error {err}"),
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn request_windows_shutdown(trace_id: TraceId) -> AppResult<()> {
        let _priv_guard = ScopedShutdownPrivilegeGuard::acquire(trace_id)?;
        let mut message = try_to_wide_nul(
            "Vortex Download Manager completed scheduled queue downloads.",
            trace_id,
        )?;
        let reason =
            SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED;

        // SAFETY: `ptr::null_mut()` targets the local machine, `message` is writable NUL-terminated UTF-16.
        let ok = unsafe {
            InitiateSystemShutdownExW(
                ptr::null_mut(),
                message.as_mut_ptr(),
                0,
                FALSE,
                FALSE,
                reason,
            )
        };
        if ok == FALSE {
            // SAFETY: `GetLastError` reads the thread-local Win32 error code from the failed call.
            let err = unsafe { GetLastError() };
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("InitiateSystemShutdownExW failed with Win32 error {err}"),
            ));
        }
        Ok(())
    }
}

/// Requests Windows system sleep (`SetSuspendState(false, false, false)`) while scoping
/// `SeShutdownPrivilege` (`C3-075`).
pub(crate) fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::request_windows_sleep(trace_id)
    }
    #[cfg(not(windows))]
    {
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows sleep API unavailable on non-Windows target",
        ))
    }
}

/// Requests graceful Windows shutdown (`InitiateSystemShutdownExW`) while scoping
/// `SeShutdownPrivilege` (`C3-075`).
pub(crate) fn request_windows_shutdown(trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::request_windows_shutdown(trace_id)
    }
    #[cfg(not(windows))]
    {
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows shutdown API unavailable on non-Windows target",
        ))
    }
}

#[cfg(test)]
#[cfg(windows)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::ptr;

    use vortex_error::{ErrorCode, VortexError};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, GetLastError};
    use windows_sys::Win32::Security::{
        GetTokenInformation, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES,
        TOKEN_QUERY, TokenPrivileges,
    };

    use super::win_impl::{
        ScopedShutdownPrivilegeGuard, lookup_shutdown_luid, open_current_process_token,
    };
    use super::*;

    #[allow(unsafe_code)]
    fn is_shutdown_privilege_enabled(trace_id: TraceId) -> AppResult<bool> {
        let token = open_current_process_token(TOKEN_QUERY, trace_id)?;
        let target_luid = lookup_shutdown_luid(trace_id)?;

        let mut needed: u32 = 0;
        // SAFETY: Probe call with null buffer queries exact `TOKEN_PRIVILEGES` buffer byte size.
        let (probe_ok, probe_err) = unsafe {
            let ok = GetTokenInformation(
                token.raw(),
                TokenPrivileges,
                ptr::null_mut(),
                0,
                &raw mut needed,
            );
            (ok, GetLastError())
        };
        if probe_ok != FALSE
            || probe_err != ERROR_INSUFFICIENT_BUFFER
            || (needed as usize) < std::mem::size_of::<u32>()
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("GetTokenInformation(TokenPrivileges) probe failed (Win32 {probe_err})"),
            ));
        }
        let mut aligned = vec![0_u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
        let mut written: u32 = 0;
        // SAFETY: `aligned` is 8-byte aligned and large enough for `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token.raw(),
                TokenPrivileges,
                aligned.as_mut_ptr().cast(),
                needed,
                &raw mut written,
            )
        };
        if ok == FALSE || (written as usize) < std::mem::size_of::<u32>() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "GetTokenInformation(TokenPrivileges) failed",
            ));
        }
        let base_ptr = aligned.as_ptr().cast::<TOKEN_PRIVILEGES>();
        // SAFETY: `base_ptr` points to a validated `TOKEN_PRIVILEGES` header returned by Win32.
        let count = unsafe { (*base_ptr).PrivilegeCount as usize };
        let header_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
        let max_fit = (written as usize).saturating_sub(header_offset)
            / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
        let entries_len = count.min(max_fit);
        // SAFETY: `entries_ptr` points to the aligned `Privileges` flexible array tail within `aligned`.
        let entries = unsafe {
            let entries_ptr = (&raw const (*base_ptr).Privileges).cast::<LUID_AND_ATTRIBUTES>();
            std::slice::from_raw_parts(entries_ptr, entries_len)
        };
        Ok(entries.iter().any(|p| {
            p.Luid.LowPart == target_luid.LowPart
                && p.Luid.HighPart == target_luid.HighPart
                && (p.Attributes & SE_PRIVILEGE_ENABLED) != 0
        }))
    }

    #[test]
    fn w3_t10_scoped_shutdown_privilege_reverts_on_drop() {
        let trace = TraceId::new();
        let before = is_shutdown_privilege_enabled(trace).unwrap();
        match ScopedShutdownPrivilegeGuard::acquire(trace) {
            Ok(guard) => {
                assert!(is_shutdown_privilege_enabled(trace).unwrap());
                drop(guard);
                assert_eq!(is_shutdown_privilege_enabled(trace).unwrap(), before);
            }
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
                assert_eq!(is_shutdown_privilege_enabled(trace).unwrap(), before);
            }
        }
    }
}
