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
        ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, FALSE, GetLastError, HANDLE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        TokenPrivileges,
    };
    use windows_sys::Win32::System::Power::SetSuspendState;
    use windows_sys::Win32::System::Shutdown::{
        InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
        SHTDN_REASON_MINOR_OTHER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::win32_security::{OwnedWin32Handle, try_to_wide_nul};

    #[allow(unsafe_code)]
    fn lookup_shutdown_luid(trace_id: TraceId) -> AppResult<LUID> {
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
    fn open_current_process_token(access: u32, trace_id: TraceId) -> AppResult<OwnedWin32Handle> {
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
    pub struct ScopedShutdownPrivilegeGuard {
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
        /// Enables `SeShutdownPrivilege` on the current process token until this guard is dropped.
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` if opening the token, looking up the LUID, or adjusting privileges
        /// fails (including `ERROR_NOT_ALL_ASSIGNED`).
        #[allow(unsafe_code)]
        pub fn acquire(trace_id: TraceId) -> AppResult<Self> {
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
                // while `self.token` is still open (closed immediately afterwards by `OwnedWin32Handle`).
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

    /// Queries the kernel process token via `GetTokenInformation(TokenPrivileges)` to verify
    /// whether `SeShutdownPrivilege` is currently enabled (`W3-T10`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if querying the process token fails.
    #[allow(unsafe_code)]
    pub fn is_shutdown_privilege_enabled(trace_id: TraceId) -> AppResult<bool> {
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

        // SAFETY: `entries_ptr` points to the aligned `Privileges` flexible array tail (`entries_len`
        // initialized `LUID_AND_ATTRIBUTES` elements strictly within the `written` bytes of `aligned`).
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

    #[allow(unsafe_code)]
    pub(super) fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
        let _priv_guard = ScopedShutdownPrivilegeGuard::acquire(trace_id)?;
        // SAFETY: `SetSuspendState` takes three boolean flags (`bhibernate = false`, `bforce = false`,
        // `bwakeupeventsdisabled = false`) with no pointers; `_priv_guard` reverts `SeShutdownPrivilege` on drop.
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

        // SAFETY: `ptr::null_mut()` targets the local machine, `message` is a writable NUL-terminated
        // UTF-16 buffer, and `_priv_guard` reverts `SeShutdownPrivilege` on return/error.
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

#[cfg(not(windows))]
mod non_win_impl {
    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    /// Non-Windows placeholder guard (`C3-079`).
    #[derive(Debug)]
    pub struct ScopedShutdownPrivilegeGuard;

    impl ScopedShutdownPrivilegeGuard {
        /// Acquires a no-op non-Windows shutdown privilege guard.
        ///
        /// # Errors
        /// Never fails on non-Windows targets.
        pub const fn acquire(_trace_id: TraceId) -> AppResult<Self> {
            Ok(Self)
        }
    }

    /// Non-Windows placeholder privilege query (`C3-079`).
    ///
    /// # Errors
    /// Never fails on non-Windows targets.
    pub const fn is_shutdown_privilege_enabled(_trace_id: TraceId) -> AppResult<bool> {
        Ok(false)
    }

    pub(super) fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
        Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows sleep API unavailable on non-Windows target",
        ))
    }

    pub(super) fn request_windows_shutdown(trace_id: TraceId) -> AppResult<()> {
        Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows shutdown API unavailable on non-Windows target",
        ))
    }
}

#[cfg(not(windows))]
pub use non_win_impl::{ScopedShutdownPrivilegeGuard, is_shutdown_privilege_enabled};
#[cfg(windows)]
pub use win_impl::{ScopedShutdownPrivilegeGuard, is_shutdown_privilege_enabled};

/// Requests Windows system sleep (`SetSuspendState(false, false, false)`) while scoping
/// `SeShutdownPrivilege` via [`ScopedShutdownPrivilegeGuard`] so the privilege reverts on wake/error (`C3-075`).
///
/// # Errors
/// Returns `VTX-SEC-001` if acquiring `SeShutdownPrivilege` fails or Windows refuses sleep.
pub fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::request_windows_sleep(trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::request_windows_sleep(trace_id)
    }
}

/// Requests graceful Windows shutdown (`InitiateSystemShutdownExW`) while scoping
/// `SeShutdownPrivilege` via [`ScopedShutdownPrivilegeGuard`] (`C3-075`).
///
/// # Errors
/// Returns `VTX-SEC-001` if acquiring `SeShutdownPrivilege` fails or Windows rejects shutdown.
pub fn request_windows_shutdown(trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::request_windows_shutdown(trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::request_windows_shutdown(trace_id)
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn w3_t10_scoped_shutdown_privilege_reverts_on_drop() {
        let trace = TraceId::new();
        let before = is_shutdown_privilege_enabled(trace).unwrap();
        match ScopedShutdownPrivilegeGuard::acquire(trace) {
            Ok(guard) => {
                assert!(
                    is_shutdown_privilege_enabled(trace).unwrap(),
                    "SeShutdownPrivilege must be enabled while guard is alive"
                );
                drop(guard);
                let after = is_shutdown_privilege_enabled(trace).unwrap();
                assert_eq!(
                    after, before,
                    "W3-T10 / C3-075: SeShutdownPrivilege must revert to its exact prior state on Drop"
                );
            }
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
                assert_eq!(is_shutdown_privilege_enabled(trace).unwrap(), before);
            }
        }
    }
}
