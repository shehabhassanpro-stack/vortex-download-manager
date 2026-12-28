//! Owner-SID hardened Single-Instance Named Mutex and Sleep Inhibitor RAII guards (`C3-068`, `C3-079`).

/// Outcome of attempting to acquire the OS Single-Instance Named Mutex (`§24.1` & `P1-T22`).
#[derive(Debug)]
pub enum SingleInstanceOutcome {
    /// This process is the primary instance and holds the OS mutex until [`SingleInstanceGuard`] drops.
    Primary(SingleInstanceGuard),
    /// Another Vortex instance is already running for this Windows user.
    SecondaryAlreadyRunning,
}

#[cfg(windows)]
mod win_impl {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    use vortex_application::{AppResult, SleepInhibitorGuard};
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, FALSE, GetLastError, HANDLE, WAIT_ABANDONED,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Power::{
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };
    use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

    use super::SingleInstanceOutcome;
    use crate::win32_security::{
        OwnedWin32Handle, ValidatedSid, compile_sddl_sd, query_current_user_validated_sid, sec_err,
        try_to_wide_nul,
    };

    fn active_mutex_names() -> &'static Mutex<HashSet<String>> {
        static ACTIVE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
    }

    /// RAII handle holding `Local\VortexDownloadManager_SingleInstance_<suffix>` with Owner-SID DACL.
    #[derive(Debug)]
    pub struct SingleInstanceGuard {
        handle: isize,
        mutex_name: String,
    }

    impl SingleInstanceGuard {
        /// Acquires the Single-Instance Named Mutex hardened with an Owner-SID + `SYSTEM` DACL (`C3-068`).
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` or `VTX-BUG-001` on invalid suffix, SID failure, or Win32 error.
        pub fn try_acquire(
            mutex_suffix: &str,
            trace_id: TraceId,
        ) -> AppResult<SingleInstanceOutcome> {
            let sid = query_current_user_validated_sid(trace_id)?;
            Self::try_acquire_with_sid(mutex_suffix, &sid, trace_id)
        }

        /// Acquires the Single-Instance Named Mutex using a pre-validated [`ValidatedSid`] (`C3-068`).
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` or `VTX-BUG-001` on invalid suffix, SDDL failure, or Win32 error.
        #[allow(unsafe_code)]
        pub fn try_acquire_with_sid(
            mutex_suffix: &str,
            owner_sid: &ValidatedSid,
            trace_id: TraceId,
        ) -> AppResult<SingleInstanceOutcome> {
            if mutex_suffix.is_empty()
                || mutex_suffix.contains('\\')
                || mutex_suffix.chars().any(char::is_control)
            {
                return Err(sec_err(trace_id, "Invalid Single-Instance mutex suffix"));
            }
            let name = format!(r"Local\VortexDownloadManager_SingleInstance_{mutex_suffix}");
            let wide = try_to_wide_nul(&name, trace_id)?;
            let sddl = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", owner_sid.as_str());
            let sd_guard = compile_sddl_sd(&sddl, trace_id)?;
            let sec_attrs = SECURITY_ATTRIBUTES {
                nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
                lpSecurityDescriptor: sd_guard.as_ptr(),
                bInheritHandle: FALSE,
            };
            // SAFETY: `wide` is NUL-terminated UTF-16 and `sec_attrs` references live `sd_guard`.
            let (raw_handle, last_err) = unsafe {
                let h = CreateMutexW(&raw const sec_attrs, FALSE, wide.as_ptr());
                (h, GetLastError())
            };
            let Some(handle) = OwnedWin32Handle::from_raw(raw_handle) else {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("CreateMutexW failed (Win32 {last_err})"),
                ));
            };
            Ok(Self::claim_or_reject(handle, last_err, name))
        }

        #[allow(unsafe_code)]
        fn claim_or_reject(
            handle: OwnedWin32Handle,
            last_err: u32,
            name: String,
        ) -> SingleInstanceOutcome {
            let mut held = active_mutex_names()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last_err == ERROR_ALREADY_EXISTS {
                if held.contains(&name) {
                    return SingleInstanceOutcome::SecondaryAlreadyRunning;
                }
                // SAFETY: `handle` is live; 0ms poll reclaims abandoned mutex only.
                if unsafe { WaitForSingleObject(handle.raw(), 0) } != WAIT_ABANDONED {
                    return SingleInstanceOutcome::SecondaryAlreadyRunning;
                }
            } else {
                // SAFETY: Newly created mutex handle; immediate 0ms lock claims ownership.
                let wait = unsafe { WaitForSingleObject(handle.raw(), 0) };
                if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
                    return SingleInstanceOutcome::SecondaryAlreadyRunning;
                }
            }
            held.insert(name.clone());
            SingleInstanceOutcome::Primary(Self {
                handle: handle.into_raw() as isize,
                mutex_name: name,
            })
        }
    }

    impl Drop for SingleInstanceGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if let Ok(mut held) = active_mutex_names().lock() {
                held.remove(&self.mutex_name);
            }
            if self.handle != 0 {
                let h = self.handle as HANDLE;
                // SAFETY: `h` is a live Mutex handle owned exclusively by this guard.
                unsafe {
                    let _ = ReleaseMutex(h);
                    let _ = CloseHandle(h);
                }
                self.handle = 0;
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
            // SAFETY: `SetThreadExecutionState` takes only a bitmask flag value.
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
}

#[cfg(not(windows))]
mod non_win_impl {
    use vortex_application::{AppResult, SleepInhibitorGuard};
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::SingleInstanceOutcome;
    use crate::win32_security::ValidatedSid;

    /// Non-Windows placeholder Single-Instance guard (`C3-079`).
    #[derive(Debug)]
    pub struct SingleInstanceGuard;

    impl SingleInstanceGuard {
        /// Acquires a non-Windows stub single-instance guard.
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` on invalid suffix.
        pub fn try_acquire(
            mutex_suffix: &str,
            trace_id: TraceId,
        ) -> AppResult<SingleInstanceOutcome> {
            if mutex_suffix.is_empty() || mutex_suffix.contains(['/', '\\', '\0']) {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Invalid mutex suffix",
                ));
            }
            Ok(SingleInstanceOutcome::Primary(Self))
        }

        /// Acquires a non-Windows stub single-instance guard with a validated SID.
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` on invalid suffix.
        pub fn try_acquire_with_sid(
            mutex_suffix: &str,
            _owner_sid: &ValidatedSid,
            trace_id: TraceId,
        ) -> AppResult<SingleInstanceOutcome> {
            Self::try_acquire(mutex_suffix, trace_id)
        }
    }

    /// Non-Windows sleep inhibitor no-op guard (`C3-079`).
    #[derive(Debug)]
    pub struct WindowsSleepGuard;

    impl WindowsSleepGuard {
        pub(crate) const fn acquire() -> Self {
            Self
        }
    }

    impl SleepInhibitorGuard for WindowsSleepGuard {}
}

#[cfg(not(windows))]
pub use non_win_impl::{SingleInstanceGuard, WindowsSleepGuard};
#[cfg(windows)]
pub use win_impl::{SingleInstanceGuard, WindowsSleepGuard};
