//! Windows Metered-Network detection (`INetworkCostManager::GetCost`) and safe OS power
//! actions (`SetSuspendState` sleep & `SE_SHUTDOWN_NAME`-checked `InitiateSystemShutdownExW`)
//! (`P2-T13` / `SADD §8.10`).

#![allow(unsafe_code)]

use core::ffi::c_void;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, FALSE, GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Power::SetSuspendState;
use windows_sys::Win32::System::Shutdown::{
    InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
    SHTDN_REASON_MINOR_OTHER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::{GUID, HRESULT};

/// `RPC_E_CHANGED_MODE` (`0x80010106`): COM is already initialized on this thread in another apartment.
const RPC_E_CHANGED_MODE: HRESULT = -2_147_417_850;

/// `NLM_CONNECTION_COST_FIXED` (fixed data cap).
pub const NLM_COST_FIXED: u32 = 0x0002;
/// `NLM_CONNECTION_COST_VARIABLE` (pay-per-byte metered connection).
pub const NLM_COST_VARIABLE: u32 = 0x0004;
/// `NLM_CONNECTION_COST_OVERDATALIMIT` (data cap exceeded).
pub const NLM_COST_OVER_DATA_LIMIT: u32 = 0x0001_0000;
/// `NLM_CONNECTION_COST_ROAMING` (roaming connection).
pub const NLM_COST_ROAMING: u32 = 0x0004_0000;

const NLM_METERED_MASK: u32 =
    NLM_COST_FIXED | NLM_COST_VARIABLE | NLM_COST_OVER_DATA_LIMIT | NLM_COST_ROAMING;

static CLSID_NETWORK_LIST_MANAGER: GUID = GUID {
    data1: 0xDCB0_0C01,
    data2: 0x570F,
    data3: 0x4A9B,
    data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
};

static IID_INETWORK_COST_MANAGER: GUID = GUID {
    data1: 0xDCB0_0008,
    data2: 0x570F,
    data3: 0x4A9B,
    data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
};

/// `INetworkCostManager` inherits directly from `IUnknown` (`netlistmgr.h`), so `GetCost` is vtable slot 3.
#[repr(C)]
struct INetworkCostManagerVtbl {
    query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: extern "system" fn(*mut c_void) -> u32,
    release: extern "system" fn(*mut c_void) -> u32,
    get_cost: extern "system" fn(*mut c_void, *mut u32, *const c_void) -> HRESULT,
}

#[repr(C)]
struct INetworkCostManagerRaw {
    lp_vtbl: *const INetworkCostManagerVtbl,
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Pure bitmask predicate classifying a Windows `NLM_CONNECTION_COST` bitfield as metered.
#[must_use]
pub const fn is_nlm_cost_metered(cost_flags: u32) -> bool {
    (cost_flags & NLM_METERED_MASK) != 0
}

/// Queries the Windows Network List Manager (`INetworkCostManager::GetCost`) to determine whether
/// the active internet connection is metered (`FIXED`, `VARIABLE`, `OVERDATALIMIT`, or `ROAMING`).
///
/// Handles both uninitialized threads and threads already bound to STA/MTA apartments
/// (`RPC_E_CHANGED_MODE`) without panicking, falling back safely to `false` on any COM error.
#[must_use]
#[allow(clippy::cast_sign_loss)]
pub fn query_windows_metered_connection() -> bool {
    // SAFETY: `CoInitializeEx` balances `CoUninitialize` only on `S_OK`/`S_FALSE` (skipping it on
    // `RPC_E_CHANGED_MODE`); `CLSID_NetworkListManager` supports both STA/MTA, and `mgr_ptr` is
    // always released via `IUnknown::Release` before returning.
    unsafe {
        let init_hr = CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32);
        let should_uninit = init_hr >= 0;
        if init_hr < 0 && init_hr != RPC_E_CHANGED_MODE {
            return false;
        }

        let mut mgr_ptr: *mut c_void = ptr::null_mut();
        let create_hr = CoCreateInstance(
            &raw const CLSID_NETWORK_LIST_MANAGER,
            ptr::null_mut(),
            CLSCTX_ALL,
            &raw const IID_INETWORK_COST_MANAGER,
            &raw mut mgr_ptr,
        );

        let metered = if create_hr >= 0 && !mgr_ptr.is_null() {
            let vtbl = &*(*mgr_ptr.cast::<INetworkCostManagerRaw>()).lp_vtbl;
            let mut cost_flags: u32 = 0;
            let cost_hr = (vtbl.get_cost)(mgr_ptr, &raw mut cost_flags, ptr::null());
            let _ = (vtbl.release)(mgr_ptr);
            cost_hr >= 0 && is_nlm_cost_metered(cost_flags)
        } else {
            false
        };

        if should_uninit {
            CoUninitialize();
        }
        metered
    }
}

/// Requests Windows system sleep via `SetSuspendState(false, false, false)` (`PowrProf.dll`).
///
/// # Errors
/// Returns `VTX-SEC-001` if Windows refuses the suspend request (never panics).
pub fn request_windows_sleep(trace_id: TraceId) -> AppResult<()> {
    // SAFETY: `SetSuspendState` takes three boolean flags (`bhibernate = false`, `bforce = false`,
    // `bwakeupeventsdisabled = false`) with no pointers and returns `false` on failure.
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

/// Enables `SE_SHUTDOWN_NAME` on the current process token (`AdjustTokenPrivileges`), verifying
/// `GetLastError() != ERROR_NOT_ALL_ASSIGNED`, before invoking `InitiateSystemShutdownExW`.
///
/// # Errors
/// Returns `VTX-SEC-001` if the process lacks `SE_SHUTDOWN_NAME` privilege or Windows rejects shutdown.
pub fn request_windows_shutdown(trace_id: TraceId) -> AppResult<()> {
    enable_shutdown_privilege(trace_id)?;

    let mut message = to_wide_nul("Vortex Download Manager completed scheduled queue downloads.");
    let reason =
        SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED;

    // SAFETY: `ptr::null_mut()` targets the local machine, `message` is a writable NUL-terminated
    // UTF-16 buffer, and `bForceAppsClosed = FALSE` / `bRebootAfterShutdown = FALSE` perform a
    // graceful non-forced shutdown.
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

/// Attempts to acquire `SeShutdownPrivilege` (`SE_SHUTDOWN_NAME`) on the current process token.
///
/// # Errors
/// Returns `VTX-SEC-001` when opening the process token, looking up the LUID, or enabling the
/// privilege fails (including `ERROR_NOT_ALL_ASSIGNED`).
pub fn enable_shutdown_privilege(trace_id: TraceId) -> AppResult<()> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle and `token` receives the opened handle.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    };
    if opened == FALSE || token.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "OpenProcessToken(TOKEN_ADJUST_PRIVILEGES) failed",
        ));
    }

    let priv_name = to_wide_nul("SeShutdownPrivilege");
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `priv_name` is a valid NUL-terminated UTF-16 privilege identifier on the local machine.
    let lookup_ok =
        unsafe { LookupPrivilegeValueW(ptr::null(), priv_name.as_ptr(), &raw mut luid) };
    if lookup_ok == FALSE {
        // SAFETY: Close valid `token` before returning error.
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "LookupPrivilegeValueW(SeShutdownPrivilege) failed",
        ));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES`; `tp` is a valid stack `TOKEN_PRIVILEGES`
    // with `PrivilegeCount = 1`. Immediately checking `GetLastError()` catches `ERROR_NOT_ALL_ASSIGNED`.
    let (adj_ok, adj_err) = unsafe {
        let ok = AdjustTokenPrivileges(
            token,
            FALSE,
            &raw const tp,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        let err = GetLastError();
        let _ = CloseHandle(token);
        (ok, err)
    };

    if adj_ok == FALSE || adj_err == ERROR_NOT_ALL_ASSIGNED || adj_err != 0 {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("SE_SHUTDOWN_NAME privilege unavailable (Win32 error {adj_err})"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED;

    #[test]
    fn nlm_cost_bitmask_classifies_metered_and_unmetered_flags() {
        assert!(!is_nlm_cost_metered(0x0000)); // UNKNOWN
        assert!(!is_nlm_cost_metered(0x0001)); // UNRESTRICTED
        assert!(is_nlm_cost_metered(NLM_COST_FIXED));
        assert!(is_nlm_cost_metered(NLM_COST_VARIABLE));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_OVER_DATA_LIMIT));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_ROAMING));
    }

    #[test]
    #[allow(clippy::cast_sign_loss)]
    fn query_metered_connection_survives_both_mta_and_existing_sta_apartments() {
        // Fresh thread (uninitialized COM -> MTA)
        let mta_res = std::thread::spawn(query_windows_metered_connection).join();
        assert!(mta_res.is_ok());

        // Pre-initialized STA thread (exercises `RPC_E_CHANGED_MODE` path without panicking!)
        let sta_res = std::thread::spawn(|| {
            // SAFETY: Dedicated test thread initializes STA COM, calls metered query, and uninitializes.
            unsafe {
                let hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
                let _metered = query_windows_metered_connection();
                if hr >= 0 {
                    CoUninitialize();
                }
            }
        })
        .join();
        assert!(sta_res.is_ok());
    }
}
