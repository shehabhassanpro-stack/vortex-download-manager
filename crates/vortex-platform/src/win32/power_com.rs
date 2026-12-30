//! Local-only MTA COM wrappers for `INetworkCostManager` & `INetworkListManager` (`C3-075`, `C3-080`).
//!
//! All handwritten COM vtable pointers are typed `unsafe extern "system" fn` with per-call
//! `// SAFETY:` proofs, and zero lossy casts (`u32::from_ne_bytes`).

/// `NLM_CONNECTION_COST_FIXED` (fixed data cap).
pub(crate) const NLM_COST_FIXED: u32 = 0x0002;
/// `NLM_CONNECTION_COST_VARIABLE` (pay-per-byte metered connection).
pub(crate) const NLM_COST_VARIABLE: u32 = 0x0004;
/// `NLM_CONNECTION_COST_OVERDATALIMIT` (data cap exceeded).
pub(crate) const NLM_COST_OVER_DATA_LIMIT: u32 = 0x0001_0000;
/// `NLM_CONNECTION_COST_ROAMING` (roaming connection).
pub(crate) const NLM_COST_ROAMING: u32 = 0x0004_0000;

/// `NLM_CONNECTIVITY_IPV4_LOCALNETWORK` (`0x0020`).
pub(crate) const NLM_CONNECTIVITY_IPV4_LOCALNETWORK: u32 = 0x0020;
/// `NLM_CONNECTIVITY_IPV4_INTERNET` (`0x0040`).
pub(crate) const NLM_CONNECTIVITY_IPV4_INTERNET: u32 = 0x0040;
/// `NLM_CONNECTIVITY_IPV6_LOCALNETWORK` (`0x0200`).
pub(crate) const NLM_CONNECTIVITY_IPV6_LOCALNETWORK: u32 = 0x0200;
/// `NLM_CONNECTIVITY_IPV6_INTERNET` (`0x0400`).
pub(crate) const NLM_CONNECTIVITY_IPV6_INTERNET: u32 = 0x0400;

const NLM_METERED_MASK: u32 =
    NLM_COST_FIXED | NLM_COST_VARIABLE | NLM_COST_OVER_DATA_LIMIT | NLM_COST_ROAMING;

/// Pure bitmask predicate classifying a Windows `NLM_CONNECTION_COST` bitfield as metered.
#[must_use]
pub(crate) const fn is_nlm_cost_metered(cost_flags: u32) -> bool {
    (cost_flags & NLM_METERED_MASK) != 0
}

/// Pure bitmask predicate classifying a Windows `NLM_CONNECTIVITY` bitfield as online (`C4-005`).
#[must_use]
pub(crate) const fn is_nlm_connectivity_online(flags: u32, allow_private_network: bool) -> bool {
    let internet = NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET;
    let local = NLM_CONNECTIVITY_IPV4_LOCALNETWORK | NLM_CONNECTIVITY_IPV6_LOCALNETWORK;
    if allow_private_network {
        (flags & (internet | local)) != 0
    } else {
        (flags & internet) != 0
    }
}

#[cfg(windows)]
pub(super) mod win_com {
    use core::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance,
        CoInitializeEx, CoUninitialize,
    };
    use windows_sys::core::{GUID, HRESULT};

    use super::is_nlm_cost_metered;
    use crate::win32::com_sta::ComReleaseFn;

    const RPC_E_CHANGED_MODE: HRESULT = -2_147_417_850;
    const LOCAL_COM_CLSCTX: u32 = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER;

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

    static IID_INETWORK_LIST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0000,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    // SAFETY: Caller must pass a live `INetworkListManager` pointer and valid writable `i32` slot.
    type GetConnectivityFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT;

    // SAFETY: Caller must pass a live `INetworkCostManager` pointer and valid writable `u32` slot.
    type GetCostFn = unsafe extern "system" fn(*mut c_void, *mut u32, *const c_void) -> HRESULT;

    #[repr(C)]
    struct INetworkListManagerVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: ComReleaseFn,
        get_type_info_count: *const c_void,
        get_type_info: *const c_void,
        get_ids_of_names: *const c_void,
        invoke: *const c_void,
        get_networks: *const c_void,
        get_network: *const c_void,
        get_network_connections: *const c_void,
        get_network_connection: *const c_void,
        is_connected_to_internet: *const c_void,
        is_connected: *const c_void,
        get_connectivity: GetConnectivityFn,
    }

    #[repr(C)]
    struct INetworkListManagerRaw {
        lp_vtbl: *const INetworkListManagerVtbl,
    }

    #[repr(C)]
    struct INetworkCostManagerVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: ComReleaseFn,
        get_cost: GetCostFn,
    }

    #[repr(C)]
    struct INetworkCostManagerRaw {
        lp_vtbl: *const INetworkCostManagerVtbl,
    }

    /// RAII COM apartment guard calling `CoUninitialize()` iff `CoInitializeEx` returned `S_OK`/`S_FALSE`.
    pub(crate) struct ComApartmentGuard {
        should_uninit: bool,
    }

    impl ComApartmentGuard {
        #[allow(unsafe_code)]
        pub(crate) fn enter_mta() -> Option<Self> {
            let coinit_flags = u32::from_ne_bytes(COINIT_MULTITHREADED.to_ne_bytes());
            // SAFETY: Initializes COM in MTA mode on the calling thread; `should_uninit` tracks
            // balanced `CoUninitialize` strictly on `S_OK`/`S_FALSE` (skipping `RPC_E_CHANGED_MODE`).
            let init_hr = unsafe { CoInitializeEx(ptr::null(), coinit_flags) };
            if init_hr < 0 && init_hr != RPC_E_CHANGED_MODE {
                return None;
            }
            Some(Self {
                should_uninit: init_hr >= 0,
            })
        }
    }

    impl Drop for ComApartmentGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Balances the successful `CoInitializeEx` on this exact OS thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// RAII COM interface pointer wrapper guaranteeing `IUnknown::Release()` on every exit path.
    pub(crate) struct NetworkCostManagerComPtr {
        ptr: *mut c_void,
    }

    impl NetworkCostManagerComPtr {
        #[allow(unsafe_code)]
        pub(crate) fn create_local() -> Option<Self> {
            let mut mgr_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: Static CLSID/IID pointers are valid; `LOCAL_COM_CLSCTX` forbids remote DCOM.
            let hr = unsafe {
                CoCreateInstance(
                    &raw const CLSID_NETWORK_LIST_MANAGER,
                    ptr::null_mut(),
                    LOCAL_COM_CLSCTX,
                    &raw const IID_INETWORK_COST_MANAGER,
                    &raw mut mgr_ptr,
                )
            };
            if hr >= 0 && !mgr_ptr.is_null() {
                Some(Self { ptr: mgr_ptr })
            } else {
                None
            }
        }

        #[allow(unsafe_code)]
        pub(crate) fn is_metered(&self) -> Option<bool> {
            let mut cost_flags: u32 = 0;
            // SAFETY: `self.ptr` is a live `INetworkCostManager` COM object owned until `Drop`.
            let hr = unsafe {
                let vtbl = &*(*self.ptr.cast::<INetworkCostManagerRaw>()).lp_vtbl;
                (vtbl.get_cost)(self.ptr, &raw mut cost_flags, ptr::null())
            };
            (hr >= 0).then(|| is_nlm_cost_metered(cost_flags))
        }
    }

    impl Drop for NetworkCostManagerComPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: Releases the live `INetworkCostManager` COM interface exactly once.
                unsafe {
                    let vtbl = &*(*self.ptr.cast::<INetworkCostManagerRaw>()).lp_vtbl;
                    let _ = (vtbl.release)(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    /// RAII COM wrapper for `INetworkListManager` guaranteeing `Release()` on drop (`C4-005`).
    pub(crate) struct NetworkListManagerComPtr {
        ptr: *mut c_void,
    }

    impl NetworkListManagerComPtr {
        #[allow(unsafe_code)]
        pub(crate) fn create_local() -> Option<Self> {
            let mut mgr_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: Static CLSID/IID pointers are valid; `LOCAL_COM_CLSCTX` forbids remote DCOM.
            let hr = unsafe {
                CoCreateInstance(
                    &raw const CLSID_NETWORK_LIST_MANAGER,
                    ptr::null_mut(),
                    LOCAL_COM_CLSCTX,
                    &raw const IID_INETWORK_LIST_MANAGER,
                    &raw mut mgr_ptr,
                )
            };
            if hr >= 0 && !mgr_ptr.is_null() {
                Some(Self { ptr: mgr_ptr })
            } else {
                None
            }
        }

        #[allow(unsafe_code)]
        pub(crate) fn connectivity_flags(&self) -> Option<u32> {
            let mut raw_flags: i32 = 0;
            // SAFETY: `self.ptr` is a live `INetworkListManager` COM interface owned until `Drop`.
            let hr = unsafe {
                let vtbl = &*(*self.ptr.cast::<INetworkListManagerRaw>()).lp_vtbl;
                (vtbl.get_connectivity)(self.ptr, &raw mut raw_flags)
            };
            (hr >= 0).then(|| u32::from_ne_bytes(raw_flags.to_ne_bytes()))
        }
    }

    impl Drop for NetworkListManagerComPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: Releases the live `INetworkListManager` COM interface exactly once.
                unsafe {
                    let vtbl = &*(*self.ptr.cast::<INetworkListManagerRaw>()).lp_vtbl;
                    let _ = (vtbl.release)(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn nlm_cost_bitmask_classifies_metered_and_unmetered_flags() {
        assert!(!is_nlm_cost_metered(0x0000));
        assert!(!is_nlm_cost_metered(0x0001));
        assert!(is_nlm_cost_metered(NLM_COST_FIXED));
        assert!(is_nlm_cost_metered(NLM_COST_VARIABLE));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_OVER_DATA_LIMIT));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_ROAMING));
    }

    #[test]
    fn nlm_connectivity_bitmask_classifies_internet_local_and_offline() {
        assert!(!is_nlm_connectivity_online(0x0000, false));
        assert!(!is_nlm_connectivity_online(0x0000, true));
        assert!(!is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_LOCALNETWORK,
            false
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_LOCALNETWORK,
            true
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_INTERNET,
            false
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV6_INTERNET,
            false
        ));
    }

    #[cfg(windows)]
    fn query_metered_once() -> bool {
        let Some(_apt) = win_com::ComApartmentGuard::enter_mta() else {
            return false;
        };
        let Some(mgr) = win_com::NetworkCostManagerComPtr::create_local() else {
            return false;
        };
        mgr.is_metered().unwrap_or(false)
    }

    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn query_metered_connection_survives_both_mta_and_existing_sta_apartments() {
        use std::ptr;
        use windows_sys::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize,
        };

        let mta_res = std::thread::spawn(query_metered_once).join();
        assert!(mta_res.is_ok());

        let sta_res = std::thread::spawn(|| {
            let sta_flags = u32::from_ne_bytes(COINIT_APARTMENTTHREADED.to_ne_bytes());
            // SAFETY: Dedicated test thread initializes STA COM, exercises RPC_E_CHANGED_MODE, and uninitializes.
            unsafe {
                let hr = CoInitializeEx(ptr::null(), sta_flags);
                let _metered = query_metered_once();
                if hr >= 0 {
                    CoUninitialize();
                }
            }
        })
        .join();
        assert!(sta_res.is_ok());
    }
}
