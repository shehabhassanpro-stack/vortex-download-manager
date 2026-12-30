//! Win32 thread-affine (`!Send + !Sync`) clipboard RAII guards and OS CSPRNG salt backend (`C3-077`, `C1-078`).

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

#[cfg(windows)]
pub(super) mod win_impl {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::marker::PhantomData;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{FALSE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
        OpenClipboard, RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use zeroize::Zeroizing;

    use super::super::{ClipboardBackend, ClipboardPrivacyFormats, cached_privacy_formats};

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[allow(unsafe_code)]
    pub(crate) fn register_format_win(name: &str) -> u32 {
        let wide = to_wide_nul(name);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string pointer for the call duration;
        // `RegisterClipboardFormatW` returns `0` on failure or a stable non-zero format atom ID.
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
    }

    /// Thread-affine (`!Send + !Sync`) RAII guard ensuring `CloseClipboard()` runs on every exit path.
    pub(crate) struct ClipboardOpenGuard {
        _not_send_sync: PhantomData<*const ()>,
    }

    impl ClipboardOpenGuard {
        #[allow(unsafe_code)]
        pub(crate) fn try_open() -> Option<Self> {
            // SAFETY: Passing `NULL` (`ptr::null_mut()`) associates the open clipboard with the
            // current thread; returns `FALSE` (`0`) immediately if another process holds the lock.
            let opened = unsafe { OpenClipboard(ptr::null_mut()) };
            if opened == FALSE {
                None
            } else {
                Some(Self {
                    _not_send_sync: PhantomData,
                })
            }
        }
    }

    impl Drop for ClipboardOpenGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: Constructed exclusively after a successful `OpenClipboard(NULL)` on this
            // exact thread (`!Send + !Sync`), balancing the lock on normal return and panic unwind.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Thread-affine (`!Send + !Sync`) RAII guard pairing `GlobalLock` with guaranteed `GlobalUnlock`.
    struct GlobalLockGuard {
        hmem: HGLOBAL,
        ptr: *const c_void,
        _not_send_sync: PhantomData<*const ()>,
    }

    impl GlobalLockGuard {
        #[allow(unsafe_code)]
        fn try_lock(hmem: HGLOBAL) -> Option<Self> {
            if hmem.is_null() {
                return None;
            }
            // SAFETY: `hmem` is a non-null global handle returned by `GetClipboardData` while the
            // clipboard is open on this thread; unlocked unconditionally in `Drop`.
            let ptr = unsafe { GlobalLock(hmem) };
            if ptr.is_null() {
                None
            } else {
                Some(Self {
                    hmem,
                    ptr,
                    _not_send_sync: PhantomData,
                })
            }
        }

        const fn as_ptr(&self) -> *const c_void {
            self.ptr
        }
    }

    impl Drop for GlobalLockGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `self.hmem` was locked successfully by `GlobalLock` in `try_lock` on this
            // thread while `ClipboardOpenGuard` remains live on the stack.
            unsafe {
                let _ = GlobalUnlock(self.hmem);
            }
        }
    }

    pub(crate) struct Win32ClipboardBackend;

    impl ClipboardBackend for Win32ClipboardBackend {
        type OpenGuard = ClipboardOpenGuard;

        fn privacy_formats(&self) -> Option<ClipboardPrivacyFormats> {
            cached_privacy_formats()
        }

        fn try_open(&self) -> Option<Self::OpenGuard> {
            ClipboardOpenGuard::try_open()
        }

        #[allow(unsafe_code)]
        fn is_format_available(&self, _guard: &Self::OpenGuard, format: u32) -> bool {
            // SAFETY: `IsClipboardFormatAvailable` takes only a `u32` format ID (no pointers).
            unsafe { IsClipboardFormatAvailable(format) != FALSE }
        }

        #[allow(unsafe_code)]
        fn read_raw_format_bytes(
            &self,
            _guard: &Self::OpenGuard,
            format: u32,
            max_bytes: usize,
        ) -> Option<Zeroizing<Vec<u8>>> {
            // SAFETY: Caller holds `_guard` (`ClipboardOpenGuard`), keeping the clipboard open on
            // this thread until guard drop.
            let handle = unsafe { GetClipboardData(format) };
            if handle.is_null() {
                return None;
            }
            let hmem: HGLOBAL = handle;

            // SAFETY: `hmem` is a non-null clipboard global handle valid while clipboard is open.
            let alloc_bytes = unsafe { GlobalSize(hmem) };
            let to_read = alloc_bytes.min(max_bytes);
            if to_read == 0 {
                return Some(Zeroizing::new(Vec::new()));
            }

            let lock = GlobalLockGuard::try_lock(hmem)?;
            // SAFETY: `lock.as_ptr()` is valid for `alloc_bytes >= to_read` readable bytes until
            // `lock` drops (`GlobalUnlock`), and `u8` has alignment 1.
            let bytes = unsafe { std::slice::from_raw_parts(lock.as_ptr().cast::<u8>(), to_read) };
            Some(Zeroizing::new(bytes.to_vec()))
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn sequence_number() -> u32 {
        // SAFETY: `GetClipboardSequenceNumber` is thread-safe and takes no pointer arguments.
        unsafe { GetClipboardSequenceNumber() }
    }
}

/// Fills `dest` with cryptographically strong OS entropy (`BCryptGenRandom` on Windows /
/// `/dev/urandom` on Unix) for ephemeral clipboard deduplication keying (`C1-078`).
///
/// # Errors
/// Returns `VTX-BUG-001` if the OS CSPRNG call fails.
pub(crate) fn fill_windows_clipboard_salt(dest: &mut [u8]) -> AppResult<()> {
    if dest.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let len = u32::try_from(dest.len()).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Clipboard salt buffer exceeds u32::MAX",
            )
        })?;
        // SAFETY: `dest` is a valid, uniquely borrowed mutable slice of `len` bytes; passing
        // `NULL` algorithm handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` fills `dest` via OS CSPRNG.
        #[allow(unsafe_code)]
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                dest.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("BCryptGenRandom failed with NTSTATUS 0x{status:08X}"),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("Failed opening /dev/urandom for clipboard salt: {e}"),
            )
        })?;
        f.read_exact(dest).map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("Failed reading /dev/urandom for clipboard salt: {e}"),
            )
        })
    }
}
