//! Chartered Win32 Named Pipe FFI layer for `vortex-bridge.exe` (`C3-057`, `C3-058`, `C3-064`).
//!
//! Guarantees `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, Owner-SID `GetSecurityInfo` +
//! `EqualSid` verification, `UnsafeCell<OVERLAPPED>` + `*mut OVERLAPPED` (zero `&OVERLAPPED` UB),
//! manual-reset `exit_event` + `WaitForMultipleObjects`, RAII `CancelIoEx` + blocking drain,
//! and typed `HANDLE` wrappers with explicit `Send`/`Sync` proofs.

use std::cell::UnsafeCell;
use std::io;
use std::marker::PhantomData;
use std::ptr;
use std::sync::Arc;

use vortex_error::{TraceId, VortexError};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, FALSE,
    GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    TRUE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, INFINITE, OpenProcessToken, ReleaseMutex,
    ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

use crate::autospawn::format_autospawn_mutex_name;
use crate::pipe_policy::{map_overlapped_err, pipe_sec_err};

const PIPE_CLIENT_FLAGS: u32 =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

pub(crate) struct OwnedHandle(HANDLE);

#[allow(unsafe_code)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Closes owned Win32 kernel handle exactly once upon drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalFreeGuard(HLOCAL);

#[allow(unsafe_code)]
impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Releases non-null `LocalAlloc` buffer returned by Win32 security APIs.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

/// Owned Win32 manual-reset Event kernel `HANDLE` safe to share across threads (`C3-057`).
pub(crate) struct OwnedEvent(OwnedHandle);

#[allow(unsafe_code)]
// SAFETY: Win32 event kernel HANDLEs are process-wide OS objects transferable across threads.
unsafe impl Send for OwnedEvent {}

#[allow(unsafe_code)]
// SAFETY: Win32 `SetEvent`/`ResetEvent`/`WaitFor*` on a live event HANDLE are thread-safe.
unsafe impl Sync for OwnedEvent {}

impl OwnedEvent {
    #[allow(unsafe_code)]
    pub(crate) fn new_manual_reset() -> io::Result<Self> {
        // SAFETY: Creates an unnamed manual-reset Win32 event initially non-signaled.
        let (h, err) = unsafe {
            (
                CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()),
                GetLastError(),
            )
        };
        if h.is_null() {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(err).unwrap_or(1),
            ));
        }
        Ok(Self(OwnedHandle(h)))
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0.0
    }

    #[allow(unsafe_code)]
    pub(crate) fn signal(&self) {
        // SAFETY: `self.as_raw()` is an open owned Win32 event handle.
        unsafe {
            let _ = SetEvent(self.as_raw());
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn reset(&self) {
        // SAFETY: `self.as_raw()` is an open owned Win32 event handle.
        unsafe {
            let _ = ResetEvent(self.as_raw());
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn is_signaled(&self) -> bool {
        // SAFETY: Zero-timeout poll on an open owned Win32 event handle.
        unsafe { WaitForSingleObject(self.as_raw(), 0) == WAIT_OBJECT_0 }
    }
}

#[allow(unsafe_code)]
fn query_current_token_user() -> Result<(Vec<usize>, PSID), u32> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` is a pseudo-handle; `raw_token` receives an owned token handle.
    let (opened, open_err) = unsafe {
        (
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token),
            GetLastError(),
        )
    };
    if opened == FALSE || raw_token.is_null() {
        return Err(open_err.max(1));
    }
    let token = OwnedHandle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Probes required byte length for `TokenUser` information class.
    let (probe_ok, probe_err) = unsafe {
        (
            GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut needed),
            GetLastError(),
        )
    };
    if probe_ok != FALSE
        || probe_err != ERROR_INSUFFICIENT_BUFFER
        || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
    {
        return Err(probe_err.max(1));
    }

    let mut buf: Vec<usize> = vec![0; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: `buf` is pointer-aligned and allocated for at least `needed` bytes.
    let (ok, err) = unsafe {
        let r = GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        );
        (r, GetLastError())
    };
    if ok == FALSE {
        return Err(err.max(1));
    }
    // SAFETY: `GetTokenInformation` wrote a valid `TOKEN_USER` header into `buf`.
    let sid_ptr = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: Verifies `sid_ptr` is non-null and structurally valid before any SID operations.
    if sid_ptr.is_null() || unsafe { IsValidSid(sid_ptr) } == FALSE {
        return Err(1);
    }
    Ok((buf, sid_ptr))
}

/// Verifies the connected Named Pipe server object's Owner SID equals the current user SID (`C3-058`).
#[allow(unsafe_code)]
fn verify_connected_pipe_owner_matches_current_user(raw_pipe: HANDLE) -> Result<(), u32> {
    let (_tok_buf, user_sid) = query_current_token_user()?;
    let mut pipe_owner_sid: PSID = ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: Queries `OWNER_SECURITY_INFORMATION` on an open valid kernel pipe handle.
    let status = unsafe {
        GetSecurityInfo(
            raw_pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut pipe_owner_sid,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut sd_ptr,
        )
    };
    let _sd_guard = LocalFreeGuard(sd_ptr as HLOCAL);
    if status != 0 {
        return Err(status);
    }
    // SAFETY: Checks validity of the owner SID pointing into `sd_ptr` before `EqualSid`.
    if pipe_owner_sid.is_null() || unsafe { IsValidSid(pipe_owner_sid) } == FALSE {
        return Err(1);
    }
    // SAFETY: Both `user_sid` (backed by `_tok_buf`) and `pipe_owner_sid` (backed by `_sd_guard`) are valid SIDs.
    if unsafe { EqualSid(user_sid, pipe_owner_sid) } == FALSE {
        return Err(5);
    }
    Ok(())
}

/// Queries the current process Windows user SID string via Win32 token APIs.
#[allow(unsafe_code)]
pub(crate) fn query_current_user_sid_os() -> Option<String> {
    let (_buf, sid_ptr) = query_current_token_user().ok()?;
    let mut wide_sid: *mut u16 = ptr::null_mut();
    // SAFETY: Converts valid `sid_ptr` into a NUL-terminated UTF-16 string allocated via `LocalAlloc`.
    let conv_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut wide_sid) };
    let _guard = LocalFreeGuard(wide_sid.cast::<core::ffi::c_void>() as HLOCAL);
    if conv_ok == FALSE || wide_sid.is_null() {
        return None;
    }
    // SAFETY: Walks NUL-terminated UTF-16 string owned by `_guard` until trailing zero unit.
    let s = unsafe {
        let mut len = 0_usize;
        while *wide_sid.add(len) != 0 {
            len = len.saturating_add(1);
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, len))
    };
    Some(s)
}

/// Shared RAII Win32 Named Pipe `HANDLE` pinned via `Arc` so `CancelIoEx` never races `CloseHandle`.
pub(crate) struct SharedPipeHandle(OwnedHandle);

#[allow(unsafe_code)]
// SAFETY: Win32 Named Pipe kernel HANDLEs are process-wide references safely movable across threads.
unsafe impl Send for SharedPipeHandle {}

#[allow(unsafe_code)]
// SAFETY: Concurrent overlapped `ReadFile`/`WriteFile`/`CancelIoEx` on a `FILE_FLAG_OVERLAPPED` HANDLE are thread-safe.
unsafe impl Sync for SharedPipeHandle {}

impl SharedPipeHandle {
    pub(crate) fn from_owned(owned: OwnedHandle) -> Self {
        Self(owned)
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0.0
    }
}

/// Cancels all pending overlapped I/O on `pipe` safely while `Arc<SharedPipeHandle>` pins it open (`C3-057`).
#[allow(unsafe_code)]
pub(crate) fn cancel_pipe_io(pipe: &Arc<SharedPipeHandle>) {
    // SAFETY: `pipe` (`Arc<SharedPipeHandle>`) guarantees the kernel handle remains open across `CancelIoEx`.
    unsafe {
        let _ = CancelIoEx(pipe.as_raw(), ptr::null());
    }
}

struct ArmedOverlappedGuard<'a> {
    pipe: HANDLE,
    ov: *mut OVERLAPPED,
    armed: bool,
    _ov_lifetime: PhantomData<&'a UnsafeCell<OVERLAPPED>>,
}

#[allow(unsafe_code)]
impl Drop for ArmedOverlappedGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut transferred = 0_u32;
            // SAFETY: Cancels the still-armed stack `OVERLAPPED` and waits synchronously for kernel
            // IRP completion before the stack frame containing `*self.ov` is popped (`C3-058`).
            unsafe {
                let _ = CancelIoEx(self.pipe, self.ov.cast_const());
                let _ = GetOverlappedResult(
                    self.pipe,
                    self.ov.cast_const(),
                    &raw mut transferred,
                    TRUE,
                );
            }
        }
    }
}

struct OverlappedCall<'a> {
    pipe: HANDLE,
    ov: &'a UnsafeCell<OVERLAPPED>,
    ov_event: HANDLE,
    exit_event: Option<&'a OwnedEvent>,
    is_read: bool,
}

#[allow(unsafe_code)]
fn init_overlapped_for_event(event: &OwnedEvent) -> UnsafeCell<OVERLAPPED> {
    event.reset();
    // SAFETY: Zero-initialized `OVERLAPPED` stored in `UnsafeCell` to avoid `&OVERLAPPED` aliasing UB.
    let ov = UnsafeCell::new(unsafe { std::mem::zeroed::<OVERLAPPED>() });
    // SAFETY: No IRP is active yet; exclusively sets dedicated manual-reset `hEvent`.
    unsafe {
        (*ov.get()).hEvent = event.as_raw();
    }
    ov
}

#[allow(unsafe_code)]
fn finish_overlapped(
    ctx: &OverlappedCall<'_>,
    immediate_ok: i32,
    immediate_err: u32,
) -> io::Result<usize> {
    let ov_ptr = ctx.ov.get();
    let mut guard = ArmedOverlappedGuard {
        pipe: ctx.pipe,
        ov: ov_ptr,
        armed: false,
        _ov_lifetime: PhantomData,
    };
    let mut transferred = 0_u32;
    if immediate_ok != FALSE {
        // SAFETY: Immediate completion still retrieves exact byte count via `*const OVERLAPPED`.
        let (ok, err) = unsafe {
            (
                GetOverlappedResult(ctx.pipe, ov_ptr.cast_const(), &raw mut transferred, FALSE),
                GetLastError(),
            )
        };
        return if ok == FALSE {
            map_overlapped_err(err, ctx.is_read)
        } else {
            Ok(transferred as usize)
        };
    }
    if immediate_err != ERROR_IO_PENDING {
        return map_overlapped_err(immediate_err, ctx.is_read);
    }

    guard.armed = true;
    if let Some(exit_ev) = ctx.exit_event
        && let Some(early) = wait_read_or_exit(ctx.pipe, ov_ptr, ctx.ov_event, exit_ev, &mut guard)
    {
        return early;
    }

    // SAFETY: Blocks until kernel retires `ov_ptr`; disarm ONLY if IRP is guaranteed retired.
    let (wait_ok, wait_err) = unsafe {
        (
            GetOverlappedResult(ctx.pipe, ov_ptr.cast_const(), &raw mut transferred, TRUE),
            GetLastError(),
        )
    };
    if wait_ok != FALSE || wait_err != ERROR_IO_INCOMPLETE {
        guard.armed = false;
    }
    if wait_ok == FALSE {
        return map_overlapped_err(wait_err, ctx.is_read);
    }
    Ok(transferred as usize)
}

#[allow(unsafe_code)]
fn wait_read_or_exit(
    pipe: HANDLE,
    ov_ptr: *mut OVERLAPPED,
    ov_event: HANDLE,
    exit_ev: &OwnedEvent,
    guard: &mut ArmedOverlappedGuard<'_>,
) -> Option<io::Result<usize>> {
    let handles = [exit_ev.as_raw(), ov_event];
    // SAFETY: Waits on two valid non-null Win32 event handles owned across this call.
    let (wait, wait_err) = unsafe {
        (
            WaitForMultipleObjects(2, handles.as_ptr(), FALSE, INFINITE),
            GetLastError(),
        )
    };
    if wait == WAIT_OBJECT_0 {
        let mut transferred = 0_u32;
        // SAFETY: Cancels pending `ov_ptr` and blockingly drains IRP before returning EOF (`C3-057`).
        let (drain_ok, drain_err) = unsafe {
            let _ = CancelIoEx(pipe, ov_ptr.cast_const());
            (
                GetOverlappedResult(pipe, ov_ptr.cast_const(), &raw mut transferred, TRUE),
                GetLastError(),
            )
        };
        if drain_ok != FALSE || drain_err != ERROR_IO_INCOMPLETE {
            guard.armed = false;
        }
        return Some(Ok(0));
    }
    if wait != WAIT_OBJECT_0 + 1 {
        return Some(Err(io::Error::from_raw_os_error(
            i32::try_from(wait_err).unwrap_or(1),
        )));
    }
    None
}

#[allow(unsafe_code)]
pub(crate) fn overlapped_read(
    pipe: &SharedPipeHandle,
    event: &OwnedEvent,
    exit_event: Option<&OwnedEvent>,
    buf: &mut [u8],
) -> io::Result<usize> {
    let max_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let ov = init_overlapped_for_event(event);
    // SAFETY: Async overlapped `ReadFile` passes `NULL` `lpNumberOfBytesRead` per MSDN contract.
    let (ok, err) = unsafe {
        let r = ReadFile(
            pipe.as_raw(),
            buf.as_mut_ptr().cast(),
            max_len,
            ptr::null_mut(),
            ov.get(),
        );
        (r, GetLastError())
    };
    let ctx = OverlappedCall {
        pipe: pipe.as_raw(),
        ov: &ov,
        ov_event: event.as_raw(),
        exit_event,
        is_read: true,
    };
    finish_overlapped(&ctx, ok, err)
}

#[allow(unsafe_code)]
pub(crate) fn overlapped_write(
    pipe: &SharedPipeHandle,
    event: &OwnedEvent,
    buf: &[u8],
) -> io::Result<usize> {
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let ov = init_overlapped_for_event(event);
    // SAFETY: Async overlapped `WriteFile` passes `NULL` `lpNumberOfBytesWritten` per MSDN contract.
    let (ok, err) = unsafe {
        let r = WriteFile(
            pipe.as_raw(),
            buf.as_ptr().cast(),
            len,
            ptr::null_mut(),
            ov.get(),
        );
        (r, GetLastError())
    };
    let ctx = OverlappedCall {
        pipe: pipe.as_raw(),
        ov: &ov,
        ov_event: event.as_raw(),
        exit_event: None,
        is_read: false,
    };
    finish_overlapped(&ctx, ok, err)
}

/// Issues a single `CreateFileW` open with `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
#[allow(unsafe_code)]
pub(crate) fn create_overlapped_pipe_handle(wide_path: &[u16]) -> Result<OwnedHandle, u32> {
    // SAFETY: `wide_path` is NUL-terminated UTF-16 validated by caller (`validate_pipe_path`).
    let (h, err) = unsafe {
        let handle = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            PIPE_CLIENT_FLAGS,
            ptr::null_mut(),
        );
        (handle, GetLastError())
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        Ok(OwnedHandle(h))
    } else {
        Err(err)
    }
}

/// Yields via `WaitNamedPipeW` until a busy Named Pipe server instance frees up.
#[allow(unsafe_code)]
pub(crate) fn wait_named_pipe_raw(wide_path: &[u16], timeout_ms: u32) {
    // SAFETY: `wide_path` is NUL-terminated UTF-16 validated by caller.
    unsafe {
        let _ = WaitNamedPipeW(wide_path.as_ptr(), timeout_ms);
    }
}

/// Verifies connected Named Pipe server Owner-SID (`GetSecurityInfo` + `EqualSid`).
pub(crate) fn verify_pipe_owner(
    raw_pipe: &OwnedHandle,
    trace_id: TraceId,
) -> Result<(), VortexError> {
    verify_connected_pipe_owner_matches_current_user(raw_pipe.0).map_err(|owner_err| {
        pipe_sec_err(
            trace_id,
            format!("Connected Named Pipe server Owner SID mismatch (Win32 {owner_err})"),
        )
    })
}

pub(crate) struct AutoSpawnMutexGuard {
    handle: OwnedHandle,
    locked: bool,
}

#[allow(unsafe_code)]
impl AutoSpawnMutexGuard {
    pub(crate) fn acquire(sid: &str, timeout_ms: u32) -> Option<Self> {
        let wide = format_autospawn_mutex_name(sid)?;
        // SAFETY: Creates per-SID named mutex protecting single-flight Core auto-spawn (`C3-064`).
        let handle = unsafe { CreateMutexW(ptr::null(), FALSE, wide.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        let owned = OwnedHandle(handle);
        // SAFETY: Acquires named mutex with bounded timeout, handling `WAIT_ABANDONED` safely.
        let wait = unsafe { WaitForSingleObject(owned.0, timeout_ms) };
        let locked = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        locked.then_some(Self {
            handle: owned,
            locked,
        })
    }
}

#[allow(unsafe_code)]
impl Drop for AutoSpawnMutexGuard {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: Releases mutex acquired on this thread by `WaitForSingleObject`.
            unsafe {
                let _ = ReleaseMutex(self.handle.0);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]
pub(crate) mod test_support {
    use super::*;
    use crate::pipe_policy::try_to_wide_nul;
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    pub(crate) struct TestPipeServer {
        handle: HANDLE,
    }

    // SAFETY: Owned test Named Pipe server handle used strictly for unit test synchronization.
    unsafe impl Send for TestPipeServer {}

    impl TestPipeServer {
        pub(crate) fn create(name: &str) -> Self {
            let wide = try_to_wide_nul(name).unwrap();
            // SAFETY: Creates a local same-user synchronous byte pipe server for unit tests.
            let h = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    65_536,
                    65_536,
                    0,
                    ptr::null(),
                )
            };
            assert_ne!(h, INVALID_HANDLE_VALUE);
            Self { handle: h }
        }

        pub(crate) fn wait_for_client(&self) {
            // SAFETY: Blocks until local unit test client connects to this owned server handle.
            let _ = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
        }

        pub(crate) fn into_file(mut self) -> File {
            let h = self.handle;
            self.handle = ptr::null_mut();
            // SAFETY: Transfers sole ownership of valid kernel pipe handle into `std::fs::File`.
            unsafe { File::from_raw_handle(h.cast()) }
        }

        pub(crate) fn as_raw(&self) -> HANDLE {
            self.handle
        }
    }

    impl Drop for TestPipeServer {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: Closes owned test pipe server handle on drop.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]
mod tests {
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Security::{
        RevertToSelf, SecurityIdentification, TokenImpersonationLevel,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    use super::test_support::TestPipeServer;
    use super::*;
    use crate::pipe_policy::open_overlapped_pipe_pair;

    #[test]
    fn client_enforces_sqos_identification_owner_sid_and_cancel_io_ex_under_50ms() {
        let pipe_name = format!(r"\\.\pipe\vortex-core-bridge-test-{}", TraceId::new());
        let server = TestPipeServer::create(&pipe_name);
        let connected = Arc::new(AtomicBool::new(false));
        let conn_flag = Arc::clone(&connected);

        let srv_thread = std::thread::spawn(move || {
            server.wait_for_client();
            conn_flag.store(true, Ordering::SeqCst);

            // SAFETY: Impersonates connected test client strictly to query its `TokenImpersonationLevel`.
            assert_ne!(
                unsafe { ImpersonateNamedPipeClient(server.as_raw()) },
                FALSE
            );
            let mut tok: HANDLE = ptr::null_mut();
            // SAFETY: Opens the impersonation token on this thread.
            let opened =
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw mut tok) };
            // SAFETY: Immediately drops impersonation privilege on this thread.
            unsafe {
                let _ = RevertToSelf();
            }
            assert_ne!(opened, FALSE);
            let _tok_guard = OwnedHandle(tok);
            let mut level: i32 = -1;
            let mut ret_len: u32 = 0;
            // SAFETY: Queries `TokenImpersonationLevel` (`i32` enum) into stack variable.
            let q_ok = unsafe {
                GetTokenInformation(
                    tok,
                    TokenImpersonationLevel,
                    (&raw mut level).cast(),
                    u32::try_from(std::mem::size_of::<i32>()).unwrap(),
                    &raw mut ret_len,
                )
            };
            assert_ne!(q_ok, FALSE);
            assert_eq!(level, SecurityIdentification);
            std::thread::sleep(Duration::from_millis(120));
        });

        let (mut reader, writer) =
            open_overlapped_pipe_pair(&pipe_name, Duration::from_secs(2), TraceId::new()).unwrap();
        let exit_ev = Arc::new(OwnedEvent::new_manual_reset().unwrap());
        reader.attach_exit_event(Arc::clone(&exit_ev));

        let rx_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 16];
            reader.read(&mut buf)
        });
        std::thread::sleep(Duration::from_millis(25));
        let t0 = Instant::now();
        exit_ev.signal();
        let res = rx_thread.join().unwrap().unwrap();
        assert_eq!(res, 0);
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "exit_event WaitForMultipleObjects cancel took {:?}",
            t0.elapsed()
        );
        srv_thread.join().unwrap();
        assert!(connected.load(Ordering::SeqCst));
        drop(writer);
    }

    #[test]
    fn auto_spawn_mutex_serializes_concurrent_bridge_attempts_to_single_spawn() {
        let test_sid = "S-1-5-21-9999999-1111111-2222222-42";
        let spawned = Arc::new(AtomicBool::new(false));
        let spawn_count = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();

        for _ in 0..4 {
            let s_flag = Arc::clone(&spawned);
            let s_cnt = Arc::clone(&spawn_count);
            threads.push(std::thread::spawn(move || {
                let _g = AutoSpawnMutexGuard::acquire(test_sid, 3_000).unwrap();
                if !s_flag.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(20));
                    s_flag.store(true, Ordering::SeqCst);
                    s_cnt.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    }
}
