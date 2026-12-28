//! Chartered Win32 Named Pipe FFI layer for `vortex-bridge.exe` (`C3-057`, `C3-058`, `C3-064`).
//!
//! Guarantees:
//! 1. `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on every `CreateFileW` open.
//! 2. Mutual server Owner-SID verification (`GetSecurityInfo` + `EqualSid`) before sending any bytes.
//! 3. `NULL` `lpNumberOfBytes*`, `ResetEvent`, immediate `GetLastError()`, and `CancelIoEx` +
//!    `GetOverlappedResult(..., TRUE)` RAII cancellation before any stack `OVERLAPPED` unwinds.
//! 4. Single-flight `Local\VortexCoreAutoSpawn_<SID>` mutex + `WaitNamedPipeW` + `CREATE_NO_WINDOW`.
//! 5. Debug-only gating on `VORTEX_CORE_EXE` and `VORTEX_PIPE_SID_OVERRIDE`.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_ipc::validate_pipe_path;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, FALSE, GENERIC_READ, GENERIC_WRITE, GetLastError,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, TRUE, WAIT_ABANDONED, WAIT_OBJECT_0,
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
    CREATE_NO_WINDOW, CreateEventW, CreateMutexW, GetCurrentProcess, OpenProcessToken,
    ReleaseMutex, ResetEvent, WaitForSingleObject,
};

const PIPE_CLIENT_FLAGS: u32 =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

struct OwnedHandle(HANDLE);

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

/// Validates a canonical Windows SID (`^S-1-\d+(-\d+){1,15}$`) with zero NUL or path chars.
pub(crate) fn validate_sid_str(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("S-1-") else {
        return false;
    };
    if raw.len() > 128 || rest.is_empty() {
        return false;
    }
    let mut parts = rest.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sub_count = 0_usize;
    for sub in parts {
        sub_count = sub_count.saturating_add(1);
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub_count > 15 {
            return false;
        }
    }
    true
}

fn try_to_wide_nul(raw: &str) -> Option<Vec<u16>> {
    if raw.contains('\0') {
        return None;
    }
    Some(
        OsStr::new(raw)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect(),
    )
}

#[allow(unsafe_code)]
fn query_current_token_user() -> Result<(Vec<usize>, PSID), u32> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` is a pseudo-handle; `raw_token` receives an owned token handle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
    if opened == FALSE || raw_token.is_null() {
        // SAFETY: Queries thread-local Win32 error immediately after `OpenProcessToken` failure.
        return Err(unsafe { GetLastError() });
    }
    let token = OwnedHandle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Probes required byte length for `TokenUser` information class.
    let (probe_ok, probe_err) = unsafe {
        let ok = GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut needed);
        (ok, GetLastError())
    };
    if probe_ok != FALSE
        || probe_err != ERROR_INSUFFICIENT_BUFFER
        || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
    {
        return Err(probe_err.max(1));
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf: Vec<usize> = vec![0; words];
    // SAFETY: `buf` is pointer-aligned and allocated for at least `needed` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == FALSE {
        // SAFETY: Queries thread-local Win32 error immediately after `GetTokenInformation` failure.
        return Err(unsafe { GetLastError() });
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
pub(crate) fn verify_connected_pipe_owner_matches_current_user(
    raw_pipe: HANDLE,
) -> Result<(), u32> {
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
        return Err(5); // ERROR_ACCESS_DENIED
    }
    Ok(())
}

/// Resolves the current Windows user SID string (`VORTEX_PIPE_SID_OVERRIDE` is debug/test-only, `C3-058`).
#[allow(unsafe_code)]
pub(crate) fn current_user_sid() -> Option<String> {
    #[cfg(any(test, debug_assertions))]
    if let Ok(override_sid) = std::env::var("VORTEX_PIPE_SID_OVERRIDE")
        && validate_sid_str(&override_sid)
    {
        return Some(override_sid);
    }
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
    validate_sid_str(&s).then_some(s)
}

/// Shared RAII Win32 Named Pipe `HANDLE` pinned via `Arc` so `CancelIoEx` never races `CloseHandle`.
pub(crate) struct SharedPipeHandle(isize);

impl SharedPipeHandle {
    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0 as HANDLE
    }
}

#[allow(unsafe_code)]
impl Drop for SharedPipeHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE as isize {
            // SAFETY: Closes owned Named Pipe handle once all `Arc` references have dropped.
            unsafe {
                let _ = CloseHandle(self.0 as HANDLE);
            }
        }
    }
}

/// Cancels all pending overlapped I/O on `pipe` safely while `Arc<SharedPipeHandle>` pins it open (`C3-057`).
#[allow(unsafe_code)]
pub(crate) fn cancel_pipe_io(pipe: &Arc<SharedPipeHandle>) {
    // SAFETY: `pipe` (`Arc<SharedPipeHandle>`) guarantees the kernel handle remains open and
    // unrecycled throughout `CancelIoEx`; `NULL` cancels all pending I/O on this handle across threads.
    unsafe {
        let _ = CancelIoEx(pipe.as_raw(), ptr::null());
    }
}

struct ArmedOverlappedGuard<'a> {
    pipe: HANDLE,
    ov: &'a OVERLAPPED,
    armed: bool,
}

#[allow(unsafe_code)]
impl Drop for ArmedOverlappedGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut transferred = 0_u32;
            // SAFETY: Cancels the still-armed stack `OVERLAPPED` and waits synchronously for kernel
            // completion before the stack frame containing `*self.ov` is popped (`C3-058`).
            unsafe {
                let _ = CancelIoEx(self.pipe, self.ov);
                let _ = GetOverlappedResult(self.pipe, self.ov, &raw mut transferred, TRUE);
            }
        }
    }
}

#[allow(unsafe_code)]
fn finish_overlapped(
    pipe: HANDLE,
    ov: &OVERLAPPED,
    immediate_ok: i32,
    immediate_err: u32,
    is_read: bool,
) -> io::Result<usize> {
    let mut guard = ArmedOverlappedGuard {
        pipe,
        ov,
        armed: false,
    };
    let mut transferred = 0_u32;
    if immediate_ok != FALSE {
        // SAFETY: Immediate completion on `FILE_FLAG_OVERLAPPED` still retrieves exact byte count via `GetOverlappedResult`.
        let ok = unsafe { GetOverlappedResult(pipe, ov, &raw mut transferred, FALSE) };
        if ok == FALSE {
            // SAFETY: Reads thread-local error immediately after `GetOverlappedResult`.
            let err = unsafe { GetLastError() };
            return map_overlapped_err(err, is_read);
        }
        return Ok(transferred as usize);
    }
    if immediate_err != ERROR_IO_PENDING {
        return map_overlapped_err(immediate_err, is_read);
    }
    guard.armed = true;
    // SAFETY: Blocks until kernel retires `ov` before `guard` drops.
    let wait_ok = unsafe { GetOverlappedResult(pipe, ov, &raw mut transferred, TRUE) };
    guard.armed = false;
    if wait_ok == FALSE {
        // SAFETY: Reads thread-local error immediately after `GetOverlappedResult`.
        let wait_err = unsafe { GetLastError() };
        return map_overlapped_err(wait_err, is_read);
    }
    Ok(transferred as usize)
}

fn map_overlapped_err(err: u32, is_read: bool) -> io::Result<usize> {
    if is_read
        && matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF | ERROR_OPERATION_ABORTED
        )
    {
        return Ok(0);
    }
    Err(io::Error::from_raw_os_error(
        i32::try_from(err).unwrap_or(1),
    ))
}

pub(crate) struct OverlappedPipeReader {
    pipe: Arc<SharedPipeHandle>,
    event: isize,
}

impl OverlappedPipeReader {
    pub(crate) fn shared_handle(&self) -> Arc<SharedPipeHandle> {
        Arc::clone(&self.pipe)
    }
}

#[allow(unsafe_code)]
impl Drop for OverlappedPipeReader {
    fn drop(&mut self) {
        if self.event != 0 {
            // SAFETY: Closes owned manual-reset Win32 event handle.
            unsafe {
                let _ = CloseHandle(self.event as HANDLE);
            }
        }
    }
}

#[allow(unsafe_code)]
impl Read for OverlappedPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: Resets owned manual-reset event before issuing async `ReadFile`.
        unsafe {
            let _ = ResetEvent(self.event as HANDLE);
        }
        // SAFETY: Zeroed `OVERLAPPED` with dedicated `hEvent`.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event as HANDLE;
        // SAFETY: Async overlapped `ReadFile` passes `NULL` `lpNumberOfBytesRead` per MSDN contract.
        let (ok, err) = unsafe {
            let r = ReadFile(
                self.pipe.as_raw(),
                buf.as_mut_ptr().cast(),
                max_len,
                ptr::null_mut(),
                &raw mut ov,
            );
            (r, GetLastError())
        };
        finish_overlapped(self.pipe.as_raw(), &ov, ok, err, true)
    }
}

pub(crate) struct OverlappedPipeWriter {
    pipe: Arc<SharedPipeHandle>,
    event: isize,
}

#[allow(unsafe_code)]
impl Drop for OverlappedPipeWriter {
    fn drop(&mut self) {
        if self.event != 0 {
            // SAFETY: Closes owned manual-reset Win32 event handle.
            unsafe {
                let _ = CloseHandle(self.event as HANDLE);
            }
        }
    }
}

#[allow(unsafe_code)]
impl Write for OverlappedPipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: Resets owned manual-reset event before issuing async `WriteFile`.
        unsafe {
            let _ = ResetEvent(self.event as HANDLE);
        }
        // SAFETY: Zeroed `OVERLAPPED` with dedicated `hEvent`.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event as HANDLE;
        // SAFETY: Async overlapped `WriteFile` passes `NULL` `lpNumberOfBytesWritten` per MSDN contract.
        let (ok, err) = unsafe {
            let r = WriteFile(
                self.pipe.as_raw(),
                buf.as_ptr().cast(),
                len,
                ptr::null_mut(),
                &raw mut ov,
            );
            (r, GetLastError())
        };
        finish_overlapped(self.pipe.as_raw(), &ov, ok, err, false)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens a validated, impersonation-safe, Owner-SID-verified overlapped Named Pipe pair (`C3-058`).
#[allow(unsafe_code)]
pub(crate) fn open_overlapped_pipe_pair(
    pipe_path: &str,
    timeout: Duration,
    trace_id: TraceId,
) -> Result<(OverlappedPipeReader, OverlappedPipeWriter), VortexError> {
    validate_pipe_path(pipe_path, trace_id)?;
    let Some(wide) = try_to_wide_nul(pipe_path) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Named Pipe path contains embedded NUL",
        ));
    };
    let deadline = Instant::now() + timeout;
    let raw_pipe = loop {
        // SAFETY: Opens validated pipe with `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
        let (h, last_err) = unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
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
            break h;
        }
        if Instant::now() >= deadline {
            return Err(VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                format!("Could not connect to Named Pipe {pipe_path}: Win32 {last_err}"),
            ));
        }
        if last_err == ERROR_PIPE_BUSY {
            let rem_ms = u32::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis(),
            )
            .unwrap_or(100)
            .clamp(1, 250);
            // SAFETY: Event-driven wait until a busy Named Pipe server instance frees up.
            unsafe {
                let _ = WaitNamedPipeW(wide.as_ptr(), rem_ms);
            }
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    if let Err(owner_err) = verify_connected_pipe_owner_matches_current_user(raw_pipe) {
        let _close = OwnedHandle(raw_pipe);
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Connected Named Pipe server Owner SID mismatch (Win32 {owner_err})"),
        ));
    }

    build_pipe_pair(raw_pipe, trace_id)
}

#[allow(unsafe_code)]
fn build_pipe_pair(
    raw_pipe: HANDLE,
    trace_id: TraceId,
) -> Result<(OverlappedPipeReader, OverlappedPipeWriter), VortexError> {
    let shared = Arc::new(SharedPipeHandle(raw_pipe as isize));
    // SAFETY: Creates dedicated manual-reset event objects for full-duplex read and write halves.
    let (rx_raw, tx_raw) = unsafe {
        (
            CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()),
            CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()),
        )
    };
    if rx_raw.is_null() || tx_raw.is_null() {
        let _r = OwnedHandle(rx_raw);
        let _w = OwnedHandle(tx_raw);
        return Err(VortexError::coded(
            ErrorCode::IpcCoreUnreachable,
            trace_id,
            "CreateEventW failed for overlapped pipe",
        ));
    }
    Ok((
        OverlappedPipeReader {
            pipe: Arc::clone(&shared),
            event: rx_raw as isize,
        },
        OverlappedPipeWriter {
            pipe: shared,
            event: tx_raw as isize,
        },
    ))
}

struct AutoSpawnMutexGuard {
    handle: HANDLE,
    locked: bool,
}

#[allow(unsafe_code)]
impl AutoSpawnMutexGuard {
    fn acquire(sid: &str, timeout_ms: u32) -> Option<Self> {
        if !validate_sid_str(sid) {
            return None;
        }
        let name = format!(r"Local\VortexCoreAutoSpawn_{sid}");
        let wide = try_to_wide_nul(&name)?;
        // SAFETY: Creates per-SID named mutex protecting single-flight Core auto-spawn (`C3-064`).
        let handle = unsafe { CreateMutexW(ptr::null(), FALSE, wide.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: Acquires named mutex with bounded timeout, handling `WAIT_ABANDONED` safely.
        let wait = unsafe { WaitForSingleObject(handle, timeout_ms) };
        let locked = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        if !locked {
            let _close = OwnedHandle(handle);
            return None;
        }
        Some(Self { handle, locked })
    }
}

#[allow(unsafe_code)]
impl Drop for AutoSpawnMutexGuard {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: Releases mutex acquired on this thread by `WaitForSingleObject`.
            unsafe {
                let _ = ReleaseMutex(self.handle);
            }
        }
        if !self.handle.is_null() {
            // SAFETY: Closes owned mutex handle.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

pub(crate) fn find_sibling_core_exe() -> Option<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    if let Some(custom) = std::env::var_os("VORTEX_CORE_EXE") {
        let p = PathBuf::from(custom);
        if p.exists() {
            return Some(p);
        }
    }
    let self_exe = std::env::current_exe().ok()?;
    let parent = self_exe.parent()?;
    for candidate_name in ["vortex.exe", "vortex-desktop.exe"] {
        let candidate = parent.join(candidate_name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn try_autospawn_core_background(core_exe: &Path) -> Result<(), io::Error> {
    // Direct spawn with `CREATE_NO_WINDOW` ONLY (no conflicting `DETACHED_PROCESS`, `C3-064`).
    let _child = Command::new(core_exe)
        .arg("--background")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// Connects to `pipe_path`, or performs single-flight Core auto-spawn guarded by
/// `Local\VortexCoreAutoSpawn_<SID>` + `WaitNamedPipeW` readiness (`C3-064`).
pub(crate) fn connect_or_autospawn_pipe(
    pipe_path: &str,
    sid: &str,
    trace_id: TraceId,
    on_spawn_log: impl FnOnce(&str),
) -> Result<(OverlappedPipeReader, OverlappedPipeWriter), VortexError> {
    if let Ok(pair) = open_overlapped_pipe_pair(pipe_path, Duration::from_millis(80), trace_id) {
        return Ok(pair);
    }

    let _spawn_guard = AutoSpawnMutexGuard::acquire(sid, 3_000);
    if let Ok(pair) = open_overlapped_pipe_pair(pipe_path, Duration::from_millis(100), trace_id) {
        return Ok(pair);
    }

    if let Some(core_exe) = find_sibling_core_exe() {
        match try_autospawn_core_background(&core_exe) {
            Ok(()) => on_spawn_log("Auto-spawned Vortex Core in --background mode"),
            Err(e) => on_spawn_log(&format!("Failed auto-spawning Vortex Core: {e}")),
        }
        return open_overlapped_pipe_pair(pipe_path, Duration::from_millis(2_500), trace_id);
    }

    open_overlapped_pipe_pair(pipe_path, Duration::from_millis(150), trace_id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use windows_sys::Win32::Security::{
        RevertToSelf, SecurityIdentification, TokenImpersonationLevel,
    };
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    use super::*;

    fn create_test_pipe_server(name: &str) -> OwnedHandle {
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
        OwnedHandle(h)
    }

    #[test]
    fn sid_validator_blocks_injection_and_traversal() {
        assert!(validate_sid_str("S-1-5-21-1000-2000-3000-1001"));
        for bad in [
            "",
            r"..\evil",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-21\0evil",
            "S-2-5-21",
        ] {
            assert!(!validate_sid_str(bad), "expected rejection for `{bad}`");
        }
    }

    #[test]
    fn client_enforces_sqos_identification_owner_sid_and_cancel_io_ex_under_50ms() {
        let pipe_name = format!(r"\\.\pipe\vortex-core-bridge-test-{}", TraceId::new());
        let server = create_test_pipe_server(&pipe_name);
        let server_raw = server.0 as isize;
        let connected = Arc::new(AtomicBool::new(false));
        let conn_flag = Arc::clone(&connected);

        let srv_thread = std::thread::spawn(move || {
            // SAFETY: Waits for local unit test client to connect.
            let _ = unsafe { ConnectNamedPipe(server_raw as HANDLE, ptr::null_mut()) };
            conn_flag.store(true, Ordering::SeqCst);

            // Verify client impersonation level is `SecurityIdentification` (NOT Impersonation/Delegation!).
            // SAFETY: Impersonates connected test client strictly to query its `TokenImpersonationLevel`.
            assert_ne!(
                unsafe { ImpersonateNamedPipeClient(server_raw as HANDLE) },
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
        });

        let (mut reader, writer) =
            open_overlapped_pipe_pair(&pipe_name, Duration::from_secs(2), TraceId::new()).unwrap();
        srv_thread.join().unwrap();
        assert!(connected.load(Ordering::SeqCst));

        // Prove `CancelIoEx` unblocks `OverlappedPipeReader::read` and joins in < 50ms (`W3-T04`).
        let shared = reader.shared_handle();
        let rx_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 16];
            reader.read(&mut buf)
        });
        std::thread::sleep(Duration::from_millis(20));
        let t0 = Instant::now();
        cancel_pipe_io(&shared);
        let res = rx_thread.join().unwrap().unwrap();
        assert_eq!(res, 0);
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "CancelIoEx join took {:?}",
            t0.elapsed()
        );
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
