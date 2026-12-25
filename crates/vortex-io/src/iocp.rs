//! Win32 IOCP Overlapped Disk I/O Dispatcher (`C2-044` / `BP02 §2.3.1` / `INV-IO-1`).
//!
//! Replaces unsafe stack-pinned `OVERLAPPED` + `OverlappedEventPool` with a dedicated
//! `vortex-io-iocp` completion thread running `GetQueuedCompletionStatusEx(64)` over
//! `#[repr(C)]` heap-pinned `IocpIoOp` control blocks owning their DMA `Bytes`/`Vec<u8>` buffer
//! and `Arc<File>` handle until the NT kernel dequeues completion. Cancelling or dropping an
//! awaiting Rust `Future` drops only the `oneshot::Receiver` — never the in-flight `OVERLAPPED`
//! or DMA buffer.

/// Maximum bytes submitted in a single overlapped Win32 `WriteFile` / `ReadFile` (`16 MiB`, `4 KiB`-aligned).
pub const MAX_IOCP_CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// Win32 `INVALID_FILE_SIZE` sentinel returned in the low DWORD of `GetCompressedFileSizeW`.
pub const WIN32_INVALID_FILE_SIZE: u32 = u32::MAX;

/// Pure testable decoder for `GetCompressedFileSizeW` (`C2-044` / `W2-T18`):
/// disambiguates exact `(4 GiB - 1) + k * 4 GiB` file sizes (`low == INVALID_FILE_SIZE` with
/// `last_error == 0`) from genuine Win32 failures (`last_error != 0`).
///
/// # Errors
/// Returns `Err(last_error)` only when `low == WIN32_INVALID_FILE_SIZE && last_error != 0`.
pub const fn decode_compressed_file_size(low: u32, high: u32, last_error: u32) -> Result<u64, u32> {
    if low == WIN32_INVALID_FILE_SIZE && last_error != 0 {
        return Err(last_error);
    }
    Ok(((high as u64) << 32) | (low as u64))
}

#[cfg(windows)]
mod win_iocp {
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    use bytes::Bytes;
    use tokio::sync::oneshot;
    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, FALSE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationByHandleW, WriteFile};
    use windows_sys::Win32::System::IO::{
        CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED_ENTRY,
        PostQueuedCompletionStatus,
    };
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::Threading::INFINITE;

    use super::MAX_IOCP_CHUNK_BYTES;
    use crate::iocp_ops::{
        IocpDone, IocpIoOp, IocpPayload, complete_iocp_entry, make_overlapped, submit_ioctl_byte,
        submit_read_chunk,
    };
    use crate::space::map_disk_io_error;

    const SHUTDOWN_COMPLETION_KEY: usize = usize::MAX;
    const IOCP_BATCH_SIZE: usize = 64;
    type EntryBatch = [OVERLAPPED_ENTRY; IOCP_BATCH_SIZE];

    /// Dedicated Win32 IOCP completion dispatcher (`C2-044`).
    pub struct IocpDispatcher {
        port_raw: usize,
        worker: Mutex<Option<JoinHandle<()>>>,
    }

    impl std::fmt::Debug for IocpDispatcher {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("IocpDispatcher")
                .field("port_raw", &self.port_raw)
                .finish_non_exhaustive()
        }
    }

    impl IocpDispatcher {
        /// Creates a Win32 IOCP port and spawns the dedicated `vortex-io-iocp` completion thread.
        ///
        /// # Errors
        /// Returns `VTX-BUG-001` if `CreateIoCompletionPort` or thread spawn fails.
        #[allow(unsafe_code)]
        pub fn new(trace_id: TraceId) -> AppResult<Self> {
            // SAFETY: Creating a new unbound Win32 I/O completion port with default concurrency.
            let port =
                unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 0) };
            if port.is_null() {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "CreateIoCompletionPort failed to create IOCP dispatcher",
                ));
            }
            let port_raw = port as usize;
            let worker = std::thread::Builder::new()
                .name("vortex-io-iocp".to_owned())
                .spawn(move || run_completion_loop(port_raw))
                .map_err(|e| {
                    // SAFETY: `port` is a valid owned IOCP handle cleaned up after thread spawn failure.
                    unsafe {
                        let _ = CloseHandle(port);
                    }
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Failed spawning vortex-io-iocp thread: {e}"),
                    )
                })?;
            Ok(Self {
                port_raw,
                worker: Mutex::new(Some(worker)),
            })
        }

        /// Associates a `FILE_FLAG_OVERLAPPED` file handle with this IOCP port (`C2-044`).
        ///
        /// # Errors
        /// Returns `VTX-DISK-*` if `CreateIoCompletionPort` fails to associate `file`.
        #[allow(unsafe_code)]
        pub fn bind_handle(&self, file: &File, target: &Path, trace_id: TraceId) -> AppResult<()> {
            // SAFETY: `file` is a live `FILE_FLAG_OVERLAPPED` handle and `port_raw` is a live IOCP port.
            // We never set `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, guaranteeing every successful or
            // `ERROR_IO_PENDING` call queues a completion packet deterministically.
            let bound = unsafe {
                CreateIoCompletionPort(file.as_raw_handle(), self.port_raw as HANDLE, 0, 0)
            };
            if bound.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(map_disk_io_error(&err, target, trace_id));
            }
            Ok(())
        }

        /// Writes all bytes of `data` at `offset` via heap-pinned IOCP overlapped `WriteFile`s.
        ///
        /// # Errors
        /// Returns `VTX-DISK-*` on disk failure or `VTX-BUG-001` on offset overflow / dispatcher drop.
        pub async fn write_all(
            &self,
            file: Arc<File>,
            offset: u64,
            data: Bytes,
            target: &Path,
            trace_id: TraceId,
        ) -> AppResult<u64> {
            let mut cursor = 0_usize;
            let mut syscalls = 0_u64;
            while cursor < data.len() {
                let cur_offset = offset.checked_add(cursor as u64).ok_or_else(|| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        "write_all offset arithmetic overflow",
                    )
                })?;
                let chunk_len = (data.len() - cursor).min(MAX_IOCP_CHUNK_BYTES);
                syscalls += 1;
                let rx = submit_write_chunk(
                    Arc::clone(&file),
                    cur_offset,
                    data.clone(),
                    cursor,
                    chunk_len,
                    target,
                    trace_id,
                )?;
                let written = match rx.await {
                    Ok(Ok(IocpDone::Written(n))) => n,
                    Ok(Err(io_err)) => return Err(map_disk_io_error(&io_err, target, trace_id)),
                    Ok(Ok(_)) | Err(_) => {
                        return Err(VortexError::coded(
                            ErrorCode::BugInternalIsolated,
                            trace_id,
                            "IOCP write completion channel closed unexpectedly",
                        ));
                    }
                };
                if written == 0 {
                    return Err(VortexError::coded(
                        ErrorCode::DiskInsufficientSpace,
                        trace_id,
                        "Overlapped WriteFile transferred 0 bytes",
                    ));
                }
                cursor += written;
            }
            Ok(syscalls)
        }

        /// Reads up to `len` bytes at `offset` via heap-pinned IOCP overlapped `ReadFile`s.
        ///
        /// # Errors
        /// Returns `VTX-DISK-*` on disk failure or `VTX-BUG-001` on offset overflow.
        pub async fn read_at(
            &self,
            file: Arc<File>,
            offset: u64,
            len: usize,
            target: &Path,
            trace_id: TraceId,
        ) -> AppResult<Bytes> {
            if len == 0 {
                return Ok(Bytes::new());
            }
            let mut out = Vec::with_capacity(len.min(MAX_IOCP_CHUNK_BYTES));
            while out.len() < len {
                let cur_offset = offset.checked_add(out.len() as u64).ok_or_else(|| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        "read_at offset arithmetic overflow",
                    )
                })?;
                let chunk_len = (len - out.len()).min(MAX_IOCP_CHUNK_BYTES);
                let Some(rx) =
                    submit_read_chunk(Arc::clone(&file), cur_offset, chunk_len, target, trace_id)?
                else {
                    break;
                };
                match rx.await {
                    Ok(Ok(IocpDone::Read(chunk))) => {
                        if chunk.is_empty() {
                            break;
                        }
                        out.extend_from_slice(&chunk);
                        if chunk.len() < chunk_len {
                            break;
                        }
                    }
                    Ok(Err(io_err)) => return Err(map_disk_io_error(&io_err, target, trace_id)),
                    Ok(Ok(_)) | Err(_) => {
                        return Err(VortexError::coded(
                            ErrorCode::BugInternalIsolated,
                            trace_id,
                            "IOCP read completion channel closed unexpectedly",
                        ));
                    }
                }
            }
            Ok(Bytes::from(out))
        }

        /// Sends `FSCTL_SET_SPARSE` on an IOCP-bound handle using a heap-pinned `IocpIoOp`.
        pub async fn set_sparse_flag(&self, file: Arc<File>, sparse: bool) -> bool {
            let Ok(rx) = submit_ioctl_byte(file, FSCTL_SET_SPARSE, u8::from(sparse)) else {
                return false;
            };
            matches!(rx.await, Ok(Ok(IocpDone::Ioctl)))
        }

        /// Checks `FILE_SUPPORTS_SPARSE_FILES` on blocking pool and sets `FSCTL_SET_SPARSE(TRUE)` via IOCP.
        #[allow(unsafe_code)]
        pub async fn enable_sparse_if_supported(&self, file: Arc<File>) -> bool {
            const FILE_SUPPORTS_SPARSE_FILES_FLAG: u32 = 0x0000_0040;
            let file_check = Arc::clone(&file);
            let supports_sparse = tokio::task::spawn_blocking(move || {
                let mut fs_flags = 0_u32;
                // SAFETY: `file_check` is a live open handle and `fs_flags` is valid stack storage.
                let vol_ok = unsafe {
                    GetVolumeInformationByHandleW(
                        file_check.as_raw_handle(),
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &raw mut fs_flags,
                        std::ptr::null_mut(),
                        0,
                    )
                };
                vol_ok != 0 && (fs_flags & FILE_SUPPORTS_SPARSE_FILES_FLAG) != 0
            })
            .await
            .unwrap_or(false);
            if !supports_sparse {
                return false;
            }
            self.set_sparse_flag(file, true).await
        }
    }

    impl Drop for IocpDispatcher {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let port = self.port_raw as HANDLE;
            // SAFETY: Posts a null-`OVERLAPPED` shutdown sentinel so `vortex-io-iocp` exits cleanly.
            unsafe {
                let _ =
                    PostQueuedCompletionStatus(port, 0, SHUTDOWN_COMPLETION_KEY, std::ptr::null());
            }
            if let Ok(mut guard) = self.worker.lock()
                && let Some(handle) = guard.take()
            {
                let _ = handle.join();
            }
            // SAFETY: Worker thread has exited; `port` is now closed exactly once.
            unsafe {
                let _ = CloseHandle(port);
            }
        }
    }

    #[allow(unsafe_code)]
    fn submit_write_chunk(
        file: Arc<File>,
        offset: u64,
        data: Bytes,
        start: usize,
        chunk_len: usize,
        target: &Path,
        trace_id: TraceId,
    ) -> AppResult<oneshot::Receiver<std::io::Result<IocpDone>>> {
        let raw_handle = file.as_raw_handle();
        let (tx, rx) = oneshot::channel();
        let op_ptr = Box::into_raw(Box::new(IocpIoOp {
            overlapped: make_overlapped(offset),
            ioctl_byte: 0,
            payload: IocpPayload::Write { data, start },
            file_pin: file,
            tx,
        }));
        // SAFETY: `op_ptr` is heap-pinned via `Box::into_raw`; `Bytes` backing memory and `OVERLAPPED`
        // stay live until IOCP completion or synchronous non-pending reclamation; `lpNumberOfBytesWritten` is null.
        let ok = unsafe {
            let buf_ptr = match &(*op_ptr).payload {
                IocpPayload::Write { data, start } => data.as_ptr().add(*start),
                _ => std::ptr::null(),
            };
            WriteFile(
                raw_handle,
                buf_ptr,
                u32::try_from(chunk_len).unwrap_or(u32::MAX),
                std::ptr::null_mut(),
                &raw mut (*op_ptr).overlapped,
            )
        };
        if ok == 0 {
            // SAFETY: Reads calling thread's Win32 error immediately after `WriteFile`.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                // SAFETY: Synchronous failure did not queue an IOCP packet; reclaim `op_ptr` once.
                unsafe {
                    drop(Box::from_raw(op_ptr));
                }
                let io_err = std::io::Error::from_raw_os_error(i32::try_from(err).unwrap_or(5));
                return Err(map_disk_io_error(&io_err, target, trace_id));
            }
        }
        Ok(rx)
    }

    #[allow(unsafe_code)]
    fn run_completion_loop(port_raw: usize) {
        let port = port_raw as HANDLE;
        // SAFETY: `EntryBatch` (`[OVERLAPPED_ENTRY; 64]`) is a plain Win32 POD array where all-zeroes is valid.
        let mut entries: EntryBatch = unsafe { std::mem::zeroed() };
        loop {
            let mut removed = 0_u32;
            // SAFETY: `port` is live until after this thread exits and `entries` holds 64 slots.
            let ok = unsafe {
                GetQueuedCompletionStatusEx(
                    port,
                    entries.as_mut_ptr(),
                    u32::try_from(IOCP_BATCH_SIZE).unwrap_or(64),
                    &raw mut removed,
                    INFINITE,
                    FALSE,
                )
            };
            if ok == 0 {
                break;
            }
            let count = (removed as usize).min(IOCP_BATCH_SIZE);
            for entry in entries.iter().take(count) {
                if entry.lpOverlapped.is_null() || entry.lpCompletionKey == SHUTDOWN_COMPLETION_KEY
                {
                    return;
                }
                complete_iocp_entry(entry);
            }
        }
    }
}

#[cfg(windows)]
pub use crate::iocp_ops::allocated_bytes_on_disk;
#[cfg(windows)]
pub use win_iocp::IocpDispatcher;

#[cfg(not(windows))]
pub use crate::iocp_ops::{IocpDispatcher, allocated_bytes_on_disk};
