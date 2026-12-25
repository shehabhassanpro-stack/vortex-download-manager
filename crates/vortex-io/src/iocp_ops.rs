//! Internal IOCP operation submission, completion decoding, and `GetCompressedFileSizeW` helpers
//! (`C2-044` / `BP02 §2.3.1`).

#[cfg(windows)]
mod win_ops {
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::sync::Arc;

    use bytes::Bytes;
    use tokio::sync::oneshot;
    use vortex_application::AppResult;
    use vortex_error::TraceId;
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_IO_PENDING, FALSE, GetLastError, SetLastError,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, ReadFile};
    use windows_sys::Win32::System::IO::{
        DeviceIoControl, GetOverlappedResult, OVERLAPPED, OVERLAPPED_ENTRY,
    };

    use crate::iocp::decode_compressed_file_size;
    use crate::space::{map_disk_io_error, to_os_extended_path};

    pub(crate) enum IocpPayload {
        Write { data: Bytes, start: usize },
        Read { buf: Vec<u8> },
        Ioctl,
    }

    pub(crate) enum IocpDone {
        Written(usize),
        Read(Vec<u8>),
        Ioctl,
    }

    /// Heap-pinned I/O control block (`#[repr(C)]` places `overlapped` at offset `0`).
    #[repr(C)]
    pub(crate) struct IocpIoOp {
        pub(crate) overlapped: OVERLAPPED,
        pub(crate) ioctl_byte: u8,
        pub(crate) payload: IocpPayload,
        pub(crate) file_pin: Arc<File>,
        pub(crate) tx: oneshot::Sender<std::io::Result<IocpDone>>,
    }

    #[allow(unsafe_code)]
    pub(crate) fn make_overlapped(offset: u64) -> OVERLAPPED {
        // SAFETY: `OVERLAPPED` is a plain Win32 POD struct where all-zeroes is valid.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.Anonymous.Anonymous.Offset = (offset & 0xFFFF_FFFF) as u32;
        ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        ov
    }

    #[allow(unsafe_code)]
    pub(crate) fn submit_read_chunk(
        file: Arc<File>,
        offset: u64,
        chunk_len: usize,
        target: &Path,
        trace_id: TraceId,
    ) -> AppResult<Option<oneshot::Receiver<std::io::Result<IocpDone>>>> {
        let raw_handle = file.as_raw_handle();
        let (tx, rx) = oneshot::channel();
        let op_ptr = Box::into_raw(Box::new(IocpIoOp {
            overlapped: make_overlapped(offset),
            ioctl_byte: 0,
            payload: IocpPayload::Read {
                buf: vec![0_u8; chunk_len],
            },
            file_pin: file,
            tx,
        }));
        // SAFETY: `op_ptr` and its owned `Vec<u8>` buffer stay heap-pinned until IOCP completion or
        // synchronous non-pending reclamation; `lpNumberOfBytesRead` is `null_mut()`.
        let ok = unsafe {
            let buf_ptr = match &mut (*op_ptr).payload {
                IocpPayload::Read { buf } => buf.as_mut_ptr(),
                _ => std::ptr::null_mut(),
            };
            ReadFile(
                raw_handle,
                buf_ptr,
                u32::try_from(chunk_len).unwrap_or(u32::MAX),
                std::ptr::null_mut(),
                &raw mut (*op_ptr).overlapped,
            )
        };
        if ok == 0 {
            // SAFETY: Reads calling thread's Win32 error immediately after `ReadFile`.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                // SAFETY: Synchronous failure did not queue an IOCP packet; reclaim `op_ptr` once.
                unsafe {
                    drop(Box::from_raw(op_ptr));
                }
                if err == ERROR_HANDLE_EOF {
                    return Ok(None);
                }
                let io_err = std::io::Error::from_raw_os_error(i32::try_from(err).unwrap_or(5));
                return Err(map_disk_io_error(&io_err, target, trace_id));
            }
        }
        Ok(Some(rx))
    }

    #[allow(unsafe_code)]
    pub(crate) fn submit_ioctl_byte(
        file: Arc<File>,
        ioctl_code: u32,
        input_byte: u8,
    ) -> Result<oneshot::Receiver<std::io::Result<IocpDone>>, u32> {
        let raw_handle = file.as_raw_handle();
        let (tx, rx) = oneshot::channel();
        let op_ptr = Box::into_raw(Box::new(IocpIoOp {
            overlapped: make_overlapped(0),
            ioctl_byte: input_byte,
            payload: IocpPayload::Ioctl,
            file_pin: file,
            tx,
        }));
        // SAFETY: Both `ioctl_byte` and `overlapped` live inside heap-pinned `IocpIoOp` until IOCP
        // completion or synchronous non-pending reclamation.
        let ok = unsafe {
            DeviceIoControl(
                raw_handle,
                ioctl_code,
                (&raw const (*op_ptr).ioctl_byte).cast(),
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &raw mut (*op_ptr).overlapped,
            )
        };
        if ok == 0 {
            // SAFETY: Reads calling thread's Win32 error immediately after `DeviceIoControl`.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                // SAFETY: Synchronous failure did not queue an IOCP packet; reclaim `op_ptr` once.
                unsafe {
                    drop(Box::from_raw(op_ptr));
                }
                return Err(err);
            }
        }
        Ok(rx)
    }

    #[allow(unsafe_code)]
    pub(crate) fn complete_iocp_entry(entry: &OVERLAPPED_ENTRY) {
        // SAFETY: Every non-null `lpOverlapped` on this port came from `Box::into_raw(Box::new(IocpIoOp))`.
        let op = unsafe { Box::from_raw(entry.lpOverlapped.cast::<IocpIoOp>()) };
        let mut transferred = 0_u32;
        // SAFETY: Kernel already dequeued completion for `op.overlapped`, so `bWait = FALSE` is non-blocking.
        let ok = unsafe {
            GetOverlappedResult(
                op.file_pin.as_raw_handle(),
                &raw const op.overlapped,
                &raw mut transferred,
                FALSE,
            )
        };
        let result = if ok != 0 {
            match op.payload {
                IocpPayload::Write { .. } => Ok(IocpDone::Written(transferred as usize)),
                IocpPayload::Read { mut buf } => {
                    buf.truncate(transferred as usize);
                    Ok(IocpDone::Read(buf))
                }
                IocpPayload::Ioctl => Ok(IocpDone::Ioctl),
            }
        } else {
            // SAFETY: Reads thread-local Win32 error set by `GetOverlappedResult`.
            let err = unsafe { GetLastError() };
            match op.payload {
                IocpPayload::Read { mut buf } if err == ERROR_HANDLE_EOF => {
                    buf.truncate(transferred as usize);
                    Ok(IocpDone::Read(buf))
                }
                _ => Err(std::io::Error::from_raw_os_error(
                    i32::try_from(err).unwrap_or(5),
                )),
            }
        };
        let _ = op.tx.send(result);
    }

    /// Returns physically allocated bytes on disk via `GetCompressedFileSizeW` with proper
    /// `INVALID_FILE_SIZE` + `GetLastError()` disambiguation (`C2-044`).
    ///
    /// # Errors
    /// Returns `VTX-DISK-*` if `GetCompressedFileSizeW` fails.
    #[allow(unsafe_code)]
    pub fn allocated_bytes_on_disk(path: &Path, trace_id: TraceId) -> AppResult<u64> {
        let ext = to_os_extended_path(path);
        let wide: Vec<u16> = ext
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high = 0_u32;
        // SAFETY: Clears thread-local Win32 error before `GetCompressedFileSizeW` so `INVALID_FILE_SIZE`
        // (`0xFFFF_FFFF`) with `GetLastError() == 0` is distinguished from an actual error.
        let (low, last_err) = unsafe {
            SetLastError(0);
            let lo = GetCompressedFileSizeW(wide.as_ptr(), &raw mut high);
            let err = GetLastError();
            (lo, err)
        };
        decode_compressed_file_size(low, high, last_err).map_err(|code| {
            let io_err = std::io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(5));
            map_disk_io_error(&io_err, path, trace_id)
        })
    }
}

#[cfg(not(windows))]
mod unix_ops {
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::sync::Arc;

    use bytes::Bytes;
    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use crate::space::map_disk_io_error;

    /// Cross-platform positional I/O dispatcher matching the Windows IOCP interface.
    #[derive(Debug, Default)]
    pub struct IocpDispatcher;

    impl IocpDispatcher {
        /// Creates a non-Windows positional dispatcher.
        ///
        /// # Errors
        /// Never fails on non-Windows targets.
        pub const fn new(_trace_id: TraceId) -> AppResult<Self> {
            Ok(Self)
        }

        /// No-op handle association on non-Windows targets.
        ///
        /// # Errors
        /// Never fails on non-Windows targets.
        pub const fn bind_handle(
            &self,
            _file: &File,
            _target: &Path,
            _trace_id: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }

        /// Writes all bytes of `data` at `offset` on Tokio's blocking pool (`pwrite`).
        ///
        /// # Errors
        /// Returns `VTX-DISK-*` or `VTX-BUG-001` on I/O or task failure.
        pub async fn write_all(
            &self,
            file: Arc<File>,
            offset: u64,
            data: Bytes,
            target: &Path,
            trace_id: TraceId,
        ) -> AppResult<u64> {
            let target_buf = target.to_path_buf();
            tokio::task::spawn_blocking(move || {
                file.write_all_at(&data, offset)
                    .map_err(|e| map_disk_io_error(&e, &target_buf, trace_id))?;
                Ok(1_u64)
            })
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("positional write task panicked: {e}"),
                )
            })?
        }

        /// Reads up to `len` bytes at `offset` on Tokio's blocking pool (`pread`).
        ///
        /// # Errors
        /// Returns `VTX-DISK-*` or `VTX-BUG-001` on I/O or task failure.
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
            let target_buf = target.to_path_buf();
            tokio::task::spawn_blocking(move || {
                let mut buf = vec![0_u8; len];
                let mut total = 0_usize;
                while total < len {
                    let Some(slot) = buf.get_mut(total..) else {
                        break;
                    };
                    let cur_off = offset.checked_add(total as u64).ok_or_else(|| {
                        VortexError::coded(
                            ErrorCode::BugInternalIsolated,
                            trace_id,
                            "read_at offset overflow",
                        )
                    })?;
                    let n = file
                        .read_at(slot, cur_off)
                        .map_err(|e| map_disk_io_error(&e, &target_buf, trace_id))?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                buf.truncate(total);
                Ok(Bytes::from(buf))
            })
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("positional read task panicked: {e}"),
                )
            })?
        }

        /// Non-Windows sparse flag helper (Unix filesystems allocate sparsely automatically).
        pub async fn set_sparse_flag(&self, _file: Arc<File>, _sparse: bool) -> bool {
            true
        }

        /// Non-Windows sparse support check.
        pub async fn enable_sparse_if_supported(&self, _file: Arc<File>) -> bool {
            true
        }
    }

    /// Returns file metadata byte length on non-Windows targets.
    ///
    /// # Errors
    /// Returns `VTX-DISK-*` if metadata cannot be read.
    pub fn allocated_bytes_on_disk(path: &Path, trace_id: TraceId) -> AppResult<u64> {
        std::fs::metadata(path)
            .map(|m| m.len())
            .map_err(|e| map_disk_io_error(&e, path, trace_id))
    }
}

#[cfg(windows)]
pub use win_ops::allocated_bytes_on_disk;
#[cfg(windows)]
pub(crate) use win_ops::{
    IocpDone, IocpIoOp, IocpPayload, complete_iocp_entry, make_overlapped, submit_ioctl_byte,
    submit_read_chunk,
};

#[cfg(not(windows))]
pub use unix_ops::{IocpDispatcher, allocated_bytes_on_disk};
