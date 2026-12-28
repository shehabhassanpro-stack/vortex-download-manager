//! Kernel-enforced RAII Win32 Job Object guard (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//! terminating child and descendant subprocess trees on drop or crash (`C3-033` / `BP02 §2.6.2`).

use vortex_application::{AppResult, ChildJobGuard};
use vortex_error::TraceId;

#[cfg(windows)]
mod win_impl {
    use std::ptr;

    use vortex_application::{AppResult, ChildJobGuard};
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, GetLastError, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE, TerminateProcess,
    };

    /// RAII wrapper ensuring a Win32 kernel `HANDLE` is closed on all exit paths.
    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }

        fn into_raw(self) -> HANDLE {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for OwnedHandle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an exclusively owned valid Win32 kernel `HANDLE`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`C3-033`).
    ///
    /// Dropping this guard closes the Job `HANDLE`, instructing the NT kernel to terminate every
    /// process in the job tree (including unpacked `PyInstaller` grandchildren) immediately.
    #[derive(Debug)]
    pub struct Win32ChildJobGuard {
        job_handle: usize,
    }

    impl Drop for Win32ChildJobGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.job_handle != 0 {
                let handle = self.job_handle as HANDLE;
                // SAFETY: `handle` is an exclusively owned valid Job Object `HANDLE` from
                // `CreateJobObjectW`. Terminating with exit code `1` before closing guarantees
                // immediate non-zero exit status on drop while `KILL_ON_JOB_CLOSE` still enforces
                // kernel teardown on parent crash.
                unsafe {
                    let _ = TerminateJobObject(handle, 1);
                    let _ = CloseHandle(handle);
                }
                self.job_handle = 0;
            }
        }
    }

    impl ChildJobGuard for Win32ChildJobGuard {}

    #[allow(unsafe_code)]
    fn create_kill_on_close_job(trace_id: TraceId) -> AppResult<OwnedHandle> {
        // SAFETY: Null security attributes and name create an unnamed private Job Object `HANDLE`.
        let job_raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job_raw.is_null() {
            // SAFETY: Reads thread-local Win32 error immediately after failed `CreateJobObjectW`.
            let err = unsafe { GetLastError() };
            return Err(VortexError::coded(
                ErrorCode::DiskFileLocked,
                trace_id,
                format!("CreateJobObjectW failed (Win32 {err})"),
            ));
        }
        let job = OwnedHandle(job_raw);

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain Win32 POD struct where all-zeroes is valid.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let info_len =
            u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0);

        // SAFETY: `job.raw()` is a live Job Object and `info` is valid stack storage of `info_len` bytes.
        let set_ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                info_len,
            )
        };
        if set_ok == FALSE {
            // SAFETY: Reads thread-local Win32 error immediately after failed `SetInformationJobObject`.
            let err = unsafe { GetLastError() };
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (Win32 {err})"),
            ));
        }
        Ok(job)
    }

    #[allow(unsafe_code)]
    pub fn bind_pid_to_kill_on_close_job(
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>> {
        if pid == 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Cannot assign PID 0 to a kill-on-close Job Object",
            ));
        }

        let job = create_kill_on_close_job(trace_id)?;
        // SAFETY: Opens a scoped handle to child `pid` with quota/terminate rights only.
        let proc_raw = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid) };
        if proc_raw.is_null() {
            // SAFETY: Reads thread-local Win32 error immediately after failed `OpenProcess`.
            let err = unsafe { GetLastError() };
            return Err(VortexError::coded(
                ErrorCode::DiskFileLocked,
                trace_id,
                format!("OpenProcess({pid}) failed for Job Object assignment (Win32 {err})"),
            ));
        }
        let proc_handle = OwnedHandle(proc_raw);

        // SAFETY: Both `job.raw()` and `proc_handle.raw()` are valid live handles.
        let assigned = unsafe { AssignProcessToJobObject(job.raw(), proc_handle.raw()) };
        if assigned == FALSE {
            // SAFETY: Reads thread-local Win32 error immediately after failed `AssignProcessToJobObject`.
            let err = unsafe { GetLastError() };
            // SAFETY: Fail-closed cleanup terminates the uncontained child before returning error.
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("AssignProcessToJobObject({pid}) failed (Win32 {err})"),
            ));
        }

        drop(proc_handle);
        Ok(Box::new(Win32ChildJobGuard {
            job_handle: job.into_raw() as usize,
        }))
    }
}

#[cfg(not(windows))]
mod non_win_impl {
    use vortex_application::{AppResult, ChildJobGuard};
    use vortex_error::{ErrorCode, TraceId, VortexError};

    /// No-op [`ChildJobGuard`] stub on non-Windows platforms.
    #[derive(Debug)]
    pub struct Win32ChildJobGuard;

    impl ChildJobGuard for Win32ChildJobGuard {}

    pub fn bind_pid_to_kill_on_close_job(
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>> {
        if pid == 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Cannot assign PID 0 to a child job guard",
            ));
        }
        Ok(Box::new(Win32ChildJobGuard))
    }
}

#[cfg(not(windows))]
pub use non_win_impl::Win32ChildJobGuard;
#[cfg(windows)]
pub use win_impl::Win32ChildJobGuard;

/// Assigns child process `pid` to a dedicated RAII kill-on-close Win32 Job Object (`C3-033`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-DISK-003` if `pid == 0` or kernel Job Object assignment fails.
pub fn bind_pid_to_kill_on_close_job(
    pid: u32,
    trace_id: TraceId,
) -> AppResult<Box<dyn ChildJobGuard>> {
    #[cfg(windows)]
    {
        win_impl::bind_pid_to_kill_on_close_job(pid, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::bind_pid_to_kill_on_close_job(pid, trace_id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pid_zero_fail_closed() {
        let err = bind_pid_to_kill_on_close_job(0, TraceId::new())
            .err()
            .expect("pid 0 must fail closed");
        assert_eq!(err.code(), vortex_error::ErrorCode::SecPolicyViolation);
    }

    #[cfg(windows)]
    #[test]
    fn dropping_job_guard_terminates_bound_child_process_immediately() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let mut child = Command::new("cmd")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child");
        let pid = child.id();
        let guard = bind_pid_to_kill_on_close_job(pid, TraceId::new())
            .expect("bind child to Win32 kill-on-close Job Object");
        let t0 = Instant::now();
        drop(guard);
        let status = child.wait().expect("reap terminated child");
        assert!(
            !status.success(),
            "killed child must exit with non-zero status"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "Job Object close must kill process tree immediately, took {:?}",
            t0.elapsed()
        );
    }
}
