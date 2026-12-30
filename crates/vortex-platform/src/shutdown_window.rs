//! Hidden top-level Win32 `WM_QUERYENDSESSION` / `WM_ENDSESSION` shutdown window (`C3-072`, `BP02 §2.7.1`, `W3-T08`).
//!
//! Replaces message-only `HWND_MESSAGE` (which Windows NEVER broadcasts session-end messages to)
//! with a hidden top-level `WS_POPUP` + `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE` window
//! (`hWndParent == NULL`, never passed to `ShowWindow`), `ShutdownBlockReasonCreate`/`Destroy`,
//! `WM_ENDSESSION(wparam == 0)` abort ignore guard, a `4.8s` `Condvar` flush barrier, and clean
//! `WM_QUIT` + `DestroyWindow` + `UnregisterClassW` + `JoinHandle::join` teardown.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::Notify;

/// Synchronous barrier ceiling waited inside `WM_ENDSESSION(wparam != 0)` (`4.8s` <= `5s` OS budget).
const OS_SHUTDOWN_BARRIER_TIMEOUT: Duration = Duration::from_millis(4_800);

/// Shared coordination state observed by the dedicated `vortex-wm-endsession` window procedure.
pub(crate) struct ShutdownWindowState {
    pub(crate) shutdown_notify: Arc<Notify>,
    pub(crate) os_barrier: Arc<(Mutex<bool>, Condvar)>,
    pub(crate) block_reason_active: AtomicBool,
    pub(crate) query_received: AtomicUsize,
    pub(crate) aborted_received: AtomicUsize,
    pub(crate) confirmed_received: AtomicUsize,
}

impl ShutdownWindowState {
    pub(crate) fn new(
        shutdown_notify: Arc<Notify>,
        os_barrier: Arc<(Mutex<bool>, Condvar)>,
    ) -> Self {
        Self {
            shutdown_notify,
            os_barrier,
            block_reason_active: AtomicBool::new(false),
            query_received: AtomicUsize::new(0),
            aborted_received: AtomicUsize::new(0),
            confirmed_received: AtomicUsize::new(0),
        }
    }
}

/// Owned handle to the dedicated hidden top-level `vortex-wm-endsession` listener window (`C3-072`).
///
/// Dropping or calling [`Self::shutdown_and_join`] posts `WM_QUIT`, destroys the `HWND`,
/// unregisters the window class, reclaims user state, and joins the OS thread with zero leaks.
pub struct ShutdownWindowHandle {
    hwnd_raw: isize,
    thread: Option<JoinHandle<()>>,
    state: Arc<ShutdownWindowState>,
}

impl fmt::Debug for ShutdownWindowHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownWindowHandle")
            .field("hwnd_raw", &self.hwnd_raw)
            .field(
                "block_reason_active",
                &self.state.block_reason_active.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl ShutdownWindowHandle {
    /// Raw Win32 `HWND` handle value (`0` on non-Windows targets).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn hwnd_raw(&self) -> isize {
        self.hwnd_raw
    }

    /// Returns whether `ShutdownBlockReasonCreate` is currently active on the listener window.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn is_block_reason_active(&self) -> bool {
        self.state.block_reason_active.load(Ordering::Acquire)
    }

    /// Count of `WM_QUERYENDSESSION` messages received by this listener window.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn query_count(&self) -> usize {
        self.state.query_received.load(Ordering::Acquire)
    }

    /// Count of aborted `WM_ENDSESSION(wparam == 0)` messages cleanly ignored.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn aborted_count(&self) -> usize {
        self.state.aborted_received.load(Ordering::Acquire)
    }

    /// Count of confirmed `WM_ENDSESSION(wparam != 0)` messages processed through the barrier.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn confirmed_count(&self) -> usize {
        self.state.confirmed_received.load(Ordering::Acquire)
    }

    /// Cleanly tears down the listener window (`WM_QUIT` -> `DestroyWindow` -> `UnregisterClassW`)
    /// and joins the `vortex-wm-endsession` OS thread (`C3-072`).
    pub fn shutdown_and_join(mut self) {
        self.teardown_inner();
    }

    fn teardown_inner(&mut self) {
        #[cfg(windows)]
        if self.hwnd_raw != 0 {
            win_impl::post_quit_to_window(self.hwnd_raw);
            self.hwnd_raw = 0;
        }
        if let Some(handle) = self.thread.take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for ShutdownWindowHandle {
    fn drop(&mut self) {
        self.teardown_inner();
    }
}

pub(crate) fn spawn_shutdown_window(
    shutdown_notify: Arc<Notify>,
    os_barrier: Arc<(Mutex<bool>, Condvar)>,
) -> Option<ShutdownWindowHandle> {
    let state = Arc::new(ShutdownWindowState::new(shutdown_notify, os_barrier));
    #[cfg(windows)]
    {
        win_impl::spawn_shutdown_window_win(state)
    }
    #[cfg(not(windows))]
    {
        Some(ShutdownWindowHandle {
            hwnd_raw: 0,
            thread: None,
            state,
        })
    }
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, mpsc};

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Shutdown::{
        ShutdownBlockReasonCreate, ShutdownBlockReasonDestroy,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetMessageW, GetWindowLongPtrW, MSG, PostMessageW, RegisterClassW, SetWindowLongPtrW,
        TranslateMessage, UnregisterClassW, WM_ENDSESSION, WM_QUERYENDSESSION, WM_QUIT, WNDCLASSW,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    use super::{OS_SHUTDOWN_BARRIER_TIMEOUT, ShutdownWindowHandle, ShutdownWindowState};

    static CLASS_SEQ: AtomicU64 = AtomicU64::new(1);

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[allow(unsafe_code)]
    pub(super) fn post_quit_to_window(hwnd_raw: isize) {
        let hwnd = hwnd_raw as HWND;
        if !hwnd.is_null() {
            // SAFETY: `PostMessageW` is thread-safe for posting `WM_QUIT` to a live window HWND.
            unsafe {
                let _ = PostMessageW(hwnd, WM_QUIT, 0, 0);
            }
        }
    }

    #[allow(unsafe_code)]
    fn handle_query_end_session(hwnd: HWND, state: &ShutdownWindowState) -> LRESULT {
        let reason = encode_wide_nul("Flushing active download checkpoints and SQLite WAL...");
        // SAFETY: `hwnd` is our valid top-level window handle and `reason` is NUL-terminated UTF-16.
        unsafe {
            let _ = ShutdownBlockReasonCreate(hwnd, reason.as_ptr());
        }
        state.block_reason_active.store(true, Ordering::Release);
        state.query_received.fetch_add(1, Ordering::SeqCst);
        1
    }

    #[allow(unsafe_code)]
    fn handle_end_session(hwnd: HWND, wparam: WPARAM, state: &ShutdownWindowState) -> LRESULT {
        if wparam == 0 {
            // Aborted logoff/shutdown: clear block reason and keep Vortex running cleanly!
            // SAFETY: `hwnd` is our valid top-level window handle.
            unsafe {
                let _ = ShutdownBlockReasonDestroy(hwnd);
            }
            state.block_reason_active.store(false, Ordering::Release);
            state.aborted_received.fetch_add(1, Ordering::SeqCst);
            return 0;
        }

        state.confirmed_received.fetch_add(1, Ordering::SeqCst);
        state.shutdown_notify.notify_one();

        let (lock, cv) = &*state.os_barrier;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = cv.wait_timeout_while(guard, OS_SHUTDOWN_BARRIER_TIMEOUT, |done| !*done);

        // SAFETY: `hwnd` is our valid top-level window handle; flush finished or budget elapsed.
        unsafe {
            let _ = ShutdownBlockReasonDestroy(hwnd);
        }
        state.block_reason_active.store(false, Ordering::Release);
        0
    }

    #[allow(unsafe_code)]
    // SAFETY: Win32 `WNDPROC` invoked exclusively by the OS message pump on `vortex-wm-endsession`;
    // dereferences `GWLP_USERDATA` only while non-zero and owned by the live window thread.
    unsafe extern "system" fn shutdown_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: Reading our own window's `GWLP_USERDATA` slot on the owning message-loop thread.
        let raw_state = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
        if raw_state != 0 {
            let state_ptr = raw_state as *const ShutdownWindowState;
            // SAFETY: `state_ptr` came from `Arc::into_raw` on window creation and remains valid
            // until `GWLP_USERDATA` is zeroed before `Arc::from_raw` during teardown on this thread.
            let state = unsafe { &*state_ptr };
            if msg == WM_QUERYENDSESSION {
                return handle_query_end_session(hwnd, state);
            }
            if msg == WM_ENDSESSION {
                return handle_end_session(hwnd, wparam, state);
            }
        }
        // SAFETY: Standard Win32 default window procedure forwarding for unhandled messages.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    #[allow(unsafe_code)]
    fn run_shutdown_window_thread(
        state: &Arc<ShutdownWindowState>,
        ready_tx: &mpsc::SyncSender<Option<isize>>,
    ) {
        let seq = CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
        let class_name = encode_wide_nul(&format!("VortexShutdownTopLevel_{seq}"));
        let title = encode_wide_nul("Vortex Shutdown Listener");

        // SAFETY: `GetModuleHandleW(null)` returns the current executable's HINSTANCE.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(shutdown_wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        // SAFETY: `wc` references live `class_name` and valid `shutdown_wndproc`.
        if unsafe { RegisterClassW(&raw const wc) } == 0 {
            let _ = ready_tx.send(None);
            return;
        }

        // Canonical C3-072 fix: top-level hidden `WS_POPUP` + `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`
        // with `hWndParent = NULL` (NEVER `HWND_MESSAGE`!) so Windows broadcasts `WM_QUERYENDSESSION`.
        // SAFETY: All pointers are NUL-terminated UTF-16 buffers valid for the call duration.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            // SAFETY: Unregisters the class registered above on window creation failure.
            unsafe {
                let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            }
            let _ = ready_tx.send(None);
            return;
        }

        let raw_state = Arc::into_raw(Arc::clone(state));
        // SAFETY: Associates `raw_state` with `hwnd` on the owning thread; reclaimed after loop exit.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize);
        }
        let _ = ready_tx.send(Some(hwnd as isize));

        // SAFETY: `MSG` is a plain Win32 POD struct; standard message pump exits on `WM_QUIT` (`0`).
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        // SAFETY: Pumps thread message queue until `PostMessageW(hwnd, WM_QUIT, 0, 0)` returns `<= 0`.
        while unsafe { GetMessageW(&raw mut msg, ptr::null_mut(), 0, 0) } > 0 {
            // SAFETY: Translates and dispatches valid `MSG` retrieved from `GetMessageW`.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
        }

        cleanup_shutdown_window(hwnd, &class_name, hinstance, state);
    }

    #[allow(unsafe_code)]
    fn cleanup_shutdown_window(
        hwnd: HWND,
        class_name: &[u16],
        hinstance: windows_sys::Win32::Foundation::HINSTANCE,
        state: &ShutdownWindowState,
    ) {
        if state.block_reason_active.swap(false, Ordering::AcqRel) {
            // SAFETY: Clears any lingering block reason before destroying `hwnd`.
            unsafe {
                let _ = ShutdownBlockReasonDestroy(hwnd);
            }
        }
        // SAFETY: Detaches `GWLP_USERDATA` on the owning thread before reclaiming the `Arc`.
        let prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        if prev != 0 {
            // SAFETY: `prev` was produced by `Arc::into_raw` on creation and detached exactly once.
            unsafe {
                drop(Arc::from_raw(prev as *const ShutdownWindowState));
            }
        }
        // SAFETY: Destroys `hwnd` and unregisters its unique window class on the owning thread.
        unsafe {
            let _ = DestroyWindow(hwnd);
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
        }
    }

    pub(super) fn spawn_shutdown_window_win(
        state: Arc<ShutdownWindowState>,
    ) -> Option<ShutdownWindowHandle> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_state = Arc::clone(&state);
        let handle = std::thread::Builder::new()
            .name("vortex-wm-endsession".to_owned())
            .spawn(move || run_shutdown_window_thread(&thread_state, &ready_tx))
            .ok()?;

        if let Some(hwnd_raw) = ready_rx.recv().ok().flatten() {
            Some(ShutdownWindowHandle {
                hwnd_raw,
                thread: Some(handle),
                state,
            })
        } else {
            let _ = handle.join();
            None
        }
    }
}

#[cfg(test)]
#[cfg(windows)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Instant;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GA_PARENT, GWL_EXSTYLE, GWL_STYLE, GetAncestor, GetDesktopWindow, GetParent,
        GetWindowLongPtrW, IsWindow, IsWindowVisible, SendMessageW, WM_ENDSESSION,
        WM_QUERYENDSESSION, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    use super::*;

    #[test]
    #[allow(unsafe_code, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn w3_t08_top_level_hidden_window_handles_aborted_and_confirmed_endsession_and_tears_down() {
        let notify = Arc::new(Notify::new());
        let barrier = Arc::new((Mutex::new(false), Condvar::new()));
        let handle = spawn_shutdown_window(Arc::clone(&notify), Arc::clone(&barrier))
            .expect("top-level hidden shutdown window must spawn");

        let hwnd = handle.hwnd_raw() as HWND;
        assert!(!hwnd.is_null());

        // 1. Prove top-level hidden WS_POPUP window (parent == Desktop, NOT HWND_MESSAGE!)
        // SAFETY: Queries parent/style/visibility on live `hwnd` owned by `handle`.
        let (ancestor_parent, direct_parent, desktop, style, ex_style, visible) = unsafe {
            (
                GetAncestor(hwnd, GA_PARENT),
                GetParent(hwnd),
                GetDesktopWindow(),
                GetWindowLongPtrW(hwnd, GWL_STYLE) as u32,
                GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32,
                IsWindowVisible(hwnd),
            )
        };
        assert_eq!(
            ancestor_parent, desktop,
            "HWND ancestor parent MUST be desktop (top-level), NOT HWND_MESSAGE"
        );
        assert!(direct_parent.is_null());
        assert_ne!(style & WS_POPUP, 0);
        assert_ne!(ex_style & WS_EX_TOOLWINDOW, 0);
        assert_ne!(ex_style & WS_EX_NOACTIVATE, 0);
        assert_eq!(visible, 0, "listener window must remain hidden");

        // 2. Send WM_QUERYENDSESSION -> block reason active, returns 1 (TRUE)
        // SAFETY: Synchronous Win32 message dispatch to our live test window.
        let q1 = unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, 0, 0) };
        assert_eq!(q1, 1);
        assert!(handle.is_block_reason_active());
        assert_eq!(handle.query_count(), 1);

        // 3. Send aborted WM_ENDSESSION(wparam = 0) -> clears block reason, does NOT shut down!
        // SAFETY: Synchronous Win32 message dispatch simulating aborted OS shutdown.
        let e_abort = unsafe { SendMessageW(hwnd, WM_ENDSESSION, 0, 0) };
        assert_eq!(e_abort, 0);
        assert!(!handle.is_block_reason_active());
        assert_eq!(handle.aborted_count(), 1);
        assert_eq!(handle.confirmed_count(), 0);

        // 4. Send WM_QUERYENDSESSION + confirmed WM_ENDSESSION(wparam = 1) while flush takes 150ms
        // SAFETY: Synchronous Win32 message dispatch for confirmed shutdown sequence.
        let q2 = unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, 0, 0) };
        assert_eq!(q2, 1);

        let barrier_bg = Arc::clone(&barrier);
        let release_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let (lock, cv) = &*barrier_bg;
            let mut done = lock.lock().unwrap();
            *done = true;
            cv.notify_all();
        });

        let start = Instant::now();
        // SAFETY: Dispatches confirmed `WM_ENDSESSION(1)`, blocking until `barrier` completes.
        let e_confirm = unsafe { SendMessageW(hwnd, WM_ENDSESSION, 1, 0) };
        let elapsed = start.elapsed();
        release_thread.join().unwrap();

        assert_eq!(e_confirm, 0);
        assert!(
            elapsed >= Duration::from_millis(140),
            "WM_ENDSESSION(1) returned early at {elapsed:?} before flush finished"
        );
        assert!(!handle.is_block_reason_active());
        assert_eq!(handle.confirmed_count(), 1);

        // 5. Teardown destroys HWND and joins thread cleanly
        handle.shutdown_and_join();
        // SAFETY: `IsWindow` safely returns 0 for a destroyed HWND.
        assert_eq!(unsafe { IsWindow(hwnd) }, 0);
    }
}
