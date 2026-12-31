//! Strict Tauri command input validation, single-flight modal folder picker guard, and cold-boot
//! `PendingOpenUrlBuffer` (`C4-004`, `C4-007`, `BP02 §2.7.2`, `BP04 §2.2.4`).

use std::collections::VecDeque;
use std::path::{Component, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use vortex_application::ClipboardUrlDetectedDto;
use vortex_domain::{CanonicalUrl, CategoryId, DownloadId, QueueId};
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::authz::{CmdResult, box_api_err};

/// Maximum queued cold-boot URLs buffered before `WebView2` mounts (`C4-004`).
pub const MAX_PENDING_OPEN_URLS: usize = 64;

/// Parses a `DownloadId` UUID strictly, failing with `ErrorCode::SecPolicyViolation` and ZERO raw
/// input echo in `technical_detail` (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` carrying the caller's exact `trace_id`.
pub fn parse_download_id(raw: &str, trace_id: TraceId) -> CmdResult<DownloadId> {
    DownloadId::parse(raw).map_err(|_| {
        box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Invalid DownloadId UUID format"),
        )
    })
}

/// Parses a `QueueId` strictly, propagating the caller's exact `trace_id` with zero input echo (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` carrying `trace_id`.
pub fn parse_queue_id(raw: &str, trace_id: TraceId) -> CmdResult<QueueId> {
    QueueId::new(raw).map_err(|_| {
        box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Invalid QueueId format"),
        )
    })
}

/// Validates an optional `CategoryId` strictly without silent `.ok()` dropping (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` if `raw` is non-empty and not a valid category slug.
pub fn parse_optional_category_id(
    raw: Option<&str>,
    trace_id: TraceId,
) -> CmdResult<Option<CategoryId>> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => CategoryId::new(s).map(Some).map_err(|_| {
            box_api_err(
                ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                    .with_technical_detail("Invalid category_id slug"),
            )
        }),
    }
}

fn validate_local_absolute_dir(raw: &str, label: &str, trace_id: TraceId) -> CmdResult<PathBuf> {
    if raw.contains('\0') || raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail(format!("{label} must be a local non-UNC path without NUL")),
        ));
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail(format!("{label} must be an absolute local directory path")),
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(box_api_err(
                    ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                        format!("{label} must not contain parent traversal"),
                    ),
                ));
            }
            Component::Prefix(p) => match p.kind() {
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_) => {
                    return Err(box_api_err(
                        ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                            .with_technical_detail(format!("{label} blocks UNC and device paths")),
                    ));
                }
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
            },
            _ => {}
        }
    }
    Ok(path)
}

/// Validates an optional save directory path, rejecting relative, `..`, UNC, and `\0` paths (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` if `raw` is non-empty and fails local path validation.
pub fn validate_optional_save_dir(
    raw: Option<String>,
    trace_id: TraceId,
) -> CmdResult<Option<PathBuf>> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => validate_local_absolute_dir(&s, "save_dir", trace_id).map(Some),
    }
}

/// Validates a non-empty local directory path for `cmd_free_disk_bytes` (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` for empty, relative, UNC, or traversal paths.
pub fn validate_free_disk_dir(raw: &str, trace_id: TraceId) -> CmdResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Directory path cannot be empty"),
        ));
    }
    validate_local_absolute_dir(trimmed, "dir", trace_id)
}

/// Strictly converts an OS [`PathBuf`] into UTF-8 without lossy replacement (`C4-007`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` if the OS path contains invalid UTF-8 / unpaired surrogates.
pub fn strict_path_to_utf8(path: PathBuf, trace_id: TraceId) -> CmdResult<String> {
    path.into_os_string().into_string().map_err(|_| {
        box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Selected folder path is not valid UTF-8"),
        )
    })
}

/// Single-flight modal folder picker gate (`C4-007`): prevents concurrent duplicate OS dialogs.
#[derive(Debug, Default)]
pub struct FolderPickerGate {
    in_flight: AtomicBool,
}

impl FolderPickerGate {
    /// Creates an unlocked folder picker gate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            in_flight: AtomicBool::new(false),
        }
    }

    /// Attempts to claim exclusive picker ownership; returns `None` if a dialog is already open.
    #[must_use]
    pub fn try_acquire(&self) -> Option<FolderPickerGuard<'_>> {
        self.in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| FolderPickerGuard { gate: self })
    }
}

/// RAII guard automatically releasing [`FolderPickerGate`] on scope exit or unwind.
#[derive(Debug)]
pub struct FolderPickerGuard<'a> {
    gate: &'a FolderPickerGate,
}

impl Drop for FolderPickerGuard<'_> {
    fn drop(&mut self) {
        self.gate.in_flight.store(false, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct PendingUrlState {
    webview_ready: bool,
    urls: VecDeque<String>,
    pending_clipboard: Option<ClipboardUrlDetectedDto>,
}

/// Thread-safe buffer bridging primary-launch CLI URLs and cold-boot `BringToFront` URLs until
/// the React `"main"` shell mounts and calls `cmd_take_pending_open_urls` (`C4-004`, `BP02 §2.7.2`).
#[derive(Debug, Clone, Default)]
pub struct PendingOpenUrlBuffer {
    inner: Arc<Mutex<PendingUrlState>>,
}

impl PendingOpenUrlBuffer {
    /// Creates an empty buffer (`webview_ready = false`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates an `http://` or `https://` URL and pushes it onto the FIFO queue (`C4-004`).
    pub fn enqueue_url_if_valid(&self, raw: &str) -> bool {
        let Some(sanitized) = validate_open_url_scheme(raw) else {
            return false;
        };
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.urls.len() >= MAX_PENDING_OPEN_URLS {
            st.urls.pop_front();
        }
        st.urls.push_back(sanitized);
        true
    }

    /// Decides whether `raw` can be emitted immediately (`Some(valid_url)`) because `"main"` is
    /// already open and mounted, or buffers it for `cmd_take_pending_open_urls` (`None`).
    pub fn route_or_buffer_open_url(&self, raw: &str, main_already_open: bool) -> Option<String> {
        let sanitized = validate_open_url_scheme(raw)?;
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if main_already_open && st.webview_ready {
            return Some(sanitized);
        }
        if st.urls.len() >= MAX_PENDING_OPEN_URLS {
            st.urls.pop_front();
        }
        st.urls.push_back(sanitized);
        None
    }

    /// Marks `"main"` `WebView2` as mounted/ready and atomically drains all buffered URLs in FIFO order.
    #[must_use]
    pub fn take_pending_urls_and_mark_ready(&self) -> Vec<String> {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.webview_ready = true;
        st.urls.drain(..).collect()
    }

    /// Resets readiness when `"main"` `WebView2` is destroyed to System Tray (`ADR-005`).
    pub fn mark_not_ready(&self) {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.webview_ready = false;
    }

    /// Stores the latest clipboard detection notice when `"main"` is closed (`C4-005`).
    pub fn store_pending_clipboard(&self, notice: ClipboardUrlDetectedDto) {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pending_clipboard = Some(notice);
    }

    /// Drains any pending clipboard detection notice stored while `"main"` was closed.
    #[must_use]
    pub fn take_pending_clipboard(&self) -> Option<ClipboardUrlDetectedDto> {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pending_clipboard.take()
    }
}

fn validate_open_url_scheme(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    CanonicalUrl::parse_download(trimmed, false)
        .ok()
        .map(|u| u.as_str().to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn helpers_validate_strictly_guard_picker_and_preserve_cold_boot_url_fifo() {
        let tid = TraceId::new();
        let dl_err = parse_download_id("bad-<secret>-uuid", tid).unwrap_err();
        assert_eq!(dl_err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(dl_err.trace_id(), tid);
        assert!(!dl_err.technical_detail().contains("<secret>"));

        let cat_err = parse_optional_category_id(Some("bad\0cat"), tid).unwrap_err();
        assert_eq!(cat_err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(cat_err.trace_id(), tid);

        let dir_err =
            validate_optional_save_dir(Some(r"\\evil\share".to_owned()), tid).unwrap_err();
        assert_eq!(dir_err.code(), ErrorCode::SecPolicyViolation);
        assert!(validate_optional_save_dir(Some("relative/dir".to_owned()), tid).is_err());
        assert!(validate_free_disk_dir(r"\\evil\share", tid).is_err());

        let gate = FolderPickerGate::new();
        let first = gate.try_acquire();
        assert!(first.is_some());
        assert!(gate.try_acquire().is_none());
        drop(first);
        assert!(gate.try_acquire().is_some());

        let buf = PendingOpenUrlBuffer::new();
        assert!(!buf.enqueue_url_if_valid("javascript:alert(1)"));
        assert!(!buf.enqueue_url_if_valid("file:///C:/Windows/win.ini"));
        assert!(buf.enqueue_url_if_valid("https://cdn.example/app.msi"));
        assert!(
            buf.route_or_buffer_open_url("https://cdn.example/patch.zip", false)
                .is_none()
        );
        let drained = buf.take_pending_urls_and_mark_ready();
        assert_eq!(
            drained,
            vec![
                "https://cdn.example/app.msi".to_owned(),
                "https://cdn.example/patch.zip".to_owned()
            ]
        );
        assert_eq!(
            buf.route_or_buffer_open_url("https://cdn.example/live.zip", true),
            Some("https://cdn.example/live.zip".to_owned())
        );
        buf.mark_not_ready();
        assert!(
            buf.route_or_buffer_open_url("https://cdn.example/reopen.zip", false)
                .is_none()
        );
        assert_eq!(
            buf.take_pending_urls_and_mark_ready(),
            vec!["https://cdn.example/reopen.zip".to_owned()]
        );
    }
}
