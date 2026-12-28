//! OS platform integration, Link-Refresh broadcast payload, and application [`EventBus`] ports (`C1-071`, `C1-074`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::broadcast;
use vortex_domain::{DomainEventEnvelope, DownloadId, PostCompleteAction, QueueId};
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::AppResult;
use crate::config::AppConfig;
use crate::dto::{BrowserIntegrationStatusDto, ClipboardUrlDetectedDto, ProgressSnapshotDto};

/// RAII token keeping `ES_CONTINUOUS | ES_SYSTEM_REQUIRED` active until dropped (`§24.3`).
pub trait SleepInhibitorGuard: Send + Sync {}

/// RAII token binding an external child process PID to a kernel kill-on-close Job Object (`C3-033`).
pub trait ChildJobGuard: Send + Sync {}

/// Outcome of a single offloaded OS clipboard poll (`C1-091` / `ADR-019`).
pub enum ClipboardPollOutcome {
    /// OS clipboard sequence counter matches `last_seq`; clipboard was NOT opened.
    Unchanged,
    /// Another process transiently held the clipboard lock (`ERROR_ACCESS_DENIED`);
    /// caller MUST NOT commit `current_seq` yet so the next tick retries cleanly.
    TransientLockBusy {
        /// Observed sequence number at the time of transient lock contention.
        current_seq: u32,
    },
    /// Clipboard was read (or skipped by ADR-019 privacy exclusion / non-text content);
    /// caller may now safely commit `seq`.
    Read {
        /// Sequence number corresponding to the completed read.
        seq: u32,
        /// Unprotected UTF-16 text wrapped in [`SecretString`], or `None` if empty/excluded/non-text.
        text: Option<SecretString>,
    },
}

impl std::fmt::Debug for ClipboardPollOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unchanged => f.write_str("ClipboardPollOutcome::Unchanged"),
            Self::TransientLockBusy { current_seq } => f
                .debug_struct("ClipboardPollOutcome::TransientLockBusy")
                .field("current_seq", current_seq)
                .finish(),
            Self::Read { seq, text } => f
                .debug_struct("ClipboardPollOutcome::Read")
                .field("seq", seq)
                .field("has_text", &text.is_some())
                .finish(),
        }
    }
}

/// OS-specific integration port (`vortex-platform` — `P1-T13`, `P1-T22`, `C1-071`).
///
/// Zero silent no-op defaults: every OS security/power/clipboard method MUST be implemented explicitly.
#[async_trait]
pub trait PlatformIntegration: Send + Sync {
    /// Resolves the current OS user security identifier (`Owner SID` on Windows) for Named Pipe & Mutex naming.
    ///
    /// # Errors
    /// Returns an error if the OS process token cannot be queried.
    fn current_user_sid(&self, trace_id: TraceId) -> AppResult<String>;

    /// Prevents system idle sleep while active downloads are transferring.
    ///
    /// # Errors
    /// Returns an error if the OS power state call fails.
    fn acquire_sleep_inhibitor(&self, trace_id: TraceId)
    -> AppResult<Box<dyn SleepInhibitorGuard>>;

    /// Writes Windows Mark-of-the-Web (`:Zone.Identifier`) and triggers `IAttachmentExecute` AV scan (`TH-07`).
    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Registers `com.vortex.bridge` Native Messaging manifests in `HKCU` for Brave, Chrome, and Edge (`no Admin`).
    ///
    /// # Errors
    /// Returns an error if writing manifest files or `HKCU` registry keys fails.
    fn register_native_hosts(
        &self,
        bridge_exe: &Path,
        allowed_extension_ids: &[String],
        trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>>;

    /// Audits Native Messaging manifest status across Brave, Chrome, and Edge.
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto>;

    /// Checks whether general internet connectivity is currently available.
    fn is_internet_available(&self) -> bool;

    /// Returns `true` when the active OS network connection is metered/cellular (`SADD §8.10` / `P2-T13`).
    fn is_metered_connection(&self) -> bool;

    /// Requests OS system sleep (`SetSuspendState(false, false, false)` on Windows — `P2-T13`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if OS sleep invocation fails or is denied.
    fn request_system_sleep(&self, trace_id: TraceId) -> AppResult<()>;

    /// Requests graceful OS system shutdown (`InitiateSystemShutdownExW` with `SE_SHUTDOWN_NAME` check — `P2-T13`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if unprivileged or OS shutdown fails (never panics).
    fn request_system_shutdown(&self, trace_id: TraceId) -> AppResult<()>;

    /// Requests graceful exit of Vortex after a completed queue run (`PostCompleteAction::ExitVortex`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if exit orchestration fails.
    fn request_app_exit(&self, trace_id: TraceId) -> AppResult<()>;

    /// Queries free bytes available on the volume hosting `target_dir` (`GetDiskFreeSpaceExW` on Windows).
    fn free_disk_bytes(&self, target_dir: &Path, trace_id: TraceId) -> Option<u64>;

    /// Opens the native OS folder picker dialog (`IFileOpenDialog` / `FOS_PICKFOLDERS` on Windows — `P1.5-T05`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the OS shell dialog fails unexpectedly.
    fn pick_folder(
        &self,
        initial_dir: Option<&Path>,
        trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>>;

    /// Reveals `path` inside the native OS file manager (`SHOpenFolderAndSelectItems` on Windows — `P1.5-T05`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the file does not exist or Explorer cannot be launched.
    fn reveal_in_file_manager(&self, path: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Opens a completed file using the OS shell (`ShellExecuteW` respecting `MotW` `SmartScreen` — `TH-07` / `TH-23`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the file does not exist or launching fails.
    fn open_file_safely(&self, path: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Opens a validated `http://` or `https://` URL in the user's default browser (`VTX-RES-006` / `UX-M01`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `url` is not a valid `http`/`https` URL or launching fails.
    fn open_url_in_browser(&self, url: &str, trace_id: TraceId) -> AppResult<()>;

    /// Hardens `dir` with a restrictive current-user-only NTFS DACL (`Owner SID` + `SYSTEM` — `TH-31`).
    ///
    /// # Errors
    /// Returns [`AppResult`] if applying the directory ACL fails unexpectedly.
    fn enforce_owner_only_dir_acl(&self, dir: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Verifies an already-open `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`) file handle is a
    /// regular non-reparse file canonically anchored inside `anchor_dir` (`TH-29` / `C3-028`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if the handle is a directory, reparse point,
    /// symlink, or resolves outside `anchor_dir`.
    fn verify_open_file_handle(
        &self,
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf>;

    /// Assigns child process `pid` to a dedicated RAII kill-on-close Job Object (`C3-033`).
    ///
    /// Dropping the returned guard immediately terminates the child process and all its
    /// descendants (such as unpacked `PyInstaller` workers) via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if the Job Object cannot be created or assigned.
    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>>;

    /// Returns the monotonic OS clipboard change sequence counter (`GetClipboardSequenceNumber` on Windows — `P2-T15`).
    fn clipboard_sequence_number(&self) -> u32;

    /// Reads bounded UTF-16 clipboard text into a zeroized [`SecretString`] ONLY after passing
    /// password-manager privacy exclusion checks (`ADR-019`, `P2-T15`).
    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString>;

    /// Polls the OS clipboard only if its sequence number differs from `last_seq`, distinguishing
    /// transient `OpenClipboard` lock contention ([`ClipboardPollOutcome::TransientLockBusy`])
    /// from an authoritative read or ADR-019 exclusion ([`ClipboardPollOutcome::Read`]) (`C1-091`).
    fn poll_clipboard_if_changed(
        &self,
        last_seq: Option<u32>,
        max_utf16_units: usize,
    ) -> ClipboardPollOutcome {
        let seq = self.clipboard_sequence_number();
        if last_seq == Some(seq) {
            return ClipboardPollOutcome::Unchanged;
        }
        let text = self.read_clipboard_unprotected_text(max_utf16_units);
        ClipboardPollOutcome::Read { seq, text }
    }
}

/// Server-to-extension broadcast payload arming Link-Refresh capture mode (`SADD §8.7` / `P2-T14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRefreshBeginPayload {
    /// Target expired/paused download ID.
    pub download_id: DownloadId,
    /// `TH-03`-validated `http(s)://` referrer URL (empty if absent or rejected).
    pub referrer_url: String,
    /// Expected sanitized filename for browser candidate matching.
    pub expected_name: String,
    /// Expected MIME type (empty if unknown).
    pub expected_mime: String,
    /// Expected total byte size, if known.
    pub expected_size_bytes: Option<u64>,
    /// End-to-end distributed correlation `TraceId`.
    pub trace_id: TraceId,
}

/// Broadcast application events consumed by UI Projection, Persistence, Tray, and IPC push (`§10.1`).
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// Domain aggregate transition event.
    Domain(DomainEventEnvelope),
    /// Throttled (`<= 10Hz`) batch of active download progress snapshots.
    ProgressBatch(Vec<ProgressSnapshotDto>),
    /// Live configuration hot-reload notification.
    ConfigChanged(Arc<AppConfig>),
    /// Live disk monitor warning (`< 256 MiB` free).
    LowDiskSpace {
        /// Target folder path.
        target_dir: PathBuf,
        /// Remaining free bytes.
        free_bytes: u64,
    },
    /// Internet connectivity state transition.
    ConnectivityChanged {
        /// `true` when back online.
        online: bool,
    },
    /// Single-instance secondary launch requested focusing UI (and optionally adding `open_url`).
    BringToFront {
        /// Optional URL passed on command line.
        open_url: Option<String>,
    },
    /// Pending staged confirmation queue changed (UI pulls `cmd_list_staged_downloads` — zero cold-boot race!).
    StagedDownloadsChanged {
        /// Current count of pending staged items awaiting user confirmation.
        pending_count: usize,
        /// Most recently staged `DownloadId`, if any.
        latest_staged_id: Option<String>,
        /// `true` when multiple rapid handoffs arrived within `4s` (`Ad-Burst Storm` — `TH-20`).
        burst_detected: bool,
    },
    /// Passive browser-detected media stream or video page notification (`P2-T09`).
    MediaDetected(crate::media_port::MediaDetectedNoticeDto),
    /// Cancellable 30-second countdown tick before executing a queue's post-completion action (`SADD §8.10` / `P2-T13`).
    PostActionCountdown {
        /// Queue whose completed run triggered the post-action.
        queue_id: QueueId,
        /// Safe post-completion action pending execution.
        action: PostCompleteAction,
        /// Seconds remaining before execution (`0..=30`; `0` indicates countdown elapsed and executing).
        seconds_remaining: u32,
    },
    /// Emitted immediately when a pending 30-second post-action countdown is cancelled (`P2-T13`).
    PostActionCancelled {
        /// Queue whose post-action countdown was cancelled.
        queue_id: QueueId,
    },
    /// Metered-network state transition (`P2-T13`).
    MeteredNetworkChanged {
        /// `true` when the active network connection is metered.
        metered: bool,
    },
    /// Server-to-extension push arming Link-Refresh capture mode (`SADD §8.7` / `P2-T14`).
    LinkRefreshRequested(LinkRefreshBeginPayload),
    /// Calm clipboard URL detection notice (`ADR-019` / `P2-T15`, `auto_start` always `false`).
    ClipboardUrlDetected(ClipboardUrlDetectedDto),
}

/// Non-blocking publish/subscribe event bus port.
pub trait EventBus: Send + Sync {
    /// Publishes an [`AppEvent`] to all active subscribers.
    fn publish(&self, event: AppEvent);

    /// Subscribes a new broadcast receiver.
    fn subscribe(&self) -> broadcast::Receiver<AppEvent>;
}
