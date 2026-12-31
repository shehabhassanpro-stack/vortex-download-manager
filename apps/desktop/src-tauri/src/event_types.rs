//! Typed `tauri-specta` desktop events and bilingual (`en` / `ar`) native OS chrome (`C4-005`).

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tauri_specta::Event as SpectaEvent;
use vortex_application::{
    AppConfig, ClipboardUrlDetectedDto, MediaDetectedNoticeDto, PostActionCountdownDto,
    ProgressSnapshotDto,
};
use vortex_error::SafeJsUint;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;

/// Target window for scoped `emit_to` delivery (`C4-005`: zero broad `.emit()` leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTargetWindow {
    /// Primary desktop workspace window (`"main"`).
    Main,
    /// Compact Tray confirmation popup (`"confirm"`).
    Confirm,
}

impl EventTargetWindow {
    /// Canonical Tauri window label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Confirm => "confirm",
        }
    }
}

/// Payload emitted when the staged browser-capture confirmation queue changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct StagedChangedEventPayload {
    /// Current pending browser-captured staged count.
    pub pending_count: u32,
    /// Most recently staged `DownloadId` UUID, if any.
    pub latest_staged_id: Option<String>,
    /// `true` when rapid multi-handoff burst storm (`TH-20`) was detected.
    pub burst_detected: bool,
}

/// Typed `<= 10 Hz` active transfer progress batch event (`vortex://progress-batch`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct ProgressBatchEvent(pub Vec<ProgressSnapshotDto>);

/// Typed domain state transition event (`vortex://domain-event`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
pub struct DomainChangedEvent {
    /// Hyphenated `DownloadId`.
    pub download_id: String,
    /// Canonical transition slug.
    pub state_slug: String,
}

/// Typed staged-confirmation queue change event (`vortex://staged-changed`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct StagedChangedEvent(pub StagedChangedEventPayload);

/// Typed single-instance URL open event (`vortex://open-url`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct OpenUrlEvent {
    /// Validated `http://` or `https://` URL to prefill in the Add Download dialog.
    pub url: String,
}

/// Typed 30-second post-completion countdown tick (`vortex://post-action-countdown`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct PostActionCountdownEvent(pub PostActionCountdownDto);

/// Typed post-completion countdown cancellation (`vortex://post-action-cancelled`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
pub struct PostActionCancelledEvent {
    /// Queue whose post-action countdown was cancelled.
    pub queue_id: String,
}

/// Typed OS metered-network transition (`vortex://metered-network-changed`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct MeteredNetworkChangedEvent {
    /// `true` when the active network is metered.
    pub metered: bool,
}

/// Typed clipboard URL detection notice (`vortex://clipboard-url-detected`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct ClipboardUrlDetectedEvent(pub ClipboardUrlDetectedDto);

/// Typed lag-recovery resync signal emitted after `DualPlaneEventBus` lag (`C4-003`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct StateResyncRequiredEvent {
    /// Count of skipped discrete lifecycle events.
    pub skipped: u32,
}

/// Typed low-disk-space alert (`vortex://low-disk-space`, sanitized path — zero `%USERPROFILE%`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
pub struct LowDiskSpaceEvent {
    /// Sanitized volume/directory path (`<USERPROFILE>` scrubbed).
    pub volume: String,
    /// Remaining free bytes.
    pub free_bytes: SafeJsUint,
    /// Configured minimum reserve bytes.
    pub required_bytes: SafeJsUint,
}

/// Typed internet connectivity transition (`vortex://connectivity-changed`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct ConnectivityChangedEvent {
    /// `true` when OS connectivity is online.
    pub online: bool,
}

/// Typed live configuration hot-reload event (`vortex://config-changed`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct ConfigChangedEvent(pub AppConfig);

/// Typed passive media detection notice (`vortex://media-detected`, URLs scrubbed of secrets).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
pub struct MediaDetectedEvent(pub MediaDetectedNoticeDto);

/// Unified typed desktop event dispatched strictly via window-targeted `emit_to` (`C4-005`).
#[derive(Debug, Clone)]
pub enum DesktopTypedEvent {
    /// Active transfer progress batch.
    ProgressBatch(ProgressBatchEvent),
    /// Domain state transition.
    DomainChanged(DomainChangedEvent),
    /// Staged browser capture queue update.
    StagedChanged(StagedChangedEvent),
    /// Single-instance CLI/IPC URL open.
    OpenUrl(OpenUrlEvent),
    /// 30-second post-completion countdown tick.
    PostActionCountdown(PostActionCountdownEvent),
    /// Post-completion countdown cancelled.
    PostActionCancelled(PostActionCancelledEvent),
    /// Metered network transition.
    MeteredNetworkChanged(MeteredNetworkChangedEvent),
    /// Clipboard URL detected notice.
    ClipboardUrlDetected(ClipboardUrlDetectedEvent),
    /// Lag-recovery resync signal (`C4-003`).
    StateResyncRequired(StateResyncRequiredEvent),
    /// Low disk space alert.
    LowDiskSpace(LowDiskSpaceEvent),
    /// Internet connectivity transition.
    ConnectivityChanged(ConnectivityChangedEvent),
    /// Live configuration update.
    ConfigChanged(ConfigChangedEvent),
    /// Passive media stream detection.
    MediaDetected(MediaDetectedEvent),
}

impl DesktopTypedEvent {
    /// Canonical `vortex://...` channel name paired with this typed event.
    #[must_use]
    pub const fn channel_name(&self) -> &'static str {
        match self {
            Self::ProgressBatch(_) => "vortex://progress-batch",
            Self::DomainChanged(_) => "vortex://domain-event",
            Self::StagedChanged(_) => "vortex://staged-changed",
            Self::OpenUrl(_) => "vortex://open-url",
            Self::PostActionCountdown(_) => "vortex://post-action-countdown",
            Self::PostActionCancelled(_) => "vortex://post-action-cancelled",
            Self::MeteredNetworkChanged(_) => "vortex://metered-network-changed",
            Self::ClipboardUrlDetected(_) => "vortex://clipboard-url-detected",
            Self::StateResyncRequired(_) => "vortex://state-resync-required",
            Self::LowDiskSpace(_) => "vortex://low-disk-space",
            Self::ConnectivityChanged(_) => "vortex://connectivity-changed",
            Self::ConfigChanged(_) => "vortex://config-changed",
            Self::MediaDetected(_) => "vortex://media-detected",
        }
    }

    /// JSON payload matching the `vortex://...` channel contract (unit test verification).
    #[cfg(test)]
    #[must_use]
    pub fn legacy_json_payload(&self) -> serde_json::Value {
        match self {
            Self::ProgressBatch(ev) => serde_json::to_value(&ev.0),
            Self::DomainChanged(ev) => Ok(serde_json::json!(ev.download_id)),
            Self::StagedChanged(ev) => serde_json::to_value(&ev.0),
            Self::OpenUrl(ev) => Ok(serde_json::json!(ev.url)),
            Self::PostActionCountdown(ev) => serde_json::to_value(&ev.0),
            Self::PostActionCancelled(ev) => Ok(serde_json::json!(ev.queue_id)),
            Self::MeteredNetworkChanged(ev) => Ok(serde_json::json!(ev.metered)),
            Self::ClipboardUrlDetected(ev) => serde_json::to_value(&ev.0),
            Self::StateResyncRequired(ev) => Ok(serde_json::json!(ev.skipped)),
            Self::LowDiskSpace(ev) => serde_json::to_value(ev),
            Self::ConnectivityChanged(ev) => Ok(serde_json::json!(ev.online)),
            Self::ConfigChanged(ev) => serde_json::to_value(&ev.0),
            Self::MediaDetected(ev) => serde_json::to_value(&ev.0),
        }
        .unwrap_or(serde_json::Value::Null)
    }

    /// Emits both the typed `tauri-specta` event and canonical `vortex://` event strictly via `emit_to`.
    pub fn emit_to_tauri(&self, app: &AppHandle, target: EventTargetWindow) {
        let label = target.as_label();
        let channel = self.channel_name();
        let (typed_res, legacy_res) = match self {
            Self::ProgressBatch(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0)),
            Self::DomainChanged(ev) => (
                ev.emit_to(app, label),
                app.emit_to(label, channel, &ev.download_id),
            ),
            Self::StagedChanged(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0)),
            Self::OpenUrl(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, &ev.url)),
            Self::PostActionCountdown(ev) => {
                (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0))
            }
            Self::PostActionCancelled(ev) => (
                ev.emit_to(app, label),
                app.emit_to(label, channel, &ev.queue_id),
            ),
            Self::MeteredNetworkChanged(ev) => (
                ev.emit_to(app, label),
                app.emit_to(label, channel, ev.metered),
            ),
            Self::ClipboardUrlDetected(ev) => {
                (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0))
            }
            Self::StateResyncRequired(ev) => (
                ev.emit_to(app, label),
                app.emit_to(label, channel, ev.skipped),
            ),
            Self::LowDiskSpace(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, ev)),
            Self::ConnectivityChanged(ev) => (
                ev.emit_to(app, label),
                app.emit_to(label, channel, ev.online),
            ),
            Self::ConfigChanged(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0)),
            Self::MediaDetected(ev) => (ev.emit_to(app, label), app.emit_to(label, channel, &ev.0)),
        };
        if let Err(err) = typed_res {
            tracing::debug!(window = label, channel, error = %err, "Typed Tauri event emit failed");
        }
        if let Err(err) = legacy_res {
            tracing::debug!(window = label, channel, error = %err, "Legacy Tauri event emit failed");
        }
    }
}

/// Localized native OS chrome strings (`en` LTR default + `ar` RTL — `C4-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeChromeStrings {
    /// Tray menu "Open Vortex".
    pub tray_open: &'static str,
    /// Tray menu "Pause All".
    pub tray_pause_all: &'static str,
    /// Tray menu "Exit Safely".
    pub tray_quit: &'static str,
    /// Idle System Tray tooltip.
    pub tray_idle_tooltip: &'static str,
    /// Compact Smart Confirmation window title.
    pub confirm_window_title: &'static str,
    /// Native Toast title when a download completes.
    pub toast_completed_title: &'static str,
    /// Fallback file label if filename lookup is unavailable (never raw UUID!).
    pub toast_completed_fallback_name: &'static str,
}

/// Returns localized English (`"en"`, default) or Arabic (`"ar"`) native chrome labels (`C4-005`).
#[must_use]
pub fn native_chrome_strings(lang: &str) -> NativeChromeStrings {
    if lang.trim().eq_ignore_ascii_case("ar") {
        NativeChromeStrings {
            tray_open: "فتح Vortex",
            tray_pause_all: "إيقاف الكل مؤقتاً",
            tray_quit: "خروج آمن",
            tray_idle_tooltip: "مدير التحميلات Vortex",
            confirm_window_title: "Vortex — تأكيد التحميل",
            toast_completed_title: "Vortex — اكتمل التحميل",
            toast_completed_fallback_name: "الملف المحمّل",
        }
    } else {
        NativeChromeStrings {
            tray_open: "Open Vortex",
            tray_pause_all: "Pause All",
            tray_quit: "Exit Safely",
            tray_idle_tooltip: "Vortex Download Manager",
            confirm_window_title: "Vortex — Confirm Download",
            toast_completed_title: "Vortex — Download Completed",
            toast_completed_fallback_name: "Downloaded file",
        }
    }
}

/// Formats the System Tray live tooltip honestly in binary **`MiB/s`** (`UX-M09` / `C4-005`).
#[must_use]
pub fn format_tray_tooltip(lang: &str, active: usize, total_bps: f64) -> String {
    let chrome = native_chrome_strings(lang);
    if active == 0 {
        return chrome.tray_idle_tooltip.to_owned();
    }
    let finite_bps = if total_bps.is_finite() && total_bps > 0.0 {
        total_bps
    } else {
        0.0
    };
    let mib_s = finite_bps / BYTES_PER_MIB;
    if lang.trim().eq_ignore_ascii_case("ar") {
        format!("Vortex — {active} نشط · {mib_s:.2} MiB/s")
    } else {
        format!("Vortex — {active} active · {mib_s:.2} MiB/s")
    }
}

/// Formats a localized completion Toast body displaying the sanitized filename (NEVER raw UUID!).
#[must_use]
pub fn format_completion_toast_body(lang: &str, sanitized_file_name: Option<&str>) -> String {
    let chrome = native_chrome_strings(lang);
    let display_name = sanitized_file_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(chrome.toast_completed_fallback_name);
    if lang.trim().eq_ignore_ascii_case("ar") {
        format!("اكتمل تحميل الملف بنجاح: {display_name}")
    } else {
        format!("Completed cleanly: {display_name}")
    }
}
