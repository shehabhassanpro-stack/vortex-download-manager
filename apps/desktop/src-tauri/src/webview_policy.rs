//! Strict `WebView2` origin/port navigation lock and hardened window construction (`C4-001`, `TH-33`).

use std::path::{Path, PathBuf};

use tauri::webview::{NewWindowResponse, WebviewWindowBuilder};
use tauri::window::{Effect, EffectsBuilder};
use tauri::{AppHandle, Manager, WebviewUrl};

/// Managed Tauri state holding the Owner-Only DACL-hardened `WebView2` profile directory (`C4-002`).
#[derive(Debug, Clone)]
pub struct WebViewDataDir(pub PathBuf);

/// Hardened Chromium/`WebView2` command-line flags suppressing autofill, password onboarding,
/// extensions, and `WebOOUI` telemetry (`C4-001`).
pub const WEBVIEW2_HARDENED_BROWSER_ARGS: &str = "--disable-features=AutofillServerCommunication,PasswordManagerOnboarding,msWebOOUI,msPdfOOUI --disable-extensions";

/// `WebView2` initialization script disabling default browser context menus on non-editable elements
/// and blocking browser accelerator keys (`F5`, `Ctrl+R`, `Ctrl+P`, `Ctrl+S`, `Ctrl+U`, `Alt+Left/Right`,
/// and `DevTools` shortcuts in release builds — `C4-001`).
const WEBVIEW2_INIT_SCRIPT_RELEASE: &str = r"(function(){
  const isEditable = (el) => !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
  window.addEventListener('contextmenu', (e) => { if (!isEditable(e.target)) { e.preventDefault(); } }, { capture: true });
  window.addEventListener('keydown', (e) => {
    const k = (e.key || '').toLowerCase();
    const ctrl = e.ctrlKey || e.metaKey;
    if (k === 'f5' || k === 'f12' || (ctrl && ['r', 'p', 's', 'u'].includes(k))
      || (ctrl && e.shiftKey && ['i', 'j', 'c'].includes(k))
      || (e.altKey && (k === 'arrowleft' || k === 'arrowright'))) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }, { capture: true });
})();";

const WEBVIEW2_INIT_SCRIPT_DEBUG: &str = r"(function(){
  const isEditable = (el) => !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
  window.addEventListener('contextmenu', (e) => { if (!isEditable(e.target)) { e.preventDefault(); } }, { capture: true });
  window.addEventListener('keydown', (e) => {
    const k = (e.key || '').toLowerCase();
    const ctrl = e.ctrlKey || e.metaKey;
    if (k === 'f5' || (ctrl && ['r', 'p', 's', 'u'].includes(k))
      || (e.altKey && (k === 'arrowleft' || k === 'arrowright'))) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }, { capture: true });
})();";

/// Hardening mode for `WebView2` browser features (`C4-001`, zero `struct_excessive_bools` waivers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureGate {
    /// Feature explicitly disabled for security hardening.
    Disabled,
    /// Feature enabled (used strictly for `DevTools` in debug builds).
    Enabled,
}

impl FeatureGate {
    /// Converts this gate to a boolean for Tauri builder APIs.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Declarative `WebView2` security policy applied uniformly to `"main"` and `"confirm"` windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebViewSecurityProfile {
    /// Disable general form autofill (`ICoreWebView2Settings4::IsGeneralAutofillEnabled = FALSE`).
    pub general_autofill: FeatureGate,
    /// Disable native Win32 drag-drop interception so `WebView2` cannot load dropped local files.
    pub native_drag_drop: FeatureGate,
    /// Enable `DevTools` strictly in debug builds (`Disabled` in release).
    pub devtools: FeatureGate,
    /// Disable browser zoom hotkeys (`Ctrl+/-/0`, pinch zoom).
    pub zoom_hotkeys: FeatureGate,
    /// Disable `WebView2` browser extensions.
    pub browser_extensions: FeatureGate,
    /// Deny all `window.open()` / `target="_blank"` popup navigations.
    pub new_windows: FeatureGate,
    /// Hardened Chromium browser arguments.
    pub browser_args: &'static str,
    /// Initialization script blocking default context menus & browser accelerators.
    pub init_script: &'static str,
}

/// Returns the active [`WebViewSecurityProfile`] for the given build mode (`debug_mode`).
#[must_use]
pub const fn webview_security_profile(debug_mode: bool) -> WebViewSecurityProfile {
    WebViewSecurityProfile {
        general_autofill: FeatureGate::Disabled,
        native_drag_drop: FeatureGate::Disabled,
        devtools: if debug_mode {
            FeatureGate::Enabled
        } else {
            FeatureGate::Disabled
        },
        zoom_hotkeys: FeatureGate::Disabled,
        browser_extensions: FeatureGate::Disabled,
        new_windows: FeatureGate::Disabled,
        browser_args: WEBVIEW2_HARDENED_BROWSER_ARGS,
        init_script: if debug_mode {
            WEBVIEW2_INIT_SCRIPT_DEBUG
        } else {
            WEBVIEW2_INIT_SCRIPT_RELEASE
        },
    }
}

/// Exact-origin, exact-port `WebView2` navigation allowlist (`C4-001` / `TH-33`):
/// accepts ONLY `about:blank`, `http://tauri.localhost` (`port() == None`, zero creds),
/// `tauri://localhost` (`port() == None`, zero creds), and in debug builds `http://localhost:5173`
/// or `http://127.0.0.1:5173`.
///
/// Rejects `https://tauri.localhost*`, any explicit port on `tauri.localhost`, `ipc.localhost`,
/// arbitrary `tauri://*` authorities, credentialed URLs, and all remote origins.
#[must_use]
pub fn is_allowed_webview_navigation(url: &tauri::Url) -> bool {
    if url.as_str() == "about:blank" {
        return true;
    }
    let host = url.host_str();
    let no_creds = url.username().is_empty() && url.password().is_none();
    let no_port = url.port().is_none();

    let allowed = match url.scheme() {
        "http" if host == Some("tauri.localhost") && no_port && no_creds => true,
        "tauri" if host == Some("localhost") && no_port && no_creds => true,
        #[cfg(debug_assertions)]
        "http"
            if matches!(host, Some("localhost" | "127.0.0.1"))
                && url.port() == Some(5173)
                && no_creds =>
        {
            true
        }
        _ => false,
    };

    if !allowed {
        tracing::warn!(
            scheme = url.scheme(),
            host = host.unwrap_or("<none>"),
            port = ?url.port(),
            "Blocked unauthorized WebView2 navigation (TH-33 / C4-001)"
        );
    }
    allowed
}

fn apply_hardening<'a>(
    mut builder: WebviewWindowBuilder<'a, tauri::Wry, AppHandle>,
    webview_data_dir: Option<&Path>,
) -> WebviewWindowBuilder<'a, tauri::Wry, AppHandle> {
    let profile = webview_security_profile(cfg!(debug_assertions));
    builder = builder
        .on_navigation(is_allowed_webview_navigation)
        .on_new_window(|url, _| {
            tracing::warn!(
                scheme = url.scheme(),
                host = url.host_str().unwrap_or("<none>"),
                "Blocked WebView2 popup/new-window request (C4-001)"
            );
            NewWindowResponse::Deny
        })
        .general_autofill_enabled(profile.general_autofill.is_enabled())
        .disable_drag_drop_handler()
        .devtools(profile.devtools.is_enabled())
        .zoom_hotkeys_enabled(profile.zoom_hotkeys.is_enabled())
        .browser_extensions_enabled(profile.browser_extensions.is_enabled())
        .initialization_script(profile.init_script);

    if let Some(dir) = webview_data_dir {
        builder = builder.data_directory(dir.to_path_buf());
    }
    #[cfg(windows)]
    {
        builder = builder.additional_browser_args(profile.browser_args);
    }
    builder
}

fn focus_existing_window(window: &tauri::WebviewWindow, label: &str) {
    if let Err(err) = window.show() {
        tracing::debug!(window = label, error = %err, "Failed showing existing WebView window");
    }
    if let Err(err) = window.unminimize() {
        tracing::debug!(window = label, error = %err, "Failed unminimizing existing WebView window");
    }
    if let Err(err) = window.set_focus() {
        tracing::debug!(window = label, error = %err, "Failed focusing existing WebView window");
    }
}

/// Opens or focuses the primary `"main"` workspace window with full `WebView2` hardening (`C4-001`).
pub fn open_or_focus_main_window(app_handle: &AppHandle) {
    if let Some(existing) = app_handle.get_webview_window("main") {
        focus_existing_window(&existing, "main");
        return;
    }

    let data_dir = app_handle
        .try_state::<WebViewDataDir>()
        .map(|s| s.0.clone());
    let effects = EffectsBuilder::new().effect(Effect::Mica).build();
    let builder =
        WebviewWindowBuilder::new(app_handle, "main", WebviewUrl::App("index.html".into()))
            .title("Vortex Download Manager")
            .inner_size(1200.0, 760.0)
            .min_inner_size(880.0, 560.0)
            .center()
            .effects(effects);

    match apply_hardening(builder, data_dir.as_deref()).build() {
        Ok(win) => {
            if let Err(err) = win.set_focus() {
                tracing::debug!(window = "main", error = %err, "Failed focusing new main window");
            }
        }
        Err(err) => {
            tracing::warn!(window = "main", error = %err, "Failed creating main WebView window");
        }
    }
}

/// Opens a compact centered Mica Smart Confirmation popup (`580x520`) with localized title when
/// Vortex is idling in the System Tray, or focuses `"main"` if already open (`P1.5-T04`, `C4-005`).
pub fn open_or_focus_confirm_window(app_handle: &AppHandle, confirm_title: &str) {
    if let Some(main_win) = app_handle.get_webview_window("main") {
        focus_existing_window(&main_win, "main");
        return;
    }

    if let Some(existing) = app_handle.get_webview_window("confirm") {
        if let Err(err) = existing.set_title(confirm_title) {
            tracing::debug!(window = "confirm", error = %err, "Failed updating confirm window title");
        }
        focus_existing_window(&existing, "confirm");
        return;
    }

    let data_dir = app_handle
        .try_state::<WebViewDataDir>()
        .map(|s| s.0.clone());
    let effects = EffectsBuilder::new().effect(Effect::Mica).build();
    let builder = WebviewWindowBuilder::new(
        app_handle,
        "confirm",
        WebviewUrl::App("index.html?mode=confirm".into()),
    )
    .title(confirm_title)
    .inner_size(580.0, 520.0)
    .min_inner_size(480.0, 420.0)
    .center()
    .effects(effects);

    match apply_hardening(builder, data_dir.as_deref()).build() {
        Ok(win) => {
            if let Err(err) = win.set_focus() {
                tracing::debug!(window = "confirm", error = %err, "Failed focusing new confirm window");
            }
        }
        Err(err) => {
            tracing::warn!(window = "confirm", error = %err, "Failed creating confirm WebView window");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn webview_navigation_guard_blocks_https_custom_ports_ipc_host_and_arbitrary_tauri_authority() {
        let blocked = [
            "https://tauri.localhost/",
            "https://tauri.localhost:8443/",
            "http://tauri.localhost:8080/",
            "http://ipc.localhost/",
            "https://ipc.localhost:8443/",
            "tauri://evil.example/",
            "tauri://localhost:9000/",
            "https://localhost:5173/",
            "http://user:pass@tauri.localhost/",
            "https://evil.example/phish.html",
            "file:///C:/Windows/System32/cmd.exe",
            "javascript:alert(1)",
        ];
        for raw in blocked {
            let url = tauri::Url::parse(raw).unwrap();
            assert!(
                !is_allowed_webview_navigation(&url),
                "expected WebView2 navigation guard to block `{raw}` (C4-001)"
            );
        }

        let allowed = [
            "about:blank",
            "http://tauri.localhost/index.html?mode=confirm",
            "tauri://localhost/index.html",
        ];
        for raw in allowed {
            let url = tauri::Url::parse(raw).unwrap();
            assert!(
                is_allowed_webview_navigation(&url),
                "expected WebView2 navigation guard to allow `{raw}` (C4-001)"
            );
        }

        #[cfg(debug_assertions)]
        for dev_raw in ["http://localhost:5173/", "http://127.0.0.1:5173/index.html"] {
            let url = tauri::Url::parse(dev_raw).unwrap();
            assert!(is_allowed_webview_navigation(&url));
        }

        let release = webview_security_profile(false);
        assert_eq!(release.general_autofill, FeatureGate::Disabled);
        assert_eq!(release.native_drag_drop, FeatureGate::Disabled);
        assert_eq!(release.devtools, FeatureGate::Disabled);
        assert_eq!(release.zoom_hotkeys, FeatureGate::Disabled);
        assert_eq!(release.browser_extensions, FeatureGate::Disabled);
        assert_eq!(release.new_windows, FeatureGate::Disabled);
        assert!(release.browser_args.contains("PasswordManagerOnboarding"));
        assert!(release.init_script.contains("contextmenu"));
        assert!(release.init_script.contains("f12"));
    }
}
