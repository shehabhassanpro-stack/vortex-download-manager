import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { defineContentScript } from "wxt/utils/define-content-script";
import { scanLinksInScope, type BatchScanScope } from "../lib/batch-grabber";
import { DEFAULT_CAPTURE_RULES } from "../lib/capture-engine";
import { VideoPillController, type PillStateReply } from "../lib/video-pill";

interface SettingsChangedPush {
  readonly kind: "vortex.settingsChanged";
  readonly captureRules?: CaptureRules;
  readonly language?: UiLanguage;
}

interface ScanLinksRequest {
  readonly kind: "vortex.scanLinks";
  readonly scope?: BatchScanScope;
  readonly extensions?: readonly string[];
  readonly excludedHosts?: readonly string[];
}

/**
 * Trusted-event content script (`P1-T27` / `P2-T09` / `P2-T10` / `TH-05` / `TH-13`).
 *
 * Responsibilities:
 * 1. Tracks trusted `Alt+Click` bypass (`!event.isTrusted` ignored).
 * 2. Reports SPA route transitions (`yt-navigate-finish`, `popstate`, `hashchange`, Navigation API)
 *    to the MV3 background service worker and resets inspected Floating Video Pill state cleanly.
 * 3. Manages the Closed Shadow DOM Floating Video Pill (`P2-T10`) with zero external asset URLs,
 *    strict `event.isTrusted` action guards, `2.5s` idle auto-hide, fullscreen/PiP hide, and
 *    live bilingual `en` (LTR) / `ar` (RTL) sync on `settings.changed`.
 */
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  runAt: "document_start",
  main() {
    window.addEventListener(
      "mousedown",
      (event: MouseEvent) => {
        if (event.isTrusted && event.altKey) {
          void chrome.runtime.sendMessage({ kind: "vortex.altKey" }).catch(() => {
            // Extension context reloaded
          });
        }
      },
      { capture: true, passive: true },
    );

    const pill = new VideoPillController();
    let currentRules: CaptureRules = DEFAULT_CAPTURE_RULES;

    const startPillWhenReady = (): void => {
      if (document.documentElement !== null) {
        pill.start();
      }
      if (document.readyState === "loading") {
        document.addEventListener(
          "DOMContentLoaded",
          () => {
            pill.start();
            pill.rescanVideos();
          },
          { once: true, passive: true },
        );
      }
    };
    startPillWhenReady();

    // Hydrate current `CaptureRules` (including `excludedHosts`) & UI locale (`en` / `ar`)
    void chrome.runtime
      .sendMessage({ kind: "vortex.pillGetState" })
      .then((resp: unknown) => {
        if (typeof resp === "object" && resp !== null && "ok" in resp) {
          const state = resp as PillStateReply;
          if (state.ok && state.rules !== undefined) {
            currentRules = state.rules;
            pill.applySettings(state.rules, state.language);
          }
        }
      })
      .catch(() => {
        // Extension service worker temporarily waking or reloaded
      });

    // Live bilingual sync + on-demand Aho-Corasick batch link scan from background (`TH-33` verified)
    if (typeof chrome.runtime?.onMessage?.addListener === "function") {
      chrome.runtime.onMessage.addListener((rawMsg: unknown, sender, sendResponse) => {
        if (sender.id !== chrome.runtime.id) {
          return false;
        }
        if (typeof rawMsg !== "object" || rawMsg === null || !("kind" in rawMsg)) {
          return false;
        }
        const msg = rawMsg as SettingsChangedPush | ScanLinksRequest;
        if (msg.kind === "vortex.settingsChanged" && msg.captureRules !== undefined) {
          currentRules = msg.captureRules;
          pill.applySettings(msg.captureRules, msg.language);
          return false;
        }
        if (msg.kind === "vortex.scanLinks") {
          const scope: BatchScanScope = msg.scope === "selection" ? "selection" : "page";
          const extensions = Array.isArray(msg.extensions)
            ? msg.extensions
            : currentRules.extensions;
          const excludedHosts = Array.isArray(msg.excludedHosts)
            ? msg.excludedHosts
            : currentRules.excludedHosts;
          const links = scanLinksInScope(document, scope, extensions, {
            excludedHosts,
            win: window,
          });
          sendResponse({ ok: true, links, pageUrl: window.location.href });
          return false;
        }
        return false;
      });
    }

    let lastUrl = window.location.href;
    let lastTitle = document.title;

    const notifyNavigation = (force = false): void => {
      const currentUrl = window.location.href;
      const currentTitle = document.title;
      if (!force && currentUrl === lastUrl && currentTitle === lastTitle) {
        return;
      }
      const urlChanged = currentUrl !== lastUrl;
      lastUrl = currentUrl;
      lastTitle = currentTitle;
      if (urlChanged || force) {
        pill.handleUrlChange(currentUrl);
      }
      void chrome.runtime
        .sendMessage({
          kind: "vortex.spaNavigate",
          url: currentUrl,
          title: currentTitle,
        })
        .catch(() => {
          // Extension context reloaded
        });
    };

    window.addEventListener("popstate", () => notifyNavigation(), { passive: true });
    window.addEventListener("hashchange", () => notifyNavigation(), { passive: true });
    window.addEventListener("yt-navigate-finish", () => notifyNavigation(true), { passive: true });
    window.addEventListener("yt-page-data-updated", () => notifyNavigation(), { passive: true });

    const navApi = (
      window as unknown as {
        readonly navigation?: {
          addEventListener?: (type: string, listener: () => void) => void;
        };
      }
    ).navigation;
    navApi?.addEventListener?.("navigatesuccess", () => notifyNavigation());
  },
});
