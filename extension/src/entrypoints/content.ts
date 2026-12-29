import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { defineContentScript } from "wxt/utils/define-content-script";
import { scanLinksInScope, type BatchScanScope } from "../lib/batch-grabber";
import { isYouTubeHostname } from "../lib/sender-guard";
import { VideoPillController } from "../lib/video-pill";

const SPA_NAV_THROTTLE_MS = 250;
const BASE_SCOPED_RULES: CaptureRules = {
  enabled: true,
  minFileSizeBytes: 1_048_576,
  extensions: [],
  mimeTypes: [],
  excludedHosts: ["localhost", "127.0.0.1", "[::1]"],
  captureInIncognito: false,
};

interface SettingsChangedPush {
  readonly kind: "vortex.settingsChanged";
  readonly enabled?: boolean;
  readonly siteExcluded?: boolean;
  readonly tabExcluded?: boolean;
  readonly captureRules?: CaptureRules;
  readonly language?: UiLanguage;
}

interface PillScopedStateReply {
  readonly ok: boolean;
  readonly enabled?: boolean;
  readonly siteExcluded?: boolean;
  readonly tabExcluded?: boolean;
  readonly rules?: CaptureRules;
  readonly language?: UiLanguage;
}

interface ScanLinksRequest {
  readonly kind: "vortex.scanLinks";
  readonly scope?: BatchScanScope;
  readonly extensions?: readonly string[];
  readonly excludedHosts?: readonly string[];
}

function buildTabScopedRules(
  enabled: boolean,
  siteExcluded: boolean,
  pageUrl: string,
): CaptureRules {
  let host: string;
  try {
    host = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    host = "";
  }
  return {
    ...BASE_SCOPED_RULES,
    enabled,
    excludedHosts: siteExcluded && host.length > 0 ? [host] : [],
  };
}

/**
 * Trusted-event content script (`P1-T27` / `P2-T09` / `P2-T10` / `C4-040` / `C4-046` / `TH-05` / `TH-13`).
 *
 * Responsibilities:
 * 1. Tracks trusted `Alt+Click` and `Alt+Enter` bypass (`!event.isTrusted` ignored).
 * 2. Reports throttled (`>= 250ms`), YouTube-host-gated SPA route transitions to the MV3 SW.
 * 3. Consumes strictly tab-scoped `{ enabled, siteExcluded }` settings (zero global `excludedHosts`).
 * 4. Manages the Closed Shadow DOM Floating Video Pill & on-demand Aho-Corasick link scan.
 */
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_start",
  main() {
    const sendAltBypass = (): void => {
      void chrome.runtime.sendMessage({ kind: "vortex.altKey" }).catch(() => {
        // Extension context reloaded
      });
    };

    window.addEventListener(
      "mousedown",
      (event: MouseEvent) => {
        if (event.isTrusted && event.altKey) {
          sendAltBypass();
        }
      },
      { capture: true, passive: true },
    );

    window.addEventListener(
      "keydown",
      (event: KeyboardEvent) => {
        if (event.isTrusted && event.altKey && event.key === "Enter") {
          sendAltBypass();
        }
      },
      { capture: true, passive: true },
    );

    const pill = new VideoPillController();
    let currentRules: CaptureRules = BASE_SCOPED_RULES;

    const applyScopedOrFullSettings = (msg: {
      readonly enabled?: boolean;
      readonly siteExcluded?: boolean;
      readonly tabExcluded?: boolean;
      readonly rules?: CaptureRules;
      readonly captureRules?: CaptureRules;
      readonly language?: UiLanguage;
    }): void => {
      const fullRules = msg.captureRules ?? msg.rules;
      if (fullRules !== undefined) {
        currentRules = fullRules;
        pill.applySettings(fullRules, msg.language);
        return;
      }
      if (typeof msg.enabled === "boolean") {
        const excluded = msg.siteExcluded === true || msg.tabExcluded === true;
        const scoped = buildTabScopedRules(msg.enabled, excluded, window.location.href);
        currentRules = scoped;
        pill.applySettings(scoped, msg.language);
      }
    };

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

    // Hydrate strictly tab-scoped `{ enabled, siteExcluded }` & UI locale (`C4-046`)
    void chrome.runtime
      .sendMessage({ kind: "vortex.pillGetState" })
      .then((resp: unknown) => {
        if (typeof resp === "object" && resp !== null && "ok" in resp) {
          const state = resp as PillScopedStateReply;
          if (state.ok) {
            applyScopedOrFullSettings(state);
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
        if (msg.kind === "vortex.settingsChanged") {
          applyScopedOrFullSettings(msg);
          return false;
        }
        if (msg.kind === "vortex.scanLinks") {
          const scope: BatchScanScope = msg.scope === "selection" ? "selection" : "page";
          const extensions = Array.isArray(msg.extensions)
            ? msg.extensions
            : currentRules.extensions;
          const excludedHosts = Array.isArray(msg.excludedHosts) ? msg.excludedHosts : [];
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
    let lastSpaNotifyMs = 0;

    const notifyNavigation = (requireYouTubeHost = false): void => {
      const currentUrl = window.location.href;
      const currentTitle = document.title;
      if (requireYouTubeHost) {
        let hostname: string;
        try {
          hostname = new URL(currentUrl).hostname;
        } catch {
          hostname = window.location.hostname ?? "";
        }
        if (!isYouTubeHostname(hostname)) {
          return;
        }
      }

      const urlChanged = currentUrl !== lastUrl;
      const titleChanged = currentTitle !== lastTitle;
      if (!urlChanged && !titleChanged) {
        return;
      }

      const now = Date.now();
      if (!urlChanged && now - lastSpaNotifyMs < SPA_NAV_THROTTLE_MS) {
        return;
      }
      if (requireYouTubeHost && now - lastSpaNotifyMs < SPA_NAV_THROTTLE_MS && !urlChanged) {
        return;
      }

      lastUrl = currentUrl;
      lastTitle = currentTitle;
      lastSpaNotifyMs = now;
      if (urlChanged) {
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

    window.addEventListener("popstate", () => notifyNavigation(false), { passive: true });
    window.addEventListener("hashchange", () => notifyNavigation(false), { passive: true });
    // `C4-040`: Gate YouTube custom events strictly behind YouTube hostname + throttle!
    window.addEventListener("yt-navigate-finish", () => notifyNavigation(true), { passive: true });
    window.addEventListener("yt-page-data-updated", () => notifyNavigation(true), {
      passive: true,
    });

    const navApi = (
      window as unknown as {
        readonly navigation?: {
          addEventListener?: (type: string, listener: () => void) => void;
        };
      }
    ).navigation;
    navApi?.addEventListener?.("navigatesuccess", () => notifyNavigation(false));
  },
});
