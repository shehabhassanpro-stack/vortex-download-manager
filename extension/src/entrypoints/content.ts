import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { defineContentScript } from "wxt/utils/define-content-script";
import { scanLinksInScope, type BatchScanScope } from "../lib/batch-grabber";
import { getNavigationApi } from "../lib/dom-guards";
import { isCaptureRulesShape, isRecord } from "../lib/runtime-guards";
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

interface ScopedSettingsPayload {
  readonly enabled?: boolean;
  readonly siteExcluded?: boolean;
  readonly tabExcluded?: boolean;
  readonly rules?: CaptureRules;
  readonly captureRules?: CaptureRules;
  readonly language?: UiLanguage;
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

function parseScopedSettingsPayload(raw: unknown): ScopedSettingsPayload | null {
  if (!isRecord(raw)) return null;
  const lang = raw["language"] === "en" || raw["language"] === "ar" ? raw["language"] : undefined;
  const rules = isCaptureRulesShape(raw["rules"]) ? raw["rules"] : undefined;
  const captureRules = isCaptureRulesShape(raw["captureRules"]) ? raw["captureRules"] : undefined;
  return {
    ...(typeof raw["enabled"] === "boolean" ? { enabled: raw["enabled"] } : {}),
    ...(typeof raw["siteExcluded"] === "boolean" ? { siteExcluded: raw["siteExcluded"] } : {}),
    ...(typeof raw["tabExcluded"] === "boolean" ? { tabExcluded: raw["tabExcluded"] } : {}),
    ...(rules !== undefined ? { rules } : {}),
    ...(captureRules !== undefined ? { captureRules } : {}),
    ...(lang !== undefined ? { language: lang } : {}),
  };
}

function parseStringArrayProp(raw: Record<string, unknown>, key: string): readonly string[] | null {
  const val = raw[key];
  if (!Array.isArray(val)) return null;
  return val.filter((item): item is string => typeof item === "string");
}

function bindAltBypassListeners(): void {
  const sendAltBypass = (): void => {
    void chrome.runtime.sendMessage({ kind: "vortex.altKey" }).catch(() => undefined);
  };
  window.addEventListener(
    "mousedown",
    (event: MouseEvent) => {
      if (event.isTrusted && event.altKey) sendAltBypass();
    },
    { capture: true, passive: true },
  );
  window.addEventListener(
    "keydown",
    (event: KeyboardEvent) => {
      if (event.isTrusted && event.altKey && event.key === "Enter") sendAltBypass();
    },
    { capture: true, passive: true },
  );
}

function bindSpaNavigationListeners(pill: VideoPillController): void {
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
      if (!isYouTubeHostname(hostname)) return;
    }

    const urlChanged = currentUrl !== lastUrl;
    const titleChanged = currentTitle !== lastTitle;
    if (!urlChanged && !titleChanged) return;

    const now = Date.now();
    if (!urlChanged && now - lastSpaNotifyMs < SPA_NAV_THROTTLE_MS) return;

    lastUrl = currentUrl;
    lastTitle = currentTitle;
    lastSpaNotifyMs = now;
    if (urlChanged) pill.handleUrlChange(currentUrl);
    void chrome.runtime
      .sendMessage({ kind: "vortex.spaNavigate", url: currentUrl, title: currentTitle })
      .catch(() => undefined);
  };

  window.addEventListener("popstate", () => notifyNavigation(false), { passive: true });
  window.addEventListener("hashchange", () => notifyNavigation(false), { passive: true });
  window.addEventListener("yt-navigate-finish", () => notifyNavigation(true), { passive: true });
  window.addEventListener("yt-page-data-updated", () => notifyNavigation(true), { passive: true });
  getNavigationApi(window)?.addEventListener?.("navigatesuccess", () => notifyNavigation(false));
}

function bindRuntimeMessageListener(
  getCurrentRules: () => CaptureRules,
  applySettings: (payload: ScopedSettingsPayload) => void,
): void {
  if (typeof chrome.runtime?.onMessage?.addListener !== "function") return;
  chrome.runtime.onMessage.addListener((rawMsg: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || !isRecord(rawMsg)) return false;
    const kind = rawMsg["kind"];
    if (kind === "vortex.settingsChanged") {
      const parsed = parseScopedSettingsPayload(rawMsg);
      if (parsed !== null) applySettings(parsed);
      return false;
    }
    if (kind === "vortex.scanLinks") {
      const scope: BatchScanScope = rawMsg["scope"] === "selection" ? "selection" : "page";
      const extensions = parseStringArrayProp(rawMsg, "extensions") ?? getCurrentRules().extensions;
      const excludedHosts = parseStringArrayProp(rawMsg, "excludedHosts") ?? [];
      const links = scanLinksInScope(document, scope, extensions, { excludedHosts, win: window });
      sendResponse({ ok: true, links, pageUrl: window.location.href });
      return false;
    }
    return false;
  });
}

/**
 * Trusted-event content script (`P1-T27` / `P2-T09` / `P2-T10` / `C4-040` / `C4-046` / `C4-048`).
 */
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_start",
  main() {
    bindAltBypassListeners();

    const pill = new VideoPillController();
    let currentRules: CaptureRules = BASE_SCOPED_RULES;

    const applyScopedOrFullSettings = (msg: ScopedSettingsPayload): void => {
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

    if (document.documentElement !== null) pill.start();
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

    void chrome.runtime
      .sendMessage({ kind: "vortex.pillGetState" })
      .then((resp: unknown) => {
        if (isRecord(resp) && resp["ok"] === true) {
          const parsed = parseScopedSettingsPayload(resp);
          if (parsed !== null) applyScopedOrFullSettings(parsed);
        }
      })
      .catch(() => undefined);

    bindRuntimeMessageListener(() => currentRules, applyScopedOrFullSettings);
    bindSpaNavigationListeners(pill);
  },
});
