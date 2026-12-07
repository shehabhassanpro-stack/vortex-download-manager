import { isAllowedTransferUrl, type CaptureRules } from "@vortex/protocol";
import { defineBackground } from "wxt/utils/define-background";
import { createBackgroundMessageHandler, type ExtensionUiMessage } from "../lib/background-router";
import { dispatchOriginSafeBatch } from "../lib/batch-dispatch";
import type { BatchScanScope, ScannedBatchLink } from "../lib/batch-grabber";
import { CaptureDecisionEngine, DEFAULT_CAPTURE_RULES } from "../lib/capture-engine";
import {
  CONTEXT_MENU_GRAB_ALL_ID,
  CONTEXT_MENU_GRAB_SELECTED_ID,
  CONTEXT_MENU_LINK_ID,
  registerVortexContextMenus,
  updateVortexContextMenuTitles,
} from "../lib/context-menus";
import { collectMergedCookies, deriveTopLevelSite } from "../lib/cookies";
import { registerFirefoxBlockingCapture } from "../lib/firefox-capture";
import { DEFAULT_LOCALE, normalizeLocale, type ExtensionLocale } from "../lib/i18n";
import {
  LINK_REFRESH_BADGE_BG,
  LINK_REFRESH_BADGE_TEXT,
  LinkRefreshRegistry,
  SESSION_LINK_REFRESH_KEY,
  openOrFocusReferrerTab,
} from "../lib/link-refresh-state";
import { NATIVE_HOST_ID, NativeBridgeClient, handleDeterminingFilename } from "../lib/live-handoff";
import {
  SESSION_MEDIA_CATALOG_KEY,
  TabMediaCatalog,
  classifyWebRequestMedia,
  formatMediaBadgeText,
} from "../lib/media-detector";
import {
  ExtensionRingBuffer,
  MAX_RING_BUFFER_EVENTS,
  generateUuidV7,
  type ExtensionLogEvent,
} from "../lib/ring-buffer";

export type { ExtensionUiMessage };

const SESSION_RULES_KEY = "vortexCaptureRules";
const SESSION_LOGS_KEY = "vortexRingLogs";
const SESSION_LANGUAGE_KEY = "vortexUiLanguage";
const ALT_BYPASS_WINDOW_MS = 3_000;
const MEDIA_BADGE_BG = "#6366f1";

export default defineBackground(() => {
  const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);
  const ring = new ExtensionRingBuffer(MAX_RING_BUFFER_EVENTS);
  const catalog = new TabMediaCatalog();
  const linkRefresh = new LinkRefreshRegistry();
  let currentLanguage: ExtensionLocale = DEFAULT_LOCALE;
  let altBypassUntilMs = 0;

  const updateContextMenuTitle = (): void => {
    updateVortexContextMenuTitles(chrome.contextMenus, currentLanguage);
  };

  const syncRefreshBadge = (): void => {
    if (typeof chrome.action === "undefined") {
      return;
    }
    const active = linkRefresh.countActive() > 0;
    void chrome.action
      .setBadgeText({ text: active ? LINK_REFRESH_BADGE_TEXT : "" })
      .catch(() => undefined);
    if (active) {
      void chrome.action
        .setBadgeBackgroundColor({ color: LINK_REFRESH_BADGE_BG })
        .catch(() => undefined);
    }
    if (typeof chrome.tabs !== "undefined" && typeof chrome.tabs.query === "function") {
      void chrome.tabs
        .query({})
        .then((tabs) => {
          for (const tab of tabs) {
            if (tab.id !== undefined && tab.id >= 0) {
              updateTabBadge(tab.id);
            }
          }
        })
        .catch(() => undefined);
    }
  };

  const updateTabBadge = (tabId: number): void => {
    if (tabId < 0 || typeof chrome.action === "undefined") {
      return;
    }
    if (linkRefresh.countActive() > 0) {
      void chrome.action
        .setBadgeText({ tabId, text: LINK_REFRESH_BADGE_TEXT })
        .catch(() => undefined);
      void chrome.action
        .setBadgeBackgroundColor({ tabId, color: LINK_REFRESH_BADGE_BG })
        .catch(() => undefined);
      return;
    }
    const text = formatMediaBadgeText(catalog.getTabCount(tabId));
    void chrome.action.setBadgeText({ tabId, text }).catch(() => undefined);
    if (text.length > 0) {
      void chrome.action
        .setBadgeBackgroundColor({ tabId, color: MEDIA_BADGE_BG })
        .catch(() => undefined);
    }
  };

  const broadcastSettingsToTabs = (): void => {
    if (typeof chrome.tabs === "undefined" || typeof chrome.tabs.query !== "function") {
      return;
    }
    const payload = {
      kind: "vortex.settingsChanged" as const,
      captureRules: engine.currentRules(),
      language: currentLanguage,
    };
    void chrome.tabs
      .query({})
      .then((tabs) => {
        for (const tab of tabs) {
          if (tab.id !== undefined && tab.id >= 0) {
            void chrome.tabs.sendMessage(tab.id, payload).catch(() => {
              // Tab has no content script (e.g., internal browser page or discarded tab)
            });
          }
        }
      })
      .catch(() => undefined);
  };

  const persistSessionState = (): void => {
    // Strictly persists ONLY non-secret metadata (`rules`, redacted `ring`, `language`, secret-free
    // `catalog` & `linkRefresh` snapshots — NEVER cookies or credentials, `TH-08` / `TH-28`).
    void chrome.storage.session
      .set({
        [SESSION_RULES_KEY]: engine.currentRules(),
        [SESSION_LOGS_KEY]: ring.snapshot(),
        [SESSION_LANGUAGE_KEY]: currentLanguage,
        [SESSION_MEDIA_CATALOG_KEY]: catalog.toSessionSnapshot(),
        [SESSION_LINK_REFRESH_KEY]: linkRefresh.toSessionSnapshot(),
      })
      .catch(() => {
        // Ignore transient session quota errors
      });
  };

  // Hydrate cached rules, language, media catalog, link-refresh entries & ring logs across SW restarts
  void chrome.storage.session
    .get([
      SESSION_RULES_KEY,
      SESSION_LOGS_KEY,
      SESSION_LANGUAGE_KEY,
      SESSION_MEDIA_CATALOG_KEY,
      SESSION_LINK_REFRESH_KEY,
    ])
    .then((stored) => {
      const savedRules = stored[SESSION_RULES_KEY] as CaptureRules | undefined;
      if (savedRules !== undefined) {
        engine.updateRules(savedRules);
      }
      if (stored[SESSION_LANGUAGE_KEY] !== undefined) {
        currentLanguage = normalizeLocale(stored[SESSION_LANGUAGE_KEY]);
        updateContextMenuTitle();
      }
      const savedLogs = stored[SESSION_LOGS_KEY] as readonly ExtensionLogEvent[] | undefined;
      if (Array.isArray(savedLogs)) {
        for (const ev of savedLogs) {
          ring.push(ev.level, ev.traceId, ev.event, ev.detail, ev.tsMs);
        }
      }
      if (stored[SESSION_MEDIA_CATALOG_KEY] !== undefined) {
        catalog.hydrateFromSession(stored[SESSION_MEDIA_CATALOG_KEY]);
      }
      if (stored[SESSION_LINK_REFRESH_KEY] !== undefined) {
        linkRefresh.hydrateFromSession(stored[SESSION_LINK_REFRESH_KEY]);
        syncRefreshBadge();
      }
      broadcastSettingsToTabs();
    })
    .catch(() => {
      // Fresh session
    });

  const bridge = new NativeBridgeClient(
    {
      connect: () => chrome.runtime.connectNative(NATIVE_HOST_ID),
    },
    engine,
    ring,
    () => {
      persistSessionState();
      broadcastSettingsToTabs();
    },
    (lang) => {
      currentLanguage = normalizeLocale(lang);
      updateContextMenuTitle();
      persistSessionState();
      broadcastSettingsToTabs();
    },
    (req, traceId) => {
      const entry = linkRefresh.begin(req);
      if (entry === null) {
        return;
      }
      syncRefreshBadge();
      persistSessionState();
      if (entry.referrerUrl.length > 0 && typeof chrome.tabs !== "undefined") {
        void openOrFocusReferrerTab(chrome.tabs, entry.referrerUrl).catch(() => undefined);
      }
      ring.push("INFO", traceId, "linkRefresh.armed", `downloadId=${entry.downloadId}`);
    },
  );

  const grabTabLinks = async (
    tabId: number,
    scope: BatchScanScope,
  ): Promise<{
    readonly ok: boolean;
    readonly sent: number;
    readonly truncatedByCount?: boolean;
    readonly truncatedBySize?: boolean;
    readonly error?: string;
  }> => {
    const traceId = generateUuidV7();
    try {
      const tab = await chrome.tabs.get(tabId);
      const tabUrl = tab.url ?? "";
      if (!isAllowedTransferUrl(tabUrl)) {
        return { ok: false, sent: 0, error: "Active tab is not an HTTP(S) page" };
      }
      const rules = engine.currentRules();
      const scanResp = (await chrome.tabs.sendMessage(tabId, {
        kind: "vortex.scanLinks",
        scope,
        extensions: rules.extensions,
        excludedHosts: rules.excludedHosts,
      })) as { readonly ok?: boolean; readonly links?: readonly ScannedBatchLink[] } | undefined;

      const links = Array.isArray(scanResp?.links) ? scanResp.links : [];
      if (links.length === 0) {
        return { ok: true, sent: 0 };
      }
      const res = await dispatchOriginSafeBatch(
        links,
        {
          tabUrl,
          incognito: tab.incognito ?? false,
          userAgent: navigator.userAgent,
          cookiesApi: chrome.cookies,
          excludedHosts: rules.excludedHosts,
        },
        bridge,
        traceId,
      );
      ring.push("INFO", traceId, "batch.sent", `scope=${scope} count=${res.sent}`);
      persistSessionState();
      return {
        ok: true,
        sent: res.sent,
        truncatedByCount: res.truncatedByCount,
        truncatedBySize: res.truncatedBySize,
      };
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      ring.push("WARN", traceId, "batch.err", `scope=${scope} ${detail}`);
      persistSessionState();
      return { ok: false, sent: 0, error: detail };
    }
  };

  // 1. Live-Stream Hold WITHOUT `downloads.pause()` (`P1-T28` + `P2-T11` + `P2-T12`)
  // Compile-time `import.meta.env.BROWSER` guard ensures Firefox blocking capture is tree-shaken
  // completely out of `chrome-mv3` (and Chromium `onDeterminingFilename` out of `firefox-mv3`).
  if (import.meta.env.BROWSER === "firefox") {
    registerFirefoxBlockingCapture({
      engine,
      bridge,
      cookiesApi: chrome.cookies,
      ring,
      userAgent: navigator.userAgent,
      isAltBypassActive: () => Date.now() < altBypassUntilMs,
      linkRefreshRegistry: linkRefresh,
      onLinkRefreshChanged: () => {
        syncRefreshBadge();
        persistSessionState();
      },
      onStateChanged: persistSessionState,
      getTabUrl: (tabId) => catalog.getTabPageUrl(tabId),
    });
  } else if (
    typeof chrome.downloads !== "undefined" &&
    typeof chrome.downloads.onDeterminingFilename !== "undefined"
  ) {
    chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
      const held = handleDeterminingFilename(item, suggest, {
        engine,
        bridge,
        cookiesApi: chrome.cookies,
        downloadsApi: chrome.downloads,
        ring,
        userAgent: navigator.userAgent,
        isAltBypassActive: () => Date.now() < altBypassUntilMs,
        linkRefreshRegistry: linkRefresh,
        onLinkRefreshChanged: () => {
          syncRefreshBadge();
          persistSessionState();
        },
      });
      persistSessionState();
      return held;
    });
  }

  // 2. MV3-Safe Context Menus (bilingual `en` default / `ar` synced with Core) (`P1-T29` / `P2-T11`)
  chrome.runtime.onInstalled.addListener(() => {
    registerVortexContextMenus(chrome.contextMenus, currentLanguage);
  });

  chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (
      info.menuItemId === CONTEXT_MENU_GRAB_ALL_ID ||
      info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID
    ) {
      if (tab?.id !== undefined && tab.id >= 0) {
        const scope: BatchScanScope =
          info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID ? "selection" : "page";
        void grabTabLinks(tab.id, scope);
      }
      return;
    }

    if (info.menuItemId !== CONTEXT_MENU_LINK_ID) {
      return;
    }
    const targetUrl = info.linkUrl ?? info.srcUrl ?? "";
    if (!isAllowedTransferUrl(targetUrl)) {
      return;
    }
    const pageUrl = tab?.url ?? info.pageUrl ?? "";
    const traceId = generateUuidV7();
    void (async (): Promise<void> => {
      try {
        const topLevelSite = deriveTopLevelSite(pageUrl);
        const cookies = await collectMergedCookies(chrome.cookies, targetUrl, topLevelSite);
        await bridge.sendDownloadHandoff(
          {
            url: targetUrl,
            finalUrl: targetUrl,
            referrer: pageUrl,
            suggestedName: "",
            mimeType: "",
            userAgent: navigator.userAgent,
            cookies,
            headers: {},
            incognito: tab?.incognito ?? false,
            source: "context-menu",
            autoStart: false,
            topLevelSite,
          },
          traceId,
        );
        ring.push("INFO", traceId, "contextMenu.sent", targetUrl);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        ring.push("WARN", traceId, "contextMenu.fallback_browser", `${detail} ${targetUrl}`);
        await chrome.downloads.download({ url: targetUrl });
      } finally {
        persistSessionState();
      }
    })();
  });

  // 3. Passive non-blocking HLS / DASH / large stream network observer (`P2-T09`)
  if (typeof chrome.webRequest !== "undefined" && chrome.webRequest.onHeadersReceived) {
    chrome.webRequest.onHeadersReceived.addListener(
      (details) => {
        const knownPageUrl = catalog.getTabPageUrl(details.tabId);
        const detected = classifyWebRequestMedia(
          {
            tabId: details.tabId,
            url: details.url,
            method: details.method,
            statusCode: details.statusCode,
            ...(details.initiator !== undefined ? { initiator: details.initiator } : {}),
            ...(details.responseHeaders !== undefined
              ? { responseHeaders: details.responseHeaders }
              : {}),
          },
          knownPageUrl !== undefined ? { pageUrl: knownPageUrl } : undefined,
        );
        if (detected === null) {
          return;
        }
        const { addedOrUpdated } = catalog.addDetected(detected);
        if (addedOrUpdated) {
          updateTabBadge(details.tabId);
          persistSessionState();
          bridge.notifyMediaDetectedIfConnected(
            {
              pageUrl: detected.pageUrl,
              mediaUrl: detected.mediaUrl,
              title: detected.title,
              mimeType: detected.mimeType,
              options: [],
              mediaKind: detected.kind,
              ...(detected.sizeBytes !== undefined ? { sizeBytes: detected.sizeBytes } : {}),
              tabId: detected.tabId,
            },
            generateUuidV7(),
          );
        }
      },
      {
        urls: ["http://*/*", "https://*/*"],
        types: ["main_frame", "sub_frame", "xmlhttprequest", "media", "other"],
      },
      ["responseHeaders"],
    );
  }

  // 4. Tab navigation & cleanup listeners (YouTube watch/shorts/playlist + cross-page reset)
  if (typeof chrome.tabs !== "undefined") {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      const nextUrl = changeInfo.url ?? (changeInfo.status === "complete" ? tab.url : undefined);
      if (nextUrl === undefined && changeInfo.title === undefined) {
        return;
      }
      const effectiveUrl = nextUrl ?? tab.url;
      if (effectiveUrl === undefined) {
        return;
      }
      const result = catalog.handleNavigation(tabId, effectiveUrl, changeInfo.title ?? tab.title);
      if (result.changed) {
        updateTabBadge(tabId);
        persistSessionState();
      }
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      if (catalog.clearTab(tabId)) {
        persistSessionState();
      }
    });
  }

  // 5. Strict `TH-33` validated runtime message router (`Alt+Click`, SPA nav, Popup & Options)
  let runtimeExtensionOrigin: string | undefined;
  try {
    if (typeof chrome.runtime.getURL === "function") {
      runtimeExtensionOrigin = new URL(chrome.runtime.getURL("")).origin;
    }
  } catch {
    runtimeExtensionOrigin = undefined;
  }

  const messageHandler = createBackgroundMessageHandler({
    runtimeId: chrome.runtime.id,
    ...(runtimeExtensionOrigin !== undefined ? { extensionOrigin: runtimeExtensionOrigin } : {}),
    engine,
    bridge,
    catalog,
    ring,
    cookiesApi: chrome.cookies,
    userAgent: navigator.userAgent,
    getLanguage: () => currentLanguage,
    setLanguage: (lang) => {
      currentLanguage = lang;
      updateContextMenuTitle();
    },
    markAltBypass: () => {
      altBypassUntilMs = Date.now() + ALT_BYPASS_WINDOW_MS;
    },
    persistSessionState,
    updateTabBadge,
    broadcastSettings: broadcastSettingsToTabs,
    linkRefresh,
    onLinkRefreshChanged: syncRefreshBadge,
    grabTabLinks,
  });

  chrome.runtime.onMessage.addListener((rawMsg: unknown, sender, sendResponse) =>
    messageHandler(rawMsg, sender, sendResponse),
  );
});
