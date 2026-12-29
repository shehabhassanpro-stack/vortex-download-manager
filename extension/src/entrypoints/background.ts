import { isValidCaptureRules } from "@vortex/protocol";
import { defineBackground } from "wxt/utils/define-background";
import {
  createContextMenuClickHandler,
  createPassiveWebRequestObserver,
  createTabLinkGrabber,
  type ExtendedTab,
} from "../lib/background-observers";
import { createBackgroundMessageHandler, type ExtensionUiMessage } from "../lib/background-router";
import { CaptureDecisionEngine, DEFAULT_CAPTURE_RULES } from "../lib/capture-engine";
import { registerVortexContextMenus, updateVortexContextMenuTitles } from "../lib/context-menus";
import type { CookiesApiWithStores } from "../lib/cookies";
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
  formatMediaBadgeText,
} from "../lib/media-detector";
import { hasRequiredHostPermissions, syncHostPermissionBadge } from "../lib/permissions";
import {
  ExtensionRingBuffer,
  MAX_RING_BUFFER_EVENTS,
  type ExtensionLogEvent,
} from "../lib/ring-buffer";
import {
  AltBypassTracker,
  BrowserFallbackBypass,
  CoalescingSessionGate,
  mergeHydratedRingLogs,
} from "../lib/session-hydration";

export type { ExtensionUiMessage };

const SESSION_RULES_KEY = "vortexCaptureRules";
const SESSION_LOGS_KEY = "vortexRingLogs";
const SESSION_LANGUAGE_KEY = "vortexUiLanguage";
const SESSION_ALT_BYPASS_KEY = "vortexAltBypassTabs";
const LOCAL_PENDING_SYNC_KEY = "vortexPendingSettingsSync";
const LINK_REFRESH_ALARM_NAME = "vortex.linkRefreshExpiry";
const MEDIA_BADGE_BG = "#6366f1";

export default defineBackground(() => {
  const isFirefox = import.meta.env.BROWSER === "firefox";
  const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);
  const ring = new ExtensionRingBuffer(MAX_RING_BUFFER_EVENTS);
  const catalog = new TabMediaCatalog();
  const linkRefresh = new LinkRefreshRegistry();
  const altBypass = new AltBypassTracker();
  const fallbackBypass = new BrowserFallbackBypass();
  const tabIncognitoMap = new Map<number, boolean>();
  const cookiesApi = chrome.cookies as unknown as CookiesApiWithStores;

  let currentLanguage: ExtensionLocale = DEFAULT_LOCALE;
  let hostPermissionsGranted = true;
  let refreshExpiryTimer: ReturnType<typeof setTimeout> | null = null;

  const scheduleRefreshExpiryCheck = (): void => {
    if (refreshExpiryTimer !== null) {
      clearTimeout(refreshExpiryTimer);
      refreshExpiryTimer = null;
    }
    const nextExpiry = linkRefresh.nextExpiryMs();
    if (nextExpiry === null) {
      void chrome.alarms?.clear?.(LINK_REFRESH_ALARM_NAME).catch(() => undefined);
      return;
    }
    const delayMs = Math.max(50, nextExpiry - Date.now() + 25);
    if (typeof chrome.alarms?.create === "function") {
      chrome.alarms.create(LINK_REFRESH_ALARM_NAME, { when: Date.now() + delayMs });
    }
    refreshExpiryTimer = setTimeout(() => {
      refreshExpiryTimer = null;
      if (linkRefresh.pruneExpired()) {
        syncRefreshBadge();
        persistSessionState();
      } else {
        scheduleRefreshExpiryCheck();
      }
    }, delayMs);
  };

  const updateContextMenuTitle = (): void => {
    void updateVortexContextMenuTitles(chrome.contextMenus, currentLanguage);
  };

  const refreshHostPermissionStatus = async (): Promise<boolean> => {
    hostPermissionsGranted = await hasRequiredHostPermissions();
    if (linkRefresh.countActive() === 0) {
      syncHostPermissionBadge(hostPermissionsGranted, chrome.action, isFirefox);
    }
    return hostPermissionsGranted;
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
    if (isFirefox && !hostPermissionsGranted) {
      syncHostPermissionBadge(false, chrome.action, true);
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

  const syncRefreshBadge = (): void => {
    scheduleRefreshExpiryCheck();
    if (typeof chrome.action === "undefined") {
      return;
    }
    if (linkRefresh.countActive() > 0) {
      void chrome.action.setBadgeText({ text: LINK_REFRESH_BADGE_TEXT }).catch(() => undefined);
      void chrome.action
        .setBadgeBackgroundColor({ color: LINK_REFRESH_BADGE_BG })
        .catch(() => undefined);
    } else if (isFirefox && !hostPermissionsGranted) {
      syncHostPermissionBadge(false, chrome.action, true);
    } else {
      void chrome.action.setBadgeText({ text: "" }).catch(() => undefined);
    }
    if (typeof chrome.tabs?.query === "function") {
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

  const broadcastSettingsToTabs = (): void => {
    if (typeof chrome.tabs?.query !== "function") {
      return;
    }
    const rules = engine.currentRules();
    void chrome.tabs
      .query({})
      .then((tabs) => {
        for (const tab of tabs) {
          if (tab.id === undefined || tab.id < 0) {
            continue;
          }
          // `C4-046`: Compute strictly tab-scoped `siteExcluded` boolean — NEVER broadcast `excludedHosts`
          const siteExcluded = tab.url !== undefined ? engine.isHostExcluded(tab.url) : false;
          void chrome.tabs
            .sendMessage(tab.id, {
              kind: "vortex.settingsChanged" as const,
              enabled: rules.enabled,
              siteExcluded,
              tabExcluded: siteExcluded,
              language: currentLanguage,
            })
            .catch(() => undefined);
        }
      })
      .catch(() => undefined);
  };

  const persistLocalSettings = (pendingSync: boolean): void => {
    if (typeof chrome.storage?.local?.set !== "function") {
      return;
    }
    void chrome.storage.local
      .set({
        [SESSION_RULES_KEY]: engine.currentRules(),
        [SESSION_LANGUAGE_KEY]: currentLanguage,
        [LOCAL_PENDING_SYNC_KEY]: pendingSync,
      })
      .catch(() => undefined);
  };

  // Single-flight MV3 cold-wake hydration barrier & coalescing session write queue (`C4-039`)
  let pendingSyncFromLocal = false;
  const sessionGate = new CoalescingSessionGate(async () => {
    const [localStored, stored] = await Promise.all([
      typeof chrome.storage?.local?.get === "function"
        ? chrome.storage.local
            .get([SESSION_RULES_KEY, SESSION_LANGUAGE_KEY, LOCAL_PENDING_SYNC_KEY])
            .catch(() => ({}) as Record<string, unknown>)
        : Promise.resolve({} as Record<string, unknown>),
      chrome.storage.session.get([
        SESSION_RULES_KEY,
        SESSION_LOGS_KEY,
        SESSION_LANGUAGE_KEY,
        SESSION_MEDIA_CATALOG_KEY,
        SESSION_LINK_REFRESH_KEY,
        SESSION_ALT_BYPASS_KEY,
      ]),
    ]);
    const rulesSource = isValidCaptureRules(stored[SESSION_RULES_KEY])
      ? stored[SESSION_RULES_KEY]
      : isValidCaptureRules(localStored[SESSION_RULES_KEY])
        ? localStored[SESSION_RULES_KEY]
        : undefined;
    if (rulesSource !== undefined) {
      engine.updateRules(rulesSource);
    }
    const langSource = stored[SESSION_LANGUAGE_KEY] ?? localStored[SESSION_LANGUAGE_KEY];
    if (langSource !== undefined) {
      currentLanguage = normalizeLocale(langSource);
      updateContextMenuTitle();
    }
    pendingSyncFromLocal = localStored[LOCAL_PENDING_SYNC_KEY] === true;
    const savedLogs = stored[SESSION_LOGS_KEY] as readonly ExtensionLogEvent[] | undefined;
    if (Array.isArray(savedLogs)) {
      mergeHydratedRingLogs(ring, savedLogs);
    }
    if (stored[SESSION_MEDIA_CATALOG_KEY] !== undefined) {
      catalog.hydrateFromSession(stored[SESSION_MEDIA_CATALOG_KEY]);
    }
    if (stored[SESSION_LINK_REFRESH_KEY] !== undefined) {
      linkRefresh.hydrateFromSession(stored[SESSION_LINK_REFRESH_KEY]);
      syncRefreshBadge();
    }
    if (stored[SESSION_ALT_BYPASS_KEY] !== undefined) {
      altBypass.hydrateFromSession(stored[SESSION_ALT_BYPASS_KEY]);
    }
    broadcastSettingsToTabs();
  }, chrome.storage.session);

  const persistSessionState = (): void => {
    void sessionGate.schedulePersist(() => ({
      [SESSION_RULES_KEY]: engine.currentRules(),
      [SESSION_LOGS_KEY]: ring.snapshot(),
      [SESSION_LANGUAGE_KEY]: currentLanguage,
      [SESSION_MEDIA_CATALOG_KEY]: catalog.toSessionSnapshot(),
      [SESSION_LINK_REFRESH_KEY]: linkRefresh.toSessionSnapshot(),
      [SESSION_ALT_BYPASS_KEY]: altBypass.toSessionSnapshot(),
    }));
  };

  const bridge = new NativeBridgeClient(
    { connect: () => chrome.runtime.connectNative(NATIVE_HOST_ID) },
    engine,
    ring,
    () => {
      persistLocalSettings(false);
      persistSessionState();
      broadcastSettingsToTabs();
    },
    (lang) => {
      currentLanguage = normalizeLocale(lang);
      updateContextMenuTitle();
      persistLocalSettings(false);
      persistSessionState();
      broadcastSettingsToTabs();
    },
    (req, traceId) => {
      void sessionGate.whenHydrated().then(() => {
        const entry = linkRefresh.begin(req);
        if (entry === null) return;
        syncRefreshBadge();
        persistSessionState();
        const alreadyOpened =
          (req as { readonly alreadyOpenedByCore?: boolean }).alreadyOpenedByCore === true;
        if (!alreadyOpened && entry.referrerUrl.length > 0 && typeof chrome.tabs !== "undefined") {
          void openOrFocusReferrerTab(chrome.tabs, entry.referrerUrl).catch(() => undefined);
        }
        ring.push("INFO", traceId, "linkRefresh.armed", `downloadId=${entry.downloadId}`);
      });
    },
  );

  void sessionGate.whenHydrated().then(() => {
    if (pendingSyncFromLocal) {
      bridge.queuePendingSettingsSync(engine.currentRules(), currentLanguage);
    }
  });

  chrome.alarms?.onAlarm?.addListener((alarm) => {
    if (alarm.name === LINK_REFRESH_ALARM_NAME) {
      void sessionGate.whenHydrated().then(() => {
        linkRefresh.pruneExpired();
        syncRefreshBadge();
        persistSessionState();
      });
    }
  });

  const observerDeps = {
    engine,
    bridge,
    catalog,
    ring,
    cookiesApi,
    sessionGate,
    fallbackBypass,
    tabIncognitoMap,
    updateTabBadge,
    persistSessionState,
  };
  const grabTabLinks = createTabLinkGrabber(observerDeps);

  // 1. Live-Stream Hold WITHOUT `downloads.pause()` — compile-time guard tree-shakes Firefox capture out of `chrome-mv3`
  if (import.meta.env.BROWSER === "firefox") {
    registerFirefoxBlockingCapture({
      engine,
      bridge,
      cookiesApi,
      ring,
      userAgent: navigator.userAgent,
      isAltBypassActive: (tabId, ref) => altBypass.isActive(tabId, ref),
      linkRefreshRegistry: linkRefresh,
      browserFallbackBypass: fallbackBypass,
      isHydrated: () => sessionGate.isHydrated(),
      waitForHydration: () => sessionGate.whenHydrated(),
      onLinkRefreshChanged: () => {
        syncRefreshBadge();
        persistSessionState();
      },
      onStateChanged: persistSessionState,
      getTabUrl: (tabId) => catalog.getTabPageUrl(tabId),
    });

    void refreshHostPermissionStatus();
    chrome.permissions?.onAdded?.addListener(() => {
      void refreshHostPermissionStatus();
    });
    chrome.permissions?.onRemoved?.addListener(() => {
      void refreshHostPermissionStatus();
    });
  } else if (typeof chrome.downloads?.onDeterminingFilename !== "undefined") {
    chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
      const deps = {
        engine,
        bridge,
        cookiesApi,
        downloadsApi: chrome.downloads,
        ring,
        userAgent: navigator.userAgent,
        isAltBypassActive: (tabId?: number, ref?: string) => altBypass.isActive(tabId, ref),
        linkRefreshRegistry: linkRefresh,
        browserFallbackBypass: fallbackBypass,
        onLinkRefreshChanged: () => {
          syncRefreshBadge();
          persistSessionState();
        },
      };

      if (!sessionGate.isHydrated()) {
        let suggested = false;
        const onceSuggest = (suggestion?: chrome.downloads.DownloadFilenameSuggestion): void => {
          if (suggested) return;
          suggested = true;
          clearTimeout(hydrationGuardTimer);
          suggest(suggestion);
        };
        const hydrationGuardTimer = setTimeout(() => {
          onceSuggest();
        }, 1_900);
        void sessionGate
          .whenHydrated()
          .then(() => {
            clearTimeout(hydrationGuardTimer);
            if (suggested) return;
            handleDeterminingFilename(item, onceSuggest, deps);
            persistSessionState();
          })
          .catch(() => {
            onceSuggest();
          });
        return true;
      }

      const held = handleDeterminingFilename(item, suggest, deps);
      persistSessionState();
      return held;
    });
  }

  // 2. MV3-Safe Serialized Context Menus on BOTH `onInstalled` and `onStartup` (`C4-040`)
  const initMenus = (): void => {
    void sessionGate.whenHydrated().then(() => {
      void registerVortexContextMenus(chrome.contextMenus, currentLanguage);
    });
  };
  chrome.runtime.onInstalled.addListener(initMenus);
  chrome.runtime.onStartup?.addListener(initMenus);
  chrome.contextMenus.onClicked.addListener(
    createContextMenuClickHandler(observerDeps, grabTabLinks),
  );

  // 3. Passive non-blocking HLS / DASH / large stream network observer gated by `C4-039` + `C4-050`
  if (typeof chrome.webRequest?.onHeadersReceived !== "undefined") {
    chrome.webRequest.onHeadersReceived.addListener(
      createPassiveWebRequestObserver(observerDeps),
      {
        urls: ["http://*/*", "https://*/*"],
        types: ["main_frame", "sub_frame", "xmlhttprequest", "media", "other"],
      },
      ["responseHeaders"],
    );
  }

  // 4. Tab navigation & cleanup listeners gated by `C4-039` + `C4-050`
  if (typeof chrome.tabs !== "undefined") {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, rawTab) => {
      const tab = rawTab as ExtendedTab;
      const isIncognito = tab.incognito === true || tab.cookieStoreId === "firefox-private";
      tabIncognitoMap.set(tabId, isIncognito);

      const nextUrl = changeInfo.url ?? (changeInfo.status === "complete" ? tab.url : undefined);
      if (nextUrl === undefined && changeInfo.title === undefined) return;
      const effectiveUrl = nextUrl ?? tab.url;
      if (effectiveUrl === undefined) return;

      sessionGate.enqueueOrRun(() => {
        const rules = engine.currentRules();
        if (
          !rules.enabled ||
          (isIncognito && !rules.captureInIncognito) ||
          engine.isUrlExcluded(effectiveUrl)
        ) {
          return;
        }
        const result = catalog.handleNavigation(tabId, effectiveUrl, changeInfo.title ?? tab.title);
        if (result.changed) {
          updateTabBadge(tabId);
          persistSessionState();
        }
      });
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      tabIncognitoMap.delete(tabId);
      const bypassRemoved = altBypass.clearTab(tabId);
      sessionGate.enqueueOrRun(() => {
        if (catalog.clearTab(tabId) || bypassRemoved) {
          persistSessionState();
        }
      });
    });
  }

  // 5. Strict `TH-33` + `C4-039` + `C4-046` validated runtime message router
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
    cookiesApi,
    userAgent: navigator.userAgent,
    getLanguage: () => currentLanguage,
    setLanguage: (lang) => {
      currentLanguage = lang;
      updateContextMenuTitle();
    },
    markAltBypass: (tabId, pageUrl) => {
      altBypass.mark(tabId, pageUrl);
      persistSessionState();
    },
    persistSessionState,
    persistLocalSettings,
    updateTabBadge,
    broadcastSettings: broadcastSettingsToTabs,
    linkRefresh,
    onLinkRefreshChanged: syncRefreshBadge,
    grabTabLinks,
    hasHostPermissions: () => refreshHostPermissionStatus(),
    onPermissionsUpdated: () => {
      void refreshHostPermissionStatus();
    },
    getTabIsolationContext: async (tabId) => {
      if (typeof chrome.tabs?.get !== "function") return null;
      const tab = (await chrome.tabs.get(tabId)) as ExtendedTab;
      return {
        incognito: tab.incognito === true || tab.cookieStoreId === "firefox-private",
        ...(tab.cookieStoreId !== undefined ? { explicitStoreId: tab.cookieStoreId } : {}),
        tabId,
      };
    },
  });

  chrome.runtime.onMessage.addListener((rawMsg: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || chrome.runtime.id.length === 0) {
      return false;
    }
    if (!sessionGate.isHydrated()) {
      void sessionGate.whenHydrated().then(() => {
        messageHandler(rawMsg, sender, sendResponse);
      });
      return true;
    }
    return messageHandler(rawMsg, sender, sendResponse);
  });
});
