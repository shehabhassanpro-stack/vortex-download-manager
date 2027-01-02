/**
 * MV3 Service Worker Lifecycle, Hydration, Badge & Tab Controllers (`C4-039` / `C4-048`).
 *
 * Extracted from `entrypoints/background.ts` so every background function stays concise (`<= 70` LOC)
 * while preserving top-level synchronous listener registration and compile-time Firefox tree-shaking.
 */

import { isValidCaptureRules } from "@vortex/protocol";
import type { CaptureDecisionEngine } from "./capture-engine";
import { updateVortexContextMenuTitles } from "./context-menus";
import type { CookiesApiWithStores } from "./cookies";
import { DEFAULT_LOCALE, normalizeLocale, type ExtensionLocale } from "./i18n";
import {
  LINK_REFRESH_BADGE_BG,
  LINK_REFRESH_BADGE_TEXT,
  LinkRefreshRegistry,
  SESSION_LINK_REFRESH_KEY,
} from "./link-refresh-state";
import { NativeBridgeClient, handleDeterminingFilename } from "./live-handoff";
import { SESSION_MEDIA_CATALOG_KEY, TabMediaCatalog, formatMediaBadgeText } from "./media-detector";
import { hasRequiredHostPermissions, syncHostPermissionBadge } from "./permissions";
import { ExtensionRingBuffer } from "./ring-buffer";
import {
  getOptionalCookieStoreId,
  isExtensionLogEventList,
  isIncognitoContext,
} from "./runtime-guards";
import {
  AltBypassTracker,
  BrowserFallbackBypass,
  CoalescingSessionGate,
  mergeHydratedRingLogs,
} from "./session-hydration";

export const LINK_REFRESH_ALARM_NAME = "vortex.linkRefreshExpiry";
const SESSION_RULES_KEY = "vortexCaptureRules";
const SESSION_LOGS_KEY = "vortexRingLogs";
const SESSION_LANGUAGE_KEY = "vortexUiLanguage";
const SESSION_ALT_BYPASS_KEY = "vortexAltBypassTabs";
const LOCAL_PENDING_SYNC_KEY = "vortexPendingSettingsSync";
const MEDIA_BADGE_BG = "#6366f1";

export interface BackgroundState {
  readonly isFirefox: boolean;
  readonly engine: CaptureDecisionEngine;
  readonly ring: ExtensionRingBuffer;
  readonly catalog: TabMediaCatalog;
  readonly linkRefresh: LinkRefreshRegistry;
  readonly altBypass: AltBypassTracker;
  readonly fallbackBypass: BrowserFallbackBypass;
  readonly tabIncognitoMap: Map<number, boolean>;
  readonly cookiesApi: CookiesApiWithStores;
  currentLanguage: ExtensionLocale;
  hostPermissionsGranted: boolean;
  pendingSyncFromLocal: boolean;
}

export function broadcastSettingsToTabs(state: BackgroundState): void {
  if (typeof chrome.tabs?.query !== "function") return;
  const rules = state.engine.currentRules();
  void chrome.tabs
    .query({})
    .then((tabs) => {
      for (const tab of tabs) {
        if (tab.id === undefined || tab.id < 0) continue;
        const siteExcluded = tab.url !== undefined ? state.engine.isHostExcluded(tab.url) : false;
        void chrome.tabs
          .sendMessage(tab.id, {
            kind: "vortex.settingsChanged" as const,
            enabled: rules.enabled,
            siteExcluded,
            tabExcluded: siteExcluded,
            language: state.currentLanguage,
          })
          .catch(() => undefined);
      }
    })
    .catch(() => undefined);
}

export function persistLocalSettings(state: BackgroundState, pendingSync: boolean): void {
  if (typeof chrome.storage?.local?.set !== "function") return;
  void chrome.storage.local
    .set({
      [SESSION_RULES_KEY]: state.engine.currentRules(),
      [SESSION_LANGUAGE_KEY]: state.currentLanguage,
      [LOCAL_PENDING_SYNC_KEY]: pendingSync,
    })
    .catch(() => undefined);
}

function updateTabBadgeForState(state: BackgroundState, tabId: number): void {
  if (tabId < 0 || typeof chrome.action === "undefined") return;
  if (state.linkRefresh.countActive() > 0) {
    void chrome.action
      .setBadgeText({ tabId, text: LINK_REFRESH_BADGE_TEXT })
      .catch(() => undefined);
    void chrome.action
      .setBadgeBackgroundColor({ tabId, color: LINK_REFRESH_BADGE_BG })
      .catch(() => undefined);
    return;
  }
  if (state.isFirefox && !state.hostPermissionsGranted) {
    syncHostPermissionBadge(false, chrome.action, true);
    return;
  }
  const text = formatMediaBadgeText(state.catalog.getTabCount(tabId));
  void chrome.action.setBadgeText({ tabId, text }).catch(() => undefined);
  if (text.length > 0) {
    void chrome.action
      .setBadgeBackgroundColor({ tabId, color: MEDIA_BADGE_BG })
      .catch(() => undefined);
  }
}

export function createBadgeController(
  state: BackgroundState,
  onPersistSession: () => void,
): {
  readonly refreshHostPermissionStatus: () => Promise<boolean>;
  readonly updateTabBadge: (tabId: number) => void;
  readonly syncRefreshBadge: () => void;
} {
  let refreshExpiryTimer: ReturnType<typeof setTimeout> | null = null;

  const scheduleRefreshExpiryCheck = (): void => {
    if (refreshExpiryTimer !== null) {
      clearTimeout(refreshExpiryTimer);
      refreshExpiryTimer = null;
    }
    const nextExpiry = state.linkRefresh.nextExpiryMs();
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
      if (state.linkRefresh.pruneExpired()) {
        syncRefreshBadge();
        onPersistSession();
      } else {
        scheduleRefreshExpiryCheck();
      }
    }, delayMs);
  };

  const refreshHostPermissionStatus = async (): Promise<boolean> => {
    state.hostPermissionsGranted = await hasRequiredHostPermissions();
    if (state.linkRefresh.countActive() === 0) {
      syncHostPermissionBadge(state.hostPermissionsGranted, chrome.action, state.isFirefox);
    }
    return state.hostPermissionsGranted;
  };

  const updateTabBadge = (tabId: number): void => updateTabBadgeForState(state, tabId);

  const syncRefreshBadge = (): void => {
    scheduleRefreshExpiryCheck();
    if (typeof chrome.action === "undefined") return;
    if (state.linkRefresh.countActive() > 0) {
      void chrome.action.setBadgeText({ text: LINK_REFRESH_BADGE_TEXT }).catch(() => undefined);
      void chrome.action
        .setBadgeBackgroundColor({ color: LINK_REFRESH_BADGE_BG })
        .catch(() => undefined);
    } else if (state.isFirefox && !state.hostPermissionsGranted) {
      syncHostPermissionBadge(false, chrome.action, true);
    } else {
      void chrome.action.setBadgeText({ text: "" }).catch(() => undefined);
    }
    if (typeof chrome.tabs?.query === "function") {
      void chrome.tabs
        .query({})
        .then((tabs) => {
          for (const tab of tabs) {
            if (tab.id !== undefined && tab.id >= 0) updateTabBadge(tab.id);
          }
        })
        .catch(() => undefined);
    }
  };

  return { refreshHostPermissionStatus, updateTabBadge, syncRefreshBadge };
}

export function createBackgroundSessionGate(
  state: BackgroundState,
  onSyncRefreshBadge: () => void,
): CoalescingSessionGate {
  return new CoalescingSessionGate(async () => {
    const emptyRecord: Record<string, unknown> = {};
    const [localStored, stored] = await Promise.all([
      typeof chrome.storage?.local?.get === "function"
        ? chrome.storage.local
            .get([SESSION_RULES_KEY, SESSION_LANGUAGE_KEY, LOCAL_PENDING_SYNC_KEY])
            .catch(() => emptyRecord)
        : Promise.resolve(emptyRecord),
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
    if (rulesSource !== undefined) state.engine.updateRules(rulesSource);

    const langSource = stored[SESSION_LANGUAGE_KEY] ?? localStored[SESSION_LANGUAGE_KEY];
    if (langSource !== undefined) {
      state.currentLanguage = normalizeLocale(langSource);
      void updateVortexContextMenuTitles(chrome.contextMenus, state.currentLanguage);
    }
    state.pendingSyncFromLocal = localStored[LOCAL_PENDING_SYNC_KEY] === true;

    const rawLogs = stored[SESSION_LOGS_KEY];
    if (isExtensionLogEventList(rawLogs)) mergeHydratedRingLogs(state.ring, rawLogs);
    if (stored[SESSION_MEDIA_CATALOG_KEY] !== undefined) {
      state.catalog.hydrateFromSession(stored[SESSION_MEDIA_CATALOG_KEY]);
    }
    if (stored[SESSION_LINK_REFRESH_KEY] !== undefined) {
      state.linkRefresh.hydrateFromSession(stored[SESSION_LINK_REFRESH_KEY]);
      onSyncRefreshBadge();
    }
    if (stored[SESSION_ALT_BYPASS_KEY] !== undefined) {
      state.altBypass.hydrateFromSession(stored[SESSION_ALT_BYPASS_KEY]);
    }
    broadcastSettingsToTabs(state);
  }, chrome.storage.session);
}

export function buildSessionSnapshot(state: BackgroundState): Record<string, unknown> {
  return {
    [SESSION_RULES_KEY]: state.engine.currentRules(),
    [SESSION_LOGS_KEY]: state.ring.snapshot(),
    [SESSION_LANGUAGE_KEY]: state.currentLanguage,
    [SESSION_MEDIA_CATALOG_KEY]: state.catalog.toSessionSnapshot(),
    [SESSION_LINK_REFRESH_KEY]: state.linkRefresh.toSessionSnapshot(),
    [SESSION_ALT_BYPASS_KEY]: state.altBypass.toSessionSnapshot(),
  };
}

export function registerChromiumFilenameHook(
  state: BackgroundState,
  bridge: NativeBridgeClient,
  sessionGate: CoalescingSessionGate,
  syncRefreshBadge: () => void,
  persistSessionState: () => void,
): void {
  if (typeof chrome.downloads?.onDeterminingFilename === "undefined") return;
  chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
    const deps = {
      engine: state.engine,
      bridge,
      cookiesApi: state.cookiesApi,
      downloadsApi: chrome.downloads,
      ring: state.ring,
      userAgent: navigator.userAgent,
      isAltBypassActive: (tabId?: number, ref?: string) => state.altBypass.isActive(tabId, ref),
      linkRefreshRegistry: state.linkRefresh,
      browserFallbackBypass: state.fallbackBypass,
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
      const hydrationGuardTimer = setTimeout(() => onceSuggest(), 1_900);
      void sessionGate
        .whenHydrated()
        .then(() => {
          clearTimeout(hydrationGuardTimer);
          if (suggested) return;
          handleDeterminingFilename(item, onceSuggest, deps);
          persistSessionState();
        })
        .catch(() => onceSuggest());
      return true;
    }
    const held = handleDeterminingFilename(item, suggest, deps);
    persistSessionState();
    return held;
  });
}

export function registerTabLifecycleListeners(
  state: BackgroundState,
  sessionGate: CoalescingSessionGate,
  updateTabBadge: (tabId: number) => void,
  persistSessionState: () => void,
): void {
  if (typeof chrome.tabs === "undefined") return;
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    const isIncognito = isIncognitoContext(tab);
    state.tabIncognitoMap.set(tabId, isIncognito);
    const nextUrl = changeInfo.url ?? (changeInfo.status === "complete" ? tab.url : undefined);
    if (nextUrl === undefined && changeInfo.title === undefined) return;
    const effectiveUrl = nextUrl ?? tab.url;
    if (effectiveUrl === undefined) return;

    sessionGate.enqueueOrRun(() => {
      const rules = state.engine.currentRules();
      if (
        !rules.enabled ||
        (isIncognito && !rules.captureInIncognito) ||
        state.engine.isUrlExcluded(effectiveUrl)
      ) {
        return;
      }
      const result = state.catalog.handleNavigation(
        tabId,
        effectiveUrl,
        changeInfo.title ?? tab.title,
      );
      if (result.changed) {
        updateTabBadge(tabId);
        persistSessionState();
      }
    });
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    state.tabIncognitoMap.delete(tabId);
    const bypassRemoved = state.altBypass.clearTab(tabId);
    sessionGate.enqueueOrRun(() => {
      if (state.catalog.clearTab(tabId) || bypassRemoved) persistSessionState();
    });
  });
}

export async function getBackgroundTabIsolationContext(tabId: number): Promise<{
  readonly incognito: boolean;
  readonly explicitStoreId?: string;
  readonly tabId: number;
} | null> {
  if (typeof chrome.tabs?.get !== "function") return null;
  const tab = await chrome.tabs.get(tabId);
  const storeId = getOptionalCookieStoreId(tab);
  return {
    incognito: isIncognitoContext(tab),
    ...(storeId !== undefined ? { explicitStoreId: storeId } : {}),
    tabId,
  };
}

export function createInitialBackgroundState(
  isFirefox: boolean,
  engine: CaptureDecisionEngine,
  ring: ExtensionRingBuffer,
  catalog: TabMediaCatalog,
  linkRefresh: LinkRefreshRegistry,
  altBypass: AltBypassTracker,
  fallbackBypass: BrowserFallbackBypass,
): BackgroundState {
  return {
    isFirefox,
    engine,
    ring,
    catalog,
    linkRefresh,
    altBypass,
    fallbackBypass,
    tabIncognitoMap: new Map<number, boolean>(),
    cookiesApi: chrome.cookies,
    currentLanguage: DEFAULT_LOCALE,
    hostPermissionsGranted: true,
    pendingSyncFromLocal: false,
  };
}
