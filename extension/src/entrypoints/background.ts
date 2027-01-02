import { defineBackground } from "wxt/utils/define-background";
import {
  LINK_REFRESH_ALARM_NAME,
  broadcastSettingsToTabs,
  buildSessionSnapshot,
  createBackgroundSessionGate,
  createBadgeController,
  createInitialBackgroundState,
  getBackgroundTabIsolationContext,
  persistLocalSettings,
  registerChromiumFilenameHook,
  registerTabLifecycleListeners,
  type BackgroundState,
} from "../lib/background-lifecycle";
import {
  createContextMenuClickHandler,
  createPassiveWebRequestObserver,
  createTabLinkGrabber,
} from "../lib/background-observers";
import { createBackgroundMessageHandler } from "../lib/background-router";
import { CaptureDecisionEngine, DEFAULT_CAPTURE_RULES } from "../lib/capture-engine";
import { registerVortexContextMenus, updateVortexContextMenuTitles } from "../lib/context-menus";
import { registerFirefoxBlockingCapture } from "../lib/firefox-capture";
import { normalizeLocale } from "../lib/i18n";
import { LinkRefreshRegistry, openOrFocusReferrerTab } from "../lib/link-refresh-state";
import { NATIVE_HOST_ID, NativeBridgeClient } from "../lib/live-handoff";
import { TabMediaCatalog } from "../lib/media-detector";
import { ExtensionRingBuffer, MAX_RING_BUFFER_EVENTS } from "../lib/ring-buffer";
import { getBoolProp } from "../lib/runtime-guards";
import {
  AltBypassTracker,
  BrowserFallbackBypass,
  type CoalescingSessionGate,
} from "../lib/session-hydration";

function resolveRuntimeExtensionOrigin(): string | undefined {
  try {
    if (typeof chrome.runtime.getURL === "function") {
      const origin = new URL(chrome.runtime.getURL("")).origin;
      return origin !== "null" ? origin : undefined;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function createWiredNativeBridge(
  state: BackgroundState,
  sessionGate: CoalescingSessionGate,
  syncRefreshBadge: () => void,
  persistSessionState: () => void,
): NativeBridgeClient {
  return new NativeBridgeClient(
    { connect: () => chrome.runtime.connectNative(NATIVE_HOST_ID) },
    state.engine,
    state.ring,
    () => {
      persistLocalSettings(state, false);
      persistSessionState();
      broadcastSettingsToTabs(state);
    },
    (lang) => {
      state.currentLanguage = normalizeLocale(lang);
      void updateVortexContextMenuTitles(chrome.contextMenus, state.currentLanguage);
      persistLocalSettings(state, false);
      persistSessionState();
      broadcastSettingsToTabs(state);
    },
    (req, traceId) => {
      void sessionGate.whenHydrated().then(() => {
        const entry = state.linkRefresh.begin(req);
        if (entry === null) return;
        syncRefreshBadge();
        persistSessionState();
        const alreadyOpened = getBoolProp(req, "alreadyOpenedByCore") === true;
        if (!alreadyOpened && entry.referrerUrl.length > 0 && typeof chrome.tabs !== "undefined") {
          void openOrFocusReferrerTab(chrome.tabs, entry.referrerUrl).catch(() => undefined);
        }
        state.ring.push("INFO", traceId, "linkRefresh.armed", `downloadId=${entry.downloadId}`);
      });
    },
  );
}

function registerMessageRouterListener(
  state: BackgroundState,
  bridge: NativeBridgeClient,
  sessionGate: CoalescingSessionGate,
  badges: ReturnType<typeof createBadgeController>,
  grabTabLinks: ReturnType<typeof createTabLinkGrabber>,
  persistSessionState: () => void,
): void {
  const runtimeExtensionOrigin = resolveRuntimeExtensionOrigin();
  const messageHandler = createBackgroundMessageHandler({
    runtimeId: chrome.runtime.id,
    ...(runtimeExtensionOrigin !== undefined ? { extensionOrigin: runtimeExtensionOrigin } : {}),
    engine: state.engine,
    bridge,
    catalog: state.catalog,
    ring: state.ring,
    cookiesApi: state.cookiesApi,
    userAgent: navigator.userAgent,
    getLanguage: () => state.currentLanguage,
    setLanguage: (lang) => {
      state.currentLanguage = lang;
      void updateVortexContextMenuTitles(chrome.contextMenus, state.currentLanguage);
    },
    markAltBypass: (tabId, pageUrl) => {
      state.altBypass.mark(tabId, pageUrl);
      persistSessionState();
    },
    persistSessionState,
    persistLocalSettings: (pendingSync) => persistLocalSettings(state, pendingSync),
    updateTabBadge: badges.updateTabBadge,
    broadcastSettings: () => broadcastSettingsToTabs(state),
    linkRefresh: state.linkRefresh,
    onLinkRefreshChanged: badges.syncRefreshBadge,
    grabTabLinks,
    hasHostPermissions: () => badges.refreshHostPermissionStatus(),
    onPermissionsUpdated: () => {
      void badges.refreshHostPermissionStatus();
    },
    getTabIsolationContext: getBackgroundTabIsolationContext,
  });

  chrome.runtime.onMessage.addListener((rawMsg: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || chrome.runtime.id.length === 0) return false;
    if (!sessionGate.isHydrated()) {
      void sessionGate.whenHydrated().then(() => {
        messageHandler(rawMsg, sender, sendResponse);
      });
      return true;
    }
    return messageHandler(rawMsg, sender, sendResponse);
  });
}

function registerRuntimeAndMenuListeners(
  state: BackgroundState,
  bridge: NativeBridgeClient,
  sessionGate: CoalescingSessionGate,
  badges: ReturnType<typeof createBadgeController>,
  persistSessionState: () => void,
): void {
  const observerDeps = {
    engine: state.engine,
    bridge,
    catalog: state.catalog,
    ring: state.ring,
    cookiesApi: state.cookiesApi,
    sessionGate,
    fallbackBypass: state.fallbackBypass,
    tabIncognitoMap: state.tabIncognitoMap,
    updateTabBadge: badges.updateTabBadge,
    persistSessionState,
  };
  const grabTabLinks = createTabLinkGrabber(observerDeps);

  const initMenus = (): void => {
    void sessionGate.whenHydrated().then(() => {
      void registerVortexContextMenus(chrome.contextMenus, state.currentLanguage);
    });
  };
  chrome.runtime.onInstalled.addListener(initMenus);
  chrome.runtime.onStartup?.addListener(initMenus);
  chrome.contextMenus.onClicked.addListener(
    createContextMenuClickHandler(observerDeps, grabTabLinks),
  );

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

  registerTabLifecycleListeners(state, sessionGate, badges.updateTabBadge, persistSessionState);
  registerMessageRouterListener(
    state,
    bridge,
    sessionGate,
    badges,
    grabTabLinks,
    persistSessionState,
  );
}

export default defineBackground(() => {
  const isFirefox = import.meta.env.BROWSER === "firefox";
  const state = createInitialBackgroundState(
    isFirefox,
    new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
    new ExtensionRingBuffer(MAX_RING_BUFFER_EVENTS),
    new TabMediaCatalog(),
    new LinkRefreshRegistry(),
    new AltBypassTracker(),
    new BrowserFallbackBypass(),
  );

  const sessionGateBox: { current?: CoalescingSessionGate } = {};
  const persistSessionState = (): void => {
    void sessionGateBox.current?.schedulePersist(() => buildSessionSnapshot(state));
  };
  const badges = createBadgeController(state, persistSessionState);
  const sessionGate = createBackgroundSessionGate(state, badges.syncRefreshBadge);
  sessionGateBox.current = sessionGate;
  const bridge = createWiredNativeBridge(
    state,
    sessionGate,
    badges.syncRefreshBadge,
    persistSessionState,
  );

  void sessionGate.whenHydrated().then(() => {
    if (state.pendingSyncFromLocal) {
      bridge.queuePendingSettingsSync(state.engine.currentRules(), state.currentLanguage);
    }
  });

  chrome.alarms?.onAlarm?.addListener((alarm) => {
    if (alarm.name === LINK_REFRESH_ALARM_NAME) {
      void sessionGate.whenHydrated().then(() => {
        state.linkRefresh.pruneExpired();
        badges.syncRefreshBadge();
        persistSessionState();
      });
    }
  });

  // Compile-time branch tree-shakes Firefox capture completely out of `chrome-mv3`!
  if (import.meta.env.BROWSER === "firefox") {
    registerFirefoxBlockingCapture({
      engine: state.engine,
      bridge,
      cookiesApi: state.cookiesApi,
      ring: state.ring,
      userAgent: navigator.userAgent,
      isAltBypassActive: (tabId, ref) => state.altBypass.isActive(tabId, ref),
      linkRefreshRegistry: state.linkRefresh,
      browserFallbackBypass: state.fallbackBypass,
      isHydrated: () => sessionGate.isHydrated(),
      waitForHydration: () => sessionGate.whenHydrated(),
      onLinkRefreshChanged: () => {
        badges.syncRefreshBadge();
        persistSessionState();
      },
      onStateChanged: persistSessionState,
      getTabUrl: (tabId) => state.catalog.getTabPageUrl(tabId),
    });
    void badges.refreshHostPermissionStatus();
    chrome.permissions?.onAdded?.addListener(() => void badges.refreshHostPermissionStatus());
    chrome.permissions?.onRemoved?.addListener(() => void badges.refreshHostPermissionStatus());
  } else {
    registerChromiumFilenameHook(
      state,
      bridge,
      sessionGate,
      badges.syncRefreshBadge,
      persistSessionState,
    );
  }

  registerRuntimeAndMenuListeners(state, bridge, sessionGate, badges, persistSessionState);
});
