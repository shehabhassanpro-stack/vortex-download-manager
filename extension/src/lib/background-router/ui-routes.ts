/**
 * Privileged Extension UI (Popup & Options) Route Handlers (`TH-33` / `C4-048`).
 *
 * Strictly invoked ONLY after `isAuthenticatedExtensionUiSender(...)` succeeds in `index.ts`.
 */

import { isAllowedTransferUrl, isMediaKind, isValidCaptureRules } from "@vortex/protocol";
import type { BatchScanScope } from "../batch-grabber";
import { normalizeLocale } from "../i18n";
import type { DetectedMediaItem } from "../media-detector";
import {
  resolveTargetMediaItem,
  sanitizeFormatId,
  sanitizeSubtitleLangs,
} from "../media-target-selector";
import { generateUuidV7 } from "../ring-buffer";
import type { BackgroundRouterDeps, ExtensionUiMessage } from "./index";
import { executeMediaDownload, executeMediaInspect, resolvePopupTabContext } from "./pill-routes";

function handleStatusRoute(
  deps: BackgroundRouterDeps,
  sendResponse: (response: unknown) => void,
): boolean {
  const tid = generateUuidV7();
  const pendingRefreshes = deps.linkRefresh?.listActive() ?? [];
  const permPromise = deps.hasHostPermissions
    ? deps.hasHostPermissions().catch(() => false)
    : Promise.resolve(true);
  void Promise.all([
    deps.bridge
      .ensureHandshake(tid)
      .then(() => true)
      .catch(() => false),
    permPromise,
  ]).then(([connected, hostPermissionsGranted]) => {
    sendResponse({
      connected,
      rules: deps.engine.currentRules(),
      language: deps.getLanguage(),
      pendingRefreshes,
      hostPermissionsGranted,
    });
  });
  return true;
}

function handleCancelLinkRefreshRoute(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  const id = typeof msg.downloadId === "string" ? msg.downloadId.trim() : "";
  if (id.length > 0) {
    deps.linkRefresh?.cancel(id);
    deps.bridge.sendLinkRefreshCancelIfConnected?.(id);
  } else {
    for (const entry of deps.linkRefresh?.listActive() ?? []) {
      deps.bridge.sendLinkRefreshCancelIfConnected?.(entry.downloadId);
    }
    deps.linkRefresh?.cancelAll();
  }
  deps.onLinkRefreshChanged?.();
  deps.persistSessionState();
  sendResponse({ ok: true, entries: deps.linkRefresh?.listActive() ?? [] });
  return false;
}

function handleGrabTabLinksRoute(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  const tabId = typeof msg.tabId === "number" ? msg.tabId : -1;
  if (tabId < 0 || deps.grabTabLinks === undefined) {
    sendResponse({ ok: false, sent: 0, error: "Invalid tab for batch link scan" });
    return false;
  }
  const scope: BatchScanScope = msg.scope === "selection" ? "selection" : "page";
  void deps
    .grabTabLinks(tabId, scope)
    .then((res) => sendResponse(res))
    .catch((err: unknown) =>
      sendResponse({
        ok: false,
        sent: 0,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  return true;
}

function handleQuickDownloadRoute(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  const targetUrl = typeof msg.url === "string" ? msg.url.trim() : "";
  if (!isAllowedTransferUrl(targetUrl)) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid download URL" });
    return false;
  }
  const tid = generateUuidV7();
  void deps.bridge
    .sendDownloadHandoff(
      {
        url: targetUrl,
        finalUrl: targetUrl,
        referrer: "",
        suggestedName: "",
        mimeType: "",
        userAgent: deps.userAgent,
        cookies: "",
        headers: {},
        incognito: false,
        source: "context-menu",
        autoStart: false,
        topLevelSite: "",
      },
      tid,
    )
    .then((ack) => {
      deps.persistSessionState();
      sendResponse({ ok: ack.accepted, ack });
    })
    .catch((err: unknown) => {
      deps.persistSessionState();
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
    });
  return true;
}

function handlePopupMediaRoute(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  if (msg.mediaKind !== undefined && !isMediaKind(msg.mediaKind)) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media kind" });
    return false;
  }
  const resolved = resolveTargetMediaItem(deps.catalog, msg);
  if (msg.kind === "vortex.mediaInspect") {
    if (resolved === null) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media URL" });
      return false;
    }
    void resolvePopupTabContext(deps, msg.tabId).then((cookieCtx) =>
      executeMediaInspect(deps, resolved, cookieCtx, sendResponse),
    );
    return true;
  }

  const formatId = sanitizeFormatId(msg.formatId);
  if (resolved === null || formatId === null) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media download request" });
    return false;
  }
  const subtitleLangs = sanitizeSubtitleLangs(msg.subtitleLangs);
  void resolvePopupTabContext(deps, msg.tabId).then((cookieCtx) =>
    executeMediaDownload(deps, resolved, formatId, subtitleLangs, cookieCtx, sendResponse),
  );
  return true;
}

function handleSettingsRoute(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  if (msg.kind === "vortex.updateRules") {
    if (!isValidCaptureRules(msg.rules)) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid capture rules" });
      return false;
    }
    deps.engine.updateRules(msg.rules);
    const synced = deps.bridge.sendSettingsChangedIfConnected?.(msg.rules, deps.getLanguage());
    deps.persistLocalSettings?.(synced === false);
    deps.persistSessionState();
    deps.broadcastSettings?.();
    sendResponse({ ok: true, rules: deps.engine.currentRules() });
    return false;
  }
  if (msg.kind === "vortex.setLanguage" && msg.language !== undefined) {
    const lang = normalizeLocale(msg.language);
    deps.setLanguage(lang);
    const synced = deps.bridge.sendSettingsChangedIfConnected?.(deps.engine.currentRules(), lang);
    deps.persistLocalSettings?.(synced === false);
    deps.persistSessionState();
    deps.broadcastSettings?.();
    sendResponse({ ok: true, language: lang });
    return false;
  }
  return false;
}

export function handlePrivilegedUiMessage(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  switch (msg.kind) {
    case "vortex.getStatus":
      return handleStatusRoute(deps, sendResponse);
    case "vortex.permissionsUpdated":
      deps.onPermissionsUpdated?.();
      sendResponse({ ok: true });
      return false;
    case "vortex.getLinkRefreshes":
      sendResponse({
        ok: true,
        entries: deps.linkRefresh?.listActive() ?? [],
        language: deps.getLanguage(),
      });
      return false;
    case "vortex.cancelLinkRefresh":
      return handleCancelLinkRefreshRoute(deps, msg, sendResponse);
    case "vortex.grabTabLinks":
      return handleGrabTabLinksRoute(deps, msg, sendResponse);
    case "vortex.updateRules":
    case "vortex.setLanguage":
      return handleSettingsRoute(deps, msg, sendResponse);
    case "vortex.getLogs":
      sendResponse({ logs: deps.ring.snapshot() });
      return false;
    case "vortex.getTabMedia": {
      const tabId = typeof msg.tabId === "number" ? msg.tabId : -1;
      const items: readonly DetectedMediaItem[] = tabId >= 0 ? deps.catalog.getTabItems(tabId) : [];
      sendResponse({ items, language: deps.getLanguage() });
      return false;
    }
    case "vortex.quickDownload":
      return handleQuickDownloadRoute(deps, msg, sendResponse);
    case "vortex.mediaInspect":
    case "vortex.mediaDownload":
      return handlePopupMediaRoute(deps, msg, sendResponse);
    default:
      return false;
  }
}
