/**
 * Content-Script Video Pill & Store-Isolated Media RPC Handlers (`C4-043` / `C4-046` / `C4-048`).
 *
 * Enforces strict confused-deputy SOP authorization and `storeId`-isolated cookies while keeping
 * every route handler concise (`<= 65` LOC).
 */

import { isMediaKind, type MediaDownloadAck, type MediaInspectResp } from "@vortex/protocol";
import {
  collectIsolatedMergedCookies,
  deriveTopLevelSite,
  type CookieIsolationContext,
} from "../cookies";
import {
  extractLowerHostname,
  isTabEligibleForRules,
  resolveSameOriginPageUrl,
  sanitizeFormatId,
  sanitizeSubtitleLangs,
  selectBestTabMediaTarget,
  type ResolvedMediaTarget,
} from "../media-target-selector";
import { generateUuidV7 } from "../ring-buffer";
import {
  authorizeContentScriptMediaTarget,
  extractHardenedContentScriptTabContext,
  type BackgroundSenderLike,
} from "../sender-guard";
import type { BackgroundRouterDeps, ExtensionUiMessage } from "./index";

const ERR_CROSS_ORIGIN = "VTX-SEC-001: Cross-origin media target rejected";
const ERR_INCOGNITO_OFF = "VTX-SEC-001: Incognito capture disabled";

export async function resolvePopupTabContext(
  deps: BackgroundRouterDeps,
  tabId: number | undefined,
): Promise<CookieIsolationContext> {
  if (typeof tabId === "number" && tabId >= 0 && deps.getTabIsolationContext !== undefined) {
    try {
      const ctx = await deps.getTabIsolationContext(tabId);
      if (ctx !== null) return ctx;
    } catch {
      // Fall through to safe default
    }
  }
  return {
    incognito: false,
    ...(typeof tabId === "number" && tabId >= 0 ? { tabId } : {}),
  };
}

function handlePillExcludeSite(
  deps: BackgroundRouterDeps,
  pageUrl: string,
  sendResponse: (response: unknown) => void,
): boolean {
  const excludedHost = extractLowerHostname(pageUrl);
  if (excludedHost === null) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid page host" });
    return false;
  }
  const cur = deps.engine.currentRules();
  const alreadyExcluded = cur.excludedHosts.some(
    (host) => host.trim().toLowerCase() === excludedHost,
  );
  if (!alreadyExcluded) {
    const nextRules = { ...cur, excludedHosts: [...cur.excludedHosts, excludedHost] };
    deps.engine.updateRules(nextRules);
    const synced = deps.bridge.sendSettingsChangedIfConnected?.(nextRules, deps.getLanguage());
    deps.persistLocalSettings?.(synced === false);
    deps.persistSessionState();
    deps.broadcastSettings?.();
  }
  sendResponse({
    ok: true,
    excludedHost,
    enabled: deps.engine.currentRules().enabled,
    siteExcluded: true,
    tabExcluded: true,
  });
  return false;
}

function handlePillInspect(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  tabId: number,
  senderPageUrl: string,
  effectivePageUrl: string,
  effectiveTitle: string | undefined,
  cookieCtx: CookieIsolationContext,
  sendResponse: (response: unknown) => void,
): boolean {
  const rawVideoSrc = typeof msg.videoSrc === "string" ? msg.videoSrc.trim() : "";
  if (
    rawVideoSrc.length > 0 &&
    !authorizeContentScriptMediaTarget(tabId, senderPageUrl, rawVideoSrc, deps.catalog)
  ) {
    sendResponse({ ok: false, error: ERR_CROSS_ORIGIN });
    return false;
  }
  const target = selectBestTabMediaTarget(
    tabId,
    effectivePageUrl,
    effectiveTitle,
    deps.catalog,
    rawVideoSrc.length > 0 ? rawVideoSrc : undefined,
  );
  if (
    target === null ||
    !authorizeContentScriptMediaTarget(tabId, senderPageUrl, target.mediaUrl, deps.catalog)
  ) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media URL" });
    return false;
  }
  executeMediaInspect(deps, target, cookieCtx, sendResponse);
  return true;
}

function handlePillDownload(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  tabId: number,
  senderPageUrl: string,
  effectivePageUrl: string,
  effectiveTitle: string | undefined,
  cookieCtx: CookieIsolationContext,
  sendResponse: (response: unknown) => void,
): boolean {
  if (msg.mediaKind !== undefined && !isMediaKind(msg.mediaKind)) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media kind" });
    return false;
  }
  const formatId = sanitizeFormatId(msg.formatId);
  if (formatId === null) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media format" });
    return false;
  }
  const subtitleLangs = sanitizeSubtitleLangs(msg.subtitleLangs);
  const explicitMediaUrl = typeof msg.mediaUrl === "string" ? msg.mediaUrl.trim() : "";
  if (
    explicitMediaUrl.length > 0 &&
    !authorizeContentScriptMediaTarget(tabId, senderPageUrl, explicitMediaUrl, deps.catalog)
  ) {
    sendResponse({ ok: false, error: ERR_CROSS_ORIGIN });
    return false;
  }
  const rawVideoSrc = typeof msg.videoSrc === "string" ? msg.videoSrc.trim() : "";
  if (
    rawVideoSrc.length > 0 &&
    !authorizeContentScriptMediaTarget(tabId, senderPageUrl, rawVideoSrc, deps.catalog)
  ) {
    sendResponse({ ok: false, error: ERR_CROSS_ORIGIN });
    return false;
  }

  const target: ResolvedMediaTarget | null =
    explicitMediaUrl.length > 0
      ? {
          pageUrl: effectivePageUrl,
          mediaUrl: explicitMediaUrl,
          isPlaylist: msg.isPlaylist === true,
          ...(msg.mediaKind !== undefined ? { mediaKind: msg.mediaKind } : {}),
          ...(effectiveTitle !== undefined ? { title: effectiveTitle } : {}),
        }
      : selectBestTabMediaTarget(
          tabId,
          effectivePageUrl,
          effectiveTitle,
          deps.catalog,
          rawVideoSrc.length > 0 ? rawVideoSrc : undefined,
        );
  if (
    target === null ||
    !authorizeContentScriptMediaTarget(tabId, senderPageUrl, target.mediaUrl, deps.catalog)
  ) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media download request" });
    return false;
  }
  executeMediaDownload(deps, target, formatId, subtitleLangs, cookieCtx, sendResponse);
  return true;
}

export function handleContentPillMessage(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
): boolean {
  const ctx = extractHardenedContentScriptTabContext(sender);
  if (ctx === null) return false;

  if (msg.kind === "vortex.pillGetState") {
    const rules = deps.engine.currentRules();
    const siteExcluded = deps.engine.isHostExcluded(ctx.pageUrl);
    sendResponse({
      ok: true,
      enabled: rules.enabled,
      siteExcluded,
      tabExcluded: siteExcluded,
      language: deps.getLanguage(),
      items: deps.catalog.getTabItems(ctx.tabId),
    });
    return false;
  }
  if (msg.kind === "vortex.pillExcludeSite") {
    return handlePillExcludeSite(deps, ctx.pageUrl, sendResponse);
  }

  const rules = deps.engine.currentRules();
  if (ctx.incognito && !rules.captureInIncognito) {
    sendResponse({ ok: false, error: ERR_INCOGNITO_OFF });
    return false;
  }
  const effectivePageUrl = resolveSameOriginPageUrl(ctx.pageUrl, msg.pageUrl);
  if (!isTabEligibleForRules(rules, effectivePageUrl)) {
    sendResponse({ ok: false, error: "Site excluded or capture disabled" });
    return false;
  }
  const effectiveTitle =
    typeof msg.title === "string" && msg.title.trim().length > 0
      ? msg.title.trim().slice(0, 200)
      : ctx.tabTitle;
  const cookieCtx: CookieIsolationContext = {
    incognito: ctx.incognito,
    explicitStoreId: ctx.cookieStoreId,
    tabId: ctx.tabId,
  };

  if (msg.kind === "vortex.pillInspect") {
    return handlePillInspect(
      deps,
      msg,
      ctx.tabId,
      ctx.pageUrl,
      effectivePageUrl,
      effectiveTitle,
      cookieCtx,
      sendResponse,
    );
  }
  return handlePillDownload(
    deps,
    msg,
    ctx.tabId,
    ctx.pageUrl,
    effectivePageUrl,
    effectiveTitle,
    cookieCtx,
    sendResponse,
  );
}

export function executeMediaInspect(
  deps: BackgroundRouterDeps,
  resolved: ResolvedMediaTarget,
  cookieCtx: CookieIsolationContext,
  sendResponse: (response: unknown) => void,
): void {
  const rules = deps.engine.currentRules();
  if (cookieCtx.incognito && !rules.captureInIncognito) {
    sendResponse({ ok: false, error: ERR_INCOGNITO_OFF });
    return;
  }
  const tid = generateUuidV7();
  void (async (): Promise<void> => {
    try {
      const topLevelSite = deriveTopLevelSite(resolved.pageUrl, resolved.mediaUrl);
      const cookies = await collectIsolatedMergedCookies(
        deps.cookiesApi,
        rules,
        resolved.mediaUrl,
        topLevelSite,
        cookieCtx,
      );
      const resp: MediaInspectResp = await deps.bridge.sendMediaInspect(
        {
          pageUrl: resolved.pageUrl,
          mediaUrl: resolved.mediaUrl,
          referrer: resolved.pageUrl,
          userAgent: deps.userAgent,
          cookies,
          topLevelSite,
          isPlaylist: resolved.isPlaylist,
          ...(resolved.mediaKind !== undefined ? { mediaKind: resolved.mediaKind } : {}),
        },
        tid,
      );
      deps.ring.push("INFO", tid, "media.inspect.ok", resolved.mediaUrl);
      deps.persistSessionState();
      sendResponse({ ok: true, result: resp });
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", tid, "media.inspect.err", `${detail} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: false, error: detail });
    }
  })();
}

export function executeMediaDownload(
  deps: BackgroundRouterDeps,
  resolved: ResolvedMediaTarget,
  formatId: string,
  subtitleLangs: readonly string[],
  cookieCtx: CookieIsolationContext,
  sendResponse: (response: unknown) => void,
): void {
  const rules = deps.engine.currentRules();
  if (cookieCtx.incognito && !rules.captureInIncognito) {
    sendResponse({ ok: false, error: ERR_INCOGNITO_OFF });
    return;
  }
  const tid = generateUuidV7();
  void (async (): Promise<void> => {
    try {
      const topLevelSite = deriveTopLevelSite(resolved.pageUrl, resolved.mediaUrl);
      const cookies = await collectIsolatedMergedCookies(
        deps.cookiesApi,
        rules,
        resolved.mediaUrl,
        topLevelSite,
        cookieCtx,
      );
      const ack: MediaDownloadAck = await deps.bridge.sendMediaDownload(
        {
          pageUrl: resolved.pageUrl,
          mediaUrl: resolved.mediaUrl,
          formatId,
          subtitleLangs,
          userAgent: deps.userAgent,
          cookies,
          topLevelSite,
          isPlaylist: resolved.isPlaylist,
          referrer: resolved.pageUrl,
          ...(resolved.title !== undefined ? { title: resolved.title } : {}),
          ...(resolved.mediaKind !== undefined ? { mediaKind: resolved.mediaKind } : {}),
        },
        tid,
      );
      deps.ring.push("INFO", tid, "media.download.ok", `${formatId} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: ack.accepted, ack });
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", tid, "media.download.err", `${detail} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: false, error: detail });
    }
  })();
}
