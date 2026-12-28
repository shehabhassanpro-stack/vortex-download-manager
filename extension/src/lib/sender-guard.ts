/**
 * MV3 Sender Authentication & Confused-Deputy Same-Origin Policy (SOP) Guard (`C4-046` / `TH-33`).
 *
 * Enforces strict privilege separation between:
 * - Authenticated extension UI pages (`chrome-extension://<id>/` and `moz-extension://<uuid>/`)
 * - Untrusted web page content scripts (pinned strictly to `sender.tab.id` & `sender.tab.url`,
 *   never allowed to trigger cookie-bearing media RPCs against uncataloged cross-origin URLs).
 */

import { isAllowedTransferUrl } from "@vortex/protocol";
import type { TabMediaCatalog } from "./tab-media-catalog";

export interface BackgroundSenderTabLike {
  readonly id?: number | undefined;
  readonly url?: string | undefined;
  readonly title?: string | undefined;
  readonly incognito?: boolean | undefined;
  readonly cookieStoreId?: string | undefined;
}

export interface BackgroundSenderLike {
  readonly id?: string | undefined;
  readonly origin?: string | undefined;
  readonly url?: string | undefined;
  readonly tab?: BackgroundSenderTabLike | undefined;
}

export interface ContentScriptTabContext {
  readonly tabId: number;
  readonly pageUrl: string;
  readonly tabTitle?: string;
  readonly incognito: boolean;
  readonly cookieStoreId?: string;
}

function isValidMozExtensionUrlOrOrigin(raw: string, requirePath: boolean): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "moz-extension:" || parsed.hostname.length === 0) {
      return false;
    }
    return !requirePath || parsed.pathname.startsWith("/");
  } catch {
    return false;
  }
}

/**
 * Validates privileged Popup/Options senders (`TH-33`) across both Chromium
 * (`chrome-extension://<runtime.id>/`) and Firefox (`moz-extension://<runtime.uuid>/`),
 * always enforcing `sender.id === runtimeId`.
 */
export function isAuthenticatedExtensionUiSender(
  sender: BackgroundSenderLike,
  runtimeId: string,
  expectedOrigin?: string,
): boolean {
  if (sender.id !== runtimeId || runtimeId.length === 0) {
    return false;
  }

  if (expectedOrigin !== undefined && expectedOrigin.length > 0) {
    if (sender.origin !== undefined && sender.origin !== expectedOrigin) {
      return false;
    }
    return (
      sender.origin === expectedOrigin ||
      (sender.url !== undefined && sender.url.startsWith(`${expectedOrigin}/`))
    );
  }

  const chromeOrigin = `chrome-extension://${runtimeId}`;
  if (sender.origin !== undefined) {
    if (sender.origin === chromeOrigin) {
      return sender.url === undefined || sender.url.startsWith(`${chromeOrigin}/`);
    }
    if (isValidMozExtensionUrlOrOrigin(sender.origin, false)) {
      return sender.url === undefined || sender.url.startsWith(`${sender.origin}/`);
    }
    return false;
  }

  if (sender.url === undefined) {
    return false;
  }
  return (
    sender.url.startsWith(`${chromeOrigin}/`) || isValidMozExtensionUrlOrOrigin(sender.url, true)
  );
}

/**
 * Extracts hardened browser-verified tab metadata (`tabId`, `pageUrl`, `incognito`, `cookieStoreId`)
 * from an untrusted content-script `MessageSender`.
 */
export function extractHardenedContentScriptTabContext(
  sender: BackgroundSenderLike,
): ContentScriptTabContext | null {
  const tabId = sender.tab?.id;
  if (tabId === undefined || tabId < 0) {
    return null;
  }
  const candidateUrl = sender.tab?.url !== undefined ? sender.tab.url : sender.url;
  const rawUrl =
    typeof candidateUrl === "string" && isAllowedTransferUrl(candidateUrl) ? candidateUrl : "";
  if (rawUrl.length === 0) {
    return null;
  }
  const cookieStoreId =
    typeof sender.tab?.cookieStoreId === "string" && sender.tab.cookieStoreId.trim().length > 0
      ? sender.tab.cookieStoreId.trim()
      : undefined;
  return {
    tabId,
    pageUrl: rawUrl,
    incognito: sender.tab?.incognito === true || cookieStoreId === "firefox-private",
    ...(cookieStoreId !== undefined ? { cookieStoreId } : {}),
    ...(typeof sender.tab?.title === "string" && sender.tab.title.length > 0
      ? { tabTitle: sender.tab.title }
      : {}),
  };
}

/**
 * Checks whether `candidateUrl` shares the exact `scheme://host:port` Web Origin with `tabUrl`.
 */
export function isStrictSameOriginUrl(tabUrl: string, candidateUrl: string): boolean {
  if (!isAllowedTransferUrl(tabUrl) || !isAllowedTransferUrl(candidateUrl)) {
    return false;
  }
  try {
    const a = new URL(tabUrl);
    const b = new URL(candidateUrl);
    if ((a.protocol !== "http:" && a.protocol !== "https:") || a.protocol !== b.protocol) {
      return false;
    }
    return a.origin === b.origin;
  } catch {
    return false;
  }
}

/**
 * Confused-Deputy SOP Guard for untrusted content-script `vortex.pillInspect` / `vortex.pillDownload` (`C4-046`):
 * Permits cookie attachment & Core RPC ONLY when `candidateMediaUrl` was either:
 * (a) Passively observed by `webRequest` inside `senderTabId` (`catalog`), OR
 * (b) Shares the exact `protocol + hostname + port` Web Origin as browser-verified `senderTabUrl`.
 */
export function authorizeContentScriptMediaTarget(
  senderTabId: number,
  senderTabUrl: string,
  candidateMediaUrl: string,
  catalog: TabMediaCatalog,
): boolean {
  const trimmed = candidateMediaUrl.trim();
  if (!isAllowedTransferUrl(trimmed) || !isAllowedTransferUrl(senderTabUrl)) {
    return false;
  }
  if (senderTabId >= 0) {
    const tabItems = catalog.getTabItems(senderTabId);
    if (tabItems.some((item) => item.mediaUrl === trimmed)) {
      return true;
    }
  }
  return isStrictSameOriginUrl(senderTabUrl, trimmed);
}

/**
 * Returns `true` only for official YouTube hostnames (`youtube.com`, `*.youtube.com`,
 * `youtu.be`, `youtube-nocookie.com`, `*.youtube-nocookie.com`) used to gate YouTube SPA events (`C4-040`).
 */
export function isYouTubeHostname(rawHostname: string): boolean {
  const host = rawHostname.trim().toLowerCase().replace(/\.+$/, "");
  return (
    host === "youtube.com" ||
    host.endsWith(".youtube.com") ||
    host === "youtu.be" ||
    host === "youtube-nocookie.com" ||
    host.endsWith(".youtube-nocookie.com")
  );
}
