/**
 * MV3 Store-Scoped Cookie Isolation & Compact PSL CHIPS `topLevelSite` Matcher (`C4-043`).
 *
 * Security invariants (`TH-04` / `TH-08` / `TH-28`):
 * - Every cookie lookup resolves an explicit isolated `storeId` / `tab.cookieStoreId`.
 * - Incognito tabs fail closed (`null` -> `0` `cookies.getAll` queries, `cookies = ""`) when
 *   `captureInIncognito === false` OR when no isolated incognito cookie store can be proven
 *   (NEVER falling back to default store `"0"` or `"firefox-default"`).
 * - CHIPS `topLevelSite` computes canonical `scheme://eTLD+1` via a zero-dependency compact PSL table.
 */

import type { CaptureRules } from "@vortex/protocol";

export interface CookiesApiLike {
  getAll(details: chrome.cookies.GetAllDetails): Promise<chrome.cookies.Cookie[]>;
}

export interface CookieStoreLike {
  readonly id: string;
  readonly tabIds: readonly number[];
  readonly incognito?: boolean;
}

export interface CookiesApiWithStores extends CookiesApiLike {
  getAllCookieStores?: () => Promise<CookieStoreLike[]>;
}

export interface CookieIsolationContext {
  readonly incognito: boolean;
  /** Explicit `DownloadItem.storeId` (Chromium/Firefox) or `Tab.cookieStoreId` (`firefox-container-*`). */
  readonly explicitStoreId?: string | undefined;
  readonly tabId?: number | undefined;
}

const NORMAL_DEFAULT_STORE_IDS = new Set<string>(["0", "firefox-default"]);
const KNOWN_INCOGNITO_STORE_IDS = new Set<string>(["1", "firefox-private"]);
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * Compact Public Suffix List (multi-label ccTLD & common multi-tenant platform suffixes)
 * aligned with CHIPS `scheme://eTLD+1` site boundaries (`C4-043`).
 */
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set<string>(
  (
    "co.uk org.uk ac.uk gov.uk me.uk net.uk com.au net.au org.au edu.au gov.au " +
    "co.jp ne.jp or.jp go.jp ac.jp com.br net.br org.br gov.br com.cn net.cn org.cn gov.cn " +
    "com.tr com.eg edu.eg gov.eg com.sa co.in net.in org.in co.nz co.za co.kr com.mx com.sg " +
    "com.hk com.tw com.ar com.ua com.pl com.my com.ph com.vn co.id co.il co.th com.pk com.ng " +
    "com.co eu.org github.io gitlab.io pages.dev workers.dev vercel.app netlify.app " +
    "herokuapp.com cloudfront.net amazonaws.com s3.amazonaws.com storage.googleapis.com " +
    "azurewebsites.net blob.core.windows.net appspot.com web.app firebaseapp.com " +
    "blogspot.com wordpress.com r2.dev fly.dev onrender.com"
  ).split(" "),
);

function isIpLiteralHost(host: string): boolean {
  return host.startsWith("[") || host.includes(":") || IPV4_RE.test(host);
}

/**
 * Computes the canonical `eTLD+1` registrable domain for a hostname (or returns IP literals and
 * single-label hosts such as `localhost` unchanged).
 */
export function computeRegistrableDomain(rawHostname: string): string {
  const cleaned = rawHostname.trim().toLowerCase().replace(/\.+$/, "");
  if (cleaned.length === 0) {
    return "";
  }
  if (isIpLiteralHost(cleaned)) {
    return cleaned.includes(":") && !cleaned.startsWith("[") ? `[${cleaned}]` : cleaned;
  }

  const labels = cleaned.split(".").filter((label) => label.length > 0);
  if (labels.length <= 2) {
    return labels.join(".");
  }

  if (labels.length >= 4) {
    const lastThree = labels.slice(-3).join(".");
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastThree)) {
      return labels.slice(-4).join(".");
    }
  }

  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join(".");
  }

  return lastTwo;
}

function parseTopLevelSiteCandidate(rawUrl?: string): string {
  if (rawUrl === undefined || rawUrl.trim().length === 0) {
    return "";
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    const registrable = computeRegistrableDomain(parsed.hostname);
    return registrable.length > 0 ? `${parsed.protocol}//${registrable}` : "";
  } catch {
    return "";
  }
}

/**
 * Derives the canonical CHIPS `topLevelSite` (`scheme://eTLD+1`) from a referrer or fallback URL.
 */
export function deriveRegistrableTopLevelSite(
  referrerOrTabUrl?: string,
  fallbackUrl?: string,
): string {
  const primary = parseTopLevelSiteCandidate(referrerOrTabUrl);
  if (primary.length > 0) {
    return primary;
  }
  return parseTopLevelSiteCandidate(fallbackUrl);
}

function isStoreExplicitlyIncognito(store: CookieStoreLike): boolean {
  return store.incognito === true || KNOWN_INCOGNITO_STORE_IDS.has(store.id);
}

/**
 * Resolves the exact isolated cookie `storeId` (`C4-043`):
 * 1. If `ctx.incognito && !rules.captureInIncognito`, returns `null` (fail closed).
 * 2. If `ctx.explicitStoreId` is non-empty, returns it verbatim (rejecting default normal stores
 *    if `ctx.incognito === true`).
 * 3. Queries `cookiesApi.getAllCookieStores()` when available: matches `ctx.tabId` first, then
 *    matches an explicit incognito store (or default normal store for non-incognito contexts).
 * 4. FAIL-CLOSED: if `ctx.incognito === true` and no isolated incognito `storeId` can be proven,
 *    returns `null` (caller MUST attach `""` with ZERO `chrome.cookies.getAll` calls!).
 *    For non-incognito callers without `getAllCookieStores` (unit-test shims), returns `""`.
 */
export async function resolveIsolatedCookieStoreId(
  cookiesApi: CookiesApiWithStores,
  rules: CaptureRules,
  ctx: CookieIsolationContext,
): Promise<string | null> {
  if (ctx.incognito && !rules.captureInIncognito) {
    return null;
  }

  const explicit = ctx.explicitStoreId?.trim() ?? "";
  if (explicit.length > 0) {
    if (ctx.incognito && NORMAL_DEFAULT_STORE_IDS.has(explicit)) {
      return null;
    }
    return explicit;
  }

  if (typeof cookiesApi.getAllCookieStores === "function") {
    try {
      const stores = await cookiesApi.getAllCookieStores();
      if (Array.isArray(stores)) {
        if (ctx.tabId !== undefined && ctx.tabId >= 0) {
          const tabStore = stores.find(
            (s) => Array.isArray(s.tabIds) && s.tabIds.includes(ctx.tabId as number),
          );
          if (tabStore !== undefined && tabStore.id.length > 0) {
            if (ctx.incognito && NORMAL_DEFAULT_STORE_IDS.has(tabStore.id)) {
              return null;
            }
            return tabStore.id;
          }
        }

        if (ctx.incognito) {
          const incogStore = stores.find((s) => s.id.length > 0 && isStoreExplicitlyIncognito(s));
          return incogStore !== undefined ? incogStore.id : null;
        }

        const normalStore = stores.find(
          (s) =>
            s.id.length > 0 &&
            (NORMAL_DEFAULT_STORE_IDS.has(s.id) || !isStoreExplicitlyIncognito(s)),
        );
        if (normalStore !== undefined) {
          return normalStore.id;
        }
      }
    } catch {
      if (ctx.incognito) {
        return null;
      }
    }
  }

  return ctx.incognito ? null : "";
}
