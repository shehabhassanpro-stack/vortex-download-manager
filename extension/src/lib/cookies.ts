/**
 * Standard + CHIPS (`Cookies Having Independent Partitioned State`) Cookie Merger (`P1-T28` / `C4-043`).
 *
 * Queries both unpartitioned cookies (`chrome.cookies.getAll({ url, storeId })`) and CHIPS
 * partitioned cookies (`chrome.cookies.getAll({ url, storeId, partitionKey: { topLevelSite } })`),
 * preserving RFC 6265 longest-path precedence, stripping `\0`/`\r`/`\n`, enforcing strict
 * `storeId` isolation across Incognito & Firefox Containers, and NEVER logging cookie values (`TH-08`).
 */

import { MAX_COOKIES_BYTES, type CaptureRules } from "@vortex/protocol";
import {
  deriveRegistrableTopLevelSite,
  resolveIsolatedCookieStoreId,
  type CookieIsolationContext,
  type CookiesApiLike,
  type CookiesApiWithStores,
} from "./cookie-isolation";

export {
  computeRegistrableDomain,
  resolveIsolatedCookieStoreId,
  type CookieIsolationContext,
  type CookieStoreLike,
  type CookiesApiLike,
  type CookiesApiWithStores,
} from "./cookie-isolation";

/**
 * Derives the canonical CHIPS `topLevelSite` (`scheme://eTLD+1`) from a referrer or fallback URL.
 */
export function deriveTopLevelSite(referrerOrTabUrl?: string, fallbackUrl?: string): string {
  return deriveRegistrableTopLevelSite(referrerOrTabUrl, fallbackUrl);
}

function isSafeCookieField(value: string): boolean {
  return !value.includes("\r") && !value.includes("\n") && !value.includes("\0");
}

/**
 * Appends safe cookies while preserving RFC 6265 longest-path precedence (`C4-043`):
 * more specific paths take precedence over shorter paths, and NUL/CRLF values are dropped.
 */
function appendSafeCookies(
  target: Map<string, string>,
  cookies: readonly chrome.cookies.Cookie[] | undefined,
): void {
  if (!Array.isArray(cookies) || cookies.length === 0) {
    return;
  }
  const ordered = [...cookies].sort((a, b) => (b.path?.length ?? 0) - (a.path?.length ?? 0));
  for (const c of ordered) {
    if (c.name.length > 0 && isSafeCookieField(c.name) && isSafeCookieField(c.value)) {
      if (!target.has(c.name)) {
        target.set(c.name, c.value);
      }
    }
  }
}

/**
 * Merges normal + CHIPS partitioned cookies for `downloadUrl` into a single `Cookie` header value.
 *
 * Wraps the secondary `partitionKey` query in an independent defensive `try/catch` so strict or
 * older Firefox/Chromium `cookies.getAll` implementations never throw or drop standard `HttpOnly`
 * session cookies (`P2-T12`).
 */
export async function collectMergedCookies(
  cookiesApi: CookiesApiLike,
  downloadUrl: string,
  topLevelSite: string,
  storeId?: string,
): Promise<string> {
  const normalByName = new Map<string, string>();
  const partitionedByName = new Map<string, string>();
  const baseQuery: chrome.cookies.GetAllDetails =
    storeId !== undefined && storeId.length > 0
      ? { url: downloadUrl, storeId }
      : { url: downloadUrl };

  try {
    const normal = await cookiesApi.getAll(baseQuery);
    appendSafeCookies(normalByName, normal);
  } catch {
    // Host permission or incognito cookie store unavailable — continue gracefully
  }

  if (topLevelSite.length > 0) {
    try {
      const partitioned = await cookiesApi.getAll({
        ...baseQuery,
        partitionKey: { topLevelSite },
      });
      // Partitioned CHIPS cookies take precedence for embedded CDN frames while
      // preserving RFC 6265 longest-path precedence within each jar!
      appendSafeCookies(partitionedByName, partitioned);
    } catch {
      // Strict/older Firefox or Chromium builds without `partitionKey` keep standard cookies intact
    }
  }

  const byName = new Map<string, string>(normalByName);
  for (const [name, value] of partitionedByName.entries()) {
    byName.set(name, value);
  }

  if (byName.size === 0) {
    return "";
  }

  const pairs: string[] = [];
  let byteCount = 0;
  const encoder = new TextEncoder();

  for (const [name, value] of byName.entries()) {
    const pair = `${name}=${value}`;
    const pairBytes = encoder.encode(pair).byteLength + (pairs.length > 0 ? 2 : 0);
    if (byteCount + pairBytes > MAX_COOKIES_BYTES) {
      break;
    }
    pairs.push(pair);
    byteCount += pairBytes;
  }

  return pairs.join("; ");
}

/**
 * Store-isolated cookie collection wrapper (`C4-043`):
 * Resolves explicit verified `storeId` via `resolveIsolatedCookieStoreId` and fails closed
 * (returns `""` with ZERO `chrome.cookies.getAll` calls) whenever isolation cannot be proven.
 */
export async function collectIsolatedMergedCookies(
  cookiesApi: CookiesApiWithStores,
  rules: CaptureRules,
  downloadUrl: string,
  topLevelSite: string,
  ctx: CookieIsolationContext,
): Promise<string> {
  const storeId = await resolveIsolatedCookieStoreId(cookiesApi, rules, ctx);
  if (storeId === null) {
    return "";
  }
  return collectMergedCookies(
    cookiesApi,
    downloadUrl,
    topLevelSite,
    storeId.length > 0 ? storeId : undefined,
  );
}
