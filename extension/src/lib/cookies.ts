/**
 * Standard + CHIPS (`Cookies Having Independent Partitioned State`) Cookie Merger (`P1-T28`).
 *
 * Queries both unpartitioned cookies (`chrome.cookies.getAll({ url })`) and CHIPS partitioned
 * cookies (`chrome.cookies.getAll({ url, partitionKey: { topLevelSite } })`), deduplicating
 * safely within the `64 KiB` protocol budget and NEVER logging cookie values (`TH-08`).
 */

import { MAX_COOKIES_BYTES } from "@vortex/protocol";

export interface CookiesApiLike {
  getAll(details: chrome.cookies.GetAllDetails): Promise<chrome.cookies.Cookie[]>;
}

/**
 * Derives the canonical CHIPS `topLevelSite` (`scheme://registrable-host`) from a referrer or tab URL.
 */
export function deriveTopLevelSite(referrerOrTabUrl?: string): string {
  if (referrerOrTabUrl === undefined || referrerOrTabUrl.trim().length === 0) {
    return "";
  }
  try {
    const parsed = new URL(referrerOrTabUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return `${parsed.protocol}//${parsed.hostname}`;
  } catch {
    return "";
  }
}

function appendSafeCookies(
  target: Map<string, string>,
  cookies: readonly chrome.cookies.Cookie[] | undefined,
): void {
  if (!Array.isArray(cookies)) {
    return;
  }
  for (const c of cookies) {
    if (
      c.name.length > 0 &&
      !c.name.includes("\r") &&
      !c.name.includes("\n") &&
      !c.value.includes("\r") &&
      !c.value.includes("\n")
    ) {
      target.set(c.name, c.value);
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
  const byName = new Map<string, string>();
  const baseQuery: chrome.cookies.GetAllDetails =
    storeId !== undefined && storeId.length > 0
      ? { url: downloadUrl, storeId }
      : { url: downloadUrl };

  try {
    const normal = await cookiesApi.getAll(baseQuery);
    appendSafeCookies(byName, normal);
  } catch {
    // Host permission or incognito cookie store unavailable — continue gracefully
  }

  if (topLevelSite.length > 0) {
    try {
      const partitioned = await cookiesApi.getAll({
        ...baseQuery,
        partitionKey: { topLevelSite },
      });
      // Partitioned CHIPS cookies take precedence for embedded CDN frames!
      appendSafeCookies(byName, partitioned);
    } catch {
      // Strict/older Firefox or Chromium builds without `partitionKey` keep standard cookies intact
    }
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
