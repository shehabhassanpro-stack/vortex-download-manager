/**
 * Origin-Safe `download.batch` Builder & Dispatcher (`P2-T11` / `C4-043` / `C4-047` / `TH-04` / `TH-28` / `TH-14`).
 *
 * Service-worker-only module (never bundled into content scripts):
 * - Re-validates every candidate URL against `isAllowedTransferUrl` (`TH-03`) & `excludedHosts`.
 * - Enforces `captureInIncognito` + `resolveIsolatedCookieStoreId` (`C4-043`), caching merged
 *   `normal + CHIPS` cookies per `(origin, topLevelSite, storeId)` (`O(unique_origins)` IPCs!).
 * - Sanitizes `suggestedName` with `truncateUtf8Safe` (`<= 512` UTF-8 bytes, zero NUL/CTLs).
 * - Enforces `MAX_BATCH_LINKS = 500` AND skips oversized items (`continue` instead of `break`)
 *   so subsequent smaller items fit cleanly beneath `MAX_BATCH_ENVELOPE_BYTES` (`900 KiB`).
 */

import {
  isAllowedTransferUrl,
  type CaptureRules,
  type DownloadHandoff,
  type DownloadHandoffAck,
} from "@vortex/protocol";
import {
  MAX_BATCH_ENVELOPE_BYTES,
  MAX_BATCH_LINKS,
  deriveFilenameFromUrl,
  sanitizeBatchFilename,
  type ScannedBatchLink,
} from "./batch-grabber";
import { DEFAULT_CAPTURE_RULES, ReversedLabelRadixTrie } from "./capture-engine";
import {
  collectMergedCookies,
  deriveTopLevelSite,
  resolveIsolatedCookieStoreId,
  type CookiesApiWithStores,
} from "./cookies";

const ENVELOPE_WRAPPER_OVERHEAD_BYTES = 512;

export interface BuildBatchOptions {
  readonly tabUrl: string;
  readonly incognito: boolean;
  readonly userAgent: string;
  readonly cookiesApi: CookiesApiWithStores;
  readonly excludedHosts?: readonly string[];
  readonly maxLinks?: number;
  readonly maxEnvelopeBytes?: number;
  readonly cookieStoreId?: string;
  readonly tabId?: number;
  readonly rules?: CaptureRules;
}

export interface BuiltOriginSafeBatch {
  readonly items: readonly DownloadHandoff[];
  readonly estimatedEnvelopeBytes: number;
  readonly truncatedByCount: boolean;
  readonly truncatedBySize: boolean;
  readonly skippedOversized: number;
}

export interface BatchBridgeLike {
  sendDownloadBatch(
    items: readonly DownloadHandoff[],
    traceId: string,
    timeoutMs?: number,
  ): Promise<DownloadHandoffAck>;
}

export interface BatchDispatchResult {
  readonly sent: number;
  readonly truncatedByCount: boolean;
  readonly truncatedBySize: boolean;
  readonly skippedOversized?: number;
  readonly ack?: DownloadHandoffAck;
}

/**
 * Builds an origin-safe `DownloadHandoff[]` array bounded by `MAX_BATCH_LINKS` (`500`) and
 * `MAX_BATCH_ENVELOPE_BYTES` (`900 KiB`) with store-isolated, per-origin cached cookies.
 */
export async function buildOriginSafeBatchItems(
  rawLinks: readonly (ScannedBatchLink | string)[],
  options: BuildBatchOptions,
): Promise<BuiltOriginSafeBatch> {
  const effectiveRules = options.rules ?? DEFAULT_CAPTURE_RULES;
  if (options.incognito && !effectiveRules.captureInIncognito) {
    return {
      items: [],
      estimatedEnvelopeBytes: ENVELOPE_WRAPPER_OVERHEAD_BYTES,
      truncatedByCount: false,
      truncatedBySize: false,
      skippedOversized: 0,
    };
  }

  const maxLinks = Math.max(0, Math.min(options.maxLinks ?? MAX_BATCH_LINKS, MAX_BATCH_LINKS));
  const maxBytes = Math.max(
    1024,
    Math.min(options.maxEnvelopeBytes ?? MAX_BATCH_ENVELOPE_BYTES, MAX_BATCH_ENVELOPE_BYTES),
  );
  const referrer = isAllowedTransferUrl(options.tabUrl) ? options.tabUrl : "";
  const topLevelSite = deriveTopLevelSite(referrer);
  const excludedTrie = new ReversedLabelRadixTrie(options.excludedHosts ?? []);
  const encoder = new TextEncoder();

  const resolvedStoreId = await resolveIsolatedCookieStoreId(options.cookiesApi, effectiveRules, {
    incognito: options.incognito,
    explicitStoreId: options.cookieStoreId,
    tabId: options.tabId,
  });

  const cookieCacheByOrigin = new Map<string, string>();
  const seen = new Set<string>();
  const items: DownloadHandoff[] = [];
  let runningBytes = ENVELOPE_WRAPPER_OVERHEAD_BYTES;
  let truncatedByCount = false;
  let truncatedBySize = false;
  let skippedOversized = 0;

  for (const entry of rawLinks) {
    const rawUrl = typeof entry === "string" ? entry : entry.url;
    const rawName = typeof entry === "string" ? "" : entry.suggestedName;
    const url = rawUrl.trim();
    if (!isAllowedTransferUrl(url) || seen.has(url)) {
      continue;
    }

    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      excludedTrie.isExcluded(parsed.hostname)
    ) {
      continue;
    }

    if (items.length >= maxLinks) {
      truncatedByCount = true;
      break;
    }

    seen.add(url);

    // Fetch isolated normal + CHIPS cookies cached per target origin (`C4-043` / `C4-047`)
    let cookies = "";
    if (resolvedStoreId !== null) {
      const originKey = `${parsed.origin}|${topLevelSite}|${resolvedStoreId}`;
      const cached = cookieCacheByOrigin.get(originKey);
      if (cached !== undefined) {
        cookies = cached;
      } else {
        cookies = await collectMergedCookies(
          options.cookiesApi,
          url,
          topLevelSite,
          resolvedStoreId.length > 0 ? resolvedStoreId : undefined,
        );
        cookieCacheByOrigin.set(originKey, cookies);
      }
    }

    const cleanName = sanitizeBatchFilename(rawName);
    const suggestedName = cleanName.length > 0 ? cleanName : deriveFilenameFromUrl(url);

    const handoff: DownloadHandoff = {
      url,
      finalUrl: url,
      referrer,
      suggestedName,
      mimeType: "",
      userAgent: options.userAgent,
      cookies,
      headers: {},
      incognito: options.incognito,
      source: "context-menu",
      autoStart: false,
      topLevelSite,
    };

    const itemBytes = encoder.encode(JSON.stringify(handoff)).byteLength + 1;
    if (runningBytes + itemBytes > maxBytes) {
      truncatedBySize = true;
      skippedOversized += 1;
      continue;
    }

    items.push(handoff);
    runningBytes += itemBytes;
  }

  return {
    items,
    estimatedEnvelopeBytes: runningBytes,
    truncatedByCount,
    truncatedBySize,
    skippedOversized,
  };
}

export async function dispatchOriginSafeBatch(
  rawLinks: readonly (ScannedBatchLink | string)[],
  options: BuildBatchOptions,
  bridge: BatchBridgeLike,
  traceId: string,
): Promise<BatchDispatchResult> {
  const built = await buildOriginSafeBatchItems(rawLinks, options);
  if (built.items.length === 0) {
    return {
      sent: 0,
      truncatedByCount: built.truncatedByCount,
      truncatedBySize: built.truncatedBySize,
      skippedOversized: built.skippedOversized,
    };
  }
  const ack = await bridge.sendDownloadBatch(built.items, traceId);
  return {
    sent: built.items.length,
    truncatedByCount: built.truncatedByCount,
    truncatedBySize: built.truncatedBySize,
    skippedOversized: built.skippedOversized,
    ack,
  };
}
