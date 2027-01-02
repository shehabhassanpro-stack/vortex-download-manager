/**
 * Origin-Safe `download.batch` Builder & Dispatcher (`P2-T11` / `C4-043` / `C4-047` / `C4-048`).
 *
 * Service-worker-only module (never bundled into content scripts):
 * - Re-validates every candidate URL against `isAllowedTransferUrl` (`TH-03`) & `excludedHosts`.
 * - Enforces `captureInIncognito` + `resolveIsolatedCookieStoreId` (`C4-043`), caching merged
 *   `normal + CHIPS` cookies per `(origin, topLevelSite, storeId)`.
 * - Enforces `MAX_BATCH_LINKS = 500` AND skips oversized items beneath `MAX_BATCH_ENVELOPE_BYTES`.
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

interface BuildBatchOptions {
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

interface BuiltOriginSafeBatch {
  readonly items: readonly DownloadHandoff[];
  readonly estimatedEnvelopeBytes: number;
  readonly truncatedByCount: boolean;
  readonly truncatedBySize: boolean;
  readonly skippedOversized: number;
}

interface BatchBridgeLike {
  sendDownloadBatch(
    items: readonly DownloadHandoff[],
    traceId: string,
    timeoutMs?: number,
  ): Promise<DownloadHandoffAck>;
}

interface BatchDispatchResult {
  readonly sent: number;
  readonly truncatedByCount: boolean;
  readonly truncatedBySize: boolean;
  readonly skippedOversized?: number;
  readonly ack?: DownloadHandoffAck;
}

async function resolveCachedOriginCookies(
  cache: Map<string, string>,
  cookiesApi: CookiesApiWithStores,
  parsed: URL,
  url: string,
  topLevelSite: string,
  resolvedStoreId: string | null,
): Promise<string> {
  if (resolvedStoreId === null) return "";
  const originKey = `${parsed.origin}|${topLevelSite}|${resolvedStoreId}`;
  const cached = cache.get(originKey);
  if (cached !== undefined) return cached;
  const fetched = await collectMergedCookies(
    cookiesApi,
    url,
    topLevelSite,
    resolvedStoreId.length > 0 ? resolvedStoreId : undefined,
  );
  cache.set(originKey, fetched);
  return fetched;
}

function parseEligibleBatchEntry(
  entry: ScannedBatchLink | string,
  seen: Set<string>,
  excludedTrie: ReversedLabelRadixTrie,
): { readonly url: string; readonly rawName: string; readonly parsed: URL } | null {
  const url = (typeof entry === "string" ? entry : entry.url).trim();
  const rawName = typeof entry === "string" ? "" : entry.suggestedName;
  if (!isAllowedTransferUrl(url) || seen.has(url)) return null;
  try {
    const parsed = new URL(url);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      excludedTrie.isExcluded(parsed.hostname)
    ) {
      return null;
    }
    return { url, rawName, parsed };
  } catch {
    return null;
  }
}

function createBatchHandoff(
  url: string,
  rawName: string,
  referrer: string,
  topLevelSite: string,
  cookies: string,
  options: BuildBatchOptions,
): DownloadHandoff {
  const cleanName = sanitizeBatchFilename(rawName);
  return {
    url,
    finalUrl: url,
    referrer,
    suggestedName: cleanName.length > 0 ? cleanName : deriveFilenameFromUrl(url),
    mimeType: "",
    userAgent: options.userAgent,
    cookies,
    headers: {},
    incognito: options.incognito,
    source: "context-menu",
    autoStart: false,
    topLevelSite,
  };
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

  const cookieCache = new Map<string, string>();
  const seen = new Set<string>();
  const items: DownloadHandoff[] = [];
  let runningBytes = ENVELOPE_WRAPPER_OVERHEAD_BYTES;
  let truncatedByCount = false;
  let truncatedBySize = false;
  let skippedOversized = 0;

  for (const entry of rawLinks) {
    const candidate = parseEligibleBatchEntry(entry, seen, excludedTrie);
    if (candidate === null) continue;
    if (items.length >= maxLinks) {
      truncatedByCount = true;
      break;
    }
    seen.add(candidate.url);
    const cookies = await resolveCachedOriginCookies(
      cookieCache,
      options.cookiesApi,
      candidate.parsed,
      candidate.url,
      topLevelSite,
      resolvedStoreId,
    );
    const handoff = createBatchHandoff(
      candidate.url,
      candidate.rawName,
      referrer,
      topLevelSite,
      cookies,
      options,
    );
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
