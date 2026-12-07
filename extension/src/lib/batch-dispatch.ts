/**
 * Origin-Safe `download.batch` Builder & Dispatcher (`P2-T11` / `TH-04` / `TH-28` / `TH-14`).
 *
 * Service-worker-only module (never bundled into content scripts):
 * - Re-validates every candidate URL against `isAllowedTransferUrl` (`TH-03`) & `excludedHosts`.
 * - Fetches `normal + CHIPS` cookies strictly per target URL origin (`collectMergedCookies(api, targetUrl, tabOrigin)`),
 *   so Tab A's cookies are NEVER attached to cross-origin links on Domain B (`TH-04` / `TH-28`).
 * - Enforces `MAX_BATCH_LINKS = 500` AND caps serialized `Envelope<"download.batch">` strictly
 *   below `MAX_BATCH_ENVELOPE_BYTES` (`900 KiB < 1 MiB` Native Messaging ceiling).
 */

import {
  isAllowedTransferUrl,
  type DownloadHandoff,
  type DownloadHandoffAck,
} from "@vortex/protocol";
import {
  MAX_BATCH_ENVELOPE_BYTES,
  MAX_BATCH_LINKS,
  deriveFilenameFromUrl,
  type ScannedBatchLink,
} from "./batch-grabber";
import { ReversedLabelRadixTrie } from "./capture-engine";
import { collectMergedCookies, deriveTopLevelSite, type CookiesApiLike } from "./cookies";

const ENVELOPE_WRAPPER_OVERHEAD_BYTES = 512;

export interface BuildBatchOptions {
  readonly tabUrl: string;
  readonly incognito: boolean;
  readonly userAgent: string;
  readonly cookiesApi: CookiesApiLike;
  readonly excludedHosts?: readonly string[];
  readonly maxLinks?: number;
  readonly maxEnvelopeBytes?: number;
}

export interface BuiltOriginSafeBatch {
  readonly items: readonly DownloadHandoff[];
  readonly estimatedEnvelopeBytes: number;
  readonly truncatedByCount: boolean;
  readonly truncatedBySize: boolean;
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
  readonly ack?: DownloadHandoffAck;
}

/**
 * Builds an origin-safe `DownloadHandoff[]` array bounded by `MAX_BATCH_LINKS` (`500`) and
 * `MAX_BATCH_ENVELOPE_BYTES` (`900 KiB`) with strictly per-target-URL cookie isolation.
 */
export async function buildOriginSafeBatchItems(
  rawLinks: readonly (ScannedBatchLink | string)[],
  options: BuildBatchOptions,
): Promise<BuiltOriginSafeBatch> {
  const maxLinks = Math.max(0, Math.min(options.maxLinks ?? MAX_BATCH_LINKS, MAX_BATCH_LINKS));
  const maxBytes = Math.max(
    1024,
    Math.min(options.maxEnvelopeBytes ?? MAX_BATCH_ENVELOPE_BYTES, MAX_BATCH_ENVELOPE_BYTES),
  );
  const referrer = isAllowedTransferUrl(options.tabUrl) ? options.tabUrl : "";
  const topLevelSite = deriveTopLevelSite(referrer);
  const excludedTrie = new ReversedLabelRadixTrie(options.excludedHosts ?? []);
  const encoder = new TextEncoder();

  const seen = new Set<string>();
  const items: DownloadHandoff[] = [];
  let runningBytes = ENVELOPE_WRAPPER_OVERHEAD_BYTES;
  let truncatedByCount = false;
  let truncatedBySize = false;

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

    // Fetch normal + CHIPS cookies strictly for THIS target URL's origin (never reuse Tab A's cookies!)
    const cookies = options.incognito
      ? ""
      : await collectMergedCookies(options.cookiesApi, url, topLevelSite);

    const suggestedName =
      rawName.trim().length > 0 ? rawName.trim().slice(0, 255) : deriveFilenameFromUrl(url);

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
      break;
    }

    items.push(handoff);
    runningBytes += itemBytes;
  }

  return {
    items,
    estimatedEnvelopeBytes: runningBytes,
    truncatedByCount,
    truncatedBySize,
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
    };
  }
  const ack = await bridge.sendDownloadBatch(built.items, traceId);
  return {
    sent: built.items.length,
    truncatedByCount: built.truncatedByCount,
    truncatedBySize: built.truncatedBySize,
    ack,
  };
}
