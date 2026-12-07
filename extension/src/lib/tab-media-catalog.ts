/**
 * Bounded per-tab LRU Media Catalog persisted in `chrome.storage.session` (`P2-T09`).
 *
 * Strictly secret-free (`TH-08` / `TH-28`): NEVER stores cookies, Authorization headers,
 * or credentials. Automatically resets stale items on cross-page/SPA route transitions
 * and purges tab entries on `chrome.tabs.onRemoved`.
 */

import { isAllowedTransferUrl, type MediaKind } from "@vortex/protocol";
import {
  canonicalizePageUrl,
  detectPageMedia,
  type DetectedMediaItem,
} from "./media-detector";

export const MAX_TRACKED_TABS = 32;
export const MAX_MEDIA_ITEMS_PER_TAB = 12;
export const SESSION_MEDIA_CATALOG_KEY = "vortexTabMediaCatalog";

export interface SerializedTabMediaBucket {
  readonly pageUrl: string;
  readonly lastAccessMs: number;
  readonly items: readonly DetectedMediaItem[];
}

export interface TabMediaSessionState {
  readonly version: 1;
  readonly tabs: Readonly<Record<string, SerializedTabMediaBucket>>;
}

interface InternalTabBucket {
  pageUrl: string;
  canonicalPageUrl: string;
  lastAccessMs: number;
  items: DetectedMediaItem[];
}

/**
 * Bounded per-tab LRU media catalog persisted safely in `chrome.storage.session`.
 */
export class TabMediaCatalog {
  private readonly maxTabs: number;
  private readonly maxItemsPerTab: number;
  private readonly buckets = new Map<number, InternalTabBucket>();

  public constructor(
    maxTabs: number = MAX_TRACKED_TABS,
    maxItemsPerTab: number = MAX_MEDIA_ITEMS_PER_TAB,
  ) {
    this.maxTabs = Math.max(1, maxTabs);
    this.maxItemsPerTab = Math.max(1, maxItemsPerTab);
  }

  public handleNavigation(
    tabId: number,
    nextPageUrl: string,
    tabTitle?: string,
    nowMs: number = Date.now(),
  ): { readonly changed: boolean; readonly items: readonly DetectedMediaItem[] } {
    if (tabId < 0) {
      return { changed: false, items: [] };
    }
    const canonical = canonicalizePageUrl(nextPageUrl);
    if (canonical.length === 0) {
      const removed = this.clearTab(tabId);
      return { changed: removed, items: [] };
    }

    let bucket = this.buckets.get(tabId);
    let changed = false;

    if (bucket === undefined) {
      bucket = {
        pageUrl: nextPageUrl,
        canonicalPageUrl: canonical,
        lastAccessMs: nowMs,
        items: [],
      };
      this.buckets.set(tabId, bucket);
      this.evictExcessTabs();
    } else if (bucket.canonicalPageUrl !== canonical) {
      bucket.pageUrl = nextPageUrl;
      bucket.canonicalPageUrl = canonical;
      bucket.lastAccessMs = nowMs;
      if (bucket.items.length > 0) {
        bucket.items = [];
        changed = true;
      }
    } else {
      bucket.pageUrl = nextPageUrl;
      bucket.lastAccessMs = nowMs;
    }

    const detected = detectPageMedia(tabId, nextPageUrl, tabTitle, nowMs);
    if (detected !== null) {
      if (this.upsertIntoBucket(bucket, detected)) {
        changed = true;
      }
    }

    return { changed, items: [...bucket.items] };
  }

  public addDetected(item: DetectedMediaItem): {
    readonly addedOrUpdated: boolean;
    readonly items: readonly DetectedMediaItem[];
  } {
    if (item.tabId < 0 || !isAllowedTransferUrl(item.mediaUrl)) {
      return { addedOrUpdated: false, items: [] };
    }
    let bucket = this.buckets.get(item.tabId);
    if (bucket === undefined) {
      bucket = {
        pageUrl: item.pageUrl,
        canonicalPageUrl: canonicalizePageUrl(item.pageUrl),
        lastAccessMs: item.detectedAtMs,
        items: [],
      };
      this.buckets.set(item.tabId, bucket);
      this.evictExcessTabs();
    } else {
      bucket.lastAccessMs = Math.max(bucket.lastAccessMs, item.detectedAtMs);
    }

    const addedOrUpdated = this.upsertIntoBucket(bucket, item);
    return { addedOrUpdated, items: [...bucket.items] };
  }

  public getTabPageUrl(tabId: number): string | undefined {
    return this.buckets.get(tabId)?.pageUrl;
  }

  public getTabItems(tabId: number): readonly DetectedMediaItem[] {
    const bucket = this.buckets.get(tabId);
    return bucket === undefined ? [] : [...bucket.items];
  }

  public getTabCount(tabId: number): number {
    return this.buckets.get(tabId)?.items.length ?? 0;
  }

  public findItem(tabId: number, itemIdOrUrl: string): DetectedMediaItem | undefined {
    const bucket = this.buckets.get(tabId);
    if (bucket === undefined) {
      return undefined;
    }
    return bucket.items.find((it) => it.id === itemIdOrUrl || it.mediaUrl === itemIdOrUrl);
  }

  public clearTab(tabId: number): boolean {
    return this.buckets.delete(tabId);
  }

  /**
   * Produces a strictly sanitized snapshot suitable for `chrome.storage.session`.
   * Contains ONLY non-secret media metadata — NEVER cookies or headers (`TH-08` / `TH-28`).
   */
  public toSessionSnapshot(): TabMediaSessionState {
    const tabs: Record<string, SerializedTabMediaBucket> = {};
    for (const [tabId, bucket] of this.buckets.entries()) {
      if (bucket.items.length === 0 && bucket.pageUrl.length === 0) {
        continue;
      }
      tabs[String(tabId)] = {
        pageUrl: bucket.pageUrl,
        lastAccessMs: bucket.lastAccessMs,
        items: bucket.items.map(sanitizeForSession),
      };
    }
    return { version: 1, tabs };
  }

  public hydrateFromSession(raw: unknown): void {
    if (typeof raw !== "object" || raw === null || !("tabs" in raw)) {
      return;
    }
    const rawTabs = (raw as { readonly tabs?: unknown }).tabs;
    if (typeof rawTabs !== "object" || rawTabs === null) {
      return;
    }

    this.buckets.clear();
    for (const [tabKey, bucketVal] of Object.entries(rawTabs as Record<string, unknown>)) {
      const tabId = Number.parseInt(tabKey, 10);
      if (
        !Number.isInteger(tabId) ||
        tabId < 0 ||
        typeof bucketVal !== "object" ||
        bucketVal === null
      ) {
        continue;
      }
      const b = bucketVal as Partial<SerializedTabMediaBucket>;
      const pageUrl =
        typeof b.pageUrl === "string" && isAllowedTransferUrl(b.pageUrl) ? b.pageUrl : "";
      const lastAccessMs = typeof b.lastAccessMs === "number" ? b.lastAccessMs : Date.now();
      const safeItems: DetectedMediaItem[] = [];
      if (Array.isArray(b.items)) {
        for (const entry of b.items.slice(0, this.maxItemsPerTab)) {
          const parsed = validateRestoredItem(entry, tabId);
          if (parsed !== null) {
            safeItems.push(parsed);
          }
        }
      }
      this.buckets.set(tabId, {
        pageUrl,
        canonicalPageUrl: canonicalizePageUrl(pageUrl),
        lastAccessMs,
        items: safeItems,
      });
    }
    this.evictExcessTabs();
  }

  private upsertIntoBucket(bucket: InternalTabBucket, item: DetectedMediaItem): boolean {
    const clean = sanitizeForSession(item);
    const existingIdx = bucket.items.findIndex((it) => it.id === clean.id);
    if (existingIdx >= 0) {
      const prev = bucket.items[existingIdx];
      if (prev === undefined) {
        return false;
      }
      const titleImproved =
        clean.title !== prev.title &&
        !clean.title.startsWith("YouTube Video (") &&
        !clean.title.startsWith("YouTube Short (");
      const sizeImproved = clean.sizeBytes !== undefined && prev.sizeBytes === undefined;
      if (!titleImproved && !sizeImproved) {
        return false;
      }
      bucket.items[existingIdx] = {
        ...prev,
        title: titleImproved ? clean.title : prev.title,
        ...(clean.sizeBytes !== undefined ? { sizeBytes: clean.sizeBytes } : {}),
        detectedAtMs: Math.max(prev.detectedAtMs, clean.detectedAtMs),
      };
      return true;
    }

    if (bucket.items.length >= this.maxItemsPerTab) {
      bucket.items.shift();
    }
    bucket.items.push(clean);
    return true;
  }

  private evictExcessTabs(): void {
    while (this.buckets.size > this.maxTabs) {
      let oldestTabId: number | undefined;
      let oldestTs = Number.POSITIVE_INFINITY;
      for (const [id, b] of this.buckets.entries()) {
        if (b.lastAccessMs < oldestTs) {
          oldestTs = b.lastAccessMs;
          oldestTabId = id;
        }
      }
      if (oldestTabId === undefined) {
        break;
      }
      this.buckets.delete(oldestTabId);
    }
  }
}

function sanitizeForSession(item: DetectedMediaItem): DetectedMediaItem {
  return {
    id: item.id,
    tabId: item.tabId,
    pageUrl: item.pageUrl,
    mediaUrl: item.mediaUrl,
    title: item.title,
    mimeType: item.mimeType,
    kind: item.kind,
    ...(item.sizeBytes !== undefined ? { sizeBytes: item.sizeBytes } : {}),
    isPlaylist: item.isPlaylist,
    detectedAtMs: item.detectedAtMs,
  };
}

function validateRestoredItem(raw: unknown, fallbackTabId: number): DetectedMediaItem | null {
  if (typeof raw !== "object" || raw === null) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj["id"] === "string" ? obj["id"] : "";
  const mediaUrl = typeof obj["mediaUrl"] === "string" ? obj["mediaUrl"] : "";
  const pageUrl = typeof obj["pageUrl"] === "string" ? obj["pageUrl"] : mediaUrl;
  const title = typeof obj["title"] === "string" ? obj["title"] : "";
  const mimeType = typeof obj["mimeType"] === "string" ? obj["mimeType"] : "";
  const kind = obj["kind"];
  if (id.length === 0 || !isAllowedTransferUrl(mediaUrl) || !isValidMediaKind(kind)) {
    return null;
  }
  const sizeBytes =
    typeof obj["sizeBytes"] === "number" && Number.isFinite(obj["sizeBytes"]) && obj["sizeBytes"] > 0
      ? obj["sizeBytes"]
      : undefined;
  return {
    id,
    tabId: fallbackTabId,
    pageUrl: isAllowedTransferUrl(pageUrl) ? pageUrl : mediaUrl,
    mediaUrl,
    title: title.slice(0, 200),
    mimeType,
    kind,
    ...(sizeBytes !== undefined ? { sizeBytes } : {}),
    isPlaylist: obj["isPlaylist"] === true,
    detectedAtMs: typeof obj["detectedAtMs"] === "number" ? obj["detectedAtMs"] : Date.now(),
  };
}

function isValidMediaKind(val: unknown): val is MediaKind {
  return (
    val === "hls" ||
    val === "dash" ||
    val === "youtube" ||
    val === "playlist" ||
    val === "direct"
  );
}
