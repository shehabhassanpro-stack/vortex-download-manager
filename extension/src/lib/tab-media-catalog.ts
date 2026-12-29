/**
 * Bounded per-tab LRU Media Catalog persisted in `chrome.storage.session` (`P2-T09`).
 *
 * Strictly secret-free (`TH-08` / `TH-28`): NEVER stores cookies, Authorization headers,
 * or credentials. Automatically resets stale items on cross-page/SPA route transitions
 * and purges tab entries on `chrome.tabs.onRemoved`.
 */

import { isAllowedTransferUrl, type MediaKind } from "@vortex/protocol";
import { canonicalizePageUrl, detectPageMedia, type DetectedMediaItem } from "./media-detector";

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
  private readonly mTabs: number;
  private readonly mItems: number;
  private readonly map = new Map<number, InternalTabBucket>();
  private maxTs = 0;

  public constructor(
    maxTabs: number = MAX_TRACKED_TABS,
    maxItemsPerTab: number = MAX_MEDIA_ITEMS_PER_TAB,
  ) {
    this.mTabs = Number.isFinite(maxTabs) && maxTabs >= 1 ? Math.floor(maxTabs) : MAX_TRACKED_TABS;
    this.mItems =
      Number.isFinite(maxItemsPerTab) && maxItemsPerTab >= 1
        ? Math.floor(maxItemsPerTab)
        : MAX_MEDIA_ITEMS_PER_TAB;
  }

  private normTs(raw: number): number {
    const ts = Number.isFinite(raw) && raw >= 0 ? raw : Date.now();
    if (ts > this.maxTs) this.maxTs = ts;
    return ts;
  }

  public handleNavigation(
    tabId: number,
    nextPageUrl: string,
    tabTitle?: string,
    nowMs: number = Date.now(),
  ): { readonly changed: boolean; readonly items: readonly DetectedMediaItem[] } {
    if (tabId < 0) return { changed: false, items: [] };
    const safeNow = this.normTs(nowMs);
    const canonical = canonicalizePageUrl(nextPageUrl);
    if (canonical.length === 0) return { changed: this.clearTab(tabId), items: [] };

    let bucket = this.map.get(tabId);
    let changed = false;

    if (bucket === undefined) {
      bucket = {
        pageUrl: nextPageUrl,
        canonicalPageUrl: canonical,
        lastAccessMs: safeNow,
        items: [],
      };
      this.map.set(tabId, bucket);
      this.evict();
    } else if (bucket.canonicalPageUrl !== canonical) {
      bucket.pageUrl = nextPageUrl;
      bucket.canonicalPageUrl = canonical;
      bucket.lastAccessMs = safeNow;
      if (bucket.items.length > 0) {
        bucket.items = [];
        changed = true;
      }
    } else {
      bucket.pageUrl = nextPageUrl;
      bucket.lastAccessMs = safeNow;
    }

    const detected = detectPageMedia(tabId, nextPageUrl, tabTitle, safeNow);
    if (detected !== null && this.upsert(bucket, detected)) changed = true;
    return { changed, items: [...bucket.items] };
  }

  public addDetected(item: DetectedMediaItem): {
    readonly addedOrUpdated: boolean;
    readonly items: readonly DetectedMediaItem[];
  } {
    if (item.tabId < 0 || !isAllowedTransferUrl(item.mediaUrl)) {
      return { addedOrUpdated: false, items: [] };
    }
    const safeNow = this.normTs(item.detectedAtMs);
    const itemCanonicalPage = canonicalizePageUrl(item.pageUrl);
    let bucket = this.map.get(item.tabId);
    if (bucket === undefined) {
      const safePageUrl =
        item.pageUrl !== item.mediaUrl && isAllowedTransferUrl(item.pageUrl) ? item.pageUrl : "";
      bucket = {
        pageUrl: safePageUrl,
        canonicalPageUrl: canonicalizePageUrl(safePageUrl),
        lastAccessMs: safeNow,
        items: [],
      };
      this.map.set(item.tabId, bucket);
      this.evict();
    } else {
      if (
        bucket.canonicalPageUrl.length > 0 &&
        itemCanonicalPage.length > 0 &&
        itemCanonicalPage !== bucket.canonicalPageUrl
      ) {
        return { addedOrUpdated: false, items: [...bucket.items] };
      }
      bucket.lastAccessMs = Math.max(bucket.lastAccessMs, safeNow);
    }

    const addedOrUpdated = this.upsert(bucket, { ...item, detectedAtMs: safeNow });
    return { addedOrUpdated, items: [...bucket.items] };
  }

  public getTabPageUrl(tabId: number): string | undefined {
    const url = this.map.get(tabId)?.pageUrl;
    return url !== undefined && url.length > 0 ? url : undefined;
  }

  public getTabItems(tabId: number): readonly DetectedMediaItem[] {
    const bucket = this.map.get(tabId);
    if (bucket === undefined) return [];
    this.maxTs += 1;
    bucket.lastAccessMs = Math.max(bucket.lastAccessMs, this.maxTs);
    return [...bucket.items];
  }

  public getTabCount(tabId: number): number {
    return this.map.get(tabId)?.items.length ?? 0;
  }

  public findItem(tabId: number, itemIdOrUrl: string): DetectedMediaItem | undefined {
    const bucket = this.map.get(tabId);
    if (bucket === undefined) return undefined;
    this.maxTs += 1;
    bucket.lastAccessMs = Math.max(bucket.lastAccessMs, this.maxTs);
    return bucket.items.find((it) => it.id === itemIdOrUrl || it.mediaUrl === itemIdOrUrl);
  }

  public clearTab(tabId: number): boolean {
    return this.map.delete(tabId);
  }

  /**
   * Produces a strictly sanitized snapshot suitable for `chrome.storage.session`.
   * Contains ONLY non-secret media metadata — NEVER cookies or headers (`TH-08` / `TH-28`).
   */
  public toSessionSnapshot(): TabMediaSessionState {
    const tabs: Record<string, SerializedTabMediaBucket> = {};
    for (const [tabId, bucket] of this.map.entries()) {
      if (bucket.items.length === 0 && bucket.pageUrl.length === 0) continue;
      tabs[String(tabId)] = {
        pageUrl: bucket.pageUrl,
        lastAccessMs: bucket.lastAccessMs,
        items: bucket.items.map(sanitizeForSession),
      };
    }
    return { version: 1, tabs };
  }

  public hydrateFromSession(raw: unknown): void {
    if (typeof raw !== "object" || raw === null || !("tabs" in raw)) return;
    const rawTabs = (raw as { readonly tabs?: unknown }).tabs;
    if (typeof rawTabs !== "object" || rawTabs === null) return;

    this.map.clear();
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
      const lastAccessMs =
        typeof b.lastAccessMs === "number" && Number.isFinite(b.lastAccessMs) && b.lastAccessMs >= 0
          ? this.normTs(b.lastAccessMs)
          : 0;
      const safeItems: DetectedMediaItem[] = [];
      if (Array.isArray(b.items)) {
        for (const entry of b.items.slice(0, this.mItems)) {
          const parsed = validateRestoredItem(entry, tabId);
          if (parsed !== null) safeItems.push(parsed);
        }
      }
      this.map.set(tabId, {
        pageUrl,
        canonicalPageUrl: canonicalizePageUrl(pageUrl),
        lastAccessMs,
        items: safeItems,
      });
    }
    this.evict();
  }

  private upsert(bucket: InternalTabBucket, item: DetectedMediaItem): boolean {
    const clean = sanitizeForSession(item);
    const existingIdx = bucket.items.findIndex((it) => it.id === clean.id);
    if (existingIdx >= 0) {
      const prev = bucket.items[existingIdx];
      if (prev === undefined) return false;
      const titleImproved =
        clean.title !== prev.title &&
        !clean.title.startsWith("YouTube Video (") &&
        !clean.title.startsWith("YouTube Short (") &&
        !clean.title.startsWith("YouTube Live (") &&
        !clean.title.startsWith("YouTube Playlist (");
      const sizeImproved = clean.sizeBytes !== undefined && prev.sizeBytes === undefined;
      const urlRefreshed = clean.mediaUrl !== prev.mediaUrl;
      if (!titleImproved && !sizeImproved && !urlRefreshed) return false;
      bucket.items[existingIdx] = {
        ...prev,
        mediaUrl: clean.mediaUrl,
        title: titleImproved ? clean.title : prev.title,
        ...(clean.sizeBytes !== undefined ? { sizeBytes: clean.sizeBytes } : {}),
        detectedAtMs: Math.max(prev.detectedAtMs, clean.detectedAtMs),
      };
      return true;
    }

    if (bucket.items.length >= this.mItems) bucket.items.shift();
    bucket.items.push(clean);
    return true;
  }

  private evict(): void {
    while (this.map.size > this.mTabs) {
      let oldestTabId: number | undefined;
      let oldestTs = Number.POSITIVE_INFINITY;
      for (const [id, b] of this.map.entries()) {
        const ts = Number.isFinite(b.lastAccessMs) ? b.lastAccessMs : Number.NEGATIVE_INFINITY;
        if (oldestTabId === undefined || ts < oldestTs) {
          oldestTs = ts;
          oldestTabId = id;
        }
      }
      if (oldestTabId === undefined) break;
      this.map.delete(oldestTabId);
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
    typeof obj["sizeBytes"] === "number" &&
    Number.isFinite(obj["sizeBytes"]) &&
    obj["sizeBytes"] > 0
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
    detectedAtMs:
      typeof obj["detectedAtMs"] === "number" && Number.isFinite(obj["detectedAtMs"])
        ? obj["detectedAtMs"]
        : Date.now(),
  };
}

function isValidMediaKind(val: unknown): val is MediaKind {
  return (
    val === "hls" || val === "dash" || val === "youtube" || val === "playlist" || val === "direct"
  );
}
