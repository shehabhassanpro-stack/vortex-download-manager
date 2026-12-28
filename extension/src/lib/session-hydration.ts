/**
 * MV3 Cold-Wake Hydration Barrier, Coalescing Session Write Queue, Fallback-Loop Bypass &
 * Tab-Scoped `Alt`-Bypass Tracker (`C4-039` / `C4-040` / `BP02 §2.7.3`).
 *
 * Guarantees:
 * 1. Top-level listeners register synchronously while stateful handlers await `whenHydrated()`.
 * 2. Zero pre-hydration `storage.session.set` writes can ever overwrite persisted user state.
 * 3. Pre-hydration passive events replay strictly on top of hydrated state.
 * 4. Context-menu browser fallbacks register a one-shot `10s` bypass token (zero re-interception loop).
 * 5. `Alt`-bypass is strictly scoped per tab (`8,000ms` TTL) and persisted safely across SW wakes.
 */

import { isAllowedTransferUrl } from "@vortex/protocol";
import type { ExtensionLogEvent, ExtensionRingBuffer } from "./ring-buffer";

export const ALT_BYPASS_WINDOW_MS = 8_000;
export const FALLBACK_BYPASS_TTL_MS = 10_000;
const MAX_PRE_HYDRATION_EVENTS = 128;
const MAX_ALT_BYPASS_TABS = 64;
const MAX_FALLBACK_BYPASS_ENTRIES = 64;

export interface SessionStorageWriteApiLike {
  set(items: Record<string, unknown>): Promise<void>;
}

/**
 * Single-flight MV3 hydration gate with serialized coalescing session storage writes (`C4-039`).
 */
export class CoalescingSessionGate {
  private hydrated = false;
  private readonly hydratedPromise: Promise<void>;
  private readonly storageApi: SessionStorageWriteApiLike;
  private readonly preHydrationEvents: Array<() => void> = [];
  private writeInFlight: Promise<void> | null = null;
  private pendingSnapshotFn: (() => Record<string, unknown>) | null = null;

  public constructor(
    hydrateFn: () => Promise<void>,
    storageApi: SessionStorageWriteApiLike = chrome.storage.session,
  ) {
    this.storageApi = storageApi;
    this.hydratedPromise = hydrateFn()
      .catch(() => undefined)
      .finally(() => {
        this.hydrated = true;
        this.drainPreHydrationEvents();
      });
  }

  public isHydrated(): boolean {
    return this.hydrated;
  }

  public whenHydrated(): Promise<void> {
    return this.hydrated ? Promise.resolve() : this.hydratedPromise;
  }

  public enqueueOrRun(fn: () => void): void {
    if (this.hydrated) {
      fn();
      return;
    }
    if (this.preHydrationEvents.length < MAX_PRE_HYDRATION_EVENTS) {
      this.preHydrationEvents.push(fn);
    }
  }

  public schedulePersist(buildSnapshot: () => Record<string, unknown>): Promise<void> {
    this.pendingSnapshotFn = buildSnapshot;
    if (this.writeInFlight !== null) {
      return this.writeInFlight;
    }
    this.writeInFlight = (async (): Promise<void> => {
      await this.hydratedPromise;
      while (this.pendingSnapshotFn !== null) {
        const fn = this.pendingSnapshotFn;
        this.pendingSnapshotFn = null;
        try {
          await this.storageApi.set(fn());
        } catch {
          // Ignore transient session storage quota errors
        }
      }
      this.writeInFlight = null;
    })();
    return this.writeInFlight;
  }

  private drainPreHydrationEvents(): void {
    while (this.preHydrationEvents.length > 0) {
      const fn = this.preHydrationEvents.shift();
      try {
        fn?.();
      } catch {
        // Isolate individual pre-hydration replay errors
      }
    }
  }
}

/**
 * Merges hydrated session logs chronologically BEFORE any cold-wake logs recorded pre-hydration.
 */
export function mergeHydratedRingLogs(
  ring: ExtensionRingBuffer,
  savedLogs: readonly ExtensionLogEvent[],
): void {
  const coldWakeLogs = ring.snapshot();
  const combined: ExtensionLogEvent[] = [...savedLogs, ...coldWakeLogs];
  combined.sort((a, b) => a.tsMs - b.tsMs);
  ring.replaceFromHydration(combined);
}

/**
 * One-shot `10s`-TTL bypass registry preventing browser-fallback `chrome.downloads.download`
 * calls from being re-intercepted in a capture loop (`C4-040`).
 */
export class BrowserFallbackBypass {
  private readonly urlExpiries = new Map<string, number>();
  private readonly idExpiries = new Map<number, number>();
  private readonly ttlMs: number;
  private readonly clock: () => number;

  public constructor(
    ttlMs: number = FALLBACK_BYPASS_TTL_MS,
    clock: () => number = () => Date.now(),
  ) {
    this.ttlMs = ttlMs;
    this.clock = clock;
  }

  public registerUrl(rawUrl: string): void {
    const trimmed = rawUrl.trim();
    if (trimmed.length === 0) {
      return;
    }
    const now = this.clock();
    this.prune(now);
    this.urlExpiries.delete(trimmed);
    this.urlExpiries.set(trimmed, now + this.ttlMs);
    while (this.urlExpiries.size > MAX_FALLBACK_BYPASS_ENTRIES) {
      const oldest = this.urlExpiries.keys().next().value;
      if (oldest === undefined) break;
      this.urlExpiries.delete(oldest);
    }
  }

  public registerDownloadId(downloadId: number): void {
    if (!Number.isInteger(downloadId) || downloadId < 0) {
      return;
    }
    const now = this.clock();
    this.prune(now);
    this.idExpiries.delete(downloadId);
    this.idExpiries.set(downloadId, now + this.ttlMs);
    while (this.idExpiries.size > MAX_FALLBACK_BYPASS_ENTRIES) {
      const oldest = this.idExpiries.keys().next().value;
      if (oldest === undefined) break;
      this.idExpiries.delete(oldest);
    }
  }

  public consumeIfBypassed(downloadId: number | undefined, urls: readonly string[]): boolean {
    const now = this.clock();
    this.prune(now);
    let matched = false;
    if (downloadId !== undefined && this.idExpiries.has(downloadId)) {
      this.idExpiries.delete(downloadId);
      matched = true;
    }
    for (const raw of urls) {
      const trimmed = raw.trim();
      if (trimmed.length > 0 && this.urlExpiries.has(trimmed)) {
        this.urlExpiries.delete(trimmed);
        matched = true;
      }
    }
    return matched;
  }

  private prune(nowMs: number): void {
    for (const [u, exp] of this.urlExpiries.entries()) {
      if (exp <= nowMs) this.urlExpiries.delete(u);
    }
    for (const [id, exp] of this.idExpiries.entries()) {
      if (exp <= nowMs) this.idExpiries.delete(id);
    }
  }
}

export interface SerializedAltBypassEntry {
  readonly tabId: number;
  readonly expiresAtMs: number;
  readonly pageOrigin?: string;
}

/**
 * Tab-scoped `Alt`-bypass tracker (`8,000ms` TTL) persisted across MV3 SW wakes (`C4-040`).
 * Ensures `Alt+Click` / `Alt+Enter` in Tab 1 NEVER suppresses capture in Tab 2!
 */
export class AltBypassTracker {
  private readonly entries = new Map<
    number,
    { readonly expiresAtMs: number; readonly pageOrigin: string }
  >();
  private readonly ttlMs: number;
  private readonly clock: () => number;

  public constructor(ttlMs: number = ALT_BYPASS_WINDOW_MS, clock: () => number = () => Date.now()) {
    this.ttlMs = ttlMs;
    this.clock = clock;
  }

  public mark(tabId: number | undefined, pageUrl?: string): void {
    if (tabId === undefined || !Number.isInteger(tabId) || tabId < 0) {
      return;
    }
    const now = this.clock();
    this.prune(now);
    const pageOrigin = extractOriginSafe(pageUrl);
    this.entries.delete(tabId);
    this.entries.set(tabId, { expiresAtMs: now + this.ttlMs, pageOrigin });
    while (this.entries.size > MAX_ALT_BYPASS_TABS) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }

  public clearTab(tabId: number): boolean {
    return this.entries.delete(tabId);
  }

  public isActive(tabId?: number, referrerUrl?: string): boolean {
    const now = this.clock();
    this.prune(now);
    if (this.entries.size === 0) {
      return false;
    }
    if (tabId !== undefined && Number.isInteger(tabId) && tabId >= 0) {
      const entry = this.entries.get(tabId);
      return entry !== undefined && entry.expiresAtMs > now;
    }
    // Chromium `onDeterminingFilename` omits `tabId`: match strictly by referrer origin so
    // an `Alt` press in Tab 1 (`site-a.example`) NEVER suppresses Tab 2 (`site-b.example`)!
    const refOrigin = extractOriginSafe(referrerUrl);
    if (refOrigin.length === 0) {
      return false;
    }
    for (const entry of this.entries.values()) {
      if (
        entry.expiresAtMs > now &&
        entry.pageOrigin.length > 0 &&
        entry.pageOrigin === refOrigin
      ) {
        return true;
      }
    }
    return false;
  }

  public toSessionSnapshot(): readonly SerializedAltBypassEntry[] {
    const now = this.clock();
    this.prune(now);
    const out: SerializedAltBypassEntry[] = [];
    for (const [tabId, entry] of this.entries.entries()) {
      out.push({
        tabId,
        expiresAtMs: entry.expiresAtMs,
        ...(entry.pageOrigin.length > 0 ? { pageOrigin: entry.pageOrigin } : {}),
      });
    }
    return out;
  }

  public hydrateFromSession(raw: unknown): void {
    if (!Array.isArray(raw)) {
      return;
    }
    const now = this.clock();
    for (const item of raw) {
      if (typeof item !== "object" || item === null) continue;
      const rec = item as Record<string, unknown>;
      const tabId = rec["tabId"];
      const expiresAtMs = rec["expiresAtMs"];
      const pageOrigin = typeof rec["pageOrigin"] === "string" ? rec["pageOrigin"] : "";
      if (
        typeof tabId === "number" &&
        Number.isInteger(tabId) &&
        tabId >= 0 &&
        typeof expiresAtMs === "number" &&
        Number.isFinite(expiresAtMs) &&
        expiresAtMs > now
      ) {
        const existing = this.entries.get(tabId);
        if (existing === undefined || expiresAtMs > existing.expiresAtMs) {
          this.entries.set(tabId, { expiresAtMs, pageOrigin });
        }
      }
    }
  }

  private prune(nowMs: number): void {
    for (const [id, entry] of this.entries.entries()) {
      if (entry.expiresAtMs <= nowMs) this.entries.delete(id);
    }
  }
}

function extractOriginSafe(rawUrl?: string): string {
  if (rawUrl === undefined || !isAllowedTransferUrl(rawUrl)) {
    return "";
  }
  try {
    return new URL(rawUrl).origin.toLowerCase();
  } catch {
    return "";
  }
}
