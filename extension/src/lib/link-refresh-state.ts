/**
 * Session-Persisted Pending Link-Refresh Registry & Anti-Hijack Candidate Matcher (`P2-T11` / `C4-050` / `C4-056` / `C4-057`).
 *
 * Security invariants:
 * - Persists ONLY secret-free metadata in `chrome.storage.session` — NEVER cookies (`TH-08` / `TH-28`).
 * - Strictly allowlists `http:` / `https:` for `referrerUrl` tab open/focus (`TH-03`).
 * - Scopes entries by `incognito`, rejects wildcard MIME matches, enforces strict extension & stem
 *   matching, and requires exact `expectedSizeBytes > 0` on cross-origin mirror refresh (`C4-050`).
 */

import { isAllowedTransferUrl, isNonNilUuid, type LinkRefreshBegin } from "@vortex/protocol";
import { deriveFilenameFromUrl } from "./batch-grabber";
import { isRecord, normalizeMime } from "./runtime-guards";

export const SESSION_LINK_REFRESH_KEY = "vortexLinkRefreshPending";
export const LINK_REFRESH_TTL_MS = 10 * 60 * 1_000;
export const MAX_PENDING_LINK_REFRESHES = 16;
export const LINK_REFRESH_BADGE_TEXT = "↻";
export const LINK_REFRESH_BADGE_BG = "#0891b2";

export interface PendingLinkRefreshEntry {
  readonly downloadId: string;
  readonly referrerUrl: string;
  readonly expectedName: string;
  readonly expectedMime: string;
  readonly expectedSizeBytes?: number;
  readonly incognito?: boolean;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

interface LinkRefreshMatchInput {
  readonly url: string;
  readonly finalUrl?: string;
  readonly referrer?: string;
  readonly filename?: string;
  readonly mime?: string;
  readonly fileSize?: number;
  readonly totalBytes?: number;
  readonly incognito?: boolean;
}

export interface TabsApiLike {
  query(queryInfo: chrome.tabs.QueryInfo): Promise<chrome.tabs.Tab[]>;
  update(
    tabId: number,
    updateProperties: chrome.tabs.UpdateProperties,
  ): Promise<chrome.tabs.Tab | undefined>;
  create(createProperties: chrome.tabs.CreateProperties): Promise<chrome.tabs.Tab>;
}

interface WindowsFocusApiLike {
  update(windowId: number, updateInfo: { readonly focused?: boolean }): Promise<unknown>;
}

interface SanitizedNameParts {
  readonly base: string;
  readonly stem: string;
  readonly ext: string;
}

function isHtmlMime(mime: string): boolean {
  return mime === "text/html" || mime === "application/xhtml+xml";
}

function isSpecificNonWildcardMime(mime: string): boolean {
  return mime.length > 0 && mime !== "application/octet-stream" && !isHtmlMime(mime);
}

function extractHttpOrigin(rawUrl?: string): string {
  if (rawUrl === undefined || rawUrl.trim().length === 0) return "";
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:"
      ? parsed.origin.toLowerCase()
      : "";
  } catch {
    return "";
  }
}

function stripControlChars(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) out += input[i] ?? "";
  }
  return out;
}

function sanitizeMatchBasename(rawName?: string): SanitizedNameParts {
  if (rawName === undefined || rawName.trim().length === 0) return { base: "", stem: "", ext: "" };
  const segments = rawName
    .trim()
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0);
  let base = segments[segments.length - 1] ?? "";
  try {
    base = decodeURIComponent(base);
  } catch {
    // Keep original if percent-encoding is malformed
  }
  base = stripControlChars(base).trim().toLowerCase();
  if (base.length === 0) return { base: "", stem: "", ext: "" };

  const dotIdx = base.lastIndexOf(".");
  let stem = dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(0, dotIdx) : base;
  const ext = dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(dotIdx + 1) : "";
  stem = stem.replace(/\s*\(\d{1,3}\)$/, "").trim();
  return { base: ext.length > 0 ? `${stem}.${ext}` : stem, stem, ext };
}

function isMimeCompatibleWithExtension(mime: string, ext: string): boolean {
  if (!isSpecificNonWildcardMime(mime) || ext.length === 0) return false;
  if (ext === "zip") return mime.includes("zip");
  if (ext === "pdf") return mime === "application/pdf";
  if (ext === "iso") return mime.includes("iso");
  if (ext === "gz" || ext === "tgz") return mime.includes("gzip");
  if (ext === "tar") return mime.includes("tar");
  if (ext === "mp4") return mime === "video/mp4";
  if (ext === "mkv") return mime === "video/x-matroska";
  if (ext === "mp3") return mime === "audio/mpeg";
  if (ext === "7z") return mime.includes("7z");
  if (ext === "rar") return mime.includes("rar");
  if (ext === "exe" || ext === "msi") {
    return mime.includes("msdownload") || mime.includes("msi") || mime.includes("executable");
  }
  return false;
}

function isExtensionOrMimeCompatible(
  expParts: SanitizedNameParts,
  expMime: string,
  candParts: SanitizedNameParts,
  candMime: string,
): boolean {
  if (isHtmlMime(candMime)) return false;
  if (expParts.ext.length > 0 && candParts.ext.length > 0) return expParts.ext === candParts.ext;
  if (isSpecificNonWildcardMime(expMime) && isSpecificNonWildcardMime(candMime)) {
    return expMime === candMime;
  }
  if (expParts.ext.length > 0 && isSpecificNonWildcardMime(candMime)) {
    return isMimeCompatibleWithExtension(candMime, expParts.ext);
  }
  if (candParts.ext.length > 0 && isSpecificNonWildcardMime(expMime)) {
    return isMimeCompatibleWithExtension(expMime, candParts.ext);
  }
  return false;
}

function isNameMatch(expParts: SanitizedNameParts, candParts: SanitizedNameParts): boolean {
  if (expParts.base.length === 0 || candParts.base.length === 0) return false;
  if (expParts.ext.length > 0 && (candParts.ext.length === 0 || expParts.ext !== candParts.ext)) {
    return false;
  }
  if (expParts.base === candParts.base) return true;
  return (
    expParts.stem.length >= 3 && expParts.stem === candParts.stem && expParts.ext === candParts.ext
  );
}

function resolveCandidateSizeBytes(candidate: LinkRefreshMatchInput): number {
  if (typeof candidate.fileSize === "number" && candidate.fileSize > 0) return candidate.fileSize;
  if (typeof candidate.totalBytes === "number" && candidate.totalBytes > 0) {
    return candidate.totalBytes;
  }
  return -1;
}

function parseSessionRefreshEntry(item: unknown, nowMs: number): PendingLinkRefreshEntry | null {
  if (!isRecord(item)) return null;
  const downloadId = typeof item["downloadId"] === "string" ? item["downloadId"].trim() : "";
  const expiresAtMs = typeof item["expiresAtMs"] === "number" ? item["expiresAtMs"] : 0;
  const createdAtMs = typeof item["createdAtMs"] === "number" ? item["createdAtMs"] : nowMs;
  if (!isNonNilUuid(downloadId) || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    return null;
  }
  const rawRef = typeof item["referrerUrl"] === "string" ? item["referrerUrl"].trim() : "";
  const expectedName =
    typeof item["expectedName"] === "string" ? item["expectedName"].trim().slice(0, 255) : "";
  const expectedMime =
    typeof item["expectedMime"] === "string" ? normalizeMime(item["expectedMime"], 128) : "";
  const rawSize = item["expectedSizeBytes"];
  const size =
    typeof rawSize === "number" && Number.isFinite(rawSize) && rawSize > 0
      ? Math.floor(rawSize)
      : undefined;
  return {
    downloadId: downloadId.slice(0, 128),
    referrerUrl: isAllowedTransferUrl(rawRef) ? rawRef : "",
    expectedName,
    expectedMime,
    ...(size !== undefined ? { expectedSizeBytes: size } : {}),
    incognito: item["incognito"] === true,
    createdAtMs,
    expiresAtMs,
  };
}

/** Bounded, TTL-expiring, secret-free registry of active `linkRefresh.begin` requests. */
export class LinkRefreshRegistry {
  private readonly map = new Map<string, PendingLinkRefreshEntry>();
  private readonly ttl: number;
  private readonly max: number;
  private readonly clk: () => number;

  public constructor(
    ttlMs: number = LINK_REFRESH_TTL_MS,
    maxEntries: number = MAX_PENDING_LINK_REFRESHES,
    clock: () => number = () => Date.now(),
  ) {
    this.ttl = Number.isFinite(ttlMs) && ttlMs > 0 ? Math.floor(ttlMs) : LINK_REFRESH_TTL_MS;
    this.max =
      Number.isFinite(maxEntries) && maxEntries > 0
        ? Math.min(Math.floor(maxEntries), MAX_PENDING_LINK_REFRESHES)
        : MAX_PENDING_LINK_REFRESHES;
    this.clk = clock;
  }

  public begin(
    req: LinkRefreshBegin,
    nowMs: number = this.clk(),
    incognito = false,
  ): PendingLinkRefreshEntry | null {
    this.pruneExpired(nowMs);
    const downloadId = req.downloadId.trim();
    if (!isNonNilUuid(downloadId)) return null;

    const rawReferrer = req.referrerUrl.trim();
    const size =
      typeof req.expectedSizeBytes === "number" &&
      Number.isFinite(req.expectedSizeBytes) &&
      req.expectedSizeBytes > 0
        ? Math.floor(req.expectedSizeBytes)
        : undefined;

    const entry: PendingLinkRefreshEntry = {
      downloadId,
      referrerUrl: isAllowedTransferUrl(rawReferrer) ? rawReferrer : "",
      expectedName: req.expectedName.trim().slice(0, 255),
      expectedMime: normalizeMime(req.expectedMime, 128),
      ...(size !== undefined ? { expectedSizeBytes: size } : {}),
      incognito,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + this.ttl,
    };

    this.map.delete(downloadId);
    this.map.set(downloadId, entry);
    while (this.map.size > this.max) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey === undefined) break;
      this.map.delete(oldestKey);
    }
    return entry;
  }

  public cancel(downloadId: string, nowMs: number = this.clk()): boolean {
    this.pruneExpired(nowMs);
    return this.map.delete(downloadId);
  }

  public cancelAll(): boolean {
    if (this.map.size === 0) return false;
    this.map.clear();
    return true;
  }

  public pruneExpired(nowMs: number = this.clk()): boolean {
    let removed = false;
    for (const [id, entry] of this.map.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.map.delete(id);
        removed = true;
      }
    }
    return removed;
  }

  public listActive(nowMs: number = this.clk()): readonly PendingLinkRefreshEntry[] {
    this.pruneExpired(nowMs);
    return Array.from(this.map.values()).reverse();
  }

  public countActive(nowMs: number = this.clk()): number {
    this.pruneExpired(nowMs);
    return this.map.size;
  }

  public nextExpiryMs(nowMs: number = this.clk()): number | null {
    this.pruneExpired(nowMs);
    let soonest: number | null = null;
    for (const entry of this.map.values()) {
      if (soonest === null || entry.expiresAtMs < soonest) soonest = entry.expiresAtMs;
    }
    return soonest;
  }

  public findMatchingEntry(
    candidate: LinkRefreshMatchInput,
    nowMs: number = this.clk(),
  ): PendingLinkRefreshEntry | null {
    const active = this.listActive(nowMs);
    if (active.length === 0) return null;

    const candIncognito = candidate.incognito === true;
    const candSize = resolveCandidateSizeBytes(candidate);
    const candRefOrigin = extractHttpOrigin(candidate.referrer);
    const candMime = normalizeMime(candidate.mime, 128);
    const effectiveUrl =
      candidate.finalUrl !== undefined && candidate.finalUrl.length > 0
        ? candidate.finalUrl
        : candidate.url;
    const candFileParts = sanitizeMatchBasename(candidate.filename);
    const candUrlParts = sanitizeMatchBasename(deriveFilenameFromUrl(effectiveUrl));
    const primaryCandParts = candFileParts.base.length > 0 ? candFileParts : candUrlParts;

    for (const entry of active) {
      if ((entry.incognito === true) !== candIncognito) continue;
      if (
        entry.expectedSizeBytes !== undefined &&
        entry.expectedSizeBytes > 0 &&
        candSize > 0 &&
        candSize !== entry.expectedSizeBytes
      ) {
        continue;
      }
      const expParts = sanitizeMatchBasename(entry.expectedName);
      const entryOrigin = extractHttpOrigin(entry.referrerUrl);
      const nameMatch = isNameMatch(expParts, candFileParts) || isNameMatch(expParts, candUrlParts);
      if (
        !nameMatch ||
        !isExtensionOrMimeCompatible(expParts, entry.expectedMime, primaryCandParts, candMime)
      ) {
        continue;
      }
      if (entryOrigin.length > 0 && candRefOrigin === entryOrigin) return entry;
      if (
        entry.expectedSizeBytes !== undefined &&
        entry.expectedSizeBytes > 0 &&
        candSize === entry.expectedSizeBytes
      ) {
        return entry;
      }
    }
    return null;
  }

  public toSessionSnapshot(nowMs: number = this.clk()): readonly PendingLinkRefreshEntry[] {
    this.pruneExpired(nowMs);
    const out: PendingLinkRefreshEntry[] = [];
    for (const e of this.map.values()) {
      out.push({
        downloadId: e.downloadId,
        referrerUrl: e.referrerUrl,
        expectedName: e.expectedName,
        expectedMime: e.expectedMime,
        ...(e.expectedSizeBytes !== undefined ? { expectedSizeBytes: e.expectedSizeBytes } : {}),
        ...(e.incognito === true ? { incognito: true } : {}),
        createdAtMs: e.createdAtMs,
        expiresAtMs: e.expiresAtMs,
      });
    }
    return out;
  }

  public hydrateFromSession(raw: unknown, nowMs: number = this.clk()): void {
    this.map.clear();
    if (!Array.isArray(raw)) return;
    for (const item of raw) {
      const parsed = parseSessionRefreshEntry(item, nowMs);
      if (parsed === null) continue;
      this.map.set(parsed.downloadId, parsed);
      if (this.map.size >= this.max) break;
    }
  }
}

function normalizeTabMatchUrl(rawUrl?: string): string {
  if (rawUrl === undefined) return "";
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const cleanPath = parsed.pathname.replace(/\/+$/, "") || "/";
    return `${parsed.host.toLowerCase()}${cleanPath}${parsed.search}`;
  } catch {
    return "";
  }
}

function isWindowsFocusApi(value: unknown): value is WindowsFocusApiLike {
  return isRecord(value) && typeof value["update"] === "function";
}

/** Opens or focuses `referrerUrl` ONLY when it passes the `http:` / `https:` allowlist (`TH-03`). */
export async function openOrFocusReferrerTab(
  tabsApi: TabsApiLike | undefined,
  referrerUrl: string,
  windowsApi?: WindowsFocusApiLike,
): Promise<boolean> {
  const trimmed = referrerUrl.trim();
  if (tabsApi === undefined || !isAllowedTransferUrl(trimmed)) return false;
  const targetNorm = normalizeTabMatchUrl(trimmed);
  if (targetNorm.length === 0) return false;
  const effectiveWindows =
    windowsApi ??
    (typeof chrome !== "undefined" && isWindowsFocusApi(chrome.windows)
      ? chrome.windows
      : undefined);

  try {
    const existing = await tabsApi.query({});
    const match = existing.find(
      (t) => t.id !== undefined && t.id >= 0 && normalizeTabMatchUrl(t.url) === targetNorm,
    );
    if (match?.id !== undefined) {
      await tabsApi.update(match.id, { active: true });
      if (effectiveWindows !== undefined && match.windowId !== undefined && match.windowId >= 0) {
        await effectiveWindows.update(match.windowId, { focused: true }).catch(() => undefined);
      }
      return true;
    }
    await tabsApi.create({ url: trimmed, active: true });
    return true;
  } catch {
    return false;
  }
}
