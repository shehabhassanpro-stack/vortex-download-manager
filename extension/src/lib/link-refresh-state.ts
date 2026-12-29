/**
 * Session-Persisted Pending Link-Refresh Registry & Anti-Hijack Candidate Matcher (`P2-T11` / `C4-050` / `SADD §8.7`).
 *
 * Security invariants:
 * - Persists ONLY secret-free metadata (`downloadId`, `referrerUrl`, `expectedName`, `expectedMime`,
 *   `expectedSizeBytes`, `incognito`, timestamps) in `chrome.storage.session` — NEVER cookies (`TH-08` / `TH-28`).
 * - Strictly allowlists `http:` / `https:` for `referrerUrl` tab open/focus (`TH-03`).
 * - Scopes entries by `incognito`, rejects `application/octet-stream` / empty wildcard MIME matches,
 *   requires non-empty matching extensions + filename stem on same-origin refresh, and requires exact
 *   `expectedSizeBytes > 0` + matching basename + non-HTML compatible type on cross-origin refresh (`C4-050`).
 * - Enforces `10-minute` TTL and `MAX_PENDING_LINK_REFRESHES = 16` bounded capacity.
 */

import { isAllowedTransferUrl, isNonNilUuid, type LinkRefreshBegin } from "@vortex/protocol";
import { deriveFilenameFromUrl } from "./batch-grabber";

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

export interface LinkRefreshMatchInput {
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

export interface WindowsFocusApiLike {
  update(windowId: number, updateInfo: { readonly focused?: boolean }): Promise<unknown>;
}

export interface SanitizedNameParts {
  readonly base: string;
  readonly stem: string;
  readonly ext: string;
}

function normalizeMime(rawMime?: string): string {
  if (rawMime === undefined) {
    return "";
  }
  return (rawMime.split(";")[0] ?? "").trim().toLowerCase().slice(0, 128);
}

function isHtmlMime(mime: string): boolean {
  return mime === "text/html" || mime === "application/xhtml+xml";
}

function isSpecificNonWildcardMime(mime: string): boolean {
  return mime.length > 0 && mime !== "application/octet-stream" && !isHtmlMime(mime);
}

function extractHttpOrigin(rawUrl?: string): string {
  if (rawUrl === undefined || rawUrl.trim().length === 0) {
    return "";
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.origin.toLowerCase();
  } catch {
    return "";
  }
}

function stripControlChars(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i] ?? "";
    }
  }
  return out;
}

/**
 * Normalizes a filename or path into `{ base, stem, ext }`, stripping path prefixes, URI encoding,
 * and Chromium's duplicate-file ` (1)` / ` (2)` numeric suffix before the extension.
 */
export function sanitizeMatchBasename(rawName?: string): SanitizedNameParts {
  if (rawName === undefined || rawName.trim().length === 0) {
    return { base: "", stem: "", ext: "" };
  }
  const normalizedSlashes = rawName.trim().replace(/\\/g, "/");
  const segments = normalizedSlashes.split("/").filter((s) => s.length > 0);
  let base = segments[segments.length - 1] ?? "";
  try {
    base = decodeURIComponent(base);
  } catch {
    // Keep original if percent-encoding is malformed
  }
  base = stripControlChars(base).trim().toLowerCase();
  if (base.length === 0) {
    return { base: "", stem: "", ext: "" };
  }

  const dotIdx = base.lastIndexOf(".");
  let stem = dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(0, dotIdx) : base;
  const ext = dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(dotIdx + 1) : "";

  // Strip trailing browser deduplication suffix like " (1)" or " (12)"
  stem = stem.replace(/\s*\(\d{1,3}\)$/, "").trim();
  const canonicalBase = ext.length > 0 ? `${stem}.${ext}` : stem;
  return { base: canonicalBase, stem, ext };
}

function isMimeCompatibleWithExtension(mime: string, ext: string): boolean {
  if (!isSpecificNonWildcardMime(mime) || ext.length === 0) {
    return false;
  }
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

/**
 * Hardened `C4-050` MIME/extension compatibility check:
 * - Unconditionally rejects HTML/XHTML responses.
 * - Rejects `application/octet-stream` and empty strings as wildcard MIME matches.
 * - Accepts explicit matching non-empty extensions or explicit non-wildcard MIME compatibility.
 */
function isExtensionOrMimeCompatible(
  expParts: SanitizedNameParts,
  expMime: string,
  candParts: SanitizedNameParts,
  candMime: string,
): boolean {
  if (isHtmlMime(candMime)) {
    return false;
  }
  if (expParts.ext.length > 0 && candParts.ext.length > 0) {
    return expParts.ext === candParts.ext;
  }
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

/**
 * Hardened `C4-050` filename match:
 * When `expectedName` carries an extension, `candidate` MUST carry the exact same non-empty extension
 * (blocking extensionless hijack URLs such as `https://evil.example/ubuntu-26.04`).
 */
function isNameMatch(expParts: SanitizedNameParts, candParts: SanitizedNameParts): boolean {
  if (expParts.base.length === 0 || candParts.base.length === 0) {
    return false;
  }
  if (expParts.ext.length > 0) {
    if (candParts.ext.length === 0 || expParts.ext !== candParts.ext) {
      return false;
    }
  }
  if (expParts.base === candParts.base) {
    return true;
  }
  return (
    expParts.stem.length >= 3 && expParts.stem === candParts.stem && expParts.ext === candParts.ext
  );
}

function resolveCandidateSizeBytes(candidate: LinkRefreshMatchInput): number {
  if (typeof candidate.fileSize === "number" && candidate.fileSize > 0) {
    return candidate.fileSize;
  }
  if (typeof candidate.totalBytes === "number" && candidate.totalBytes > 0) {
    return candidate.totalBytes;
  }
  return -1;
}

/**
 * Bounded, TTL-expiring, secret-free registry of active `linkRefresh.begin` requests.
 */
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
    const referrerUrl = isAllowedTransferUrl(rawReferrer) ? rawReferrer : "";
    const expectedName = req.expectedName.trim().slice(0, 255);
    const expectedMime = normalizeMime(req.expectedMime);
    const size =
      typeof req.expectedSizeBytes === "number" &&
      Number.isFinite(req.expectedSizeBytes) &&
      req.expectedSizeBytes > 0
        ? Math.floor(req.expectedSizeBytes)
        : undefined;

    const entry: PendingLinkRefreshEntry = {
      downloadId,
      referrerUrl,
      expectedName,
      expectedMime,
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

  /**
   * Hardened anti-hijack matching (`C4-050`):
   * 1. Enforces `incognito` scope isolation.
   * 2. Hard-rejects size mismatch when both `expectedSizeBytes > 0` and candidate size `> 0` differ.
   * 3. Same-origin refresh requires compatible non-wildcard MIME/ext AND `isNameMatch`.
   * 4. Cross-origin mirror refresh requires `isNameMatch` AND exact `expectedSizeBytes > 0` match
   *    AND explicit non-HTML compatible extension/MIME.
   */
  public findMatchingEntry(
    candidate: LinkRefreshMatchInput,
    nowMs: number = this.clk(),
  ): PendingLinkRefreshEntry | null {
    const active = this.listActive(nowMs);
    if (active.length === 0) return null;

    const candIncognito = candidate.incognito === true;
    const candSize = resolveCandidateSizeBytes(candidate);
    const candRefOrigin = extractHttpOrigin(candidate.referrer);
    const candMime = normalizeMime(candidate.mime);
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
      const typeCompatible = isExtensionOrMimeCompatible(
        expParts,
        entry.expectedMime,
        primaryCandParts,
        candMime,
      );
      if (!nameMatch || !typeCompatible) continue;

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

  /**
   * Serializes strictly secret-free pending entries for `chrome.storage.session` (`TH-08`/`TH-28`).
   */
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
      if (typeof item !== "object" || item === null) continue;
      const rec = item as Record<string, unknown>;
      const downloadId = typeof rec["downloadId"] === "string" ? rec["downloadId"].trim() : "";
      const expiresAtMs = typeof rec["expiresAtMs"] === "number" ? rec["expiresAtMs"] : 0;
      const createdAtMs = typeof rec["createdAtMs"] === "number" ? rec["createdAtMs"] : nowMs;
      if (!isNonNilUuid(downloadId) || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
        continue;
      }
      const rawRef = typeof rec["referrerUrl"] === "string" ? rec["referrerUrl"].trim() : "";
      const referrerUrl = isAllowedTransferUrl(rawRef) ? rawRef : "";
      const expectedName =
        typeof rec["expectedName"] === "string" ? rec["expectedName"].trim().slice(0, 255) : "";
      const expectedMime =
        typeof rec["expectedMime"] === "string" ? normalizeMime(rec["expectedMime"]) : "";
      const size =
        typeof rec["expectedSizeBytes"] === "number" &&
        Number.isFinite(rec["expectedSizeBytes"]) &&
        rec["expectedSizeBytes"] > 0
          ? Math.floor(rec["expectedSizeBytes"])
          : undefined;

      this.map.set(downloadId, {
        downloadId: downloadId.slice(0, 128),
        referrerUrl,
        expectedName,
        expectedMime,
        ...(size !== undefined ? { expectedSizeBytes: size } : {}),
        incognito: rec["incognito"] === true,
        createdAtMs,
        expiresAtMs,
      });

      if (this.map.size >= this.max) break;
    }
  }
}

function normalizeTabMatchUrl(rawUrl?: string): string {
  if (rawUrl === undefined) {
    return "";
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "") || "/";
    return `${parsed.host.toLowerCase()}${cleanPath}${parsed.search}`;
  } catch {
    return "";
  }
}

/**
 * Opens or focuses `referrerUrl` ONLY when it passes the `http:` / `https:` allowlist (`TH-03`).
 * Matches existing tabs via normalized URL (ignoring `http:`/`https:`, trailing slash, and `#hash`)
 * and brings background windows to focus (`C4-052`).
 */
export async function openOrFocusReferrerTab(
  tabsApi: TabsApiLike | undefined,
  referrerUrl: string,
  windowsApi?: WindowsFocusApiLike,
): Promise<boolean> {
  const trimmed = referrerUrl.trim();
  if (tabsApi === undefined || !isAllowedTransferUrl(trimmed)) {
    return false;
  }
  const targetNorm = normalizeTabMatchUrl(trimmed);
  if (targetNorm.length === 0) {
    return false;
  }
  const effectiveWindows =
    windowsApi ??
    (typeof chrome !== "undefined" && typeof chrome.windows?.update === "function"
      ? (chrome.windows as unknown as WindowsFocusApiLike)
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
