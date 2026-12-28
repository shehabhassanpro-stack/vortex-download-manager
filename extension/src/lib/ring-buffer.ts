/**
 * Redacted 500-Event Ring Buffer & UUIDv7 Trace Generator (`P1-T28` / `C4-043` / `Protocol-Spec.md` §7).
 *
 * Persisted in `chrome.storage.session` across MV3 Service Worker sleep/wake cycles and
 * exported on `diagnostics.dumpReq` with zero unredacted presigned cloud tokens, OAuth fragments,
 * Authorization/Cookie headers, or credentials (`TH-08` / `TH-28`).
 */

import { truncateUtf8Safe, utf8ByteLength } from "@vortex/protocol";

export const MAX_RING_BUFFER_EVENTS = 500;
export const MAX_RING_DETAIL_BYTES = 1_024;
export const MAX_RING_JSONL_ENTRY_BYTES = 2_048;

export interface ExtensionLogEvent {
  readonly tsMs: number;
  readonly level: "INFO" | "WARN" | "ERROR";
  readonly traceId: string;
  readonly event: string;
  readonly detail: string;
}

const SENSITIVE_PARAM_NAMES =
  "token|access_token|refresh_token|id_token|client_secret|auth|sig|signature|key|api_key|apikey|" +
  "secret|password|passwd|pwd|session|session_id|sid|jwt|hdnts|expires|code|x-amz-signature|" +
  "x-amz-security-token|x-amz-credential|x-amz-algorithm|x-amz-date|x-amz-signedheaders|" +
  "awsaccesskeyid|x-goog-signature|x-goog-credential|x-goog-algorithm|x-goog-date|" +
  "x-goog-security-token|googleaccessid|policy|key-pair-id";

const SENSITIVE_QUERY_OR_FRAG_RE = new RegExp(
  `([?&#;](?:${SENSITIVE_PARAM_NAMES})=)[^&#;\\s"']+`,
  "gi",
);
const SENSITIVE_FRAGMENT_WHOLE_RE = new RegExp(
  `#[^\\s"']*(?:${SENSITIVE_PARAM_NAMES})[^\\s"']*`,
  "gi",
);
const AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi;
const AUTH_HEADER_RE = /\b(Authorization\s*:\s*)(?:AWS4-HMAC-SHA256\s+)?[^\r\n]+/gi;
const COOKIE_HEADER_RE = /\b((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi;
const API_KEY_HEADER_RE = /\b(X-Api-Key\s*:\s*)[^\s"';,]+/gi;

function stripNullAndControl(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code === 0x09 || (code >= 0x20 && code !== 0x7f)) {
      out += input[i] ?? "";
    }
  }
  return out;
}

/**
 * Scrubs URL credentials, presigned cloud query keys (AWS S3/STS, GCS, CloudFront), OAuth tokens,
 * `#fragment` secrets, and inline `Authorization`/`Bearer`/`Basic`/`Cookie`/`X-Api-Key` headers,
 * then caps the output safely at `1,024` UTF-8 bytes (`C4-043`).
 */
export function redactForExtensionLog(raw: string): string {
  let sanitized = stripNullAndControl(raw);
  try {
    const u = new URL(sanitized);
    u.username = "";
    u.password = "";
    sanitized = u.toString();
  } catch {
    sanitized = sanitized.replace(/:\/\/[^/@\s]+@/g, "://");
  }

  sanitized = sanitized
    .replace(COOKIE_HEADER_RE, "$1[REDACTED]")
    .replace(AUTH_HEADER_RE, "$1[REDACTED]")
    .replace(AUTH_SCHEME_RE, "$1 [REDACTED]")
    .replace(API_KEY_HEADER_RE, "$1[REDACTED]")
    .replace(SENSITIVE_QUERY_OR_FRAG_RE, "$1[REDACTED]")
    .replace(SENSITIVE_FRAGMENT_WHOLE_RE, "#[REDACTED]");

  return truncateUtf8Safe(sanitized, MAX_RING_DETAIL_BYTES);
}

/**
 * Generates an RFC 9562 `UUIDv7` string (`48-bit` millisecond timestamp + `74-bit` CSPRNG).
 */
export function generateUuidV7(nowMs: number = Date.now()): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);

  const ts = BigInt(Math.max(0, Math.trunc(nowMs)));
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);

  // Version 7 (`0111`) and RFC 4122 variant (`10xx`)
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;

  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function sanitizeEventEntry(item: ExtensionLogEvent): ExtensionLogEvent {
  const level =
    item.level === "WARN" || item.level === "ERROR" || item.level === "INFO" ? item.level : "INFO";
  return {
    tsMs: Number.isFinite(item.tsMs) ? Math.trunc(item.tsMs) : Date.now(),
    level,
    traceId: truncateUtf8Safe(stripNullAndControl(String(item.traceId)), 64),
    event: truncateUtf8Safe(stripNullAndControl(String(item.event)), 96),
    detail: redactForExtensionLog(String(item.detail)),
  };
}

function serializeBoundedEntry(entry: ExtensionLogEvent): string {
  const json = JSON.stringify(entry);
  if (utf8ByteLength(json) <= MAX_RING_JSONL_ENTRY_BYTES) {
    return json;
  }
  return JSON.stringify({
    ...entry,
    detail: truncateUtf8Safe(entry.detail, 512),
  });
}

/**
 * Bounded 500-event ring buffer with automatic URL/secret scrubbing on push, seed & hydration.
 */
export class ExtensionRingBuffer {
  private readonly capacity: number;
  private readonly entries: ExtensionLogEvent[] = [];

  public constructor(
    capacity: number = MAX_RING_BUFFER_EVENTS,
    seed: readonly ExtensionLogEvent[] = [],
  ) {
    this.capacity = Math.max(
      1,
      Number.isFinite(capacity) ? Math.floor(capacity) : MAX_RING_BUFFER_EVENTS,
    );
    for (const item of seed.slice(-this.capacity)) {
      this.entries.push(sanitizeEventEntry(item));
    }
  }

  public push(
    level: "INFO" | "WARN" | "ERROR",
    traceId: string,
    event: string,
    rawDetail: string,
    tsMs: number = Date.now(),
  ): ExtensionLogEvent {
    const clean = sanitizeEventEntry({
      tsMs,
      level,
      traceId,
      event,
      detail: rawDetail,
    });
    if (this.entries.length >= this.capacity) {
      this.entries.shift();
    }
    this.entries.push(clean);
    return clean;
  }

  public replaceFromHydration(events: readonly ExtensionLogEvent[]): void {
    this.entries.length = 0;
    for (const item of events.slice(-this.capacity)) {
      this.entries.push(sanitizeEventEntry(item));
    }
  }

  public snapshot(): readonly ExtensionLogEvent[] {
    return [...this.entries];
  }

  public toJsonl(maxEntries: number = this.capacity): string {
    if (!Number.isFinite(maxEntries) || maxEntries <= 0) {
      return "";
    }
    const count = Math.min(this.capacity, Math.floor(maxEntries));
    if (count <= 0) {
      return "";
    }
    return this.entries.slice(-count).map(serializeBoundedEntry).join("\n");
  }
}
