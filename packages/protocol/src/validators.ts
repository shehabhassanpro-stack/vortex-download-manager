/**
 * UTF-8 byte-exact URL, Safe-Integer, and RFC 9562 UUID validators (`C4-035`).
 *
 * Uses pure ES2023 types with minimal WHATWG `TextEncoder` / `URL` runtime interfaces so
 * `packages/protocol` never leaks DOM or Node ambient globals (`C5-008`).
 */

import { MAX_SAFE_JS_UINT, MAX_URL_BYTES } from "./taxonomy.js";

interface WhatwgTextEncoder {
  encode(input?: string): Uint8Array;
}

interface WhatwgUrl {
  readonly protocol: string;
  readonly hostname: string;
  readonly port: string;
  readonly username: string;
  readonly password: string;
}

interface WhatwgGlobals {
  readonly TextEncoder?: new () => WhatwgTextEncoder;
  readonly URL?: new (input: string) => WhatwgUrl;
}

const ALLOWED_TRANSFER_SCHEMES = new Set<string>(["http", "https", "ftp", "ftps"]);

let cachedEncoder: WhatwgTextEncoder | null | undefined;

function getTextEncoder(): WhatwgTextEncoder | null {
  if (cachedEncoder === undefined) {
    const ctor = (globalThis as WhatwgGlobals).TextEncoder;
    cachedEncoder = typeof ctor === "function" ? new ctor() : null;
  }
  return cachedEncoder;
}

function getUrlConstructor(): (new (input: string) => WhatwgUrl) | null {
  const ctor = (globalThis as WhatwgGlobals).URL;
  return typeof ctor === "function" ? ctor : null;
}

function codePointUtf8Bytes(cp: number): number {
  if (cp <= 0x7f) return 1;
  if (cp <= 0x7ff) return 2;
  if (cp <= 0xffff) return 3;
  return 4;
}

/** Measures exact UTF-8 byte length via singleton `TextEncoder` (matching Rust `str::len()`). */
export function utf8ByteLength(input: string): number {
  const encoder = getTextEncoder();
  if (encoder !== null) {
    return encoder.encode(input).byteLength;
  }
  let bytes = 0;
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    bytes += cp === undefined ? 0 : codePointUtf8Bytes(cp);
  }
  return bytes;
}

/**
 * Truncates `input` to at most `maxBytes` UTF-8 bytes without splitting multi-byte code points
 * or UTF-16 surrogate pairs.
 */
export function truncateUtf8Safe(input: string, maxBytes: number): string {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    return "";
  }
  const budget = Math.floor(maxBytes);
  if (utf8ByteLength(input) <= budget) {
    return input;
  }
  let out = "";
  let used = 0;
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) {
      break;
    }
    const width = codePointUtf8Bytes(cp);
    if (used + width > budget) {
      break;
    }
    out += ch;
    used += width;
  }
  return out;
}

/** Returns `true` if `input` contains any ASCII control byte (`0x00..=0x1F` or `0x7F`). */
export function hasAsciiControlChar(input: string): boolean {
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** Validates a non-negative integer bounded by `SafeJsUint::MAX` (`0..=2^53 - 1`). */
export function isSafeJsUint(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_SAFE_JS_UINT
  );
}

/** Validates a signed integer bounded by `SafeJsInt` (`-(2^53 - 1)..=(2^53 - 1)`). */
export function isSafeJsInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

/**
 * Validates a canonical 36-char RFC 9562 hyphenated non-nil UUID string, matching
 * `crates/vortex-ipc/src/validation.rs::ValidatedUuidStr::is_valid_rfc9562_non_nil`.
 */
export function isNonNilUuid(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 36) {
    return false;
  }
  let anyNonZero = false;
  for (let i = 0; i < 36; i += 1) {
    const code = value.charCodeAt(i);
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      if (code !== 0x2d) {
        return false;
      }
    } else {
      const isDigit = code >= 0x30 && code <= 0x39;
      const isUpperHex = code >= 0x41 && code <= 0x46;
      const isLowerHex = code >= 0x61 && code <= 0x66;
      if (!isDigit && !isUpperHex && !isLowerHex) {
        return false;
      }
      if (code !== 0x30) {
        anyNonZero = true;
      }
    }
  }
  return anyNonZero;
}

function explicitAuthorityPort(hostPort: string): string | null {
  let portPart: string | undefined;
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]:");
    if (closeIdx === -1) {
      return null;
    }
    portPart = hostPort.slice(closeIdx + 2);
  } else {
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx === -1) {
      return null;
    }
    portPart = hostPort.slice(colonIdx + 1);
  }
  if (portPart.length === 0 || !/^\d+$/.test(portPart)) {
    return null;
  }
  return portPart;
}

/**
 * Validates whether a raw URL is permitted by the Vortex transfer allowlist (`TH-03` / `C4-035`):
 * - Rejects ASCII control characters (`0x00..=0x1F`, `0x7F`) BEFORE trimming.
 * - Enforces `1..=MAX_URL_BYTES` (`8,192`) UTF-8 bytes via `TextEncoder`.
 * - Rejects UNC (`\\`), protocol-relative (`//`), backslash authority confusion, userinfo,
 *   empty hosts, and port `0`.
 * - Allows `http:`, `https:`, `ftp:`, and shadow-parsed `ftps:` URLs matching `CanonicalUrl`.
 */
export function isAllowedTransferUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== "string" || hasAsciiControlChar(rawUrl)) {
    return false;
  }
  if (utf8ByteLength(rawUrl) > MAX_URL_BYTES) {
    return false;
  }
  const trimmed = rawUrl.replace(/^ +| +$/g, "");
  if (trimmed.length === 0 || utf8ByteLength(trimmed) > MAX_URL_BYTES) {
    return false;
  }
  if (trimmed.startsWith("\\\\") || trimmed.startsWith("//")) {
    return false;
  }

  const queryOrFragIdx = trimmed.search(/[?#]/);
  const beforeQueryFrag = queryOrFragIdx === -1 ? trimmed : trimmed.slice(0, queryOrFragIdx);
  if (beforeQueryFrag.includes("\\")) {
    return false;
  }

  const sepIdx = beforeQueryFrag.indexOf("://");
  if (sepIdx <= 0) {
    return false;
  }
  const scheme = beforeQueryFrag.slice(0, sepIdx).toLowerCase();
  if (!ALLOWED_TRANSFER_SCHEMES.has(scheme)) {
    return false;
  }

  const afterScheme = trimmed.slice(sepIdx + 3);
  const authority = afterScheme.split(/[/?#]/, 1)[0] ?? "";
  if (authority.length === 0 || authority.includes("@")) {
    return false;
  }

  const explicitPort = explicitAuthorityPort(authority);
  if (explicitPort !== null && Number(explicitPort) === 0) {
    return false;
  }

  const UrlCtor = getUrlConstructor();
  if (UrlCtor === null) {
    return false;
  }

  let parsed: WhatwgUrl;
  try {
    if (scheme === "ftps") {
      const shadowPrefix = explicitPort === "443" ? "http://" : "https://";
      parsed = new UrlCtor(`${shadowPrefix}${afterScheme}`);
    } else {
      parsed = new UrlCtor(trimmed);
      if (parsed.protocol !== `${scheme}:`) {
        return false;
      }
    }
  } catch {
    return false;
  }

  if (parsed.username !== "" || parsed.password !== "" || parsed.port === "0") {
    return false;
  }

  const normalizedHost = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/g, "")
    .trim();
  return normalizedHost.length > 0;
}
