/**
 * WebWorker- & DOM-Safe Runtime Type Guards & Single-Source MIME Normalization (`C4-048` / `C4-049` / `C4-056`).
 */

import type {
  CaptureRules,
  DownloadHandoffAck,
  Envelope,
  MediaDownloadAck,
  MediaInspectResp,
  ProtocolMessageMap,
  ProtocolMessageType,
} from "@vortex/protocol";
import type { ExtensionLogEvent } from "./ring-buffer";

/** Canonical MIME normalizer (strips `; charset=...` params, lowercases, optional max length). */
export function normalizeMime(raw?: string, maxLen?: number): string {
  if (raw === undefined) return "";
  const clean = (raw.split(";")[0] ?? "").trim().toLowerCase();
  return maxLen !== undefined ? clean.slice(0, maxLen) : clean;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasStrs(rec: Record<string, unknown>, ...keys: readonly string[]): boolean {
  return keys.every((k) => typeof rec[k] === "string");
}

export function getProp(obj: unknown, key: string): unknown {
  return typeof obj === "object" && obj !== null ? Reflect.get(obj, key) : undefined;
}

export function getStringProp(obj: unknown, key: string): string | undefined {
  const value = getProp(obj, key);
  return typeof value === "string" ? value : undefined;
}

export function getBoolProp(obj: unknown, key: string): boolean | undefined {
  const value = getProp(obj, key);
  return typeof value === "boolean" ? value : undefined;
}

export function getNumberProp(obj: unknown, key: string): number | undefined {
  const value = getProp(obj, key);
  return typeof value === "number" ? value : undefined;
}

export function getOptionalCookieStoreId(obj: unknown): string | undefined {
  const id = getStringProp(obj, "cookieStoreId");
  return id !== undefined && id.length > 0 ? id : undefined;
}

export function getOptionalTabId(obj: unknown): number | undefined {
  const id = getNumberProp(obj, "tabId");
  return id !== undefined && Number.isInteger(id) ? id : undefined;
}

export function isIncognitoContext(obj: unknown): boolean {
  return (
    getBoolProp(obj, "incognito") === true || getOptionalCookieStoreId(obj) === "firefox-private"
  );
}

/** Lightweight CaptureRules shape check for UI/content scripts (full validation runs in SW). */
export function isCaptureRulesShape(raw: unknown): raw is CaptureRules {
  return (
    isRecord(raw) &&
    typeof raw["enabled"] === "boolean" &&
    typeof raw["minFileSizeBytes"] === "number" &&
    Array.isArray(raw["extensions"]) &&
    Array.isArray(raw["mimeTypes"]) &&
    Array.isArray(raw["excludedHosts"]) &&
    typeof raw["captureInIncognito"] === "boolean"
  );
}

export function isExtensionLogEventList(raw: unknown): raw is readonly ExtensionLogEvent[] {
  return (
    Array.isArray(raw) &&
    raw.every(
      (i) =>
        isRecord(i) &&
        typeof i["tsMs"] === "number" &&
        hasStrs(i, "level", "traceId", "event", "detail"),
    )
  );
}

export function isEnvelopeLike(raw: unknown): raw is Envelope {
  return isRecord(raw) && hasStrs(raw, "id", "traceId", "type") && "payload" in raw;
}

export function isTypedEnvelopePayload<T extends ProtocolMessageType>(
  payload: unknown,
): payload is ProtocolMessageMap[T] {
  return isRecord(payload);
}

export function isApiErrorPayload(raw: unknown): raw is ProtocolMessageMap["error"] {
  return isRecord(raw) && hasStrs(raw, "code", "technicalDetail");
}

export function isSettingsChangedPayload(
  raw: unknown,
): raw is ProtocolMessageMap["settings.changed"] {
  return isRecord(raw);
}

export function isLinkRefreshBeginPayload(
  raw: unknown,
): raw is ProtocolMessageMap["linkRefresh.begin"] {
  return isRecord(raw) && hasStrs(raw, "downloadId", "referrerUrl", "expectedName");
}

export function isDiagnosticsDumpReqPayload(
  raw: unknown,
): raw is ProtocolMessageMap["diagnostics.dumpReq"] {
  return isRecord(raw) && typeof raw["maxEntries"] === "number";
}

export function isDownloadHandoffAck(raw: unknown): raw is DownloadHandoffAck {
  return (
    isRecord(raw) &&
    typeof raw["accepted"] === "boolean" &&
    typeof raw["downloadId"] === "string" &&
    typeof raw["fallbackToBrowser"] === "boolean"
  );
}

export function isMediaInspectRespLike(value: unknown): value is MediaInspectResp {
  return (
    isRecord(value) &&
    hasStrs(value, "pageUrl", "mediaUrl", "title", "resolvedKind") &&
    Array.isArray(value["options"]) &&
    Array.isArray(value["subtitles"])
  );
}

export function isMediaDownloadAckLike(value: unknown): value is MediaDownloadAck {
  return (
    isRecord(value) && typeof value["accepted"] === "boolean" && hasStrs(value, "title", "formatId")
  );
}

export function getPortErrorMessage(port: chrome.runtime.Port): string | undefined {
  return getStringProp(getProp(port, "error"), "message");
}
