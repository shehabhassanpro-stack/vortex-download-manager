/**
 * Strict, prototype-pollution-proof Channel A wire-contract schema guards (`C4-034`, `C4-035`).
 */

import type { ApiError, CaptureRules, DownloadHandoff, Envelope } from "./index.js";
import {
  ERROR_CODE_CATEGORY_MAP,
  MAX_API_ERROR_ACTIONS,
  MAX_API_ERROR_DETAIL_BYTES,
  MAX_API_ERROR_PARAM_KEY_BYTES,
  MAX_API_ERROR_PARAM_VAL_BYTES,
  MAX_API_ERROR_PARAMS,
  MAX_BATCH_LINKS,
  MAX_COOKIES_BYTES,
  MAX_ENVELOPE_ID_BYTES,
  MAX_HEADER_COUNT,
  MAX_HEADER_NAME_BYTES,
  MAX_HEADER_VALUE_BYTES,
  MAX_SUGGESTED_NAME_BYTES,
  MIN_SUPPORTED_PROTOCOL_VERSION,
  isErrorCategory,
  isErrorCode,
  isHandoffSource,
  isProtocolMessageType,
  isRecoverabilityKind,
  isSuggestedAction,
  isUiLanguage,
  type Recoverability,
} from "./taxonomy.js";
import {
  hasAsciiControlChar,
  isAllowedTransferUrl,
  isNonNilUuid,
  isSafeJsInt,
  isSafeJsUint,
  utf8ByteLength,
} from "./validators.js";

const FORBIDDEN_OWN_KEYS = new Set<string>(["__proto__", "constructor", "prototype"]);

function isSafePlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    return false;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_OWN_KEYS.has(key)) {
      return false;
    }
  }
  return true;
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function hasExactKeyShape(
  obj: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): boolean {
  const allowed = new Set<string>([...required, ...optional]);
  for (const key of required) {
    if (!hasOwn(obj, key)) {
      return false;
    }
  }
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (!allowed.has(key)) {
      return false;
    }
  }
  return true;
}

function hasCrlfOrNul(input: string): boolean {
  return input.includes("\r") || input.includes("\n") || input.includes("\0");
}

function isCtlFreeStringArray(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === "string" && !hasAsciiControlChar(item))
  );
}

function isEmptyOrTransferUrl(value: unknown): value is string {
  return typeof value === "string" && (value === "" || isAllowedTransferUrl(value));
}

/** Strictly validates the unified internally-tagged `Recoverability` wire union (`C4-034`). */
export function isValidRecoverability(value: unknown): value is Recoverability {
  if (!isSafePlainObject(value) || !hasOwn(value, "kind")) {
    return false;
  }
  const kind = value["kind"];
  if (!isRecoverabilityKind(kind)) {
    return false;
  }
  if (kind === "Transient") {
    return (
      hasExactKeyShape(value, ["kind"], ["retryAfterMs"]) &&
      (!hasOwn(value, "retryAfterMs") || isSafeJsUint(value["retryAfterMs"]))
    );
  }
  return hasExactKeyShape(value, ["kind"]);
}

/** Strictly validates a unified Channel A / Channel C `ApiError` payload (`C4-034`, `C4-035`). */
export function isValidApiError(value: unknown): value is ApiError {
  if (
    !isSafePlainObject(value) ||
    !hasExactKeyShape(value, [
      "code",
      "category",
      "recoverability",
      "userMessageKey",
      "messageParams",
      "suggestedActions",
      "technicalDetail",
      "traceId",
    ])
  ) {
    return false;
  }
  const code = value["code"];
  const category = value["category"];
  if (
    !isErrorCode(code) ||
    !isErrorCategory(category) ||
    ERROR_CODE_CATEGORY_MAP[code] !== category
  ) {
    return false;
  }
  if (!isValidRecoverability(value["recoverability"])) {
    return false;
  }
  const userMessageKey = value["userMessageKey"];
  if (
    typeof userMessageKey !== "string" ||
    userMessageKey.trim().length === 0 ||
    hasAsciiControlChar(userMessageKey) ||
    utf8ByteLength(userMessageKey) > 128
  ) {
    return false;
  }
  const messageParams = value["messageParams"];
  if (!isSafePlainObject(messageParams)) {
    return false;
  }
  const paramEntries = Object.entries(messageParams);
  if (paramEntries.length > MAX_API_ERROR_PARAMS) {
    return false;
  }
  for (const [k, v] of paramEntries) {
    if (
      k.length === 0 ||
      hasAsciiControlChar(k) ||
      utf8ByteLength(k) > MAX_API_ERROR_PARAM_KEY_BYTES ||
      typeof v !== "string" ||
      v.includes("\0") ||
      utf8ByteLength(v) > MAX_API_ERROR_PARAM_VAL_BYTES
    ) {
      return false;
    }
  }
  const actions = value["suggestedActions"];
  if (
    !Array.isArray(actions) ||
    actions.length > MAX_API_ERROR_ACTIONS ||
    !actions.every(isSuggestedAction)
  ) {
    return false;
  }
  const technicalDetail = value["technicalDetail"];
  if (
    typeof technicalDetail !== "string" ||
    technicalDetail.includes("\0") ||
    utf8ByteLength(technicalDetail) > MAX_API_ERROR_DETAIL_BYTES
  ) {
    return false;
  }
  return isNonNilUuid(value["traceId"]);
}

/** Strictly validates a `CaptureRules` object (no `null`, no unsafe integers, no CTLs). */
export function isValidCaptureRules(value: unknown): value is CaptureRules {
  if (
    !isSafePlainObject(value) ||
    !hasExactKeyShape(value, [
      "enabled",
      "minFileSizeBytes",
      "extensions",
      "mimeTypes",
      "excludedHosts",
      "captureInIncognito",
    ])
  ) {
    return false;
  }
  return (
    typeof value["enabled"] === "boolean" &&
    isSafeJsUint(value["minFileSizeBytes"]) &&
    isCtlFreeStringArray(value["extensions"]) &&
    isCtlFreeStringArray(value["mimeTypes"]) &&
    isCtlFreeStringArray(value["excludedHosts"]) &&
    typeof value["captureInIncognito"] === "boolean"
  );
}

/** Strictly validates a `DownloadHandoff` payload against all `Protocol-Spec.md` §5 caps. */
export function isValidDownloadHandoff(value: unknown): value is DownloadHandoff {
  if (
    !isSafePlainObject(value) ||
    !hasExactKeyShape(
      value,
      [
        "url",
        "finalUrl",
        "referrer",
        "suggestedName",
        "mimeType",
        "userAgent",
        "cookies",
        "headers",
        "incognito",
        "source",
        "autoStart",
        "topLevelSite",
      ],
      ["sizeBytes"],
    )
  ) {
    return false;
  }
  if (
    typeof value["url"] !== "string" ||
    !isAllowedTransferUrl(value["url"]) ||
    !isEmptyOrTransferUrl(value["finalUrl"]) ||
    !isEmptyOrTransferUrl(value["referrer"]) ||
    !isEmptyOrTransferUrl(value["topLevelSite"])
  ) {
    return false;
  }
  const suggestedName = value["suggestedName"];
  if (
    typeof suggestedName !== "string" ||
    suggestedName.includes("\0") ||
    utf8ByteLength(suggestedName) > MAX_SUGGESTED_NAME_BYTES
  ) {
    return false;
  }
  if (typeof value["mimeType"] !== "string" || hasCrlfOrNul(value["mimeType"])) {
    return false;
  }
  if (hasOwn(value, "sizeBytes") && !isSafeJsUint(value["sizeBytes"])) {
    return false;
  }
  const userAgent = value["userAgent"];
  const cookies = value["cookies"];
  if (
    typeof userAgent !== "string" ||
    hasCrlfOrNul(userAgent) ||
    utf8ByteLength(userAgent) > MAX_HEADER_VALUE_BYTES ||
    typeof cookies !== "string" ||
    hasCrlfOrNul(cookies) ||
    utf8ByteLength(cookies) > MAX_COOKIES_BYTES
  ) {
    return false;
  }
  const headers = value["headers"];
  if (!isSafePlainObject(headers)) {
    return false;
  }
  const headerEntries = Object.entries(headers);
  if (headerEntries.length > MAX_HEADER_COUNT) {
    return false;
  }
  for (const [name, val] of headerEntries) {
    if (
      name.length === 0 ||
      hasCrlfOrNul(name) ||
      utf8ByteLength(name) > MAX_HEADER_NAME_BYTES ||
      typeof val !== "string" ||
      hasCrlfOrNul(val) ||
      utf8ByteLength(val) > MAX_HEADER_VALUE_BYTES
    ) {
      return false;
    }
  }
  return (
    typeof value["incognito"] === "boolean" &&
    isHandoffSource(value["source"]) &&
    typeof value["autoStart"] === "boolean"
  );
}

function isValidPayloadForType(type: string, payload: Record<string, unknown>): boolean {
  switch (type) {
    case "error":
      return isValidApiError(payload);
    case "download.handoff":
      return isValidDownloadHandoff(payload);
    case "download.batch":
      return (
        hasExactKeyShape(payload, ["items"]) &&
        Array.isArray(payload["items"]) &&
        payload["items"].length > 0 &&
        payload["items"].length <= MAX_BATCH_LINKS &&
        payload["items"].every(isValidDownloadHandoff)
      );
    case "hello":
      return (
        hasExactKeyShape(payload, [
          "clientKind",
          "clientVersion",
          "minSupportedV",
          "maxSupportedV",
          "capabilities",
        ]) &&
        typeof payload["clientKind"] === "string" &&
        !hasAsciiControlChar(payload["clientKind"]) &&
        typeof payload["clientVersion"] === "string" &&
        !hasAsciiControlChar(payload["clientVersion"]) &&
        isSafeJsUint(payload["minSupportedV"]) &&
        isSafeJsUint(payload["maxSupportedV"]) &&
        isCtlFreeStringArray(payload["capabilities"])
      );
    case "hello.ack":
      return (
        hasExactKeyShape(
          payload,
          ["negotiatedVersion", "coreVersion", "capabilities", "captureRules"],
          ["language"],
        ) &&
        isSafeJsUint(payload["negotiatedVersion"]) &&
        typeof payload["coreVersion"] === "string" &&
        isCtlFreeStringArray(payload["capabilities"]) &&
        isValidCaptureRules(payload["captureRules"]) &&
        (!hasOwn(payload, "language") || isUiLanguage(payload["language"]))
      );
    case "download.handoffAck":
      return (
        hasExactKeyShape(payload, [
          "downloadId",
          "accepted",
          "duplicateFound",
          "fallbackToBrowser",
          "fallbackReason",
        ]) &&
        typeof payload["downloadId"] === "string" &&
        !hasAsciiControlChar(payload["downloadId"]) &&
        typeof payload["accepted"] === "boolean" &&
        typeof payload["duplicateFound"] === "boolean" &&
        typeof payload["fallbackToBrowser"] === "boolean" &&
        typeof payload["fallbackReason"] === "string" &&
        !hasAsciiControlChar(payload["fallbackReason"])
      );
    case "settings.changed":
      return (
        hasExactKeyShape(payload, ["captureRules"], ["language"]) &&
        isValidCaptureRules(payload["captureRules"]) &&
        (!hasOwn(payload, "language") || isUiLanguage(payload["language"]))
      );
    case "bringToFront":
      return (
        hasExactKeyShape(payload, [], ["openUrl"]) &&
        (!hasOwn(payload, "openUrl") ||
          (typeof payload["openUrl"] === "string" && isAllowedTransferUrl(payload["openUrl"])))
      );
    case "linkRefresh.begin":
      return (
        hasExactKeyShape(
          payload,
          ["downloadId", "referrerUrl", "expectedName", "expectedMime"],
          ["expectedSizeBytes"],
        ) &&
        isNonNilUuid(payload["downloadId"]) &&
        isEmptyOrTransferUrl(payload["referrerUrl"]) &&
        typeof payload["expectedName"] === "string" &&
        !payload["expectedName"].includes("\0") &&
        utf8ByteLength(payload["expectedName"]) <= MAX_SUGGESTED_NAME_BYTES &&
        typeof payload["expectedMime"] === "string" &&
        !hasCrlfOrNul(payload["expectedMime"]) &&
        (!hasOwn(payload, "expectedSizeBytes") || isSafeJsUint(payload["expectedSizeBytes"]))
      );
    case "linkRefresh.candidate":
      return (
        hasExactKeyShape(payload, ["downloadId", "candidate"]) &&
        isNonNilUuid(payload["downloadId"]) &&
        isValidDownloadHandoff(payload["candidate"])
      );
    case "diagnostics.dumpReq":
      return hasExactKeyShape(payload, ["maxEntries"]) && isSafeJsUint(payload["maxEntries"]);
    case "diagnostics.dumpResp":
      return (
        hasExactKeyShape(payload, ["extensionLogsJsonl"]) &&
        typeof payload["extensionLogsJsonl"] === "string" &&
        !payload["extensionLogsJsonl"].includes("\0")
      );
    case "health.checkReq":
      return hasExactKeyShape(payload, []);
    case "health.checkResp":
      return (
        hasExactKeyShape(payload, ["coreOk", "dbOk", "pipeOk", "freeDiskBytes"]) &&
        typeof payload["coreOk"] === "boolean" &&
        typeof payload["dbOk"] === "boolean" &&
        typeof payload["pipeOk"] === "boolean" &&
        isSafeJsUint(payload["freeDiskBytes"])
      );
    case "ping":
      return hasExactKeyShape(payload, ["sentAtMs"]) && isSafeJsInt(payload["sentAtMs"]);
    case "pong":
      return hasExactKeyShape(payload, ["echoSentAtMs"]) && isSafeJsInt(payload["echoSentAtMs"]);
    default:
      return true;
  }
}

/** Strictly validates a Channel A `Envelope` frame and its typed payload (`C4-034`, `C4-035`). */
export function isValidEnvelope(value: unknown): value is Envelope {
  if (
    !isSafePlainObject(value) ||
    !hasExactKeyShape(value, ["v", "id", "replyTo", "traceId", "timestampMs", "type", "payload"])
  ) {
    return false;
  }
  const version = value["v"];
  if (!isSafeJsUint(version) || version < MIN_SUPPORTED_PROTOCOL_VERSION) {
    return false;
  }
  const id = value["id"];
  const replyTo = value["replyTo"];
  if (
    typeof id !== "string" ||
    id.length === 0 ||
    hasAsciiControlChar(id) ||
    utf8ByteLength(id) > MAX_ENVELOPE_ID_BYTES ||
    typeof replyTo !== "string" ||
    hasAsciiControlChar(replyTo) ||
    utf8ByteLength(replyTo) > MAX_ENVELOPE_ID_BYTES
  ) {
    return false;
  }
  if (!isNonNilUuid(value["traceId"]) || !isSafeJsInt(value["timestampMs"])) {
    return false;
  }
  const msgType = value["type"];
  const payload = value["payload"];
  if (!isProtocolMessageType(msgType) || !isSafePlainObject(payload)) {
    return false;
  }
  return isValidPayloadForType(msgType, payload);
}
