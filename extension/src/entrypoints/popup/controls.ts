/**
 * Popup Trusted-Event Controls & Compact Runtime Reply Parsers (`C4-048`).
 */

import type {
  CaptureRules,
  DownloadHandoffAck,
  MediaDownloadAck,
  MediaInspectResp,
  UiLanguage,
} from "@vortex/protocol";
import { ReversedLabelRadixTrie } from "../../lib/capture-engine";
import { isHostExcludedByRules } from "../../lib/format-utils";
import { formatLocalizedError, getMessages, type ExtensionLocale } from "../../lib/i18n";
import type { PendingLinkRefreshEntry } from "../../lib/link-refresh-state";
import type { DetectedMediaItem } from "../../lib/media-detector";
import { requestRequiredHostPermissions } from "../../lib/permissions";
import {
  hasStrs,
  isCaptureRulesShape,
  isDownloadHandoffAck,
  isMediaDownloadAckLike,
  isMediaInspectRespLike,
  isRecord,
} from "../../lib/runtime-guards";

export interface PopupStatusReply {
  readonly connected: boolean;
  readonly rules: CaptureRules;
  readonly language?: UiLanguage;
  readonly pendingRefreshes?: readonly PendingLinkRefreshEntry[];
  readonly hostPermissionsGranted?: boolean;
}

interface PopupOkReply {
  readonly ok: boolean;
  readonly error?: string;
}

interface PopupGrabLinksReply {
  readonly ok: boolean;
  readonly sent: number;
  readonly truncatedByCount?: boolean;
  readonly truncatedBySize?: boolean;
  readonly error?: string;
}

interface PopupQuickReply {
  readonly ok: boolean;
  readonly ack?: DownloadHandoffAck;
  readonly error?: string;
}

interface PopupMediaInspectReply {
  readonly ok: boolean;
  readonly result?: MediaInspectResp;
  readonly error?: string;
}

interface PopupMediaDownloadReply {
  readonly ok: boolean;
  readonly ack?: MediaDownloadAck;
  readonly error?: string;
}

interface PopupControlBindings {
  readonly hostPermCardEl: HTMLElement | null;
  readonly grantPermBtn: HTMLButtonElement | null;
  readonly langToggleBtn: HTMLButtonElement | null;
  readonly toggleEl: HTMLInputElement | null;
  readonly toggleSiteBtn: HTMLButtonElement | null;
  readonly grabLinksBtn: HTMLButtonElement | null;
  readonly formEl: HTMLFormElement | null;
  readonly urlInputEl: HTMLInputElement | null;
  readonly optionsBtnEl: HTMLElement | null;
  readonly isHydrated: () => boolean;
  readonly getLocale: () => ExtensionLocale;
  readonly getRules: () => CaptureRules;
  readonly setRules: (rules: CaptureRules) => void;
  readonly getActiveTabHost: () => string | null;
  readonly getActiveTabId: () => number | null;
  readonly applyLocale: (locale: ExtensionLocale) => void;
  readonly renderSiteToggle: () => void;
  readonly setFeedback: (text: string) => void;
  readonly sendMessage: <T>(
    payload: unknown,
    parse: (raw: unknown) => T | undefined,
  ) => Promise<T | undefined>;
}

const isPendingRefreshEntry = (v: unknown): v is PendingLinkRefreshEntry =>
  isRecord(v) &&
  hasStrs(v, "downloadId", "referrerUrl", "expectedName", "expectedMime") &&
  typeof v["createdAtMs"] === "number" &&
  typeof v["expiresAtMs"] === "number";

const isDetectedMediaItem = (v: unknown): v is DetectedMediaItem =>
  isRecord(v) &&
  typeof v["tabId"] === "number" &&
  hasStrs(v, "id", "pageUrl", "mediaUrl", "title", "mimeType", "kind") &&
  typeof v["isPlaylist"] === "boolean" &&
  typeof v["detectedAtMs"] === "number";

export function parsePendingRefreshList(raw: unknown): readonly PendingLinkRefreshEntry[] {
  return Array.isArray(raw) ? raw.filter(isPendingRefreshEntry) : [];
}

export function parsePopupStatusReply(raw: unknown): PopupStatusReply | undefined {
  if (
    !isRecord(raw) ||
    typeof raw["connected"] !== "boolean" ||
    !isCaptureRulesShape(raw["rules"])
  ) {
    return undefined;
  }
  const lang = raw["language"] === "en" || raw["language"] === "ar" ? raw["language"] : undefined;
  return {
    connected: raw["connected"],
    rules: raw["rules"],
    ...(lang !== undefined ? { language: lang } : {}),
    ...(Array.isArray(raw["pendingRefreshes"])
      ? { pendingRefreshes: parsePendingRefreshList(raw["pendingRefreshes"]) }
      : {}),
    ...(typeof raw["hostPermissionsGranted"] === "boolean"
      ? { hostPermissionsGranted: raw["hostPermissionsGranted"] }
      : {}),
  };
}

function parsePopupOkReply(raw: unknown): PopupOkReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return { ok: raw["ok"], ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}) };
}

export function parseTabMediaItems(raw: unknown): readonly DetectedMediaItem[] | undefined {
  return isRecord(raw) && Array.isArray(raw["items"])
    ? raw["items"].filter(isDetectedMediaItem)
    : undefined;
}

function parseGrabLinksReply(raw: unknown): PopupGrabLinksReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean" || typeof raw["sent"] !== "number") {
    return undefined;
  }
  return {
    ok: raw["ok"],
    sent: raw["sent"],
    ...(typeof raw["truncatedByCount"] === "boolean"
      ? { truncatedByCount: raw["truncatedByCount"] }
      : {}),
    ...(typeof raw["truncatedBySize"] === "boolean"
      ? { truncatedBySize: raw["truncatedBySize"] }
      : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

function parseQuickReply(raw: unknown): PopupQuickReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(isDownloadHandoffAck(raw["ack"]) ? { ack: raw["ack"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

export function parseMediaInspectReply(raw: unknown): PopupMediaInspectReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(isMediaInspectRespLike(raw["result"]) ? { result: raw["result"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

export function parseMediaDownloadReply(raw: unknown): PopupMediaDownloadReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(isMediaDownloadAckLike(raw["ack"]) ? { ack: raw["ack"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

export function bindPopupControls(b: PopupControlBindings): void {
  b.grantPermBtn?.addEventListener("click", (ev) => {
    if (!ev.isTrusted) return;
    void requestRequiredHostPermissions(undefined, async () => {
      await b.sendMessage({ kind: "vortex.permissionsUpdated" }, parsePopupOkReply);
    }).then((granted) => {
      if (!granted) return;
      if (b.hostPermCardEl !== null) b.hostPermCardEl.hidden = true;
      b.setFeedback(getMessages(b.getLocale()).hostPermGrantedFeedback);
    });
  });

  b.langToggleBtn?.addEventListener("click", (ev) => {
    if (!ev.isTrusted || !b.isHydrated()) return;
    const prev = b.getLocale();
    const next: ExtensionLocale = prev === "en" ? "ar" : "en";
    b.applyLocale(next);
    void b
      .sendMessage({ kind: "vortex.setLanguage", language: next }, parsePopupOkReply)
      .then((res) => {
        if (res?.ok !== true) b.applyLocale(prev);
      });
  });

  b.toggleEl?.addEventListener("change", (ev) => {
    if (!ev.isTrusted || !b.isHydrated() || b.toggleEl === null) return;
    const prev = b.getRules();
    const next: CaptureRules = { ...prev, enabled: b.toggleEl.checked };
    b.setRules(next);
    void b
      .sendMessage({ kind: "vortex.updateRules", rules: next }, parsePopupOkReply)
      .then((res) => {
        if (res?.ok !== true && b.toggleEl !== null) {
          b.setRules(prev);
          b.toggleEl.checked = prev.enabled;
        }
      });
  });

  b.toggleSiteBtn?.addEventListener("click", (ev) => {
    const host = b.getActiveTabHost();
    if (!ev.isTrusted || !b.isHydrated() || host === null) return;
    const msg = getMessages(b.getLocale());
    const prev = b.getRules();
    const excluded = isHostExcludedByRules(host, prev);
    const nextExcluded = excluded
      ? prev.excludedHosts.filter((p) => !new ReversedLabelRadixTrie([p]).isExcluded(host))
      : [...prev.excludedHosts, host];
    const next: CaptureRules = { ...prev, excludedHosts: nextExcluded };
    b.setRules(next);
    b.renderSiteToggle();
    void b
      .sendMessage({ kind: "vortex.updateRules", rules: next }, parsePopupOkReply)
      .then((res) => {
        if (res?.ok !== true) {
          b.setRules(prev);
          b.renderSiteToggle();
          if (res?.error !== undefined) {
            b.setFeedback(formatLocalizedError(res.error, b.getLocale()));
          }
          return;
        }
        b.setFeedback(excluded ? msg.siteReenabledFeedback(host) : msg.siteExcludedFeedback(host));
      });
  });

  bindGrabAndQuickFormControls(b);
}

function bindGrabAndQuickFormControls(b: PopupControlBindings): void {
  b.grabLinksBtn?.addEventListener("click", (ev) => {
    const tabId = b.getActiveTabId();
    if (!ev.isTrusted || !b.isHydrated() || tabId === null || b.grabLinksBtn === null) return;
    const msg = getMessages(b.getLocale());
    b.grabLinksBtn.disabled = true;
    b.setFeedback(msg.grabScanning);
    void b
      .sendMessage({ kind: "vortex.grabTabLinks", tabId, scope: "page" }, parseGrabLinksReply)
      .then((r) => {
        if (r === undefined) return;
        if (!r.ok) {
          b.setFeedback(formatLocalizedError(r.error, b.getLocale()));
          return;
        }
        const base = r.sent > 0 ? msg.grabSentFeedback(r.sent) : msg.grabEmptyFeedback;
        const suffix =
          r.truncatedByCount === true || r.truncatedBySize === true
            ? ` ${msg.grabTruncatedNote}`
            : "";
        b.setFeedback(`${base}${suffix}`);
      })
      .finally(() => {
        if (b.grabLinksBtn !== null) b.grabLinksBtn.disabled = false;
      });
  });

  b.formEl?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (!ev.isTrusted) return;
    const msg = getMessages(b.getLocale());
    const rawUrl = b.urlInputEl?.value.trim() ?? "";
    if (rawUrl.length === 0) return;
    b.setFeedback(msg.quickSending);
    void b.sendMessage({ kind: "vortex.quickDownload", url: rawUrl }, parseQuickReply).then((r) => {
      if (r === undefined) return;
      if (r.ok) {
        b.setFeedback(msg.quickSentOk);
        if (b.urlInputEl !== null) b.urlInputEl.value = "";
        return;
      }
      const reason = r.ack?.fallbackReason ? r.ack.fallbackReason : r.error;
      b.setFeedback(msg.quickSendFailed(formatLocalizedError(reason, b.getLocale())));
    });
  });

  b.optionsBtnEl?.addEventListener("click", (ev) => {
    if (ev.isTrusted) void chrome.runtime.openOptionsPage().catch(() => undefined);
  });
}
