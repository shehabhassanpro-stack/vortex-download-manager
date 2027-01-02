import type { CaptureRules, MediaInspectResp } from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../../lib/capture-engine";
import { getElementByTag } from "../../lib/dom-guards";
import { isHostExcludedByRules } from "../../lib/format-utils";
import {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  formatLocalizedError,
  getMessages,
  normalizeLocale,
  type ExtensionLocale,
} from "../../lib/i18n";
import { renderLinkRefreshBanner } from "../../lib/link-refresh-banner";
import type { PendingLinkRefreshEntry } from "../../lib/link-refresh-state";
import type { DetectedMediaItem } from "../../lib/media-detector";
import { isRecord } from "../../lib/runtime-guards";
import {
  bindPopupControls,
  parseMediaDownloadReply,
  parseMediaInspectReply,
  parsePendingRefreshList,
  parsePopupStatusReply,
  parseTabMediaItems,
  type PopupStatusReply,
} from "./controls";
import {
  patchMediaRowBusyState,
  renderMediaList,
  type PopupMediaRenderContext,
} from "./media-list";

let currentRules: CaptureRules = DEFAULT_CAPTURE_RULES;
let currentLocale: ExtensionLocale = DEFAULT_LOCALE;
let currentConnected = false;
let isHydrated = false;
let activeTabHost: string | null = null;
let activeTabId: number | null = null;
let detectedMedia: readonly DetectedMediaItem[] = [];
let pendingRefreshes: readonly PendingLinkRefreshEntry[] = [];
const inspectedByItemId = new Map<string, MediaInspectResp>();
const busyItemIds = new Set<string>();

const badgeEl = document.getElementById("status-badge");
const statusTextEl = document.getElementById("status-text");
const langToggleBtn = getElementByTag(document, "lang-toggle", "button");
const hostPermCardEl = document.getElementById("host-perm-card");
const grantPermBtn = getElementByTag(document, "grant-perm-btn", "button");
const refreshCardEl = document.getElementById("refresh-card");
const refreshListEl = document.getElementById("refresh-list");
const toggleEl = getElementByTag(document, "capture-toggle", "input");
const mediaCardEl = document.getElementById("media-card");
const mediaCountPillEl = document.getElementById("media-count-pill");
const mediaListEl = document.getElementById("media-list");
const siteCardEl = document.getElementById("site-card");
const currentHostEl = document.getElementById("current-host");
const toggleSiteBtn = getElementByTag(document, "toggle-site-btn", "button");
const grabLinksBtn = getElementByTag(document, "grab-links-btn", "button");
const formEl = getElementByTag(document, "quick-form", "form");
const urlInputEl = getElementByTag(document, "quick-url", "input");
const feedbackEl = document.getElementById("feedback-msg");
const optionsBtnEl = document.getElementById("open-options");

const setFeedback = (text: string): void => {
  if (feedbackEl !== null) feedbackEl.textContent = text;
};

async function safeSendMessage<T>(
  payload: unknown,
  parse: (raw: unknown) => T | undefined,
): Promise<T | undefined> {
  try {
    const raw: unknown = await chrome.runtime.sendMessage(payload);
    return parse(raw);
  } catch (err: unknown) {
    setFeedback(
      formatLocalizedError(err instanceof Error ? err.message : String(err), currentLocale),
    );
    return undefined;
  }
}

function setHydrationControlsEnabled(ready: boolean): void {
  isHydrated = ready;
  for (const el of [toggleEl, toggleSiteBtn, grabLinksBtn, langToggleBtn]) {
    if (el !== null) el.disabled = !ready;
  }
}

const mediaRenderCtx: PopupMediaRenderContext = {
  mediaCardEl,
  mediaCountPillEl,
  mediaListEl,
  getLocale: () => currentLocale,
  getDetectedMedia: () => detectedMedia,
  inspectedByItemId,
  busyItemIds,
  onInspectItem: (item) => void inspectMediaItem(item),
  onDownloadItem: (item, inspected, formatId, subtitleLangs) =>
    void downloadMediaItem(item, inspected, formatId, subtitleLangs),
};

function renderConnectionBadge(): void {
  const msg = getMessages(currentLocale);
  if (badgeEl !== null) badgeEl.dataset["connected"] = currentConnected ? "true" : "false";
  if (statusTextEl !== null) {
    statusTextEl.textContent = currentConnected ? msg.statusConnected : msg.statusFallback;
  }
}

function renderSiteToggle(): void {
  if (siteCardEl === null || currentHostEl === null || toggleSiteBtn === null) return;
  if (activeTabHost === null) {
    siteCardEl.hidden = true;
    return;
  }
  const msg = getMessages(currentLocale);
  siteCardEl.hidden = false;
  currentHostEl.textContent = activeTabHost;
  const excluded = isHostExcludedByRules(activeTabHost, currentRules);
  toggleSiteBtn.dataset["excluded"] = excluded ? "true" : "false";
  toggleSiteBtn.textContent = excluded ? msg.reenableSiteBtn : msg.excludeSiteBtn;
}

function renderRefreshBanner(focusRestoreIdx?: number): void {
  renderLinkRefreshBanner(
    document,
    refreshCardEl,
    refreshListEl,
    pendingRefreshes,
    getMessages(currentLocale),
    (downloadId) => {
      const idx = pendingRefreshes.findIndex((e) => e.downloadId === downloadId);
      void safeSendMessage({ kind: "vortex.cancelLinkRefresh", downloadId }, (raw) =>
        isRecord(raw) ? parsePendingRefreshList(raw["entries"]) : [],
      ).then((entries) => {
        pendingRefreshes = entries ?? [];
        renderRefreshBanner(idx >= 0 ? idx : 0);
      });
    },
    focusRestoreIdx,
  );
}

function applyLocale(locale: ExtensionLocale): void {
  currentLocale = locale;
  applyDocumentLocale(document, locale);
  renderConnectionBadge();
  renderRefreshBanner();
  renderSiteToggle();
  renderMediaList(mediaRenderCtx, true);
}

async function inspectMediaItem(item: DetectedMediaItem): Promise<void> {
  if (activeTabId === null) return;
  busyItemIds.add(item.id);
  if (!patchMediaRowBusyState(mediaRenderCtx, item.id)) renderMediaList(mediaRenderCtx, true);
  try {
    const resp = await safeSendMessage(
      {
        kind: "vortex.mediaInspect",
        tabId: activeTabId,
        itemId: item.id,
        mediaUrl: item.mediaUrl,
        pageUrl: item.pageUrl,
        mediaKind: item.kind,
        isPlaylist: item.isPlaylist,
      },
      parseMediaInspectReply,
    );
    if (resp?.ok === true && resp.result !== undefined) {
      inspectedByItemId.set(item.id, resp.result);
      setFeedback("");
    } else if (resp !== undefined) {
      setFeedback(formatLocalizedError(resp.error, currentLocale));
    }
  } finally {
    busyItemIds.delete(item.id);
    renderMediaList(mediaRenderCtx, true);
  }
}

async function downloadMediaItem(
  item: DetectedMediaItem,
  inspected: MediaInspectResp,
  formatId: string,
  subtitleLangs: readonly string[],
): Promise<void> {
  if (activeTabId === null) return;
  const msg = getMessages(currentLocale);
  busyItemIds.add(item.id);
  patchMediaRowBusyState(mediaRenderCtx, item.id);
  try {
    const resp = await safeSendMessage(
      {
        kind: "vortex.mediaDownload",
        tabId: activeTabId,
        itemId: item.id,
        mediaUrl: item.mediaUrl,
        pageUrl: item.pageUrl,
        mediaKind: inspected.resolvedKind,
        title: inspected.title,
        formatId,
        subtitleLangs,
        isPlaylist: inspected.isPlaylist,
      },
      parseMediaDownloadReply,
    );
    if (resp !== undefined) {
      setFeedback(
        resp.ok && resp.ack !== undefined
          ? msg.mediaQueued(resp.ack.title, resp.ack.formatId)
          : formatLocalizedError(resp.error, currentLocale),
      );
    }
  } finally {
    busyItemIds.delete(item.id);
    patchMediaRowBusyState(mediaRenderCtx, item.id);
  }
}

function renderStatus(status: PopupStatusReply): void {
  currentRules = status.rules;
  currentConnected = status.connected;
  if (status.pendingRefreshes !== undefined) pendingRefreshes = status.pendingRefreshes;
  if (status.language !== undefined) currentLocale = normalizeLocale(status.language);
  if (toggleEl !== null) toggleEl.checked = status.rules.enabled;
  if (hostPermCardEl !== null) hostPermCardEl.hidden = status.hostPermissionsGranted !== false;
  setHydrationControlsEnabled(true);
  applyLocale(currentLocale);
}

async function hydratePopupState(): Promise<void> {
  const statusResp = await safeSendMessage({ kind: "vortex.getStatus" }, parsePopupStatusReply);
  renderStatus(
    statusResp ?? { connected: false, rules: DEFAULT_CAPTURE_RULES, language: DEFAULT_LOCALE },
  );
  if (typeof chrome.tabs?.query !== "function") return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined && tab.id >= 0) {
      activeTabId = tab.id;
      const items = await safeSendMessage(
        { kind: "vortex.getTabMedia", tabId: tab.id },
        parseTabMediaItems,
      );
      if (items !== undefined) {
        detectedMedia = items;
        renderMediaList(mediaRenderCtx, true);
      }
    }
    if (tab?.url !== undefined) {
      const parsed = new URL(tab.url);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        activeTabHost = parsed.hostname.toLowerCase();
        renderSiteToggle();
      }
    }
  } catch {
    // Non-HTTP browser tab
  }
}

setHydrationControlsEnabled(false);
applyLocale(DEFAULT_LOCALE);
void hydratePopupState();

bindPopupControls({
  hostPermCardEl,
  grantPermBtn,
  langToggleBtn,
  toggleEl,
  toggleSiteBtn,
  grabLinksBtn,
  formEl,
  urlInputEl,
  optionsBtnEl,
  isHydrated: () => isHydrated,
  getLocale: () => currentLocale,
  getRules: () => currentRules,
  setRules: (rules) => {
    currentRules = rules;
  },
  getActiveTabHost: () => activeTabHost,
  getActiveTabId: () => activeTabId,
  applyLocale,
  renderSiteToggle,
  setFeedback,
  sendMessage: safeSendMessage,
});
