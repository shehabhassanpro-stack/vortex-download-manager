import type {
  CaptureRules,
  DownloadHandoffAck,
  MediaDownloadAck,
  MediaInspectResp,
  MediaKind,
  UiLanguage,
} from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES, ReversedLabelRadixTrie } from "../../lib/capture-engine";
import {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  formatLocalizedError,
  getMessages,
  normalizeLocale,
  type ExtensionLocale,
  type ExtensionMessages,
} from "../../lib/i18n";
import { renderLinkRefreshBanner } from "../../lib/link-refresh-banner";
import type { PendingLinkRefreshEntry } from "../../lib/link-refresh-state";
import type { DetectedMediaItem } from "../../lib/media-detector";
import { requestRequiredHostPermissions } from "../../lib/permissions";
import { formatOptionSize, formatVideoDuration } from "../../lib/video-pill/pill-format";

interface StatusReply {
  readonly connected: boolean;
  readonly rules: CaptureRules;
  readonly language?: UiLanguage;
  readonly pendingRefreshes?: readonly PendingLinkRefreshEntry[];
  readonly hostPermissionsGranted?: boolean;
}
interface RefreshListReply {
  readonly ok: boolean;
  readonly entries: readonly PendingLinkRefreshEntry[];
}
interface GrabLinksReply {
  readonly ok: boolean;
  readonly sent: number;
  readonly truncatedByCount?: boolean;
  readonly truncatedBySize?: boolean;
  readonly error?: string;
}
interface TabMediaReply {
  readonly items: readonly DetectedMediaItem[];
  readonly language?: UiLanguage;
}
interface QuickReply {
  readonly ok: boolean;
  readonly ack?: DownloadHandoffAck;
  readonly error?: string;
}
interface MediaInspectReply {
  readonly ok: boolean;
  readonly result?: MediaInspectResp;
  readonly error?: string;
}
interface MediaDownloadReply {
  readonly ok: boolean;
  readonly ack?: MediaDownloadAck;
  readonly error?: string;
}

const byId = <T extends HTMLElement = HTMLElement>(id: string): T | null =>
  document.getElementById(id) as T | null;

function mkEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (cls !== undefined) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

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

const badgeEl = byId("status-badge");
const statusTextEl = byId("status-text");
const langToggleBtn = byId<HTMLButtonElement>("lang-toggle");
const hostPermCardEl = byId("host-perm-card");
const grantPermBtn = byId<HTMLButtonElement>("grant-perm-btn");
const refreshCardEl = byId("refresh-card");
const refreshListEl = byId("refresh-list");
const toggleEl = byId<HTMLInputElement>("capture-toggle");
const mediaCardEl = byId("media-card");
const mediaCountPillEl = byId("media-count-pill");
const mediaListEl = byId("media-list");
const siteCardEl = byId("site-card");
const currentHostEl = byId("current-host");
const toggleSiteBtn = byId<HTMLButtonElement>("toggle-site-btn");
const grabLinksBtn = byId<HTMLButtonElement>("grab-links-btn");
const formEl = byId<HTMLFormElement>("quick-form");
const urlInputEl = byId<HTMLInputElement>("quick-url");
const feedbackEl = byId("feedback-msg");
const optionsBtnEl = byId("open-options");

const setFeedback = (text: string): void => {
  if (feedbackEl !== null) feedbackEl.textContent = text;
};

async function safeSendMessage<T>(payload: unknown): Promise<T | undefined> {
  try {
    return (await chrome.runtime.sendMessage(payload)) as T | undefined;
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

function isHostExcluded(host: string, rules: CaptureRules): boolean {
  return new ReversedLabelRadixTrie(rules.excludedHosts).isExcluded(host);
}

function kindLabel(kind: MediaKind, msg: ExtensionMessages): string {
  const labels: Record<MediaKind, string> = {
    hls: msg.mediaKindHls,
    dash: msg.mediaKindDash,
    youtube: msg.mediaKindYoutube,
    playlist: msg.mediaKindPlaylist,
    direct: msg.mediaKindDirect,
  };
  return labels[kind];
}

function applyLocale(locale: ExtensionLocale): void {
  currentLocale = locale;
  applyDocumentLocale(document, locale);
  renderConnectionBadge();
  renderRefreshBanner();
  renderSiteToggle();
  renderMediaList(true);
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
      void safeSendMessage<RefreshListReply>({ kind: "vortex.cancelLinkRefresh", downloadId }).then(
        (r) => {
          pendingRefreshes = Array.isArray(r?.entries) ? r.entries : [];
          renderRefreshBanner(idx >= 0 ? idx : 0);
        },
      );
    },
    focusRestoreIdx,
  );
}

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
  const excluded = isHostExcluded(activeTabHost, currentRules);
  toggleSiteBtn.dataset["excluded"] = excluded ? "true" : "false";
  toggleSiteBtn.textContent = excluded ? msg.reenableSiteBtn : msg.excludeSiteBtn;
}

function buildMediaRow(item: DetectedMediaItem, msg: ExtensionMessages): HTMLDivElement {
  const inspected = inspectedByItemId.get(item.id);
  const isBusy = busyItemIds.has(item.id);
  const row = mkEl("div", "media-item");
  row.dataset["itemId"] = item.id;
  row.dataset["inspected"] = inspected !== undefined ? "true" : "false";

  const top = mkEl("div", "media-item-top");
  const titleEl = mkEl("bdi", "media-item-title");
  titleEl.dir = "auto";
  const dur = formatVideoDuration(inspected?.durationSecs);
  const baseTitle = inspected?.title ?? item.title;
  titleEl.textContent = dur.length > 0 ? `${baseTitle} (${dur})` : baseTitle;
  titleEl.title = item.mediaUrl;
  top.append(mkEl("span", "media-kind-pill", kindLabel(item.kind, msg)), titleEl);

  if (inspected === undefined) {
    const inspectBtn = mkEl(
      "button",
      "btn-media-action",
      isBusy ? msg.mediaInspecting : msg.mediaInspectBtn,
    );
    inspectBtn.type = "button";
    inspectBtn.disabled = isBusy;
    inspectBtn.addEventListener("click", (ev) => {
      if (ev.isTrusted) void inspectMediaItem(item);
    });
    top.append(inspectBtn);
    row.append(top);
    return row;
  }

  row.append(top);
  if (inspected.isPlaylist && inspected.options.length === 0) {
    row.append(mkEl("p", "media-note", msg.mediaPlaylistNotice(inspected.playlistCount)));
    return row;
  }
  if (inspected.options.length === 0) {
    const controls = mkEl("div", "media-controls");
    const retryBtn = mkEl(
      "button",
      "btn-media-action",
      isBusy ? msg.mediaInspecting : msg.mediaRetryInspectBtn,
    );
    retryBtn.type = "button";
    retryBtn.disabled = isBusy;
    retryBtn.addEventListener("click", (ev) => {
      if (ev.isTrusted) void inspectMediaItem(item);
    });
    controls.append(mkEl("p", "media-note", msg.pillNoFormats), retryBtn);
    row.append(controls);
    return row;
  }

  const controls = mkEl("div", "media-controls");
  const formatSelect = mkEl("select", "media-select");
  formatSelect.setAttribute("aria-label", msg.mediaFormatSelectAria);
  for (const opt of inspected.options) {
    const approx = formatOptionSize(opt.approxSizeBytes);
    const optEl = mkEl(
      "option",
      undefined,
      `${opt.label} (${opt.container.toUpperCase()}${approx.length > 0 ? ` ${approx}` : ""})`,
    );
    optEl.value = opt.formatId;
    formatSelect.append(optEl);
  }
  controls.append(formatSelect);

  let subSelect: HTMLSelectElement | null = null;
  if (inspected.subtitles.length > 0) {
    subSelect = mkEl("select", "media-select media-select-sub");
    subSelect.setAttribute("aria-label", msg.mediaSubtitlesLabel);
    const noneOpt = mkEl(
      "option",
      undefined,
      `${msg.mediaSubtitlesLabel}: ${msg.mediaNoSubtitles}`,
    );
    noneOpt.value = "";
    subSelect.append(noneOpt);
    for (const sub of inspected.subtitles) {
      const sOpt = mkEl("option", undefined, `${sub.label} (${sub.language})`);
      sOpt.value = sub.language;
      subSelect.append(sOpt);
    }
    controls.append(subSelect);
  }

  const dlBtn = mkEl(
    "button",
    "btn-media-dl",
    isBusy ? msg.mediaDownloading : msg.mediaDownloadBtn,
  );
  dlBtn.type = "button";
  dlBtn.disabled = isBusy;
  dlBtn.addEventListener("click", (ev) => {
    if (!ev.isTrusted) return;
    const selectedSub = subSelect?.value ?? "";
    void downloadMediaItem(
      item,
      inspected,
      formatSelect.value,
      selectedSub.length > 0 ? [selectedSub] : [],
    );
  });
  controls.append(dlBtn);
  row.append(controls);
  return row;
}

function patchMediaRowBusyState(itemId: string): boolean {
  if (mediaListEl === null) return false;
  const rows = mediaListEl.querySelectorAll<HTMLElement>(".media-item");
  const msg = getMessages(currentLocale);
  const isBusy = busyItemIds.has(itemId);
  const inspected = inspectedByItemId.get(itemId);
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    if (row?.dataset["itemId"] !== itemId) continue;
    if ((row.dataset["inspected"] === "true") !== (inspected !== undefined)) return false;
    const actionBtn = row.querySelector<HTMLButtonElement>(".btn-media-action");
    if (actionBtn !== null) {
      actionBtn.disabled = isBusy;
      actionBtn.textContent = isBusy
        ? msg.mediaInspecting
        : inspected !== undefined
          ? msg.mediaRetryInspectBtn
          : msg.mediaInspectBtn;
    }
    const dlBtn = row.querySelector<HTMLButtonElement>(".btn-media-dl");
    if (dlBtn !== null) {
      dlBtn.disabled = isBusy;
      dlBtn.textContent = isBusy ? msg.mediaDownloading : msg.mediaDownloadBtn;
    }
    return true;
  }
  return false;
}

function renderMediaList(forceRebuild = false): void {
  if (mediaCardEl === null || mediaListEl === null || mediaCountPillEl === null) return;
  const msg = getMessages(currentLocale);
  if (detectedMedia.length === 0) {
    mediaCardEl.hidden = true;
    mediaListEl.replaceChildren();
    return;
  }
  mediaCardEl.hidden = false;
  mediaCountPillEl.textContent = String(detectedMedia.length);

  if (!forceRebuild) {
    const existingRows = mediaListEl.querySelectorAll<HTMLElement>(".media-item");
    if (existingRows.length === detectedMedia.length) {
      let allPatched = true;
      for (let i = 0; i < detectedMedia.length; i += 1) {
        const item = detectedMedia[i];
        if (
          item === undefined ||
          existingRows[i]?.dataset["itemId"] !== item.id ||
          !patchMediaRowBusyState(item.id)
        ) {
          allPatched = false;
          break;
        }
      }
      if (allPatched) return;
    }
  }

  const frag = document.createDocumentFragment();
  for (const item of detectedMedia) frag.append(buildMediaRow(item, msg));
  mediaListEl.replaceChildren(frag);
}

async function inspectMediaItem(item: DetectedMediaItem): Promise<void> {
  if (activeTabId === null) return;
  busyItemIds.add(item.id);
  if (!patchMediaRowBusyState(item.id)) renderMediaList(true);
  try {
    const resp = await safeSendMessage<MediaInspectReply>({
      kind: "vortex.mediaInspect",
      tabId: activeTabId,
      itemId: item.id,
      mediaUrl: item.mediaUrl,
      pageUrl: item.pageUrl,
      mediaKind: item.kind,
      isPlaylist: item.isPlaylist,
    });
    if (resp?.ok === true && resp.result !== undefined) {
      inspectedByItemId.set(item.id, resp.result);
      setFeedback("");
    } else if (resp !== undefined) {
      setFeedback(formatLocalizedError(resp.error, currentLocale));
    }
  } finally {
    busyItemIds.delete(item.id);
    renderMediaList(true);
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
  patchMediaRowBusyState(item.id);
  try {
    const resp = await safeSendMessage<MediaDownloadReply>({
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
    });
    if (resp !== undefined) {
      setFeedback(
        resp.ok && resp.ack !== undefined
          ? msg.mediaQueued(resp.ack.title, resp.ack.formatId)
          : formatLocalizedError(resp.error, currentLocale),
      );
    }
  } finally {
    busyItemIds.delete(item.id);
    patchMediaRowBusyState(item.id);
  }
}

function renderStatus(status: StatusReply): void {
  currentRules = status.rules;
  currentConnected = status.connected;
  if (Array.isArray(status.pendingRefreshes)) pendingRefreshes = status.pendingRefreshes;
  if (status.language !== undefined) currentLocale = normalizeLocale(status.language);
  if (toggleEl !== null) toggleEl.checked = status.rules.enabled;
  if (hostPermCardEl !== null) hostPermCardEl.hidden = status.hostPermissionsGranted !== false;
  setHydrationControlsEnabled(true);
  applyLocale(currentLocale);
}

setHydrationControlsEnabled(false);
applyLocale(DEFAULT_LOCALE);

void (async (): Promise<void> => {
  const statusResp = await safeSendMessage<StatusReply>({ kind: "vortex.getStatus" });
  renderStatus(
    statusResp !== undefined && "connected" in statusResp
      ? statusResp
      : { connected: false, rules: DEFAULT_CAPTURE_RULES, language: DEFAULT_LOCALE },
  );
  if (typeof chrome.tabs?.query !== "function") return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined && tab.id >= 0) {
      activeTabId = tab.id;
      const mediaResp = await safeSendMessage<TabMediaReply>({
        kind: "vortex.getTabMedia",
        tabId: tab.id,
      });
      if (mediaResp !== undefined && "items" in mediaResp) {
        detectedMedia = mediaResp.items;
        renderMediaList(true);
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
})();

grantPermBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted) return;
  void requestRequiredHostPermissions(undefined, async () => {
    await safeSendMessage({ kind: "vortex.permissionsUpdated" });
  }).then((granted) => {
    if (!granted) return;
    if (hostPermCardEl !== null) hostPermCardEl.hidden = true;
    setFeedback(getMessages(currentLocale).hostPermGrantedFeedback);
  });
});

langToggleBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted || !isHydrated) return;
  const prev = currentLocale;
  const next: ExtensionLocale = prev === "en" ? "ar" : "en";
  applyLocale(next);
  void safeSendMessage<{ readonly ok?: boolean }>({
    kind: "vortex.setLanguage",
    language: next,
  }).then((res) => {
    if (res?.ok !== true) applyLocale(prev);
  });
});

toggleEl?.addEventListener("change", (ev) => {
  if (!ev.isTrusted || !isHydrated) return;
  const prev = currentRules;
  const next: CaptureRules = { ...currentRules, enabled: toggleEl.checked };
  currentRules = next;
  void safeSendMessage<{ readonly ok?: boolean }>({
    kind: "vortex.updateRules",
    rules: next,
  }).then((res) => {
    if (res?.ok !== true) {
      currentRules = prev;
      toggleEl.checked = prev.enabled;
    }
  });
});

toggleSiteBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted || !isHydrated || activeTabHost === null) return;
  const host = activeTabHost;
  const msg = getMessages(currentLocale);
  const prev = currentRules;
  const excluded = isHostExcluded(host, currentRules);
  const nextExcluded = excluded
    ? currentRules.excludedHosts.filter((p) => !new ReversedLabelRadixTrie([p]).isExcluded(host))
    : [...currentRules.excludedHosts, host];
  const next: CaptureRules = { ...currentRules, excludedHosts: nextExcluded };
  currentRules = next;
  renderSiteToggle();
  void safeSendMessage<{ readonly ok?: boolean; readonly error?: string }>({
    kind: "vortex.updateRules",
    rules: next,
  }).then((res) => {
    if (res?.ok !== true) {
      currentRules = prev;
      renderSiteToggle();
      if (res?.error !== undefined) setFeedback(formatLocalizedError(res.error, currentLocale));
      return;
    }
    setFeedback(excluded ? msg.siteReenabledFeedback(host) : msg.siteExcludedFeedback(host));
  });
});

grabLinksBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted || !isHydrated || activeTabId === null) return;
  const msg = getMessages(currentLocale);
  grabLinksBtn.disabled = true;
  setFeedback(msg.grabScanning);
  void safeSendMessage<GrabLinksReply>({
    kind: "vortex.grabTabLinks",
    tabId: activeTabId,
    scope: "page",
  })
    .then((r) => {
      if (r === undefined) return;
      if (!r.ok) {
        setFeedback(formatLocalizedError(r.error, currentLocale));
        return;
      }
      const base = r.sent > 0 ? msg.grabSentFeedback(r.sent) : msg.grabEmptyFeedback;
      const suffix =
        r.truncatedByCount === true || r.truncatedBySize === true
          ? ` ${msg.grabTruncatedNote}`
          : "";
      setFeedback(`${base}${suffix}`);
    })
    .finally(() => {
      grabLinksBtn.disabled = false;
    });
});

formEl?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (!ev.isTrusted) return;
  const msg = getMessages(currentLocale);
  const rawUrl = urlInputEl?.value.trim() ?? "";
  if (rawUrl.length === 0) return;
  setFeedback(msg.quickSending);
  void safeSendMessage<QuickReply>({ kind: "vortex.quickDownload", url: rawUrl }).then((r) => {
    if (r === undefined) return;
    if (r.ok) {
      setFeedback(msg.quickSentOk);
      if (urlInputEl !== null) urlInputEl.value = "";
      return;
    }
    const reason = r.ack?.fallbackReason ? r.ack.fallbackReason : r.error;
    setFeedback(msg.quickSendFailed(formatLocalizedError(reason, currentLocale)));
  });
});

optionsBtnEl?.addEventListener("click", (ev) => {
  if (ev.isTrusted) void chrome.runtime.openOptionsPage().catch(() => undefined);
});
