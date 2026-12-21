import type {
  CaptureRules,
  MediaDownloadAck,
  MediaInspectResp,
  MediaKind,
  UiLanguage,
} from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../../lib/capture-engine";
import {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  getMessages,
  normalizeLocale,
  type ExtensionLocale,
  type ExtensionMessages,
} from "../../lib/i18n";
import { renderLinkRefreshBanner } from "../../lib/link-refresh-banner";
import type { PendingLinkRefreshEntry } from "../../lib/link-refresh-state";
import type { DetectedMediaItem } from "../../lib/media-detector";

interface StatusReply {
  readonly connected: boolean;
  readonly rules: CaptureRules;
  readonly language?: UiLanguage;
  readonly pendingRefreshes?: readonly PendingLinkRefreshEntry[];
}

interface RefreshListReply {
  readonly ok: boolean;
  readonly entries: readonly PendingLinkRefreshEntry[];
}

interface GrabLinksReply {
  readonly ok: boolean;
  readonly sent: number;
  readonly error?: string;
}

interface TabMediaReply {
  readonly items: readonly DetectedMediaItem[];
  readonly language?: UiLanguage;
}

interface QuickReply {
  readonly ok: boolean;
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

let currentRules: CaptureRules = DEFAULT_CAPTURE_RULES;
let currentLocale: ExtensionLocale = DEFAULT_LOCALE;
let currentConnected = false;
let activeTabHost: string | null = null;
let activeTabId: number | null = null;
let detectedMedia: readonly DetectedMediaItem[] = [];
let pendingRefreshes: readonly PendingLinkRefreshEntry[] = [];
const inspectedByItemId = new Map<string, MediaInspectResp>();
const busyItemIds = new Set<string>();

const badgeEl = document.getElementById("status-badge");
const statusTextEl = document.getElementById("status-text");
const langToggleBtn = document.getElementById("lang-toggle") as HTMLButtonElement | null;
const refreshCardEl = document.getElementById("refresh-card");
const refreshListEl = document.getElementById("refresh-list");
const toggleEl = document.getElementById("capture-toggle") as HTMLInputElement | null;
const mediaCardEl = document.getElementById("media-card");
const mediaCountPillEl = document.getElementById("media-count-pill");
const mediaListEl = document.getElementById("media-list");
const siteCardEl = document.getElementById("site-card");
const currentHostEl = document.getElementById("current-host");
const toggleSiteBtn = document.getElementById("toggle-site-btn") as HTMLButtonElement | null;
const grabLinksBtn = document.getElementById("grab-links-btn") as HTMLButtonElement | null;
const formEl = document.getElementById("quick-form") as HTMLFormElement | null;
const urlInputEl = document.getElementById("quick-url") as HTMLInputElement | null;
const feedbackEl = document.getElementById("feedback-msg");
const optionsBtnEl = document.getElementById("open-options");

function isHostExcluded(host: string, rules: CaptureRules): boolean {
  const norm = host.toLowerCase();
  return rules.excludedHosts.some((h) => h.toLowerCase() === norm);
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

function formatApproxSize(bytes?: number): string {
  if (bytes === undefined || bytes <= 0) return "";
  const mib = bytes / (1024 * 1024);
  return mib >= 1024 ? ` ~${(mib / 1024).toFixed(1)} GB` : ` ~${Math.max(1, Math.round(mib))} MB`;
}

function formatDuration(secs?: number): string {
  if (secs === undefined || secs <= 0) return "";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = Math.floor(secs % 60);
  const pad = (n: number): string => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

function formatFriendlyError(rawError: string | undefined, msg: ExtensionMessages): string {
  if (rawError === undefined || rawError.length === 0) return msg.coreDisconnectedErr;
  if (rawError.includes("VTX-SEC-002")) return msg.mediaDrmBlocked;
  if (rawError.includes("not installed yet")) return msg.mediaToolchainMissing;
  return rawError;
}

function applyLocale(locale: ExtensionLocale): void {
  currentLocale = locale;
  applyDocumentLocale(document, locale);
  renderConnectionBadge();
  renderRefreshBanner();
  renderSiteToggle();
  renderMediaList();
}

function renderRefreshBanner(): void {
  renderLinkRefreshBanner(
    document,
    refreshCardEl,
    refreshListEl,
    pendingRefreshes,
    getMessages(currentLocale),
    (downloadId) => {
      void chrome.runtime
        .sendMessage({ kind: "vortex.cancelLinkRefresh", downloadId })
        .then((resp: unknown) => {
          const r = resp as RefreshListReply | undefined;
          pendingRefreshes = Array.isArray(r?.entries) ? r.entries : [];
          renderRefreshBanner();
        })
        .catch(() => undefined);
    },
  );
}

function renderConnectionBadge(): void {
  const msg = getMessages(currentLocale);
  if (badgeEl !== null) {
    badgeEl.dataset["connected"] = currentConnected ? "true" : "false";
  }
  if (statusTextEl !== null) {
    statusTextEl.textContent = currentConnected ? msg.statusConnected : msg.statusFallback;
  }
}

function renderSiteToggle(): void {
  if (siteCardEl === null || currentHostEl === null || toggleSiteBtn === null) {
    return;
  }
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

function renderMediaList(): void {
  if (mediaCardEl === null || mediaListEl === null || mediaCountPillEl === null) {
    return;
  }
  const msg = getMessages(currentLocale);
  if (detectedMedia.length === 0) {
    mediaCardEl.hidden = true;
    mediaListEl.replaceChildren();
    return;
  }

  mediaCardEl.hidden = false;
  mediaCountPillEl.textContent = String(detectedMedia.length);
  const frag = document.createDocumentFragment();

  for (const item of detectedMedia) {
    const inspected = inspectedByItemId.get(item.id);
    const isBusy = busyItemIds.has(item.id);

    const row = document.createElement("div");
    row.className = "media-item";

    const top = document.createElement("div");
    top.className = "media-item-top";

    const kindPill = document.createElement("span");
    kindPill.className = "media-kind-pill";
    kindPill.textContent = kindLabel(item.kind, msg);

    const titleEl = document.createElement("span");
    titleEl.className = "media-item-title";
    const dur = formatDuration(inspected?.durationSecs);
    titleEl.textContent =
      dur.length > 0
        ? `${inspected?.title ?? item.title} (${dur})`
        : (inspected?.title ?? item.title);
    titleEl.title = item.mediaUrl;

    top.append(kindPill, titleEl);

    if (inspected === undefined) {
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn-media-action";
      inspectBtn.disabled = isBusy;
      inspectBtn.textContent = isBusy ? msg.mediaInspecting : msg.mediaInspectBtn;
      inspectBtn.addEventListener("click", () => {
        void inspectMediaItem(item);
      });
      top.append(inspectBtn);
      row.append(top);
    } else {
      row.append(top);
      if (inspected.isPlaylist && inspected.options.length === 0) {
        const note = document.createElement("p");
        note.className = "media-note";
        note.textContent = msg.mediaPlaylistNotice(inspected.playlistCount);
        row.append(note);
      } else if (inspected.options.length > 0) {
        const controls = document.createElement("div");
        controls.className = "media-controls";

        const formatSelect = document.createElement("select");
        formatSelect.className = "media-select";
        for (const opt of inspected.options) {
          const optEl = document.createElement("option");
          optEl.value = opt.formatId;
          optEl.textContent = `${opt.label} (${opt.container.toUpperCase()}${formatApproxSize(opt.approxSizeBytes)})`;
          formatSelect.append(optEl);
        }
        controls.append(formatSelect);

        let subSelect: HTMLSelectElement | null = null;
        if (inspected.subtitles.length > 0) {
          subSelect = document.createElement("select");
          subSelect.className = "media-select media-select-sub";
          subSelect.setAttribute("aria-label", msg.mediaSubtitlesLabel);
          const noneOpt = document.createElement("option");
          noneOpt.value = "";
          noneOpt.textContent = `${msg.mediaSubtitlesLabel}: ${msg.mediaNoSubtitles}`;
          subSelect.append(noneOpt);
          for (const sub of inspected.subtitles) {
            const sOpt = document.createElement("option");
            sOpt.value = sub.language;
            sOpt.textContent = `${sub.label} (${sub.language})`;
            subSelect.append(sOpt);
          }
          controls.append(subSelect);
        }

        const dlBtn = document.createElement("button");
        dlBtn.type = "button";
        dlBtn.className = "btn-media-dl";
        dlBtn.disabled = isBusy;
        dlBtn.textContent = isBusy ? msg.mediaDownloading : msg.mediaDownloadBtn;
        dlBtn.addEventListener("click", () => {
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
      }
    }

    frag.append(row);
  }

  mediaListEl.replaceChildren(frag);
}

async function inspectMediaItem(item: DetectedMediaItem): Promise<void> {
  if (activeTabId === null) {
    return;
  }
  const msg = getMessages(currentLocale);
  busyItemIds.add(item.id);
  renderMediaList();
  try {
    const resp = (await chrome.runtime.sendMessage({
      kind: "vortex.mediaInspect",
      tabId: activeTabId,
      itemId: item.id,
      mediaUrl: item.mediaUrl,
      pageUrl: item.pageUrl,
      mediaKind: item.kind,
      isPlaylist: item.isPlaylist,
    })) as MediaInspectReply | undefined;
    if (resp?.ok === true && resp.result !== undefined) {
      inspectedByItemId.set(item.id, resp.result);
      if (feedbackEl !== null) {
        feedbackEl.textContent = "";
      }
    } else if (feedbackEl !== null) {
      feedbackEl.textContent = formatFriendlyError(resp?.error, msg);
    }
  } catch (err: unknown) {
    if (feedbackEl !== null) {
      feedbackEl.textContent = formatFriendlyError(
        err instanceof Error ? err.message : String(err),
        msg,
      );
    }
  } finally {
    busyItemIds.delete(item.id);
    renderMediaList();
  }
}

async function downloadMediaItem(
  item: DetectedMediaItem,
  inspected: MediaInspectResp,
  formatId: string,
  subtitleLangs: readonly string[],
): Promise<void> {
  if (activeTabId === null) {
    return;
  }
  const msg = getMessages(currentLocale);
  busyItemIds.add(item.id);
  renderMediaList();
  try {
    const resp = (await chrome.runtime.sendMessage({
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
    })) as MediaDownloadReply | undefined;
    if (feedbackEl !== null) {
      if (resp?.ok === true && resp.ack !== undefined) {
        feedbackEl.textContent = msg.mediaQueued(resp.ack.title, resp.ack.formatId);
      } else {
        feedbackEl.textContent = formatFriendlyError(resp?.error, msg);
      }
    }
  } catch (err: unknown) {
    if (feedbackEl !== null) {
      feedbackEl.textContent = formatFriendlyError(
        err instanceof Error ? err.message : String(err),
        msg,
      );
    }
  } finally {
    busyItemIds.delete(item.id);
    renderMediaList();
  }
}

function renderStatus(status: StatusReply): void {
  currentRules = status.rules;
  currentConnected = status.connected;
  if (Array.isArray(status.pendingRefreshes)) {
    pendingRefreshes = status.pendingRefreshes;
  }
  if (status.language !== undefined) {
    currentLocale = normalizeLocale(status.language);
  }
  if (toggleEl !== null) {
    toggleEl.checked = status.rules.enabled;
  }
  applyLocale(currentLocale);
}

// Initialize in clean English (LTR) default before async IPC status resolves
applyLocale(DEFAULT_LOCALE);

void chrome.runtime
  .sendMessage({ kind: "vortex.getStatus" })
  .then((resp: unknown) => {
    if (typeof resp === "object" && resp !== null && "connected" in resp) {
      renderStatus(resp as StatusReply);
    }
  })
  .catch(() => {
    renderStatus({ connected: false, rules: DEFAULT_CAPTURE_RULES, language: DEFAULT_LOCALE });
  });

if (typeof chrome.tabs !== "undefined" && typeof chrome.tabs.query === "function") {
  void chrome.tabs
    .query({ active: true, currentWindow: true })
    .then((tabs) => {
      const tab = tabs[0];
      if (tab?.id !== undefined && tab.id >= 0) {
        activeTabId = tab.id;
        void chrome.runtime
          .sendMessage({ kind: "vortex.getTabMedia", tabId: tab.id })
          .then((resp: unknown) => {
            if (typeof resp === "object" && resp !== null && "items" in resp) {
              const r = resp as TabMediaReply;
              detectedMedia = r.items;
              if (r.language !== undefined) {
                currentLocale = normalizeLocale(r.language);
              }
              applyLocale(currentLocale);
            }
          })
          .catch(() => undefined);
      }
      const urlStr = tab?.url;
      if (urlStr === undefined) return;
      try {
        const parsed = new URL(urlStr);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          activeTabHost = parsed.hostname.toLowerCase();
          renderSiteToggle();
        }
      } catch {
        // Non-HTTP browser internal tab
      }
    })
    .catch(() => undefined);
}

langToggleBtn?.addEventListener("click", () => {
  const nextLocale: ExtensionLocale = currentLocale === "en" ? "ar" : "en";
  applyLocale(nextLocale);
  void chrome.runtime.sendMessage({ kind: "vortex.setLanguage", language: nextLocale });
});

toggleEl?.addEventListener("change", () => {
  const nextRules: CaptureRules = {
    ...currentRules,
    enabled: toggleEl.checked,
  };
  currentRules = nextRules;
  void chrome.runtime.sendMessage({ kind: "vortex.updateRules", rules: nextRules });
});

toggleSiteBtn?.addEventListener("click", () => {
  if (activeTabHost === null) return;
  const msg = getMessages(currentLocale);
  const excluded = isHostExcluded(activeTabHost, currentRules);
  const nextExcluded = excluded
    ? currentRules.excludedHosts.filter((h) => h.toLowerCase() !== activeTabHost)
    : [...currentRules.excludedHosts, activeTabHost];

  const nextRules: CaptureRules = {
    ...currentRules,
    excludedHosts: nextExcluded,
  };
  currentRules = nextRules;
  renderSiteToggle();
  void chrome.runtime.sendMessage({ kind: "vortex.updateRules", rules: nextRules });
  if (feedbackEl !== null) {
    feedbackEl.textContent = excluded
      ? msg.siteReenabledFeedback(activeTabHost)
      : msg.siteExcludedFeedback(activeTabHost);
  }
});

grabLinksBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted || activeTabId === null) return;
  const msg = getMessages(currentLocale);
  grabLinksBtn.disabled = true;
  if (feedbackEl !== null) feedbackEl.textContent = msg.grabScanning;
  void chrome.runtime
    .sendMessage({ kind: "vortex.grabTabLinks", tabId: activeTabId, scope: "page" })
    .then((res: unknown) => {
      const r = res as GrabLinksReply | undefined;
      if (feedbackEl === null) return;
      if (r?.ok === true) {
        feedbackEl.textContent = r.sent > 0 ? msg.grabSentFeedback(r.sent) : msg.grabEmptyFeedback;
      } else {
        feedbackEl.textContent = formatFriendlyError(r?.error, msg);
      }
    })
    .catch((err: unknown) => {
      if (feedbackEl !== null) {
        feedbackEl.textContent = formatFriendlyError(
          err instanceof Error ? err.message : String(err),
          msg,
        );
      }
    })
    .finally(() => {
      grabLinksBtn.disabled = false;
    });
});

formEl?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const msg = getMessages(currentLocale);
  const rawUrl = urlInputEl?.value.trim() ?? "";
  if (rawUrl.length === 0) {
    return;
  }
  if (feedbackEl !== null) {
    feedbackEl.textContent = msg.quickSending;
  }
  void chrome.runtime
    .sendMessage({ kind: "vortex.quickDownload", url: rawUrl })
    .then((res: unknown) => {
      const r = res as QuickReply;
      if (feedbackEl !== null) {
        feedbackEl.textContent = r.ok
          ? msg.quickSentOk
          : msg.quickSendFailed(r.error ?? msg.coreDisconnectedErr);
      }
      if (r.ok && urlInputEl !== null) {
        urlInputEl.value = "";
      }
    });
});

optionsBtnEl?.addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
});
