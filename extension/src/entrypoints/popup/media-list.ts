/**
 * Popup Detected-Media List & Row Controls Renderer (`C4-048` / `C4-056`).
 *
 * Uses shared formatting helpers from `../../lib/format-utils` (zero duplication with Video Pill)
 * and strict `createElement` + `textContent` DOM creation (zero `innerHTML`).
 */

import type { MediaInspectResp } from "@vortex/protocol";
import { formatOptionSize, formatVideoDuration, mediaKindLabel } from "../../lib/format-utils";
import { getMessages, type ExtensionLocale, type ExtensionMessages } from "../../lib/i18n";
import type { DetectedMediaItem } from "../../lib/media-detector";

export interface PopupMediaRenderContext {
  readonly mediaCardEl: HTMLElement | null;
  readonly mediaCountPillEl: HTMLElement | null;
  readonly mediaListEl: HTMLElement | null;
  readonly getLocale: () => ExtensionLocale;
  readonly getDetectedMedia: () => readonly DetectedMediaItem[];
  readonly inspectedByItemId: ReadonlyMap<string, MediaInspectResp>;
  readonly busyItemIds: ReadonlySet<string>;
  readonly onInspectItem: (item: DetectedMediaItem) => void;
  readonly onDownloadItem: (
    item: DetectedMediaItem,
    inspected: MediaInspectResp,
    formatId: string,
    subtitleLangs: readonly string[],
  ) => void;
}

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

function buildInspectedMediaControls(
  item: DetectedMediaItem,
  inspected: MediaInspectResp,
  isBusy: boolean,
  msg: ExtensionMessages,
  ctx: PopupMediaRenderContext,
): HTMLElement {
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
    ctx.onDownloadItem(
      item,
      inspected,
      formatSelect.value,
      selectedSub.length > 0 ? [selectedSub] : [],
    );
  });
  controls.append(dlBtn);
  return controls;
}

function buildMediaRow(
  item: DetectedMediaItem,
  msg: ExtensionMessages,
  ctx: PopupMediaRenderContext,
): HTMLDivElement {
  const inspected = ctx.inspectedByItemId.get(item.id);
  const isBusy = ctx.busyItemIds.has(item.id);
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
  top.append(mkEl("span", "media-kind-pill", mediaKindLabel(item.kind, msg)), titleEl);

  if (inspected === undefined) {
    const inspectBtn = mkEl(
      "button",
      "btn-media-action",
      isBusy ? msg.mediaInspecting : msg.mediaInspectBtn,
    );
    inspectBtn.type = "button";
    inspectBtn.disabled = isBusy;
    inspectBtn.addEventListener("click", (ev) => {
      if (ev.isTrusted) ctx.onInspectItem(item);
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
      if (ev.isTrusted) ctx.onInspectItem(item);
    });
    controls.append(mkEl("p", "media-note", msg.pillNoFormats), retryBtn);
    row.append(controls);
    return row;
  }

  row.append(buildInspectedMediaControls(item, inspected, isBusy, msg, ctx));
  return row;
}

export function patchMediaRowBusyState(ctx: PopupMediaRenderContext, itemId: string): boolean {
  if (ctx.mediaListEl === null) return false;
  const rows = ctx.mediaListEl.querySelectorAll<HTMLElement>(".media-item");
  const msg = getMessages(ctx.getLocale());
  const isBusy = ctx.busyItemIds.has(itemId);
  const inspected = ctx.inspectedByItemId.get(itemId);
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

export function renderMediaList(ctx: PopupMediaRenderContext, forceRebuild = false): void {
  if (ctx.mediaCardEl === null || ctx.mediaListEl === null || ctx.mediaCountPillEl === null) return;
  const detectedMedia = ctx.getDetectedMedia();
  const msg = getMessages(ctx.getLocale());
  if (detectedMedia.length === 0) {
    ctx.mediaCardEl.hidden = true;
    ctx.mediaListEl.replaceChildren();
    return;
  }
  ctx.mediaCardEl.hidden = false;
  ctx.mediaCountPillEl.textContent = String(detectedMedia.length);

  if (!forceRebuild) {
    const existingRows = ctx.mediaListEl.querySelectorAll<HTMLElement>(".media-item");
    if (existingRows.length === detectedMedia.length) {
      let allPatched = true;
      for (let i = 0; i < detectedMedia.length; i += 1) {
        const item = detectedMedia[i];
        if (
          item === undefined ||
          existingRows[i]?.dataset["itemId"] !== item.id ||
          !patchMediaRowBusyState(ctx, item.id)
        ) {
          allPatched = false;
          break;
        }
      }
      if (allPatched) return;
    }
  }

  const frag = document.createDocumentFragment();
  for (const item of detectedMedia) frag.append(buildMediaRow(item, msg, ctx));
  ctx.mediaListEl.replaceChildren(frag);
}
