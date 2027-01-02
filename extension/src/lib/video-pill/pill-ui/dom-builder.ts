/**
 * Pure DOM (`createElement` + `textContent`) Builders for Closed Shadow DOM Floating Video Pill (`C4-056`).
 *
 * Strictly zero raw HTML string injection (YouTube Trusted Types CSP safe)
 * and zero unchecked `as` casts.
 */

import type { MediaInspectResp, MediaStreamOption } from "@vortex/protocol";
import { isDisabledControl } from "../../dom-guards";
import { localeDirection, type ExtensionLocale, type ExtensionMessages } from "../../i18n";
import {
  formatFriendlyPillError,
  formatOptionSize,
  formatVideoDuration,
  guardTrustedEvent,
  mediaKindLabel,
  rankMediaOptions,
  selectDisplaySubtitles,
} from "../pill-format";
import {
  createAlertIconSvg,
  createAudioIconSvg,
  createCheckIconSvg,
  createCloseIconSvg,
  createDownloadIconSvg,
  createVideoIconSvg,
  createVortexMarkSvg,
} from "../pill-icons";
import { VIDEO_PILL_HOST_CSS, VIDEO_PILL_SHADOW_CSS } from "../pill-styles";

export interface PillShellNodes {
  readonly hostEl: HTMLDivElement;
  readonly shadow: ShadowRoot;
  readonly vpEl: HTMLDivElement;
  readonly anchorEl: HTMLDivElement;
  readonly trigBtn: HTMLButtonElement;
  readonly trigLbl: HTMLSpanElement;
  readonly popEl: HTMLDivElement;
  readonly hdrEl: HTMLDivElement;
  readonly titleEl: HTMLParagraphElement;
  readonly metaEl: HTMLDivElement;
  readonly closeBtn: HTMLButtonElement;
  readonly bodyEl: HTMLDivElement;
  readonly exclBtn: HTMLButtonElement;
}

export function mkEl<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  cls?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const el = doc.createElement(tag);
  if (cls !== undefined) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}

function mkBtn(doc: Document, cls: string, text?: string): HTMLButtonElement {
  const b = mkEl(doc, "button", cls, text);
  b.type = "button";
  return b;
}

export function isSafeHttpsUrl(raw?: string): raw is string {
  if (raw === undefined || raw.trim().length === 0) return false;
  try {
    return new URL(raw).protocol === "https:";
  } catch {
    return false;
  }
}

export function bindTrusted(el: HTMLElement, onActivate: () => void): void {
  el.addEventListener("pointerdown", (ev) => guardTrustedEvent(ev));
  el.addEventListener("click", (ev) => {
    if (!guardTrustedEvent(ev)) return;
    ev.stopPropagation();
    onActivate();
  });
  el.addEventListener("keydown", (ev: KeyboardEvent) => {
    if ((ev.key !== "Enter" && ev.key !== " ") || !guardTrustedEvent(ev)) return;
    ev.preventDefault();
    ev.stopPropagation();
    onActivate();
  });
}

export function getFocusableControls(root: HTMLElement): HTMLElement[] {
  const nodes = root.querySelectorAll<HTMLElement>("button, input");
  const out: HTMLElement[] = [];
  for (let i = 0; i < nodes.length; i += 1) {
    const el = nodes[i];
    if (el !== undefined && !el.hidden && !isDisabledControl(el) && el.tabIndex >= 0) {
      out.push(el);
    }
  }
  return out;
}

export function buildPillShell(
  doc: Document,
  popId: string,
  initialLocale: ExtensionLocale,
): PillShellNodes {
  const hostEl = mkEl(doc, "div");
  hostEl.style.cssText = VIDEO_PILL_HOST_CSS;
  const shadow = hostEl.attachShadow({ mode: "closed" });

  const styleEl = mkEl(doc, "style", undefined, VIDEO_PILL_SHADOW_CSS);
  const vpEl = mkEl(doc, "div", "vtx-viewport");
  vpEl.lang = initialLocale;
  vpEl.dir = localeDirection(initialLocale);

  const anchorEl = mkEl(doc, "div", "vtx-anchor");
  anchorEl.dataset["visible"] = "false";
  anchorEl.setAttribute("aria-hidden", "true");
  anchorEl.inert = true;

  const trigBtn = mkBtn(doc, "vtx-pill-btn");
  trigBtn.tabIndex = -1;
  trigBtn.setAttribute("aria-haspopup", "dialog");
  trigBtn.setAttribute("aria-expanded", "false");
  trigBtn.setAttribute("aria-controls", popId);

  const trigLbl = mkEl(doc, "span");
  trigBtn.append(createVortexMarkSvg(doc, 18), createDownloadIconSvg(doc, 14), trigLbl);

  const popEl = mkEl(doc, "div", "vtx-popover");
  popEl.id = popId;
  popEl.setAttribute("role", "dialog");
  popEl.setAttribute("aria-modal", "false");
  popEl.hidden = true;

  const hdrEl = mkEl(doc, "div", "vtx-popover-header");
  const hdrMeta = mkEl(doc, "div", "vtx-header-meta");
  const titleEl = mkEl(doc, "p", "vtx-title");
  const metaEl = mkEl(doc, "div", "vtx-meta-row");
  hdrMeta.append(titleEl, metaEl);

  const closeBtn = mkBtn(doc, "vtx-icon-btn");
  closeBtn.append(createCloseIconSvg(doc, 14));
  hdrEl.append(hdrMeta, closeBtn);

  const bodyEl = mkEl(doc, "div", "vtx-body");
  const footerEl = mkEl(doc, "div", "vtx-popover-footer");
  const exclBtn = mkBtn(doc, "vtx-action-btn");
  footerEl.append(exclBtn);

  popEl.append(hdrEl, bodyEl, footerEl);
  anchorEl.append(trigBtn, popEl);
  vpEl.append(anchorEl);
  shadow.append(styleEl, vpEl);

  return {
    hostEl,
    shadow,
    vpEl,
    anchorEl,
    trigBtn,
    trigLbl,
    popEl,
    hdrEl,
    titleEl,
    metaEl,
    closeBtn,
    bodyEl,
    exclBtn,
  };
}

export function buildLoadingStatusBox(doc: Document, msg: ExtensionMessages): HTMLDivElement {
  const box = mkEl(doc, "div", "vtx-status-box");
  box.setAttribute("role", "status");
  box.setAttribute("aria-live", "polite");
  const sp = mkEl(doc, "span", "vtx-spinner");
  sp.setAttribute("aria-hidden", "true");
  box.append(sp, mkEl(doc, "span", undefined, msg.pillInspecting));
  return box;
}

export function buildErrorStatusBox(
  doc: Document,
  message: string,
  msg: ExtensionMessages,
  onRetry: () => void,
): HTMLDivElement {
  const box = mkEl(doc, "div", "vtx-status-box");
  box.dataset["tone"] = "error";
  box.setAttribute("role", "alert");
  const row = mkEl(doc, "div", "vtx-error-row");
  row.append(
    createAlertIconSvg(doc, 15),
    mkEl(doc, "span", undefined, formatFriendlyPillError(message, msg)),
  );
  const retry = mkBtn(doc, "vtx-action-btn", msg.pillRetryBtn);
  retry.dataset["variant"] = "primary";
  bindTrusted(retry, onRetry);
  box.append(row, retry);
  return box;
}

export function buildAddedStatusBox(
  doc: Document,
  formatLabel: string,
  msg: ExtensionMessages,
): HTMLDivElement {
  const box = mkEl(doc, "div", "vtx-status-box");
  box.dataset["tone"] = "success";
  box.setAttribute("role", "status");
  box.setAttribute("aria-live", "polite");
  box.append(
    createCheckIconSvg(doc, 15),
    mkEl(doc, "span", undefined, `${msg.pillAddedToast} (${formatLabel})`),
  );
  return box;
}

export function buildReadyMetaNodes(
  doc: Document,
  data: MediaInspectResp,
  msg: ExtensionMessages,
): Node[] {
  const metaNodes: Node[] = [
    mkEl(doc, "span", "vtx-kind-badge", mediaKindLabel(data.resolvedKind, msg)),
  ];
  const dur = formatVideoDuration(data.durationSecs);
  if (dur.length > 0) {
    const d = mkEl(doc, "span", undefined, dur);
    d.dir = "ltr";
    metaNodes.push(d);
  }
  if (data.uploader !== undefined && data.uploader.length > 0) {
    const up = mkEl(doc, "bdi", undefined, data.uploader);
    up.dir = "auto";
    metaNodes.push(up);
  }
  if (data.isPlaylist && data.playlistCount > 0) {
    metaNodes.push(
      mkEl(doc, "span", "vtx-playlist-pill", `${msg.mediaKindPlaylist} (${data.playlistCount})`),
    );
  }
  return metaNodes;
}

export function buildQualityListNode(
  doc: Document,
  options: readonly MediaStreamOption[],
  downloadingFormatId: string | undefined,
  onPick: (opt: MediaStreamOption) => void,
): HTMLDivElement {
  const list = mkEl(doc, "div", "vtx-quality-list");
  for (const opt of rankMediaOptions(options)) {
    const btn = mkBtn(doc, "vtx-quality-btn");
    btn.dataset["formatId"] = opt.formatId;
    btn.dataset["audio"] = opt.audioOnly ? "true" : "false";
    btn.disabled = downloadingFormatId !== undefined;

    const main = mkEl(doc, "span", "vtx-quality-main");
    main.append(
      opt.audioOnly ? createAudioIconSvg(doc, 14) : createVideoIconSvg(doc, 14),
      mkEl(doc, "span", "vtx-quality-label", opt.label),
    );
    const meta = mkEl(doc, "span", "vtx-quality-meta");
    meta.dir = "ltr";
    const sizeStr = formatOptionSize(opt.approxSizeBytes);
    if (sizeStr.length > 0) meta.append(mkEl(doc, "span", "vtx-size-text", sizeStr));
    meta.append(mkEl(doc, "span", "vtx-container-badge", opt.container.toUpperCase()));

    btn.append(main, meta);
    bindTrusted(btn, () => onPick(opt));
    list.append(btn);
  }
  return list;
}

export function buildSubtitlesNode(
  doc: Document,
  subtitles: ReturnType<typeof selectDisplaySubtitles>,
  selected: Set<string>,
  msg: ExtensionMessages,
): HTMLDivElement {
  const sec = mkEl(doc, "div", "vtx-subtitles-section");
  const list = mkEl(doc, "div", "vtx-subtitles-list");
  for (const sub of subtitles) {
    const chip = mkEl(doc, "label", "vtx-sub-chip");
    const cb = mkEl(doc, "input");
    cb.type = "checkbox";
    cb.value = sub.language;
    cb.checked = selected.has(sub.language);

    cb.addEventListener("pointerdown", (ev) => {
      guardTrustedEvent(ev);
      ev.stopPropagation();
    });
    cb.addEventListener("click", (ev) => {
      guardTrustedEvent(ev);
      ev.stopPropagation();
    });
    cb.addEventListener("change", (ev) => {
      if (!guardTrustedEvent(ev)) {
        cb.checked = selected.has(sub.language);
        return;
      }
      if (cb.checked) selected.add(sub.language);
      else selected.delete(sub.language);
    });

    const text = mkEl(doc, "bdi", undefined, `${sub.label} (${sub.language})`);
    text.dir = "auto";
    chip.append(cb, text);
    if (sub.isAutoGenerated) chip.append(mkEl(doc, "span", "vtx-sub-auto", msg.pillAutoSubTag));
    list.append(chip);
  }
  sec.append(mkEl(doc, "span", "vtx-subtitles-heading", msg.mediaSubtitlesLabel), list);
  return sec;
}
