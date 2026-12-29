/**
 * Closed Shadow DOM Floating Video Pill UI (`P2-T10` / `C4-054` / `TH-13` / `SADD §8.8`).
 *
 * Isolates UI inside `attachShadow({ mode: "closed" })`, verifies `hostEl.isConnected` for
 * auto-remount, stops composed pointer/click leakage, enforces `inert` + `aria-controls` +
 * dialog focus trap + in-place disabled patching + `<bdi>` isolation + `https://`-only thumbnails,
 * and uses zero `innerHTML` (YouTube Trusted Types CSP safe).
 */

import type { MediaInspectResp, MediaStreamOption } from "@vortex/protocol";
import {
  DEFAULT_LOCALE,
  getMessages,
  localeDirection,
  type ExtensionLocale,
  type ExtensionMessages,
} from "../i18n";
import {
  formatFriendlyPillError,
  formatOptionSize,
  formatVideoDuration,
  guardTrustedEvent,
  mediaKindLabel,
  rankMediaOptions,
  selectDisplaySubtitles,
} from "./pill-format";
import {
  createAlertIconSvg,
  createAudioIconSvg,
  createCheckIconSvg,
  createCloseIconSvg,
  createDownloadIconSvg,
  createVideoIconSvg,
  createVortexMarkSvg,
} from "./pill-icons";
import { VIDEO_PILL_HOST_CSS, VIDEO_PILL_SHADOW_CSS } from "./pill-styles";

let nextPillUiInstanceId = 0;

export type PillPopoverState =
  | { readonly status: "closed" }
  | { readonly status: "loading"; readonly fallbackTitle?: string }
  | {
      readonly status: "ready";
      readonly data: MediaInspectResp;
      readonly downloadingFormatId?: string;
    }
  | { readonly status: "error"; readonly message: string }
  | { readonly status: "added"; readonly title: string; readonly formatLabel: string };

export interface PillAnchorCoords {
  readonly blockStartPx: number;
  readonly inlineEndPx: number;
}

export interface PillUiCallbacks {
  readonly onTriggerActivate: () => void;
  readonly onClose: () => void;
  readonly onRetry: () => void;
  readonly onSelectQuality: (option: MediaStreamOption, subtitleLangs: readonly string[]) => void;
  readonly onExcludeSite: () => void;
  readonly onHoverChange: (hovered: boolean) => void;
}

function mk<K extends keyof HTMLElementTagNameMap>(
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
  const b = mk(doc, "button", cls, text);
  b.type = "button";
  return b;
}

function isSafeHttpsUrl(raw?: string): raw is string {
  if (raw === undefined || raw.trim().length === 0) return false;
  try {
    return new URL(raw).protocol === "https:";
  } catch {
    return false;
  }
}

function bindTrusted(el: HTMLElement, onActivate: () => void): void {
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

function getFocusableControls(root: HTMLElement): HTMLElement[] {
  const nodes = root.querySelectorAll<HTMLElement>("button, input");
  const out: HTMLElement[] = [];
  for (let i = 0; i < nodes.length; i += 1) {
    const el = nodes[i] as (HTMLElement & { readonly disabled?: boolean }) | undefined;
    if (el !== undefined && !el.hidden && el.disabled !== true && el.tabIndex >= 0) out.push(el);
  }
  return out;
}

function buildQualityListNode(
  doc: Document,
  options: readonly MediaStreamOption[],
  downloadingFormatId: string | undefined,
  onPick: (opt: MediaStreamOption) => void,
): HTMLDivElement {
  const list = mk(doc, "div", "vtx-quality-list");
  for (const opt of rankMediaOptions(options)) {
    const btn = mkBtn(doc, "vtx-quality-btn");
    btn.dataset["formatId"] = opt.formatId;
    btn.dataset["audio"] = opt.audioOnly ? "true" : "false";
    btn.disabled = downloadingFormatId !== undefined;

    const main = mk(doc, "span", "vtx-quality-main");
    main.append(
      opt.audioOnly ? createAudioIconSvg(doc, 14) : createVideoIconSvg(doc, 14),
      mk(doc, "span", "vtx-quality-label", opt.label),
    );

    const meta = mk(doc, "span", "vtx-quality-meta");
    meta.dir = "ltr";
    const sizeStr = formatOptionSize(opt.approxSizeBytes);
    if (sizeStr.length > 0) meta.append(mk(doc, "span", "vtx-size-text", sizeStr));
    meta.append(mk(doc, "span", "vtx-container-badge", opt.container.toUpperCase()));

    btn.append(main, meta);
    bindTrusted(btn, () => onPick(opt));
    list.append(btn);
  }
  return list;
}

function buildSubtitlesNode(
  doc: Document,
  subtitles: ReturnType<typeof selectDisplaySubtitles>,
  selected: Set<string>,
  msg: ExtensionMessages,
): HTMLDivElement {
  const sec = mk(doc, "div", "vtx-subtitles-section");
  const list = mk(doc, "div", "vtx-subtitles-list");
  for (const sub of subtitles) {
    const chip = mk(doc, "label", "vtx-sub-chip");
    const cb = mk(doc, "input");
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

    const text = mk(doc, "bdi", undefined, `${sub.label} (${sub.language})`);
    text.dir = "auto";
    chip.append(cb, text);
    if (sub.isAutoGenerated) chip.append(mk(doc, "span", "vtx-sub-auto", msg.pillAutoSubTag));
    list.append(chip);
  }
  sec.append(mk(doc, "span", "vtx-subtitles-heading", msg.mediaSubtitlesLabel), list);
  return sec;
}

export class ClosedShadowPillUi {
  private readonly doc: Document;
  private readonly cb: PillUiCallbacks;
  private readonly hostEl: HTMLDivElement;
  private readonly shadow: ShadowRoot;
  private readonly vpEl: HTMLDivElement;
  private readonly anchorEl: HTMLDivElement;
  private readonly trigBtn: HTMLButtonElement;
  private readonly trigLbl: HTMLSpanElement;
  private readonly popEl: HTMLDivElement;
  private readonly hdrEl: HTMLDivElement;
  private readonly titleEl: HTMLParagraphElement;
  private readonly metaEl: HTMLDivElement;
  private readonly closeBtn: HTMLButtonElement;
  private readonly bodyEl: HTMLDivElement;
  private readonly exclBtn: HTMLButtonElement;

  private thumbEl: HTMLImageElement | null = null;
  private locale: ExtensionLocale;
  private state: PillPopoverState = { status: "closed" };
  private readonly subs = new Set<string>();
  private mounted = false;
  private visible = false;

  public constructor(
    doc: Document,
    callbacks: PillUiCallbacks,
    initialLocale: ExtensionLocale = DEFAULT_LOCALE,
  ) {
    this.doc = doc;
    this.cb = callbacks;
    this.locale = initialLocale;
    nextPillUiInstanceId += 1;
    const popId = `vtx-popover-${nextPillUiInstanceId}`;

    this.hostEl = mk(doc, "div");
    this.hostEl.style.cssText = VIDEO_PILL_HOST_CSS;
    this.shadow = this.hostEl.attachShadow({ mode: "closed" });

    const styleEl = mk(doc, "style", undefined, VIDEO_PILL_SHADOW_CSS);
    this.vpEl = mk(doc, "div", "vtx-viewport");
    this.vpEl.lang = initialLocale;
    this.vpEl.dir = localeDirection(initialLocale);

    this.anchorEl = mk(doc, "div", "vtx-anchor");
    this.anchorEl.dataset["visible"] = "false";
    this.anchorEl.setAttribute("aria-hidden", "true");
    this.anchorEl.inert = true;

    this.trigBtn = mkBtn(doc, "vtx-pill-btn");
    this.trigBtn.tabIndex = -1;
    this.trigBtn.setAttribute("aria-haspopup", "dialog");
    this.trigBtn.setAttribute("aria-expanded", "false");
    this.trigBtn.setAttribute("aria-controls", popId);

    this.trigLbl = mk(doc, "span");
    this.trigBtn.append(createVortexMarkSvg(doc, 18), createDownloadIconSvg(doc, 14), this.trigLbl);

    this.popEl = mk(doc, "div", "vtx-popover");
    this.popEl.id = popId;
    this.popEl.setAttribute("role", "dialog");
    this.popEl.setAttribute("aria-modal", "false");
    this.popEl.hidden = true;

    this.hdrEl = mk(doc, "div", "vtx-popover-header");
    const hdrMeta = mk(doc, "div", "vtx-header-meta");
    this.titleEl = mk(doc, "p", "vtx-title");
    this.metaEl = mk(doc, "div", "vtx-meta-row");
    hdrMeta.append(this.titleEl, this.metaEl);

    this.closeBtn = mkBtn(doc, "vtx-icon-btn");
    this.closeBtn.append(createCloseIconSvg(doc, 14));
    this.hdrEl.append(hdrMeta, this.closeBtn);

    this.bodyEl = mk(doc, "div", "vtx-body");
    const footerEl = mk(doc, "div", "vtx-popover-footer");
    this.exclBtn = mkBtn(doc, "vtx-action-btn");
    footerEl.append(this.exclBtn);

    this.popEl.append(this.hdrEl, this.bodyEl, footerEl);
    this.anchorEl.append(this.trigBtn, this.popEl);
    this.vpEl.append(this.anchorEl);
    this.shadow.append(styleEl, this.vpEl);

    this.bind();
    this.applyI18n();
  }

  public getHostElement(): HTMLDivElement {
    return this.hostEl;
  }

  public isMounted(): boolean {
    if (this.mounted && !this.hostEl.isConnected) this.mounted = false;
    return this.mounted;
  }

  public markDetached(): void {
    this.mounted = false;
    this.setVisible(false);
    this.state = { status: "closed" };
    this.popEl.hidden = true;
    this.trigBtn.setAttribute("aria-expanded", "false");
  }

  public isVisible(): boolean {
    return this.visible;
  }

  public isPopoverOpen(): boolean {
    return this.state.status !== "closed";
  }

  public mount(): void {
    if (this.mounted && this.hostEl.isConnected) return;
    const parent = this.doc.documentElement ?? this.doc.body;
    if (parent === null) return;
    parent.append(this.hostEl);
    this.mounted = true;
  }

  public unmount(): void {
    if (!this.mounted && !this.hostEl.isConnected) return;
    this.subs.clear();
    this.hostEl.remove();
    this.markDetached();
  }

  public setVisible(visible: boolean): void {
    this.visible = visible;
    this.anchorEl.dataset["visible"] = visible ? "true" : "false";
    this.anchorEl.setAttribute("aria-hidden", visible ? "false" : "true");
    this.anchorEl.inert = !visible;
    this.trigBtn.tabIndex = visible ? 0 : -1;
    if (!visible) {
      const active = (this.shadow.activeElement ?? this.doc.activeElement) as HTMLElement | null;
      if (active !== null && this.anchorEl.contains(active) && typeof active.blur === "function") {
        active.blur();
      }
    }
  }

  public setAnchorPosition(coords: PillAnchorCoords): void {
    this.anchorEl.style.setProperty("--vtx-anchor-block", `${Math.round(coords.blockStartPx)}px`);
    this.anchorEl.style.setProperty(
      "--vtx-anchor-inline-end",
      `${Math.round(coords.inlineEndPx)}px`,
    );
  }

  public setLocale(locale: ExtensionLocale): void {
    if (this.locale === locale && this.vpEl.dir === localeDirection(locale)) return;
    this.locale = locale;
    this.vpEl.lang = locale;
    this.vpEl.dir = localeDirection(locale);
    this.applyI18n();
    this.render();
  }

  public setPopoverState(nextState: PillPopoverState): void {
    const prev = this.state;
    const wasOpen = prev.status !== "closed";
    if (nextState.status === "closed") this.subs.clear();
    this.state = nextState;

    if (prev.status === "ready" && nextState.status === "ready" && prev.data === nextState.data) {
      const btns = this.bodyEl.querySelectorAll<HTMLButtonElement>(".vtx-quality-btn");
      for (let i = 0; i < btns.length; i += 1) {
        const b = btns[i];
        if (b !== undefined) b.disabled = nextState.downloadingFormatId !== undefined;
      }
      return;
    }

    this.render();
    const isNowOpen = nextState.status !== "closed";
    if (!wasOpen && isNowOpen) {
      (getFocusableControls(this.popEl)[0] ?? this.closeBtn).focus?.();
    } else if (wasOpen && !isNowOpen && this.visible) {
      this.focusTrigger();
    }
  }

  public focusTrigger(): void {
    if (this.visible && !this.anchorEl.inert) this.trigBtn.focus?.();
  }

  private bind(): void {
    for (const evt of ["click", "pointerdown", "mousedown", "mouseup"] as const) {
      this.anchorEl.addEventListener(evt, (ev) => ev.stopPropagation());
      this.popEl.addEventListener(evt, (ev) => ev.stopPropagation());
    }
    this.anchorEl.addEventListener("pointerenter", () => this.cb.onHoverChange(true));
    this.anchorEl.addEventListener("pointerleave", () => this.cb.onHoverChange(false));
    this.anchorEl.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (!guardTrustedEvent(ev)) return;
      if (ev.key === "Escape" && this.isPopoverOpen()) {
        ev.stopPropagation();
        this.cb.onClose();
        this.focusTrigger();
      } else if (ev.key === "Tab" && this.isPopoverOpen()) {
        const list = getFocusableControls(this.popEl);
        if (list.length === 0) return;
        const active = (this.shadow.activeElement ?? this.doc.activeElement) as HTMLElement | null;
        if (ev.shiftKey && active === list[0]) {
          ev.preventDefault();
          list[list.length - 1]?.focus();
        } else if (!ev.shiftKey && active === list[list.length - 1]) {
          ev.preventDefault();
          list[0]?.focus();
        }
      }
    });

    bindTrusted(this.trigBtn, () => this.cb.onTriggerActivate());
    bindTrusted(this.closeBtn, () => {
      this.cb.onClose();
      this.focusTrigger();
    });
    bindTrusted(this.exclBtn, () => this.cb.onExcludeSite());
  }

  private applyI18n(): void {
    const msg = getMessages(this.locale);
    this.trigLbl.textContent = msg.pillTriggerLabel;
    this.trigBtn.setAttribute("aria-label", msg.pillTriggerLabel);
    this.popEl.setAttribute("aria-label", msg.pillPopoverAria);
    this.closeBtn.setAttribute("aria-label", msg.pillCloseAria);
    this.exclBtn.textContent = msg.excludeSiteBtn;
  }

  private setThumb(url?: string): void {
    if (!isSafeHttpsUrl(url)) {
      this.thumbEl?.remove();
      this.thumbEl = null;
      return;
    }
    if (this.thumbEl === null) {
      this.thumbEl = mk(this.doc, "img", "vtx-thumb");
      this.thumbEl.alt = "";
      this.thumbEl.setAttribute("referrerpolicy", "no-referrer");
      const first = this.hdrEl.children[0] ?? null;
      if (first !== null && typeof this.hdrEl.insertBefore === "function") {
        this.hdrEl.insertBefore(this.thumbEl, first);
      } else {
        this.hdrEl.append(this.thumbEl);
      }
    }
    this.thumbEl.src = url;
  }

  private setTitle(text: string): void {
    const bdi = mk(this.doc, "bdi", undefined, text);
    bdi.dir = "auto";
    this.titleEl.replaceChildren(bdi);
  }

  private render(): void {
    const msg = getMessages(this.locale);
    const st = this.state;
    const isOpen = st.status !== "closed";
    this.popEl.hidden = !isOpen;
    this.trigBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");

    if (!isOpen) {
      this.setThumb(undefined);
      this.bodyEl.replaceChildren();
      this.metaEl.replaceChildren();
      return;
    }
    if (st.status === "loading") {
      this.setThumb(undefined);
      this.setTitle(st.fallbackTitle ?? msg.pillTriggerLabel);
      this.metaEl.replaceChildren();
      const box = mk(this.doc, "div", "vtx-status-box");
      box.setAttribute("role", "status");
      box.setAttribute("aria-live", "polite");
      const sp = mk(this.doc, "span", "vtx-spinner");
      sp.setAttribute("aria-hidden", "true");
      box.append(sp, mk(this.doc, "span", undefined, msg.pillInspecting));
      this.bodyEl.replaceChildren(box);
      return;
    }
    if (st.status === "error") {
      this.setThumb(undefined);
      this.setTitle(msg.pillTriggerLabel);
      this.metaEl.replaceChildren();
      const box = mk(this.doc, "div", "vtx-status-box");
      box.dataset["tone"] = "error";
      box.setAttribute("role", "alert");
      const row = mk(this.doc, "div", "vtx-error-row");
      row.append(
        createAlertIconSvg(this.doc, 15),
        mk(this.doc, "span", undefined, formatFriendlyPillError(st.message, msg)),
      );
      const retry = mkBtn(this.doc, "vtx-action-btn", msg.pillRetryBtn);
      retry.dataset["variant"] = "primary";
      bindTrusted(retry, () => this.cb.onRetry());
      box.append(row, retry);
      this.bodyEl.replaceChildren(box);
      return;
    }
    if (st.status === "added") {
      this.setThumb(undefined);
      this.setTitle(st.title);
      this.metaEl.replaceChildren();
      const box = mk(this.doc, "div", "vtx-status-box");
      box.dataset["tone"] = "success";
      box.setAttribute("role", "status");
      box.setAttribute("aria-live", "polite");
      box.append(
        createCheckIconSvg(this.doc, 15),
        mk(this.doc, "span", undefined, `${msg.pillAddedToast} (${st.formatLabel})`),
      );
      this.bodyEl.replaceChildren(box);
      return;
    }

    const { data, downloadingFormatId } = st;
    this.setThumb(data.thumbnailUrl);
    this.setTitle(data.title.length > 0 ? data.title : msg.pillTriggerLabel);

    const metaNodes: Node[] = [
      mk(this.doc, "span", "vtx-kind-badge", mediaKindLabel(data.resolvedKind, msg)),
    ];
    const dur = formatVideoDuration(data.durationSecs);
    if (dur.length > 0) {
      const d = mk(this.doc, "span", undefined, dur);
      d.dir = "ltr";
      metaNodes.push(d);
    }
    if (data.uploader !== undefined && data.uploader.length > 0) {
      const up = mk(this.doc, "bdi", undefined, data.uploader);
      up.dir = "auto";
      metaNodes.push(up);
    }
    if (data.isPlaylist && data.playlistCount > 0) {
      metaNodes.push(
        mk(
          this.doc,
          "span",
          "vtx-playlist-pill",
          `${msg.mediaKindPlaylist} (${data.playlistCount})`,
        ),
      );
    }
    this.metaEl.replaceChildren(...metaNodes);

    const bodyNodes: Node[] = [];
    if (data.isPlaylist && data.options.length === 0) {
      bodyNodes.push(
        mk(this.doc, "div", "vtx-status-box", msg.mediaPlaylistNotice(data.playlistCount)),
      );
    } else if (data.options.length === 0) {
      bodyNodes.push(mk(this.doc, "div", "vtx-status-box", msg.pillNoFormats));
    } else {
      bodyNodes.push(
        buildQualityListNode(this.doc, data.options, downloadingFormatId, (opt) =>
          this.cb.onSelectQuality(opt, [...this.subs]),
        ),
      );
    }
    const displaySubs = selectDisplaySubtitles(data.subtitles);
    if (displaySubs.length > 0) {
      bodyNodes.push(buildSubtitlesNode(this.doc, displaySubs, this.subs, msg));
    }
    this.bodyEl.replaceChildren(...bodyNodes);
  }
}
