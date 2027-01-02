/**
 * Closed Shadow DOM Floating Video Pill UI (`P2-T10` / `C4-054` / `C4-056` / `TH-13`).
 *
 * Isolates UI inside `attachShadow({ mode: "closed" })`, verifies `hostEl.isConnected` for
 * auto-remount, stops composed pointer/click leakage, enforces `inert` + `aria-controls` +
 * dialog focus trap + in-place disabled patching + `<bdi>` isolation + `https://`-only thumbnails.
 */

import type { MediaInspectResp, MediaStreamOption } from "@vortex/protocol";
import { isHtmlElement } from "../../dom-guards";
import { DEFAULT_LOCALE, getMessages, localeDirection, type ExtensionLocale } from "../../i18n";
import { guardTrustedEvent, selectDisplaySubtitles } from "../pill-format";
import {
  bindTrusted,
  buildAddedStatusBox,
  buildErrorStatusBox,
  buildLoadingStatusBox,
  buildPillShell,
  buildQualityListNode,
  buildReadyMetaNodes,
  buildSubtitlesNode,
  getFocusableControls,
  isSafeHttpsUrl,
  mkEl,
  type PillShellNodes,
} from "./dom-builder";

let nextPillUiInstanceId = 0;

type PillPopoverState =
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

interface PillUiCallbacks {
  readonly onTriggerActivate: () => void;
  readonly onClose: () => void;
  readonly onRetry: () => void;
  readonly onSelectQuality: (option: MediaStreamOption, subtitleLangs: readonly string[]) => void;
  readonly onExcludeSite: () => void;
  readonly onHoverChange: (hovered: boolean) => void;
}

export class ClosedShadowPillUi {
  private readonly doc: Document;
  private readonly cb: PillUiCallbacks;
  private readonly nodes: PillShellNodes;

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
    this.nodes = buildPillShell(doc, `vtx-popover-${nextPillUiInstanceId}`, initialLocale);
    this.bind();
    this.applyI18n();
  }

  public getHostElement(): HTMLDivElement {
    return this.nodes.hostEl;
  }

  public isMounted(): boolean {
    if (this.mounted && !this.nodes.hostEl.isConnected) this.mounted = false;
    return this.mounted;
  }

  public markDetached(): void {
    this.mounted = false;
    this.setVisible(false);
    this.state = { status: "closed" };
    this.nodes.popEl.hidden = true;
    this.nodes.trigBtn.setAttribute("aria-expanded", "false");
  }

  public isVisible(): boolean {
    return this.visible;
  }

  public isPopoverOpen(): boolean {
    return this.state.status !== "closed";
  }

  public mount(): void {
    if (this.mounted && this.nodes.hostEl.isConnected) return;
    const parent = this.doc.documentElement ?? this.doc.body;
    if (parent === null) return;
    parent.append(this.nodes.hostEl);
    this.mounted = true;
  }

  public unmount(): void {
    if (!this.mounted && !this.nodes.hostEl.isConnected) return;
    this.subs.clear();
    this.nodes.hostEl.remove();
    this.markDetached();
  }

  public setVisible(visible: boolean): void {
    this.visible = visible;
    this.nodes.anchorEl.dataset["visible"] = visible ? "true" : "false";
    this.nodes.anchorEl.setAttribute("aria-hidden", visible ? "false" : "true");
    this.nodes.anchorEl.inert = !visible;
    this.nodes.trigBtn.tabIndex = visible ? 0 : -1;
    if (!visible) {
      const active = this.nodes.shadow.activeElement ?? this.doc.activeElement;
      if (
        isHtmlElement(active) &&
        this.nodes.anchorEl.contains(active) &&
        typeof active.blur === "function"
      ) {
        active.blur();
      }
    }
  }

  public setAnchorPosition(coords: PillAnchorCoords): void {
    this.nodes.anchorEl.style.setProperty(
      "--vtx-anchor-block",
      `${Math.round(coords.blockStartPx)}px`,
    );
    this.nodes.anchorEl.style.setProperty(
      "--vtx-anchor-inline-end",
      `${Math.round(coords.inlineEndPx)}px`,
    );
  }

  public setLocale(locale: ExtensionLocale): void {
    if (this.locale === locale && this.nodes.vpEl.dir === localeDirection(locale)) return;
    this.locale = locale;
    this.nodes.vpEl.lang = locale;
    this.nodes.vpEl.dir = localeDirection(locale);
    this.applyI18n();
    this.render();
  }

  public setPopoverState(nextState: PillPopoverState): void {
    const prev = this.state;
    const wasOpen = prev.status !== "closed";
    if (nextState.status === "closed") this.subs.clear();
    this.state = nextState;

    if (prev.status === "ready" && nextState.status === "ready" && prev.data === nextState.data) {
      const btns = this.nodes.bodyEl.querySelectorAll<HTMLButtonElement>(".vtx-quality-btn");
      for (let i = 0; i < btns.length; i += 1) {
        const b = btns[i];
        if (b !== undefined) b.disabled = nextState.downloadingFormatId !== undefined;
      }
      return;
    }

    this.render();
    const isNowOpen = nextState.status !== "closed";
    if (!wasOpen && isNowOpen) {
      (getFocusableControls(this.nodes.popEl)[0] ?? this.nodes.closeBtn).focus?.();
    } else if (wasOpen && !isNowOpen && this.visible) {
      this.focusTrigger();
    }
  }

  public focusTrigger(): void {
    if (this.visible && !this.nodes.anchorEl.inert) this.nodes.trigBtn.focus?.();
  }

  private bind(): void {
    for (const evt of ["click", "pointerdown", "mousedown", "mouseup"] as const) {
      this.nodes.anchorEl.addEventListener(evt, (ev) => ev.stopPropagation());
      this.nodes.popEl.addEventListener(evt, (ev) => ev.stopPropagation());
    }
    this.nodes.anchorEl.addEventListener("pointerenter", () => this.cb.onHoverChange(true));
    this.nodes.anchorEl.addEventListener("pointerleave", () => this.cb.onHoverChange(false));
    this.nodes.anchorEl.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (!guardTrustedEvent(ev)) return;
      if (ev.key === "Escape" && this.isPopoverOpen()) {
        ev.stopPropagation();
        this.cb.onClose();
        this.focusTrigger();
      } else if (ev.key === "Tab" && this.isPopoverOpen()) {
        const list = getFocusableControls(this.nodes.popEl);
        if (list.length === 0) return;
        const rawActive = this.nodes.shadow.activeElement ?? this.doc.activeElement;
        const active = isHtmlElement(rawActive) ? rawActive : null;
        if (ev.shiftKey && active === list[0]) {
          ev.preventDefault();
          list[list.length - 1]?.focus();
        } else if (!ev.shiftKey && active === list[list.length - 1]) {
          ev.preventDefault();
          list[0]?.focus();
        }
      }
    });

    bindTrusted(this.nodes.trigBtn, () => this.cb.onTriggerActivate());
    bindTrusted(this.nodes.closeBtn, () => {
      this.cb.onClose();
      this.focusTrigger();
    });
    bindTrusted(this.nodes.exclBtn, () => this.cb.onExcludeSite());
  }

  private applyI18n(): void {
    const msg = getMessages(this.locale);
    this.nodes.trigLbl.textContent = msg.pillTriggerLabel;
    this.nodes.trigBtn.setAttribute("aria-label", msg.pillTriggerLabel);
    this.nodes.popEl.setAttribute("aria-label", msg.pillPopoverAria);
    this.nodes.closeBtn.setAttribute("aria-label", msg.pillCloseAria);
    this.nodes.exclBtn.textContent = msg.excludeSiteBtn;
  }

  private setThumb(url?: string): void {
    if (!isSafeHttpsUrl(url)) {
      this.thumbEl?.remove();
      this.thumbEl = null;
      return;
    }
    if (this.thumbEl === null) {
      this.thumbEl = mkEl(this.doc, "img", "vtx-thumb");
      this.thumbEl.alt = "";
      this.thumbEl.setAttribute("referrerpolicy", "no-referrer");
      const first = this.nodes.hdrEl.children[0] ?? null;
      if (first !== null && typeof this.nodes.hdrEl.insertBefore === "function") {
        this.nodes.hdrEl.insertBefore(this.thumbEl, first);
      } else {
        this.nodes.hdrEl.append(this.thumbEl);
      }
    }
    this.thumbEl.src = url;
  }

  private setTitle(text: string): void {
    const bdi = mkEl(this.doc, "bdi", undefined, text);
    bdi.dir = "auto";
    this.nodes.titleEl.replaceChildren(bdi);
  }

  private renderReadyState(data: MediaInspectResp, downloadingFormatId?: string): void {
    const msg = getMessages(this.locale);
    this.setThumb(data.thumbnailUrl);
    this.setTitle(data.title.length > 0 ? data.title : msg.pillTriggerLabel);
    this.nodes.metaEl.replaceChildren(...buildReadyMetaNodes(this.doc, data, msg));

    const bodyNodes: Node[] = [];
    if (data.isPlaylist && data.options.length === 0) {
      bodyNodes.push(
        mkEl(this.doc, "div", "vtx-status-box", msg.mediaPlaylistNotice(data.playlistCount)),
      );
    } else if (data.options.length === 0) {
      bodyNodes.push(mkEl(this.doc, "div", "vtx-status-box", msg.pillNoFormats));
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
    this.nodes.bodyEl.replaceChildren(...bodyNodes);
  }

  private render(): void {
    const msg = getMessages(this.locale);
    const st = this.state;
    const isOpen = st.status !== "closed";
    this.nodes.popEl.hidden = !isOpen;
    this.nodes.trigBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");

    if (!isOpen) {
      this.setThumb(undefined);
      this.nodes.bodyEl.replaceChildren();
      this.nodes.metaEl.replaceChildren();
      return;
    }
    if (st.status === "loading") {
      this.setThumb(undefined);
      this.setTitle(st.fallbackTitle ?? msg.pillTriggerLabel);
      this.nodes.metaEl.replaceChildren();
      this.nodes.bodyEl.replaceChildren(buildLoadingStatusBox(this.doc, msg));
      return;
    }
    if (st.status === "error") {
      this.setThumb(undefined);
      this.setTitle(msg.pillTriggerLabel);
      this.nodes.metaEl.replaceChildren();
      this.nodes.bodyEl.replaceChildren(
        buildErrorStatusBox(this.doc, st.message, msg, () => this.cb.onRetry()),
      );
      return;
    }
    if (st.status === "added") {
      this.setThumb(undefined);
      this.setTitle(st.title);
      this.nodes.metaEl.replaceChildren();
      this.nodes.bodyEl.replaceChildren(buildAddedStatusBox(this.doc, st.formatLabel, msg));
      return;
    }
    this.renderReadyState(st.data, st.downloadingFormatId);
  }
}
