/**
 * Closed Shadow DOM Floating Video Pill UI (`P2-T10` / `TH-13` / `SADD §8.8`).
 *
 * Security & Compatibility Guarantees:
 * - Strictly isolates all UI inside `host.attachShadow({ mode: "closed" })`; the `ShadowRoot`
 *   is NEVER exposed on the host element, `window`, or any page-reachable object (`TH-13`).
 * - Enforces `event.isTrusted === true` on EVERY interactive action (`click`, `pointerdown`,
 *   `change`, `keydown`) so synthetic page events can NEVER trigger inspection or downloads.
 * - Uses ZERO `innerHTML` and ZERO external URLs (100% YouTube Trusted Types CSP & Brave Shields safe).
 * - Renders bilingual `en` (default LTR) and `ar` (RTL) via CSS Logical Properties.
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
  readonly onSelectQuality: (
    option: MediaStreamOption,
    subtitleLangs: readonly string[],
  ) => void;
  readonly onExcludeSite: () => void;
  readonly onHoverChange: (hovered: boolean) => void;
}

export class ClosedShadowPillUi {
  private readonly doc: Document;
  private readonly callbacks: PillUiCallbacks;
  private readonly hostEl: HTMLDivElement;
  // Strictly private Closed Shadow Root reference — NEVER exposed on host or window (`TH-13`)
  private readonly shadow: ShadowRoot;
  private readonly viewportEl: HTMLDivElement;
  private readonly anchorEl: HTMLDivElement;
  private readonly triggerBtn: HTMLButtonElement;
  private readonly triggerLabelEl: HTMLSpanElement;
  private readonly popoverEl: HTMLDivElement;
  private readonly titleEl: HTMLParagraphElement;
  private readonly metaRowEl: HTMLDivElement;
  private readonly closeBtn: HTMLButtonElement;
  private readonly bodyEl: HTMLDivElement;
  private readonly excludeBtn: HTMLButtonElement;

  private locale: ExtensionLocale;
  private popoverState: PillPopoverState = { status: "closed" };
  private readonly selectedSubtitles = new Set<string>();
  private mounted = false;
  private visible = false;

  public constructor(
    doc: Document,
    callbacks: PillUiCallbacks,
    initialLocale: ExtensionLocale = DEFAULT_LOCALE,
  ) {
    this.doc = doc;
    this.callbacks = callbacks;
    this.locale = initialLocale;

    // Neutral host element with strict Closed Shadow DOM (`TH-13`)
    this.hostEl = doc.createElement("div");
    this.hostEl.style.cssText = VIDEO_PILL_HOST_CSS;
    this.shadow = this.hostEl.attachShadow({ mode: "closed" });

    const styleEl = doc.createElement("style");
    styleEl.textContent = VIDEO_PILL_SHADOW_CSS;

    this.viewportEl = doc.createElement("div");
    this.viewportEl.className = "vtx-viewport";
    this.viewportEl.lang = initialLocale;
    this.viewportEl.dir = localeDirection(initialLocale);

    this.anchorEl = doc.createElement("div");
    this.anchorEl.className = "vtx-anchor";
    this.anchorEl.dataset["visible"] = "false";

    this.triggerBtn = doc.createElement("button");
    this.triggerBtn.type = "button";
    this.triggerBtn.className = "vtx-pill-btn";
    this.triggerBtn.setAttribute("aria-haspopup", "dialog");
    this.triggerBtn.setAttribute("aria-expanded", "false");

    this.triggerLabelEl = doc.createElement("span");
    this.triggerBtn.append(
      createVortexMarkSvg(doc, 18),
      createDownloadIconSvg(doc, 14),
      this.triggerLabelEl,
    );

    this.popoverEl = doc.createElement("div");
    this.popoverEl.className = "vtx-popover";
    this.popoverEl.setAttribute("role", "dialog");
    this.popoverEl.hidden = true;

    const headerEl = doc.createElement("div");
    headerEl.className = "vtx-popover-header";

    const headerMeta = doc.createElement("div");
    headerMeta.className = "vtx-header-meta";

    this.titleEl = doc.createElement("p");
    this.titleEl.className = "vtx-title";

    this.metaRowEl = doc.createElement("div");
    this.metaRowEl.className = "vtx-meta-row";

    headerMeta.append(this.titleEl, this.metaRowEl);

    this.closeBtn = doc.createElement("button");
    this.closeBtn.type = "button";
    this.closeBtn.className = "vtx-icon-btn";
    this.closeBtn.append(createCloseIconSvg(doc, 14));

    headerEl.append(headerMeta, this.closeBtn);

    this.bodyEl = doc.createElement("div");
    this.bodyEl.className = "vtx-body";

    const footerEl = doc.createElement("div");
    footerEl.className = "vtx-popover-footer";

    this.excludeBtn = doc.createElement("button");
    this.excludeBtn.type = "button";
    this.excludeBtn.className = "vtx-action-btn";
    footerEl.append(this.excludeBtn);

    this.popoverEl.append(headerEl, this.bodyEl, footerEl);
    this.anchorEl.append(this.triggerBtn, this.popoverEl);
    this.viewportEl.append(this.anchorEl);
    this.shadow.append(styleEl, this.viewportEl);

    this.bindEvents();
    this.applyStaticTranslations();
  }

  public getHostElement(): HTMLDivElement {
    return this.hostEl;
  }

  public isMounted(): boolean {
    return this.mounted;
  }

  public isVisible(): boolean {
    return this.visible;
  }

  public isPopoverOpen(): boolean {
    return this.popoverState.status !== "closed";
  }

  public mount(): void {
    if (this.mounted) {
      return;
    }
    const parent = this.doc.documentElement ?? this.doc.body;
    if (parent === null) {
      return;
    }
    parent.append(this.hostEl);
    this.mounted = true;
  }

  public unmount(): void {
    if (!this.mounted) {
      return;
    }
    this.visible = false;
    this.popoverState = { status: "closed" };
    this.selectedSubtitles.clear();
    this.anchorEl.dataset["visible"] = "false";
    this.popoverEl.hidden = true;
    this.triggerBtn.setAttribute("aria-expanded", "false");
    this.hostEl.remove();
    this.mounted = false;
  }

  public setVisible(visible: boolean): void {
    this.visible = visible;
    this.anchorEl.dataset["visible"] = visible ? "true" : "false";
    this.anchorEl.setAttribute("aria-hidden", visible ? "false" : "true");
  }

  public setAnchorPosition(coords: PillAnchorCoords): void {
    this.anchorEl.style.setProperty("--vtx-anchor-block", `${Math.round(coords.blockStartPx)}px`);
    this.anchorEl.style.setProperty(
      "--vtx-anchor-inline-end",
      `${Math.round(coords.inlineEndPx)}px`,
    );
  }

  public setLocale(locale: ExtensionLocale): void {
    if (this.locale === locale && this.viewportEl.dir === localeDirection(locale)) {
      return;
    }
    this.locale = locale;
    this.viewportEl.lang = locale;
    this.viewportEl.dir = localeDirection(locale);
    this.applyStaticTranslations();
    this.renderPopoverState();
  }

  public setPopoverState(nextState: PillPopoverState): void {
    if (nextState.status === "closed") {
      this.selectedSubtitles.clear();
    }
    this.popoverState = nextState;
    this.renderPopoverState();
  }

  public focusTrigger(): void {
    if (typeof this.triggerBtn.focus === "function") {
      this.triggerBtn.focus();
    }
  }

  private bindEvents(): void {
    // Prevent page media players from hijacking clicks made inside the closed shadow root
    this.anchorEl.addEventListener("pointerdown", (event) => {
      event.stopPropagation();
    });
    this.anchorEl.addEventListener("mousedown", (event) => {
      event.stopPropagation();
    });
    this.anchorEl.addEventListener("pointerenter", () => {
      this.callbacks.onHoverChange(true);
    });
    this.anchorEl.addEventListener("pointerleave", () => {
      this.callbacks.onHoverChange(false);
    });
    this.anchorEl.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key !== "Escape" || !guardTrustedEvent(event)) {
        return;
      }
      if (this.isPopoverOpen()) {
        event.stopPropagation();
        this.callbacks.onClose();
        this.focusTrigger();
      }
    });

    this.bindTrustedActivation(this.triggerBtn, () => {
      this.callbacks.onTriggerActivate();
    });
    this.bindTrustedActivation(this.closeBtn, () => {
      this.callbacks.onClose();
      this.focusTrigger();
    });
    this.bindTrustedActivation(this.excludeBtn, () => {
      this.callbacks.onExcludeSite();
    });
  }

  private bindTrustedActivation(el: HTMLElement, onActivate: () => void): void {
    el.addEventListener("pointerdown", (event) => {
      guardTrustedEvent(event);
    });
    el.addEventListener("click", (event) => {
      if (!guardTrustedEvent(event)) {
        return;
      }
      event.stopPropagation();
      onActivate();
    });
    el.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key !== "Enter" && event.key !== " ") {
        return;
      }
      if (!guardTrustedEvent(event)) {
        return;
      }
      event.preventDefault();
      event.stopPropagation();
      onActivate();
    });
  }

  private applyStaticTranslations(): void {
    const msg = getMessages(this.locale);
    this.triggerLabelEl.textContent = msg.pillTriggerLabel;
    this.triggerBtn.setAttribute("aria-label", msg.pillTriggerLabel);
    this.popoverEl.setAttribute("aria-label", msg.pillPopoverAria);
    this.closeBtn.setAttribute("aria-label", msg.pillCloseAria);
    this.excludeBtn.textContent = msg.excludeSiteBtn;
  }

  private renderPopoverState(): void {
    const msg = getMessages(this.locale);
    const state = this.popoverState;
    const isOpen = state.status !== "closed";
    this.popoverEl.hidden = !isOpen;
    this.triggerBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");

    if (!isOpen) {
      this.bodyEl.replaceChildren();
      this.metaRowEl.replaceChildren();
      return;
    }

    if (state.status === "loading") {
      this.renderLoading(state.fallbackTitle, msg);
      return;
    }
    if (state.status === "error") {
      this.renderError(state.message, msg);
      return;
    }
    if (state.status === "added") {
      this.renderAdded(state.title, state.formatLabel, msg);
      return;
    }
    this.renderReady(state.data, state.downloadingFormatId, msg);
  }

  private renderLoading(fallbackTitle: string | undefined, msg: ExtensionMessages): void {
    this.titleEl.textContent = fallbackTitle ?? msg.pillTriggerLabel;
    this.metaRowEl.replaceChildren();
    const box = this.doc.createElement("div");
    box.className = "vtx-status-box";
    box.setAttribute("role", "status");
    box.setAttribute("aria-live", "polite");
    const spinner = this.doc.createElement("span");
    spinner.className = "vtx-spinner";
    spinner.setAttribute("aria-hidden", "true");
    const text = this.doc.createElement("span");
    text.textContent = msg.pillInspecting;
    box.append(spinner, text);
    this.bodyEl.replaceChildren(box);
  }

  private renderError(rawMessage: string, msg: ExtensionMessages): void {
    this.titleEl.textContent = msg.pillTriggerLabel;
    this.metaRowEl.replaceChildren();
    const box = this.doc.createElement("div");
    box.className = "vtx-status-box";
    box.dataset["tone"] = "error";
    box.setAttribute("role", "alert");

    const row = this.doc.createElement("div");
    row.className = "vtx-error-row";
    const errText = this.doc.createElement("span");
    errText.textContent = formatFriendlyPillError(rawMessage, msg);
    row.append(createAlertIconSvg(this.doc, 15), errText);

    const retryBtn = this.doc.createElement("button");
    retryBtn.type = "button";
    retryBtn.className = "vtx-action-btn";
    retryBtn.dataset["variant"] = "primary";
    retryBtn.textContent = msg.pillRetryBtn;
    this.bindTrustedActivation(retryBtn, () => {
      this.callbacks.onRetry();
    });

    box.append(row, retryBtn);
    this.bodyEl.replaceChildren(box);
  }

  private renderAdded(title: string, formatLabel: string, msg: ExtensionMessages): void {
    this.titleEl.textContent = title;
    this.metaRowEl.replaceChildren();
    const box = this.doc.createElement("div");
    box.className = "vtx-status-box";
    box.dataset["tone"] = "success";
    box.setAttribute("role", "status");
    box.setAttribute("aria-live", "polite");
    const label = this.doc.createElement("span");
    label.textContent = `${msg.pillAddedToast} (${formatLabel})`;
    box.append(createCheckIconSvg(this.doc, 15), label);
    this.bodyEl.replaceChildren(box);
  }

  private renderReady(
    data: MediaInspectResp,
    downloadingFormatId: string | undefined,
    msg: ExtensionMessages,
  ): void {
    this.titleEl.textContent = data.title.length > 0 ? data.title : msg.pillTriggerLabel;

    const metaNodes: Node[] = [];
    const kindBadge = this.doc.createElement("span");
    kindBadge.className = "vtx-kind-badge";
    kindBadge.textContent = mediaKindLabel(data.resolvedKind, msg);
    metaNodes.push(kindBadge);

    const dur = formatVideoDuration(data.durationSecs);
    if (dur.length > 0) {
      const durEl = this.doc.createElement("span");
      durEl.dir = "ltr";
      durEl.textContent = dur;
      metaNodes.push(durEl);
    }
    if (data.uploader !== undefined && data.uploader.length > 0) {
      const upEl = this.doc.createElement("span");
      upEl.textContent = data.uploader;
      metaNodes.push(upEl);
    }
    this.metaRowEl.replaceChildren(...metaNodes);

    const bodyNodes: Node[] = [];
    if (data.isPlaylist && data.options.length === 0) {
      const note = this.doc.createElement("div");
      note.className = "vtx-status-box";
      note.textContent = msg.mediaPlaylistNotice(data.playlistCount);
      bodyNodes.push(note);
    } else if (data.options.length === 0) {
      const empty = this.doc.createElement("div");
      empty.className = "vtx-status-box";
      empty.textContent = msg.pillNoFormats;
      bodyNodes.push(empty);
    } else {
      bodyNodes.push(this.buildQualityList(data.options, downloadingFormatId));
    }

    const displaySubs = selectDisplaySubtitles(data.subtitles);
    if (displaySubs.length > 0) {
      bodyNodes.push(this.buildSubtitlesSection(displaySubs, msg));
    }
    this.bodyEl.replaceChildren(...bodyNodes);
  }

  private buildQualityList(
    options: readonly MediaStreamOption[],
    downloadingFormatId: string | undefined,
  ): HTMLDivElement {
    const list = this.doc.createElement("div");
    list.className = "vtx-quality-list";
    for (const option of rankMediaOptions(options)) {
      const btn = this.doc.createElement("button");
      btn.type = "button";
      btn.className = "vtx-quality-btn";
      btn.dataset["formatId"] = option.formatId;
      btn.dataset["audio"] = option.audioOnly ? "true" : "false";
      btn.disabled = downloadingFormatId !== undefined;

      const main = this.doc.createElement("span");
      main.className = "vtx-quality-main";
      const icon = option.audioOnly
        ? createAudioIconSvg(this.doc, 14)
        : createVideoIconSvg(this.doc, 14);
      const label = this.doc.createElement("span");
      label.className = "vtx-quality-label";
      label.textContent = option.label;
      main.append(icon, label);

      const meta = this.doc.createElement("span");
      meta.className = "vtx-quality-meta";
      meta.dir = "ltr";

      const sizeStr = formatOptionSize(option.approxSizeBytes);
      if (sizeStr.length > 0) {
        const sizeSpan = this.doc.createElement("span");
        sizeSpan.className = "vtx-size-text";
        sizeSpan.textContent = sizeStr;
        meta.append(sizeSpan);
      }

      const badge = this.doc.createElement("span");
      badge.className = "vtx-container-badge";
      badge.textContent = option.container.toUpperCase();
      meta.append(badge);

      btn.append(main, meta);
      this.bindTrustedActivation(btn, () => {
        this.callbacks.onSelectQuality(option, [...this.selectedSubtitles]);
      });
      list.append(btn);
    }
    return list;
  }

  private buildSubtitlesSection(
    subtitles: ReturnType<typeof selectDisplaySubtitles>,
    msg: ExtensionMessages,
  ): HTMLDivElement {
    const subSection = this.doc.createElement("div");
    subSection.className = "vtx-subtitles-section";

    const heading = this.doc.createElement("span");
    heading.className = "vtx-subtitles-heading";
    heading.textContent = msg.mediaSubtitlesLabel;

    const subList = this.doc.createElement("div");
    subList.className = "vtx-subtitles-list";

    for (const sub of subtitles) {
      const chip = this.doc.createElement("label");
      chip.className = "vtx-sub-chip";

      const checkbox = this.doc.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = sub.language;
      checkbox.checked = this.selectedSubtitles.has(sub.language);

      checkbox.addEventListener("pointerdown", (event) => {
        guardTrustedEvent(event);
      });
      checkbox.addEventListener("click", (event) => {
        guardTrustedEvent(event);
      });
      checkbox.addEventListener("change", (event) => {
        if (!guardTrustedEvent(event)) {
          checkbox.checked = this.selectedSubtitles.has(sub.language);
          return;
        }
        if (checkbox.checked) {
          this.selectedSubtitles.add(sub.language);
        } else {
          this.selectedSubtitles.delete(sub.language);
        }
      });

      const text = this.doc.createElement("span");
      text.textContent = `${sub.label} (${sub.language})`;
      chip.append(checkbox, text);

      if (sub.isAutoGenerated) {
        const autoTag = this.doc.createElement("span");
        autoTag.className = "vtx-sub-auto";
        autoTag.textContent = msg.pillAutoSubTag;
        chip.append(autoTag);
      }
      subList.append(chip);
    }

    subSection.append(heading, subList);
    return subSection;
  }
}
