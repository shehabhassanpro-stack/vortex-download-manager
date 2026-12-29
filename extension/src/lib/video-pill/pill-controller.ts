/**
 * Floating Video Pill Lifecycle & Zero-Jank Geometry Controller (`P2-T10` / `C4-053` / `TH-13` / `SADD §8.8`).
 *
 * Coordinates:
 * - Zero-polling `VideoCandidateTracker` (`>= 240x135`, open Shadow-Root traversal, `excludedHosts`).
 * - Deferred host mount until first trusted hover (`event.isTrusted === true`, zero premature DOM fingerprint).
 * - `requestAnimationFrame`-coalesced viewport-clamped positioning (`clientWidth`/`clientHeight` + `320x420` popover).
 * - `interactionEpoch` guards across URL transitions, video switches, and post-close `runDownload` settlements.
 * - Full listener detach on excluded sites & immediate hide on Fullscreen (`mozfullscreenchange`) / PiP.
 */

import type {
  CaptureRules,
  MediaDownloadAck,
  MediaInspectResp,
  MediaStreamOption,
} from "@vortex/protocol";
import { DEFAULT_LOCALE, localeDirection, normalizeLocale, type ExtensionLocale } from "../i18n";
import {
  VideoCandidateTracker,
  computePillAnchorCoords,
  extractDirectVideoSrc,
  isElementVisuallyRendered,
  isFullscreenOrPipActive,
  isPageEligibleForPill,
  isQualifyingVideoRect,
  isRectInViewport,
} from "./pill-geometry";
import { ClosedShadowPillUi } from "./pill-ui";

const PILL_DEFAULT_RULES: CaptureRules = {
  enabled: true,
  minFileSizeBytes: 1_048_576,
  extensions: [],
  mimeTypes: [],
  excludedHosts: ["localhost", "127.0.0.1", "[::1]"],
  captureInIncognito: false,
};

export const IDLE_AUTO_HIDE_MS = 2_500;
export const CONFIRM_COLLAPSE_MS = 1_600;

export interface PillInspectReply {
  readonly ok: boolean;
  readonly result?: MediaInspectResp;
  readonly error?: string;
}

export interface PillDownloadReply {
  readonly ok: boolean;
  readonly ack?: MediaDownloadAck;
  readonly error?: string;
}

export interface PillStateReply {
  readonly ok: boolean;
  readonly rules?: CaptureRules;
  readonly language?: ExtensionLocale;
}

export interface PillMessageTransport {
  readonly sendMessage: (message: unknown) => Promise<unknown>;
}

export interface VideoPillControllerOptions {
  readonly win?: Window;
  readonly doc?: Document;
  readonly transport?: PillMessageTransport;
  readonly initialRules?: CaptureRules;
  readonly initialLocale?: ExtensionLocale;
  readonly getLocationHref?: () => string;
}

export class VideoPillController {
  private readonly win: Window;
  private readonly doc: Document;
  private readonly tx: PillMessageTransport;
  private readonly getHref: () => string;
  private readonly ui: ClosedShadowPillUi;
  private readonly trk: VideoCandidateTracker;

  private rules: CaptureRules;
  private locale: ExtensionLocale;
  private curUrl: string;
  private eligible: boolean;
  private disposed = false;

  private activeVid: HTMLVideoElement | null = null;
  private overPill = false;
  private epoch = 0;
  private cached: MediaInspectResp | null = null;
  private idleT: ReturnType<typeof setTimeout> | null = null;
  private colT: ReturnType<typeof setTimeout> | null = null;
  private rafId: number | null = null;
  private bound = false;

  public constructor(options: VideoPillControllerOptions = {}) {
    this.win = options.win ?? window;
    this.doc = options.doc ?? document;
    this.tx = options.transport ?? { sendMessage: (msg) => chrome.runtime.sendMessage(msg) };
    this.getHref = options.getLocationHref ?? (() => this.win.location.href);
    this.rules = options.initialRules ?? PILL_DEFAULT_RULES;
    this.locale = normalizeLocale(options.initialLocale ?? DEFAULT_LOCALE);
    this.curUrl = this.getHref();
    this.eligible = isPageEligibleForPill(this.rules, this.curUrl);

    this.ui = new ClosedShadowPillUi(
      this.doc,
      {
        onTriggerActivate: () => this.onTrig(),
        onClose: () => this.close(),
        onRetry: () => void this.inspect(true),
        onSelectQuality: (opt, subs) => void this.dl(opt, subs),
        onExcludeSite: () => void this.excludeSite(),
        onHoverChange: (h) => this.onHover(h),
      },
      this.locale,
    );

    this.trk = new VideoCandidateTracker(this.win, this.doc, {
      getHostElement: () => this.ui.getHostElement(),
      onQualifyingVisible: () => undefined,
      onHostDetached: () => {
        this.clrTimers();
        this.overPill = false;
        this.ui.markDetached();
      },
      onVideoHiddenOrRemoved: (video) => {
        if (this.activeVid !== video) return;
        this.activeVid = null;
        this.epoch += 1;
        this.close();
        this.clrIdle();
        this.ui.setVisible(false);
      },
      onVideoResized: (video, rect) => {
        if (video !== this.activeVid) return;
        if (!isQualifyingVideoRect(rect)) {
          this.close();
          this.clrIdle();
          this.ui.setVisible(false);
        } else if (this.ui.isVisible() || this.ui.isPopoverOpen()) {
          this.schedPos();
        }
      },
    });
  }

  public start(): void {
    if (this.disposed || !this.eligible) return;
    this.attach();
    this.trk.start();
  }

  public applySettings(nextRules: CaptureRules, nextLocale?: ExtensionLocale): void {
    if (this.disposed) return;
    this.rules = nextRules;
    if (nextLocale !== undefined) {
      this.locale = normalizeLocale(nextLocale);
      this.ui.setLocale(this.locale);
    }
    this.eligible = isPageEligibleForPill(this.rules, this.curUrl);
    if (!this.eligible) {
      this.teardown();
      return;
    }
    this.attach();
    if (!this.trk.isRunning()) this.trk.start();
    else if (this.ui.isVisible() || this.ui.isPopoverOpen()) this.schedPos();
  }

  public handleUrlChange(nextUrl: string): void {
    if (this.disposed || nextUrl === this.curUrl) return;
    this.curUrl = nextUrl;
    this.epoch += 1;
    this.cached = null;
    this.clrCol();
    this.ui.setPopoverState({ status: "closed" });

    this.eligible = isPageEligibleForPill(this.rules, this.curUrl);
    if (!this.eligible) {
      this.teardown();
      return;
    }
    this.attach();
    if (!this.trk.isRunning()) this.trk.start();
    else this.trk.scan();
  }

  public rescanVideos(): void {
    if (!this.disposed && this.eligible) this.trk.scan();
  }

  public isMounted(): boolean {
    return this.ui.isMounted();
  }

  public isVisible(): boolean {
    return this.ui.isVisible();
  }

  public isPopoverOpen(): boolean {
    return this.ui.isPopoverOpen();
  }

  public getHostElement(): HTMLDivElement {
    return this.ui.getHostElement();
  }

  public dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.teardown();
  }

  private teardown(): void {
    this.detach();
    this.trk.stop();
    this.clrTimers();
    this.overPill = false;
    this.activeVid = null;
    this.cached = null;
    this.ui.unmount();
  }

  private vpDims(): { readonly w: number; readonly h: number } {
    const de = this.doc.documentElement as
      (HTMLElement & { readonly clientWidth?: number; readonly clientHeight?: number }) | null;
    return {
      w:
        typeof de?.clientWidth === "number" && de.clientWidth > 0
          ? de.clientWidth
          : this.win.innerWidth,
      h:
        typeof de?.clientHeight === "number" && de.clientHeight > 0
          ? de.clientHeight
          : this.win.innerHeight,
    };
  }

  private readonly onMove = (ev: PointerEvent): void => {
    if (!ev.isTrusted || !this.eligible || isFullscreenOrPipActive(this.doc) || this.overPill)
      return;
    const matched = this.trk.findQualifyingVideoNear(ev.clientX, ev.clientY);
    if (matched === null) return;
    if (this.activeVid !== matched) {
      this.activeVid = matched;
      this.epoch += 1;
      this.cached = null;
      if (this.ui.isPopoverOpen()) {
        this.clrCol();
        this.ui.setPopoverState({ status: "closed" });
      }
    }
    this.mountIfOk(matched);
    if (!this.ui.isMounted()) return;
    this.ui.setVisible(true);
    this.schedPos();
    if (!this.ui.isPopoverOpen()) this.armIdle();
  };

  private readonly onOutDown = (ev: Event): void => {
    if (ev.isTrusted && this.ui.isPopoverOpen() && ev.target !== this.ui.getHostElement()) {
      this.close();
    }
  };

  private readonly onFsPip = (): void => {
    if (isFullscreenOrPipActive(this.doc)) this.hideImm();
  };

  private readonly onVp = (): void => {
    if (this.ui.isVisible() || this.ui.isPopoverOpen()) this.schedPos();
  };

  private setBound(on: boolean): void {
    if (this.bound === on) return;
    this.bound = on;
    const toggle = (
      target: Pick<EventTarget, "addEventListener" | "removeEventListener"> | null | undefined,
      type: string,
      fn: EventListener,
      addOpts?: AddEventListenerOptions | boolean,
      remOpts?: EventListenerOptions | boolean,
    ): void => {
      if (target === null || target === undefined) return;
      if (on) target.addEventListener(type, fn, addOpts);
      else target.removeEventListener(type, fn, remOpts);
    };
    const move = this.onMove as EventListener;
    toggle(this.win, "pointermove", move, { passive: true });
    toggle(this.win, "pointerdown", this.onOutDown, { capture: true }, { capture: true });
    toggle(this.win, "scroll", this.onVp, { capture: true, passive: true }, { capture: true });
    toggle(this.win, "resize", this.onVp, { passive: true });
    toggle(this.win.visualViewport, "resize", this.onVp);
    toggle(this.win.visualViewport, "scroll", this.onVp);
    for (const e of ["fullscreenchange", "webkitfullscreenchange", "mozfullscreenchange"]) {
      toggle(this.doc, e, this.onFsPip);
    }
    for (const e of ["enterpictureinpicture", "leavepictureinpicture"]) {
      toggle(this.doc, e, this.onFsPip, true, true);
    }
  }

  private attach(): void {
    this.setBound(true);
  }

  private detach(): void {
    this.setBound(false);
  }

  private mountIfOk(video: HTMLVideoElement): void {
    if (!this.eligible || this.ui.isMounted() || isFullscreenOrPipActive(this.doc)) return;
    if (!this.trk.isIntersecting(video) || !isElementVisuallyRendered(this.win, video)) return;
    if (!isQualifyingVideoRect(video.getBoundingClientRect())) return;
    this.ui.mount();
    if (this.activeVid === null) this.activeVid = video;
  }

  private schedPos(): void {
    if (this.rafId !== null || (!this.ui.isVisible() && !this.ui.isPopoverOpen())) return;
    const req =
      typeof this.win.requestAnimationFrame === "function"
        ? (cb: FrameRequestCallback) => this.win.requestAnimationFrame(cb)
        : (cb: FrameRequestCallback) =>
            this.win.setTimeout(() => cb(Date.now()), 0) as unknown as number;
    this.rafId = req(() => {
      this.rafId = null;
      this.pos();
    });
  }

  private pos(): void {
    if (this.disposed || this.activeVid === null || !this.ui.isMounted()) return;
    if (isFullscreenOrPipActive(this.doc)) {
      this.hideImm();
      return;
    }
    const { w, h } = this.vpDims();
    const rect = this.activeVid.getBoundingClientRect();
    if (!isQualifyingVideoRect(rect) || !isRectInViewport(rect, w, h)) {
      this.close();
      this.clrIdle();
      this.ui.setVisible(false);
      return;
    }
    this.ui.setAnchorPosition(
      computePillAnchorCoords(rect, w, h, localeDirection(this.locale), this.ui.isPopoverOpen()),
    );
  }

  private onHover(hovered: boolean): void {
    this.overPill = hovered;
    if (hovered) this.clrIdle();
    else if (this.ui.isVisible() && !this.ui.isPopoverOpen()) this.armIdle();
  }

  private onTrig(): void {
    if (isFullscreenOrPipActive(this.doc)) {
      this.hideImm();
      return;
    }
    this.clrCol();
    if (this.ui.isPopoverOpen()) {
      this.close();
      return;
    }
    this.clrIdle();
    this.ui.setVisible(true);
    void this.inspect(false);
    this.pos();
    this.schedPos();
  }

  private close(): void {
    this.clrCol();
    this.ui.setPopoverState({ status: "closed" });
    if (this.ui.isVisible()) {
      this.pos();
      if (!this.overPill) this.armIdle();
    }
  }

  private hideImm(): void {
    this.clrTimers();
    this.overPill = false;
    this.ui.setVisible(false);
    this.ui.setPopoverState({ status: "closed" });
  }

  private async inspect(force: boolean): Promise<void> {
    if (!force && this.cached !== null) {
      this.ui.setPopoverState({ status: "ready", data: this.cached });
      return;
    }
    const ep = this.epoch;
    this.ui.setPopoverState({
      status: "loading",
      ...(this.doc.title.length > 0 ? { fallbackTitle: this.doc.title } : {}),
    });
    const videoSrc = extractDirectVideoSrc(this.activeVid);
    try {
      const resp = (await this.tx.sendMessage({
        kind: "vortex.pillInspect",
        pageUrl: this.curUrl,
        title: this.doc.title,
        ...(videoSrc !== undefined ? { videoSrc } : {}),
      })) as PillInspectReply | undefined;
      if (this.disposed || ep !== this.epoch || !this.ui.isPopoverOpen()) return;
      if (resp?.ok === true && resp.result !== undefined) {
        this.cached = resp.result;
        this.ui.setPopoverState({ status: "ready", data: resp.result });
      } else {
        this.ui.setPopoverState({ status: "error", message: resp?.error ?? "" });
      }
    } catch (err: unknown) {
      if (this.disposed || ep !== this.epoch || !this.ui.isPopoverOpen()) return;
      this.ui.setPopoverState({
        status: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async dl(option: MediaStreamOption, subtitleLangs: readonly string[]): Promise<void> {
    const inspected = this.cached;
    if (inspected === null) return;
    const ep = this.epoch;
    this.ui.setPopoverState({
      status: "ready",
      data: inspected,
      downloadingFormatId: option.formatId,
    });
    try {
      const resp = (await this.tx.sendMessage({
        kind: "vortex.pillDownload",
        pageUrl: inspected.pageUrl,
        mediaUrl: inspected.mediaUrl,
        formatId: option.formatId,
        subtitleLangs,
        title: inspected.title,
        mediaKind: inspected.resolvedKind,
        isPlaylist: inspected.isPlaylist,
      })) as PillDownloadReply | undefined;
      if (this.disposed || ep !== this.epoch || !this.ui.isPopoverOpen() || !this.ui.isVisible()) {
        return;
      }
      if (resp?.ok === true) {
        this.ui.setPopoverState({
          status: "added",
          title: resp.ack?.title ?? inspected.title,
          formatLabel: option.label,
        });
        this.clrCol();
        this.colT = setTimeout(() => {
          this.colT = null;
          if (!this.disposed && ep === this.epoch) this.close();
        }, CONFIRM_COLLAPSE_MS);
      } else {
        this.ui.setPopoverState({ status: "error", message: resp?.error ?? "" });
      }
    } catch (err: unknown) {
      if (this.disposed || ep !== this.epoch || !this.ui.isPopoverOpen() || !this.ui.isVisible()) {
        return;
      }
      this.ui.setPopoverState({
        status: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async excludeSite(): Promise<void> {
    try {
      await this.tx.sendMessage({ kind: "vortex.pillExcludeSite" });
    } catch {
      // Dismiss cleanly
    }
    if (!this.disposed) {
      this.eligible = false;
      this.teardown();
    }
  }

  private armIdle(): void {
    this.clrIdle();
    this.idleT = setTimeout(() => {
      this.idleT = null;
      if (!this.disposed && !this.ui.isPopoverOpen() && !this.overPill) this.ui.setVisible(false);
    }, IDLE_AUTO_HIDE_MS);
  }

  private clrIdle(): void {
    if (this.idleT !== null) {
      clearTimeout(this.idleT);
      this.idleT = null;
    }
  }

  private clrCol(): void {
    if (this.colT !== null) {
      clearTimeout(this.colT);
      this.colT = null;
    }
  }

  private clrTimers(): void {
    this.clrIdle();
    this.clrCol();
    if (this.rafId !== null) {
      if (typeof this.win.cancelAnimationFrame === "function")
        this.win.cancelAnimationFrame(this.rafId);
      else clearTimeout(this.rafId as unknown as ReturnType<typeof setTimeout>);
      this.rafId = null;
    }
  }
}
