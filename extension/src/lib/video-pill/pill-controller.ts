/**
 * Floating Video Pill Lifecycle & Zero-Jank Geometry Controller (`P2-T10` / `TH-13` / `SADD §8.8`).
 *
 * Coordinates:
 * - Zero-polling `VideoCandidateTracker` (`>= 240x135`, visible in viewport, respecting `excludedHosts`).
 * - `requestAnimationFrame`-coalesced logical positioning (recomputed ONLY while visible).
 * - Calm `2,500 ms` idle auto-hide when popover is closed, staying visible on hover or expanded popover.
 * - Immediate hide on Fullscreen (`fullscreenchange`) or Picture-in-Picture (`pictureInPictureElement`).
 * - Clean SPA state reset on URL transitions & live bilingual `en` LTR / `ar` RTL sync on `settings.changed`.
 */

import type {
  CaptureRules,
  MediaDownloadAck,
  MediaInspectResp,
  MediaStreamOption,
} from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../capture-engine";
import {
  DEFAULT_LOCALE,
  localeDirection,
  normalizeLocale,
  type ExtensionLocale,
} from "../i18n";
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
  private readonly transport: PillMessageTransport;
  private readonly getLocationHref: () => string;
  private readonly ui: ClosedShadowPillUi;
  private readonly tracker: VideoCandidateTracker;

  private rules: CaptureRules;
  private locale: ExtensionLocale;
  private currentUrl: string;
  private pageEligible: boolean;
  private disposed = false;

  private activeVideo: HTMLVideoElement | null = null;
  private isPointerOverPill = false;
  private navigationEpoch = 0;
  private cachedInspect: MediaInspectResp | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private collapseTimer: ReturnType<typeof setTimeout> | null = null;
  private rafId: number | null = null;
  private listenersAttached = false;

  public constructor(options: VideoPillControllerOptions = {}) {
    this.win = options.win ?? window;
    this.doc = options.doc ?? document;
    this.transport = options.transport ?? {
      sendMessage: (msg) => chrome.runtime.sendMessage(msg),
    };
    this.getLocationHref = options.getLocationHref ?? (() => this.win.location.href);
    this.rules = options.initialRules ?? DEFAULT_CAPTURE_RULES;
    this.locale = normalizeLocale(options.initialLocale ?? DEFAULT_LOCALE);
    this.currentUrl = this.getLocationHref();
    this.pageEligible = isPageEligibleForPill(this.rules, this.currentUrl);

    this.ui = new ClosedShadowPillUi(
      this.doc,
      {
        onTriggerActivate: () => this.handleTriggerActivate(),
        onClose: () => this.closePopover(),
        onRetry: () => {
          void this.runInspect(true);
        },
        onSelectQuality: (option, subtitleLangs) => {
          void this.runDownload(option, subtitleLangs);
        },
        onExcludeSite: () => {
          void this.runExcludeSite();
        },
        onHoverChange: (hovered) => this.handlePillHoverChange(hovered),
      },
      this.locale,
    );

    this.tracker = new VideoCandidateTracker(this.win, this.doc, {
      getHostElement: () => this.ui.getHostElement(),
      onQualifyingVisible: (video) => this.ensureMountedIfQualifying(video),
      onVideoHiddenOrRemoved: (video) => {
        if (this.activeVideo === video) {
          this.activeVideo = null;
          if (!this.ui.isPopoverOpen()) {
            this.clearIdleTimer();
            this.ui.setVisible(false);
          }
        }
      },
      onVideoResized: (video, rect) => {
        if (video !== this.activeVideo) {
          return;
        }
        if (!isQualifyingVideoRect(rect)) {
          this.closePopover();
          this.clearIdleTimer();
          this.ui.setVisible(false);
        } else if (this.ui.isVisible() || this.ui.isPopoverOpen()) {
          this.scheduleReposition();
        }
      },
    });
  }

  public start(): void {
    if (this.disposed) {
      return;
    }
    this.attachGlobalListeners();
    if (this.pageEligible) {
      this.tracker.start();
    }
  }

  /**
   * Synchronizes live `CaptureRules` and UI language (`en` LTR / `ar` RTL) from Core
   * `settings.changed` or Extension Popup/Options updates.
   */
  public applySettings(nextRules: CaptureRules, nextLocale?: ExtensionLocale): void {
    if (this.disposed) {
      return;
    }
    this.rules = nextRules;
    if (nextLocale !== undefined) {
      this.locale = normalizeLocale(nextLocale);
      this.ui.setLocale(this.locale);
    }
    this.pageEligible = isPageEligibleForPill(this.rules, this.currentUrl);

    if (!this.pageEligible) {
      this.teardownActiveState();
      return;
    }
    if (!this.tracker.isRunning()) {
      this.tracker.start();
    } else if (this.ui.isVisible() || this.ui.isPopoverOpen()) {
      this.scheduleReposition();
    }
  }

  /**
   * Resets inspected media state cleanly on SPA transitions (`yt-navigate-finish`, `popstate`, etc.).
   */
  public handleUrlChange(nextUrl: string): void {
    if (this.disposed || nextUrl === this.currentUrl) {
      return;
    }
    this.currentUrl = nextUrl;
    this.navigationEpoch += 1;
    this.cachedInspect = null;
    this.clearCollapseTimer();
    this.ui.setPopoverState({ status: "closed" });

    this.pageEligible = isPageEligibleForPill(this.rules, this.currentUrl);
    if (!this.pageEligible) {
      this.teardownActiveState();
      return;
    }
    if (!this.tracker.isRunning()) {
      this.tracker.start();
    } else {
      this.tracker.scan();
    }
  }

  public rescanVideos(): void {
    if (!this.disposed && this.pageEligible) {
      this.tracker.scan();
    }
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
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.detachGlobalListeners();
    this.teardownActiveState();
  }

  private teardownActiveState(): void {
    this.tracker.stop();
    this.clearAllTimers();
    this.isPointerOverPill = false;
    this.activeVideo = null;
    this.cachedInspect = null;
    this.ui.unmount();
  }

  private readonly onPointerMove = (event: PointerEvent): void => {
    if (!this.pageEligible || isFullscreenOrPipActive(this.doc) || this.isPointerOverPill) {
      return;
    }
    const matched = this.tracker.findQualifyingVideoNear(event.clientX, event.clientY);
    if (matched === null) {
      return;
    }
    if (this.activeVideo !== matched) {
      this.activeVideo = matched;
      if (!this.ui.isPopoverOpen()) {
        this.cachedInspect = null;
      }
    }
    this.ensureMountedIfQualifying(matched);
    if (!this.ui.isMounted()) {
      return;
    }
    this.ui.setVisible(true);
    this.scheduleReposition();
    if (!this.ui.isPopoverOpen()) {
      this.resetIdleTimer();
    }
  };

  private readonly onOutsidePointerDown = (event: Event): void => {
    if (this.ui.isPopoverOpen() && event.target !== this.ui.getHostElement()) {
      this.closePopover();
    }
  };

  private readonly onFullscreenOrPipChange = (): void => {
    if (isFullscreenOrPipActive(this.doc)) {
      this.hideImmediatelyForImmersiveMode();
    }
  };

  private readonly onViewportTransform = (): void => {
    if (this.ui.isVisible() || this.ui.isPopoverOpen()) {
      this.scheduleReposition();
    }
  };

  private attachGlobalListeners(): void {
    if (this.listenersAttached) {
      return;
    }
    this.listenersAttached = true;
    this.win.addEventListener("pointermove", this.onPointerMove, { passive: true });
    this.win.addEventListener("pointerdown", this.onOutsidePointerDown, { capture: true });
    this.win.addEventListener("scroll", this.onViewportTransform, { capture: true, passive: true });
    this.win.addEventListener("resize", this.onViewportTransform, { passive: true });
    this.doc.addEventListener("fullscreenchange", this.onFullscreenOrPipChange);
    this.doc.addEventListener("webkitfullscreenchange", this.onFullscreenOrPipChange);
    this.doc.addEventListener("enterpictureinpicture", this.onFullscreenOrPipChange, true);
    this.doc.addEventListener("leavepictureinpicture", this.onFullscreenOrPipChange, true);
  }

  private detachGlobalListeners(): void {
    if (!this.listenersAttached) {
      return;
    }
    this.listenersAttached = false;
    this.win.removeEventListener("pointermove", this.onPointerMove);
    this.win.removeEventListener("pointerdown", this.onOutsidePointerDown, { capture: true });
    this.win.removeEventListener("scroll", this.onViewportTransform, { capture: true });
    this.win.removeEventListener("resize", this.onViewportTransform);
    this.doc.removeEventListener("fullscreenchange", this.onFullscreenOrPipChange);
    this.doc.removeEventListener("webkitfullscreenchange", this.onFullscreenOrPipChange);
    this.doc.removeEventListener("enterpictureinpicture", this.onFullscreenOrPipChange, true);
    this.doc.removeEventListener("leavepictureinpicture", this.onFullscreenOrPipChange, true);
  }

  private ensureMountedIfQualifying(video: HTMLVideoElement): void {
    if (!this.pageEligible || this.ui.isMounted() || isFullscreenOrPipActive(this.doc)) {
      return;
    }
    if (!this.tracker.isIntersecting(video) || !isElementVisuallyRendered(this.win, video)) {
      return;
    }
    if (!isQualifyingVideoRect(video.getBoundingClientRect())) {
      return;
    }
    this.ui.mount();
    if (this.activeVideo === null) {
      this.activeVideo = video;
    }
  }

  private scheduleReposition(): void {
    if (this.rafId !== null || (!this.ui.isVisible() && !this.ui.isPopoverOpen())) {
      return;
    }
    const requestFrame =
      typeof this.win.requestAnimationFrame === "function"
        ? (cb: FrameRequestCallback) => this.win.requestAnimationFrame(cb)
        : (cb: FrameRequestCallback) =>
            this.win.setTimeout(() => cb(Date.now()), 0) as unknown as number;

    this.rafId = requestFrame(() => {
      this.rafId = null;
      this.applyAnchorGeometry();
    });
  }

  private applyAnchorGeometry(): void {
    if (this.disposed || this.activeVideo === null || !this.ui.isMounted()) {
      return;
    }
    if (isFullscreenOrPipActive(this.doc)) {
      this.hideImmediatelyForImmersiveMode();
      return;
    }
    const rect = this.activeVideo.getBoundingClientRect();
    if (
      !isQualifyingVideoRect(rect) ||
      !isRectInViewport(rect, this.win.innerWidth, this.win.innerHeight)
    ) {
      if (!this.ui.isPopoverOpen()) {
        this.clearIdleTimer();
        this.ui.setVisible(false);
      }
      return;
    }
    this.ui.setAnchorPosition(
      computePillAnchorCoords(
        rect,
        this.win.innerWidth,
        this.win.innerHeight,
        localeDirection(this.locale),
      ),
    );
  }

  private handlePillHoverChange(hovered: boolean): void {
    this.isPointerOverPill = hovered;
    if (hovered) {
      this.clearIdleTimer();
    } else if (this.ui.isVisible() && !this.ui.isPopoverOpen()) {
      this.resetIdleTimer();
    }
  }

  private handleTriggerActivate(): void {
    if (isFullscreenOrPipActive(this.doc)) {
      this.hideImmediatelyForImmersiveMode();
      return;
    }
    this.clearCollapseTimer();
    if (this.ui.isPopoverOpen()) {
      this.closePopover();
      return;
    }
    this.clearIdleTimer();
    this.ui.setVisible(true);
    this.scheduleReposition();
    void this.runInspect(false);
  }

  private closePopover(): void {
    this.clearCollapseTimer();
    this.ui.setPopoverState({ status: "closed" });
    if (this.ui.isVisible() && !this.isPointerOverPill) {
      this.resetIdleTimer();
    }
  }

  private hideImmediatelyForImmersiveMode(): void {
    this.clearAllTimers();
    this.isPointerOverPill = false;
    this.ui.setPopoverState({ status: "closed" });
    this.ui.setVisible(false);
  }

  private async runInspect(forceRefresh: boolean): Promise<void> {
    if (!forceRefresh && this.cachedInspect !== null) {
      this.ui.setPopoverState({ status: "ready", data: this.cachedInspect });
      return;
    }
    const epoch = this.navigationEpoch;
    this.ui.setPopoverState({
      status: "loading",
      ...(this.doc.title.length > 0 ? { fallbackTitle: this.doc.title } : {}),
    });

    const videoSrc = extractDirectVideoSrc(this.activeVideo);
    try {
      const resp = (await this.transport.sendMessage({
        kind: "vortex.pillInspect",
        pageUrl: this.currentUrl,
        title: this.doc.title,
        ...(videoSrc !== undefined ? { videoSrc } : {}),
      })) as PillInspectReply | undefined;

      if (this.disposed || epoch !== this.navigationEpoch || !this.ui.isPopoverOpen()) {
        return;
      }
      if (resp?.ok === true && resp.result !== undefined) {
        this.cachedInspect = resp.result;
        this.ui.setPopoverState({ status: "ready", data: resp.result });
      } else {
        this.ui.setPopoverState({ status: "error", message: resp?.error ?? "" });
      }
    } catch (err: unknown) {
      if (this.disposed || epoch !== this.navigationEpoch || !this.ui.isPopoverOpen()) {
        return;
      }
      this.ui.setPopoverState({
        status: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async runDownload(
    option: MediaStreamOption,
    subtitleLangs: readonly string[],
  ): Promise<void> {
    const inspected = this.cachedInspect;
    if (inspected === null) {
      return;
    }
    const epoch = this.navigationEpoch;
    this.ui.setPopoverState({
      status: "ready",
      data: inspected,
      downloadingFormatId: option.formatId,
    });

    try {
      const resp = (await this.transport.sendMessage({
        kind: "vortex.pillDownload",
        pageUrl: inspected.pageUrl,
        mediaUrl: inspected.mediaUrl,
        formatId: option.formatId,
        subtitleLangs,
        title: inspected.title,
        mediaKind: inspected.resolvedKind,
        isPlaylist: inspected.isPlaylist,
      })) as PillDownloadReply | undefined;

      if (this.disposed || epoch !== this.navigationEpoch) {
        return;
      }
      if (resp?.ok === true) {
        this.ui.setPopoverState({
          status: "added",
          title: resp.ack?.title ?? inspected.title,
          formatLabel: option.label,
        });
        this.clearCollapseTimer();
        this.collapseTimer = setTimeout(() => {
          this.collapseTimer = null;
          if (!this.disposed && epoch === this.navigationEpoch) {
            this.closePopover();
          }
        }, CONFIRM_COLLAPSE_MS);
      } else {
        this.ui.setPopoverState({ status: "error", message: resp?.error ?? "" });
      }
    } catch (err: unknown) {
      if (this.disposed || epoch !== this.navigationEpoch) {
        return;
      }
      this.ui.setPopoverState({
        status: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async runExcludeSite(): Promise<void> {
    try {
      await this.transport.sendMessage({ kind: "vortex.pillExcludeSite" });
    } catch {
      // Dismiss cleanly even if the background service worker was transiently busy
    }
    if (!this.disposed) {
      this.pageEligible = false;
      this.teardownActiveState();
    }
  }

  private resetIdleTimer(): void {
    this.clearIdleTimer();
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (!this.disposed && !this.ui.isPopoverOpen() && !this.isPointerOverPill) {
        this.ui.setVisible(false);
      }
    }, IDLE_AUTO_HIDE_MS);
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  }

  private clearCollapseTimer(): void {
    if (this.collapseTimer !== null) {
      clearTimeout(this.collapseTimer);
      this.collapseTimer = null;
    }
  }

  private clearAllTimers(): void {
    this.clearIdleTimer();
    this.clearCollapseTimer();
    if (this.rafId !== null) {
      if (typeof this.win.cancelAnimationFrame === "function") {
        this.win.cancelAnimationFrame(this.rafId);
      } else {
        clearTimeout(this.rafId as unknown as ReturnType<typeof setTimeout>);
      }
      this.rafId = null;
    }
  }
}
