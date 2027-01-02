/**
 * Pure geometry, video-candidate filtering, fullscreen/PiP detection, and zero-polling
 * observer tracker (`MutationObserver` + `IntersectionObserver` + `ResizeObserver`) for
 * the Floating Video Pill (`P2-T10` / `C4-056` / `C4-057`).
 */

import { isAllowedTransferUrl, type CaptureRules } from "@vortex/protocol";
import {
  getElementChildren,
  getElementShadowRoot,
  getVendorFullscreenElement,
  getWindowObservers,
  hasQuerySelectorAll,
  isVideoElement,
} from "../dom-guards";
import { isUrlEligibleForCaptureRules } from "../format-utils";
import type { PillAnchorCoords } from "./pill-ui";

const MIN_VIDEO_WIDTH_PX = 240;
const MIN_VIDEO_HEIGHT_PX = 135;
const POINTER_PROXIMITY_PX = 24;
const POPOVER_MAX_WIDTH_PX = 320;
const POPOVER_MAX_HEIGHT_PX = 420;
const MIN_VISIBILITY_OPACITY = 0.05;

export interface VideoRectLike {
  readonly top: number;
  readonly bottom: number;
  readonly left: number;
  readonly right: number;
  readonly width: number;
  readonly height: number;
}

interface VideoTrackerCallbacks {
  readonly getHostElement: () => Element;
  readonly onQualifyingVisible: (video: HTMLVideoElement) => void;
  readonly onVideoHiddenOrRemoved: (video: HTMLVideoElement) => void;
  readonly onVideoResized: (video: HTMLVideoElement, rect: VideoRectLike) => void;
  readonly onHostDetached?: () => void;
}

export function isQualifyingVideoRect(rect: VideoRectLike): boolean {
  return (
    Number.isFinite(rect.width) &&
    Number.isFinite(rect.height) &&
    rect.width >= MIN_VIDEO_WIDTH_PX &&
    rect.height >= MIN_VIDEO_HEIGHT_PX
  );
}

export function isPageEligibleForPill(rules: CaptureRules, locationHref: string): boolean {
  return isUrlEligibleForCaptureRules(rules, locationHref);
}

export function isFullscreenOrPipActive(doc: Document): boolean {
  return (
    doc.fullscreenElement != null ||
    getVendorFullscreenElement(doc) !== null ||
    doc.pictureInPictureElement != null
  );
}

/**
 * Computes CSS Logical anchor coordinates (`inset-block-start` & `inset-inline-end`)
 * placing the floating pill at the top-inline-end corner of the active `<video>` rect
 * in both LTR (`en`) and RTL (`ar`), clamping open `320x420` popovers inside viewport client bounds.
 */
export function computePillAnchorCoords(
  rect: VideoRectLike,
  viewportWidth: number,
  viewportHeight: number,
  direction: "ltr" | "rtl",
  popoverOpen = false,
): PillAnchorCoords {
  const safeVw = Math.max(120, viewportWidth);
  const safeVh = Math.max(120, viewportHeight);
  const reservedH = popoverOpen ? Math.min(POPOVER_MAX_HEIGHT_PX, safeVh - 16) : 48;
  const reservedW = popoverOpen ? Math.min(POPOVER_MAX_WIDTH_PX, safeVw - 16) : 48;
  const blockStartPx = clamp(rect.top + 12, 8, Math.max(8, safeVh - reservedH));
  const rawInlineEnd = direction === "rtl" ? rect.left + 12 : safeVw - rect.right + 12;
  const inlineEndPx = clamp(rawInlineEnd, 8, Math.max(8, safeVw - reservedW));
  return { blockStartPx, inlineEndPx };
}

export function extractDirectVideoSrc(video: HTMLVideoElement | null): string | undefined {
  if (video === null) return undefined;
  const candidates: string[] = [];
  if (typeof video.currentSrc === "string" && video.currentSrc.length > 0) {
    candidates.push(video.currentSrc);
  }
  if (typeof video.src === "string" && video.src.length > 0) candidates.push(video.src);
  if (typeof video.querySelectorAll === "function") {
    for (const srcEl of video.querySelectorAll<HTMLSourceElement>("source[src]")) {
      if (typeof srcEl.src === "string" && srcEl.src.length > 0) candidates.push(srcEl.src);
    }
  }
  return candidates.find((c) => isAllowedTransferUrl(c));
}

export function isRectInViewport(
  rect: VideoRectLike,
  viewportWidth: number,
  viewportHeight: number,
): boolean {
  return (
    rect.bottom > 0 && rect.top < viewportHeight && rect.right > 0 && rect.left < viewportWidth
  );
}

export function isElementVisuallyRendered(win: Window, el: Element): boolean {
  if (typeof win.getComputedStyle !== "function") return true;
  let cursor: Element | null = el;
  let hops = 0;
  while (cursor !== null && hops < 32) {
    const cs = win.getComputedStyle(cursor);
    const opacity = Number.parseFloat(cs.opacity || "1");
    if (
      cs.display === "none" ||
      cs.visibility === "hidden" ||
      (Number.isFinite(opacity) && opacity < MIN_VISIBILITY_OPACITY)
    ) {
      return false;
    }
    cursor = cursor.parentElement ?? null;
    hops += 1;
  }
  return true;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

function isPointNearRect(x: number, y: number, rect: VideoRectLike, marginPx: number): boolean {
  return (
    x >= rect.left - marginPx &&
    x <= rect.right + marginPx &&
    y >= rect.top - marginPx &&
    y <= rect.bottom + marginPx
  );
}

/** Zero-polling DOM tracker watching `<video>` lifecycle, visibility, and resize events. */
export class VideoCandidateTracker {
  private readonly win: Window;
  private readonly doc: Document;
  private readonly cb: VideoTrackerCallbacks;
  private readonly tracked = new Set<HTMLVideoElement>();
  private readonly visible = new Set<HTMLVideoElement>();
  private mo: MutationObserver | null = null;
  private io: IntersectionObserver | null = null;
  private ro: ResizeObserver | null = null;
  private active = false;

  public constructor(win: Window, doc: Document, callbacks: VideoTrackerCallbacks) {
    this.win = win;
    this.doc = doc;
    this.cb = callbacks;
  }

  public isRunning(): boolean {
    return this.active;
  }

  public isIntersecting(video: HTMLVideoElement): boolean {
    return this.visible.has(video);
  }

  public start(): void {
    if (this.active) return;
    this.active = true;
    const observers = getWindowObservers(this.win);
    if (observers.IntersectionObserver !== undefined) {
      this.io = new observers.IntersectionObserver((e) => this.onIo(e), {
        threshold: [0, 0.15, 0.5],
      });
    }
    if (observers.ResizeObserver !== undefined) {
      this.ro = new observers.ResizeObserver((e) => this.onRo(e));
    }
    const rootNode = this.doc.documentElement ?? this.doc.body;
    if (observers.MutationObserver !== undefined && rootNode !== null) {
      this.mo = new observers.MutationObserver((r) => this.onMo(r));
      this.mo.observe(rootNode, { childList: true, subtree: true });
    }
    this.scan();
  }

  public stop(): void {
    this.active = false;
    this.mo?.disconnect();
    this.mo = null;
    this.io?.disconnect();
    this.io = null;
    this.ro?.disconnect();
    this.ro = null;
    this.tracked.clear();
    this.visible.clear();
  }

  public scan(): void {
    if (!this.active) return;
    const rootNode = this.doc.documentElement ?? this.doc.body;
    if (rootNode !== null) {
      collectVideosFromNode(rootNode, (v) => this.track(v));
    } else if (typeof this.doc.querySelectorAll === "function") {
      for (const el of this.doc.querySelectorAll("video")) {
        if (isVideoElement(el)) this.track(el);
      }
    }
  }

  public findQualifyingVideoNear(clientX: number, clientY: number): HTMLVideoElement | null {
    let best: HTMLVideoElement | null = null;
    let bestArea = -1;
    for (const video of this.visible) {
      if (!isElementVisuallyRendered(this.win, video)) continue;
      const rect = video.getBoundingClientRect();
      if (
        !isQualifyingVideoRect(rect) ||
        !isRectInViewport(rect, this.win.innerWidth, this.win.innerHeight) ||
        !isPointNearRect(clientX, clientY, rect, POINTER_PROXIMITY_PX)
      ) {
        continue;
      }
      const area = rect.width * rect.height;
      if (area > bestArea) {
        bestArea = area;
        best = video;
      }
    }
    return best;
  }

  private track(video: HTMLVideoElement): void {
    if (this.tracked.has(video)) return;
    this.tracked.add(video);
    if (this.io !== null) {
      this.io.observe(video);
    } else {
      const rect = video.getBoundingClientRect();
      if (isRectInViewport(rect, this.win.innerWidth, this.win.innerHeight)) {
        this.visible.add(video);
        if (isQualifyingVideoRect(rect)) this.cb.onQualifyingVisible(video);
      }
    }
    this.ro?.observe(video);
  }

  private untrack(video: HTMLVideoElement): void {
    if (!this.tracked.delete(video)) return;
    this.visible.delete(video);
    this.io?.unobserve(video);
    this.ro?.unobserve(video);
    this.cb.onVideoHiddenOrRemoved(video);
  }

  private onMo(records: readonly MutationRecord[]): void {
    const host = this.cb.getHostElement();
    for (const r of records) {
      for (const n of r.addedNodes) {
        if (n !== host) collectVideosFromNode(n, (v) => this.track(v));
      }
      for (const n of r.removedNodes) {
        if (n === host) this.cb.onHostDetached?.();
        else collectVideosFromNode(n, (v) => this.untrack(v));
      }
    }
  }

  private onIo(entries: readonly IntersectionObserverEntry[]): void {
    for (const e of entries) {
      if (!isVideoElement(e.target) || !this.tracked.has(e.target)) continue;
      if (e.isIntersecting && e.intersectionRatio > 0) {
        this.visible.add(e.target);
        if (isQualifyingVideoRect(e.target.getBoundingClientRect())) {
          this.cb.onQualifyingVisible(e.target);
        }
      } else {
        this.visible.delete(e.target);
        this.cb.onVideoHiddenOrRemoved(e.target);
      }
    }
  }

  private onRo(entries: readonly ResizeObserverEntry[]): void {
    for (const e of entries) {
      if (!isVideoElement(e.target) || !this.tracked.has(e.target)) continue;
      const rect = e.target.getBoundingClientRect();
      if (this.visible.has(e.target) && isQualifyingVideoRect(rect)) {
        this.cb.onQualifyingVisible(e.target);
      }
      this.cb.onVideoResized(e.target, rect);
    }
  }
}

function collectVideosFromNode(
  node: Node,
  visit: (video: HTMLVideoElement) => void,
  depth = 0,
): void {
  if (depth > 8) return;
  if (isVideoElement(node)) {
    visit(node);
    return;
  }
  if (hasQuerySelectorAll(node)) {
    const list = node.querySelectorAll("video");
    for (let i = 0; i < list.length; i += 1) {
      const nested = list[i];
      if (isVideoElement(nested)) visit(nested);
    }
  }
  const ownShadow = getElementShadowRoot(node);
  if (ownShadow !== null) collectVideosFromNode(ownShadow, visit, depth + 1);

  const children = getElementChildren(node);
  if (children !== undefined) {
    for (let i = 0; i < children.length; i += 1) {
      const child = children[i];
      if (child === undefined) continue;
      const childShadow = getElementShadowRoot(child);
      if (childShadow !== null) {
        collectVideosFromNode(childShadow, visit, depth + 1);
      } else if (depth < 6) {
        collectOpenShadowVideos(child, visit, depth + 1);
      }
    }
  }
}

function collectOpenShadowVideos(
  root: Element,
  visit: (video: HTMLVideoElement) => void,
  depth: number,
): void {
  if (depth > 8) return;
  const children = getElementChildren(root);
  if (children === undefined) return;
  for (let i = 0; i < children.length; i += 1) {
    const child = children[i];
    if (child === undefined) continue;
    const childShadow = getElementShadowRoot(child);
    if (childShadow !== null) {
      collectVideosFromNode(childShadow, visit, depth + 1);
    } else {
      collectOpenShadowVideos(child, visit, depth + 1);
    }
  }
}
