/**
 * Pure geometry, video-candidate filtering, fullscreen/PiP detection, and zero-polling
 * observer tracker (`MutationObserver` + `IntersectionObserver` + `ResizeObserver`) for
 * the Floating Video Pill (`P2-T10`).
 */

import { isAllowedTransferUrl, type CaptureRules } from "@vortex/protocol";
import { ReversedLabelRadixTrie } from "../capture-engine";
import type { PillAnchorCoords } from "./pill-ui";

export const MIN_VIDEO_WIDTH_PX = 240;
export const MIN_VIDEO_HEIGHT_PX = 135;
export const POINTER_PROXIMITY_PX = 24;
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

export interface VideoTrackerCallbacks {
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
  if (!rules.enabled || !isAllowedTransferUrl(locationHref)) {
    return false;
  }
  try {
    const parsed = new URL(locationHref);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    return !new ReversedLabelRadixTrie(rules.excludedHosts).isExcluded(parsed.hostname);
  } catch {
    return false;
  }
}

export function isFullscreenOrPipActive(doc: Document): boolean {
  const extended = doc as Document & {
    readonly webkitFullscreenElement?: Element | null;
    readonly mozFullScreenElement?: Element | null;
  };
  return (
    doc.fullscreenElement != null ||
    extended.webkitFullscreenElement != null ||
    extended.mozFullScreenElement != null ||
    doc.pictureInPictureElement != null
  );
}

/**
 * Computes CSS Logical anchor coordinates (`inset-block-start` & `inset-inline-end`)
 * placing the floating pill neatly at the top-inline-end corner of the active `<video>` rect
 * in both LTR (`en`) and RTL (`ar`), clamping open `320x420` popovers inside viewport client bounds (`C4-053`).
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
  if (video === null) {
    return undefined;
  }
  const candidates: string[] = [];
  if (typeof video.currentSrc === "string" && video.currentSrc.length > 0) {
    candidates.push(video.currentSrc);
  }
  if (typeof video.src === "string" && video.src.length > 0) {
    candidates.push(video.src);
  }
  if (typeof video.querySelectorAll === "function") {
    for (const srcEl of video.querySelectorAll<HTMLSourceElement>("source[src]")) {
      if (typeof srcEl.src === "string" && srcEl.src.length > 0) {
        candidates.push(srcEl.src);
      }
    }
  }
  for (const candidate of candidates) {
    if (isAllowedTransferUrl(candidate)) {
      return candidate;
    }
  }
  return undefined;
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
  if (typeof win.getComputedStyle !== "function") {
    return true;
  }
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

/**
 * Zero-polling DOM tracker watching `<video>` lifecycle, viewport visibility, and size
 * changes via `MutationObserver`, `IntersectionObserver`, and `ResizeObserver`.
 */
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
    const w = this.win as unknown as {
      readonly IntersectionObserver?: typeof IntersectionObserver;
      readonly ResizeObserver?: typeof ResizeObserver;
      readonly MutationObserver?: typeof MutationObserver;
    };
    if (typeof w.IntersectionObserver === "function") {
      this.io = new w.IntersectionObserver((e) => this.onIo(e), { threshold: [0, 0.15, 0.5] });
    }
    if (typeof w.ResizeObserver === "function") {
      this.ro = new w.ResizeObserver((e) => this.onRo(e));
    }
    const rootNode = this.doc.documentElement ?? this.doc.body;
    if (typeof w.MutationObserver === "function" && rootNode !== null) {
      this.mo = new w.MutationObserver((r) => this.onMo(r));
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
      for (const el of this.doc.querySelectorAll("video")) this.track(el as HTMLVideoElement);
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
      const v = e.target as HTMLVideoElement;
      if (!this.tracked.has(v)) continue;
      if (e.isIntersecting && e.intersectionRatio > 0) {
        this.visible.add(v);
        if (isQualifyingVideoRect(v.getBoundingClientRect())) this.cb.onQualifyingVisible(v);
      } else {
        this.visible.delete(v);
        this.cb.onVideoHiddenOrRemoved(v);
      }
    }
  }

  private onRo(entries: readonly ResizeObserverEntry[]): void {
    for (const e of entries) {
      const v = e.target as HTMLVideoElement;
      if (!this.tracked.has(v)) continue;
      const rect = v.getBoundingClientRect();
      if (this.visible.has(v) && isQualifyingVideoRect(rect)) this.cb.onQualifyingVisible(v);
      this.cb.onVideoResized(v, rect);
    }
  }
}

function collectVideosFromNode(
  node: Node,
  visit: (video: HTMLVideoElement) => void,
  depth = 0,
): void {
  if (depth > 8) {
    return;
  }
  const elem = node as Partial<Element> & {
    readonly shadowRoot?: ShadowRoot | null;
    readonly children?: ArrayLike<Element>;
  };
  if (typeof elem.tagName === "string" && elem.tagName.toUpperCase() === "VIDEO") {
    visit(node as HTMLVideoElement);
    return;
  }
  if (typeof elem.querySelectorAll === "function") {
    for (const nested of elem.querySelectorAll("video")) {
      visit(nested as HTMLVideoElement);
    }
  }
  // `C4-053`: Traverse open Shadow Roots inside web components without touching closed shadow roots
  if (elem.shadowRoot != null) {
    collectVideosFromNode(elem.shadowRoot, visit, depth + 1);
  }
  if (elem.children !== undefined) {
    for (let i = 0; i < elem.children.length; i += 1) {
      const child = elem.children[i];
      if (child !== undefined) {
        const childShadow = (child as Element & { readonly shadowRoot?: ShadowRoot | null })
          .shadowRoot;
        if (childShadow != null) {
          collectVideosFromNode(childShadow, visit, depth + 1);
        } else if (child.children !== undefined && child.children.length > 0 && depth < 6) {
          collectOpenShadowVideos(child, visit, depth + 1);
        }
      }
    }
  }
}

function collectOpenShadowVideos(
  root: Element,
  visit: (video: HTMLVideoElement) => void,
  depth: number,
): void {
  if (depth > 8 || root.children === undefined) {
    return;
  }
  for (let i = 0; i < root.children.length; i += 1) {
    const child = root.children[i];
    if (child === undefined) continue;
    const childShadow = (child as Element & { readonly shadowRoot?: ShadowRoot | null }).shadowRoot;
    if (childShadow != null) {
      collectVideosFromNode(childShadow, visit, depth + 1);
    } else if (child.children !== undefined && child.children.length > 0) {
      collectOpenShadowVideos(child, visit, depth + 1);
    }
  }
}
