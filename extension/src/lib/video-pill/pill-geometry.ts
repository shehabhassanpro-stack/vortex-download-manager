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
 * in both LTR (`en`) and RTL (`ar`).
 */
export function computePillAnchorCoords(
  rect: VideoRectLike,
  viewportWidth: number,
  viewportHeight: number,
  direction: "ltr" | "rtl",
): PillAnchorCoords {
  const safeVw = Math.max(120, viewportWidth);
  const safeVh = Math.max(120, viewportHeight);
  const blockStartPx = clamp(rect.top + 12, 8, Math.max(8, safeVh - 48));
  const rawInlineEnd = direction === "rtl" ? rect.left + 12 : safeVw - rect.right + 12;
  const inlineEndPx = clamp(rawInlineEnd, 8, Math.max(8, safeVw - 48));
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
  const cs = win.getComputedStyle(el);
  return cs.display !== "none" && cs.visibility !== "hidden" && cs.opacity !== "0";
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
  private readonly callbacks: VideoTrackerCallbacks;
  private readonly trackedVideos = new Set<HTMLVideoElement>();
  private readonly intersectingVideos = new Set<HTMLVideoElement>();
  private mutationObserver: MutationObserver | null = null;
  private intersectionObserver: IntersectionObserver | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private active = false;

  public constructor(win: Window, doc: Document, callbacks: VideoTrackerCallbacks) {
    this.win = win;
    this.doc = doc;
    this.callbacks = callbacks;
  }

  public isRunning(): boolean {
    return this.active;
  }

  public isIntersecting(video: HTMLVideoElement): boolean {
    return this.intersectingVideos.has(video);
  }

  public start(): void {
    if (this.active) {
      return;
    }
    this.active = true;

    const IntersectionObsCtor = (
      this.win as unknown as { readonly IntersectionObserver?: typeof IntersectionObserver }
    ).IntersectionObserver;
    if (typeof IntersectionObsCtor === "function") {
      this.intersectionObserver = new IntersectionObsCtor(
        (entries) => this.handleIntersectionEntries(entries),
        { threshold: [0, 0.15, 0.5] },
      );
    }

    const ResizeObsCtor = (
      this.win as unknown as { readonly ResizeObserver?: typeof ResizeObserver }
    ).ResizeObserver;
    if (typeof ResizeObsCtor === "function") {
      this.resizeObserver = new ResizeObsCtor((entries) => this.handleResizeEntries(entries));
    }

    const MutationObsCtor = (
      this.win as unknown as { readonly MutationObserver?: typeof MutationObserver }
    ).MutationObserver;
    const rootNode = this.doc.documentElement ?? this.doc.body;
    if (typeof MutationObsCtor === "function" && rootNode !== null) {
      this.mutationObserver = new MutationObsCtor((records) => this.handleMutations(records));
      this.mutationObserver.observe(rootNode, { childList: true, subtree: true });
    }

    this.scan();
  }

  public stop(): void {
    this.active = false;
    this.mutationObserver?.disconnect();
    this.mutationObserver = null;
    this.intersectionObserver?.disconnect();
    this.intersectionObserver = null;
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.trackedVideos.clear();
    this.intersectingVideos.clear();
  }

  public scan(): void {
    if (!this.active || typeof this.doc.querySelectorAll !== "function") {
      return;
    }
    for (const el of this.doc.querySelectorAll("video")) {
      this.trackVideo(el as HTMLVideoElement);
    }
  }

  public findQualifyingVideoNear(clientX: number, clientY: number): HTMLVideoElement | null {
    let best: HTMLVideoElement | null = null;
    let bestArea = -1;

    for (const video of this.intersectingVideos) {
      if (!isElementVisuallyRendered(this.win, video)) {
        continue;
      }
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

  private trackVideo(video: HTMLVideoElement): void {
    if (this.trackedVideos.has(video)) {
      return;
    }
    this.trackedVideos.add(video);
    if (this.intersectionObserver !== null) {
      this.intersectionObserver.observe(video);
    } else {
      const rect = video.getBoundingClientRect();
      if (isRectInViewport(rect, this.win.innerWidth, this.win.innerHeight)) {
        this.intersectingVideos.add(video);
        if (isQualifyingVideoRect(rect)) {
          this.callbacks.onQualifyingVisible(video);
        }
      }
    }
    this.resizeObserver?.observe(video);
  }

  private untrackVideo(video: HTMLVideoElement): void {
    if (!this.trackedVideos.delete(video)) {
      return;
    }
    this.intersectingVideos.delete(video);
    this.intersectionObserver?.unobserve(video);
    this.resizeObserver?.unobserve(video);
    this.callbacks.onVideoHiddenOrRemoved(video);
  }

  private handleMutations(records: readonly MutationRecord[]): void {
    const host = this.callbacks.getHostElement();
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (node !== host) {
          collectVideosFromNode(node, (v) => this.trackVideo(v));
        }
      }
      for (const node of record.removedNodes) {
        if (node !== host) {
          collectVideosFromNode(node, (v) => this.untrackVideo(v));
        }
      }
    }
  }

  private handleIntersectionEntries(entries: readonly IntersectionObserverEntry[]): void {
    for (const entry of entries) {
      const video = entry.target as HTMLVideoElement;
      if (!this.trackedVideos.has(video)) {
        continue;
      }
      if (entry.isIntersecting && entry.intersectionRatio > 0) {
        this.intersectingVideos.add(video);
        if (isQualifyingVideoRect(video.getBoundingClientRect())) {
          this.callbacks.onQualifyingVisible(video);
        }
      } else {
        this.intersectingVideos.delete(video);
        this.callbacks.onVideoHiddenOrRemoved(video);
      }
    }
  }

  private handleResizeEntries(entries: readonly ResizeObserverEntry[]): void {
    for (const entry of entries) {
      const video = entry.target as HTMLVideoElement;
      if (!this.trackedVideos.has(video)) {
        continue;
      }
      const rect = video.getBoundingClientRect();
      if (this.intersectingVideos.has(video) && isQualifyingVideoRect(rect)) {
        this.callbacks.onQualifyingVisible(video);
      }
      this.callbacks.onVideoResized(video, rect);
    }
  }
}

function collectVideosFromNode(node: Node, visit: (video: HTMLVideoElement) => void): void {
  const elem = node as Partial<Element>;
  if (typeof elem.tagName === "string" && elem.tagName.toUpperCase() === "VIDEO") {
    visit(node as HTMLVideoElement);
    return;
  }
  if (typeof elem.querySelectorAll === "function") {
    for (const nested of elem.querySelectorAll("video")) {
      visit(nested as HTMLVideoElement);
    }
  }
}
