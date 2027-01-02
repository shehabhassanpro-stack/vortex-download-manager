/**
 * 60 FPS `<canvas>` renderer for the 512-bin segment map (`UI-02`, Blueprint §4.3, `C4-020`).
 *
 * - Supports backward-compatible `variant="single"` (`14px`) and multi-stream `variant="lanes"`
 *   (`72px`, `L = clamp(activeWorkers, 4, 8)` lanes with coalesced completed/active runs and
 *   `3.5px` glowing stream-head dots).
 * - Coalesces redraws through `ResizeObserver` + DPR `matchMedia` + single `requestAnimationFrame`.
 * - Resizes backing store ONLY when `(targetW, targetH)` change (`0` 10 Hz GPU buffer reallocs).
 * - Mirrors horizontally when `document.documentElement.dir === "rtl"` without `Math.ceil` bleed.
 */

import { DARK_PALETTE, LIGHT_PALETTE } from "@vortex/design-tokens";
import { useEffect, useRef } from "react";

interface SegmentBarCanvasProps {
  readonly bins: Uint8Array;
  readonly theme: "light" | "dark";
  readonly ariaLabel: string;
  readonly variant?: "single" | "lanes";
  readonly activeWorkers?: number;
}

const SINGLE_HEIGHT_CSS = 14;
const LANES_HEIGHT_CSS = 72;
const LANE_BAR_HEIGHT = 5;
const LANE_BAR_GAP = 4;

function resolveDpr(): number {
  const rawDpr = typeof window !== "undefined" ? window.devicePixelRatio : 1;
  return Number.isFinite(rawDpr) && rawDpr > 0 ? Math.min(4, Math.max(1, rawDpr)) : 1;
}

function resolveTrackFill(canvas: HTMLCanvasElement, theme: "light" | "dark"): string {
  if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
    const token = window.getComputedStyle(canvas).getPropertyValue("--vtx-border-subtle").trim();
    if (token.length > 0) return token;
  }
  return theme === "dark" ? "#2E2E2E" : "#E4E4E2";
}

function resolveLaneCount(bins: Uint8Array, activeWorkers?: number): number {
  if (activeWorkers !== undefined && Number.isFinite(activeWorkers) && activeWorkers > 0) {
    return Math.max(4, Math.min(8, Math.round(activeWorkers)));
  }
  let maxWorkerTag = 0;
  for (let i = 0; i < bins.length; i += 1) {
    const state = bins[i] ?? 0;
    if (state >= 2 && state - 1 > maxWorkerTag) {
      maxWorkerTag = state - 1;
    }
  }
  return Math.max(4, Math.min(8, maxWorkerTag || 4));
}

function fillRoundedOrRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  radius: number,
): void {
  if (typeof ctx.roundRect === "function" && typeof ctx.beginPath === "function") {
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, Math.min(radius, w / 2, h / 2));
    ctx.fill();
    return;
  }
  ctx.fillRect(x, y, w, h);
}

function drawSingleBar(
  ctx: CanvasRenderingContext2D,
  bins: Uint8Array,
  width: number,
  height: number,
  trackFill: string,
  theme: "light" | "dark",
  isRtl: boolean,
): void {
  const palette = theme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
  ctx.fillStyle = trackFill;
  ctx.fillRect(0, 0, width, height);

  if (bins.length === 0) return;

  const binWidth = width / bins.length;
  let i = 0;
  while (i < bins.length) {
    const state = bins[i] ?? 0;
    if (state === 0) {
      i += 1;
      continue;
    }
    const kind = state === 1 ? 1 : 2;
    let end = i + 1;
    while (end < bins.length) {
      const next = bins[end] ?? 0;
      const nextKind = next === 0 ? 0 : next === 1 ? 1 : 2;
      if (nextKind !== kind) break;
      end += 1;
    }

    const x0 = Math.floor(i * binWidth);
    const x1 = Math.max(x0 + 1, Math.floor(end * binWidth));
    const drawW = x1 - x0;
    const drawX = isRtl ? Math.max(0, width - x1) : x0;

    ctx.fillStyle = kind === 1 ? palette.brandAccent : palette.brandPrimary;
    ctx.fillRect(drawX, 0, drawW, height);
    i = end;
  }
}

function drawMultiLaneBars(
  ctx: CanvasRenderingContext2D,
  bins: Uint8Array,
  width: number,
  height: number,
  trackFill: string,
  theme: "light" | "dark",
  isRtl: boolean,
  activeWorkers?: number,
): void {
  const palette = theme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
  const completedFill = theme === "dark" ? "#A3A39E" : "#787872";
  const activeFill = palette.brandAccent;

  if (typeof ctx.clearRect === "function") {
    ctx.clearRect(0, 0, width, height);
  }

  const laneCount = resolveLaneCount(bins, activeWorkers);
  const totalLanesH = laneCount * LANE_BAR_HEIGHT + (laneCount - 1) * LANE_BAR_GAP;
  const startY = Math.max(0, Math.floor((height - totalLanesH) / 2));

  for (let lane = 0; lane < laneCount; lane += 1) {
    const y = startY + lane * (LANE_BAR_HEIGHT + LANE_BAR_GAP);
    ctx.fillStyle = trackFill;
    fillRoundedOrRect(ctx, 0, y, width, LANE_BAR_HEIGHT, LANE_BAR_HEIGHT / 2);

    if (bins.length === 0) continue;

    const binStart = Math.floor((lane * bins.length) / laneCount);
    const binEnd = Math.floor(((lane + 1) * bins.length) / laneCount);
    const laneBins = Math.max(1, binEnd - binStart);
    const binW = width / laneBins;

    let furthestActive = -1;
    let j = 0;
    while (j < laneBins) {
      const state = bins[binStart + j] ?? 0;
      if (state === 0) {
        j += 1;
        continue;
      }
      const kind = state === 1 ? 1 : 2;
      let runEnd = j + 1;
      while (runEnd < laneBins) {
        const next = bins[binStart + runEnd] ?? 0;
        const nextKind = next === 0 ? 0 : next === 1 ? 1 : 2;
        if (nextKind !== kind) break;
        runEnd += 1;
      }

      const x0 = Math.floor(j * binW);
      const x1 = Math.max(x0 + 1, Math.floor(runEnd * binW));
      const drawW = x1 - x0;
      const drawX = isRtl ? Math.max(0, width - x1) : x0;

      ctx.fillStyle = kind === 1 ? completedFill : activeFill;
      fillRoundedOrRect(ctx, drawX, y, drawW, LANE_BAR_HEIGHT, 2.5);

      if (kind === 2) {
        furthestActive = runEnd - 1;
      }
      j = runEnd;
    }

    // 3.5px glowing stream-head dot at furthest active frontier (mirrored in RTL)
    if (
      furthestActive >= 0 &&
      typeof ctx.arc === "function" &&
      typeof ctx.beginPath === "function"
    ) {
      const rawX = ((furthestActive + 1) / laneBins) * width;
      const mirroredX = isRtl ? width - rawX : rawX;
      const cx = Math.max(3.5, Math.min(width - 3.5, mirroredX));
      const cy = y + LANE_BAR_HEIGHT / 2;

      ctx.save?.();
      ctx.globalAlpha = 0.35;
      ctx.fillStyle = activeFill;
      ctx.beginPath();
      ctx.arc(cx, cy, 3.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore?.();

      ctx.fillStyle = activeFill;
      ctx.beginPath();
      ctx.arc(cx, cy, 2.4, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#F3F3F2";
      ctx.beginPath();
      ctx.arc(cx, cy, 1.35, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

function drawSegmentBar(
  canvas: HTMLCanvasElement,
  bins: Uint8Array,
  theme: "light" | "dark",
  variant: "single" | "lanes",
  activeWorkers?: number,
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const dpr = resolveDpr();
  const width = Math.max(1, canvas.clientWidth || 512);
  const height = variant === "lanes" ? LANES_HEIGHT_CSS : SINGLE_HEIGHT_CSS;
  const targetW = Math.floor(width * dpr);
  const targetH = Math.floor(height * dpr);

  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const trackFill = resolveTrackFill(canvas, theme);
  const isRtl = typeof document !== "undefined" && document.documentElement.dir === "rtl";

  if (variant === "lanes") {
    drawMultiLaneBars(ctx, bins, width, height, trackFill, theme, isRtl, activeWorkers);
  } else {
    drawSingleBar(ctx, bins, width, height, trackFill, theme, isRtl);
  }
}

export function SegmentBarCanvas({
  bins,
  theme,
  ariaLabel,
  variant = "single",
  activeWorkers,
}: SegmentBarCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas === null) return undefined;

    let rafId: number | null = null;
    const scheduleDraw = (): void => {
      if (rafId !== null) return;
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        rafId = window.requestAnimationFrame(() => {
          rafId = null;
          drawSegmentBar(canvas, bins, theme, variant, activeWorkers);
        });
      } else {
        drawSegmentBar(canvas, bins, theme, variant, activeWorkers);
      }
    };

    scheduleDraw();

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(() => scheduleDraw());
      observer.observe(canvas);
    }

    let dprMedia: MediaQueryList | null = null;
    const bindDprMedia = (): void => {
      dprMedia?.removeEventListener?.("change", onDprChange);
      if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
        dprMedia = window.matchMedia(`(resolution: ${resolveDpr()}dppx)`);
        dprMedia.addEventListener?.("change", onDprChange);
      }
    };
    const onDprChange = (): void => {
      scheduleDraw();
      bindDprMedia();
    };
    bindDprMedia();

    return () => {
      observer?.disconnect();
      dprMedia?.removeEventListener?.("change", onDprChange);
      if (
        rafId !== null &&
        typeof window !== "undefined" &&
        typeof window.cancelAnimationFrame === "function"
      ) {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [activeWorkers, bins, theme, variant]);

  const className = variant === "lanes" ? "vtx-canvas-bar-lanes" : "vtx-canvas-bar";
  return <canvas ref={canvasRef} className={className} role="img" aria-label={ariaLabel} />;
}
