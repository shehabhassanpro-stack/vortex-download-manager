/**
 * 60 FPS `<canvas>` renderer for the 512-bin segment map (`Design-System.md` §4.2, `C4-020`, `C4-026`).
 *
 * - Coalesces redraws through `ResizeObserver` + DPR `matchMedia` + `requestAnimationFrame`.
 * - Resizes backing store ONLY when `(targetW, targetH)` change (`0` 10 Hz GPU buffer reallocs).
 * - Uses pixel-exact integer bounds (`0` `Math.ceil` bleed over `state === 0` bins).
 * - Mirrors horizontally when `document.documentElement.dir === "rtl"`.
 * - Reads track fill from CSS tokens (`--vtx-border-subtle`) and guards `bins.length === 0`.
 */

import { useEffect, useRef } from "react";
import { DARK_PALETTE, LIGHT_PALETTE } from "@vortex/design-tokens";

interface SegmentBarCanvasProps {
  readonly bins: Uint8Array;
  readonly theme: "light" | "dark";
  readonly ariaLabel: string;
}

function resolveTrackFill(canvas: HTMLCanvasElement, theme: "light" | "dark"): string {
  if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
    const token = window.getComputedStyle(canvas).getPropertyValue("--vtx-border-subtle").trim();
    if (token.length > 0) return token;
  }
  return theme === "dark" ? "rgba(255,255,255,0.08)" : "rgba(15,23,42,0.08)";
}

function drawSegmentBar(
  canvas: HTMLCanvasElement,
  bins: Uint8Array,
  theme: "light" | "dark",
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const palette = theme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
  const rawDpr = typeof window !== "undefined" ? window.devicePixelRatio : 1;
  const dpr = Number.isFinite(rawDpr) && rawDpr > 0 ? Math.min(4, Math.max(1, rawDpr)) : 1;
  const width = Math.max(1, canvas.clientWidth || 512);
  const height = 14;
  const targetW = Math.floor(width * dpr);
  const targetH = Math.floor(height * dpr);

  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = resolveTrackFill(canvas, theme);
  ctx.fillRect(0, 0, width, height);

  if (bins.length === 0) return;

  const isRtl = typeof document !== "undefined" && document.documentElement.dir === "rtl";
  const binWidth = width / bins.length;

  for (let i = 0; i < bins.length; i += 1) {
    const state = bins[i] ?? 0;
    if (state === 0) continue;

    const x0 = Math.floor(i * binWidth);
    const x1 = Math.max(x0 + 1, Math.floor((i + 1) * binWidth));
    const drawW = x1 - x0;
    const drawX = isRtl ? Math.max(0, width - x1) : x0;

    ctx.fillStyle = state === 1 ? palette.brandPrimary : palette.statusActive;
    ctx.fillRect(drawX, 0, drawW, height);
  }
}

export function SegmentBarCanvas({ bins, theme, ariaLabel }: SegmentBarCanvasProps) {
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
          drawSegmentBar(canvas, bins, theme);
        });
      } else {
        drawSegmentBar(canvas, bins, theme);
      }
    };

    scheduleDraw();

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(() => scheduleDraw());
      observer.observe(canvas);
    }

    let dprMedia: MediaQueryList | null = null;
    const onDprChange = (): void => scheduleDraw();
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      const dpr = window.devicePixelRatio || 1;
      dprMedia = window.matchMedia(`(resolution: ${dpr}dppx)`);
      dprMedia.addEventListener?.("change", onDprChange);
    }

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
  }, [bins, theme]);

  return <canvas ref={canvasRef} className="vtx-canvas-bar" role="img" aria-label={ariaLabel} />;
}
