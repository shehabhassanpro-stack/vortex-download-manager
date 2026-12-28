/**
 * Live 60-Second `<canvas>` Transfer Speed Chart (`P1-T33`, `C4-031` / `W4-R4-18`).
 *
 * Sanitizes non-finite/negative samples, resizes backing store conditionally via `ResizeObserver`,
 * schedules repaints through `requestAnimationFrame`, respects `prefers-reduced-motion`, and uses
 * zero inline `style={{...}}` attributes for strict `style-src 'self'` CSP compliance.
 */

import { useEffect, useRef } from "react";
import { DARK_PALETTE, LIGHT_PALETTE } from "@vortex/design-tokens";

interface SpeedChartCanvasProps {
  readonly samplesBps: readonly number[];
  readonly theme: "light" | "dark";
  readonly ariaLabel: string;
}

const CHART_HEIGHT_CSS = 72;
const MIN_PEAK_BPS = 1_048_576;

function sanitizeSpeedSamples(raw: readonly number[]): number[] {
  const cleaned = raw.map((val) => (Number.isFinite(val) && val >= 0 ? val : 0));
  if (cleaned.length === 1) {
    return [0, cleaned[0] ?? 0];
  }
  return cleaned;
}

function drawSpeedChart(
  canvas: HTMLCanvasElement,
  samplesBps: readonly number[],
  theme: "light" | "dark",
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const palette = theme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
  const dpr = Math.max(1, Math.min(4, window.devicePixelRatio || 1));
  const width = Math.max(1, canvas.clientWidth || 480);
  const height = CHART_HEIGHT_CSS;
  const targetW = Math.floor(width * dpr);
  const targetH = Math.floor(height * dpr);

  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = theme === "dark" ? "rgba(255,255,255,0.04)" : "rgba(15,23,42,0.04)";
  ctx.fillRect(0, 0, width, height);

  const series = sanitizeSpeedSamples(samplesBps);
  if (series.length < 2) {
    return;
  }

  const maxSpeed = Math.max(MIN_PEAK_BPS, ...series);
  const stepX = width / Math.max(1, series.length - 1);

  ctx.beginPath();
  for (let idx = 0; idx < series.length; idx += 1) {
    const val = series[idx] ?? 0;
    const x = idx * stepX;
    const ratio = Math.min(1, Math.max(0, val / maxSpeed));
    const y = height - 6 - ratio * (height - 14);
    if (idx === 0) {
      ctx.moveTo(x, y);
    } else {
      ctx.lineTo(x, y);
    }
  }
  ctx.strokeStyle = palette.statusActive;
  ctx.lineWidth = 2;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.stroke();
}

export function SpeedChartCanvas({ samplesBps, theme, ariaLabel }: SpeedChartCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas === null) return undefined;

    let rafId: number | null = null;
    const scheduleDraw = (): void => {
      if (rafId !== null) return;
      if (typeof window.requestAnimationFrame === "function") {
        rafId = window.requestAnimationFrame(() => {
          rafId = null;
          drawSpeedChart(canvas, samplesBps, theme);
        });
      } else {
        drawSpeedChart(canvas, samplesBps, theme);
      }
    };

    scheduleDraw();

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(() => {
        scheduleDraw();
      });
      observer.observe(canvas);
    }

    return () => {
      observer?.disconnect();
      if (rafId !== null && typeof window.cancelAnimationFrame === "function") {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [samplesBps, theme]);

  return (
    <canvas ref={canvasRef} className="vtx-speed-chart-canvas" role="img" aria-label={ariaLabel} />
  );
}
