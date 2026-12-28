/**
 * High-efficiency `<canvas>` speed sparkline for the Top Command Bar Live Telemetry Pill
 * (`P1.5-T08`, `C4-031` / `W4-R4-18`).
 *
 * Eliminates 10 Hz SVG DOM mutations, sanitizes non-finite/negative samples, plots single-sample
 * `[s]` cleanly as `[0, s]`, resizes backing store conditionally via `ResizeObserver` + `rAF`,
 * and uses zero inline `style={{...}}` attributes.
 */

import { useEffect, useRef } from "react";

interface SpeedSparklineProps {
  readonly samples: readonly number[];
  readonly width?: number;
  readonly height?: number;
}

function normalizeSparklineSeries(samples: readonly number[]): number[] {
  const cleaned = samples.map((val) => (Number.isFinite(val) && val >= 0 ? val : 0));
  if (cleaned.length === 0) {
    return [0, 0];
  }
  if (cleaned.length === 1) {
    return [0, cleaned[0] ?? 0];
  }
  return cleaned;
}

function resolveSparklineColors(canvas: HTMLCanvasElement): {
  readonly stroke: string;
  readonly fillTop: string;
  readonly fillBottom: string;
} {
  if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
    const styles = window.getComputedStyle(canvas);
    const cyan = styles.getPropertyValue("--vtx-brand-cyan").trim();
    const primary = styles.getPropertyValue("--vtx-brand-primary").trim();
    if (cyan.length > 0 && primary.length > 0) {
      return {
        stroke: cyan,
        fillTop: cyan,
        fillBottom: primary,
      };
    }
  }
  return {
    stroke: "#22d3ee",
    fillTop: "#22d3ee",
    fillBottom: "#8d8cff",
  };
}

function drawSparkline(
  canvas: HTMLCanvasElement,
  samples: readonly number[],
  fallbackWidth: number,
  fallbackHeight: number,
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const dpr = Math.max(1, Math.min(4, window.devicePixelRatio || 1));
  const width = Math.max(1, canvas.clientWidth || fallbackWidth);
  const height = Math.max(1, canvas.clientHeight || fallbackHeight);
  const targetW = Math.floor(width * dpr);
  const targetH = Math.floor(height * dpr);

  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const series = normalizeSparklineSeries(samples);
  const maxVal = Math.max(1, ...series);
  const stepX = width / Math.max(1, series.length - 1);
  const colors = resolveSparklineColors(canvas);

  const points: Array<{ readonly x: number; readonly y: number }> = [];
  for (let idx = 0; idx < series.length; idx += 1) {
    const val = series[idx] ?? 0;
    const x = idx * stepX;
    const norm = Math.max(0, Math.min(1, val / maxVal));
    const y = height - 2 - norm * Math.max(1, height - 5);
    points.push({ x, y });
  }

  // Soft translucent area fill under the sparkline curve
  const grad = ctx.createLinearGradient(0, 0, 0, height);
  grad.addColorStop(0, colors.fillTop);
  grad.addColorStop(1, colors.fillBottom);

  ctx.save();
  ctx.globalAlpha = 0.25;
  ctx.beginPath();
  ctx.moveTo(0, height);
  for (const pt of points) {
    ctx.lineTo(pt.x, pt.y);
  }
  ctx.lineTo(width, height);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.restore();

  // Crisp stroke line
  ctx.beginPath();
  for (let i = 0; i < points.length; i += 1) {
    const pt = points[i];
    if (pt === undefined) continue;
    if (i === 0) {
      ctx.moveTo(pt.x, pt.y);
    } else {
      ctx.lineTo(pt.x, pt.y);
    }
  }
  ctx.strokeStyle = colors.stroke;
  ctx.lineWidth = 1.75;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.stroke();
}

export function SpeedSparkline({ samples, width = 76, height = 22 }: SpeedSparklineProps) {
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
          drawSparkline(canvas, samples, width, height);
        });
      } else {
        drawSparkline(canvas, samples, width, height);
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
  }, [samples, width, height]);

  return (
    <canvas
      ref={canvasRef}
      width={width}
      height={height}
      aria-hidden="true"
      className="vtx-sparkline vtx-sparkline-canvas"
    />
  );
}
