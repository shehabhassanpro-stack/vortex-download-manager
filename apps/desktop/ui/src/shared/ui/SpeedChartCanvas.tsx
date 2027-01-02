/**
 * Live 60-Second `<canvas>` Transfer Speed Chart (`UI-02`, Blueprint §4.2–4.3, `C4-031`).
 *
 * - Accepts `readonly number[]` or zero-allocation `Float32RingBuffer`.
 * - Renders Fritsch–Carlson monotone cubic Bezier curves (`>= 0` clamped, zero overshoot)
 *   with `#D95B26` copper stroke, copper alpha gradient underfill, 4-row hairline grid,
 *   glowing live endpoint dot, and `PeakHoldYAxis` (`30`-tick hold + `0.94` smooth decay).
 * - Coalesces repaints behind `ResizeObserver` + DPR `matchMedia` + single `rAF` guard, with
 *   zero JSX `style={{...}}` attributes for strict `style-src 'self'` CSP compliance.
 */

import { DARK_PALETTE, LIGHT_PALETTE } from "@vortex/design-tokens";
import { useEffect, useRef } from "react";
import { PeakHoldYAxis, computeMonotoneCubicSegments, type Point2D } from "./monotoneCubic.js";
import { sampleSourceAt, sampleSourceLength, type SpeedSampleSource } from "./ringBuffer.js";

interface SpeedChartCanvasProps {
  readonly samplesBps: SpeedSampleSource;
  readonly theme: "light" | "dark";
  readonly ariaLabel: string;
  readonly sampleVersion?: number;
}

const CHART_HEIGHT_CSS = 72;
const PAD_TOP = 6;
const PAD_BOTTOM = 6;
const GRID_ROWS = 4;

function resolveDpr(): number {
  const rawDpr = typeof window !== "undefined" ? window.devicePixelRatio : 1;
  return Number.isFinite(rawDpr) && rawDpr > 0 ? Math.min(4, Math.max(1, rawDpr)) : 1;
}

function buildChartPoints(
  source: SpeedSampleSource,
  width: number,
  height: number,
  peakAxis: PeakHoldYAxis,
): Point2D[] {
  const rawCount = sampleSourceLength(source);
  if (rawCount === 0) return [];

  let seriesMax = 0;
  for (let i = 0; i < rawCount; i += 1) {
    const val = sampleSourceAt(source, i);
    if (val > seriesMax) seriesMax = val;
  }

  const peakBps = peakAxis.update(seriesMax);
  const plotBottom = height - PAD_BOTTOM;
  const plotHeight = Math.max(1, plotBottom - PAD_TOP);

  if (rawCount === 1) {
    const val = sampleSourceAt(source, 0);
    const ratio = Math.min(1, Math.max(0, val / peakBps));
    return [
      { x: 0, y: plotBottom },
      { x: width, y: plotBottom - ratio * plotHeight },
    ];
  }

  const stepX = width / (rawCount - 1);
  const points: Point2D[] = [];
  for (let i = 0; i < rawCount; i += 1) {
    const val = sampleSourceAt(source, i);
    const ratio = Math.min(1, Math.max(0, val / peakBps));
    points.push({ x: i * stepX, y: plotBottom - ratio * plotHeight });
  }
  return points;
}

function drawSpeedChart(
  canvas: HTMLCanvasElement,
  samplesBps: SpeedSampleSource,
  theme: "light" | "dark",
  peakAxis: PeakHoldYAxis,
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const palette = theme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
  const dpr = resolveDpr();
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
  ctx.fillStyle = theme === "dark" ? "rgba(255, 255, 255, 0.025)" : "rgba(22, 22, 22, 0.025)";
  ctx.fillRect(0, 0, width, height);

  // 4-row hairline horizontal reference grid
  const plotBottom = height - PAD_BOTTOM;
  const plotHeight = Math.max(1, plotBottom - PAD_TOP);
  ctx.strokeStyle = theme === "dark" ? "rgba(255, 255, 255, 0.07)" : "rgba(22, 22, 22, 0.08)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let row = 0; row < GRID_ROWS; row += 1) {
    const gy = Math.round(PAD_TOP + (row / (GRID_ROWS - 1)) * plotHeight) + 0.5;
    ctx.moveTo(0, gy);
    ctx.lineTo(width, gy);
  }
  ctx.stroke();

  const points = buildChartPoints(samplesBps, width, height, peakAxis);
  const first = points[0];
  const last = points[points.length - 1];
  if (first === undefined || last === undefined || points.length < 2) {
    return;
  }

  const segments = computeMonotoneCubicSegments(points, { min: PAD_TOP, max: plotBottom });
  const hasBezier = typeof ctx.bezierCurveTo === "function";

  // Copper alpha gradient underfill
  const grad = ctx.createLinearGradient(0, PAD_TOP, 0, height);
  grad.addColorStop(0, theme === "dark" ? "rgba(217, 91, 38, 0.30)" : "rgba(217, 91, 38, 0.24)");
  grad.addColorStop(1, "rgba(217, 91, 38, 0)");

  ctx.beginPath();
  ctx.moveTo(first.x, plotBottom);
  ctx.lineTo(first.x, first.y);
  for (const seg of segments) {
    if (hasBezier) {
      ctx.bezierCurveTo(seg.cp1x, seg.cp1y, seg.cp2x, seg.cp2y, seg.x1, seg.y1);
    } else {
      ctx.lineTo(seg.x1, seg.y1);
    }
  }
  ctx.lineTo(last.x, plotBottom);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  // Crisp #D95B26 monotone cubic stroke
  ctx.beginPath();
  ctx.moveTo(first.x, first.y);
  for (const seg of segments) {
    if (hasBezier) {
      ctx.bezierCurveTo(seg.cp1x, seg.cp1y, seg.cp2x, seg.cp2y, seg.x1, seg.y1);
    } else {
      ctx.lineTo(seg.x1, seg.y1);
    }
  }
  ctx.strokeStyle = palette.brandAccent;
  ctx.lineWidth = 2;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.stroke();

  // Glowing live endpoint indicator dot
  if (typeof ctx.arc === "function") {
    const dotX = Math.max(4, Math.min(width - 4, last.x));
    const dotY = last.y;

    ctx.fillStyle = "rgba(217, 91, 38, 0.28)";
    ctx.beginPath();
    ctx.arc(dotX, dotY, 5, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = palette.brandAccent;
    ctx.beginPath();
    ctx.arc(dotX, dotY, 2.8, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = "#F3F3F2";
    ctx.beginPath();
    ctx.arc(dotX, dotY, 1.25, 0, Math.PI * 2);
    ctx.fill();
  }
}

export function SpeedChartCanvas({
  samplesBps,
  theme,
  ariaLabel,
  sampleVersion,
}: SpeedChartCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const peakAxisRef = useRef<PeakHoldYAxis | null>(null);
  if (peakAxisRef.current === null) {
    peakAxisRef.current = new PeakHoldYAxis();
  }

  useEffect(() => {
    const canvas = canvasRef.current;
    const peakAxis = peakAxisRef.current;
    if (canvas === null || peakAxis === null) return undefined;

    let rafId: number | null = null;
    const scheduleDraw = (): void => {
      if (rafId !== null) return;
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        rafId = window.requestAnimationFrame(() => {
          rafId = null;
          drawSpeedChart(canvas, samplesBps, theme, peakAxis);
        });
      } else {
        drawSpeedChart(canvas, samplesBps, theme, peakAxis);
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
  }, [samplesBps, sampleVersion, theme]);

  return (
    <canvas ref={canvasRef} className="vtx-speed-chart-canvas" role="img" aria-label={ariaLabel} />
  );
}
