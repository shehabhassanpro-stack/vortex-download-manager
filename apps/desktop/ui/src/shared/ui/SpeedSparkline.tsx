/**
 * High-efficiency `<canvas>` copper speed sparkline for the Top Command Bar Live Telemetry Pill
 * (`UI-02`, Blueprint §4.2–4.3, `C4-031`).
 *
 * Accepts `readonly number[]` or zero-allocation `Float32RingBuffer`, renders Fritsch–Carlson
 * monotone cubic Bezier curves with `#D95B26` copper stroke + alpha underfill + `PeakHoldYAxis`,
 * coalesces repaints via `ResizeObserver` + DPR `matchMedia` + single `rAF`, and emits zero inline
 * `style={{...}}` attributes.
 */

import { useEffect, useRef } from "react";
import { PeakHoldYAxis, computeMonotoneCubicSegments, type Point2D } from "./monotoneCubic.js";
import { sampleSourceAt, sampleSourceLength, type SpeedSampleSource } from "./ringBuffer.js";

interface SpeedSparklineProps {
  readonly samples: SpeedSampleSource;
  readonly width?: number;
  readonly height?: number;
  readonly sampleVersion?: number;
}

const PAD_TOP = 3;
const PAD_BOTTOM = 2;

function resolveDpr(): number {
  const rawDpr = typeof window !== "undefined" ? window.devicePixelRatio : 1;
  return Number.isFinite(rawDpr) && rawDpr > 0 ? Math.min(4, Math.max(1, rawDpr)) : 1;
}

function resolveCopperStroke(canvas: HTMLCanvasElement): string {
  if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
    const accent = window.getComputedStyle(canvas).getPropertyValue("--vtx-brand-accent").trim();
    if (accent.length > 0) return accent;
  }
  return "#D95B26";
}

function buildSparklinePoints(
  source: SpeedSampleSource,
  width: number,
  height: number,
  peakAxis: PeakHoldYAxis,
): Point2D[] {
  const rawCount = sampleSourceLength(source);
  const plotBottom = height - PAD_BOTTOM;
  const plotHeight = Math.max(1, plotBottom - PAD_TOP);

  if (rawCount === 0) {
    peakAxis.update(0);
    return [
      { x: 0, y: plotBottom },
      { x: width, y: plotBottom },
    ];
  }

  let seriesMax = 0;
  for (let i = 0; i < rawCount; i += 1) {
    const val = sampleSourceAt(source, i);
    if (val > seriesMax) seriesMax = val;
  }
  const peakBps = peakAxis.update(seriesMax);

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

function drawSparkline(
  canvas: HTMLCanvasElement,
  samples: SpeedSampleSource,
  fallbackWidth: number,
  fallbackHeight: number,
  peakAxis: PeakHoldYAxis,
): void {
  const ctx = canvas.getContext("2d");
  if (ctx === null) return;

  const dpr = resolveDpr();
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

  const plotBottom = height - PAD_BOTTOM;
  const points = buildSparklinePoints(samples, width, height, peakAxis);
  const first = points[0];
  const last = points[points.length - 1];
  if (first === undefined || last === undefined) return;

  const segments = computeMonotoneCubicSegments(points, { min: PAD_TOP, max: plotBottom });
  const strokeColor = resolveCopperStroke(canvas);
  const hasBezier = typeof ctx.bezierCurveTo === "function";

  // Translucent burnt-orange gradient underfill
  const grad = ctx.createLinearGradient(0, PAD_TOP, 0, height);
  grad.addColorStop(0, "rgba(217, 91, 38, 0.28)");
  grad.addColorStop(1, "rgba(217, 91, 38, 0)");

  ctx.beginPath();
  ctx.moveTo(first.x, height);
  ctx.lineTo(first.x, first.y);
  for (const seg of segments) {
    if (hasBezier) {
      ctx.bezierCurveTo(seg.cp1x, seg.cp1y, seg.cp2x, seg.cp2y, seg.x1, seg.y1);
    } else {
      ctx.lineTo(seg.x1, seg.y1);
    }
  }
  ctx.lineTo(last.x, height);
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
  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = 1.75;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.stroke();
}

export function SpeedSparkline({
  samples,
  width = 76,
  height = 22,
  sampleVersion,
}: SpeedSparklineProps) {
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
          drawSparkline(canvas, samples, width, height, peakAxis);
        });
      } else {
        drawSparkline(canvas, samples, width, height, peakAxis);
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
  }, [height, samples, sampleVersion, width]);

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
