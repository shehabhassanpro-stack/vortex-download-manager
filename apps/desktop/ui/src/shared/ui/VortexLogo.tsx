/**
 * Bespoke Kinetic Vortex Turbine Brand Mark (`P1.5-T07`, `C4-031`).
 *
 * Uses `useId()` for collision-free SVG gradient IDs, binds colors to `@vortex/design-tokens`
 * CSS custom properties (with `forced-colors` support via `.vtx-logo-svg`), and animates smoothly
 * only when `spinning` is true (automatically halted under `prefers-reduced-motion`).
 */

import { useId } from "react";

interface VortexLogoProps {
  readonly size?: number;
  readonly spinning?: boolean;
  readonly className?: string;
}

export function VortexLogo({ size = 32, spinning = false, className = "" }: VortexLogoProps) {
  const uid = useId().replace(/:/g, "");
  const bgId = `vtx-bg-${uid}`;
  const rimId = `vtx-rim-${uid}`;
  const bladeAId = `vtx-ba-${uid}`;
  const bladeBId = `vtx-bb-${uid}`;
  const coreId = `vtx-core-${uid}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 512 512"
      width={size}
      height={size}
      fill="none"
      aria-hidden="true"
      focusable="false"
      className={`vtx-logo-svg ${className}`.trim()}
    >
      <defs>
        <linearGradient id={bgId} x1="48" y1="32" x2="464" y2="480" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--vtx-logo-bg-start, #1e2438)" />
          <stop offset="52%" stopColor="var(--vtx-logo-bg-mid, #121624)" />
          <stop offset="100%" stopColor="var(--vtx-logo-bg-end, #0b0e18)" />
        </linearGradient>
        <linearGradient
          id={rimId}
          x1="256"
          y1="16"
          x2="256"
          y2="496"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-rim-start, #a5b4fc)" stopOpacity="0.48" />
          <stop offset="50%" stopColor="var(--vtx-logo-rim-mid, #6366f1)" stopOpacity="0.18" />
          <stop offset="100%" stopColor="var(--vtx-logo-rim-end, #22d3ee)" stopOpacity="0.32" />
        </linearGradient>
        <linearGradient
          id={bladeAId}
          x1="0%"
          y1="100%"
          x2="100%"
          y2="0%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-start, #4338ca)" />
          <stop offset="42%" stopColor="var(--vtx-logo-blade-mid, #6366f1)" />
          <stop offset="78%" stopColor="var(--vtx-logo-blade-cyan, #22d3ee)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-tip, #cffafe)" />
        </linearGradient>
        <linearGradient
          id={bladeBId}
          x1="0%"
          y1="100%"
          x2="100%"
          y2="0%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-b-start, #4f46e5)" />
          <stop offset="44%" stopColor="var(--vtx-logo-blade-b-mid, #818cf8)" />
          <stop offset="80%" stopColor="var(--vtx-logo-blade-b-cyan, #38bdf8)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-b-tip, #a5f3fc)" />
        </linearGradient>
        <linearGradient
          id={coreId}
          x1="0%"
          y1="0%"
          x2="100%"
          y2="100%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-tip, #cffafe)" />
          <stop offset="48%" stopColor="var(--vtx-logo-blade-cyan, #22d3ee)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-mid, #6366f1)" />
        </linearGradient>
      </defs>

      <rect x="20" y="20" width="472" height="472" rx="112" fill={`url(#${bgId})`} />
      <rect
        x="24"
        y="24"
        width="464"
        height="464"
        rx="108"
        stroke={`url(#${rimId})`}
        strokeWidth="8"
      />

      <g transform="translate(256 256)">
        <g className={spinning ? "vtx-turbine-spin" : ""}>
          <path
            d="M -18 -56 C -8 -126, 66 -174, 146 -152 C 102 -128, 72 -96, 60 -42 C 52 -6, 32 16, 4 22 C 26 -6, 20 -36, -18 -56 Z"
            fill={`url(#${bladeAId})`}
          />
          <path
            transform="rotate(120)"
            d="M -18 -56 C -8 -126, 66 -174, 146 -152 C 102 -128, 72 -96, 60 -42 C 52 -6, 32 16, 4 22 C 26 -6, 20 -36, -18 -56 Z"
            fill={`url(#${bladeBId})`}
          />
          <path
            transform="rotate(240)"
            d="M -18 -56 C -8 -126, 66 -174, 146 -152 C 102 -128, 72 -96, 60 -42 C 52 -6, 32 16, 4 22 C 26 -6, 20 -36, -18 -56 Z"
            fill={`url(#${bladeAId})`}
          />
        </g>
        <circle
          cx="0"
          cy="0"
          r="54"
          fill="var(--vtx-logo-core-fill, #0e1320)"
          stroke={`url(#${coreId})`}
          strokeWidth="10"
        />
        <path
          d="M 0 -24 L 0 18 M -18 2 L 0 21 L 18 2"
          stroke="var(--vtx-logo-arrow, #e0f2fe)"
          strokeWidth="12"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
    </svg>
  );
}
