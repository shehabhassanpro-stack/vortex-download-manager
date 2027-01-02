/**
 * Bespoke Kinetic Vortex Turbine Brand Mark (`UI-02`, `P1.5-T07`, `C4-031`).
 *
 * Synced 1:1 with `assets/vortex-logo.svg` (Warm-Charcoal + Burnt-Orange `#D95B26` / `#F07844` /
 * `#BF4819`). Uses React 19 `useId()` for collision-free SVG `<linearGradient>` IDs, binds colors
 * to `@vortex/design-tokens` custom properties (`forced-colors` safe via `.vtx-logo-svg`), and
 * spins strictly when `spinning` is true (halted under `prefers-reduced-motion`).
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
          <stop offset="0%" stopColor="var(--vtx-logo-bg-start, #262626)" />
          <stop offset="52%" stopColor="var(--vtx-logo-bg-mid, #1a1a1a)" />
          <stop offset="100%" stopColor="var(--vtx-logo-bg-end, #121212)" />
        </linearGradient>
        <linearGradient
          id={rimId}
          x1="256"
          y1="16"
          x2="256"
          y2="496"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-rim-start, #f58d5f)" stopOpacity="0.48" />
          <stop offset="50%" stopColor="var(--vtx-logo-rim-mid, #d95b26)" stopOpacity="0.18" />
          <stop offset="100%" stopColor="var(--vtx-logo-rim-end, #bf4819)" stopOpacity="0.32" />
        </linearGradient>
        <linearGradient
          id={bladeAId}
          x1="0%"
          y1="100%"
          x2="100%"
          y2="0%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-start, #a83e14)" />
          <stop offset="42%" stopColor="var(--vtx-logo-blade-mid, #d95b26)" />
          <stop offset="78%" stopColor="var(--vtx-logo-blade-copper, #f07844)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-tip, #ffd9c7)" />
        </linearGradient>
        <linearGradient
          id={bladeBId}
          x1="0%"
          y1="100%"
          x2="100%"
          y2="0%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-b-start, #bf4819)" />
          <stop offset="44%" stopColor="var(--vtx-logo-blade-b-mid, #e66832)" />
          <stop offset="80%" stopColor="var(--vtx-logo-blade-b-copper, #f58d5f)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-b-tip, #ffe6da)" />
        </linearGradient>
        <linearGradient
          id={coreId}
          x1="0%"
          y1="0%"
          x2="100%"
          y2="100%"
          gradientUnits="objectBoundingBox"
        >
          <stop offset="0%" stopColor="var(--vtx-logo-blade-tip, #ffd9c7)" />
          <stop offset="48%" stopColor="var(--vtx-logo-blade-copper, #f07844)" />
          <stop offset="100%" stopColor="var(--vtx-logo-blade-mid, #d95b26)" />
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
          fill="var(--vtx-logo-core-fill, #161616)"
          stroke={`url(#${coreId})`}
          strokeWidth="10"
        />
        <path
          d="M 0 -24 L 0 18 M -18 2 L 0 21 L 18 2"
          stroke="var(--vtx-logo-arrow, #f3f3f2)"
          strokeWidth="12"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
    </svg>
  );
}
