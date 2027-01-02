/**
 * Bespoke `1.5px`-Stroke Inline SVG Icon System (`UI-02`, Blueprint §4.4).
 *
 * Replaces `lucide-react` with crisp `24x24` viewBox inline SVG primitives (`strokeWidth={1.5}`,
 * `strokeLinecap="round"`, `strokeLinejoin="round"`, `aria-hidden="true"`, `focusable="false"`).
 * Directional icons apply `.vtx-icon-rtl-flip` for automatic Arabic RTL mirroring, while
 * checkmarks, shields, and media play symbols stay orientation-invariant.
 */

import type { ReactElement } from "react";

export interface IconProps {
  readonly size?: number;
  readonly className?: string;
}

export type IconComponent = (props: IconProps) => ReactElement;

function defineIcon(pathD: string, rtlFlip = false): IconComponent {
  return function VortexIcon({ size = 16, className = "" }: IconProps): ReactElement {
    const base = rtlFlip ? "vtx-icon vtx-icon-rtl-flip" : "vtx-icon";
    const mergedClass = className.length > 0 ? `${base} ${className}` : base;

    return (
      <svg
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 24 24"
        width={size}
        height={size}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.5}
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
        focusable="false"
        className={mergedClass}
      >
        <path d={pathD} />
      </svg>
    );
  };
}

const C9 = "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z";
const SH = "M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6l-7-3Z";
const BOX = "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z";
const DOC = "M6 3h8l5 5v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2ZM14 3v5h5";
const BANG = "M12 9v4M12 16h.01";

// Navigation & Chrome (Blueprint §4.4)
export const IconSearch = /* @__PURE__ */ defineIcon(
  "M18 11a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm3 10-4.5-4.5",
);
export const IconPlus = /* @__PURE__ */ defineIcon("M12 5v14M5 12h14");
export const IconSettings = /* @__PURE__ */ defineIcon(
  "M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Zm3 0a6 6 0 1 1-12 0 6 6 0 0 1 12 0ZM12 3v3M12 18v3M3 12h3M18 12h3M6 6l2 2M16 16l2 2M18 6l-2 2M8 16l-2 2",
);
export const IconPulse = /* @__PURE__ */ defineIcon("M3 12h4l2.5-7 5 14 2.5-7h4");
export const IconContrast = /* @__PURE__ */ defineIcon(
  `${C9}M12 3v18M12 8l4 4M12 12l5 5M12 16l3 3`,
);
export const IconClose = /* @__PURE__ */ defineIcon("M6 6l12 12M18 6 6 18");
export const IconChevronDown = /* @__PURE__ */ defineIcon("M6 9l6 6 6-6");
export const IconChevronUp = /* @__PURE__ */ defineIcon("M18 15l-6-6-6 6");
export const IconSliders = /* @__PURE__ */ defineIcon(
  "M4 6h6m4 0h6M10 4v4M4 12h10m4 0h2M14 10v4M4 18h4m4 0h8M8 16v4",
);
export const IconSun = /* @__PURE__ */ defineIcon(
  "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM12 3v2M12 19v2M3 12h2M19 12h2M6 6l1.5 1.5M16.5 16.5 18 18M18 6l-1.5 1.5M7.5 16.5 6 18",
);
export const IconMoon = /* @__PURE__ */ defineIcon(
  "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z",
);

// Transfer Actions (Blueprint §4.4)
export const IconDownload = /* @__PURE__ */ defineIcon(
  "M12 4v11m0 0-4-4m4 4 4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2",
);
export const IconPause = /* @__PURE__ */ defineIcon("M7 5h3v14H7V5Zm7 0h3v14h-3V5Z");
export const IconPauseCircle = /* @__PURE__ */ defineIcon(`${C9}M10 9v6M14 9v6`);
export const IconPlay = /* @__PURE__ */ defineIcon("M7 5.5 18 12 7 18.5v-13Z");
export const IconRefresh = /* @__PURE__ */ defineIcon(
  "M20 11a8 8 0 0 0-14-5L4 8M4 4v4h4M4 13a8 8 0 0 0 14 5l2-2M20 20v-4h-4",
);
export const IconFolderOpen = /* @__PURE__ */ defineIcon(
  "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v1M3 7v11a2 2 0 0 0 2 2h13l2-8H6.5L4 19",
);
export const IconExternalLink = /* @__PURE__ */ defineIcon(
  "M15 4h5v5M10 14 20 4M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5",
  true,
);
export const IconTrash = /* @__PURE__ */ defineIcon(
  "M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V5h6v2",
);
export const IconUndo = /* @__PURE__ */ defineIcon("M9 14 4 9l5-5M4 9h10a5 5 0 0 1 0 10h-3", true);

// Views, Queues, Storage & Diagnostics (Blueprint §4.4)
export const IconLayers = /* @__PURE__ */ defineIcon(
  "M12 3 3 8l9 5 9-5-9-5ZM3 12.5l9 5 9-5M3 17l9 5 9-5",
);
export const IconClock = /* @__PURE__ */ defineIcon(`${C9}M12 7v5l3 2`);
export const IconQueue = /* @__PURE__ */ defineIcon(
  "M4 6h12M4 12h8M4 18h8M16 11l4 3.5-4 3.5v-7Z",
  true,
);
export const IconHardDrive = /* @__PURE__ */ defineIcon(
  "M4 14h16M6 5 4 14v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4l-2-9H6ZM8 17h.01M11 17h.01",
);
export const IconCopy = /* @__PURE__ */ defineIcon(
  "M9 9h10a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2ZM5 15H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1",
);
export const IconClipboard = /* @__PURE__ */ defineIcon(
  "M9 4h6v3H9V4ZM8 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2",
);
export const IconDatabase = /* @__PURE__ */ defineIcon(
  "M19 6c0 2-3 3-7 3S5 8 5 6s3-3 7-3 7 1 7 3ZM5 6v12c0 2 3 3 7 3s7-1 7-3V6M5 12c0 2 3 3 7 3s7-1 7-3",
);
export const IconCable = /* @__PURE__ */ defineIcon(
  "M7 4v3M10 4v3M6 7h5v3H6V7Zm3 3v2a2 2 0 0 0 2 2h2a2 2 0 0 1 2 2v1M13 17h5v3h-5v-3Z",
);
export const IconGlobe = /* @__PURE__ */ defineIcon(
  `${C9}M3.5 9h17M3.5 15h17M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18`,
);
export const IconGauge = /* @__PURE__ */ defineIcon("M12 14l4-4M4.5 17a9 9 0 1 1 15 0M12 14h.01");
export const IconWrench = /* @__PURE__ */ defineIcon(
  "M15 6a4 4 0 0 0-5 5l-6 6a2 2 0 0 0 3 3l6-6a4 4 0 0 0 5-5l-3 3-3-3 3-3Z",
);
export const IconPackageCheck = /* @__PURE__ */ defineIcon(
  "M12 3 4 7.5v9L12 21l3-1.5M12 3l8 4.5v5M4 7.5 12 12l8-4.5M12 12v9M16 17.5l2 2 4-4",
);
export const IconZap = /* @__PURE__ */ defineIcon("M13 3 4.5 13.5H12L11 21l8.5-10.5H12L13 3Z");

// Status & Security (Blueprint §4.4 — invariant in RTL)
export const IconCheck = /* @__PURE__ */ defineIcon("M5 12.5 9.5 17 19 7.5");
export const IconCheckCircle = /* @__PURE__ */ defineIcon(`${C9}M8.5 12.5 11 15l4.5-5.5`);
export const IconAlertTriangle = /* @__PURE__ */ defineIcon(
  `M10.5 5 3 18a2 2 0 0 0 1.7 3h14.6a2 2 0 0 0 1.7-3L13.5 5a2 2 0 0 0-3 0Z${BANG}`,
);
export const IconAlertOctagon = /* @__PURE__ */ defineIcon(
  `M8 3h8l5 5v8l-5 5H8l-5-5V8l5-5Z${BANG}`,
);
export const IconBan = /* @__PURE__ */ defineIcon(`${C9}M5.6 5.6 18.4 18.4`);
export const IconShield = /* @__PURE__ */ defineIcon(SH);
export const IconShieldAlert = /* @__PURE__ */ defineIcon(`${SH}${BANG}`);
export const IconShieldCheck = /* @__PURE__ */ defineIcon(`${SH}M9 12l2 2 4-4`);
export const IconKey = /* @__PURE__ */ defineIcon(
  "M15.5 7.5a4.5 4.5 0 1 1-7.5 3.5L3 16v3h3v-2h3v-2l2-2a4.5 4.5 0 0 1 4.5-5.5ZM16 8h.01",
);

// File-Type Badges (Blueprint §4.4 — invariant in RTL)
export const IconFileVideo = /* @__PURE__ */ defineIcon(
  `${BOX}M8 4v16M16 4v16M3 8.5h5M3 15.5h5M16 8.5h5M16 15.5h5M3 12h18`,
);
export const IconFileAudio = /* @__PURE__ */ defineIcon(
  "M9 17.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0ZM20 15.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0ZM9 17.5V6l11-2v11.5M9 10l11-2",
);
export const IconFileArchive = /* @__PURE__ */ defineIcon(
  "M4 5h16v3H4V5ZM5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8M10 12h4",
);
export const IconFileProgram = /* @__PURE__ */ defineIcon(
  "M7 7h10v10H7V7ZM10 10h4v4h-4v-4ZM9 4v3M15 4v3M9 17v3M15 17v3M4 9h3M4 15h3M17 9h3M17 15h3",
);
export const IconFileDoc = /* @__PURE__ */ defineIcon(`${DOC}M8 13h8M8 17h5`);
export const IconFileImage = /* @__PURE__ */ defineIcon(
  `${BOX}M9.5 9a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0ZM21 15.5 16.5 11 7 20`,
);
export const IconFileBox = /* @__PURE__ */ defineIcon(
  `${DOC}M12 12l3.5 2v4L12 20l-3.5-2v-4L12 12Zm0 4 3.5-2M12 16l-3.5-2M12 16v4`,
);
