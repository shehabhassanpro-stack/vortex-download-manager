/**
 * Scoped Closed Shadow DOM stylesheet for the Floating Video Pill (`P2-T10` / `C4-054` / `TH-13`).
 *
 * Strict invariants:
 * - OKLCH calm glassmorphism tokens + WCAG 2.2 AA contrast (`#0f1117` on `#8d8cff` = `6.58:1`)
 * - 100% CSS Logical Properties — ZERO physical `left` / `right` properties or alignments
 * - `font-variant-numeric: tabular-nums`, `prefers-reduced-motion: reduce`, `unicode-bidi: isolate`
 * - ZERO external font, stylesheet, or image URLs (100% strict page CSP & Brave Shields safe)
 */

export const VIDEO_PILL_HOST_CSS =
  "all: initial !important; position: fixed !important; inset: 0 !important; inline-size: 0 !important; block-size: 0 !important; display: block !important; opacity: 1 !important; visibility: visible !important; z-index: 2147483646 !important; pointer-events: none !important;";

export const VIDEO_PILL_SHADOW_CSS = `
:host {
  all: initial;
  color-scheme: dark;
}
*, *::before, *::after {
  box-sizing: border-box;
}
[dir="ltr"], bdi {
  unicode-bidi: isolate;
}
.vtx-viewport {
  --bp: #8d8cff;
  --bh: #a5a4ff;
  --bo: #0f1117;
  --bc: oklch(0.8 0.14 205);
  --sg: oklch(0.18 0.016 265 / 0.84);
  --sp: oklch(0.16 0.015 265 / 0.92);
  --se: oklch(0.23 0.018 265 / 0.9);
  --sh: oklch(0.28 0.024 270 / 0.96);
  --bs: oklch(0.95 0.01 265 / 0.14);
  --br: oklch(0.95 0.01 265 / 0.26);
  --tp: oklch(0.95 0.008 265);
  --ts: oklch(0.8 0.015 260);
  --tm: oklch(0.75 0.015 260);
  --ok: oklch(0.78 0.17 150);
  position: fixed;
  inset: 0;
  pointer-events: none;
  font-family: "Segoe UI Variable", system-ui, "IBM Plex Sans Arabic", sans-serif;
  font-size: 13px;
  line-height: 1.4;
  color: var(--tp);
  -webkit-font-smoothing: antialiased;
}
.vtx-anchor {
  position: absolute;
  inset-block-start: var(--vtx-anchor-block, 12px);
  inset-inline-end: var(--vtx-anchor-inline-end, 12px);
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 8px;
  opacity: 0;
  transform: translateY(-4px);
  pointer-events: none;
  transition: opacity 150ms ease, transform 150ms ease;
}
.vtx-anchor[data-visible="true"] {
  opacity: 1;
  transform: translateY(0);
  pointer-events: auto;
}
.vtx-pill-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-block-size: 34px;
  padding-block: 6px;
  padding-inline: 10px 13px;
  border-radius: 9999px;
  border: 1px solid var(--br);
  background: var(--sg);
  backdrop-filter: blur(12px) saturate(140%);
  color: var(--tp);
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  box-shadow: 0 8px 24px oklch(0.06 0.01 265 / 0.45);
  transition: background-color 120ms ease, border-color 120ms ease;
}
.vtx-pill-btn:hover {
  background: var(--sh);
  border-color: oklch(0.75 0.16 270 / 0.55);
}
.vtx-pill-btn[aria-expanded="true"] {
  border-color: var(--bc);
  background: var(--sp);
}
.vtx-pill-btn:focus-visible,
.vtx-icon-btn:focus-visible,
.vtx-quality-btn:focus-visible,
.vtx-action-btn:focus-visible,
.vtx-sub-chip:focus-within {
  outline: 2px solid var(--bc);
  outline-offset: 2px;
}
.vtx-brand-icon, .vtx-inline-icon {
  flex-shrink: 0;
  display: block;
}
.vtx-popover {
  inline-size: min(320px, calc(100vw - 24px));
  max-block-size: min(420px, calc(100vh - 72px));
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-block: 12px;
  padding-inline: 12px;
  border-radius: 14px;
  border: 1px solid var(--br);
  background: var(--sp);
  backdrop-filter: blur(18px) saturate(150%);
  box-shadow: 0 18px 42px oklch(0.05 0.015 265 / 0.62);
  overflow: hidden;
  text-align: start;
}
.vtx-popover[hidden] { display: none; }
.vtx-popover-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}
.vtx-thumb {
  inline-size: 52px;
  block-size: 32px;
  border-radius: 6px;
  object-fit: cover;
  flex-shrink: 0;
  border: 1px solid var(--bs);
}
.vtx-playlist-pill {
  font-size: 11px;
  color: var(--bc);
  font-variant-numeric: tabular-nums;
}
.vtx-header-meta {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-inline-size: 0;
  flex: 1;
}
.vtx-title {
  margin: 0;
  font-size: 13px;
  font-weight: 600;
  color: var(--tp);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  word-break: break-word;
}
.vtx-meta-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 11px;
  color: var(--ts);
  font-variant-numeric: tabular-nums;
}
.vtx-kind-badge {
  display: inline-flex;
  align-items: center;
  padding-block: 1px;
  padding-inline: 6px;
  border-radius: 9999px;
  background: oklch(0.45 0.14 277 / 0.28);
  border: 1px solid oklch(0.7 0.16 277 / 0.35);
  color: var(--bc);
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
}
.vtx-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  inline-size: 26px;
  block-size: 26px;
  flex-shrink: 0;
  padding: 0;
  border-radius: 8px;
  border: 1px solid var(--bs);
  background: var(--se);
  color: var(--ts);
  cursor: pointer;
}
.vtx-icon-btn:hover { background: var(--sh); color: var(--tp); }
.vtx-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  overflow-y: auto;
  min-block-size: 0;
  padding-inline-end: 2px;
}
.vtx-status-box {
  display: flex;
  align-items: center;
  gap: 8px;
  padding-block: 10px;
  padding-inline: 10px;
  border-radius: 10px;
  background: var(--se);
  border: 1px solid var(--bs);
  font-size: 12px;
  color: var(--ts);
}
.vtx-status-box[data-tone="error"] {
  background: oklch(0.3 0.09 22 / 0.36);
  border-color: oklch(0.73 0.17 22 / 0.45);
  color: var(--tp);
  flex-direction: column;
  align-items: flex-start;
}
.vtx-status-box[data-tone="success"] {
  background: oklch(0.32 0.08 152 / 0.42);
  border-color: oklch(0.78 0.17 150 / 0.45);
  color: var(--ok);
  font-weight: 600;
}
.vtx-error-row { display: flex; align-items: flex-start; gap: 8px; }
.vtx-spinner {
  inline-size: 15px;
  block-size: 15px;
  flex-shrink: 0;
  border-radius: 9999px;
  border: 2px solid var(--br);
  border-block-start-color: var(--bc);
  animation: vtx-spin 700ms linear infinite;
}
@keyframes vtx-spin { to { transform: rotate(360deg); } }
.vtx-quality-list { display: flex; flex-direction: column; gap: 6px; }
.vtx-quality-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  inline-size: 100%;
  padding-block: 8px;
  padding-inline: 10px;
  border-radius: 9px;
  border: 1px solid var(--bs);
  background: var(--se);
  color: var(--tp);
  font: inherit;
  cursor: pointer;
  text-align: start;
}
.vtx-quality-btn:hover:not(:disabled) { background: var(--sh); border-color: var(--bp); }
.vtx-quality-btn:disabled { opacity: 0.6; cursor: wait; }
.vtx-quality-main { display: flex; align-items: center; gap: 7px; min-inline-size: 0; }
.vtx-quality-label {
  font-size: 12px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.vtx-quality-meta {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  font-variant-numeric: tabular-nums;
}
.vtx-container-badge {
  padding-block: 1px;
  padding-inline: 5px;
  border-radius: 5px;
  background: oklch(0.32 0.04 270 / 0.7);
  border: 1px solid var(--bs);
  color: var(--bc);
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
}
.vtx-quality-btn[data-audio="true"] .vtx-container-badge { color: oklch(0.84 0.14 300); }
.vtx-size-text { font-size: 11px; color: var(--ts); font-variant-numeric: tabular-nums; }
.vtx-subtitles-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-block-start: 6px;
  border-block-start: 1px solid var(--bs);
}
.vtx-subtitles-heading { font-size: 11px; font-weight: 600; color: var(--ts); }
.vtx-subtitles-list { display: flex; flex-wrap: wrap; gap: 6px; }
.vtx-sub-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding-block: 3px;
  padding-inline: 7px;
  border-radius: 7px;
  border: 1px solid var(--bs);
  background: var(--se);
  font-size: 11px;
  color: var(--tp);
  cursor: pointer;
  user-select: none;
}
.vtx-sub-chip input { margin: 0; accent-color: var(--bp); cursor: pointer; }
.vtx-sub-auto { color: var(--tm); font-size: 10px; }
.vtx-popover-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-block-start: 6px;
  border-block-start: 1px solid var(--bs);
}
.vtx-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding-block: 4px;
  padding-inline: 8px;
  border-radius: 7px;
  border: 1px solid var(--bs);
  background: transparent;
  color: var(--ts);
  font: inherit;
  font-size: 11px;
  font-weight: 500;
  cursor: pointer;
}
.vtx-action-btn:hover { background: var(--se); border-color: var(--br); color: var(--tp); }
.vtx-action-btn[data-variant="primary"] {
  background: var(--bp);
  border-color: transparent;
  color: var(--bo);
  font-weight: 700;
}
.vtx-action-btn[data-variant="primary"]:hover { background: var(--bh); }
@media (prefers-reduced-motion: reduce) {
  .vtx-anchor, .vtx-pill-btn, .vtx-icon-btn, .vtx-quality-btn, .vtx-action-btn, .vtx-spinner {
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
  }
}
`;
