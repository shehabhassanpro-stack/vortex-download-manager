/**
 * Pure DOM (`createElementNS`) inline SVG icon builders for the Floating Video Pill (`P2-T10` / `C4-056`).
 *
 * Uses zero `innerHTML` and zero external URLs so strict YouTube Trusted Types CSP and
 * Brave Shields trigger zero console warnings or violations.
 */

const SVG_NS = "http://www.w3.org/2000/svg";
let nextVortexMarkId = 0;

function createSvgElement(
  doc: Document,
  tag: string,
  attrs: Readonly<Record<string, string>>,
): SVGElement {
  const el = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

function createVortexMarkDefs(
  doc: Document,
  bgId: string,
  bladeId: string,
  pathId: string,
): SVGElement {
  const defs = createSvgElement(doc, "defs", {});
  const bgGrad = createSvgElement(doc, "linearGradient", {
    id: bgId,
    x1: "48",
    y1: "32",
    x2: "464",
    y2: "480",
    gradientUnits: "userSpaceOnUse",
  });
  bgGrad.append(
    createSvgElement(doc, "stop", { offset: "0%", "stop-color": "#1E2438" }),
    createSvgElement(doc, "stop", { offset: "100%", "stop-color": "#0B0E18" }),
  );
  const bladeGrad = createSvgElement(doc, "linearGradient", {
    id: bladeId,
    x1: "0%",
    y1: "100%",
    x2: "100%",
    y2: "0%",
  });
  bladeGrad.append(
    createSvgElement(doc, "stop", { offset: "0%", "stop-color": "#4338CA" }),
    createSvgElement(doc, "stop", { offset: "45%", "stop-color": "#6366F1" }),
    createSvgElement(doc, "stop", { offset: "85%", "stop-color": "#22D3EE" }),
    createSvgElement(doc, "stop", { offset: "100%", "stop-color": "#CFFAFE" }),
  );
  defs.append(
    bgGrad,
    bladeGrad,
    createSvgElement(doc, "path", {
      id: pathId,
      d: "M -18 -56 C -8 -126, 66 -174, 146 -152 C 102 -128, 72 -96, 60 -42 C 52 -6, 32 16, 4 22 C 26 -6, 20 -36, -18 -56 Z",
      fill: `url(#${bladeId})`,
    }),
  );
  return defs;
}

function createVortexMarkGroup(doc: Document, pathId: string): SVGElement {
  const group = createSvgElement(doc, "g", { transform: "translate(256 256)" });
  group.append(
    createSvgElement(doc, "use", { href: `#${pathId}` }),
    createSvgElement(doc, "use", { href: `#${pathId}`, transform: "rotate(120)" }),
    createSvgElement(doc, "use", { href: `#${pathId}`, transform: "rotate(240)" }),
    createSvgElement(doc, "circle", {
      cx: "0",
      cy: "0",
      r: "54",
      fill: "#0E1320",
      stroke: "#22D3EE",
      "stroke-width": "10",
    }),
    createSvgElement(doc, "path", {
      d: "M 0 -24 L 0 18 M -18 2 L 0 21 L 18 2",
      stroke: "#E0F2FE",
      "stroke-width": "14",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
  );
  return group;
}

/** Compact Kinetic Vortex 3-blade emblem (inline-only with unique gradient/path IDs). */
export function createVortexMarkSvg(doc: Document, size = 18): SVGElement {
  nextVortexMarkId += 1;
  const bgId = `vtx-pill-bg-${nextVortexMarkId}`;
  const bladeId = `vtx-pill-blade-${nextVortexMarkId}`;
  const pathId = `vtx-pill-p-${nextVortexMarkId}`;
  const svg = createSvgElement(doc, "svg", {
    class: "vtx-brand-icon",
    viewBox: "0 0 512 512",
    width: String(size),
    height: String(size),
    fill: "none",
    "aria-hidden": "true",
  });
  const bgRect = createSvgElement(doc, "rect", {
    x: "20",
    y: "20",
    width: "472",
    height: "472",
    rx: "112",
    fill: `url(#${bgId})`,
  });
  svg.append(
    createVortexMarkDefs(doc, bgId, bladeId, pathId),
    bgRect,
    createVortexMarkGroup(doc, pathId),
  );
  return svg;
}

function createStrokeIcon(doc: Document, size: number, paths: readonly string[]): SVGElement {
  const svg = createSvgElement(doc, "svg", {
    class: "vtx-inline-icon",
    viewBox: "0 0 24 24",
    width: String(size),
    height: String(size),
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  for (const d of paths) svg.append(createSvgElement(doc, "path", { d }));
  return svg;
}

export function createDownloadIconSvg(doc: Document, size = 14): SVGElement {
  return createStrokeIcon(doc, size, ["M12 3v12", "M7 10l5 5 5-5", "M5 20h14"]);
}

export function createCloseIconSvg(doc: Document, size = 14): SVGElement {
  return createStrokeIcon(doc, size, ["M18 6L6 18", "M6 6l12 12"]);
}

export function createCheckIconSvg(doc: Document, size = 15): SVGElement {
  return createStrokeIcon(doc, size, ["M20 6L9 17l-5-5"]);
}

export function createAlertIconSvg(doc: Document, size = 15): SVGElement {
  return createStrokeIcon(doc, size, [
    "M12 9v4",
    "M12 17h.01",
    "M10.3 3.9L1.8 18.5a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  ]);
}

export function createAudioIconSvg(doc: Document, size = 14): SVGElement {
  return createStrokeIcon(doc, size, [
    "M9 18V5l12-2v13",
    "M6 18a3 3 0 1 0 0-0.01",
    "M18 16a3 3 0 1 0 0-0.01",
  ]);
}

export function createVideoIconSvg(doc: Document, size = 14): SVGElement {
  return createStrokeIcon(doc, size, [
    "M3 7a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
    "M16 10l5-3v10l-5-3z",
  ]);
}
