/**
 * Shared JSDOM + React 19 Mounted Test Harness & CSS-Loaded `axe-core` `wcag22aa` Auditor (`C4-032`).
 *
 * Works seamlessly in BOTH Vitest `jsdom` environment (reusing the active JSDOM realm cleanly so
 * `axe-core` and React 19 share the exact same `window`/`document` with zero cross-realm warnings)
 * and Vitest `node` environment (creating a dedicated isolated JSDOM).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import axe from "axe-core";
import { JSDOM } from "jsdom";
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { vi } from "vitest";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(currentDir, "../..");
const repoRoot = path.resolve(uiRoot, "../../..");

let cachedCssSources: {
  readonly tokens: string;
  readonly bundle: string;
} | null = null;

function resolveCssImportsRecursive(entryPath: string, seen = new Set<string>()): string {
  const abs = path.resolve(entryPath);
  if (seen.has(abs)) return "";
  seen.add(abs);
  const raw = fs.readFileSync(abs, "utf8");
  const dir = path.dirname(abs);
  const parts: string[] = [];
  const importRe = /@import\s+["']([^"']+)["']\s*;/g;
  let match: RegExpExecArray | null;
  while ((match = importRe.exec(raw)) !== null) {
    const spec = match[1];
    if (spec === undefined || !spec.startsWith(".")) continue;
    parts.push(resolveCssImportsRecursive(path.resolve(dir, spec), seen));
  }
  parts.push(raw.replace(/@import[^;]+;/g, ""));
  return parts.join("\n");
}

function loadCssSources(): {
  readonly tokens: string;
  readonly bundle: string;
} {
  if (cachedCssSources === null) {
    cachedCssSources = {
      tokens: fs.readFileSync(path.resolve(repoRoot, "packages/design-tokens/tokens.css"), "utf8"),
      bundle: resolveCssImportsRecursive(path.resolve(uiRoot, "src/styles/index.css")),
    };
  }
  return cachedCssSources;
}

function buildResolvedStylesheet(theme: "dark" | "light"): string {
  const { tokens, bundle } = loadCssSources();
  const tokenMap = new Map<string, string>();

  const extractVars = (block: string): void => {
    const varRe = /(--vtx-[a-z0-9-]+)\s*:\s*([^;]+);/gi;
    let m: RegExpExecArray | null;
    while ((m = varRe.exec(block)) !== null) {
      const k = m[1]?.trim();
      const v = m[2]?.trim();
      if (k !== undefined && v !== undefined && !v.startsWith("oklch(")) {
        tokenMap.set(k, v);
      }
    }
  };

  const lightMatch = /:root,\s*\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/.exec(tokens);
  if (lightMatch?.[1] !== undefined) extractVars(lightMatch[1]);
  if (theme === "dark") {
    const darkMatch = /\n\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/.exec(tokens);
    if (darkMatch?.[1] !== undefined) extractVars(darkMatch[1]);
  }

  return `${tokens}\n${bundle}`
    .replace(/@import[^;]+;/g, "")
    .replace(/@supports[\s\S]*?\}\s*\}/g, "")
    .replace(
      /var\(\s*(--vtx-[a-z0-9-]+)(?:\s*,\s*([^)]+))?\)/gi,
      (_full, name: string, fb?: string) => {
        return tokenMap.get(name) ?? fb?.trim() ?? "#000000";
      },
    );
}

export interface DomWindowLike {
  readonly window: Window & typeof globalThis;
}

export interface MountedDomHarness {
  readonly dom: DomWindowLike;
  readonly container: HTMLElement;
  readonly root: Root;
  readonly render: (el: ReactElement) => Promise<void>;
  readonly cleanup: () => Promise<void>;
}

const GLOBAL_DOM_KEYS = [
  "window",
  "document",
  "navigator",
  "HTMLElement",
  "HTMLButtonElement",
  "HTMLInputElement",
  "HTMLCanvasElement",
  "Node",
  "Element",
  "Event",
  "KeyboardEvent",
  "MouseEvent",
  "CustomEvent",
  "ResizeObserver",
  "requestAnimationFrame",
  "cancelAnimationFrame",
  "getComputedStyle",
  "localStorage",
  "matchMedia",
] as const;

export interface MountOptions {
  readonly url?: string;
  readonly lang?: "en" | "ar";
  readonly theme?: "dark" | "light";
  readonly injectStyles?: boolean;
  readonly viewportHeight?: number;
}

function installWindowStubs(win: Window & typeof globalThis, viewportHeight: number): void {
  const fakeCanvasCtx = {
    setTransform: vi.fn(),
    clearRect: vi.fn(),
    fillRect: vi.fn(),
    beginPath: vi.fn(),
    moveTo: vi.fn(),
    lineTo: vi.fn(),
    closePath: vi.fn(),
    stroke: vi.fn(),
    fill: vi.fn(),
    save: vi.fn(),
    restore: vi.fn(),
    createLinearGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    lineCap: "butt",
    lineJoin: "miter",
    globalAlpha: 1,
  };
  Object.defineProperty(win.HTMLCanvasElement.prototype, "getContext", {
    value: () => fakeCanvasCtx,
    configurable: true,
  });

  Object.defineProperty(win, "matchMedia", {
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(() => true),
    }),
    configurable: true,
    writable: true,
  });

  class MockResizeObserver {
    private readonly cb: ResizeObserverCallback;
    constructor(cb: ResizeObserverCallback) {
      this.cb = cb;
    }
    observe(target: Element): void {
      const h = (target as HTMLElement).clientHeight || viewportHeight;
      const w = (target as HTMLElement).clientWidth || 1000;
      this.cb(
        [
          {
            target,
            contentRect: {
              x: 0,
              y: 0,
              width: w,
              height: h,
              top: 0,
              left: 0,
              right: w,
              bottom: h,
              toJSON: () => ({}),
            } as DOMRectReadOnly,
            borderBoxSize: [{ inlineSize: w, blockSize: h }],
            contentBoxSize: [{ inlineSize: w, blockSize: h }],
            devicePixelContentBoxSize: [{ inlineSize: w, blockSize: h }],
          },
        ],
        this as unknown as ResizeObserver,
      );
    }
    unobserve(): void {
      // no-op
    }
    disconnect(): void {
      // no-op
    }
  }
  Object.defineProperty(win, "ResizeObserver", {
    value: MockResizeObserver,
    configurable: true,
    writable: true,
  });

  Object.defineProperty(win, "requestAnimationFrame", {
    value: (cb: FrameRequestCallback) => {
      cb(performance.now());
      return 1;
    },
    configurable: true,
    writable: true,
  });
  Object.defineProperty(win, "cancelAnimationFrame", {
    value: () => undefined,
    configurable: true,
    writable: true,
  });
}

export function createDomHarness(options: MountOptions = {}): MountedDomHarness {
  const {
    url = "http://tauri.localhost/",
    lang = "en",
    theme = "dark",
    injectStyles = false,
    viewportHeight = 600,
  } = options;
  const dir = lang === "ar" ? "rtl" : "ltr";

  const actGlobal = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean | undefined };
  const prevAct = actGlobal.IS_REACT_ACT_ENVIRONMENT;
  actGlobal.IS_REACT_ACT_ENVIRONMENT = true;

  // Reuse active Vitest jsdom realm when running under `@vitest-environment jsdom`
  if (typeof window !== "undefined" && typeof document !== "undefined") {
    const win = window;
    const prevHref = win.location.href;
    const parsedUrl = new URL(url, "http://localhost/");
    try {
      win.history.replaceState({}, "", `${parsedUrl.pathname}${parsedUrl.search}${parsedUrl.hash}`);
    } catch {
      // Cross-origin replaceState ignored; path/search preserved
    }

    document.documentElement.lang = lang;
    document.documentElement.dir = dir;
    document.documentElement.setAttribute("data-theme", theme);
    document.head.innerHTML = "<title>Vortex</title>";
    document.body.innerHTML = '<div id="root"></div>';

    if (injectStyles) {
      const styleEl = document.createElement("style");
      styleEl.textContent = buildResolvedStylesheet(theme);
      document.head.appendChild(styleEl);
    }

    installWindowStubs(win, viewportHeight);

    const container = document.getElementById("root");
    if (container === null) throw new Error("Missing #root mount container");
    const root = createRoot(container);

    return {
      dom: { window: win },
      container,
      root,
      render: async (el: ReactElement) => {
        await act(async () => {
          root.render(el);
        });
      },
      cleanup: async () => {
        await act(async () => {
          root.unmount();
        });
        document.head.innerHTML = "<title>Vortex</title>";
        document.body.innerHTML = "";
        try {
          const prev = new URL(prevHref);
          win.history.replaceState({}, "", `${prev.pathname}${prev.search}${prev.hash}`);
        } catch {
          // ignore
        }
        actGlobal.IS_REACT_ACT_ENVIRONMENT = prevAct;
      },
    };
  }

  // Node Vitest environment: create isolated JSDOM and bind globals cleanly
  const jsdom = new JSDOM(
    `<!doctype html><html lang="${lang}" dir="${dir}" data-theme="${theme}"><head><title>Vortex</title></head><body><div id="root"></div></body></html>`,
    { url, pretendToBeVisual: true },
  );

  const win = jsdom.window as unknown as Window & typeof globalThis;
  if (injectStyles) {
    const styleEl = win.document.createElement("style");
    styleEl.textContent = buildResolvedStylesheet(theme);
    win.document.head.appendChild(styleEl);
  }
  installWindowStubs(win, viewportHeight);

  const saved = new Map<string, PropertyDescriptor | undefined>();
  for (const key of GLOBAL_DOM_KEYS) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    const val = (win as unknown as Record<string, unknown>)[key];
    Object.defineProperty(globalThis, key, { value: val, configurable: true, writable: true });
  }

  const container = win.document.getElementById("root");
  if (container === null) throw new Error("Missing #root mount container");
  const root = createRoot(container);

  return {
    dom: { window: win },
    container,
    root,
    render: async (el: ReactElement) => {
      await act(async () => {
        root.render(el);
      });
    },
    cleanup: async () => {
      await act(async () => {
        root.unmount();
      });
      actGlobal.IS_REACT_ACT_ENVIRONMENT = prevAct;
      for (const key of GLOBAL_DOM_KEYS) {
        const desc = saved.get(key);
        if (desc !== undefined) {
          Object.defineProperty(globalThis, key, desc);
        } else {
          Reflect.deleteProperty(globalThis, key);
        }
      }
      jsdom.window.close();
    },
  };
}

/** Runs `axe-core` WCAG 2.2 AA audit (including `nested-interactive` and `color-contrast`) on mounted DOM. */
export async function runMountedAxe(
  dom: DomWindowLike,
  options: { readonly includeColorContrast?: boolean } = {},
): Promise<axe.AxeResults> {
  const { includeColorContrast = true } = options;
  return axe.run(dom.window.document.documentElement, {
    runOnly: {
      type: "tag",
      values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"],
    },
    rules: {
      "color-contrast": { enabled: includeColorContrast },
      "nested-interactive": { enabled: true },
    },
  });
}

/** Sets a controlled React `<input>` value and dispatches a bubbling `input` event. */
export async function setInputValue(
  dom: DomWindowLike,
  input: HTMLInputElement,
  value: string,
): Promise<void> {
  const proto = dom.window.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  await act(async () => {
    setter?.call(input, value);
    input.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
    input.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
  });
}
