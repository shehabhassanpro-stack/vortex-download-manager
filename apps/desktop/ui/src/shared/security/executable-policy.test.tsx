import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ensureI18n } from "../i18n/index.js";
import { ExecutableLaunchDialog } from "./ExecutableLaunchDialog.js";
import {
  HIGH_RISK_EXECUTABLE_EXTENSIONS,
  assessExecutableLaunch,
  extractCompoundDisplayExtension,
  extractFileExtension,
  hasDeceptiveDoubleExtension,
  isExecutableFilename,
  replaceDisplayExtension,
} from "./executable-policy.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rustExtensionsPath = path.resolve(
  currentDir,
  "../../../../../../crates/vortex-domain/src/security/extensions.rs",
);

function parseRustHighRiskExtensions(): string[] {
  const source = fs.readFileSync(rustExtensionsPath, "utf8");
  const match =
    /pub const HIGH_RISK_EXECUTABLE_EXTENSIONS:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/.exec(source);
  if (match === null || match[1] === undefined) {
    throw new Error("Could not parse HIGH_RISK_EXECUTABLE_EXTENSIONS from Rust source");
  }
  return Array.from(match[1].matchAll(/"([^"]+)"/g), (m) => m[1] ?? "");
}

describe("56-extension TH-23 executable launch policy & dialog (C4-018 / BP01 §2.7)", () => {
  afterEach(async () => {
    await ensureI18n().changeLanguage("en");
    vi.restoreAllMocks();
  });

  it("matches all 56 canonical high-risk extensions from vortex-domain 1:1 and defeats Win32 ADS, trailing dot/space, double-ext, and RTLO bypasses", () => {
    const rustExts = parseRustHighRiskExtensions();
    expect(rustExts.length).toBe(56);
    expect([...HIGH_RISK_EXECUTABLE_EXTENSIONS]).toEqual(rustExts);

    for (const ext of rustExts) {
      expect(
        isExecutableFilename(`sample.${ext}`),
        `Missing canonical high-risk extension .${ext}`,
      ).toBe(true);
      expect(
        isExecutableFilename(`SAMPLE.${ext.toUpperCase()}`),
        `Case-insensitive check failed for .${ext}`,
      ).toBe(true);
    }

    // Adversarial Win32 & Unicode evasion vectors
    expect(isExecutableFilename("payload.exe .")).toBe(true);
    expect(isExecutableFilename("report.exe.   ")).toBe(true);
    expect(isExecutableFilename("payload.exe::$DATA")).toBe(true);
    expect(isExecutableFilename("manual.chm:Zone.Identifier")).toBe(true);
    expect(isExecutableFilename("invoice_\u202Efdp.exe")).toBe(true);
    expect(isExecutableFilename("C:\\Users\\Public\\evil.appref-ms")).toBe(true);
    expect(isExecutableFilename("dir.mp4/README")).toBe(false);
    expect(extractFileExtension("dir.mp4/README")).toBe("");
    expect(extractFileExtension("payload.exe::$DATA")).toBe("exe");
    expect(extractFileExtension("payload.exe .")).toBe("exe");

    // Double-extension lures & assessment
    expect(hasDeceptiveDoubleExtension("movie.mp4.exe")).toBe(true);
    expect(hasDeceptiveDoubleExtension("Invoice.pdf .exe")).toBe(true);
    expect(hasDeceptiveDoubleExtension("archive.tar.gz.exe")).toBe(true);
    expect(hasDeceptiveDoubleExtension("report.pdf.exe:stream")).toBe(true);
    expect(hasDeceptiveDoubleExtension("setup.exe")).toBe(false);

    const assessed = assessExecutableLaunch("movie_\u202E.mp4.exe .");
    expect(assessed.isHighRisk).toBe(true);
    expect(assessed.extension).toBe("exe");
    expect(assessed.hasDoubleExtension).toBe(true);
    expect(assessed.hasBidiSpoof).toBe(true);

    // Canonical compound display extension & restore helpers (C4-036 deduplication)
    expect(extractCompoundDisplayExtension("archive.tar.gz")).toBe(".tar.gz");
    expect(extractCompoundDisplayExtension("backup.TAR.ZST")).toBe(".TAR.ZST");
    expect(extractCompoundDisplayExtension("setup.exe")).toBe(".exe");
    expect(extractCompoundDisplayExtension("README")).toBe("");
    expect(replaceDisplayExtension("archive", ".tar.gz")).toBe("archive.tar.gz");
    expect(replaceDisplayExtension("archive.tar", ".tar.gz")).toBe("archive.tar.gz");
    expect(replaceDisplayExtension("archive.txt", ".tar.gz")).toBe("archive.tar.gz");
    expect(replaceDisplayExtension("archive.tar.gz", ".tar.gz")).toBe("archive.tar.gz");
  });

  it("ExecutableLaunchDialog traps focus, auto-focuses Cancel, promotes Reveal in Folder, blocks background shortcuts, and passes confirmExecutable=true", async () => {
    const dom = new JSDOM(
      `<!doctype html><html lang="en" dir="ltr"><body><div id="root"></div></body></html>`,
      { url: "http://tauri.localhost/" },
    );
    const actGlobal = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean | undefined };
    const prevAct = actGlobal.IS_REACT_ACT_ENVIRONMENT;
    const prevWin = globalThis.window;
    const prevDoc = globalThis.document;
    const prevHtmlEl = globalThis.HTMLElement;
    const prevBtnEl = globalThis.HTMLButtonElement;
    const prevNode = globalThis.Node;

    actGlobal.IS_REACT_ACT_ENVIRONMENT = true;
    Object.defineProperty(globalThis, "window", { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, "document", {
      value: dom.window.document,
      configurable: true,
    });
    Object.defineProperty(globalThis, "HTMLElement", {
      value: dom.window.HTMLElement,
      configurable: true,
    });
    Object.defineProperty(globalThis, "HTMLButtonElement", {
      value: dom.window.HTMLButtonElement,
      configurable: true,
    });
    Object.defineProperty(globalThis, "Node", { value: dom.window.Node, configurable: true });

    const bgShortcut = vi.fn();
    dom.window.addEventListener("keydown", bgShortcut);

    try {
      const container = dom.window.document.getElementById("root");
      if (container === null) {
        throw new Error("Missing #root mount container");
      }
      const root = createRoot(container);
      const onCancel = vi.fn();
      const onRevealInFolder = vi.fn();
      const onConfirmLaunch = vi.fn();

      await act(async () => {
        root.render(
          createElement(ExecutableLaunchDialog, {
            item: {
              id: "0192f3a4-0000-7000-8000-000000000321",
              file_name: "movie.mp4.exe",
              display_url: "https://cdn.untrusted.example/downloads/movie.mp4.exe",
              save_dir: "D:/Downloads",
            },
            onCancel,
            onRevealInFolder,
            onConfirmLaunch,
          }),
        );
      });

      // Zero inline style attributes (strict R4-T01 style-src 'self' CSP)
      expect(container.innerHTML).not.toContain("style=");

      const dialog = container.querySelector('[role="alertdialog"]');
      expect(dialog).not.toBeNull();
      expect(dialog?.getAttribute("aria-modal")).toBe("true");
      expect(container.textContent).toContain(
        "https://cdn.untrusted.example/downloads/movie.mp4.exe",
      );
      expect(container.textContent).toContain(".exe");
      expect(container.textContent).toContain("double extension");

      const cancelBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-exec-cancel"]',
      );
      const revealBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-exec-reveal"]',
      );
      const launchBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-exec-launch"]',
      );

      // Auto-focuses [Cancel] (never [Launch]); [Reveal in Folder] is primary CTA; [Launch] is danger-ghost
      expect(dom.window.document.activeElement).toBe(cancelBtn);
      expect(revealBtn?.className).toContain("vtx-btn-primary");
      expect(launchBtn?.className).toContain("vtx-btn-danger-ghost");
      expect(launchBtn?.className).not.toContain("vtx-btn-primary");

      // Background Space & Delete shortcuts are blocked while alertdialog is mounted
      await act(async () => {
        dom.window.dispatchEvent(
          new dom.window.KeyboardEvent("keydown", { key: " ", bubbles: true }),
        );
        dom.window.dispatchEvent(
          new dom.window.KeyboardEvent("keydown", { key: "Delete", bubbles: true }),
        );
      });
      expect(bgShortcut).not.toHaveBeenCalled();

      // Focus trap: Tab on last button wraps to first focusable inside dialog
      launchBtn?.focus();
      await act(async () => {
        dom.window.dispatchEvent(
          new dom.window.KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true }),
        );
      });
      expect(dialog?.contains(dom.window.document.activeElement)).toBe(true);
      expect(dom.window.document.activeElement).not.toBe(launchBtn);

      // Explicit click on [Launch] passes confirmExecutable = true
      await act(async () => {
        launchBtn?.click();
      });
      expect(onConfirmLaunch).toHaveBeenCalledWith("0192f3a4-0000-7000-8000-000000000321", true);

      // Clicking [Reveal in Folder] calls onRevealInFolder + onCancel
      await act(async () => {
        revealBtn?.click();
      });
      expect(onRevealInFolder).toHaveBeenCalledWith("0192f3a4-0000-7000-8000-000000000321");
      expect(onCancel).toHaveBeenCalledTimes(1);

      // Pressing Escape cancels cleanly
      await act(async () => {
        dom.window.dispatchEvent(
          new dom.window.KeyboardEvent("keydown", {
            key: "Escape",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(onCancel).toHaveBeenCalledTimes(2);

      await act(async () => {
        root.unmount();
      });
    } finally {
      dom.window.removeEventListener("keydown", bgShortcut);
      actGlobal.IS_REACT_ACT_ENVIRONMENT = prevAct;
      Object.defineProperty(globalThis, "window", { value: prevWin, configurable: true });
      Object.defineProperty(globalThis, "document", { value: prevDoc, configurable: true });
      Object.defineProperty(globalThis, "HTMLElement", { value: prevHtmlEl, configurable: true });
      Object.defineProperty(globalThis, "HTMLButtonElement", {
        value: prevBtnEl,
        configurable: true,
      });
      Object.defineProperty(globalThis, "Node", { value: prevNode, configurable: true });
    }
  });
});
