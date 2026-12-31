// @vitest-environment jsdom
/**
 * Real Mounted TanStack Virtual & CSS-Loaded WCAG 2.2 AA Tests (`C4-032` / `W4-R4-19`).
 */

import { DOWNLOAD_ROW_HEIGHT_PX } from "@vortex/design-tokens";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import { createDomHarness, runMountedAxe } from "./__tests__/domHarness.js";
import type { DownloadSummaryDto } from "./bindings/client.js";
import { VirtualizedDownloadsTable, useDownloadsStore } from "./features/downloads/index.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { VtxErrorCard } from "./shared/ui/VtxErrorCard.js";

function makeVirtualizationRows(count: number): DownloadSummaryDto[] {
  const categories = ["video", "compressed", "programs", "documents", "audio", "images"];
  const states = ["completed", "paused", "downloading", "queued"];
  const now = Date.now();
  return Array.from({ length: count }, (_, idx) => {
    const cat = categories[idx % categories.length] ?? "other";
    const st = states[idx % states.length] ?? "completed";
    const total = 10_485_760 + (idx % 64) * 1_048_576;
    const done = st === "completed" ? total : Math.floor(total * 0.45);
    return {
      id: `0192f3a4-0000-7000-8000-${String(idx + 1).padStart(12, "0")}`,
      file_name: `vortex-dataset-${String(idx + 1).padStart(5, "0")}.${cat === "video" ? "mp4" : "zip"}`,
      save_dir: "D:/Downloads",
      display_url: `https://mirror.example.org/files/dataset-${idx + 1}.zip`,
      total_size: total,
      downloaded_bytes: done,
      state_slug: st,
      speed_bps: st === "downloading" ? 4_194_304 : 0,
      eta_secs: st === "downloading" ? 12 : null,
      active_workers: st === "downloading" ? 4 : 0,
      supports_range: true,
      category_id: cat,
      queue_id: "main",
      priority: "normal",
      created_at_ms: now - idx * 1000,
      completed_at_ms: st === "completed" ? now - idx * 500 : null,
      error: null,
    };
  });
}

describe("10,000-Row Mounted Virtualization & ICU Arabic Localization (C4-032 / W4-R4-19)", () => {
  afterEach(async () => {
    useDownloadsStore.setState({
      items: [],
      allItems: [],
      selectedId: null,
      activeStateFilter: null,
      activeCategoryFilter: null,
      searchQuery: "",
    });
    await ensureI18n().changeLanguage("en");
  });

  it("mounted TanStack Virtual scrolls 10000 rows and CSS-loaded axe-core wcag22aa audits populated table", async () => {
    await ensureI18n().changeLanguage("en");
    expect("seedVirtualizationRows" in useDownloadsStore.getState()).toBe(false);
    const seeded = makeVirtualizationRows(10_000);
    useDownloadsStore.setState({
      items: seeded,
      allItems: seeded,
      selectedId: seeded[0]?.id ?? null,
    });
    const tenThousand = useDownloadsStore.getState().items;
    expect(tenThousand.length).toBe(10_000);
    expect(DOWNLOAD_ROW_HEIGHT_PX).toBe(56);

    const harness = createDomHarness({
      lang: "en",
      theme: "dark",
      injectStyles: true,
      viewportHeight: 600,
    });
    const proto = harness.dom.window.HTMLElement.prototype;
    const origOffsetH = Object.getOwnPropertyDescriptor(proto, "offsetHeight");
    const origClientH = Object.getOwnPropertyDescriptor(proto, "clientHeight");
    const origGetRect = proto.getBoundingClientRect;

    Object.defineProperty(proto, "offsetHeight", {
      get() {
        return (this as HTMLElement).classList?.contains("vtx-table-viewport") ? 600 : 56;
      },
      configurable: true,
    });
    Object.defineProperty(proto, "clientHeight", {
      get() {
        return (this as HTMLElement).classList?.contains("vtx-table-viewport") ? 600 : 56;
      },
      configurable: true,
    });
    proto.getBoundingClientRect = function getBoundingClientRect() {
      const isViewport = (this as HTMLElement).classList?.contains("vtx-table-viewport");
      const h = isViewport ? 600 : 56;
      return {
        x: 0,
        y: 0,
        width: 1000,
        height: h,
        top: 0,
        left: 0,
        right: 1000,
        bottom: h,
        toJSON: () => ({}),
      } as DOMRect;
    };

    try {
      const renderTable = () =>
        createElement(
          "main",
          null,
          createElement(VirtualizedDownloadsTable, {
            items: tenThousand,
            selectedId: tenThousand[0]?.id ?? null,
            onSelect: () => undefined,
            onInspectProgress: () => undefined,
            onTogglePauseResume: () => undefined,
            onDelete: () => undefined,
          }),
        );

      await harness.render(renderTable());

      const viewport = harness.container.querySelector<HTMLElement>(".vtx-table-viewport");
      expect(viewport).not.toBeNull();
      if (viewport === null) return;

      const initialRows = harness.container.querySelectorAll('[role="row"]');
      expect(initialRows.length).toBeGreaterThan(0);
      expect(initialRows.length).toBeLessThanOrEqual(28);

      // Scroll to row ~5,000 (scrollTop = 5000 * 56 = 280,000px) -> proves REAL virtual windowing (NOT SSR fallback!)
      await act(async () => {
        viewport.scrollTop = 5_000 * DOWNLOAD_ROW_HEIGHT_PX;
        viewport.dispatchEvent(new harness.dom.window.Event("scroll"));
        await new Promise((r) => setTimeout(r, 180));
      });

      const scrolledRows = Array.from(harness.container.querySelectorAll('[role="row"]'));
      expect(scrolledRows.length).toBeGreaterThan(0);
      expect(scrolledRows.length).toBeLessThanOrEqual(28);
      const rowIndices = scrolledRows.map((el) => Number(el.getAttribute("aria-rowindex") ?? "0"));
      expect(rowIndices.some((idx) => idx >= 4990 && idx <= 5020)).toBe(true);

      // CSS-loaded axe-core WCAG 2.2 AA audit (color-contrast + nested-interactive enabled!)
      const results = await runMountedAxe(harness.dom);
      expect(results.violations).toEqual([]);
    } finally {
      if (origOffsetH !== undefined) Object.defineProperty(proto, "offsetHeight", origOffsetH);
      if (origClientH !== undefined) Object.defineProperty(proto, "clientHeight", origClientH);
      proto.getBoundingClientRect = origGetRect;
      await harness.cleanup();
    }
  });

  it("formats all 6 Arabic ICU plural categories and 3-Tier VTX-* error cards", async () => {
    const i18n = ensureI18n();
    await i18n.changeLanguage("ar");

    expect(i18n.t("toolbar.itemsCount", { count: 0 })).toContain("لا توجد");
    expect(i18n.t("toolbar.itemsCount", { count: 1 })).toContain("ملف واحد");
    expect(i18n.t("toolbar.itemsCount", { count: 2 })).toContain("ملفان");
    expect(i18n.t("toolbar.itemsCount", { count: 5 })).toContain("5 ملفات");
    expect(i18n.t("toolbar.itemsCount", { count: 15 })).toContain("15 ملفاً");
    expect(i18n.t("toolbar.itemsCount", { count: 100 })).toContain("100 ملف");

    const errHtml = renderToStaticMarkup(
      createElement(VtxErrorCard, {
        error: {
          code: "VTX-RES-002",
          category: "Resource",
          recoverability: { kind: "UserActionRequired" },
          userMessageKey: "errors.VTX-RES-002",
          messageParams: {},
          suggestedActions: ["RefreshLink", "CopyDiagnostics"],
          technicalDetail: "HTTP 403 signed token expired",
          traceId: "0192f3a4-88b1-7000-8000-000000000042",
        },
      }),
    );
    expect(errHtml).toContain("انتهت صلاحية رابط التحميل");
    expect(errHtml).toContain("تحديث الرابط من المتصفح");
  });
});
