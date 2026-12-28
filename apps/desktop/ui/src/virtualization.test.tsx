// @vitest-environment jsdom
/**
 * Real Mounted TanStack Virtual & CSS-Loaded WCAG 2.2 AA Tests (`C4-032` / `W4-R4-19`).
 */

import { DOWNLOAD_ROW_HEIGHT_PX } from "@vortex/design-tokens";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import { createDomHarness, runMountedAxe } from "./__tests__/domHarness.js";
import { VirtualizedDownloadsTable } from "./features/downloads/VirtualizedDownloadsTable.js";
import { useDownloadsStore } from "./features/downloads/store.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { VtxErrorCard } from "./shared/ui/VtxErrorCard.js";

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
    useDownloadsStore.getState().seedVirtualizationRows(10_000);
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
