import axe from "axe-core";
import { JSDOM } from "jsdom";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ClipboardUrlDetectedDto } from "./bindings/client.js";
import { ClipboardBanner } from "./features/capture/ClipboardBanner.js";
import { ensureI18n } from "./shared/i18n/index.js";

const SAMPLE_FILE_DETECTION: ClipboardUrlDetectedDto = {
  url: "https://cdn.example.com/releases/vortex-1.0.zip?token=TOP_SECRET_QUERY_TOKEN",
  displayUrl: "https://cdn.example.com/releases/vortex-1.0.zip?token=[REDACTED]",
  kind: "direct_file",
  suggestedFilename: "vortex-1.0.zip",
  extension: "zip",
  mediaKind: null,
  autoStart: false,
  detectedAtMs: 1_765_000_000_000,
};

const SAMPLE_YOUTUBE_DETECTION: ClipboardUrlDetectedDto = {
  url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
  displayUrl: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
  kind: "media_url",
  suggestedFilename: null,
  extension: null,
  mediaKind: "youtube_video",
  autoStart: false,
  detectedAtMs: 1_765_000_001_000,
};

describe("ClipboardBanner (P2-T15 bilingual EN LTR / AR RTL & axe-core)", () => {
  it("renders EN (LTR) direct-file banner with redacted URL, Add Download & Dismiss, and 0 axe-core violations", async () => {
    const i18n = ensureI18n();
    await i18n.changeLanguage("en");

    const html = renderToStaticMarkup(
      createElement(ClipboardBanner, {
        item: SAMPLE_FILE_DETECTION,
        onAddDownload: () => undefined,
        onDismiss: () => undefined,
      }),
    );

    expect(html).toContain("Downloadable link detected in clipboard");
    expect(html).toContain("Direct File");
    expect(html).toContain("vortex-1.0.zip");
    expect(html).toContain("token=[REDACTED]");
    expect(html).not.toContain("TOP_SECRET_QUERY_TOKEN");
    expect(html).toContain("Add Download");
    expect(html).toContain("Dismiss");

    const dom = new JSDOM(
      `<!DOCTYPE html><html lang="en" dir="ltr"><head><title>Clipboard EN</title></head><body><main>${html}</main></body></html>`,
    );
    const results = await axe.run(dom.window.document.documentElement, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(results.violations).toEqual([]);
  });

  it("renders AR (RTL) media URL banner with YouTube badge, LTR URL isolation, and 0 axe-core violations", async () => {
    const i18n = ensureI18n();
    await i18n.changeLanguage("ar");

    const html = renderToStaticMarkup(
      createElement(ClipboardBanner, {
        item: SAMPLE_YOUTUBE_DETECTION,
        onAddDownload: () => undefined,
        onDismiss: () => undefined,
      }),
    );

    expect(html).toContain("تم رصد رابط فيديو أو بث في الحافظة");
    expect(html).toContain("YouTube");
    expect(html).toContain("vtx-ltr-isolate");
    expect(html).toContain("إضافة تحميل");
    expect(html).toContain("تجاهل");

    const dom = new JSDOM(
      `<!DOCTYPE html><html lang="ar" dir="rtl"><head><title>Clipboard AR</title></head><body><main>${html}</main></body></html>`,
    );
    const results = await axe.run(dom.window.document.documentElement, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(results.violations).toEqual([]);

    await i18n.changeLanguage("en");
  });
});
