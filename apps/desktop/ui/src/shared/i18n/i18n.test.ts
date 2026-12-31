import { ERROR_CODES, SUGGESTED_ACTIONS } from "@vortex/protocol";
import { afterEach, describe, expect, it } from "vitest";
import { ensureI18n } from "./index.js";
import { arTranslation } from "./locales/ar.js";
import { enTranslation } from "./locales/en.js";

function collectLeafKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix.length > 0 ? `${prefix}.${k}` : k;
    if (typeof v === "object" && v !== null && !Array.isArray(v)) {
      keys.push(...collectLeafKeys(v as Record<string, unknown>, full));
    } else {
      keys.push(full);
    }
  }
  return keys.sort();
}

describe("29/29 Bilingual i18n completeness & 6-form Arabic ICU plurals (C4-028 / W4-R4-15)", () => {
  afterEach(async () => {
    await ensureI18n().changeLanguage("en");
  });

  it("all 29 ErrorCodes translate in EN and AR with ICU messageParams and 6-form Arabic plurals", async () => {
    const i18n = ensureI18n();
    expect(ERROR_CODES.length).toBe(29);
    expect(SUGGESTED_ACTIONS.length).toBe(16);

    // Exact 1:1 key parity between en and ar (and zero pruned orphan keys from C4-027)
    const enKeys = collectLeafKeys(enTranslation as unknown as Record<string, unknown>);
    const arKeys = collectLeafKeys(arTranslation as unknown as Record<string, unknown>);
    expect(arKeys).toEqual(enKeys);
    for (const orphan of [
      "nav.add",
      "toolbar.pendingCaptures",
      "confirm.singleStream",
      "confirm.crossOriginNote",
      "addDialog.title",
      "addDialog.probingWarm",
      "addDialog.rangeSupported",
      "addDialog.addPaused",
      "addDialog.startNow",
      "progress.selectRowHint",
    ]) {
      expect(enKeys).not.toContain(orphan);
      expect(arKeys).not.toContain(orphan);
    }

    const sampleParams = {
      drive: "D:",
      needed: "4 GiB",
      file: "archive.zip",
      filesystem: "FAT32",
      size: "5 GiB",
      skewMinutes: "12",
      host: "cdn.example.com",
    };

    for (const lng of ["en", "ar"] as const) {
      await i18n.changeLanguage(lng);
      const fallback = i18n.t("errors.fallback");
      const seen = new Set<string>();

      for (const code of ERROR_CODES) {
        const rendered = i18n.t(`errors.${code}`, {
          ...sampleParams,
          defaultValue: fallback,
        });
        expect(rendered, `${lng}: errors.${code} fell back to generic fallback`).not.toBe(fallback);
        expect(rendered, `${lng}: errors.${code} leaked raw key`).not.toContain(`errors.${code}`);
        expect(seen.has(rendered), `${lng}: errors.${code} duplicated another message`).toBe(false);
        seen.add(rendered);

        // Rendering with zero params must also succeed without raw ICU syntax leakage
        const renderedNoParams = i18n.t(`errors.${code}`, { defaultValue: fallback });
        expect(renderedNoParams, `${lng}: errors.${code} (no params)`).not.toBe(fallback);
        expect(renderedNoParams, `${lng}: errors.${code} leaked ICU braces`).not.toMatch(
          /\{[a-zA-Z]+/,
        );
      }

      // Parameterized interpolation checks
      expect(i18n.t("errors.VTX-DISK-001", sampleParams)).toContain("D:");
      expect(i18n.t("errors.VTX-DISK-005", sampleParams)).toContain("FAT32");
      expect(i18n.t("errors.VTX-AUTH-002", sampleParams)).toContain("12");

      // All 16 SuggestedAction labels exist and are non-empty
      for (const action of SUGGESTED_ACTIONS) {
        const label = i18n.t(`errors.actions.${action}`, { defaultValue: "__MISSING__" });
        expect(label, `${lng}: missing action label ${action}`).not.toBe("__MISSING__");
        expect(label.trim().length).toBeGreaterThan(0);
      }
    }

    // 6-form CLDR Arabic ICU plural rules for confirm.discardAll & toolbar.itemsCount
    await i18n.changeLanguage("ar");
    const discard0 = i18n.t("confirm.discardAll", { count: 0 });
    const discard1 = i18n.t("confirm.discardAll", { count: 1 });
    const discard2 = i18n.t("confirm.discardAll", { count: 2 });
    const discard3 = i18n.t("confirm.discardAll", { count: 3 });
    const discard11 = i18n.t("confirm.discardAll", { count: 11 });
    const discard100 = i18n.t("confirm.discardAll", { count: 100 });

    expect(discard0).toContain("رفض الكل");
    expect(discard1).toContain("طلب واحد");
    expect(discard2).toContain("طلبين");
    expect(discard3).toContain("3");
    expect(discard11).toContain("11");
    expect(discard11).toContain("طلباً");
    expect(discard100).toContain("100");
    expect(new Set([discard0, discard1, discard2, discard3, discard11, discard100]).size).toBe(6);

    const itemsForms = [0, 1, 2, 3, 11, 100].map((count) =>
      i18n.t("toolbar.itemsCount", { count }),
    );
    expect(new Set(itemsForms).size).toBe(6);
  });
});
