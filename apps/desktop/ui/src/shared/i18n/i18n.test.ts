import { ERROR_CODES, SUGGESTED_ACTIONS } from "@vortex/protocol";
import { afterEach, describe, expect, it } from "vitest";
import { ensureI18n, resources } from "./index.js";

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

    // Exact 1:1 key parity between en and ar
    const enKeys = collectLeafKeys(resources.en.translation as unknown as Record<string, unknown>);
    const arKeys = collectLeafKeys(resources.ar.translation as unknown as Record<string, unknown>);
    expect(arKeys).toEqual(enKeys);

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

    // 6-form CLDR Arabic ICU plural rules for toolbar.pendingCaptures & confirm.discardAll
    await i18n.changeLanguage("ar");
    const pending0 = i18n.t("toolbar.pendingCaptures", { count: 0 });
    const pending1 = i18n.t("toolbar.pendingCaptures", { count: 1 });
    const pending2 = i18n.t("toolbar.pendingCaptures", { count: 2 });
    const pending3 = i18n.t("toolbar.pendingCaptures", { count: 3 });
    const pending11 = i18n.t("toolbar.pendingCaptures", { count: 11 });
    const pending100 = i18n.t("toolbar.pendingCaptures", { count: 100 });

    expect(pending0).toContain("لا توجد");
    expect(pending1).toContain("ينتظر");
    expect(pending2).toContain("ينتظران");
    expect(pending3).toContain("3");
    expect(pending11).toContain("طلباً");
    expect(pending100).toContain("100");
    expect(new Set([pending0, pending1, pending2, pending3, pending11, pending100]).size).toBe(6);

    const discard11 = i18n.t("confirm.discardAll", { count: 11 });
    expect(discard11).toContain("11");
    expect(discard11).toContain("طلباً");
  });
});
