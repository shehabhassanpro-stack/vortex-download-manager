/**
 * Synchronous `i18next` + `ICU` MessageFormat setup (`P1-T31`, `C4-028` / `W4-R4-15`).
 *
 * - Complete 1:1 English (`en`, LTR default) and Arabic (`ar`, RTL) dictionaries (`29/29` ErrorCodes,
 *   `16/16` SuggestedActions, 6-form CLDR Arabic plurals, and `TH-23` launch dialog).
 * - Supplies safe `"_"` sentinel defaults for optional ICU error `messageParams` so both
 *   parameterized and parameterless lookups render cleanly without missing-value errors.
 * - Syncs `document.documentElement.lang` and `dir` automatically on `languageChanged`.
 */

import i18next, { type I18nFormatModule, type i18n as I18nInstance } from "i18next";
import ICU from "i18next-icu";
import { initReactI18next } from "react-i18next";
import { arTranslation } from "./ar.js";
import { enTranslation } from "./en.js";

export { arTranslation, enTranslation };

export const resources = {
  ar: { translation: arTranslation },
  en: { translation: enTranslation },
} as const;

/** Default `"_"` sentinels for optional ICU `{param, select, _ {} other {...}}` error templates. */
export const OPTIONAL_ERROR_ICU_DEFAULTS: Readonly<Record<string, string>> = Object.freeze({
  drive: "_",
  needed: "_",
  file: "_",
  filesystem: "_",
  size: "_",
  skewMinutes: "_",
  host: "_",
});

interface RuntimeIcuModule {
  init(instance: I18nInstance, options?: Record<string, unknown>): void;
  parse(
    res: string,
    options: Record<string, unknown>,
    lng: string,
    ns: string,
    key: string,
    info?: Record<string, unknown>,
  ): string;
  addLookupKeys(
    finalKeys: string[],
    key: string,
    code: string,
    ns: string,
    options: Record<string, unknown>,
  ): string[];
}

function withOptionalIcuDefaults(
  raw: Record<string, unknown> | undefined,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...OPTIONAL_ERROR_ICU_DEFAULTS };
  if (raw !== undefined) {
    for (const [k, v] of Object.entries(raw)) {
      if (v !== undefined && v !== null && v !== "") {
        merged[k] = v;
      }
    }
  }
  return merged;
}

function createVortexIcuFormat(): I18nFormatModule & RuntimeIcuModule {
  const inner = new ICU() as unknown as RuntimeIcuModule;
  return {
    type: "i18nFormat",
    init(instance: I18nInstance, options?: Record<string, unknown>): void {
      inner.init(instance, options);
    },
    parse(
      res: string,
      options: Record<string, unknown>,
      lng: string,
      ns: string,
      key: string,
      info?: Record<string, unknown>,
    ): string {
      const safeOptions = withOptionalIcuDefaults(options);
      const replaceObj = options?.["replace"];
      if (typeof replaceObj === "object" && replaceObj !== null && !Array.isArray(replaceObj)) {
        safeOptions["replace"] = withOptionalIcuDefaults(replaceObj as Record<string, unknown>);
      }
      return inner.parse(res, safeOptions, lng, ns, key, info);
    },
    addLookupKeys(
      finalKeys: string[],
      key: string,
      code: string,
      ns: string,
      options: Record<string, unknown>,
    ): string[] {
      return inner.addLookupKeys(finalKeys, key, code, ns, options);
    },
  };
}

let initializedInstance: I18nInstance | null = null;

export function ensureI18n(): I18nInstance {
  if (initializedInstance !== null) {
    return initializedInstance;
  }
  const instance = i18next.createInstance();
  void instance
    .use(createVortexIcuFormat())
    .use(initReactI18next)
    .init({
      lng: "en",
      fallbackLng: "en",
      resources,
      initAsync: false,
      interpolation: {
        escapeValue: false,
      },
    });

  instance.on("languageChanged", (lng: string) => {
    if (typeof document !== "undefined") {
      const normalized = lng === "ar" ? "ar" : "en";
      document.documentElement.lang = normalized;
      document.documentElement.dir = normalized === "ar" ? "rtl" : "ltr";
    }
  });

  initializedInstance = instance;
  return instance;
}

ensureI18n();
