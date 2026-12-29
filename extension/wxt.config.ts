import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig } from "wxt";

/**
 * Deterministic 2048-bit RSA SPKI public key yielding fixed Chromium Extension ID:
 * `mpmpknhplomcjbdkbaopakoihjmhpbop`
 * Ensures `HKCU\...\NativeMessagingHosts\com.vortex.bridge` (`allowed_origins`) matches
 * unpacked dev builds (`just dev-ext-brave`) and Playwright E2E runs deterministically.
 * Omitted cleanly on Chrome Web Store builds when `VORTEX_STORE_BUILD=1` (`C4-038`).
 */
export const VORTEX_EXTENSION_PUBLIC_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAh6vye4LEPuri3ONaAGCfc+6mL0senqHF32yWjpPayFRtFNAKqX/vAZLIhCbQjNso9kE1pjUpRP5F6hTRM9RO7GGLGZuIQmiYMKoQlEt9zSlLgPbriQXstgk4F+c0uyHx8MsiBSAOCdo4afqGgorvbp4ozB/63ocITebiRXTfQijmAwm/G1zR22JzsTLt6jsZB7oa9mYN5J+T98JvX0JZ9Omwg18I+HhiP/6cQW+KyK495N0/p6I1j22fqUBqKkh2ohZiF2h31do3l9nou2LjFyVuWdcpeWtzRr09TRMpf3LfR3K3YoH79cmzfRA6uaUUD4a87400RSUaxm74JHun6wIDAQAB";

/**
 * Official Mozilla Firefox Gecko add-on ID matching `allowed_extensions` in
 * `HKCU\Software\Mozilla\NativeMessagingHosts\com.vortex.bridge` (`com.vortex.bridge.firefox.json`).
 */
export const VORTEX_FIREFOX_EXTENSION_ID = "vortex@vortex-dm.org";

export const EXTENSION_PAGES_CSP =
  "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';";

function resolveBraveBinaryPath(): string | undefined {
  const candidates = [
    "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
    ...(process.env["LOCALAPPDATA"] !== undefined
      ? [
          join(
            process.env["LOCALAPPDATA"],
            "BraveSoftware",
            "Brave-Browser",
            "Application",
            "brave.exe",
          ),
        ]
      : []),
  ];
  return candidates.find((candidate) => existsSync(candidate));
}

const BRAVE_WIN_PATH = resolveBraveBinaryPath();

/**
 * Least-privilege MV3 permission set (`C4-038`): unused `"notifications"` removed.
 */
const BASE_PERMISSIONS = [
  "activeTab",
  "downloads",
  "cookies",
  "contextMenus",
  "storage",
  "nativeMessaging",
  "webRequest",
];

function minifyCssLiteral(css: string): string {
  return css
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\s+/g, " ")
    .replace(/\s*([{};,])\s*/g, "$1")
    .replace(/:\s+/g, ":")
    .replace(/;}/g, "}")
    .trim();
}

function minifyHtml(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/>\s+</g, "><")
    .replace(/\s{2,}/g, " ")
    .trim();
}

// Popup/Options/ContextMenu-only i18n properties unused by content-script Video Pill (stripped ONLY in content build)
const CONTENT_UNUSED_I18N_PROP_RE =
  /^ {2}(?:\.\.\.CONTEXT_MENU_LABELS\.(?:en|ar)|options[A-Z]\w*|grab[A-Z]\w*|hostPerm[A-Z]\w*|linkRefresh[A-Z]\w*|quick[A-Z]\w*|popupBrandSub|status[A-Z]\w*|hint[A-Z]\w*|currentSiteLabel|site[A-Z]\w*Feedback|openOptionsBtn|langToggle\w*|reenableSiteBtn|captureToggleLabel|mediaSectionTitle|mediaInspectBtn|mediaInspecting|mediaRetryInspectBtn|mediaFormatSelectAria|mediaDownloadBtn|mediaDownloading|mediaQueued|mediaNoSubtitles):?[\s\S]*?,\r?\n/gm;

function vortexContentBuildOptimizePlugin(): {
  readonly name: string;
  readonly enforce: "pre";
  configResolved(config: {
    readonly esbuild?: { charset?: string } | false;
    readonly build?: {
      readonly lib?: { readonly entry?: unknown } | false;
      readonly rollupOptions?: { readonly input?: unknown };
    };
  }): void;
  transform(code: string, id: string): string | null;
} {
  let isContentEntryBuild = false;
  return {
    name: "vortex-content-build-optimize",
    enforce: "pre",
    configResolved(config): void {
      // Override WXT's hardcoded `charset = "ascii"` (which 3x-bloats Arabic UTF-8 to `\u06XX` escapes)
      if (config.esbuild !== undefined && config.esbuild !== false) {
        config.esbuild.charset = "utf8";
      }
      const entryDesc = JSON.stringify([
        config.build?.rollupOptions?.input ?? "",
        config.build?.lib ? config.build.lib.entry : "",
      ]);
      isContentEntryBuild =
        entryDesc.includes("content") &&
        !entryDesc.includes("popup") &&
        !entryDesc.includes("options") &&
        !entryDesc.includes("background");
    },
    transform(code: string, id: string): string | null {
      const norm = id.replace(/\\/g, "/");
      if (norm.endsWith("/lib/video-pill/pill-styles.ts")) {
        return code
          .replace(
            /export const VIDEO_PILL_HOST_CSS =\s*"([^"]+)";/,
            (_match: string, css: string) =>
              `export const VIDEO_PILL_HOST_CSS = ${JSON.stringify(minifyCssLiteral(css))};`,
          )
          .replace(
            /export const VIDEO_PILL_SHADOW_CSS = `([\s\S]*?)`;/,
            (_match: string, css: string) =>
              `export const VIDEO_PILL_SHADOW_CSS = ${JSON.stringify(minifyCssLiteral(css))};`,
          );
      }
      if (isContentEntryBuild && norm.endsWith("/lib/i18n.ts")) {
        return code.replace(CONTENT_UNUSED_I18N_PROP_RE, "");
      }
      return null;
    },
  };
}

function vortexBundleTreeShakePlugin(): {
  readonly name: string;
  transform(code: string, id: string): string | null;
  transformIndexHtml(html: string): string;
} {
  return {
    name: "vortex-mv3-bundle-budget",
    transform(code: string, id: string): string | null {
      const norm = id.replace(/\\/g, "/");
      if (norm.includes("/packages/protocol/")) {
        // Annotate pure constants POST-esbuild so Rollup tree-shakes unused taxonomy tables
        return code
          .replace(/(?<!\/\*#__PURE__\*\/ )Object\.freeze\(/g, "/*#__PURE__*/ Object.freeze(")
          .replace(/(?<!\/\*#__PURE__\*\/ )new Set\(/g, "/*#__PURE__*/ new Set(");
      }
      return null;
    },
    transformIndexHtml(html: string): string {
      return minifyHtml(html);
    },
  };
}

export default defineConfig({
  srcDir: "src",
  manifestVersion: 3,
  hooks: {
    "build:done": (wxt) => {
      const manifestPath = join(wxt.config.outDir, "manifest.json");
      if (existsSync(manifestPath)) {
        const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as unknown;
        writeFileSync(manifestPath, JSON.stringify(parsed), "utf8");
      }
    },
  },
  vite: () => ({
    plugins: [vortexContentBuildOptimizePlugin(), vortexBundleTreeShakePlugin()],
    esbuild: {
      legalComments: "none",
      charset: "utf8",
    },
    build: {
      target: "es2022",
      modulePreload: { polyfill: false },
      rollupOptions: {
        treeshake: {
          propertyReadSideEffects: false,
          unknownGlobalSideEffects: false,
          moduleSideEffects: (id: string) => {
            const norm = id.replace(/\\/g, "/");
            return !norm.includes("/packages/protocol/");
          },
        },
      },
    },
  }),
  manifest: ({ browser }) => {
    const isFirefox = browser === "firefox";
    const isStoreBuild = process.env["VORTEX_STORE_BUILD"] === "1";
    return {
      name: "Vortex Download Manager",
      description:
        "Seamless high-speed download capture for Vortex Download Manager (Live-Stream Hold + CHIPS + Zero-Lost-Downloads).",
      version: "0.1.1",
      ...(isFirefox
        ? {
            browser_specific_settings: {
              gecko: {
                id: VORTEX_FIREFOX_EXTENSION_ID,
                strict_min_version: "128.0",
              },
            },
          }
        : isStoreBuild
          ? {}
          : {
              key: VORTEX_EXTENSION_PUBLIC_KEY,
            }),
      content_security_policy: {
        extension_pages: EXTENSION_PAGES_CSP,
      },
      options_ui: {
        page: "options.html",
        open_in_tab: true,
      },
      icons: {
        16: "icon/16.png",
        32: "icon/32.png",
        48: "icon/48.png",
        128: "icon/128.png",
      },
      action: {
        default_title: "Vortex Download Manager",
        default_icon: {
          16: "icon/16.png",
          32: "icon/32.png",
          48: "icon/48.png",
          128: "icon/128.png",
        },
      },
      permissions: isFirefox ? [...BASE_PERMISSIONS, "webRequestBlocking"] : BASE_PERMISSIONS,
      host_permissions: ["http://*/*", "https://*/*"],
    };
  },
  ...(BRAVE_WIN_PATH !== undefined
    ? {
        webExt: {
          binaries: {
            chromium: BRAVE_WIN_PATH,
          },
        },
      }
    : {}),
});
