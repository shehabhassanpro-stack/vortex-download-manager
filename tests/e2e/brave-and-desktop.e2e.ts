/**
 * Automated End-to-End Test Suite on Chromium/Brave MV3 + Tauri v2 Desktop (`P1-T35`, `P1.5-T12`, `C5-010`).
 *
 * Exercises the FULL binary pipeline on Windows without mocks:
 *   `Browser (Brave / Edge / Chrome / Playwright Chromium + unpacked MV3 extension)`
 *     <--> `vortex-bridge.exe` (`stdio` 4B LE JSON + `FILE_FLAG_OVERLAPPED` full-duplex pipe)
 *     <--> `\\.\pipe\vortex-core-<SID>` (Owner-SID Named Pipe + Protobuf v3)
 *     <--> `vortex-desktop.exe` (`Vortex Core` + `SparseFileSink` + `Tauri v2 WebView2` UI)
 *     <--> `vortex-test-lab.exe` (Deterministic seeded HTTP/1.1 hostile server)
 *
 * Safety & Portability Invariants (`W5-G04` / `C5-010`):
 * 1. Snapshots and restores ALL 4 `HKCU` browser keys (Brave, Chrome, Edge, AND Firefox) with
 *    idempotent `SIGINT`/`SIGTERM`/`uncaughtException` cleanup traps (zero host registry corruption).
 * 2. Resolves browser executable portably (`VORTEX_E2E_BROWSER_EXE` -> Brave -> Edge -> Chrome -> Playwright).
 * 3. Enforces consistent build profile (`VORTEX_E2E_PROFILE`, default `"debug"` matching `C4-002`
 *    `#[cfg(any(test, debug_assertions))]` test-override gating — never mutating release binaries).
 * 4. Terminates child process trees via `taskkill.exe /F /T` and verifies `response.ok`, `350ms` `TH-20`
 *    Input Grace Lock, and `0` `VortexErrorBoundary` / `[role="alert"]` / `VTX-*` error surfaces.
 */

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

declare const chrome: {
  readonly runtime: {
    sendMessage(message: unknown, responseCallback: (response: unknown) => void): void;
  };
};

const EXTENSION_ID = "mpmpknhplomcjbdkbaopakoihjmhpbop";

/** All 4 browser Native Messaging HKCU keys (Brave, Chrome, Edge, Firefox — `C5-010`). */
const REG_KEYS = [
  "HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.vortex.bridge",
  "HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.vortex.bridge",
  "HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.vortex.bridge",
  "HKCU\\Software\\Mozilla\\NativeMessagingHosts\\com.vortex.bridge",
] as const;

type BuildProfile = "debug" | "release";

interface TokenStats {
  readonly ok_streams: number;
  readonly rejected_probes: number;
}

interface LabStats {
  readonly throttled_partial_requests: number;
  readonly concurrency_capped_rejections: number;
  readonly single_use: Readonly<Record<string, TokenStats>>;
  readonly browser_ja4: Readonly<Record<string, TokenStats>>;
}

function repoRoot(): string {
  return resolve(import.meta.dirname, "..", "..");
}

function resolveBuildProfile(): BuildProfile {
  const raw = process.env["VORTEX_E2E_PROFILE"]?.trim().toLowerCase();
  if (raw === undefined || raw.length === 0 || raw === "debug") {
    return "debug";
  }
  if (raw === "release") {
    return "release";
  }
  throw new Error(`Unsupported VORTEX_E2E_PROFILE="${raw}". Expected "debug" or "release".`);
}

function locateBinary(exeName: string, profile: BuildProfile): string {
  const candidate = join(repoRoot(), "target", profile, exeName);
  if (existsSync(candidate)) {
    return candidate;
  }
  throw new Error(
    `Compiled ${profile} binary not found: ${candidate}. Build all E2E binaries with the same profile (${profile}) first.`,
  );
}

function resolveBrowserExecutable(): string {
  const envOverride = process.env["VORTEX_E2E_BROWSER_EXE"]?.trim();
  if (envOverride !== undefined && envOverride.length > 0) {
    if (!existsSync(envOverride)) {
      throw new Error(`VORTEX_E2E_BROWSER_EXE does not exist: ${envOverride}`);
    }
    return envOverride;
  }

  const pf = process.env["ProgramFiles"];
  const pf86 = process.env["ProgramFiles(x86)"];
  const localAppData = process.env["LOCALAPPDATA"];
  const candidates: string[] = [];

  for (const base of [pf, pf86, localAppData]) {
    if (base !== undefined && base.length > 0) {
      candidates.push(join(base, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"));
    }
  }
  for (const base of [pf86, pf]) {
    if (base !== undefined && base.length > 0) {
      candidates.push(join(base, "Microsoft", "Edge", "Application", "msedge.exe"));
    }
  }
  for (const base of [pf, pf86, localAppData]) {
    if (base !== undefined && base.length > 0) {
      candidates.push(join(base, "Google", "Chrome", "Application", "chrome.exe"));
    }
  }

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }

  const playwrightExe = chromium.executablePath();
  if (playwrightExe.length > 0 && existsSync(playwrightExe)) {
    return playwrightExe;
  }

  throw new Error(
    "No supported Chromium browser found for E2E. Set VORTEX_E2E_BROWSER_EXE or install Brave/Edge/Chrome/Playwright Chromium.",
  );
}

function sha256File(filePath: string): string {
  const buf = readFileSync(filePath);
  return createHash("sha256").update(buf).digest("hex");
}

function snapshotRegistryKey(key: string): string | null {
  try {
    const out = execFileSync("reg.exe", ["query", key, "/ve"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const match = /REG_(?:EXPAND_)?SZ\s+(.+)$/m.exec(out);
    return match?.[1]?.trim() ?? null;
  } catch {
    return null;
  }
}

function restoreRegistryKey(key: string, previousValue: string | null): void {
  if (previousValue === null) {
    if (snapshotRegistryKey(key) === null) {
      return;
    }
    execFileSync("reg.exe", ["delete", key, "/f"], { stdio: "ignore" });
    return;
  }
  execFileSync("reg.exe", ["add", key, "/ve", "/t", "REG_SZ", "/d", previousValue, "/f"], {
    stdio: "ignore",
  });
}

function killProcessTree(proc: ChildProcess | undefined): void {
  if (proc === undefined || proc.exitCode !== null) {
    return;
  }
  if (process.platform === "win32" && proc.pid !== undefined) {
    try {
      execFileSync("taskkill.exe", ["/F", "/T", "/PID", String(proc.pid)], {
        stdio: "ignore",
      });
      return;
    } catch {
      // Process may have exited concurrently; fall back to Node kill
    }
  }
  try {
    proc.kill("SIGKILL");
  } catch {
    // Already exited
  }
}

async function waitForCondition<T>(
  predicate: () => Promise<T | null | undefined | false> | T | null | undefined | false,
  timeoutMs: number,
  description: string,
  pollIntervalMs = 50,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await predicate();
    if (result !== null && result !== undefined && result !== false) {
      return result;
    }
    await new Promise<void>((resolveDelay) => setTimeout(resolveDelay, pollIntervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${description}`);
}

async function fetchOkText(url: string): Promise<string> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} fetching text from ${url}`);
  }
  return resp.text();
}

async function fetchOkJson<T>(url: string): Promise<T> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} fetching JSON from ${url}`);
  }
  return (await resp.json()) as T;
}

function findFileRecursive(dir: string, targetName: string): string | null {
  if (!existsSync(dir)) {
    return null;
  }
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      const nested = findFileRecursive(full, targetName);
      if (nested !== null) {
        return nested;
      }
    } else if (entry.name === targetName) {
      return full;
    }
  }
  return null;
}

async function waitForFileComplete(
  rootDir: string,
  fileName: string,
  expectedBytes: number,
  timeoutMs: number,
): Promise<string> {
  return waitForCondition(
    () => {
      const found = findFileRecursive(rootDir, fileName);
      if (found === null || existsSync(`${found}.vortex`) || existsSync(`${found}.crdownload`)) {
        return null;
      }
      try {
        const st = statSync(found);
        return st.size === expectedBytes ? found : null;
      } catch {
        return null;
      }
    },
    timeoutMs,
    `completed file ${fileName} (${expectedBytes} bytes) in ${rootDir}`,
    100,
  );
}

async function assertNoUiErrors(uiPage: Page): Promise<void> {
  const boundaryCount = await uiPage.locator(".vtx-error-boundary").count();
  expect(boundaryCount).toBe(0);

  const alertCount = await uiPage.locator('[role="alert"]').count();
  expect(alertCount).toBe(0);

  const bodyText = await uiPage.evaluate(() => document.body.innerText);
  expect(bodyText).not.toContain("Cannot read properties of undefined");
  expect(bodyText).not.toContain("An unexpected display error occurred");
  expect(bodyText).not.toMatch(/\bVTX-[A-Z]+-\d{3}\b/);
}

async function enableNativeChromeDownloadDelegate(
  ctx: BrowserContext,
  page: Page,
  downloadDir: string,
): Promise<void> {
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("Browser.setDownloadBehavior", {
    behavior: "default",
  });
  mkdirSync(downloadDir, { recursive: true });
}

async function allocateFreeTcpPort(): Promise<number> {
  return new Promise<number>((resolvePort, rejectPort) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr !== null && typeof addr === "object") {
        const port = addr.port;
        srv.close(() => resolvePort(port));
      } else {
        srv.close(() => rejectPort(new Error("Failed allocating ephemeral TCP port")));
      }
    });
    srv.on("error", rejectPort);
  });
}

async function spawnTestLab(exePath: string): Promise<{ proc: ChildProcess; baseUrl: string }> {
  const proc = spawn(exePath, [], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  try {
    const baseUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      const timer = setTimeout(() => {
        rejectUrl(new Error("vortex-test-lab startup timeout"));
      }, 10_000);
      let buf = "";
      proc.stdout?.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        const m = /READY\s+(http:\/\/127\.0\.0\.1:\d+)/.exec(buf);
        if (m?.[1] !== undefined) {
          clearTimeout(timer);
          resolveUrl(m[1]);
        }
      });
      proc.once("exit", (code) => {
        clearTimeout(timer);
        rejectUrl(new Error(`vortex-test-lab exited prematurely with code ${String(code)}`));
      });
      proc.once("error", (err) => {
        clearTimeout(timer);
        rejectUrl(err);
      });
    });

    return { proc, baseUrl };
  } catch (err) {
    killProcessTree(proc);
    throw err;
  }
}

function writeTestConfigToml(dataDir: string, vortexDownloadsDir: string): void {
  const escapedDir = vortexDownloadsDir.replace(/\\/g, "/");
  const toml = [
    "schema_version = 1",
    "max_connections_per_download = 8",
    "max_concurrent_downloads = 3",
    "checkpoint_interval_secs = 10",
    "idle_timeout_secs = 30",
    "max_retries = 10",
    "min_free_disk_bytes = 67108864",
    `default_download_dir = "${escapedDir}"`,
    // Phase 1.5 Default: Confirmation-First! NEVER silently auto-start browser captures!
    "auto_start_handoff = false",
    "warm_instant_webview = false",
    "prevent_sleep_while_active = false",
    "clipboard_monitor_enabled = false",
    'theme = "dark"',
    'language = "en"',
    "",
    "[capture_rules]",
    "enabled = true",
    "min_file_size_bytes = 1048576",
    'extensions = ["vtxblob", "bin", "zip", "iso", "exe", "mp4", "pdf"]',
    'mime_types = ["application/octet-stream", "application/zip"]',
    "excluded_hosts = []",
    "capture_in_incognito = false",
    "",
  ].join("\n");
  writeFileSync(join(dataDir, "config.toml"), toml, "utf8");
}

function writeBrowserDefaultPreferences(profileDir: string, browserDownloadsDir: string): void {
  const defaultProfile = join(profileDir, "Default");
  mkdirSync(defaultProfile, { recursive: true });
  const prefs = {
    download: {
      default_directory: browserDownloadsDir,
      prompt_for_download: false,
      directory_upgrade: true,
    },
    savefile: {
      default_directory: browserDownloadsDir,
    },
    safebrowsing: {
      enabled: false,
    },
  };
  writeFileSync(join(defaultProfile, "Preferences"), JSON.stringify(prefs), "utf8");
}

describe("Real Chromium/Brave MV3 + Native Bridge + Vortex Tauri v2 Smart Confirmation E2E", () => {
  const savedRegistry = new Map<string, string | null>();
  let registryRestored = false;
  let sandboxRoot = "";
  let vortexDownloadsDir = "";
  let browserDownloadsDir = "";
  let labProc: ChildProcess | undefined;
  let labUrl = "";
  let desktopProc: ChildProcess | undefined;
  let desktopBrowser: Browser | undefined;
  let desktopPage: Page | undefined;
  let browserContext: BrowserContext | undefined;

  const restoreAllRegistryKeys = (): void => {
    if (registryRestored || savedRegistry.size === 0) {
      return;
    }
    registryRestored = true;
    const errors: string[] = [];
    for (const [key, prev] of savedRegistry.entries()) {
      try {
        restoreRegistryKey(key, prev);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push(`${key}: ${msg}`);
      }
    }
    if (errors.length > 0) {
      console.error(`Failed restoring HKCU Native Messaging keys:\n${errors.join("\n")}`);
      throw new Error(`HKCU registry restore failed: ${errors.join("; ")}`);
    }
  };

  const handleFatalCleanup = (): void => {
    killProcessTree(desktopProc);
    killProcessTree(labProc);
    try {
      restoreAllRegistryKeys();
    } catch (err) {
      console.error("Emergency registry cleanup failed:", err);
    }
  };

  const onSigInt = (): void => {
    handleFatalCleanup();
    process.exit(130);
  };

  const onSigTerm = (): void => {
    handleFatalCleanup();
    process.exit(143);
  };

  const onUncaughtException = (err: Error): void => {
    console.error("Uncaught E2E exception — restoring HKCU registry:", err);
    handleFatalCleanup();
    process.exit(1);
  };

  beforeAll(async () => {
    const browserExe = resolveBrowserExecutable();
    expect(existsSync(browserExe)).toBe(true);

    const extDist = join(repoRoot(), "extension", ".output", "chrome-mv3");
    expect(existsSync(join(extDist, "manifest.json"))).toBe(true);

    const profile = resolveBuildProfile();
    const desktopExe = locateBinary("vortex-desktop.exe", profile);
    const bridgeExe = locateBinary("vortex-bridge.exe", profile);
    const labExe = locateBinary("vortex-test-lab.exe", profile);
    expect(existsSync(bridgeExe)).toBe(true);

    for (const key of REG_KEYS) {
      savedRegistry.set(key, snapshotRegistryKey(key));
    }
    registryRestored = false;
    process.once("SIGINT", onSigInt);
    process.once("SIGTERM", onSigTerm);
    process.once("uncaughtException", onUncaughtException);

    sandboxRoot = mkdtempSync(join(tmpdir(), "vortex-e2e-"));
    const dataDir = join(sandboxRoot, "data");
    const logsDir = join(dataDir, "logs");
    vortexDownloadsDir = join(sandboxRoot, "vortex-downloads");
    browserDownloadsDir = join(sandboxRoot, "browser-downloads");
    const browserProfileDir = join(sandboxRoot, "browser-profile");

    for (const d of [
      dataDir,
      logsDir,
      vortexDownloadsDir,
      browserDownloadsDir,
      browserProfileDir,
    ]) {
      mkdirSync(d, { recursive: true });
    }
    writeTestConfigToml(dataDir, vortexDownloadsDir);
    writeBrowserDefaultPreferences(browserProfileDir, browserDownloadsDir);

    const startedLab = await spawnTestLab(labExe);
    labProc = startedLab.proc;
    labUrl = startedLab.baseUrl;

    const cdpPort = await allocateFreeTcpPort();
    const testSid = `S-1-5-21-E2E-${Date.now()}`;
    const sharedEnv: NodeJS.ProcessEnv = {
      ...process.env,
      VORTEX_DATA_DIR: dataDir,
      VORTEX_LOG_DIR: logsDir,
      VORTEX_PIPE_SID_OVERRIDE: testSid,
      VORTEX_CORE_EXE: desktopExe,
      // Honored strictly by debug/test builds (`C4-002`) so release binaries never weaken TH-26 SSRF!
      VORTEX_ALLOW_PRIVATE_NETWORK: "1",
    };

    desktopProc = spawn(desktopExe, [], {
      env: {
        ...sharedEnv,
        WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${cdpPort}`,
      },
      stdio: "ignore",
      windowsHide: false,
    });

    desktopBrowser = await waitForCondition(
      async () => {
        try {
          return await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
        } catch {
          return null;
        }
      },
      15_000,
      `Tauri WebView2 CDP port ${cdpPort}`,
      150,
    );

    const activeBrowser = desktopBrowser;
    desktopPage = await waitForCondition(
      () => activeBrowser.contexts()[0]?.pages()[0] ?? null,
      10_000,
      "Tauri WebView2 main page",
      100,
    );
    await desktopPage.waitForSelector(".vtx-app-shell", { timeout: 10_000 });

    browserContext = await chromium.launchPersistentContext(browserProfileDir, {
      executablePath: browserExe,
      headless: false,
      env: sharedEnv,
      args: [
        `--disable-extensions-except=${extDist}`,
        `--load-extension=${extDist}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-popup-blocking",
        "--safebrowsing-disable-download-protection",
      ],
    });

    if (browserContext.serviceWorkers().length === 0) {
      await browserContext.waitForEvent("serviceworker", { timeout: 15_000 });
    }
  });

  afterAll(async () => {
    process.off("SIGINT", onSigInt);
    process.off("SIGTERM", onSigTerm);
    process.off("uncaughtException", onUncaughtException);

    try {
      if (browserContext !== undefined) {
        await Promise.race([
          browserContext.close().catch(() => undefined),
          new Promise<void>((r) => setTimeout(r, 4_000)),
        ]);
      }
      if (desktopBrowser !== undefined) {
        await desktopBrowser.close().catch(() => undefined);
      }
    } finally {
      killProcessTree(desktopProc);
      killProcessTree(labProc);
      restoreAllRegistryKeys();
      if (sandboxRoot.length > 0 && existsSync(sandboxRoot)) {
        rmSync(sandboxRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      }
    }
  });

  it("connects Chromium MV3 Extension Popup over vortex-bridge.exe and renders Kinetic Vortex branding", async () => {
    expect(browserContext).toBeDefined();
    expect(desktopPage).toBeDefined();
    const ctx = browserContext as BrowserContext;
    const uiPage = desktopPage as Page;

    expect(await uiPage.locator("svg.vtx-logo-svg").count()).toBeGreaterThanOrEqual(1);
    await assertNoUiErrors(uiPage);

    const popupPage = await ctx.newPage();
    await popupPage.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);

    const status = await popupPage.evaluate(async () => {
      return new Promise<{
        readonly connected: boolean;
        readonly rules: { readonly excludedHosts: readonly string[] };
      }>((resolveStatus) => {
        chrome.runtime.sendMessage({ kind: "vortex.getStatus" }, (resp) => {
          resolveStatus(
            resp as {
              readonly connected: boolean;
              readonly rules: { readonly excludedHosts: readonly string[] };
            },
          );
        });
      });
    });

    expect(status.connected).toBe(true);
    expect(status.rules.excludedHosts).toEqual([]);
    await popupPage.close();
  });

  it("opens Smart Confirmation Dialog with 350ms TH-20 grace lock, cleanly discards unwanted capture, then confirms & completes 100% SHA-256", async () => {
    const ctx = browserContext as BrowserContext;
    const uiPage = desktopPage as Page;
    const page = await ctx.newPage();
    await enableNativeChromeDownloadDelegate(ctx, page, browserDownloadsDir);
    await page.goto(`${labUrl}/health`);

    // 1. Trigger a capture that the user chooses to DISCARD (verifying zero silent disk writes!)
    const discardName = "discard-trap.vtxblob";
    const discardHref = `${labUrl}/throttled/${2 * 1024 * 1024}?bps=2097152&seed=19&name=${discardName}`;
    await page.setContent(`<a id="dl-discard" href="${discardHref}">Discard Me</a>`);
    await page.click("#dl-discard");

    const confirmDialog = uiPage.locator('[data-testid="smart-confirm-dialog"]');
    await confirmDialog.waitFor({ state: "visible", timeout: 10_000 });
    expect(findFileRecursive(vortexDownloadsDir, discardName)).toBeNull();

    // Verify 350ms TH-20 Input Grace Lock disables [Start Download] initially
    const startBtn = uiPage.locator('[data-testid="btn-confirm-start"]');
    expect(await startBtn.isDisabled()).toBe(true);

    await uiPage.locator('[data-testid="btn-discard-staged"]').click();
    await confirmDialog.waitFor({ state: "hidden", timeout: 5_000 });
    expect(findFileRecursive(vortexDownloadsDir, discardName)).toBeNull();

    // 2. Trigger a real 8 MiB capture -> verify grace lock -> wait for unlock -> Approve!
    const fileSize = 8 * 1024 * 1024;
    const seed = 42;
    const fileName = "vortex-captured.vtxblob";
    const expectedSha = await fetchOkText(`${labUrl}/sha256/${seed}/${fileSize}`);
    const targetHref = `${labUrl}/throttled/${fileSize}?bps=2097152&seed=${seed}&name=${fileName}`;
    await page.setContent(`<a id="dl-normal" href="${targetHref}">Download Captured</a>`);
    await page.click("#dl-normal");

    await confirmDialog.waitFor({ state: "visible", timeout: 10_000 });
    expect(findFileRecursive(vortexDownloadsDir, fileName)).toBeNull();

    await uiPage.waitForFunction(
      () => {
        const el = document.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-start"]');
        return el !== null && !el.disabled;
      },
      undefined,
      { timeout: 5_000 },
    );
    await startBtn.click();

    const savedByVortex = await waitForFileComplete(vortexDownloadsDir, fileName, fileSize, 25_000);
    expect(sha256File(savedByVortex)).toBe(expectedSha);

    const stats = await fetchOkJson<LabStats>(`${labUrl}/stats`);
    expect(stats.throttled_partial_requests).toBeGreaterThanOrEqual(2);
    expect(findFileRecursive(browserDownloadsDir, fileName)).toBeNull();
    await assertNoUiErrors(uiPage);
    await page.close();
  });

  it("preserves browser's original open TCP socket on Single-Use Token (410) AND Cloudflare JA4 (403) via suggest() with zero interruption", async () => {
    const ctx = browserContext as BrowserContext;
    const fileSize = 2 * 1024 * 1024;
    const page = await ctx.newPage();
    await enableNativeChromeDownloadDelegate(ctx, page, browserDownloadsDir);
    await page.goto(`${labUrl}/health`);

    // 1. Single-Use Token (`410`)
    const tokenKey = "tok-live-e2e";
    const expectedSingleSha = await fetchOkText(`${labUrl}/sha256/77/${fileSize}`);
    const singleHref = `${labUrl}/single-use/${tokenKey}/${fileSize}?bps=1572864`;
    await page.setContent(`<a id="dl-single" href="${singleHref}">Download Single-Use</a>`);
    await page.click("#dl-single");

    const singleSavedPath = await waitForFileComplete(
      browserDownloadsDir,
      "single-use.bin",
      fileSize,
      20_000,
    );
    expect(sha256File(singleSavedPath)).toBe(expectedSingleSha);

    // 2. Cloudflare JA4 Lock (`403`)
    const ja4Key = "ja4-live-e2e";
    const expectedJa4Sha = await fetchOkText(`${labUrl}/sha256/88/${fileSize}`);
    const ja4Href = `${labUrl}/browser-ja4/${ja4Key}/${fileSize}?bps=1572864`;
    await page.setContent(`<a id="dl-ja4" href="${ja4Href}">Download Cloudflare JA4</a>`);
    await page.click("#dl-ja4");

    const ja4SavedPath = await waitForFileComplete(
      browserDownloadsDir,
      "ja4-protected.bin",
      fileSize,
      20_000,
    );
    expect(sha256File(ja4SavedPath)).toBe(expectedJa4Sha);

    const stats = await fetchOkJson<LabStats>(`${labUrl}/stats`);
    expect(stats.single_use[tokenKey]?.ok_streams).toBe(1);
    expect(stats.single_use[tokenKey]?.rejected_probes).toBeGreaterThanOrEqual(1);
    expect(stats.browser_ja4[ja4Key]?.ok_streams).toBe(1);
    expect(stats.browser_ja4[ja4Key]?.rejected_probes).toBeGreaterThanOrEqual(1);

    const popupPage = await ctx.newPage();
    await popupPage.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const ringDump = await popupPage.evaluate(async () => {
      return new Promise<{ readonly logs: readonly { readonly detail: string }[] }>((res) => {
        chrome.runtime.sendMessage({ kind: "vortex.getLogs" }, (reply) => {
          res(reply as { readonly logs: readonly { readonly detail: string }[] });
        });
      });
    });
    const combinedDetails = ringDump.logs.map((l) => l.detail).join("\n");
    expect(combinedDetails).toContain("single_use_token");
    expect(combinedDetails).toContain("waf_tls_bound");

    await popupPage.close();
    await page.close();
  });

  it("drives the Edge-to-Edge Mica Desktop UI manual New URL dialog to stage and complete a verified download", async () => {
    const uiPage = desktopPage as Page;

    await uiPage.locator('[data-testid="btn-add-url"]').click();
    const urlInput = uiPage.locator('[data-testid="smart-confirm-dialog"] input[type="url"]');
    await urlInput.waitFor({ state: "visible", timeout: 5_000 });

    const size = 2 * 1024 * 1024;
    const seed = 55;
    const expectedSha = await fetchOkText(`${labUrl}/sha256/${seed}/${size}`);
    const targetUrl = `${labUrl}/throttled/${size}?bps=4194304&seed=${seed}&name=tauri-ui.vtxblob`;

    await urlInput.fill(targetUrl);
    await uiPage.waitForFunction(
      () => {
        const inputs = Array.from(document.querySelectorAll("input"));
        return inputs.some((el) => el.value === "tauri-ui.vtxblob");
      },
      undefined,
      { timeout: 8_000 },
    );

    const startBtn = uiPage.locator('[data-testid="btn-confirm-start"]');
    await uiPage.waitForFunction(
      () => {
        const el = document.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-start"]');
        return el !== null && !el.disabled;
      },
      undefined,
      { timeout: 5_000 },
    );
    await startBtn.click();

    const completedFile = await waitForFileComplete(
      vortexDownloadsDir,
      "tauri-ui.vtxblob",
      size,
      20_000,
    );
    expect(sha256File(completedFile)).toBe(expectedSha);
    await assertNoUiErrors(uiPage);
  });

  it("completes a strict 1-stream concurrency-capped host (Pixeldrain scenario) with 8 configured connections via Slow-Start Step-Down and 0 UI crashes", async () => {
    const uiPage = desktopPage as Page;

    await uiPage.locator('[data-testid="btn-add-url"]').click();
    const urlInput = uiPage.locator('[data-testid="smart-confirm-dialog"] input[type="url"]');
    await urlInput.waitFor({ state: "visible", timeout: 5_000 });

    const size = 8 * 1024 * 1024;
    const seed = 91;
    const expectedSha = await fetchOkText(`${labUrl}/sha256/${seed}/${size}`);
    const targetUrl = `${labUrl}/concurrency-capped/1/${size}?id=e2e-pixeldrain&bps=4194304&seed=${seed}&name=pixeldrain-capped.vtxblob`;

    await urlInput.fill(targetUrl);
    await uiPage.waitForFunction(
      () => {
        const inputs = Array.from(document.querySelectorAll("input"));
        return inputs.some((el) => el.value === "pixeldrain-capped.vtxblob");
      },
      undefined,
      { timeout: 8_000 },
    );

    const startBtn = uiPage.locator('[data-testid="btn-confirm-start"]');
    await uiPage.waitForFunction(
      () => {
        const el = document.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-start"]');
        return el !== null && !el.disabled;
      },
      undefined,
      { timeout: 5_000 },
    );
    await startBtn.click();

    const completedFile = await waitForFileComplete(
      vortexDownloadsDir,
      "pixeldrain-capped.vtxblob",
      size,
      25_000,
    );
    expect(sha256File(completedFile)).toBe(expectedSha);
    await assertNoUiErrors(uiPage);
  });
});
