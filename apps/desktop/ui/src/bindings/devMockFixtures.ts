/**
 * Static `DEV`-only seed fixtures for `devMock.ts` (`C4-012`, `C4-013`).
 *
 * Imported exclusively by `devMock.ts` (which is itself lazily imported only under
 * `if (import.meta.env.DEV)`), so Rollup dead-code-eliminates this module to `0 B` in prod.
 */

import type * as G from "./generated.js";

const BASE_ROW: G.DownloadSummaryDto = {
  id: "",
  file_name: "new-download.bin",
  save_dir: "D:/Downloads",
  display_url: "",
  total_size: 104_857_600,
  downloaded_bytes: 0,
  state_slug: "completed",
  speed_bps: 0,
  eta_secs: null,
  active_workers: 0,
  supports_range: true,
  category_id: "others",
  queue_id: "main",
  priority: "normal",
  created_at_ms: 1_764_000_000_000,
  completed_at_ms: null,
  error: null,
};

export const mkMockRow = (p: Partial<G.DownloadSummaryDto>): G.DownloadSummaryDto => ({
  ...BASE_ROW,
  ...p,
});

export const DEMO_FALLBACK_DOWNLOADS: readonly G.DownloadSummaryDto[] = [
  mkMockRow({
    id: "0192f3a4-0000-7000-8000-000000000101",
    file_name: "ubuntu-26.04-desktop-amd64.iso",
    save_dir: "D:/Downloads/Compressed",
    display_url: "https://releases.ubuntu.com/26.04/ubuntu-26.04-desktop-amd64.iso",
    total_size: 5_476_083_302,
    downloaded_bytes: 3_942_779_977,
    state_slug: "downloading",
    speed_bps: 25_952_256,
    eta_secs: 59,
    active_workers: 8,
    category_id: "compressed",
    priority: "high",
  }),
  mkMockRow({
    id: "0192f3a4-0000-7000-8000-000000000102",
    file_name: "setup-tool.exe",
    save_dir: "D:/Downloads/Programs",
    display_url: "https://cdn.example.com/setup-tool.exe?token=[REDACTED]",
    total_size: 125_829_120,
    downloaded_bytes: 62_914_560,
    state_slug: "needs_attention",
    category_id: "programs",
    created_at_ms: 1_764_000_010_000,
    error: {
      code: "VTX-RES-002",
      category: "Resource",
      recoverability: { kind: "UserActionRequired" },
      userMessageKey: "errors.VTX-RES-002",
      messageParams: { host: "cdn.example.com" },
      suggestedActions: ["RefreshLink", "CopyDiagnostics"],
      technicalDetail: "HTTP 403 Forbidden — signed query token expired (redacted)",
      traceId: "0192f3a4-88b1-7000-8000-000000000042",
    },
  }),
  mkMockRow({
    id: "0192f3a4-0000-7000-8000-000000000103",
    file_name: "محاضرة-هندسة-البرمجيات-2026.pdf",
    save_dir: "D:/Downloads/Documents",
    display_url: "https://edu.example.org/lectures/se-2026.pdf",
    total_size: 18_874_368,
    downloaded_bytes: 18_874_368,
    category_id: "documents",
    created_at_ms: 1_764_000_020_000,
    completed_at_ms: 1_764_000_030_000,
  }),
];

export const DEFAULT_MOCK_CFG: G.AppConfig = {
  schema_version: 1,
  max_connections_per_download: 8,
  auto_scale_connections: true,
  enable_http2: true,
  max_concurrent_downloads: 3,
  checkpoint_interval_secs: 20,
  idle_timeout_secs: 30,
  max_retries: 10,
  min_free_disk_bytes: 268_435_456,
  default_download_dir: "C:/Users/User/Downloads",
  auto_start_handoff: false,
  warm_instant_webview: false,
  prevent_sleep_while_active: true,
  clipboard_monitor_enabled: true,
  theme: "dark",
  language: "en",
  global_speed_limit_bps: null,
  allow_private_network: false,
  pause_on_metered_network: false,
  capture_rules: {
    enabled: true,
    min_file_size_bytes: 1_048_576,
    extensions: ["zip", "rar", "7z", "iso", "exe", "msi", "mp4", "mkv", "pdf"],
    mime_types: ["application/zip", "application/pdf", "video/mp4"],
    excluded_hosts: ["localhost", "127.0.0.1"],
    capture_in_incognito: false,
  },
  feature_flags: {
    enable_http3: false,
    enable_ledbat: false,
    enable_wasm_plugins: false,
    enable_youtube_hybrid: true,
  },
};

export const mkMockQueue = (req: G.UpsertQueueCommand, active_count = 0): G.QueueDto => ({
  ...req,
  is_main: req.id === "main",
  window_open: req.enabled,
  active_count,
  queued_count: 0,
  pending_post_action_secs: null,
});

export const MAIN_MOCK_QUEUE = mkMockQueue(
  {
    id: "main",
    name: "Main Queue",
    max_parallel: 3,
    speed_limit_bps: null,
    enabled: true,
    schedule: null,
    post_action: "none",
  },
  1,
);

export const mockBrowsers = (): G.BrowserIntegrationStatusDto[] =>
  ["Brave", "Chrome", "Edge"].map((browser) => ({
    browser,
    registered: true,
    manifest_path: "<USERPROFILE>/AppData/Local/Vortex/manifests/com.vortex.bridge.json",
  }));

export const mockBundle = (): G.DiagnosticBundleReportDto => ({
  bundle_path: "vortex-diagnostics-preview.zip",
  total_zip_bytes: 4_812,
  files: [
    { name: "system_info.json", size_bytes: 612, preview_excerpt: '{"os":"windows"}' },
    { name: "config_redacted.json", size_bytes: 840, preview_excerpt: '{"dir":"<USERPROFILE>"}' },
  ],
});

export const mockHealth = (debugOn: boolean): G.HealthStatusDto => ({
  core_ok: true,
  db_ok: true,
  pipe_ok: true,
  free_disk_bytes: 442_381_631_488,
  quarantined_records: 0,
  debug_mode_active: debugOn,
  browsers: mockBrowsers(),
});

export const mockLogs = (): G.LogEntryDto[] => [
  {
    timestamp: "2026-11-26T12:00:01Z",
    level: "INFO",
    target: "vortex_engine",
    message: "FSCTL_SET_SPARSE enabled",
    trace_id: "0192f3a4-88b1-7000-8000-000000000001",
  },
];

export const mockSecErr = (
  technicalDetail: string,
  action: G.SuggestedAction,
  traceId: string,
): G.ApiError => ({
  code: "VTX-SEC-001",
  category: "Security",
  recoverability: { kind: "Permanent" },
  userMessageKey: "errors.VTX-SEC-001",
  messageParams: {},
  suggestedActions: [action],
  technicalDetail,
  traceId,
});

export function verifyMockChecksum(raw: string): G.ChecksumVerificationDto {
  const c = raw.trim().toLowerCase();
  const m = /^(blake3|sha256|sha-256|sha1|sha-1|md5):([0-9a-f]+)$/.exec(c);
  const a = m?.[1] ?? "";
  const hex = m?.[2] ?? c.split(/\s+/)[0] ?? "";
  const algorithm: G.HashAlgorithm =
    a === "blake3" || a === "md5"
      ? a
      : a.startsWith("sha1") || a === "sha-1" || (!a && hex.length === 40)
        ? "sha1"
        : !a && hex.length === 32
          ? "md5"
          : "sha256";
  return { algorithm, expected_hex: hex, actual_hex: hex, matched: /^[0-9a-f]{32,64}$/.test(hex) };
}

export function buildMockPreview(
  url: string,
  stagedId: string,
  saveDir: string,
  duplicate: G.DuplicateMatchDto | null,
): G.AddDownloadPreviewDto {
  const name = url.split("?")[0]?.split("/").pop() || "download.bin";
  let origin_host = "example.com";
  try {
    origin_host = new URL(url).hostname;
  } catch {
    // Keep fallback origin_host for partial preview URLs
  }
  return {
    staged_id: stagedId,
    display_url: url.split("?")[0] ?? url,
    suggested_file_name: name,
    category_id: "compressed",
    suggested_save_dir: saveDir,
    total_size: 268_435_456,
    supports_range: true,
    free_disk_bytes: 442_381_631_488,
    security: {
      risk_level: "verified_match",
      warnings: [],
      detected_signature: "ZIP",
      block_auto_start: false,
      block_enter_shortcut: false,
      origin_host,
      referrer_host: null,
      cross_origin_redirected: false,
    },
    duplicate,
    canonical_url_transformed: false,
    url_provider_hint: null,
    server_checksum: null,
  };
}
