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

export function mockRuntimeOverview(defaultDir: string): G.RuntimeOverviewDto {
  const match = /^([A-Za-z]):/.exec(defaultDir);
  const volume_root = match?.[1] ? `${match[1].toUpperCase()}:\\` : "C:\\";
  return {
    app_version: "1.0.0",
    volume_root,
    volume_free_bytes: 1_231_453_023_109,
    volume_total_bytes: 2_000_398_934_016,
    connected_ipc_clients: 1,
    active_extension_kind: "extension-brave",
    bridge_binary_bytes: 718_336,
    slab_pool_budget_bytes: 33_554_432,
  };
}

export function mockMediaInspect(url: string): G.MediaInspectResultDto {
  const lower = url.toLowerCase();
  const resolved_kind: G.MediaSourceKind = lower.includes(".m3u8")
    ? "hls"
    : lower.includes(".mpd")
      ? "dash"
      : lower.includes("playlist")
        ? "playlist"
        : lower.includes("youtube.com") || lower.includes("youtu.be")
          ? "youtube"
          : "direct";
  const cleanUrl = url.split("?")[0] ?? url;
  const isBlender = lower.includes("download.blender.org");
  return {
    page_url: url,
    media_url: url,
    title: isBlender
      ? "Blender 4.3 Open Movie — Charge (4K 60fps Master)"
      : "Vortex Engine Deep Dive — Zero-Copy IOCP & BBRv3 (4K60)",
    duration_secs: 1_122,
    uploader: isBlender ? "Blender Studio" : "Vortex Systems",
    thumbnail_url: null,
    is_playlist: resolved_kind === "playlist",
    playlist_count: resolved_kind === "playlist" ? 2 : 0,
    playlist_title: resolved_kind === "playlist" ? "Vortex Architecture Series" : null,
    playlist_entries:
      resolved_kind === "playlist"
        ? [
            {
              index: 1,
              entry_id: "vtx-ep-01",
              title: "Episode 1 — Overlapped IOCP Write Pipeline",
              duration_secs: 610,
              display_url: cleanUrl,
              thumbnail_url: null,
            },
            {
              index: 2,
              entry_id: "vtx-ep-02",
              title: "Episode 2 — Owner-SID Named Pipe Hardening",
              duration_secs: 512,
              display_url: cleanUrl,
              thumbnail_url: null,
            },
          ]
        : [],
    options: [
      {
        format_id: "split-315+140",
        label: "2160p60 4K",
        container: "mp4",
        approx_size_bytes: 1_524_713_390,
        audio_only: false,
        height: 2160,
        fps: 60,
      },
      {
        format_id: "split-299+140",
        label: "1080p60 HD",
        container: "mp4",
        approx_size_bytes: 612_368_384,
        audio_only: false,
        height: 1080,
        fps: 60,
      },
      {
        format_id: "136+140",
        label: "720p",
        container: "mp4",
        approx_size_bytes: 284_164_096,
        audio_only: false,
        height: 720,
        fps: 30,
      },
      {
        format_id: "audio-m4a",
        label: "Audio Only (M4A)",
        container: "m4a",
        approx_size_bytes: 24_117_248,
        audio_only: true,
        height: null,
        fps: null,
      },
    ],
    subtitles: [
      { language: "en", label: "English (EN)", is_auto_generated: false },
      { language: "ar", label: "Arabic (AR)", is_auto_generated: false },
    ],
    resolved_kind,
  };
}
