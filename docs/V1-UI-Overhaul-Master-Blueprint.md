# Vortex Download Manager `v1.0.0` — Brand, UI Overhaul & Unified Release Master Blueprint

> **Status:** Approved Implementation-Ready Master Architecture Specification (`Stage PR-2A` / `v1.0.0`)
> **Baseline:** Post-Phase-1.9 Wave 5 Hardened (`339/339` defects closed, `58/58` Phase 1.9 gates green, `0`-entry `GOD_FILE_ALLOWLIST`, `<= 650` Prod LOC hard cap)
> **Companion Specs:** [Tasks.md](./Tasks.md) · [HANDOFF.md](./HANDOFF.md) · [Design-System.md](./Design-System.md) · [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md) · [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) · [Protocol-Spec.md](./Protocol-Spec.md) · [Threat-Model.md](./Threat-Model.md)
> **Hard Budgets Enforced Across Every Shift:**
> - **Desktop UI (`apps/desktop/ui/dist/assets` JS + CSS gzipped):** `< 200.00 KiB` (`204,800 B` ceiling; live baseline `176.06 KiB`, post-overhaul target `<= 174.50 KiB`)
> - **Chromium MV3 (`extension/.output/chrome-mv3` uncompressed):** `< 200.00 KiB` (`204,800 B` ceiling; live baseline `194.27 KiB`, post-overhaul target `<= 184.00 KiB`)
> - **Firefox MV3 (`extension/.output/firefox-mv3` uncompressed):** `< 200.00 KiB` (`204,800 B` ceiling; live baseline `196.15 KiB`, post-overhaul target `<= 186.00 KiB`)
> - **Native Bridge (`vortex-bridge.exe` release):** `< 760 KB` (`701.50 KiB` / `718.3 KB` live) · **`Download`:** `312 B` (`< 320 B`) · **`AppEvent`:** `48 B` (`<= 96 B`) · **`icon.ico`:** `<= 45 KiB` (`43.53 KiB` live) · **NSIS (`7.71 MiB`) & No-UAC MSI (`11.01 MiB`):** `< 15.00 MiB`
> - **Zero Heavy Frontend Libraries:** Strictly React 19, Zustand 5, `@tanstack/react-virtual`, native HTML5 Canvas 2D, bespoke `1.5px`-stroke inline SVG primitives (`< 2.0 KiB` gzipped, replacing `lucide-react`), and modular vanilla CSS Logical Properties (`@layer`) with `0` JSX `style={{...}}` attributes (`style-src 'self'`).

---

## 1. Executive Visual Reconciliation & Mockup Audit (Sheets 1–5)

### 1.1 Panel-to-Codebase Surface Mapping (Images 1–5 -> Live Vortex Paths)

| Visual Plate & Panel | Approved Visual Direction | Live Codebase Ownership (`Post-Wave-5`) | Planned `v1.0.0` Action (`UI-01`..`REL-01`) |
|---|---|---|---|
| **Image 1 — Desktop Main Window (Dark & Light)** · Top Command Bar | Warm-charcoal `#161616` / crisp off-white `#F8F8F7` header, Vortex mark, `42.8 MiB/s · 12 streams` + burnt-orange sparkline, search with `Ctrl+F` kbd hint, burnt-orange `+ New URL`, gear/pulse/theme/`EN/AR` controls | `apps/desktop/ui/src/features/downloads/WorkspaceChrome.tsx`, `TopBarTelemetryPill.tsx`, `shared/ui/SpeedSparkline.tsx`, `styles/layout.css` | Re-token to warm charcoal / crisp off-white; upgrade `TopBarBrandTelemetry` to show aggregate active speed + total active worker streams + copper `SpeedSparkline`; add conditional `<kbd>Ctrl+F</kbd>` hint inside search box. |
| **Image 1 — Desktop Main Window** · Navigation Rail & Storage Gauge | `Views` (`All`, `Downloading`, `Completed`, `Paused`, `Needs Attention` with tabular count pills), `Categories` (`6` media/file classes), `Queues` (`Main Queue`, `Night Schedule`), bottom `C:\ · 1.12 TiB free` progress bar | `apps/desktop/ui/src/features/downloads/WorkspaceChrome.tsx`, `useAppWorkspaceState.ts`, `styles/layout.css` | Add live `Queues` section subscribed to `cmd_list_queues` (`queueFilter` already supported in `DownloadsState`!); upgrade bottom storage card to a capacity progress bar backed by cached `cmd_get_runtime_overview`. |
| **Image 1 — Desktop Main Window** · Virtualized Download Rows & `TH-23` | `56px` high-precision rows: file badge, basename + origin domain (`youtube.com · 4K AV1`), size, slim burnt-orange/amber/neutral progress track, `%`, right-aligned `speed + ETA`, `[Pause/Resume] [Delete]`, `Needs Attention` `[Refresh Link]` pill, `.msi` sole prominent `[Reveal in Folder]` CTA | `apps/desktop/ui/src/features/downloads/VirtualizedDownloadsTable.tsx`, `DownloadGridRow.tsx`, `downloads.css`, `shared/ui/FileTypeBadge.tsx`, `shared/security/executable-policy.ts` | Restyle `DownloadGridRow` to industrial `56px` density; add progressive-reveal multi-select checkbox + `BatchSelectionBar.tsx`; enforce `TH-23` completed-executable row rule (`[Reveal in Folder]` sole primary row pill; secondary `Open` moved to Inspector / Shift-Enter behind `ExecutableLaunchDialog`). |
| **Image 1 — Desktop Main Window** · Bottom `LiveInspectorDrawer` & `StatusBar` | Collapsible bottom split drawer: left **Multi-Segment Map (`N` Streams)** horizontal multi-lane canvas + truthful protocol/concurrency/hash chips; right **Throughput** monotone-cubic area chart with live point dot; bottom status bar (`● <Browser> Extension Connected`, active/total summary, speed cap, `v1.0.0`, shortcuts) | `apps/desktop/ui/src/features/progress/LiveInspectorDrawer.tsx`, `InspectorMetricsGrid.tsx`, `InspectorIntegrityPanel.tsx`, `shared/ui/SegmentBarCanvas.tsx`, `SpeedChartCanvas.tsx`, `App.tsx` | Upgrade `SegmentBarCanvas` with multi-lane stream projection (`1..=12` lanes derived from `512` worker-tagged bins `0..=33`); upgrade `SpeedChartCanvas` to Fritsch–Carlson monotone cubic + peak hysteresis; wire truthful status bar via `RuntimeOverviewDto`. |
| **Image 2 (Plate 1) — Browser Extension UI** · `360px` Dark & Light Popup | Header brand badge + green `Connected` dot + Settings gear; `Auto-Capture` switch + `[Pause 15m]` pill; `DETECTED ON THIS TAB (N)` cards with quality `<select>` + burnt-orange `[Download]` CTA; `[Batch Grab Page Links (N)]`; footer `v1.0.0` | `extension/src/entrypoints/popup/{index.html,main.ts,controls.ts,media-list.ts,style.css}` | Expand popup width `344px -> 360px`; support automatic Light/Dark (`prefers-color-scheme`) + Charcoal/Copper tokens; add ephemeral `Pause 15m` session snooze (`chrome.storage.session`); display live page link count on Batch Grab CTA. |
| **Image 2 (Plate 1) — Browser Extension UI** · Closed Shadow DOM Video Pill & Options | Collapsed dark translucent `[↓ Download Video]` pill; expanded menu with `3px` burnt-orange `border-inline-start` active quality row + `Subtitles: EN · AR` switch; Options panel with `Excluded Hosts` tag chips, `Minimum Size`, `● Connected · Owner-SID Pipe`, shortcut kbd badge | `extension/src/lib/video-pill/{pill-styles.ts,pill-icons.ts,pill-ui/*,pill-controller/*}`, `extension/src/entrypoints/options/{index.html,main.ts,style.css}` | Re-token `VIDEO_PILL_SHADOW_CSS` to Charcoal/Copper; add `host-chips.ts` tag-chip editor over `CaptureRules.excludedHosts` while preserving raw bulk-paste support and redacted log viewer in `options/`. |
| **Image 3 (Plate 2) — Smart Confirm (`580px`) & `TH-23` Launch Guard** | Left: YouTube/HLS media capture (host pill, 16:9 media summary card with duration, `VIDEO QUALITY` radio cards, `Subtitles` dropdown, `Save to`, `[Start Download]`). Right: `TH-23` `.msi` Security Shield (crimson callout, `[MSI]` + `HTTPS Verified`, risk acknowledgment checkbox, `[Block Host]`, `[Cancel]`, dark charcoal `[Save Safely]`) + `ExecutableLaunchDialog` | `apps/desktop/ui/src/features/capture/{SmartConfirmModal.tsx,ConfirmModalSections.tsx,ConfirmPathControls.tsx,SecurityShieldBanner.tsx,useConfirmState.ts,capture.css}`, `AppStandaloneConfirm.tsx`, `shared/security/ExecutableLaunchDialog.tsx` | Add `ConfirmMediaQualitySection.tsx` backed by `cmd_inspect_media_url` & `cmd_start_media_download`; add explicit `TH-23` risk acknowledgment checkbox + high-contrast neutral `[Save Safely]` button for `high_risk_executable` captures alongside `350ms` `useGraceLock` (`TH-20`). |
| **Image 4 (Plate 3) — Settings (`640px`) & Diagnostics (`640px`)** | Left: `Settings` with horizontal underline tabs (`General`, `Performance & Limits`, `Capture & Hosts`, `About`), switches, folder picker + free space sublabel, `[Restore Defaults]`, `[Save Changes]`. Right: `Diagnostics & System Health` with `● All Systems Normal`, `2x2` health cards, `#161616` monospace `Live Flight Recorder`, privacy note, bundle export | `apps/desktop/ui/src/features/settings/{SettingsModal.tsx,GeneralSettingsTab.tsx,PerformanceSettingsTab.tsx,CaptureSettingsTab.tsx,settings.css}`, `features/diagnostics/{DiagnosticsPanel.tsx,HealthGrid.tsx,BundlePreviewRegion.tsx,diagnostics.css}` | Convert `SettingsModal` to `640px` horizontal underline `tablist` + add `AboutSettingsTab.tsx` (`v1.0.0`, GPLv3 §5(d) notice, Ed25519 media toolchain status) + `[Restore Defaults]`; restyle `DiagnosticsPanel` to `640px` with `2x2` `HealthGrid` + dark terminal `FlightRecorderViewer.tsx`. |
| **Image 5 (Plate 4) — Micro-Flows & Arabic RTL Desktop Mirror** | `ClipboardBanner` toast card, `LinkRefreshPanel` with pulsing wait indicator, `DegradedModeBanner` amber offline bar, `PermanentDeleteDialog` (`Shift+Delete`), and full Arabic RTL window mirror (`فورتكس`, right-docked rail, RTL progress fill, LTR-isolated technical tokens) | `apps/desktop/ui/src/features/capture/ClipboardBanner.tsx`, `features/progress/LinkRefreshPanel.tsx`, `shared/ui/VtxErrorCard.tsx`, `features/downloads/WorkspaceDialogs.tsx`, `shared/i18n/locales/{en,ar}.ts` | Polish all 4 micro-flow surfaces to exact Charcoal/Copper spec; audit 100% of CSS rules via `scripts/check-css-logical.mjs` and `.vtx-ltr-isolate` (`dir="ltr"`) across `ar.ts` and `en.ts`. |

### 1.2 Mockup Artifact Corrections & Live-Architecture Reconciliations

Every shift engineer MUST apply the following **10 deterministic corrections** over raw AI-mockup artifacts:

1. **Typo Correction — `Sefresh Link` -> `Refresh Link`:** Image 1 / Plate 4 AI glyph rendering distorted `Refresh Link`; use localized `t("errors.actions.RefreshLink")` (`"Refresh Link"` / `"تحديث الرابط"`).
2. **Typo Correction — `dewnload.blender.org` -> `download.blender.org`:** Fix domain spelling in all `devMockFixtures.ts` and test fixtures; production displays sanitized `RedactedUrl` hostnames from `DownloadSummaryDto.display_url`.
3. **Typo & Architecture Correction — `32 Mi8` -> `32 MiB` (Process-Wide `EngineWriteBudget`):** Fix `Mi8` OCR artifact to IEC `32 MiB`. Furthermore, per `ADR-021`/`ADR-022`, the `32 MiB` `AlignedSlabPool` + `EngineWriteBudget` is a fixed compile-time zero-copy I/O safety invariant (not a user-mutated `AppConfig` field). `AppConfig` preserves its frozen `21`-field schema v1 (`crates/vortex-application/src/config.rs`); `PerformanceSettingsTab` exposes real `AppConfig` controls (`global_speed_limit_bps`, `max_concurrent_downloads`, `max_connections_per_download`, `auto_scale_connections`, `enable_http2`, `checkpoint_interval_secs`, `min_free_disk_bytes`) and displays `32 MiB Aligned Slab Pool (Active)` as a truthful read-only engine badge.
4. **Honest IEC Binary Units (`UX-M09`):** Mockups mix decimal `MB/s` and binary `MiB`. All Vortex telemetry and file sizes MUST continue using `formatBytes`, `formatBytesDual`, and `formatSpeed` (`apps/desktop/ui/src/shared/lib/format.ts`) in honest binary `KiB` / `MiB` / `GiB` / `TiB` (`MiB/s`), surfacing decimal equivalents in tooltips.
5. **Deduplicated Shortcut Hints & Live `Ctrl+Shift+D` Binding:** Image 1 repeats `Ctrl+F` in both the search box and status bar, and shows `F1 Help`. Keep `<kbd>Ctrl+F</kbd>` inside the search input (hidden while focused or non-empty) and display truthful bound shortcuts in the status bar: `Ctrl+N New`, `Space Pause/Resume`, `Ctrl+, Settings`, `Ctrl+Shift+D Diagnostics`.
6. **Restored Multi-Select Checkboxes & Contextual Batch Action Bar:** Mockup rows omit multi-select checkboxes. Add a progressive-reveal selection checkbox on the inline-start of each `DownloadGridRow` (visible on row hover, `:focus-visible`, or whenever `selectedIds.size > 0`) plus a compact `BatchSelectionBar` above the grid when `selectedIds.size >= 2` (`Pause`, `Resume`, `Assign Queue`, `Remove`), preserving WAI-ARIA `role="grid"` `aria-multiselectable="true"`.
7. **High-Visibility Keyboard Focus Rings (`WCAG 2.2 SC 2.4.7` & `2.4.11`):** Mockups omit focus rings. Enforce `2px solid var(--vtx-focus-ring)` (`#F07844` in Dark, `#BF4819` in Light) with `outline-offset: 2px` on interactive controls and `inset 0 0 0 2px var(--vtx-focus-ring)` on focused `role="row"` elements (`roving tabIndex={0}`).
8. **Windows 11 Native Titlebar & DWM Caption Immersion + `100%–200%` Per-Monitor DPI v2:** Images 1 & 5 depict custom `- □ ×` glyphs (and mirror them to top-left in Arabic RTL). On Windows 11, custom HTML caption buttons break native `WM_NCHITTEST` `HTMAXBUTTON` **Snap Layouts flyouts** and would require widening `capabilities/main.json` window permissions (`capabilities_and_csp_audit.rs` enforces least-privilege capabilities). Vortex retains **native Windows 11 DWM window chrome + `Effect::Mica`** (`apps/desktop/src-tauri/src/webview_policy.rs`), synchronizing the native DWM caption theme (`window.setTheme`) with `resolvedTheme`, and keeping `WorkspaceHeader` as a clean edge-to-edge in-client command bar that scales crisply across `100%`, `125%`, `150%`, `175%`, and `200%` DPI without `data-tauri-drag-region` hit-test dead zones.
9. **Truthful Protocol, Concurrency & Diagnostic Bundle Readouts:**
   - Replace static mockup chip `BBRv3 Auto (12 conns)` in `LiveInspectorDrawer` with live `ProgressSnapshotDto` values (`protocol` -> `HTTP/2` / `HTTP/1.1`, `concurrency_mode` + `active_workers` -> `Auto-Scale · 12 streams` / `Fixed · 8 streams`, and `DownloadDetailsDto.checksum` -> `BLAKE3 Verified` / `SHA-256 Ready` / `Range 206`).
   - Replace mockup label `Export Sanitized Bundle (.jsonl)` in `DiagnosticsPanel` with `Export Sanitized Bundle (.zip)` — matching `DiagnosticBundleBuilder` (`cmd_export_diagnostic_bundle`), which packages redacted `logs/core.jsonl`, `logs/extension.jsonl`, and `system_info.json` into a token-verified `.zip` archive after mandatory `BundlePreviewRegion` inspection (`C4-006`).
10. **Undo-First Soft Delete vs `Shift+Delete` Permanent Delete (`UX-M11`):** Clicking row `[×]` or pressing `Delete` executes immediate soft removal with the `6s` `UndoToastStack` (`Design-System.md §1.3`). `PermanentDeleteDialog` (`Plate 4`) triggers strictly on `Shift+Delete` or explicit `"Delete Permanently from Disk"` action, deleting both the list entry and physical disk file (`cmd_remove_download(id, true)`).

---

## 2. Mermaid Architecture & Linkage Diagrams

### 2.1 Diagram 1 — End-to-End FSD Component & Package Dependency Map

```mermaid
flowchart TD
    subgraph SharedPkgs["Workspace Shared Packages"]
        DT["@vortex/design-tokens (tokens.css + ThemePalette + contrast.ts)"]
        PR["@vortex/protocol (IPC v1 Envelopes + 29 ErrorCodes + Wire Guards)"]
    end

    subgraph DesktopUI["apps/desktop/ui/src (React 19 + Vanilla CSS @layer)"]
        ST["styles/ (index, base, layout, controls, badges, overlays.css)"]
        SH["shared/ (ui/icons, Canvas 2D, VtxErrorCard, i18n en+ar, TH-23 policy)"]
        FD["features/downloads/ (WorkspaceChrome, VirtualizedDownloadsTable, store)"]
        FC["features/capture/ (SmartConfirmModal, MediaQuality, SecurityShield, ClipboardBanner)"]
        FP["features/progress/ (LiveInspectorDrawer, MetricsGrid, Integrity, LinkRefreshPanel)"]
        FS["features/settings/ (SettingsModal: General, Performance, Capture, About)"]
        FG["features/diagnostics/ (DiagnosticsPanel: HealthGrid, FlightRecorder, BundlePreview)"]
        AP["App.tsx + AppModals.tsx + AppStandaloneConfirm.tsx + useAppWorkspaceState.ts"]
        BD["bindings/ (generated.ts + client.ts + errors.ts + events.ts)"]
    end

    subgraph ExtMV3["extension/src (Chromium & Firefox MV3 < 200 KiB)"]
        EStyles["styles/ext-tokens.css + lib/i18n-menus.ts + lib/i18n.ts"]
        EPop["entrypoints/popup/ (360px Dark/Light + Pause 15m + Media Picker)"]
        EOpt["entrypoints/options/ (Host Tag Chips + Bridge Status + Event Log)"]
        EPill["lib/video-pill/ (Closed Shadow DOM Pill + Trusted Types DOM Builder)"]
        ESW["entrypoints/background.ts (Live-Stream Hold + Firefox Blocking + NativeBridge)"]
    end

    subgraph TauriCore["apps/desktop/src-tauri & Rust L0-L3 Core"]
        CMD["src-tauri/commands/ (49 Specta Commands + WindowAuthorizationGuard)"]
        EVT["src-tauri/events.rs (DualPlaneEventBus -> Scoped emit_to main/confirm)"]
        IPC["vortex-ipc + vortex-bridge.exe (Owner-SID Named Pipe + JsonObj Codecs)"]
    end

    DT --> ST
    DT --> SH
    PR --> BD
    PR --> ESW
    PR --> EPop
    ST --> AP
    SH --> FD
    SH --> FC
    SH --> FP
    SH --> FS
    SH --> FG
    BD --> FD
    BD --> FC
    BD --> FP
    BD --> FS
    BD --> FG
    FD --> AP
    FC --> AP
    FP --> AP
    FS --> AP
    FG --> AP
    EStyles --> EPop
    EStyles --> EOpt
    EStyles --> ESW
    EPill --> ESW
    BD --> CMD
    EVT --> BD
    ESW --> IPC
    IPC --> CMD
```

### 2.2 Diagram 2 — `10 Hz` Zero-Jank Telemetry & Canvas 2D Rendering Pipeline

```mermaid
sequenceDiagram
    participant W as "DownloadActor Workers (Rust L3)"
    participant Bus as "DualPlaneEventBus (AppEvent = 48 B)"
    participant Sink as "TauriDesktopEventSink (emit_to main)"
    participant Store as "Zustand useDownloadsStore (Float32RingBuffer)"
    participant Top as "TopBarBrandTelemetry (SpeedSparkline)"
    participant Row as "Active DownloadGridRow (Leaf Selector)"
    participant Insp as "LiveInspectorDrawer (Multi-Lane + Monotone Cubic)"
    participant Idle as "App.tsx + WorkspaceSidebar + 9,998 Idle Rows"

    W->>Bus: "Publish <= 10 Hz ProgressBatch(Vec<ProgressSnapshotDto>)"
    Bus->>Sink: "Lag-safe recv (C4-003 resync guard)"
    Sink->>Store: "progress-batch-event (scoped to main window)"
    Store->>Store: "O(k) update telemetryById + Float32RingBuffer.push() (0 array spread GC)"
    Note over Idle: "ZERO React re-renders (0 subscriptions to telemetryById)"
    Store-->>Top: "useGlobalSpeedTelemetry() -> dirty flag -> rAF SpeedSparkline"
    Store-->>Row: "useDownloadRowTelemetry(activeId) -> tabular text + CSS inlineSize"
    Store-->>Insp: "useDownloadSpeedHistory(selectedId) -> rAF Multi-Lane SegmentBar + PCHIP ThroughputCanvas"
```

### 2.3 Diagram 3 — Backend-to-UI Data Contract & `TH-23` Security Flow

```mermaid
flowchart LR
    subgraph ReadCommands["Tauri Specta Read & Media Commands (46 Existing + 3 New)"]
        RO["cmd_get_runtime_overview (NEW: version, volume used/total, IPC client kind, bridge size, 32 MiB budget)"]
        MI["cmd_inspect_media_url + cmd_start_media_download (NEW: Desktop MediaEnginePort bridge)"]
        EX["Existing 46 Commands (cmd_list_downloads, cmd_list_queues, cmd_get_health_status, cmd_get_recent_logs, ...)"]
    end

    subgraph CaptureGate["SmartConfirmModal (TH-20 + TH-23 +TH-30)"]
        PRB["cmd_prepare_add_download (512-Byte Magic Sniffer + 56-Ext Assessment)"]
        SHD["SecurityShieldBanner + Risk Ack Checkbox + 350ms useGraceLock + Enter Lock"]
        ADD["cmd_add_download (MotW :Zone.Identifier + Defender IAttachmentExecute on Complete)"]
    end

    subgraph PostCompleteGate["Completed Row & Launch Guard (TH-23)"]
        ROW["Completed .exe/.msi Row: Sole Prominent [Reveal in Folder] CTA"]
        REV["cmd_reveal_in_folder (Explorer /select — Safe Primary Path)"]
        SEC["Secondary Open Action (Inspector / Shift+Enter)"]
        DLG["ExecutableLaunchDialog (role=alertdialog, auto-focus Cancel, RTLO/Double-Ext Provenance)"]
        OPN["cmd_open_downloaded_file(id, confirm_high_risk: true) -> validate_open_downloaded_file_policy"]
    end

    RO --> ROW
    MI --> CaptureGate
    EX --> ROW
    PRB --> SHD --> ADD --> ROW
    ROW --> REV
    ROW --> SEC --> DLG --> OPN
```

### 2.4 Diagram 4 — Unified `v1.0.0` Single-Source-of-Truth Versioning Map

```mermaid
flowchart TD
    BUMP["scripts/bump-version.ps1 -Version 1.0.0 (or -Check in CI)"]

    subgraph MutatedManifests["8 Canonical Version Manifests (Synchronized 1:1)"]
        CT["Cargo.toml ([workspace.package] + 13 internal crate deps -> Cargo.lock)"]
        TC["apps/desktop/src-tauri/tauri.conf.json (version: 1.0.0)"]
        P0["package.json (root monorepo version: 1.0.0)"]
        P1["apps/desktop/ui/package.json (version: 1.0.0)"]
        P2["packages/design-tokens/package.json (version: 1.0.0)"]
        P3["packages/protocol/package.json (version: 1.0.0)"]
        P4["extension/package.json (version: 1.0.0)"]
        WX["extension/wxt.config.ts (reads extension/package.json version)"]
    end

    subgraph DerivedRuntime["Compile-Time & Runtime Consumers (Zero Hardcoded Strings)"]
        RS["Rust Binaries: env!(CARGO_PKG_VERSION) -> HelloAck.core_version, single_instance, bootstrap, RuntimeOverviewDto"]
        EXB["Extension Bridge: chrome.runtime.getManifest().version -> HelloRequest.clientVersion"]
        INS["Windows Installers: main.wxs {{version}} + NSIS -> Vortex Download Manager_1.0.0_x64*"]
    end

    subgraph FrozenWire["Explicitly Decoupled Wire & Storage Schemas (NEVER Bumped by Release Script)"]
        FW1["IPC Wire: PROTOCOL_VERSION = 1 (proto/vortex_ipc.proto + Golden v1_*.bin)"]
        FW2["Config Schema: CURRENT_CONFIG_SCHEMA_VERSION = 1 (config.toml)"]
        FW3["SQLite Schema: CURRENT_DB_SCHEMA_VERSION = 3 (PRAGMA user_version)"]
        FW4["DPAPI Secret Codec: 0x02 & Sidecar .vortex.meta: version = 1"]
    end

    BUMP --> CT
    BUMP --> TC
    BUMP --> P0
    BUMP --> P1
    BUMP --> P2
    BUMP --> P3
    BUMP --> P4
    P4 --> WX
    CT --> RS
    TC --> INS
    WX --> EXB
    BUMP -. "Strictly untouched" .-> FrozenWire
```

### 2.5 Diagram 5 — Shift Execution Dependency DAG & Bundle-Budget Checkpoints

```mermaid
flowchart LR
    UI01["UI-01: Design Tokens & @layer CSS (WCAG 2.2 AA Verified)"]
    UI02["UI-02: 1.5px Inline SVG Icons (Drop lucide-react: -7 KiB) + Canvas 2D PCHIP/Multi-Lane"]
    UI03["UI-03: 3 Read/Media Specta Commands (46 -> 49 Cmds, Download=312B, AppEvent=48B)"]
    UI04["UI-04: Main Window, Queues Rail, Storage Gauge, 56px Grid + Batch Bar + Inspector (UI <= 172 KiB)"]
    UI05["UI-05: SmartConfirmModal 580px (Media Quality + TH-23 Shield) & Launch Guard (UI <= 174 KiB)"]
    UI06["UI-06: SettingsModal 640px (4 Tabs + GPLv3 About) & Diagnostics Flight Recorder (UI <= 175 KiB)"]
    UI07["UI-07: Micro-Flows (Clipboard, LinkRefresh, Degraded, PermDelete) & Full Arabic RTL Mirror"]
    UI08["UI-08: MV3 Extension Overhaul + i18n-menus Split (chrome <= 184 KiB, firefox <= 186 KiB)"]
    REL01["REL-01: Unified v1.0.0 bump-version.ps1 + Copper icon.ico (<= 45 KiB) + Docs Truth Sync"]
    GATE["V1 UI & Release Master Exit Gate (All 20 CI Gates + Read-Only MSI/NSIS < 15 MiB)"]

    UI01 --> UI02
    UI01 --> UI03
    UI01 --> UI08
    UI02 --> UI04
    UI03 --> UI04
    UI04 --> UI05
    UI03 --> UI05
    UI04 --> UI06
    UI05 --> UI07
    UI06 --> UI07
    UI07 --> REL01
    UI08 --> REL01
    REL01 --> GATE
```

---

## 3. Mathematical Design-Token Specification (`packages/design-tokens`)

### 3.1 Burnt-Orange CTA Contrast Proof (Resolving `#D95B26` vs WCAG 2.2 AA `4.5:1`)

Forensic sRGB relative luminance audit using the live `packages/design-tokens/src/contrast.ts` engine reveals why a single naive orange token fails WCAG 2.2 AA:
- Raw reference burnt-orange **`#D95B26`** (`rgb(217, 91, 38)`, relative luminance $L = 0.2237$) yields **`3.84:1`** against `#FFFFFF` (`< 4.5:1` — **FAILS** WCAG 2.2 SC 1.4.3 for `13px` button labels) and **`3.95:1`** against Dark elevated `#262626` (`< 4.5:1` — **FAILS** for normal text, though **PASSES** `>= 3.0:1` SC 1.4.11 Non-Text Contrast).
- **Architectural Resolution (3-Role Copper/Burnt-Orange Token Split):**
  1. **`--vtx-brand-accent: #D95B26` (Non-Text Graphical Signature — WCAG 2.2 SC 1.4.11 `>= 3.0:1`):** Used exclusively for progress bar active fills, sparkline and throughput chart strokes, brand emblem core, active switch tracks, active tab `2px` underline, and `3px` quality-card selection indicators. Verified ratios: **`3.54:1`** on Dark track `#2E2E2E`, **`4.35:1`** on Dark `#1E1E1E`, **`4.72:1`** on Dark `#161616`, **`3.61:1`** on Light `#F8F8F7`, and **`3.84:1`** on Light `#FFFFFF` (`100% >= 3.0:1`).
  2. **`--vtx-cta-bg: #BF4819` + `--vtx-cta-fg: #FFFFFF` (Primary Filled CTA Button — WCAG 2.2 SC 1.4.3 `>= 4.5:1`):** Deepened by `-0.045` OKLCH lightness (`oklch(0.55 0.165 38)`), preserving the exact white-on-burnt-orange visual craft across Images 1–5 while achieving **`5.05:1`** (hex) / **`5.24:1`** (`oklch`) and **`6.31:1`** on hover (`#A83E14`) in **both Dark and Light modes**.
  3. **`--vtx-brand-primary` (Interactive Accent Text & Theme-Adaptive Primary Token):**
     - **Light Mode:** `#BF4819` (`--vtx-brand-on-primary: #FFFFFF` = **`5.05:1`**) + `--vtx-brand-copper: #B84314` (**`4.95:1`** on `#F4F4F2`, **`5.45:1`** on `#FFFFFF`, **`4.72:1`** on `tint-active@surface`).
     - **Dark Mode:** `#F07844` (`oklch(0.71 0.155 42)`, `--vtx-brand-on-primary: #161616` = **`6.44:1`**) achieving **`5.39:1`** on `#262626` (`bgElevated`), **`5.93:1`** on `#1E1E1E` (`bgSurface`), **`6.44:1`** on `#161616` (`bgCanvas`), and **`5.31:1`** on `brand-subtle@rail` — passing every simultaneous assertion in `packages/design-tokens/src/contrast.test.ts`.

### 3.2 Complete Dark & Light Token Tables (Verified via `contrast.ts`)

| CSS Custom Property | Light Mode (`[data-theme="light"]`) | Dark Mode (`[data-theme="dark"]`) | Role & Verified WCAG 2.2 AA Contrast Ratio |
|---|---|---|---|
| `--vtx-bg-canvas` | `#F8F8F7` | `#161616` | Root window canvas (anti-halation warm charcoal / crisp off-white; `not #000000`) |
| `--vtx-bg-rail` | `#F1F1EF` | `#1A1A1A` | Sidebar navigation rail & bottom status bar |
| `--vtx-bg-surface` | `#FFFFFF` | `#1E1E1E` | Download rows, cards, inspector drawer, modal surfaces |
| `--vtx-bg-elevated` | `#F4F4F2` | `#262626` | Inputs, hover rows, dropdown menus, secondary pills |
| `--vtx-bg-terminal` | `#161616` | `#121212` | Fixed dark Flight Recorder log surface (both themes; `#F3F3F2` ink = `16.30:1` / `17.41:1`) |
| `--vtx-border-subtle` | `#E4E4E2` | `#2E2E2E` | `1px` crisp structural hairlines & empty progress tracks |
| `--vtx-border-strong` | `#CFCFCC` | `#3D3D3D` | Input borders, outlined buttons, active card rims |
| `--vtx-surface-glass` | `rgba(255, 255, 255, 0.88)` | `rgba(30, 30, 30, 0.86)` | Translucent floating overlays (`backdrop-filter: blur(16px)`) |
| `--vtx-scrim` | `rgba(22, 22, 22, 0.44)` | `rgba(8, 8, 8, 0.72)` | Modal backdrop scrim |
| `--vtx-cta-bg` | `#BF4819` | `#BF4819` | Primary burnt-orange CTA fill (`+ New URL`, `Start Download`, `Save Changes`) |
| `--vtx-cta-hover` | `#A83E14` | `#D45421` | Primary CTA hover fill (`#FFFFFF` ink = `6.31:1` Light / `4.32:1` active-glow or `#A83E14` `6.31:1`) — lock hover `#A83E14` (`6.31:1`) in both themes for strict `>= 4.5:1` hover AA |
| `--vtx-cta-fg` | `#FFFFFF` | `#FFFFFF` | Primary CTA label & icon ink (**`5.05:1`** on `#BF4819`, **`6.31:1`** on `#A83E14`) |
| `--vtx-brand-accent` | `#D95B26` | `#D95B26` | Non-text graphic burnt-orange (progress bar, sparkline, switch, badge >= `3.54:1` SC 1.4.11) |
| `--vtx-brand-primary` | `#BF4819` (`oklch(0.55 0.165 38)`) | `#F07844` (`oklch(0.71 0.155 42)`) | Interactive accent ink (`5.05:1` Light w/ `#FFF`; `5.39:1` Dark on `#262626` & `6.44:1` w/ `#161616`) |
| `--vtx-brand-hover` | `#A83E14` (`oklch(0.50 0.155 38)`) | `#F58D5F` (`oklch(0.76 0.140 42)`) | Accent hover ink |
| `--vtx-brand-copper` | `#B84314` | `#F07844` | Replaces legacy `--vtx-brand-cyan` (`4.95:1` on Light `#F4F4F2`, `5.39:1` on Dark `#262626`) |
| `--vtx-brand-on-primary` | `#FFFFFF` | `#161616` | Contrast-verified ink over `--vtx-brand-primary` (`5.05:1` Light, `6.44:1` Dark) |
| `--vtx-brand-subtle` | `rgba(191, 72, 25, 0.09)` | `rgba(217, 91, 38, 0.14)` | Active sidebar row & selected quality card wash (`5.27:1` / `5.31:1` ink contrast) |
| `--vtx-focus-ring` | `#BF4819` | `#F07844` | `2px` `:focus-visible` outline (`4.75:1` Light canvas, `5.39:1` Dark elevated) |
| `--vtx-text-primary` | `#161616` | `#F3F3F2` | Filenames, headings, primary speeds (**`17.03:1`** Light canvas, **`16.30:1`** Dark canvas) |
| `--vtx-text-secondary` | `#52524E` | `#B5B5B0` | Domains, file sizes, settings labels (**`7.13:1`** Light elevated, **`7.35:1`** Dark elevated) |
| `--vtx-text-muted` | `#5C5C57` | `#999993` | ETA, timestamps, kbd hints (**`6.10:1`** Light elevated, **`5.28:1`** Dark elevated `>= 4.5:1`) |
| `--vtx-status-active` | `#B84314` | `#F07844` | Active transfer text & percentage (`4.72:1` Light `tint-active`, `5.01:1` Dark `tint-active`) |
| `--vtx-status-success` | `#146C35` | `#4ADE80` | Completed / `HTTPS Verified` / `Connected` (`5.53:1` Light tint, `7.29:1` Dark tint) |
| `--vtx-status-warning` | `#9A4408` | `#FBBF24` | `Needs Attention` / `Link Expired` / `Degraded` (`5.46:1` Light tint, `7.32:1` Dark tint) |
| `--vtx-status-danger` | `#C81E1E` | `#F87171` | `TH-23` Executable Shield, `Failed`, `Permanently Delete` (`4.79:1` Light tint, `4.80:1` Dark tint) |
| `--vtx-status-on-danger` | `#FFFFFF` | `#161616` | Ink on filled danger buttons (`5.74:1` Light, **`6.54:1 >= 6.5:1`** Dark) |
| `--vtx-status-queued` | `#6D28D9` | `#C084FC` | Scheduled / Night Queue badge (`6.26:1` Light elevated, `7.43:1` Dark elevated) |
| `--vtx-safe-neutral-bg` | `#161616` | `#F3F3F2` | `TH-23` `[Save Safely]` high-contrast neutral CTA (`18.10:1` Light, `15.01:1` Dark) |
| `--vtx-safe-neutral-fg` | `#FFFFFF` | `#161616` | Ink on `--vtx-safe-neutral-bg` (`18.10:1` / `16.30:1`) |

> [!NOTE]
> Backward-compatibility alias: during `UI-01`, `ThemePalette` in `packages/design-tokens/src/index.ts` adds `brandAccent`, `ctaBg`, `ctaHover`, `ctaFg`, and `brandCopper` while aliasing `brandCyan` -> `brandCopper` (`--vtx-brand-cyan: var(--vtx-brand-copper)`) until `UI-02` removes the last cyan reference, guaranteeing zero intermediate compile breaks.

### 3.3 Typography, `56px` Row Density Contract, CSS `@layer` Cascade & Motion

1. **Typography Stack (`tokens.css`):**
   - **Latin UI (`--vtx-font-latin`):** `"Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif` (native Windows 11 optical sizing — `0 B` webfont bundle cost).
   - **Arabic UI (`--vtx-font-arabic`):** `"Segoe UI Variable Text", "IBM Plex Sans Arabic", "Segoe UI", Tahoma, sans-serif`.
   - **Monospace (`--vtx-font-mono`):** `"Cascadia Mono", "Consolas", ui-monospace, monospace` (`12px / 18px` for Flight Recorder logs, paths, hashes, `VTX-*` error codes).
   - **Scale:** Window Title `18px/24px (600)` · Dialog Heading `15px/20px (600)` · Row Filename & Body `13px/18px (500)` · Secondary Meta & Controls `12px/16px (400/500)` · Micro Badges & Kbd `11px/14px (600)`.
   - **Numeric Discipline:** `.vtx-tabular { font-variant-numeric: tabular-nums; }` mandatory on all speeds, percentages, sizes, ETAs, badge counts, and log timestamps.
2. **Row Density Forensic Decision (`52px` vs `56px` -> Lock `56px`):**
   - Note on live package ownership: `DOWNLOAD_ROW_HEIGHT_PX = 56` and `SEGMENT_MAP_BINS = 512` are exported by **`@vortex/design-tokens`** (`packages/design-tokens/src/index.ts:74-75`), while wire constants (`PROTOCOL_VERSION = 1`, `MAX_BATCH_LINKS = 500`, etc.) live in **`@vortex/protocol`**.
   - `56px` is simultaneously asserted by `packages/design-tokens/src/contrast.test.ts:154`, `apps/desktop/ui/src/virtualization.test.tsx`, `docs/Design-System.md:97`, and `scripts/check-docs-truth.ps1:495`.
   - **Decision:** Keep `--vtx-row-height: 56px` (`DOWNLOAD_ROW_HEIGHT_PX = 56`). Achieve the tight Linear/Transmit visual density of Image 1 via `padding-block: 8px`, `padding-inline: 14px`, a `36px x 36px` rounded-square `FileTypeBadge`, `18px` filename line-height + `16px` domain subline (`2px` gap = `36px` content block centered cleanly inside `56px`), and a crisp `1px solid var(--vtx-border-subtle)` `border-block-end` divider (zero bloated card margins between rows).
3. **Deterministic CSS `@layer` Cascade (`apps/desktop/ui/src/styles/index.css`):**
   ```css
   @layer tokens, reset, base, layout, controls, components, utilities, overrides;
   ```
   - `tokens`: `@vortex/design-tokens/tokens.css`
   - `reset` & `base`: `styles/base.css` (`box-sizing`, `:focus-visible`, `.vtx-tabular`, `.vtx-ltr-isolate`)
   - `layout`: `styles/layout.css` (`100vw x 100vh` shell, command bar, sidebar rail, main stage, status bar)
   - `controls` & `badges`: `styles/controls.css`, `styles/badges.css`, `styles/overlays.css`, `shared/ui/shared-ui.css`
   - `components`: `features/{downloads,capture,progress,settings,diagnostics}/*.css`
   - `utilities` & `overrides`: `[hidden]`, `forced-colors`, `prefers-reduced-motion`
4. **Motion & `prefers-reduced-motion` Tokens:**
   - `--vtx-ease-standard: cubic-bezier(0.2, 0, 0, 1);`
   - `--vtx-duration-micro: 120ms;` (hover, focus, checkbox, toggle) · `--vtx-duration-ui: 160ms;` (dropdowns, inspector drawer) · `--vtx-duration-modal: 200ms;` (dialogs).
   - Under `@media (prefers-reduced-motion: reduce)`, all three duration tokens collapse to `0ms` and `<VortexLogo spinning />` disables orbital rotation.

---

## 4. High-Performance Visualization, Canvas & Iconography Algorithms

### 4.1 `O(1)` Zero-Allocation `Float32RingBuffer` (`apps/desktop/ui/src/shared/ui/ringBuffer.ts`)

Currently `store.ts` allocates new JS arrays on every `10 Hz` tick (`[...hist.slice(-59), snap.speed_fast_bps]`). Replace per-download (`capacity = 60`) and global sparkline (`capacity = 30`) histories with a fixed-capacity `Float32RingBuffer` + monotonic `version: number` counter:
- **Memory footprint:** `60 * 4 B = 240 B` per active download (evicted immediately on `completed | failed | cancelled` per `TERMINAL_STATES`).
- **`push(rawBps: number): void`:** Sanitizes `const v = Number.isFinite(rawBps) && rawBps >= 0 ? rawBps : 0;`, writes `buf[head] = v`, advances `head = (head + 1) % capacity`, increments `len = Math.min(capacity, len + 1)` and `version += 1` in **`O(1)` with `0` heap allocations**.
- **`at(logicalIndex: number): number`:** Reads chronologically `0..len-1` via `buf[(head - len + logicalIndex + capacity) % capacity]`.

### 4.2 Fritsch–Carlson Monotone Piecewise Cubic Hermite (`PCHIP`) & Peak Hysteresis (`monotoneCubic.ts`)

Standard Catmull-Rom or natural cubic splines overshoot below `0 B/s` when a transfer drops from `40 MiB/s` to `0 B/s`. Both `SpeedChartCanvas` (`LiveInspectorDrawer`) and `SpeedSparkline` (`TopBarTelemetryPill`) MUST use **Fritsch–Carlson Monotone Cubic Interpolation**:

1. **Secant Slopes:** For $n \ge 2$ samples $(x_k, y_k)$ with uniform step $\Delta x = W / (n - 1)$ and $y_k \ge 0$:
   $$\delta_k = \frac{y_{k+1} - y_k}{\Delta x} \quad (k = 0, \dots, n - 2)$$
2. **Initial Interior Tangents:** Set $m_0 = \delta_0$, $m_{n-1} = \delta_{n-2}$, and for $k = 1, \dots, n - 2$:
   $$m_k = \begin{cases} 0 & \text{if } \delta_{k-1} \cdot \delta_k \le 0 \\ \dfrac{\delta_{k-1} + \delta_k}{2} & \text{otherwise} \end{cases}$$
3. **Fritsch–Carlson Monotonicity Clamp:** For each interval $k$:
   - If $\delta_k = 0$, force $m_k = 0$ and $m_{k+1} = 0$.
   - Else let $\alpha_k = m_k / \delta_k$ and $\beta_k = m_{k+1} / \delta_k$. If $\alpha_k^2 + \beta_k^2 > 9$, rescale with $\tau_k = 3 / \sqrt{\alpha_k^2 + \beta_k^2}$:
     $$m_k \leftarrow \tau_k \alpha_k \delta_k, \qquad m_{k+1} \leftarrow \tau_k \beta_k \delta_k$$
4. **Exact Conversion to Canvas 2D Cubic Beziers (`ctx.bezierCurveTo`):**
   - Control points on $[x_k, x_{k+1}]$:
     $$C_{1,k} = \left(x_k + \frac{\Delta x}{3},\; \text{clamp}\!\left(y_k + \frac{m_k \Delta x}{3},\; y_{\min},\; y_{\max}\right)\right)$$
     $$C_{2,k} = \left(x_{k+1} - \frac{\Delta x}{3},\; \text{clamp}\!\left(y_{k+1} - \frac{m_{k+1} \Delta x}{3},\; y_{\min},\; y_{\max}\right)\right)$$
   - Guarantees **zero negative overshoot**, $C^1$ smoothness matching Image 1's orange curve, and `O(n)` single-pass drawing (`n = 60` -> `< 0.12 ms` per frame).
5. **Peak-Hold Y-Axis Hysteresis:**
   - Floor `MIN_PEAK_BPS = 1_048_576` (`1 MiB/s`).
   - Instant expansion: `if (seriesMax > peakHoldBps) { peakHoldBps = seriesMax; holdTicks = 30; }`.
   - Smooth decay after `3.0s` (`30` ticks at `10 Hz`) when `seriesMax < 0.65 * peakHoldBps`: `peakHoldBps = Math.max(MIN_PEAK_BPS, seriesMax, peakHoldBps * 0.94)` — eliminating vertical chart jitter during steady `BBRv3 PROBE_CRUISE` transfers.

### 4.3 Multi-Lane `SegmentBarCanvas` & DPR-Coalesced Canvas Lifecycle

Live `ProgressSnapshotDto.bins` (`512` bytes) already encodes rich worker state (`0 = remaining`, `1 = completed`, `2..=33 = active worker k`)!
- **Multi-Lane Inspector Mode (`variant="lanes"`, Image 1 Left):**
  - Partition the `512` bins into $L = \text{clamp}(\text{activeWorkers}, 4, 8)$ equal horizontal lanes (`laneBins = Math.floor(512 / L)`, each lane `5px` tall with `4px` vertical gap inside a `72px` canvas).
  - For each lane $\ell \in [0, L)$:
    1. Draw full rounded track `[0, W]` in `--vtx-border-subtle` (`#2E2E2E` Dark / `#E4E4E2` Light).
    2. Coalesce contiguous runs of completed bins (`state === 1`) into warm neutral-silver/copper-tinted bars (`#A3A39E` Dark / `#787872` Light, or `#D95B26` active frontier) and active worker bins (`state >= 2`) into `#D95B26` bars.
    3. At the furthest active frontier bin (`state >= 2`) in lane $\ell$, paint a `3.5px` glowing stream-head indicator dot (`#F3F3F2` core with `#D95B26` halo), mirroring $x \mapsto W - x$ automatically when `document.documentElement.dir === "rtl"`.
- **DPR & `rAF` Coalescing Contract (All 3 Canvases):**
  - Clamp `dpr = Math.min(4, Math.max(1, window.devicePixelRatio || 1))`.
  - Mutate `canvas.width` / `canvas.height` **only** when `(Math.floor(clientWidth * dpr), Math.floor(clientHeight * dpr))` changes (zero `10 Hz` GPU texture reallocations).
  - Observe size via `ResizeObserver` and monitor DPI transitions (`100% <-> 150% <-> 200%`) via `window.matchMedia(\`(resolution: \${dpr}dppx)\`)`, coalescing all triggers behind a single `rafId: number | null` guard.

### 4.4 Bespoke `1.5px` Inline SVG Icon System (`apps/desktop/ui/src/shared/ui/icons.tsx`)

Removing `"lucide-react"` from `apps/desktop/ui/package.json` eliminates vendor icon overhead (`~7.2 KiB` gzipped savings) and replaces it with `28` crisp `24x24` viewBox, `strokeWidth={1.5}`, `strokeLinecap="round"`, `strokeLinejoin="round"` inline React primitives (`< 1.8 KiB` gzipped total):

| Category | Exported Primitives (`shared/ui/icons.tsx`) | RTL Mirroring (`[dir="rtl"]`) |
|---|---|---|
| **Navigation & Chrome (`8`)** | `IconSearch`, `IconPlus`, `IconSettings`, `IconPulse` (Diagnostics waveform), `IconContrast` (half-circle theme toggle), `IconClose`, `IconChevronDown`, `IconSliders` | Invariant (`IconExternalLink` flips horizontally via `.vtx-icon-rtl-flip`) |
| **Transfer Actions (`7`)** | `IconDownload`, `IconPause`, `IconPlay`, `IconRefresh`, `IconFolderOpen`, `IconExternalLink`, `IconTrash` | `IconExternalLink` & `IconPlay` (optional media convention: keep play invariant, flip `IconExternalLink` via `scaleX(-1)`) |
| **Views, Queues & Storage (`5`)** | `IconLayers`, `IconClock` (Night Schedule), `IconQueue` (`1->`), `IconHardDrive`, `IconCopy` | `IconQueue` flips horizontally (`scaleX(-1)`) in RTL |
| **Status & Security (`4`)** | `IconCheck`, `IconCheckCircle`, `IconAlertTriangle`, `IconShieldAlert`, `IconKey` | Invariant (checkmarks and `!` shields never mirror) |
| **File-Type Badges (`4+2`)** | `IconFileVideo`, `IconFileAudio`, `IconFileArchive`, `IconFileProgram`, `IconFileDoc`, `IconFileImage` | Invariant |

### 4.5 React 19 Isolation & Concurrency Patterns

1. **`useId()` Everywhere:** Mandatory for `aria-labelledby` / `aria-describedby` dialog pairings, `tablist` / `tabpanel` IDs in `SettingsModal`, form `<label htmlFor>`, and `<VortexLogo>` SVG `<linearGradient>` defs (zero DOM ID collisions when multiple logos render).
2. **`useDeferredValue(searchInput)` on `10,000`-Row Virtual Grid:** In `useAppWorkspaceState.ts`, keep the controlled `<input value={searchInput} />` at `0ms` keystroke latency while passing `const deferredQuery = useDeferredValue(searchInput)` to the `150ms` `nucleo-matcher` backend search / client filter effect so typing never blocks input frames.
3. **`useTransition()` on View, Category, Queue & Settings Tab Switches:** Wrap sidebar filter switches (`onSelectState`, `onSelectCategory`, `onSelectQueue`) and `SettingsModal` tab switches in `startTransition(...)` so non-urgent list projections yield cleanly to user pointer/keyboard events.
4. **Leaf-Only `10 Hz` Zustand Subscriptions (`C4-020` Invariant):** `App.tsx`, `WorkspaceSidebar`, `AppModals`, and idle `DownloadGridRow` instances MUST NOT subscribe to `telemetryById`, `speedHistoryById`, or `globalSpeedHistory` (enforced by `apps/desktop/ui/src/telemetryIsolation.test.tsx`).

---

## 5. Backend & IPC Data-Gap Contracts (Live Code Verified)

### 5.1 Live Data Readout Audit (Images 1–5 vs `generated.ts` & `src-tauri/src/commands/*`)

| Visual Readout (Images 1–5) | Live Source Today (`generated.ts`) | Gap Analysis | `v1.0.0` Contract Decision |
|---|---|---|---|
| Top Bar `42.8 MiB/s · 12 streams` + Sparkline | `ProgressSnapshotDto.speed_fast_bps` + `active_workers` | `store.ts` sums `globalActiveBps` & `globalActiveCount` (downloads), not `globalActiveStreams` (workers) | Sum `snap.active_workers` into `globalActiveStreams` in `store.ts` (**`0` backend changes**). |
| Sidebar `Queues` (`Main Queue`, `Night Schedule`) | `cmd_list_queues() -> QueueDto[]` + `DownloadFilterDto.queue_id` | Already implemented in `P2-T13` (`queues.rs` + `store.ts:activeQueueFilter`), just not rendered in `WorkspaceSidebar`! | Wire `cmd_list_queues` into `WorkspaceSidebar` (**`0` backend changes**). |
| Sidebar Storage Gauge `C:\ · 1.12 TiB free` **+ Fill Bar** | `cmd_free_disk_bytes(dir) -> number \| null` | Returns `free_bytes` only; `total_bytes` missing for truthful gauge fill `%`, and volume root string is parsed ad-hoc | Expose cached `volume_root`, `volume_free_bytes`, `volume_total_bytes` in **`cmd_get_runtime_overview`** via Win32 `GetDiskFreeSpaceExW` (`lpTotalNumberOfBytes`). |
| Status Bar `● Brave Extension Connected` & `v1.0.0` | `HealthStatusDto.browsers` only checks `HKCU` registry, NOT live Named Pipe client connection or `app_version` | Missing live connected IPC client kind (`extension-brave`, `extension-firefox`, etc.) and runtime `app_version` | Record last authenticated `client_kind` + active connection count in `vortex-ipc` server atomics and surface with `env!("CARGO_PKG_VERSION")` in **`cmd_get_runtime_overview`**. |
| Live Inspector Multi-Segment Map + `[HTTP/2]` `[Auto (12 conns)]` `[SHA-256 Ready]` | `ProgressSnapshotDto.{bins, protocol, concurrency_mode, active_workers}` + `DownloadDetailsDto.{checksum, checksum_verified}` | **Zero backend gap** — all fields already stream live at `10 Hz` / details query! | Project `bins` (`0..=33`) into Multi-Lane Canvas and render truthful protocol/concurrency/checksum chips (**`0` backend changes**). |
| Plate 2 `SmartConfirmModal` YouTube / HLS Quality & Subtitle Picker (`580px`) | `MediaEnginePort` exists in `vortex-application` & `vortex-media`, currently wired only to Named Pipe `media.inspect` / `media.download` | Not yet exposed as Tauri Specta commands for Desktop manual/clipboard `media_url` confirmation! | Expose **`cmd_inspect_media_url`** & **`cmd_start_media_download`** in `src-tauri/src/commands/media.rs` delegating directly to `ApplicationService` / `MediaEnginePort`. |
| Plate 2 `TH-23` Executable Shield & Launch Guard | `AddDownloadPreviewDto.security` (`56` exts, MotW, magic bytes) + `cmd_open_downloaded_file(id, confirm_high_risk)` | **Zero backend gap** — `validate_open_downloaded_file_policy` already rejects `confirm_high_risk != true`! | Add UI risk-ack checkbox gate in `SmartConfirmModal` for `high_risk_executable` + keep `ExecutableLaunchDialog` (**`0` backend changes**). |
| Plate 3 `DiagnosticsPanel` `2x2` Cards (`vortex-bridge.exe (701.50 KiB)`, `32 MiB Slab Pool`, `Owner-SID Pipe`, `ALPN h2, http/1.1`) | `cmd_get_health_status()` + `cmd_get_recent_logs(200)` + `cmd_preview_diagnostic_bundle()` | Missing `bridge_binary_bytes` and `slab_pool_budget_bytes` readouts | Include `bridge_binary_bytes` and `slab_pool_budget_bytes` (`33_554_432`) in **`cmd_get_runtime_overview`**. |
| Plate 1 Extension `[Pause 15m]` Snooze Pill | `CaptureRules.enabled` persisted globally | `15m` temporary snooze should NOT mutate permanent `config.toml` `enabled = false` if browser closes! | Store `snoozeUntilMs: number \| null` in `chrome.storage.session` inside `extension/` (**`0` Rust / Protobuf changes**). |

### 5.2 Exact Rust Signatures for the `3` New Lightweight Specta Commands (`UI-03`)

```rust
// 1. crates/vortex-application/src/dto/system.rs
/// Lightweight cached runtime overview for Workspace Status Bar, Storage Gauge & Diagnostics (`UI-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct RuntimeOverviewDto {
    /// Canonical semantic release version (`env!("CARGO_PKG_VERSION")`, e.g. `"1.0.0"`).
    pub app_version: String,
    /// Normalized volume root for `default_download_dir` (e.g. `"C:\\"`).
    pub volume_root: String,
    /// Available free bytes to caller on `default_download_dir` volume (`5s` TTL cached).
    pub volume_free_bytes: Option<SafeJsUint>,
    /// Total capacity bytes on `default_download_dir` volume (`5s` TTL cached).
    pub volume_total_bytes: Option<SafeJsUint>,
    /// Number of currently authenticated Named Pipe IPC clients (`0..=16`).
    pub connected_ipc_clients: u32,
    /// Most recent authenticated extension `client_kind` (`"extension-brave"`, `"extension-firefox"`, etc.).
    pub active_extension_kind: Option<String>,
    /// Byte size of adjacent/staged `vortex-bridge.exe`, if present on disk.
    pub bridge_binary_bytes: Option<SafeJsUint>,
    /// Fixed process-wide `AlignedSlabPool` / `EngineWriteBudget` ceiling (`33,554,432` B = `32 MiB`).
    pub slab_pool_budget_bytes: SafeJsUint,
}

// 2. apps/desktop/src-tauri/src/commands/system.rs
#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_runtime_overview(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<RuntimeOverviewDto>; // enforces authorize_window(&window, WindowRole::MainOrConfirm, tid)?

// 3. apps/desktop/src-tauri/src/commands/media.rs
#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_inspect_media_url(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> CmdResult<MediaInspectResultDto>; // enforces authorize_window(&window, WindowRole::MainOrConfirm, tid)?

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_start_media_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: DesktopMediaDownloadReqDto,
) -> CmdResult<DownloadSummaryDto>; // enforces authorize_window(&window, WindowRole::MainOrConfirm, tid)?
```

**Memory & Contract Invariant Proof:**
- `vortex_domain::Download` is **untouched** -> stays **`312 B` (`< 320 B`)**.
- `vortex_application::AppEvent` is **untouched** -> stays **`48 B` (`<= 96 B`)**.
- `vortex-bridge.exe` does **not** link `vortex-desktop` or `vortex-application` -> stays **`701.50 KiB` (`< 760 KB`)**.
- Every new `#[tauri::command]` calls `authorize_window(...)` on line 1, updating `capabilities_and_csp_audit.rs` total command/guard count deterministically (`46 -> 49`) and keeping `export_specta_typescript_bindings_to_ui` 100% free of `_Serialize`/`_Deserialize` split types.

---

## 6. Cross-Surface Component Specifications (Sheets 1–5)

### 6.1 Sheet 1 — Desktop Main Window (`apps/desktop/ui/src/features/{downloads,progress}/*`)

1. **`WorkspaceHeader` (`48px` block-size, `1px` `border-block-end`):**
   - **Start cluster (`TopBarBrandTelemetry`):** `<VortexLogo size={24} />` + `Vortex` (`14px`, weight `600`) + vertical `16px` hairline + live metric readout `<span class="vtx-tabular">42.8 MiB/s · 12 streams</span>` (`--vtx-text-secondary` when active, `Idle` when `0`) + `<SpeedSparkline width={72} height={20} />` (`#D95B26` stroke).
   - **Center-end cluster:** Search container (`inline-size: clamp(220px, 26vw, 320px)`, `block-size: 32px`, `IconSearch` at `inline-start`, `<kbd class="vtx-kbd-hint">Ctrl+F</kbd>` at `inline-end` when unfocused & empty) + primary CTA `<button class="vtx-btn vtx-btn-cta">+ New URL</button>` (`--vtx-cta-bg: #BF4819`, `--vtx-cta-fg: #FFFFFF`) + `32px x 32px` icon buttons (`IconSettings`, `IconPulse` for Diagnostics, `IconContrast` for Dark/Light cycle) + compact locale pill `EN / AR`.
2. **`WorkspaceSidebar` (`216px` inline-size, `--vtx-bg-rail`, `border-inline-end`):**
   - **Section 1 (`Views`):** `All Downloads`, `Downloading`, `Completed`, `Paused`, `Needs Attention` — active item uses `--vtx-brand-subtle` fill, `--vtx-text-primary` weight `600`, `2px` burnt-orange `border-inline-start` bar, and right-aligned `.vtx-tabular` count pill.
   - **Section 2 (`Categories`):** `Video`, `Audio`, `Archives`, `Programs`, `Documents`, `Images` (`1.5px` monochrome SVG icons).
   - **Section 3 (`Queues`):** Renders live `QueueDto[]` from `cmd_list_queues` (`Main Queue` with `IconQueue`, `Night Schedule` / user queues with `IconClock` and active/scheduled dot); clicking filters by `queueFilter`.
   - **Footer (`StorageGauge`):** Anchored at `margin-block-start: auto`; displays `<bdi dir="ltr">C:\</bdi> · 1.12 TiB free` + `4px`-tall rounded capacity bar (`usedRatio = clamp((total - free) / total, 0, 1)` rendered via `20` quantized CSS `data-fill-step` classes or `<progress class="vtx-storage-meter" value={used} max={total} />` — **zero inline `style={{...}}`!**).
3. **`VirtualizedDownloadsTable` & `DownloadGridRow` (`56px` row height, `role="grid"`):**
   - **5 Logical Grid Columns (`grid-template-columns: minmax(240px, 2.2fr) 88px minmax(160px, 1.6fr) 128px 132px`):**
     - **Col 1 (`File`):** Progressive-reveal selection checkbox (`opacity: 0` until row `:hover`, `:focus-visible`, or `selectedIds.size > 0`) + `36px` `FileTypeBadge` + 2-line stack: sanitized `file_name` (`13px` medium, `.vtx-ltr-isolate` ellipsis) and origin host / error code (`12px` `--vtx-text-secondary`).
     - **Col 2 (`Size`):** End-aligned `.vtx-tabular` `formatBytes(totalSize)`.
     - **Col 3 (`Progress`):** For non-completed rows: `4px`-tall rounded track (`--vtx-border-subtle`) with `<progress>` / quantized or ref-driven width (`#D95B26` active, `--vtx-status-warning` needs-attention, `--vtx-text-muted` paused) + right-aligned `.vtx-tabular` percentage (`74.2%` in `--vtx-status-active`).Note on strict CSP compliance: replace the existing `el.style.transform` / `el.style.inlineSize` ref mutations ONLY if audited clean, OR retain DOM `.style` property assignment in `ref` callbacks where `style-src 'self'` permits CSSOM or check WebView2 CSP: **CRITICAL LIVE FACT**: under `style-src 'self'` without `'unsafe-inline'`, Chromium/WebView2 blocks inline `style="..."` HTML attributes AND `el.style.cssText = ...`, whereas `VirtualizedDownloadsTable` currently uses `el.style.transform` / `el.style.inlineSize` in `ref` callbacks. Wait — in WebView2 strict `style-src 'self'`, JSX `style={{...}}` serializes/applies inline style attributes blocked by CSP audits; for `<progress value={pct} max={100} class="vtx-native-progress" />`, native HTML `<progress>` styled via `::-webkit-progress-bar` and `::-webkit-progress-value` renders `0..100%` smoothly with **ZERO inline styles and ZERO ref `.style` mutations**! Virtual row Y-offset continues using `@tanstack/react-virtual`'s battle-tested positioning tested in `virtualization.test.tsx`.
     - **Col 4 (`Speed / Status`):** End-aligned `.vtx-tabular` stack: `28.4 MiB/s` + `00:46 left` when downloading; `⚠ Needs Attention` + inline `[↻ Refresh Link]` micro-pill when `canRefreshLink`; `Paused` when paused; `✓ Completed` (`--vtx-status-success`) when completed.
     - **Col 5 (`Actions`):**
       - Active / Paused: `28px x 28px` `[Pause/Resume]` + `[Cancel/Remove ×]`.
       - Needs Attention: `[Refresh ↻]` + `[Remove ×]`.
       - Completed **Executable (`isExecutableFilename(item.file_name)` — `56` `TH-23` extensions):** **Sole prominent outlined pill `[Reveal in Folder]`** (`0` direct primary launch button on the row!).
       - Completed **Non-Executable:** `[Open]` + `[Reveal in Folder]` + `[Remove ×]`.
4. **`LiveInspectorDrawer` (`216px` block-size collapsible bottom split pane):**
   - **Header (`36px`):** `IconPulse` + `Live Inspector — <file_name>` + secondary actions (including secondary `[Open]` for completed executables gated by `ExecutableLaunchDialog`, `[Verify Checksum]` toggle) + `[×]` close button.
   - **Split Body (`grid-template-columns: 1fr 1.15fr`, `gap: 20px`):**
     - **Start Pane:** `Multi-Segment Map (N Streams)` label -> `<SegmentBarCanvas variant="lanes" bins={binsArray} activeWorkers={effectiveWorkers} />` -> bottom chip row: `[HTTP/2]` (or `HTTP/1.1`), `[Auto-Scale (12 conns)]`, `[SHA-256 Ready]` / `[BLAKE3 Verified]` (clicking opens collapsible `InspectorIntegrityPanel`).
     - **End Pane:** `Throughput · 28.4 MiB/s` label -> `<SpeedChartCanvas samples={ringBuffer} />` (4 subtle horizontal grid hairlines, burnt-orange gradient underfill, monotone cubic curve, glowing end-point dot).
5. **`StatusBar` (`28px` block-size, `--vtx-bg-rail`, `11px`):**
   - **Start cluster:** Status dot (`--vtx-status-success` when `connected_ipc_clients > 0`, neutral when idle) + `Brave Extension Connected` (derived from `active_extension_kind`, falling back to `Core Ready` when `0` clients connected) `|` `2 active · 5 total · 10.4 GiB` `|` `Speed Limit: Unlimited` `|` `v1.0.0`.
   - **End cluster:** `<kbd>Ctrl+N</kbd> New URL` · `<kbd>Ctrl+F</kbd> Search` · `<kbd>Ctrl+,</kbd> Settings` · `<kbd>Ctrl+Shift+D</kbd> Diagnostics`.

### 6.2 Sheet 3 (Plate 2) — `SmartConfirmModal` (`580px`) & `TH-23` Security Surfaces

1. **Media Capture Mode (`ConfirmMediaQualitySection.tsx` inside `580px` `SmartConfirmModal`):**
   - Triggered automatically when `mediaNotice !== null` or `manualMode` URL matches `YouTube` / `.m3u8` / `.mpd` (`ClipboardUrlMatch::MediaUrl` pattern).
   - **Header:** Burnt-orange rounded badge + `Smart Confirm Download` + `<code dir="ltr" class="vtx-host-pill">youtube.com</code>` + `[×]`.
   - **Media Summary Card:** Crisp CSP-safe 16:9 vector media slate (`style-src 'self'` & `img-src 'self' data:` forbid remote `https://i.ytimg.com` requests — **zero third-party tracking requests per `ADR-014`!**) with play glyph + `<span class="vtx-duration-pill vtx-tabular">18:42</span>`, title (`2`-line clamp), and stream metadata (`HLS / DASH · 16 Streams`).
   - **`VIDEO QUALITY` (`role="radiogroup"`):** Up to `4` ranked stream cards (`2160p 4K`, `1080p60 HD`, `720p`, `Audio Only`); selected card renders `border-inline-start: 3px solid var(--vtx-brand-accent)` and `--vtx-brand-subtle` background wash, with right-aligned `.vtx-tabular` `MP4 · 1.42 GiB`.
   - **Subtitles & Path Controls:** `Subtitles` `<select>` (`None`, `English (EN)`, `Arabic (AR)`, etc. from `MediaInspectResultDto.subtitles`) + `Save to` `ConfirmPathControls` + `[Cancel]` & burnt-orange `[Start Download]` (`cmd_start_media_download`).
2. **`TH-23` High-Risk Executable Shield Mode (`580px` `SmartConfirmModal`):**
   - Triggered whenever `effectiveSecurity.warnings` contains `"high_risk_executable"`, `"executable_masquerade"`, `"weaponized_script_or_shortcut"`, or `"bidi_filename_spoofing"`.
   - **Crimson `SecurityShieldBanner` (`role="alert"`):** `IconShieldAlert` + bold `--vtx-status-danger` heading `Executable File Detected (.msi)` + body `Mark-of-the-Web (MotW) will be applied. Reveal in Folder only — no automatic launch.`
   - **File Identity Card:** Uppercase extension badge `[MSI]`, editable stem-highlighted filename (`UX-M04`), `.vtx-tabular` size + `HTTPS Verified ✓` (when `display_url.startsWith("https://")` and `risk_level !== "danger"`).
   - **Mandatory Risk Acknowledgment Gate:** Checkbox card `I trust this source and acknowledge the executable risk` (`ackChecked` state, reset to `false` whenever `stagedId` or `url` changes) combined with `350ms` `useSynchronousGraceLock` (`TH-20`) and `Enter`-key lock.
   - **Footer:** `[Block Host]` on `inline-start`; `[Cancel]` + high-contrast neutral **`[Save Safely]`** (`--vtx-safe-neutral-bg`, disabled until `ackChecked && !graceLocked`) on `inline-end`.
3. **`ExecutableLaunchDialog` (`shared/security/ExecutableLaunchDialog.tsx`):**
   - `role="alertdialog"`, `aria-modal="true"`, focus-trapped with initial focus locked on `[Cancel]`, displays `.ext` badge, RTLO/double-extension warnings, and `dir="ltr"` origin provenance; promotes `[Reveal in Folder]` (`--vtx-cta-bg`) and demotes `[Launch Anyway]` (`vtx-btn-danger-ghost` -> `openDownloadedFile(id, true)`).

### 6.3 Sheet 4 (Plate 3) — `SettingsModal` (`640px`) & `DiagnosticsPanel` (`640px`)

1. **`SettingsModal` (`640px` max-inline-size, Horizontal Underline `tablist`):**
   - **4 WAI-ARIA Tabs (`role="tablist" aria-orientation="horizontal"` with `ArrowLeft`/`ArrowRight` RTL-aware roving focus):**
     - `General`: Theme (`System`, `Dark`, `Light` with live rollback-on-cancel preview), Language (`English (LTR)`, `العربية (RTL)`), `Default Download Folder` (`pickFolder` + `C:\ · 1.12 TiB free` sublabel), `Prevent Windows Sleep While Active` switch, `Keep Warm Instant WebView2 in Tray` switch, `Clipboard URL Monitor` switch.
     - `Performance & Limits`: `Global Speed Limit` (`Unlimited` pill + numeric `MiB/s` cap setter), `Max Concurrent Downloads` (`1..=16`), `Max Connections per Host` (`1..=32` + `BBRv3 Auto-Scale` switch), `High-BDP HTTP/2` switch, `Checkpoint Interval` (`5..=120s`), `Pause on Metered Network` switch, and read-only `Engine Write Budget: 32 MiB Aligned Slab Pool` indicator.
     - `Capture & Hosts`: `Auto-Capture Browser Integration` master switch, `Capture in Incognito` switch, `Minimum File Size (MiB)`, captured extensions, and interactive **Host Chip Editor** (`[localhost ×]` `[+ Add Host]`) backed by `normalizeAndValidateHost`.
     - `About` (`AboutSettingsTab.tsx`): Vortex `v1.0.0` mark, Rust `1.100.0` / Tauri 2 build info, Ed25519-pinned Media Toolchain status, and interactive `GPL-3.0-or-later` §5(d) license & zero-telemetry (`ADR-014`) notice.
   - **Footer:** `[Restore Defaults]` (resets `draft` to `DEFAULT_APP_CONFIG` preserving current `default_download_dir`) on `inline-start`; `[Cancel]` + burnt-orange `[Save Changes]` on `inline-end`.
2. **`DiagnosticsPanel` (`640px` max-inline-size):**
   - **Header:** Burnt-orange badge + `Diagnostics & System Health` + status badge (`● All Systems Normal` when `core_ok && db_ok && pipe_ok`, else amber warning) + `[×]`.
   - **`2x2` `HealthGrid`:**
     1. `Native IPC Bridge`: `● Connected` / `Registered` + `vortex-bridge.exe (701.50 KiB)` (live `bridge_binary_bytes`).
     2. `Host Network Pool`: `● Core & SQLite WAL Healthy` + `ALPN: h2, http/1.1` (reflecting `settings.enable_http2` & `db_ok`).
     3. `Engine Write Budget`: `● 32 MiB Slab Pool` + `4 KiB Aligned · Overlapped IOCP`.
     4. `Platform Security`: `● Owner-SID Pipe` + `No-UAC · 4/4 Browser Hosts` (or `[Repair Bridge]` inline trigger if any browser host is unregistered).
   - **`FlightRecorderViewer` (`LIVE FLIGHT RECORDER`):** Fixed dark `#161616` container (`max-block-size: 210px`), toolbar with level filter/search + `[Copy Redacted Logs]` + `30m Debug Mode` toggle, `2s` pause-on-hover/scroll polling (`cmd_get_recent_logs(100)`), rendering `[HH:MM:SS.mmm] LEVEL target: message` with `dir="ltr"` isolation.
   - **Privacy Notice & Footer:** Local/redacted attestation text; `[Repair Browser Bridge]` on `inline-start`, `[Cancel]` + burnt-orange `[Preview & Export Bundle (.zip)]` opening `BundlePreviewRegion` before folder selection.

### 6.4 Sheet 5 (Plate 4) — Micro-Flows & Complete Arabic RTL Mirror

1. **`ClipboardBanner`:** Compact elevated card above the download grid (`role="region"`), burnt-orange download badge, `Clipboard URL Detected` copper pill, `dir="ltr"` truncated `display_url` + kind/ext badge, burnt-orange `[Download]` + `[Dismiss]`.
2. **`LinkRefreshPanel`:** Framed inline card inside `LiveInspectorDrawer` (`⚠ Link Expired` amber header + filename, bordered status box `Waiting for fresh download link capture from browser...` with CSS 3-dot pulse animation disabled under `prefers-reduced-motion` + collapsible manual URL paste input, `[Cancel]` + outlined copper `[↻ Refresh Link]`).
3. **`DegradedModeBanner`:** Warm amber top banner (`rgba(245, 158, 11, 0.12)` background, `1px` amber border) when `degradedMode` or offline connectivity event fires, with `[Pause All]` and `[Retry]`.
4. **`PermanentDeleteDialog` (`Shift+Delete`):** `440px` `role="alertdialog"`, `IconTrash` + `Delete Download Permanently?`, bolded filename(s) + target directory (`dir="ltr"`), explicit disk-deletion confirmation copy, `[Cancel]` + crimson `[Permanently Delete]` (`--vtx-status-danger`).
5. **Arabic RTL Desktop Window Mirror (`lang="ar" dir="rtl"`):**
   - `100%` CSS Logical Properties (`inline-start`/`inline-end`, `margin-inline`, `padding-inline`, `border-inline-start`, `inset-inline`, `text-align: start`) mirror the entire shell automatically when `document.documentElement.dir = "rtl"`:
     - `WorkspaceSidebar` docks on the **Right (`inline-start`)** with `فورتكس`, `+ رابط جديد`, `كل التحميلات`, `جاري التحميل`, `المكتملة`, `موقوف مؤقتاً`, `تحتاج انتباهاً`, `الفئات`, `الطوابير`, and right-to-left storage meter (`القرص C:\ · 1.12 TiB حر`).
     - Grid columns flow **Right -> Left** (`الاسم` -> `الحجم` -> `التقدم` -> `السرعة` -> `الإجراءات`) and native `<progress>` / `SegmentBarCanvas` fill from **Right -> Left**.
     - Every technical token (`file_name`, `display_url`, `save_dir`, byte sizes, speeds, ETAs, `VTX-*` codes, SHA-256/BLAKE3 hashes, log lines, keyboard shortcuts, `v1.0.0`) carries `.vtx-ltr-isolate` (`direction: ltr; unicode-bidi: isolate;`) so bidirectional punctuation never scrambles.

### 6.5 Sheet 2 (Plate 1) — Dual-Browser MV3 Extension & `< 200 KiB` Byte-Budget Plan

1. **Surface Specifications (`extension/src/`):**
   - **`Popup` (`360px` inline-size, Dark & Light via `prefers-color-scheme`):**
     - Header: `28px` burnt-orange rounded-square download mark, `Vortex` (`14px` bold) + `● Connected` (`--vtx-status-success`) / `● Fallback Mode`, right gear button (`chrome.runtime.openOptionsPage()`) + `EN/AR` micro-pill.
     - `Auto-Capture` row: accessible switch (`role="switch"`) + `[Pause 15m]` pill (`snoozeUntilMs = Date.now() + 900_000` in `chrome.storage.session`, displaying countdown `Paused · 14m` when active).
     - `DETECTED ON THIS TAB (N)`: clean divider list; each item renders title, `<bdi dir="ltr">host · duration · kind</bdi>`, quality `<select>` (populated on inspect or pre-ranked options) + burnt-orange `[Download]` CTA (outlined secondary on audio-only tracks).
     - Footer: full-width `[Batch Grab Page Links (N)]` (queries `vortex.countPageLinks` lightweight count on popup open, dispatches `vortex.grabAllLinks` on trusted click) + bottom-end `v1.0.0` label (`chrome.runtime.getManifest().version`).
   - **Closed Shadow DOM `Video Pill` (`extension/src/lib/video-pill/`):**
     - Collapsed trigger: `#161616E0` translucent pill (`border: 1px solid rgba(255,255,255,0.16)`, `border-radius: 8px`), `#D95B26` download arrow + `Download Video`.
     - Expanded dropdown (`260px`–`300px`): dark `#1E1E1EF2` card, quality rows with `3px` `#D95B26` `border-inline-start` highlight on top/selected option (`2160p 4K · MP4 (418 MiB)`), `Subtitles: EN · AR` toggle footer, `100%` `createElement`/`textContent` (YouTube Trusted Types safe) and `event.isTrusted` guards (`TH-13`).
   - **`Extension Options` (`extension/src/entrypoints/options/`):**
     - Compact industrial card (`max-inline-size: 640px`): `Excluded Hosts` tag-chip container (`[localhost ×]` `[+ Add Host]` inline input), `Minimum Size to Capture` (`MiB` input), `Native Bridge` status row (`● Connected · Owner-SID Pipe`), `Bypass Shortcut` (`Alt + Click` / `Alt + Shift + V`), `[Save Changes]`, and collapsible Redacted Event Log (`last 500 events`).
2. **Concrete Firefox MV3 `< 200.00 KiB` (`204,800 B`) Byte-Budget Engineering Plan:**
   - **Live On-Disk `firefox-mv3` Forensic Baseline (`200,854 B` = `196.15 KiB`, leaving only `3,946 B` / `3.85 KiB` headroom):**
     - `background.js`: `78,446 B` · `content-scripts/content.js`: `58,132 B` · `chunks/permissions-*.js`: `17,507 B` · `chunks/popup-*.js`: `13,505 B` · `icon/*.png`: `15,083 B` · `assets/popup-*.css`: `5,477 B` · `chunks/options-*.js`: `3,350 B` · `popup.html`: `3,270 B` · `assets/options-*.css`: `2,552 B` · `options.html`: `2,423 B` · `manifest.json`: `1,109 B`.
   - **Root Cause of `background.js` Bloat & 4 Surgical Byte-Saving Optimizations (`UI-08`):**

| Optimization Step | Exact Mechanism (`extension/`) | Verified Byte Delta |
|---|---|---:|
| **1. Extract `lib/i18n-menus.ts`** | `background.ts -> context-menus.ts` currently imports `CONTEXT_MENU_LABELS` from `lib/i18n.ts`. Because `i18n.ts` eagerly instantiates `new Intl.PluralRules("ar")`, `Object.freeze(ERROR_CODE_TRANSLATIONS)`, `EN_MESSAGES`, and `AR_MESSAGES` at top level, Rollup bundles **all ~12 KiB of Popup/Options/Pill EN+AR UI strings** into `background.js`! Splitting `lib/i18n-menus.ts` (`6` menu strings + `normalizeLocale`, `~420 B`) lets `background.js` drop `lib/i18n.ts` completely. | **`-11,900 B` (`-11.62 KiB`)** |
| **2. Shared `styles/ext-tokens.css` + Vite `cssMinify: true`** | Consolidate duplicated reset, Charcoal/Off-White variables, button/input/badge primitives, and `:focus-visible` rules across `popup/style.css` (`5,477 B`) and `options/style.css` (`2,552 B`) into one minified shared asset. | **`-2,450 B` (`-2.39 KiB`)** |
| **3. Content-Script Error Table Trim (`wxt.config.ts`)** | `content.js` (`58,132 B`) only surfaces `VTX-SEC-002` (DRM), `VTX-IPC-001` (disconnected), and generic fallback in `formatFriendlyPillError`, yet bundles all `29` bilingual `ERROR_CODE_TRANSLATIONS`. Scope full 29-code table to Popup/Options chunk while keeping pill-relevant codes in `content.js`. | **`-1,850 B` (`-1.81 KiB`)** |
| **4. Lossless `icon/*.png` Zopfli/Oxipng Re-compression** | Re-pack `extension/public/icon/{16,32,48,128}.png` (`15,083 B`) with indexed/lossless PNG DEFLATE compression during `REL-01` brand icon refresh. | **`-2,200 B` (`-2.15 KiB`)** |
| **5. New `v1.0.0` UI Additions** | Light/Dark theme tokens, `[Pause 15m]` session snooze, page link count preview, Options `host-chips.ts`, and Video Pill copper dropdown refinements. | **`+4,900 B` (`+4.79 KiB`)** |
| **Projected Net `firefox-mv3` Total** | `200,854 B - 18,400 B + 4,900 B` = **`~187,354 B` (`~182.96 KiB / 200.00 KiB`)** | **`-13,500 B` (`~17.04 KiB` headroom ✅)** |
| **Projected Net `chrome-mv3` Total** | `198,932 B - 18,400 B + 4,900 B` = **`~185,432 B` (`~181.09 KiB / 200.00 KiB`)** | **`-13,500 B` (`~18.91 KiB` headroom ✅)** |

---

## 7. Unified `v1.0.0` Release Versioning Architecture

### 7.1 Complete Forensic Audit of Every `0.1.1` (and `0.1.0`) Footprint in the Repository

A full-repo `git grep -n "0\.1\.1"` (plus `git grep` for `"0\.1\.0"`) across all tracked files yields **4 distinct categories** that MUST be handled according to strict rules:

| Category | Audited Files (`Exact Count & Locations`) | `v1.0.0` Action in `REL-01` |
|---|---|---|
| **A. Canonical Package & Build Manifests (`8` files + `Cargo.lock`)** | 1. `Cargo.toml` (line `30` `[workspace.package] version` + lines `59–71` `13` internal `vortex-*` crate dependency versions)<br>2. `Cargo.lock` (`17` workspace member package entries)<br>3. `package.json` (line `3`)<br>4. `apps/desktop/src-tauri/tauri.conf.json` (line `4`)<br>5. `apps/desktop/ui/package.json` (line `3`)<br>6. `packages/design-tokens/package.json` (line `3`)<br>7. `packages/protocol/package.json` (line `3`)<br>8. `extension/package.json` (line `3`) & `extension/wxt.config.ts` (line `196`) | **Automated via `scripts/bump-version.ps1 -Version 1.0.0`**. Furthermore, `extension/wxt.config.ts` is refactored to read `JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version` so `wxt.config.ts` can never drift from `extension/package.json` again. (`installer/windows/main.wxs:18` already consumes `Version="{{version}}"` from `tauri.conf.json`.) |
| **B. Live Runtime Handshake & Probe Call Sites (`2` files)** | 1. `extension/src/lib/live-handoff/bridge.ts:121` (`clientVersion: "0.1.1"`)<br>2. `apps/desktop/src-tauri/src/bootstrap/mod.rs:400` (`client_version: "0.1.0".to_owned()`) | **Eliminate hardcoding permanently:**<br>1. `bridge.ts`: resolve `chrome.runtime?.getManifest?.()?.version ?? "1.0.0"`.<br>2. `bootstrap/mod.rs`: use `env!("CARGO_PKG_VERSION").to_owned()` (matching `crates/vortex-ipc/src/server/handshake.rs:208` and `apps/desktop/src-tauri/src/single_instance.rs:47`). |
| **C. Active Governance & Living Architecture Docs (`8` files)** | 1. `.github/ISSUE_TEMPLATE/bug_report.yml:35` (`placeholder: "1.0.0"`)<br>2. `CHANGELOG.md` (add `## [1.0.0] - 2027-01-XX`, update `[Unreleased]` & `[1.0.0]` compare links; **keep** historical `## [0.1.1] - 2026-12-06` section intact!)<br>3. `README.md:47,152,153` (update active release badge & NSIS/MSI output filenames `_1.0.0_`; **keep** line `192,200` historical `Phase 1.8 (v0.1.1)` notes!)<br>4. `SECURITY.md:5,10,12` (update active supported version table to `1.0.x` / `v1.0.0`)<br>5. `docs/HANDOFF.md:4`<br>6. `docs/Design-System.md:5`<br>7. `docs/Creative-UI-And-Brand-Overhaul-Spec.md:43,44`<br>8. `docs/Vortex-Architecture-Design.md:5,1973,2046` | Update active version headers, installer filenames, and supported-version tables to `v1.0.0` in `REL-01` while preserving historical `Phase 1.8 (v0.1.1)` milestone attribution (`Steady-Line-Rate-And-Zero-Stall-Spec.md`, `ADR-022`, `Tasks.md` Phase 1.8). Frozen `docs/audit/**` and `docs/remediation/**` remain untouched. |
| **D. Historical Golden Wire Fixtures & Backward-Compat Tests (`17` files — Untouched by Design)** | `crates/vortex-ipc/tests/golden/v1_hello.{json,bin}`, `v1_hello_ack.{json,bin}`, `crates/vortex-ipc/tests/{golden_wire,common/mod,ipc_validation_and_secret_hygiene,link_refresh_ipc,media_ipc_roundtrip,pipe_sqos_and_sid_security}.rs`, `crates/vortex-ipc/src/json_bridge/{encode,mod}.rs` (`#[cfg(test)]`), `apps/bridge/src/main.rs` (`#[cfg(test)]`), `tools/bench/tests/mvp_budgets.rs:948`, `packages/protocol/src/protocol.test.ts:424`, `extension/tests/*.test.ts` | **Keep `"0.1.1"` in v1 golden wire fixtures** as permanent proof that a `v1.0.0` Core (`PROTOCOL_VERSION = 1`) interoperates seamlessly with `v0.1.1` wire frames (`N` <-> `N-1` compatibility), and add dedicated `v1.0.0` runtime handshake unit assertions in `REL-01`. |

> [!IMPORTANT]
> **Decoupled Wire & Storage Version Constants (Strictly Untouched by Release Bumps):**
> - Named Pipe / Native Messaging wire envelope: `PROTOCOL_VERSION = 1` (`proto/vortex_ipc.proto`, `crates/vortex-ipc/src/framing.rs`, `packages/protocol/src/taxonomy.ts`)
> - `config.toml` schema: `CURRENT_CONFIG_SCHEMA_VERSION = 1` (`crates/vortex-application/src/config.rs`)
> - SQLite `PRAGMA user_version`: `CURRENT_DB_SCHEMA_VERSION = 3` (`crates/vortex-storage/src/db_migrations.rs`)
> - DPAPI secret envelope header: `0x02` (`crates/vortex-storage/src/secrets_codec.rs`) & `.vortex.meta` sidecar `version: 1`

### 7.2 `scripts/bump-version.ps1` & Automated CI Parity Gates (`REL-01`)

- **CLI Contract (Pure 7-bit ASCII, Windows PowerShell 5.1 & `pwsh` 7+ compatible, UTF-8 no-BOM LF I/O):**
  - **Write Mode:** `powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Version 1.0.0`
    1. Validates `-Version` against strict SemVer `^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$`.
    2. Updates `[workspace.package] version` and all `13` internal `vortex-* = { version = "...", path = ... }` entries in `Cargo.toml` (never touching external crate versions or `rust-version`).
    3. Updates top-level `"version"` in `package.json`, `apps/desktop/src-tauri/tauri.conf.json`, `apps/desktop/ui/package.json`, `packages/design-tokens/package.json`, `packages/protocol/package.json`, and `extension/package.json`, plus `.github/ISSUE_TEMPLATE/bug_report.yml` placeholder.
    4. Runs `cargo check --workspace --locked` (or `cargo update --workspace --offline`) so `Cargo.lock` updates cleanly for workspace members only.
  - **Read-Only CI Gate Mode:** `powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Check`
    - Asserts all `8` canonical manifests, `Cargo.lock` workspace member entries, `extension/.output/{chrome-mv3,firefox-mv3}/manifest.json` (when present), and `docs/HANDOFF.md` active version header carry the **exact same SemVer string**; exits `1` on any mismatch.
- **Installer & Docs Gate Wiring:**
  - `scripts/verify-installers.ps1`: Query `SELECT Value FROM Property WHERE Property = 'ProductVersion'` on the built read-only MSI COM database and assert exact match against `$TauriConf.version`, plus assert NSIS setup filename contains `_$($TauriConf.version)_`.
  - `scripts/check-docs-truth.ps1`: Add `CHECK 5` parity assertion invoking `bump-version.ps1 -Check` logic so manifest version drift fails CI immediately.

---

## 8. Shift-by-Shift Execution Blueprint (`UI-01`..`UI-08` + `REL-01` + Master Exit Gate)

Every shift below is self-contained, leaves the workspace `100%` compilable and test-green at close, respects the `<= 650` Prod LOC hard cap (`design target <= 400` Prod LOC), and uses strictly Windows PowerShell 5.1 commands.

### Shift `UI-01` — Mathematical Charcoal/Burnt-Orange Design Tokens & CSS `@layer` Foundation
- **Dependencies:** Phase 1.9 Wave 5 Exit Gate (Complete ✅)
- **Owned Files:**
  - Modify: `packages/design-tokens/tokens.css`, `packages/design-tokens/src/index.ts`, `packages/design-tokens/src/contrast.ts`, `packages/design-tokens/src/contrast.test.ts`
  - Modify: `apps/desktop/ui/src/styles/{index.css,base.css,layout.css,controls.css,badges.css,overlays.css}`
- **Detailed Acceptance Criteria:**
  1. Replace legacy indigo/cyan tokens in `tokens.css` and `src/index.ts` with the Section 3.2 Warm-Charcoal Dark (`#161616` / `#1A1A1A` / `#1E1E1E` / `#262626` / `#2E2E2E`) and Crisp Off-White Light (`#F8F8F7` / `#F1F1EF` / `#FFFFFF` / `#F4F4F2` / `#E4E4E2`) palettes, `--vtx-brand-accent: #D95B26` (non-text `>= 3.54:1`), `--vtx-cta-bg: #BF4819` / `--vtx-cta-fg: #FFFFFF` (`5.05:1`), and Dark `--vtx-brand-primary: #F07844` (`5.39:1` on `#262626`, `6.44:1` with `#161616`).
  2. Keep `brandCyan` as a transitional alias to `brandCopper` in `ThemePalette` (`--vtx-brand-cyan: var(--vtx-brand-copper)`) so downstream components compile cleanly before `UI-02`.
  3. Expand `contrast.test.ts` to `>= 34` verified pairs (covering `ctaFg/ctaBg >= 4.5`, `brandAccent` non-text `>= 3.0`, all Dark/Light surfaces, `oklch(...)` overrides, and `statusOnDanger/statusDanger >= 6.5` in Dark).
  4. Introduce `@layer tokens, reset, base, layout, controls, components, utilities, overrides;` across `apps/desktop/ui/src/styles/*.css` with `100%` CSS Logical Properties and `:focus-visible` `2px` `--vtx-focus-ring` outlines.
- **Invariants & Budgets:** `DOWNLOAD_ROW_HEIGHT_PX === 56`; `0` physical `left`/`right` CSS violations; every `.css`/`.ts` file `<= 400` Prod LOC.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --filter @vortex/design-tokens typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --filter @vortex/design-tokens test; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-02` — Bespoke `1.5px` Inline SVG Icons (Drop `lucide-react`), Copper Brand Mark & Canvas 2D Engine
- **Dependencies:** `UI-01`
- **Owned Files:**
  - Create: `apps/desktop/ui/src/shared/ui/{icons.tsx,ringBuffer.ts,monotoneCubic.ts}`
  - Modify: `apps/desktop/ui/package.json`, `pnpm-lock.yaml`, `assets/vortex-logo.svg`, `apps/desktop/ui/src/shared/ui/{VortexLogo.tsx,FileTypeBadge.tsx,SegmentBarCanvas.tsx,SpeedChartCanvas.tsx,SpeedSparkline.tsx,shared-ui.css,sharedUi.test.tsx}` + mechanical icon import replacement across `apps/desktop/ui/src/{features,shared}/**/*.tsx`
  - Modify: `packages/design-tokens/src/index.ts` (remove transitional `brandCyan` alias once replaced)
- **Detailed Acceptance Criteria:**
  1. Author `shared/ui/icons.tsx` (`28` crisp `1.5px`-stroke inline SVG primitives `< 2.0 KiB` gzipped with `.vtx-icon-rtl-flip` directional mirroring per Section 4.4), swap all `lucide-react` imports across `apps/desktop/ui/src/**`, and remove `"lucide-react"` from `apps/desktop/ui/package.json`.
  2. Update `assets/vortex-logo.svg` and `VortexLogo.tsx` 1:1 to warm charcoal + burnt-orange `#D95B26` / `#F07844` stops while preserving `role="img"`, `<title>`, `stop-opacity="0.48" | "0.18" | "0.32"`, and `stroke-width="12"` invariants asserted by `apps/desktop/src-tauri/tests/installer_and_brand_audit.rs`!
  3. Implement `Float32RingBuffer` (`O(1)` zero-allocation) and Fritsch–Carlson `monotoneCubic.ts` (`>= 0` clamped, peak-hold hysteresis) with deterministic unit tests in `sharedUi.test.tsx`.
  4. Upgrade `SegmentBarCanvas.tsx` (adding `variant="single" | "lanes"` horizontal multi-stream lane renderer with glowing stream-head dots and RTL horizontal mirror), `SpeedChartCanvas.tsx` (4-row grid, copper gradient underfill, monotone cubic curve, glowing live dot), and `SpeedSparkline.tsx` (`#D95B26` stroke + copper underfill).
- **Invariants & Budgets:** Desktop UI gzipped JS+CSS drops by `~5–7 KiB` (`<= 172 KiB / 200 KiB`); `installer_and_brand_audit.rs` 100% green; `0` inline `style={{...}}`.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm install --frozen-lockfile=false; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run -p vortex-desktop --test installer_and_brand_audit --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-03` — Backend Read-Only `RuntimeOverviewDto` & Desktop Media Specta Contracts
- **Dependencies:** `UI-01`
- **Owned Files:**
  - Create: `apps/desktop/src-tauri/src/commands/media.rs`
  - Modify: `crates/vortex-application/src/{dto/system.rs,ports/platform.rs,use_cases/queries.rs}`, `crates/vortex-platform/src/{windows_os.rs,win32/path.rs}`, `crates/vortex-ipc/src/server/{mod.rs,handshake.rs}`, `apps/desktop/src-tauri/src/commands/{mod.rs,system.rs}`, `apps/desktop/src-tauri/tests/capabilities_and_csp_audit.rs`, `apps/desktop/ui/src/bindings/{generated.ts,client.ts,devMock.ts,devMockFixtures.ts,contracts.test.ts}`
- **Detailed Acceptance Criteria:**
  1. Implement `PlatformIntegration::volume_space_stats(&Path) -> Option<(u64, u64)>` (`(free_bytes, total_bytes)` via existing Win32 `GetDiskFreeSpaceExW` in `vortex-platform`, cached `5s` per normalized volume root) and atomic IPC client connection counter + last `client_kind` snapshot in `vortex-ipc::IpcServerState`.
  2. Expose `cmd_get_runtime_overview`, `cmd_inspect_media_url`, and `cmd_start_media_download` (`46 -> 49` total commands), each guarded on line 1 by `authorize_window(&window, WindowRole::MainOrConfirm, tid)?`, and update `capabilities_and_csp_audit.rs` (`49` commands == `49` `authorize_window` guards).
  3. Regenerate `apps/desktop/ui/src/bindings/generated.ts` via `VORTEX_UPDATE_BINDINGS=1 cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked`, wire `vortexApi.{getRuntimeOverview,inspectMediaUrl,startMediaDownload}` in `client.ts` + `devMock.ts` (fixing `dewnload.blender.org` / typo-free realistic v1.0 fixtures in `devMockFixtures.ts`), and add `AssertExact` parity tests in `contracts.test.ts`.
- **Invariants & Budgets:** `size_of::<Download>() == 312`; `size_of::<AppEvent>() == 48`; `vortex-bridge` untouched (`< 760 KB`); `#![forbid(unsafe_code)]` preserved in `vortex-application`, `vortex-ipc`, `vortex-desktop`.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  $env:VORTEX_UPDATE_BINDINGS = '1'; cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; $rc = $LASTEXITCODE; Remove-Item Env:VORTEX_UPDATE_BINDINGS -ErrorAction SilentlyContinue; if ($rc -ne 0) { exit 1 }
  cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run -p vortex-application -p vortex-platform -p vortex-ipc -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-04` — Desktop Main Workspace Overhaul (Sheet 1: TopBar, Queues & Storage Rail, `56px` Grid + Batch Bar, Multi-Lane Inspector & Status Bar)
- **Dependencies:** `UI-02`, `UI-03`
- **Owned Files:**
  - Create: `apps/desktop/ui/src/features/downloads/BatchSelectionBar.tsx`
  - Modify: `apps/desktop/ui/src/{App.tsx,useAppWorkspaceState.ts}`, `apps/desktop/ui/src/features/downloads/{WorkspaceChrome.tsx,TopBarTelemetryPill.tsx,VirtualizedDownloadsTable.tsx,DownloadGridRow.tsx,store.ts,telemetrySelectors.ts,downloads.css,index.ts}`, `apps/desktop/ui/src/features/progress/{LiveInspectorDrawer.tsx,InspectorMetricsGrid.tsx,InspectorIntegrityPanel.tsx,progress.css,index.ts}`, `apps/desktop/ui/src/{virtualization,telemetryIsolation,inspector}.test.tsx`
- **Detailed Acceptance Criteria:**
  1. Refactor `store.ts` to use `Float32RingBuffer` (`60` samples per active download, `30` global) and track `globalActiveStreams` (`sum(snap.active_workers)`); apply `useDeferredValue(searchInput)` and `startTransition` filter switches in `useAppWorkspaceState.ts`.
  2. Overhaul `WorkspaceHeader` (`TopBarBrandTelemetry` `speed · N streams` + `SpeedSparkline`, search input with `<kbd>Ctrl+F</kbd>`, burnt-orange `+ New URL`, icon cluster) and `WorkspaceSidebar` (`Views`, `Categories`, live `Queues` rail from `cmd_list_queues`, and capacity-bar `StorageGauge` using native `<progress>` + `RuntimeOverviewDto`).
  3. Overhaul `DownloadGridRow` (`56px`, progressive-reveal multi-select checkbox, native `<progress>` bar, inline `[↻ Refresh Link]` pill on `Needs Attention`, and strict `TH-23` sole prominent `[Reveal in Folder]` pill on completed executables) + `BatchSelectionBar` when `selectedIds.size >= 2`.
  4. Overhaul `LiveInspectorDrawer` into the Sheet 1 horizontal split pane: left Multi-Lane `SegmentBarCanvas` (`variant="lanes"`) + truthful `[HTTP/2]`, `[Auto-Scale (N conns)]`, `[SHA-256 Ready]` / `[BLAKE3 Verified]` chips toggling `InspectorIntegrityPanel`; right `SpeedChartCanvas` monotone-cubic throughput chart; and overhaul `StatusBar` (`● <Browser> Extension Connected`, active/total summary, speed cap, `v1.0.0`, shortcuts).
- **Invariants & Budgets:** `0` `<App />` or idle-row re-renders at `10 Hz` (`telemetryIsolation.test.tsx`); `60 FPS` at `10,000` rows (`virtualization.test.tsx`); `0` `nested-interactive` ARIA grid violations; Desktop UI `< 175 KiB` gzipped.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-05` — `SmartConfirmModal` (`580px` Media Quality Picker + `TH-23` Executable Security Shield) & `ExecutableLaunchDialog` (Sheet 3 / Plate 2)
- **Dependencies:** `UI-03`, `UI-04`
- **Owned Files:**
  - Create: `apps/desktop/ui/src/features/capture/ConfirmMediaQualitySection.tsx`
  - Modify: `apps/desktop/ui/src/AppStandaloneConfirm.tsx`, `apps/desktop/ui/src/features/capture/{SmartConfirmModal.tsx,ConfirmModalSections.tsx,ConfirmPathControls.tsx,SecurityShieldBanner.tsx,useConfirmState.ts,capture.css,index.ts}`, `apps/desktop/ui/src/shared/security/ExecutableLaunchDialog.tsx`, `apps/desktop/ui/src/features/capture/__tests__/SmartConfirmModal.security.test.tsx`, `apps/desktop/ui/src/shared/security/executable-policy.test.tsx`
- **Detailed Acceptance Criteria:**
  1. Implement `ConfirmMediaQualitySection.tsx` inside `580px` `SmartConfirmModal` (`cmd_inspect_media_url` + `cmd_start_media_download`): host pill (`youtube.com`), CSP-safe 16:9 vector media summary card with duration badge (`0` remote thumbnail requests per `ADR-014`), `role="radiogroup"` quality cards with `3px` burnt-orange `border-inline-start` selection indicator, and `Subtitles` `<select>`.
  2. Overhaul `TH-23` High-Risk Executable Shield mode in `SmartConfirmModal`: crimson `SecurityShieldBanner` (`Executable File Detected (.ext)` + MotW / Reveal-in-Folder-only notice), file identity card (`[EXT]` badge + `UX-M04` stem highlight + `HTTPS Verified ✓`), mandatory `I trust this source and acknowledge the executable risk` checkbox gate + `350ms` `useSynchronousGraceLock` (`TH-20`) + `Enter` lock, `[Block Host]`, `[Cancel]`, and high-contrast neutral `[Save Safely]`.
  3. Restyle `ExecutableLaunchDialog` (`role="alertdialog"`, auto-focused `[Cancel]`, primary `[Reveal in Folder]`, ghost-danger `[Launch Anyway]` passing `confirm_high_risk: true`) and verify standalone `?mode=confirm` tray popup (`580x520`) layout parity.
- **Invariants & Budgets:** `TH-20` `350ms` grace lock & `Enter` lock 100% enforced in `SmartConfirmModal.security.test.tsx`; `56/56` extensions enforced in `executable-policy.test.tsx`; all files `<= 400` Prod LOC.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-06` — `SettingsModal` (`640px` Horizontal Tabs + `About`/GPLv3) & `DiagnosticsPanel` (`640px` `2x2` Health Grid + Live Flight Recorder) (Sheet 4 / Plate 3)
- **Dependencies:** `UI-04`
- **Owned Files:**
  - Create: `apps/desktop/ui/src/features/settings/AboutSettingsTab.tsx`, `apps/desktop/ui/src/features/diagnostics/FlightRecorderViewer.tsx`
  - Modify: `apps/desktop/ui/src/features/settings/{SettingsModal.tsx,GeneralSettingsTab.tsx,PerformanceSettingsTab.tsx,CaptureSettingsTab.tsx,settings.css,index.ts}`, `apps/desktop/ui/src/features/diagnostics/{DiagnosticsPanel.tsx,HealthGrid.tsx,BundlePreviewRegion.tsx,diagnostics.css,index.ts}`, `apps/desktop/ui/src/settingsAndDiagnostics.test.tsx`
- **Detailed Acceptance Criteria:**
  1. Redesign `SettingsModal` (`640px`) with horizontal underline WAI-ARIA `tablist` (`General`, `Performance & Limits`, `Capture & Hosts`, `About`), burnt-orange `role="switch"` toggles, folder free-space sublabel, interactive `Excluded Hosts` tag chips in `CaptureSettingsTab`, `AboutSettingsTab` (`v1.0.0`, GPLv3 §5(d) notice, Ed25519 media toolchain status), `[Restore Defaults]`, rollback-on-cancel theme/language preview, and burnt-orange `[Save Changes]`.
  2. Redesign `DiagnosticsPanel` (`640px`) with header `● All Systems Normal` pill, `2x2` `HealthGrid` (`Native IPC Bridge` with live `vortex-bridge.exe` KiB, `Host Network Pool`, `Engine Write Budget: 32 MiB Slab Pool`, `Platform Security: Owner-SID Pipe`), dark `#161616` `FlightRecorderViewer` (search/level filter, `[Copy Redacted Logs]`, pause-on-hover/scroll `2s` polling, `dir="ltr"` monospace rows), privacy notice, and token-verified `BundlePreviewRegion` `.zip` export.
- **Invariants & Budgets:** `AppConfig` `21`-field schema v1 strictly preserved; `0` nested `role="dialog"` violations; `settingsAndDiagnostics.test.tsx` + `axe-core` `0` violations.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-07` — Contextual Micro-Flows & Complete Arabic RTL Bidirectional Mirror (Sheet 5 / Plate 4)
- **Dependencies:** `UI-05`, `UI-06`
- **Owned Files:**
  - Modify: `apps/desktop/ui/src/features/capture/ClipboardBanner.tsx`, `apps/desktop/ui/src/features/progress/LinkRefreshPanel.tsx`, `apps/desktop/ui/src/shared/ui/VtxErrorCard.tsx`, `apps/desktop/ui/src/features/downloads/WorkspaceDialogs.tsx`, `apps/desktop/ui/src/shared/i18n/locales/{en.ts,ar.ts}`, `apps/desktop/ui/src/{a11y,clipboardBanner,errorCard}.test.tsx`, `apps/desktop/ui/src/shared/i18n/i18n.test.ts`
- **Detailed Acceptance Criteria:**
  1. Polish `ClipboardBanner` (copper `Clipboard URL Detected` pill, `dir="ltr"` redacted URL, `[Download]` + `[Dismiss]`), `LinkRefreshPanel` (amber expired header, pulsing 3-dot browser wait box + manual URL fallback, `[Cancel]` + `[↻ Refresh Link]`), `DegradedModeBanner` (warm amber offline/resync bar with `[Pause All]` + `[Retry]`), and `PermanentDeleteDialog` (`Shift+Delete` `role="alertdialog"`, crimson `[Permanently Delete]`).
  2. Synchronize 100% of new `v1.0.0` UI keys across `en.ts` (default LTR) and `ar.ts` (idiomatic Arabic RTL with 6-form ICU plurals), verifying 1:1 key parity in `i18n.test.ts`.
  3. Execute comprehensive mounted `axe-core` WCAG 2.2 AA & RTL mirror audits in `a11y.test.tsx` across both `dark` and `light` themes and both `en` (`dir="ltr"`) and `ar` (`dir="rtl"`) locales, verifying `.vtx-ltr-isolate` on every filename, URL, path, speed, size, hash, and version readout.
- **Invariants & Budgets:** `0` `axe-core` violations across `(dark, light) x (en, ar)`; `100%` CSS Logical Properties; Desktop UI gzipped JS+CSS `<= 176 KiB` (`< 200 KiB`).
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `UI-08` — Dual-Browser MV3 Extension Overhaul & `< 200 KiB` Firefox/Chromium Optimization (Sheet 2 / Plate 1)
- **Dependencies:** `UI-01`
- **Owned Files:**
  - Create: `extension/src/lib/i18n-menus.ts`, `extension/src/styles/ext-tokens.css`, `extension/src/entrypoints/options/host-chips.ts`
  - Modify: `extension/wxt.config.ts`, `extension/src/lib/{i18n.ts,context-menus.ts,capture-engine.ts,background-router/ui-routes.ts}`, `extension/src/entrypoints/popup/{index.html,main.ts,controls.ts,media-list.ts,style.css}`, `extension/src/entrypoints/options/{index.html,main.ts,style.css}`, `extension/src/lib/video-pill/{pill-styles.ts,pill-icons.ts,pill-ui/dom-builder.ts,pill-ui/index.ts,pill-controller/index.ts}`, `extension/tests/{extension,firefox_mv3,media_and_i18n,video_pill,r5_t11_entrypoints_and_guards}.test.ts`
- **Detailed Acceptance Criteria:**
  1. Execute the Section 6.5 byte-saving architecture first: split `lib/i18n-menus.ts` from `lib/i18n.ts` (eliminating `~11.6 KiB` of dead UI dictionary strings from `background.js`), create shared minified `styles/ext-tokens.css`, and trim unused error strings from `content.js` in `wxt.config.ts`.
  2. Overhaul `Popup` (`360px`, automatic Light & Dark via `prefers-color-scheme` + Charcoal/Burnt-Orange tokens): brand header + `Connected` dot + Settings gear, `Auto-Capture` switch + `[Pause 15m]` session snooze (`chrome.storage.session`), `DETECTED ON THIS TAB (N)` quality `<select>` + burnt-orange `[Download]` CTA, `[Batch Grab Page Links (N)]`, and dynamic `manifest.version` footer.
  3. Overhaul Closed Shadow DOM `Video Pill` (`pill-styles.ts`, `pill-icons.ts`, `dom-builder.ts`) to Charcoal/Copper (`[↓ Download Video]`, `3px` `#D95B26` `border-inline-start` active quality row, `Subtitles: EN · AR` switch) while preserving `host.attachShadow({ mode: "closed" })`, `event.isTrusted`, zero `innerHTML`, and `100%` CSS Logical Properties (`scripts/check-css-logical.mjs`).
  4. Overhaul `Options` with `host-chips.ts` tag-chip `Excluded Hosts` editor, `Minimum Size`, `● Connected · Owner-SID Pipe` status row, shortcut kbd badge, and collapsible redacted event log.
- **Invariants & Budgets:** `firefox-mv3` uncompressed **`<= 188.00 KiB` (`< 200.00 KiB`, `>= 12 KiB` headroom!)**; `chrome-mv3` uncompressed **`<= 186.00 KiB` (`< 200.00 KiB`)**; `0` non-const TS `as` casts in `extension/src/`.
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  pnpm --dir extension typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  $ffBytes = (Get-ChildItem extension/.output/firefox-mv3 -Recurse -File | Measure-Object -Property Length -Sum).Sum
  $crBytes = (Get-ChildItem extension/.output/chrome-mv3 -Recurse -File | Measure-Object -Property Length -Sum).Sum
  Write-Output "chrome-mv3=$crBytes B | firefox-mv3=$ffBytes B (ceiling=204800 B)"
  if ($ffBytes -ge 204800 -or $crBytes -ge 204800) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Shift `REL-01` — Unified `v1.0.0` Release Versioning (`scripts/bump-version.ps1`), Copper Multi-Layer Icons & Docs Truth Sync
- **Dependencies:** `UI-07`, `UI-08`
- **Owned Files:**
  - Create: `scripts/bump-version.ps1`
  - Modify: `Cargo.toml`, `Cargo.lock`, `package.json`, `apps/desktop/src-tauri/{tauri.conf.json,icons/*,src/bootstrap/mod.rs,tests/installer_and_brand_audit.rs}`, `apps/desktop/ui/package.json`, `packages/design-tokens/package.json`, `packages/protocol/package.json`, `extension/{package.json,wxt.config.ts,public/icon/*,src/lib/live-handoff/bridge.ts}`, `scripts/{verify-installers.ps1,check-docs-truth.ps1}`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `CHANGELOG.md`, `README.md`, `SECURITY.md`, `docs/{HANDOFF.md,Design-System.md,Creative-UI-And-Brand-Overhaul-Spec.md,Vortex-Architecture-Design.md,Tasks.md}`
- **Detailed Acceptance Criteria:**
  1. Author `scripts/bump-version.ps1` (`-Version X.Y.Z` + `-Check` mode, pure 7-bit ASCII PowerShell 5.1, UTF-8 no-BOM LF output), wire `extension/wxt.config.ts` to `extension/package.json`, wire `extension/src/lib/live-handoff/bridge.ts` to `chrome.runtime.getManifest().version`, wire `apps/desktop/src-tauri/src/bootstrap/mod.rs` to `env!("CARGO_PKG_VERSION")`, and execute `scripts/bump-version.ps1 -Version 1.0.0`.
  2. Refresh `apps/desktop/src-tauri/icons/{32x32.png,128x128.png,128x128@2x.png,icon.png,icon.ico}` (`icon.ico <= 45 KiB`) and `extension/public/icon/{16,32,48,128}.png` to match the Charcoal/Burnt-Orange `assets/vortex-logo.svg` brand mark (zero orphan `scripts/generate-*.mjs` left behind per `C5-011`!).
  3. Add read-only MSI `ProductVersion == tauri.conf.json.version` + NSIS filename version parity checks to `scripts/verify-installers.ps1`, and add `8`-manifest `1.0.0` parity checks to `scripts/check-docs-truth.ps1`.
  4. Synchronize `CHANGELOG.md` (`## [1.0.0]`), `README.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `docs/HANDOFF.md`, `docs/Design-System.md`, `docs/Creative-UI-And-Brand-Overhaul-Spec.md`, and `docs/Vortex-Architecture-Design.md` while keeping `PROTOCOL_VERSION = 1`, `CURRENT_CONFIG_SCHEMA_VERSION = 1`, `CURRENT_DB_SCHEMA_VERSION = 3`, and v1 Golden Wire `.bin` fixtures untouched.
- **Invariants & Budgets:** `bump-version.ps1 -Check` exits `0`; `icon.ico <= 46,080 B`; `check-docs-truth.ps1` exits `0` (`0` phantom symbols, `0` broken links, `100%` LF, `0` `Tasks.md` discrepancy).
- **Verify (Windows PowerShell 5.1):**
  ```powershell
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Check; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run -p vortex-ipc -p vortex-bridge -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### `V1 UI & Release Master Exit Gate` — Full End-to-End Multi-Layer Verification
- **Dependencies:** `UI-01`..`UI-08`, `REL-01`
- **Mandatory Full-Stack Verification Harness (Windows PowerShell 5.1 — All 21 Commands Must Exit `0`):**
  ```powershell
  cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm format:check; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Check; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  git diff --exit-code apps/desktop/ui/src/bindings/generated.ts; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run --workspace --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo bench -p vortex-bench --no-run --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo deny check advisories licenses bans sources; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/verify-installers.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

---

## 9. Risk Register & Deterministic Visual/Behavioral QA Matrix

### 9.1 Top 6 Engineering & Visual Risks with Concrete Mitigations

| ID | Risk Description | Severity | Concrete Mitigation Locked in Blueprint |
|---|---|---|---|
| **R-01** | **`firefox-mv3` exceeding `200.00 KiB` (`204,800 B`) ceiling** (starting from `196.15 KiB` / `3.85 KiB` headroom) when adding Light mode, `Pause 15m`, and host chips | **Critical (`P0`)** | Execute `lib/i18n-menus.ts` split (`-11.62 KiB` from `background.js`), shared `ext-tokens.css` (`-2.39 KiB`), content error-table trim (`-1.81 KiB`), and lossless PNG re-pack (`-2.15 KiB`) **first** in `UI-08`, yielding `~17.04 KiB` net headroom (`~182.96 KiB / 200 KiB`). |
| **R-02** | **Burnt-Orange CTA failing WCAG 2.2 AA `4.5:1`** (`#FFFFFF` on raw `#D95B26` is `3.84:1`) or Dark muted ink dropping `< 4.5:1` | **High (`P0`)** | Split `--vtx-brand-accent: #D95B26` (non-text graphics `>= 3.54:1` SC 1.4.11) from `--vtx-cta-bg: #BF4819` + `--vtx-cta-fg: #FFFFFF` (**`5.05:1`**), Dark `--vtx-brand-primary: #F07844` (**`5.39:1`** on `#262626`), and Dark `--vtx-text-muted: #999993` (**`5.28:1`**), enforced in `contrast.test.ts`. |
| **R-03** | **Strict `style-src 'self'` CSP violation or `vortex-arch-check` `<= 650` Prod LOC breach** during UI component expansion | **High (`P1`)** | Zero JSX `style={{...}}` attributes anywhere (use native `<progress>` + CSS classes); decompose new UI views into focused `<= 350` LOC modules (`BatchSelectionBar.tsx`, `ConfirmMediaQualitySection.tsx`, `AboutSettingsTab.tsx`, `FlightRecorderViewer.tsx`, `host-chips.ts`). |
| **R-04** | **`10 Hz` telemetry GC churn or spline negative overshoot** on `SpeedChartCanvas` / `10,000`-row grid | **High (`P1`)** | Replace `[...hist.slice(-59), x]` array spreads with `O(1)` `Float32RingBuffer` (`0` GC allocations per tick); use Fritsch–Carlson monotone cubic Hermite interpolation clamped `>= 0` + `3.0s` peak-hold hysteresis; verify `0` `<App />` re-renders in `telemetryIsolation.test.tsx`. |
| **R-05** | **Accidental wire/schema breakage during `v1.0.0` version bump** (mutating `PROTOCOL_VERSION`, `schema_version`, or Golden Wire `.bin` fixtures) | **High (`P1`)** | Scope `scripts/bump-version.ps1` strictly to the `8` package/build manifests + `Cargo.lock`; leave `PROTOCOL_VERSION = 1`, `CURRENT_CONFIG_SCHEMA_VERSION = 1`, `CURRENT_DB_SCHEMA_VERSION = 3`, and `crates/vortex-ipc/tests/golden/v1_*.bin` untouched. |
| **R-06** | **Arabic RTL bidi corruption** on Windows paths (`C:\Users\...`), URLs, compound filenames (`.tar.zst`), speeds, or hashes, or broken Win11 Snap Layouts | **Medium (`P1`)** | Enforce `node scripts/check-css-logical.mjs` across all `.css` and Shadow-CSS files, `.vtx-ltr-isolate` (`dir="ltr"`) on every technical token, and retain native Windows 11 DWM caption controls (`WM_NCHITTEST` `HTMAXBUTTON` Snap Layouts intact). |

### 9.2 Deterministic Visual & Behavioral QA Matrix (Exit Sign-Off Checklist)

| Axis | Verification Matrix & Pass Criteria | Automated / Manual Gate |
|---|---|---|
| **1. Theme x Contrast (`Dark` / `Light` / `System`)** | Warm charcoal Dark (`#161616`/`#1E1E1E`) & crisp off-white Light (`#F8F8F7`/`#FFFFFF`), live rollback-on-cancel in Settings, `forced-colors` Windows High Contrast fallback, `34/34` token pairs `>= 4.5:1` (`>= 3.0:1` non-text). | `pnpm --filter @vortex/design-tokens test` + `a11y.test.tsx` (`axe-core`) |
| **2. Locale x Direction (`EN LTR` / `AR RTL`)** | Default boot `"en"` (`dir="ltr"`), instant live toggle to `"ar"` (`dir="rtl"`), right-docked rail, RTL-filling `<progress>` & `SegmentBarCanvas`, `100%` logical CSS, `0` scrambled paths/URLs/speeds, 1:1 EN/AR key parity. | `node scripts/check-css-logical.mjs` + `i18n.test.ts` + `a11y.test.tsx` |
| **3. Per-Monitor DPI (`100%`, `125%`, `150%`, `175%`, `200%`)** | `SegmentBarCanvas`, `SpeedChartCanvas`, and `SpeedSparkline` re-scale backing stores via `matchMedia('(resolution: ...dppx)')` + `ResizeObserver` with crisp `1px`/`1.5px` strokes and zero text clipping in `580px`/`640px` modals and `360px` popup. | `sharedUi.test.tsx` DPR resize unit suite + Win11 `100%`/`150%`/`200%` check |
| **4. Keyboard-Only & Screen Reader (`WCAG 2.2 AA`)** | Roving `tabIndex={0}` in `role="grid"` (`Arrows`, `Home`, `End`, `Shift+Arrows`, `Ctrl+A`, guarded `Enter`), horizontal `ArrowLeft`/`ArrowRight` in Settings `tablist`, focus trap + `Escape` in all dialogs, initial focus on `[Cancel]`/`[Discard]` for `TH-23`/`Danger`. | `virtualization.test.tsx` + `SmartConfirmModal.security.test.tsx` + `executable-policy.test.tsx` |
| **5. `10,000`-Row Virtualization & `10 Hz` Stress** | `10,000` `DownloadSummaryDto` rows at `56px` scroll at `60 FPS` (`overscan: 6`, `<= 20` mounted DOM rows); `10 Hz` `ProgressBatch` bursts across `16` active streams cause `0` `<App />`/`<WorkspaceSidebar />`/idle-row renders and `0` ring-buffer heap allocations. | `virtualization.test.tsx` + `telemetryIsolation.test.tsx` + `mvp_budgets.rs` |
| **6. Dual-Browser MV3 & `v1.0.0` Installer Parity** | `chrome-mv3 < 200 KiB`, `firefox-mv3 < 200 KiB`, Desktop UI gzip `< 200 KiB`, `vortex-bridge.exe < 760 KB`, `icon.ico <= 45 KiB`, NSIS & read-only No-UAC MSI `< 15 MiB` with `ProductVersion == 1.0.0` and `4/4` `HKCU` browser hosts. | `scripts/bump-version.ps1 -Check` + `scripts/verify-installers.ps1` |
