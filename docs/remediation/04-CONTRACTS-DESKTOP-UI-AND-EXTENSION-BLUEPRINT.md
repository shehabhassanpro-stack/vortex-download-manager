# Blueprint 04 — Wire Contracts, Tauri Runtime, React 19 Accessible Desktop UI & Dual-Browser MV3 Extension (`Pass R4`)

- **Document ID:** `VORTEX-REM-2026-BP04`
- **Parent Master Plan:** `docs/remediation/00-MASTER-REMEDIATION-PLAN.md` (`VORTEX-REM-2026-MASTER`)
- **Authoring Pass:** `Pass R4` · Blueprint Key `04-CONTRACTS-DESKTOP-UI-AND-EXTENSION`
- **Status:** Normative Implementation Blueprint (Zero Production Source Edits in Planning Pass)
- **Owned Defect Scope:** **`48 / 48` Audited Defects** (`100.00%` parity — `0` missing, `0` unowned extras)
  - **By Severity:** **`3` `P0 Critical`** · **`40` `P1 High`** · **`5` `P2 Medium`** · **`0` `P3 Low / Hygiene`** (`43 / 43` `P0 + P1` covered by deterministic Red → Green regression specs in Section 4)
  - **By Audit Cluster:** Cluster 1: `12` · Cluster 2: `0` · Cluster 3: `3` · Cluster 4: `33` · Cluster 5: `0`
  - **By Remediation Wave:** Wave 0: `1` · Wave 1: `13` · Wave 2: `0` · Wave 3: `2` · Wave 4: `32` · Wave 5: `0`

> [!IMPORTANT]
> **Non-Negotiable Architectural Guardrails Enforced Throughout This Blueprint**
> 1. **Zero-Drift Single-Source Contracts Across Channels A, B & C:** Channel A (Native Messaging JSON via `vortex-ipc/src/json_bridge*.rs` & `@vortex/protocol`), Channel B (length-delimited Protobuf v3 `proto/vortex_ipc.proto`), and Channel C (`tauri-specta` `apps/desktop/ui/src/bindings/generated.ts`) share **one** `ErrorCode` (`29` variants), **one** `ErrorCategory` (`9`), **one** `SuggestedAction` (`16`), and **one** internally-tagged `Recoverability` JSON wire shape — verified at compile time by a failing `const _assert...: AssertExact<A, B> = true` gate and frozen across `21 / 21` golden fixtures.
> 2. **Desktop UI Technology Lock & Roadmap PR-2 Compatibility (`00-MASTER-REMEDIATION-PLAN.md` §3.8):** The Desktop UI is strictly **React 19** + **Zustand** + **TanStack Virtual** + **i18next ICU** + vanilla **CSS Logical Properties** (`@vortex/design-tokens`, ZERO Tailwind, ZERO SolidJS, ZERO new external Cargo/npm runtime dependencies). Wave 4 resolves all contract, lifecycle, `10 Hz` render-isolation, `WCAG 2.2 AA` / `WAI-ARIA 1.2`, and bilingual `EN`/`AR` defects on existing screens while keeping tokens and FSD components modular so **Stage PR-2 (Charcoal/Copper Visual Design Overhaul + `P2-T17` v1.0 Screens)** layers cleanly on top with zero rework.
> 3. **Cross-Blueprint Alignment (`BP01`, `BP02`, `BP03`):** Consumes `ApiError` private fields + getters, `authorize_window` (`MainOnly` vs `MainOrConfirm`), `capabilities/{main,confirm}.json`, `56`-ext `executable-policy.ts`, `useSynchronousGraceLock`, `resolveIsolatedCookieStoreId`, and `authorizeContentScriptMediaTarget` (**BP01**); `DualPlaneEventBus` (`vortex://state-resync-required`), `take_pending_open_urls` on React 19 mount, and `CoalescingSessionGate` (`sessionHydratedPromise`, **BP02**); and first-class media/playlist `Download` jobs (`MediaPlaylistEntryDto`, `MediaBatchDispatchRequestDto`), non-split `QueueSchedule` (`1..=1440`), `AppEvent::PostActionCountdown` (`30s`), and persisted `set_download_speed_limit` (**BP03**).
> 4. **Canonical Error Taxonomy & Size Ceilings:** Every error maps exclusively to the `29` canonical `ErrorCode` variants in `crates/vortex-error/src/codes.rs` (`0` invented variants). All newly created or refactored production files strictly respect `<= 650` Prod LOC (target `<= 450` Prod LOC) and `<= 80` LOC per function, enforced by `cargo run -p vortex-arch-check --locked`.

---

## 1. Owned Defect Manifest (`48 / 48` IDs)

### 1.1 Wave × Severity × Subsystem Cross-Tabulation

| Subsystem Specification | Wave(s) | `P0` | `P1` | `P2` | `P3` | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **§2.1 Unified Wire Contracts, `vortex-ipc` Feature Isolation & `@vortex/protocol`** | `Wave 0, 1, 3` | 2 | 9 | 5 | 0 | **16** |
| **§2.2 Tauri Runtime Wiring & Strict `tauri-specta` TypeScript Bridge** | `Wave 4` | 1 | 5 | 0 | 0 | **6** |
| **§2.3 React 19 UI Lifecycle, `10 Hz` Zustand Isolation, WAI-ARIA `role="grid"`, WCAG 2.2 AA & Bilingual `i18n`** | `Wave 4` | 0 | 14 | 0 | 0 | **14** |
| **§2.4 Dual-Browser MV3 Extension, `SafeSuggestGuard`, Firefox MV3 & Closed Shadow DOM** | `Wave 4` | 0 | 12 | 0 | 0 | **12** |
| **Total Owned Defects (`04-CONTRACTS-DESKTOP-UI-AND-EXTENSION`)** | **Waves 0, 1, 3, 4** | **3** | **40** | **5** | **0** | **48** |

---

### 1.2 Wave 0 Manifest — Standalone `vortex-bridge` Unblocker (`1` Defect: `1 P0`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C3-059`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-ipc/Cargo.toml:12-25,40`<br>`crates/vortex-ipc/src/validation.rs:383-413,576-578`<br>`crates/vortex-ipc/src/lib.rs:55`<br>`crates/vortex-ipc/tests/link_refresh_ipc.rs:28-95` | §2.1.3 & §2.1.7 · Test `W0-R4-01` (§4.1) |

---

### 1.3 Wave 1 Manifest — Error Taxonomy, Domain/Config Validation, Non-Split Specta DTOs & `@vortex/protocol` (`13` Defects: `1 P0`, `7 P1`, `5 P2`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C1-001`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-error/src/codes.rs:507-539`<br>`crates/vortex-error/src/api_error.rs:26-27,50` | §2.1.4 & §2.1.7 · Test `W1-R4-01` (§4.2) |
| **`C1-002`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-error/src/lib.rs:14,18`<br>`crates/vortex-error/src/codes.rs:73,153,238,615,657-664` | §2.1.4 & §2.1.7 · Test `W1-R4-02` (§4.2) |
| **`C1-005`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-error/src/codes.rs:1-665` | §2.1.4 & §2.1.7 *(P2 — macro exhaustiveness & LOC gate §5.2)* |
| **`C1-006`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-error/src/codes.rs:98-166,333-335,498-500,588-593` | §2.1.4 & §2.1.7 *(P2 — precision & `from_wire` unit gate §5.2)* |
| **`C1-008`** | `P2 Medium` | `Co-Resolved (Primary: C1-001)` | `crates/vortex-error/src/api_error.rs:45-56,87-103,115-123`<br>`crates/vortex-error/src/codes.rs:543-605` | §2.1.4 & §2.1.7 *(P2 — zero-alloc static slice & Display gate §5.2)* |
| **`C1-009`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-error/src/api_error.rs:15-40`<br>`crates/vortex-error/src/codes.rs:95-105` | §2.1.4 & §2.1.7 *(P2 — single Specta definition gate §5.2)* |
| **`C1-037`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/value_objects.rs:14-103,105-253,458-465,605-616,936-960` | §2.1.5 & §2.1.7 · Test `W1-R4-03` (§4.2) |
| **`C1-042`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-domain/src/events.rs:24-36,58-176` | §2.1.5 & §2.1.7 *(P2 — `size_of` & finite `f64` round-trip gate §5.2)* |
| **`C1-072`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-application/src/config.rs:35-265`<br>`crates/vortex-storage/src/config_manager.rs:15-33` | §2.1.5 & §2.1.7 · Test `W1-R4-04` (§4.2) |
| **`C1-073`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-application/src/config.rs:36-159`<br>`crates/vortex-application/src/dto.rs:12-508`<br>`crates/vortex-application/src/ports.rs:408-442`<br>`crates/vortex-application/src/media_port.rs:18-225` | §2.1.5 & §2.1.7 · Test `W1-R4-05` (§4.2) |
| **`C1-083`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-application/src/use_cases.rs:548-564,814-824,875,931-938,1577-1635,1646-1724` | §2.1.5 & §2.1.7 · Test `W1-R4-06` (§4.2) |
| **`C4-034`** | `P0 Critical` | `Root-Cause Fix` | `packages/protocol/src/index.ts:62-63,111-117,227-242,259-262,272`<br>`crates/vortex-ipc/src/json_bridge.rs:378-391,417-427,446-465`<br>`crates/vortex-ipc/src/json_bridge_link_refresh.rs:93-99` | §2.1.4 & §2.1.7 · Test `W1-R4-07` (§4.2) |
| **`C4-035`** | `P1 High` | `Root-Cause Fix` | `packages/protocol/src/index.ts:8-82,109,148,288-299`<br>`packages/protocol/src/protocol.test.ts:9-120` | §2.1.6 & §2.1.7 · Test `W1-R4-08` (§4.2) |

---

### 1.4 Wave 3 Manifest — `vortex-ipc` Batch/Diagnostics RPCs, Enforced Capabilities & `21 / 21` Golden Fixtures (`2` Defects: `2 P1`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C3-062`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-ipc/src/server.rs:31-38,205-217,316-457`<br>`crates/vortex-ipc/src/json_bridge.rs:21-29,68-85,185-202,251-270,289-336,378-465`<br>`crates/vortex-ipc/src/json_bridge_media.rs:335-337`<br>`crates/vortex-ipc/src/framing.rs:182-220` | §2.1.6 & §2.1.7 · Test `W3-R4-01` (§4.3) |
| **`C3-065`** | `P1 High` | `Co-Resolved (Primary: C3-062)` | `crates/vortex-ipc/tests/golden_wire.rs:24-202`<br>`crates/vortex-ipc/tests/golden/*`<br>`crates/vortex-ipc/tests/bridge_and_pipe_roundtrip.rs:21-127`<br>`crates/vortex-ipc/tests/link_refresh_ipc.rs:28-95,97-715`<br>`crates/vortex-ipc/tests/media_ipc_roundtrip.rs:16-102,104-711` | §2.1.6 & §2.1.7 · Test `W3-R4-02` (§4.3) |

---

### 1.5 Wave 4 Manifest — Tauri Runtime, React 19 Accessible Desktop UI & Dual-Browser MV3 Extension (`32` Defects: `1 P0`, `31 P1`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C1-004`** | `P1 High` | `Co-Resolved (Primary: C4-024)` | `crates/vortex-error/src/codes.rs:171-204,543-605`<br>`apps/desktop/ui/src/features/progress/LiveInspectorDrawer.tsx:380-398` | §2.3.4 & §2.3.6 · Test `W4-R4-01` (§4.4) |
| **`C4-005`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/src-tauri/src/bootstrap.rs:108-176,214,230,256-311`<br>`apps/desktop/src-tauri/src/main.rs:159,190-194,247-258,325-349,359-415` | §2.2.3 & §2.2.6 · Test `W4-R4-02` (§4.4) |
| **`C4-007`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/src-tauri/src/commands.rs:35-59,83-137,345-383,457-548`<br>`apps/desktop/src-tauri/src/queue_commands.rs:17-26,53-77,97-135`<br>`apps/desktop/src-tauri/src/link_refresh_commands.rs:20-25` | §2.2.4 & §2.2.6 · Test `W4-R4-03` (§4.4) |
| **`C4-010`** | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/ui/src/bindings/client.ts:9,20-40,126-131,144-162,428,447,475,521-1197`<br>`apps/desktop/ui/src/bindings/generated.ts:9-54,640,678,924-932` | §2.2.5 & §2.2.6 · Test `W4-R4-04` (§4.4) |
| **`C4-011`** | `P1 High` | `Co-Resolved (Primary: C1-073)` | `apps/desktop/ui/src/bindings/generated.ts:245-1202`<br>`apps/desktop/src-tauri/src/commands.rs:569-618,629-661`<br>`apps/desktop/src-tauri/src/main.rs:334-413`<br>`apps/desktop/ui/src/bindings/client.ts:1028-1060,1169-1196` | §2.2.5 & §2.2.6 · Test `W4-R4-05` (§4.4) |
| **`C4-012`** | `P1 High` | `Co-Resolved (Primary: C4-010)` | `apps/desktop/ui/src/bindings/client.ts:49-124`<br>`apps/desktop/ui/src/segmentMap.ts:7-25` | §2.2.5 & §2.2.6 · Test `W4-R4-06` (§4.4) |
| **`C4-013`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/src-tauri/src/commands.rs:216-228,263-273`<br>`apps/desktop/src-tauri/src/queue_commands.rs:28-135`<br>`apps/desktop/ui/src/bindings/client.ts:398-1197`<br>`apps/desktop/ui/vite.config.ts:6-9` | §2.2.5 & §2.2.6 · Test `W4-R4-07` (§4.4) |
| **`C4-016`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/index.html:2-7`<br>`apps/desktop/ui/src/styles.css:9-29,170-174,330-347,432-445,678-683,697-701,770-773,1073-1084,1197-1205,1276-1287` | §2.3.5 & §2.3.6 · Test `W4-R4-08` (§4.4) |
| **`C4-019`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/main.tsx:9-11`<br>`apps/desktop/ui/src/App.tsx:137-199,212-220,328-350,417,529-532,563-566,702-714`<br>`apps/desktop/ui/src/features/downloads/store.ts:85-121,160-173,242-311` | §2.3.3 & §2.3.6 · Test `W4-R4-09` (§4.4) |
| **`C4-020`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/App.tsx:77,91-108,170-179,202-210,222-273,276-311,362-384,489,497`<br>`apps/desktop/ui/src/features/downloads/store.ts:183-240,266-285`<br>`apps/desktop/ui/src/SegmentBarCanvas.tsx:14-38` | §2.3.3 & §2.3.6 · Test `W4-R4-10` (§4.4) |
| **`C4-021`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/features/downloads/VirtualizedDownloadsTable.tsx:29-40,98,134-146,209-296` | §2.3.4 & §2.3.6 · Test `W4-R4-11` (§4.4) |
| **`C4-023`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/features/capture/SmartConfirmModal.tsx:46-59,234-239,262-278,313-315,333-351,419,437,459-485,545-588,635-654`<br>`apps/desktop/ui/src/features/capture/ClipboardBanner.tsx:19-43,75-94` | §2.3.4 & §2.3.6 · Test `W4-R4-12` (§4.4) |
| **`C4-024`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/features/progress/LiveInspectorDrawer.tsx:66-90,117-120,141-148,377-400`<br>`apps/desktop/ui/src/features/progress/LinkRefreshPanel.tsx:34-71,85-93` | §2.3.4 & §2.3.6 · Test `W4-R4-13` (§4.4) |
| **`C4-025`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/features/settings/SettingsModal.tsx:35-75,101-132,162-212,355-395,413-425`<br>`apps/desktop/ui/src/features/diagnostics/DiagnosticsPanel.tsx:41-60,80-101,152-254` | §2.3.4 & §2.3.6 · Test `W4-R4-14` (§4.4) |
| **`C4-028`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/shared/i18n/index.ts:4,64-67,88,275-311,365-367,388,575-610,617-638` | §2.3.5 & §2.3.6 · Test `W4-R4-15` (§4.4) |
| **`C4-029`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/shared/lib/format.ts:5-74` | §2.3.5 & §2.3.6 · Test `W4-R4-16` (§4.4) |
| **`C4-030`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/shared/ui/ErrorBoundaries.tsx:30-87`<br>`apps/desktop/ui/src/shared/ui/VtxErrorCard.tsx:50-150` | §2.3.5 & §2.3.6 · Test `W4-R4-17` (§4.4) |
| **`C4-031`** | `P1 High` | `Root-Cause Fix` | `apps/desktop/ui/src/shared/ui/FileTypeBadge.tsx:30-100`<br>`apps/desktop/ui/src/shared/ui/SpeedChartCanvas.tsx:14-65`<br>`apps/desktop/ui/src/shared/ui/SpeedSparkline.tsx:13-53`<br>`apps/desktop/ui/src/shared/ui/VortexLogo.tsx:32-129` | §2.3.5 & §2.3.6 · Test `W4-R4-18` (§4.4) |
| **`C4-032`** | `P1 High` | `Co-Resolved (Primary: C4-021)` | `apps/desktop/ui/src/a11y.test.tsx:19-34,64-67,133-174`<br>`apps/desktop/ui/src/clipboardBanner.test.tsx:53-60,80-87`<br>`apps/desktop/ui/src/errorCard.test.tsx:62-120,128-187,268-275,314-352`<br>`apps/desktop/ui/src/virtualization.test.tsx:18-81` | §2.3.5 & §2.3.6 · Test `W4-R4-19` (§4.4) |
| **`C4-033`** | `P1 High` | `Root-Cause Fix` | `packages/design-tokens/tokens.css:7-141`<br>`packages/design-tokens/src/index.ts:5-111`<br>`packages/design-tokens/src/contrast.test.ts:4-66` | §2.3.5 & §2.3.6 · Test `W4-R4-20` (§4.4) |
| **`C4-038`** | `P1 High` | `Root-Cause Fix` | `extension/wxt.config.ts:19-30,35-72`<br>`extension/src/entrypoints/background.ts:273-288,373-418`<br>`extension/src/entrypoints/popup/main.ts:396-441`<br>`extension/src/entrypoints/options/main.ts:72-83` | §2.4.3 & §2.4.7 · Test `W4-R4-21` (§4.4) |
| **`C4-040`** | `P1 High` | `Root-Cause Fix` | `extension/src/entrypoints/background.ts:43,52,160-163,314-370,469-471`<br>`extension/src/entrypoints/content.ts:35-45,120-155`<br>`extension/src/lib/context-menus.ts:35-54,65-94` | §2.4.4 & §2.4.7 · Test `W4-R4-22` (§4.4) |
| **`C4-041`** | `P1 High` | `Root-Cause Fix` | `extension/src/entrypoints/popup/main.ts:33-37,61-69,89-92,105-118,182-293,396-427,443-537`<br>`extension/src/entrypoints/options/main.ts:12,36-50,61-83,85-122`<br>`extension/src/lib/background-router.ts:307-322,337-370`<br>`extension/src/lib/live-handoff.ts:144-152` | §2.4.4 & §2.4.7 · Test `W4-R4-23` (§4.4) |
| **`C4-042`** | `P1 High` | `Root-Cause Fix` | `extension/src/entrypoints/popup/style.css:138-150,228-246,434-450`<br>`extension/src/entrypoints/options/style.css:92-97,112-122`<br>`extension/src/entrypoints/popup/index.html:10-79,117,129-137`<br>`extension/src/entrypoints/popup/main.ts:242-251`<br>`extension/src/entrypoints/options/index.html:90,97,125` | §2.4.4 & §2.4.7 · Test `W4-R4-24` (§4.4) |
| **`C4-044`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/live-handoff.ts:129-162,164-189,211-243,262-316,350-386,434-584`<br>`extension/src/lib/safe-suggest-guard.ts:20-33,61-68`<br>`extension/src/lib/firefox-capture.ts:307` | §2.4.5 & §2.4.7 · Test `W4-R4-25` (§4.4) |
| **`C4-045`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/firefox-capture.ts:21,32-42,102-143,164-180,213,234-246`<br>`extension/src/lib/capture-engine.ts:28-38,185,189-208,229,236,254,275-288` | §2.4.3 & §2.4.7 · Test `W4-R4-26` (§4.4) |
| **`C4-047`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/batch-dispatch.ts:64-174`<br>`extension/src/lib/batch-grabber.ts:45-54,161,209-242,294,313-325,361-400`<br>`extension/src/lib/aho-corasick.ts:31-101`<br>`extension/src/lib/background-router.ts:451-454`<br>`extension/src/lib/live-handoff.ts:141,172-189`<br>`extension/src/lib/firefox-capture.ts:111` | §2.4.5 & §2.4.7 · Test `W4-R4-27` (§4.4) |
| **`C4-051`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/media-detector.ts:34-64,137-206,225,241-419`<br>`extension/src/lib/tab-media-catalog.ts:54-148,196,216-263,304`<br>`extension/src/lib/media-target-selector.ts:10-12,75-162,211-254`<br>`extension/src/entrypoints/background.ts:376-389` | §2.4.6 & §2.4.7 · Test `W4-R4-28` (§4.4) |
| **`C4-052`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/link-refresh-state.ts:192-207,258-278,365-393,404-424`<br>`extension/src/lib/link-refresh-banner.ts:29-52`<br>`extension/src/lib/i18n.ts:134,183,206,280-286`<br>`extension/src/entrypoints/background.ts:58-105,199-210`<br>`extension/src/lib/background-router.ts:274-285`<br>`extension/src/entrypoints/popup/main.ts:120-125`<br>`extension/src/lib/video-pill/pill-format.ts:105-122` | §2.4.6 & §2.4.7 · Test `W4-R4-29` (§4.4) |
| **`C4-053`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/video-pill/pill-controller.ts:87,127-136,152-211,244-309,326-340,367-385,427-544`<br>`extension/src/lib/video-pill/pill-geometry.ts:55-85,123-129,220-227,332-343`<br>`extension/src/lib/video-pill/pill-format.ts:79-103`<br>`extension/src/entrypoints/content.ts:31-33` | §2.4.6 & §2.4.7 · Test `W4-R4-30` (§4.4) |
| **`C4-054`** | `P1 High` | `Root-Cause Fix` | `extension/src/lib/video-pill/pill-ui.ts:89,103-104,114-135,181-223,258-293,328-354,386-390,408,413-460,474,488,527-555`<br>`extension/src/lib/video-pill/pill-styles.ts:12-19,28-29,48-67,422,434-443`<br>`extension/src/lib/video-pill/pill-icons.ts:34-60`<br>`extension/src/lib/video-pill/pill-geometry.ts:284-296` | §2.4.6 & §2.4.7 · Test `W4-R4-31` (§4.4) |
| **`C4-055`** | `P1 High` | `Co-Resolved (Primary: C4-054)` | `extension/tests/video_pill_dom_mock.ts:165-184,213-239,381-388,405-444,498-507`<br>`extension/tests/video_pill.test.ts:135-138,145-345`<br>`extension/tests/extension.test.ts:130-144,147-209,244,268`<br>`extension/tests/firefox_mv3.test.ts:40-114,685-714`<br>`extension/tests/batch_and_link_refresh.test.ts:238-248,399-403,432,441,451,514-535`<br>`extension/tests/media_and_i18n.test.ts:257-381,440-500` | §2.4.6 & §2.4.7 · Test `W4-R4-32` (§4.4) |

---

## 2. Subsystem Architecture Specifications (`§2.1` .. `§2.4`)

---

### 2.1 Wave 0 & Wave 1/3 — Unified Wire Contracts, `vortex-ipc` Feature Isolation & `@vortex/protocol` (`16` IDs: `C3-059`, `C1-001`, `C1-002`, `C1-005`, `C1-006`, `C1-008`, `C1-009`, `C1-037`, `C1-042`, `C1-072`, `C1-073`, `C1-083`, `C4-034`, `C4-035`, `C3-062`, `C3-065`)

#### 2.1.1 Formal Wire-Contract, Feature-Graph & Type-Safety Invariants

| Invariant ID | Formal Guarantee | Verification Mechanism |
| :--- | :--- | :--- |
| **`INV-W01` (`C3-059`)** | **Feature-Isolated `vortex-ipc/client` Graph:** `cargo check -p vortex-ipc --no-default-features --features client --locked` and `cargo check -p vortex-bridge --locked` MUST compile with **zero** `uuid`, `tokio`, `vortex-application`, or `tracing` dependencies in the `client` feature graph. | Wave 0 & Wave 3 CI checks + `vortex-arch-check` feature-graph audit. |
| **`INV-W02` (`C1-001`, `C1-002`, `C1-005`, `C1-008`)** | **Single-Source Error Registry & Zero-Alloc Static Metadata:** One declarative macro `define_error_codes!` generates all `29` `ErrorCode` variants, `ErrorCode::COUNT` (`29`), `ErrorCode::ALL`, `ordinal() -> usize`, `as_str()`, `category()`, `default_recoverability()`, `default_message_key()` (`"errors.<VTX-CODE>"`), `default_actions() -> &'static [SuggestedAction]`, and `FromStr`. `UnknownEnumValueError` is publicly re-exported at `vortex_error::UnknownEnumValueError`. | Macro expansion compile-time uniqueness + unit test asserting `ErrorCode::ALL.len() == ErrorCode::COUNT == 29` and `default_message_key() == format!("errors.{}", code.as_str())`. |
| **`INV-W03` (`C1-006`, `C1-009`, `C4-034`)** | **Exact Wire Parity Across Channels A & C (`exactOptionalPropertyTypes: true`):** `ApiError` and `Recoverability` carry **zero** SQLite `#[serde(alias)]` or `#[serde(default)]` attributes (legacy snake_case SQLite rows deserialize via `ApiErrorRowWire` in `vortex-storage`). Both Channel A (`json_bridge.rs` / `@vortex/protocol`) and Channel C (`tauri-specta`) emit the exact internally-tagged `Recoverability` JSON object (`{ "kind": "Transient", "retryAfterMs"?: number }` / `{ "kind": "Permanent" }` / etc.) and omit absent optional properties (`skip_serializing_if = "Option::is_none"`), never emitting JSON `null` for `T | undefined` or required fields. | Failing TypeScript `AssertExact<ProtocolApiError, GeneratedApiError> = true` + Channel A `serde_json` null-absence assertions. |
| **`INV-W04` (`C1-006`, `C1-073`)** | **Non-Null Safe-Integer Specta Wire Representation (`0..=2^53 - 1`):** Every non-optional `u64`/`i64` boundary field uses validated `SafeJsUint` (`0..=9_007_199_254_740_991`, `8 PiB` / `285,616` years) or `SafeJsInt` (`-(2^53 - 1)..=(2^53 - 1)`) exporting as strict non-nullable TypeScript `number` (`0` `specta(type = f64)` widening to `number | null`, `0` silent precision loss `> 2^53 - 1`). All `13` `_Serialize \| _Deserialize` splits in `generated.ts` drop to `0`. | `generated.ts` diff check verifying `0` occurrences of `_Serialize` / `_Deserialize` and `0` nullable primitives on required Rust `u64`/`i64` fields. |
| **`INV-W05` (`C1-037`, `C1-042`, `C1-072`)** | **Parse-Don't-Validate Domain & Config Deserialization:** `DownloadId`, `EventId`, `QueueId`, `CategoryId`, `WorkerId`, `Checksum`, `Timestamps`, `NonNanF64`, `AppConfig`, and `CaptureRulesConfig` enforce invariants inside private-field / `#[serde(try_from = "...")]` boundaries. `DomainEvent::ProgressTick` rejects `NaN`/`±Infinity` speeds, and `DomainEvent::DownloadFailed` stores `Box<ApiError>` so `size_of::<DomainEvent>() <= 96` bytes. | `serde_json` adversarial deserialize tests + `const` / unit `size_of::<DomainEvent>()` assertion. |
| **`INV-W06` (`C1-083`)** | **Completed-State Immutability & Canonical Direct Adds:** `verify_download_checksum` and `open_downloaded_file` require `matches!(dl.state, DownloadState::Completed { .. })`; checksum verification persists via a narrow atomic `update_checksum_verification` SQL `UPDATE` (never `save(&dl)` overwriting active checkpoints or resurrecting deleted rows) and clears stale `verified_checksum` on mismatch. `open_external_url` enforces `http`/`https` (or exact OS-settings allowlist), `add_download` preserves browser `suggested_file_name` and runs `UrlCanonicalizer` on direct adds, and `handoff_from_browser` deduplicates against `final_url`. | Unit & repository concurrency tests in `vortex-application`. |
| **`INV-W07` (`C4-035`, `C3-062`, `C3-065`)** | **UTF-8 Byte-Exact Extension Validation, Capability-Gated RPCs & `21 / 21` Frozen Goldens:** `@vortex/protocol::isAllowedTransferUrl` measures UTF-8 bytes via `TextEncoder` (`<= 8,192 B`), rejects CTL/CRLF/NUL/userinfo/port-`0`/hostless URLs, and allows `http`/`https`/`ftp`/`ftps`. `vortex-ipc/src/server.rs` stores negotiated capabilities per connection, enforces `MAX_BATCH_LINKS = 500` on `DownloadBatch`, implements `DiagnosticsDumpReq`, and passes `21 / 21` frozen Protobuf `.bin` + Channel A `.json` golden fixtures with all optional fields populated. | Vitest `@vortex/protocol` suite + `vortex-ipc` `golden_wire.rs` & real Named Pipe tests. |

---

#### 2.1.2 Architectural Trade-Off Matrices (`§2.1`)

| Decision Axis | Option A | Option B | Option C (Chosen) | Trade-Off Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Client-Side UUID Validation (`C3-059`)** | Enable `uuid` unconditionally in `vortex-ipc/client` | Skip UUID syntax check on `client` and rely solely on `server` | **Const-time 36-byte RFC 9562 ASCII hex-hyphen parser `ValidatedUuidStr` in `validation.rs`; `uuid::Uuid` conversion strictly `#[cfg(feature = "server")]`** | Preserves `< 1 MB` `vortex-bridge.exe` minimal dependency tree (`0` `uuid` crate bloat) while rejecting malformed UUIDs before pipe write in `O(36)` nanoseconds. |
| **64-Bit Integer Export in `tauri-specta` (`C1-073`, `C4-011`)** | Keep `#[specta(type = f64)]` (emits `number \| null`, corrupts inputs) | Switch globally to `BigIntExportBehavior::String` (forces `string` math across all UI components & breaks `formatBytes(number)`) | **`SafeJsUint` (`0..=2^53 - 1`, `8 PiB`) & `SafeJsInt` newtypes with `#[serde(try_from)]` runtime range validation and `specta::Type` delegating to `<u32>::definition` (non-null `number`); explicit `U64DecimalString` only for any >`2^53` opaque token** | Zero `number \| null` corruption on required inputs, zero silent `> 2^53 - 1` truncation (hard reject on deserialize/serialize overflow), zero JS `BigInt` churn across 10 Hz UI formatters, and zero `_Serialize \| _Deserialize` splits. |
| **Channel A vs Channel C `ApiError` Wire Shape (`C1-009`, `C4-034`)** | Maintain two incompatible `ApiError` TS interfaces (`ChannelAApiError` vs `ChannelCApiError`) and normalize at every boundary | Flatten Channel C Rust `Recoverability` into 2 sibling fields (`recoverability` + `retry_after_ms`) losing Rust enum type safety | **Unify JSON wire shape verbatim across Channels A & C as internally-tagged `Recoverability` (`{ kind: "Transient", retryAfterMs?: number } \| { kind: "Permanent" } \| ...`) with `skip_serializing_if = "Option::is_none"` while preserving `.proto` v1 field numbers `#3`/`#4` on Channel B binary wire** | 100% backward-compatible Protobuf v1 binary framing (`N / N-1 / N-2`), zero `null` violations under `exactOptionalPropertyTypes: true`, and one compile-time-verified `ApiError` type across Rust, Desktop UI, and MV3 Extension. |

---

#### 2.1.3 Wave 0 Unblocker — Zero-Dep RFC 9562 Client UUID Parser (`C3-059`)

```rust
// crates/vortex-ipc/src/validation.rs — ZERO external dependencies under `feature = "client"`
/// Validated canonical 36-byte RFC 9562 lowercase/uppercase hyphenated UUID string
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), guaranteed non-nil (`!= 00000000-0000-0000-0000-000000000000`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedUuidStr(String);

impl ValidatedUuidStr {
    /// Const-time 36-byte ASCII hyphenated UUID validator (`0` heap allocs on validation failure).
    #[must_use]
    pub const fn is_valid_rfc9562_non_nil(bytes: &[u8]) -> bool {
        if bytes.len() != 36 {
            return false;
        }
        let mut i = 0;
        let mut any_nonzero = false;
        while i < 36 {
            let b = bytes[i];
            if i == 8 || i == 13 || i == 18 || i == 23 {
                if b != b'-' {
                    return false;
                }
            } else {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
                if b != b'0' {
                    any_nonzero = true;
                }
            }
            i += 1;
        }
        any_nonzero
    }

    pub fn parse(raw: &str, trace_id: TraceId) -> Result<Self, VortexError> {
        if !Self::is_valid_rfc9562_non_nil(raw.as_bytes()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Expected non-nil canonical 36-char RFC 9562 UUID",
            ));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str { &self.0 }

    #[cfg(feature = "server")]
    pub fn to_uuid(&self) -> uuid::Uuid {
        // Infallible: `is_valid_rfc9562_non_nil` already proved exact 36-byte hex-hyphen grammar.
        uuid::Uuid::parse_str(&self.0).unwrap_or_else(|_| unreachable!("pre-validated UUID"))
    }
}

pub fn validate_link_refresh_candidate(
    cand: &proto::LinkRefreshCandidate,
    trace_id: TraceId,
) -> Result<ValidatedUuidStr, VortexError> {
    if cand.download_id.len() > MAX_ENVELOPE_ID_BYTES || contains_ctl(&cand.download_id) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "link_refresh_candidate.download_id invalid length or control characters",
        ));
    }
    let parsed_id = ValidatedUuidStr::parse(&cand.download_id, trace_id)?;
    let Some(handoff) = &cand.candidate else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "link_refresh_candidate.candidate payload must be populated",
        ));
    };
    validate_download_handoff(handoff, trace_id)?;
    Ok(parsed_id)
}
```

- `crates/vortex-ipc/src/link_refresh_rpc.rs` (already gated `#[cfg(feature = "server")]`) calls `validate_link_refresh_candidate(&cand, trace_id)?.to_uuid()` to construct `DownloadId::from_uuid(...)`.
- `crates/vortex-ipc/tests/link_refresh_ipc.rs` replaces `uuid::Uuid::now_v7()` in client-compatible unit tests with deterministic RFC 9562 UUIDv7 string literals (`"0192f3a4-7000-7000-8000-000000000001"`), keeping `#[cfg(feature = "server")]` strictly on async server tests so both `cargo test -p vortex-ipc --no-default-features --features client --locked` and `--all-features` pass with zero warnings.

---

#### 2.1.4 Single-Source `define_error_codes!` Macro, Zero-Alloc Actions & Unified `ApiError` (`C1-001`, `C1-002`, `C1-005`, `C1-006`, `C1-008`, `C1-009`, `C4-034`)

1. **`crates/vortex-error/src/safe_int.rs` (`SafeJsUint` / `SafeJsInt` — `C1-006`, `C1-073`):**
   ```rust
   /// Non-negative integer bounded strictly to IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1 = 9_007_199_254_740_991`).
   /// Exports to TypeScript via `specta` as non-nullable `number` (NEVER `number | null`).
   #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
   pub struct SafeJsUint(u64);

   impl SafeJsUint {
       pub const MAX: u64 = (1_u64 << 53) - 1; // 9_007_199_254_740_991 (~8 PiB / 285,616 years ms)
       pub const fn try_new(value: u64) -> Option<Self> {
           if value <= Self::MAX { Some(Self(value)) } else { None }
       }
       pub const fn get(self) -> u64 { self.0 }
   }

   #[cfg(feature = "specta")]
   impl specta::Type for SafeJsUint {
       fn definition(types: &mut specta::Types) -> specta::datatype::DataType {
           // `u32` exports strictly as TypeScript `number` (non-null) under `specta-typescript 0.0.15`.
           <u32 as specta::Type>::definition(types)
       }
   }
   ```
   - `Serialize` checks `self.0 <= Self::MAX` and serializes `u64`. `Deserialize` rejects `null`, floats, negatives, and any integer `> Self::MAX`. Companion `SafeJsInt(i64)` enforces `-9_007_199_254_740_991..=9_007_199_254_740_991` for Unix ms timestamps (`created_at_ms`, `completed_at_ms`, `expires_at_ms`, `detected_at_ms`).
2. **Exhaustive `define_error_codes!` Macro (`crates/vortex-error/src/codes.rs` — `C1-001`, `C1-005`, `C1-006`, `C1-008`):**
   - Replaces `665` Prod LOC of 8 manually duplicated tables with a single declarative table (`~260` Prod LOC total) declaring every one of the **`29` canonical variants** in one row:
     `Variant => (wire: "VTX-...", cat: ErrorCategory::..., rec: Recoverability::..., actions: &[SuggestedAction::...])`
   - Generates in one pass:
     - `pub enum ErrorCode` with `#[serde(rename = $wire)]` on each variant;
     - `pub const COUNT: usize = 29;` and `pub const ALL: &'static [Self] = &[ $(Self::$variant),* ];` (guaranteed exhaustive by construction — adding a variant updates `ALL`, `COUNT`, `ordinal()`, `as_str()`, `category()`, `default_recoverability()`, `default_message_key()`, `default_actions()`, and `FromStr` atomically!);
     - `pub const fn ordinal(self) -> usize` (`0..29` for `LocalMetrics` `[AtomicU64; 29]`, BP02 §3.1);
     - `pub const fn default_message_key(self) -> &'static str` returning `"errors.VTX-NET-001"` .. `"errors.VTX-BUG-001"` (computed at compile time via `concat!("errors.", $wire)` — eliminating 100% of the orphaned `"errors.net.*"` dead namespace in `C1-001` and matching UI `i18n` verbatim!);
     - `pub const fn default_actions(self) -> &'static [SuggestedAction]` returning a static slice (`0` heap allocations on hot paths, `C1-008`!).
   - **`DbCorruptOrIncompatible` (`VTX-DB-001`) Semantics (`C1-006`):** `default_recoverability()` becomes `Recoverability::UserActionRequired` (consistent with `default_actions: &[UpdateVortex, ExportDiagnostics]` and incompatible newer-schema failure); `vortex-storage` overrides `.with_recoverability(Recoverability::SelfHealed)` only when automatic backup recovery succeeds.
   - **`Recoverability` Wire Strictness (`C1-006`, `C1-009`, `C4-034`):**
     ```rust
     #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
     #[cfg_attr(feature = "specta", derive(specta::Type))]
     #[serde(tag = "kind", rename_all = "PascalCase")]
     pub enum Recoverability {
         Transient {
             #[serde(rename = "retryAfterMs", skip_serializing_if = "Option::is_none")]
             #[cfg_attr(feature = "specta", specta(optional))]
             retry_after_ms: Option<SafeJsUint>,
         },
         UserActionRequired,
         Permanent,
         SelfHealed,
         IsolatedBug,
     }
     ```
     - `Recoverability::from_wire(kind, retry_after_ms)` returns `Err(UnknownEnumValueError)` if `kind` is unknown **or** if `kind != "Transient" && retry_after_ms.is_some()` **or** if `retry_after_ms.is_some_and(|v| v > SafeJsUint::MAX)`.
     - Zero `#[serde(alias = "retry_after_ms")]` on `Recoverability` and zero `#[serde(alias = ...)]` / `#[serde(default)]` on `ApiError` (`C1-009`). Legacy snake_case SQLite rows decode through `vortex_storage::repos::ApiErrorRowWire` -> `ApiError::try_from(...)`.
3. **Public Re-Export & Zero-Alloc `ApiError` (`crates/vortex-error/src/{lib,api_error}.rs` — `C1-002`, `C1-008`, BP01 §3):**
   - `crates/vortex-error/src/lib.rs` exports `pub use codes::{ErrorCategory, ErrorCode, Recoverability, SuggestedAction, UnknownEnumValueError};` and `pub use safe_int::{SafeJsInt, SafeJsUint};`.
   - `ApiError` keeps private fields + getters (`code()`, `category()`, `recoverability()`, `user_message_key()`, `message_params()`, `suggested_actions()`, `technical_detail()`, `trace_id()`, aligned 1:1 with BP01 §3). Internal storage uses `Cow<'static, str>` for `user_message_key` and `Cow<'static, [SuggestedAction]>` for `suggested_actions` (`0` heap allocations in `ApiError::new` and `VortexError::coded` when defaults are unchanged!).
   - `Display for ApiError` formats `[VTX-CODE] errors.VTX-CODE {k1=v1, k2=v2} — <detail> (trace_id=...)` including redacted `message_params` (`C1-008`).

---

#### 2.1.5 Validated Domain Value Objects, Finite Events, `AppConfig` & Application Guards (`C1-037`, `C1-042`, `C1-072`, `C1-073`, `C1-083`)

1. **Private-Field `#[serde(try_from)]` Value Objects (`crates/vortex-domain/src/value_objects.rs` — `C1-037`):**
   - **`DownloadId` & `EventId`:** `#[serde(try_from = "uuid::Uuid")]` rejecting `Uuid::nil()`; add `EventId::{parse, as_uuid, from_clock}` and `FromStr for EventId` matching `DownloadId` symmetry.
   - **`QueueId` & `CategoryId`:** `#[serde(try_from = "String")]` enforcing `1..=64` Unicode scalar characters (`.chars().count()`, matching docstrings), rejecting any `char::is_whitespace()` or `char::is_control()` (including internal whitespace/NUL/newlines), and lowercasing `CategoryId`. `CategoryId::builtin` becomes `pub(crate)` (replaced publicly by `const` slugs + `CategoryId::video()`..`CategoryId::other()` constructors).
   - **`WorkerId`:** `#[serde(try_from = "u16")]` rejecting `0` and `> 32` (`WorkerId::MAX = 32`), eliminating `WorkerId(0)`/`WorkerId(33)` marker collisions in `as_bin_marker()`.
   - **`Checksum`:** Private fields (`algorithm`, `hex_digest`) with getters + `#[serde(try_from = "ChecksumWire")]` validating exact lowercase hex length (`32`/`40`/`64`) matching `algorithm`, guaranteeing `matches_hex` constant-time comparison is always well-formed and rejecting empty digests.
   - **`Timestamps`:** Private fields + getters + `#[serde(try_from = "TimestampsWire")]` enforcing `updated_at_ms >= created_at_ms`, `started_at_ms >= created_at_ms`, and `completed_at_ms >= started_at_ms.unwrap_or(created_at_ms)`.
2. **Finite `NonNanF64` Speeds & Boxed `ApiError` (`crates/vortex-domain/src/events.rs` — `C1-042`):**
   - Introduce `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct NonNanF64(u64);` (storing finite non-negative `f64::to_bits()`, canonicalizing `-0.0` to `+0.0`, rejecting `NaN`, `±Infinity`, and `< 0.0` on construction and `#[serde(try_from = "f64")]`). Use `NonNanF64` for `ProgressTick::{speed_fast_bps, speed_slow_bps}` so `DomainEvent` implements `Eq` and never emits JSON `null` into SQLite.
   - Change `DomainEvent::DownloadFailed { error: Box<ApiError> }` so `size_of::<DomainEvent>()` shrinks from `>= 144 B` to `<= 88 B`.
3. **`AppConfig` Validation, `ConfigManager` Key Parity & `idle_timeout_secs` Wiring (`crates/vortex-application/src/config.rs` — `C1-072`):**
   - Decouple `config.toml` partial-default persistence (`AppConfigTomlWire` with `#[serde(default)]` inside `vortex-storage/src/config_manager.rs`) from strict IPC/runtime `AppConfig` (`#[serde(try_from = "AppConfigWire")]` calling `validate(TraceId::new())`).
   - Harden `AppConfig::validate(&self, trace_id: TraceId)` to check all `7` missing invariants:
     1. `schema_version == CURRENT_CONFIG_SCHEMA_VERSION` (`1`) — reject `0` or future incompatible versions (`ErrorCode::DbCorruptOrIncompatible`);
     2. `default_download_dir`: reject empty, relative (`!is_absolute()`), `Component::ParentDir` (`..`), UNC (`\\server\share`), Win32 device (`\\.\` / `\\?\` non-canonical), and interior `\0` (`ErrorCode::SecPolicyViolation`);
     3. `global_speed_limit_bps`: reject `Some(0)` (require `None` or `Some(1..=SafeJsUint::MAX)`);
     4. `capture_rules`: validate `min_file_size_bytes` in `1..=10_737_418_240` (`10 GiB`), cap `extensions.len() <= 256`, `mime_types.len() <= 256`, `excluded_hosts.len() <= 512`, reject empty strings, CTLs, and bare `"*"` / `"."`;
     5. Align `checkpoint_interval_secs` doc & bound uniformly to `5..=120`;
     6. Replace CWD-relative `PathBuf::from("Downloads")` fallback in `AppConfig::default()` with `%LOCALAPPDATA%\Vortex\Downloads` (via `LOCALAPPDATA` / `std::env::temp_dir().join("VortexDownloads")`, always absolute);
     7. Propagate caller `TraceId` into every validation `VortexError`.
   - **Wire `idle_timeout_secs` & Sync `KNOWN_TOP_LEVEL_CONFIG_KEYS`:** Add `HttpClientConfig::idle_timeout_secs` (`Duration::from_secs(cfg.idle_timeout_secs)`) read dynamically via `Arc<dyn ConfigWatch>` / `Arc<ConfigManager>` in `vortex-net` stall watchdogs; add `"auto_scale_connections"`, `"enable_http2"`, `"allow_private_network"`, and `"pause_on_metered_network"` to `KNOWN_TOP_LEVEL_CONFIG_KEYS` in `vortex-storage/src/config_manager.rs`; document `FeatureFlags` as reserved Phase 3–4 toggles gated by explicit `#[doc = "Reserved kill-switch; read by feature_enabled()"]` and wire `enable_youtube_hybrid` into `VortexMediaEngineAdapter` (default `true` so existing media inspection works while honoring the kill-switch!).
4. **Non-Split Specta DTOs & `media_port` Exports (`crates/vortex-application/src/{config,dto,ports,media_port}.rs` — `C1-073`):**
   - Replace every `#[cfg_attr(feature = "specta", specta(type = f64))]` (`26` sites across `config.rs`, `dto.rs`, `ports.rs`) with `SafeJsUint` / `Option<SafeJsUint>` / `SafeJsInt` / `Option<SafeJsInt>`.
   - Strip `#[serde(default)]` from IPC DTOs (`AppConfig`, `CaptureRulesConfig`, `FeatureFlags`, `ProgressSnapshotDto`, `DownloadDetailsDto`, `AddDownloadPreviewDto`, `StagedDownloadDto`) — all `13` `_Serialize | _Deserialize` splits collapse to single interfaces.
   - Standardize `ClipboardUrlDetectedDto` to `snake_case` (matching all 18 other `dto.rs` structs; zero casing drift!).
   - Derive `#[cfg_attr(feature = "specta", derive(specta::Type))]` on all `media_port.rs` DTOs (`MediaSourceKind`, `MediaStreamOptionDto`, `MediaSubtitleOptionDto`, `MediaPlaylistEntryDto`, `MediaBatchDispatchRequestDto`, `MediaInspectResultDto`, `MediaDownloadDispatchAckDto`, `MediaDetectedNoticeDto`) using `SafeJsUint` for `approx_size_bytes`, `duration_secs`, and `size_bytes`.
   - Register `ProgressSnapshotDto`, `PostActionCountdownDto`, `StagedChangedEventPayload`, and `ClipboardUrlDetectedDto` via `tauri-specta` `.events(...)` (`§2.2.5`) so `0` dead `specta::Type` derives remain.
5. **Application Completion, Narrow-Update & Canonicalization Guards (`crates/vortex-application/src/use_cases.rs` — `C1-083`):**
   - `verify_download_checksum`: assert `matches!(dl.state, DownloadState::Completed { .. })` (else return `ErrorCode::SecPolicyViolation` / invalid-state error); after hashing, persist via a narrow atomic `download_repo.update_verified_checksum(id, matched.then_some(expected), now_ms, trace_id)` SQL `UPDATE downloads SET expected_hash = ?, verified_checksum = ?, updated_at_ms = ? WHERE id = ? AND state_slug = 'completed'` (returns `0` rows affected if deleted mid-hash — **zero resurrection, zero active-segment overwrite, and clears stale verified badge on mismatch**!).
   - `open_downloaded_file`: require `matches!(dl.state, DownloadState::Completed { .. })` before calling `platform.open_file_safely`.
   - `open_external_url` / `open_download_referrer`: validate URLs via BP01's `CanonicalUrl::parse_http` (strictly `http`/`https` plus the exact OS settings allowlist `"ms-settings:dateandtime"` / `"windowsdefender://threat"` — rejecting `ftp://`/`ftps://` consistently with `windows_os.rs`).
   - `add_download`: prefer `cmd.file_name.or_else(|| staged_opt.as_ref().map(|s| s.suggested_file_name.clone())).or_else(|| staged_opt.as_ref().and_then(|s| s.info.suggested_filename.clone()))` so browser `suggested_name` is never dropped; run `UrlCanonicalizer::canonicalize` when `staged_id.is_none()`.
   - `handoff_from_browser`: call `check_duplicate(&info.final_url, Some(&clean_base), trace_id)` and persist `info.final_url` as `effective_url` (`resource.final_url = Some(info.final_url)` while keeping `resource.url = cmd.url` for provenance).

---

#### 2.1.6 `@vortex/protocol`, `DownloadBatch`, `DiagnosticsDumpReq` & `21 / 21` Golden Fixtures (`C4-035`, `C3-062`, `C3-065`)

1. **`packages/protocol/src/index.ts` & `validators.ts` (`C4-034`, `C4-035`):**
   - Export all missing protocol constants matching `crates/vortex-ipc/src/validation.rs`:
     `MAX_HEADER_NAME_BYTES = 256`, `MAX_ENVELOPE_ID_BYTES = 64`, `MAX_MEDIA_FORMAT_ID_BYTES = 128`, `MAX_SUBTITLE_LANGS = 16`, `MAX_SUBTITLE_LANG_BYTES = 32`, `MAX_BATCH_LINKS = 500`, `MAX_BATCH_ENVELOPE_BYTES = 900 * 1024`, `MAX_SAFE_JS_UINT = 9_007_199_254_740_991`.
   - Export runtime frozen taxonomy sets (`ERROR_CODE_SET: ReadonlySet<ErrorCode>`, `ERROR_CATEGORY_SET: ReadonlySet<ErrorCategory>`, `RECOVERABILITY_KIND_SET: ReadonlySet<RecoverabilityKind>`, `SUGGESTED_ACTION_SET: ReadonlySet<SuggestedAction>`) and type guards (`isErrorCode`, `isErrorCategory`, `isRecoverabilityKind`, `isSuggestedAction`) consumed by `apps/desktop/ui` (`C4-012`) and `extension/` (`C4-052`).
   - Unify `ApiError.recoverability` to the exact tagged discriminated union matching `crates/vortex-error` (`C4-034`):
     ```ts
     export type Recoverability =
       | { readonly kind: "Transient"; readonly retryAfterMs?: number }
       | { readonly kind: "UserActionRequired" }
       | { readonly kind: "Permanent" }
       | { readonly kind: "SelfHealed" }
       | { readonly kind: "IsolatedBug" };

     export interface ApiError {
       readonly code: ErrorCode;
       readonly category: ErrorCategory;
       readonly recoverability: Recoverability;
       readonly userMessageKey: string;
       readonly messageParams: Readonly<Record<string, string>>;
       readonly suggestedActions: readonly SuggestedAction[];
       readonly technicalDetail: string;
       readonly traceId: string;
     }
     ```
   - Narrow `MediaStreamOption.container` to `"mp4" | "mkv" | "mp3" | "m4a" | "webm" | "opus" | "ogg" | "ts"` (removing `(string & {})` escape hatch).
   - Rewrite `isAllowedTransferUrl(rawUrl: string): boolean` & add `utf8ByteLength(s: string)` + `truncateUtf8Safe(s: string, maxBytes: number)` (shared with `extension/` `C4-047`/`C4-051`!):
     - Reject any ASCII control char (`0x00..=0x1f`, `0x7f`) **before** trimming (parity with `validation.rs:213` `contains_ctl`);
     - Reject leading/trailing `\\` or `//`, measure UTF-8 byte length via singleton `TextEncoder` (`1..=MAX_URL_BYTES`);
     - Parse via `new URL(trimmed)` (for `ftps://`, shadow-parse via `https://` replacement matching BP01's `CanonicalUrl`), enforce protocol in `{ "http:", "https:", "ftp:", "ftps:" }`, non-empty `hostname`, `username === "" && password === ""` (userinfo phishing block), and port `!== "0"`.
2. **`crates/vortex-ipc/src/{server,json_bridge*,validation,framing}.rs` (`C3-062`, `C4-034`):**
   - **Capabilities & `DownloadBatch` / `DiagnosticsDumpReq` (`server.rs`):**
     - Add `"batch-grabber"` to `CORE_CAPABILITIES`.
     - Store `negotiated_caps: BTreeSet<String>` on the per-connection state struct (`IpcConnectionState`). Gate outbound pushes (`AppEvent::ConfigChanged` requires `"handoff"` or `"settings-sync"`; `AppEvent::LinkRefreshRequested` requires `"link-refresh"`) and inbound RPC dispatch (`DownloadBatch` requires `"batch-grabber"`, `DiagnosticsReq` requires `"diag-dump"`, `Media*` requires `"media"`, `LinkRefreshCand` requires `"link-refresh"`).
     - Add `validate_download_batch(batch: &proto::DownloadBatch, trace_id)` enforcing `1..=MAX_BATCH_LINKS` (`500`) items and validating every item via `validate_download_handoff`.
     - Handle `Body::DownloadBatch(batch)`: dispatch each validated item sequentially/bounded into `app.handoff_from_browser` (force `auto_start = false` for batch security unless explicitly single safe item, aggregate accepted count / first `download_id`, and return `DownloadHandoffAck { accepted: accepted_count > 0, download_id, duplicate_found, fallback_to_browser: false, fallback_reason }`).
     - Handle `Body::DiagnosticsReq(req)`: clamp `max_entries` to `1..=2_000`, fetch redacted recent logs via `app.recent_logs(limit)` formatted as JSONL (`<= 900 KiB` cap), and reply with `Body::DiagnosticsResp`.
     - Handle inbound `Body::SettingsChanged(s)` (paired with `C4-041`!): when the extension updates capture rules or language via Popup/Options and sends `settings.changed` with negotiated `"handoff"`, validate `CaptureRulesConfig` via `AppConfig::validate` and persist via `app.update_capture_rules_and_language(...)` so Core stays the single source of truth across SW wakes!
   - **Strict Channel A JSON Codec (`json_bridge.rs`, `json_bridge_link_refresh.rs`, `json_bridge_media.rs` — `C4-034`, `C3-062`):**
     - Replace ad-hoc `json!({...})` null-emitting maps with typed serde structs using `#[serde(skip_serializing_if = "Option::is_none")]` on every optional field (`openUrl`, `language`, `captureRules` -> reject missing `captureRules` on `HelloAck`/`SettingsChanged` or serialize default; reject missing `candidate` on `LinkRefreshCandidate` with `VTX-IPC-003` instead of emitting `null`).
     - Encode `Body::Error(e)` with tagged `recoverability: { "kind": e.recoverability, "retryAfterMs"?: ... }` (omitting `retryAfterMs` when `None`), matching Channel C verbatim!
     - Remove `#[serde(default)]` from strict request payload structs so empty `{}` payloads fail fast with `VTX-IPC-003`; remove `.unwrap_or(Value::Null)` error swallowing; eliminate `raw.payload.clone()` on unknown types by routing via `match raw.msg_type.as_str()` directly into `decode_link_refresh_json` / `decode_media_json`.
   - **Strict `proto_error_to_api` (`framing.rs`):** Return `Err(IpcFrameInvalid)` on invalid/nil `trace_id`, mismatched `wire.category != code.category().as_str()`, or unrecognized `suggested_actions` entries (matching its doc comment).
3. **`21 / 21` Frozen Golden Fixtures & Real Named-Pipe Tests (`crates/vortex-ipc/tests/` — `C3-065`):**
   - Freeze all **`21 / 21`** `Envelope.body` variants in `crates/vortex-ipc/tests/golden/v1_<variant>.bin` AND `v1_<variant>.json` with **every optional proto3 field explicitly populated** (`cookies`, `incognito = true`, `auto_start = true`, `language = Some("ar")`, `retry_after_ms = Some(1500)`, etc.).
   - Verify bidirectional equivalence in `golden_wire.rs`: `decode(v1_<x>.bin) == json_bytes_to_proto_envelope(v1_<x>.json)` AND `proto_envelope_to_json_bytes(decode(v1_<x>.bin))` parses cleanly under `@vortex/protocol` (cross-checked in `packages/protocol/src/protocol.test.ts`!).
   - Upgrade `bridge_and_pipe_roundtrip.rs` to spin up a real `spawn_ipc_server` over a unique test Named Pipe (`\\.\pipe\vortex-test-<uuid>`) verifying `SyncPipeClient::{send_envelope, recv_envelope, try_clone}`, `MAX_CONCURRENT_PIPE_CLIENTS = 16`, `DownloadBatch`, `DiagnosticsDumpReq`, capability rejection, and RAII `tempfile::TempDir` in `media_ipc_roundtrip.rs`.

---

#### 2.1.7 Exact File-by-File Surgical Implementation Plan (`§2.1` — `16` IDs)

| Target File | Action | Defects | Est. Prod LOC (Before → After) | Surgical Changes |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-ipc/src/validation.rs` | Modify | `C3-059`, `C3-062` | `414 → 480` | Add zero-dep const-time `ValidatedUuidStr`; update `validate_link_refresh_candidate` to return `ValidatedUuidStr` (`to_uuid()` under `#[cfg(feature = "server")]`); add `MAX_BATCH_LINKS = 500` & `validate_download_batch`. |
| `crates/vortex-ipc/src/lib.rs` & `tests/link_refresh_ipc.rs` | Modify | `C3-059`, `C3-065` | `57 → 60` | Re-export `ValidatedUuidStr` & `validate_download_batch`; replace `uuid::Uuid::now_v7()` in client tests with RFC 9562 literal UUIDs so `--no-default-features --features client` compiles & passes. |
| `crates/vortex-error/src/safe_int.rs` | **Create** | `C1-006`, `C1-073` | `0 → 145` | Implement `SafeJsUint` (`0..=2^53 - 1`), `SafeJsInt`, `Serialize`/`Deserialize` bounds validation, and `specta::Type` (`<u32>::definition` non-null `number`). |
| `crates/vortex-error/src/codes.rs` | Refactor | `C1-001`, `C1-002`, `C1-005`, `C1-006`, `C1-008`, `C1-009` | `665 → 285` | Replace 8 parallel tables with declarative `define_error_codes!` macro (`29` variants, `COUNT`, `ALL`, `ordinal()`, `concat!("errors.", $wire)`, `&'static [SuggestedAction]`); set `DbCorruptOrIncompatible` default to `UserActionRequired`; enforce strict `Recoverability::from_wire` & strip `#[serde(alias)]`. |
| `crates/vortex-error/src/{lib,api_error}.rs` | Modify | `C1-001`, `C1-002`, `C1-008`, `C1-009` | `254 → 240` | Re-export `UnknownEnumValueError`, `SafeJsUint`, `SafeJsInt`; remove SQLite `#[serde(alias)]` from `ApiError`; use `Cow<'static, str>` / `Cow<'static, [SuggestedAction]>` (`0` hot-path allocs); format `message_params` in `Display`. |
| `crates/vortex-domain/src/value_objects.rs` | Modify | `C1-037` | `961 → 640` *(extract `ids.rs`/`checksum.rs`)* | Enforce private fields + `#[serde(try_from)]` on `DownloadId`, `EventId` (+ `parse`/`as_uuid`), `QueueId`, `CategoryId`, `WorkerId` (`1..=32`), `Checksum`, `Timestamps`. |
| `crates/vortex-domain/src/events.rs` | Modify | `C1-042` | `176 → 220` | Add `NonNanF64` for `ProgressTick::{speed_fast_bps, speed_slow_bps}`, derive `Eq` on `DomainEvent`, and box `ApiError` in `DownloadFailed`. |
| `crates/vortex-application/src/config.rs` & `crates/vortex-storage/src/config_manager.rs` | Modify | `C1-072`, `C1-073` | `265 → 310` | Add `#[serde(try_from = "AppConfigWire")]` + full `validate(trace_id)` (`schema_version`, `default_download_dir`, `capture_rules`, `global_speed_limit_bps`); move TOML `#[serde(default)]` into `config_manager.rs` (`AppConfigTomlWire`); sync all 4 missing `KNOWN_TOP_LEVEL_CONFIG_KEYS`; wire `idle_timeout_secs` & `enable_youtube_hybrid`. |
| `crates/vortex-application/src/{dto,ports,media_port}.rs` | Modify | `C1-073` | `508 → 490` | Replace all `specta(type = f64)` with `SafeJsUint`/`SafeJsInt`; remove IPC `#[serde(default)]` (eliminating all 13 `_Serialize \| _Deserialize` splits); align `ClipboardUrlDetectedDto` to `snake_case`; derive `specta::Type` on all `media_port.rs` DTOs (including BP03's `MediaPlaylistEntryDto` & `MediaBatchDispatchRequestDto`). |
| `crates/vortex-application/src/use_cases.rs` | Modify | `C1-083` | `1839 → 1860` *(BP05 Wave 5 splits)* | Guard `Completed` state in `verify_download_checksum` & `open_downloaded_file`; use narrow `update_verified_checksum` DB update; enforce `parse_http` in `open_external_url`; preserve browser `suggested_file_name`; run `UrlCanonicalizer` on direct adds; deduplicate on `final_url`. |
| `packages/protocol/src/{index,validators}.ts` & `protocol.test.ts` | Modify / **Create** | `C4-034`, `C4-035` | `299 → 440` *(2 files)* | Unify tagged `Recoverability` on `ApiError`; export all IPC byte/count limits & runtime taxonomy `Set`s; rewrite `isAllowedTransferUrl` with `TextEncoder` UTF-8 bytes & CTL/userinfo/port-`0`/host checks + `truncateUtf8Safe`; cross-validate `21 / 21` golden fixtures in `protocol.test.ts`. |
| `crates/vortex-ipc/src/{json_bridge,json_bridge_link_refresh,json_bridge_media,framing,server}.rs` | Modify | `C3-062`, `C4-034` | `584 → 560` *(split `batch_rpc.rs`)* | Omit absent `Option`s (`skip_serializing_if`); emit unified tagged `Recoverability` JSON; reject missing required fields/invalid `trace_id`/mismatched `category`; store `negotiated_caps`; add `"batch-grabber"` + `DownloadBatch` (`<= 500`), `DiagnosticsDumpReq`, and inbound `SettingsChanged` sync. |
| `crates/vortex-ipc/tests/{golden_wire,bridge_and_pipe_roundtrip,media_ipc_roundtrip}.rs` & `golden/*` | Modify / **Create** | `C3-065` | `tests` | Freeze all `21 / 21` `.bin` + `.json` golden fixtures with optional fields set; add real Named Pipe `spawn_ipc_server` + `SyncPipeClient` concurrency tests; use RAII `tempfile::TempDir`. |

---

### 2.2 Wave 4 — Tauri Runtime Wiring & Strict `tauri-specta` TypeScript Bridge (`6` IDs: `C4-005`, `C4-007`, `C4-010`, `C4-011`, `C4-012`, `C4-013`)

#### 2.2.1 Formal Runtime Wiring, Blocking-Isolation & Zero-Drift Bridge Invariants

| Invariant ID | Formal Guarantee | Verification Mechanism |
| :--- | :--- | :--- |
| **`INV-T01` (`C4-005`)** | **Live OS Telemetry, 15s Deletion Reaper & Dynamic Config Propagation:** `spawn_connectivity_monitor` probes real Win32 `INetworkListManager::GetConnectivity` (on BP02's dedicated MTA COM thread — NEVER `Arc::new(|| true)`). The `15s` reaper calls `purge_expired_deletions`, `evict_expired_staged_probes`, and `evict_expired_link_refresh_sessions`. `HttpByteSource`, `FtpByteSource`, `MediaToolchainManager`, `VortexMediaEngineAdapter`, and `spawn_disk_space_monitor` subscribe to a live `watch::Receiver<Arc<AppConfig>>` so `cmd_update_settings` takes effect immediately with zero restart. | Unit/integration test flipping fake connectivity probe, advancing clock past `6s` undo + `15s` reaper, and updating `default_download_dir` live. |
| **`INV-T02` (`C4-005`)** | **Targeted Window Delivery & Localized Native Chrome:** Every `AppEvent` (`ProgressBatch`, `Domain`, `StagedDownloadsChanged`, `BringToFront`, `PostActionCountdown`, `PostActionCancelled`, `MeteredNetworkChanged`, `ClipboardUrlDetected`, `LowDiskSpace`, `ConnectivityChanged`, `ConfigChanged`, `MediaDetected`, `LinkRefreshRequested`) is routed cleanly via `emit_to("main" \| "confirm", ...)` (zero over-broad `.emit()` leaking events to `confirm`). Tray menu/tooltip, confirm window title, and completion toast (displaying sanitized filename, never UUID) localize dynamically via `AppConfig.language` (`en` / `ar`) and label speeds honestly in `MiB/s` (`UX-M09`). | Rust unit tests over `localize_native_chrome("en" \| "ar", ...)` and event routing matrix. |
| **`INV-T03` (`C4-007`)** | **Zero Blocking Syscalls on Tokio Async Workers & Single-Flight Modal Picker:** All Win32/FS/Registry commands (`cmd_free_disk_bytes`, `cmd_repair_browser_bridge`, `cmd_open_external_url`, `cmd_open_download_referrer`, `cmd_open_downloaded_file`, `cmd_reveal_in_folder`) execute inside `tokio::task::spawn_blocking` (or BP01's `StaComDispatcher`). `cmd_pick_folder` enforces an `AtomicBool` single-flight guard, passes the calling `WebviewWindow`'s `HWND` as modal owner, and rejects non-UTF-8/invalid paths explicitly (zero lossy `.display()`). | Async runtime stall check + concurrent double-call `cmd_pick_folder` test. |
| **`INV-T04` (`C4-007`)** | **Strict Command Validation & Single `TraceId`:** `AddDownloadRequestDto` carries optional `queue_id` and `priority`; invalid `category_id`, `queue_id`, `save_dir` (relative/UNC), or `DownloadId` UUID fails fast with `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`, never `ResNotFound`), zero raw input echoed in `technical_detail`, and one unified `TraceId` per command invocation. Manifest checksum parsing resolves filename from `req.file_name` OR the staged probe's `suggested_file_name`. | Rust command unit tests asserting `SecPolicyViolation`, redacted detail, and matching `trace_id`. |
| **`INV-T05` (`C4-010`, `C4-011`)** | **Failing Compile-Time Contract Gate & Zero-Hand-Duplication Bridge:** `apps/desktop/ui/src/bindings/contracts.ts` enforces `const _assert...: AssertExact<A, B> = true;` across `ErrorCode`, `ErrorCategory`, `Recoverability`, `SuggestedAction`, `ApiError`, and `Priority` (a mismatch is a hard `tsc --noEmit` compile error, NOT a silent `never` alias). `vortexApi` routes 100% of commands through `generated.ts::commands` and all `8+` runtime events through `tauri-specta` typed `generated.ts::events`, normalizing every command rejection through `normalizeApiError`. | Deliberate negative-type `@ts-expect-error` test in `contracts.test.ts` + `tsc --noEmit`. |
| **`INV-T06` (`C4-011`, `C4-012`, `C4-013`)** | **Read-Only CI Export Check, Hardened `normalizeApiError`, Wired Queue/Post-Action UI & Zero Prod Mocks:** `export_specta_typescript_bindings_to_ui` asserts `generated == committed` without mutating disk unless `VORTEX_UPDATE_BINDINGS=1` is set. `normalizeApiError` preserves redacted `Error.message`, validates finite `retryAfterMs >= 0` & runtime taxonomy `Set`s, and rejects array `messageParams`. `generateDemoSegmentMap` guards `NaN`/fractional counts. All 10 unwired commands (`cmd_check_duplicate`, `cmd_cancel_download`, `cmd_list_queues..cmd_cancel_post_action`) are wired in UI, `devMock.ts` is strictly behind `if (import.meta.env.DEV)` (tree-shaken to `0 B` in prod `dist/`), and `vite.config.ts` sets `strictPort: true`. | `cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked` (clean `git diff`) + `dist/` bundle grep verifying `0` `DEMO_FALLBACK_DOWNLOADS` strings. |

---

#### 2.2.2 Architectural Trade-Off Matrices (`§2.2`)

| Decision Axis | Option A | Option B | Option C (Chosen) | Trade-Off Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Live `AppConfig` Hot-Reload Fan-Out (`C4-005`)** | Mutate `RwLock<AppConfig>` checked on every HTTP packet | Recreate entire `EngineSupervisor` on every settings save (interrupts active transfers) | **Publish immutable `Arc<AppConfig>` through `tokio::sync::watch::Sender<Arc<AppConfig>>` read at connection-dial / disk-poll / media-dispatch boundaries** | Wait-free `borrow()` reads (`O(1)` atomic load), zero active-transfer disruption, immediate propagation of `default_download_dir`, `min_free_disk_bytes`, `allow_private_network`, `enable_http2`, and `idle_timeout_secs`. |
| **Compile-Time TS Contract Gate (`C4-010`)** | `export type _Check = AssertExact<A, B>` (current code — silently aliases `never` and exits `0`!) | Runtime-only JSON schema validation in Vitest | **`type AssertExact<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : never;` instantiated as `const _check: AssertExact<A, B> = true;`** | Exact structural + modifier (`readonly`/optional) equality check that **fails `tsc --noEmit` immediately** with zero runtime cost. |
| **DEV Preview Fallback (`C4-013`)** | Keep inline fallback inside `client.ts` (ships `> 250` LOC fake data into prod `.exe` WebView2!) | Remove browser preview completely (degrades `pnpm preview:ui` workflow) | **Dynamic `import.meta.env.DEV` guard lazily importing `./devMock.js` only when `import.meta.env.DEV && !isTauriRuntime()`; in production builds, missing `__TAURI_INTERNALS__` throws a typed `VTX-IPC-001` `ApiError`** | Vite dead-code-eliminates `devMock.ts` completely (`0` bytes in `apps/desktop/ui/dist/`), prevents production fail-open to fabricated checksums/downloads, and preserves full dev/Vitest preview ergonomics. |

---

#### 2.2.3 Tauri Runtime Wiring, Live Reload & Localized Native Chrome (`C4-005`)

- **`apps/desktop/src-tauri/src/bootstrap.rs`:**
  1. **Connectivity Monitor:** Replace `Arc::new(|| true)` (`bootstrap.rs:274`) with `platform.connectivity_probe()` backed by `vortex-platform`'s MTA `INetworkListManager::GetConnectivity` (`NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET | LOCALNETWORK` when `allow_private_network` is true).
  2. **15s Reaper Completeness:** Inside the `15s` reaper task (`293-311`), invoke `reaper_app.purge_expired_deletions(TraceId::new()).await`, `reaper_app.evict_expired_staged_probes().await`, and `reaper_app.evict_expired_link_refresh_sessions().await` on every tick, and execute one final `purge_expired_deletions` during graceful shutdown (`BP02` shutdown barrier) so expired deletions never leak `.vortex`/DPAPI files across restarts.
  3. **Live `AppConfig` Watch:** Expose `cfg_mgr.subscribe() -> watch::Receiver<Arc<AppConfig>>`. Wire the receiver into `HttpByteSource`, `FtpByteSource`, `MediaToolchainManager`, `VortexMediaEngineAdapter`, and `spawn_disk_space_monitor` (which re-anchors its volume watcher whenever `default_download_dir` or `min_free_disk_bytes` changes!).
  4. **Explicit Boot Recovery & Observability Surfacing:** Record `(obs_ok, recovered_cfg, db_recovered, heal_report, native_host_err)` into a `BootDiagnosticsNotice` exposed via `HealthStatusDto` and emitted once `"main"` mounts; remove `main.rs:194` silent `"S-1-5-21-LOCAL"` SID fallback (fail fast consistently with `bootstrap.rs:314`, with `#[cfg(any(test, debug_assertions))]` gate on `VORTEX_PIPE_SID_OVERRIDE` per BP01).
- **`apps/desktop/src-tauri/src/events.rs` (New — keeps `main.rs <= 350` LOC):**
  1. **Typed `tauri-specta` Event Structs (`8` core + `5` previously dropped = `13` typed events):**
     ```rust
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct ProgressBatchEvent(pub Vec<ProgressSnapshotDto>);
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct DomainChangedEvent { pub download_id: String, pub state_slug: String }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct StagedChangedEvent(pub StagedChangedEventPayload);
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct OpenUrlEvent { pub url: String }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct PostActionCountdownEvent(pub PostActionCountdownDto);
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct PostActionCancelledEvent { pub queue_id: String }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct MeteredNetworkChangedEvent { pub metered: bool }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct ClipboardUrlDetectedEvent(pub ClipboardUrlDetectedDto);
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct StateResyncRequiredEvent { pub skipped: u32 } // BP02 DualPlaneEventBus lag handshake!
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct LowDiskSpaceEvent { pub volume: String, pub free_bytes: SafeJsUint, pub required_bytes: SafeJsUint }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct ConnectivityChangedEvent { pub online: bool }
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct ConfigChangedEvent(pub AppConfig);
     #[derive(Debug, Clone, Serialize, Deserialize, specta::Type, tauri_specta::Event)]
     pub struct MediaDetectedEvent(pub MediaDetectedNoticeDto);
     ```
  2. **Window-Targeted Delivery (`emit_to`):** Emit `StagedChangedEvent` to `"main"` AND `"confirm"` (when open); emit all other 12 events strictly via `emit_to("main", ...)`. When `AppEvent::ClipboardUrlDetected` arrives while `"main"` is closed, store latest pending notice in a 1-slot `PendingClipboardNotice` buffer drained on `"main"` mount (matching BP02's `take_pending_open_urls`).
  3. **Localized Native Chrome & Honest `MiB/s` Tooltip:** Helper `native_chrome_strings(lang: &str)` returns strictly English (`"en"`) or Arabic (`"ar"`) strings for tray menu (`Open Vortex` / `فتح Vortex`, `Pause All` / `إيقاف الكل مؤقتاً`, `Exit Safely` / `خروج آمن`), confirm window title (`Vortex — Confirm Download` / `Vortex — تأكيد التحميل`), live tray tooltip (`Vortex — {active} active · {mib_s:.2} MiB/s`), and completion toast (looking up sanitized `dl.file_name` — NEVER raw UUID — and updating tray menu labels on `AppEvent::ConfigChanged`!).

---

#### 2.2.4 Non-Blocking Tauri Commands, Modal `HWND` & Strict Validation (`C4-007`)

- **Shared Helpers (`apps/desktop/src-tauri/src/command_helpers.rs` — New, `<= 120` LOC):**
  - `parse_download_id(raw: &str, trace_id: TraceId) -> Result<DownloadId, ApiError>` returning `ErrorCode::SecPolicyViolation` with static sanitized detail `"Invalid DownloadId UUID format"` (zero raw input echo!).
  - `parse_queue_id(raw: &str, trace_id: TraceId) -> Result<QueueId, ApiError>` propagating the caller's exact `trace_id`.
  - `validate_optional_save_dir(raw: Option<String>, trace_id: TraceId) -> Result<Option<PathBuf>, ApiError>` rejecting relative, `..`, UNC, and `\0` paths before touching disk.
- **`AddDownloadRequestDto` (`commands.rs:35-52`):** Add `pub queue_id: Option<String>` and `pub priority: Option<Priority>`. Reject invalid `category_id` or `queue_id` explicitly (no `.ok()` silent drop!). When `req.expected_checksum` is a manifest and `req.file_name` is `None`, resolve the staged entry's `suggested_file_name` before invoking `parse_checksum_manifest`.
- **Blocking Offload & Owner `HWND` (`commands.rs`):**
  - Wrap `cmd_free_disk_bytes` (validating non-empty non-UNC path first, returning `Result<Option<SafeJsUint>, ApiError>` instead of `f64`), `cmd_repair_browser_bridge`, `cmd_open_external_url`, `cmd_open_download_referrer`, `cmd_open_downloaded_file`, and `cmd_reveal_in_folder` in `tokio::task::spawn_blocking` (delegating shell/dialog calls to BP01's `StaComDispatcher`).
  - `cmd_pick_folder(window: tauri::WebviewWindow, state: State<'_, CoreState>, initial_dir: Option<String>)`:
    - First runs BP01 `authorize_window(&window, WindowRole::MainOrConfirm, tid)?`;
    - Acquires `static PICKER_IN_FLIGHT: AtomicBool` (`compare_exchange(false, true)` with RAII reset guard; concurrent clicks return `Ok(None)` immediately instead of spawning duplicate unowned dialogs);
    - Extracts owner `HWND` via `window.hwnd()` (`#[cfg(windows)]`) and passes it into `IFileOpenDialog::Show(owner_hwnd)`;
    - Converts returned `PathBuf` strictly via `p.into_os_string().into_string()` returning `ErrorCode::SecPolicyViolation` on unpaired UTF-16 surrogates (never lossy `display()`).
  - Register `cmd_take_pending_open_urls` (BP02 handshake) and `cmd_set_download_speed_limit` (BP03 handshake) on `build_specta_builder()`.

---

#### 2.2.5 Strict `tauri-specta` TypeScript Bridge, `AssertExact`, Hardened Normalizer & Production Bundle Hygiene (`C4-010`, `C4-011`, `C4-012`, `C4-013`)

1. **Read-Only CI Export Test (`apps/desktop/src-tauri/src/commands.rs:629-661` — `C4-011`):**
   - Render `build_specta_builder().export_str(exporter)` into an in-memory `String` normalized to LF.
   - If `std::env::var_os("VORTEX_UPDATE_BINDINGS").is_some()`, write to `apps/desktop/ui/src/bindings/generated.ts`; otherwise read the committed file and assert `actual == expected` with an actionable diff message (`"generated.ts drifted — run VORTEX_UPDATE_BINDINGS=1 cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui"`).
   - Assert zero occurrences of `_Serialize`, `_Deserialize`, or `: number | null` on non-optional fields (`checkpoint_interval_secs`, `idle_timeout_secs`, `min_free_disk_bytes`, `downloaded_bytes`, `created_at_ms`), and assert all 13 typed `events.*` listeners are emitted.
2. **Modular `apps/desktop/ui/src/bindings/` Architecture (`C4-010`, `C4-012`, `C4-013` — shrinks `client.ts` from `1,197` LOC to `~280` LOC!):**
   - `bindings/contracts.ts` (`<= 80` LOC):
     ```ts
     export type AssertExact<A, B> =
       (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : never;

     // Every assignment below FAILS `tsc --noEmit` immediately on ANY single-field or union drift:
     const _assertErrorCode: AssertExact<ProtocolErrorCode, GeneratedErrorCode> = true;
     const _assertErrorCategory: AssertExact<ProtocolErrorCategory, GeneratedErrorCategory> = true;
     const _assertRecoverability: AssertExact<ProtocolRecoverability, GeneratedRecoverability> = true;
     const _assertSuggestedAction: AssertExact<ProtocolSuggestedAction, GeneratedSuggestedAction> = true;
     const _assertApiError: AssertExact<ProtocolApiError, GeneratedApiError> = true;
     const _assertPriority: AssertExact<GeneratedPriority, "low" | "normal" | "high" | "critical"> = true;
     void [_assertErrorCode, _assertErrorCategory, _assertRecoverability, _assertSuggestedAction, _assertApiError, _assertPriority];
     ```
   - `bindings/errorNormalizer.ts` (`<= 140` LOC — `C4-012`):
     - If `raw instanceof Error`: extract `redactClientText(raw.message)` into `technicalDetail` (never discarded as `""`!).
     - Validate `code` via `isErrorCode`, `category` via `isErrorCategory` (defaulting to `code`'s owning category), `recoverability.kind` via `isRecoverabilityKind`, `retryAfterMs` via `typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= MAX_SAFE_JS_UINT`, `suggestedActions` via `Array.isArray` + `isSuggestedAction` filter (falling back to `["CopyDiagnostics"]` when empty/all-invalid), and `messageParams` via `typeof rawParams === "object" && rawParams !== null && !Array.isArray(rawParams)`.
   - `bindings/client.ts` (`<= 280` LOC — `C4-010`, `C4-013`):
     - Re-export canonical DTO types **directly from `./generated.js`** (`DownloadSummaryDto`, `AppConfig`, `QueueDto`, `UpsertQueueCommand`, `Priority` = lowercase `"low" | "normal" | "high" | "critical"`, etc. — deleting all `25+` hand-duplicated interfaces!).
     - Wrap every call via `async function callCmd<T>(fn: () => Promise<T>): Promise<T> { try { return await fn(); } catch (err) { throw normalizeApiError(err); } }` calling `generated.ts::commands.*` directly (including `cmdCheckDuplicate`, `cmdCancelDownload`, all `8` queue/post-action commands, `cmdTakePendingOpenUrls`, and `cmdSetDownloadSpeedLimit`) and normalizing every `DownloadSummaryDto` error payload (including `addDownload` and `undoRemoveDownload`).
     - Expose typed event subscriptions delegating directly to `generated.ts::events.*` (including `onPostActionCountdown`, `onPostActionCancelled`, `onMeteredNetworkChanged`, `onStateResyncRequired`, `onLowDiskSpace`, `onConnectivityChanged`, `onConfigChanged`).
     - Gate preview fallback strictly behind `if (import.meta.env.DEV && !hasTauriInternals()) { const { devVortexApi } = await import("./devMock.js"); ... }` (`0 B` in prod bundle!).
   - `apps/desktop/ui/src/segmentMap.ts` (`C4-012`): Validate `const safeWorkers = Number.isFinite(workerCount) ? Math.max(1, Math.min(32, Math.trunc(workerCount))) : 1;` and guard `head < 512` so `NaN` and fractional inputs (`1.1`) always produce valid 512-bin worker distributions.
   - `apps/desktop/ui/vite.config.ts` (`C4-013`): Set `server: { port: 5173, strictPort: true }` so Vite fails fast instead of drifting to `5174` and breaking Tauri WebView2 navigation allowlists.

---

#### 2.2.6 Exact File-by-File Surgical Implementation Plan (`§2.2` — `6` IDs)

| Target File | Action | Defects | Est. Prod LOC (Before → After) | Surgical Changes |
| :--- | :---: | :--- | :---: | :--- |
| `apps/desktop/src-tauri/src/bootstrap.rs` | Modify | `C4-005` | `487 → 510` | Replace `Arc::new(|| true)` with `INetworkListManager` probe; call `purge_expired_deletions` in `15s` reaper; wire `watch::Receiver<Arc<AppConfig>>` into HTTP/FTP/Media/Disk monitors; propagate boot recovery status. |
| `apps/desktop/src-tauri/src/events.rs` | **Create** | `C4-005`, `C4-011` | `0 → 260` | Define all `13` `tauri_specta::Event` payloads; implement targeted `emit_to("main" \| "confirm")` event loop (consuming BP02 `DualPlaneEventBus::LaggedResyncRequired` -> `StateResyncRequiredEvent`), localized `en`/`ar` tray/toast/window chrome, honest `MiB/s` tooltip, and sanitized filename toast. |
| `apps/desktop/src-tauri/src/main.rs` | Modify | `C4-005`, `C4-011` | `456 → 320` | Mount `specta_builder.mount_events(tauri_app)`; delegate event forwarding to `events.rs`; remove `"S-1-5-21-LOCAL"` fallback; localize initial tray & confirm window title from `AppConfig.language`. |
| `apps/desktop/src-tauri/src/command_helpers.rs` | **Create** | `C4-007` | `0 → 115` | Shared `parse_download_id` (`SecPolicyViolation`, zero input echo), `parse_queue_id(raw, tid)`, `validate_optional_save_dir`, and `AtomicBool` single-flight `FolderPickerGuard`. |
| `apps/desktop/src-tauri/src/{commands,queue_commands,link_refresh_commands}.rs` | Modify | `C4-007`, `C4-011`, `C4-013` | `662 → 580` | Offload all 6 blocking Win32/FS/Registry handlers to `spawn_blocking`; pass owner `HWND` & strict UTF-8 conversion in `cmd_pick_folder`; add `queue_id`/`priority` to `AddDownloadRequestDto` & reject invalid category/queue; register `.events(...)` + `cmd_take_pending_open_urls` + `cmd_set_download_speed_limit`; make `export_specta_typescript_bindings_to_ui` read-only diff-checking unless `VORTEX_UPDATE_BINDINGS=1`. |
| `apps/desktop/ui/src/bindings/{contracts,errorNormalizer,devMock,client}.ts` | **Create** / Refactor | `C4-010`, `C4-011`, `C4-012`, `C4-013` | `1197 → 590` *(4 files, each `<= 280` LOC)* | Add failing `const _assert...: AssertExact<...> = true`; route 100% of calls via `generated.ts::commands` + `events` with `normalizeApiError` rejection wrapping; preserve `Error.message` & validate `retryAfterMs`/taxonomy sets; gate `devMock.ts` strictly under `import.meta.env.DEV` (fixing `queue_id` filter, `cancelDownload`, monotonic UUIDv7). |
| `apps/desktop/ui/src/segmentMap.ts` & `vite.config.ts` | Modify | `C4-012`, `C4-013` | `46 → 52`, `10 → 10` | Guard `NaN`/fractional `workerCount` via `Math.trunc` + bounds clamp; set `server.strictPort = true`. |


---

### 2.3 Wave 4 — React 19 UI Lifecycle, `10 Hz` Zustand Isolation, WAI-ARIA `role="grid"`, WCAG 2.2 AA & Complete Bilingual `i18n` (`14` IDs: `C1-004`, `C4-016`, `C4-019`, `C4-020`, `C4-021`, `C4-023`, `C4-024`, `C4-025`, `C4-028`, `C4-029`, `C4-030`, `C4-031`, `C4-032`, `C4-033`)

#### 2.3.1 Formal React 19 Lifecycle, `10 Hz` Render-Budget, WAI-ARIA 1.2 & WCAG 2.2 AA Invariants

| Invariant ID | Formal Guarantee | Verification Mechanism |
| :--- | :--- | :--- |
| **`INV-U01` (`C4-019`)** | **Zero `<StrictMode>` Listener Leaks & Monotonic Search/Filter Serialization:** Every async Tauri event subscription in React 19 checks a local `disposed` flag upon Promise resolution and immediately invokes `unlisten()` if already unmounted. `refresh()` tags every request with a monotonic `refreshSeq` counter (discarding stale out-of-order responses), combines `searchQuery` + `activeStateFilter` + `activeCategoryFilter` + `activeQueueFilter` into a single atomic IPC transition (never 2–4 overlapping calls), and debounces typing by `150ms`. | React 19 `<StrictMode>` double-mount unit test asserting `1` listener per event + out-of-order Promise resolution race test. |
| **`INV-U02` (`C4-020`)** | **Zero `10 Hz` Root `<App />` Cascade & Bounded Telemetry Memory:** `<App />` NEVER subscribes to `progressBinsById`, `speedHistoryById`, `globalSpeedHistory`, or per-row live `downloaded_bytes`/`speed_bps`. `applyProgressBatch` updates a separate `telemetryById: Record<string, RowTelemetry>` slice in Zustand, consumed exclusively inside memoized `<DownloadGridRow>` cells via `useDownloadRowTelemetry(id)` and `<TopBarTelemetryPill>` via `useGlobalSpeedTelemetry()`. Completed or deleted IDs are evicted immediately (bounded `O(active_downloads)` RAM). | React render-counter test asserting `<App />` and inactive rows render `0` times across `100` consecutive `10 Hz` `applyProgressBatch` ticks. |
| **`INV-U03` (`C4-021`, `C4-032`)** | **WAI-ARIA 1.2 `role="grid"` Virtualized Table & Keyboard Navigation:** `VirtualizedDownloadsTable` renders `role="grid"` (`aria-multiselectable="true"`, `aria-rowcount={items.length}`) → `role="row"` (`aria-rowindex`, `aria-selected`) → `role="gridcell"` separating row content from interactive action `<button>`s (`0` `nested-interactive` violations). Single roving `tabIndex={0}` across visible rows with `ArrowUp`/`ArrowDown`/`Home`/`End`, `Ctrl+Click`/`Shift+Click`/`Ctrl+A` multi-selection, and `Enter` strictly guarded by `ev.target === ev.currentTarget` (opening completed files via `onOpenFile` per `Design-System.md §5.2`). | Mounted `TanStack Virtual` + CSS-loaded `axe-core` (`wcag22aa`, `color-contrast`, `nested-interactive`) test suite (`0` violations). |
| **`INV-U04` (`C1-004`, `C4-023`, `C4-024`, `C4-025`)** | **100% Wired `16 / 16` `SuggestedAction`s, Modal Focus-Trap/Rollback & `LinkRefresh` Lifecycle Hygiene:** Every one of the `16` `SuggestedAction` variants executes a real, error-handled remediation flow (`RestartFromBeginning` resets from byte `0`; `ChangeFolder` invokes `pickFolder` + relocate). `LinkRefreshPanel` cancels active sessions on unmount/download switch and deduplicates `<StrictMode>` `beginLinkRefresh`. `SmartConfirmModal` renders localized `ApiError`s, routes `media_url` clipboard notices to a dedicated media confirm branch (zero false `HtmlTrap`), preserves user edits during in-flight probes, fixes `.tar.gz` restore, and scopes `Escape`. `SettingsModal` previews without mutating persisted state until Save, adds `"system"` theme + 9 missing `AppConfig` controls, and `DiagnosticsPanel` live-polls logs + surfaces `quarantined_records` without nested `role="dialog"`. | Exhaustive `16 / 16` action dispatch unit test + `SmartConfirmModal`, `SettingsModal`, and `DiagnosticsPanel` interaction tests. |
| **`INV-U05` (`C4-016`, `C4-033`)** | **Verified `>= 4.5:1` WCAG 2.2 AA Contrast Across `100%` of `tokens.css` & UI Controls:** All `6` audited `tokens.css` pairs, dark `.vtx-btn-danger` (`--vtx-status-on-danger: #0f1117` = `6.82:1`), and `FileTypeBadge` semantic tokens pass `>= 4.5:1` (`23 / 23` verified pairs). `:focus-visible` outlines (`2px solid var(--vtx-brand-primary); outline-offset: 2px;`) apply uniformly across buttons, rows, inputs, disclosures, and `>= 24×24px` `.vtx-chip-remove` targets without `outline: none` High-Contrast breakage. Unified `DOWNLOAD_ROW_HEIGHT_PX = 56` and `RADIUS_PX = { control: 8, card: 10, modal: 14, pill: 9999 }`. Inline bootstrap script in `index.html` applies persisted `theme`/`lang`/`dir` before first paint (`0` FOUC) with `color-scheme: dark \| light`. | `packages/design-tokens/src/contrast.test.ts` parsing `tokens.css` directly (hex + `rgba` alpha-blending + `oklch`) + strict `/^[0-9a-fA-F]{6}$/` hex validator. |
| **`INV-U06` (`C4-028`, `C4-029`, `C4-030`, `C4-031`)** | **Complete `29 / 29` Bilingual ICU Error Localization, Honest `UX-M09` Units & Hardened Shared UI:** All `29 / 29` `ErrorCode`s (`VTX-NET-001`..`VTX-BUG-001`, including `VTX-DB-001` & `VTX-IPC-001..004`) exist in EN & AR with `{...}` ICU `messageParams` (sandboxed from `i18next` options) and 6-form CLDR Arabic plurals (`zero`/`one`/`two`/`few`/`many`/`other`). `formatBytes` emits honest IEC binary (`KiB`/`MiB`/`GiB`/`TiB`) with zero `NaN`/`Infinity` leaks or `"1024 MiB"` rollover; `formatBytesDual` shows IEC + SI side-by-side cleanly; `formatEta` handles `< 1s` (`< 1s`) and `>= 24h` (`Nd HH:MM:SS`). `VortexErrorBoundary` localizes & redacts errors (`TH-08`), `VtxErrorCard` awaits `clipboard.writeText` before `"Copied"`, `isExecutableFilename` strips Win32 `[. ]+$` + NTFS `:stream` ADS using BP01's `56`-ext set, and `SpeedSparkline` renders on `<canvas>` (`0` 10 Hz SVG DOM mutation). | `errorCard.test.tsx` (`29/29` EN+AR), `format.test.ts`, and `FileTypeBadge` adversarial ADS/space tests. |

---

#### 2.3.2 Architectural Trade-Off Matrices (`§2.3`)

| Decision Axis | Option A | Option B | Option C (Chosen) | Trade-Off Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **`10 Hz` Telemetry State Isolation (`C4-020`)** | Keep `downloaded_bytes`/`speed_bps` on `items[]` array and wrap rows in `React.memo` (still rebuilds `items[]` & re-renders `<App />` 10×/sec) | Imperative DOM refs bypassing React state (fragile under virtualized row recycling & screen readers) | **Split Zustand store into structural `items[]` (mutated only on lifecycle transitions/filter changes) + `telemetryById: Record<string, RowTelemetry>` + `globalTelemetry` subscribed inside leaf `<DownloadRowTelemetryCell id>` & `<TopBarTelemetryPill>`** | Root `<App />`, sidebar counts, and non-downloading rows execute **`0` re-renders/sec** during 10 Hz bursts while staying 100% idiomatic React 19 + Zustand + TanStack Virtual. |
| **Virtualized Table WAI-ARIA Pattern (`C4-021`)** | Keep `role="listbox"` / `role="option"` and move buttons outside the row (breaks inline hover/focus actions UX) | Native HTML `<table>` inside virtualizer (breaks sticky absolute `translateY` row positioning and screen-reader row counts) | **WAI-ARIA 1.2 `role="grid"` with `role="row"` (`aria-rowindex`, `aria-selected`) + 5 `role="gridcell"` columns, roving `tabIndex` on active row, and explicit arrow/multi-select keyboard handler** | 100% WCAG 2.2 AA & `axe-core` `nested-interactive` compliant, reduces viewport tab stops from `100+` to `1` roving stop + active row actions, and preserves `60 FPS` TanStack Virtual positioning. |
| **Wave 4 Token Contrast Fixes vs Stage PR-2 Overhaul (`C4-016`, `C4-033`, Master §3.8)** | Rewrite the entire app visual design into Charcoal/Copper now inside Wave 4 (triggers double-work before Wave 5 FSD split & `P2-T17` screens) | Defer WCAG contrast fixes until Stage PR-2 (leaves Wave 4 failing `axe-core` `color-contrast`) | **Fix all semantic contrast tokens in `packages/design-tokens/tokens.css` (`--vtx-status-on-danger`, `--vtx-cat-*`, `>= 4.5:1` pairs) and consume ONLY CSS variables in components — zero hardcoded hexes** | Wave 4 passes `100%` WCAG 2.2 AA today AND Stage PR-2 simply swaps the semantic palette values in `tokens.css` with zero component rework. |

---

#### 2.3.3 React 19 Lifecycle, `10 Hz` Per-Row Isolation, Shortcuts & Multi-Queue UI (`C4-019`, `C4-020`, `C4-013`)

1. **React 19 `<StrictMode>` Safe Subscriptions & Cold-Boot Handshake (`apps/desktop/ui/src/App.tsx` & `features/downloads/useCoreEvents.ts` — `C4-019`, BP02 §3):**
   ```ts
   // StrictMode-safe subscription helper (`useCoreEvents.ts`)
   export function subscribeSafe<T>(
     subscribe: (cb: (payload: T) => void) => Promise<UnlistenFn>,
     cb: (payload: T) => void,
     cleanups: Array<() => void>,
     isDisposed: () => boolean,
   ): void {
     void subscribe((payload) => { if (!isDisposed()) cb(payload); }).then((unlisten) => {
       if (isDisposed()) {
         unlisten(); // Immediately detach if StrictMode unmounted before Promise resolved!
       } else {
         cleanups.push(unlisten);
       }
     });
   }
   ```
   - On mount inside `"main"`, invoke `vortexApi.takePendingOpenUrls()` (BP02 cold-boot handshake) and `vortexApi.onStateResyncRequired(() => void refresh())` (BP02 `DualPlaneEventBus` lag recovery) plus `onPostActionCountdown` / `onPostActionCancelled` / `onMeteredNetworkChanged` / `onLowDiskSpace` / `onConnectivityChanged`.
   - **`?mode=confirm` Cold-Boot State Machine (`C4-019`):** Replace `manualMode={stagedQueue.length === 0}` with explicit `confirmBootState: "loading" | "staged" | "manual"`. While `"loading"`, render a calm localized skeleton (`aria-busy="true"`). Once `refreshStagedQueue()` settles: if `queue.length > 0` → `"staged"`; if `queue.length === 0` and opened via browser handoff (`?mode=confirm` without `&manual=1`) → call `closeCurrentWindow()` immediately (zero stranded orphan popup!). Pass `onJumpToExisting` to call `vortexApi.openMainWindow()` + focus existing item (`UX-M08`).
2. **Zustand Store Split, Sequenced Filters & Multi-Slot Undo Queue (`apps/desktop/ui/src/features/downloads/store.ts` & `telemetrySelectors.ts` — `C4-019`, `C4-020`):**
   - **Atomic Sequenced Refresh:** Increment `let refreshSeq = 0` inside `setFilters({ searchQuery?, stateFilter?, categoryFilter?, queueFilter? })` so clicking a sidebar status/category button executes **1** atomic state update + **1** IPC call (eliminating `4×` redundant calls) and applies active state/category filters even when `searchQuery` is non-empty. Debounce search input by `150ms` in `<SearchInput />`.
   - **Per-Row `10 Hz` Telemetry Isolation (`telemetrySelectors.ts`):**
     ```ts
     export interface RowTelemetry {
       readonly state_slug: string;
       readonly downloaded_bytes: number;
       readonly total_size: number | null;
       readonly speed_fast_bps: number;
       readonly speed_slow_bps: number;
       readonly eta_secs: number | null;
       readonly active_workers: number;
       readonly protocol?: string;
       readonly concurrency_mode?: string;
       readonly bins: readonly number[];
     }
     // Leaf hooks — ONLY the affected downloading row re-renders at 10 Hz:
     export const useDownloadRowTelemetry = (id: string): RowTelemetry | undefined =>
       useDownloadsStore((s) => s.telemetryById[id]);
     export const useGlobalSpeedTelemetry = () =>
       useDownloadsStore(useShallow((s) => ({
         history: s.globalSpeedHistory,
         activeBps: s.globalActiveBps,
         activeCount: s.globalActiveCount,
       })));
     ```
   - **Eviction & Zeroing:** When a snapshot transitions to `"completed" | "failed" | "cancelled"` or on `removeWithUndo`, delete `id` from `telemetryById` and `speedHistoryById` and schedule a single coalesced `refresh()` to re-filter active views cleanly; include `"probing"` in `globalActiveCount` and append `0` to `globalSpeedHistory` when active transfers drop to `0` so the top-bar sparkline decays cleanly instead of freezing.
   - **Multi-Slot Undo Queue & Hover-Pause Toast (`C4-019`):** Replace single `undoBanner: UndoState | null` with `undoStack: readonly UndoState[]` (`max 5` items, each with independent pausable timer via `onMouseEnter`/`onFocus` pause and `onMouseLeave`/`onBlur` resume). Wrap every store action (`togglePauseResumeById`, `pauseAll`, `removeWithUndo`, `undoLastRemove`, `discardStaged`, `discardAllStaged`, `blockHostAndDiscard`, `cancelDownload`) in `try/catch` surfacing normalized `ApiError` into a dismissible `lastActionError: ApiError | null` toast (zero silent swallowed rejections!).
3. **Keyboard Shortcuts, Persisted Theme/Lang, DnD & RTL `SegmentBarCanvas` (`C4-020`, `C4-013`):**
   - **Keyboard Guard (`onKeyDown`):** Ignore `Space` whenever `target.closest("button, a, input, textarea, select, [contenteditable='true'], [role='button'], [role='checkbox']") !== null`. Guard `Ctrl+N` / `Ctrl+F` with `!ev.shiftKey && !ev.altKey && !anyModalOpen`. Implement **`Shift+Delete` (`UX-M11`)** opening a red danger confirmation `alertdialog` calling `vortexApi.removeDownload(id, true)` for selected item(s), plus `Design-System.md §5.2` shortcuts: `Ctrl+Shift+N` (Queue manager), `Ctrl+Shift+P` (Pause All), `Ctrl+,` (Settings), `Ctrl+Shift+D` (Diagnostics), `Escape` (close `LiveInspectorDrawer` or clear multi-selection).
   - **Theme `"system"` & Persisted Toggles:** Track `window.matchMedia("(prefers-color-scheme: light)")` when `settings.theme === "system"`. Top-bar Theme & Language toggles persist via `saveSettings(...)` AND mirror `{ theme, language }` into `localStorage` (`vtx-boot-prefs`) solely for the synchronous pre-paint anti-FOUC bootstrap script in `index.html` (`C4-016`).
   - **Drag-and-Drop Counter & Multi-URL Parse:** Use a `dragDepthRef` (`onDragEnter` `+1`, `onDragLeave` `-1`, hide portal when `<= 0`) so `.vtx-drop-portal` never gets stuck on child edges. Parse dropped text case-insensitively allowing `http://`, `https://`, `ftp://`, `ftps://` across multiple lines (opening batch confirm when `> 1` valid URLs).
   - **Wired Multi-Queue & Post-Action Countdown UI (`C4-013`, BP03 §3):** Add `features/queues/QueuesDrawer.tsx` (`<= 300` LOC — wiring `listQueues`, `upsertQueue`, `deleteQueue`, `startQueue`, `stopQueue`, `assignDownloadQueue`, `setDownloadPriority`, `setDownloadSpeedLimit`) and `features/queues/PostActionBanner.tsx` (`<= 90` LOC — listening to `PostActionCountdownEvent` / `PostActionCancelledEvent` and rendering an assertive `role="alertdialog"` 30-second countdown banner with `[Cancel Shutdown / Sleep / Exit]` calling `cmd_cancel_post_action`), plus `[Cancel]` action wiring `cmd_cancel_download` and pre-add duplicate probe wiring `cmd_check_duplicate`.
   - **RTL & HiDPI `SegmentBarCanvas.tsx` (`C4-020`):** Subscribe to `ResizeObserver` + `window.matchMedia("(resolution: ...dppx)")` + `requestAnimationFrame` coalescing; update `canvas.width`/`canvas.height` **only** when `(w, h, dpr)` actually change (`0` 10 Hz GPU buffer reallocs); guard `bins.length === 0`; compute pixel-exact integer bounds (`x0 = Math.floor(i * binWidth)`, `x1 = Math.max(x0 + 1, Math.floor((i + 1) * binWidth))` — zero `Math.ceil` bleed over `state === 0` bins!); mirror horizontally (`x = width - x1`) when `document.documentElement.dir === "rtl"`; and read surface track fill from `getComputedStyle(canvas)` CSS tokens.

---

#### 2.3.4 WAI-ARIA `role="grid"`, `16 / 16` Actions, `SmartConfirmModal`, `SettingsModal` & `DiagnosticsPanel` (`C1-004`, `C4-021`, `C4-023`, `C4-024`, `C4-025`)

1. **`VirtualizedDownloadsTable.tsx` (`C4-021`):**
   - Root container: `<div ref={scrollRef} role="grid" aria-label={t("nav.all")} aria-multiselectable="true" aria-rowcount={items.length} className="vtx-table-viewport">`.
   - Each virtualized row: `<div role="row" aria-rowindex={index + 1} aria-selected={selectedIds.has(item.id)} tabIndex={index === focusedIndex ? 0 : -1} ...>` containing **5 explicit `role="gridcell"` children** (File, Size, Progress, Speed/ETA, Actions).
   - Keyboard & Multi-Selection: `ArrowDown`/`ArrowUp`/`Home`/`End` advance `focusedIndex` + call `virtualizer.scrollToIndex(nextIndex)` + `.focus()`; `Ctrl+Click` toggles `item.id` in `selectedIds`; `Shift+Click` selects inclusive range `[anchorIndex..index]`; `Ctrl+A` selects all filtered rows; `Enter` (only when `ev.target === ev.currentTarget`!) invokes `isCompleted ? onOpenFile(item) : onInspectProgress(item.id)` (double-click mirrors the same rule!).
2. **`LiveInspectorDrawer.tsx` & `LinkRefreshPanel.tsx` (`C1-004`, `C4-024`):**
   - **Exhaustive `16 / 16` `SuggestedAction` Dispatch Table (compile-time `Record<SuggestedAction, ...>` — impossible to leave an action unwired!):**
     - `Retry` → `vortexApi.resumeDownload(item.id)`
     - `RefreshLink` → arm `LinkRefreshPanel`
     - `ChangeFolder` → `pickFolder(item.save_dir)` → relocate & resume (`addDownload` / `updateSaveDir` + `resumeDownload`)
     - `FreeDiskSpace` → `pickFolder` or open storage settings (`ms-settings:storagesense`) / reveal target volume
     - `EnterCredentials` → open inline credential prompt dialog (re-submitting `Authorization` / proxy auth via `applyManualLinkRefresh` / credential flow; forward-compatible with Stage PR-1 `P2-T16`)
     - `ReconnectDrive` → verify `getFreeDiskBytes(item.save_dir)` then `resumeDownload(item.id)` (never `revealInFolder` on unplugged drive!)
     - `RestartFromBeginning` → `vortexApi.cancelDownload(item.id, true)` then re-add from byte `0` with `overwrite_existing: true` (works for `"failed"`, `"needs_attention"`, AND `"completed"` `VTX-INTG-001`!)
     - `UpdateVortex` → open official release page (`vortexApi.openExternalUrl`) + localized update guidance toast
     - `ExportDiagnostics` → open `DiagnosticsPanel` directly on the Bundle Preview step
     - `CopyDiagnostics` → handled inside `VtxErrorCard` with awaited clipboard write
     - `CheckConnection` → trigger live `getHealthStatus()` + connectivity diagnostics banner
     - `InspectUrl` → open `SmartConfirmModal` prefilled with `item.display_url` / source URL for editing
     - `RepairBrowserBridge` → invoke `vortexApi.repairBrowserBridge()` and toast localized status
     - `OpenReferrerInBrowser` → `await vortexApi.openDownloadReferrer(item.id)` (with `try/catch` error toast)
     - `SyncSystemClock` → `await vortexApi.openExternalUrl("ms-settings:dateandtime")` (with `try/catch`)
     - `OpenWindowsSecurity` → `await vortexApi.openExternalUrl("windowsdefender://threat")` (with `try/catch`)
   - Clear `setDetails(null)` immediately on `itemId` change (zero stale checksum/segment flash across rows); localize `handleVerifyChecksum` errors via `t(apiErr.userMessageKey, { ... })`.
   - **`LinkRefreshPanel.tsx`:** Track `activeSessionIdRef`; on `downloadId` change or unmount, call `void vortexApi.cancelLinkRefresh(activeId)` to disarm Core and Extension; deduplicate `triggerNonce` in a `lastHandledNonceRef` so React 19 `<StrictMode>` double-effects NEVER invoke `beginLinkRefresh` twice; forward sanitized `apiErr.messageParams` into `t(...)`.
3. **`SmartConfirmModal.tsx` & `ClipboardBanner.tsx` (`C4-023`):**
   - Format rejected `addDownload` via `normalizeApiError(err)` → `t(apiErr.userMessageKey, { ...safeParams })` (never `"[object Object]"`).
   - **Media Clipboard Routing:** When `ClipboardBanner` emits `kind === "media_url"`, route `[Add Download]` to a calm `MediaConfirmMode` invoking `cmd_inspect_media` (or displaying media-stream confirmation without calling HTTP file `prepareAddDownload`), eliminating the false `"Warning: Fake HTML / Ad Trap Page"` warning on YouTube/HLS/DASH clipboard URLs! Track `dismissedClipboardUrlRef` and avoid clobbering notices while `SmartConfirmModal` is open.
   - Track `userEditedNameRef` / `userEditedDirRef` so late `prepareAddDownload` responses never overwrite user edits; restore `UX-M04` compound extensions by replacing any trailing partial/altered extension stem (`replaceExtension(prev, originalExt)` → `"archive.tar"` restores to `"archive.tar.gz"`, `"report.txt"` restores to `"report.pdf"`, never `"archive.tar.tar.gz"`!); call debounced `getFreeDiskBytes(dir)` whenever `#vtx-confirm-dir` changes; target `origin_host` (NOT `referrer_host`) in `blockableHost`; check case-insensitive `/^https?:\/\//i` in `UX-M01` `[Open Page in Browser]` and discard staged probe on success; attach `useFocusTrap` + dependency-bounded `Escape` (`ev.stopPropagation()`) + `busy` guards on Discard/Block buttons; integrate BP01's `useSynchronousGraceLock(350)` (`TH-20`).
4. **`SettingsModal.tsx` & `DiagnosticsPanel.tsx` (`C4-025`):**
   - **`SettingsModal`:** Preview theme/lang locally via a reversible `initialTheme`/`initialLang` snapshot that restores cleanly on Cancel/`Escape` (only committing on `[Save Settings]`); add `"system"` option to `ThemePreference`; resync `draft` cleanly when external `config` changes while untouched; normalize & validate `excluded_hosts` via hostname extractor (stripping `https://`, paths, ports, rejecting invalid hosts); wrap `handleSubmit` / `handlePickDefaultDir` in `try/catch` showing localized `ApiError` banner and clean up the `2.5s` saved timer on unmount; add UI controls for all `9` missing `AppConfig` fields (`global_speed_limit_bps`, `pause_on_metered_network`, `allow_private_network`, `checkpoint_interval_secs`, `idle_timeout_secs`, `max_retries`, `min_free_disk_bytes`, `warm_instant_webview`, `capture_rules.{enabled, min_file_size_bytes}`); add `role="tablist"` / `role="tab"` / `role="tabpanel"` + `role="group"` / `aria-pressed` + `useFocusTrap`.
   - **`DiagnosticsPanel`:** Replace all `9` hardcoded English strings with `t("diagnostics.*")` EN/AR keys; poll `getRecentLogs` every `2s` while open (paused on hover/scroll-up) + explicit `[Refresh]` button; wrap all `4` async calls in `try/catch` + `busy` states; color Core/SQLite status green ONLY when `health.core_ok && health.db_ok`; display `health.quarantined_records` badge (warning tint when `> 0`); open `pickFolder` before `exportDiagnosticBundle` and wrap `saved.bundle_path` in `<code dir="ltr" className="vtx-ltr-isolate">`; replace nested `<div role="dialog">` with an inline preview region + local `Escape` handler dismissing preview first.

---

#### 2.3.5 Verified WCAG 2.2 AA Tokens, `29/29` Bilingual `i18n`, Honest `UX-M09` Formatters, Hardened Shared UI & Real A11y/Virtualization Tests (`C4-016`, `C4-028`, `C4-029`, `C4-030`, `C4-031`, `C4-032`, `C4-033`)

1. **Mathematically Verified WCAG 2.2 AA Palette Fixes (`packages/design-tokens/tokens.css` & `src/index.ts` — `C4-033`, `C4-016`):**
   - Every replacement below was verified mathematically to achieve `>= 4.5:1` across all surface/tint pairings:

   | Token (`tokens.css`) | Theme | Before (Failing) | After (Verified) | Verified Contrast Ratio |
   | :--- | :---: | :--- | :--- | :--- |
   | `--vtx-brand-cyan` | Light | `#0891b2` (`3.52:1`) | `#0e7490` | **`5.13:1`** on `--vtx-bg-elevated` / **`5.36:1`** on `--vtx-bg-surface` |
   | `--vtx-brand-primary` | Dark | `#7c7bff` (`4.36:1` / `4.19:1`) | `#8d8cff` (`oklch(0.68 0.18 277)`) | **`5.21:1`** on `--vtx-bg-elevated` / **`4.88:1`** on `--vtx-brand-subtle` over rail (`#0f1117` text on it = **`6.58:1`**) |
   | `--vtx-text-muted` | Light | `#5e6d82` (`4.03:1`) | `#4e5b6e` | **`5.28:1`** on `--vtx-brand-subtle` over `--vtx-bg-rail` / **`6.38:1`** on `--vtx-bg-canvas` |
   | `--vtx-status-warning` | Light | `#b45309` (`4.25:1`) | `#9a4408` | **`5.48:1`** on `--vtx-tint-warning` over `--vtx-bg-surface` |
   | `--vtx-status-success` | Light | `#15803d` (`4.32:1`) | `#146c35` | **`5.53:1`** on `--vtx-tint-success` over `--vtx-bg-surface` |
   | `--vtx-status-active` | Light | `#2563eb` (`4.44:1`) | `#1d4ed8` | **`5.67:1`** on `--vtx-tint-active` over `--vtx-bg-surface` |
   | `--vtx-status-on-danger` *(new)* | Light / Dark | *(hardcoded `#ffffff` = `2.77:1` Dark!)* | Light `#ffffff` / Dark `#0f1117` | **`5.74:1`** (Light) / **`6.82:1`** (Dark `.vtx-btn-danger`) |
   | `--vtx-cat-video` / `--vtx-cat-audio` *(new)* | Light / Dark | *(hardcoded `#a78bfa` = `2.34:1`!)* | Light `#6d28d9` / `#be185d`; Dark `#c4b5fd` / `#f472b6` | **`6.11:1`** (Video) / **`5.21:1`** (Audio) on matching Light tints |

   - **Token Unification (`C4-033`, `C4-016`):** Standardize `DOWNLOAD_ROW_HEIGHT_PX = 56` (`tokens.css` `--vtx-row-height: 56px`, `packages/design-tokens/src/index.ts`, and `VirtualizedDownloadsTable.tsx` importing `DOWNLOAD_ROW_HEIGHT_PX` directly!) and `RADIUS_PX = { control: 8, card: 10, modal: 14, pill: 9999 }`. Add `color-scheme: light` on `[data-theme="light"]`, `color-scheme: dark` on `[data-theme="dark"]`, and `@media (prefers-color-scheme: dark)` fallback on `:root:not([data-theme])`. Validate hex strings in `parseHexRgb` with `/^[0-9a-fA-F]{6}$/` (throwing on `#GGGGGG`), add `alphaBlendRgb` + `parseCssColor` (`#hex`, `rgba(...)`, `oklch(...)`), and parse `tokens.css` directly inside `packages/design-tokens/src/contrast.test.ts`.
   - **Focus, Hit-Targets & Anti-FOUC (`C4-016`):** Remove `outline: none` from `.vtx-search-input:focus` and `.vtx-input:focus` (use `outline: 2px solid transparent; outline-offset: 2px;` on `:focus` and `outline: 2px solid var(--vtx-brand-primary);` on `:focus-visible` across `.vtx-btn`, `.vtx-icon-btn`, `.vtx-nav-item`, `.vtx-row`, `.vtx-disclosure-btn`, `.vtx-chip-remove`, `.vtx-input`, `.vtx-search-input`); enlarge `.vtx-chip-remove` to `min-inline-size: 24px; min-block-size: 24px;` (WCAG 2.2 SC 2.5.8); keep idle `.vtx-row-actions` at `opacity: 0.78` (or `opacity: 0` with `pointer-events: none` until `:hover` / `:focus-within` / `.vtx-row-selected`, restoring `opacity: 1`); add a minimal external `<script src="/boot-theme.js">` (CSP `script-src 'self'` compliant — zero inline script violating BP01 CSP!) reading `localStorage["vtx-boot-prefs"]` synchronously before first paint to set `lang`, `dir`, and `data-theme`.
2. **Complete `29 / 29` Bilingual `i18n` & 6-Form Arabic Plurals (`apps/desktop/ui/src/shared/i18n/{index,en,ar}.ts` — `C4-028`):**
   - Split `i18n/index.ts` (`638` LOC) into `en.ts` (`~320` LOC), `ar.ts` (`~320` LOC), and `index.ts` (`~80` LOC).
   - Add all `5` missing `ErrorCode` translations in both EN and AR (`VTX-DB-001`, `VTX-IPC-001`, `VTX-IPC-002`, `VTX-IPC-003`, `VTX-IPC-004`) so `29 / 29` codes are 100% localized; include ICU `{...}` placeholders (`{drive}`, `{needed}`, `{file}`, `{filesystem}`, `{size}`, `{skewMinutes}`, `{host}`) on parameterized codes with safe fallback wording when a parameter is absent (`{drive, select, _ {} other { ({drive})}}`).
   - Add full 6-form CLDR Arabic ICU plural rules (`=0`, `one`, `two`, `few`, `many` with accusative tanwin, `other`) to `toolbar.pendingCaptures`, `confirm.discardAll`, and queue/batch counts.
   - Remove deprecated i18next v23 `initImmediate: false` (use `initAsync: false`), set `showSupportNotice: false`, and register `i18n.on("languageChanged", (lng) => { document.documentElement.lang = lng; document.documentElement.dir = lng === "ar" ? "rtl" : "ltr"; })`.
3. **Honest `UX-M09` Byte & ETA Formatters (`apps/desktop/ui/src/shared/lib/format.ts` — `C4-029`):**
   - Guard `!Number.isFinite(bytes) || bytes < 0` in BOTH `formatBytes` and `formatBytesDual` (returning `"—"`).
   - `formatBytes` emits honest IEC binary units (`["B", "KiB", "MiB", "GiB", "TiB"]`) with rounding-rollover promotion (`if (rounded >= 1024 && idx < units.length - 1) { value /= 1024; idx += 1; }` — zero `"1024 MiB"` or `"100.00 KiB"` → `"100 KiB"` discontinuity!).
   - `formatBytesDual` delegates `< 100 MiB` to `formatBytes` (IEC) and for `>= 100 MiB` emits `${iecStr} (${siStr})` with SI rollover promotion (`1000 MB` → `1.00 GB`), so `1,120,000,000 B` renders cleanly as `"1.04 GiB (1.12 GB)"` — zero conflicting `"GB"` values!
   - `formatSpeed`: `bps > 0 && bps < 1` returns `"< 1 B/s"`; otherwise `${formatBytes(bps)}/s` (`MiB/s`).
   - `formatEta`: `0 < seconds < 1` returns `"< 1s"`; `seconds >= 86_400` formats `${Math.min(999, days)}d HH:MM:SS` (clamping `> 999d` to `"> 999d"`, never scientific notation!).
4. **Hardened `VortexErrorBoundary`, `VtxErrorCard`, `FileTypeBadge` & Canvas `SpeedSparkline` (`C4-030`, `C4-031`):**
   - `VortexErrorBoundary`: localize all strings via `i18n.t(...)` with static fallback; redact `errorMessage` via client secret/path scrubber (`TH-08`) before storing/rendering; include both `error.stack` and `info.componentStack` in `onReportError` wrapped in `.catch(() => undefined)` with `isMountedRef` + `resetCount` cap (`max 3`, calling optional `onReset`) and `dir="ltr"` on `.vtx-ltr-isolate`.
   - `VtxErrorCard`: honor `safeError.userMessageKey` (validated against `^errors\.VTX-[A-Z]+-\d{3}$`), pass `messageParams` strictly inside `{ replace: safeParams }` / allowlisted interpolation (never spreading raw keys into top-level `i18next` options like `lng`/`ns`!), add `aria-live="assertive"` on permanent/security cards (`var(--vtx-status-danger)` for `Permanent`/`IsolatedBug`/`Security`), add `aria-controls` on Tier-3 toggle, await `navigator.clipboard.writeText(snippet)` inside `try/catch` before setting `copied = true` with cleaned timer ref, hide/disable non-`CopyDiagnostics` buttons when `onAction === undefined`, localize `"Code:"`/`"Trace:"`, and add `dir="ltr"` on all `.vtx-ltr-isolate` elements.
   - `FileTypeBadge.tsx` (`C4-031`): delegate `isExecutableFilename` and `extractFileExtension` directly to BP01's `shared/security/executable-policy.ts` (`56` extensions, stripping NTFS `:stream` ADS, isolating basename across `/` and `\`, and stripping trailing `[. ]+$` repeatedly so `"payload.exe ."` and `"payload.exe::$DATA"` ALWAYS return `true`!); check `isExecutableFilename(fileName)` **before** `categoryId === "compressed"` so renamed `"installer.exe"` never displays `FileArchive`, add `"bz2"` to archives, use `--vtx-cat-video` / `--vtx-cat-audio` tokens, and align `strokeWidth={1.75}`.
   - `SpeedChartCanvas.tsx` & `SpeedSparkline.tsx` (`C4-031`): sanitize samples (`Number.isFinite(v) && v >= 0 ? v : 0`), convert `SpeedSparkline` from 10 Hz SVG DOM mutation to `<canvas>` with `ResizeObserver` + `rAF` + conditional backing-store resize, plot 1-sample `[s]` as `[0, s]` (not `[0, s, 0]`), and bind `VortexLogo.tsx` fills to CSS custom properties with `forced-colors` support.
5. **Real Mounted Virtualization & CSS-Loaded `axe-core` `wcag22aa` Test Suite (`C4-032`):**
   - `virtualization.test.tsx`: mount `<VirtualizedDownloadsTable>` in JSDOM with mocked `ResizeObserver` + `clientHeight = 600` (`getBoundingClientRect`), verify `TanStack Virtual` renders `<= 28` real virtualized rows out of `10,000` (NOT the SSR fallback!), dispatch a `scroll` event to `scrollTop = 280_000` verifying virtualized row index `~5,000` mounts, remove wall-clock `< 16.67ms` flake, and reset store/i18n in `afterEach`.
   - `a11y.test.tsx`, `clipboardBanner.test.tsx`, `errorCard.test.tsx`: inject compiled `tokens.css` + `styles.css` into JSDOM `<style>`, enable `"color-contrast"` & `"nested-interactive"` with `runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] }`, audit populated `<VirtualizedDownloadsTable>` + `<App />` (EN & AR), iterate all **`29 / 29`** `ErrorCode`s verifying Tier-1 output `!== t("errors.fallback")` and Tier-3 `CopyDiagnostics` works, expand `bannedPhysicalCss` to catch bare `left:`/`right:`, `border-(left|right)-*`, `border-(top|bottom)-(left|right)-radius`, `clear:`, `scroll-padding-left:` (failing if any file path is missing, including `extension/src/lib/video-pill/pill-styles.ts`), and lint real `apps/desktop/ui/src/**/*.tsx` files.

---

#### 2.3.6 Exact File-by-File Surgical Implementation Plan (`§2.3` — `14` IDs)

| Target File | Action | Defects | Est. Prod LOC (Before → After) | Surgical Changes |
| :--- | :---: | :--- | :---: | :--- |
| `packages/design-tokens/{tokens.css,src/index.ts,src/contrast.test.ts}` | Modify | `C4-033`, `C4-016` | `163 → 195`, `111 → 165` | Apply all 8 verified WCAG 2.2 AA color/token fixes + `--vtx-status-on-danger` + `--vtx-cat-{video,audio}` + `color-scheme`; unify `DOWNLOAD_ROW_HEIGHT_PX = 56` & `RADIUS_PX`; strict hex/rgba/oklch parser + `tokens.css` automated audit. |
| `apps/desktop/ui/{index.html,public/boot-theme.js,src/styles.css}` | Modify / **Create** | `C4-016` | `12 → 13`, `0 → 28`, `1510 → 1520` *(BP05 Wave 5 splits)* | Add CSP-safe `/boot-theme.js` pre-paint theme/lang/dir hydrator; fix `.vtx-btn-danger` (`color: var(--vtx-status-on-danger)`), `:focus-visible` outlines (no `outline: none`), `24×24px` `.vtx-chip-remove`, and `.vtx-row-actions` contrast. |
| `apps/desktop/ui/src/features/downloads/{store.ts,telemetrySelectors.ts,useCoreEvents.ts}` | Modify / **Create** | `C4-019`, `C4-020` | `335 → 380` *(3 files, each `<= 220` LOC)* | Split `telemetryById` + leaf hooks (`useDownloadRowTelemetry`, `useGlobalSpeedTelemetry`) + completed eviction; monotonic `refreshSeq` atomic filter+search; multi-slot pausable `undoStack`; `try/catch` error toast; StrictMode-safe `subscribeSafe` + BP02 `takePendingOpenUrls` / `onStateResyncRequired`. |
| `apps/desktop/ui/src/features/downloads/VirtualizedDownloadsTable.tsx` | Modify | `C4-021`, `C4-033` | `303 → 360` | Convert `role="listbox"`/`"option"` to WAI-ARIA 1.2 `role="grid"` / `row` / `gridcell`; roving `tabIndex`, `Arrow`/`Home`/`End`, `Ctrl+Click`/`Shift+Click`/`Ctrl+A` multi-select; guard `Enter` (`target === currentTarget`), open completed file on `Enter`/dblclick; import `DOWNLOAD_ROW_HEIGHT_PX` (`56`) and leaf telemetry cell. |
| `apps/desktop/ui/src/features/queues/{QueuesDrawer,PostActionBanner}.tsx` | **Create** | `C4-013`, `C4-020` | `0 → 360` *(2 files)* | Wire all 8 multi-queue CRUD/schedule/priority/speed-limit commands + cancellable 30-second `PostActionCountdown` banner (`cmd_cancel_post_action`). |
| `apps/desktop/ui/src/App.tsx` & `SegmentBarCanvas.tsx` | Modify | `C4-019`, `C4-020` | `836 → 620` *(extract shortcuts & modals)*, `41 → 75` | Remove root `10 Hz` subscriptions; fix `?mode=confirm` loading/auto-close/`onJumpToExisting`; fix `Space` button guard, `Shift+Delete` (`UX-M11`), `§5.2` shortcuts, `"system"` theme, persisted toggles, and DnD counter; add `ResizeObserver`/`rAF`/RTL mirroring/zero-bleed to `SegmentBarCanvas`. |
| `apps/desktop/ui/src/features/capture/{SmartConfirmModal,ClipboardBanner}.tsx` | Modify | `C4-023` | `701 → 640`, `97 → 115` | Localize `ApiError` banner; route `media_url` clipboard clicks without HTTP `HtmlTrap` false positive; preserve user edits during probe; fix `.tar.gz` (`UX-M04`) restore; update `freeBytes` on dir edit; target `origin_host` in `blockableHost`; scope `Escape` & add `useFocusTrap`. |
| `apps/desktop/ui/src/features/progress/{LiveInspectorDrawer,LinkRefreshPanel}.tsx` | Modify | `C1-004`, `C4-024` | `403 → 445`, `185 → 215` | Wire exhaustive `Record<SuggestedAction, ...>` covering all `16 / 16` actions (`RestartFromBeginning` byte-0 reset, `ChangeFolder` relocate, etc.); clear stale `details` on row switch; localize checksum error; cancel `LinkRefresh` on unmount/switch and deduplicate `<StrictMode>` `triggerNonce`. |
| `apps/desktop/ui/src/features/{settings/SettingsModal,diagnostics/DiagnosticsPanel}.tsx` | Modify | `C4-025` | `430 → 520`, `261 → 320` | Cancel rollback of previewed theme/lang; add `"system"` theme + 9 `AppConfig` controls + hostname validation + `tablist` + focus trap; localize all 9 Diagnostics strings; 2s live log poll; `core_ok && db_ok` green guard; surface `quarantined_records`; `pickFolder` + `dir="ltr"` export; remove nested `role="dialog"`. |
| `apps/desktop/ui/src/shared/i18n/{index,en,ar}.ts` | Refactor / **Create** | `C4-028` | `638 → 710` *(3 files, each `<= 320` LOC)* | Add all `29 / 29` `ErrorCode` EN/AR translations with `{...}` ICU `messageParams`; complete 6-form CLDR Arabic plurals; replace `initImmediate` with `initAsync: false` + `showSupportNotice: false` + `languageChanged` `dir`/`lang` sync. |
| `apps/desktop/ui/src/shared/lib/format.ts` & `shared/ui/{ErrorBoundaries,VtxErrorCard,FileTypeBadge,SpeedChartCanvas,SpeedSparkline,VortexLogo}.tsx` | Modify | `C4-029`, `C4-030`, `C4-031` | `74 → 95`, `591 → 625` *(6 files)* | `isFinite` + honest IEC/SI `UX-M09` + rollover-free `formatBytes`/`formatBytesDual`/`formatEta`; localized/redacted `VortexErrorBoundary`; awaited clipboard + safe ICU interpolation + `aria-live="assertive"` + `dir="ltr"` in `VtxErrorCard`; Win32 ADS/`[. ]+$` executable priority in `FileTypeBadge`; `NaN`-safe `<canvas>` `SpeedChartCanvas`/`SpeedSparkline` & token-driven `VortexLogo`. |
| `apps/desktop/ui/src/{a11y,clipboardBanner,errorCard,virtualization}.test.tsx` | Modify | `C4-032` | `tests` | Mock JSDOM geometry for real `TanStack Virtual` scrolling; inject CSS + enable `color-contrast` & `nested-interactive` under `wcag22aa`; test all `29 / 29` `ErrorCode`s; harden `bannedPhysicalCss` regex & real `.tsx` ESLint sweep. |

---

### 2.4 Wave 4 — Dual-Browser MV3 Extension, `SafeSuggestGuard`, Firefox MV3 & Closed Shadow DOM (`12` IDs: `C4-038`, `C4-040`, `C4-041`, `C4-042`, `C4-044`, `C4-045`, `C4-047`, `C4-051`, `C4-052`, `C4-053`, `C4-054`, `C4-055`)

#### 2.4.1 Formal MV3 Cold-Wake, Zero-Lost-Download, Dual-Browser Capture & Closed Shadow DOM Invariants

| Invariant ID | Formal Guarantee | Verification Mechanism |
| :--- | :--- | :--- |
| **`INV-E01` (`C4-038`, `C4-045`)** | **Least-Privilege Dual-Browser Manifest & Firefox MV3 Optional Permission Onboarding:** Drop unused `"notifications"` permission; emit strict `content_security_policy.extension_pages` (`script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`); set `options_ui.open_in_tab = true`; gate Chromium `manifest.key` cleanly on dev/local vs store builds (`VORTEX_STORE_BUILD=1`); and detect missing Firefox MV3 `host_permissions` (`["http://*/*", "https://*/*"]`) via `permissions.contains` surfacing a 1-click user-gesture `permissions.request` onboarding banner in Popup & Options. | WXT Chrome & Firefox build manifest inspection tests + Firefox permission-prompt UI test. |
| **`INV-E02` (`C4-045`)** | **Zero Inline PDF/Media Hijack in Firefox & Full Redirect-Chain / IPv6 Capture Fidelity:** Firefox `webRequest.onHeadersReceived` NEVER cancels `application/pdf`, `video/*`, or `audio/*` navigations unless `Content-Disposition: attachment` is present. `parseContentDisposition` parses quoted semicolons, `\"` escapes, and RFC 5987 charsets in `O(n)`. `resolveReferrerUrl` reads Gecko `originUrl`/`documentUrl`. `CaptureDecisionEngine` evaluates exclusion tries across `url`, `finalUrl`, and `referrer` (stopping CDN redirect bypasses), normalizes bracketed/unbracketed IPv6 (`[::1]` in default exclusions), strips leading dots from extensions, rejects non-`GET` methods, and enforces `minFileSizeBytes` on known `0`-byte files (`totalBytes === 0`). | `firefox_mv3.test.ts` inline PDF/iframe & quoted `Content-Disposition` tests + `CaptureDecisionEngine` IPv6/CDN-redirect unit tests. |
| **`INV-E03` (`C4-040`, `C4-041`, `C4-042`)** | **Loop-Free Context Menus, Throttled SPA Signals, Core-Synced Settings & WCAG 2.2 AA Popup/Options:** Browser-fallback `chrome.downloads.download` registers a one-shot `bypassDownloadIds` token (wrapped in `try/catch`, gated out of Incognito history leaking). `yt-navigate-finish` / `yt-page-data-updated` are throttled (`>= 250ms` + hostname/URL change check). `Alt`-bypass is scoped to `(tabId, expiresAtMs)` (`8,000ms` TTL, supporting `Alt+Enter`). Popup/Options capture-rule & language edits send `settings.changed` to Core (persisted across SW wakes — never wiped by next `HelloAck`!), block writes until `getStatus` hydrates, guard `NaN` `minFileSizeBytes`, handle all `sendMessage` rejections, use `ReversedLabelRadixTrie` for wildcard site toggles, and pass WCAG 2.2 AA (`>= 4.5:1`, `:focus-visible`, `<h1>`, labeled `<select>`, `unicode-bidi: isolate`). | `extension.test.ts` fallback-loop, `HelloAck` persistence, `NaN` input, and CSS contrast/a11y assertions. |
| **`INV-E04` (`C4-044`, `C4-047`)** | **Single `1,700ms` Shared Handoff Deadline, Zero Orphan Probes, End-to-End `download.batch` & Bounded DFA:** `ensureHandshake` + `sendDownloadHandoff` share a single `AbortController` deadline (`1,700ms < 2,000ms` `SafeSuggestGuard`); any late Core `accepted: true` arriving after guard release or `>= 80%` re-check sends an immediate `discardStaged` cancel (zero double downloads / orphaned probes!). `SafeSuggestGuard` invokes `releaseToBrowser()` strictly *before* `onTimeoutFallback` and keeps `settled` reversible if `downloadsApi.cancel()` throws. `port.onDisconnect` & heartbeat check `this.port === p` and defer heartbeat timeout while a `20s` media RPC is in flight. `download.batch` runs end-to-end (`C3-062`), preserves protocol-relative `//` links, truncates via `truncateUtf8Safe(..., 512)`, caches per-origin cookies, skips oversized items instead of `break`, and caps Aho-Corasick DFA (`<= 256` patterns / `<= 4,096` states). | `extension.test.ts` & `batch_and_link_refresh.test.ts` virtual-timer `AbortSignal`, stale-port, and DFA-cap tests. |
| **`INV-E05` (`C4-051`, `C4-052`, `C4-053`, `C4-054`, `C4-055`)** | **Resilient Media Catalog, Coordinated Single-Tab `LinkRefresh` & Hardened Closed Shadow DOM Pill:** `.m3u8`/`.mpd` extension checks precede `application/octet-stream` noise rejection; YouTube `/live`/`/embed`/`youtube-nocookie` supported without rewriting `music.youtube.com` origin; hash-SPA navigation clears stale streams and `NaN` timestamps never bypass `MAX_TRACKED_TABS = 32`. `LinkRefresh` coordinates single-tab opening (Core skips `ShellExecuteW` when an extension acks `"link-refresh"` or deduplicates normalized URLs), syncs Popup cancel to Core, auto-clears `"↻"` badge on TTL alarm, isolates filenames with `<bdi dir="auto">` + RTLO strip, and localizes all `29 / 29` `VTX-*` codes + 6-form Arabic plurals. `VideoPillController` enforces `event.isTrusted` on `window` `pointerdown`/`pointermove`, cancels post-close `runDownload`, bumps epoch on active-video switch, detaches global listeners on excluded sites, traverses open Shadow Roots, clamps `320×420` popovers to `clientWidth`/`clientHeight`, auto-remounts detached `hostEl` (`!hostEl.isConnected`), applies `!important` to `VIDEO_PILL_HOST_CSS`, stops composed `click` leakage, fixes `>= 4.5:1` primary button contrast (`6.58:1` / `8.41:1`), sets `inert` when hidden, and tests against a W3C Shadow-to-Window composed-event mock with zero wall-clock sleeps. | `media_and_i18n.test.ts`, `batch_and_link_refresh.test.ts`, and upgraded `video_pill.test.ts` + `video_pill_dom_mock.ts`. |

---

#### 2.4.2 Architectural Trade-Off Matrices (`§2.4`)

| Decision Axis | Option A | Option B | Option C (Chosen) | Trade-Off Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Shared Handoff Deadline & Late Core Acceptance (`C4-044`)** | Keep separate `1,600ms` handshake + `1,750ms` handoff timeouts (exceeds `2.0s` guard → double downloads!) | Shorten handshake to `400ms` unconditionally (fails cold `vortex.exe` pipe spawn on slow HDDs) | **Single shared `deadlineMs = now + 1,700` `AbortSignal` spanning `ensureHandshake` + `sendDownloadHandoff`; if Core replies `accepted: true` after `guard.isSettled()` or `>= 80%` re-check, send fire-and-forget `download.discardStaged` RPC** | Adapts dynamically (warm pipe gets full `1,700ms` for probe; cold pipe shares remaining budget cleanly) and guarantees **zero double downloads and zero orphaned Core probes** (`TH-25`). |
| **Firefox MV3 Optional `host_permissions` (`C4-038`)** | Silently fail capture until user discovers Firefox Add-on Manager settings | Spam a permission tab on every browser startup (hostile UX) | **Check `browser.permissions.contains({ origins: ["http://*/*", "https://*/*"] })` on wake/popup/options; set amber `"!"` badge + calm 1-click `[Grant Site Access]` button in Popup & Options calling `permissions.request` inside a real user gesture** | Complies strictly with Gecko MV3 user-gesture requirements, makes fresh Firefox installs immediately discoverable, and clears the badge automatically via `permissions.onAdded`. |
| **Closed Shadow DOM Host-Style & Detachment Hardening (`C4-054`)** | Re-inject inline `<style>` into the host page DOM (breaks strict CSP & pollutes page) | Abandon Shadow DOM for an `<iframe>` (breaks instant `0ms` positioning & CSP `frame-src`) | **Apply `!important` to every declaration in `VIDEO_PILL_HOST_CSS`, verify `hostEl.isConnected` inside `isMounted()` + observe `document.documentElement` removals to auto-remount lazily on next qualifying interaction, and set `anchorEl.inert = !visible`** | Survives SPA root re-hydration and hostile outer-page `!important` CSS resets while preserving `0` CSP impact, `0` DOM fingerprint before user interaction, and `100%` WCAG 2.2 AA hidden-focus hygiene. |

---

#### 2.4.3 Firefox MV3 Permissions, Inline-PDF Gate, RFC 6266 Parser & `CaptureDecisionEngine` (`C4-038`, `C4-045`)

- **`extension/wxt.config.ts` (`C4-038`):**
  - Remove `"notifications"` from `BASE_PERMISSIONS`.
  - Add `content_security_policy: { extension_pages: "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';" }` and `options_ui: { page: "options.html", open_in_tab: true }`.
  - Gate `key: VORTEX_EXTENSION_PUBLIC_KEY` behind `process.env["VORTEX_STORE_BUILD"] !== "1"` so Chrome Web Store packages omit `"key"` cleanly.
  - Probe both `C:\Program Files\BraveSoftware\...` and `%LOCALAPPDATA%\BraveSoftware\...` for `BRAVE_WIN_PATH`.
- **`extension/src/lib/permissions.ts` (New, `<= 90` LOC — `C4-038`):**
  - `hasRequiredHostPermissions(): Promise<boolean>` checking `permissions.contains({ origins: ["http://*/*", "https://*/*"] })` on Firefox (`true` on Chromium unless user revoked site access).
  - `requestRequiredHostPermissions(): Promise<boolean>` invoked strictly from Popup/Options click handler, broadcasting `vortex.permissionsUpdated` to SW to re-attach capture listeners & clear badge.
- **`extension/src/lib/content-disposition.ts` (New, `<= 130` LOC — `C4-045`):**
  - Linear-time `O(n)` finite-state scanner splitting parameters strictly outside double-quotes, unescaping `\"` / `\\` inside quoted strings **before** basename isolation, unquoting `filename*="UTF-8''..."`, supporting `ISO-8859-1` / `UTF-8` RFC 5987 decoding via `TextDecoder`, and returning `{ dispositionType: "attachment" | "inline" | "other", isAttachment, filename }` truncated via `truncateUtf8Safe(..., 255)`.
- **`extension/src/lib/firefox-capture.ts` & `capture-engine.ts` (`C4-045`):**
  - Add `"application/pdf"` plus `normalizedMime.startsWith("video/") || normalizedMime.startsWith("audio/")` to the inline-document guard: skip capture whenever `!cd.isAttachment` (preserving Firefox's native PDF viewer and `<iframe src="...pdf|mp4">`!).
  - Remove non-existent `details.referrer` from `resolveReferrerUrl`; read `[details.originUrl, details.documentUrl, getTabUrl(details.tabId)]`.
  - In `CaptureDecisionEngine`:
    - Evaluate `isExcludedTransfer(url, finalUrl, referrer)` across all 3 hosts (preventing CDN redirect bypasses like `github.com` → `objects.githubusercontent.com`!).
    - Fix `normalizeHostLabels`: extract hostname via `new URL(...)` when input contains `://`, preserve IPv6 literals (`[::1]` / `::1` / `[::1]:8080` → canonical bracketed `[::1]`), and include `"[::1]"` in `DEFAULT_CAPTURE_RULES.excludedHosts`.
    - Fix `extractExtension`: isolate basename across `/` and `\`, strip trailing dots/spaces (`[. ]+$`), fall back to URL pathname extension when `explicitFilename` has no extension, ignore dotfiles (`.hidden`), and strip leading `.` when building `extensionSet`.
    - Reject all HTTP methods except `"GET"` (not just `"POST"`), and apply `minFileSizeBytes` whenever `candidate.totalBytes >= 0` (catching `0`-byte files while preserving `-1` = unknown size).

---

#### 2.4.4 Context Menus, SPA Throttle, Core-Synced Settings & Popup/Options WCAG 2.2 AA (`C4-040`, `C4-041`, `C4-042`)

- **Context Menus, Fallback Bypass & Tab-Scoped `Alt`-Bypass (`background.ts`, `content.ts`, `context-menus.ts` — `C4-040`):**
  - Register context menus in BOTH `onInstalled` and `onStartup`, awaiting `removeAll` before `create` inside a serialized `menuInitPromise` so `updateContextMenuTitle` never races. Expand `CONTEXT_MENU_LINK_ID` contexts to `["link", "video", "audio"]` so `info.srcUrl` is live!
  - On context-menu fallback `chrome.downloads.download({ url })`: wrap in `try/catch`, add target URL + returned download ID to a `10s`-TTL `browserFallbackBypass` set checked at the top of `onDeterminingFilename` / Firefox capture (zero re-interception loop!), and when `tab?.incognito === true`, NEVER call `chrome.downloads.download` (instead return localized fallback notice so Incognito URLs never leak into normal download history!). Validate `referrer` with `isAllowedTransferUrl` before populating `DownloadHandoff.referrer`. Surface batch grab results via badge/toast.
  - In `content.ts`: gate `yt-navigate-finish` / `yt-page-data-updated` behind YouTube host check + `>= 250ms` throttle + URL-change check (preventing untrusted webpage SW-wake DoS!). Replace global `altBypassUntilMs` with per-tab `Map<number, number>` (`8,000ms` TTL, persisted inside BP02's `CoalescingSessionGate` and triggered on both `Alt+mousedown` and `Alt+Enter`!).
- **Core-Synced Popup/Options Settings & Error Resilience (`popup/main.ts`, `options/main.ts`, `background-router.ts`, `live-handoff.ts` — `C4-041`):**
  - `vortex.updateRules` & `vortex.setLanguage` persist to `chrome.storage.local` (durable across browser restarts) + `chrome.storage.session` AND push `Envelope<"settings.changed">` to Vortex Core via `bridge.sendSettingsChanged(rules, lang)` (if Core is offline, mark `pendingSettingsSync = true` and flush immediately after next `HelloAck` BEFORE applying Core's rules, eliminating the silent revert wipe!).
  - Disable Popup/Options toggle/submit controls until initial `vortex.getStatus` hydrates `currentRules` (zero `DEFAULT_CAPTURE_RULES` clobber race!); serialize `getStatus` before `getTabMedia` for consistent `currentLocale`.
  - Parse Options `minSizeEl` with `const mb = Number(raw); if (!Number.isFinite(mb) || mb < 0 || mb > 10_240) showValidationError(...)` preserving fractional MiB (`Number((bytes / 1_048_576).toFixed(2))` instead of `Math.round`).
  - Wrap all `9` `chrome.runtime.sendMessage` / `openOptionsPage` calls in a safe helper catching disconnects and verifying `res?.ok === true`; distinguish `Core rejected` (`ack.fallbackReason`) from `Core disconnected`; use `CaptureDecisionEngine.isHostExcluded(host)` (radix trie) for wildcard `*.example.com` Popup toggles; patch media row buttons in-place by `item.id` (preserving `<select>` choices and keyboard focus) and render a `[Retry Inspect]` button when `options.length === 0`; surface `truncatedByCount`/`truncatedBySize`; label sizes in honest `MiB`/`GiB` and guard `formatDuration` against `NaN`/`Infinity`.
- **Popup & Options WCAG 2.2 AA (`popup/{index.html,style.css,main.ts}`, `options/{index.html,style.css}` — `C4-042`):**
  - Replace `outline: none` with `:focus-visible { outline: 2px solid var(--vtx-brand-cyan); outline-offset: 2px; }` across all buttons, inputs, textareas, selects, and checkboxes.
  - Apply mathematically verified `>= 4.5:1` colors: `.btn-media-action` background `#4f46e5` (`6.29:1`), `.btn-primary` / `.btn-media-dl` / `.btn-save` background `linear-gradient(135deg, #4338ca 0%, #0e7490 100%)` (`7.90:1` → `6.93:1` → `5.36:1`), and `.btn-refresh-cancel` color `#fca5a5` (`6.41:1`).
  - Replace `<strong class="brand-title">` with `<h1 class="brand-title">`, add localized `aria-label` on `formatSelect` and `#lang-toggle`, and add `unicode-bidi: isolate;` on every `dir="ltr"` element (`#current-host`, `#quick-url`, `#extensions-input`, `#excluded-hosts`, `#logs-view`).

---

#### 2.4.5 Shared `1,700ms` `AbortSignal`, Stale-Port Guard, End-to-End `download.batch` & Bounded DFA (`C4-044`, `C4-047`)

- **`SafeSuggestGuard` & `NativeBridgeClient` (`safe-suggest-guard.ts`, `live-handoff.ts` — `C4-044`):**
  - In `SafeSuggestGuard` timeout callback: call `this.releaseToBrowser()` **first**, then `try { this.onTimeoutFallback?.(); } catch {}` so callback errors NEVER skip `suggest()`.
  - Keep `SafeSuggestGuard` in `"pending"` while `await deps.downloadsApi.cancel(item.id)` executes; only call `markTakenOverByVortex()` on success so any `cancel()` error cleanly falls back to `guard.releaseToBrowser()` (zero hung Chromium `suggest()`!).
  - Pass a single `const deadlineController = new AbortController()` (`1,700ms` timer) into `ensureHandshake(traceId, signal)` + `sendDownloadHandoff(handoff, traceId, signal)`. If Core resolves `accepted: true` after `guard.isSettled()` or after the `>= 80%` re-check decides to keep browser download, immediately dispatch `bridge.discardStagedQuietly(ack.downloadId, traceId)` (both Chromium and Firefox paths!).
  - Guard `openPort`: `p.onDisconnect.addListener(() => { if (this.port !== p) return; this.teardownPort(...); })` and check `this.port === p` inside `startHeartbeat`. Pause/skip heartbeat failure teardown whenever `this.inFlightLongRpcCount > 0` (`media.inspect` / `media.download` — complementary to BP02's multiplexed IPC server `C3-063`!).
  - Validate `ack.captureRules` with runtime guard before calling `engine.updateRules` (`C4-034`); throw `VTX-IPC-003` (not `VTX-IPC-002`) on oversized batch envelopes; validate `item.referrer`, `item.url`, and `item.finalUrl` via `isAllowedTransferUrl` before building `DownloadHandoff`.
- **End-to-End `download.batch`, Protocol-Relative `//`, UTF-8 Truncation & Bounded Aho-Corasick (`batch-dispatch.ts`, `batch-grabber.ts`, `aho-corasick.ts`, `live-handoff.ts` — `C4-047`):**
  - Check `this.negotiatedCapabilities.has("batch-grabber")` in `sendDownloadBatch` (now advertised and handled end-to-end by `vortex-ipc/src/server.rs`, `C3-062`!).
  - Fix `hasForbiddenRawPrefix`: block `\\` (UNC), `file:`, `javascript:`, `data:` — **allow** RFC 3986 protocol-relative `//host/path` resolved against `baseUri` (`new URL(raw, baseUri)`).
  - Fix `rangeIntersectsElement` to return `false` when `intersectsNode` throws/fails; apply deduplication + `excludedHosts` filtering **before** applying `MAX_BATCH_LINKS = 500`.
  - Replace all `.slice(0, 255)` / `.slice(0, 200)` with `@vortex/protocol::truncateUtf8Safe(stripNulAndCtl(raw), MAX_SUGGESTED_NAME_BYTES)` (never exceeding `512` UTF-8 bytes and never splitting UTF-16 surrogate pairs!); measure `MAX_URL_BYTES` with `utf8ByteLength`.
  - In `buildOriginSafeBatchItems`: deduplicate `collectMergedCookies` calls by `(origin, topLevelSite, storeId)` (`O(unique_origins)` instead of `500` serial IPCs!) and `continue` (skip + record `skippedOversized`) instead of `break` when one item exceeds budget.
  - In `AhoCorasickMatcher`: enforce `MAX_PATTERNS = 256`, `MAX_PATTERN_LEN = 64`, `MAX_STATES = 4_096` (capping DFA allocation at `<= 1 MiB` total and compacting directly without doubling `rawNext.slice()`!).

---

#### 2.4.6 Media Catalog, Coordinated `LinkRefresh`, Closed Shadow DOM Resilience & W3C Mock Harness (`C4-051`, `C4-052`, `C4-053`, `C4-054`, `C4-055`)

1. **`media-detector.ts`, `tab-media-catalog.ts`, `media-target-selector.ts` (`C4-051`):**
   - Check `ext === "m3u8" || ext === "mpd"` (and manifest MIME types) **before** `isNoiseMediaSegment(parsedUrl, mimeType)` so S3/CloudFront `application/octet-stream` manifests are always detected!
   - Allow chunked / unknown-total `video/*` & `audio/*` direct streams (`effectiveSize === undefined` when `mimeType` is explicit media and URL is not a tiny `.ts`/`.m4s` segment); tighten `parseContentRangeTotal` (`/^bytes\s+\d+-\d+\/(\d+)$/i`) and `parsePositiveInt` (`/^\d+$/`).
   - Forward Gecko `details.documentUrl` in `background.ts:378-388` so cold Firefox tabs resolve real `pageUrl` instead of third-party CDN URLs.
   - Add `youtube-nocookie.com` / `www.youtube-nocookie.com`, `/live/<id>`, `/embed/<id>`, `/v/<id>`; preserve `music.youtube.com` origin (do not rewrite to `www.youtube.com`); preserve `&list=` playlist metadata; strip `- YouTube Music` and truncate titles via `truncateUtf8Safe(stripNul(title), 512)`.
   - Add rotating CDN query keys (`token`, `sig`, `hdnts`, `expires`, `x-amz-signature`, `policy`, `key-pair-id`) to `VOLATILE_QUERY_PARAMS`; refresh `prev.mediaUrl` on `upsertIntoBucket` so expired signed URLs update cleanly; include `"YouTube Playlist ("` in placeholder title guard.
   - Include `u.hash` in `canonicalizePageUrl` (clearing stale streams on `#/video/1` → `#/video/2` hash-SPAs); reject `addDetected` entries whose `pageUrl` does not match `bucket.canonicalPageUrl`; never overwrite `bucket.pageUrl` with CDN manifest URLs; update `lastAccessMs` on reads and reject `!Number.isFinite(b.lastAccessMs)` during `hydrateFromSession` (`TH-14` `MAX_TRACKED_TABS = 32` guaranteed!).
   - In `selectBestTabMediaTarget`: require `best.pageUrl` match, prefer newest non-ad manifest (`b.detectedAtMs - a.detectedAtMs`), respect active `<video>` `fallbackVideoSrc`, align `sanitizeFormatId` to reject all whitespace/CTL (`/^[^\s\x00-\x1f\x7f]{1,128}$/` using `utf8ByteLength`), and align `MAX_SUBTITLE_LANGS = 16` with case-insensitive deduplication.
2. **Coordinated `LinkRefresh`, Bidi Banner & `29 / 29` Extension `i18n` (`link-refresh-state.ts`, `link-refresh-banner.ts`, `i18n.ts` — `C4-052`):**
   - **Single-Tab Coordination:** Add `open_browser_tab: bool` coordination: Core's `ApplicationService::begin_link_refresh` calls `platform.open_url_in_browser` **only** when `0` connected `"link-refresh"` extensions are active (or passes `already_opened_by_core: true` in `LinkRefreshBegin` when Core opened it, so connected extensions arm capture without spawning a second tab!). Inside `openOrFocusReferrerTab`, compare normalized URLs (ignoring trailing slash & `#hash` & `http:`→`https:`) and call `windows.update(match.windowId, { focused: true })` when activating a background-window tab.
   - Sync `vortex.cancelLinkRefresh` from Popup → SW → Core (`linkRefresh.cancel` / `cmd_cancel_link_refresh` parity) and schedule `chrome.alarms` / TTL timeout to clear the `"↻"` badge immediately when the last refresh entry expires. Clamp `LinkRefreshRegistry` `ttlMs`/`maxEntries` against `<= 0`/`NaN`/`Infinity` and validate `downloadId` via RFC 9562 36-char UUID regex matching `validation.rs`.
   - In `renderLinkRefreshBanner`: strip `TH-30` bidi override characters (`[\u202A-\u202E\u2066-\u2069]`), wrap filenames/URLs in `<bdi dir="auto">` with `unicode-bidi: isolate`, give every Cancel button a unique contextual `aria-label` (`Cancel link refresh for ${safeName}`), and preserve focus on row removal.
   - In `extension/src/lib/i18n.ts`: add 6-form CLDR Arabic `Intl.PluralRules("ar")` formatting for `grabSentFeedback` & `mediaPlaylistNotice`; add localized EN/AR entries for all **`29 / 29`** `@vortex/protocol` `ErrorCode`s (`VTX-NET-001`..`VTX-BUG-001`) keyed directly on `code` (removing English substring hacks like `.includes("not installed yet")`); and replace `!(key in dict)` with `!Object.hasOwn(dict, key)`.
3. **Hardened Closed Shadow DOM `VideoPillController` & `ClosedShadowPillUi` (`extension/src/lib/video-pill/*` — `C4-053`, `C4-054`):**
   - **Untrusted Event & Lifecycle Guards (`pill-controller.ts` — `C4-053`):**
     - Require `if (!event.isTrusted) return;` at the top of BOTH `onOutsidePointerDown` and `onPointerMove` (`TH-13`!).
     - Defer host DOM mount until the first trusted user hover (`onPointerMove`), eliminating premature `<div style="...2147483646...">` DOM fingerprinting before interaction.
     - Bump `this.interactionEpoch` on BOTH URL changes AND `this.activeVideo` switches; in `runDownload`, verify `epoch === this.interactionEpoch && this.ui.isPopoverOpen() && this.ui.isVisible()` before writing `"added"` / `"error"` (eliminating the zombie invisible popover wedge!). Close the popover automatically if `activeVideo` is removed or scrolls off-screen.
     - Attach global listeners **only** when `this.pageEligible === true`, and call `detachGlobalListeners()` inside `teardownActiveState()` (`0` leaked listeners on excluded sites!).
     - Traverse open `Element.shadowRoot` trees inside `VideoCandidateTracker.scan()` and `collectVideosFromNode()`, and enable `allFrames: true` in `content.ts` (with frame-origin checks).
     - Clamp `computePillAnchorCoords` using `doc.documentElement.clientWidth` / `clientHeight` (excluding Windows vertical scrollbar width!) and reserve full `320×420` popover footprint when open (flipping `block-end` / `inline-start` cleanly so popovers never clip off-screen!). Listen to `mozfullscreenchange` and `visualViewport` `resize`/`scroll`, check ancestor `opacity < 0.05` in `isElementVisuallyRendered`, and fix `pill-format.ts` to honest IEC `KiB`/`MiB`/`GiB` + `< 1s` duration formatting.
   - **Shadow Resilience, Contrast & Dialog A11y (`pill-ui.ts`, `pill-styles.ts`, `pill-icons.ts` — `C4-054`):**
     - Check `this.mounted && this.hostEl.isConnected` in `isMounted()`, and watch `document.documentElement` child removals so detached `hostEl` resets `this.mounted = false` and auto-remounts cleanly on next hover.
     - Append `!important` to every property of `VIDEO_PILL_HOST_CSS` (`all: initial !important; position: fixed !important; inset: 0 !important; ... display: block !important; opacity: 1 !important; visibility: visible !important;`).
     - Attach capture/bubble `stopPropagation()` on `popoverEl` and `anchorEl` `click` / `pointerdown` so subtitle checkboxes, labels, headers, and status boxes NEVER leak composed clicks to underlying page video players.
     - Fix `.vtx-action-btn[data-variant="primary"]` contrast to `--vtx-brand-on-primary: #0f1117` on `--vtx-brand-primary: #8d8cff` (**`6.58:1`**) / hover `#a5a4ff` (**`8.41:1`**).
     - Set `anchorEl.inert = !visible` (and `triggerBtn.tabIndex = visible ? 0 : -1`) alongside `aria-hidden` (including on initial construction!); add `aria-controls` on `triggerBtn`; move focus into `popoverEl` on open, trap `Tab` inside `popoverEl`, restore focus to `triggerBtn` on close, and patch disabled state in-place without destroying focused `.vtx-quality-btn` nodes; add `unicode-bidi: isolate` + `<bdi>` on mixed-direction strings; use instance-unique SVG gradient IDs (`vtx-pill-bg-${instanceId}`); and surface `thumbnailUrl` (strictly `https://` validated) + playlist count/selection affordance in `renderReady` (`Design-System.md §4.5`).
4. **W3C-Faithful Shadow DOM & Virtual-Timer Test Suite (`extension/tests/` — `C4-055`):**
   - Upgrade `video_pill_dom_mock.ts`: wire `MockShadowRoot.host` propagation with W3C `composed: true` target retargeting (`event.target` retargeted to `hostEl` across shadow boundary up to `doc` & `win`), implement `capture` phase + `stopPropagation()`, implement live `FakeMutationObserver` notifying on `appendChild`/`removeChild`/`remove()`, implement `win.getComputedStyle` & `MockNode.focus()` updating `doc.activeElement` (refusing focus inside `inert` subtrees!).
   - Replace all `5` wall-clock `setTimeout(r, 25..50)` sleeps across `extension.test.ts` and `batch_and_link_refresh.test.ts` with deterministic microtask/deferred-promise barriers and `afterEach(() => vi.useRealTimers())`.
   - Scan all `7 / 7` `video-pill/` files for `innerHTML`, assert WCAG contrast ratios on extension CSS, remove silent skips on missing `.output/` in `firefox_mv3.test.ts`, and add integration assertions covering `download.batch`, slow `1,700ms` handshakes, `captureRules: null`, CDN `application/octet-stream` `.m3u8`/`.mpd`, and `C4-038..C4-054`.

---

#### 2.4.7 Exact File-by-File Surgical Implementation Plan (`§2.4` — `12` IDs)

| Target File | Action | Defects | Est. Prod LOC (Before → After) | Surgical Changes |
| :--- | :---: | :--- | :---: | :--- |
| `extension/wxt.config.ts` & `extension/src/lib/permissions.ts` | Modify / **Create** | `C4-038` | `82 → 95`, `0 → 90` | Drop `"notifications"`; add explicit `extension_pages` CSP, `options_ui.open_in_tab: true`, store-build `key` toggle, per-user Brave path; add Firefox MV3 optional `host_permissions` checker & user-gesture requester. |
| `extension/src/lib/{content-disposition,firefox-capture,capture-engine}.ts` | **Create** / Modify | `C4-045` | `0 → 125`, `369 → 315`, `292 → 340` | Add `O(n)` quoted/RFC 5987 `Content-Disposition` parser; skip inline PDF/video/audio without `attachment`; read `originUrl`/`documentUrl`; check full redirect chain (`url`/`finalUrl`/`referrer`) in exclusion trie; fix IPv6 (`[::1]`), dot-prefix ext, non-`GET`, and `0`-byte capture. |
| `extension/src/entrypoints/{background,content}.ts` & `lib/context-menus.ts` | Modify | `C4-040`, `C4-051`, `C4-052`, `C4-053` | `483 → 520`, `157 → 195`, `113 → 130` | Add `browserFallbackBypass` & Incognito fallback guard; `onStartup` + serialized menu init + `video`/`audio` contexts; throttle `yt-navigate-finish`; per-tab `Alt`-bypass (`8s` + `Alt+Enter`); forward Firefox `documentUrl`; `allFrames: true`; `LinkRefresh` alarm badge clear. |
| `extension/src/entrypoints/{popup,options}/{main.ts,index.html,style.css}` & `lib/background-router.ts` | Modify | `C4-038`, `C4-041`, `C4-042`, `C4-052` | `537 → 565`, `122 → 165`, `585 → 610` | Sync rules/lang to Core via `settings.changed` + durable `storage.local`; hydration lock; `NaN`-safe `minFileSizeBytes`; safe `sendMessage` error handling; radix-trie wildcard toggle; in-place media row updates; Firefox permission onboarding banner; `:focus-visible`, verified `>= 4.5:1` buttons, `<h1>`, labeled `<select>`, `unicode-bidi: isolate`; sync `cancelLinkRefresh` to Core. |
| `extension/src/lib/{safe-suggest-guard,live-handoff}.ts` | Modify | `C4-044`, `C4-047`, `C4-041` | `76 → 92`, `584 → 620` | Release `suggest()` before `onTimeoutFallback`; reversible takeover across `cancel()`; single shared `1,700ms` `AbortSignal` + late `discardStaged`; stale `port === p` guard; media-RPC heartbeat pause; runtime `captureRules` guard; `VTX-IPC-003` batch cap + capability check; `sendSettingsChanged`. |
| `extension/src/lib/{batch-dispatch,batch-grabber,aho-corasick}.ts` | Modify | `C4-047` | `174 → 205`, `403 → 415`, `212 → 230` | Wire end-to-end `download.batch`; allow protocol-relative `//`; dedupe before `500` cap; `truncateUtf8Safe` + NUL strip; per-origin cookie cache + skip-not-`break`; cap Aho-Corasick DFA (`<= 256` patterns / `<= 4,096` states). |
| `extension/src/lib/{media-detector,tab-media-catalog,media-target-selector}.ts` | Modify | `C4-051` | `427 → 455`, `321 → 350`, `285 → 305` | Check `.m3u8`/`.mpd` before `application/octet-stream` noise; allow chunked streams; YouTube `/live`/`/embed`/`youtube-nocookie` + keep `music.youtube.com` origin; hash-SPA clear + `pageUrl` guard + finite `lastAccessMs` cap; newest-manifest priority + strict `sanitizeFormatId` + `MAX_SUBTITLE_LANGS = 16`. |
| `extension/src/lib/{link-refresh-state,link-refresh-banner,i18n}.ts` | Modify | `C4-052` | `424 → 445`, `53 → 82`, `307 → 440` | Coordinate single-tab `LinkRefresh` opening + window focus + UUID/TTL clamp; `<bdi dir="auto">` + RTLO strip + contextual Cancel `aria-label`; 6-form Arabic `Intl.PluralRules` + all `29 / 29` `VTX-*` localized strings + `Object.hasOwn`. |
| `extension/src/lib/video-pill/{pill-controller,pill-geometry,pill-ui,pill-styles,pill-format,pill-icons}.ts` | Modify | `C4-053`, `C4-054` | `572 → 610`, `343 → 395`, `569 → 615`, `456 → 480` | `event.isTrusted` on `window` pointer events; deferred mount; `interactionEpoch` on video switch & post-close `runDownload` guard; listener detach on excluded sites; open Shadow-Root video scan; `clientWidth`/`320×420` viewport clamping; auto-remount `!isConnected`; `!important` host CSS; composed click stop; `6.58:1`/`8.41:1` primary button contrast; `inert` hidden state + dialog focus trap; unique SVG IDs; `thumbnailUrl` + playlist affordance. |
| `extension/tests/{video_pill_dom_mock,video_pill,extension,firefox_mv3,batch_and_link_refresh,media_and_i18n}.test.ts` | Modify | `C4-055` | `tests` | Implement W3C Shadow-to-Window composed events, capture phase, `MutationObserver`, `getComputedStyle`, and `activeElement`/`inert` in mock; eliminate all wall-clock sleeps + `afterEach` timer restore; add regression coverage for `C4-038..C4-054`. |

---

## 3. Cross-Blueprint Handshake Contracts (`Blueprints 01, 02, 03, 05` & Stage PR-2)

### 3.1 Upstream Compile-Time Contracts Consumed from Blueprints `01`, `02` & `03`

| Upstream Blueprint | Wave Boundary | Exact Consumed Types, Traits, Commands & Helpers | Blueprint 04 Consumer Integration |
| :--- | :---: | :--- | :--- |
| **Blueprint 01 (`01-SECURITY-AND-ZERO-LEAKAGE`)** | `Wave 1, 3, 4` | `ApiError` private fields + getters (`err.code()`, `err.category()`, `err.recoverability()`, `err.user_message_key()`, `err.message_params()`, `err.suggested_actions()`, `err.technical_detail()`, `err.trace_id()`); `CanonicalUrl::parse_http`; `authorize_window(&WebviewWindow, WindowRole::{MainOnly, MainOrConfirm}, TraceId)`; `capabilities/{main,confirm}.json`; `shared/security/executable-policy.ts` (`56` extensions); `useSynchronousGraceLock(350)`; `resolveIsolatedCookieStoreId`; `authorizeContentScriptMediaTarget`. | `vortex-ipc/src/framing.rs` & `json_bridge.rs` (§2.1.6) read `ApiError` solely via getters; `open_external_url` (§2.1.5) calls `CanonicalUrl::parse_http`; `commands.rs` (§2.2.4) runs `authorize_window` on every command before `spawn_blocking`; `FileTypeBadge.tsx` (§2.3.5) delegates to `executable-policy.ts`; `SmartConfirmModal.tsx` (§2.3.4) consumes `useSynchronousGraceLock`; `batch-dispatch.ts`, `firefox-capture.ts`, and `background-router.ts` (§2.4) invoke `resolveIsolatedCookieStoreId` & `authorizeContentScriptMediaTarget`. |
| **Blueprint 02 (`02-CONCURRENCY-UNSAFE-AND-DURABILITY`)** | `Wave 1..4` | `DualPlaneEventBus` (`EventRecvOutcome::LaggedResyncRequired(u64)` → `vortex://state-resync-required`); `cmd_take_pending_open_urls` on React 19 `"main"` mount; `CoalescingSessionGate` (`sessionHydratedPromise` + serialized `chrome.storage.session` writer); `PlatformIntegration::subscribe_metered_network`; `StaComDispatcher` & dedicated MTA COM thread (`INetworkListManager` / `INetworkCostManager`). | `apps/desktop/src-tauri/src/events.rs` (§2.2.3) translates `LaggedResyncRequired` into `StateResyncRequiredEvent` triggering `useDownloadsStore.getState().refresh()`; `useCoreEvents.ts` (§2.3.3) drains `takePendingOpenUrls()` on React 19 mount; `bootstrap.rs` (§2.2.3) wires real MTA connectivity probing; `extension/src/entrypoints/background.ts` (§2.4.4) persists per-tab `Alt`-bypass and `LinkRefresh` state through `CoalescingSessionGate`. |
| **Blueprint 03 (`03-TRANSPORT-ENGINE-AND-MEDIA`)** | `Wave 1..4` | First-class media/playlist `Download` jobs registered in `DownloadRepository`/`DualPlaneEventBus` (`PostProcessStage::MediaMux`); `MediaPlaylistEntryDto` & `MediaBatchDispatchRequestDto` (`<= 500` items); non-split `QueueSchedule` (`end_minute_of_day: 1..=1440`); `AppEvent::PostActionCountdown { queue_id, action, seconds_remaining }` (`30s` cancellable); persisted `set_download_speed_limit(download_id, Option<SafeJsUint>)`. | `vortex-application/src/media_port.rs` (§2.1.5) derives `specta::Type` on `MediaPlaylistEntryDto` & `MediaBatchDispatchRequestDto`; `VirtualizedDownloadsTable` & `LiveInspectorDrawer` (§2.3.4) render media jobs through the exact same `useDownloadRowTelemetry(id)` selectors as HTTP/FTP downloads; `QueuesDrawer.tsx` & `PostActionBanner.tsx` (§2.3.3) wire non-split `QueueSchedule`, `set_download_speed_limit`, and the `30s` cancellable `PostActionCountdown` UI. |

---

### 3.2 Downstream Contracts Exposed to Blueprint `05` (`05-TOOLING-INSTALLERS-MODULARIZATION-AND-DOCS`)

1. **Wave 0 & Wave 3 Feature-Graph & Arch-Check Contract:**
   - `vortex-ipc --no-default-features --features client` and `apps/bridge` compile cleanly with zero `uuid`/`tokio`/`vortex-application` transitive dependencies, enabling Blueprint 05's `vortex-arch-check` feature-isolation gate and `justfile`/`ci.yml` standalone `vortex-bridge` check.
   - `crates/vortex-error/src/codes.rs` shrinks from `665` Prod LOC to `~285` Prod LOC via `define_error_codes!`, and `apps/desktop/ui/src/bindings/client.ts` shrinks from `1,197` LOC to `~280` LOC, establishing clean module boundaries ahead of Blueprint 05's Wave 5 `<= 650` Prod LOC gate (`C4-014`, `C4-017`, `C4-026`, `C1-084`).
2. **CI Read-Only Bindings, Bundle Size & Golden Wire Gates:**
   - `export_specta_typescript_bindings_to_ui` acts as a pure non-mutating drift assertion in CI; `apps/desktop/ui/dist/` contains `0` bytes of `devMock.ts`; `extension/.output/{chrome-mv3,firefox-mv3}/` stays `< 200 KiB` with `manifest.json` free of `"notifications"` and store builds free of `"key"`; and all `21 / 21` golden `.bin`/`.json` fixtures lock Channel A ↔ Channel B wire stability across `N / N-1 / N-2`.

---

### 3.3 Clean Interface Boundary for Stage PR-2 (`00-MASTER-REMEDIATION-PLAN.md` §3.8 — Charcoal/Copper Visual Overhaul + `P2-T17` New `v1.0` Screens)

Wave 4 fixes all correctness, contract, `10 Hz` render-budget, `WCAG 2.2 AA`, and `i18n` defects on the existing UI **without** preempting Stage PR-2's Charcoal/Copper visual redesign or `P2-T17` new screens:
- **Zero Hardcoded Hexes in Components:** Every desktop component (`VirtualizedDownloadsTable`, `SmartConfirmModal`, `LiveInspectorDrawer`, `SettingsModal`, `DiagnosticsPanel`, `FileTypeBadge`, `SegmentBarCanvas`, `VortexLogo`, `QueuesDrawer`, `PostActionBanner`) consumes exclusively semantic CSS custom properties from `@vortex/design-tokens/tokens.css` (`--vtx-bg-*`, `--vtx-brand-*`, `--vtx-status-*`, `--vtx-status-on-danger`, `--vtx-cat-*`). Stage PR-2 re-themes the entire application to Charcoal/Copper Dark & Light in one atomic `tokens.css` palette swap with `contrast.test.ts` validating `>= 4.5:1` automatically.
- **Ready-Made Typed Plumbing for `P2-T17` Screens:** `MediaPlaylistEntryDto`, `MediaBatchDispatchRequestDto`, `QueueDto`, `UpsertQueueCommand`, `PostActionCountdownEvent`, `useDownloadRowTelemetry(id)`, `useFocusTrap`, and `VtxErrorCard` (100% `29/29` EN/AR + `16/16` actions) are already typed, tested, and isolated in Wave 4 so Stage PR-2's YouTube/Playlist Quality Modal, Pattern Batch Dialog (`file[001-100].jpg`), Full Searchable Settings Page, 3-Step Onboarding Wizard, and Mini Floating Progress Pill compose directly atop Wave 4/5 modules with zero contract churn.

---

## 4. Red → Green Regression Test Matrix (`43 / 43` Owned `P0` & `P1` Defects)

Every owned **`P0 Critical` (`3`)** and **`P1 High` (`40`)** defect (**`43 / 43` total**) is gated by a mandatory deterministic **Red → Green** regression test below using `FakeClock`, `tokio::time::pause()`, `vi.useFakeTimers()`, JSDOM layout mocks, and W3C Shadow DOM event propagation (**zero wall-clock `sleep` timing flakiness**). The `5` owned `P2 Medium` defects (`C1-005`, `C1-006`, `C1-008`, `C1-009`, `C1-042`) are verified by the macro-exhaustiveness, `Recoverability::from_wire` precision, zero-alloc `Display`, single-Specta-export, and `size_of::<DomainEvent>() <= 96` unit gates in Section 2 and Section 5.

### 4.1 Wave 0 Regression Specification (`1` Test: `1 P0`)

| Test ID | Defect ID | Severity | Target Crate & Test File | Test Function Name | Adversarial Input / Failure Setup (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`W0-R4-01`** | **`C3-059`** | `P0 Critical` | `crates/vortex-ipc/tests/link_refresh_ipc.rs` | `client_feature_validates_link_refresh_uuid_without_uuid_crate` | Compile and run `cargo test -p vortex-ipc --no-default-features --features client --locked` and `cargo check -p vortex-bridge --locked`; feed `LinkRefreshCandidate` with nil UUID `"00000000-0000-0000-0000-000000000000"`, malformed `"not-a-uuid"`, and valid `"0192f3a4-7000-7000-8000-000000000001"`. | Both `vortex-bridge` and `vortex-ipc` (`client`-only) compile with exit code `0` (`0` `uuid` crate link); nil/malformed IDs return `ErrorCode::SecPolicyViolation`, valid RFC 9562 UUID returns `Ok(ValidatedUuidStr)`. |

---

### 4.2 Wave 1 Regression Specifications (`8` Tests: `1 P0`, `7 P1`)

| Test ID | Defect ID | Severity | Target Crate / Package & Test File | Test Function Name | Adversarial Input / Failure Setup (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`W1-R4-01`** | **`C1-001`** | `P1 High` | `crates/vortex-error/src/codes.rs` | `all_29_error_codes_emit_canonical_vtx_message_keys` | Iterate all `ErrorCode::ALL` (`29` variants) and construct `ApiError::new(code, trace_id)` asserting `user_message_key()` matches `"errors.VTX-..."` instead of orphaned `"errors.net.*"`. | Every `code` satisfies `code.default_message_key() == format!("errors.{}", code.as_str())` and `err.user_message_key() == code.default_message_key()`. |
| **`W1-R4-02`** | **`C1-002`** | `P1 High` | `crates/vortex-error/tests/public_api.rs` | `unknown_enum_value_error_is_nameable_at_crate_root` | External integration test importing `use vortex_error::{ErrorCode, Recoverability, UnknownEnumValueError};` and binding `let err: UnknownEnumValueError = "BOGUS".parse::<ErrorCode>().unwrap_err();`. | Compiles cleanly outside `vortex-error`, exposing `err.kind == "ErrorCode"` and `err.value == "BOGUS"`. |
| **`W1-R4-03`** | **`C1-037`** | `P1 High` | `crates/vortex-domain/src/value_objects.rs` | `value_objects_reject_invalid_serde_and_bypass_inputs` | Deserialize `QueueId("")`, `QueueId("a\0b")`, `CategoryId("VIDEO")`, `WorkerId(0)`, `WorkerId(33)`, `DownloadId(Uuid::nil())`, uppercase/short `Checksum`, and inverted `Timestamps { updated_at_ms < created_at_ms }`. | Empty/CTL `QueueId`, `WorkerId(0)`/`33`, nil `DownloadId`/`EventId`, invalid `Checksum`, and inverted `Timestamps` all return `Err`; `CategoryId("VIDEO")` normalizes to `"video"`. |
| **`W1-R4-04`** | **`C1-072`** | `P1 High` | `crates/vortex-application/src/config.rs` | `app_config_serde_and_validate_block_unc_traversal_and_bad_rules` | Deserialize `AppConfig` with `schema_version: 99`, `default_download_dir: r"\\evil\share"`, `"../../Windows"`, `global_speed_limit_bps: Some(0)`, `capture_rules.min_file_size_bytes: 0`, and `extensions: vec!["*"]`; verify `KNOWN_TOP_LEVEL_CONFIG_KEYS` covers all 4 previously missing keys. | Every invalid config returns `Err` carrying caller `TraceId`; `ConfigManager::load_or_init` logs `0` unknown-key warnings for `auto_scale_connections`, `enable_http2`, `allow_private_network`, `pause_on_metered_network`. |
| **`W1-R4-05`** | **`C1-073`** | `P1 High` | `crates/vortex-application/tests/specta_contracts.rs` | `specta_exports_zero_splits_and_non_null_safe_js_integers` | Export `AppConfig`, `DownloadSummaryDto`, `ProgressSnapshotDto`, `ClipboardUrlDetectedDto`, `MediaInspectResultDto`, `MediaPlaylistEntryDto`, and `MediaBatchDispatchRequestDto` via `specta_typescript::Typescript`. | Exported TS contains `0` `_Serialize`/`_Deserialize` splits, `0` `: number | null` on required `u64`/`i64` fields, `snake_case` on `ClipboardUrlDetectedDto`, and rejects `u64 > 2^53 - 1` on `SafeJsUint` deserialize. |
| **`W1-R4-06`** | **`C1-083`** | `P1 High` | `crates/vortex-application/tests/use_cases_contracts.rs` | `verify_checksum_and_open_require_completed_and_never_resurrect` | Call `verify_download_checksum` & `open_downloaded_file` on a `Paused` download; delete a `Completed` download while hashing is paused mid-flight; run `verify_download_checksum` with a mismatched hash after a prior match; call `open_external_url("ftp://host/a")` and `add_download` preserving browser `suggested_name`. | `Paused` calls fail with `SecPolicyViolation`; mid-hash deletion does not resurrect row (`find == None`); mismatch clears `verified_checksum` to `None`; `ftp://` rejected by `open_external_url`; browser `suggested_name` preserved and direct viewer URLs canonicalized. |
| **`W1-R4-07`** | **`C4-034`** | `P0 Critical` | `crates/vortex-ipc/src/json_bridge.rs` | `channel_a_json_omits_absent_optionals_and_unifies_recoverability` | Encode `HelloAck` (`language: None`), `BringToFront` (`open_url: None`), and `ApiError` (`Recoverability::Permanent` and `Recoverability::Transient { retry_after_ms: None }`) to Channel A JSON; attempt encoding `LinkRefreshCandidate { candidate: None }`. | JSON output contains **zero** `"retryAfterMs": null`, `"openUrl": null`, `"captureRules": null`, or `"candidate": null`; `ApiError.recoverability` serializes as `{ "kind": "Permanent" }` / `{ "kind": "Transient" }` matching Channel C verbatim; `candidate: None` returns `Err(IpcFrameInvalid)`. |
| **`W1-R4-08`** | **`C4-035`** | `P1 High` | `packages/protocol/src/protocol.test.ts` | `isAllowedTransferUrl enforces UTF-8 bytes, rejects CTL/userinfo/port0 and exports taxonomy sets` | Feed 3,500 Arabic chars (`> 8,192` UTF-8 bytes), `"https://ex.com/a\r\nX:1"`, `"https://ex.com/a\0.pdf"`, `"https://"`, `"https://user:pw@ex.com/a"`, `"https://ex.com:0/a"`, `"ftps://ex.com/a.zip"`. | Over-byte UTF-8, CRLF, NUL, hostless, userinfo, and port-`0` all return `false`; valid `http`/`https`/`ftp`/`ftps` return `true`; `ERROR_CODE_SET.size === 29`, `ERROR_CATEGORY_SET.size === 9`, `SUGGESTED_ACTION_SET.size === 16`. |

---

### 4.3 Wave 3 Regression Specifications (`2` Tests: `2 P1`)

| Test ID | Defect ID | Severity | Target Crate & Test File | Test Function Name | Adversarial Input / Failure Setup (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`W3-R4-01`** | **`C3-062`** | `P1 High` | `crates/vortex-ipc/tests/bridge_and_pipe_roundtrip.rs` | `server_handles_download_batch_diagnostics_and_enforces_capabilities` | Connect IPC client negotiating `["handoff", "batch-grabber", "diag-dump"]` and send valid `DownloadBatch` (`3` items), oversized `DownloadBatch` (`501` items), and `DiagnosticsDumpReq`; connect a `"cli"` client negotiating only `["health-check"]` and attempt `DownloadBatch` + trigger `AppEvent::LinkRefreshRequested`. | Valid batch returns `DownloadHandoffAck { accepted: true }`; `501`-item batch returns `VTX-SEC-001`; `DiagnosticsDumpReq` returns redacted `DiagnosticsDumpResp`; unnegotiated `"cli"` client receives `VTX-IPC-003` and `0` unsolicited `LinkRefreshBegin` pushes. |
| **`W3-R4-02`** | **`C3-065`** | `P1 High` | `crates/vortex-ipc/tests/golden_wire.rs` | `all_21_golden_bin_and_json_fixtures_roundtrip_over_real_named_pipe` | Load all `21 / 21` `v1_*.bin` and `v1_*.json` fixtures (every optional proto3 field populated), assert `decode_bin == decode_json == encode_redecode`, and run `SyncPipeClient::{send_envelope, recv_envelope, try_clone}` against a real `spawn_ipc_server` Named Pipe. | All `21 / 21` variants decode identically across Channel A & Channel B with zero dropped optional fields, and concurrent real Named Pipe clients complete cleanly under `MAX_CONCURRENT_PIPE_CLIENTS`. |

---

### 4.4 Wave 4 Regression Specifications (`32` Tests: `1 P0`, `31 P1`)

| Test ID | Defect ID | Severity | Target Package & Test File | Test Function Name | Adversarial Input / Failure Setup (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`W4-R4-01`** | **`C1-004`** | `P1 High` | `apps/desktop/ui/src/errorCard.test.tsx` | `live inspector dispatches all 16 SuggestedAction variants with zero no-ops` | Render `LiveInspectorDrawer` across errors emitting every one of the `16` `SuggestedAction` values and click every action button. | All `16 / 16` actions invoke their corresponding mocked `vortexApi` / UI handler (including `EnterCredentials`, `UpdateVortex`, `ExportDiagnostics`, `CheckConnection`, `InspectUrl`, `RepairBrowserBridge`, and byte-0 `RestartFromBeginning`). |
| **`W4-R4-02`** | **`C4-005`** | `P1 High` | `apps/desktop/src-tauri/src/events.rs` | `connectivity_reaper_hot_reload_and_localized_chrome_work_live` | Flip mocked `INetworkListManager` probe to `false`, advance virtual clock past `6s` undo + `15s` reaper, update `AppConfig.default_download_dir` & `language = "ar"` via `watch` channel, and emit `DownloadCompleted` + `ProgressBatch`. | `ConnectivityChanged(false)` emitted; expired deletion purged from disk; disk monitor re-anchored to new drive; tray/toast text switches to Arabic with sanitized filename (no UUID) and `MiB/s` unit; events routed via `emit_to`. |
| **`W4-R4-03`** | **`C4-007`** | `P1 High` | `apps/desktop/src-tauri/src/commands.rs` | `commands_validate_strictly_preserve_queue_priority_and_guard_picker` | Invoke `cmd_add_download` with invalid `category_id: "bad\0"`, valid `queue_id: "night"` + `priority: Priority::High`, and UNC `save_dir: r"\\evil\share"`; pass invalid UUID `"<secret>"` to `cmd_pause_download`; trigger 2 concurrent `cmd_pick_folder` calls. | Invalid category/UNC/UUID fail with `ErrorCode::SecPolicyViolation` and zero `"<secret>"` echo in `technical_detail`; valid queue/priority propagate to `ApplicationService`; second concurrent `cmd_pick_folder` returns `Ok(None)` without opening a duplicate dialog. |
| **`W4-R4-04`** | **`C4-010`** | `P0 Critical` | `apps/desktop/ui/src/bindings/contracts.test.ts` | `assertExact fails compile on drift and vortexApi normalizes rejections and priority casing` | Include `@ts-expect-error` negative test `const _bad: AssertExact<"a", "b"> = true;`; reject `generated.commands.cmdAddDownload` with a plain Rust JSON `ApiError`; return lowercase `"high"` `DownloadSummaryDto.priority`. | `tsc --noEmit` proves negative assertion actually rejects mismatch; `vortexApi.addDownload` rejects with normalized `ApiError` (never `"[object Object]"`) and preserves lowercase `"high"` priority. |
| **`W4-R4-05`** | **`C4-011`** | `P1 High` | `apps/desktop/src-tauri/src/commands.rs` | `export_specta_typescript_bindings_to_ui` | Run `cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked` without `VORTEX_UPDATE_BINDINGS`. | Test asserts exact equality with committed `generated.ts` without modifying disk (`git diff` empty), verifies `0` non-optional `number | null` fields, and verifies all `13` typed `events.*` exports exist. |
| **`W4-R4-06`** | **`C4-012`** | `P1 High` | `apps/desktop/ui/src/bindings/errorNormalizer.test.ts` | `normalizeApiError preserves Error.message, rejects NaN/arrays/unknown enums and segmentMap guards NaN` | Pass `new Error("Undo expired token=SECRET")`, `{ retryAfterMs: NaN, messageParams: ["x"], suggestedActions: ["Bogus"], code: "actions" }`, and call `generateDemoSegmentMap(NaN)` & `generateDemoSegmentMap(1.1)`. | `Error.message` preserved & redacted; `retryAfterMs` omitted on `NaN`/`-5`; array `messageParams` becomes `{}`; `suggestedActions` falls back to `["CopyDiagnostics"]`; `code` falls back to `"VTX-BUG-001"`; `segmentMap` yields valid `512`-byte buffer with worker heads `< 512`. |
| **`W4-R4-07`** | **`C4-013`** | `P1 High` | `apps/desktop/ui/src/queuesAndProdBundle.test.tsx` | `multi-queue commands and 30s post-action banner work and prod build excludes devMock` | Trigger `PostActionCountdownEvent { seconds_remaining: 25, action: "shutdown_system" }` and click `[Cancel]`; exercise `QueuesDrawer` create/start/stop; inspect `vite.config.ts` and built prod `dist/assets/*.js`. | `cmd_cancel_post_action` invoked; queue commands wired; `vite.config.ts` has `strictPort: true`; prod `dist/` contains `0` occurrences of `DEMO_FALLBACK_DOWNLOADS`. |
| **`W4-R4-08`** | **`C4-016`** | `P1 High` | `apps/desktop/ui/src/a11y.test.tsx` | `dark danger button, focus-visible outlines, 24px chip targets and pre-paint hydration pass WCAG 2.2 AA` | Mount dark-mode `.vtx-btn-danger`, `.vtx-chip-remove`, `.vtx-search-input`, and execute `boot-theme.js` with stored Arabic Light preferences. | Dark `.vtx-btn-danger` uses `--vtx-status-on-danger` (`6.82:1`); zero `outline: none` on inputs; `.vtx-chip-remove` `>= 24×24px`; `documentElement` updates to `lang="ar" dir="rtl" data-theme="light"` synchronously before React mount. |
| **`W4-R4-09`** | **`C4-019`** | `P1 High` | `apps/desktop/ui/src/lifecycle.test.tsx` | `StrictMode cleans pending listeners, refresh drops stale out-of-order responses and confirm cold-boot never flashes manual form` | Mount `<StrictMode><App /></StrictMode>` with delayed `listen()` promises; resolve search `"u"` *after* `"ubuntu"`; click status filter; mount `?mode=confirm` resolving to empty staged queue. | Exact `1` listener per event after StrictMode remount; `"ubuntu"` results remain displayed; `1` `listDownloads` call per sidebar click; `?mode=confirm` shows loading skeleton then closes window without flashing manual form. |
| **`W4-R4-10`** | **`C4-020`** | `P1 High` | `apps/desktop/ui/src/telemetryIsolation.test.tsx` | `10Hz progress batches trigger 0 root App re-renders, Space activates buttons and Shift+Delete opens permanent dialog` | Dispatch `50` `applyProgressBatch` ticks (then complete item); focus `[Settings]` button and press `Space`; press `Shift+Delete` on a row; render `SegmentBarCanvas` under `dir="rtl"`. | Root `<App />` render count increments by `0` during 50 ticks; completed ID evicted from `telemetryById`; `Space` does NOT toggle download pause; `Shift+Delete` opens red confirmation calling `removeDownload(id, true)`; RTL canvas draws from right edge without `Math.ceil` bleed. |
| **`W4-R4-11`** | **`C4-021`** | `P1 High` | `apps/desktop/ui/src/a11y.test.tsx` | `VirtualizedDownloadsTable uses WAI-ARIA role="grid", roving tabIndex, arrow keys and multi-selection with 0 nested-interactive violations` | Mount populated `VirtualizedDownloadsTable` with 50 rows, run `axe.run` (`nested-interactive` enabled), navigate with `ArrowDown`/`Home`/`End`, `Ctrl+Click` / `Shift+Click`, and press `Enter` on focused `[Delete]` button vs completed row. | `0` `axe-core` violations; only `1` row has `tabIndex={0}`; multi-select tracks exact ID set; `Enter` on nested `[Delete]` does NOT open inspector; `Enter` on completed row invokes `onOpenFile`. |
| **`W4-R4-12`** | **`C4-023`** | `P1 High` | `apps/desktop/ui/src/clipboardBanner.test.tsx` | `SmartConfirmModal localizes ApiError, avoids HtmlTrap on media clipboard links, preserves edits and restores .tar.gz` | Reject `addDownload` with `VTX-DISK-005`; click `[Add Download]` on a YouTube `media_url` `ClipboardBanner`; type custom filename before slow probe settles; edit `"archive.tar.gz"` to `"archive.tar"` and click `[Restore .tar.gz]`. | Displays localized `VTX-DISK-005` string (not `"[object Object]"`); YouTube link does NOT trigger `html_trap`; user-typed filename survives probe completion; restore produces `"archive.tar.gz"` (not `"archive.tar.tar.gz"`). |
| **`W4-R4-13`** | **`C4-024`** | `P1 High` | `apps/desktop/ui/src/inspector.test.tsx` | `LiveInspectorDrawer clears stale details on switch, executes byte-0 RestartFromBeginning and disarms LinkRefresh on close` | Switch inspector from completed Download A (with checksum) to Download B; click `RestartFromBeginning` and `ChangeFolder`; mount `LinkRefreshPanel` in `<StrictMode>` with `triggerNonce = 1` then unmount. | Download B renders `null` details until fetched (no A checksum flash); `RestartFromBeginning` calls `cancelDownload(id, true)` + byte-0 restart; `ChangeFolder` calls `pickFolder`; `beginLinkRefresh` called exactly `1` time and `cancelLinkRefresh` called on unmount. |
| **`W4-R4-14`** | **`C4-025`** | `P1 High` | `apps/desktop/ui/src/settingsAndDiagnostics.test.tsx` | `SettingsModal rolls back preview on cancel with system theme and 9 controls; DiagnosticsPanel polls logs and localizes RTL` | Switch theme/lang in `SettingsModal` and press `Escape`; enter `"https://ads.test/p"` into excluded hosts; open `DiagnosticsPanel` in `"ar"` with `core_ok: false, db_ok: true, quarantined_records: 3` and advance fake timer `2,000ms`. | `Escape` restores initial theme & language; host input rejects/normalizes URL; all 9 `AppConfig` fields editable; `DiagnosticsPanel` renders 100% Arabic labels, shows degraded danger state, surfaces `quarantined_records = 3`, polls logs at `2s`, and has `0` nested `role="dialog"`. |
| **`W4-R4-15`** | **`C4-028`** | `P1 High` | `apps/desktop/ui/src/errorCard.test.tsx` | `all 29 ErrorCodes translate in EN and AR with ICU messageParams and 6-form Arabic plurals` | Iterate all `29` `ErrorCode`s in `"en"` and `"ar"` with `{ drive: "D:", needed: "4 GiB", filesystem: "FAT32", size: "5 GiB" }`; test `toolbar.pendingCaptures` for counts `0, 1, 2, 3, 11, 100` in Arabic. | `29 / 29` codes in EN and AR produce distinct non-fallback strings interpolating `{drive}`/`{filesystem}`; Arabic count `0` uses `zero` form and `11` uses accusative tanwin `many` form. |
| **`W4-R4-16`** | **`C4-029`** | `P1 High` | `apps/desktop/ui/src/shared/lib/format.test.ts` | `formatBytes, formatBytesDual, formatSpeed and formatEta guard NaN/Infinity, use honest IEC/SI and prevent 1024 rollover` | Call `formatBytes(NaN)`, `formatBytes(Infinity)`, `formatBytes(1_073_741_823)`, `formatBytesDual(1_120_000_000)`, `formatBytesDual(999_999_999)`, `formatSpeed(0.4)`, `formatEta(0.4)`, `formatEta(1e25)`. | `NaN`/`Infinity` → `"—"`; `1 GiB - 1` → `"1.00 GiB"` (no `"1024 MB"`); `1.12e9` → `"1.04 GiB (1.12 GB)"`; `formatSpeed(0.4)` → `"< 1 B/s"`; `formatEta(0.4)` → `"< 1s"`; `1e25` → `"> 999d"`. |
| **`W4-R4-17`** | **`C4-030`** | `P1 High` | `apps/desktop/ui/src/errorCard.test.tsx` | `VortexErrorBoundary localizes and redacts errors; VtxErrorCard awaits clipboard and blocks i18next option injection` | Throw `new Error("Auth Bearer SECRET_JWT")` inside `VortexErrorBoundary` under `"en"`; pass `messageParams: { lng: "en", ns: "bogus" }` inside Arabic `VtxErrorCard` and reject `navigator.clipboard.writeText`. | Boundary renders English text with `[REDACTED]` (zero `"SECRET_JWT"` or Arabic fallback); `VtxErrorCard` stays Arabic (`ns`/`lng` ignored), does NOT show `"Copied"` on clipboard rejection, and sets `aria-live="assertive"` + `dir="ltr"`. |
| **`W4-R4-18`** | **`C4-031`** | `P1 High` | `apps/desktop/ui/src/sharedUi.test.tsx` | `isExecutableFilename catches trailing spaces/dots and ADS; FileTypeBadge prioritizes executable risk; charts survive NaN` | Test `"payload.exe ."`, `"payload.exe::$DATA"`, `"dir.mp4/README"`; render `FileTypeBadge` with `categoryId="compressed"` and `fileName="installer.exe"`; pass `[NaN, Infinity, 5_000_000]` to `SpeedChartCanvas` & `SpeedSparkline`. | Both Win32 bypasses return `true`; `FileTypeBadge` renders `Cpu` executable icon using theme tokens (`strokeWidth=1.75`); charts render finite `<canvas>` path without `NaN` corruption. |
| **`W4-R4-19`** | **`C4-032`** | `P1 High` | `apps/desktop/ui/src/virtualization.test.tsx` | `mounted TanStack Virtual scrolls 10000 rows and CSS-loaded axe-core wcag22aa audits populated table` | Mount `VirtualizedDownloadsTable` with `10,000` rows in `600px` JSDOM viewport, scroll `scrollTop` to `280,000px`, and run `axe.run` with `tokens.css` + `styles.css` injected and `color-contrast` + `nested-interactive` enabled (`wcag22aa`). | Real virtualizer mounts row `~5000` (proving non-SSR windowing) with `<= 28` DOM rows; `axe-core` returns `0` violations; physical CSS regex catches `left: 4px;` & `border-left-color: red;`. |
| **`W4-R4-20`** | **`C4-033`** | `P1 High` | `packages/design-tokens/src/contrast.test.ts` | `tokens.css direct audit passes >= 4.5:1 across all light/dark/tint pairs and rejects malformed hex` | Parse `packages/design-tokens/tokens.css` directly, alpha-blend all `--vtx-tint-*` & `--vtx-brand-subtle` over rail/surface/elevated backgrounds, check `DOWNLOAD_ROW_HEIGHT_PX === 56` & `RADIUS_PX`, and pass `"#GGGGGG"` to `relativeLuminance`. | All `23` checked foreground/background token pairs measure `>= 4.5:1`; row-height & radius match `tokens.css` 1:1; `"#GGGGGG"` throws an explicit `Error`. |
| **`W4-R4-21`** | **`C4-038`** | `P1 High` | `extension/tests/firefox_mv3.test.ts` | `manifest drops notifications, enforces extension CSP, widens options_ui and prompts Firefox host permissions` | Inspect built/generated Chrome & Firefox manifests (`VORTEX_STORE_BUILD=1` vs dev); simulate Firefox `permissions.contains` returning `false` when opening Popup. | `"notifications"` absent; `extension_pages` CSP includes `base-uri 'none'` & `frame-ancestors 'none'`; `options_ui.open_in_tab === true`; store build omits `"key"`; Popup shows `[Grant Site Access]` banner triggering `permissions.request`. |
| **`W4-R4-22`** | **`C4-040`** | `P1 High` | `extension/tests/extension.test.ts` | `context menu fallback bypasses re-interception, guards Incognito, throttles yt-navigate-finish and scopes Alt-bypass per tab` | Fail bridge handoff on context-menu click in normal & Incognito tabs; dispatch `50` `yt-navigate-finish` events on `evil.test` in `10ms`; press `Alt+Click` in Tab 1 while Tab 2 downloads. | Normal fallback registers bypass token (no second interception); Incognito skips `chrome.downloads.download`; `evil.test` dispatches `0` `vortex.spaNavigate` IPCs; Tab 1 `Alt`-bypass does NOT suppress capture in Tab 2. |
| **`W4-R4-23`** | **`C4-041`** | `P1 High` | `extension/tests/extension.test.ts` | `Popup/Options settings sync to Core surviving HelloAck, reject NaN minFileSizeBytes and match wildcard hosts` | Edit `excludedHosts` (`["*.example.com"]`) and `minFileSizeBytes` in Popup/Options, reconnect Core sending stale `HelloAck`, enter `"abc"` into `minSizeEl`, and visit `cdn.example.com`. | Extension flushes `settings.changed` to Core so next `HelloAck` preserves user edits; `"abc"` shows validation error (never sends `null`); `cdn.example.com` shows `"Re-enable site"` via radix trie. |
| **`W4-R4-24`** | **`C4-042`** | `P1 High` | `extension/tests/media_and_i18n.test.ts` | `Popup and Options stylesheets meet WCAG 2.2 AA contrast, focus-visible, heading and bidi isolation` | Audit `popup/style.css`, `options/style.css`, `popup/index.html`, and rendered `formatSelect` / `#lang-toggle`. | `0` `outline: none` rules; `:focus-visible` present; `.btn-media-action` (`6.29:1`), `.btn-primary` gradient (`>= 5.36:1`), and `.btn-refresh-cancel` (`6.41:1`) all pass `>= 4.5:1`; `<h1>` present; `formatSelect` & `#lang-toggle` carry `aria-label`; all `dir="ltr"` nodes set `unicode-bidi: isolate`. |
| **`W4-R4-25`** | **`C4-044`** | `P1 High` | `extension/tests/extension.test.ts` | `shared 1700ms AbortSignal discards late Core probe, stale port disconnect is ignored and media RPC survives heartbeat` | Use fake timers: delay cold `hello.ack` (`1,100ms`) + `download.handoffAck` (`900ms`, total `2,000ms`), throw inside `onTimeoutFallback`, disconnect a replaced stale `Port`, and run a `12s` `media.inspect` across a `5s` heartbeat tick. | `SafeSuggestGuard` calls `suggest()` before `onTimeoutFallback` (`0` lost downloads) and sends `discardStaged` on late Core reply (`0` double downloads); stale port disconnect does NOT tear down active port; `12s` `media.inspect` succeeds uninterrupted. |
| **`W4-R4-26`** | **`C4-045`** | `P1 High` | `extension/tests/firefox_mv3.test.ts` | `Firefox preserves inline PDF/video frames, parses quoted Content-Disposition and blocks CDN-redirect excluded hosts` | Send `200 OK` `application/pdf` & `video/mp4` without `attachment`; parse `attachment; filename="Report; \"Final\".pdf"`; test `github.com` (excluded) redirecting to `objects.githubusercontent.com`; test `[::1]:8080`, `.zip` prefix, `PUT`, and `0`-byte file. | Inline PDF/video returns `{}` (not cancelled); filename parses as `Report; Final.pdf`; CDN redirect respects `github.com` exclusion; IPv6, `.zip`, non-`GET`, and `0`-byte threshold all behave strictly as specified. |
| **`W4-R4-27`** | **`C4-047`** | `P1 High` | `extension/tests/batch_and_link_refresh.test.ts` | `batch grabber preserves protocol-relative links, truncates UTF-8 safely, caps Aho-Corasick DFA and dispatches download.batch` | Scan `<a href="//cdn.example/a.zip">` + `255`-char CJK title (`765` UTF-8 bytes) + `\0` filename + `1,000` extension patterns; dispatch batch over `NativeBridgeClient`. | Protocol-relative link resolved to `https://cdn.example/a.zip`; title truncated `<= 512` UTF-8 bytes without splitting surrogates or retaining `\0`; `AhoCorasickMatcher` enforces `<= 256` patterns / `<= 4,096` states (`< 1 MiB`); `download.batch` sent with `"batch-grabber"` capability check. |
| **`W4-R4-28`** | **`C4-051`** | `P1 High` | `extension/tests/media_and_i18n.test.ts` | `media detector accepts octet-stream manifests, YouTube live/embed/music routes, clears hash-SPA streams and enforces formatId grammar` | Feed `https://cdn.test/master.m3u8` with `Content-Type: application/octet-stream`; detect `youtube-nocookie.com/embed/abc`, `youtube.com/live/xyz`, `music.youtube.com/watch?v=1&list=PL`; navigate `#/v/1` → `#/v/2`; hydrate `lastAccessMs: NaN`; pass `"best --exec"` to `sanitizeFormatId`. | `.m3u8` detected; all YouTube routes recognized preserving `music.youtube.com` origin; hash-SPA clears old streams; `NaN` timestamp sanitized so `buckets.size <= 32`; `"best --exec"` rejected. |
| **`W4-R4-29`** | **`C4-052`** | `P1 High` | `extension/tests/batch_and_link_refresh.test.ts` | `LinkRefresh coordinates single tab, syncs cancel, isolates RTLO filenames and localizes all 29 ErrorCodes and 6-form Arabic plurals` | Emit `LinkRefreshBegin` with `alreadyOpenedByCore` / normalized existing tab; click Popup Cancel; render `"evil_\u202Efdp.exe"` in Arabic banner; format all `29` `ErrorCode`s + Arabic counts `0, 1, 2, 5, 11`. | Zero duplicate tabs opened; Core cancel RPC sent & badge cleared on TTL alarm; `\u202E` stripped and name wrapped in `<bdi dir="auto">`; all `29/29` `VTX-*` codes localized & 6 Arabic plural forms accurate. |
| **`W4-R4-30`** | **`C4-053`** | `P1 High` | `extension/tests/video_pill.test.ts` | `VideoPillController ignores untrusted pointer events, guards post-close runDownload, detaches listeners and clamps popover` | Dispatch untrusted `window` `pointerdown`/`pointermove` (`isTrusted: false`); close popover before `runDownload` settles; switch active video mid-inspect; exclude site; position video at bottom-right edge of viewport with `17px` scrollbar. | Untrusted events ignored (`TH-13`); settled `runDownload` after close does NOT wedge `isPopoverOpen() === true`; stale inspect ignored; global listeners detached (`0` callbacks on excluded site); popover clamped inside `clientWidth`/`clientHeight`. |
| **`W4-R4-31`** | **`C4-054`** | `P1 High` | `extension/tests/video_pill.test.ts` | `ClosedShadowPillUi auto-remounts after host removal, isolates !important styles, blocks composed click leaks and enforces inert/contrast` | Call `hostEl.remove()` then hover `<video>`; dispatch composed `click` on subtitle checkbox; inspect `VIDEO_PILL_HOST_CSS`, primary button contrast, and `triggerBtn` focusability when hidden. | Detachment detected via `isConnected` and pill remounts cleanly; `0` clicks escape closed shadow root to `window`; `VIDEO_PILL_HOST_CSS` has `!important` on all declarations; primary button `>= 6.58:1`; `anchorEl.inert === true` when hidden blocks `focus()`. |
| **`W4-R4-32`** | **`C4-055`** | `P1 High` | `extension/tests/video_pill.test.ts` | `W3C shadow-to-window mock propagates composed events, runs MutationObserver and executes with zero wall-clock sleeps` | Dispatch `composed: true` click inside `MockShadowRoot` without `stopPropagation` (proving mock catches leaks), trigger `removeChild` through `FakeMutationObserver`, and grep `extension/tests/` for unguarded `setTimeout(r,`. | Composed event retargets to `hostEl` and reaches `win` (proving real test fidelity); `FakeMutationObserver` delivers `removedNodes`; `0` wall-clock `setTimeout` sleeps remain in `extension/tests/`. |

---

## 5. Wave-by-Wave Contract, UI & Extension Exit Verification Commands

All commands below use strict **Windows PowerShell 5.1** syntax (`;` + `$LASTEXITCODE` checks, `git grep` instead of `rg`, `cargo run -p vortex-arch-check --locked`, and verified `pnpm` workspace scripts).

### 5.1 Wave 0 Exit Gate (`C3-059` — Standalone `vortex-bridge` & `vortex-ipc/client` Isolation)

```powershell
cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo clippy -p vortex-ipc --no-default-features --features client --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 5.2 Wave 1 Exit Gate (`13` Defects — `vortex-error`, `vortex-domain`, `vortex-application`, `@vortex/protocol`)

```powershell
cargo nextest run -p vortex-error -p vortex-domain -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo clippy -p vortex-error -p vortex-domain -p vortex-application --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --filter @vortex/protocol typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }
# Verify zero remaining `specta(type = f64)` or SQLite aliases on wire boundary structs:
git grep -n "specta(type = .*f64" crates/vortex-error/src crates/vortex-application/src; if ($LASTEXITCODE -eq 0) { Write-Error "Found forbidden specta(type = f64)"; exit 1 }
git grep -n "#\[serde(alias" crates/vortex-error/src; if ($LASTEXITCODE -eq 0) { Write-Error "Found forbidden SQLite alias in vortex-error"; exit 1 }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 5.3 Wave 3 Exit Gate (`2` Defects — `vortex-ipc` `DownloadBatch`, `DiagnosticsDumpReq` & `21 / 21` Golden Wire Fixtures)

```powershell
cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo nextest run -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo nextest run -p vortex-ipc --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo clippy -p vortex-ipc -p vortex-bridge --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
# Verify 21/21 frozen golden .bin and .json fixtures exist:
$bins = (Get-ChildItem crates/vortex-ipc/tests/golden/v1_*.bin).Count
$jsons = (Get-ChildItem crates/vortex-ipc/tests/golden/v1_*.json).Count
if ($bins -lt 21 -or $jsons -lt 21) { Write-Error "Expected >=21 golden .bin and .json fixtures (got bin=$bins json=$jsons)"; exit 1 }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 5.4 Wave 4 Exit Gate (`32` Defects — Tauri Runtime, React 19 UI, Design Tokens & Dual-Browser MV3 Extension)

```powershell
# 1. Read-only Specta drift gate & Rust desktop tests
cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
git diff --exit-code apps/desktop/ui/src/bindings/generated.ts; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo nextest run -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo clippy -p vortex-desktop --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }

# 2. Design tokens, Protocol, Desktop UI & MV3 Extension test + typecheck + lint gates
pnpm --filter @vortex/design-tokens test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }

# 3. Production bundle builds & tree-shake / manifest / < 200 KiB hygiene checks
pnpm --filter @vortex/desktop-ui build; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --filter @vortex/extension build; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --filter @vortex/extension build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }

# Verify devMock is 100% tree-shaken out of production Desktop UI bundle:
$mockHits = Select-String -Path apps\desktop\ui\dist\assets\*.js -Pattern 'DEMO_FALLBACK_DOWNLOADS'
if ($mockHits) { Write-Error "devMock leaked into production UI bundle!"; exit 1 }

# Verify zero unused "notifications" permission in Chrome & Firefox MV3 manifests:
$notifHits = Select-String -Path extension\.output\chrome-mv3\manifest.json,extension\.output\firefox-mv3\manifest.json -Pattern '"notifications"'
if ($notifHits) { Write-Error "Unused notifications permission present in MV3 manifest!"; exit 1 }

# Verify zero _Serialize / _Deserialize splits in generated.ts:
git grep -n "_Serialize\|_Deserialize" apps/desktop/ui/src/bindings/generated.ts; if ($LASTEXITCODE -eq 0) { Write-Error "Found Specta _Serialize/_Deserialize split in generated.ts"; exit 1 }

cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
```
