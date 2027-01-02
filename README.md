<div align="center">
  <img src="assets/vortex-logo.svg" width="96" height="96" alt="Vortex Download Manager logo" />
  <h1>Vortex Download Manager</h1>
  <p>
    <strong>High-throughput, open-source download manager for Windows built with Rust, Tauri 2, and React 19.</strong>
  </p>

  <p>
    <a href="https://github.com/shehabhassanpro-stack/vortex-download-manager/actions/workflows/ci.yml">
      <img src="https://github.com/shehabhassanpro-stack/vortex-download-manager/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="https://github.com/shehabhassanpro-stack/vortex-download-manager/actions/workflows/security.yml">
      <img src="https://github.com/shehabhassanpro-stack/vortex-download-manager/actions/workflows/security.yml/badge.svg" alt="Security &amp; CodeQL" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg" alt="License: GPL-3.0-or-later" />
    </a>
    <img src="https://img.shields.io/badge/rust-1.100%20%7C%20Edition%202024-orange.svg" alt="Rust 1.100 | Edition 2024" />
    <img src="https://img.shields.io/badge/platform-Windows%20x64-0078D6.svg" alt="Platform: Windows x64" />
  </p>
</div>

---

## Overview

Vortex is a free, open-source download manager engineered for full line-rate transfers, crash safety, and predictable behavior across hostile real-world hosts. It separates a zero-panic Rust core (`14` production crates/binaries + `3` verification tools) from a lightweight Tauri 2 / React 19 desktop UI and a dual-browser MV3 extension (**Brave / Chrome / Edge Chromium MV3** and **Firefox MV3**)—shipping zero telemetry, zero ads, and compile-time per-user Windows installers under `15 MiB` that require no administrator privileges.

See [`CHANGELOG.md`](CHANGELOG.md) for full milestone and hardening history.

### Why Vortex

Most desktop download managers either rely on closed-source native hooks that trigger antivirus heuristics, stall when writing parallel segments to disk, or break on modern CDNs and single-stream hosts (Cloudflare JA4 checks, single-use links, strict concurrency caps). Vortex addresses these at the transport, engine, media, and filesystem layers:

- **Concurrent Overlapped Disk I/O (`IocpDispatcher` + `AlignedSlabPool` + `FSCTL_SET_SPARSE`)** — Each worker coalesces contiguous reads into `4 KiB`-aligned `2 MiB` slabs dispatched through a per-worker double-buffered async write pipeline (`depth = 2`) over Win32 `FILE_FLAG_OVERLAPPED` IOCP under a process-wide `32 MiB` byte-weighted backpressure budget. There is no post-download file assembly step and no NTFS zero-fill freeze.
- **High-BDP Adaptive Transport, FTP/FTPS & Hybrid Media (`vortex-net`, `vortex-proto-ftp`, `vortex-media`)** — Supports `HTTP/2` (`ALPN: h2, http/1.1` with explicit `16 MiB` stream / `64 MiB` connection windows and `.adaptive_window(false)` so `hyper` preserves full BDP windows, multi-connection pooling, and `85%` lookahead stream prefetch), `512 KiB` HTTP/1.1 read buffering, Multi-IP CDN round-robin striping with live `60s` slow-edge IP quarantine, `BBRv3 PROBE_CRUISE / Gradient2 + AIMD` dynamic worker scaling (`1..32` connections driven by live `500ms` kernel `WSAIoctl(SIO_TCP_INFO)` RTT telemetry, `60s` `WindowedMinFilter`, and `2.5s` ring-buffer speed smoothing for `CV < 8%`), Passive **FTP / Explicit & Implicit FTPS**, and a **YouTube / HLS (`.m3u8`) / DASH (`.mpd`) + `AES-128`** hybrid media pipeline with on-demand Ed25519 + SHA-256 verified `yt-dlp` and reproducible GPLv3-only `ffmpeg-min` (`tools/ffmpeg-min-build/`).
- **End-Game Tail Hedging, Multi-Queue Scheduling, Integrity & Link Refresh** — Launches hedged requests on the final `<= min(2%, 16 MiB)` whenever a straggler falls below `30%` of peer median throughput, steps down non-fatally on strict single-stream hosts (`SmartHostProfileCache`), enforces `Global -> Queue -> Download` `HierarchicalRateLimiter` caps and `MultiQueueScheduler` time windows / metered-network guards, verifies `BLAKE3` (SIMD/Rayon) / `SHA-256` / `Repr-Digest` strictly pre-rename, refreshes expired URLs with a constant-time `64 KiB` byte-prefix sanity check, and provides a password-manager-safe clipboard URL monitor (`ADR-019`).
- **Confirmation-First Dual-Browser Capture (Brave / Chrome / Edge + Firefox MV3)** — Intercepts browser downloads through an official dual-target MV3 extension (`chrome-mv3` via `onDeterminingFilename` + `SafeSuggestGuard`; `firefox-mv3` via blocking `webRequest.onHeadersReceived`), a Closed Shadow DOM floating video pill, an Aho-Corasick batch link grabber, and a lean **`718 KB`** (`701.50 KiB`) Native Messaging bridge (`vortex-bridge.exe` using non-generic `JsonObj` codecs) over Owner-SID Named Pipes (zero local TCP ports), registered per-user in `HKCU` across all 4 browsers.
- **Defense-in-Depth Security (`TH-01` – `TH-33`)** — Lossless `512-byte` magic-byte inspection + `56`-extension `TH-23` executable launch shield, socket-level SSRF & anti-DNS-rebinding `TransportPool` (`TH-26`) + `PASV 227` anti-FTP-bounce, `64 KiB` / `100`-header response & chunked-trailer limits (`TH-27`), origin-pinned Windows DPAPI credentials (`TH-28`), NTFS reparse-point TOCTOU protection (`TH-29`), RTLO spoofing sanitization (`TH-30`), owner-only NTFS DACLs (`TH-31`), IPC rate limiting (`TH-32`), Mark-of-the-Web + `IAttachmentExecute` AV scanning, strict exact-origin `WebView2` `on_navigation` locking (`TH-33`), and `32/32` SHA-pinned GitHub Actions workflows (`TH-16`).
- **Crash-Safe Non-Blocking Durability (`ADR-008` + `ADR-022`)** — `AbortOnDrop` Epoch-Snapshot background checkpoints (`128 MiB` dirty pages after `min 4s`, or `checkpoint_interval_secs` default `20s`, configurable `5..=120s`) execute `FlushFileBuffers` via a shared `RwLock::read()` (`0.0 ms` worker stall) *before* monotonic `.vortex.meta` and SQLite WAL commits; `Pause`, `Graceful Shutdown`, `Cancel`, and `Finalize` strictly await any in-flight background checkpoint and run an exclusive flush barrier.
- **Bilingual English & Arabic Desktop UI** — Bilingual **English (`"en"` LTR default)** and **Arabic (`"ar"` RTL)** interface built with React 19, Zustand, TanStack Virtual, calm OKLCH tokens, 100% vanilla CSS Logical Properties (enforced by ESLint + `scripts/check-css-logical.mjs`), live 512-bin segment map, 60-second speed chart, integrity inspector, and `WCAG 2.2 AA` contrast compliance.

---

## Verified Budgets & Benchmarks

All budgets below are enforced in automated CI (`.github/workflows/ci.yml`), `scripts/verify-installers.ps1`, `tools/arch-check`, and `tools/bench/tests/mvp_budgets.rs` on Windows x64 (`v0.1.1` Post-Wave-5 Hardened):

| Metric | Enforced Budget | Verified Value | Enforcement Gate |
|---|---|---|---|
| Thin Native Messaging bridge (`vortex-bridge.exe`) | `< 1 MB` (`< 760 KB` lean target) | **`701.50 KiB` (`718 KB`)** | `verify-installers.ps1` + `mvp_budgets` + `ci.yml` |
| Desktop UI production bundle (gzip JS+CSS) | `< 200 KiB` | **`176.06 KiB`** | `ci.yml` + `verify-installers.ps1` |
| Chromium MV3 extension (`chrome-mv3`, uncompressed) | `< 200 KiB` | **`194.27 KiB`** | `ci.yml` + `verify-installers.ps1` |
| Firefox MV3 extension (`firefox-mv3`, uncompressed) | `< 200 KiB` | **`196.15 KiB`** | `ci.yml` + `verify-installers.ps1` |
| Windows Per-User NSIS installer (no UAC) | `< 15 MiB` | **`7.71 MiB`** | `ci.yml` + `verify-installers.ps1` |
| Windows Per-User WiX MSI installer (compile-time No-UAC `ALLUSERS=2` / `MSIINSTALLPERUSER=1`) | `< 15 MiB` | **`11.01 MiB`** | `ci.yml` + `verify-installers.ps1` |
| Multi-resolution application icon (`icon.ico`) | `<= 45 KiB` | **`43.53 KiB`** | `verify-installers.ps1` |
| Core in-memory footprint (`Download` / `AppEvent`) | `< 320 B` / `<= 96 B` | **`312 B` / `48 B`** | Compile-time `const` asserts (`vortex-domain` / `vortex-application`) |
| Architecture modularity cap (`vortex-arch-check`) | `<= 650` Prod LOC (`0` exceptions) | **`0`-entry `GOD_FILE_ALLOWLIST`** | `cargo run -p vortex-arch-check --locked` + `ci.yml` |
| 20 GiB sparse file tail write (flushed) | `< 50 ms` | **`< 50 ms`** | `mvp_budgets` (`ci.yml`) |
| 64 MiB download across 8 workers (`WriteFile` syscalls) | `<= 64` (`>= 1.5 MiB/write`) | **`<= 64` syscalls** (`99%+` reduction) | `throughput_and_bbr` (`ci.yml`) |
| Steady line-rate variance (`10 MiB/s` aggregate cap) | `CV < 8%` (`p10/p50 >= 0.88`) | **`CV < 8%`** (`0.0 ms` checkpoint stall) | `steady_line_rate` (`ci.yml`) |
| Headless Core cold start (`spawn` -> Named Pipe health) | `< 300 ms` | **`< 300 ms`** | `mvp_budgets` (`ci.yml`) |
| Idle background Core memory (WebView2 closed) | `< 60 MiB` | **`< 60 MiB`** | `mvp_budgets` (`ci.yml`) |
| Line coverage (`error` / `domain` / `engine` · all `14` prod crates) | `>= 90%` each · `>= 75%` combined | **Enforced (`--all-features`)** | `just test-cov` + `ci.yml` |

---

## Architecture

Vortex follows a strict **5-level Hexagonal + Layered + DDD** dependency DAG enforced automatically on every build by [`tools/arch-check`](tools/arch-check):

```mermaid
flowchart LR
  subgraph Browser["Chromium (Brave / Chrome / Edge) & Firefox MV3"]
    EXT["Dual-Target MV3 Extension (WXT + TS)"]
  end

  subgraph Bridge["Native Messaging Host"]
    BR["vortex-bridge.exe (718 KB < 1 MB)"]
  end

  subgraph Core["Vortex Desktop & Core (vortex-desktop.exe)"]
    IPC["vortex-ipc (Owner-SID Named Pipe / UDS + Protobuf v3)"]
    APP["vortex-application (CQRS-lite Use Cases & ISP Ports)"]
    DOM["vortex-domain (Pure FSM, RangeSet, BBRv3, Queue, Clipboard)"]
    ENG["vortex-engine (Supervisor, Coalescing Workers, Scheduler, Limiter)"]
    NET["vortex-net (HTTP/2 + HTTP/1.1 + Multi-IP + TransportPool)"]
    FTP["vortex-proto-ftp (Passive FTP + Explicit/Implicit FTPS)"]
    MED["vortex-media (YouTube / HLS / DASH + Signed Toolchain Mgr)"]
    IO["vortex-io (IocpDispatcher, AlignedSlabPool, IntegrityVerifier)"]
    STO["vortex-storage (SQLite WAL + Origin-Pinned DPAPI Vault)"]
    PLT["vortex-platform (Win32 COM, DACLs, MotW/AV, Lifecycle, Clipboard)"]
    UI["Tauri 2 WebView2 + React 19 UI (tauri-specta)"]
  end

  EXT <-- "stdio 4B JSON" --> BR
  BR <-- "Named Pipe Protobuf" --> IPC
  IPC --> APP
  UI <-- "Typed IPC (generated.ts)" --> APP
  APP --> DOM
  APP --> ENG
  ENG --> NET
  ENG --> FTP
  ENG --> MED
  ENG --> IO
  ENG --> STO
  APP --> PLT
```

### Workspace Layout (`17` Cargo Workspace Members + `4` TypeScript Packages)

| Layer | Crates / Packages | Responsibility |
|---|---|---|
| **Level 0** | `crates/vortex-error` | Single-source `29`-code `VTX-*` error taxonomy (`define_error_codes!`), validated `ApiError`, `SafeJsUint`, `TraceId` (UUIDv7) |
| **Level 1** | `crates/vortex-domain`, `crates/vortex-observability` | Pure domain FSM (`Download` `312 B`), `RangeSet`, `SegmentationPolicy`, `BBRv3`, `Queue`, `ClipboardUrlClassifier`, magic-byte/`56`-ext security; zero-leak redaction, `< 2 MiB` Flight Recorder, `SizeRotatingFile` |
| **Level 2** | `crates/vortex-application` | ISP hexagonal ports (`ByteSource`, `FileSink`, `MediaEnginePort`, `SecretStore`, `PlatformIntegration`), boxed `AppEvent` (`48 B`), CQRS-lite use cases, `ProtocolRouterByteSource`, `LinkRefreshCoordinator`, `ClipboardMonitor`, `AppConfig` |
| **Level 3** | `crates/vortex-engine`, `crates/vortex-net`, `crates/vortex-proto-ftp`, `crates/vortex-media`, `crates/vortex-storage`, `crates/vortex-io`, `crates/vortex-ipc`, `crates/vortex-platform` | Actor supervision, `MultiQueueScheduler`, `HierarchicalRateLimiter`, High-BDP `HTTP/2` & `HTTP/1.1` `TransportPool`, FTP/FTPS, YouTube/HLS/DASH + signed `MediaToolchainManager`, SQLite WAL + DPAPI, Win32 IOCP + `IntegrityVerifier`, Protobuf Named Pipe/UDS server, Windows OS integration |
| **Level 4** | `apps/desktop/src-tauri`, `apps/desktop/ui`, `apps/bridge`, `extension/`, `packages/protocol`, `packages/design-tokens` | Tauri 2 Composition Root (`vortex-desktop.exe`), React 19 UI, thin `718 KB` Native Messaging bridge (`vortex-bridge.exe`), Chromium + Firefox MV3 extension, shared wire guards & OKLCH tokens |
| **Tools** | `tools/arch-check`, `tools/test-lab`, `tools/bench`, `tools/ffmpeg-min-build` | Token-lexed architecture & `<= 650` Prod LOC gate, programmable hostile HTTP/1.1 & HTTP/2 server, Criterion + MVP budget suite, reproducible GPLv3-only minimal FFmpeg build & compliance gate |

---

## Getting Started

### Prerequisites (Windows 10 / 11 x64)

- **Rust `1.100.0`** (Edition 2024, MSRV `1.100`; pinned automatically via [`rust-toolchain.toml`](rust-toolchain.toml))
- **Node.js `24+`** (`>=24.0.0 <27.0.0`) and **`pnpm@12.23.0`** (`>=12.0.0 <13.0.0`; see [`package.json`](package.json))
- **Protobuf compiler (`protoc`)** available on `PATH`
- **Cargo tools** (optional, for full local CI): `cargo-nextest`, `cargo-llvm-cov`, `cargo-deny`, `cargo-audit`, and [`just`](https://github.com/casey/just)

### Build & Run Locally (Windows PowerShell 5.1)

```powershell
# 1. Install JavaScript / TypeScript workspace dependencies
pnpm install

# 2. Verify formatting, standalone bridge, strict Clippy (-D warnings), DAG/size gate, bindings, GPL FFmpeg, bundles & tests
just ci

# 3. Build Desktop UI & both Chromium MV3 and Firefox MV3 extensions
pnpm build:ui
pnpm build:ext
pnpm build:ext:firefox

# 4. Build Per-User Windows NSIS (.exe) & compile-time No-UAC WiX (.msi) installers (< 15 MiB gate)
just build-installer
```

Built installers are written to:
- `target/release/bundle/nsis/Vortex Download Manager_0.1.1_x64-setup.exe`
- `target/release/bundle/msi/Vortex Download Manager_0.1.1_x64_en-US.msi`

To load the browser extension locally:
- **Brave / Chrome / Edge (Chromium MV3):** Open `brave://extensions` (or `chrome://extensions`), enable **Developer mode**, click **Load unpacked**, and select `extension/.output/chrome-mv3`.
- **Firefox (Firefox MV3):** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on...**, and select `extension/.output/firefox-mv3/manifest.json`.
- Launch Vortex Desktop (it automatically registers the per-user `HKCU` Native Messaging manifests for **Brave**, **Chrome**, **Edge**, and **Firefox** without admin rights).

### Running Tests & Benchmarks

```powershell
# Full Rust (all features) & TypeScript test suite
just test

# Real Browser + vortex-bridge.exe + vortex-desktop.exe End-to-End suite
just e2e-brave

# Performance, memory (< 60 MiB), Cold Start (< 300 ms), 20 GiB sparse (< 50 ms), < 5% CPU & Criterion budgets
just check-budgets

# 14-crate Rust coverage gates (>= 90% error/domain/engine, >= 75% all 14 production crates)
just test-cov

# Reproducible GPLv3-only FFmpeg recipe compliance check
just verify-ffmpeg-license
```

---

## Documentation

Engineering design specifications, remediation plans, and Architecture Decision Records live in [`docs/`](docs/) *(code, governance docs, remediation blueprints, and handoff ledgers are strictly English; legacy foundational architecture/ADR specs preserve Arabic prose with exact English technical identifiers and contracts)*:

- [`CHANGELOG.md`](CHANGELOG.md) — Keep-a-Changelog release and remediation history
- [`docs/Vortex-Architecture-Design.md`](docs/Vortex-Architecture-Design.md) — Full Software Architecture & Technical Design Document
- [`docs/Tasks.md`](docs/Tasks.md) — Master topological roadmap, Phase 1.9 remediation ledger, and completion gates (`Phase 0` – `Phase 4`)
- [`docs/Engineering-Standards.md`](docs/Engineering-Standards.md) — Coding standards, zero-panic rules, narrow `unsafe` charter, testing, and review checklists
- [`docs/Protocol-Spec.md`](docs/Protocol-Spec.md) — Channel A / B / C IPC specification (`Protobuf v3` + `tauri-specta`)
- [`docs/Threat-Model.md`](docs/Threat-Model.md) — Microsoft SDL STRIDE threat matrix (`TH-01` – `TH-33`)
- [`docs/Ultra-High-Throughput-Engine-Spec.md`](docs/Ultra-High-Throughput-Engine-Spec.md) — Phase 1.7 Overlapped IOCP, High-BDP HTTP/2, and BBR/Gradient2 design
- [`docs/Steady-Line-Rate-And-Zero-Stall-Spec.md`](docs/Steady-Line-Rate-And-Zero-Stall-Spec.md) — Phase 1.8 (`v0.1.1`) zero-stall pipelined I/O, non-blocking checkpoints, H2 lookahead prefetch, and BBRv3 cruise design
- [`docs/adr/README.md`](docs/adr/README.md) — Architecture Decision Records (`ADR-001` – `ADR-022`, including [`ADR-022`](docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md))
- [`docs/HANDOFF.md`](docs/HANDOFF.md) — Shift handoff ledger, verified active invariants, and current execution status

---

## Roadmap

- **Phases 0 – 1.8 (`v0.1.0` – `v0.1.1` — Completed ✅):** Core engine, overlapped sparse disk I/O, High-BDP HTTP/2 & Multi-IP transport, non-blocking epoch-snapshot background checkpoints (`RwLock::read()`), per-worker double-buffered async write pipeline (`depth = 2`), protocol-aware `12s/25s` staggered leases + HTTP/2 `85%` lookahead prefetch, BBRv3 `PROBE_CRUISE` saturation rollback with live `500ms` smoothed RTT & slow-edge IP quarantine, `2.5s` ring-buffer speedometer (`CV < 8%`), End-Game hedging, strict-host step-down, confirmation-first capture, 5-layer security hardening, and per-user Windows installers.
- **Phase 1.9 (`Waves 0–5` — Forensic Audit Remediation, `339` Defects — Wave 5C Final Closure):** Supply-chain & `32/32` SHA-pinned CI lockdown, zero-leakage redaction & `< 2 MiB` Flight Recorder, real Win32 `IocpDispatcher` + `AlignedSlabPool`, HTTP/2/FTP/Media/IPC/Platform hardening, Desktop UI & MV3 extension hardening, compile-time No-UAC MSI + unified 4-browser `HKCU` Native Messaging, reproducible GPLv3-only `tools/ffmpeg-min-build` compliance gate, `0`-entry `<= 650` Prod LOC modularization, and automated Zero-Stale-Docs truth sync.
- **Phase 2 (`v1.0` — `12` Core Tasks Implemented ✅ | `8` Remaining in Stages `PR-1..PR-4`):**
  - **Implemented (`P2-T03..P2-T15` ✅):** `HierarchicalRateLimiter`, `IntegrityVerifier` (`BLAKE3` / `SHA-256` / `Repr-Digest`), `vortex-proto-ftp` (FTP/FTPS), `MediaToolchainManager` + GPLv3 `tools/ffmpeg-min-build/`, `vortex-media` (YouTube / HLS / DASH + `AES-128`), media IPC/SPA detector, Closed Shadow DOM floating video pill, Aho-Corasick batch link grabber, Firefox MV3 support, `MultiQueueScheduler`, Link Refresh with `64 KiB` prefix sanity check, and Secure Clipboard Monitor.
  - **Remaining (`Stage PR-1..PR-4`, gated on Phase 1.9 Wave 5 Exit Gate):** `P2-T16` Full Proxy/Auth (`PR-1`), Charcoal/Copper Visual Overhaul + `P2-T17` remaining `v1.0` UI screens (`PR-2`), `P2-T18` WCAG 2.2 AA & bilingual visual regression (`PR-3`), and `P2-T19..P2-T23` Fuzzing, Chaos/Mutants, Opt-In Crash Minidumps, Signed Auto-Update (`tauri-plugin-updater`), Azure Trusted Signing, SLSA Level 3, and CycloneDX SBOM (`PR-4`).
- **Phase 3 (`v1.x` — Planned):** HTTP/3 (`quinn`/`h3`), SFTP, Metalink 4, `apps/cli` (`vortex-cli`), sandboxed WASM plugins (`vortex-plugin-host` / `wasmtime`), safe auto-extract, portable mode.
- **Phase 4 (`v2.0` — Planned):** Native BitTorrent (`librqbit`), macOS & Linux support, Safari extension, Site Grabber, LEDBAT++ polite mode, `io_uring` / Windows `IoRing`.

---

## Security & Privacy

- **Zero Telemetry (`ADR-014`):** Vortex makes no analytics, tracking, or background phone-home requests.
- **Strict Non-Goals (`ADR-011`):** DRM circumvention and CAPTCHA bypassing are permanently out of scope.
- **Vulnerability Disclosure:** Please report security issues privately through GitHub Private Vulnerability Reporting—never in public issues. See [`SECURITY.md`](SECURITY.md) for current `v0.x` response targets and Stage PR-4 signed-update plans.

## Contributing

Contributions are welcome. Please review [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CHANGELOG.md`](CHANGELOG.md), and [`docs/Engineering-Standards.md`](docs/Engineering-Standards.md) before opening a pull request.

## License

- Core engine, desktop application, and native bridge: **[GPL-3.0-or-later](LICENSE)**
- Browser extension wrapper (`extension/`): **[MPL-2.0 OR GPL-3.0-or-later](extension/LICENSE)** (see [`ADR-013`](docs/adr/0013-gpl3-license.md))
