# Changelog

All notable changes to **Vortex Download Manager** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Phase 2 Core (`P2-T03` – `P2-T15`) and Phase 1.9 Forensic Audit Root-Cause Remediation (`Waves 0–5` — supply-chain, security, concurrency/IOCP, transport/media/IPC/platform, Desktop UI/MV3 extension, compile-time No-UAC installers, `0`-entry `<= 650` Prod LOC modularization, and Zero-Stale-Docs truth sync).

### Added

- **Engine Intelligence & Integrity (`P2-T03`, `P2-T04`)**
  - Implemented `HierarchicalRateLimiter` (`Global -> Queue -> Download` token-bucket hierarchy with lock-free unlimited fast path and live `ConfigPort::subscribe()` hot-reload).
  - Implemented `IntegrityVerifier` (`crates/vortex-io/src/integrity.rs`, `#![forbid(unsafe_code)]`) supporting SIMD/Rayon `BLAKE3`, `SHA-256`, `SHA-1`, `MD5`, RFC 9530 `Repr-Digest`/`Digest`/`Content-MD5` capture, checksum manifest parsing, and strict pre-rename atomic verification (`VTX-INTG-001`).
- **FTP/FTPS & Hybrid Media Pipeline (`P2-T06`, `P2-T07`, `P2-T08`)**
  - Added `crates/vortex-proto-ftp` (`#![forbid(unsafe_code)]`) for Passive FTP (`EPSV`/`PASV`) and Explicit/Implicit FTPS with `TH-26` control + `PASV 227` anti-FTP-bounce SSRF enforcement and `ProtocolRouterByteSource` scheme dispatch.
  - Added `crates/vortex-media` (`#![forbid(unsafe_code)]`) with Ed25519 + SHA-256 verified on-demand `MediaToolchainManager`, reproducible GPLv3-only `tools/ffmpeg-min-build/` + tamper-proof `verify-gpl-compliance.ps1`, 3-stage YouTube/site hybrid resolver (`9 MiB` chunk lease cap, RAII zero-wiped `EphemeralCookieFile`, `FFmpeg -c copy` / `libmp3lame` / `libopus` muxing), and native HLS (`.m3u8`) + multi-period DASH (`.mpd`) + in-memory `Zeroizing<[u8; 16]>` `AES-128-CBC` streaming with strict `ADR-011` (`VTX-SEC-002`) DRM rejection.
- **Dual-Browser MV3 Extension & Power-User Workflows (`P2-T09` – `P2-T15`)**
  - Added passive media/YouTube SPA detector, `media.*` IPC routes, Closed Shadow DOM floating video pill (`TH-13`, `event.isTrusted`), typed-array Aho-Corasick batch link grabber (`MAX_BATCH_LINKS = 500`, `TH-14`), and **Firefox MV3** support (`wxt build -b firefox`, blocking `webRequest.onHeadersReceived`, `com.vortex.bridge.firefox.json` `allowed_extensions`).
  - Added `MultiQueueScheduler` (`crates/vortex-domain/src/queue/`, SQLite `v1 -> v2` migration, Windows `INetworkCostManager` metered-network guard, `30s` cancellable enum-only `PostCompleteAction` countdown), Link Refresh with constant-time `64 KiB` byte-prefix sanity verification, and password-manager-safe Win32 Clipboard Monitor (`ADR-019`, 3-format privacy gate, random-keyed `blake3::keyed_hash` deduplication, `ClipboardBanner.tsx`).
- **Compile-Time Signable No-UAC Windows Installers & Unified 4-Browser Native Messaging (`Wave 5A`)**
  - Added custom `installer/windows/main.wxs` + `native-hosts.wxs` compiling `ALLUSERS=2`, `MSIINSTALLPERUSER=1`, and `PID_WORDCOUNT & 8 != 0` directly at build time (eliminating post-build COM mutation so Authenticode signatures stay intact), unified 4-browser `HKCU` Native Messaging registration (`Brave`, `Chrome`, `Edge`, `Firefox`), and enforced `< 15 MiB` installer, `< 1 MB` bridge, `<= 45 KiB` `icon.ico`, and `< 200 KiB` UI/extension CI bundle gates.
- **Benchmarking, Hostile Test Lab & Supply-Chain Tooling (`Wave 0`, `Wave 5A`)**
  - Added `scripts/check-css-logical.mjs` for 100% `.css` and Shadow DOM CSS Logical Property enforcement, expanded `tools/bench` with 3 Criterion hot-path suites and full `mvp_budgets` CI enforcement, and achieved 100% route + HTTP/2 self-test coverage in `tools/test-lab`.

### Changed

- **Workspace Modularization & `<= 650` Prod LOC Enforcement (`Wave 5B`)**
  - Expanded Cargo workspace to **`17` members** (`12` `crates/*` + `2` `apps/*` + `3` `tools/*`) alongside **`4` TypeScript workspace packages** (`@vortex/desktop-ui`, `@vortex/extension`, `@vortex/design-tokens`, `@vortex/protocol`).
  - Decomposed all `17` non-generated legacy God-Files across `L0`–`L4` (including `vortex-application/src/use_cases/*`, `vortex-platform/src/win32/*`, `apps/desktop/src-tauri/src/{commands,bootstrap}/*`, `apps/desktop/ui/src/styles/*` + FSD feature barrels, and `extension/src/lib/*`), activating a **`0`-entry `GOD_FILE_ALLOWLIST`** (`<= 650` Prod LOC hard cap) in token-lexed `vortex-arch-check`.
  - Boxed large enum/struct payloads (`Download` `312 B < 320 B`, `AppEvent` `48 B <= 96 B`) and replaced derived `serde` visitors in `vortex-ipc` Channel A codecs with non-generic `JsonObj` helpers, shrinking `vortex-bridge.exe` from `882.50 KiB` to **`701.50 KiB` (`718 KB`)**.
  - Pinned exact Rust toolchain `1.100.0` (MSRV `1.100`, Edition 2024), `Node.js >=24 <27`, `pnpm@12.23.0`, ESLint 10, Vite 7, and exact `specta` RC pins with `SafeJsUint` wire contracts.

### Security & Fixed

- **Supply-Chain, CI & Zero-Leakage Hardening (`Waves 0–4`)**
  - Hardened `deny.toml` (`all-features = true`, `yanked = "deny"`, `unsound = "all"`, `unused-allowed-license = "deny"`, banning `openssl-sys`, `OpenSSL`, and `CDLA-Permissive-2.0`) and SHA-pinned `32/32` GitHub Actions `uses:` references with least-privilege `permissions`.
  - Consolidated `vortex-error` into a single-source `define_error_codes!` registry (`29` codes, `16` actions, private invariant-validated `ApiError` with `<= 2,048 B` Level 0 scrubbed `technicalDetail`), hardened `vortex-observability` redaction and `< 2 MiB` `FlightRecorder`, enforced `56` high-risk `TH-23` executable extensions, pinned a real non-zero `VORTEX_TOOLCHAIN_ED25519_PUBKEY`, and locked `WebView2` `on_navigation` strictly to exact local origins/ports (`TH-33`).
  - Upgraded `vortex-io` to a dedicated Win32 `IocpDispatcher` + `AlignedSlabPool`, upgraded `vortex-engine` `CheckpointCoordinator` to `AbortOnDrop` with monotonic sidecar epoch fencing (`S_bg <= S_final`) and un-clamped `checkpoint_interval_secs` (`5..=120s`, default `20s`, early flush on `128 MiB` dirty after `4s`), disabled `hyper` `.adaptive_window(true)` so High-BDP `16/64 MiB` HTTP/2 windows are never clobbered, replaced the Win32 `HWND_MESSAGE` shutdown listener with a hidden top-level `WS_POPUP` window (`WM_QUERYENDSESSION`/`WM_ENDSESSION`), and fixed standalone `vortex-bridge` (`vortex-ipc --no-default-features --features client`) compilation and Unix `0600` UDS parity.

## [0.1.1] - 2026-12-06

Phase 1.8 stabilization release delivering steady line-rate throughput (`CV < 8%`), zero-stall pipelined I/O, modular engine architecture, child-worker panic isolation, and default English (`LTR`) UI.

### Added

- **Steady Line-Rate & Zero-Stall Engine (Phase 1.8 / `ADR-022`)**
  - **Non-Blocking Checkpointer:** Epoch-snapshot background checkpoints (`128 MiB` dirty pages after `4s`, or configured checkpoint interval) execute `FlushFileBuffers` under a shared `RwLock::read()` (`0.0 ms` worker stall) before `.vortex.meta` and SQLite WAL commit, with strict in-flight barrier joins before `Pause`, `Graceful Shutdown`, `Cancel`, and `Finalize`.
  - **Double-Buffered Async Disk I/O:** Per-worker `depth = 2` async `2 MiB` slab write pipeline decouples network reads from disk flushes while preserving the `32 MiB` byte-weighted backpressure semaphore.
  - **BBRv3 `PROBE_CRUISE` & Live Kernel RTT:** Added `PROBE_CRUISE` saturation rollback driven by live `500ms` smoothed `WSAIoctl(SIO_TCP_INFO)` RTT telemetry, slow-edge IP quarantine, protocol-aware `12s/25s` staggered leases, HTTP/2 `85%` lookahead stream prefetch, and a `2.5s` ring-buffer `SlidingWindowSpeed` meter (`CV < 8%`).
- **Modular `worker/` Engine & Child-Worker Bulkhead (`P1.8-T10`, `P1.8-T11`)**
  - Split monolithic `worker.rs` into focused production modules (`mod.rs`, `session.rs`, `scaling.rs`, `range_loop.rs`, `checkpoint.rs`, `io_pipeline.rs`) plus `tests.rs` with zero behavior regressions.
  - Isolated child range-worker and End-Game hedge panics via guarded `worker_joins.join_next()` polling and post-loop drain, terminating only the affected session immediately with `VTX-BUG-001` (`BugInternalIsolated`) and zero impact on concurrent healthy downloads.

### Changed

- **Default UI Locale (`en` LTR):** Switched the default desktop UI locale to English (`"en"` LTR) across `AppConfig::default()`, `index.html`, `i18next`, and demo bindings while preserving full bilingual English (`LTR`) / Arabic (`RTL`) translations and live switching.

## [0.1.0] - 2026-11-27

Initial public Windows x64 milestone completing Phases 0, 1, 1.5, 1.6, and 1.7.

### Added

- **Core Architecture & Observability (Phase 0)**
  - Strict 5-level Hexagonal + DDD workspace (initial `15` Rust workspace members + `4` TypeScript packages, expanded to `17` Cargo workspace members in Phase 2) enforced by `vortex-arch-check`.
  - Unified `VTX-*` error taxonomy (`vortex-error`), structured JSONL logging, in-memory Flight Recorder, and automatic zero-leakage URL/credential redaction (`vortex-observability`).
  - Programmable hostile HTTP test server (`tools/test-lab`) and performance budget harness (`tools/bench`).
- **Crash-Safe Core Engine, Storage & Browser Bridge (Phase 1)**
  - Sparse positional file sink (`FSCTL_SET_SPARSE`) with `VolumeSpaceManager` logical reservation and zero post-download file assembly.
  - Two-tier crash-safe checkpoint protocol (`FlushFileBuffers` before SQLite WAL commit + atomic `.vortex.meta` sidecar) verified under `100×` abrupt process termination.
  - Windows DPAPI encrypted secret vault, `HKCU` per-user Native Messaging host registration, Mark-of-the-Web (`:Zone.Identifier`) + `IAttachmentExecute` AV integration, and single-instance / graceful OS shutdown handling.
  - Thin `< 1 MiB` Native Messaging bridge (`vortex-bridge.exe`) communicating over Owner-SID Named Pipes with Protobuf v3 framing.
  - Chromium MV3 browser extension (`Brave` / `Chrome` / `Edge`) with `onDeterminingFilename` + `1,400 ms` Probe-Before-Commit seamless browser fallback.
- **Confirmation-First Capture & Desktop Workspace (Phase 1.5)**
  - Mandatory confirmation workflow for browser captures with lossless `512-byte` magic-byte verification, HTML ad-trap detection, disguised executable blocking, ad-storm burst quarantine, and `350 ms` accidental-click guard.
  - Compact standalone Tray confirmation window (`580×520`) and Edge-to-Edge Mica desktop workspace with Arabic RTL / English LTR support, OKLCH dark/light themes, virtualized downloads table, and live 512-bin segment inspector.
- **Host Resilience, Contract Integrity & 5-Layer Security (Phase 1.6)**
  - Staggered slow-start probe guard, non-fatal `403`/`429`/`503` concurrency step-down, and continuous byte-0 stream preservation for single-stream hosts (e.g., Pixeldrain).
  - Automated `tauri-specta` TypeScript contract generation (`generated.ts`) with CI zero-drift verification.
  - Five-layer security hardening (`TH-26` – `TH-33`): socket-level SSRF & anti-DNS-rebinding verification (`TransportPool` in `vortex-net`), header/over-delivery guards, origin-pinned DPAPI secrets, NTFS reparse-point TOCTOU defense, RTLO/weaponized file detection, IPC token-bucket rate limiting, and WebView2 navigation locking.
- **Ultra-High-Throughput Engine (Phase 1.7)**
  - Concurrent `FILE_FLAG_OVERLAPPED` positional writes with per-worker `2 MiB` slab coalescing and `32 MiB` byte-weighted semaphore backpressure (`> 99%` reduction in `WriteFile` syscalls).
  - Decoupled `512 KiB` HTTP/1.1 read buffer + native High-BDP `HTTP/2` (`ALPN: h2, http/1.1`, `16/64 MiB` windows, multi-connection H2 pool, `RST_STREAM` cleanup).
  - Multi-IP CDN round-robin striping with 60-second slow-IP quarantine and zero-waste probe stream stop offsets.
  - `SmartHostProfileCache` (decoupled from transient socket drops, 5-minute half-open recovery, instant 0 ms burst for proven hosts), `BBR / Gradient2 + AIMD` dynamic worker scaling (`1..32`), and `End-Game` hedged requests.
  - Live protocol (`HTTP/2` / `HTTP/1.1`) and concurrency mode indicators in `LiveInspectorDrawer`, plus `auto_scale_connections` and `enable_http2` settings.
  - Per-user Windows NSIS and WiX MSI installers (`< 15 MiB` budget) requiring no administrator privileges.

[Unreleased]: https://github.com/shehabhassanpro-stack/vortex-download-manager/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/shehabhassanpro-stack/vortex-download-manager/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/shehabhassanpro-stack/vortex-download-manager/releases/tag/v0.1.0
