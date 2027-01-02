# Vortex Download Manager — Unified Task Runner (14 Production Crates + 3 Tools + TS/MV3 Monorepo)
# Requires: just (https://github.com/casey/just)

set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

# List available recipes
default:
    @just --list

# Fast type & compile check across standalone thin-bridge, client-only IPC, full Rust workspace & TypeScript
check:
    cargo check -p vortex-bridge --locked
    cargo check -p vortex-ipc --no-default-features --features client --locked
    cargo check --workspace --all-targets --all-features --locked
    pnpm typecheck

# Format all Rust and TypeScript/JSON/CSS/YAML files
fmt:
    cargo fmt --all
    pnpm format

# Verify formatting without modifying files (CI gate)
fmt-check:
    cargo fmt --all -- --check
    pnpm format:check

# Run strict Rust Clippy (-D warnings, all features) and ESLint (strict TS + RTL + FSD + CSS logical)
lint:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    pnpm lint

# Run all Rust workspace unit/integration tests (all features, excluding release-gated vortex-bench) and TypeScript tests
test:
    cargo nextest run --workspace --all-features --exclude vortex-bench --locked
    pnpm test

# Run 14-crate Rust test coverage (--all-features: >= 90% on error/domain/engine, >= 75% across all 14 production crates)
test-cov:
    cargo llvm-cov clean --workspace
    cargo llvm-cov nextest -p vortex-error --all-features --locked --fail-under-lines 90
    cargo llvm-cov nextest -p vortex-domain --all-features --locked --fail-under-lines 90
    cargo llvm-cov nextest -p vortex-engine --all-features --locked --fail-under-lines 90
    cargo llvm-cov nextest -p vortex-error -p vortex-observability -p vortex-domain -p vortex-application -p vortex-engine -p vortex-net -p vortex-proto-ftp -p vortex-media -p vortex-storage -p vortex-io -p vortex-ipc -p vortex-platform -p vortex-bridge -p vortex-desktop --all-features --locked --fail-under-lines 75 --lcov --output-path lcov.info

# Build fresh release binaries and run MVP performance, memory (< 60 MiB), Cold Start (< 300ms), 20 GiB Sparse (< 50ms), < 5% CPU & Criterion compile budgets
check-budgets:
    pnpm build:ui
    powershell -NoLogo -ExecutionPolicy Bypass -File scripts/stage-bridge.ps1 -Profile release
    cargo build --release -p vortex-desktop --locked
    cargo nextest run -p vortex-bench --test mvp_budgets --locked
    cargo bench -p vortex-bench --no-run --locked

# Run automated Playwright E2E suite against real browser + vortex-bridge.exe + vortex-desktop.exe
e2e-brave:
    pnpm build:ui
    pnpm build:ext
    pnpm build:ext:firefox
    powershell -NoLogo -ExecutionPolicy Bypass -File scripts/stage-bridge.ps1 -Profile release
    cargo build --release -p vortex-desktop -p vortex-test-lab --locked
    pnpm test:e2e

# Build per-user Windows NSIS & compile-time No-UAC MSI installers and verify < 15 MiB / < 1 MB / < 200 KiB gates
build-installer:
    powershell -NoLogo -ExecutionPolicy Bypass -File scripts/verify-installers.ps1

# Security, license & advisory supply-chain audit (cargo-deny, cargo-audit --deny warnings, pnpm audit moderate)
audit:
    cargo deny check advisories licenses bans sources
    cargo audit --deny warnings
    pnpm audit --audit-level=moderate

# Verify 5-level Crate DAG, target deps, workspace lints, CI SHA pins, unsafe policy & <= 650 LOC ratchet (tools/arch-check)
arch-check:
    cargo run -p vortex-arch-check --locked

# Verify GPLv3-only FFmpeg build recipe, reproducibility & muxer parity (ADR-013 / ADR-020 / C5-025)
verify-ffmpeg-license:
    powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1

# Verify protobuf codegen & run Golden Wire binary (.bin) and JSON compatibility tests
proto-gen:
    cargo nextest run -p vortex-ipc --all-features --locked

# Verify tauri-specta TypeScript bindings have zero contract drift (read-only gate)
check-bindings:
    cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked
    git diff --exit-code apps/desktop/ui/src/bindings/generated.ts

# Launch React 19 UI preview in Vite dev server (use dev-tauri for full Tauri shell)
dev-desktop:
    pnpm --filter @vortex/desktop-ui dev

# Launch full Tauri 2 desktop application in development mode
dev-tauri:
    pnpm --dir apps/desktop/src-tauri exec tauri dev

# Launch browser extension dev server targeting Brave (Chromium MV3)
dev-ext-brave:
    pnpm --filter @vortex/extension dev:brave

# Launch browser extension dev server targeting Firefox (Firefox MV3)
dev-ext-firefox:
    pnpm --filter @vortex/extension dev:firefox

# Build both Chromium MV3 and Firefox MV3 production extension bundles
build-ext-all:
    pnpm build:ext
    pnpm build:ext:firefox

# Verify 100% Zero-Stale-Docs, ErrorCode parity, Tasks.md arithmetic & ADR index parity (C5-027..C5-048 / R5-T14)
check-docs-truth:
    powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1

# Run full local CI parity gate
ci: fmt-check check check-bindings lint test arch-check verify-ffmpeg-license check-docs-truth build-ext-all audit
