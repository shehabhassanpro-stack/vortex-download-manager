# Contributing to Vortex Download Manager

Thank you for your interest in contributing to **Vortex**!

Before opening a pull request, please read our governing engineering documents:
- [`CHANGELOG.md`](./CHANGELOG.md) — Keep-a-Changelog milestone and remediation history
- [`docs/Engineering-Standards.md`](./docs/Engineering-Standards.md) — mandatory Rust, TypeScript, Tokio, MV3, contract-codegen, narrow `unsafe` charter, testing, and review rules
- [`docs/Vortex-Architecture-Design.md`](./docs/Vortex-Architecture-Design.md) — system architecture, 5-level crate DAG, and algorithms
- [`docs/Protocol-Spec.md`](./docs/Protocol-Spec.md) — IPC, Native Messaging, and Tauri Specta Channel C v1 contracts
- [`docs/Threat-Model.md`](./docs/Threat-Model.md) — STRIDE security controls (`TH-01`..`TH-33`)
- [`docs/Smart-Capture-And-Anti-Abuse-Spec.md`](./docs/Smart-Capture-And-Anti-Abuse-Spec.md) — confirmation-first capture, `512`-byte sniffer, burst quarantine, and `TH-23` launch shield
- [`docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md`](./docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md) — 5-layer defense-in-depth & proactive user-misuse defenses (`UX-M01`..`UX-M12`)
- [`docs/Host-Resilience-And-Contract-Integrity-Spec.md`](./docs/Host-Resilience-And-Contract-Integrity-Spec.md) — paced slow-start concurrency, non-fatal worker step-down, and zero-drift IPC contract gate
- [`docs/Ultra-High-Throughput-Engine-Spec.md`](./docs/Ultra-High-Throughput-Engine-Spec.md) — Per-Worker `2 MiB` IOCP coalescing, High-BDP HTTP/2, Multi-IP CDN striping, BBR/Gradient2 auto-scaling, and End-Game hedging (`Phase 1.7`)
- [`docs/Steady-Line-Rate-And-Zero-Stall-Spec.md`](./docs/Steady-Line-Rate-And-Zero-Stall-Spec.md) — non-blocking Epoch-Snapshot checkpoints, double-buffered async I/O (`depth = 2`), `12s/25s` staggered leases, H2 `85%` prefetch, and `BBRv3 PROBE_CRUISE` (`Phase 1.8`)
- [`docs/Design-System.md`](./docs/Design-System.md) & [`docs/Creative-UI-And-Brand-Overhaul-Spec.md`](./docs/Creative-UI-And-Brand-Overhaul-Spec.md) — OKLCH Calm UI, RTL CSS Logical Properties, and WCAG 2.2 AA rules
- [`docs/adr/README.md`](./docs/adr/README.md) — Architecture Decision Records (`ADR-001`..`ADR-022`)

## Development Workflow

1. **Trunk-Based Development:** Keep feature branches short-lived (< 2 days) off `main`.
2. **Conventional Commits (Mandatory):**
   ```text
   <type>(<scope>): <concise imperative summary>
   ```
   Allowed types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `chore`, `security`.
3. **Architecture, Modularity & Zero-Panic Rules:**
   - Never violate the 5-level crate DAG (`Infrastructure -> Application -> Domain`) or the `<= 650` Prod LOC modularity cap enforced by `cargo run -p vortex-arch-check --locked` (`0`-entry `GOD_FILE_ALLOWLIST`).
   - Zero `.unwrap()`, `.expect()`, `panic!()`, or unchecked indexing in production Rust code.
   - Keep `panic = "unwind"` in `[profile.release]` to preserve Actor Bulkhead isolation.
   - Never use `any` or `@ts-ignore` in TypeScript; use vanilla **CSS Logical Properties** only (`margin-inline-start`, `margin-inline-end`, `padding-inline-start`, `padding-inline-end`, `inset-inline-start`, `inset-inline-end`, `border-inline-start`, `text-align: start`) — enforced automatically by ESLint (`vortex-rtl/no-physical-directions`) and `scripts/check-css-logical.mjs`.
   - Use **`git grep`** (never `rg`) for workspace searches and synchronize every affected `.md` file whenever paths, contracts, or budgets change (Zero-Stale-Docs discipline).
4. **Local Quality Gate (Windows PowerShell 5.1 — run before pushing):**
   ```powershell
   # Single recipe running the complete non-mutating local CI parity gate:
   just ci

   # Equivalent explicit PowerShell 5.1 chain (never use POSIX &&):
   just fmt-check; if ($LASTEXITCODE -ne 0) { exit 1 }
   just check; if ($LASTEXITCODE -ne 0) { exit 1 }
   just check-bindings; if ($LASTEXITCODE -ne 0) { exit 1 }
   just lint; if ($LASTEXITCODE -ne 0) { exit 1 }
   just test; if ($LASTEXITCODE -ne 0) { exit 1 }
   just arch-check; if ($LASTEXITCODE -ne 0) { exit 1 }
   just verify-ffmpeg-license; if ($LASTEXITCODE -ne 0) { exit 1 }
   just build-ext-all; if ($LASTEXITCODE -ne 0) { exit 1 }
   just audit; if ($LASTEXITCODE -ne 0) { exit 1 }
   ```

## Licensing & Non-Goals

- Core, Desktop, Bridge, crates, and future CLI `(Phase 3)` are licensed under **[GPL-3.0-or-later](./LICENSE)** (`ADR-013`).
- The thin browser extension (`extension/`) is dual-licensed under **[MPL-2.0 OR GPL-3.0-or-later](./extension/LICENSE)**.
- **Strict Non-Goal (`ADR-011`):** Contributions attempting to bypass DRM (Widevine, PlayReady, FairPlay) or CAPTCHA will not be accepted.
- **Zero Telemetry (`ADR-014`):** Analytics, tracking SDKs, or silent telemetry are permanently prohibited.
