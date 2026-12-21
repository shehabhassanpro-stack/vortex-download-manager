# Audit Pass #0 — Repository Reconnaissance & Sub-Batch Cluster Map

- **Status:** Reconnaissance & 100%-Coverage Sub-Batch Schedule Complete (Strictly Read-Only Pass)
- **Tracked Files Covered:** `348 / 348` (`100.00%` of `git ls-files`, zero files omitted, zero duplicates)
- **Total Audit Clusters:** `5` (`docs/audit/01-*.md` through `docs/audit/05-*.md`)
- **Total Token-Safe Sub-Batches:** `77` (`1A`–`1J`, `2A`–`2H`, `3A`–`3R`, `4A`–`4W`, `5A`–`5R`)
- **Sub-Batch Safety Invariants Verified:**
  - Normal sub-batches: `3..6` files per sub-batch.
  - Single God files `> 1,200` Prod LOC (`6` files): isolated in dedicated `2`-file sub-batches (`1` God file + `1` small companion `<= 70` Prod LOC).
  - Sub-batch Prod LOC ceiling: every sub-batch is strictly `<= 4,000` Prod LOC (max Prod LOC = `2,893` in `5L`; max Total LOC including tests = `3,697` in `3J`).

---

## Section 1: Repository Totals & Structural Inventory Signals

### 1.1 Repository File & Line Count Totals

> **LOC Accounting Rules Applied:**
> 1. **Rust (`.rs`) files:** `Prod LOC` = exact lines preceding `#[cfg(test)]`; `Test LOC` = lines from `#[cfg(test)]` through EOF. Dedicated Cargo integration test files (`*/tests/*.rs`), Criterion benchmarks (`*/benches/*.rs`), and `crates/vortex-engine/src/worker/tests.rs` (`#[cfg(test)] mod tests;`) carry `0` Prod LOC and `100%` Test LOC. In `crates/vortex-engine/src/worker/mod.rs` (`629` Total LOC), lines `21..23` (`3` lines) declare `#[cfg(test)] #[allow(clippy::unwrap_used)] mod tests;` while the remaining `626` lines are production `DownloadActor` code (`626` Prod LOC, `3` Test LOC).
> 2. **TypeScript, UI, Styles, Scripts, IDL, Configs & Docs:** Dedicated test/mock files (`*.test.ts`, `*.test.tsx`, `*.e2e.ts`, `extension/tests/*.ts`, and `crates/vortex-ipc/tests/golden/*.json`) carry `0` Prod LOC and `100%` Test LOC. All non-test source, style, script, config, schema, and documentation text files carry `Prod LOC = Total LOC` and `Test LOC = 0` so every audited non-test line counts toward the `<= 4,000` Sub-Batch Prod LOC budget.
> 3. **Excluded Lockfiles & Binaries:** Auto-generated lockfiles (`Cargo.lock` and `pnpm-lock.yaml`) are excluded from LOC sums and recorded separately below for dependency freshness checks (`5A`). Binary assets and golden binary wire fixtures (`.png`, `.ico`, `.bin`) contribute `0` text LOC and are scheduled for asset/wire-integrity coverage.

| Metric | Value |
|---|---:|
| **Total Tracked Files (`git ls-files`)** | **348** |
| Tracked Text Files (excluding `2` lockfiles) | 334 |
| Tracked Binary Files (`.png`, `.ico`, `.bin`) | 12 |
| Excluded Auto-Generated Lockfiles (`Cargo.lock`, `pnpm-lock.yaml`) | 2 |
| Untracked Non-Ignored Stray Files (`git status --porcelain` `??`) | **0** |
| **Repository Total LOC (excluding lockfiles)** | **111,678** |
| **Repository Prod / Non-Test LOC (excluding lockfiles)** | **84,219** |
| — *Production Source, Styles, Scripts & IDL LOC (`194` files)* | *70,914* |
| — *Configurations, Manifests, Schemas & SVG Assets LOC (`55` files)* | *6,983* |
| — *Documentation, ADRs & Governance/License LOC (`46` files)* | *6,322* |
| **Repository Test & Benchmark LOC** | **27,459** |
| — *Inline Rust `#[cfg(test)]` Unit Test LOC* | *5,957* |
| — *Dedicated Rust & TypeScript Test/Benchmark Suite LOC (`38` files)* | *21,477* |
| — *Golden JSON Wire Fixture LOC (`1` file)* | *25* |
| **`GOD-FILE` Production Source Files (`> 650` Prod LOC)** | **18** (`6` are `> 1,200` Prod LOC) |
| **`WARN-SIZE` Production Source Files (`500..650` Prod LOC)** | **37** |
| **`SUSPECT-ORPHAN` Files** | **3** |

#### Category Breakdown

| Category | Files | Total LOC | Prod LOC | Test LOC | Notes |
|---|---:|---:|---:|---:|---|
| Production Source, Styles, Scripts & IDL | 194 | 76,871 | 70,914 | 5,957 | `.rs`, `.ts`, `.tsx`, `.css`, `.html`, `.proto`, `.mjs`, `.mts`, `.ps1`, `.sh`, `.wxs`, `.nsh` |
| Configurations, Manifests, Schemas & SVG Assets | 55 | 6,983 | 6,983 | 0 | `.toml`, `.json`, `.yml`, `.yaml`, `.env`, `.svg`, `justfile`, dotfiles (includes `2` generated Tauri schemas) |
| Documentation, ADRs & Governance/License Files | 46 | 6,322 | 6,322 | 0 | `43` `.md` files + `LICENSE`, `extension/LICENSE`, `.github/CODEOWNERS` |
| Dedicated Test & Benchmark Suites | 38 | 21,477 | 0 | 21,477 | `24` Rust integration/bench/worker-test `.rs` files + `14` Vitest/Playwright `.ts`/`.tsx` files |
| Golden Text Wire Fixtures | 1 | 25 | 0 | 25 | `crates/vortex-ipc/tests/golden/v1_download_handoff.json` |
| Binary Icons & Golden Binary Wire Fixtures | 12 | 0 | 0 | 0 | `487,607` total bytes (`9` icons + `3` golden `.bin` wire payloads) |
| Excluded Auto-Generated Lockfiles (Cargo.lock, pnpm-lock.yaml) | 2 | 0 | 0 | 0 | `13,205` raw lines excluded from LOC sums (`Cargo.lock`: `7,054`; `pnpm-lock.yaml`: `6,151`) |
| **Total (Repository Inventory)** | **348** | **111,678** | **84,219** | **27,459** | `100.00%` of `git ls-files` |

#### File Extension Breakdown (Excluding `Cargo.lock` & `pnpm-lock.yaml`)

| Extension / Filename | Files | Total LOC | Prod LOC | Test LOC |
|---|---:|---:|---:|---:|
| `(no-ext: .editorconfig)` | 1 | 24 | 24 | 0 |
| `(no-ext: .gitattributes)` | 1 | 29 | 29 | 0 |
| `(no-ext: .gitignore)` | 1 | 48 | 48 | 0 |
| `(no-ext: .prettierignore)` | 1 | 17 | 17 | 0 |
| `(no-ext: CODEOWNERS)` | 1 | 14 | 14 | 0 |
| `(no-ext: LICENSE)` | 2 | 692 | 692 | 0 |
| `(no-ext: justfile)` | 1 | 96 | 96 | 0 |
| `.bin` | 3 | 0 | 0 | 0 |
| `.css` | 4 | 2,306 | 2,306 | 0 |
| `.env` | 1 | 28 | 28 | 0 |
| `.html` | 3 | 295 | 295 | 0 |
| `.ico` | 1 | 0 | 0 | 0 |
| `.json` | 21 | 5,345 | 5,320 | 25 |
| `.md` | 43 | 5,616 | 5,616 | 0 |
| `.mjs` | 2 | 324 | 324 | 0 |
| `.mts` | 1 | 4 | 4 | 0 |
| `.nsh` | 1 | 16 | 16 | 0 |
| `.png` | 8 | 0 | 0 | 0 |
| `.proto` | 1 | 222 | 222 | 0 |
| `.ps1` | 2 | 239 | 239 | 0 |
| `.rs` | 145 | 73,423 | 50,691 | 22,732 |
| `.sh` | 1 | 261 | 261 | 0 |
| `.svg` | 1 | 98 | 98 | 0 |
| `.toml` | 20 | 801 | 801 | 0 |
| `.ts` | 51 | 16,670 | 12,670 | 4,000 |
| `.tsx` | 20 | 4,563 | 3,861 | 702 |
| `.wxs` | 1 | 25 | 25 | 0 |
| `.yaml` | 1 | 15 | 15 | 0 |
| `.yml` | 7 | 507 | 507 | 0 |

#### Auto-Generated Lockfiles Noted Separately (Dependency Freshness Target: Sub-Batch `5A`)

| Lockfile Path | Raw Line Count | Byte Size | LOC Sum Contribution | Assigned Sub-Batch |
|---|---:|---:|---:|---|
| `Cargo.lock` | 7,054 | 167,270 B | 0 *(excluded)* | `5A` |
| `pnpm-lock.yaml` | 6,151 | 198,947 B | 0 *(excluded)* | `5A` |

---

### 1.2 All `> 650` Prod LOC `GOD-FILE`s (18 Files) & `WARN-SIZE` Summary

| # | File Path | Total LOC | Prod LOC | Test LOC | `> 1,200` Focus Batch? | Sub-Batch | Target Report |
|---:|---|---:|---:|---:|---|---|---|
| 1 | `tools/test-lab/src/lib.rs` *(test-harness crate)* | 1,922 | **1,922** | 0 | Yes (Dedicated 2-file batch) | `5I` | `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |
| 2 | `crates/vortex-application/src/use_cases.rs` | 1,839 | **1,839** | 0 | Yes (Dedicated 2-file batch) | `1I` | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |
| 3 | `apps/desktop/ui/src/styles.css` | 1,510 | **1,510** | 0 | Yes (Dedicated 2-file batch) | `4G` | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |
| 4 | `crates/vortex-media/src/toolchain.rs` | 1,325 | **1,325** | 0 | Yes (Dedicated 2-file batch) | `3D` | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |
| 5 | `apps/desktop/ui/src/bindings/generated.ts` *(auto-generated specta)* | 1,288 | **1,288** | 0 | Yes (Dedicated 2-file batch) | `4E` | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |
| 6 | `crates/vortex-platform/src/windows_os.rs` | 1,293 | **1,215** | 78 | Yes (Dedicated 2-file batch) | `3P` | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |
| 7 | `apps/desktop/ui/src/bindings/client.ts` | 1,197 | **1,197** | 0 | No (Standard 3–6 file batch) | `4F` | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |
| 8 | `crates/vortex-domain/src/download.rs` | 1,531 | **1,153** | 378 | No (Standard 3–6 file batch) | `1E` | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |
| 9 | `crates/vortex-io/src/sink.rs` | 1,148 | **1,148** | 0 | No (Standard 3–6 file batch) | `2F` | `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |
| 10 | `crates/vortex-net/src/client.rs` | 1,136 | **1,136** | 0 | No (Standard 3–6 file batch) | `3A` | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |
| 11 | `crates/vortex-application/src/ports.rs` | 1,031 | **1,031** | 0 | No (Standard 3–6 file batch) | `1H` | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |
| 12 | `crates/vortex-domain/src/value_objects.rs` | 1,204 | **961** | 243 | No (Standard 3–6 file batch) | `1D` | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |
| 13 | `crates/vortex-proto-ftp/src/client.rs` | 899 | **899** | 0 | No (Standard 3–6 file batch) | `3C` | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |
| 14 | `crates/vortex-storage/src/repos.rs` | 881 | **881** | 0 | No (Standard 3–6 file batch) | `2H` | `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |
| 15 | `apps/desktop/ui/src/App.tsx` | 836 | **836** | 0 | No (Standard 3–6 file batch) | `4H` | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |
| 16 | `crates/vortex-net/src/connector.rs` | 812 | **774** | 38 | No (Standard 3–6 file batch) | `3A` | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |
| 17 | `apps/desktop/ui/src/features/capture/SmartConfirmModal.tsx` | 701 | **701** | 0 | No (Standard 3–6 file batch) | `4I` | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |
| 18 | `crates/vortex-error/src/codes.rs` | 772 | **665** | 107 | No (Standard 3–6 file batch) | `1A` | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

> **Additional Size Notes:**
> - **`WARN-SIZE` (`500..650` Prod LOC):** `37` production source files fall in the `500..650` Prod LOC warning band (peaking at `650` Prod LOC in `crates/vortex-engine/src/worker/session.rs` and `648` Prod LOC in `crates/vortex-engine/src/worker/scaling.rs` and `crates/vortex-media/src/stream_catalog.rs`). Every `WARN-SIZE` file is tagged inline in Section 2.
> - **Large Non-Source Schema/Doc Files (`> 1,200` LOC):** `apps/desktop/src-tauri/gen/schemas/desktop-schema.json` (`2,526` LOC, `4C`), `apps/desktop/src-tauri/gen/schemas/windows-schema.json` (`2,526` LOC, `4D`), and `docs/Vortex-Architecture-Design.md` (`2,033` LOC, `5L`) are configuration schemas / architecture docs rather than production source code, and are each placed in sub-batches strictly `<= 2,893` LOC.

---

### 1.3 `SUSPECT-ORPHAN` Files, Partial-Wiring Watchlist & Untracked/Ignored Status

#### `SUSPECT-ORPHAN` Files (Zero References in `mod`, `import`, `Cargo.toml`, `package.json`, `justfile`, or `.github/workflows/*.yml`)

| # | File Path | Category | Prod LOC | Sub-Batch | Verification Evidence (`git grep`) |
|---:|---|---|---:|---|---|
| 1 | `scripts/generate-icons.mjs` | `PROD_SOURCE` | 139 | `5D` | Unreferenced Node/Playwright icon rasterizer script (zero references in package.json, justfile, .github/workflows/*.yml, or imports). |
| 2 | `eslint.config.d.mts` | `PROD_SOURCE` | 4 | `5B` | Unreferenced ambient TypeScript declaration sibling beside eslint.config.mjs (zero references in tsconfig*.json, package.json, imports, or CI). |
| 3 | `CHANGELOG.md` | `DOC` | 54 | `5K` | Unreferenced root changelog markdown document (zero references in Cargo.toml, package.json, justfile, .github/workflows/*.yml, README.md, or docs/*). |

#### Partial-Wiring Watchlist (Referenced Only by Tests, Never by Production Entrypoints / CI)

| File Path | Prod LOC | Sub-Batch | Structural Observation |
|---|---:|---|---|
| `extension/src/index.ts` | 152 | `4O` | Re-export barrel imported exclusively by `extension/tests/*.ts`; unused by WXT production entrypoints (`extension/src/entrypoints/*`). |
| `tools/ffmpeg-min-build/build-ffmpeg-min.sh` | 261 | `5J` | Inspected as static text by `crates/vortex-media/tests/toolchain_verification.rs`; not invoked by `justfile` or `.github/workflows/*.yml`. |
| `tools/ffmpeg-min-build/verify-gpl-compliance.ps1` | 110 | `5J` | Inspected as static text by `crates/vortex-media/tests/toolchain_verification.rs`; not invoked by `justfile` or `.github/workflows/*.yml`. |

#### Untracked & Ignored Workspace Check (`git status --porcelain --ignored`)

- **Untracked Non-Ignored Files (`??`):** **None (`0` files).** Repository working tree has zero stray untracked or experimental source files.
- **Standard Build/Dependency Caches Present (`!!`, git-ignored):** `target/`, `node_modules/`, `apps/desktop/ui/node_modules/`, `extension/node_modules/`, `packages/design-tokens/node_modules/`, `packages/protocol/node_modules/`, `extension/.output/`, `extension/.wxt/`.
- **Other Git-Ignored Build/Coverage Outputs Present (`!!`, outside the 4 named cache roots):**
  - `apps/desktop/ui/dist/` — git-ignored Vite production UI bundle output directory.
  - `lcov.info` — git-ignored `cargo llvm-cov` coverage report artifact at workspace root.

---

## Section 2: Complete Cluster & Sub-Batch Execution Schedule (`1A`–`5R`)

### Cluster Summary Matrix

| Cluster | Target Defect Report | Sub-Batches | Count | Files | Total LOC | Prod LOC | Test LOC | Max Batch Prod LOC |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **Cluster 1** | `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | `1A`..`1J` | 10 | 42 | 18,936 | 14,798 | 4,138 | 2,191 |
| **Cluster 2** | `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | `2A`..`2H` | 8 | 36 | 19,302 | 10,882 | 8,420 | 2,472 |
| **Cluster 3** | `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | `3A`..`3R` | 18 | 72 | 30,243 | 21,460 | 8,783 | 2,179 |
| **Cluster 4** | `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | `4A`..`4W` | 23 | 107 | 30,304 | 26,076 | 4,228 | 2,587 |
| **Cluster 5** | `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | `5A`..`5R` | 18 | 91 | 12,893 | 11,003 | 1,890 | 2,893 |
| **All Clusters** | `01`..`05` (`5` reports) | `1A`..`5R` | **77** | **348** | **111,678** | **84,219** | **27,459** | **2,893** (`<= 4,000`) |

---

### Cluster 1 — Core Foundations (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`)

- **Target Defect Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md`
- **Cluster Totals:** `10` Sub-Batches (`1A`–`1J`), `42` Files, `18,936` Total LOC, `14,798` Prod LOC, `4,138` Test LOC

#### Sub-Batch `1A` — vortex-error Taxonomy, TraceId & Wire ApiError Envelope

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`918`** (`<= 4,000`) | **Total LOC:** `1,129` | **Test LOC:** `211`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-error/Cargo.toml` | `CONFIG` | 24 | 24 | 0 | — |
| `crates/vortex-error/src/lib.rs` | `PROD_SOURCE` | 19 | 19 | 0 | — |
| `crates/vortex-error/src/trace_id.rs` | `PROD_SOURCE` | 79 | 55 | 24 | — |
| `crates/vortex-error/src/api_error.rs` | `PROD_SOURCE` | 235 | 155 | 80 | — |
| `crates/vortex-error/src/codes.rs` | `PROD_SOURCE` | 772 | 665 | 107 | `GOD-FILE` |
| **Sub-Batch `1A` Sum** | — | **1,129** | **918** | **211** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1B` — vortex-observability Structured Logging, Rotation & Metrics

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,126`** (`<= 4,000`) | **Total LOC:** `1,234` | **Test LOC:** `108`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-observability/Cargo.toml` | `CONFIG` | 31 | 31 | 0 | — |
| `crates/vortex-observability/src/lib.rs` | `PROD_SOURCE` | 31 | 31 | 0 | — |
| `crates/vortex-observability/src/logging.rs` | `PROD_SOURCE` | 472 | 426 | 46 | — |
| `crates/vortex-observability/src/rotation.rs` | `PROD_SOURCE` | 464 | 429 | 35 | — |
| `crates/vortex-observability/src/metrics.rs` | `PROD_SOURCE` | 236 | 209 | 27 | — |
| **Sub-Batch `1B` Sum** | — | **1,234** | **1,126** | **108** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1C` — vortex-observability Flight Recorder, Secret Redaction & Zero-Leakage Suite

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`769`** (`<= 4,000`) | **Total LOC:** `1,035` | **Test LOC:** `266`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-observability/src/flight_recorder.rs` | `PROD_SOURCE` | 272 | 239 | 33 | — |
| `crates/vortex-observability/src/redaction.rs` | `PROD_SOURCE` | 629 | 530 | 99 | `WARN-SIZE` |
| `crates/vortex-observability/tests/zero_leakage.rs` | `TEST_SOURCE` | 134 | 0 | 134 | — |
| **Sub-Batch `1C` Sum** | — | **1,035** | **769** | **266** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1D` — vortex-domain Primitives, Deterministic Clock, Events & Value Objects

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,359`** (`<= 4,000`) | **Total LOC:** `1,636` | **Test LOC:** `277`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-domain/Cargo.toml` | `CONFIG` | 26 | 26 | 0 | — |
| `crates/vortex-domain/src/lib.rs` | `PROD_SOURCE` | 81 | 81 | 0 | — |
| `crates/vortex-domain/src/clock.rs` | `PROD_SOURCE` | 149 | 115 | 34 | — |
| `crates/vortex-domain/src/events.rs` | `PROD_SOURCE` | 176 | 176 | 0 | — |
| `crates/vortex-domain/src/value_objects.rs` | `PROD_SOURCE` | 1,204 | 961 | 243 | `GOD-FILE` |
| **Sub-Batch `1D` Sum** | — | **1,636** | **1,359** | **277** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1E` — vortex-domain Download Aggregate, RangeSet & Dynamic Segmentation

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,172`** (`<= 4,000`) | **Total LOC:** `2,941` | **Test LOC:** `769`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-domain/src/download.rs` | `PROD_SOURCE` | 1,531 | 1,153 | 378 | `GOD-FILE` |
| `crates/vortex-domain/src/range_set.rs` | `PROD_SOURCE` | 497 | 407 | 90 | — |
| `crates/vortex-domain/src/segmentation.rs` | `PROD_SOURCE` | 913 | 612 | 301 | `WARN-SIZE` |
| **Sub-Batch `1E` Sum** | — | **2,941** | **2,172** | **769** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1F` — vortex-domain Concurrency Auto-Scaling, Multi-Queue Model & Exhaustive Suite

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,155`** (`<= 4,000`) | **Total LOC:** `2,326` | **Test LOC:** `1,171`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-domain/src/concurrency.rs` | `PROD_SOURCE` | 946 | 591 | 355 | `WARN-SIZE` |
| `crates/vortex-domain/src/queue.rs` | `PROD_SOURCE` | 724 | 564 | 160 | `WARN-SIZE` |
| `crates/vortex-domain/tests/domain_exhaustive.rs` | `TEST_SOURCE` | 656 | 0 | 656 | — |
| **Sub-Batch `1F` Sum** | — | **2,326** | **1,155** | **1,171** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1G` — vortex-domain Security Guards, Filename Sanitization, URL Canonicalizer & Clipboard

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,604`** (`<= 4,000`) | **Total LOC:** `2,325` | **Test LOC:** `721`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-domain/src/security.rs` | `PROD_SOURCE` | 792 | 558 | 234 | `WARN-SIZE` |
| `crates/vortex-domain/src/sanitization.rs` | `PROD_SOURCE` | 733 | 572 | 161 | `WARN-SIZE` |
| `crates/vortex-domain/src/url_canonicalizer.rs` | `PROD_SOURCE` | 218 | 165 | 53 | — |
| `crates/vortex-domain/src/clipboard.rs` | `PROD_SOURCE` | 582 | 309 | 273 | — |
| **Sub-Batch `1G` Sum** | — | **2,325** | **1,604** | **721** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1H` — vortex-application Hexagonal Ports, Media Port, Config, DTOs & Router

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,191`** (`<= 4,000`) | **Total LOC:** `2,331` | **Test LOC:** `140`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-application/Cargo.toml` | `CONFIG` | 34 | 34 | 0 | — |
| `crates/vortex-application/src/config.rs` | `PROD_SOURCE` | 265 | 265 | 0 | — |
| `crates/vortex-application/src/dto.rs` | `PROD_SOURCE` | 508 | 508 | 0 | `WARN-SIZE` |
| `crates/vortex-application/src/ports.rs` | `PROD_SOURCE` | 1,031 | 1,031 | 0 | `GOD-FILE` |
| `crates/vortex-application/src/media_port.rs` | `PROD_SOURCE` | 246 | 246 | 0 | — |
| `crates/vortex-application/src/router.rs` | `PROD_SOURCE` | 247 | 107 | 140 | — |
| **Sub-Batch `1H` Sum** | — | **2,331** | **2,191** | **140** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1I` — vortex-application Core Download Use Cases (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,909`** (`<= 4,000`) | **Total LOC:** `1,970` | **Test LOC:** `61`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-application/src/lib.rs` | `PROD_SOURCE` | 131 | 70 | 61 | — |
| `crates/vortex-application/src/use_cases.rs` | `PROD_SOURCE` | 1,839 | 1,839 | 0 | `GOD-FILE` |
| **Sub-Batch `1I` Sum** | — | **1,970** | **1,909** | **61** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

#### Sub-Batch `1J` — vortex-application Media, Queue, Link Refresh & Clipboard Monitor Use Cases

- **Target Report:** `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,595`** (`<= 4,000`) | **Total LOC:** `2,009` | **Test LOC:** `414`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-application/src/media_use_cases.rs` | `PROD_SOURCE` | 131 | 131 | 0 | — |
| `crates/vortex-application/src/queue_use_cases.rs` | `PROD_SOURCE` | 284 | 284 | 0 | — |
| `crates/vortex-application/src/link_refresh.rs` | `PROD_SOURCE` | 632 | 614 | 18 | `WARN-SIZE` |
| `crates/vortex-application/src/link_refresh_session.rs` | `PROD_SOURCE` | 170 | 130 | 40 | — |
| `crates/vortex-application/src/clipboard_monitor.rs` | `PROD_SOURCE` | 436 | 436 | 0 | — |
| `crates/vortex-application/tests/clipboard_monitor.rs` | `TEST_SOURCE` | 356 | 0 | 356 | — |
| **Sub-Batch `1J` Sum** | — | **2,009** | **1,595** | **414** | Target: `docs/audit/01-CORE-FOUNDATIONS-DEFECTS.md` |

---

### Cluster 2 — Engine, Disk I/O & Storage (`vortex-engine`, `vortex-io`, `vortex-storage`)

- **Target Defect Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md`
- **Cluster Totals:** `8` Sub-Batches (`2A`–`2H`), `36` Files, `19,302` Total LOC, `10,882` Prod LOC, `8,420` Test LOC

#### Sub-Batch `2A` — vortex-engine Supervisor, Persistence Actor, Rate Limiter & Host Capability Cache

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,701`** (`<= 4,000`) | **Total LOC:** `1,964` | **Test LOC:** `263`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-engine/Cargo.toml` | `CONFIG` | 31 | 31 | 0 | — |
| `crates/vortex-engine/src/lib.rs` | `PROD_SOURCE` | 37 | 37 | 0 | — |
| `crates/vortex-engine/src/actors.rs` | `PROD_SOURCE` | 351 | 351 | 0 | — |
| `crates/vortex-engine/src/host_capability.rs` | `PROD_SOURCE` | 386 | 295 | 91 | — |
| `crates/vortex-engine/src/rate_limiter.rs` | `PROD_SOURCE` | 547 | 375 | 172 | — |
| `crates/vortex-engine/src/supervisor.rs` | `PROD_SOURCE` | 612 | 612 | 0 | `WARN-SIZE` |
| **Sub-Batch `2A` Sum** | — | **1,964** | **1,701** | **263** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2B` — vortex-engine Multi-Queue Scheduler & Worker Session/BBRv3 Auto-Scaler

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,472`** (`<= 4,000`) | **Total LOC:** `2,472` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-engine/src/scheduler.rs` | `PROD_SOURCE` | 647 | 647 | 0 | `WARN-SIZE` |
| `crates/vortex-engine/src/supervisor_scheduler.rs` | `PROD_SOURCE` | 527 | 527 | 0 | `WARN-SIZE` |
| `crates/vortex-engine/src/worker/session.rs` | `PROD_SOURCE` | 650 | 650 | 0 | `WARN-SIZE` |
| `crates/vortex-engine/src/worker/scaling.rs` | `PROD_SOURCE` | 648 | 648 | 0 | `WARN-SIZE` |
| **Sub-Batch `2B` Sum** | — | **2,472** | **2,472** | **0** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2C` — vortex-engine Worker Actor, Range Loop, Double-Buffered I/O Pipeline & Checkpointer

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,168`** (`<= 4,000`) | **Total LOC:** `2,679` | **Test LOC:** `511`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-engine/src/worker/mod.rs` | `PROD_SOURCE` | 629 | 626 | 3 | `WARN-SIZE`, Lines `21..23` gate `#[cfg(test)] mod tests;` (`626` Prod LOC) |
| `crates/vortex-engine/src/worker/range_loop.rs` | `PROD_SOURCE` | 645 | 645 | 0 | `WARN-SIZE` |
| `crates/vortex-engine/src/worker/io_pipeline.rs` | `PROD_SOURCE` | 438 | 438 | 0 | — |
| `crates/vortex-engine/src/worker/checkpoint.rs` | `PROD_SOURCE` | 459 | 459 | 0 | — |
| `crates/vortex-engine/src/worker/tests.rs` | `TEST_SOURCE` | 508 | 0 | 508 | — |
| **Sub-Batch `2C` Sum** | — | **2,679** | **2,168** | **511** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2D` — vortex-engine Integration Suites I (Edge Cases, Host Resilience & Bulkhead Torture)

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `3,164` | **Test LOC:** `3,164`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-engine/tests/engine_edge_cases.rs` | `TEST_SOURCE` | 1,303 | 0 | 1,303 | — |
| `crates/vortex-engine/tests/host_resilience_and_security.rs` | `TEST_SOURCE` | 920 | 0 | 920 | — |
| `crates/vortex-engine/tests/torture_and_bulkhead.rs` | `TEST_SOURCE` | 941 | 0 | 941 | — |
| **Sub-Batch `2D` Sum** | — | **3,164** | **0** | **3,164** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2E` — vortex-engine Integration Suites II (Steady Line-Rate, BBR Throughput, Scheduler & Link Refresh)

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `3,664` | **Test LOC:** `3,664`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-engine/tests/steady_line_rate.rs` | `TEST_SOURCE` | 1,003 | 0 | 1,003 | — |
| `crates/vortex-engine/tests/throughput_and_bbr.rs` | `TEST_SOURCE` | 772 | 0 | 772 | — |
| `crates/vortex-engine/tests/multi_queue_scheduler.rs` | `TEST_SOURCE` | 932 | 0 | 932 | — |
| `crates/vortex-engine/tests/link_refresh_flow.rs` | `TEST_SOURCE` | 957 | 0 | 957 | — |
| **Sub-Batch `2E` Sum** | — | **3,664** | **0** | **3,664** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2F` — vortex-io Overlapped Sparse File Sink & 4KiB-Aligned Coalescing Slab Pool

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,373`** (`<= 4,000`) | **Total LOC:** `1,664` | **Test LOC:** `291`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-io/Cargo.toml` | `CONFIG` | 36 | 36 | 0 | — |
| `crates/vortex-io/src/lib.rs` | `PROD_SOURCE` | 321 | 30 | 291 | — |
| `crates/vortex-io/src/sink.rs` | `PROD_SOURCE` | 1,148 | 1,148 | 0 | `GOD-FILE` |
| `crates/vortex-io/src/slab.rs` | `PROD_SOURCE` | 159 | 159 | 0 | — |
| **Sub-Batch `2F` Sum** | — | **1,664** | **1,373** | **291** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2G` — vortex-io Volume Space Reservation, Checksum Integrity, MotW & Failpoints

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,018`** (`<= 4,000`) | **Total LOC:** `1,111` | **Test LOC:** `93`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-io/src/space.rs` | `PROD_SOURCE` | 495 | 495 | 0 | — |
| `crates/vortex-io/src/integrity.rs` | `PROD_SOURCE` | 294 | 201 | 93 | — |
| `crates/vortex-io/src/motw.rs` | `PROD_SOURCE` | 223 | 223 | 0 | — |
| `crates/vortex-io/src/failpoints.rs` | `PROD_SOURCE` | 99 | 99 | 0 | — |
| **Sub-Batch `2G` Sum** | — | **1,111** | **1,018** | **93** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

#### Sub-Batch `2H` — vortex-storage SQLite WAL Migrations, Poison-Pill Repos, ConfigManager & DPAPI Vault

- **Target Report:** `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,150`** (`<= 4,000`) | **Total LOC:** `2,584` | **Test LOC:** `434`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-storage/Cargo.toml` | `CONFIG` | 33 | 33 | 0 | — |
| `crates/vortex-storage/src/lib.rs` | `PROD_SOURCE` | 458 | 24 | 434 | — |
| `crates/vortex-storage/src/db.rs` | `PROD_SOURCE` | 576 | 576 | 0 | `WARN-SIZE` |
| `crates/vortex-storage/src/repos.rs` | `PROD_SOURCE` | 881 | 881 | 0 | `GOD-FILE` |
| `crates/vortex-storage/src/config_manager.rs` | `PROD_SOURCE` | 259 | 259 | 0 | — |
| `crates/vortex-storage/src/secrets.rs` | `PROD_SOURCE` | 377 | 377 | 0 | — |
| **Sub-Batch `2H` Sum** | — | **2,584** | **2,150** | **434** | Target: `docs/audit/02-ENGINE-IO-STORAGE-DEFECTS.md` |

---

### Cluster 3 — Networking, FTP, Media, IPC, Platform & Bridge (`vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-ipc`, `vortex-platform`, `apps/bridge`, `proto/`)

- **Target Defect Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md`
- **Cluster Totals:** `18` Sub-Batches (`3A`–`3R`), `72` Files, `30,243` Total LOC, `21,460` Prod LOC, `8,783` Test LOC

#### Sub-Batch `3A` — vortex-net HTTP/1.1 & High-BDP HTTP/2 Client and Verified-IP SSRF Connector

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,984`** (`<= 4,000`) | **Total LOC:** `2,430` | **Test LOC:** `446`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-net/Cargo.toml` | `CONFIG` | 39 | 39 | 0 | — |
| `crates/vortex-net/src/lib.rs` | `PROD_SOURCE` | 443 | 35 | 408 | — |
| `crates/vortex-net/src/client.rs` | `PROD_SOURCE` | 1,136 | 1,136 | 0 | `GOD-FILE` |
| `crates/vortex-net/src/connector.rs` | `PROD_SOURCE` | 812 | 774 | 38 | `GOD-FILE` |
| **Sub-Batch `3A` Sum** | — | **2,430** | **1,984** | **446** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3B` — vortex-net RFC 9110 Headers, Server Digests, Kernel TCP RTT Probe & Circuit Breaker

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,150`** (`<= 4,000`) | **Total LOC:** `1,325` | **Test LOC:** `175`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-net/src/headers.rs` | `PROD_SOURCE` | 350 | 350 | 0 | — |
| `crates/vortex-net/src/digest.rs` | `PROD_SOURCE` | 460 | 285 | 175 | — |
| `crates/vortex-net/src/metrics.rs` | `PROD_SOURCE` | 277 | 277 | 0 | — |
| `crates/vortex-net/src/resilience.rs` | `PROD_SOURCE` | 238 | 238 | 0 | — |
| **Sub-Batch `3B` Sum** | — | **1,325** | **1,150** | **175** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3C` — vortex-proto-ftp FTP/FTPS Client, Protocol Parser, EPSV/PASV SSRF Guard & E2E

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,035`** (`<= 4,000`) | **Total LOC:** `2,941` | **Test LOC:** `906`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-proto-ftp/Cargo.toml` | `CONFIG` | 44 | 44 | 0 | — |
| `crates/vortex-proto-ftp/src/lib.rs` | `PROD_SOURCE` | 38 | 38 | 0 | — |
| `crates/vortex-proto-ftp/src/client.rs` | `PROD_SOURCE` | 899 | 899 | 0 | `GOD-FILE` |
| `crates/vortex-proto-ftp/src/protocol.rs` | `PROD_SOURCE` | 705 | 595 | 110 | `WARN-SIZE` |
| `crates/vortex-proto-ftp/src/ssrf.rs` | `PROD_SOURCE` | 532 | 459 | 73 | — |
| `crates/vortex-proto-ftp/tests/ftp_engine_e2e.rs` | `TEST_SOURCE` | 723 | 0 | 723 | — |
| **Sub-Batch `3C` Sum** | — | **2,941** | **2,035** | **906** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3D` — vortex-media On-Demand Toolchain & Ed25519/SHA-256 Verifier (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,367`** (`<= 4,000`) | **Total LOC:** `1,367` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/Cargo.toml` | `CONFIG` | 42 | 42 | 0 | — |
| `crates/vortex-media/src/toolchain.rs` | `PROD_SOURCE` | 1,325 | 1,325 | 0 | `GOD-FILE` |
| **Sub-Batch `3D` Sum** | — | **1,367** | **1,367** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3E` — vortex-media Domain Models, Signed Manifest, Cookie Jar & Hardened yt-dlp Runner

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,499`** (`<= 4,000`) | **Total LOC:** `1,604` | **Test LOC:** `105`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/src/lib.rs` | `PROD_SOURCE` | 90 | 90 | 0 | — |
| `crates/vortex-media/src/models.rs` | `PROD_SOURCE` | 235 | 235 | 0 | — |
| `crates/vortex-media/src/manifest.rs` | `PROD_SOURCE` | 546 | 441 | 105 | — |
| `crates/vortex-media/src/cookies.rs` | `PROD_SOURCE` | 230 | 230 | 0 | — |
| `crates/vortex-media/src/ytdlp.rs` | `PROD_SOURCE` | 503 | 503 | 0 | `WARN-SIZE` |
| **Sub-Batch `3E` Sum** | — | **1,604** | **1,499** | **105** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3F` — vortex-media Stream Catalogs, Application Port Adapter & DTO Mapping

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,179`** (`<= 4,000`) | **Total LOC:** `2,179` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/src/catalog.rs` | `PROD_SOURCE` | 638 | 638 | 0 | `WARN-SIZE` |
| `crates/vortex-media/src/stream_catalog.rs` | `PROD_SOURCE` | 648 | 648 | 0 | `WARN-SIZE` |
| `crates/vortex-media/src/port_adapter.rs` | `PROD_SOURCE` | 568 | 568 | 0 | `WARN-SIZE` |
| `crates/vortex-media/src/port_mapping.rs` | `PROD_SOURCE` | 325 | 325 | 0 | — |
| **Sub-Batch `3F` Sum** | — | **2,179** | **2,179** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3G` — vortex-media HLS Playlist Parser, AES-128-CBC Decryptor & Segment Fetcher

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,381`** (`<= 4,000`) | **Total LOC:** `1,381` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/src/hls.rs` | `PROD_SOURCE` | 584 | 584 | 0 | `WARN-SIZE` |
| `crates/vortex-media/src/hls_crypto.rs` | `PROD_SOURCE` | 247 | 247 | 0 | — |
| `crates/vortex-media/src/segment_fetcher.rs` | `PROD_SOURCE` | 550 | 550 | 0 | `WARN-SIZE` |
| **Sub-Batch `3G` Sum** | — | **1,381** | **1,381** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3H` — vortex-media DASH MPD Coordinator, XML Reader & Segment Timeline

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,185`** (`<= 4,000`) | **Total LOC:** `1,185` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/src/dash.rs` | `PROD_SOURCE` | 445 | 445 | 0 | — |
| `crates/vortex-media/src/dash_xml.rs` | `PROD_SOURCE` | 367 | 367 | 0 | — |
| `crates/vortex-media/src/dash_segments.rs` | `PROD_SOURCE` | 373 | 373 | 0 | — |
| **Sub-Batch `3H` Sum** | — | **1,185** | **1,185** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3I` — vortex-media Hybrid YouTube Orchestrator, Track Transfer, Streaming & FFmpeg Muxer

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,041`** (`<= 4,000`) | **Total LOC:** `2,041` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/src/orchestrator.rs` | `PROD_SOURCE` | 642 | 642 | 0 | `WARN-SIZE` |
| `crates/vortex-media/src/track_transfer.rs` | `PROD_SOURCE` | 331 | 331 | 0 | — |
| `crates/vortex-media/src/streaming.rs` | `PROD_SOURCE` | 440 | 440 | 0 | — |
| `crates/vortex-media/src/muxer.rs` | `PROD_SOURCE` | 628 | 628 | 0 | `WARN-SIZE` |
| **Sub-Batch `3I` Sum** | — | **2,041** | **2,041** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3J` — vortex-media Integration Suites (HLS/DASH, Port Adapter, Toolchain & YouTube Hybrid)

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `3,697` | **Test LOC:** `3,697`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-media/tests/hls_dash_pipeline.rs` | `TEST_SOURCE` | 1,126 | 0 | 1,126 | — |
| `crates/vortex-media/tests/media_port_adapter.rs` | `TEST_SOURCE` | 226 | 0 | 226 | — |
| `crates/vortex-media/tests/toolchain_verification.rs` | `TEST_SOURCE` | 914 | 0 | 914 | — |
| `crates/vortex-media/tests/youtube_hybrid_pipeline.rs` | `TEST_SOURCE` | 1,431 | 0 | 1,431 | — |
| **Sub-Batch `3J` Sum** | — | **3,697** | **0** | **3,697** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3K` — proto/ Wire Schema & vortex-ipc Framing, Codegen Build & Named-Pipe Client

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`722`** (`<= 4,000`) | **Total LOC:** `828` | **Test LOC:** `106`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `proto/vortex_ipc.proto` | `PROD_SOURCE` | 222 | 222 | 0 | — |
| `crates/vortex-ipc/Cargo.toml` | `CONFIG` | 48 | 48 | 0 | — |
| `crates/vortex-ipc/build.rs` | `PROD_SOURCE` | 19 | 19 | 0 | — |
| `crates/vortex-ipc/src/lib.rs` | `PROD_SOURCE` | 57 | 57 | 0 | — |
| `crates/vortex-ipc/src/framing.rs` | `PROD_SOURCE` | 327 | 221 | 106 | — |
| `crates/vortex-ipc/src/client.rs` | `PROD_SOURCE` | 155 | 155 | 0 | — |
| **Sub-Batch `3K` Sum** | — | **828** | **722** | **106** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3L` — vortex-ipc Owner-SID Named-Pipe Server, Envelope Validation, Rate Limit & RPCs

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,353`** (`<= 4,000`) | **Total LOC:** `1,595` | **Test LOC:** `242`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-ipc/src/server.rs` | `PROD_SOURCE` | 584 | 584 | 0 | `WARN-SIZE` |
| `crates/vortex-ipc/src/validation.rs` | `PROD_SOURCE` | 623 | 414 | 209 | — |
| `crates/vortex-ipc/src/rate_limit.rs` | `PROD_SOURCE` | 117 | 84 | 33 | — |
| `crates/vortex-ipc/src/media_rpc.rs` | `PROD_SOURCE` | 178 | 178 | 0 | — |
| `crates/vortex-ipc/src/link_refresh_rpc.rs` | `PROD_SOURCE` | 93 | 93 | 0 | — |
| **Sub-Batch `3L` Sum** | — | **1,595** | **1,353** | **242** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3M` — vortex-ipc Native Messaging JSON Bridges & apps/bridge Thin Binary

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,692`** (`<= 4,000`) | **Total LOC:** `1,692` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-ipc/src/json_bridge.rs` | `PROD_SOURCE` | 596 | 596 | 0 | `WARN-SIZE` |
| `crates/vortex-ipc/src/json_bridge_media.rs` | `PROD_SOURCE` | 337 | 337 | 0 | — |
| `crates/vortex-ipc/src/json_bridge_link_refresh.rs` | `PROD_SOURCE` | 102 | 102 | 0 | — |
| `apps/bridge/Cargo.toml` | `CONFIG` | 20 | 20 | 0 | — |
| `apps/bridge/src/main.rs` | `PROD_SOURCE` | 637 | 637 | 0 | `WARN-SIZE` |
| **Sub-Batch `3M` Sum** | — | **1,692** | **1,692** | **0** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3N` — vortex-ipc Golden Wire Binary Compatibility Suite & Binary Fixtures

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `202` | **Test LOC:** `202`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-ipc/tests/golden_wire.rs` | `TEST_SOURCE` | 202 | 0 | 202 | — |
| `crates/vortex-ipc/tests/golden/v1_api_error.bin` | `BINARY` | 0 | 0 | 0 | Binary (`304` B) |
| `crates/vortex-ipc/tests/golden/v1_download_handoff.bin` | `BINARY` | 0 | 0 | 0 | Binary (`369` B) |
| `crates/vortex-ipc/tests/golden/v1_hello_ack.bin` | `BINARY` | 0 | 0 | 0 | Binary (`239` B) |
| **Sub-Batch `3N` Sum** | — | **202** | **0** | **202** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3O` — vortex-ipc Golden JSON Fixture & Named-Pipe / Media / Link-Refresh Roundtrip Suites

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `1,578` | **Test LOC:** `1,578`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-ipc/tests/golden/v1_download_handoff.json` | `TEST_FIXTURE` | 25 | 0 | 25 | — |
| `crates/vortex-ipc/tests/bridge_and_pipe_roundtrip.rs` | `TEST_SOURCE` | 127 | 0 | 127 | — |
| `crates/vortex-ipc/tests/link_refresh_ipc.rs` | `TEST_SOURCE` | 715 | 0 | 715 | — |
| `crates/vortex-ipc/tests/media_ipc_roundtrip.rs` | `TEST_SOURCE` | 711 | 0 | 711 | — |
| **Sub-Batch `3O` Sum** | — | **1,578** | **0** | **1,578** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3P` — vortex-platform Win32 Registry, Named-Pipe DACL & Shell Integration (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,248`** (`<= 4,000`) | **Total LOC:** `1,326` | **Test LOC:** `78`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-platform/Cargo.toml` | `CONFIG` | 33 | 33 | 0 | — |
| `crates/vortex-platform/src/windows_os.rs` | `PROD_SOURCE` | 1,293 | 1,215 | 78 | `GOD-FILE` |
| **Sub-Batch `3P` Sum** | — | **1,326** | **1,248** | **78** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3Q` — vortex-platform Single-Instance Lifecycle, Power/Metered Network & MotW Adapter

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`824`** (`<= 4,000`) | **Total LOC:** `861` | **Test LOC:** `37`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-platform/src/lib.rs` | `PROD_SOURCE` | 47 | 47 | 0 | — |
| `crates/vortex-platform/src/lifecycle.rs` | `PROD_SOURCE` | 331 | 331 | 0 | — |
| `crates/vortex-platform/src/power_network.rs` | `PROD_SOURCE` | 302 | 265 | 37 | — |
| `crates/vortex-platform/src/motw.rs` | `PROD_SOURCE` | 181 | 181 | 0 | — |
| **Sub-Batch `3Q` Sum** | — | **861** | **824** | **37** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

#### Sub-Batch `3R` — vortex-platform Privacy-Gated Win32 Clipboard, Support Bundle Diagnostics & CQRS Suite

- **Target Report:** `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`800`** (`<= 4,000`) | **Total LOC:** `2,011` | **Test LOC:** `1,211`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `crates/vortex-platform/src/clipboard.rs` | `PROD_SOURCE` | 486 | 298 | 188 | — |
| `crates/vortex-platform/src/diagnostics.rs` | `PROD_SOURCE` | 502 | 502 | 0 | `WARN-SIZE` |
| `crates/vortex-platform/tests/platform_and_cqrs.rs` | `TEST_SOURCE` | 1,023 | 0 | 1,023 | — |
| **Sub-Batch `3R` Sum** | — | **2,011** | **800** | **1,211** | Target: `docs/audit/03-NET-MEDIA-IPC-PLATFORM-DEFECTS.md` |

---

### Cluster 4 — Desktop Tauri Shell, React UI, MV3 Extension & Shared Packages (`apps/desktop/src-tauri`, `apps/desktop/ui`, `extension/`, `packages/`)

- **Target Defect Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md`
- **Cluster Totals:** `23` Sub-Batches (`4A`–`4W`), `107` Files, `30,304` Total LOC, `26,076` Prod LOC, `4,228` Test LOC

#### Sub-Batch `4A` — desktop/src-tauri Composition Root Bootstrap, Main Window/Tray Lifecycle & Build

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`888`** (`<= 4,000`) | **Total LOC:** `993` | **Test LOC:** `105`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/src-tauri/Cargo.toml` | `CONFIG` | 45 | 45 | 0 | — |
| `apps/desktop/src-tauri/build.rs` | `PROD_SOURCE` | 5 | 5 | 0 | — |
| `apps/desktop/src-tauri/src/bootstrap.rs` | `PROD_SOURCE` | 487 | 382 | 105 | — |
| `apps/desktop/src-tauri/src/main.rs` | `PROD_SOURCE` | 456 | 456 | 0 | — |
| **Sub-Batch `4A` Sum** | — | **993** | **888** | **105** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4B` — desktop/src-tauri Tauri-Specta Typed IPC Command Handlers

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`821`** (`<= 4,000`) | **Total LOC:** `864` | **Test LOC:** `43`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/src-tauri/src/commands.rs` | `PROD_SOURCE` | 662 | 619 | 43 | `WARN-SIZE` |
| `apps/desktop/src-tauri/src/queue_commands.rs` | `PROD_SOURCE` | 135 | 135 | 0 | — |
| `apps/desktop/src-tauri/src/link_refresh_commands.rs` | `PROD_SOURCE` | 67 | 67 | 0 | — |
| **Sub-Batch `4B` Sum** | — | **864** | **821** | **43** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4C` — desktop/src-tauri Configuration, ACL Capabilities & Generated Desktop Schema

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,587`** (`<= 4,000`) | **Total LOC:** `2,587` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/src-tauri/tauri.conf.json` | `CONFIG` | 43 | 43 | 0 | — |
| `apps/desktop/src-tauri/capabilities/default.json` | `CONFIG` | 16 | 16 | 0 | — |
| `apps/desktop/src-tauri/gen/schemas/acl-manifests.json` | `CONFIG` | 1 | 1 | 0 | — |
| `apps/desktop/src-tauri/gen/schemas/capabilities.json` | `CONFIG` | 1 | 1 | 0 | — |
| `apps/desktop/src-tauri/gen/schemas/desktop-schema.json` | `CONFIG` | 2,526 | 2,526 | 0 | — |
| **Sub-Batch `4C` Sum** | — | **2,587** | **2,587** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4D` — desktop/src-tauri Generated Windows Schema & Multi-Resolution Application Icons

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,526`** (`<= 4,000`) | **Total LOC:** `2,526` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/src-tauri/gen/schemas/windows-schema.json` | `CONFIG` | 2,526 | 2,526 | 0 | — |
| `apps/desktop/src-tauri/icons/32x32.png` | `BINARY` | 0 | 0 | 0 | Binary (`2,333` B) |
| `apps/desktop/src-tauri/icons/128x128.png` | `BINARY` | 0 | 0 | 0 | Binary (`22,896` B) |
| `apps/desktop/src-tauri/icons/128x128@2x.png` | `BINARY` | 0 | 0 | 0 | Binary (`73,888` B) |
| `apps/desktop/src-tauri/icons/icon.png` | `BINARY` | 0 | 0 | 0 | Binary (`243,759` B) |
| `apps/desktop/src-tauri/icons/icon.ico` | `BINARY` | 0 | 0 | 0 | Binary (`113,241` B) |
| **Sub-Batch `4D` Sum** | — | **2,526** | **2,526** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4E` — desktop/ui Auto-Generated Tauri-Specta Bindings (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,292`** (`<= 4,000`) | **Total LOC:** `1,292` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/tsconfig.json` | `CONFIG` | 4 | 4 | 0 | — |
| `apps/desktop/ui/src/bindings/generated.ts` | `PROD_SOURCE` | 1,288 | 1,288 | 0 | `GOD-FILE` |
| **Sub-Batch `4E` Sum** | — | **1,292** | **1,292** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4F` — desktop/ui Defensive IPC Client Wrapper, 512-Bin Segment Map & Vite Config

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,290`** (`<= 4,000`) | **Total LOC:** `1,290` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/package.json` | `CONFIG` | 37 | 37 | 0 | — |
| `apps/desktop/ui/vite.config.ts` | `PROD_SOURCE` | 10 | 10 | 0 | — |
| `apps/desktop/ui/src/bindings/client.ts` | `PROD_SOURCE` | 1,197 | 1,197 | 0 | `GOD-FILE` |
| `apps/desktop/ui/src/segmentMap.ts` | `PROD_SOURCE` | 46 | 46 | 0 | — |
| **Sub-Batch `4F` Sum** | — | **1,290** | **1,290** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4G` — desktop/ui OKLCH & Logical-Properties Master Stylesheet (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,522`** (`<= 4,000`) | **Total LOC:** `1,522` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/index.html` | `PROD_SOURCE` | 12 | 12 | 0 | — |
| `apps/desktop/ui/src/styles.css` | `PROD_SOURCE` | 1,510 | 1,510 | 0 | `GOD-FILE` |
| **Sub-Batch `4G` Sum** | — | **1,522** | **1,522** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4H` — desktop/ui App Shell, Canvas Segment Bar, Zustand Store & Virtualized Downloads Table

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,528`** (`<= 4,000`) | **Total LOC:** `1,528` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/src/main.tsx` | `PROD_SOURCE` | 13 | 13 | 0 | — |
| `apps/desktop/ui/src/App.tsx` | `PROD_SOURCE` | 836 | 836 | 0 | `GOD-FILE` |
| `apps/desktop/ui/src/SegmentBarCanvas.tsx` | `PROD_SOURCE` | 41 | 41 | 0 | — |
| `apps/desktop/ui/src/features/downloads/store.ts` | `PROD_SOURCE` | 335 | 335 | 0 | — |
| `apps/desktop/ui/src/features/downloads/VirtualizedDownloadsTable.tsx` | `PROD_SOURCE` | 303 | 303 | 0 | — |
| **Sub-Batch `4H` Sum** | — | **1,528** | **1,528** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4I` — desktop/ui Smart Capture, Live Inspector, Link Refresh, Settings & Diagnostics Panels

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,077`** (`<= 4,000`) | **Total LOC:** `2,077` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/src/features/capture/SmartConfirmModal.tsx` | `PROD_SOURCE` | 701 | 701 | 0 | `GOD-FILE` |
| `apps/desktop/ui/src/features/capture/ClipboardBanner.tsx` | `PROD_SOURCE` | 97 | 97 | 0 | — |
| `apps/desktop/ui/src/features/progress/LiveInspectorDrawer.tsx` | `PROD_SOURCE` | 403 | 403 | 0 | — |
| `apps/desktop/ui/src/features/progress/LinkRefreshPanel.tsx` | `PROD_SOURCE` | 185 | 185 | 0 | — |
| `apps/desktop/ui/src/features/settings/SettingsModal.tsx` | `PROD_SOURCE` | 430 | 430 | 0 | — |
| `apps/desktop/ui/src/features/diagnostics/DiagnosticsPanel.tsx` | `PROD_SOURCE` | 261 | 261 | 0 | — |
| **Sub-Batch `4I` Sum** | — | **2,077** | **2,077** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4J` — desktop/ui Bilingual EN/AR ICU i18n, Unit Formatters, Error Boundaries & Error Card

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`951`** (`<= 4,000`) | **Total LOC:** `951` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/src/shared/i18n/index.ts` | `PROD_SOURCE` | 638 | 638 | 0 | `WARN-SIZE` |
| `apps/desktop/ui/src/shared/lib/format.ts` | `PROD_SOURCE` | 74 | 74 | 0 | — |
| `apps/desktop/ui/src/shared/ui/ErrorBoundaries.tsx` | `PROD_SOURCE` | 88 | 88 | 0 | — |
| `apps/desktop/ui/src/shared/ui/VtxErrorCard.tsx` | `PROD_SOURCE` | 151 | 151 | 0 | — |
| **Sub-Batch `4J` Sum** | — | **951** | **951** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4K` — desktop/ui Shared Visual Components (FileTypeBadge, Speed Canvases & VortexLogo)

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`352`** (`<= 4,000`) | **Total LOC:** `352` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/src/shared/ui/FileTypeBadge.tsx` | `PROD_SOURCE` | 101 | 101 | 0 | — |
| `apps/desktop/ui/src/shared/ui/SpeedChartCanvas.tsx` | `PROD_SOURCE` | 66 | 66 | 0 | — |
| `apps/desktop/ui/src/shared/ui/SpeedSparkline.tsx` | `PROD_SOURCE` | 54 | 54 | 0 | — |
| `apps/desktop/ui/src/shared/ui/VortexLogo.tsx` | `PROD_SOURCE` | 131 | 131 | 0 | — |
| **Sub-Batch `4K` Sum** | — | **352** | **352** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4L` — desktop/ui Vitest Component, Virtualization & axe-core Accessibility Suites

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `720` | **Test LOC:** `720`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `apps/desktop/ui/src/a11y.test.tsx` | `TEST_SOURCE` | 175 | 0 | 175 | — |
| `apps/desktop/ui/src/clipboardBanner.test.tsx` | `TEST_SOURCE` | 90 | 0 | 90 | — |
| `apps/desktop/ui/src/errorCard.test.tsx` | `TEST_SOURCE` | 355 | 0 | 355 | — |
| `apps/desktop/ui/src/segmentMap.test.ts` | `TEST_SOURCE` | 18 | 0 | 18 | — |
| `apps/desktop/ui/src/virtualization.test.tsx` | `TEST_SOURCE` | 82 | 0 | 82 | — |
| **Sub-Batch `4L` Sum** | — | **720** | **0** | **720** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4M` — packages/design-tokens Calm OKLCH Design Tokens & WCAG AA Contrast Suite

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`294`** (`<= 4,000`) | **Total LOC:** `360` | **Test LOC:** `66`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `packages/design-tokens/package.json` | `CONFIG` | 16 | 16 | 0 | — |
| `packages/design-tokens/tsconfig.json` | `CONFIG` | 4 | 4 | 0 | — |
| `packages/design-tokens/tokens.css` | `PROD_SOURCE` | 163 | 163 | 0 | — |
| `packages/design-tokens/src/index.ts` | `PROD_SOURCE` | 111 | 111 | 0 | — |
| `packages/design-tokens/src/contrast.test.ts` | `TEST_SOURCE` | 66 | 0 | 66 | — |
| **Sub-Batch `4M` Sum** | — | **360** | **294** | **66** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4N` — packages/protocol Browser-Bridge Wire Types, Validators & Protocol Unit Suite

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`318`** (`<= 4,000`) | **Total LOC:** `438` | **Test LOC:** `120`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `packages/protocol/package.json` | `CONFIG` | 15 | 15 | 0 | — |
| `packages/protocol/tsconfig.json` | `CONFIG` | 4 | 4 | 0 | — |
| `packages/protocol/src/index.ts` | `PROD_SOURCE` | 299 | 299 | 0 | — |
| `packages/protocol/src/protocol.test.ts` | `TEST_SOURCE` | 120 | 0 | 120 | — |
| **Sub-Batch `4N` Sum** | — | **438** | **318** | **120** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4O` — extension WXT Configuration, Dual-License Manifest, Ambient Types & Test Barrel

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`295`** (`<= 4,000`) | **Total LOC:** `295` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/LICENSE` | `DOC` | 18 | 18 | 0 | — |
| `extension/package.json` | `CONFIG` | 27 | 27 | 0 | — |
| `extension/tsconfig.json` | `CONFIG` | 7 | 7 | 0 | — |
| `extension/wxt.config.ts` | `PROD_SOURCE` | 82 | 82 | 0 | — |
| `extension/src/env.d.ts` | `PROD_SOURCE` | 9 | 9 | 0 | — |
| `extension/src/index.ts` | `PROD_SOURCE` | 152 | 152 | 0 | Test-only barrel (`extension/tests/*`) |
| **Sub-Batch `4O` Sum** | — | **295** | **295** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4P` — extension Public Toolbar Icons & MV3 Service-Worker / Content-Script Entrypoints

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`640`** (`<= 4,000`) | **Total LOC:** `640` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/public/icon/16.png` | `BINARY` | 0 | 0 | 0 | Binary (`892` B) |
| `extension/public/icon/32.png` | `BINARY` | 0 | 0 | 0 | Binary (`2,333` B) |
| `extension/public/icon/48.png` | `BINARY` | 0 | 0 | 0 | Binary (`4,457` B) |
| `extension/public/icon/128.png` | `BINARY` | 0 | 0 | 0 | Binary (`22,896` B) |
| `extension/src/entrypoints/background.ts` | `PROD_SOURCE` | 483 | 483 | 0 | — |
| `extension/src/entrypoints/content.ts` | `PROD_SOURCE` | 157 | 157 | 0 | — |
| **Sub-Batch `4P` Sum** | — | **640** | **640** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4Q` — extension Popup & Options HTML/TS/CSS Entrypoints

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,575`** (`<= 4,000`) | **Total LOC:** `1,575` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/entrypoints/popup/index.html` | `PROD_SOURCE` | 153 | 153 | 0 | — |
| `extension/src/entrypoints/popup/main.ts` | `PROD_SOURCE` | 537 | 537 | 0 | `WARN-SIZE` |
| `extension/src/entrypoints/popup/style.css` | `PROD_SOURCE` | 470 | 470 | 0 | — |
| `extension/src/entrypoints/options/index.html` | `PROD_SOURCE` | 130 | 130 | 0 | — |
| `extension/src/entrypoints/options/main.ts` | `PROD_SOURCE` | 122 | 122 | 0 | — |
| `extension/src/entrypoints/options/style.css` | `PROD_SOURCE` | 163 | 163 | 0 | — |
| **Sub-Batch `4Q` Sum** | — | **1,575** | **1,575** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4R` — extension/lib Live-Stream Hold, SafeSuggestGuard, Capture Engine, Firefox MV3 & CHIPS Cookies

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,535`** (`<= 4,000`) | **Total LOC:** `1,535` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/lib/live-handoff.ts` | `PROD_SOURCE` | 584 | 584 | 0 | `WARN-SIZE` |
| `extension/src/lib/safe-suggest-guard.ts` | `PROD_SOURCE` | 76 | 76 | 0 | — |
| `extension/src/lib/capture-engine.ts` | `PROD_SOURCE` | 292 | 292 | 0 | — |
| `extension/src/lib/firefox-capture.ts` | `PROD_SOURCE` | 369 | 369 | 0 | — |
| `extension/src/lib/cookies.ts` | `PROD_SOURCE` | 111 | 111 | 0 | — |
| `extension/src/lib/ring-buffer.ts` | `PROD_SOURCE` | 103 | 103 | 0 | — |
| **Sub-Batch `4R` Sum** | — | **1,535** | **1,535** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4S` — extension/lib Background Message Router, Batch Grabber, Aho-Corasick & Context Menus

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,487`** (`<= 4,000`) | **Total LOC:** `1,487` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/lib/background-router.ts` | `PROD_SOURCE` | 585 | 585 | 0 | `WARN-SIZE` |
| `extension/src/lib/batch-grabber.ts` | `PROD_SOURCE` | 403 | 403 | 0 | — |
| `extension/src/lib/batch-dispatch.ts` | `PROD_SOURCE` | 174 | 174 | 0 | — |
| `extension/src/lib/aho-corasick.ts` | `PROD_SOURCE` | 212 | 212 | 0 | — |
| `extension/src/lib/context-menus.ts` | `PROD_SOURCE` | 113 | 113 | 0 | — |
| **Sub-Batch `4S` Sum** | — | **1,487** | **1,487** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4T` — extension/lib Media Detector, Tab Catalog, Target Selector, Link Refresh & i18n

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,817`** (`<= 4,000`) | **Total LOC:** `1,817` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/lib/media-detector.ts` | `PROD_SOURCE` | 427 | 427 | 0 | — |
| `extension/src/lib/media-target-selector.ts` | `PROD_SOURCE` | 285 | 285 | 0 | — |
| `extension/src/lib/tab-media-catalog.ts` | `PROD_SOURCE` | 321 | 321 | 0 | — |
| `extension/src/lib/link-refresh-state.ts` | `PROD_SOURCE` | 424 | 424 | 0 | — |
| `extension/src/lib/link-refresh-banner.ts` | `PROD_SOURCE` | 53 | 53 | 0 | — |
| `extension/src/lib/i18n.ts` | `PROD_SOURCE` | 307 | 307 | 0 | — |
| **Sub-Batch `4T` Sum** | — | **1,817** | **1,817** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4U` — extension/lib/video-pill Controller, Anchor Geometry & Formatting

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,089`** (`<= 4,000`) | **Total LOC:** `1,089` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/lib/video-pill/index.ts` | `PROD_SOURCE` | 37 | 37 | 0 | — |
| `extension/src/lib/video-pill/pill-controller.ts` | `PROD_SOURCE` | 572 | 572 | 0 | `WARN-SIZE` |
| `extension/src/lib/video-pill/pill-geometry.ts` | `PROD_SOURCE` | 343 | 343 | 0 | — |
| `extension/src/lib/video-pill/pill-format.ts` | `PROD_SOURCE` | 137 | 137 | 0 | — |
| **Sub-Batch `4U` Sum** | — | **1,089** | **1,089** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4V` — extension/lib/video-pill Closed Shadow DOM UI, Styles & SVG Icons

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `3` (3 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,192`** (`<= 4,000`) | **Total LOC:** `1,192` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/src/lib/video-pill/pill-ui.ts` | `PROD_SOURCE` | 569 | 569 | 0 | `WARN-SIZE` |
| `extension/src/lib/video-pill/pill-styles.ts` | `PROD_SOURCE` | 456 | 456 | 0 | — |
| `extension/src/lib/video-pill/pill-icons.ts` | `PROD_SOURCE` | 167 | 167 | 0 | — |
| **Sub-Batch `4V` Sum** | — | **1,192** | **1,192** | **0** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

#### Sub-Batch `4W` — extension/tests Chromium/Firefox MV3, Batch, Link Refresh, Media & Video Pill Suites

- **Target Report:** `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`0`** (`<= 4,000`) | **Total LOC:** `3,174` | **Test LOC:** `3,174`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `extension/tests/extension.test.ts` | `TEST_SOURCE` | 276 | 0 | 276 | — |
| `extension/tests/firefox_mv3.test.ts` | `TEST_SOURCE` | 716 | 0 | 716 | — |
| `extension/tests/batch_and_link_refresh.test.ts` | `TEST_SOURCE` | 542 | 0 | 542 | — |
| `extension/tests/media_and_i18n.test.ts` | `TEST_SOURCE` | 501 | 0 | 501 | — |
| `extension/tests/video_pill.test.ts` | `TEST_SOURCE` | 630 | 0 | 630 | — |
| `extension/tests/video_pill_dom_mock.ts` | `TEST_SOURCE` | 509 | 0 | 509 | — |
| **Sub-Batch `4W` Sum** | — | **3,174** | **0** | **3,174** | Target: `docs/audit/04-DESKTOP-UI-EXTENSION-DEFECTS.md` |

---

### Cluster 5 — Dependencies, Tooling, Installers, Orphans, CI & Documentation (`Cargo.toml`, `package.json`, `tools/`, `installer/`, `scripts/`, `.github/`, `justfile`, `docs/`)

- **Target Defect Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md`
- **Cluster Totals:** `18` Sub-Batches (`5A`–`5R`), `91` Files, `12,893` Total LOC, `11,003` Prod LOC, `1,890` Test LOC

#### Sub-Batch `5A` — Root Workspace Manifests, Rust Toolchain, Cargo-Deny Policy & Lockfiles

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`275`** (`<= 4,000`) | **Total LOC:** `275` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `Cargo.toml` | `CONFIG` | 174 | 174 | 0 | — |
| `Cargo.lock` | `LOCKFILE` | 0 | 0 | 0 | Excluded lockfile (`7,054` raw lines; freshness check) |
| `rust-toolchain.toml` | `CONFIG` | 4 | 4 | 0 | — |
| `deny.toml` | `CONFIG` | 55 | 55 | 0 | — |
| `package.json` | `CONFIG` | 42 | 42 | 0 | — |
| `pnpm-lock.yaml` | `LOCKFILE` | 0 | 0 | 0 | Excluded lockfile (`6,151` raw lines; freshness check) |
| **Sub-Batch `5A` Sum** | — | **275** | **275** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5B` — Unified Task Runner, pnpm Workspace, TypeScript Base & Custom RTL ESLint Configs

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`322`** (`<= 4,000`) | **Total LOC:** `322` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `justfile` | `CONFIG` | 96 | 96 | 0 | — |
| `pnpm-workspace.yaml` | `CONFIG` | 15 | 15 | 0 | — |
| `tsconfig.base.json` | `CONFIG` | 22 | 22 | 0 | — |
| `eslint.config.mjs` | `PROD_SOURCE` | 185 | 185 | 0 | — |
| `eslint.config.d.mts` | `PROD_SOURCE` | 4 | 4 | 0 | `SUSPECT-ORPHAN` |
| **Sub-Batch `5B` Sum** | — | **322** | **322** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5C` — Repository Editor, Git & Prettier Formatting Dotfiles

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`126`** (`<= 4,000`) | **Total LOC:** `126` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `.editorconfig` | `CONFIG` | 24 | 24 | 0 | — |
| `.gitattributes` | `CONFIG` | 29 | 29 | 0 | — |
| `.gitignore` | `CONFIG` | 48 | 48 | 0 | — |
| `.prettierignore` | `CONFIG` | 17 | 17 | 0 | — |
| `.prettierrc.json` | `CONFIG` | 8 | 8 | 0 | — |
| **Sub-Batch `5C` Sum** | — | **126** | **126** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5D` — Playwright Brave/Desktop E2E Harness, Brand SVG Asset & Orphan Icon Script

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`254`** (`<= 4,000`) | **Total LOC:** `876` | **Test LOC:** `622`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `tsconfig.e2e.json` | `CONFIG` | 7 | 7 | 0 | — |
| `vitest.e2e.config.ts` | `PROD_SOURCE` | 10 | 10 | 0 | — |
| `tests/e2e/brave-and-desktop.e2e.ts` | `TEST_SOURCE` | 622 | 0 | 622 | — |
| `assets/vortex-logo.svg` | `CONFIG` | 98 | 98 | 0 | — |
| `scripts/generate-icons.mjs` | `PROD_SOURCE` | 139 | 139 | 0 | `SUSPECT-ORPHAN` |
| **Sub-Batch `5D` Sum** | — | **876** | **254** | **622** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5E` — GitHub Actions CI, Criterion Regression, Security/CodeQL & Dependabot Workflows

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`371`** (`<= 4,000`) | **Total LOC:** `371` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `.github/workflows/ci.yml` | `CONFIG` | 180 | 180 | 0 | — |
| `.github/workflows/bench.yml` | `CONFIG` | 58 | 58 | 0 | — |
| `.github/workflows/security.yml` | `CONFIG` | 90 | 90 | 0 | — |
| `.github/dependabot.yml` | `CONFIG` | 43 | 43 | 0 | — |
| **Sub-Batch `5E` Sum** | — | **371** | **371** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5F` — GitHub Governance Templates & CODEOWNERS

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`167`** (`<= 4,000`) | **Total LOC:** `167` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `.github/CODEOWNERS` | `DOC` | 14 | 14 | 0 | — |
| `.github/PULL_REQUEST_TEMPLATE.md` | `DOC` | 17 | 17 | 0 | — |
| `.github/ISSUE_TEMPLATE/bug_report.yml` | `CONFIG` | 87 | 87 | 0 | — |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | `CONFIG` | 41 | 41 | 0 | — |
| `.github/ISSUE_TEMPLATE/config.yml` | `CONFIG` | 8 | 8 | 0 | — |
| **Sub-Batch `5F` Sum** | — | **167** | **167** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5G` — Windows Per-User NSIS/WiX Installer Manifests, Native Host JSONs & Size Gate Script

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`184`** (`<= 4,000`) | **Total LOC:** `184` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `installer/windows/com.vortex.bridge.json` | `CONFIG` | 7 | 7 | 0 | — |
| `installer/windows/com.vortex.bridge.firefox.json` | `CONFIG` | 7 | 7 | 0 | — |
| `installer/windows/native-hosts.wxs` | `PROD_SOURCE` | 25 | 25 | 0 | — |
| `installer/windows/nsis-hooks.nsh` | `PROD_SOURCE` | 16 | 16 | 0 | — |
| `scripts/verify-installers.ps1` | `PROD_SOURCE` | 129 | 129 | 0 | — |
| **Sub-Batch `5G` Sum** | — | **184** | **184** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5H` — tools/arch-check Architecture Fitness Gate & tools/bench MVP Performance Budgets

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`657`** (`<= 4,000`) | **Total LOC:** `1,491` | **Test LOC:** `834`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `tools/arch-check/Cargo.toml` | `CONFIG` | 13 | 13 | 0 | — |
| `tools/arch-check/src/main.rs` | `PROD_SOURCE` | 773 | 600 | 173 | `WARN-SIZE` |
| `tools/bench/Cargo.toml` | `CONFIG` | 40 | 40 | 0 | — |
| `tools/bench/src/lib.rs` | `PROD_SOURCE` | 4 | 4 | 0 | — |
| `tools/bench/benches/observability_redaction.rs` | `TEST_SOURCE` | 30 | 0 | 30 | — |
| `tools/bench/tests/mvp_budgets.rs` | `TEST_SOURCE` | 631 | 0 | 631 | — |
| **Sub-Batch `5H` Sum** | — | **1,491** | **657** | **834** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5I` — tools/test-lab Hostile HTTP Test Server Core (Dedicated >1,200 LOC God-File Batch)

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `2` (Dedicated >1,200 LOC God-File Batch (2 files)) | **Sub-Batch Prod LOC:** **`1,951`** (`<= 4,000`) | **Total LOC:** `1,951` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `tools/test-lab/Cargo.toml` | `CONFIG` | 29 | 29 | 0 | — |
| `tools/test-lab/src/lib.rs` | `PROD_SOURCE` | 1,922 | 1,922 | 0 | `GOD-FILE` |
| **Sub-Batch `5I` Sum** | — | **1,951** | **1,951** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5J` — tools/test-lab CLI Runner/Self-Test & tools/ffmpeg-min-build GPLv3 Recipe

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`495`** (`<= 4,000`) | **Total LOC:** `929` | **Test LOC:** `434`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `tools/test-lab/src/main.rs` | `PROD_SOURCE` | 24 | 24 | 0 | — |
| `tools/test-lab/tests/self_test.rs` | `TEST_SOURCE` | 434 | 0 | 434 | — |
| `tools/ffmpeg-min-build/README.md` | `DOC` | 72 | 72 | 0 | — |
| `tools/ffmpeg-min-build/build-ffmpeg-min.sh` | `PROD_SOURCE` | 261 | 261 | 0 | — |
| `tools/ffmpeg-min-build/verify-gpl-compliance.ps1` | `PROD_SOURCE` | 110 | 110 | 0 | — |
| `tools/ffmpeg-min-build/versions.env` | `CONFIG` | 28 | 28 | 0 | — |
| **Sub-Batch `5J` Sum** | — | **929** | **495** | **434** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5K` — Root Licensing, README, Security Policy, Governance & Orphan Changelog

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`1,059`** (`<= 4,000`) | **Total LOC:** `1,059` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `LICENSE` | `DOC` | 674 | 674 | 0 | — |
| `README.md` | `DOC` | 204 | 204 | 0 | — |
| `CHANGELOG.md` | `DOC` | 54 | 54 | 0 | `SUSPECT-ORPHAN` |
| `CODE_OF_CONDUCT.md` | `DOC` | 57 | 57 | 0 | — |
| `CONTRIBUTING.md` | `DOC` | 39 | 39 | 0 | — |
| `SECURITY.md` | `DOC` | 31 | 31 | 0 | — |
| **Sub-Batch `5K` Sum** | — | **1,059** | **1,059** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5L` — Core Architecture Blueprint, Engineering Standards, Task Ledger & Handoff Docs

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`2,893`** (`<= 4,000`) | **Total LOC:** `2,893` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/Vortex-Architecture-Design.md` | `DOC` | 2,033 | 2,033 | 0 | — |
| `docs/Engineering-Standards.md` | `DOC` | 191 | 191 | 0 | — |
| `docs/Tasks.md` | `DOC` | 630 | 630 | 0 | — |
| `docs/HANDOFF.md` | `DOC` | 39 | 39 | 0 | — |
| **Sub-Batch `5L` Sum** | — | **2,893** | **2,893** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5M` — Protocol, Threat Model, Cybersecurity, Smart Capture & Host Resilience Specs

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`931`** (`<= 4,000`) | **Total LOC:** `931` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/Protocol-Spec.md` | `DOC` | 364 | 364 | 0 | — |
| `docs/Threat-Model.md` | `DOC` | 117 | 117 | 0 | — |
| `docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md` | `DOC` | 171 | 171 | 0 | — |
| `docs/Smart-Capture-And-Anti-Abuse-Spec.md` | `DOC` | 144 | 144 | 0 | — |
| `docs/Host-Resilience-And-Contract-Integrity-Spec.md` | `DOC` | 135 | 135 | 0 | — |
| **Sub-Batch `5M` Sum** | — | **931** | **931** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5N` — Ultra-High-Throughput, Steady Line-Rate, Design System & Brand Overhaul Specs

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `4` (4 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`666`** (`<= 4,000`) | **Total LOC:** `666` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/Ultra-High-Throughput-Engine-Spec.md` | `DOC` | 178 | 178 | 0 | — |
| `docs/Steady-Line-Rate-And-Zero-Stall-Spec.md` | `DOC` | 212 | 212 | 0 | — |
| `docs/Design-System.md` | `DOC` | 146 | 146 | 0 | — |
| `docs/Creative-UI-And-Brand-Overhaul-Spec.md` | `DOC` | 130 | 130 | 0 | — |
| **Sub-Batch `5N` Sum** | — | **666** | **666** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5O` — Architecture Decision Records I (ADR Index & ADR-0001..0005)

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`189`** (`<= 4,000`) | **Total LOC:** `189` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/adr/README.md` | `DOC` | 62 | 62 | 0 | — |
| `docs/adr/0001-rust-core-engine.md` | `DOC` | 27 | 27 | 0 | — |
| `docs/adr/0002-tauri-react-desktop-ui.md` | `DOC` | 26 | 26 | 0 | — |
| `docs/adr/0003-hexagonal-layered-ddd.md` | `DOC` | 25 | 25 | 0 | — |
| `docs/adr/0004-actor-model-concurrency.md` | `DOC` | 24 | 24 | 0 | — |
| `docs/adr/0005-process-isolation-webview-lifecycle.md` | `DOC` | 25 | 25 | 0 | — |
| **Sub-Batch `5O` Sum** | — | **189** | **189** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5P` — Architecture Decision Records II (ADR-0006..0011)

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`151`** (`<= 4,000`) | **Total LOC:** `151` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/adr/0006-native-messaging-named-pipes.md` | `DOC` | 24 | 24 | 0 | — |
| `docs/adr/0007-positional-writes-no-assembling.md` | `DOC` | 25 | 25 | 0 | — |
| `docs/adr/0008-sqlite-wal-crash-safe-checkpoint.md` | `DOC` | 26 | 26 | 0 | — |
| `docs/adr/0009-dynamic-segmentation-endgame-aimd.md` | `DOC` | 28 | 28 | 0 | — |
| `docs/adr/0010-protobuf-ipc-contract-first.md` | `DOC` | 25 | 25 | 0 | — |
| `docs/adr/0011-no-drm-bypass.md` | `DOC` | 23 | 23 | 0 | — |
| **Sub-Batch `5P` Sum** | — | **151** | **151** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5Q` — Architecture Decision Records III (ADR-0012..0017)

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `6` (6 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`146`** (`<= 4,000`) | **Total LOC:** `146` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/adr/0012-wasm-plugin-sandbox.md` | `DOC` | 25 | 25 | 0 | — |
| `docs/adr/0013-gpl3-license.md` | `DOC` | 26 | 26 | 0 | — |
| `docs/adr/0014-zero-telemetry-privacy.md` | `DOC` | 23 | 23 | 0 | — |
| `docs/adr/0015-error-taxonomy-zero-panic.md` | `DOC` | 24 | 24 | 0 | — |
| `docs/adr/0016-observability-flight-recorder-redaction.md` | `DOC` | 24 | 24 | 0 | — |
| `docs/adr/0017-lifecycle-graceful-shutdown-self-healing.md` | `DOC` | 24 | 24 | 0 | — |
| **Sub-Batch `5Q` Sum** | — | **146** | **146** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

#### Sub-Batch `5R` — Architecture Decision Records IV (ADR-0018..0022)

- **Target Report:** `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` | **Files:** `5` (5 files (3..6 rule)) | **Sub-Batch Prod LOC:** **`166`** (`<= 4,000`) | **Total LOC:** `166` | **Test LOC:** `0`

| File Path | Kind | Total LOC | Prod LOC | Test LOC | Signals / Notes |
|---|---|---:|---:|---:|---|
| `docs/adr/0018-deterministic-clock-failpoints.md` | `DOC` | 23 | 23 | 0 | — |
| `docs/adr/0019-ssrf-unc-clipboard-privacy.md` | `DOC` | 25 | 25 | 0 | — |
| `docs/adr/0020-youtube-hybrid-media-engine.md` | `DOC` | 37 | 37 | 0 | — |
| `docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md` | `DOC` | 38 | 38 | 0 | — |
| `docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md` | `DOC` | 43 | 43 | 0 | — |
| **Sub-Batch `5R` Sum** | — | **166** | **166** | **0** | Target: `docs/audit/05-DEPS-STALE-ORPHANS-CI-DEFECTS.md` |

