# Cluster 1 Audit — COMPLETE (100%: Sub-Batches 1A..1J | 42 Files, 14,798 Prod LOC)

- **Scope Audited (Passes 1.1–1.4 — Complete):** Sub-Batches `1A` (`vortex-error`), `1B` (`vortex-observability` core), `1C` (`vortex-observability` privacy), `1D` (`vortex-domain` primitives), `1E` (`vortex-domain` aggregate/range/segmentation), `1F` (`vortex-domain` concurrency/queue/exhaustive tests), `1G` (`vortex-domain` security/sanitization/canonicalizer/clipboard), `1H` (`vortex-application` ports/media_port/config/dto/router), `1I` (`vortex-application` `lib.rs` & `use_cases.rs`), and `1J` (`vortex-application` media/queue/link_refresh/clipboard_monitor + tests) — `42` scoped files (`14,798` Prod LOC, `4,138` Test LOC, `18,936` Total LOC per `docs/audit/00-CLUSTER-MAP.md`), cross-checked read-only against root `Cargo.toml`, `Cargo.lock`, and workspace callers across `crates/`, `apps/`, and `extension/`.
- **Audit Mode:** Strictly read-only repository inspection; defects-only report (zero fix proposals, refactored snippets, or mitigation plans).

## Severity Rubric

| Severity | Criteria |
|---|---|
| **P0 Critical** | Verified Zero-Leakage secret/PII exfiltration bypasses, silent file/checksum data corruption, protocol-level mixed-version splicing, or permanent logging blackout with destructive archive-wipe loops. |
| **P1 High** | Concurrency races causing permanent stuck state or file corruption, synchronous blocking disk I/O inside async hot paths, unnameable public API types, deserialization invariant bypasses, clock monotonicity/overflow failures, contract drift breaking UX/tracing, or entire production modules left unwired. |
| **P2 Medium** | God-Files (`> 650` Prod LOC) and Warn-Size (`500..650` Prod LOC) structural bloat, hot-path heap allocations / false sharing / `O(N)` lookups, torn lock-free snapshots, unboxed enum bloat, non-finite `f64` serialization hazards, or missing test coverage for high-risk attack surfaces. |
| **P3 Low/Hygiene** | Dead/test-only public helper symbols, stale doc comments, redundant module re-export surfaces, production `#[allow(...)]` or swallowed `let _ =` hygiene debt, and stale or pre-release dependency constraints. |

---

## Summary Table

| Sub-Batch | Crate / Scope | Scoped Files | Prod LOC | P0 Critical | P1 High | P2 Medium | P3 Low/Hygiene | Total |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **1A** | `vortex-error` | 5 | 918 | 0 | 4 | 5 | 1 | **10** |
| **1B** | `vortex-observability` (core) | 5 | 1,126 | 1 | 6 | 3 | 1 | **11** |
| **1C** | `vortex-observability` (privacy) | 3 | 769 | 3 | 6 | 2 | 1 | **12** |
| **1D** | `vortex-domain` (primitives) | 5 | 1,359 | 2 | 4 | 4 | 1 | **11** |
| **1E** | `vortex-domain` (`download`, `range_set`, `segmentation`) | 3 | 2,172 | 1 | 4 | 3 | 1 | **9** |
| **1F** | `vortex-domain` (`concurrency`, `queue`, `domain_exhaustive`) | 3 | 1,155 | 0 | 4 | 3 | 1 | **8** |
| **1G** | `vortex-domain` (`security`, `sanitization`, `url_canonicalizer`, `clipboard`) | 4 | 1,604 | 2 | 3 | 3 | 1 | **9** |
| **1H** | `vortex-application` (`Cargo.toml`, `config`, `dto`, `ports`, `media_port`, `router`) | 6 | 2,191 | 0 | 4 | 3 | 1 | **8** |
| **1I** | `vortex-application` (`lib`, `use_cases` — #2 God-File) | 2 | 1,909 | 2 | 3 | 2 | 1 | **8** |
| **1J** | `vortex-application` (`media`, `queue`, `link_refresh`, `clipboard_monitor` + tests) | 6 | 1,595 | 1 | 4 | 1 | 1 | **7** |
| **Cluster 1 Total** | **Sub-Batches `1A..1J` (100% Complete)** | **42** | **14,798** | **12** | **42** | **29** | **10** | **93** |

---

## Sub-Batch 1A (`vortex-error`)

### `C1-001`
- **Severity:** `P1 High`
- **Category:** `Contract Drift / Orphaned i18n Namespace`
- **Location:** `crates/vortex-error/src/codes.rs:507-539`, `crates/vortex-error/src/api_error.rs:26-27,50`
- **Symbol:** `ErrorCode::default_message_key`, `ApiError::user_message_key`
- **Evidence & Defect Analysis:** `ErrorCode::default_message_key()` defines 29 dotted i18n lookup keys (`"errors.net.dns_failure"` through `"errors.bug.internal_isolated"`), and `ApiError::new` (`api_error.rs:50`) copies them onto the heap via `.to_owned()` on every error creation. Cross-repo `git grep` confirms `0` occurrences of any of those 29 keys in `apps/desktop/ui/src/shared/i18n/index.ts` (which keys translations exclusively on `"VTX-NET-001"` .. `"VTX-BUG-001"` under `errors.*`). Both frontend consumers (`apps/desktop/ui/src/shared/ui/VtxErrorCard.tsx:63` and `apps/desktop/ui/src/features/progress/LinkRefreshPanel.tsx:52,87`) ignore `userMessageKey` entirely and resolve `t(\`errors.${safeError.code}\`)`. Furthermore, `apps/desktop/ui/src/bindings/client.ts:727` synthesizes `userMessageKey: "errors.VTX-SEC-001"`, directly contradicting `codes.rs:534` (`"errors.sec.policy_violation"`). All 29 strings in `default_message_key()` are dead payload weight serialized on every IPC/SQLite error boundary.

### `C1-002`
- **Severity:** `P1 High`
- **Category:** `API Design / Unnameable Public Type`
- **Location:** `crates/vortex-error/src/lib.rs:14,18`, `crates/vortex-error/src/codes.rs:73,153,238,615,657-664`
- **Symbol:** `UnknownEnumValueError`
- **Evidence & Defect Analysis:** `UnknownEnumValueError` is declared `pub struct` inside private module `mod codes;` (`lib.rs:14`) and omitted from `pub use codes::{ErrorCategory, ErrorCode, Recoverability, SuggestedAction};` (`lib.rs:18`). Four public APIs (`ErrorCategory::from_str`, `Recoverability::from_wire`, `SuggestedAction::from_str`, `ErrorCode::from_str`) return `Result<_, UnknownEnumValueError>`, exposing an unnameable error type that downstream crates cannot import, name in signatures, or match structurally (`0` external references across `crates/` and `apps/`).

### `C1-003`
- **Severity:** `P1 High`
- **Category:** `Security & Type Safety / Unenforced ApiError Invariants`
- **Location:** `crates/vortex-error/src/api_error.rs:15-40,67-77,121-123`
- **Symbol:** `ApiError`, `ApiError::with_param`, `ApiError::with_technical_detail`, `VortexError::coded`
- **Evidence & Defect Analysis:** All 8 fields of `ApiError` are `pub` and `#[derive(Deserialize)]` performs zero post-deserialization validation. Any caller or deserialized payload can produce contradictory states such as `ApiError { code: ErrorCode::DiskInsufficientSpace, category: ErrorCategory::Network, .. }` (violating the `api_error.rs:21` contract `"Domain category matching code"`), empty `user_message_key`, or `Uuid::nil()` `trace_id`. In addition, despite doc guarantees at `lib.rs:9` (`"without leaking secrets"`) and `api_error.rs:28,34` (`"never secrets"`, `"Sanitized technical details"`), `with_param`, `with_technical_detail`, and `VortexError::coded` accept raw unbounded `impl Into<String>` with zero type-level redaction or length bounds, permitting raw secrets, tokens, or multi-megabyte strings to enter SQLite error persistence and UI/IPC wire frames.

### `C1-004`
- **Severity:** `P1 High`
- **Category:** `Dead Code / Unwired Remediation Actions`
- **Location:** `crates/vortex-error/src/codes.rs:171-204,543-605`
- **Symbol:** `SuggestedAction` (`EnterCredentials`, `UpdateVortex`, `ExportDiagnostics`, `CheckConnection`, `InspectUrl`, `RepairBrowserBridge`, `RestartFromBeginning`)
- **Evidence & Defect Analysis:** `ErrorCode::default_actions()` emits 16 `SuggestedAction` variants across 29 error codes, and `VtxErrorCard.tsx:95-113` renders every entry as an interactive button. Cross-checking `apps/desktop/ui/src/features/progress/LiveInspectorDrawer.tsx:380-398` and `VtxErrorCard.tsx:101-107` shows that 6 of the 16 variants (`EnterCredentials`, `UpdateVortex`, `ExportDiagnostics`, `CheckConnection`, `InspectUrl`, `RepairBrowserBridge` — emitted by `AuthRequired`, `DbCorruptOrIncompatible`, `IpcVersionMismatch`, `IpcFrameInvalid`, `BugInternalIsolated`, `NetDnsFailure`, `ResNotFound`, and `IpcCoreUnreachable`) have `0` handler branches in the desktop UI, causing clicks to silently no-op. In addition, `RestartFromBeginning` (`ResResourceChanged`, `IntgHashMismatch`, `DiskPartialFileMissing`) routes to `onTogglePauseResume(item)` (`LiveInspectorDrawer.tsx:389-390`) rather than restarting from byte 0.

### `C1-005`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / God-File & Structural Bloat`
- **Location:** `crates/vortex-error/src/codes.rs:1-665`
- **Symbol:** `crates/vortex-error/src/codes.rs` (`ErrorCategory`, `Recoverability`, `SuggestedAction`, `ErrorCode`, `UnknownEnumValueError`)
- **Evidence & Defect Analysis:** `codes.rs` spans `665` Prod LOC (`772` Total LOC), breaching the `> 650` Prod LOC God-File threshold and combining 5 distinct domain/wire types in a single module. All 29 `ErrorCode` variants are manually enumerated 8 separate times across giant parallel tables: `enum ErrorCode` + `#[serde(rename)]` (`272-360`, 89 LOC), `ALL` (`364-394`, 31 LOC), `as_str` (`398-430`, 33 LOC), `category` (`434-465`, 32 LOC), `default_recoverability` (`469-503`, 35 LOC), `default_message_key` (`507-539`, 33 LOC), `default_actions` (`543-605`, 63 LOC), and `FromStr::from_str` (`617-653`, 37 LOC) — totaling ~382 LOC of manually synchronized boilerplate. `ErrorCode::ALL` is a static slice with no compile-time exhaustiveness link to `enum ErrorCode`, and the unit test hardcodes `assert_eq!(seen.len(), 29)` (`codes.rs:702`).

### `C1-006`
- **Severity:** `P2 Medium`
- **Category:** `Correctness / Semantic & Wire Precision Defects`
- **Location:** `crates/vortex-error/src/codes.rs:98-166,333-335,498-500,588-593`
- **Symbol:** `Recoverability`, `Recoverability::from_wire`, `ErrorCode::DbCorruptOrIncompatible`
- **Evidence & Defect Analysis:** Three semantic/wire defects exist in `codes.rs`:
  1. `Recoverability::Transient::retry_after_ms: Option<u64>` is annotated with `#[cfg_attr(feature = "specta", specta(type = Option<f64>))]` (`codes.rs:103-104`); any `u64` above IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1 = 9_007_199_254_740_991`) silently loses precision over JSON/TypeScript.
  2. `Recoverability::from_wire` (`codes.rs:150-165`) silently discards non-`None` `retry_after_ms` on non-`Transient` variants: e.g., `Recoverability::from_wire("Permanent", Some(5000))` returns `Ok(Recoverability::Permanent)` with zero error.
  3. `ErrorCode::DbCorruptOrIncompatible` (`VTX-DB-001`, documented at `codes.rs:333` as covering `"SQLite corruption, migration failure, or newer schema incompatibility"`) maps `default_recoverability()` to `Recoverability::SelfHealed` (`codes.rs:500`), contradicting both its `"newer schema incompatibility"` specification and its own `default_actions()` (`[SuggestedAction::UpdateVortex, SuggestedAction::ExportDiagnostics]`, `codes.rs:588-593`), which require user intervention.

### `C1-007`
- **Severity:** `P2 Medium`
- **Category:** `Correctness / Unvalidated UUIDv7 & Wall-Clock Coupling`
- **Location:** `crates/vortex-error/src/trace_id.rs:10-54`
- **Symbol:** `TraceId`, `TraceId::new`, `TraceId::from_uuid`, `TraceId::from_str`
- **Evidence & Defect Analysis:** Despite module and crate docs (`trace_id.rs:1`, `lib.rs:8`) specifying `TraceId` is backed by time-sortable `UUIDv7`, `TraceId::from_uuid` (`25-27`), `TraceId::from_str` (`48-54`), and `#[serde(transparent)] Deserialize` (`10-14`) accept any valid `Uuid`, including `Uuid::nil()` (`00000000-0000-0000-0000-000000000000`), `Uuid::max()`, and non-v7 UUIDs (v1/v4). Additionally, `TraceId::new()` (`19-21`) calls `Uuid::now_v7()` directly against the real OS wall clock and global `uuid` context mutex with no deterministic timestamp constructor, coupling ID generation in tests and replays to live `SystemTime`.

### `C1-008`
- **Severity:** `P2 Medium`
- **Category:** `Performance / Hot-Path Error Allocations & Lossy Display`
- **Location:** `crates/vortex-error/src/api_error.rs:45-56,87-103,115-123`, `crates/vortex-error/src/codes.rs:543-605`
- **Symbol:** `ApiError::new`, `ErrorCode::default_actions`, `VortexError::coded`, `ApiError::fmt`
- **Evidence & Defect Analysis:** Each `VortexError::coded(code, trace_id, detail)` call executes 3–4 heap allocations: (1) `code.default_message_key().to_owned()` (`String` copy of an orphaned `&'static str`), (2) `code.default_actions()` (`Vec<SuggestedAction>` heap allocation on 27 of 29 codes, even though every arm returns a compile-time constant of 0–3 1-byte `Copy` variants), (3) `detail.into()` (when passed `&str`), and (4) `Box::new(api)` (`api_error.rs:116`). Every `with_param` call allocates a `BTreeMap` node plus 2 `String`s (`api_error.rs:68`). Separately, `Display for ApiError` (`api_error.rs:87-103`) formats the unused `user_message_key` while completely omitting `self.message_params`, dropping contextual fields (drive letter, required bytes, HTTP status) from stringified logs.

### `C1-009`
- **Severity:** `P2 Medium`
- **Category:** `API Contract / SQLite Alias Leakage into Specta TypeScript Schema`
- **Location:** `crates/vortex-error/src/api_error.rs:15-40`, `crates/vortex-error/src/codes.rs:95-105`
- **Symbol:** `ApiError`, `Recoverability`
- **Evidence & Defect Analysis:** Attaching legacy SQLite row-deserialization aliases (`#[serde(alias = "user_message_key")]`, `message_params`, `suggested_actions`, `technical_detail`, `trace_id`, `retry_after_ms`) directly to `#[derive(specta::Type)]` boundary structs forces `tauri-specta` to split both contracts into `ApiError = ApiError_Serialize | ApiError_Deserialize` and `Recoverability = Recoverability_Serialize | Recoverability_Deserialize`. In `apps/desktop/ui/src/bindings/generated.ts:177-214`, this emits a 38-line mapped conditional intersection type exposing internal snake_case SQLite compatibility aliases in the public frontend IPC schema.

### `C1-010`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code & Pre-Release / Stale Dependencies`
- **Location:** `crates/vortex-error/Cargo.toml:19,21`, `crates/vortex-error/src/trace_id.rs:25-33`, `crates/vortex-error/src/api_error.rs:145-147`, `crates/vortex-error/src/codes.rs:51-92,364-394`
- **Symbol:** `specta`, `uuid`, `ErrorCategory::code_prefix`, `ErrorCategory::from_str`, `TraceId::from_uuid`, `TraceId::as_uuid`, `VortexError::trace_id`, `ErrorCode::ALL`
- **Evidence & Defect Analysis:**
  - **Dead/test-only public symbols (`0` production callers via `git grep`):** `ErrorCategory::code_prefix` (`codes.rs:51-63`, unit test only), `ErrorCategory::from_str` (`codes.rs:72-92`, unit test only), `TraceId::from_uuid` (`trace_id.rs:25-27`, unit test only), `TraceId::as_uuid` (`trace_id.rs:31-33`, unit test only), `VortexError::trace_id` (`api_error.rs:145-147`, unit test only), and `ErrorCode::ALL` (`codes.rs:364-394`, called only by dead `LocalMetrics::new` in `metrics.rs:136` and unit tests).
  - **Dependency hygiene:** `crates/vortex-error/Cargo.toml:19` inherits `specta = { version = "=2.0.0-rc.28", features = ["derive"] }` (exact-pinned unstable pre-release RC). `crates/vortex-error/Cargo.toml:21` inherits `uuid = { version = "1.16", features = ["v7", "serde"] }` (`Cargo.toml:83` root): 13 minor versions behind locked `1.29.3`, permitting resolution of pre-`1.29.1` releases carrying documented upstream UUIDv7 monotonicity bugs (`uuid-rs/uuid` PR #907 fixed in `1.26.1`, PR #915 in `1.27.0`, PR #926 in `1.29.1`).

---

## Sub-Batch 1B (`vortex-observability` core)

### `C1-011`
- **Severity:** `P0 Critical`
- **Category:** `Correctness / Permanent Log Blackout & Destructive Disk-Full Rotation Loop`
- **Location:** `crates/vortex-observability/src/rotation.rs:109-178,231,240,315`
- **Symbol:** `SizeRotatingFile::write_record`, `SizeRotatingFile::rotate`
- **Evidence & Defect Analysis:** `SizeRotatingFile::rotate()` performs destructive side effects in an unrecoverable order: (1) `self.file.take()` (`136`) closes and clears the active `File` handle (`self.file = None`); (2) `fs::remove_file(&oldest)` (`146`) deletes the oldest archive; (3) lines `149-155` shift `.N-1.jsonl.gz -> .N.jsonl.gz` (swallowing rename errors with `let _ =`); (4) lines `158-166` stream-compress the active file into `.1.jsonl.gz`; (5) lines `168-174` reopen and truncate the active file and reset `self.current_bytes = 0`.
  - **Concrete failing scenario (`ENOSPC` / disk-full or AV lock during step 4 or 5):** Any `?` error at lines `158`, `161`, `163`, `164`, `165`, or `172` returns `Err` with `self.file == None` and `self.current_bytes >= max_file_bytes`. Because `NonBlockingLogSink` discards errors via `let _ = rotating.write_record(&buf)` (`231`, `240`, `315`), every subsequent log record re-satisfies `self.current_bytes + bytes.len() > max_file_bytes` (`110-113`) and re-enters `rotate()` in an unbounded loop:
    1. All remaining historical `.jsonl.gz` archives are shifted off and permanently deleted within `max_files - 1` (`4`) log records.
    2. Every incoming log line re-opens and re-compresses the full `10 MiB` active file from byte 0 until `ENOSPC` fails again, pinning CPU and disk I/O indefinitely and leaving a truncated/corrupt `.1.jsonl.gz`.
    3. Every failed record is silently lost without incrementing `dropped_counter`.
  - Additional defects in `SizeRotatingFile`: on Windows, if `fs::remove_file(&oldest)` (`146`) fails under an AV/Explorer lock, `fs::rename(&src, &dst)` (`153`) fails with `ERROR_ALREADY_EXISTS`/`ERROR_ACCESS_DENIED` and is silently ignored; `reopened` (`168-172`) opens with `.write(true).truncate(true)` rather than `.append(true)` as in `open()` (`95`); partial `write_all` errors (`117`) leave `current_bytes` drifted from actual disk size; and when `current_bytes == 0`, a single oversized record (`> max_file_bytes`) bypasses the rotation limit (`110`).

### `C1-012`
- **Severity:** `P1 High`
- **Category:** `Concurrency / TOCTOU Race & Permanent Timer-Thread Leak`
- **Location:** `crates/vortex-observability/src/logging.rs:150-169,233-277`
- **Symbol:** `ObservabilityHandle::enable_debug_mode`, `run_debug_revert_timer`
- **Evidence & Defect Analysis:** In `run_debug_revert_timer`, when `now >= deadline` (`253`), the thread drops the `MutexGuard` (`drop(state)` at line `256`) before invoking `reload_fn(parsed)` (`258`). Concrete concurrent interleaving:
  1. Timer thread passes line `253` and drops `state` at line `256`.
  2. Caller thread enters `enable_debug_mode(Duration::from_mins(30))`: calls `set_filter("debug")` (`151`), locks `timer_state` (`153`), sets `state.expires_at = Some(now + 30m)` (`154`), observes `state.timer_running == true` (`155`, so spawns no new timer thread), calls `cvar.notify_all()`, and releases `lock`.
  3. Expiring timer thread executes `reload_fn(default_filter)` (`258`), **silently overwriting the caller's freshly activated `"debug"` filter back to `"info"`**.
  4. Expiring timer thread reacquires `lock` (`260`): `done.expires_at` is `Some(now + 30m)` (not expired), so lines `261-266` leave `done.expires_at = Some(...)` and `done.timer_running = true`, after which line `269` executes an unconditional `return;` terminating the thread.
  - Result: filter is silently reverted to `"info"`, `timer_running` is permanently leaked as `true`, `is_debug_mode_active()` returns `true` forever, and no future `enable_debug_mode()` call will ever spawn a revert timer thread for the lifetime of the process.

### `C1-013`
- **Severity:** `P1 High`
- **Category:** `Reliability & Concurrency / Overflow Panic, Bricked Spawn Flag & State Desync`
- **Location:** `crates/vortex-observability/src/logging.rs:116-201,239,260,272`
- **Symbol:** `ObservabilityHandle::enable_debug_mode`, `ObservabilityHandle::set_filter`, `ObservabilityHandle::revert_debug_if_expired`, `ObservabilityHandle::is_debug_mode_active`, `Drop for ObservabilityHandle`
- **Evidence & Defect Analysis:** Four distinct defects in `ObservabilityHandle` lifecycle management:
  1. **Unchecked `Instant` overflow panic (`154`):** `Instant::now() + duration` panics on arithmetic overflow (e.g. `duration = Duration::MAX`), violating runtime panic-freedom expectations.
  2. **Swallowed thread-spawn error bricks `timer_running` (`156-165`):** `state.timer_running = true` is written before `let _ = thread::Builder::new()...spawn(...)`. If OS thread creation returns `Err`, `timer_running` stays permanently `true`, locking `is_debug_mode_active() == true` and blocking all subsequent timer spawns.
  3. **Desynchronization between `set_filter` and debug timer (`132-143`, `196-201`):** Calling `set_filter("info")` (as `crates/vortex-platform/src/diagnostics.rs:486` does when the user disables DEBUG mode) leaves `state.expires_at` and `state.timer_running` untouched. `is_debug_mode_active()` remains `true` for up to 30 minutes, and the orphaned `vortex-debug-revert` thread subsequently clobbers any custom filter (`"warn"`, `"trace"`) back to `default_filter`.
  4. **Detached thread on `Drop` & broken `revert_debug_if_expired` (`116-125`, `175-192`):** `Drop` stores no `JoinHandle` for `vortex-debug-revert`, allowing the background thread to outlive `ObservabilityHandle` and invoke `reload_fn` after drop. `revert_debug_if_expired` (`0` callers workspace-wide) releases `lock` between lines `181` and `184` (TOCTOU race that can erase a concurrent `enable_debug_mode` deadline) and sets `state.timer_running = false` (`186`) while the existing timer thread is still running, enabling duplicate concurrent timer threads. Mutex poisoning is silently swallowed across lines `119`, `153`, `179`, `199`, `239`, `260`, and `272`.

### `C1-014`
- **Severity:** `P1 High`
- **Category:** `Security & Reliability / Unredacted Panic Backtrace & Unbounded Disk Growth`
- **Location:** `crates/vortex-observability/src/logging.rs:380-425`
- **Symbol:** `install_panic_hook`
- **Evidence & Defect Analysis:**
  1. **Doc-vs-code privacy breach (`380`, `386-389`, `397`, `412`):** Line `380` documents `"recording a redacted backtrace + trace_id"`, yet `Backtrace::force_capture().to_string()` (`397`, `412`) and `location` (`386-389`) are serialized directly into `panic-report.jsonl` with zero redaction or path anonymization, exposing local OS usernames/paths (`C:\Users\<user>\...`) and raw symbol data.
  2. **Unbounded disk growth & caught-actor panic amplification (`400-421`):** `panic-report.jsonl` is opened in unbounded `append(true)` mode bypassing `SizeRotatingFile`, and line `420` writes a brand-new `panic-flight-{trace_id}.jsonl` file on every panic. Because root `Cargo.toml:171` configures `panic = "unwind"` so the Supervisor catches worker panics, every isolated actor panic invokes this global hook, blocking the panicking Tokio worker thread with synchronous `Backtrace::force_capture()` + synchronous disk I/O and creating unpruned `panic-flight-*.jsonl` files indefinitely (never deleted by `prune_expired_archives`).
  3. **Non-idempotent hook chaining & swallowed errors (`383`, `399`, `415-416`, `421`):** Repeated calls wrap `previous = std::panic::take_hook()` recursively without an installation guard, duplicating panic dumps; 4 I/O results are discarded with `let _ =`.

### `C1-015`
- **Severity:** `P1 High`
- **Category:** `Concurrency & Power / 100 Hz Busy-Polling, Livelock Starvation & Shutdown Deadlock`
- **Location:** `crates/vortex-observability/src/rotation.rs:217-290,305-331`
- **Symbol:** `NonBlockingLogSink::spawn`, `drain_all_pending`, `LogWorkerGuard::flush`, `LogWorkerGuard::drop`
- **Evidence & Defect Analysis:**
  1. **100 Hz unconditional wakeups and idle flush storm (`308-329`, `248`):** `high_rx.recv_timeout(Duration::from_millis(10))` (`313`) wakes `vortex-log-writer` 100 times per second permanently even when completely idle, calling `drain_all_pending` -> `rotating.flush()` (`248`) on every 10 ms tick regardless of whether any records were dequeued (`progressed == false`), preventing deep CPU idle states.
  2. **10 ms latency floor on normal logs (`302-303`, `313`):** `INFO`/`DEBUG`/`TRACE` records sent to `normal_tx` do not wake the worker blocked on `high_rx.recv_timeout(10ms)`, stalling persistence up to 10 ms per batch unless a `WARN`/`ERROR` arrives.
  3. **Drain livelock under sustained load (`225-246`):** `drain_all_pending` loops until both channels are simultaneously empty (`!progressed`). Under sustained producer rate matching or exceeding disk/gzip throughput, the loop never exits: `rotating.flush()` (`248`) is starved, `pending_acks` grows unboundedly while `LogWorkerGuard::flush()` times out after 2 s (`277`) with unflushed data, and `should_shutdown` (`234`) is deferred indefinitely.
  4. **Cross-channel chronological inversion (`227-242`):** Draining all of `high_rx` before any of `normal_rx` without sequence numbers reorders newer `WARN`/`ERROR` entries ahead of earlier `INFO` entries in `core.jsonl`.
  5. **Blocking shutdown deadlock (`276`, `284-288`):** `LogWorkerGuard::flush` and `Drop` call blocking `self.high_tx.send(...)` on a bounded 512-slot `sync_channel` followed by unbounded `handle.join()`. If `vortex-log-writer` is stalled on slow I/O/gzip while `high_tx` is full (512 errors), calling `flush()` or dropping `ObservabilityHandle` blocks indefinitely.

### `C1-016`
- **Severity:** `P1 High`
- **Category:** `Dead Code / Unwired Production Subsystem`
- **Location:** `crates/vortex-observability/src/metrics.rs:1-209`, `crates/vortex-observability/src/logging.rs:110,211-213,296`
- **Symbol:** `LocalMetrics`, `LatencyHistogram`, `LatencySnapshot`, `MetricsSnapshot`, `ObservabilityHandle::metrics`
- **Evidence & Defect Analysis:** The entire `metrics.rs` subsystem (`209` Prod LOC) is unwired in production. Cross-repo `git grep` shows `0` production callers for `ObservabilityHandle::metrics()`, `LatencyHistogram`, `LatencySnapshot`, `MetricsSnapshot`, `add_bytes_written`, `record_error`, `observe_ipc_latency_us`, `observe_disk_write_latency_us`, `dropped_log_counter`, `LocalMetrics::snapshot`, `LatencyHistogram::observe_us`, and `LatencyHistogram::snapshot`. The sole external reference is a no-op smoke invocation in `apps/desktop/src-tauri/src/bootstrap.rs:358-359` (`let metrics = LocalMetrics::default(); metrics.add_bytes_downloaded(0);`) whose instance is immediately dropped. `build_subscriber` (`logging.rs:296`) still allocates `MetricsInner` (including a 29-entry `Vec<(ErrorCode, AtomicU64)>`) on startup for an unread handle field.

### `C1-017`
- **Severity:** `P1 High`
- **Category:** `API Design / Unnameable Public Types`
- **Location:** `crates/vortex-observability/src/lib.rs:15,29`, `crates/vortex-observability/src/rotation.rs:267,297-300,369,410-411`
- **Symbol:** `LogWorkerGuard`, `SinkLineWriter`, `NonBlockingLogSink::spawn`
- **Evidence & Defect Analysis:** `LogWorkerGuard` (`rotation.rs:267`) and `SinkLineWriter` (`rotation.rs:369`) are `pub struct`s inside private `mod rotation;` (`lib.rs:15`) and omitted from `pub use rotation::{NonBlockingLogSink, RotatingFileConfig, SizeRotatingFile};` (`lib.rs:29`). Because `NonBlockingLogSink::spawn` returns `io::Result<(Self, LogWorkerGuard)>` and `MakeWriter::Writer = SinkLineWriter`, external crates cannot name either type in struct fields or function signatures.

### `C1-018`
- **Severity:** `P2 Medium`
- **Category:** `Performance / Hot-Path Allocations, Atomic Refcount Churn & Sync AST Scrubbing`
- **Location:** `crates/vortex-observability/src/rotation.rs:369-428`
- **Symbol:** `SinkLineWriter`, `NonBlockingLogSink::make_writer`, `NonBlockingLogSink::make_writer_for`, `SinkLineWriter::drop`
- **Evidence & Defect Analysis:** Every single tracing event incurs: (1) `self.clone()` in `make_writer` / `make_writer_for` (`415`, `423`), cloning `high_tx`, `normal_tx`, and `dropped_counter` (`3` atomic refcount increments on creation + `3` decrements on drop = `6` atomic RMW operations per event); (2) a fresh `Vec::with_capacity(256)` heap allocation (`417`, `425`); (3) a full lowercase `String` heap allocation inside `might_contain_unredacted_secret` (`395` -> `redaction.rs:294`, falsifying the `rotation.rs:394` comment `"zero allocation when clean"`); and (4) on any hit (including every log line containing an already-redacted `https://` URL!), full `serde_json::Value` DOM parsing, recursive AST walk, and JSON re-serialization executed **synchronously on the caller's Tokio worker thread** inside `SinkLineWriter::drop`.

### `C1-019`
- **Severity:** `P2 Medium`
- **Category:** `Algorithmic, Concurrency & Cache Locality / Histogram & Metrics Defects`
- **Location:** `crates/vortex-observability/src/metrics.rs:14-208`
- **Symbol:** `BUCKET_BOUNDS_US`, `LatencyHistogram`, `LatencySnapshot`, `LocalMetrics`, `MetricsInner`
- **Evidence & Defect Analysis:**
  1. **Torn lock-free snapshots (`63-90`):** `observe_us` performs 3 separate `Ordering::Relaxed` `fetch_add` operations (`buckets[idx]`, `count`, `sum_us`) and `snapshot()` reads all 11 atomics independently with `Ordering::Relaxed`. Under concurrent writers, snapshots observe inconsistent invariants (`sum(buckets) != count`, or `count` updated without `sum_us` yielding distorted `avg_us`).
  2. **Silent wrapping `u64` overflow (`72`, `156`, `163`):** `fetch_add` wraps modulo `2^64` on `sum_us`, `bytes_downloaded`, and `bytes_written_disk`; wrapping `sum_us` silently collapses `avg_us` toward `0`.
  3. **Truncating average & opaque buckets (`14`, `26-33`, `80`):** `sum.checked_div(count)` truncates fractional microseconds toward zero; `LatencySnapshot` omits `sum_us`, `min_us`, `max_us`, and `BUCKET_BOUNDS_US` is private (`14`), preventing callers from computing quantiles (`p50`/`p95`/`p99`) or identifying bucket upper bounds.
  4. **`O(N)` linear lookup (`104`, `136-139`, `167-171`):** `error_counts` is a heap-allocated `Vec<(ErrorCode, AtomicU64)>` (`29 * 16 = 464` bytes with 7 bytes of struct padding per entry) scanned linearly via `.iter().find(...)` on every `record_error`.
  5. **Cross-core cache-line false sharing (`19-22`, `100-107`):** `bytes_downloaded`, `bytes_written_disk`, `ipc_latency`, and `disk_write_latency` are laid out contiguously within shared 64-byte cache lines with zero padding, causing MESI cache-line ping-pong across concurrent download workers and disk I/O threads.

### `C1-020`
- **Severity:** `P2 Medium`
- **Category:** `Security & Correctness / Unfiltered Dev Console & Over-Broad Archive Pruning`
- **Location:** `crates/vortex-observability/src/logging.rs:323-330`, `crates/vortex-observability/src/rotation.rs:181-206`
- **Symbol:** `build_subscriber`, `prune_expired_archives`
- **Evidence & Defect Analysis:**
  1. In `build_subscriber` (`logging.rs:323-330`), when `dev_pretty_console == true`, `console_layer` has neither `EnvFilter` nor Defense-in-Depth redaction attached, emitting unfiltered `TRACE`-level events and raw secrets directly to stdout.
  2. In `prune_expired_archives` (`rotation.rs:181-206`), prefix+extension matching (`name.starts_with("{stem}.")` and `.extension() == Some("gz")`) matches and deletes unrelated files such as `core.backup.gz` or `core.export.tar.gz`, while failing to prune `core-flight-recorder.jsonl`, `panic-report.jsonl`, or `panic-flight-*.jsonl`. When `retention_days == 0`, `max_age = Duration::ZERO`, causing `age > max_age` (`201`) to immediately delete newly compressed `.1.jsonl.gz` archives at the end of the same `rotate()` call (`176`). Files with future `mtime` (system clock stepped backward) cause `now.duration_since(modified)` (`200`) to return `Err` and evade pruning indefinitely.

### `C1-021`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code, Swallowed Errors & Mis-Gated / Stale Dependencies`
- **Location:** `crates/vortex-observability/Cargo.toml:12-31`, `crates/vortex-observability/src/lib.rs:20-31`, `crates/vortex-observability/src/logging.rs:36-51,175-192,211-230,283-359,382-425`, `crates/vortex-observability/src/rotation.rs:146,153,203,231,240,248,250,277,285,287,315,319,325,346-363`
- **Symbol:** `thiserror`, `zeroize`, `time`, `SecretBox`, `ObservabilityError`, `build_subscriber`, `install_panic_hook`, `ObservabilityHandle::{revert_debug_if_expired, active_log_path, log_dir, flush, metrics}`, `NonBlockingLogSink`
- **Evidence & Defect Analysis:**
  - **Mis-gated / bloated dependencies:** `thiserror.workspace = true` (`Cargo.toml:18`) is unconditional despite its sole use residing in `#[cfg(feature = "full")]` `logging.rs:35`, forcing minimal (`default-features = false`) consumers (`apps/bridge`, `vortex-ipc`) to build `thiserror` through this crate. `zeroize.workspace = true` (`Cargo.toml:22`) has `0` internal usages (pure re-export at `lib.rs:31`). Workspace `time` (`Cargo.toml:106` root, inherited at `Cargo.toml:27`) enables the proc-macro feature `"macros"` (`time-macros`) despite `0` macro invocations anywhere in the repository, and `vortex-observability` uses `time` solely for a single `Rfc3339` format call (`flight_recorder.rs:226-228`). `NonBlockingLogSink`, `LogWorkerGuard`, and `drain_all_pending` compile unconditionally even when `feature = "full"` is disabled despite `0` external callers (`apps/bridge` uses `SizeRotatingFile` directly).
  - **Stale minimum constraints:** `zeroize = "1.8"` (locked `1.9.2`), `proptest = "1.6"` (locked `1.12.0`), `tempfile = "3.19"` (locked `3.27.0`).
  - **Dead / unused public symbols (`0` external production callers):** `SecretBox`, `ObservabilityError` (discarded via `.ok()` in `bootstrap.rs:112`), `build_subscriber`, `install_panic_hook`, `ObservabilityHandle::{revert_debug_if_expired, active_log_path, log_dir, flush, metrics}`, `NonBlockingLogSink::{spawn, send_line, dropped_count}`.
  - **Swallowed results:** `rotation.rs` contains 13 `let _ =` discards (`146, 153, 203, 231, 240, 248, 250, 277, 285, 287, 315, 319, 325`).

---

## Sub-Batch 1C (`vortex-observability` privacy)

### `C1-022`
- **Severity:** `P0 Critical`
- **Category:** `Security / Zero-Leakage Bypass (JSON-Escaped Windows Paths)`
- **Location:** `crates/vortex-observability/src/redaction.rs:423-529`
- **Symbol:** `sanitize_path_for_export`, `scrub_user_segment`
- **Evidence & Defect Analysis:** Every Windows path written into JSONL logs (`core.jsonl`, `core-flight-recorder.jsonl`, `panic-report.jsonl`) is JSON-serialized with doubled backslashes.
  - **Concrete failing input:** `sanitize_path_for_export(r#"{"save_path":"C:\\Users\\Alice\\Downloads\\file.zip"}"#, Some(r"C:\Users\Alice"))`
  - **Exact mechanism:**
    1. `replace_case_insensitive` (`428`, `430`) searches only for `C:\Users\Alice` and `C:/Users/Alice` — neither matches `C:\\Users\\Alice`.
    2. `scrub_user_segment(&out, "\\Users\\", '\\')` (`440`, `473-529`) matches `\Users\` at byte offset 3 inside `C:\\Users\\Alice\\Downloads` (spanning the second `\` before `Users` through the first `\` after `Users`).
    3. `user_start` lands immediately on the second `\` preceding `Alice`. `rest.find(|c| c == '\\' ...)` (`486-490`) returns `user_end_rel = 0`, producing `user_name = ""`.
    4. Line `512` (`if user_name.is_empty() || user_name == "<USERPROFILE>"`) skips redaction and copies the slice verbatim.
  - **Measured outcome:** Returns `r#"{"save_path":"C:\\Users\\Alice\\Downloads\\file.zip"}"#` unchanged — **100% leakage of the real OS username** in every JSONL-serialized Windows path exported by diagnostic bundles.

### `C1-023`
- **Severity:** `P0 Critical`
- **Category:** `Security / Zero-Leakage Bypass (Sink Fast-Path Gate Omissions)`
- **Location:** `crates/vortex-observability/src/redaction.rs:14-51,275,290-305`, `crates/vortex-observability/src/rotation.rs:395`
- **Symbol:** `might_contain_unredacted_secret`, `redact_json_value`, `SinkLineWriter::drop`
- **Evidence & Defect Analysis:** `might_contain_unredacted_secret` (`290-305`) gates both `SinkLineWriter::drop` (`rotation.rs:395`) and `redact_json_value` string scrubbing (`redaction.rs:275`), checking only 10 hardcoded substrings (`"://"`, `"bearer "`, `"basic "`, `"cookie"`, `"authorization"`, `"password"`, `"passwd"`, `"secret"`, `"token"`, `"signature"`). It omits **17** of the 36 entries in `SENSITIVE_KEYS` (`14-51`): `"auth"`, `"sig"`, `"key"`, `"api_key"`, `"apikey"`, `"pwd"`, `"pass"`, `"session"`, `"session_id"`, `"sid"`, `"jwt"`, `"x-amz-credential"`, `"x-goog-credential"`, `"hdnts"`, `"policy"`, `"expires"`, `"code"`.
  - **Concrete failing inputs (all return `false` from `might_contain_unredacted_secret` and bypass scrubbing completely):**
    1. Structured JSONL log line: `{"fields":{"api_key":"AK_9911","jwt":"eyJhbGciOi...","pwd":"MyPw!","sig":"deadbeef","session_id":"SESS_44","hdnts":"exp=1~hmac=abc","x-amz-credential":"AKIA123"}}` -> written verbatim to `core.jsonl`.
    2. Tab-delimited auth header: `"Authorization: Bearer\tSUPER_SECRET_JWT"` or `"Basic\tYWxpY2U6cGFzcw=="` (without `"authorization"` prefix, e.g., `"header: Bearer\tSUPER_SECRET_JWT"`) -> fails `"bearer "` / `"basic "` ASCII-space check (`296-297`).
    3. Any byte slice containing ≥1 invalid UTF-8 byte alongside `Authorization: Bearer SUPER_SECRET` -> `std::str::from_utf8(bytes)` (`291-293`) returns `Err` -> `false`, skipping redaction completely.

### `C1-024`
- **Severity:** `P0 Critical`
- **Category:** `Security / Zero-Leakage Bypass (URL Fragments, Percent-Encoding, Semicolons, Nested URLs & Schemes)`
- **Location:** `crates/vortex-observability/src/redaction.rs:81-90,140-235,307-339`
- **Symbol:** `RedactedUrl::parse`, `redact_parsed_url`, `fallback_redact_raw_url`, `redact_embedded_urls`
- **Evidence & Defect Analysis:** Six verified URL secret-leakage bypasses:
  1. **Fragment-only URLs without `?` leak verbatim in `fallback_redact_raw_url` (`206-234`):** Active for every `default-features = false` build (`apps/bridge`, `vortex-ipc`) and for malformed URLs in `full` mode. Concrete input: `"https://app.example.com/cb#access_token=SUPERSECRET"` (or malformed `"https://bad host/cb#access_token=SUPERSECRET"`). `split_once('?')` returns `None`, falling into `else { without_userinfo }` (`233`) which never inspects `#`, returning `#access_token=SUPERSECRET` verbatim.
  2. **Percent-encoded query keys bypass `fallback_redact_raw_url` (`213-227`):** Concrete input: `"https://cdn.example.com/f?%74oken=SECRET1&access%5Ftoken=SECRET2"`. `pair.split_once('=')` passes raw undecoded `"%74oken"` and `"access%5Ftoken"` to `is_sensitive_key`, returning `false` and emitting `SECRET1` and `SECRET2` verbatim.
  3. **Bare secret fragments without `=` leak verbatim in `redact_parsed_url` (`174-181`):** Concrete input: `"https://mega.nz/file/ABCD1234#DEC_KEY_99887766"` or `"https://cdn.example.com/dl#eyJhbGciOiJIUzI1NiJ9.payload.sig"`. Line `176` checks `if fragment.contains('=')`, so bare decryption keys and JWT fragments are emitted verbatim at line `179`.
  4. **Percent-encoded nested URLs in non-sensitive query values are decoded and emitted unredacted in `redact_parsed_url` (`161-171`):** Concrete input: `"https://cdn.example.com/r?next=https%3A%2F%2Falice%3ASecret99%40origin.test%2Ff%3Ftoken%3DSECRET_TOK"`. `url.query_pairs()` percent-decodes `value`, `is_sensitive_key("next")` returns `false`, and line `169` writes `out.push_str(&value)` verbatim without re-encoding or recursively redacting — decoding and leaking `alice:Secret99` and `SECRET_TOK` (and permitting `%0A` CRLF log injection).
  5. **Semicolon-delimited query parameters bypass both parsers (`161`, `213`):** Concrete input: `"https://cdn.example.com/f?a=1;token=SECRET"`. Both `url.query_pairs()` and `query_part.split('&')` split solely on `&`, classifying `key = "a"` and leaking `1;token=SECRET` verbatim.
  6. **Omitted proxy/WebSocket/media URL schemes in `redact_embedded_urls` (`308`):** `SCHEMES` matches only `https://`, `http://`, `ftps://`, `sftp://`, `ftp://`. Concrete input: `"proxy=socks5://user:ProxySecret99@127.0.0.1:1080"` or `"wss://user:WsSecret@host/ws?token=SECRET"` or `"rtsp://admin:CamPass@10.0.0.1/live"`. Missed by `SCHEMES`, then skipped by `!tok.contains("://")` (`393`), leaking credentials and query tokens verbatim.

### `C1-025`
- **Severity:** `P1 High`
- **Category:** `Security / Zero-Leakage Bypass (Plain-Text Headers & Token Splitting)`
- **Location:** `crates/vortex-observability/src/redaction.rs:341-419`
- **Symbol:** `redact_headers_and_tokens`
- **Evidence & Defect Analysis:**
  1. **`k="Bearer SECRET"` token-split clobbering (`369-411`):** Concrete input: `redact_sensitive_text(r#"{"msg":"failed auth=\"Bearer SUPER_SECRET_JWT\""}"#)` or plain text `auth="Bearer SUPER_SECRET_JWT"`. `split_whitespace()` yields tokens `auth="Bearer` and `SUPER_SECRET_JWT"`. Token 1 fails `clean_scheme == "bearer"` (`372`), enters `split_once('=')` (`394`) with `k = "auth"` (sensitive), and replaces only token 1 (`auth=[REDACTED]`), leaving token 2 (`SUPER_SECRET_JWT"`) emitted verbatim.
  2. **Mid-line HTTP headers & custom auth headers (`349-359`, `372`):** Line `350` checks `cookie:`, `set-cookie:`, `authorization:`, `proxy-authorization:` only at line start (`trimmed_lower.starts_with(...)`). Concrete input `"upstream error: Cookie: cf_clearance=SECRET_CF"` misses line `350` and fails `is_sensitive_key("cf_clearance")`, leaking `SECRET_CF`. Custom secret headers (`X-Api-Key:`, `X-Auth-Token:`, `X-Amz-Security-Token:`) and non-`Bearer`/`Basic` auth schemes (`Digest`, `Token`, `ApiKey`, `AWS4-HMAC-SHA256`, `Negotiate`) are unhandled.
  3. **Unspaced `&`/`;`-chained pairs (`394-411`):** Concrete input `"body: user=alice&password=SECRET_PW"` or `"cf_clearance=1;session=SECRET_SESS"`. `tok.split_once('=')` checks only the first key (`user`, `cf_clearance`) and emits the entire tail containing `password=SECRET_PW` / `session=SECRET_SESS` verbatim.
  4. **Whitespace corruption (`344`, `361`):** `input.lines()` strips trailing `\n`/`\r\n` and `split_whitespace()` collapses tabs and consecutive spaces into single spaces across non-secret log messages and stack traces.

### `C1-026`
- **Severity:** `P1 High`
- **Category:** `Security & Performance / Path Anonymization Bypasses (Spaces, UNC, Extended-Length, Forward Slash, Non-ASCII)`
- **Location:** `crates/vortex-observability/src/redaction.rs:423-529`
- **Symbol:** `sanitize_path_for_export`, `replace_case_insensitive`, `scrub_user_segment`
- **Evidence & Defect Analysis:**
  1. **Usernames containing spaces (`487-489`):** Concrete input: `sanitize_path_for_export(r"D:\Users\John Doe\Downloads\a.zip", None)`. `user_end_rel` stops at `c.is_whitespace()`, outputting `<USERPROFILE> Doe\Downloads\a.zip` and leaking `"Doe"`.
  2. **UNC server/share host leakage (`440-442`, `493-510`):** Concrete input: `r"\\ALICE-PC\Users\Alice\Downloads\a.zip"` outputs `r"\\ALICE-PC<USERPROFILE>\Downloads\a.zip"` (leaking machine hostname `ALICE-PC`), while `r"\\ALICE-PC\Share\file.zip"` and `r"\\?\UNC\ALICE-PC\Share\file.zip"` pass through completely unscrubbed.
  3. **Extended-length path prefix corruption (`493-510`):** Concrete input `r"\\?\C:\Users\Alice\file.zip"` (with `explicit_user_profile = None`) trims `C:` and emits corrupted `r"\\?\<USERPROFILE>\file.zip"`.
  4. **Forward-slash Windows drive letter retention (`493`):** `prefix_trim` checks only `marker == "\\Users\\"`, so `sanitize_path_for_export("D:/Users/Other/file.iso", None)` emits `"D:<USERPROFILE>/file.iso"`.
  5. **ASCII-only case folding & allocation overhead (`424-471`):** `replace_case_insensitive` uses `to_ascii_lowercase()`, failing NTFS case-insensitive matching on non-ASCII profile names (`C:\Users\Ömer` vs `C:\Users\ömer`); when `explicit_user_profile` is `Some(_)`, `USERPROFILE`/`HOME` env lookup is skipped (`432`); and every call runs 5 full-string `O(N)` passes allocating up to 11 heap `String`s.

### `C1-027`
- **Severity:** `P1 High`
- **Category:** `Correctness / Over-Broad Sensitive Key Destroys ApiError.code`
- **Location:** `crates/vortex-observability/src/redaction.rs:50,260-267`, `crates/vortex-observability/src/flight_recorder.rs:153,167`
- **Symbol:** `SENSITIVE_KEYS`, `redact_json_value`, `FieldCollector`
- **Evidence & Defect Analysis:** `"code"` is included unconditionally in `SENSITIVE_KEYS` (`redaction.rs:50`), which is shared identically across URL query parameters, JSON object keys (`redact_json_value:262`), and tracing fields (`FieldCollector:153,167`). Concrete failing input: any JSON log line containing a serialized `ApiError` (`{"code":"VTX-RES-002","url":"https://cdn.example.com/a.bin"}`) triggers `might_contain_unredacted_secret` (due to `"://"`), enters `redact_json_value`, matches `is_sensitive_key("code") == true`, and **overwrites `"code":"VTX-RES-002"` with `"code":"[REDACTED]"`**. The same over-redaction destroys `"code"`, `"key"`, `"policy"`, and `"expires"` fields in `FlightRecorderLayer`.

### `C1-028`
- **Severity:** `P1 High`
- **Category:** `Concurrency & Performance / Blocking Error-Path Disk I/O, Syscall Storm & File Truncation Race`
- **Location:** `crates/vortex-observability/src/flight_recorder.rs:74-85,101-128,202-237`
- **Symbol:** `FlightRecorder::record`, `FlightRecorder::dump_jsonl_to`, `FlightRecorderLayer::on_event`
- **Evidence & Defect Analysis:**
  1. **Synchronous blocking I/O on emitting async threads (`82-84`):** Every `tracing::error!` calls `self.dump_jsonl_to(dump_path)` synchronously inside `Layer::on_event`, blocking Tokio runtime worker threads.
  2. **Mutex stall + deep-clone storm (`101-105`, `115`):** Each `ERROR` locks `self.inner` and deep-clones up to `2,000` `FlightEvent` structs (4 heap `String`s + `BTreeMap<String, String>` each = `~10,000+` heap allocations held under the global mutex, blocking all threads emitting `DEBUG+` events).
  3. **Unbuffered syscall storm (`116-126`):** `dump_jsonl_to` writes directly to a raw unbuffered `std::fs::File` inside a loop (`writeln!(file, "{line}")?`), issuing `2,000–4,000` OS `WriteFile` syscalls per `ERROR` event.
  4. **Concurrent truncation corruption (`116-126`):** `OpenOptions::new().create(true).write(true).truncate(true).open(path)` has no serialization lock and no atomic temp-file rename. Simultaneous `ERROR`s from 32 workers concurrently truncate and interleave writes to `core-flight-recorder.jsonl`, corrupting JSONL output (and mid-write crashes leave the file empty).
  5. **Inaccurate return count, swallowed error & unsanitized paths (`83`, `122-127`):** `dump_jsonl_to` returns `Ok(events.len())` even if `serde_json::to_string` fails and skips entries; `record` discards dump failures via `let _ =`; and `dump_jsonl_to` writes events to disk without calling `sanitize_path_for_export`.

### `C1-029`
- **Severity:** `P1 High`
- **Category:** `Performance & Correctness / FlightRecorderLayer Overhead, Precedence Inversion & Unbounded RAM`
- **Location:** `crates/vortex-observability/src/flight_recorder.rs:3-5,29-40,59,64-71,145-238`
- **Symbol:** `FlightEvent`, `FlightRecorder::new`, `FieldCollector`, `FlightRecorderLayer`
- **Evidence & Defect Analysis:**
  1. **Missing `enabled()` / `max_level_hint()` (`185-238`):** `FlightRecorderLayer` does not override `enabled` or `max_level_hint`, pinning `tracing`'s global max-level interest to `Level::TRACE`. Every `tracing::trace!` callsite evaluates arguments and enters `on_event` before line `205` drops it, and `on_new_span` (`189-200`) performs zero level filtering — allocating a `BTreeMap` and running `redact_sensitive_text` on every `TRACE` span.
  2. **Inverted span-field precedence (`213-224`):** `scope.from_root()` visits outermost root spans first and innermost child spans last, while `.entry(k).or_insert_with(...)` retains the first value — allowing stale outer span fields (e.g., parent `trace_id` or `download_id`) to shadow inner child span overrides.
  3. **Missing `Layer::on_record` (`185-238`):** Span fields populated after creation via `span.record(...)` are never captured into `SpanFields`.
  4. **Primitive fields routed through full text redaction (`151-179`):** `FieldCollector` omits `record_i64`, `record_u64`, `record_bool`, and `record_f64`. Every numeric/boolean field on every `DEBUG+` event falls back to `record_debug` -> `is_sensitive_key` (heap lowercase `String`) -> `format!("{value:?}")` (heap `String`) -> `redact_sensitive_text` (`redact_embedded_urls` + `redact_headers_and_tokens`, ~6 heap allocations and 2 lowercase passes per primitive field).
  5. **Broken `< 2 MiB` memory invariant (`3-5`, `29-40`, `64-71`):** Only event count is capped (`capacity`); there is zero byte limit on `message`, field keys/values, field counts, or caller-supplied `capacity` (and `VecDeque::with_capacity(cap.min(2_048))` still grows unboundedly up to `cap`). Additionally, `FlightEvent.level` and `FlightEvent.target` copy `&'static str` tracing metadata into heap `String`s (`4,000` redundant allocations at default capacity).
  6. **Misplaced import (`59`):** `use std::fmt;` appears at line `59` after `impl fmt::Debug` (`50-57`).

### `C1-030`
- **Severity:** `P1 High`
- **Category:** `Performance / False Zero-Allocation Fast Path`
- **Location:** `crates/vortex-observability/src/redaction.rs:288-305`, `crates/vortex-observability/src/rotation.rs:394-395`
- **Symbol:** `might_contain_unredacted_secret`
- **Evidence & Defect Analysis:** Both `redaction.rs:288` (`"clean log lines incur zero allocations"`) and `rotation.rs:394` (`"zero allocation when clean"`) claim zero heap allocation on the clean fast path. In reality, line `294` unconditionally executes `let lower = text.to_ascii_lowercase();`, allocating a full-size heap `String` copy of every single log line on the caller thread, followed by 10 sequential `O(N)` `str::contains` scans (`O(10 * N)` per clean record).

### `C1-031`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / Warn-Size Structural Bloat`
- **Location:** `crates/vortex-observability/src/redaction.rs:1-530`
- **Symbol:** `crates/vortex-observability/src/redaction.rs`, `redact_headers_and_tokens`
- **Evidence & Defect Analysis:** `redaction.rs` reaches `530` Prod LOC (`629` Total LOC), breaching the `500` Prod LOC `WARN-SIZE` threshold. It bundles four distinct text-transformation engines (parsed + fallback URL redaction, JSON DOM traversal, plain-text HTTP header/token scanning via 79-LOC `redact_headers_and_tokens`, and OS path anonymization via 57-LOC `scrub_user_segment`) with divergent parsing semantics between `redact_parsed_url` and `fallback_redact_raw_url` and duplicated trailing-delimiter stripping (`383-391` vs `400-408`).

### `C1-032`
- **Severity:** `P2 Medium`
- **Category:** `Testing / Zero-Leakage Verification Blind Spots`
- **Location:** `crates/vortex-observability/tests/zero_leakage.rs:1-134`
- **Symbol:** `zero_secret_leakage_across_jsonl_flight_recorder_and_export`
- **Evidence & Defect Analysis:** The mandatory Zero-Leakage CI suite consists of a single happy-path test with 8 static ASCII canaries (`25-32`) and fails to cover 10 verified leakage surfaces: (1) JSON-escaped Windows paths logged through `tracing` (lines `41` and `95` append raw unescaped `save_path={raw_local_path}` outside JSON, completely masking `C1-022`); (2) extended-length `\\?\`, UNC `\\host\`, forward-slash drive, and space-containing user paths; (3) fragment-only URLs (`#access_token=...`, `#bare_key`); (4) percent-encoded query keys (`%74oken`) and encoded nested URLs; (5) semicolon query/body delimiters; (6) `socks5://` / `wss://` / `rtsp://` schemes; (7) `Bearer\t`, `auth="Bearer ..."`, mid-line `Cookie:`, `X-Api-Key:`, and `Authorization: Digest`; (8) the 17 `SENSITIVE_KEYS` absent from `might_contain_unredacted_secret`; (9) `install_panic_hook` (`cfg.install_panic_hook = false` at line `23`); and (10) `default-features = false` (`fallback_redact_raw_url`) plus `ApiError.code` preservation during JSON redaction.

### `C1-033`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code / Unused Public Exports`
- **Location:** `crates/vortex-observability/src/flight_recorder.rs:25,89-97,111-143`, `crates/vortex-observability/src/redaction.rs:55-67`
- **Symbol:** `DEFAULT_FLIGHT_RECORDER_CAPACITY`, `FlightRecorder::len`, `FlightRecorder::is_empty`, `FlightRecorder::dump_jsonl_to`, `FlightRecorderLayer`, `is_sensitive_key`
- **Evidence & Defect Analysis:** Cross-repo `git grep` shows `0` external production callers for all 6 exported symbols: `FlightRecorder::is_empty` (`95-97`) has `0` callers anywhere (including tests); `FlightRecorder::len` (`89-91`) is invoked only by internal `Debug::fmt` (`54`); `DEFAULT_FLIGHT_RECORDER_CAPACITY` (`25`), `FlightRecorder::dump_jsonl_to` (`111-128`), `FlightRecorderLayer` (`133-143`), and `is_sensitive_key` (`redaction.rs:55-67`) are referenced strictly inside `vortex-observability`.

---

## Sub-Batch 1D (`vortex-domain` primitives)

### `C1-034`
- **Severity:** `P0 Critical`
- **Category:** `Correctness / Parser Multi-Line Checksum Mis-Attribution`
- **Location:** `crates/vortex-domain/src/value_objects.rs:555-601,687-699`
- **Symbol:** `Checksum::parse_user_input`, `parse_bsd_tag_line`, `HashAlgorithm::parse_name`
- **Evidence & Defect Analysis:** `Checksum::parse_user_input` (documented at `547` as `"single-line"`) never checks for or rejects newlines (`\n`/`\r`). Production callers (`apps/desktop/src-tauri/src/commands.rs:94`, `crates/vortex-application/src/use_cases.rs:1660`) execute `Checksum::parse_user_input(raw).or_else(|_| parse_checksum_manifest(raw, fname, None))`.
  - **Concrete failing input 1 (multi-line GNU `SHA256SUMS` without leading `#` comment):**
    ```text
    1111111111111111111111111111111111111111111111111111111111111111  file1.iso
    2222222222222222222222222222222222222222222222222222222222222222  file2.iso
    ```
    When verifying `file2.iso`, `unescaped.split_whitespace().next()` (`581`) extracts `1111...` (line 1) and returns `Ok(Checksum(1111...))`, short-circuiting `.or_else(parse_checksum_manifest)` and silently binding `file1.iso`'s digest to `file2.iso`.
  - **Concrete failing input 2 (multi-line BSD manifest):**
    ```text
    SHA256 (file1.iso) = 1111111111111111111111111111111111111111111111111111111111111111
    SHA256 (file2.iso) = 2222222222222222222222222222222222222222222222222222222222222222
    ```
    When verifying `file1.iso`, `parse_bsd_tag_line` (`688-698`) splits at the final `=` via `rsplit_once('=')` and the first `(` via `split_once('(')` across the newline, returning `Ok(Checksum(2222...))` (the last line's digest) and bypassing manifest filename matching.
  - **Concrete failing input 3 (prefixed GNU line):** `"sha256:1111...64...1111  ubuntu.iso"` (explicitly supported by `parse_checksum_manifest` at line `651`) matches `split_once(':')` at line `572` and fails `parse_prefixed` (`576`) because `"  ubuntu.iso"` is not stripped from `hex_part`.
  - **Concrete failing input 4 (OpenSSL 3.x tag):** `"SHA2-256(file.zip)= <64-hex>"` returns `None` from `HashAlgorithm::parse_name` (`434-442`).

### `C1-035`
- **Severity:** `P0 Critical`
- **Category:** `Protocol Compliance (RFC 9110) & Data Integrity / Mixed-Version Splicing in ResumeValidators`
- **Location:** `crates/vortex-domain/src/value_objects.rs:809-818,842-896`
- **Symbol:** `LastModifiedValidator::is_strong_per_rfc9110`, `ResumeValidators::select_if_range`, `ResumeValidators::validate_on_resume`
- **Evidence & Defect Analysis:** Five RFC 9110 and mixed-version resume corruption defects:
  1. **Validator-disappearance silent pass (`865-891`):** Every guard uses `if let (Some(expected), Some(actual))`. Concrete failing input: persisted `ResumeValidators { etag: Some(Strong("\"v1\"")), last_modified: Some(..), content_length: Some(10_000_000) }` validated against `fresh = ResumeValidators { etag: None, last_modified: None, content_length: None }` (or `etag: None` with matching `content_length`) returns `Ok(())`, allowing byte-range splicing against an unvalidated/mutated origin response (`TH-10`).
  2. **Weak ETag accepted as byte-identical on resume (`873-875`):** `expected_etag != actual_etag` uses derived `PartialEq`, so `EtagValidator::Weak("W/\"abc\"") == EtagValidator::Weak("W/\"abc\"")` passes `validate_on_resume`. Under RFC 9110 §8.8.3.2, strong comparison (mandatory for range splicing) fails for all weak entity-tags because two representations sharing a weak ETag are not guaranteed byte-for-byte identical.
  3. **RFC 9110 §13.1.5 `If-Range` violation (`848-859`):** RFC 9110 §13.1.5 mandates *"A client MUST NOT generate an If-Range header field containing an HTTP-date unless the client has no entity tag for the corresponding representation"*. `select_if_range` falls through from `Some(EtagValidator::Weak(_))` to `IfRangeDirective::SendHeader(lm.raw_http_date.clone())` (explicitly codified in test `1000-1012`), emitting an HTTP-date `If-Range` while an entity tag is present.
  4. **60× weakened `Last-Modified` strength threshold (`812-817`):** `date_s.saturating_sub(lm_s) >= 1` uses a 1-second threshold rather than the 60-second client safety margin from RFC 7232 §2.2.2 / RFC 9110 §8.8.2.2. Because HTTP-date truncates sub-second timestamps to integer seconds, a file modified at `1000.999s` (`Last-Modified: 1000`) and served `2 ms` later at `1001.001s` (`Date: 1001`) passes `1001 - 1000 >= 1` as strong despite active same-second modification risk.
  5. **Raw string HTTP-date equality (`882-889`):** `expected_lm.raw_http_date != actual_lm.raw_http_date` ignores parsed `last_modified_epoch_secs`, falsely failing with `VTX-RES-003` when equivalent RFC 9110 dates differ in surface format (e.g., IMF-fixdate `"Wed, 25 Nov 2026 22:00:00 GMT"` vs obsolete RFC 850 `"Wednesday, 25-Nov-26 22:00:00 GMT"`).

### `C1-036`
- **Severity:** `P1 High`
- **Category:** `Security & Protocol Compliance (RFC 9110) / Malformed & CRLF-Injecting Validators`
- **Location:** `crates/vortex-domain/src/value_objects.rs:748-794,852-857`
- **Symbol:** `EtagValidator::parse`, `ResumeValidators::select_if_range`
- **Evidence & Defect Analysis:** `EtagValidator::parse` validates zero RFC 9110 §8.8.3 `etagc` syntax rules (`%x21 / %x23-7E / obs-text`):
  1. **CRLF / header-injection and quote corruption (`764-777`):** Concrete failing inputs: `EtagValidator::parse("\"abc\"\r\nX-Injected: 1")` returns `Some(Strong("\"\"abc\"\r\nX-Injected: 1\""))`; `EtagValidator::parse("\"a\"b\"")` accepts unescaped inner quotes; `EtagValidator::parse("\"\"")` accepts empty opaque-tag `""` as `Strong`.
  2. **Synthetic quote fabrication (`771-777`):** Arbitrary unquoted strings (e.g. `EtagValidator::parse("foo")` or `"null"`) are silently wrapped into `Strong("\"foo\"")`, mutating wire bytes so subsequent `If-Range: "foo"` mismatches servers emitting unquoted ETags.
  3. **RFC 9110 §8.8.3 weak-indicator grammar violations (`756-760`):** `strip_prefix("w/")` accepts lowercase `w/` (RFC 9110 specifies case-sensitive `%s"W/"`), and `rest.trim()` permits arbitrary whitespace between `W/` and `opaque-tag` (forbidden by RFC 9110 §8.8.3).
  4. **Unchecked `raw_http_date` emission (`854-856`):** `select_if_range` checks only `!lm.raw_http_date.trim().is_empty()`, returning arbitrary strings (including `\r\n` CTLs) verbatim in `IfRangeDirective::SendHeader`.

### `C1-037`
- **Severity:** `P1 High`
- **Category:** `Type Safety / Deserialization & Public-Field Invariant Bypasses`
- **Location:** `crates/vortex-domain/src/value_objects.rs:14-103,105-253,458-465,605-616,936-960`
- **Symbol:** `DownloadId`, `EventId`, `QueueId`, `CategoryId`, `WorkerId`, `Checksum`, `Timestamps`
- **Evidence & Defect Analysis:** Unlike `ByteRange` (`#[serde(try_from = "RawByteRange")]`), 7 domain value objects derive `Deserialize` directly and/or expose `pub` fields without invariant enforcement:
  1. **`QueueId` & `CategoryId` (`105-135`, `157-206`):** `serde_json::from_str::<QueueId>("\"\"")`, `"\"   \""`, 10,000-byte strings, and control chars (`\0`/`\n`) all deserialize cleanly. `serde_json::from_str::<CategoryId>("\"VIDEO\"")` produces unnormalized uppercase `"VIDEO"` breaking `Eq`/`Hash` with `CategoryId::new("VIDEO")` (`"video"`). `CategoryId::builtin(&'static str)` (`197-199`) is `pub` with zero validation or lowercasing. `QueueId::new` (`127`) and `CategoryId::new` (`185`) enforce `trimmed.len() > 64` (UTF-8 bytes, contradicting `"64 chars"` docs at `123`/`181`) while allowing internal whitespace and control characters (contradicting `"non-whitespace characters"` at `131`/`189`).
  2. **`WorkerId` (`221-247`):** `serde_json::from_str::<WorkerId>("0")` yields `WorkerId(0)`, bypassing `WorkerId::new(0) -> WorkerId(1)` normalization, formatting as `"W0"`, and colliding with `WorkerId(1)` in `as_bin_marker()` (`0u16.saturating_sub(1) % 32 == 0` -> marker `2`). `WorkerId(33)` also wraps modulo 32 back to marker `2`, visually colliding with `WorkerId(1)`.
  3. **`Checksum` (`458-465`, `605-616`):** `pub algorithm` + `pub hex_digest` + derived `Deserialize` allow uppercase or wrong-length digests. Because `matches_hex` (`613`) lowercases only `candidate` (`a.to_ascii_lowercase() ^ b`) and not `self.hex_digest`, any uppercase deserialized `Checksum` unconditionally returns `false` on every verification, while empty `hex_digest` matches `""`.
  4. **`DownloadId` & `EventId` (`14-103`):** `from_uuid`, `parse`, and `Deserialize` accept `Uuid::nil()` and non-v7 UUIDs. `EventId` omits `parse`, `FromStr`, and `as_uuid` (asymmetric with `DownloadId`).
  5. **`Timestamps` (`936-960`):** `pub` fields + derived `Deserialize` accept inverted timelines (`updated_at_ms < created_at_ms`, `completed_at_ms < started_at_ms`).

### `C1-038`
- **Severity:** `P1 High`
- **Category:** `Algorithmic & Concurrency / Clock Overflow, Monotonicity Wrap & Torn Reads`
- **Location:** `crates/vortex-domain/src/clock.rs:46-50,74-98`
- **Symbol:** `FakeClock::advance_ms`, `FakeClock::advance_ns`, `SystemClock::now_unix_ms`
- **Evidence & Defect Analysis:**
  1. **Silent wrapping overflow & monotonicity breach (`75-91`):** `AtomicU64::fetch_add` (`77`, `84`) and `AtomicI64::fetch_add` (`79`, `89`) perform wrapping two's-complement arithmetic. Concrete failing inputs: `FakeClock::new(i64::MAX - 10).advance_ms(20)` wraps `unix_ms` negative to `i64::MIN + 9` (`-9223372036854775799`); advancing `mono_ns` past `u64::MAX` wraps `mono_ns` backward toward `0`, violating `Clock::monotonic_ns` monotonicity (`14`). In `advance_ns` (`84-86`), `fetch_add` wraps `mono_ns` while line `86` computes `prev.saturating_add(delta_ns)`, desynchronizing `unix_ms` from `mono_ns`. In `advance_ms(u64::MAX)` (`76-78`), `nanos_to_add` saturates at `u64::MAX` (~584 yr) while `signed_ms` saturates at `i64::MAX` (~292M yr).
  2. **Non-atomic dual-clock skew (`77-79`, `84-90`, `107-113`):** `mono_ns` and `unix_ms` are updated via two independent atomics, allowing concurrent readers to observe torn monotonic/wall-clock pairs while paying full `Ordering::SeqCst` barriers on every read.
  3. **Pre-1970 wall-clock flattening (`46-50`):** `SystemClock::now_unix_ms` uses `duration_since(UNIX_EPOCH).map_or(0, ...)`, clamping pre-1970 clocks to `0` rather than representing signed negative epoch milliseconds supported by `i64` (unlike `FakeClock::set_unix_ms`).

### `C1-039`
- **Severity:** `P1 High`
- **Category:** `Correctness / Determinism Violation, Disconnected TraceIds & Misclassified Errors`
- **Location:** `crates/vortex-domain/src/events.rs:41-55`, `crates/vortex-domain/src/value_objects.rs:22-24,40,81-83,130,188,278-282,477,503,530,537,560,584,592,894`
- **Symbol:** `DomainEventEnvelope::new`, `DownloadId::new`, `EventId::new`, `ByteRange::new`, `value_objects.rs` error paths
- **Evidence & Defect Analysis:**
  1. **Non-deterministic `EventId` in `DomainEventEnvelope::new` (`events.rs:41-55`):** Callers inject deterministic `timestamp_ms: i64` from `Clock`, yet line `48` invokes `EventId::new()` -> `Uuid::now_v7()`, embedding the live OS wall clock inside `event_id`. Under `FakeClock` or NTP backward jumps, `event_id` timestamps diverge from `envelope.timestamp_ms` and break deterministic replay. `DownloadId::new()` (`value_objects.rs:22-24`) likewise bypasses `Clock`.
  2. **12 fabricated disconnected `TraceId::new()` sites (`value_objects.rs:40, 130, 188, 280, 477, 503, 530, 537, 560, 584, 592, 894`):** Twelve error paths across `DownloadId::parse`, `QueueId::new`, `CategoryId::new`, `ByteRange::new`, `Checksum::{new, from_raw_bytes, parse_prefixed, parse_user_input}`, and `ResumeValidators::mismatch_error` mint fresh unrelated `TraceId`s, severing `ADR-015` end-to-end distributed trace correlation on every value-object validation failure.
  3. **Misclassified `ByteRange::new` error code (`value_objects.rs:278-282`):** Always returns `ErrorCode::NetMalformedResponse` (`VTX-NET-005`, `Recoverability::Transient`), classifying local disk, segmentation, IPC, and SQLite deserialization range bugs as retryable transient network errors.

### `C1-040`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / God-File & SRP Violation`
- **Location:** `crates/vortex-domain/src/value_objects.rs:1-961`
- **Symbol:** `crates/vortex-domain/src/value_objects.rs`
- **Evidence & Defect Analysis:** `value_objects.rs` spans `961` Prod LOC (`1,204` Total LOC), exceeding the `> 650` Prod LOC God-File threshold by `48%`. It conflates 6 independent domain subdomains in a single file: identity newtypes (`14-253`, 240 LOC), half-open byte intervals (`255-387`, 133 LOC), cryptographic checksum & multi-format manifest parsers (`389-735`, 347 LOC), RFC 9110 conditional HTTP validators (`737-896`, 160 LOC), scheduling `Priority` (`898-933`, 36 LOC), and lifecycle `Timestamps` (`935-960`, 26 LOC).

### `C1-041`
- **Severity:** `P2 Medium`
- **Category:** `Correctness & Performance / Manifest Collisions, Escaping, Diagnostics & Allocation Churn`
- **Location:** `crates/vortex-domain/src/value_objects.rs:473-485,603-616,626-729`
- **Symbol:** `parse_checksum_manifest`, `manifest_basenames_match`, `Checksum::new`, `Checksum::matches_hex`
- **Evidence & Defect Analysis:**
  1. **Silent basename collision (`634-682`):** `parse_checksum_manifest` discards directory components via `extract_manifest_basename` and returns the first matching basename. Concrete failing input: a multi-platform manifest listing `linux/release.tar.gz` before `windows/release.tar.gz` silently returns the Linux digest even when `target_filename` specifies `"windows/release.tar.gz"`.
  2. **Incomplete GNU escaped-line handling (`652`):** Strips the leading `\` prefix marker on GNU coreutils escaped lines without unescaping `\\` or `\n` sequences in `raw_path`.
  3. **Per-line heap allocations on Windows (`720-729`):** `manifest_basenames_match` allocates 2 `String`s (`candidate.to_lowercase() == target.to_lowercase()`) on every line of a manifest (`2 * L` heap allocations for an `L`-line manifest).
  4. **Misleading error text & non-hardened comparison (`474-484`, `605-616`):** `Checksum::new` reports UTF-8 byte length as `"hex characters"` and emits contradictory `"Expected 64 hex characters for sha256, got 64"` for 64 non-hex ASCII bytes (`"z".repeat(64)`). `matches_hex` (`605-616`) uses plain `a.to_ascii_lowercase() ^ b` without compiler-barrier constant-time primitives and returns early on length mismatch (`608-610`).

### `C1-042`
- **Severity:** `P2 Medium`
- **Category:** `Correctness & Memory / Non-Finite f64 Serialization Hazard & Unboxed Enum Bloat`
- **Location:** `crates/vortex-domain/src/events.rs:24-36,58-176`
- **Symbol:** `DomainEvent`, `DomainEventEnvelope`, `DomainEvent::ProgressTick`, `DomainEvent::DownloadFailed`
- **Evidence & Defect Analysis:**
  1. **Non-finite `f64` breaks equality & SQLite round-trip (`24`, `58`, `105-118`):** `ProgressTick` holds unvalidated `speed_fast_bps: f64` and `speed_slow_bps: f64`. Any `NaN` or `±Infinity` breaks `PartialEq` reflexivity (`evt != evt`), precludes `Eq`, and causes `serde_json::to_string` to emit JSON `null` — which then fails `serde_json::from_str::<DomainEventEnvelope>` when reading back persisted event rows in `vortex-storage`.
  2. **Unboxed `ApiError` inflates all 18 `DomainEvent` variants (`172-175`):** `DownloadFailed { error: ApiError }` embeds `ApiError` (`~136` bytes on 64-bit targets) inline by value (unlike `VortexError { api: Box<ApiError> }`), inflating every `DomainEvent` instance — including zero-payload variants (`ProbeStarted`, `DownloadResumed`, `VerificationStarted`) and high-frequency `ProgressTick` — to `>= 144` bytes (`DomainEventEnvelope >= 200` bytes).

### `C1-043`
- **Severity:** `P2 Medium`
- **Category:** `Dead Code / Unused Variants, Unwired Methods, Production FakeClock & Dead Specta Derives`
- **Location:** `crates/vortex-domain/src/clock.rs:59-114`, `crates/vortex-domain/src/events.rs:12,14-21`, `crates/vortex-domain/src/value_objects.rs:222,256,264,320-353,417-454,740,791-793,799,812-817,832,937`, `crates/vortex-domain/src/lib.rs:31-33`
- **Symbol:** `FakeClock`, `FakeClock::advance_ns`, `PostProcessStage::{SecurityScan, MediaMux}`, `ByteRange::{contains_offset, overlaps, touches_or_overlaps, split_at}`, `EtagValidator::is_strong`, `LastModifiedValidator::is_strong_per_rfc9110`, `HashAlgorithm::{hex_len, parse_name, infer_from_hex_len}`, `layer_name`, unused `specta::Type` derives
- **Evidence & Defect Analysis:**
  - **Unused enum variants:** `PostProcessStage::MediaMux` (`events.rs:20`) has `0` references anywhere in the repository (neither production nor tests); `PostProcessStage::SecurityScan` (`events.rs:18`) has `0` production callers (`domain_exhaustive.rs:438` test only).
  - **Test-only clock compiled into production (`clock.rs:59-114`, 56 Prod LOC):** `FakeClock` has `0` production callers across `crates/` and `apps/` yet is compiled unconditionally without a `test-util` feature flag, carrying an undocumented hardcoded epoch magic literal `1_764_094_000_000` (`clock.rs:102`); `FakeClock::advance_ns` (`83-91`) has `0` external callers even in integration tests.
  - **Unused value-object methods (`0` external production callers):** `ByteRange::{contains_offset, overlaps, touches_or_overlaps, split_at}` (`320-353`), `EtagValidator::is_strong` (`791-793`), `LastModifiedValidator::is_strong_per_rfc9110` (`812-817`, internal only), `HashAlgorithm::{hex_len, parse_name, infer_from_hex_len}` (`417-454`, internal only), and `vortex_domain::layer_name` (`lib.rs:31-33`, smoke-test only in `bootstrap.rs:371`).
  - **Dead `specta::Type` derives (`0` hits in `apps/desktop/ui/src/bindings/generated.ts`):** `PostProcessStage`, `WorkerId`, `RawByteRange`, `ByteRange`, `EtagValidator`, `LastModifiedValidator`, `ResumeValidators`, and `Timestamps` all carry `#[cfg_attr(feature = "specta", derive(specta::Type))]` without being exported to TypeScript (and `ByteRange`, `ResumeValidators`, `LastModifiedValidator`, and `Timestamps` expose raw `u64`/`i64` fields with no JS `MAX_SAFE_INTEGER` annotation).

### `C1-044`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Stale Docs, Duplicate Module Surface, Lint Suppressions & Outdated/Pre-Release Dependencies`
- **Location:** `crates/vortex-domain/Cargo.toml:19,21-22,25`, `crates/vortex-domain/src/lib.rs:1-81`, `crates/vortex-domain/src/value_objects.rs:243,307,514`
- **Symbol:** `crates/vortex-domain/Cargo.toml`, `crates/vortex-domain/src/lib.rs`, `WorkerId::as_bin_marker`, `ByteRange::len`, `Checksum::from_raw_bytes`
- **Evidence & Defect Analysis:**
  1. **Stale module docs & duplicated public API surface (`lib.rs:1-81`):** Crate docs (`3-9`) document only `P1-T01 → P1-T05` and omit 5 declared modules (`clipboard`, `concurrency`, `queue`, `security`, `url_canonicalizer`), while exposing all 12 internal modules as `pub mod` (`13-24`) alongside full crate-root re-exports (`35-81`).
  2. **Production lint suppressions & swallowed write (`value_objects.rs`):** Two production `#[allow(...)]` attributes (`243`: `clippy::cast_possible_truncation`, `307`: `clippy::len_without_is_empty`) and one swallowed `let _ = write!(...)` (`514`).
  3. **Pre-release & stale dependency constraints (`crates/vortex-domain/Cargo.toml:19,21-22,25`):** Inherits exact-pinned pre-release `specta = "=2.0.0-rc.28"` and stale workspace minimum bounds `uuid = "1.16"` (locked `1.29.3`, permitting buggy pre-`1.29.1` v7 monotonicity versions), `smallvec = "1.15"` (locked `1.16.6`), and `proptest = "1.6"` (locked `1.12.0`).

---

## Sub-Batch 1E (`vortex-domain`: `download.rs`, `range_set.rs`, `segmentation.rs`)

### `C1-045`
- **Severity:** `P1 High`
- **Category:** `Correctness / Out-of-Order Cursor Jump, Lease-Cursor Invariant Breach & Reclaim/Rollback Failure`
- **Location:** `crates/vortex-domain/src/range_set.rs:335-354,389-393`, `crates/vortex-domain/src/segmentation.rs:313-336,430-464`
- **Symbol:** `SegmentMap::record_written`, `SegmentMap::abort_and_reclaim_worker`, `SegmentationPolicy::{acquire_next_lease_with_span, advance_active_lease, rollback_prefetched_lease}`
- **Evidence & Defect Analysis:**
  1. **Unchecked monotonic cursor advance in `SegmentMap::record_written` (`range_set.rs:347-352`):** Line `348` checks only `chunk.end() > seg.cursor` without verifying `chunk.start() <= seg.cursor`, contiguity in `self.completed`, or `chunk.start() >= seg.assigned_range.start()`.
     - **Concrete failing input (prefetched / out-of-order chunk):** Worker `W1` holds `assigned_range = [0, 10_485_760)`, `cursor = 0`, `active_lease_end = 4_194_304`. After `advance_active_lease` (`segmentation.rs:430-449`) prefetches `[4_194_304, 8_388_608)` while earlier async writes are still queued, recording `[4_194_304, 5_242_880)` jumps `seg.cursor` from `0` straight to `5_242_880` across the unwritten `[0, 4_194_304)` hole. Subsequently `unassigned_gaps()` (`range_set.rs:363-366`) reserves only `[seg.cursor, assigned_range.end)`, exposing `[0, 4_194_304)` to a second worker `W2` while `W1.assigned_range` remains `[0, 10_485_760)` — producing overlapping active worker assignments.
     - **Premature worker retirement:** If `record_written(W1, chunk)` receives any chunk with `chunk.end() >= seg.assigned_range.end()` (including an out-of-order tail chunk `[8_388_608, 10_485_760)` or a chunk entirely outside `assigned_range` such as `[20_971_520, 21_000_000)`), line `350` sets `seg.cursor = seg.assigned_range.end()` and line `352` deletes `W1` from `self.active`, abandoning unwritten bytes inside `W1`'s range.
     - **`cursor > active_lease_end` invariant breach & duplicate re-leasing:** Because `record_written` never updates `seg.active_lease_end`, any written chunk with `chunk.end() > seg.active_lease_end` leaves `seg.cursor > seg.active_lease_end` (violating `range_set.rs:273`). On the next `acquire_next_lease_with_span` (`segmentation.rs:315-331`), `existing.cursor < existing.active_lease_end` evaluates `false` while `existing.active_lease_end < existing.assigned_range.end()` evaluates `true`, causing lines `323-329` to lease `next_start = existing.active_lease_end < existing.cursor` (re-issuing already-written bytes).
  2. **Silent rollback failure & inaccurate worker reclamation (`segmentation.rs:453-464`, `range_set.rs:389-393`):**
     - `rollback_prefetched_lease` (`458-463`) requires exact `existing.active_lease_end == prefetched.end()` and `existing.cursor <= prefetched.start()`, silently returning `()` if a second `advance_active_lease` moved `active_lease_end` further or an out-of-order write pushed `cursor > prefetched.start()`, leaving cancelled bytes trapped inside `[cursor, active_lease_end)` unreachable by work stealing.
     - `abort_and_reclaim_worker` (`range_set.rs:389-393`) removes only the first matching `worker_id` (`position()`), shifts remaining `48`-byte entries in `O(A)`, and returns raw `ByteRange::new(removed.cursor, removed.assigned_range.end())` without subtracting completed sub-ranges or reporting unwritten holes preceding `removed.cursor`, contradicting its doc guarantee (`387`: `"Guarantees zero byte loss and zero overlap"`).
  3. **Disconnected `TraceId` & misclassified bounds error (`range_set.rs:339-343`):** `record_written` mints a fresh `vortex_error::TraceId::new()` (severing `ADR-015` trace correlation) and reports local bounds overflow as `ErrorCode::NetMalformedResponse` (`Recoverability::Transient`).

### `C1-046`
- **Severity:** `P1 High`
- **Category:** `FSM Correctness / Terminal State Breach, NeedsAttention Deadlock & Broken Transition Invariants`
- **Location:** `crates/vortex-domain/src/download.rs:157-189,555-1136`
- **Symbol:** `Download::apply`, `DownloadCommand`, `DownloadState`
- **Evidence & Defect Analysis:**
  1. **Terminal `Completed` state overwritten by `DownloadCommand::Fail` (`181`, `1117-1132`):** `Completed` is documented as `"Terminal completed state"` (`181`), yet `DownloadCommand::Fail` contains zero state guard. Applying `Fail` on a `Completed` download transitions it to `Failed` while leaving `self.times.completed_at_ms == Some(...)` permanently inconsistent.
  2. **Permanent `NeedsAttention` deadlock for non-URL causes (`164`, `564-582`, `832-873`):** `NeedsAttention` explicitly covers `VTX-DISK-001` (`DiskInsufficientSpace`, `164`), yet `StartProbe` (`565-568`), `Resume` (`859-871`), and `Pause` (`833-838`) all reject `NeedsAttention` with `BugInternalIsolated`. Once disk space is freed, no non-refresh FSM command can transition `NeedsAttention` back to `Probing` or `Paused`.
  3. **`BackoffElapsed` `supports_range` desync, unchecked deadline & missing events (`696-716`, `905-921`):** `BackoffElapsed` sets `DownloadState::Downloading { supports_range }` (`918`) without updating `self.supports_range` (unlike `PromoteFromQueue` at `707`), so the next `RecordProgress` (`814`: `supports_range: self.supports_range`) silently reverts `Downloading.supports_range` to its stale pre-backoff value. `BackoffElapsed` also never checks `now_ms >= next_retry_at_ms`, and both `BackoffElapsed` and `PromoteFromQueue` emit `0` domain events on state change.
  4. **Retry counter & timestamp anomalies (`875-903`, `555-1136`):** `ScheduleRetry` accepts `attempt == 0` (violating `"1-based retry attempt count"` at `157`/`298`), non-monotonic decreasing attempts (`attempt = 1` after `attempt = 5`), and unbounded `retry_after_ms: u64`: for `retry_after_ms > i64::MAX as u64`, line `884` saturates `signed_delay` to `i64::MAX` and `next_retry_at_ms` saturates to `i64::MAX`, while the emitted `DomainEvent::RetryScheduled` (`897`) preserves the un-clamped `retry_after_ms`. No command enforces `now_ms >= self.times.updated_at_ms` or `now_ms >= self.times.created_at_ms`, allowing inverted lifecycle timestamps.
  5. **State/event semantic corruption across probe & worker transitions (`601-694`, `718-791`, `923-954`):**
     - `CompleteProbe` (`687`), `PromoteFromQueue` (`709`), and `BackoffElapsed` (`914`) hardcode `active_workers: 1` while `self.segments.active` is empty (`0` workers).
     - `CompleteProbe` (`645-656`) retains stale `self.resource.final_url` when `final_url == None`, accepts arbitrary unvalidated `resolved_file_name`, and can overwrite `self.total_size` below already-completed byte offsets when `validators.content_length == None`.
     - `CompleteProbe` (`615`, `636`) and `MarkNeedsAttention` (`941`) emit `DomainEvent::LinkExpired` for unrelated errors (`ResRangeUnsupported`, `ResResourceChanged`, `DiskInsufficientSpace`).
     - `StartWorkerSegment` (`718-747`) performs zero bounds or overlap checks and silently drops an existing worker's assignment if `worker_id` collides (`730`).
     - `RecordSplit` (`749-791`) silently succeeds when `from_worker` is absent from `segments.active` (emitting a phantom `DomainEvent::SegmentSplit`), skips victim trimming if `stolen_range.start() <= victim.assigned_range.start()` (creating overlapping active ranges), and can trim `victim.assigned_range.end()` and `victim.active_lease_end` below `victim.cursor`.
  6. **Finalization & verification anomalies (`982-1115`, `564-579`):** `BeginPostProcessing` (`993-1004`) rejects incomplete known-size downloads with misleading `ErrorCode::IntgHashMismatch` (`VTX-INTG-001`) while permitting unknown-size (`total_size == None`) downloads with `0` bytes to enter `PostProcessing`. `AdvanceAfterPostProcessing` (`1016-1049`) and `CompleteVerification` (`1051-1115`) accept arbitrary `final_size_bytes` unchecked against `self.total_size` or `downloaded_bytes()`. Manual retry (`StartProbe` from `Failed`) after a checksum failure retains the corrupt `[0, total_size)` bytes in `segments.completed`.

### `C1-047`
- **Severity:** `P0 Critical`
- **Category:** `Integrity & Security / Link Refresh Prefix-Window Splice Bypass, Truncated False-Complete Corruption & Cross-Origin Header Leakage`
- **Location:** `crates/vortex-domain/src/download.rs:60-64,474-548,956-980` (cross-checked: `crates/vortex-application/src/link_refresh.rs:272-275,327`)
- **Symbol:** `link_refresh_prefix_window`, `Download::apply_link_refresh`, `DownloadCommand::RefreshLink`
- **Evidence & Defect Analysis:**
  1. **1-byte / 4-byte prefix-window splice bypass (`download.rs:60-64`):** `link_refresh_prefix_window` unconditionally selects the lowest-offset coalesced interval (`completed.iter().next()`) rather than maximizing contiguous verified byte coverage up to `64 KiB`.
     - **Concrete failing input:** `completed = {[0, 4), [1_048_576, 10_485_760)}` (`9 MiB` written on disk after Worker 1 stalled early and Worker 2 downloaded a later segment). `link_refresh_prefix_window` returns `Some([0, 4))` — verifying only `4` bytes (or `1` byte for `[0, 1)`). Any unrelated same-size archive/document sharing standard magic bytes (ZIP `PK\x03\x04`, PDF `%PDF`, PNG `\x89PNG`, ELF `\x7FELF`) passes byte-prefix verification with `100%` probability and silently splices mismatched remote bytes onto the partial `.vortex` file.
  2. **Truncated false-complete file corruption when `self.total_size == None` (`download.rs:487-507, 528-533`):** When a chunked download (`self.total_size == None`) has already written `10_485_760` bytes (`[0, 10 MiB)`) and `apply_link_refresh` receives `update.total_size = Some(5_242_880)` (`5 MiB < 10 MiB`), line `495` (`if let Some(expected_total) = self.total_size`) is skipped entirely and lines `528-533` assign `self.total_size = Some(5_242_880)` and `self.segments.total_size = Some(5_242_880)`. `self.segments.is_complete()` immediately evaluates `true` (`[0, 5 MiB)` is covered inside `[0, 10 MiB)`), allowing finalization of a mismatched/oversized partial file as `Completed`. Conversely, when `downloaded_bytes() == 0` and `self.total_size == Some(old)`, line `528` (`if self.total_size.is_none()`) fails to update `total_size` and `segments.total_size` to `update.total_size`.
  3. **Cross-origin metadata & header leakage (`download.rs:511-525`):** When refreshing a download to a different mirror origin with `update.referrer = None`, `update.top_level_site = None`, `update.user_agent = None`, or `update.headers = None` (which `vortex-application/src/link_refresh.rs:272-275` emits whenever the refreshed input has empty fields), lines `511-525` leave the **previous origin's** `Referer`, `top_level_site`, `User-Agent`, and custom `headers` intact on `self.resource`, leaking prior-origin request metadata to the new host. `self.resource.max_chunk_lease_bytes` (`91`) is also never updated or cleared across host changes.
  4. **Unchecked `DownloadCommand::RefreshLink` parallel API (`download.rs:956-980`):** Unlike `apply_link_refresh`, `DownloadCommand::RefreshLink` skips `supports_range` and `total_size` checks and leaves stale `self.resource.validators` from the expired mirror intact; on any partial download (`downloaded_bytes() > 0`), the subsequent `CompleteProbe` (`622-642`) immediately rejects a valid new mirror's distinct `ETag`/`Last-Modified` with `ErrorCode::ResResourceChanged`.

### `C1-048`
- **Severity:** `P1 High`
- **Category:** `Type Safety / Public Unvalidated Fields, Deserialization Invariant Bypasses & Path-Join Escape`
- **Location:** `crates/vortex-domain/src/download.rs:68-92,120-197,349-377,427-442,793-830`, `crates/vortex-domain/src/range_set.rs:265-277,310-318`
- **Symbol:** `Download`, `Resource`, `DownloadState`, `Download::{final_path, temp_path, meta_sidecar_path}`, `ActiveSegment`, `SegmentMap`
- **Evidence & Defect Analysis:**
  1. **Path traversal / absolute-path escape via `Download.file_name` (`download.rs:358, 427-442`):** `file_name` is an unvalidated `pub String` with derived `Deserialize`, and `final_path()`, `temp_path()`, and `meta_sidecar_path()` call `self.save_dir.join(...)`. Under `std::path::Path::join`, any absolute or traversal `file_name` (e.g., `"C:\\Windows\\System32\\evil.dll"` or `"../../.ssh/authorized_keys"`) replaces or escapes `self.save_dir`.
  2. **Duplicated divergent aggregate state (`download.rs:146,153,360,364,372`, `range_set.rs:317`):** `Download.total_size` vs `Download.segments.total_size`, `Download.supports_range` vs `DownloadState::Downloading.supports_range`, and `DownloadState::Paused.downloaded_bytes` vs `segments.completed.total_bytes()` are stored redundantly in `pub` deserializable fields with zero cross-field invariant enforcement.
  3. **Unvalidated `ActiveSegment` & `SegmentMap` invariants (`range_set.rs:265-277, 304-318, 363-366`):** All fields of `ActiveSegment` and `SegmentMap` are `pub` and derive `Deserialize` without bounds validation. Deserialized or mutated instances accept `cursor < assigned_range.start()`, `cursor > assigned_range.end()`, `active_lease_end < cursor`, `active_lease_end > assigned_range.end()`, duplicate `WorkerId` entries, intervals exceeding `total_size`, and non-finite/negative `speed_bps`. When `cursor < assigned_range.start()`, `SegmentMap::unassigned_gaps()` (`364-365`) inserts `[cursor, assigned_range.end)` into `reserved`, silently hiding real unassigned gaps preceding `assigned_range.start()`.
  4. **Non-finite `f64` serialization & equality hazards (`download.rs:140-142, 793-830`, `range_set.rs:276`):** `DownloadState::Downloading::{speed_fast_bps, speed_slow_bps}`, `DownloadCommand::RecordProgress`, and `ActiveSegment::speed_bps` accept `f64::NAN`, `±f64::INFINITY`, and negative values without validation — breaking `PartialEq` reflexivity (`dl != dl`) and causing `serde_json::to_string` to emit JSON `null` that fails subsequent `serde_json::from_str::<Download>` deserialization from SQLite.

### `C1-049`
- **Severity:** `P1 High`
- **Category:** `Algorithmic & Mathematical / Inverted Stalled-Worker Split Predicate, 50/50 Split Slowdown, align_up Wrap-Down & Phase-Stagger Collapse`
- **Location:** `crates/vortex-domain/src/segmentation.rs:44-47,71-97,124-168,177-213,249-276` (cross-checked: `crates/vortex-engine/src/worker/range_loop.rs:128`, `crates/vortex-engine/src/worker/session.rs:384`)
- **Symbol:** `worth_splitting`, `compute_equal_work_split_point`, `align_up_64kib`, `worker_phase_stagger`, `compute_chunk_lease_bytes_for_protocol`, `clamp_lease_span_to_ceiling`
- **Evidence & Defect Analysis:**
  1. **Inverted inequality for stalled workers in `worth_splitting` (`205-208`):** When `slow_speed_bps <= 1.0` (or non-finite), line `207` returns `(rem_bytes as f64 / v_new) > MIN_SPLIT_TIME_SAVING_SECS` (`0.5 s`), comparing the helper's transfer time against `0.5 s` rather than net time saved and ignoring `t_overhead` (`rtt_secs`).
     - **Concrete failing input:** `worth_splitting(10 * 1024 * 1024, 0.0, 50_000_000.0, 0.01, true)` computes `10_485_760.0 / 50_000_000.0 = 0.2097 s <= 0.5 s` and returns **`false`**, refusing to rescue a completely stalled (`0 B/s`) worker holding `10 MiB` of unleased tail! On a `100 MB/s` link, any stalled worker holding `2 MiB .. 49.9 MB` is denied rescue by fast peers, whereas changing `slow_speed_bps` from `0.0` to `1.01 B/s` jumps to lines `210-212` (`t_alone = 10.38M s`) and returns `true` (discontinuous inversion at `1.0 B/s`).
  2. **Speed-model mismatch between `worth_splitting` (`210-212`) and `compute_equal_work_split_point` (`249-276`):** `worth_splitting` assumes speed-proportional partitioning (`t_together = t_overhead + B_rem / (v_slow + v_new)`), whereas `compute_equal_work_split_point` unconditionally splits 50/50 by remaining bytes (`(cursor + end) / 2`) without consulting `v_slow` or `v_new`.
     - **Concrete failing input:** `rem_bytes = 120 MiB`, `v_slow = 40 MiB/s`, `v_new = 10 MiB/s`, `rtt = 0.01 s`, `warm = true`: `t_alone = 3.0 s`; `worth_splitting` predicts `t_together = 0.01 + 120 / 50 = 2.41 s` (`+0.59 s > 0.5 s` -> `true`), yet the actual 50/50 split assigns `60 MiB` to the `10 MiB/s` thief, which completes in `6.01 s` — a **`-3.01 s` (`2×`) wall-clock regression**.
     - Additionally, in `compute_equal_work_split_point` (`256-275`), whenever `equal_work_mid > unleased.start()` is unaligned and `align_down_64kib(target_mid) < unleased.start()`, both the `if` (`258`) and `else if` (`263`, requiring `target_mid == unleased.start()`) fail, falling through to `fallback_mid` (midway through `unleased`) and skewing the split ratio up to `3:1`.
  3. **`align_up_64kib` rounds DOWN near `u64::MAX` (`44-47`):** For all `bytes` in `(u64::MAX - 65_534)..=u64::MAX`, `bytes.saturating_add(65_535) & !65_535` evaluates to `u64::MAX - 65_535` (`18_446_744_073_709_486_080 < bytes`), rounding down by up to `65,535` bytes and contradicting its doc contract (`42`: `"saturating at u64::MAX"`). In `clamp_lease_span_to_ceiling` (`71-89`), unaligned `computed_lease < cap` is returned unaligned, and `max_chunk_lease_bytes == None` bypasses the `64 KiB` floor (`clamp_lease_span_to_ceiling(1_000, None) == 1_000`).
  4. **Phase-stagger collapse in `worker_phase_stagger` (`94-97`) & `compute_chunk_lease_bytes_for_protocol` (`124-168`):**
     - `worker_phase_stagger` uses `(worker_id.get().saturating_sub(1)) % 8`, aliasing workers `(1, 9, 17, 25)`..`(8, 16, 24, 32)` into lockstep lease renewals under 9–32 worker scaling, and colliding `WorkerId(0)` onto `WorkerId(1)`.
     - `compute_chunk_lease_bytes_for_protocol` computes `fair_share = sz / 8` and caps `max_lease` (`143-146`) before applying `worker_phase_stagger` (`153-164`). With the production initial speed `1_048_576.0 B/s` (`range_loop.rs:128`, `session.rs:384`), even the minimum stagger (`0.72`) produces `8.64 MiB` (HTTP/1.1) and `18.0 MiB` (HTTP/2), clamping **all 8 workers identically** to `fair_share` on every `16..64 MiB` HTTP/1.1 file and every `16..144 MiB` HTTP/2 file — and clamping all workers identically to `64 MiB` whenever `worker_speed_bps >= 7.41 MiB/s` (HTTP/1.1) or `>= 3.56 MiB/s` (HTTP/2). Cold-start `worker_speed_bps <= 0.0` (`149-151`) returns `effective_min` before applying stagger, also putting all cold workers in lockstep.

### `C1-050`
- **Severity:** `P2 Medium`
- **Category:** `Mathematical & Signal Processing / SlidingWindowSpeed Idle-Gap Poison & DualHorizonEwma Precision/Overflow Defects`
- **Location:** `crates/vortex-domain/src/segmentation.rs:473-605`
- **Symbol:** `SlidingWindowSpeed::{observe, bytes_per_sec}`, `DualHorizonEwma::{observe, eta_secs}`
- **Evidence & Defect Analysis:**
  1. **`SlidingWindowSpeed` (`473-528`) evicts by sample count (`50`) rather than `2.5 s` elapsed time:**
     - **Idle-gap / stall poison:** A single long-gap tick (e.g., OS sleep or network stall `observe(0, 30.0)`) remains inside the 50-bucket ring for the next `49` healthy `50 ms` ticks (`2.45 s` after recovery). Concrete failing input: `50` ticks of `1_000_000 B / 0.05 s` (`20 MB/s`) -> `observe(0, 30.0)` -> `49` resumed ticks of `1_000_000 B / 0.05 s` -> `bytes_per_sec()` returns `49_000_000 / 32.45 = 1_510_015 B/s` (`-92.4%` error for `2.45 s` post-recovery), directly triggering `AdaptiveConcurrencyController`'s `-18%` `SteadyCruise` early-exit.
     - **No wall-clock decay when stalled without zero-byte ticks:** If `observe` is called at irregular cadence (`250 ms` -> `12.5 s` window; `1 ms` -> `50 ms` window; silent stall -> `∞`), the `2.5 s` stall-decay guarantee (`471`) fails completely.
     - **Overflow & read cost (`512-520`):** `total_secs += dt` overflows to `+Infinity` on huge finite `dt_secs` (returning `0.0`), `total_bytes.saturating_add(b)` silently saturates at `u64::MAX`, and `bytes_per_sec()` scans all `50` buckets (`O(SLIDING_SPEED_BUCKETS)`) per call.
  2. **`DualHorizonEwma` (`540-605`) initialization bias, cancellation & ETA `u64::MAX` boundary overflow:**
     - **Tick-1 bias (`563-568`):** An initial `observe(0, 0.05)` sets `initialized = true` with `slow_bps = 0.0`, pinning `slow_bps` near zero (`alpha_slow = 0.00623` per `50 ms` tick); conversely, an initial TCP receive-buffer burst permanently seeds `slow_bps` (`tau = 8.0 s`) with an unsmoothed spike.
     - **Dropped bytes on tiny `dt` (`559-561`):** When `dt_secs <= 1e-6`, `observe` returns early and permanently discards `delta_bytes` from throughput accounting.
     - **Catastrophic cancellation (`569-570`):** Evaluating `1.0 - (-dt_secs / tau).exp()` directly loses `~19` bits of mantissa precision for small `dt_secs` (`dt_secs = 1e-5` -> `-dt / 8.0 = -1.25e-6`).
     - **`eta_secs` `u64::MAX as f64` overflow (`598-600`):** In IEEE-754 `f64`, `u64::MAX as f64` rounds up to `2^64 = 18_446_744_073_709_551_616.0 > u64::MAX`. Concrete failing input: `remaining_bytes = Some(u64::MAX)`, `slow_bps = 1.0` -> `secs = 2^64`, `secs <= (u64::MAX as f64)` evaluates `true`, and `secs as u64` saturates to `Some(u64::MAX)` rather than returning `None` (and `remaining_bytes = Some(u64::MAX - 500)` rounds up to `2^64`, misreporting ETA by `+500 s`).

### `C1-051`
- **Severity:** `P2 Medium`
- **Category:** `Algorithmic & Visual Projection / RangeSet O(M^2) Insert, O(K) Hot-Path Scans & render_512_bins State/Aliasing Bugs`
- **Location:** `crates/vortex-domain/src/range_set.rs:44-82,129-251,358-369` (cross-checked: `crates/vortex-engine/src/worker/session.rs:619,646`)
- **Symbol:** `RangeSet::{insert, covered_within, remaining_bytes, render_512_bins, serialize}`, `SegmentMap::unassigned_gaps`
- **Evidence & Defect Analysis:**
  1. **`O(M^2)` duplicate scan in `RangeSet::insert` (`63-71`):** Line `64` runs linear `if !to_remove.contains(&s)` inside `for (&s, &e) in self.intervals.range(merged_start..=merged_end)`. Coalescing `M` fragmented intervals spills `to_remove: SmallVec<[u64; 8]>` to the heap at `M > 8` and executes `O(M^2)` key comparisons (`O(M^2 + M log K)` total) despite `BTreeMap` keys being strictly unique (only `prev_start` can repeat).
  2. **`render_512_bins` (`183-243`) semantic, aliasing & complexity bugs:**
     - **Unknown-size paused/failed false `100%` bar (`189-191`):** When `total_size == None`, any paused or failed chunked download with `>= 1` written byte and `active.is_empty()` fills all `512` bins with `BIN_COMPLETED`.
     - **0-byte completed file false `0%` bar (`189-198`):** When `total_size == Some(0)` (`is_complete(0) == true`), `render_512_bins` returns all `512` bins as `BIN_REMAINING`.
     - **Sub-512-byte active-lease aliasing (`219-240`):** For `total = 2` bytes with `seg.cursor = 0` and `seg.active_lease_end = 2` (100% leased), `end_bin = ((2 - 1) * 512) / 2 = 256`, highlighting only `bins[0..=256]` while leaving `bins[257..512]` (representing byte `1`) as `BIN_REMAINING`; for `seg.active_lease_end = 1` (50% leased), `end_bin = 0`, highlighting `1/512` (`0.2%`) of the bar.
     - **All-or-nothing quantization & frontier clobber (`211-215, 235-237`):** On large files (`total = 512 MiB`, `1 MiB/bin`), a bin with `99.99%` of bytes written renders `BIN_REMAINING` via strict `contains_range`; at `bin_idx == head_bin`, line `235` unconditionally overwrites `BIN_COMPLETED` with the worker marker.
     - **Hot-path complexity (`204-216`):** Executes `512` independent `BTreeMap::range` binary searches (`O(512 log K)`) per `20 Hz` snapshot (`session.rs:646`, then `.to_vec()` allocates a 512-byte heap `Vec`).
  3. **`O(K)` hot-path scans, `BTreeMap` deep cloning & transient serialization `Vec` (`129-148, 246-251, 358-369`):**
     - `covered_within` (`129-142`) and `remaining_bytes` (`146-148`, called at `20 Hz` in `session.rs:619`) linearly traverse all `O(K)` intervals even when all intervals lie within `[0, total_size)` and `O(1)` `self.total_bytes` applies.
     - `SegmentMap::unassigned_gaps` (`358-369`, invoked on every gap-claim/work-stealing lock hold in `segmentation.rs:339`) has no interval-subtraction or streaming sweep, deep-cloning the entire `self.completed` `BTreeMap` and inserting all active segments (`O(K + A log(K+A))` heap allocations).
     - `RangeSet::serialize` (`246-251`) materializes a transient heap `Vec<ByteRange>` (`O(K)` allocation) on every serialization call.

### `C1-052`
- **Severity:** `P2 Medium`
- **Category:** `Architecture & Memory Layout / God-File download.rs (1,153 LOC), Warn-Size segmentation.rs (612 LOC) & ~2.1 KiB Unboxed Download Bloat`
- **Location:** `crates/vortex-domain/src/download.rs:1-1153,195,350-377,382,554-1136`, `crates/vortex-domain/src/range_set.rs:266-277,311-318`, `crates/vortex-domain/src/segmentation.rs:1-612,301-421`
- **Symbol:** `crates/vortex-domain/src/download.rs`, `Download`, `Download::apply`, `Download::new_pending`, `DownloadState::Failed`, `SegmentMap`, `crates/vortex-domain/src/segmentation.rs`, `SegmentationPolicy::acquire_next_lease_with_span`
- **Evidence & Defect Analysis:**
  1. **God-File & monster functions:** `download.rs` spans **`1,153` Prod LOC** (`1,531` Total LOC — `77.4%` above the `650` Prod LOC God-File threshold). `Download::apply` (`555-1136`) spans **`582` Prod LOC** (`7.3×` the `80` LOC function limit, suppressed via `#[allow(clippy::too_many_lines)]` at `554`); `Download::new_pending` (`382-423`) takes `11` positional arguments (`#[allow(clippy::too_many_arguments)]`). `segmentation.rs` spans **`612` Prod LOC** (`913` Total LOC — `WARN-SIZE`), conflating alignment helpers, protocol lease sizing, work-stealing `SegmentationPolicy`, and dual speed estimators; `SegmentationPolicy::acquire_next_lease_with_span` (`301-421`) spans **`121` Prod LOC** (`1.5×` the `80` LOC limit).
  2. **Severe unboxed inline memory bloat (`~2.1 KiB` per `Download`):**
     - `ActiveSegment` occupies `48` bytes on 64-bit targets (`ByteRange` 16B + `cursor` 8B + `active_lease_end` 8B + `speed_bps` 8B + `WorkerId` 2B + 6B pad). `SegmentMap::active: SmallVec<[ActiveSegment; 32]>` (`range_set.rs:315`) embeds **`1,544` bytes** (`32 × 48 B` inline array + tag) directly by value inside `SegmentMap` (`~1,592` bytes) and `Download` (`~2.1 KiB`). Every non-downloading `Download` (`Pending`, `Queued`, `Paused`, `Completed`, `Failed`) carries `1.5 KiB` of empty inline buffer, copied across 15+ `download.clone()` call sites in `supervisor.rs`, `worker/mod.rs`, `worker/checkpoint.rs`, and `repos.rs`.
     - `DownloadState::Failed { error: ApiError }` (`download.rs:195`) embeds `ApiError` (`~136` bytes) by value, inflating all 11 `DownloadState` variants (including zero-payload `Pending`) to `>= 152` bytes.

### `C1-053`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code, Unwired FSM Commands, Module-Wide Lint Suppressions & Stale Test Comment (Sub-Batch 1E)`
- **Location:** `crates/vortex-domain/src/download.rs:23,255-291,306-309,318-323,382,554`, `crates/vortex-domain/src/range_set.rs:16-22,92-94,111-116,129-175,282-306`, `crates/vortex-domain/src/segmentation.rs:4,13-40,44-53,94-117,165,177-213,281-297,599,624`
- **Symbol:** `LINK_REFRESH_PREFIX_BYTES`, `DownloadCommand::{PromoteFromQueue, StartWorkerSegment, RecordSplit, RecordProgress, BackoffElapsed, RefreshLink}`, `VISUAL_BIN_COUNT`, `BIN_REMAINING`, `BIN_COMPLETED`, `RangeSet::{interval_count, contains_range, covered_within, gaps}`, `ActiveSegment::{new, remaining_bytes, unleased_tail}`, `segmentation.rs` constants/helpers
- **Evidence & Defect Analysis:**
  - **Dead / test-only public symbols (`0` external production callers via `git grep` across `crates/` and `apps/`, excluding inline `#[cfg(test)]`):**
    - `download.rs`: `6` of `16` `DownloadCommand` variants (`PromoteFromQueue`, `StartWorkerSegment`, `RecordSplit`, `RecordProgress`, `BackoffElapsed`, `RefreshLink` — test-only) and `LINK_REFRESH_PREFIX_BYTES` (`0` external refs).
    - `range_set.rs`: `VISUAL_BIN_COUNT`, `BIN_REMAINING`, `BIN_COMPLETED`, `RangeSet::{interval_count, contains_range, covered_within, gaps}`, and `ActiveSegment::{new, remaining_bytes, unleased_tail}` (`ActiveSegment::remaining_bytes` has `0` callers repo-wide, even in tests).
    - `segmentation.rs`: `10` public constants (`MIN_CHUNK_LEASE_BYTES`, `HTTP2_MIN_CHUNK_LEASE_BYTES`, `MAX_CHUNK_LEASE_BYTES`, `TARGET_CHUNK_DURATION_SECS`, `HTTP2_TARGET_CHUNK_DURATION_SECS`, `SLIDING_SPEED_BUCKETS`, `MIN_SPLIT_REMAINING_BYTES`, `MIN_SPLIT_TIME_SAVING_SECS`, `EWMA_TAU_FAST_SECS`, `EWMA_TAU_SLOW_SECS`), `5` public functions (`align_up_64kib`, `align_down_64kib`, `worker_phase_stagger`, `compute_chunk_lease_bytes`, `worth_splitting`), and `SegmentationPolicy::acquire_next_lease`.
  - **Lint suppressions & stale comment:** `segmentation.rs` carries module-wide `#![allow(clippy::cast_precision_loss)]` (`4`) plus `3` inline truncation/sign-loss `#[allow]`s (`114, 165, 599`); `download.rs` carries `2` production `#[allow]`s (`382, 554`). `segmentation.rs:624` retains stale test comment `"// 2.1 MiB/s * 3s = 6.3 MiB"` referencing an obsolete `3 s` target while `TARGET_CHUNK_DURATION_SECS` is `12.0`.

---

## Sub-Batch 1F (`vortex-domain`: `concurrency.rs`, `queue.rs`, `tests/domain_exhaustive.rs`)

### `C1-054`
- **Severity:** `P1 High`
- **Category:** `Control Theory / Permanent min_rtt Staleness, 5 ms Gradient Cliff Discontinuity & RttEwma Spike Poisoning`
- **Location:** `crates/vortex-domain/src/concurrency.rs:46-90,183-184,198-215,310,344-365,474` (cross-checked: `crates/vortex-engine/src/worker/scaling.rs:63-67,384,548-551`)
- **Symbol:** `RttEwma`, `ConcurrencyObservation::min_rtt_us`, `compute_delay_gradient`, `AdaptiveConcurrencyController::evaluate`
- **Evidence & Defect Analysis:**
  1. **Zero windowed `min_rtt` expiry causes permanent 1-worker lock-in when route RTT rises:** Although `ConcurrencyObservation::min_rtt_us` (`183`) documents `"Windowed minimum baseline RTT in microseconds"`, `concurrency.rs` provides no windowed `min_rtt` filter or BBR `ProbeRTT` expiration model, and its production caller (`scaling.rs:63-67, 384, 548-551`) maintains a lifetime monotonic minimum (`cur.min(m)`) that never expires.
     - **Concrete failing scenario:** A download starts on a `20 ms` (`20_000 µs`) route and then experiences a permanent baseline RTT shift to `40 ms` (`40_000 µs`) due to BGP reroute, VPN reconnect, or Wi-Fi-to-cellular handoff. `min_rtt_us` stays frozen at `20_000 µs`, so `compute_delay_gradient(Some(20_000), Some(40_000))` returns `0.50 < 0.72` (`bufferbloat_gradient_floor`) on every evaluation cycle. Step 3 (`347-364`) repeatedly fires `StepDownReason::Bufferbloat` until `current_target` collapses to `min_workers = 1`, and line `474` (`gradient >= 0.80`) permanently blocks all subsequent scale-up for the remainder of the transfer.
  2. **Discontinuous `83.3%` cliff at `MIN_QUEUEING_DELAY_JITTER_US` (`198-215`):** Subtracting a flat `5_000 µs` jitter threshold masks `3.5×` queueing bloat on a `2 ms` LAN link (`compute_delay_gradient(Some(2_000), Some(7_000)) == 1.0`), yet on a `1 ms` link (`min_r = 1_000`) a `1 µs` RTT increase causes an instantaneous cliff collapse: `compute_delay_gradient(Some(1_000), Some(6_000)) == 1.0`, whereas `compute_delay_gradient(Some(1_000), Some(6_001)) == 1_000 / 6_001 = 0.1666`, immediately triggering Bufferbloat braking.
  3. **`RttEwma` doc-vs-implementation mismatch & unguarded RTO spike poisoning (`46-90`):** `RttEwma::new(alpha)` (`52-64`) claims `alpha` is `"clamped to (0.05, 1.0]"`, yet silently substitutes `RTT_EWMA_ALPHA` (`0.25`) for any `alpha <= 0.05`, `alpha > 1.0`, or `NaN`. `RttEwma::observe` applies no outlier cap or time-decay: a single `30 s` TCP RTO spike (`30_000_000 µs` on a `20 ms` link) jumps `smoothed_us` to `7,515 ms` and requires `~25` consecutive healthy `20 ms` samples (`12.5 s` at `500 ms` tick) to decay back below `27.7 ms` (`g >= 0.72`), driving multiple consecutive false Bufferbloat step-downs. For `sample_us = u64::MAX`, `sample_us as f64` rounds to `2^64` and `v.round() as u64` (`88`) silently saturates.

### `C1-055`
- **Severity:** `P1 High`
- **Category:** `Control Theory / BBRv3 Scale-Up Lock-In, AIMD Cooldown Abort Oscillation, Premature Rollback & user_throttled Rate-Limit Bypass`
- **Location:** `crates/vortex-domain/src/concurrency.rs:141-158,257-264,293-535`
- **Symbol:** `AdaptiveConcurrencyConfig`, `AdaptiveConcurrencyController::{new, evaluate}`
- **Evidence & Defect Analysis:**
  1. **Permanent scale-up lock-in after `SteadyCruise` expiry (`457-458, 484-486, 516-522`):** `has_probed_scale_up` is never cleared when `SteadyCruise` expires normally (`cruise_remaining_ticks -> 0`), while line `457` monotonically ratchets `baseline_throughput_bps = baseline_throughput_bps.max(throughput)` upward during cruise. After any `ProbeSaturationRollback`, `Bufferbloat`, `HostHardCap`, or `AimdRateLimit`, a per-connection-capped host cannot increase throughput by `+8%` without first adding connections; `should_probe` (`484-485`) remains `false`, `plateau_ticks` reaches `2` (`517`), and the controller re-locks into `30 s` `SteadyCruise` indefinitely unless throughput first drops `> 18%` for `2` consecutive ticks.
  2. **AIMD cooldown self-abort & `429`/`503` sawtooth oscillation (`331-342, 427-446`):** `AimdRateLimit` halves `current_target` and sets `cruise_remaining_ticks = 6` without resetting `cruise_baseline_bps` or `baseline_throughput_bps`.
     - **Concrete failing sequence:** Cruising at `N = 16`, `40 MB/s` (`cruise_baseline_bps = 40 MB/s`) -> `rate_limited = true` halves target to `N = 8` -> at `N = 8`, throughput is `22 MB/s < 40 * 0.82` (`32.8 MB/s`) -> after `2` ticks (`431-438`), `SteadyCruise` early-exit aborts the `6`-tick AIMD cooldown, sets `has_probed_scale_up = false`, and falls through to Step 6, immediately returning `ScaleUp { target_workers: 12 }` straight back into server rate limiting.
  3. **Premature `ProbeSaturationRollback`, Bufferbloat probe abandonment & same-tick double-jump (`347-411, 469-513`):**
     - Lines `395-411` execute `ProbeSaturationRollback` without checking `obs.active_workers >= self.current_target`: when newly spawned sockets take `> 3.0 s` for TLS/slow-start or `SegmentMap` lacks a splittable tail, the probe rolls back as saturated with `0` new workers active.
     - Step 3 (`Bufferbloat`, `347-365`) runs before Step 4 (`pending_probe`), discarding `self.pending_probe = None` and stepping down by only `1` (`24 -> 23`) rather than unwinding the failed probe (`24 -> 16`), stranding `7` excess workers (`35` ticks / `52.5 s` to unwind).
     - Fast-path probe success (`378-385`) omits `return`, falling through to Step 6 with `baseline_throughput_bps == probe.prev_throughput_bps` and triggering a consecutive `ScaleUp` on the same tick (`4 -> 6 -> 8 -> 12`) without a settled steady-state baseline.
  4. **`user_throttled` bypasses `AimdRateLimit` and strands unverified targets (`320-328`):** Evaluated before `obs.rate_limited` (`331`), so throttled downloads silently ignore `429`/`503` pressure. Clearing `self.pending_probe = None` (`321`) leaves `current_target` permanently stranded at the unverified probed count (`12`) and freezes `baseline_throughput_bps` at pre-throttle speed (`20 MB/s`), locking out scale-up if the user later unthrottles on a slower link.
  5. **Unvalidated `f64` thresholds in `AdaptiveConcurrencyConfig` (`141-158, 257-264`):** `new()` normalizes only `min_workers` and `max_workers`. Passing `bufferbloat_gradient_floor = f64::NAN`, `scale_up_gradient_min = f64::NAN`, inverted `bufferbloat_gradient_floor > scale_up_gradient_min`, or `cruise_early_exit_drop_ratio` outside `(0.0, 1.0)` silently disables braking/scaling or forces continuous 2-tick cruise exits.

### `C1-056`
- **Severity:** `P1 High`
- **Category:** `Data Structures & Memory Leak / QueuePriorityHeap Unbounded Tombstone Leak, u64::MAX FIFO-to-LIFO Inversion & Non-Deterministic drain_all`
- **Location:** `crates/vortex-domain/src/queue.rs:451-563` (cross-checked: `crates/vortex-engine/src/scheduler.rs:194,297`)
- **Symbol:** `QueuePriorityHeap::{default, new, push, push_with_seq, update_priority, remove, peek, pop_entry, drain_all, discard_stale_top}`
- **Evidence & Defect Analysis:**
  1. **Unbounded tombstone memory leak & `O(T log(N+T))` latency cliff (`471-508, 555-562`):** `remove`, `update_priority`, `push` (on existing IDs), and `push_with_seq` never compact or rebuild `self.heap`; `discard_stale_top` removes tombstones only at the heap root.
     - **Concrete failing scenario:** One `Priority::Critical` item remains at the root (e.g., while a night queue window is closed or slots are full) while lower-priority items undergo `T` removals, re-insertions, or priority toggles (`Low <-> Normal`). `self.live.len()` stays `1` while `self.heap.len()` grows monotonically to `T + 1` (`32 * T` leaked bytes), degrading every `push` to `O(log(N+T))` and stalling the first post-`Critical` `peek`/`pop` for `O(T log T)`.
  2. **Duplicate heap nodes on repeated `push_with_seq` (`486-490`):** Unlike `push` (`473`) and `update_priority` (`498`), `push_with_seq` never checks `self.live.get(&id) == Some(&(priority, seq))`, leaking a duplicate `32`-byte heap entry on every idempotent re-sync call.
  3. **`Default` vs `new()` sequence divergence (`451, 461-467`):** `#[derive(Default)]` initializes `next_seq = 0`, whereas `QueuePriorityHeap::new()` initializes `next_seq = 1`.
  4. **`u64::MAX` saturation inverts FIFO into LIFO (`454, 479-480, 487`):** Calling `push_with_seq(id, prio, u64::MAX)` saturates `self.next_seq` permanently to `u64::MAX` (`487`), causing all subsequent `push()` calls (`479-480`) to emit identical `seq = u64::MAX`. Because `self.heap` is a max-heap over `(Priority, Reverse<u64>, DownloadId)` (`454`), equal `(Priority, seq)` ties break by **`DownloadId` DESCENDING** — and because `DownloadId` is time-monotonic `UUIDv7`, newer downloads dequeue **ahead of** older downloads (inverting FIFO into LIFO; the same inversion occurs whenever two entries receive equal `seq` via `push_with_seq`).
  5. **Non-deterministic `drain_all` order & retained tombstone capacity (`550-553`):** `drain_all` iterates `self.live.drain()` (`HashMap` with randomized `RandomState`), discarding `(Priority DESC, FIFO)` order when `MultiQueueScheduler` deletes or stops queues (`scheduler.rs:194, 297`), and clears `self.heap` without releasing excess tombstone capacity (`shrink_to_fit`).

### `C1-057`
- **Severity:** `P1 High`
- **Category:** `Correctness, Timezones & Type Safety / QueueSchedule DST Absence, Unwired UTC Offset, Deserialization Bypasses & Specta Schema Split`
- **Location:** `crates/vortex-domain/src/queue.rs:31,116-130,140-295,345-428` (cross-checked: `apps/desktop/ui/src/bindings/generated.ts:935-1048,1267-1287`)
- **Symbol:** `unix_ms_to_weekday_and_minute`, `QueueSchedule`, `Queue`, `Weekday`
- **Evidence & Defect Analysis:**
  1. **Zero DST modeling & unwired UTC-only schedule evaluation (`149-151, 285-288`):** `QueueSchedule` stores only a static fixed `utc_offset_minutes: i16` (`#[serde(default)]` = `0`) with no IANA timezone or local-DST resolution, causing scheduled queues in DST-observing regions to drift permanently by `±60` minutes twice yearly. Cross-repo `git grep` confirms `0` production callers set `utc_offset_minutes` or call `with_utc_offset` across `crates/` and `apps/`, so every production schedule evaluates in UTC (`0`) regardless of user local timezone.
  2. **`unix_ms_to_weekday_and_minute` saturation & unvalidated offset (`116-130`):** Accepts any `i16` (`-32_768..=32_767`, up to `±22.75` days); near `i64::MAX` / `i64::MIN` (e.g., `unix_ms = i64::MAX`, `utc_offset_minutes = 60`), `unix_ms.saturating_add(offset_ms)` (`121`) silently drops the offset and miscomputes both `Weekday` and `minute_of_day`.
  3. **Public unvalidated fields, deserialization bypasses & flawed `validate()` checks (`140-152, 209-281, 345-428`):**
     - `QueueSchedule` exposes all `4` fields `pub` with derived `Deserialize`, accepting `days_mask = 0xFF`, `start_minute_of_day = 1500`, `end_minute_of_day = 1500`, `utc_offset_minutes = 32767`. In `is_open_at_day_minute` (`278-280`), `{days_mask: 1, start: 1500, end: 1500}` hits the `start == end` fallback and evaluates `true` for 24 hours despite invalid minutes `>= 1440`; `{days_mask: 1, start: 2000, end: 600}` opens `[00:00, 10:00)` on Tuesday while never opening Monday. Even via `validate()`, `days_mask == 0` passes (silently permanently closed schedule), and rejecting `end_minute_of_day == 1440` forces a 1-minute gap at `23:59..00:00` for any non-24h window.
     - `Queue` exposes all `7` fields `pub` with derived `Deserialize` (bypassing `max_parallel in 1..=32`, `name`, `schedule`). `Queue::validate` (`405-428`) never validates `self.id` or `self.speed_limit_bps` (`Some(0)` passes), checks `trimmed.len() > 64` in UTF-8 bytes while reporting `"1..=64 non-whitespace characters"` (`411`, permitting internal spaces, newlines, and `\0`), misclassifies all `7` ordinary input validation errors in `queue.rs` as `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`), and fabricates `7` disconnected `TraceId::new()` values (`213, 223, 233, 243, 394, 410, 417`).
  4. **Specta schema splitting, JS precision loss & dead derives (`31, 141, 150, 346, 355`):** `#[serde(default)]` on `QueueSchedule::utc_offset_minutes` forces `tauri-specta` to emit split `QueueSchedule = QueueSchedule_Serialize | QueueSchedule_Deserialize` (transitively splitting `QueueDto` and `CreateQueueDto` in `apps/desktop/ui/src/bindings/generated.ts:935-1048, 1267-1287`). `Queue::speed_limit_bps` uses `specta(type = Option<f64>)` (lossy above `2^53 - 1`). Both `Weekday` (`31`) and `Queue` (`346`) carry `#[cfg_attr(feature = "specta", derive(specta::Type))]` with `0` hits in `generated.ts`.

### `C1-058`
- **Severity:** `P2 Medium`
- **Category:** `Mathematical & Edge Cases / worth_hedging Spec Divergence, 2 MiB Full-File Trigger & Stalled-Worker Suppression`
- **Location:** `crates/vortex-domain/src/concurrency.rs:538-590`
- **Symbol:** `worth_hedging`
- **Evidence & Defect Analysis:**
  1. **Spec divergence on `endgame_window` floor (`540` vs `568`):** Doc formula specifies `B_total_rem <= min(0.02 * S, 16 MiB)`, yet line `568` clamps `two_percent` to `[2 MiB, 16 MiB]`. Concrete failing input: for `total_size = 2 * 1024 * 1024` (`2 MiB`), `endgame_window == 2 MiB == 100%` of the file (activating End-Game hedging from byte `0`); for `total_size = 10 MiB`, `endgame_window` is `20%` (`10×` the documented `2%` threshold).
  2. **Stalled-worker suppression at low median speed (`573-580`):** Non-positive/non-finite `worker_speed_bps` (including `0.0 B/s`) is replaced with `clean_worker_speed = 1.0`. Whenever `1.0 < median_speed_bps <= 3.333`, `0.30 * median_speed_bps <= 1.0`, causing `clean_worker_speed >= 0.30 * median_speed_bps` (`578`) to return **`false`** and suppress hedging on a completely stalled worker.
  3. **Missing replacement-ETA gain check & unvalidated inputs (`544-590`):** Never checks `worker_remaining <= total_remaining <= total_size` and never verifies that a replacement worker at `median_speed_bps` plus connection overhead beats `projected_eta`. Concrete failing input: `median_speed_bps = 100_000.0`, `worker_speed_bps = 29_000.0`, `worker_remaining = 65_536`, `rtt_secs = 0.70` -> `projected_eta = 2.26 s > min_eta = 2.10 s` returns `true`, even though a cold hedged connection takes `2.5 * 0.70 + 65_536 / 100_000 = 2.41 s > 2.26 s`.

### `C1-059`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / Warn-Size Modules concurrency.rs (591 LOC) & queue.rs (564 LOC) + 243-LOC Monolithic evaluate()`
- **Location:** `crates/vortex-domain/src/concurrency.rs:1-591,292-535`, `crates/vortex-domain/src/queue.rs:1-564`
- **Symbol:** `crates/vortex-domain/src/concurrency.rs`, `AdaptiveConcurrencyController::evaluate`, `crates/vortex-domain/src/queue.rs`
- **Evidence & Defect Analysis:**
  - `concurrency.rs` spans **`591` Prod LOC** (`946` Total LOC — `WARN-SIZE`), bundling `RttEwma`, gradient/utility math, the `BBRv3`/`Gradient2`/`AIMD` controller, and `End-Game` hedging. `AdaptiveConcurrencyController::evaluate` (`293-535`) spans **`243` Prod LOC** (`3.0×` the `80` LOC threshold, suppressed via `#[allow(clippy::too_many_lines)]` at `292`), interleaving 6 stateful branches (hard cap, user throttle, AIMD, Bufferbloat brake, pending-probe warmup/rollback, SteadyCruise early-exit, and progressive scale-up) inside a single imperative method.
  - `queue.rs` spans **`564` Prod LOC** (`724` Total LOC — `WARN-SIZE`), combining 5 distinct domain/data-structure modules (`Weekday`, `QueueSchedule`, `PostCompleteAction`, `Queue`, `QueuePriorityHeap`).

### `C1-060`
- **Severity:** `P2 Medium`
- **Category:** `Test Blind Spots / Stale domain_exhaustive.rs Scope, Bug-Codifying Assertions & High-Risk Property Gaps (Sub-Batches 1E..1F)`
- **Location:** `crates/vortex-domain/tests/domain_exhaustive.rs:1-656`, `crates/vortex-domain/src/download.rs:1154-1531`, `crates/vortex-domain/src/range_set.rs:408-497`, `crates/vortex-domain/src/segmentation.rs:613-913`, `crates/vortex-domain/src/concurrency.rs:592-946`, `crates/vortex-domain/src/queue.rs:565-724`
- **Symbol:** `crates/vortex-domain/tests/domain_exhaustive.rs`, inline `#[cfg(test)]` suites in `1E..1F`
- **Evidence & Defect Analysis:**
  1. **Zero `domain_exhaustive.rs` coverage of `1F` and P1.7–P2 APIs (`1-656`):** Covers only `P1-T01..P1-T05`, with `0` tests for `concurrency.rs` (`AdaptiveConcurrencyController`, `RttEwma`, `worth_hedging`), `queue.rs` (`Queue`, `QueueSchedule`, `QueuePriorityHeap`, `Weekday`, `PostCompleteAction`), `apply_link_refresh`, `link_refresh_prefix_window`, `SlidingWindowSpeed`, `compute_chunk_lease_bytes_for_protocol`, `advance_active_lease`, `rollback_prefetched_lease`, or `abort_and_reclaim_worker`.
  2. **Assertions codifying live defects:** `domain_exhaustive.rs:85-90` asserts RFC 9110 invalid `w/abc` and unquoted ETag fabrication (`C1-036`); `domain_exhaustive.rs:510` tests stalled-worker `worth_splitting` only with `expected_new_speed_bps = 0.0` (slow `256 KiB/s` fallback), missing the fast-thief inversion (`C1-049`); `download.rs:1303-1373` and `domain_exhaustive.rs:280-342` reuse identical ETag `"tag1"` across `DownloadCommand::RefreshLink`, hiding real-mirror validator rejection (`C1-047`); `concurrency.rs:859-907` tests `user_throttled` only with `rate_limited: false` and never unthrottles (`C1-055`).
  3. **High-risk state-matrix & property-test blind spots:**
     - `domain_exhaustive.rs:579-656` exercises illegal FSM transitions only on `Pending` (`1/11` states = `9%`) and omits `DownloadCommand::Fail` (never catching `Completed -> Failed`).
     - `range_set.rs:457-495` restricts `start in 0..2048` and `total_size in 512..2500`: `0` tests for `< 512 B` files, `Some(0)`, paused `None`, `u64::MAX`, or out-of-order `SegmentMap::record_written`.
     - `segmentation.rs:673-911` tests `SlidingWindowSpeed` only with uniform `dt = 0.05 s` (`0` idle-gap/variable-`dt` tests); `proptest_hybrid_leases...` exercises only `acquire_next_lease` with synchronous full-lease writes (`0` tests for `advance_active_lease`, `rollback_prefetched_lease`, `align_up_64kib(u64::MAX)`, or `eta_secs(Some(u64::MAX))`).
     - `concurrency.rs:911-944` `proptest` executes only `1` single `evaluate()` tick on a fresh controller (`0` multi-tick state-machine properties covering rollback/cruise/expiry lock-in, AIMD oscillation, permanent `min_rtt` increase, 5 ms gradient cliff, or `NaN` configs).
     - `queue.rs:567-723` has `0` tests for non-zero `utc_offset_minutes`, negative/`i64::MIN`/`i64::MAX` `unix_ms`, `validate()` error paths, `days_mask == 0`, `start == end`, `QueuePriorityHeap` tombstone growth, `Default` vs `new()`, `push_with_seq(u64::MAX)`, or `drain_all`.

### `C1-061`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code, Unwired Symbols & Production Lint Suppressions (Sub-Batch 1F)`
- **Location:** `crates/vortex-domain/src/concurrency.rs:6,9-28,34-38,54-64,87,131-137,198-229,281-292,566`, `crates/vortex-domain/src/queue.rs:21,27,31-130,159-294,346,444-446,471-483,519-524,533-535`
- **Symbol:** `concurrency.rs` constants/helpers/variants, `Weekday`, `unix_ms_to_weekday_and_minute`, `QueueSchedule` constructors/predicates, `Queue::is_window_open_now`, `QueuePriorityHeap::{push, pop_entry, contains}`
- **Evidence & Defect Analysis:**
  - **Dead / test-only public symbols (`0` external production callers via `git grep` across `crates/` and `apps/`, excluding inline `#[cfg(test)]`):**
    - `concurrency.rs`: `8` public constants (`ENDGAME_MAX_REMAINING_BYTES`, `ENDGAME_REMAINING_FRACTION`, `ENDGAME_MIN_WORKER_REMAINING_BYTES`, `ENDGAME_STRAGGLER_SPEED_RATIO`, `ENDGAME_MIN_STRAGGLER_ETA_SECS`, `RTT_EWMA_ALPHA`, `STEADY_CRUISE_TICKS`, `MIN_QUEUEING_DELAY_JITTER_US`), `3` `StepDownReason` variants never matched in production (`Bufferbloat`, `AimdRateLimit`, `HostHardCap` — debug-logged only at `scaling.rs:354`), `RttEwma::new`, `ConcurrencyDecision::target_workers`, `compute_delay_gradient`, `compute_utility`, and `AdaptiveConcurrencyController::{current_target, is_cruising}`.
    - `queue.rs`: `MINUTES_PER_DAY`, `WEEKDAY_ALL_MASK`, `Weekday` enum & all methods (`ALL`, `bit`, `prev`, `next`, `from_mon0` — `0` external production callers; `vortex-proto-ftp` imports `time::Weekday`), `unix_ms_to_weekday_and_minute`, `QueueSchedule::{new, daily, from_days, with_utc_offset, is_day_enabled, is_overnight, is_open_at_day_minute, is_open_at, is_open_now}` (only `validate` is invoked externally in production at `ports.rs:474`), `Queue::is_window_open_now`, and `QueuePriorityHeap::{push, pop_entry, contains}` (`scheduler.rs` calls only `push_with_seq`, `pop`, `peek`, `remove`, `update_priority`, `len`, `is_empty`, `drain_all`).
  - **Production lint suppressions:** `concurrency.rs` carries module-wide `#![allow(clippy::cast_precision_loss)]` (`6`) plus `3` inline `#[allow(...)]` attributes (`87, 292, 566`); `queue.rs` carries `2` inline `#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]` attributes (`125, 127`).

---

## Sub-Batch 1G (`vortex-domain`: `security.rs`, `sanitization.rs`, `url_canonicalizer.rs`, `clipboard.rs`)

### `C1-062`
- **Severity:** `P0 Critical`
- **Category:** `Security / Magic-Byte, HTML-Trap, SVG-Script & Executable-Masquerade Sniffer Bypasses`
- **Location:** `crates/vortex-domain/src/security.rs:88-157,220-234,288-414,444-545`
- **Symbol:** `sniff_magic_bytes`, `DetectedMagic::{is_executable_binary, matches_extension}`, `has_deceptive_double_extension`, `ContentSecurityInspector::inspect_with_raw_name`
- **Evidence & Defect Analysis:**
  1. **512-byte offset/padding & UTF-16 BOM encoding bypasses (`386-411`):** `sniff_magic_bytes` inspects at most `stripped.len().min(512)` bytes (`387`) and strips only a single UTF-8 BOM (`EF BB BF`, `386`).
     - **Concrete failing inputs:** Any HTML document preceded by `>= 512` bytes of ASCII whitespace or an HTML comment (`<!-- ... -->`) before `<!DOCTYPE html>`/`<html>`, or any `.svg` file whose `<svg>` / script / event attribute appears after byte `512` (e.g., standard XML declaration + metadata/CSS/`<defs>` preamble > `512` B), returns `DetectedMagic::Unknown` -> **`RiskLevel::Safe`** (`block_auto_start = false`, `block_enter_shortcut = false`) whenever `Content-Type` is absent or `application/octet-stream`. Likewise, UTF-16LE (`FF FE`) or UTF-16BE (`FE FF`) encoded HTML/SVG files interleave `0x00` bytes between ASCII characters, defeating every `.starts_with` / `.contains` check (`395-408`) and returning `DetectedMagic::Unknown`.
  2. **HTML-trap root-tag & MIME omissions (`403-410, 478-482`):** Text sniffing checks only leading `<!doctype html`, `<html`, `<head`, `<script`, or `<!--` paired with `<html` within 512 bytes; HTML pages beginning with `<body>`, `<meta`, `<title>`, `<div>`, `<iframe>`, or `<?xml ...?><!DOCTYPE html>` return `DetectedMagic::Unknown`. Line `479` checks only `mime_lower == "text/html"`, ignoring `application/xhtml+xml`.
  3. **SVG script-smuggling literal-substring bypasses (`395-402`):** Requires `<svg` AND one of exactly `4` exact ASCII substrings (`<script`, `onload=`, `onerror=`, `javascript:`) within the first 512 bytes. Bypassed by valid XML attribute whitespace before `=` (e.g., `onload =`), other SVG/DOM event handler attributes (`onbegin=`, `onfocus=`, `onclick=`, `onactivate=`, `onanimationstart=`), XML namespace-prefixed tags (`<svg:script>`, `<xhtml:script>`), `<foreignObject>`, or XML numeric character references inside attribute values; `image/svg+xml` MIME is never inspected.
  4. **`CompoundMsi` & `CabArchive` excluded from `is_executable_binary()` + extensionless `MZ`/`ELF` bypass (`288-293, 487-490`):** Despite module and enum docstrings (`7, 35`) claiming CAB (`MSCF`) and MSI (`D0 CF 11 E0 A1 B1 1A E1`) masquerades trigger `ExecutableMasquerade`, `DetectedMagic::is_executable_binary()` (`288-293`) includes ONLY `PeExecutable | ElfExecutable | WindowsShortcut | ChmHelp`.
     - **Concrete failing inputs:** A Windows Installer (`CompoundMsi` header) or CAB archive (`MSCF` header) named `Movie.mp4` or `Invoice.pdf` yields `binary_masquerade == false`, `warnings == []`, and **`RiskLevel::Safe`** (`block_auto_start = false`, `block_enter_shortcut = false`). Separately, line `487` requires `!ext.is_empty()`, so an extensionless `MZ` PE executable or `ELF` binary (`file_name = "payload"`) skips `ExecutableMasquerade` and classifies as **`RiskLevel::Safe`** (`block_auto_start = false`).
  5. **Polyglot first-match trust, missing executable/macro/disk-image coverage & double/triple-extension bypasses (`88-157, 220-234, 323-383, 537-538`):**
     - `sniff_magic_bytes` returns on the first matching prefix, awarding **`RiskLevel::VerifiedMatch`** (`537-538`) to polyglot containers (e.g., ZIP/PNG/PDF prefixes carrying embedded script/archive structures).
     - Zero magic-byte detection exists for mountable disk images (`.vhdx` `vhdxfile` at offset 0; `.iso` `CD001` at offset `0x8001` beyond the 512-byte buffer; `.vhd` footer), Mach-O binaries, `.url` (`[InternetShortcut]`), `.reg`, or `#!` scripts.
     - `HIGH_RISK_EXECUTABLE_EXTENSIONS` (`88-129`) omits Windows directly executable, installer, and macro-bearing extensions including `.msc`, `.sct`, `.wsc`, `.msu`, `.appinstaller`, `.msixbundle`, `.appxbundle`, `.diagcab`, `.xll`, `.docm`, `.xlsm`, `.pptm`, `.one`, and `.website` (all classified `RiskLevel::Safe`).
     - `has_deceptive_double_extension` (`220-234`) fails to trim spaces before the outer dot (`"Invoice.pdf .exe"` -> `inner_ext == "pdf "` -> `false`), inspects only the single adjacent segment (bypassed by triple extensions like `"Invoice.pdf.v2.exe"` or `"Movie.mp4.2026.exe"`), and omits common bait extensions (`"archive.tar.gz.exe"`, `"photo.svg.exe"`, `"disk.iso.exe"`, `"book.rtf.exe"`, `"sheet.csv.exe"`, `"song.m4a.exe"`), downgrading `Danger` (`block_enter_shortcut = true`) to `Caution` (`Enter` unlocked).

### `C1-063`
- **Severity:** `P0 Critical`
- **Category:** `Security / SSRF IP Classifier Bypasses Across NAT64, SIIT, 6to4, Teredo, Site-Local & IANA Special Ranges`
- **Location:** `crates/vortex-domain/src/sanitization.rs:389-451` (cross-checked: `crates/vortex-net/src/connector.rs:257-261`, `crates/vortex-proto-ftp/src/ssrf.rs:112-116,233`, `crates/vortex-domain/src/clipboard.rs:150-159`)
- **Symbol:** `is_forbidden_ssrf_ip`, `is_forbidden_v4`, `is_unique_local_v6`, `is_unicast_link_local_v6`
- **Evidence & Defect Analysis:** `is_forbidden_ssrf_ip` is the single canonical `TH-26` / `TH-04` SSRF and Anti-DNS-Rebinding guard shared across HTTP (`vortex-net`), FTP/FTPS (`vortex-proto-ftp`), and clipboard classification (`vortex-domain`). Its IPv6 and IPv4 classification logic omits multiple IPv4-encapsulating and IANA special-purpose ranges, returning `false` (permitted):
  1. **NAT64 prefixes `64:ff9b::/96` (RFC 6052) and `64:ff9b:1::/48` (RFC 8215):** `64:ff9b::127.0.0.1`, `64:ff9b::169.254.169.254` (cloud IMDS), `64:ff9b::10.0.0.1`, and `64:ff9b:1::127.0.0.1` return `false` (`to_ipv4_mapped()` returns `None` and `s0 == 0x0064`). On NAT64/dual-stack networks these translate directly to loopback, RFC 1918, and cloud IMDS IPv4 endpoints.
  2. **IPv4-translated IPv6 `::ffff:0:0/96` (RFC 2765 SIIT):** `::ffff:0:127.0.0.1` and `::ffff:0:169.254.169.254` have `s4 == 0xffff, s5 == 0` (missed by `to_ipv4_mapped()` and lines `405-414`) and return `false`.
  3. **6to4 `2002::/16` (RFC 3056) & Teredo `2001:0000::/32` (RFC 4380):** `2002:7f00:0001::1` (encapsulating `127.0.0.1`), `2002:a9fe:a9fe::1` (encapsulating `169.254.169.254`), `2002:0a00:0001::1` (encapsulating `10.0.0.1`), and Teredo `2001:0000::...` addresses return `false`.
  4. **Deprecated Site-Local IPv6 `fec0::/10` (RFC 3879) & IPv6 special ranges contradicting docstring (`394-395`):** `fec0::1` (Site-Local), `2001:db8::1` / `3fff::1` (IPv6 documentation), `2001:2::1` (IPv6 benchmarking, RFC 5180), `100::1` (discard-only, RFC 6666), `2001::1` (IETF protocol assignments `2001::/23`), and deprecated IPv4-compatible `::1.1.1.1` (`::/96` with non-forbidden IPv4) all return `false`, contradicting the docstring's claim that benchmarking, documentation, and reserved spaces are blocked.
  5. **IPv4 IANA special-purpose omissions (`424-441`):** `192.0.0.0/24` (RFC 6890 IETF Protocol Assignments, including NAT64/PCP anycast `192.0.0.9`/`192.0.0.170`) and `192.88.99.0/24` (deprecated 6to4 Relay Anycast, RFC 7526) return `false`.

### `C1-064`
- **Severity:** `P1 High`
- **Category:** `Security / Cross-Origin Host Spoofing via Backslash Authority Confusion, Case-Sensitive Scheme & Naive 2-Label Suffix`
- **Location:** `crates/vortex-domain/src/security.rs:166-211,462-466` (cross-checked: `crates/vortex-engine/src/worker/scaling.rs:183`)
- **Symbol:** `extract_url_host`, `is_cross_origin_host`, `registrable_tail`
- **Evidence & Defect Analysis:**
  1. **Backslash authority confusion spoofs `origin_host` & defeats `CrossOriginAdRedirect` (`173-179`):** `extract_url_host` splits authority only on `['/', '?', '#']`, omitting `'\\'`. On `"https://evil.example\\@trusted.example/drop.exe"`, `authority` is `"evil.example\\@trusted.example"` and `rsplit('@').next()` returns `Some("trusted.example")`, whereas WHATWG `url::Url` and HTTP clients treat `\` as a path delimiter and connect to `"evil.example"`. `origin_host` shown in the confirmation dialog is spoofed to `"trusted.example"` and `is_cross_origin_host("trusted.example", "trusted.example")` returns `false`.
  2. **Case-sensitive & HTTP(S)-only scheme check (`170-172`):** `strip_prefix("https://").or_else(|| strip_prefix("http://"))` returns `None` for uppercase `"HTTPS://evil.example/a.exe"` as well as `"ftp://..."` and `"ftps://..."`. In `inspect_with_raw_name` (`462-466`), `origin_host` collapses to `""`, causing `is_cross_origin_host` (`195`) to return `false` (disabling `CrossOriginAdRedirect`). In `crates/vortex-engine/src/worker/scaling.rs:183`, all FTP/FTPS and uppercase-scheme URLs collide under empty host key `""` in `HostCapabilityCache`. Separately, unclosed IPv6 `"http://[::1/a"` returns `Some("::1")` instead of `None` (`175-176`).
  3. **Naive 2-label `registrable_tail` collapses public suffixes and IPv4 addresses (`203-211`):** Taking the last two dot-separated labels classifies any two unrelated domains under multi-label ccTLDs or shared hosting suffixes (`bank.co.uk` -> `ads.co.uk`, `site.com.au` -> `drop.com.au`, `user1.github.io` -> `attacker.github.io`, `a.s3.amazonaws.com` -> `b.s3.amazonaws.com`) as same-origin (`"co.uk" == "co.uk"`, `"github.io" == "github.io"` -> `is_cross_origin_host == false`). Similarly, any two distinct IPv4 hosts sharing their final two octets (`198.51.100.1` -> `203.0.100.1`) both reduce to `"100.1"` and return `false`. Additionally, docstring `189-190` claims `github.com -> objects.githubusercontent.com` is handled as same-site, yet `registrable_tail` produces `"github.com"` != `"githubusercontent.com"` (`true`).

### `C1-065`
- **Severity:** `P1 High`
- **Category:** `Security / Non-Special ftps:// URL Parser Divergence, Permissive URL Validation & Origin-Key Trailing-Dot Drift`
- **Location:** `crates/vortex-domain/src/sanitization.rs:63-143`, `crates/vortex-domain/src/clipboard.rs:92-109,144-190` (cross-checked: `crates/vortex-application/src/use_cases.rs:391,551,715`, `crates/vortex-application/src/link_refresh.rs:167,519`, `crates/vortex-platform/src/windows_os.rs:1094`)
- **Symbol:** `FilenameSanitizer::{validate_download_url, validate_http_url, origin_key_from_url}`, `is_forbidden_or_excluded_host`
- **Evidence & Defect Analysis:**
  1. **Non-special `ftps://` scheme bypasses WHATWG host normalization & `TH-26` clipboard SSRF guard (`sanitization.rs:98-124`, `clipboard.rs:149-178`):** In `url::Url` (`2.5.9`), `ftps` is NOT a WHATWG special scheme, so `Url::parse` skips IPv4 shorthand/hex/octal/integer parsing, Punycode conversion, percent normalization, and backslash-to-slash splitting.
     - **Concrete failing inputs:** `ftps://127.1/a.zip`, `ftps://0x7f000001/a.zip`, `ftps://2130706433/a.zip`, `ftps://0177.0.0.1/a.zip`, `ftps://localhost%2e/a.zip`, and `ftps://evil.example\foo/a.zip` all pass `validate_download_url` with opaque `Host::Domain(...)`. Inside `clipboard.rs:160-178`, `IpAddr::from_str` rejects non-dotted-decimal forms, so `ClipboardUrlClassifier::classify` returns **`ClipboardUrlMatch::DirectFile`** instead of `Ignore`, bypassing `TH-26` SSRF filtering.
  2. **Silent `\t`/`\r`/`\n` stripping paired with discarded normalized `Url` (`85-143`):** Per WHATWG URL parsing, `Url::parse` silently strips ASCII `\t`, `\r`, and `\n` anywhere in the string; both `validate_download_url("ht\ttp://example.com/a\r\n.zip")` and `validate_http_url("https://example.com/\r\nfoo")` return `Ok(Url)`. Production callers (`use_cases.rs:391, 551, 715`, `link_refresh.rs:167, 519`, `windows_os.rs:1094`) discard the parsed `Url` via `let _ = ...` and continue processing the raw control-character-bearing string.
  3. **Permitted userinfo phishing, port `0` & unflagged IDN homographs (`85-143`):** Both `validate_download_url` and `validate_http_url` accept embedded credentials (`https://trusted.com@evil.example/page`, passed directly to OS browser launch at `windows_os.rs:1094`), port `:0` (`https://example.com:0/a.zip`), and mixed-script IDN homographs with zero warning or rejection.
  4. **Trailing-dot origin-key drift (`65-77`):** `origin_key_from_url` does not strip trailing DNS root dots (`.`) from `parsed.host_str()`. `"https://cdn.example.com/a"` yields `"https://cdn.example.com:443"` while `"https://cdn.example.com./a"` yields `"https://cdn.example.com.:443"`, breaking `TH-28` Origin-Pinned Secret Vault equivalence.

### `C1-066`
- **Severity:** `P1 High`
- **Category:** `Correctness & Security / Filename Sanitization Edge Cases, Missing Windows Console Devices, Invisible Spoofing Gaps & Collision Length/DoS Trap`
- **Location:** `crates/vortex-domain/src/sanitization.rs:20-56,150-357` (cross-checked: `crates/vortex-application/src/use_cases.rs:588-592,932-934`)
- **Symbol:** `WINDOWS_RESERVED_DEVICES`, `FilenameSanitizer::{validate_strict_filename, sanitize_untrusted, filename_from_url, safe_join, resolve_collision, sanitize_basename, contains_bidi_or_spoofing_chars}`, `truncate_preserving_extension`
- **Evidence & Defect Analysis:**
  1. **`resolve_collision` breaks `MAX_FILENAME_BYTES`, drops extensions on fallback & causes `O(N)` blocking syscall stalls (`214-233`):**
     - Never re-enforces `MAX_FILENAME_BYTES` (`200`): a `200`-byte sanitized filename grows to `204..209` bytes (` (1)`..` (100000)`) and up to `239` bytes on UUIDv7 fallback (`232`), reaching `251` bytes once `.vortex.meta` (`+12`) is appended.
     - Line `232` (`format!("{stem} ({})", uuid::Uuid::now_v7())`) **silently omits `.{ext}`**, dropping the file extension when `100,000` collisions exist.
     - Iterating `1..=100_000` invokes `exists` up to `100,000` times; in `use_cases.rs:588-590, 932-934`, each probe executes `2` synchronous `std::path::Path::exists()` syscalls on an async Tokio worker thread (up to `200,000` blocking syscalls + TOCTOU race). Moreover, `use_cases.rs:592` calls `let _ = FilenameSanitizer::safe_join(&save_dir, &final_file_name)?;`, which re-truncates `final_file_name` internally and discards the result while persisting the untruncated name.
  2. **Missing Windows Win32 console/clock reserved devices (`25-56`):** `WINDOWS_RESERVED_DEVICES` omits `CONIN$`, `CONOUT$`, and `CLOCK$`. Inputs `"CONIN$.txt"` and `"CONOUT$"` pass un-neutralized (on Windows 10/11, `CONIN$`/`CONOUT$` resolve to console pseudo-device handles).
  3. **Invisible Unicode spoofing & post-truncation whitespace gaps (`253-255, 280-289, 350`):**
     - `is_bidi_or_zero_width_spoof` (`280-289`) omits `U+00AD` (Soft Hyphen), `U+034F` (Combining Grapheme Joiner), `U+2060` (Word Joiner), `U+2061..U+2064`, `U+180E`, and Unicode Tag characters (`U+E0000..U+E007F`). Concrete failing input: `"report.exe.\u{2060}"` returns `contains_bidi_or_spoofing_chars == false` and retains its trailing dot and invisible terminator after line `255`.
     - `truncate_preserving_extension` (`350`) trims only ASCII `['.', ' ']` (unlike `sanitize_basename:255`'s `char::is_whitespace`), leaving trailing Unicode whitespace (`U+3000`, `U+00A0`) when a cut lands on it (e.g., `"a".repeat(193) + "\u{3000}b.txt"`).
  4. **Path traversal parent leakage, percent-decoded separator mangling & silent mutation (`150-209, 329-357`):**
     - `sanitize_untrusted("../../Windows/System32/..")` skips `".."` in `rsplit` (`173-176`) and extracts ancestor directory name `"System32"` instead of falling back to `DEFAULT_FALLBACK_FILENAME`.
     - `filename_from_url` (`182-189`) percent-decodes the last segment without re-splitting on `/` or `\` (`https://example.com/dir%2F..%2Fevil.exe` -> `"dir_.._evil.exe"`; `file.zip%00.txt` -> `"file.zip_.txt"`).
     - `validate_strict_filename` (`150-165`) and `safe_join` (`196-209`) silently mutate disallowed basenames (`"..."` -> `"download.bin"`, `"CON.txt"` -> `"_CON.txt"`, `"a*b.txt"` -> `"a_b.txt"`) into `Ok(...)` instead of rejecting; `MAX_FILENAME_BYTES` measures UTF-8 bytes rather than Windows NTFS UTF-16 code units (over-truncating Arabic at ~100 chars and CJK at 66 chars while performing zero total `MAX_PATH` `260`-unit validation in `safe_join`).

### `C1-067`
- **Severity:** `P2 Medium`
- **Category:** `Correctness & Logic / UrlCanonicalizer Query/Token Stripping, Trailing-Dot Blindness, Empty Dropbox Rewrites & Interactive-Viewer Gaps`
- **Location:** `crates/vortex-domain/src/url_canonicalizer.rs:33-164` (cross-checked: `crates/vortex-domain/src/clipboard.rs:101,127`)
- **Symbol:** `UrlCanonicalizer::canonicalize`, `is_safe_path_token`
- **Evidence & Defect Analysis:**
  1. **GitHub blob rewriter query/port loss & path/LFS edge cases (`65-82`):** `format!("https://raw.githubusercontent.com/{owner}/{repo}/{rest}")` unconditionally discards query parameters (breaking private GitHub URLs carrying `?token=...`), fragments, and explicit ports (`github.com:8443`). `is_safe_path_token` (`71-72`) validates only `owner` and `repo`, leaving `tail` unvalidated for percent-encoded dot-segments (`%2e%2e`, `%2f`). Rewriting Git LFS blob links to `raw.githubusercontent.com` downloads the `~130`-byte ASCII LFS pointer instead of the binary, slash-containing branch names are not disambiguated with `refs/heads/...`, and segment matching (`"blob"`, `"u"`) is case-sensitive.
  2. **Dropbox empty/folder rewrite & clipboard false positive (`85-118`, `clipboard.rs:127`):** `matches!(segments.first().copied(), Some("s" | "scl" | "sh"))` checks neither minimum segment depth nor file-vs-folder prefix. Concrete failing input: `"https://www.dropbox.com/s"` (or `"https://www.dropbox.com/scl/fo/abc"`) is rewritten to `"...?dl=1"` with `transformed: true`, causing `ClipboardUrlClassifier` (`clipboard.rs:127`) to falsely classify a bare root/folder link as `ClipboardUrlMatch::DirectFile { suggested_filename: "s" }`. Repeated query keys (`?dl=0&dl=0`) are rewritten to `?dl=1&dl=1` without deduplication, and `?raw=1` links receive a redundant `&dl=1`.
  3. **Trailing-dot host blindness & interactive-viewer gaps (`44, 121-140`):** `host_raw.to_ascii_lowercase()` does not strip trailing `.` (`https://github.com./...`, `https://pixeldrain.com./u/id`, `https://drive.google.com./file/...` all bypass rules). Interactive-viewer detection misses `drive.google.com/open?id=...`, `drive.google.com/uc?...`, legacy `mega.nz/#!id!key` (`segments` empty), `mega.co.nz`, `pixeldrain.com/l/<id>`, `1fichier.com/dir/...`, and uppercase paths (`/FILE/...`), while falsely flagging `https://1fichier.com/?` (empty query).

### `C1-068`
- **Severity:** `P2 Medium`
- **Category:** `Correctness & Performance / ClipboardUrlClassifier Extension/Media Classification Gaps, IPv6 Exclusion Misses & Per-Char Heap Allocations`
- **Location:** `crates/vortex-domain/src/clipboard.rs:82-308`
- **Symbol:** `ClipboardUrlClassifier::classify`, `is_forbidden_or_excluded_host`, `host_matches_excluded`, `classify_media_url`, `extract_url_file_extension`
- **Evidence & Defect Analysis:**
  1. **Per-character heap allocation & triple URL parsing (`92-109, 288-291`):** `extract_url_file_extension` (`290`) executes `!FilenameSanitizer::contains_bidi_or_spoofing_chars(&c.to_string())`, allocating a separate heap `String` for **every character** of `last_segment` (up to `8,192` heap allocations per `8 KiB` clipboard snapshot). `classify` (`92-109`) parses the URL `3` separate times (`validate_download_url` -> `UrlCanonicalizer::canonicalize` -> `validate_download_url`) and evaluates `is_forbidden_or_excluded_host` twice even when `!canonical.transformed`.
  2. **Percent-encoded, trailing-dot & compound extension blindness (`279-308`):** `extract_url_file_extension` inspects raw `parsed.path()` without percent-decoding: `https://cdn.example.com/archive%2Ezip`, `https://cdn.example.com/file.z%69p`, and `https://cdn.example.com/live/master%2Em3u8` all return `None` (`Ignore`). Trailing dots (`https://cdn.example.com/archive.zip.`) also return `None`, and compound extensions (`app.tar.gz`) return only `Some("gz")`, failing user `capture_extensions` entries such as `"tar.gz"`.
  3. **YouTube / media false negatives & false positives (`218-271`):**
     - Lines `252-253` explicitly allowlist `"youtube-nocookie.com" | "www.youtube-nocookie.com"`, yet `classify_media_url` never matches `/embed/<id>` (the only path served by `youtube-nocookie.com`), rendering both arms functionally dead.
     - Misses `/live/<id>`, `/embed/<id>`, `/v/<id>`, and `music.youtube.com/shorts/<id>`.
     - `/shorts/` (`261-267`) omits `segments.next().is_none()` (matching `youtube.com/shorts/a/b/c`), while `youtu.be` (`228-235`) accepts any single path segment without filtering reserved routes (`https://youtu.be/about`, `https://youtu.be/watch`, and `https://youtu.be/playlist?list=PL123` are all misclassified as `YoutubeVideo`). Ports are ignored (`https://youtube.com:9999/watch?v=1` matches `YoutubeVideo`).
  4. **Host exclusion & intranet gaps (`160-216`):** `host_matches_excluded` compares raw strings rather than parsed IP addresses, so excluding `"2001:0db8::1"` fails to match canonicalized `"https://[2001:db8::1]/a.zip"`; suffix matching on dotted IPv4 strings falsely excludes `"198.51.10.1"` when `excluded_hosts` contains `"10.1"`. Local-only suffixes `.internal` (IANA reserved), `.home.arpa` (RFC 8375), and single-label intranet hostnames (`http://intranet/build.zip`) pass unblocked.

### `C1-069`
- **Severity:** `P2 Medium`
- **Category:** `Architecture & Test Blind Spots / Warn-Size Modules security.rs (558 LOC) & sanitization.rs (572 LOC), Mixed Responsibilities & Adversarial Test Gaps (Sub-Batch 1G)`
- **Location:** `crates/vortex-domain/src/security.rs:1-792`, `crates/vortex-domain/src/sanitization.rs:1-733`, `crates/vortex-domain/src/url_canonicalizer.rs:166-218`, `crates/vortex-domain/src/clipboard.rs:310-582`
- **Symbol:** `security.rs`, `sanitization.rs`, `url_canonicalizer.rs`, `clipboard.rs`
- **Evidence & Defect Analysis:**
  1. **Warn-Size bloat & low cohesion:** Both `security.rs` (`558` Prod LOC, `792` Total LOC) and `sanitization.rs` (`572` Prod LOC, `733` Total LOC) sit in the `WARN-SIZE` (`500..650` Prod LOC) band. `sanitization.rs` conflates `4` distinct responsibilities (URL validation, filename sanitization, SSRF IP classification, and MIME/extension categorization) in one file.
  2. **High-risk adversarial test blind spots (`721` Test LOC across `1G`):**
     - `security.rs` (`561-791`): `0` tests for `>512`-byte HTML/SVG padding, UTF-16 BOM/encoding, SVG attribute whitespace/alternate event handlers, `CompoundMsi`/`CabArchive` disguised as `.mp4`/`.pdf`, extensionless `MZ`/`ELF`, `HTTPS://` uppercase scheme, backslash authority confusion, multi-label public suffixes (`*.co.uk`), IPv4 `is_cross_origin_host`, or space/triple-extension lures.
     - `sanitization.rs` (`575-732`): `0` tests for NAT64, SIIT, 6to4, Teredo, Site-Local, IPv6 documentation/benchmarking/discard, or `192.0.0.0/24` in `is_forbidden_ssrf_ip`; `0` tests for `ftps://` shorthand/hex/integer IPv4s or backslashes; `0` tests for `resolve_collision` length overflow or UUID fallback; `0` tests for `CONIN$`/`CONOUT$` or `U+2060`/`U+00AD`; `proptest` (`718`) restricts character classes to ASCII + `\u{202E}`, never generating non-ASCII UTF-8, `U+2060`, `U+3000`, or testing `resolve_collision`.
     - `url_canonicalizer.rs` (`167-217`, only `2` tests / `53` Test LOC) and `clipboard.rs` (`312-581`): `0` tests for GitHub `?token=` loss, bare `dropbox.com/s`, trailing-dot hosts, `ftps://127.1/a.zip`, percent-encoded extensions, `youtube-nocookie.com/embed/...`, `/live/...`, `youtu.be/playlist`, or uncanonicalized IPv6 exclusions.

### `C1-070`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Code, Duplicate Policies, Swallowed Error Keys, Stale Docs & Lint Suppressions (Sub-Batch 1G)`
- **Location:** `crates/vortex-domain/src/security.rs:7,35,52,161-164,189-201,423-438`, `crates/vortex-domain/src/sanitization.rs:20,23,275-277,394-395,455-570`, `crates/vortex-domain/src/url_canonicalizer.rs:22`
- **Symbol:** `ContentSecurityInspector::inspect`, `is_high_risk_executable_extension`, `is_cross_origin_host`, `MAX_FILENAME_BYTES`, `DEFAULT_FALLBACK_FILENAME`, `CategoryRule::default_subfolder`, `CanonicalUrlResult::interactive_viewer_page`, `FilenameSanitizer::sec_err`, `CategorizationPolicy::classify`
- **Evidence & Defect Analysis:**
  - **Dead / test-only public symbols (`0` external production callers via `git grep` across `crates/` and `apps/`):** `ContentSecurityInspector::inspect` (`security.rs:423-438`, unit tests only; production uses `inspect_with_raw_name`), `is_high_risk_executable_extension` (`security.rs:161-164`, internal-only), `is_cross_origin_host` (`security.rs:192-201`, internal/test-only), `MAX_FILENAME_BYTES` (`sanitization.rs:20`, test-only), `DEFAULT_FALLBACK_FILENAME` (`sanitization.rs:23`, test-only; `crates/vortex-application/src/use_cases.rs:433, 563, 820` hardcode `"download.bin"` literals instead), `CategoryRule::default_subfolder` (`sanitization.rs:459`, `0` external readers; `use_cases.rs:1737` duplicates the subfolder mapping), and `CanonicalUrlResult::interactive_viewer_page` (`url_canonicalizer.rs:22`, test-only; `SmartConfirmModal.tsx:268` checks `url_provider_hint === "interactive_viewer"` instead).
  - **Swallowed error keys & category gaps:** `FilenameSanitizer::sec_err(_key, detail)` (`sanitization.rs:275-277`) discards `4` distinct i18n keys (`"errors.security.forbidden_url"`, `"invalid_url"`, `"forbidden_scheme"`, `"path_traversal"`) and mints disconnected `TraceId::new()` values. `CategorizationPolicy::classify` (`sanitization.rs:469-570`) omits `.vhd`/`.vhdx` (recognized as disk images in `security.rs:151`) and common MIME types (`application/x-rar-compressed`, OOXML `application/vnd.openxmlformats-*`).
  - **Stale/contradictory docs & lint suppression:** `security.rs:7, 35` falsely state CAB/MSI masquerades trigger `ExecutableMasquerade`; `security.rs:189-190` falsely states `github.com -> objects.githubusercontent.com` matches as same-site; `sanitization.rs:394-395` falsely states IPv6 benchmarking/documentation space is blocked; `security.rs:52` carries production `#[allow(clippy::struct_excessive_bools)]`.

---

## Sub-Batch 1H (`vortex-application`: `Cargo.toml`, `config.rs`, `dto.rs`, `ports.rs`, `media_port.rs`, `router.rs`)

### `C1-071`
- **Severity:** `P1 High`
- **Category:** `Architecture & Security / 34 Silent Default No-Op Trait Methods, Fail-Open Secret Origin Match & Contract-Violating Default read_existing_slice`
- **Location:** `crates/vortex-application/src/ports.rs:163,226,298-305,327-333,347-354,372-400,511-518,685-774,898-992`
- **Symbol:** `PlatformIntegration`, `EngineControlPort`, `FileSinkFactory::{compute_file_hash, read_existing_slice}`, `FileSink::{flush_durable_concurrent, write_syscall_count, total_bytes_written}`, `VolumeSpaceLedger::check_file_size_supported`, `ByteStream::set_stop_offset`, `ByteSource::report_slow_peer`, `SecretCredentials::origin_matches`
- **Evidence & Defect Analysis:**
  1. **`34` default trait implementations across `7` core hexagonal ports mask missing adapter wiring at compile time:**
     - `PlatformIntegration` (`685-774`): **`12` of `18` methods (`66.7%`)** silently succeed with no-op defaults, including security-critical `enforce_owner_only_dir_acl` (`758-760`, returning `Ok(())` without hardening NTFS DACLs — `TH-31`), power/shell actions (`request_system_sleep`, `request_system_shutdown`, `request_app_exit`, `reveal_in_file_manager`, `open_file_safely`, `open_url_in_browser`, all returning `Ok(())`), `is_metered_connection` (`false`), `free_disk_bytes` (`None`), `pick_folder` (`Ok(None)`), `clipboard_sequence_number` (`0`), and `read_clipboard_unprotected_text` (`None`).
     - `EngineControlPort` (`898-992`): **`14` of `21` methods (`66.7%`)** have default implementations — `12` silently succeed with no-ops/`Ok(())`/`Ok(0)`/`Ok(false)`/`(0,0,None)`/`Vec::new()` (masking unwired rate-limiting and multi-queue scheduling), while `compute_file_hash` (`964-975`) and `read_partial_file_slice` (`979-992`) fail only at runtime with `ErrorCode::BugInternalIsolated` (`VTX-BUG-001`).
     - `VolumeSpaceLedger::check_file_size_supported` (`298-305`) defaults to `Ok(())` (silently bypassing `FAT32 > 4 GiB` `UX-M02` checks); `FileSink::flush_durable_concurrent` (`327-333`) silently degrades to exclusive blocking `flush_durable` (negating `ADR-022`); `ByteStream::set_stop_offset` (`163`) and `ByteSource::report_slow_peer` (`226`) default to silent no-ops.
  2. **Default `FileSinkFactory::read_existing_slice` directly violates its own contract (`385-400`):** Docstring requires reading `[offset, offset + len)` *"without creating it"* and returning `VTX-DISK-006` (`DiskPartialFileMissing`) if `temp_path` does not exist. The default implementation (`398-399`) calls `self.open(temp_path, meta_path, trace_id)` — documented at line `360` to **create** `.vortex` files when absent — creating an empty `.vortex` file on disk instead of returning `VTX-DISK-006`.
  3. **Fail-open `SecretCredentials::origin_matches` (`511-518`):** Whenever `self.origin_key` is `None` (the `Default` value, legacy entries, or URLs where `origin_key_from_url` returned `None`), `origin_matches` unconditionally returns **`true`** for any `target_url`, permitting stored cookies and `Authorization` headers to be replayed to arbitrary cross-origin hosts (`TH-28` bypass).

### `C1-072`
- **Severity:** `P1 High`
- **Category:** `Configuration Security & Wiring / AppConfig Deserialization Bypasses, Unvalidated Security/Path/Rule Fields, Unwired idle_timeout_secs & FeatureFlags, and ConfigManager Key Drift`
- **Location:** `crates/vortex-application/src/config.rs:35-265` (cross-checked: `crates/vortex-storage/src/config_manager.rs:15-33`, `crates/vortex-net/src/client.rs:745`, `crates/vortex-engine/src/rate_limiter.rs:126-127`)
- **Symbol:** `AppConfig`, `AppConfig::{default, validate}`, `CaptureRulesConfig`, `FeatureFlags`
- **Evidence & Defect Analysis:**
  1. **Unvalidated deserialization (`35-159`):** `AppConfig`, `CaptureRulesConfig`, and `FeatureFlags` expose all fields `pub` with derived `Deserialize` and `#[serde(default)]`, permitting direct deserialization of out-of-range states (`max_connections_per_download = 0`, `max_concurrent_downloads = 0`, `min_free_disk_bytes = 0`, invalid `language`).
  2. **Incomplete `AppConfig::validate()` (`201-264`) accepts `7` invalid/unsafe configurations:**
     - `schema_version` (`113`) is never checked (`0` or incompatible future version `999` passes).
     - `default_download_dir` (`134`) is never checked: empty `""`, relative path traversal `"../../Windows/System32"`, UNC network path `r"\\attacker\share"` (`TH-03` NTLM hash leak vector), and `\0`-containing paths all pass `validate() == Ok(())`.
     - `global_speed_limit_bps` (`149`) permits `Some(0)`, which persists to `config.toml` and UI while `vortex-engine/src/rate_limiter.rs:127` silently normalizes `Some(0)` to `None` (unlimited), contradicting docstring `147` (`None` = unlimited).
     - `capture_rules` (`54-68, 156`) is completely unvalidated: accepts `min_file_size_bytes = 0` or `u64::MAX`, unbounded vector lengths on `extensions`/`mime_types`/`excluded_hosts`, empty strings `""`, control characters, or wildcard `"*"`/`"."`.
     - `checkpoint_interval_secs` docstring (`122`) states `15..=30`, contradicting `validate()` (`222`) which enforces `5..=120`.
     - All `7` validation errors are misclassified as `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`) with disconnected `TraceId::new()` values, and `AppConfig::default()` (`166`) falls back to CWD-relative `PathBuf::from("Downloads")` when `USERPROFILE`/`HOME` are unset.
  3. **Unwired operational config fields & `ConfigManager` schema drift (`39-48, 127`):**
     - `AppConfig::idle_timeout_secs` (`127`) has **`0` production readers** across `crates/` and `apps/` (`vortex-net/src/client.rs:745` never reads it; user edits have zero effect on stall watchdogs).
     - All `4` `FeatureFlags` booleans (`enable_http3`, `enable_ledbat`, `enable_wasm_plugins`, `enable_youtube_hybrid` — `39-48`) have **`0` runtime readers** repo-wide.
     - Cross-checking `crates/vortex-storage/src/config_manager.rs:15-33` shows `4` production `AppConfig` keys (`auto_scale_connections`, `enable_http2`, `allow_private_network`, `pause_on_metered_network`) omitted from `KNOWN_TOP_LEVEL_CONFIG_KEYS`, emitting false unknown-key `WARN` logs on every startup.

### `C1-073`
- **Severity:** `P1 High`
- **Category:** `API Contract & Type Safety / Specta f64 Nullability Corruption, u64/i64 Precision Loss, 13-Type Split Explosion, Casing Drift & Missing Media Specta Exports`
- **Location:** `crates/vortex-application/src/config.rs:36-159`, `crates/vortex-application/src/dto.rs:12-508`, `crates/vortex-application/src/ports.rs:408-442`, `crates/vortex-application/src/media_port.rs:18-225` (cross-checked: `apps/desktop/ui/src/bindings/generated.ts:58-1288`, `apps/desktop/ui/src/bindings/client.ts:133-520`)
- **Symbol:** `AppConfig`, `CaptureRulesConfig`, `FeatureFlags`, `DownloadSummaryDto`, `ProgressSnapshotDto`, `DownloadDetailsDto`, `HealthStatusDto`, `DiagnosticFilePreviewDto`, `DiagnosticBundleReportDto`, `AddDownloadPreviewDto`, `StagedDownloadDto`, `QueueDto`, `UpsertQueueCommand`, `LinkRefreshSessionDto`, `ClipboardUrlDetectedDto`, `CategoryRecord`, `QueueRecord`, `media_port` DTOs
- **Evidence & Defect Analysis:**
  1. **`specta(type = f64)` corrupts ALL non-optional `u64`/`i64` fields into `number | null` & loses precision above `2^53 - 1`:** Under `specta = "=2.0.0-rc.28"`, `f64` exports as TypeScript `number | null` (JSON `NaN`/`Infinity` mapping). Every non-optional `u64`/`i64` field annotated with `specta(type = f64)` (`4` in `config.rs`, `10` non-optional + `11` optional = `21` in `dto.rs`, `1` in `ports.rs`) emits `number | null` in `apps/desktop/ui/src/bindings/generated.ts` (e.g., `AppConfig_Serialize.checkpoint_interval_secs: number | null` at `306`, `idle_timeout_secs: number | null` at `308`, `min_free_disk_bytes: number | null` at `312`, `CaptureRulesConfig_Serialize.min_file_size_bytes: number | null` at `376`, `DownloadSummaryDto_Serialize.downloaded_bytes: number | null` at `662`, `created_at_ms: number | null` at `680`). This forces `client.ts` to maintain a parallel ~500-LOC hand-written schema and allows `AppConfig_Deserialize` callers of `cmd_update_settings` (`generated.ts:23`) to type-check `null` values that fail Rust `u64` deserialization at runtime. All `u64`/`i64` values exceeding `Number.MAX_SAFE_INTEGER` (`9_007_199_254_740_991`) silently truncate over JSON.
  2. **`13`-type `_Serialize | _Deserialize` split explosion (`generated.ts`):** `#[serde(default)]` (`config.rs:37, 53, 109`; `dto.rs:125, 128, 147, 301, 346`) and transitive split children (`ApiError`, `QueueSchedule`) split `13` `1G`/`1H` boundary contracts into dual `_Serialize | _Deserialize` unions in `generated.ts` (`AppConfig`, `CaptureRulesConfig`, `FeatureFlags`, `DownloadSummaryDto`, `DownloadDetailsDto`, `AddDownloadPreviewDto`, `StagedDownloadDto`, `LogEntryDto`, `QueueDto`, `UpsertQueueCommand`, `LinkRefreshSessionDto`, `ClipboardUrlDetectedDto`, `ContentSecurityAssessment`).
  3. **Wire casing drift (`dto.rs:489` vs `dto.rs:14-471`):** `ClipboardUrlDetectedDto` is the sole DTO using `#[serde(rename_all = "camelCase")]`, diverging from the `snake_case` wire schema of all `18` other DTOs in `dto.rs`.
  4. **Dead `specta::Type` derives & missing `media_port.rs` Specta derives:** `5` structs carry `#[cfg_attr(feature = "specta", derive(specta::Type))]` with `0` appearances in `generated.ts` (`ProgressSnapshotDto`, `BrowserHandoffResultDto`, `PostActionCountdownDto`, `CategoryRecord`, `QueueRecord`; `ProgressSnapshotDto` and `PostActionCountdownDto` cross IPC via untyped Tauri `emit()` at `main.rs:334, 386`). Conversely, all `6` serializable DTOs in `media_port.rs` (`18-225`, carrying `3` raw `Option<u64>` fields: `approx_size_bytes`, `duration_secs`, `size_bytes`) omit `specta::Type` entirely.

### `C1-074`
- **Severity:** `P1 High`
- **Category:** `Event Bus, Storage Integrity & Zero-Leakage / 3 Unsubscribed Production AppEvent Variants, QueueRecord Silent Schedule Loss & Unredacted IPC/Debug URLs`
- **Location:** `crates/vortex-application/src/ports.rs:424-490,796-854`, `crates/vortex-application/src/dto.rs:32,68-75,116-118,314,492,504`, `crates/vortex-application/src/media_port.rs:62-79,125-225` (cross-checked: `apps/desktop/src-tauri/src/main.rs:311-415`, `crates/vortex-io/src/space.rs:459,481`, `crates/vortex-platform/src/lifecycle.rs:324`, `crates/vortex-application/src/media_use_cases.rs:32`)
- **Symbol:** `AppEvent::{LowDiskSpace, ConnectivityChanged, MediaDetected}`, `QueueRecord::{from_domain, to_domain}`, `DownloadSummaryDto::from_domain`, `StagedDownloadDto::url`, `ClipboardUrlDetectedDto::{url, auto_start}`, `MediaInspectResultDto`, `MediaDownloadDispatchAckDto`, `MediaDetectedNoticeDto`, `MediaInspectCommand`, `MediaDownloadDispatchCommand`
- **Evidence & Defect Analysis:**
  1. **`3` of `13` `AppEvent` variants have `0` production subscribers (`ports.rs:804-814, 830`):**
     - `AppEvent::LowDiskSpace` (published by `vortex-io/src/space.rs:481` with doc promise `space.rs:459` *"so active downloads on that volume pause cleanly before `0` bytes!"*) has **`0` subscribers** (`main.rs:414` drops it via `_ => {}`, and `vortex-engine` never subscribes — leaving low-disk auto-pause completely unwired).
     - `AppEvent::ConnectivityChanged` (published by `vortex-platform/src/lifecycle.rs:324`) has **`0` subscribers**.
     - `AppEvent::MediaDetected` (published by `media_use_cases.rs:32`) has **`0` production subscribers** (tested only in `media_ipc_roundtrip.rs:603`).
  2. **Silent `QueueRecord` schedule corruption (`ports.rs:451-490`):** `QueueRecord::from_domain` (`455`) silently swallows JSON serialization errors via `.ok()`, and `QueueRecord::to_domain` (`473-474`) silently drops corrupt/invalid `schedule_json`, turning a time-windowed night queue into an always-open 24/7 queue with zero warning, error, or quarantine while skipping `id` and `name` validation.
  3. **Unredacted raw URLs across Tauri IPC & `Debug` logs + missing media origin pin (`dto.rs:314, 492`, `media_port.rs:62-79, 125-225`):**
     - `StagedDownloadDto::url` (`dto.rs:314`, redundant given server-side `staged_id` lookup at `use_cases.rs:548-550`) and `ClipboardUrlDetectedDto::url` (`dto.rs:492`) serialize raw unredacted URLs (including signed CDN query tokens) to WebView2 IPC alongside `display_url`.
     - `MediaInspectResultDto` (`125-149`), `MediaDownloadDispatchAckDto` (`194-206`), and `MediaDetectedNoticeDto` (`209-225`) derive raw `Debug`, emitting unredacted `page_url`, `media_url`, and `thumbnail_url` tokens on `{:?}` formatting. `MediaInspectCommand` (`62-79`) and `MediaDownloadDispatchCommand` (`153-178`) carry `cookies: Option<SecretString>` without any `origin_key` pin (`TH-28`).
  4. **DTO correlation, invariant & `f64` defects (`dto.rs:32, 68-75, 116-118, 504`):** `DownloadSummaryDto::from_domain` (`68-75`) synthesizes a fresh `TraceId::new()` on every read of a `NeedsAttention` download (breaking trace correlation across UI polls); `ClipboardUrlDetectedDto::auto_start` (`504`) is a mutable `pub bool` with no type/deserialization guard enforcing its documented `"strictly invariant false"` contract (`486, 503`); `speed_bps`, `speed_fast_bps`, and `speed_slow_bps` (`32, 116, 118`) lack finite-`f64` guards (`NaN`/`Infinity` serialize to JSON `null`).

### `C1-075`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / God-File ports.rs (1,031 LOC), Warn-Size dto.rs (508 LOC), Severe Fat-Trait ISP Violations & Unboxed AppEvent Bloat`
- **Location:** `crates/vortex-application/src/ports.rs:1-1031`, `crates/vortex-application/src/dto.rs:1-508`
- **Symbol:** `ports.rs`, `dto.rs`, `PlatformIntegration`, `EngineControlPort`, `DownloadRepository`, `FileSink`, `DiagnosticsPort`, `AppEvent`
- **Evidence & Defect Analysis:**
  1. **God-File & Warn-Size bloat:** `ports.rs` spans **`1,031` Prod LOC** (`0` Test LOC — #11 largest file in the repository, `1.59×` the `650` LOC God-File threshold), bundling `17` locally defined traits, `1` re-exported trait, and `12` data/event types in one file. `dto.rs` spans **`508` Prod LOC** (`0` Test LOC — `WARN-SIZE`), combining `19` DTOs across downloads, diagnostics, browser handoff, multi-queue, link refresh, and clipboard domains.
  2. **Interface Segregation Principle (ISP) violations across fat traits:**
     - `PlatformIntegration` (`643-775`, **`18` methods**) couples `7` orthogonal OS subsystems (SID identity, sleep/shutdown power control, MOTW/NTFS ACL security, browser registry, network/metered probes, desktop file-dialog/shell GUI + duplicate `free_disk_bytes`, and OS clipboard), applies `#[async_trait]` across the entire trait though `17/18` methods are synchronous, and forces `11` test crates/files to implement stub boilerplate.
     - `EngineControlPort` (`868-996`, **`21` methods**) fuses download lifecycle (`7` methods), bandwidth throttling (`2`), multi-queue scheduling/post-actions (`10`), and raw `FileSinkFactory` disk pass-throughs (`compute_file_hash`, `read_partial_file_slice`).
     - `DownloadRepository` (`523-548`) mixes CQRS writes (`save`, `checkpoint`, `delete`), unpaginated full-table reads (`list_all`), and operational metrics (`quarantined_count`). `FileSink` (`310-355`, `9` methods) mixes hot-path I/O, sidecar persistence, hashing, finalization, and test-only counters (`write_syscall_count`, `total_bytes_written`). `DiagnosticsPort` (`1000-1025`) mixes health checks, `.zip` bundle creation, log reads, and global tracing filter mutation.
  3. **Unboxed large `AppEvent` enum (`796-854`):** Stores heavy payloads (`DomainEventEnvelope`, `ClipboardUrlDetectedDto`, `MediaDetectedNoticeDto`, `LinkRefreshBeginPayload`) inline instead of boxed, inflating every `broadcast::channel` slot and clone even for `1`-byte variants (`ConnectivityChanged`, `MeteredNetworkChanged`).

### `C1-076`
- **Severity:** `P2 Medium`
- **Category:** `Performance / Hot-Path #[async_trait] Stacked Future Heap Boxing on ByteStream::next_chunk, FileSink::write_at & ProtocolRouterByteSource`
- **Location:** `crates/vortex-application/src/ports.rs:153-156,210-222,309-316`, `crates/vortex-application/src/router.rs:63,86-100` (cross-checked: `crates/vortex-application/src/use_cases.rs:84-91`, `crates/vortex-net/src/resilience.rs:212-227`, `crates/vortex-net/src/client.rs:635-725`)
- **Symbol:** `ByteStream::next_chunk`, `FileSink::write_at`, `ByteSource::{probe_and_stream, open_range}`, `ProtocolRouterByteSource`
- **Evidence & Defect Analysis:**
  1. `#[async_trait]` on `ByteStream::next_chunk` (`ports.rs:153-156`) and `FileSink::write_at` (`ports.rs:309-316`) forces a dynamic `Pin<Box<dyn Future>>` heap allocation and deallocation on every single chunk read and positional write along the data plane.
  2. **Stacked wrapper amplification:** Active HTTP downloads layer `HyperBodyStream` -> `BufferedProbeStream` -> `WatchdogByteStream` -> `PrependByteStream`, multiplying each `next_chunk().await` into **`3–4` simultaneous `Box::pin` heap allocations** per chunk (`~49,152–65,536` allocations/sec at `1 GiB/s` with `64 KiB` chunks), plus an additional `Box::pin` per `FileSink::write_at` (`>= 65k–82k` total data-plane future allocations/sec per GiB/s).
  3. `ProtocolRouterByteSource` (`router.rs:86-100`) adds a second `#[async_trait]` `Box::pin` layer around inner HTTP/FTP adapters on every `probe_and_stream` and `open_range` invocation, and executes a heap `String` allocation (`scheme_raw.to_ascii_lowercase()`, `router.rs:63`) on every single range request.

### `C1-077`
- **Severity:** `P2 Medium`
- **Category:** `Correctness & Security / ProtocolRouterByteSource Hand-Rolled URL Parser Gaps, Unredacted Error Reflection & Blind Cross-Protocol Quarantine`
- **Location:** `crates/vortex-application/src/router.rs:41-106`
- **Symbol:** `ProtocolRouterByteSource::{select_adapter, probe_and_stream, open_range, report_slow_peer}`
- **Evidence & Defect Analysis:**
  1. **Hand-rolled `split_once(':')` parser diverges from `FilenameSanitizer::validate_download_url` (`41-83`):** Checking only `rest.starts_with("//")` routes hostless, malformed, and control-character-bearing URLs (`"http://"`, `"http:///etc/passwd"`, `"ftp://"`, `"http://[::1"`, `"https://example.com\r\nEvil: 1/"`) straight into `self.http` / `self.ftp` instead of rejecting them at the router.
  2. **Unbounded & unredacted prefix reflection in `technical_detail` (`63-81`):** If untrusted or non-URL input containing `:` (e.g., a secret/token string containing `:`) reaches `select_adapter`, the entire prefix preceding `:` is interpolated unbounded and unredacted into `VortexError`'s `technical_detail` at line `68` (`URL scheme \`{scheme}:\` without authority...`) or line `79` (`Unsupported URL scheme \`{other}:\`...`).
  3. **Error-code misclassification (`55-61`):** Missing scheme (`"not-a-url"`) maps to `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`), conflating malformed user input with security policy violations.
  4. **Blind dual-adapter slow-peer quarantine & cross-scheme redirect blind spot (`87-105`):** `report_slow_peer(ip)` (`102-105`) unconditionally quarantines `ip` on **both** `self.http` and `self.ftp` because the trait drops protocol context, polluting FTP peer health with HTTP edge throttling (and vice versa). Additionally, routing occurs strictly on the initial `req.url` scheme (`88-100`), preventing cross-scheme (`http`/`https` -> `ftp`/`ftps`) redirects from re-entering `ProtocolRouterByteSource`.

### `C1-078`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead Ports/Methods/Fields, Triple Re-Exports, Zero-Test Modules, Lint Suppressions & Level-2 Dependency Bloat (Sub-Batch 1H)`
- **Location:** `crates/vortex-application/Cargo.toml:23-31`, `crates/vortex-application/src/config.rs:12-18,38,110`, `crates/vortex-application/src/dto.rs:208,267,353`, `crates/vortex-application/src/ports.rs:59,85,347-354,554-556,580-587,620,898,959,1027-1031`, `crates/vortex-application/src/media_port.rs:74,169` (cross-checked: root `Cargo.toml:76,89,92,98,114,127`)
- **Symbol:** `Cargo.toml` (`blake3`, `ring`, `tokio`, `specta`, `nucleo-matcher`, `async-trait`, `bytes`), `CURRENT_CONFIG_SCHEMA_VERSION`, `DEFAULT_MIN_FREE_DISK_BYTES`, `DEFAULT_MIN_CAPTURE_BYTES`, `FallbackReason::BrowserNearlyDone`, `ResourceRequest::top_level_site`, `MediaInspectCommand::top_level_site`, `MediaDownloadDispatchCommand::top_level_site`, `FileSink::{write_syscall_count, total_bytes_written}`, `CategoryRepository::{list_all, upsert}`, `EventLogRepository::{list_for_download, prune_before}`, `DatabaseHealthPort::create_backup`, `EngineControlPort::{set_download_speed_limit, active_post_action_countdowns}`, `DuplicateMatchDto::file_exists_on_disk`
- **Evidence & Defect Analysis:**
  - **Dead / test-only / unwired public symbols (`0` production callers via `git grep` across `crates/` and `apps/`):**
    - `config.rs`: `CURRENT_CONFIG_SCHEMA_VERSION`, `DEFAULT_MIN_FREE_DISK_BYTES`, `DEFAULT_MIN_CAPTURE_BYTES` (`0` external callers).
    - `ports.rs`: `FallbackReason::BrowserNearlyDone` (`0` callers repo-wide), `ResourceRequest::top_level_site` (`0` reads in `vortex-net`/`vortex-proto-ftp`), `FileSink::{write_syscall_count, total_bytes_written}` (test-only counters on a production port), `CategoryRepository::{list_all, upsert}` (`list_all` test-only, `upsert` `0` callers repo-wide), `EventLogRepository::{list_for_download, prune_before}` (`list_for_download` test-only, `prune_before` `0` callers repo-wide — documented 90-day `download_events` retention is unwired), `DatabaseHealthPort::create_backup` (test-only — online SQLite backups are unwired), and `EngineControlPort::{set_download_speed_limit, active_post_action_countdowns}` (`0` callers repo-wide).
    - `media_port.rs`: `MediaInspectCommand::top_level_site` and `MediaDownloadDispatchCommand::top_level_site` (`0` reads inside `crates/vortex-media/src/`).
    - `dto.rs`: `DuplicateMatchDto::file_exists_on_disk` (`0` UI consumers; only populated server-side at `use_cases.rs:1311`).
  - **Redundant exports, zero inline tests & lint suppressions:** All `8` `media_port` symbols are publicly exposed in `3` namespaces (`media_port::*`, `ports::*` at `ports.rs:1027-1031`, and crate root `lib.rs:50-54`). Four production files (`config.rs`, `dto.rs`, `ports.rs`, `media_port.rs` — `2,050` Prod LOC combined) contain `0` inline unit tests (leaving `QueueRecord::from_domain`/`to_domain`, `SecretCredentials::origin_matches`, `MediaSourceKind::from_wire`, and `media_port` `Debug` redactions untested in-crate). Production `#[allow(clippy::struct_excessive_bools)]` appears `4` times (`config.rs:38, 110`; `dto.rs:208, 353`).
  - **Level-2 dependency bloat & stale/pre-release constraints (`Cargo.toml:23-31`, root `Cargo.toml:76, 87, 89, 92, 98, 114, 127`):**
    - Inherits `blake3 = { version = "1.8", features = ["rayon"] }` (pulling the multi-threaded `rayon` pool into Level 2 despite `0` `update_rayon` calls), `ring = "0.17"` (C/ASM native crypto build dependency inside `#![forbid(unsafe_code)]` Level 2 solely for one 32-byte `SystemRandom` call in `clipboard_monitor.rs:16`), and full 9-feature `tokio` (`net`, `fs`, `process`, `signal`, `io-util` unused in Level 2).
    - Pre-release/stale constraints: `specta = "=2.0.0-rc.28"` (exact-pinned unstable RC), `nucleo-matcher = "0.3"` (`0.3.1` pre-`1.0`), `tokio = "1.45"` (`9` minors behind locked `1.54.1`), `bytes = "1.10"` (`2` minors behind locked `1.12.2`), and `async-trait = "0.1"` (`0.1.92`) used despite Rust Edition 2024 (`rust-version = "1.100"`).

---

## Sub-Batch 1I (`vortex-application`: `lib.rs`, `use_cases.rs`)

### `C1-079`
- **Severity:** `P0 Critical`
- **Category:** `Security & Zero-Leakage / TH-28 Cross-Origin Credential Exfiltration via Redirected final_url Pinning, Canonicalizer Cross-Origin Replay & Fail-Open Origin Key`
- **Location:** `crates/vortex-application/src/use_cases.rs:395-410,457,490-494,594-608,655-657,840,889-893,965-977` (cross-checked: `crates/vortex-engine/src/worker/mod.rs:278,295-298`, `crates/vortex-application/src/ports.rs:513-518`)
- **Symbol:** `ApplicationService::{prepare_add_download, add_download, handoff_from_browser}`
- **Evidence & Defect Analysis:**
  1. **Cross-origin redirect secret mis-pinning (`use_cases.rs:457, 490-494, 594-607, 840, 889-893, 965-976`):** Both `prepare_add_download` (`457`) and `handoff_from_browser` (`840`) compute `origin_key = SecretCredentials::origin_key_from_url(&info.final_url)` — pinning credentials supplied for the **initial** URL (Origin `A`) to the **post-redirect** `info.final_url` (Origin `B`).
     - **Concrete failing scenario:** A user or browser submits `https://auth.example.com/download?id=1` with Origin `A` session cookies / `Authorization`, which `302`-redirects to third-party CDN `https://cdn.other-host.net/blob.bin`. `handoff_from_browser` auto-start (`966-976`) and `add_download` consuming `staged_opt` (`594-607, 656`) persist Origin `A`'s secrets into DPAPI `SecretStore` pinned to `https://cdn.other-host.net:443`. When `DownloadActor::build_base_request` runs (`worker/mod.rs:278, 295`), `download.resource.effective_url()` returns `final_url` (`cdn.other-host.net`), `c.origin_matches(...)` evaluates `true`, and subsequent worker `open_range` requests and resumes exfiltrate Origin `A`'s cookies and `Authorization` header directly to third-party Origin `B`, bypassing `TH-28`.
  2. **Cross-origin credential leak on URL canonicalization (`use_cases.rs:395-410`):** `prepare_add_download` rewrites `input.url` via `UrlCanonicalizer::canonicalize` (e.g., `github.com/.../blob/...` -> `raw.githubusercontent.com/...`) and attaches `input.cookies` and `input.authorization` (`407-408`) unconditionally to `req` targeting the cross-origin `probe_url`, sending Origin `A` credentials to Origin `B` on the initial probe.
  3. **Fail-open `origin_key: None` persistence (`use_cases.rs:603-606`):** When `add_download` runs without `staged_opt` on a URL where `origin_key_from_url` returns `None` (e.g., `ftp://`/`ftps://` accepted by `validate_download_url` at `551`), `SecretCredentials.origin_key` is stored as `None`, triggering fail-open `origin_matches == true` (`ports.rs:514-515`) for any target URL.

### `C1-080`
- **Severity:** `P0 Critical`
- **Category:** `Data Integrity & Security / Permanent DPAPI Secret & Disk File Leakage in Unwired Undo Trash, Missing Rollback on Store Failure, Unenforced Undo TTL & Cancel-Timeout Resurrection Race`
- **Location:** `crates/vortex-application/src/use_cases.rs:655-677,965-986,1051-1136` (cross-checked: `apps/desktop/src-tauri/src/bootstrap.rs:293-311`, `crates/vortex-engine/src/supervisor_scheduler.rs:404-417`, `crates/vortex-engine/src/worker/checkpoint.rs:189-197`, `crates/vortex-domain/src/download.rs:220-229,832-856`)
- **Symbol:** `ApplicationService::{remove_download, undo_remove_download, purge_expired_deletions, add_download, handoff_from_browser}`
- **Evidence & Defect Analysis:**
  1. **Permanent `TH-08` DPAPI secret & disk file leak (`1051-1083, 1113-1136`):** `purge_expired_deletions` has **`0` external production callers** in `src-tauri` or `vortex-ipc`: `bootstrap.rs:293-311`'s 15-second reaper calls `evict_expired_staged_probes` and `evict_expired_link_refresh_sessions`, never `purge_expired_deletions`, and shutdown never flushes `undo_trash`. Because `remove_download` deletes the SQLite `downloads` row immediately (`1069`) while deferring `secret_store.delete` and `tokio::fs::remove_file` solely into volatile in-memory `undo_trash` (`1074-1081`), exiting the app (or not calling `list_downloads`/`remove_download` after `6s`) drops `undo_trash` in RAM and permanently orphans encrypted secrets in `encrypted_secrets` alongside `.vortex`, `.vortex.meta`, and user-requested `delete_completed_file: true` files on disk.
  2. **Orphaned DPAPI secrets on persistence/engine failure (`655-677, 965-986`):** Both `add_download` (`656`) and `handoff_from_browser` (`966`) execute `secret_store.store` BEFORE `download.apply(Pause)` (`660`), `download_repo.save` (`664`/`978`), `event_repo.append` (`665`/`979`), and `engine.start_download` (`674`/`984`). Any error in those steps returns `Err` with the DPAPI secret permanently orphaned in SQLite's `encrypted_secrets` table and zero compensating delete.
  3. **Unenforced `6s` Undo TTL & corrupted state restore (`1089-1110`):** `undo_remove_download` never checks `now_ms < entry.expires_at_ms` and never calls `purge_expired_deletions`, permitting entries to be restored arbitrarily long after `UNDO_DELETE_WINDOW_MS` (`6,000ms`). On restore: (a) `let _ = entry.download.apply(DownloadCommand::Pause, ...)` (`1103-1106`) swallows `illegal_transition` errors for `PostProcessing` and `Verifying` states (`is_active() == true` at `download.rs:226-227`, rejected by `Pause` at `download.rs:855`), persisting a permanently wedged zombie state in SQLite; (b) the emitted `DomainEvent::DownloadPaused` is discarded without appending to `event_repo` or publishing on `event_bus`; and (c) `Queued` downloads (`is_active() == false`) are saved back in `Queued` state without being re-registered in the engine scheduler.
  4. **Cancel timeout resurrection & progress loss (`1059-1069`):** `remove_download` swallows `engine.cancel_download(id, false, trace_id)` errors via `let _ =` (`1059`). Because `run_cancel_download` (`supervisor_scheduler.rs:415`) times out waiting on `ack_rx` after `3s` without guaranteeing actor termination, an active actor still draining can commit a checkpoint or completion AFTER `download_repo.delete` (`1069`), resurrecting the deleted SQLite row or writing concurrently with `purge_expired_deletions`'s `remove_file`. Even on clean cancel, `checkpoint.rs:189-196` exits without checkpointing unpersisted segments, causing `remove_download -> undo_remove_download` to lose bytes written since the last checkpoint.

### `C1-081`
- **Severity:** `P1 High`
- **Category:** `Concurrency, Data Integrity & Stream Corruption / Filename Collision TOCTOU, Silent Stream Error Swallowing in peek_stream_header & Staged-Queue Races`
- **Location:** `crates/vortex-application/src/use_cases.rs:73-141,460-499,528-592,720-935,1437-1463,1470-1529` (cross-checked: `crates/vortex-net/src/client.rs:667-676`)
- **Symbol:** `PrependByteStream`, `peek_stream_header`, `ApplicationService::{prepare_add_download, add_download, handoff_from_browser, discard_all_staged_downloads, block_capture_host_and_discard}`
- **Evidence & Defect Analysis:**
  1. **Concurrent & queued filename collision TOCTOU -> `.vortex` corruption (`585-592, 932-934`):** Both `add_download` (`588-590`) and `handoff_from_browser` (`932-934`) run `FilenameSanitizer::resolve_collision` exclusively against synchronous `Path::exists()` on disk BEFORE any `.vortex` file is created (which occurs asynchronously inside `DownloadActor`). Two concurrent adds/handoffs or two queued/paused downloads (`auto_start: false`) sharing a filename both see non-existence, resolve to the identical `final_file_name`, and open/write the exact same `.vortex` and `.vortex.meta` paths simultaneously — corrupting both downloads.
  2. **Silent stream error swallowing & premature-EOF corruption in `peek_stream_header` (`73-141`):** Line `128` (`Ok(Ok(None) | Err(_)) | Err(_) => break`) silently discards `Err(_)` from `stream.next_chunk()` (e.g., mid-stream TCP/TLS failure or `TH-27` over-delivery rejection). Because `HyperBodyStream` sets `self.body = None` on error (`vortex-net/src/client.rs:668`), the returned `PrependByteStream` yields any peeked chunks and then returns `Ok(None)` — turning a stream error or `TH-27` attack into a clean premature EOF. Additionally, zero-length chunks (`Some(Bytes::new())`) spin at 100% CPU in `while header.len() < max_bytes` (`113-130`) until the `120ms` timeout, and `PrependByteStream::next_chunk` (`86-91`) never enforces `stop_offset` against bytes already buffered in `self.prefix` (`97-99`).
  3. **`MAX_STAGED_PROBES` bypass, unbounded concurrent warm-stream spike & `2,000ms` budget overflow (`460-498, 720-839, 862-910`):**
     - `prepare_add_download` (`461-470`) only searches for non-browser entries to evict when `guard.len() >= MAX_STAGED_PROBES` (`8`), then unconditionally executes `guard.insert(...)` (`470`) even when all `8` slots are browser captures — breaching the `8 × 16 MiB` cap (`9 × 16 MiB = 144 MiB`).
     - `handoff_from_browser` (`720-737`) checks `staged_probes.len()` without reserving a slot, releasing the mutex before `probe_and_stream` (`751`). `N` concurrent ad-storm handoffs all pass line `722` and open `N` simultaneous TCP/TLS sockets + `N × 16 MiB` `BufferedProbeStream` RAM pumps before rejection at `863`. Moreover, line `721` counts manual previews toward the browser cap, causing manual previews to trigger `burst_limit_reached` (`fallback_to_browser: false`, `733`) and drop legitimate browser handoffs.
     - `BROWSER_PROBE_BUDGET` (`1,400ms`, `749-753`) bounds ONLY `probe_and_stream`, excluding `peek_stream_header` (`+120ms`, `812`), full-DB `check_duplicate` (`823`), SQLite `resolve_category_dir` (`829`), Win32 `free_disk_bytes` (`830`), and (on auto-start) synchronous FS/DPAPI/3× SQLite writes (`931-986`), allowing total latency to exceed the MV3 Extension's `2,000ms` `SafeSuggestGuard` and causing browser double-downloads.
  4. **Premature staged-entry destruction & lost-update / stale-event races (`528-553, 1437-1529`):**
     - `add_download` removes `staged_id` and emits `StagedDownloadsChanged` (`528-546`) BEFORE URL validation (`551`), `create_dir_all` (`577`), `safe_join` (`592`), or SQLite save (`664`); any validation or directory error destroys the live `16 MiB` warm stream and single-use download token irreversibly. If `staged_id` already expired (`removed == None`), `add_download` silently proceeds unauthenticated without staged cookies/headers while reusing `staged_id` as the new `DownloadId` (`553`).
     - `discard_all_staged_downloads` (`1437-1462`) drops `staged_probes.lock()` at `1448`, awaits `N` SQLite `secret_store.delete` calls (`1451-1453`), and then emits hardcoded `pending_count: 0` (`1456-1460`), overwriting UI state for any browser capture staged during cleanup.
     - `block_capture_host_and_discard` (`1485-1497`) executes an unlocked read-modify-write on `AppConfig` (`current()` -> clone -> `update_settings`), losing concurrent config updates, and accepts arbitrary malformed strings (spaces, paths, `"*"`, control chars) into `excluded_hosts` while publishing `StagedDownloadsChanged` unconditionally (`1522-1526`) even when `0` entries were removed.

### `C1-082`
- **Severity:** `P1 High`
- **Category:** `Async Runtime Starvation / 12 Synchronous Blocking Disk & Win32 Shell/COM Calls Directly on Tokio Worker Threads`
- **Location:** `crates/vortex-application/src/use_cases.rs:438,577,589,830,931,933,1311,1563,1565,1570,1586,1596,1618,1665` (cross-checked: `crates/vortex-platform/src/windows_os.rs:1002-1119`, `apps/desktop/src-tauri/src/commands.rs:478,495,510,532`)
- **Symbol:** `ApplicationService::{prepare_add_download, add_download, handoff_from_browser, check_duplicate, reveal_in_folder, open_downloaded_file, open_download_referrer, verify_download_checksum}`
- **Evidence & Defect Analysis:** Unlike `cmd_pick_folder` (`commands.rs:478`), which offloads blocking OS calls via `tokio::task::spawn_blocking`, `8` `pub async fn` methods in `use_cases.rs` execute synchronous blocking filesystem, Win32, and COM/Shell syscalls directly on Tokio async runtime workers:
  - Synchronous `std::fs::create_dir_all` (`577`, `931` — with `931` also swallowing failure via `let _ =` and omitting `FilenameSanitizer::safe_join`).
  - Synchronous `Path::exists()` inside unbounded collision loops (`589`, `933` — `2 × K` blocking `GetFileAttributesW` syscalls per collision chain), `check_duplicate` (`1311`), `reveal_in_folder` (`1563, 1565`), `open_downloaded_file` (`1586`), and `verify_download_checksum` (`1665`).
  - Synchronous Win32 `GetDiskFreeSpaceExW` (`platform.free_disk_bytes`) inside `prepare_add_download` (`438`) and live `handoff_from_browser` (`830`), stalling async workers on sleeping HDDs or unreachable SMB shares.
  - Synchronous Win32 STA COM initialization and shell launch (`CoInitializeEx(COINIT_APARTMENTTHREADED)` + `SHOpenFolderAndSelectItems` / `explorer.exe` spawn at `windows_os.rs:1015-1038`) inside `reveal_in_folder` (`1570`), polluting Tokio worker thread COM apartment state.
  - Synchronous Win32 `ShellExecuteW` (`windows_os.rs:1062, 1102` — blocking on SmartScreen, AV scans, UAC prompts, and browser launch) inside `open_downloaded_file` (`1596`) and `open_download_referrer` (`1618`).

### `C1-083`
- **Severity:** `P1 High`
- **Category:** `Correctness & Contract Drift / Checksum Verification State-Bypass & Resurrection, Unchecked File Open, Browser Metadata Drops & Protocol Policy Mismatch`
- **Location:** `crates/vortex-application/src/use_cases.rs:548-564,814-824,875,931-938,1577-1635,1646-1724` (cross-checked: `crates/vortex-platform/src/windows_os.rs:1087-1096`, `crates/vortex-storage/src/repos.rs:68-137`)
- **Symbol:** `ApplicationService::{verify_download_checksum, open_downloaded_file, open_external_url, open_download_referrer, add_download, handoff_from_browser}`
- **Evidence & Defect Analysis:**
  1. **`verify_download_checksum` state bypass, checkpoint overwrite & deletion resurrection (`1646-1724`):** Never checks `matches!(dl.state, DownloadState::Completed { .. })`. On an active/paused/failed download where a prior file exists at `final_path`, it hashes the stale file, emits `VerificationPassed`, and calls `download_repo.save(&dl)` (`1692`, triggering `replace_segments_in_tx` at `repos.rs:136`) — overwriting active checkpoints and state in SQLite. Across long multi-GiB hashes (`1678`), if `remove_download` deletes `dl` before hashing completes, `save(&dl)` (`1692`) resurrects the deleted SQLite record. When `matched == false` (`1701-1711`), any previously stored `verified_checksum: Some(...)` is never cleared, preserving a false verified badge on a tampered file.
  2. **`open_downloaded_file` missing completion guard (`1577-1597`):** Launches `final_path` via `ShellExecuteW` without verifying `matches!(dl.state, DownloadState::Completed { .. })`, opening stale or partially overwritten files under `overwrite_existing: true`.
  3. **`open_external_url` / `open_download_referrer` protocol drift (`1604-1635`):** `open_external_url` uses `FilenameSanitizer::validate_download_url` (`1632`, allowing `ftp://`/`ftps://`), directly contradicting its docstring (`1621`: `http`/`https`) and `windows_os.rs:1094` (`validate_http_url`, rejecting `ftp://`/`ftps://`). For FTP downloads lacking a referrer, `open_download_referrer` (`1617-1618`) passes `ftp://...` past `open_external_url` only to fail in `windows_os.rs` (or pass `ftp://` to non-Windows adapters).
  4. **Dropped browser filename/redirect metadata & uncanonicalized direct adds (`548-564, 814-824, 875, 938`):**
     - `add_download` (`558-560`) reads `s.info.suggested_filename` while ignoring `s.suggested_file_name`, discarding `cmd.suggested_name` captured by `handoff_from_browser` (`818`) whenever a user confirms a staged browser download with `cmd.file_name == None`.
     - `add_download` without `staged_id` never runs `UrlCanonicalizer::canonicalize` (unlike `prepare_add_download` at `395`), causing direct or post-expiry adds of supported viewer links (e.g., `pixeldrain.com/u/<id>`) to download HTML webpages.
     - `handoff_from_browser` passes `&cmd.url` to `check_duplicate` (`823`) and stores `cmd.url` (`875, 938`) rather than `probe_target` (`cmd.final_url`) / `info.final_url`, missing duplicates on redirected browser URLs.

### `C1-084`
- **Severity:** `P2 Medium`
- **Category:** `Architecture / #2 Repo God-File use_cases.rs (1,839 Prod LOC, 0 Tests), 3 Oversized Methods (>80 LOC), Monolithic Sprawl & Wall-Clock TTL Drift`
- **Location:** `crates/vortex-application/src/use_cases.rs:1-1839`, `crates/vortex-application/src/lib.rs:1-131`
- **Symbol:** `use_cases.rs`, `ApplicationService`, `handoff_from_browser`, `add_download`, `prepare_add_download`, `summarize_browser_staged`
- **Evidence & Defect Analysis:**
  - `use_cases.rs` spans **`1,839` Prod LOC with `0` inline unit tests** (and `0` `use_cases` integration tests in `crates/vortex-application/tests/`) — the **#2 largest file in the repository** (`#1` production Rust file, `2.83×` the `650` LOC God-File threshold).
  - `ApplicationService` (`293-313`) bundles **`19` fields** (12 required ports, 2 optional ports, `LinkRefreshCoordinator`, `AtomicU64`, and 3 `AsyncMutex` state machines) and **`59` `pub fn` methods** across 4 modules covering 9+ orthogonal bounded contexts, initialized via an `11`-argument constructor (`324-359`, `#[allow(clippy::too_many_arguments)]`) that silently defaults `queue_repo` to `InMemoryQueueRepository` (`343`).
  - **`3` methods exceed the `> 80` LOC limit** (all suppressing `#[allow(clippy::too_many_lines)]`): `handoff_from_browser` (`692-995`, **`304` LOC**), `add_download` (`523-680`, **`158` LOC**), and `prepare_add_download` (`386-516`, **`131` LOC**); `verify_download_checksum` sits at `79` LOC (`1646-1724`).
  - Non-monotonic wall-clock `now_unix_ms()` drives TTL expiry and eviction ordering across `StagedProbeEntry` (`456, 465, 846, 1775, 1811`) and `PendingDeletionEntry` (`1071, 1114`), ignoring the monotonic `seq: u64` field already stored on `StagedProbeEntry` (`144`) and allowing NTP clock steps to stall or prematurely expire TTLs. `recent_handoff_timestamps` (`848-858`) grows uncapped during concurrent bursts and is never pruned while idle.

### `C1-085`
- **Severity:** `P2 Medium`
- **Category:** `Performance & Algorithmic Complexity / O(N) Full-DB Scans on list/search/check_duplicate, Per-Query nucleo Matcher Rebuilds & O(N) Snapshot Cloning`
- **Location:** `crates/vortex-application/src/use_cases.rs:1162-1313,1753-1770,1825-1828`
- **Symbol:** `ApplicationService::{list_downloads, get_download_details, search_downloads, check_duplicate, live_snapshot_map}`, `normalize_url_key`
- **Evidence & Defect Analysis:**
  1. **`search_downloads` (`1243-1276`):** Every query invokes `list_downloads(None)` (full `O(N)` SQLite `downloads` + `segments` scan + `N` `DownloadSummaryDto` allocations + live snapshot map + write side-effect `purge_expired_deletions`), allocates a brand-new `nucleo_matcher::Matcher::new(...)` (`1254` — heavy internal DP/SIMD buffers rebuilt on every keystroke), and runs `O(N log N)` sorting.
  2. **`check_duplicate` (`1282-1313`):** Executed on every `prepare_add_download` and inside live `handoff_from_browser`: loads **all** historical downloads and completed segment rows via `download_repo.list_all` (`1288`), then builds **two `AHashMap`s** (`by_url` and `by_name`, `1289-1290`) with `2N–3N` heap `String` allocations (`normalize_url_key` + `file_name.to_lowercase()`) purely to perform **1 lookup** (`O(N)` DB I/O + `O(N)` hash table build + `O(N)` heap allocations per check). Key overwrites (`1293-1297`) allow older failed entries to shadow completed records, and case-sensitive lookup (`1301-1303`) fails to match scheme/host case variants (`HTTPS://CDN.EXAMPLE.COM/...`), diverging from `contains_staged_url`'s `eq_ignore_ascii_case` (`1766`).
  3. **`list_downloads` (`1162-1202`):** Allocates and constructs `DownloadSummaryDto` for every SQLite row BEFORE applying `filter` (`state_slug`/`category_id`/`queue_id`, `1173-1198`), and executes destructive `purge_expired_deletions` (`1167`) inside a read query.
  4. **`get_download_details` (`1208-1235`):** Calls `self.engine.active_snapshots().await` (`1222`), cloning every active download's `ProgressSnapshotDto` (including `512`-byte `Vec<u8>` bin maps and `String`s) just to linearly scan for one `id_str`.

### `C1-086`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead/Unwired Public APIs, Redundant Secret-Store Deletes, Swallowed Errors, Lint Suppressions & Duplicate Module Exports (Sub-Batch 1I)`
- **Location:** `crates/vortex-application/src/lib.rs:8-18,30-69`, `crates/vortex-application/src/use_cases.rs:50-59,324,385,522,691,931,1001-1003,1059,1103,1113-1136,1150,1404-1421,1452,1519`
- **Symbol:** `ApplicationService::{start_download, purge_expired_deletions}`, `BROWSER_PROBE_BUDGET`, `UNDO_DELETE_WINDOW_MS`, `MAX_STAGED_PROBES`, `BURST_WINDOW_MS`
- **Evidence & Defect Analysis:**
  - **Dead / unwired `ApplicationService` methods (`0` production callers in `src-tauri/src` or `vortex-ipc/src` via `git grep`):**
    - `ApplicationService::start_download` (`use_cases.rs:1001-1003`): **`0` callers repo-wide** (exact duplicate alias of `resume_download` at `1025-1027`).
    - `ApplicationService::purge_expired_deletions` (`use_cases.rs:1113-1136`): **`0` external production callers** (invoked only internally inside `remove_download`/`list_downloads` and `1` test in `platform_and_cqrs.rs:525`).
  - **Dead / test-only public constants (`0` external production callers):** `BROWSER_PROBE_BUDGET`, `UNDO_DELETE_WINDOW_MS`, `BURST_WINDOW_MS` (`0` external callers), and `MAX_STAGED_PROBES` (test-only).
  - **No-op SQLite deletes, swallowed errors & lint suppressions:** Staged probes never persist secrets to `SecretStore`, yet `discard_staged_download` (`1421`), `discard_all_staged_downloads` (`1452`), and `block_capture_host_and_discard` (`1519`) execute redundant `secret_store.delete` SQLite queries while discarding errors via `let _ =` (contradicting `discard_staged_download`'s `# Errors` doc at `1404-1405`). `use_cases.rs` contains **`22`** `let _ =` discards (including operational failures at `931`, `1059`, `1103`, `1128-1132`, `1150`, `1421`, `1452`, `1519`) and **`4`** production `#[allow(clippy::...)]` attributes (`324`, `385`, `522`, `691`).
  - **Duplicate export surface (`lib.rs:8-18, 30-69`):** `pub mod use_cases`, `pub mod clipboard_monitor`, `pub mod link_refresh`, etc. expose all symbols under both module paths and crate-root re-exports.

---

## Sub-Batch 1J (`vortex-application`: `media_use_cases.rs`, `queue_use_cases.rs`, `link_refresh.rs`, `link_refresh_session.rs`, `clipboard_monitor.rs`, `tests/clipboard_monitor.rs`)

### `C1-087`
- **Severity:** `P0 Critical`
- **Category:** `Security & Data Integrity / Cross-Origin Probe Credential Exfiltration, Non-Atomic TH-28 Secret Wipe Before SQLite Commit & Uncancel-Safe 1,500ms Timeout Corruption in Link Refresh`
- **Location:** `crates/vortex-application/src/link_refresh.rs:161-194,202-295,369-410,476-515,530-536` (cross-checked: `crates/vortex-engine/src/worker/mod.rs:278,295-304`)
- **Symbol:** `ApplicationService::{submit_ipc_link_refresh_candidate, verify_and_apply_candidate, build_candidate_probe_request, rotate_origin_pinned_secrets}`, `candidate_probe_url`
- **Evidence & Defect Analysis:**
  1. **Cross-origin candidate probe credential exfiltration (`207, 376-377, 405-406, 530-536`):** When an IPC candidate supplies `cmd.url` (Origin `A`), a redirected `cmd.final_url` (Origin `B`), and Origin `A` `cmd.cookies`/`cmd.authorization`, `candidate_probe_url` (`530-536`) selects `cmd.final_url` (Origin `B`), and `build_candidate_probe_request` (`376-377, 405-406`) attaches `cmd.cookies`/`cmd.authorization` unconditionally without checking whether `cmd.final_url` matches `cmd.url`'s origin — leaking Origin `A` credentials to Origin `B` on the probe request.
  2. **Non-atomic `SecretStore` wipe/overwrite BEFORE SQLite persistence (`255-294, 476-515`):** Directly violating its docstring (`201`: `"without mutating .vortex, SecretStore, or SQLite on mismatch"`), `verify_and_apply_candidate` executes `rotate_origin_pinned_secrets` (`256` -> `secret_store.delete` at `490`/`510` and `secret_store.store` at `497`) BEFORE `download.apply_link_refresh` (`281`), `download_repo.save` (`283`), `event_repo.append` (`284`), and `engine.start_download` (`291`). Any subsequent failure (e.g., SQLite `BUSY`/disk-full error) permanently wipes or overwrites the download's DPAPI credentials with zero rollback. Furthermore, when `new_cookies`/`new_auth` are `None` and `probe_origin == old_origin` redirects to a third-party CDN `final_origin != old_origin` (`486-487, 509-511`), `origin_changed` evaluates `true` and deletes valid `old_origin` cookies.
  3. **Uncancel-safe `1,500ms` timeout mid-commit corruption (`170-193`):** `submit_ipc_link_refresh_candidate` wraps the entire `verify_and_apply_candidate` pipeline (probe + `64 KiB` read + DPAPI write + SQLite commit + engine start) in `tokio::time::timeout(1_500ms, ...)`. When the `1,500ms` timer expires and drops the future: (a) cancellation after `rotate_origin_pinned_secrets` (`265`) leaves `SecretStore` wiped/mutated while SQLite retains the old URL; (b) cancellation after `download_repo.save` (`283`) leaves SQLite mutated to `state = Probing` with no running actor while replying `fallback_to_browser: true ("probe_timeout")`, causing browser double-downloads alongside a permanently wedged SQLite record.

### `C1-088`
- **Severity:** `P1 High`
- **Category:** `Concurrency, Security & Stream Correctness / Unenforced LinkRefreshCoordinator Sessions, Concurrent Double-Actor File Corruption, Prefix-Read Edge Cases & Blocking ShellExecuteW`
- **Location:** `crates/vortex-application/src/link_refresh.rs:79,106-154,161-295,413-473,570-613`, `crates/vortex-application/src/link_refresh_session.rs:59-104` (cross-checked: `crates/vortex-ipc/src/link_refresh_rpc.rs:42-93`, `crates/vortex-engine/src/scheduler.rs:230-237`, `crates/vortex-engine/src/supervisor.rs:317,428-430`, `crates/vortex-domain/src/download.rs:528-533`)
- **Symbol:** `ApplicationService::{begin_link_refresh, apply_manual_link_refresh, submit_ipc_link_refresh_candidate, verify_and_apply_candidate, verify_candidate_prefix_bytes}`, `read_stream_slice`, `LinkRefreshCoordinator`
- **Evidence & Defect Analysis:**
  1. **Armed session registry completely unenforced (`link_refresh.rs:161-295`, `link_refresh_rpc.rs:42-93`):** Neither `submit_ipc_link_refresh_candidate`, `verify_and_apply_candidate`, nor `handle_link_refresh_candidate` EVER calls `self.link_refresh.get_active(download_id, now_ms)`. Consequently, the 10-minute session TTL (`LINK_REFRESH_SESSION_TTL_MS`), `cancel_link_refresh`, and `LinkRefreshSession`'s stored metadata (`expected_size`, `expected_mime`, `file_name`, `referrer_url`) are dead enforcement — any unrequested, expired, or cancelled IPC `linkRefresh.candidate` mutates SQLite/DPAPI and forcibly starts any refreshable download.
  2. **Concurrent candidate submission spawns duplicate `DownloadActor`s on the same `.vortex` file (`202-295`):** Zero per-`download_id` serialization lock guards `verify_and_apply_candidate`. Two concurrent candidates (e.g., rapid IPC candidates or IPC + manual paste) both pass `load_refreshable_download` (`209`), interleave `rotate_origin_pinned_secrets` (`256`) and `download_repo.save` (`283`) (pairing Candidate A's DPAPI secret with Candidate B's URL), and both call `engine.start_download` (`291`). Because `scheduler.submit` returns `SubmitDecision::StartNow` when `q.active.contains(&id)` (`scheduler.rs:230-237`), `supervisor.spawn_actor_now` (`supervisor.rs:317, 429`) overwrites `guard.active[id]` (orphaning Actor #1's control channel) and spawns Actor #2 writing concurrently to the exact same `.vortex` file.
  3. **`read_stream_slice` / `verify_candidate_prefix_bytes` edge cases & missing manual timeout (`132-154, 240-253, 413-473, 570-613`):**
     - Premature EOF `< 64 KiB` in `read_stream_slice` (`591`) returns `Ok((short_vec, ...))`, which `slices_equal_ct` (`463, 605`) misreports as permanent `ErrorCode::ResResourceChanged` (`"candidate bytes differ"`) rather than transient `NetConnectionLost`.
     - Zero-length chunks (`Some(Bytes::new())`) spin indefinitely in `while collected.len() < expected_len` (`578-593`), and `apply_manual_link_refresh` (`132-154`) imposes **zero timeout**, allowing a slow tarpit or empty-chunk stream to hang indefinitely while pinning a `16 MiB` `warm_stream`.
     - `info.final_url` is never re-validated with `FilenameSanitizer::validate_http_url` before passing to `open_range` (`451, 458`) or persisting (`271`). When `downloaded_bytes() == 0`, `verify_candidate_prefix_bytes` is skipped and `download.rs:528` leaves any prior `download.total_size: Some(...)` stale even when the refreshed target has a different length.
     - When `window.start() > 0` (`449-461`), `verify_and_apply_candidate` holds a live `16 MiB` `bytes=0-` `warm_stream` (`219`) open while opening a second `open_range` connection (`458`).
  4. **Blocking Win32 `ShellExecuteW` on Tokio worker & session eviction flaws (`link_refresh.rs:79`, `link_refresh_session.rs:59-103`):** `begin_link_refresh` (`79`) calls blocking `platform.open_url_in_browser` directly on an async worker. `LinkRefreshCoordinator` uses non-monotonic wall-clock `now_unix_ms` for 10-minute TTLs, silently evicts the oldest session at capacity `32` (`62-70`, breaking timestamp ties by randomized `AHashMap` order) without notifying UI/extension, and runs mutating `O(M)` `retain` under exclusive mutex locks even on reads (`get_active`, `active_count`).

### `C1-089`
- **Severity:** `P1 High`
- **Category:** `Concurrency & Data Corruption / Active-Download Checkpoint Rollback, Silent Actor Reversion, Non-Atomic Delete Split-Brain & Broken Queue Enforcement`
- **Location:** `crates/vortex-application/src/queue_use_cases.rs:53-58,73-244` (cross-checked: `crates/vortex-storage/src/repos.rs:68-138,709-730`, `crates/vortex-engine/src/supervisor_scheduler.rs:422-475`, `crates/vortex-engine/src/scheduler.rs:184-217,371-413`, `crates/vortex-engine/src/worker/mod.rs:392`, `crates/vortex-engine/src/worker/checkpoint.rs:359`, `crates/vortex-engine/src/worker/io_pipeline.rs:256`)
- **Symbol:** `ApplicationService::{delete_queue, assign_download_queue, set_download_priority, upsert_queue, start_queue, sync_queues_to_engine, list_queues}`, `InMemoryQueueRepository::delete`
- **Evidence & Defect Analysis:**
  1. **Checkpoint/completion rollback & Single-Writer violation (`155-208`):** `assign_download_queue` (`168-177`) and `set_download_priority` (`194-203`) execute direct `download_repo.find -> mutate -> download_repo.save`, bypassing `PersistenceActor`. Because `SqliteDownloadRepository::save` (`repos.rs:68-137`) overwrites `downloaded`, `state_slug`, `state_json`, and executes `replace_segments_in_tx` (`DELETE FROM segments` + re-insert), any concurrent checkpoint or completion committed by a running `DownloadActor` between `find` and `save` is silently erased/rolled back in SQLite.
  2. **Silent active-actor reversion, stale rate-limiter bucket & disabled-queue admission bypass (`155-208`):** `engine.move_download_to_queue` (`supervisor_scheduler.rs:458-464`) and `engine.set_download_priority` (`469-475`) update only `guard.waiting` and `guard.scheduler`, never the running `DownloadActor`'s owned `Download` or `SharedWorkerEnv.queue_id` (`io_pipeline.rs:256`). Consequently: (a) on next probe/retry/completion save (`worker/mod.rs:392`, `checkpoint.rs:359`), the actor overwrites SQLite with its stale `queue_id` and `priority`; (b) an active download moved to a rate-limited queue continues charging permits to its old queue bucket; (c) `assign_download_queue` never invokes `tick_scheduler` and `scheduler.rs:395-397` inserts active downloads into `new_q.active` even when `new_q.enabled == false`, out-of-window, or over `max_parallel`; and (d) concurrent `delete_queue` between `queue_repo.find` (`161`) and `download_repo.save` (`177`) persists the download into a deleted queue.
  3. **Non-atomic `delete_queue` split-brain & orphaned deleted `queue_id` (`53-57, 144-149`):** `delete_queue` mutates the live engine (`set_queue_speed_limit(None)` + `engine.remove_queue`, `146-147`) BEFORE calling `queue_repo.delete` (`148`). If SQLite fails, the queue is already erased from RAM while remaining on disk. Even on SQLite success, `run_remove_queue` (`supervisor_scheduler.rs:433-446`) never updates `guard.waiting[*].download.queue_id` or active actors' `download.queue_id`, causing waiting/active downloads to re-persist the deleted `queue_id` back into SQLite later. `InMemoryQueueRepository::delete` (`53-57`) never reassigns member downloads to `"main"`, contradicting docstring `139-140`.
  4. **`main` queue disabling, `start_queue` on disabled queues & redundant ticks (`73-137, 214-228`):** `upsert_queue` (`112-137`) permits setting `enabled: false` on `"main"` (stalling all default-queue adds), writes SQLite before `engine.sync_queue` with no rollback, calls `set_queue_speed_limit` redundantly before `sync_queue`, and invokes `tick_scheduler` twice (`132` inside `sync_queue` + `133` swallowing errors via `let _ =`). `start_queue` (`214-228`) never verifies `queue.enabled`, transitioning persisted downloads and returning `started > 0` while the disabled queue refuses admission. `sync_queues_to_engine` (`73-84`) runs `O(Q)` redundant `tick_scheduler` passes during startup, and `list_queues` (`90-105`) acquires `EngineSupervisor::inner` `Q` separate times, producing torn cross-queue counts.

### `C1-090`
- **Severity:** `P1 High`
- **Category:** `Correctness, Security & Architecture / Audio CategoryId "music" Routing Bug, Blocking Unvalidated create_dir_all, Unbounded Media Concurrency & Zero Download/UI Lifecycle Tracking`
- **Location:** `crates/vortex-application/src/media_use_cases.rs:22-130` (cross-checked: `crates/vortex-application/src/use_cases.rs:1737-1745`, `crates/vortex-domain/src/value_objects.rs:166`, `crates/vortex-storage/src/db.rs:447`, `crates/vortex-media/src/port_adapter.rs:248-464`, `apps/desktop/src-tauri/src/main.rs:414`)
- **Symbol:** `ApplicationService::{record_media_detected, inspect_media, dispatch_media_download}`
- **Evidence & Defect Analysis:**
  1. **Broken audio save-directory routing (`media_use_cases.rs:100-109`):** Audio formats (`audio`/`mp3`/`m4a`/`opus`) construct `CategoryId::new("music")?` (`105`), whereas the built-in audio category ID defined in `vortex-domain/src/value_objects.rs:166`, seeded in SQLite (`vortex-storage/src/db.rs:447`), and matched in `resolve_category_dir` (`use_cases.rs:1739`) is **`CategoryId::AUDIO = "audio"`**. Every audio media download misses both SQLite and the `CategoryId::AUDIO => "Audio"` branch, silently falling back to the root `default_download_dir`.
  2. **Synchronous blocking disk I/O & unvalidated `save_dir` / inputs (`41-120`):** `dispatch_media_download` calls synchronous blocking `std::fs::create_dir_all(&cmd.save_dir)` (`111`) directly on Tokio async worker threads without validating caller-supplied `cmd.save_dir` against UNC paths (`\\attacker\share` -> NTLM hash leak `TH-03`), path traversal, or `NUL` bytes. Both `inspect_media` (`41-66`) and `dispatch_media_download` (`74-130`) forward `cmd.cookies: Option<SecretString>` without any `TH-28` `origin_key` pin, never validate `cmd.top_level_site`, and leave `cmd.format_id` length/charset and `cmd.subtitle_langs` unbounded.
  3. **Detached untracked media jobs & unbounded concurrency (`22-34, 41-130`, `port_adapter.rs:265, 330, 433`):** `dispatch_media_download` never creates a `Download` row in `download_repo`, never integrates with `EngineControlPort`, `QueueRepository`, or `EventBus`, and enforces zero concurrency cap — allowing `N` rapid IPC `media.inspect` / `media.download` calls to spawn unbounded simultaneous `yt-dlp`/`ffmpeg` subprocesses and downloads that never appear in `list_downloads` and cannot be paused, resumed, cancelled, or rate-limited. `record_media_detected` (`22-34`) ignores `_trace_id`, mutates display `notice.title` through filename sanitization (`sanitize_untrusted`, rewriting empty titles to `"download.bin"`), and publishes `AppEvent::MediaDetected` to `0` production subscribers (`main.rs:414`).

### `C1-091`
- **Severity:** `P1 High`
- **Category:** `Correctness, Concurrency & Async Runtime / Dropped Clipboard URLs on OpenClipboard Contention, Blocking Win32 Calls on Tokio Workers, URL Normalization Mismatches & Premature LRU Poisoning`
- **Location:** `crates/vortex-application/src/clipboard_monitor.rs:41,50-81,83-145,203-264,268-354,380-436` (cross-checked: `crates/vortex-platform/src/clipboard.rs:259,286-290`, `crates/vortex-domain/src/clipboard.rs:15,83,101-133`)
- **Symbol:** `ClipboardMonitor::{seed_baseline, handle_config_update, poll_once}`, `ClipboardDigestLru`, `ApplicationService::is_active_queued_or_staged`, `spawn_clipboard_monitor_with_interval`
- **Evidence & Defect Analysis:**
  1. **Permanent clipboard URL loss on transient Win32 `OpenClipboard` contention (`204-209, 255-263`):** `poll_once` advances `self.last_seq = Some(seq)` (`259`) BEFORE calling `read_clipboard_unprotected_text` (`261-263`). When the copying application or clipboard manager briefly holds the Win32 clipboard lock right after `Ctrl+C`, `try_open()` (`vortex-platform/src/clipboard.rs:259`) returns `None`; `poll_once` exits early, and every subsequent `750ms` tick short-circuits on `self.last_seq == Some(seq)` (`256`), permanently dropping the URL. `seed_baseline` (`204-209`) has the symmetric defect, recording `last_seq` without seeding the baseline digest on transient lock contention.
  2. **Win32 `seq == 0` error ambiguity & blocking Win32 clipboard calls on Tokio workers (`204-208, 255-263, 391-432`):** `GetClipboardSequenceNumber()` returns `0` when `WINSTA_ACCESSCLIPBOARD` is unavailable (e.g., UAC/lock-screen/RDP transition), indistinguishable from a valid `0` sequence and from `PlatformIntegration`'s no-op default — causing spurious `N -> 0 -> N` re-reads across lock/unlock cycles. `seed_baseline`, `handle_config_update`, and `poll_once` all invoke synchronous Win32 `OpenClipboard`/`GetClipboardData`/`GlobalLock` directly on Tokio worker threads without `spawn_blocking`.
  3. **URL normalization mismatch (`50-81`, `use_cases.rs:1762-1770` vs `clipboard.rs:101-130`):**
     - `is_active_queued_or_staged` (`73, 78`) and `contains_staged_url` (`use_cases.rs:1766-1768`) compare full URLs using `.eq_ignore_ascii_case(...)`, causing false-positive duplicate suppression on distinct case-sensitive path/query IDs (e.g., YouTube `v=dQw4w9WgXcQ` vs `v=dqw4w9wgxcq`, or `/AbC.zip` vs `/abc.zip`).
     - Conversely, `normalize_compare_key` (`50-52`) only strips `#fragment` and trims, diverging from `ClipboardUrlClassifier::classify` (`clipboard.rs:101-130`, which serializes via `url::Url` + `UrlCanonicalizer`): copying `https://cdn.example.com/file.zip` misses active downloads stored with default port `:443`, and copying a canonicalized viewer URL (`pixeldrain.com/u/abc` -> `/api/file/abc?download`) misses active downloads stored under the raw URL.
  4. **Premature LRU poisoning, non-monotonic wall-clock TTL, unzeroized key & poll-loop defects (`41, 83-145, 268-343, 380-436`):**
     - `poll_once` inserts digests into the `120s` LRU (`274, 293`) BEFORE `duplicate_checker.is_active_queued_or_staged` (`337-343`); if a user copies an active/staged URL, cancels/discards it 5s later, and re-copies it, the LRU suppresses it for the remaining `115s` despite never emitting an event.
     - `ClipboardDigestLru` (`98-145`) drives TTL from wall-clock `now_unix_ms()` (backward clock steps freeze all entries), inserts `2` entries per whitespace/canonicalized URL (halving capacity from `64` to `32`), never zeroizes `key: [u8; 32]` on `Drop`, and falls back on RNG failure (`86-93`) to hashing two timestamp-based `TraceId`s.
     - `spawn_clipboard_monitor_with_interval` panics on `poll_interval == Duration::ZERO` (`398`) and resets `ticker` (`413, 428`) on every unrelated `AppConfig` update (starving polling during frequent config updates). `MAX_CLIPBOARD_UTF16_UNITS = 8,193` (`41`) allocates up to `24,579` UTF-8 bytes for 3-byte BMP scripts only to reject `> 8,192` bytes in `classify` (`clipboard.rs:83`).

### `C1-092`
- **Severity:** `P2 Medium`
- **Category:** `Performance, Architecture & Test Gaps / O(N) Full-DB Scan per Clipboard URL, Warn-Size link_refresh.rs (614 Prod LOC) & Severe Test Blind Spots Across Sub-Batch 1J`
- **Location:** `crates/vortex-application/src/clipboard_monitor.rs:55-81,250-354`, `crates/vortex-application/src/link_refresh.rs:1-632`, `crates/vortex-application/src/link_refresh_session.rs:131-170`, `crates/vortex-application/src/media_use_cases.rs:1-131`, `crates/vortex-application/src/queue_use_cases.rs:1-284`, `crates/vortex-application/tests/clipboard_monitor.rs:1-356`
- **Symbol:** `ApplicationService::is_active_queued_or_staged`, `link_refresh.rs`, `ApplicationService::verify_and_apply_candidate`, `ClipboardMonitor::poll_once`, `coordinator_enforces_ttl_expiry_and_bounded_capacity`, `tests/clipboard_monitor.rs`
- **Evidence & Defect Analysis:**
  1. **`O(N)` full-SQLite scan on every clipboard URL (`clipboard_monitor.rs:55-81`):** `ApplicationService::is_active_queued_or_staged` executes `download_repo.list_all(trace_id).await` (`61`, loading all historical downloads and completed segment rows into RAM while silently swallowing SQLite errors via `let Ok(...) else { return false; }`) on every eligible clipboard copy.
  2. **Warn-Size file & oversized methods (`link_refresh.rs`, `clipboard_monitor.rs`):** `link_refresh.rs` spans **`614` Prod LOC** (`WARN-SIZE`, `632` Total LOC) with `verify_and_apply_candidate` at **`94` LOC** (`202-295`, `> 80` LOC); `ClipboardMonitor::poll_once` (`clipboard_monitor.rs:250-354`) spans **`105` LOC** (`> 80` LOC).
  3. **Severe test coverage blind spots across `1J`:**
     - `media_use_cases.rs` (`131` Prod LOC) and `queue_use_cases.rs` (`284` Prod LOC) have **`0` tests** in `crates/vortex-application`.
     - `link_refresh.rs` (`614` Prod LOC) has only **`1` 12-line inline test** (`slices_equal_ct`, `620-631`).
     - `link_refresh_session.rs:137-169` (`coordinator_enforces_ttl_expiry_and_bounded_capacity`) inserts only **`1` session (`d1`)** — never exercising `MAX_ACTIVE_LINK_REFRESH_SESSIONS` (`32 -> 33`) eviction or `cancel()` despite its name.
     - `tests/clipboard_monitor.rs` (`356` Test LOC, `3` tests) mocks `ClipboardDuplicateChecker` with a toy `Vec<String>` (`152-173`), leaving `ApplicationService::is_active_queued_or_staged` completely untested; truncates by `.chars().take(...)` rather than UTF-16 code units (`94`); relies on flaky wall-clock `tokio::time::sleep(40ms / 50ms)` (`285, 294`); and has `0` tests for transient `OpenClipboard` failure, `seq == 0`/wraparound, `true -> false -> true` toggles, live `excluded_hosts`/`extensions` reload, `> 8 KiB` rejection, LRU poisoning before duplicate rejection, or `config_rx` channel closure.

### `C1-093`
- **Severity:** `P3 Low/Hygiene`
- **Category:** `Dead/Unwired Public APIs, Lint Suppressions & Swallowed Operational Errors (Sub-Batch 1J)`
- **Location:** `crates/vortex-application/src/queue_use_cases.rs:133,262-264`, `crates/vortex-application/src/link_refresh.rs:111-118,202-295,288,412,475`, `crates/vortex-application/src/link_refresh_session.rs:15-22,26-104`, `crates/vortex-application/src/clipboard_monitor.rs:32-41,61,148-157,380-436`
- **Symbol:** `ApplicationService::{tick_scheduler, active_link_refresh_session, verify_and_apply_candidate}`, `LinkRefreshCoordinator::{new, register, get_active, cancel, evict_expired, active_count}`, `LinkRefreshSession`, `LINK_REFRESH_SESSION_TTL_MS`, `MAX_ACTIVE_LINK_REFRESH_SESSIONS`, `LINK_REFRESH_CANDIDATE_BUDGET`, `ClipboardMonitor`, `spawn_clipboard_monitor_with_interval`, `CLIPBOARD_POLL_INTERVAL`, `CLIPBOARD_DEDUPE_CAPACITY`, `CLIPBOARD_DEDUPE_TTL_MS`, `MAX_CLIPBOARD_UTF16_UNITS`
- **Evidence & Defect Analysis:**
  - **Dead / unwired `ApplicationService` methods (`0` production callers in `src-tauri/src` or `vortex-ipc/src` via `git grep`):**
    - `ApplicationService::tick_scheduler` (`queue_use_cases.rs:262-264`): **`0` callers repo-wide**.
    - `ApplicationService::active_link_refresh_session` (`link_refresh.rs:111-118`): **`0` production callers** (`2` test assertions in `link_refresh_flow.rs:440, 467` only).
    - `ApplicationService::verify_and_apply_candidate` (`link_refresh.rs:202-295`): **`0` external production callers** (`pub` internal orchestrator called externally only by `1` test at `link_refresh_flow.rs:915`).
  - **Test-only / internal-only public exports (`0` external production callers):** `LinkRefreshCoordinator` (with `active_count` unit-test-only), `LinkRefreshSession`, `LINK_REFRESH_SESSION_TTL_MS`, `MAX_ACTIVE_LINK_REFRESH_SESSIONS`, `LINK_REFRESH_CANDIDATE_BUDGET`, `ClipboardMonitor`, `spawn_clipboard_monitor_with_interval`, `CLIPBOARD_POLL_INTERVAL`, `CLIPBOARD_DEDUPE_CAPACITY`, `CLIPBOARD_DEDUPE_TTL_MS`, and `MAX_CLIPBOARD_UTF16_UNITS`.
  - **Production lint suppressions & swallowed errors:** `link_refresh.rs` contains `2` production `#[allow(clippy::too_many_arguments)]` (`412`, `475`), `queue_use_cases.rs:133` swallows `engine.tick_scheduler` failures via `let _ =`, and `clipboard_monitor.rs:61` silently swallows `download_repo.list_all` errors.
