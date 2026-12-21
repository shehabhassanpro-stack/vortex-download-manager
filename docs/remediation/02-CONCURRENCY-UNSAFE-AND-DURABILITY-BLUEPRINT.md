# Blueprint 02 — Concurrency, `unsafe` FFI Soundness & Storage Durability (`Pass R2`)

- **Document ID:** `VORTEX-REM-2026-BP02`
- **Parent Master Plan:** `docs/remediation/00-MASTER-REMEDIATION-PLAN.md` (`VORTEX-REM-2026-MASTER`)
- **Authoring Pass:** `Pass R2` · Blueprint Key `02-CONCURRENCY-UNSAFE-AND-DURABILITY`
- **Status:** Normative Implementation Blueprint (Zero Production Source Edits in Planning Pass)
- **Owned Defect Scope:** **`64 / 64` Audited Defects** (`100.00%` parity — `0` missing, `0` unowned extras)
  - **By Severity:** **`19` `P0 Critical`** · **`38` `P1 High`** · **`6` `P2 Medium`** · **`1` `P3 Low / Hygiene`** (`57 / 57` `P0 + P1` covered by deterministic Red → Green regression specs in Section 4)
  - **By Audit Cluster:** Cluster 1: `20` · Cluster 2: `30` · Cluster 3: `11` · Cluster 4: `3` · Cluster 5: `0`
  - **By Remediation Wave:** Wave 1: `20` · Wave 2: `30` · Wave 3: `11` · Wave 4: `3` · Wave 5: `0`

> **Non-Negotiable Architectural Guardrails Enforced Throughout This Blueprint**
> 1. **5-Level Topological Crate DAG:** `Level 0` (`vortex-error`) → `Level 1A` (`vortex-observability`) / `Level 1B` (`vortex-domain`, zero I/O) → `Level 2` (`vortex-application`) → `Level 3` (`vortex-storage`, `vortex-io`, `vortex-engine`, `vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-ipc`, `vortex-platform`) → `Level 4` (`apps/bridge`, `apps/desktop/src-tauri`, `apps/desktop/ui`, `extension/`). No `Level 3` crate may depend on another `Level 3` crate; verified via `cargo run -p vortex-arch-check --locked`.
> 2. **`#![forbid(unsafe_code)]` Charter:** Preserved unconditionally in `vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-ipc`, `vortex-media`, and `vortex-proto-ftp`. Win32 `unsafe` FFI is strictly isolated to `vortex-platform` (OS threads, COM apartments, Named Pipes, Job Objects, Power/Shutdown, Top-Level Window message pump), `vortex-io` (Win32 IOCP overlapped disk dispatcher, NTFS sparse/volume syscalls), `vortex-storage` (DPAPI), `vortex-net/src/metrics.rs` (`WSAIoctl(SIO_TCP_INFO)`), and `apps/bridge` (`CancelIoEx` / Named Pipe client). Every `unsafe` block carries an explicit `// SAFETY:` proof of pointer validity, alignment, aliasing, handle lifetime, and thread affinity.
> 3. **Zero Panics, Zero Lock-Across-`.await` & Decomposition Ceilings:** Every modified or newly extracted production file stays `<= 650` Prod LOC (target `<= 450` Prod LOC) and every function stays `<= 80` LOC, with zero `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, or `await_holding_lock` violations.
> 4. **Error Taxonomy & Dependency Discipline:** Every error path maps exclusively to one of the 29 canonical `ErrorCode` variants in `crates/vortex-error/src/codes.rs`. Zero new third-party crates are added to `Cargo.toml`; only existing workspace crate feature flags (`tokio-util` `"codec"` for `vortex-ipc/server`, `windows-sys` `"Win32_System_JobObjects"` for `vortex-platform`) are enabled, keeping `vortex-bridge.exe` `100%` free of `tokio`, `tokio-util`, and `prost`.

---

## 1. Owned Defect Manifest (`64 / 64` IDs)

### 1.1 Wave × Severity × Subsystem Cross-Tabulation

| Subsystem Specification | Wave(s) | `P0` | `P1` | `P2` | `P3` | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **§2.1 Observability, Deterministic Time & Application Concurrency** | Wave 1 (`20`), Wave 3 (`1`) | 2 | 15 | 4 | 0 | **21** |
| **§2.2 Engine Actor Supervision, Lock-Ordering Lattice & Dual-Plane `EventBus`** | Wave 2 (`19`) | 7 | 10 | 1 | 1 | **19** |
| **§2.3 Win32 IOCP Overlapped Disk I/O, Volume Space Ledger, Sidecar Fencing & `failpoints`** | Wave 2 (`5`) | 1 | 4 | 0 | 0 | **5** |
| **§2.4 SQLite WAL Concurrency, Safe Self-Healing, Unified Sidecar Recovery & `ConfigManager`** | Wave 2 (`6`), Wave 3 (`1`) | 2 | 4 | 1 | 0 | **7** |
| **§2.5 Cancel-Safe IPC Framing, Per-Connection RPC Multiplexing & `vortex-bridge` `CancelIoEx`** | Wave 3 (`4`) | 2 | 2 | 0 | 0 | **4** |
| **§2.6 Win32 `unsafe` FFI Socket/Job-Object Ownership & Dedicated Power/MTA OS Threads** | Wave 3 (`4`) | 2 | 2 | 0 | 0 | **4** |
| **§2.7 Top-Level `WM_QUERYENDSESSION` Barrier, Tauri Lifecycle Drain & MV3 Hydration Gate** | Wave 3 (`1`), Wave 4 (`3`) | 3 | 1 | 0 | 0 | **4** |
| **Total Owned Defects (`02-CONCURRENCY-UNSAFE-AND-DURABILITY`)** | **Waves 1 – 4** | **19** | **38** | **6** | **1** | **64** |

---

### 1.2 Wave 1 Manifest — Foundations, Observability, Time & Application Coordination (`20` Defects: `2 P0`, `14 P1`, `4 P2`)

| Defect ID | Sev | Target File(s) & Audited Line Ranges | Root Cause Summary | Blueprint Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C1-007`** | `P2` | `crates/vortex-error/src/trace_id.rs:20-59` | `TraceId::new()` bypasses `Clock` (`Uuid::now_v7()`) and `TraceId::from_uuid` accepts `Uuid::nil()` (`00000000-...`). | §2.1.6 *(P2 — covered by unit invariants)* |
| **`C1-011`** | `P0` | `crates/vortex-observability/src/rotation.rs:146-260, 267-284` | `SizeRotatingFile::rotate` closes active log before synchronous `flate2` gzip compression; `ENOSPC` strands `file: None` and bricks future writes or retry-storms every line. | §2.1.1 · Test `W1-T01` (§4.1) |
| **`C1-012`** | `P1` | `crates/vortex-observability/src/logging.rs:95-153` | `enable_debug_mode` spawns detached `std::thread::sleep` threads with no `JoinHandle`, no generation counter (stale timer reverts freshly renewed 30m window), and `Instant + duration` panic overflow. | §2.1.3 · Test `W1-T02` (§4.1) |
| **`C1-013`** | `P1` | `crates/vortex-observability/src/logging.rs:102-146` | `set_filter("info")` leaves stale `debug_until` active; failed thread spawn leaves `debug_until = Some(...)`; `is_debug_mode_active()` mutates state via side-effecting write lock. | §2.1.3 · Test `W1-T03` (§4.1) |
| **`C1-015`** | `P1` | `crates/vortex-observability/src/logging.rs:188-357` | `NonBlockingLogSink` polls with `recv_timeout(50ms)` idle wakeups, blocks caller threads on `flush_tx.send` + `done_rx.recv_timeout(2s)` under disk stall, and spins an unbounded drain loop starving `Flush`/`Shutdown`. | §2.1.2 · Test `W1-T04` (§4.1) |
| **`C1-016`** | `P1` | `crates/vortex-observability/src/metrics.rs:60-112, 114-149` | Adjacent `AtomicU64` counters in `LatencyHistogram`/`LocalMetrics` suffer false sharing (`16x/sec * N` workers), torn non-atomic snapshot reads, and `Mutex<BTreeMap<String, u64>>` contention + heap allocation on hot error paths. | §2.1.4 · Test `W1-T05` (§4.1) |
| **`C1-017`** | `P1` | `crates/vortex-observability/src/logging.rs:15-17, 178-193`<br>`crates/vortex-observability/src/lib.rs:21-26` | `LogWorkerGuard` and `SinkLineWriter` are private (`struct`), preventing external callers from constructing `NonBlockingLogSink` or holding RAII flush guards directly. | §2.1.2 · Test `W1-T06` (§4.1) |
| **`C1-018`** | `P2` | `crates/vortex-observability/src/logging.rs:256-310` | `SinkLineWriter::drop` allocates temporary `String` + runs full JSON/regex redaction synchronously on the caller's Tokio worker thread before channel enqueue. | §2.1.2 *(P2 — benchmarked in Wave 1 exit)* |
| **`C1-019`** | `P2` | `crates/vortex-observability/src/metrics.rs:94-205`<br>`apps/desktop/src-tauri/src/bootstrap.rs:358-359` | `LocalMetrics` is only instantiated as a dead throwaway default in `bootstrap::wired_layers()`; wrapping `fetch_add` lacks saturating semantics and metrics are omitted from diagnostics. | §2.1.4 *(P2 — wired into runtime & diagnostics)* |
| **`C1-028`** | `P1` | `crates/vortex-observability/src/flight_recorder.rs:91-125, 198-218`<br>`crates/vortex-observability/src/logging.rs:373-388` | `FlightRecorder` caps event count (`2,000`) with zero byte cap (`50+ MiB` RSS blowup), runs synchronously under global `reload::Layer` (`TRACE` overhead), overwrites leaf `trace_id` with outer span's, and ignores `Layer::on_record`. | §2.1.5 · Test `W1-T07` (§4.1) |
| **`C1-029`** | `P1` | `crates/vortex-observability/src/flight_recorder.rs:116-143, 200-222` | `FlightRecorder::dump_jsonl` performs synchronous `File::create` + `write_all` on caller threads without temp-rename atomicity or `sanitize_path_for_export`; `EventFieldVisitor::record_debug` heap-allocates `format!("{value:?}")` for primitives. | §2.1.5 · Test `W1-T08` (§4.1) |
| **`C1-038`** | `P1` | `crates/vortex-domain/src/clock.rs:17-121`<br>`crates/vortex-domain/src/events.rs:24-39`<br>`crates/vortex-domain/src/value_objects.rs:28-56` | `SystemClock` collapses pre-1970 timestamps to `0` via unsigned `duration_since(UNIX_EPOCH)`; `FakeClock::advance_ms` updates wall/mono non-atomically with wrapping overflow; `EventId::new` and `DownloadId::new` bypass `Clock` via `Uuid::now_v7()`. | §2.1.6 · Test `W1-T09` (§4.1) |
| **`C1-039`** | `P1` | `crates/vortex-domain/src/value_objects.rs:197-205`<br>`crates/vortex-domain/src/download.rs:124-130` | `ByteRange::new` fabricates `TraceId::new()` via `SystemTime` inside pure domain validation, breaking `Clock` determinism and discarding the caller's active correlation `TraceId`. | §2.1.6 · Test `W1-T10` (§4.1) |
| **`C1-080`** | `P0` | `crates/vortex-application/src/use_cases.rs:582-691` | `pending_deletions` uses wall-clock `now_unix_ms() + 6_000`, leaks abandoned entries forever, races file deletion against unawaited async `engine.cancel`, and deletes DPAPI secrets before `download_repo.delete` commits. | §2.1.7 · Test `W1-T11` (§4.1) |
| **`C1-081`** | `P1` | `crates/vortex-application/src/use_cases.rs:1508-1565, 1617-1695` | `resolve_non_colliding_name` queries `Path::exists()` on Tokio threads and misses queued/staged target names; `peek_stream_header` swallows probe errors; staged downloads reserve `0` disk bytes; `probe_and_stream(1200ms) + peek(800ms)` breaches `1.5s` handoff SLA. | §2.1.8 · Test `W1-T12` (§4.1) |
| **`C1-082`** | `P1` | `crates/vortex-application/src/use_cases.rs:437-460, 616-625, 767-848, 1020-1064, 1545-1560` | 12 synchronous `std::fs` (`create_dir_all`, `exists`, `remove_file`, `canonicalize`) and Win32 Shell (`ShellExecuteW`, `SHOpenFolderAndSelectItems`) calls execute directly inside `async fn` methods on Tokio worker threads. | §2.1.9 · Test `W1-T13` (§4.1) |
| **`C1-088`** | `P1` | `crates/vortex-application/src/link_refresh.rs:191-505`<br>`crates/vortex-application/src/link_refresh_session.rs:101-130` | `apply_refreshed_link` fails to reject active downloads, races concurrent refreshes on the same `download_id`, uses `8s` automated timeout on interactive `manual_url`, and misclassifies premature short reads (`0 < n < 64 KiB`) as `ResResourceChanged` instead of `NetConnectionLost`. | §2.1.10 · Test `W1-T14` (§4.1) |
| **`C1-089`** | `P1` | `crates/vortex-application/src/queue_use_cases.rs:58-225` | `assign_download_queue`/`set_download_priority` read-modify-write SQLite directly bypassing `PersistenceActor` (overwriting live `SegmentMap` checkpoints), fail to notify active actors, allow disabling `"main"` queue, and mutate engine state before DB commit in `delete_queue`. | §2.1.11 · Test `W1-T15` (§4.1) |
| **`C1-091`** | `P1` | `crates/vortex-application/src/clipboard_monitor.rs:189-378` | `ClipboardMonitor` commits `last_seq = seq` before reading clipboard (`ERROR_ACCESS_DENIED` lock drops URL permanently), blocks Tokio on Win32 `OpenClipboard`, lowercases case-sensitive URL paths, poisons LRU before active-download check, and calls `list_all()` every poll. | §2.1.12 · Test `W1-T16` (§4.1) |
| **`C1-092`** | `P2` | `crates/vortex-application/src/link_refresh_session.rs:1-170`<br>`crates/vortex-application/src/queue_use_cases.rs:1-284`<br>`crates/vortex-application/src/clipboard_monitor.rs:384-436` | Zero unit tests in `link_refresh_session.rs` and `queue_use_cases.rs`; `clipboard_monitor.rs` tests cover only helper functions without testing `ClipboardMonitor::poll_once` concurrency/lock-retry behavior. | §2.1.10 – §2.1.12 *(P2 — unit test suites added)* |

---

### 1.3 Wave 2 Manifest — Engine Actor Supervision, Win32 IOCP Disk I/O & SQLite WAL Durability (`30` Defects: `9 P0`, `18 P1`, `2 P2`, `1 P3`)

| Defect ID | Sev | Target File(s) & Audited Line Ranges | Root Cause Summary | Blueprint Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C2-001`** | `P0` | `crates/vortex-engine/src/supervisor.rs:116-143, 275-282, 344-354` | Actor Reaper task synchronously awaits `spawn_tx.send(...).await` on a bounded 128-slot channel that ONLY the Reaper task drains — instant self-deadlock whenever `> 128` downloads queue up and drain concurrently. | §2.2.2 · Test `W2-T01` (§4.2) |
| **`C2-002`** | `P0` | `crates/vortex-engine/src/supervisor.rs:208-291`<br>`crates/vortex-engine/src/supervisor_scheduler.rs:85-103` | `EngineSupervisor::start_or_resume` releases `self.inner` mutex across `download_repo.find_by_id().await` before checking `active_actors`, spawning duplicate concurrent `DownloadActor`s that corrupt `.vortex` and `.vortex.meta`. | §2.2.3 · Test `W2-T02` (§4.2) |
| **`C2-006`** | `P1` | `crates/vortex-engine/src/supervisor.rs:242-358` | `MultiQueueScheduler::request_start` marks download `active` in step 3 before `download_repo.find_by_id` in step 4; missing/terminal DB rows or shutdown races permanently leak queue/global concurrency slots and `sleep_guard`. | §2.2.3 · Test `W2-T03` (§4.2) |
| **`C2-007`** | `P1` | `crates/vortex-engine/src/actors.rs:58-216`<br>`crates/vortex-engine/src/supervisor.rs:104-114` | `PersistenceActor` task `JoinHandle` is discarded on spawn (`tokio::spawn` detached); `shutdown_gracefully` never flushes/joins `PersistenceActor` before `PRAGMA wal_checkpoint(TRUNCATE)`; `PersistenceCmd` lacks `SaveDownload`/`UpdateQueueAndPriority`. | §2.2.4 · Test `W2-T04` (§4.2) |
| **`C2-008`** | `P1` | `crates/vortex-engine/src/supervisor.rs:116-143, 297-313, 558-595` | `Arc<EngineSupervisor>` reference cycle with detached Reaper task leaks entire engine graph if dropped without `shutdown_gracefully`; `shutdown_gracefully` allocates full budget to actors, leaving `0ms` for `PersistenceActor` drain and lacking `hard_kill` fallback. | §2.2.4 · Test `W2-T05` (§4.2) |
| **`C2-009`** | `P1` | `crates/vortex-engine/src/actors.rs:15-56` | Single 1,024-slot `tokio::sync::broadcast` mixes `10 Hz` `ProgressBatch` frames with critical `Domain` / `BringToFront` / `StagedDownloadsChanged` lifecycle events; a 100s WebView2 stall evicts lossless lifecycle transitions via ring buffer `Lagged`. | §2.2.5 · Test `W2-T06` (§4.2) |
| **`C2-014`** | `P0` | `crates/vortex-engine/src/scheduler.rs:212-304, 336-352, 417-424` | `MultiQueueScheduler::upsert_queue` resets `active_ids` to empty when updating an active queue (bypassing `max_concurrent` and stranding `total_active` > 0 forever); `delete_queue` leaks `active_ids.len()` from `total_active`; `remove_download` drops `waiting` items; `tick` advances `last_schedule_minute` when `!action_changed`. | §2.2.3 · Test `W2-T07` (§4.2) |
| **`C2-015`** | `P0` | `crates/vortex-engine/src/worker/mod.rs:344-428`<br>`crates/vortex-engine/src/worker/session.rs:195-248` | `ctrl_rx.recv()` inside `tokio::select! { biased; }` matches `None` immediately without breaking when `EngineSupervisor` drops `ctrl_tx`, spinning a `100%` CPU infinite busy-loop (`Burst` interval ticks compound the livelock). | §2.2.6 · Test `W2-T08` (§4.2) |
| **`C2-017`** | `P1` | `crates/vortex-engine/src/worker/session.rs:230-250`<br>`crates/vortex-engine/src/supervisor_scheduler.rs:346-359` | `platform.is_metered_connection()` executes synchronous COM `CoInitializeEx` + `CoCreateInstance(CLSID_NetworkListManager)` + RPC `GetCost` every 1,000ms per active download on Tokio worker threads; `pausing_for_hold` stays stuck `true` if `pause()` fails transiently. | §2.2.10 · Test `W2-T09` (§4.2) |
| **`C2-020`** | `P1` | `crates/vortex-engine/src/supervisor.rs:413-485`<br>`crates/vortex-engine/src/supervisor_scheduler.rs:163-312` | `EngineSupervisor::cancel` leaks `.vortex`/`.vortex.meta` when download has no live actor; `send_control` swallows `3s` timeout as `Ok(())`; `stop_queue` and `pause_all` serialize `3s` per actor sequentially (`24s+`); `start_queue` scans `list_all()` linearly. | §2.2.9 · Test `W2-T10` (§4.2) |
| **`C2-022`** | `P1` | `crates/vortex-engine/src/worker/scaling.rs:30-90` | `WorkerLiveTracker` uses non-atomic multi-word `Relaxed` loads/stores (torn `(offset, speed)` reads skewing tail-stealing), wall-clock `now_unix_ms` (NTP step freezes/spikes EWMA speed), and blind `min_rtt_us.store` overwriting true minimum RTT. | §2.2.11 · Test `W2-T11` (§4.2) |
| **`C2-030`** | `P0` | `crates/vortex-engine/src/worker/session.rs:208-210, 495-505` | `run_active_session` exits `select!` on `Cancel`/`Pause` and awaits `join.await` for all workers BEFORE dropping or draining `256`-slot `report_rx`; workers blocked in `report_tx.send(...).await` deadlock forever against `join.await`. | §2.2.6 · Test `W2-T12` (§4.2) |
| **`C2-031`** | `P0` | `crates/vortex-engine/src/worker/mod.rs:307-315, 513-536, 560-611` | `UX-M10` offline freeze sets `attempt` loop without transitioning `Downloading -> RetryScheduled/Probing`, failing FSM invariant on `BeginProbe`; closed `ctrl_rx` zero-spins retry backoff sleep; `finalize_completed_download` error leaves state in `PostProcessing` where `Fail`/`ScheduleRetry`/`RequireAttention` are rejected. | §2.2.7 · Test `W2-T13` (§4.2) |
| **`C2-032`** | `P0` | `crates/vortex-engine/src/worker/io_pipeline.rs:88-167`<br>`crates/vortex-engine/src/worker/range_loop.rs:297-315` | `WorkerWriteQueue::await_oldest` leaves `inflight[1]` (offset `X + 2 MiB`) running when `inflight[0]` (offset `X`) fails disk I/O, advancing `committed_cursor` over an unwritten `2 MiB` zero hole; unknown-size single-stream retries fail to truncate/reset `SegmentMap` to byte `0`. | §2.2.8 · Test `W2-T14` (§4.2) |
| **`C2-035`** | `P1` | `crates/vortex-engine/src/worker/checkpoint.rs:41-116`<br>`crates/vortex-engine/src/worker/session.rs:495-527`<br>`crates/vortex-engine/src/worker/mod.rs:265-270` | Detached `CheckpointCoordinator::trigger_background` task outlives actor exit, racing stale snapshot `S_bg` over final `Completed`/`Paused` `S_final` in SQLite and writing resurrected `.vortex.meta` after `Cancel`; `Pause` swallows DB error; `checkpoint_interval_secs` clamped to `<= 2s`. | §2.2.8 · Test `W2-T15` (§4.2) |
| **`C2-036`** | `P1` | `crates/vortex-engine/src/worker/mod.rs:177-288, 396-403` | `probe_and_stream` runs outside `ctrl_rx` cancellation select; disk reservation `reserve(needed)` has no RAII release guard on cancel/fail/early return; `FallbackToBrowser` transitions to terminal `Failed` instead of `NeedsAttention`; `attempt` never resets after forward byte progress; `UX-M03` size change checked after `CompleteProbe` strips `completed` ranges. | §2.2.7 · Test `W2-T16` (§4.2) |
| **`C2-040`** | `P3` | `crates/vortex-engine/src/lib.rs:30`<br>`crates/vortex-engine/src/supervisor.rs:93`<br>`crates/vortex-engine/src/worker/mod.rs:75, 121` | Test-only fault-injection closure `MidCheckpointHook` pollutes public production APIs of `EngineSupervisor::start` and `EngineContext` instead of compile-gated `#[cfg(feature = "failpoints")]` hooks. | §2.2.12 & §2.3.5 *(P3 — removed from prod API)* |
| **`C2-041`** | `P1` | `crates/vortex-engine/tests/*.rs` (`5` integration suites) | Engine integration tests drop `EngineSupervisor` and `TestLabServer` without calling `shutdown_gracefully`, stranding background Tokio tasks/handles across parallel tests, plus sleeping on wall-clock delays. | §2.2.12 · Test `W2-T17` (§4.2) |
| **`C2-043`** | `P2` | `crates/vortex-engine/src/scheduler.rs`<br>`crates/vortex-engine/src/supervisor_scheduler.rs`<br>`crates/vortex-engine/src/worker/{checkpoint.rs, io_pipeline.rs}` | Four critical concurrency modules (`scheduler.rs`, `supervisor_scheduler.rs`, `checkpoint.rs`, `io_pipeline.rs` — `1,984` combined LOC) have zero dedicated unit tests for edge transitions and write-pipeline error recovery. | §2.2.3 & §2.2.8 *(P2 — dedicated unit test suites)* |
| **`C2-044`** | `P0` | `crates/vortex-io/src/sink.rs:88-115, 378-467, 811-843` | `OverlappedEventPool` passes stack-local `OVERLAPPED` + borrowed buffer slice to `WriteFile` and drops them on `spawn_blocking`/future cancellation while the NT kernel still writes asynchronously (stack memory corruption / UAF), passes non-null `&mut written` on `FILE_FLAG_OVERLAPPED`, recycles non-reset `hEvent`s after `ERROR_IO_PENDING` errors, misses `GetLastError()` on `GetCompressedFileSizeW == INVALID_FILE_SIZE`, and closes `File` before `sync_data()`. | §2.3.1 · Test `W2-T18` (§4.2) |
| **`C2-046`** | `P1` | `crates/vortex-io/src/sink.rs:514-605, 675-781` | Concurrent `write_sidecar` calls collide on identical `.vortex.meta.tmp` path and race out-of-order snapshots (including post-`finalize()` resurrection on Windows); `verify_hash` races `finalize()`; `read_at` allows unbounded allocation without `FILE_SHARE_READ \| FILE_SHARE_WRITE`. | §2.3.2 · Test `W2-T19` (§4.2) |
| **`C2-047`** | `P1` | `crates/vortex-io/src/space.rs:78-112, 165-351, 412-437`<br>`crates/vortex-io/src/sink.rs:116-143` | `volume_key` groups all NTFS folder mount points under `"C:"`, misparses `\\?\UNC\server\share`, collapses all POSIX mounts to `"/"`, checks `"FAT"` (`4 GiB - 1`) before `"FAT16"` (`2 GiB - 1`), checks `GetDiskFreeSpaceExW` outside `reservations` lock (TOCTOU oversubscription), maps `NotFound`/`InvalidInput` to `DiskFileLocked`, and `LowDiskSpace` event has no engine auto-pause subscriber. | §2.3.3 · Test `W2-T20` (§4.2) |
| **`C2-048`** | `P1` | `crates/vortex-io/src/integrity.rs:84-169` | `IntegrityVerifier::verify_file` ignores actor `CancellationToken`, saturates all CPU cores via unbounded concurrent `blake3::Hasher::update_rayon` runs, and allocates fresh `4 MiB`/`2 MiB` heap buffers per call. | §2.3.4 · Test `W2-T21` (§4.2) |
| **`C2-050`** | `P1` | `crates/vortex-io/src/failpoints.rs:1-99`<br>`crates/vortex-io/src/lib.rs:28-30` | Global failpoint registry (`FAILPOINT_FAST_ACTIVE` + `OnceLock<Mutex<HashMap>>`) is unconditionally compiled and exported in release binaries, uses `Ordering::Relaxed` unsynchronized with map mutations, and races across parallel tests via process-global `clear_all()`. | §2.3.5 · Test `W2-T22` (§4.2) |
| **`C2-053`** | `P0` | `crates/vortex-storage/src/db.rs:78-119, 136-184, 349-413` | `verify_file_integrity` opens SQLite with `0ms` busy timeout and classifies transient `SQLITE_BUSY`/`SQLITE_LOCKED` as corruption, renaming a healthy user `vortex.db` to `.corrupt` and wiping state; `create_verified_backup` writes `.db.bak` non-atomically without `sync_all()`; backup discovery sorts timestamps lexicographically instead of `u64`. | §2.4.1 · Test `W2-T23` (§4.2) |
| **`C2-055`** | `P1` | `crates/vortex-storage/src/db.rs:415-503` | `recover_sidecars` uses `INSERT OR REPLACE` (clobbering healthy backup rows with older `.vortex.meta`), imports sidecars whose `.vortex` data file is missing, scans only top-level depth-1 directories (missing category subfolders), and skips `TH-29` path containment validation. | §2.4.3 · Test `W2-T24` (§4.2) |
| **`C2-056`** | `P1` | `crates/vortex-storage/src/db.rs:84-99, 241-340`<br>`crates/vortex-storage/src/repos.rs:208-246` | Single `Arc<Mutex<Connection>>` serializes all read queries behind write transactions despite WAL mode; startup `PRAGMA integrity_check` + `rusqlite::backup::Step` runs synchronously on async caller; `seed_defaults_sync` runs `~32` autocommit fsyncs without transaction; `max_chunk_lease_bytes` is dropped on restart; `list_all`/`list_by_queue` executes `N + 1` segment `SELECT`s. | §2.4.2 · Test `W2-T25` (§4.2) |
| **`C2-057`** | `P1` | `crates/vortex-storage/src/repos.rs:200-358, 829-858` | Raw SQLite type errors in `decode_download_row` abort `list_all()` via `?` instead of Poison-Pill quarantining the bad row; `quarantined_counter` resets to `0` on restart; `save` fails to reset `quarantined = 0`; `list_for_download` orders exclusively by wall-clock `occurred_at_ms ASC` without `rowid` tie-breaker or `DESC` indexing. | §2.4.4 · Test `W2-T26` (§4.2) |
| **`C2-058`** | `P1` | `crates/vortex-storage/src/config_manager.rs:46-184` | `ConfigManager::update` executes unlocked concurrent read-modify-write + fixed `config.toml.tmp` collision + `std::fs` on Tokio threads; recovery overwrites healthy `config.toml.bak` with defaults; `build_documented_toml` omits 5 persisted `AppConfig` fields (`warm_instant_webview`, `allow_private_network`, `enable_http2`, `clipboard_monitor_enabled`, `clipboard_auto_stage`); future `schema_version > CURRENT` silently downgrades. | §2.4.5 · Test `W2-T27` (§4.2) |
| **`C2-059`** | `P2` | `crates/vortex-storage/src/db.rs:241-294`<br>`crates/vortex-storage/src/repos.rs:629-653` | `download_segments`, `download_events`, and `download_secrets` lack `ON DELETE CASCADE`, requiring 4 manual `DELETE` statements and allowing orphan child rows on direct SQL cleanup. | §2.4.2 *(P2 — `schema v3` migration with `ON DELETE CASCADE`)* |

---

### 1.4 Wave 3 Manifest — Cancel-Safe IPC, `CancelIoEx`, Win32 FFI Ownership & `WM_QUERYENDSESSION` (`11` Defects: `6 P0`, `5 P1`)

| Defect ID | Sev | Target File(s) & Audited Line Ranges | Root Cause Summary | Blueprint Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C3-002`** | `P0` | `crates/vortex-net/src/metrics.rs:94-224`<br>`crates/vortex-net/src/connector.rs:391-486`<br>`crates/vortex-net/src/client.rs:702-753` | `SocketMetricsProbe` copies raw Win32 `SOCKET` integer (`AsRawSocket`) with no lifetime guard; once the hyper driver task closes the `TcpStream` (`closesocket`), `BufferedProbeStream::transport_metrics()` invokes `WSAIoctl(SIO_TCP_INFO)` on a closed/recycled OS socket descriptor (UB / cross-connection RTT corruption), checks `bytes_returned == 0` instead of `>= size_of::<TCP_INFO_v1>()`, discards `TCP_INFO_v0.MinRttUs`, and fails to feed `SIO_TCP_INFO` samples into `WindowedMinFilter`. | §2.6.1 · Test `W3-T01` (§4.3) |
| **`C3-033`** | `P0` | `crates/vortex-media/src/ytdlp.rs:170-222, 424-480` | `yt-dlp.exe` (PyInstaller bootloader + child Python worker) runs without a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), orphaning child processes on cancel/timeout/crash; `TH-27` `16 MiB` stdout overflow waits full `20s` without killing child; `stdout_task`/`stderr_task` leak on drop; `ensure_verified_ytdlp` runs sync SHA-256 on Tokio and triggers unnecessary `ffmpeg.exe` download. | §2.6.2 · Test `W3-T02` (§4.3) |
| **`C3-056`** | `P0` | `crates/vortex-ipc/src/server.rs:151-190, 540-578` | `read_async_frame` executes two sequential `reader.read_exact(...).await` calls inside `tokio::select! { biased; event_rx.recv() => ... }`; any outbound `EventBus` push while `read_exact` has buffered partial bytes cancels `read_async_frame`, permanently desynchronizing the byte stream; `RecvError::Lagged` terminates the IPC client loop instead of resyncing. | §2.5.1 · Test `W3-T03` (§4.3) |
| **`C3-057`** | `P0` | `apps/bridge/src/main.rs:256-360` | When `vortex.exe` crashes or restarts, `pipe_to_stdout_worker` exits on EOF while `main` stays blocked indefinitely in `io::stdin().lock().read_exact(4)` until the browser closes the Native Messaging port; conversely, on `stdin` EOF `t.join()` hangs up to `5s` if `pipe_reader` is mid-read without `CancelIoEx`. | §2.5.4 · Test `W3-T04` (§4.3) |
| **`C3-063`** | `P1` | `crates/vortex-ipc/src/server.rs:84-215` | `spawn_ipc_server` aborts the entire Named Pipe accept loop forever on a single transient `create_instance` error; `serve_ipc_stream` processes RPCs strictly sequentially per connection (a `20s` `media.inspect` blocks `< 1.5s` `download.handoff`s over the shared `vortex-bridge` pipe); `write_async_frame` has no write timeout; RPC dispatch lacks `tracing::Span` `.instrument(...)`. | §2.5.2 · Test `W3-T05` (§4.3) |
| **`C3-064`** | `P1` | `crates/vortex-ipc/src/client.rs:48-155`<br>`crates/vortex-ipc/src/json_bridge.rs:519-553`<br>`apps/bridge/src/main.rs:133-195, 319-339` | `SyncPipeClient::recv_envelope`, `read_native_json_frame`, and `read_async_frame` treat `1..3` truncated header bytes on `UnexpectedEof` as clean `Ok(None)` instead of `VTX-IPC-003`; simultaneous `vortex-bridge` handoffs trigger a Core auto-spawn storm using `100ms` polling instead of a named spawn mutex + `WaitNamedPipeW`; `CREATE_NO_WINDOW \| DETACHED_PROCESS` conflict; `> 1 MiB` outbound frames are silently dropped without `ApiError`; no `#[cfg(unix)]` `0600` UDS client parity. | §2.5.3 · Test `W3-T06` (§4.3) |
| **`C3-070`** | `P1` | `crates/vortex-platform/src/windows_os.rs:308-336, 598-603` | `WindowsSleepGuard` calls thread-local `SetThreadExecutionState(ES_CONTINUOUS \| ES_SYSTEM_REQUIRED)` on whichever Tokio worker thread acquires it and clears `ES_CONTINUOUS` on whichever Tokio thread drops it (leaving `ES_SYSTEM_REQUIRED` stuck permanently on Thread A), with zero reference counting across overlapping queues/sessions. | §2.6.3 · Test `W3-T07` (§4.3) |
| **`C3-072`** | `P0` | `crates/vortex-platform/src/lifecycle.rs:197-215, 222-303` | Canonical defect at `crates/vortex-platform/src/lifecycle.rs:267-280`: `CreateWindowExW(..., HWND_MESSAGE, ...)` creates a message-only window that Windows NEVER broadcasts `WM_QUERYENDSESSION`/`WM_ENDSESSION` to! Furthermore, `shutdown_wndproc` returns `1` immediately before async flush completes, skips `ShutdownBlockReasonCreate`, ignores `WM_ENDSESSION` `wparam == FALSE`, leaks the window thread, and `GracefulShutdownCoordinator::execute` returns `Ok(())` immediately to concurrent callers via `executed.swap(true)` while shutdown is still mid-flight! | §2.7.1 · Test `W3-T08` (§4.3) |
| **`C3-073`** | `P0` | `crates/vortex-platform/src/lifecycle.rs:50-151` | `run_startup_self_healing` duplicates `SqliteDatabase::recover_sidecars`, applies a contradictory `dl.apply(DownloadCommand::Pause)` after already mutating `dl.state = Paused` (discarding error), uses `std::fs::metadata(...).map_or(true, \|m\| m.len() == 0)` which treats transient `ERROR_SHARING_VIOLATION` as `0`-byte and deletes multi-gigabyte `.vortex` partials, scans only depth-1, reads unbounded `.vortex.meta` on Tokio threads, and skips `TH-29` path sanitization. | §2.4.3 · Test `W3-T09` (§4.3) |
| **`C3-075`** | `P1` | `crates/vortex-platform/src/power_network.rs:94-264`<br>`crates/vortex-platform/src/windows_os.rs:741-751` | `request_windows_sleep` (`SetSuspendState`) never acquires `SE_SHUTDOWN_NAME`; `enable_shutdown_privilege` leaves `SE_SHUTDOWN_NAME` permanently enabled on the process token; neither flushes SQLite WAL/engine checkpoints before suspending/shutting down OS; `WindowsPlatform::request_app_exit` is a no-op `Ok(())`; `query_windows_metered_connection` uses `CLSCTX_ALL` and raw manual COM release without dedicated MTA worker reuse. | §2.6.4 · Test `W3-T10` (§4.3) |
| **`C3-078`** | `P1` | `crates/vortex-platform/src/diagnostics.rs:73, 111, 382, 474-501` | `DiagnosticBundleBuilder` tracks a local `debug_fallback_flag: AtomicBool` that stays `true` forever after `ObservabilityHandle`'s 30-minute auto-revert timer restores `INFO`, reporting `debug_mode_active: true` falsely in `check_health`. | §2.1.3 · Test `W3-T11` (§4.3) |

---

### 1.5 Wave 4 Manifest — Desktop Tauri Lifecycle Drain & MV3 Service Worker Cold-Wake Hydration (`3` Defects: `2 P0`, `1 P1`)

| Defect ID | Sev | Target File(s) & Audited Line Ranges | Root Cause Summary | Blueprint Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C4-003`** | `P0` | `apps/desktop/src-tauri/src/main.rs:303-417` | Tauri `EventBus` forwarder uses `while let Ok(ev) = rx.recv().await`; a single `broadcast::error::RecvError::Lagged(n)` during a WebView2 stall breaks the `while` loop and kills ALL desktop UI updates, tray speed tooltips, completion toasts, staged-confirm popups, `BringToFront` IPC wakeups, and `ExitVortex` countdowns for the rest of the process lifetime! | §2.7.2 · Test `W4-T01` (§4.4) |
| **`C4-004`** | `P1` | `apps/desktop/src-tauri/src/main.rs:184-203, 275-283, 375-401, 446-455`<br>`apps/desktop/src-tauri/src/bootstrap.rs:256-344` | Primary-instance launch silently drops `cli_open_url`; cold-boot `BringToFront { open_url }` emits `vortex://open-url` before WebView2 mounts its JS listener; Tauri `App::run` calls `std::process::exit(code)` internally without unwinding `main()` locals (`_keep_obs`, `_keep_mutex`); OS/Ctrl+C shutdown never calls `AppHandle::exit(0)` and 5 background tasks in `bootstrap.rs` drop their `JoinHandle`s without joining before `wal_checkpoint(TRUNCATE)`. | §2.7.2 · Test `W4-T02` (§4.4) |
| **`C4-039`** | `P0` | `extension/src/entrypoints/background.ts:130-182, 273-370, 480-482` | `chrome.storage.session.get(...)` runs fire-and-forget (`void ...`); on every MV3 Service Worker cold wake after 30s idle termination, `onDeterminingFilename`, `webRequest.onHeadersReceived`, `contextMenus.onClicked`, and `runtime.onMessage` execute against unhydrated `DEFAULT_CAPTURE_RULES` and empty `linkRefresh`/`catalog`/`ring`, bypassing `excludedHosts` and triggering unserialized `persistSessionState()` writes that overwrite persisted session state with empty defaults! | §2.7.3 · Test `W4-T03` (§4.4) |

---

## 2. Subsystem Architecture Specifications (`§2.1` – `§2.7`)

### 2.1 Observability, Deterministic Time & Application Concurrency (`21` Defects — Wave 1 + `C3-078`)

**Owned Defects Resolved:** `C1-007`, `C1-011`, `C1-012`, `C1-013`, `C1-015`, `C1-016`, `C1-017`, `C1-018`, `C1-019`, `C1-028`, `C1-029`, `C1-038`, `C1-039`, `C1-080`, `C1-081`, `C1-082`, `C1-088`, `C1-089`, `C1-091`, `C1-092`, `C3-078`.

#### Formal Invariants & Architectural Trade-Off Matrix (`§2.1`)

- **Invariant `INV-OBS-1` (Never-Null Active Log Handle & `ENOSPC` Circuit-Breaker):** `SizeRotatingFile` NEVER sets `self.active_file = None` before a replacement `File` (or fallback append handle) is open. Under `ENOSPC` (`io::ErrorKind::StorageFull` or Win32 `ERROR_DISK_FULL = 112` / `ERROR_HANDLE_DISK_FULL = 39`), rotation compresses into `<stem>.1.jsonl.gz.tmp` only when free space permits; if `.tmp` write fails, `.tmp` is unlinked immediately, the active `<stem>.jsonl` remains open, and an atomic `DiskFullCircuitBreaker` enters a `5,000ms` monotonic cooldown dropping incoming log lines while incrementing `dropped_disk_full: AtomicU64` (emitting one summary `"dropped N log lines due to ENOSPC"` record upon recovery).
- **Invariant `INV-OBS-2` (Zero Caller Blocking & Bounded Batch Drain in `NonBlockingLogSink`):** Caller threads NEVER block on `NonBlockingLogSink`: normal writes use `try_send` into a single unified bounded `SyncSender<LogWorkerCmd>` (`4,096` slots; `0` idle wakeups because the worker blocks indefinitely on `Receiver::recv()`), and `flush_with_timeout(budget)` sends `LogWorkerCmd::Flush(seq)` via `try_send` (or increments `flush_requested_seq: AtomicU64` + `thread::Thread::unpark` / `Condvar` notify if full) and waits at most `budget` (`<= 250ms` on drop) on `flushed_seq >= target_seq`. Each worker wake drains at most `MAX_BATCH_LINES = 256` messages before re-checking `flush_requested_seq` and `shutdown_flag`, preventing infinite producer starvation.
- **Invariant `INV-OBS-3` (Monotonic Generation-Fenced Debug Timer):** Every call to `ObservabilityHandle::enable_debug_mode(duration)` atomically increments `debug_gen: AtomicU64`, computes `deadline = Instant::now().checked_add(duration.min(MAX_DEBUG_DURATION_24H))`, spawns/wakes a single supervised timer thread (`Condvar::wait_timeout_while`) stored in `Mutex<Option<JoinHandle<()>>>` BEFORE committing `debug_active = true`, and reverts to `base_filter` **if and only if** `current_gen == armed_gen`. `set_filter(...)` increments `debug_gen` and sets `debug_active = false`, immediately disarming any sleeping timer; `Drop` notifies the `Condvar` and joins the timer thread cleanly.
- **Invariant `INV-OBS-4` (Cache-Line Isolation & Lock-Free Seqlock Telemetry):** Hot-path `LocalMetrics` and `LatencyHistogram` counters are grouped into `#[repr(align(64))]` cache-line-isolated slots (`CachePaddedAtomicU64`), error counts are indexed in `O(1)` via `[AtomicU64; ErrorCode::COUNT]` (`29` fixed slots — zero `Mutex`, zero `BTreeMap`, zero heap allocation), and `snapshot()` uses an even/odd generation sequence counter (`seqlock` retry bounded to `3` attempts with fallback atomic load) so snapshots are multi-counter consistent without blocking writers.
- **Invariant `INV-TIME-1` (Pure `Clock`-Derived Causality & Non-Nil `UUIDv7`):** Domain and application code NEVER call `SystemTime::now()` or `Uuid::now_v7()` directly; `TraceId::from_clock(&dyn Clock)`, `EventId::from_clock(&dyn Clock)`, and `DownloadId::from_clock(&dyn Clock)` embed `clock.now_unix_ms().max(0) as u64` into the 48-bit RFC 9562 `UUIDv7` prefix plus `74` bits of CSPRNG (guaranteed non-nil because version bits `0b0111` occupy nibble 12). `FakeClock` updates `(unix_ms, mono_ns)` atomically via a lock-free packed `AtomicU64` seqlock with `saturating_add`.
- **Invariant `INV-APP-1` (Compensating Two-Store Delete & Monotonic Undo Barrier):** `delete_download` records `expires_mono_ns = clock.monotonic_ns().saturating_add(6_000_000_000)` and awaits `engine.cancel_and_await_termination(id, trace_id)` **before** any filesystem or SQLite destructive commit; permanent commit deletes the SQLite aggregate (`ON DELETE CASCADE`) **first** and deletes DPAPI `secret_store` **second** (if SQLite fails, secrets remain intact for retry; orphan secrets without a parent `downloads` row are benign and swept by `ON DELETE CASCADE`).

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **`SizeRotatingFile` & `NonBlockingLogSink` (`C1-011`, `C1-015`, `C1-017`, `C1-018`)** | Compress `.jsonl` in-place after closing active file; `recv_timeout(50ms)` polling loop. *Fails:* `ENOSPC` strands `file = None`; `20 wakeups/sec` wastes battery; caller `String` redaction stalls Tokio. | Offload gzip to spawned OS thread per rotation; unbounded MPSC channel. *Fails:* Unbounded RAM under burst logging; concurrent gzip threads thrash disk under `ENOSPC`. | **Pre-Rotation `.gz.tmp` + `5s` `ENOSPC` Circuit-Breaker + Single Blocking-`recv` Unified Command Channel (`4,096` slots, `256`-batch drain, worker-side redaction + thread-local `4 KiB` format buffer).** `O(1)` caller cost, `0` idle wakeups, `0` caller blocking on disk stall. |
| **`LocalMetrics` & `FlightRecorder` (`C1-016`, `C1-019`, `C1-028`, `C1-029`)** | `RwLock<MetricsStruct>` + `Mutex<VecDeque<RecordedEvent>>` at `TRACE` level with sync `File::create` dump. *Fails:* Cache-line bouncing across 16 workers; `> 50 MiB` unbounded event payloads; sync I/O stalls caller. | Per-thread TLS metrics merged on poll + lock-free ring buffer of fixed `[u8; 1024]` slots. *Fails:* Truncates `> 1 KiB` structured diagnostics; exited Tokio/blocking threads drop TLS metrics unless registered globally. | **`#[repr(align(64))]` Cache-Padded Atomics + `[AtomicU64; 29]` `ErrorCode` Array + Seqlock Snapshot; `FlightRecorder` Filtered at `LevelFilter::DEBUG` with Dual Cap (`<= 2,000` events AND `<= 2 MiB` total bytes), Leaf-to-Root Span Precedence, Primitive `Visit` Fast-Paths & `spawn_blocking` Temp-Rename Sanitized Dump.** |
| **Application Delete/Handoff/Queue/Clipboard (`C1-080..082`, `C1-088..092`)** | Global `tokio::sync::Mutex<AppLock>` serializing all use cases. *Fails:* `20s` media inspect or `8s` link refresh blocks `< 1,400ms` browser handoffs and UI commands. | Optimistic lock-free retries directly against `SqliteDownloadRepository`. *Fails:* Clobbers in-flight `DownloadActor` `SegmentMap` checkpoints (`C1-089`) and races duplicate filenames (`C1-081`). | **Fine-Grained Sharded Coordination:** `FilenameReservationRegistry` (sync `Mutex<FxHashSet<NormalizedTargetKey>>`), per-`DownloadId` `AsyncMutex` in `LinkRefreshCoordinator`, `EngineControlPort` → `PersistenceActor` routing for queue/priority mutations, monotonic `purge_expired_deletions`, and `spawn_blocking` for all 12 sync FS/Win32/Clipboard calls. |

#### 2.1.1 – 2.1.6 Concrete Rust Signatures & Algorithms (`vortex-error`, `vortex-observability`, `vortex-domain`)

1. **`SizeRotatingFile` Safe Pre-Rotation & `ENOSPC` Circuit-Breaker (`C1-011` — `crates/vortex-observability/src/rotation.rs`):**
   ```rust
   struct DiskFullCircuitBreaker {
       cooldown_until_mono_ns: AtomicU64,
       dropped_lines: AtomicU64,
   }

   impl SizeRotatingFile {
       pub fn write_line(&mut self, line: &[u8], now_mono_ns: u64) -> io::Result<WriteOutcome> {
           if self.breaker.is_tripped(now_mono_ns) {
               self.breaker.record_drop();
               return Ok(WriteOutcome::DroppedCircuitOpen);
           }
           let recovered_drops = self.breaker.take_recovered_drops();
           if recovered_drops > 0 {
               let _ = self.write_recovery_notice(recovered_drops);
           }
           if self.current_bytes.saturating_add(line.len() as u64) > self.max_file_bytes {
               if let Err(err) = self.try_rotate_safely() {
                   if is_storage_full_error(&err) {
                       self.breaker.trip(now_mono_ns.saturating_add(5_000_000_000));
                       self.breaker.record_drop();
                       return Ok(WriteOutcome::DroppedCircuitOpen);
                   }
                   return Err(err);
               }
           }
           self.write_raw_to_active(line)
       }
   }
   ```
   - `try_rotate_safely(&mut self)`:
     1. Flushes `self.active_file` (keeping it open at first).
     2. Opens `<stem>.rotating.jsonl` and `<stem>.1.jsonl.gz.tmp` to verify directory writeability and disk space *before* detaching `self.active_file`. If opening `.gz.tmp` fails (`ENOSPC`), removes any partial `.tmp` and returns `Err` while `self.active_file` remains valid.
     3. Replaces `self.active_file` atomically: flushes and drops the old handle, renames `<stem>.jsonl` → `<stem>.rotating.jsonl`, and immediately opens a fresh `<stem>.jsonl` into `self.active_file` (if opening fresh `<stem>.jsonl` fails, renames `<stem>.rotating.jsonl` back to `<stem>.jsonl` and reopens append).
     4. Streams `<stem>.rotating.jsonl` through `GzEncoder` into `<stem>.1.jsonl.gz.tmp` (`sync_all()`), shifts `.1..N-1` → `.2..N`, atomically renames `.1.jsonl.gz.tmp` → `.1.jsonl.gz`, and unlinks `<stem>.rotating.jsonl`. If compression encounters `ENOSPC` mid-stream, drops & unlinks `.1.jsonl.gz.tmp`, keeps `<stem>.rotating.jsonl` (or truncates oldest `.N.jsonl.gz` archive first to reclaim space and retries once), and NEVER leaves `self.active_file` closed.

2. **`NonBlockingLogSink`, Public `LogWorkerGuard` / `SinkLineWriter` & Worker-Side Redaction (`C1-015`, `C1-017`, `C1-018` — `crates/vortex-observability/src/logging.rs`, `lib.rs`):**
   - Export `pub struct LogWorkerGuard` and `pub struct SinkLineWriter` in `crates/vortex-observability/src/lib.rs`.
   - Replace the dual-channel `recv_timeout(50ms)` loop with a single `mpsc::sync_channel::<LogWorkerCmd>(4_096)` plus `Arc<FlushSyncState>` (`requested_seq: AtomicU64`, `completed_seq: AtomicU64`, `Mutex<u64>`, `Condvar`):
     - `SinkLineWriter` borrows a `thread_local! { static LOG_TLS_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096)); }` formatting scratch buffer (`C1-018`). On `Drop`, it runs Blueprint 01's zero-allocation `might_contain_unredacted_secret(&buf)` fast-check — or better still, moves `SmallBytes` / pooled `Vec<u8>` into `LogWorkerCmd::Line(Vec<u8>)` via `try_send` so **all JSON AST & regex scrubbing (`redact_json_line`) runs exclusively on the dedicated `vortex-log-sink` background OS thread**, reducing Tokio worker latency to a single `memcpy` + atomic ring push! (Pool up to `128` reusable `Vec<u8>` buffers via a bounded return channel `free_buf_rx` to achieve **0 steady-state heap allocations**!).
     - Worker loop blocks on `cmd_rx.recv()` (`0` idle CPU wakeups!). Upon waking, drains at most `MAX_BATCH_LINES = 256` items via `cmd_rx.try_recv()`, scrubs and writes each line, then checks `requested_seq > completed_seq`: flushes `BufWriter<SizeRotatingFile>`, stores `completed_seq = requested_seq` (`Release`), and calls `condvar.notify_all()`.
     - `LogWorkerGuard::flush_bounded(&self, timeout: Duration) -> bool` increments `requested_seq`, sends `LogWorkerCmd::WakeFlush` via non-blocking `try_send` (never blocks even when `cmd_tx` is `100%` full because if `cmd_tx` is full, the worker is already awake draining batches and checking `requested_seq` every `256` lines!), and waits via `condvar.wait_timeout_while(..., timeout, |done| *done < target)`. `Drop` runs `flush_bounded(Duration::from_millis(250))` + `shutdown_flag.store(true)` + `try_send(LogWorkerCmd::Shutdown)`.

3. **Generation-Fenced `ObservabilityHandle` Debug Timer (`C1-012`, `C1-013`, `C3-078` — `logging.rs`, `vortex-platform/src/diagnostics.rs`):**
   ```rust
   struct DebugTimerState {
       generation: u64,
       deadline: Option<Instant>,
       shutdown: bool,
   }
   ```
   - `MAX_DEBUG_MODE_DURATION: Duration = Duration::from_secs(24 * 3600);`
   - `enable_debug_mode(&self, duration: Duration)`: clamps `clamped = duration.min(MAX_DEBUG_MODE_DURATION)`, computes `Instant::now().checked_add(clamped)` (returning clean error if `None`, never panicking!), lazily spawns **at most one** persistent supervisor thread `vortex-debug-timer` stored in `timer_thread: Mutex<Option<JoinHandle<()>>>` *before* mutating filter state (if `Builder::spawn` fails, returns `Err` without setting `deadline` or changing filter — `C1-013`), applies `"debug"` to `reload_handle`, locks `DebugTimerState`, increments `generation += 1`, sets `deadline = Some(dl)`, sets `is_debug_active: AtomicBool = true`, and notifies `timer_cv.notify_all()`.
   - `vortex-debug-timer` thread loops on `timer_cv.wait_timeout_while` until `state.shutdown` or `Instant::now() >= dl`: when `now >= dl` for the current `generation`, calls `reload_handle.modify(...)` back to `base_filter`, clears `state.deadline = None`, and stores `is_debug_active.store(false, Ordering::Release)`.
   - `set_filter(&self, directives: &str)` increments `state.generation += 1`, clears `state.deadline = None`, updates `is_debug_active.store(directives_implies_debug(directives), Ordering::Release)`, updates `base_filter` when non-debug, and notifies `timer_cv` (`C1-013`).
   - `is_debug_mode_active(&self) -> bool` is a pure lock-free `self.is_debug_active.load(Ordering::Acquire)` read (zero write-lock side effects!).
   - In `crates/vortex-platform/src/diagnostics.rs:474-501` (`C3-078`), delete `debug_fallback_flag` primacy: `DiagnosticBundleBuilder::is_debug_mode_active(&self)` delegates directly to `self.observability.as_ref().map_or_else(|| self.debug_fallback_flag.load(Ordering::Acquire), |obs| obs.is_debug_mode_active())`.

4. **Cache-Line-Padded Seqlock `LocalMetrics` & `LatencyHistogram` (`C1-016`, `C1-019` — `crates/vortex-observability/src/metrics.rs`):**
   ```rust
   #[repr(align(64))]
   struct CachePaddedAtomicU64(AtomicU64);

   pub struct LocalMetrics {
       seq: CachePaddedAtomicU64, // incremented pre/post batch updates when multi-field consistency required
       bytes_downloaded: CachePaddedAtomicU64,
       bytes_verified: CachePaddedAtomicU64,
       active_downloads: CachePaddedAtomicU64,
       active_connections: CachePaddedAtomicU64,
       completed_downloads: CachePaddedAtomicU64,
       failed_downloads: CachePaddedAtomicU64,
       error_counts: [ AtomicU64; ErrorCode::ALL.len() ], // 29 O(1) slots, zero Mutex/BTreeMap!
       handoff_latency: LatencyHistogram,
       disk_write_latency: LatencyHistogram,
   }
   ```
   - Add `pub const fn ordinal(self) -> usize` (`0..29`) and `pub const ALL: [ErrorCode; 29]` on `vortex-error::ErrorCode`. `record_error(&self, code: ErrorCode)` indexes `self.error_counts.get(code.ordinal())` with saturating CAS (`fetch_update` with `u64::saturating_add`) — `0` locks, `0` heap allocations!
   - All counters use saturating atomic addition (`saturating_fetch_add(&AtomicU64, u64)`).
   - Wire `Arc<LocalMetrics>` into `ObservabilityHandle::metrics(&self) -> &Arc<LocalMetrics>`, `EngineContext`, `ApplicationService` (recording handoff latency, active downloads, completed/failed counts, coded errors), and `DiagnosticBundleBuilder` (`system_info.json` includes `metrics_snapshot`, resolving `C1-019`).

5. **Dual-Capped (`<= 2 MiB`) `FlightRecorder` & Async Temp-Rename Dump (`C1-028`, `C1-029` — `crates/vortex-observability/src/flight_recorder.rs`, `logging.rs`):**
   - Attach `.with_filter(tracing_subscriber::filter::LevelFilter::DEBUG)` specifically to `FlightRecorderLayer` in `logging.rs` so `TRACE`-level futures/hyper frames never enter `FlightRecorder::on_event` (`C1-028`).
   - Track `current_bytes: usize` inside `FlightRecorderInner` alongside `max_bytes: usize` (default `2 * 1024 * 1024` = `2 MiB`) and `max_events: usize` (`2,000`). On push, compute exact `entry_heap_bytes(&event)` (clamping any single oversized field string to `4 KiB`), pop oldest entries until `events.len() < max_events && current_bytes + entry_bytes <= max_bytes`, and push.
   - Implement `Layer::on_record` on `FlightRecorderLayer` so dynamic `span.record("trace_id", ...)` updates `SpanFields` (`C1-028`). Walk `ctx.event_scope(event)` **leaf-to-root** (without `.from_root()`) using `entry(...).or_insert(...)` so inner child span attributes take precedence over outer parent spans (`C1-028`).
   - Implement `Visit::record_u64`, `record_i64`, `record_bool`, `record_f64`, and `record_error` on `EventFieldVisitor` using stack `itoa`/`ryu`-style formatting (`write!` into small `String::with_capacity(24)`) avoiding `std::fmt::Debug` wrapper overhead (`C1-029`).
   - Replace synchronous un-sanitized `dump_jsonl` with:
     - `pub fn dump_sanitized_jsonl_sync(&self, dest_path: &Path, user_home: Option<&str>) -> io::Result<usize>`: snapshots the ring under brief `Mutex` lock (`< 50 µs`), drops the lock immediately, scrubs every line through `redact_sensitive_text` + `sanitize_path_for_export(..., user_home)`, writes to `<dest>.<uuid>.tmp`, calls `file.sync_all()`, and atomically `std::fs::rename`s to `dest_path`!
     - `pub async fn dump_sanitized_jsonl_async(&self, dest_path: PathBuf, user_home: Option<String>) -> io::Result<usize>` offloading via `tokio::task::spawn_blocking` (`C1-029`).

6. **Saturating Seqlock `FakeClock`, Signed `SystemClock` & `Clock`-Backed `UUIDv7` IDs (`C1-007`, `C1-038`, `C1-039` — `vortex-error`, `vortex-domain`):**
   - `vortex-error/src/trace_id.rs` (`C1-007`):
     - `pub fn from_unix_ms(unix_ms: i64) -> Self`: builds RFC 9562 `UUIDv7` via `uuid::Timestamp::from_unix(uuid::NoContext, secs, subsec_nanos)` clamping negative `unix_ms` to `0`, guaranteeing non-nil (`version == 7`).
     - `pub fn try_from_uuid(id: Uuid) -> Result<Self, InvalidTraceIdError>`: rejects `id.is_nil()`. Keep `TraceId::from_uuid` rejecting nil (or mapping nil in legacy tests via explicit `TraceId::sentinel_for_test()` only under `#[cfg(test)]`).
   - `vortex-domain/src/clock.rs` (`C1-038`):
     - `SystemClock::now_unix_ms(&self) -> i64`: handles both `>= UNIX_EPOCH` (`i64::try_from(d.as_millis()).unwrap_or(i64::MAX)`) and `< UNIX_EPOCH` (`UNIX_EPOCH.duration_since(now)` → `-i64::try_from(d.as_millis()).unwrap_or(i64::MAX)`), preserving monotonic signed ordering before 1970!
     - `FakeClock`: stores `seq: AtomicU64` (odd = writer active, even = quiescent), `unix_ms: AtomicI64`, `mono_ns: AtomicU64`, protected for writers by a tiny sync spin/mutex while readers execute lock-free seqlock loads (`seq1 == seq2 && seq1 & 1 == 0`) and `advance_ms(delta_ms: u64)` uses `saturating_add` (`i64::saturating_add` and `u64::saturating_add(delta_ms.saturating_mul(1_000_000))`).
   - `vortex-domain/src/{events.rs, value_objects.rs, download.rs}` (`C1-038`, `C1-039`):
     - Add `TraceIdExt::from_clock(clock: &dyn Clock) -> TraceId` (or `clock.next_trace_id()`), `EventId::from_clock(clock: &dyn Clock) -> Self`, and `DownloadId::from_clock(clock: &dyn Clock) -> Self`, migrating all domain/application call sites away from `::new()`.
     - Update `ByteRange::new(start: u64, end: u64, trace_id: TraceId) -> Result<Self, VortexError>` to accept the caller's `TraceId` directly and emit `ErrorCode::BugInternalIsolated` (or `ErrorCode::NetMalformedResponse` when parsing wire HTTP `Content-Range` headers) with the caller's exact `trace_id` — zero `SystemTime` calls inside `vortex-domain`!

#### 2.1.7 – 2.1.12 Concrete Rust Signatures & Algorithms (`vortex-application`)

1. **Monotonic TTL, Actor-Barrier & Compensating Delete/Undo (`C1-080` — `crates/vortex-application/src/use_cases.rs`):**
   - `PendingDeletion` stores `expires_mono_ns: u64` (`clock.monotonic_ns().saturating_add(6_000_000_000)`), unaffected by wall-clock/NTP jumps.
   - Add `pub async fn purge_expired_deletions(&self, flush_all_for_shutdown: bool, trace_id: TraceId) -> usize`: invoked every `2s` by the background application reaper task in `bootstrap.rs` AND with `flush_all_for_shutdown = true` during `GracefulShutdownCoordinator::execute` before `wal_checkpoint(TRUNCATE)`.
   - `delete_download(&self, id, delete_file_on_disk, trace_id)`:
     1. Calls `self.engine.cancel(id, trace_id).await?` (which under `§2.2.9` awaits actor task termination within `3s` and releases `.vortex` handles + `SpaceReservationGuard` *before* returning!).
     2. Stages `PendingDeletion` (holding `FilenameReservationGuard` so a new download cannot reuse the target file path during the `6s` undo window!).
   - `commit_permanent_deletion(&self, entry: PendingDeletion, trace_id: TraceId) -> AppResult<()>`:
     1. **Step 1 (Authoritative DB Delete):** `self.download_repo.delete(entry.download.id, trace_id).await?` (with `ON DELETE CASCADE` in `§2.4.2`, atomically removing `downloads`, `download_segments`, `download_events`, and `download_secrets` in a single SQLite WAL transaction!).
     2. **Step 2 (External Secret Store Cleanup):** `let _ = self.secret_store.delete_credentials(entry.download.id, trace_id).await;` (if `secret_store` is backed by SQLite `download_secrets`, Step 1 already deleted it atomically; if custom external mock/keychain, Step 2 cleans it up only *after* Step 1 succeeded, so a failed DB delete never strands a download without its credentials!).
     3. **Step 3 (Offloaded Disk Cleanup via `spawn_blocking`):** Removes `.vortex`, `.vortex.meta`, and (when `entry.delete_file_on_disk`) final target path via Blueprint 01's `anchor_dir`-verified removal, then releases `FilenameReservationGuard`.

2. **In-Memory `FilenameReservationRegistry`, Error-Propagating Header Peek, Staged Disk Reservation & `< 1,400ms` Cumulative Handoff Deadline (`C1-081` — `use_cases.rs`):**
   - Introduce `FilenameReservationRegistry` (`Mutex<FxHashMap<NormalizedTargetKey, ReservationOwner>>`, where `NormalizedTargetKey` lowercases UTF-8 on Windows for case-insensitive NTFS collision parity):
     - Seeded at boot from all non-terminal downloads in `download_repo.list_all()`.
     - Atomically reserves `(canonical_save_dir, candidate_name)` across active, queued, staged (`pending_confirmations`), AND undo-pending (`pending_deletions`) entries while checking on-disk existence inside `tokio::task::spawn_blocking`! Two concurrent handoffs for `archive.zip` deterministically receive `archive.zip` and `archive (1).zip` with zero TOCTOU race.
   - Fix `peek_stream_header`: propagate `stream.next_chunk().await?` errors (such as `NetConnectionLost` or `TH-27` `NetMalformedResponse`) instead of swallowing them with `if let Ok(Some(bytes))`; only treat `tokio::time::Elapsed` on the header peek timeout as a non-fatal empty-prefix fallback when headers already succeeded!
   - Enforce a **single cumulative handoff deadline** (`const HANDOFF_TOTAL_BUDGET: Duration = Duration::from_millis(1_350)`): `probe_and_stream` runs under `timeout(Duration::from_millis(1_050), ...)`, and `peek_stream_header` runs under `timeout(HANDOFF_TOTAL_BUDGET.saturating_sub(elapsed).min(Duration::from_millis(300)), ...)`, guaranteeing `probe + peek <= 1,350ms < 1,500ms` browser `onDeterminingFilename` SLA!
   - When staging a download with known `total_size: Some(sz)`, acquire a `SpaceReservationGuard` (`sink_factory.space_ledger().reserve_guarded(&save_dir, sz, trace_id)?`) stored inside `StagedConfirmationEntry` so concurrent staged dialogs cannot over-commit volume free space; handed off to the `Download` on confirm or automatically released on cancel/15s TTL eviction.

3. **Zero Blocking FS/Shell Calls on Tokio Workers (`C1-082` — `use_cases.rs`):**
   - Extract helper `async fn run_blocking_io<T, F>(trace_id: TraceId, op: F) -> AppResult<T>` wrapping `tokio::task::spawn_blocking(op).await.map_err(|_| VortexError::coded(ErrorCode::BugInternalIsolated, trace_id, "blocking I/O worker panicked"))?`.
   - Route all 12 audited synchronous calls (`create_dir_all`, `Path::exists`, `remove_file`, `canonicalize`, `platform.pick_folder`, `platform.reveal_in_file_manager`, `platform.open_file_safely`, `platform.open_url_in_browser`, `platform.register_native_hosts`, `platform.check_native_hosts`, and `diagnostics` file exports) through `run_blocking_io`.

4. **Per-Download Mutex, Active-Session Guard, Manual Timeout & Short-Read Classification in `LinkRefreshCoordinator` (`C1-088` — `link_refresh.rs`, `link_refresh_session.rs`):**
   - Maintain `refresh_locks: Mutex<FxHashMap<DownloadId, Weak<tokio::sync::Mutex<()>>>>` inside `LinkRefreshCoordinator`: `apply_refreshed_link` acquires the per-`download_id` `Arc<tokio::sync::Mutex<()>>` guard for the duration of the refresh attempt (pruning dead `Weak` entries automatically), serializing concurrent manual + extension handoff refreshes on the same `DownloadId` without blocking other downloads!
   - Check `if self.engine.is_active(download_id)` AND `dl.state.is_active()` at entry: reject active downloads with `ErrorCode::SecPolicyViolation` (`"Pause download before refreshing link"`).
   - Apply `Duration::from_secs(20)` probe timeout for user-initiated `manual_url` refreshes vs `Duration::from_secs(8)` for automated extension captures.
   - Loop `stream.next_chunk().await` in overlap verification until `collected.len() >= expected_overlap_len` or EOF (`None`); if `stream` returns `Err(e)` or hits premature EOF (`collected.len() < expected_overlap_len`), return `ErrorCode::NetConnectionLost` (transient retryable network drop) — reserving `ErrorCode::ResResourceChanged` strictly for when `collected.len() == expected_overlap_len` and `sha256(collected) != sha256(disk_tail)`!

5. **`PersistenceActor`-Routed Queue/Priority Mutations & Atomic `delete_queue` (`C1-089` — `queue_use_cases.rs`, `ports.rs`):**
   - Extend `EngineControlPort` with:
     - `async fn set_download_queue(&self, id: DownloadId, queue_id: QueueId, trace_id: TraceId) -> AppResult<()>`
     - `async fn set_download_priority(&self, id: DownloadId, priority: Priority, trace_id: TraceId) -> AppResult<()>`
   - Both methods update `MultiQueueScheduler`, notify any live `DownloadActor` (`ActorControlMsg::UpdateQueueAndPriority { queue_id, priority }` so the actor's in-memory `Download` snapshot AND `HierarchicalRateLimiter` tier update immediately!), and persist `UPDATE downloads SET queue_id = ?2, priority = ?3, updated_at_ms = ?4 WHERE id = ?1` **exclusively through `PersistenceActor`** (never touching `segments_json` or `state_json`, eliminating checkpoint clobbering!).
   - In `upsert_queue`: enforce `if cfg.id == QueueId::main_queue() && !cfg.enabled { return Err(VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, "Default 'main' queue cannot be disabled")); }`.
   - In `delete_queue`:
     1. Reject deleting `main` queue (`SecPolicyViolation`).
     2. Reassign affected downloads to `main` via `PersistenceActor` + `queue_repo.delete_and_reassign_to_main(id, trace_id).await?` **in SQLite FIRST**.
     3. Only AFTER SQLite commit succeeds, call `engine.delete_queue(&id, trace_id).await?` (which cleanly migrates active/waiting slots to `main` in `MultiQueueScheduler`).

6. **`ClipboardMonitor` Post-Read Sequence Commit, Case-Preserving URL Normalization, Zeroizing Key & Indexed Dedupe (`C1-091`, `C1-092` — `clipboard_monitor.rs`, `ports.rs`):**
   - Offload `(seq, maybe_text)` acquisition into a single `tokio::task::spawn_blocking` call via a new `PlatformIntegration::poll_clipboard_if_changed(&self, last_seq: u32, max_utf16_units: usize) -> ClipboardPollOutcome` (`Unchanged` | `TransientLockBusy { current_seq: u32 }` | `Read { seq: u32, text: Option<SecretString> }`):
     - If `OpenClipboard` fails (`ERROR_ACCESS_DENIED` while Explorer/Excel holds the clipboard lock), return `TransientLockBusy` and **DO NOT advance `self.last_seq`** (with up to `3` polls at `750ms` before skipping an unreadable non-text sequence), ensuring freshly copied URLs are never dropped!
   - Fix `normalize_url_for_dedupe(raw: &str)`: lowercase ONLY `url.scheme()` and `url.host_str()`, strip default port (`80`/`443`) and `#fragment`, and **preserve exact case of `url.path()` and `url.query()`** per RFC 3986 §6.2.2.1 (`https://bit.ly/AbCdEf` != `https://bit.ly/abcdef`!).
   - Wrap `dedupe_hmac_key: zeroize::Zeroizing<[u8; 32]>` so the ephemeral session HMAC key is zeroized on drop.
   - Check `dedupe_probe.is_url_active_or_staged(&normalized).await` **BEFORE** inserting the digest into the `128`-entry `recent_hashes` LRU cache (so cancelling a staged download and re-copying the URL re-triggers detection cleanly!).
   - Replace `download_repo.list_all()` full-table scan in `is_url_active_or_staged` with an indexed `DownloadRepository::exists_non_terminal_with_url(&self, effective_url: &str, trace_id: TraceId) -> AppResult<bool>` query (`SELECT 1 FROM downloads WHERE quarantined = 0 AND state_slug NOT IN ('completed', 'cancelled', 'failed') AND (url = ?1 OR final_url = ?1) LIMIT 1` backed by `idx_downloads_active_url`).

#### File-by-File Surgical Implementation Plan (`§2.1` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-error/src/codes.rs` | Modify | `C1-016` | `530 → 555` | Add `ErrorCode::COUNT` (`29`), `ErrorCode::ALL`, and `pub const fn ordinal(self) -> usize` (`0..29`) for `O(1)` lock-free metrics array indexing. |
| `crates/vortex-error/src/trace_id.rs` | Modify | `C1-007` | `55 → 95` | Add `TraceId::from_unix_ms(i64)` (`UUIDv7` RFC 9562) and `TraceId::try_from_uuid` rejecting `Uuid::nil()`. |
| `crates/vortex-observability/src/lib.rs` | Modify | `C1-017` | `31 → 40` | Publicly re-export `LogWorkerGuard`, `SinkLineWriter`, and `MetricsSnapshot`. |
| `crates/vortex-observability/src/rotation.rs` | Modify | `C1-011` | `335 → 430` | Implement `.1.jsonl.gz.tmp` pre-rotation, never-`None` active file handle invariant, and `5s` monotonic `DiskFullCircuitBreaker` with recovery drop summary. |
| `crates/vortex-observability/src/logging.rs` | Modify | `C1-012`, `C1-013`, `C1-015`, `C1-017`, `C1-018`, `C1-028` | `370 → 465` | Make `LogWorkerGuard`/`SinkLineWriter` `pub`; unified `4,096`-slot blocking-`recv` worker (`256`-line batch cap, non-blocking `Condvar` flush, pooled buffer worker-side redaction); generation-fenced `vortex-debug-timer` joined on `Drop`; `LevelFilter::DEBUG` on `FlightRecorderLayer`. |
| `crates/vortex-observability/src/metrics.rs` | Modify | `C1-016`, `C1-019` | `175 → 265` | `#[repr(align(64))]` `CachePaddedAtomicU64` counters, `[AtomicU64; 29]` `O(1)` `ErrorCode` table, saturating increments, and seqlock `snapshot()`. |
| `crates/vortex-observability/src/flight_recorder.rs` | Modify | `C1-028`, `C1-029` | `205 → 315` | Enforce dual `2,000`-event AND `2 MiB` byte cap, leaf-to-root span precedence, `Layer::on_record`, primitive `Visit` fast-paths, and `spawn_blocking` temp-rename sanitized `dump_sanitized_jsonl_async`. |
| `crates/vortex-domain/src/clock.rs` | Modify | `C1-038` | `110 → 165` | Pre-1970 signed `SystemClock::now_unix_ms`; lock-free seqlock `FakeClock` with saturating `advance_ms`; `ClockExt` helpers for `TraceId`/`EventId`/`DownloadId`. |
| `crates/vortex-domain/src/events.rs` | Modify | `C1-038` | `155 → 165` | Add `EventId::from_clock(&dyn Clock)` and `DomainEventEnvelope::record_with_clock`. |
| `crates/vortex-domain/src/value_objects.rs` | Modify | `C1-038`, `C1-039` | `460 → 445` | Add `DownloadId::from_clock(&dyn Clock)` rejecting nil; pass caller `TraceId` into `ByteRange::new(start, end, trace_id)` removing `TraceId::new()`. |
| `crates/vortex-application/src/ports.rs` | Modify | `C1-080`, `C1-089`, `C1-091` | `495 → 535` | Add `DownloadRepository::exists_non_terminal_with_url`, `EngineControlPort::{set_download_queue, set_download_priority}`, and `PlatformIntegration::poll_clipboard_if_changed`. |
| `crates/vortex-application/src/filename_reservation.rs` | **New** | `C1-080`, `C1-081`, `C1-082` | `0 → 210` | Extracted from `use_cases.rs` (keeping `use_cases.rs <= 650` Prod LOC): `FilenameReservationRegistry` + RAII `FilenameReservationGuard` + `spawn_blocking` disk collision resolver. |
| `crates/vortex-application/src/deletion_coordinator.rs` | **New** | `C1-080`, `C1-082` | `0 → 195` | Extracted from `use_cases.rs`: monotonic `6s` `PendingDeletion` registry, `purge_expired_deletions`, actor-termination barrier, and SQLite-before-DPAPI compensating commit. |
| `crates/vortex-application/src/use_cases.rs` | Modify | `C1-080`, `C1-081`, `C1-082` | `1,390 → 590` | Delegate filename reservation & deletion/undo to extracted modules (combined with Blueprint 01's `url_guard`/`handoff_service` extraction so `use_cases.rs` stays `<= 590` Prod LOC), propagate `peek_stream_header` errors, enforce `< 1,350ms` cumulative handoff budget, reserve staged disk space, and offload all sync FS/Shell calls via `run_blocking_io`. |
| `crates/vortex-application/src/link_refresh.rs` | Modify | `C1-088`, `C1-092` | `485 → 540` | Add per-`DownloadId` `AsyncMutex` table, active-download guard (`SecPolicyViolation`), `20s` manual vs `8s` auto timeout, and full-64KiB loop classifying short reads/drops as `NetConnectionLost`. |
| `crates/vortex-application/src/link_refresh_session.rs` | Modify | `C1-088`, `C1-092` | `155 → 165` | Monotonic TTL comparison via `Clock::monotonic_ns` + comprehensive unit test module (`#[cfg(test)]`). |
| `crates/vortex-application/src/queue_use_cases.rs` | Modify | `C1-089`, `C1-092` | `265 → 310` | Route queue/priority updates via `EngineControlPort` → `PersistenceActor`, block disabling `"main"` queue, make `delete_queue` DB-first atomic, and add full unit test suite. |
| `crates/vortex-application/src/clipboard_monitor.rs` | Modify | `C1-091`, `C1-092` | `355 → 395` | Offload Win32 clipboard poll to `spawn_blocking`, commit `last_seq` only after non-locked read, preserve URL path/query case, wrap HMAC key in `Zeroizing<[u8; 32]>`, insert LRU post-dedupe, and add `poll_once` concurrency tests. |
| `crates/vortex-platform/src/diagnostics.rs` | Modify | `C1-019`, `C3-078` | `485 → 500` | Delegate `is_debug_mode_active` directly to `ObservabilityHandle::is_debug_mode_active()` and include `LocalMetrics::snapshot()` in `system_info.json`. |

---

### 2.2 Engine Actor Supervision, Global Lock-Ordering Lattice, Deadlock/Livelock Elimination & Dual-Plane `EventBus` (`19` Defects — Wave 2)

**Owned Defects Resolved:** `C2-001`, `C2-002`, `C2-006`, `C2-007`, `C2-008`, `C2-009`, `C2-014`, `C2-015`, `C2-017`, `C2-020`, `C2-022`, `C2-030`, `C2-031`, `C2-032`, `C2-035`, `C2-036`, `C2-040`, `C2-041`, `C2-043`.

#### Formal Global Lock-Ordering Lattice & Deadlock-Freedom Proof (`§2.2.1`)

To make deadlocks and lock-across-`.await` impossible by construction across `vortex-engine`, every synchronization primitive is assigned a strict partial-order rank $L_1 < L_2 < L_3 < L_4 < L_5$:

```mermaid
flowchart LR
    L1["L1: SupervisorInner<br/>(std::sync::Mutex — sync only)"] --> L2["L2: MultiQueueScheduler<br/>(owned inside L1 — sync only)"]
    L2 --> L3["L3: SharedWorkerEnv::shared_map<br/>(std::sync::Mutex — sync only)"]
    L3 --> L4["L4: HierarchicalRateLimiter<br/>(Global -> Queue -> Download — sync only)"]
    L4 --> L5["L5: Non-blocking Channel Try/Enqueues<br/>(PersistenceHandle / DualPlaneEventBus)"]
```

- **Lattice Rule `LOCK-1` (Zero `.await` Under Any `std::sync::Mutex`):** Ranks $L_1 \dots L_4$ use synchronous `std::sync::Mutex` (never `tokio::sync::Mutex`), held for `< 5 µs` pure in-memory state transitions, and **dropped before every `.await` point** (enforced at compile time by workspace Clippy `await_holding_lock = "deny"` plus scoped `{ let mut guard = ...; ... }` blocks).
- **Lattice Rule `LOCK-2` (Monotonic Acquisition Order):** A thread holding lock $L_i$ may ONLY acquire $L_j$ if $j > i$. Because `<` is a strict total order on $\{1, 2, 3, 4, 5\}$, no Hold-and-Wait cycle $L_{i_1} \to L_{i_2} \to \dots \to L_{i_1}$ can exist (Coffman Deadlock Condition 4 is falsified globally).
- **Lattice Rule `LOCK-3` (Acyclic Channel Backpressure Topology):**
  - **Eliminated Cycle 1 (`C2-001`):** `spawn_tx(128)` is **deleted**. Actor tasks are spawned directly into `tokio::task::JoinSet<ActorExitOutcome>` owned by the Reaper task via an **unbounded lock-free MPSC wake queue** of `JoinHandle<ActorExitOutcome>` (bounded naturally by `active_actors.len() <= MAX_GLOBAL_CONCURRENT_ACTORS`, max `32`), so the Reaper NEVER sends into a bounded channel that only the Reaper drains!
  - **Eliminated Cycle 2 (`C2-030`):** `run_active_session` drains `report_rx` concurrently inside `tokio::select!` until `worker_joins.is_empty()`, AND range workers select `report_tx.send(report)` against `session_cancel.cancelled()`, breaking the `worker -> report_tx(256) -> session -> worker_join -> worker` cycle.
- **Invariant `INV-ENG-1` (Single-Flight Actor Lifecycle State Machine):** Every download in `SupervisorInner::actors` occupies at most ONE `ActorSlot` state:
  $$\text{Absent} \longrightarrow \text{Spawning \{ cancel, waiters \}} \longrightarrow \text{Active \{ ctrl\_tx, cancel, join\_abort \}} \longrightarrow \text{Stopping \{ done\_notify \}} \longrightarrow \text{Absent}$$
  Two concurrent `start_or_resume(id)` calls NEVER both pass `Absent`: the first inserts `ActorSlot::Spawning` synchronously under $L_1$ *before* `.await`ing `download_repo.find_by_id(id)`; the second sees `Spawning` and coalesces onto `waiters` (`Ok(())`), eliminating duplicate actors (`C2-002`)!
- **Invariant `INV-ENG-2` (Two-Phase RAII Concurrency Slot Reservation):** `MultiQueueScheduler` reserves a concurrency slot via `SlotReservationGuard` (`Committed` or `RolledBackOnDrop`); if `find_by_id` returns `None`, a terminal download (`Completed`/`Cancelled`), or shutdown is active, dropping `SlotReservationGuard` synchronously decrements `queue.active_ids` and `total_active`, waking the next `waiting` download in that queue and dropping `sleep_guard` when `total_active == 0` (`C2-006`, `C2-014`).
- **Invariant `INV-ENG-3` (Contiguous Ordered Disk Commit Cursor — `C2-032`):** For any worker range lease $[B_0, B_{\text{end}}]$, `SegmentMap::record_worker_progress` is called for byte interval $[x, y)$ **if and only if** every prior byte $[B_0, x)$ in that worker's stream has returned `Ok(())` from `SparseFileSink::write_at`. Upon the first `Err(e)` on `inflight[0]`, `WorkerWriteQueue` immediately aborts/awaits `inflight[1..]` **without** committing `inflight[1]`'s byte range to `SegmentMap`, preventing zero-filled holes on resume.
- **Invariant `INV-ENG-4` (Monotonic Checkpoint Ordering $S_{\text{bg}} \le S_{\text{final}}$ — `C2-035`):** `CheckpointCoordinator` owns at most one in-flight background checkpoint task wrapped in an `AbortOnDropHandle` + shared `tokio::sync::Mutex<u64>` epoch gate: `finalize_and_persist` aborts/awaits any in-flight background checkpoint *before* writing `S_final` (`Paused` / `Completed` / `Failed` / `Cancelled`), and `Cancel` aborts background sidecar writes before unlinking `.vortex.meta`.

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **Actor Spawning & Single-Flight Supervision (`C2-001`, `C2-002`, `C2-006`, `C2-008`)** | Increase `spawn_tx` buffer from `128` to `4,096` and hold `tokio::sync::Mutex` across `find_by_id().await`. *Fails:* Still deadlocks at `4,097` items; async mutex across SQLite `.await` serializes all engine control RPCs! | Per-download `DashMap` with detached `tokio::spawn` cleanup per actor. *Fails:* Adds new crate; detached tasks cannot be deterministically joined during `3.5s` graceful shutdown (`C2-008`). | **Synchronous `L1` `ActorSlot::{Spawning, Active, Stopping}` Reservation + `SlotReservationGuard` RAII + `Weak<EngineSupervisor>` Reaper Driving `tokio::task::JoinSet<ActorExitOutcome>` via Unbounded `mpsc::UnboundedSender<JoinHandle<...>>` (strictly bounded by `total_active <= 32`).** Provably deadlock-free, `0` leaked `Arc` cycles, `O(1)` control lookup. |
| **`EventBus` Topology (`C2-009`, `C4-003`)** | Increase single `tokio::sync::broadcast` capacity from `1,024` to `65,536`. *Fails:* Wastes several MiB of pinned ring memory permanently while still evicting `DomainEvent`s if WebView2 suspends for minutes! | Unbounded MPSC channel per subscriber for all events including `10 Hz` `ProgressBatch`. *Fails:* Minimized/stalled subscriber accumulates unbounded `ProgressBatch` clones (`OOM`). | **`DualPlaneEventBus`:** **(1) Lossless Lifecycle Plane** (`Domain`, `StagedDownloadsChanged`, `BringToFront`, `PostAction*`, `LowDiskSpace`, `MeteredNetworkChanged`, `ConnectivityChanged`) with per-subscriber bounded `4,096`-slot MPSC + `StateResyncRequired` overflow flag (zero progress noise, `< 5 events/sec`); **(2) Coalesced Telemetry Plane** (`watch::Sender<Arc<Vec<ProgressSnapshot>>>` + `Notify` at `<= 10 Hz`, `O(1)` memory overwriting stale progress frames!). |
| **`WorkerLiveTracker` Telemetry (`C2-022`)** | `std::sync::Mutex<LiveTelemetry>` per worker locked on every `64 KiB` network chunk. *Fails:* `16 workers * 2,500 chunks/sec = 40,000` mutex acquisitions/sec on hot data path. | Packed 128-bit `AtomicU128` CAS loop. *Fails:* Not portable lock-free on all targets without `portable-atomic` crate. | **Zero-Allocation Per-Worker Seqlock (`seq: AtomicU64`, `current_offset: AtomicU64`, `ewma_speed_bps: AtomicU64`, `last_mono_ns: AtomicU64`) + Lock-Free CAS `fetch_min` on `min_rtt_us: AtomicU64` + `Clock::monotonic_ns()` Delta Math.** Single writer per worker (`0` writer contention!), tear-free reader snapshot in `~3 ns`, `100%` immune to NTP wall-clock jumps. |

#### 2.2.2 – 2.2.12 Concrete Rust Signatures & Algorithms (`vortex-engine`)

1. **Eliminating `spawn_tx(128)` Self-Deadlock, Duplicate Spawn Race & `Arc` Cycle (`C2-001`, `C2-002`, `C2-006`, `C2-008`, `C2-014` — `supervisor.rs`, `supervisor_scheduler.rs`, `scheduler.rs`):**
   ```rust
   enum ActorSlot {
       Spawning {
           cancel: CancellationToken,
           done: Arc<Notify>,
       },
       Active {
           ctrl_tx: mpsc::Sender<ActorControlMsg>,
           cancel: CancellationToken,
           abort_handle: tokio::task::AbortHandle,
           done: Arc<Notify>,
       },
       Stopping {
           done: Arc<Notify>,
       },
   }
   ```
   - `EngineSupervisor` holds `inner: Arc<SupervisorCore>` while the Reaper task holds **`Weak<SupervisorCore>`** (`C2-008`). Dropping the last external `Arc<EngineSupervisor>` triggers `impl Drop for EngineSupervisor` (or `SupervisorCore::drop`), which cancels `supervisor_cancel: CancellationToken`, causing the Reaper and `PersistenceActor` to exit cleanly with zero leaked tasks!
   - When the Reaper handles an `ActorExitOutcome` and `scheduler.on_download_finished(id)` pops `next_waiting_ids: Vec<DownloadId>`, it spawns a lightweight task `tokio::spawn(supervisor.promote_waiting(next_id))` using `Weak::upgrade` instead of sending back into a self-drained bounded channel (`C2-001`).
   - Two-phase `start_or_resume(id, trace_id)`:
     1. Lock `L1` (`SupervisorCore::state`): if `shutting_down`, return `Err(IpcCoreUnreachable)`; if `actors.contains_key(&id)`, return `Ok(())` (idempotent single-flight!). Check `scheduler.try_reserve_slot(id, priority, queue_id)` — if queued/waiting, record in `waiting_queue` and return `Ok(())`; if slot granted, insert `ActorSlot::Spawning` and construct `SlotReservationGuard` (`committed: false`), then **drop `L1`**.
     2. Fetch `download_repo.find_by_id(id, trace_id).await`. If `Err`, `None`, or `dl.state.is_terminal()`, return early — `SlotReservationGuard::drop` re-locks `L1`, removes `ActorSlot::Spawning`, calls `scheduler.rollback_reserved_slot(id)`, updates `sleep_guard`, notifies `done.notify_waiters()`, and promotes any waiting download (`C2-002`, `C2-006`)!
     3. Re-lock `L1`: if `cancel.is_cancelled()` or `shutting_down` became `true` during step 2, let `SlotReservationGuard::drop` roll back cleanly; otherwise spawn `run_download_actor(...)`, register `JoinHandle` on `reaper_unbounded_tx`, upgrade `ActorSlot::Spawning -> ActorSlot::Active`, and call `slot_guard.commit()`.
   - Fix all 4 `MultiQueueScheduler` accounting bugs (`C2-014` — `crates/vortex-engine/src/scheduler.rs`):
     - `upsert_queue(cfg)`: when `queues.get_mut(&cfg.id)` already exists, **mutate `cfg` in place preserving `active_ids` and `waiting`**, and if `!cfg.enabled` or `cfg.max_concurrent < active_ids.len()`, emit excess `active_ids` in `SchedulerActions::to_pause`!
     - `delete_queue(id)`: migrate `active_ids` and `waiting` entries into `main` queue's `active_ids`/`waiting` (preserving `total_active` exact invariant `total_active == sum(q.active_ids.len())`!) instead of orphaning `total_active`.
     - `remove_download(id)`: remove `id` from **both** `active_ids` (decrementing `total_active`) AND `waiting` `VecDeque` (`retain(|w| w.id != id)`), plus `tracks.remove(&id)`.
     - `tick(...)`: update `q.last_schedule_minute = Some(current_minute)` **only** when `start_at_minutes == Some(current_minute)` or `stop_at_minutes == Some(current_minute)` actually fires (or track separate `last_start_minute` / `last_stop_minute`), never suppressing scheduled triggers across non-transition ticks!

2. **Supervised Transactional `PersistenceActor` & Tiered `4.5s` Shutdown Budget (`C2-007`, `C2-008` — `actors.rs`, `supervisor.rs`):**
   - Expand `PersistenceCmd`:
     ```rust
     pub enum PersistenceCmd {
         CommitCheckpoint {
             download: Box<Download>,
             events: Vec<DomainEventEnvelope>,
             ack: Option<oneshot::Sender<AppResult<()>>>,
         },
         SaveDownload {
             download: Box<Download>,
             events: Vec<DomainEventEnvelope>,
             ack: oneshot::Sender<AppResult<()>>,
         },
         UpdateQueueAndPriority {
             id: DownloadId,
             queue_id: QueueId,
             priority: Priority,
             updated_at_ms: i64,
             ack: oneshot::Sender<AppResult<()>>,
         },
         FlushAll {
             ack: oneshot::Sender<()>,
         },
     }
     ```
   - Add `DownloadRepository::commit_checkpoint_atomic(&self, dl: &Download, events: &[DomainEventEnvelope], trace_id: TraceId) -> AppResult<()>` executing `download` upsert + `download_segments` replace + `download_events` append inside **one single SQLite `IMMEDIATE` WAL transaction** (`C2-007`).
   - Store `persistence_join: Mutex<Option<JoinHandle<()>>>` inside `EngineSupervisor`.
   - Partition `EngineSupervisor::shutdown_gracefully` strictly inside the `4,500ms` engine budget (`C2-007`, `C2-008`):
     - **Phase 1 (`0..3,500ms`):** Set `shutting_down = true`, fan out `ActorControlMsg::ShutdownFlush` to all active actors concurrently via `JoinSet` (`FuturesUnordered` equivalent without extra crate!), awaiting all actor `done` notifications under `tokio::time::timeout(Duration::from_millis(3_500), ...)`.
     - **Phase 2 (`3,500..3,800ms` Hard-Kill Fallback):** If any actor exceeds `3,500ms`, fire `hard_kill_cancel.cancel()` + `abort_handle.abort()` and await Reaper `JoinSet` drain (`<= 300ms`).
     - **Phase 3 (`3,800..4,400ms` `PersistenceActor` Drain):** Send `PersistenceCmd::FlushAll`, drop `persistence_tx`, and await `persistence_join` (`<= 600ms`), guaranteeing **zero open SQLite write transactions** when `GracefulShutdownCoordinator` runs `PRAGMA wal_checkpoint(TRUNCATE)` at `4,500ms`!

3. **`DualPlaneEventBus` (`C2-009` — `crates/vortex-engine/src/actors.rs`):**
   - Split `BroadcastEventBus` internals while preserving/extending `EventBus`:
     - **Lifecycle Plane (`lossless`):** `broadcast::channel::<AppEvent>(4_096)` Carrying ONLY discrete state transitions (`Domain`, `StagedDownloadsChanged`, `BringToFront`, `PostActionCountdown`, `PostActionCancelled`, `LowDiskSpace`, `MeteredNetworkChanged`, `ConnectivityChanged`, `ClipboardUrlDetected`). Because `10 Hz` `ProgressBatch` frames are **excluded** from this ring, `4,096` slots buffer `> 15 minutes` of lifecycle transitions without `Lagged`!
     - **Telemetry Plane (`coalesced`):** `tokio::sync::watch::Sender<Arc<Vec<ProgressSnapshot>>>` holding the latest `<= 10 Hz` progress delta frame (`O(1)` memory, older unconsumed frames overwritten in place).
     - `EventSubscription` implements `pub async fn recv(&mut self) -> EventRecvOutcome` (`Event(AppEvent)` | `LaggedResyncRequired(u64)` | `Closed`), multiplexing ` biased; lifecycle_rx.recv()` ahead of `progress_watch_rx.changed()`, so lifecycle transitions can NEVER be evicted by `ProgressBatch` traffic (`C2-009`) and `Lagged` is typed explicitly for recovery (`C4-003`)!

4. **Eliminating Closed-`ctrl_rx` `100%` CPU Livelock & `256`-Slot `report_rx` Join Deadlock (`C2-015`, `C2-030` — `worker/mod.rs`, `worker/session.rs`, `worker/range_loop.rs`):**
   - Track `let mut ctrl_closed = false;` in both `run_download_actor` (`worker/mod.rs`) and `run_active_session` (`worker/session.rs`), and configure all `tokio::time::interval` tickers with **`ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip)`** (`C2-015`):
     ```rust
     tokio::select! {
         biased;
         () = hard_cancel.cancelled() => { ... break; }
         maybe_cmd = ctrl_rx.recv(), if !ctrl_closed => {
             match maybe_cmd {
                 Some(cmd) => { /* handle Pause / Cancel / ShutdownFlush / UpdateQueueAndPriority */ }
                 None => {
                     // Supervisor dropped `ctrl_tx`: disable branch (`!ctrl_closed == false`)
                     // or initiate graceful ShutdownFlush — NEVER spin!
                     ctrl_closed = true;
                     initiate_graceful_stop(&mut session);
                 }
             }
         }
         ...
     }
     ```
   - Fix `256`-slot `report_rx` worker-join deadlock (`C2-030` — `worker/session.rs:495-505` & `worker/range_loop.rs`):
     - In `range_loop.rs`, wrap every `report_tx.send(report)` in `tokio::select! { biased; () = worker_cancel.cancelled() => return Ok(()), res = report_tx.send(report) => ... }`.
     - In `session.rs` teardown, run a drain loop using `tokio::task::JoinSet` for `worker_joins`:
       ```rust
       session_cancel.cancel(); // signals all workers immediately
       while !worker_join_set.is_empty() {
           tokio::select! {
               maybe_rep = report_rx.recv() => {
                   if let Some(rep) = maybe_rep {
                       apply_committed_worker_report(&mut state, rep);
                   }
               }
               Some(join_res) = worker_join_set.join_next() => {
                   record_worker_exit(&mut state, join_res);
               }
           }
       }
       while let Ok(rep) = report_rx.try_recv() {
           apply_committed_worker_report(&mut state, rep);
       }
       ```
       `report_rx` is drained continuously until the last worker exits — `0` possibility of channel-full join deadlock!

5. **State Machine Soundness (`UX-M10` Offline Freeze, `PostProcessing` Recovery, Cancel-Safe Probe & `SpaceReservationGuard`) (`C2-031`, `C2-036` — `worker/mod.rs`, `vortex-domain/src/download.rs`):**
   - **FSM Legal Transitions (`C2-031`):**
     - When `UX-M10` detects `!platform.is_internet_available()` while `dl.state` is `Downloading` or `Probing`, transition cleanly via `DownloadCommand::ScheduleRetry { next_retry_at_ms, reason_code: ErrorCode::NetConnectionLost, attempt }` (persisted via `PersistenceActor`) *before* waiting on `tokio::select! { () = hard_cancel.cancelled() => ..., maybe = ctrl_rx.recv(), if !ctrl_closed => ..., () = online_changed.notified() => ... }`! Upon connectivity restoration, `RetryScheduled -> Probing` (`DownloadCommand::BeginProbe`) is `100%` legal!
     - In `vortex-domain/src/download.rs` (`Download::apply`), allow `DownloadState::PostProcessing` to transition legally on `DownloadCommand::ScheduleRetry` (transient `DiskFileLocked` AV lock during rename), `DownloadCommand::RequireAttention` (`SecAntivirusQuarantined` / `DiskPermissionDenied`), and `DownloadCommand::Fail` (`IntgHashMismatch`), so post-processing failures NEVER panic or strand a download permanently in `PostProcessing`!
     - In retry backoff wait (`worker/mod.rs:584-611`), guard `ctrl_rx.recv(), if !ctrl_closed` so a closed `ctrl_rx` never short-circuits `tokio::time::sleep(backoff_delay)` (`C2-031`).
   - **Cancel-Safe Probe, RAII Space Guard, `FallbackToBrowser` & `UX-M03` Ordering (`C2-036`):**
     - Select `byte_source.probe_and_stream(...)` directly against `hard_cancel.cancelled()` and `ctrl_rx.recv(), if !ctrl_closed` so `Cancel`/`Pause` during slow DNS/TLS (`10–30s`) aborts within `< 5ms`!
     - Replace raw `space_ledger.reserve(...)` / manual `release(...)` with RAII `SpaceReservationGuard` (`§2.3.3`) held on the actor stack (`Option<SpaceReservationGuard>`); early returns, panics, `Cancel`, or errors automatically release exact unconsumed reserved bytes!
     - Map `Recoverability::FallbackToBrowser` (`SecDrmUnsupported`, `ResQuotaOrCaptcha`) to `DownloadCommand::RequireAttention` (`NeedsAttention`) with `SuggestedAction::OpenInBrowser` so the user retains resumable context instead of terminal `Failed`.
     - Reset `attempt = 0` whenever a session commits `session_new_bytes > 0` before hitting a fresh transient drop (`20+` hour flaky-link downloads never exhaust `MAX_RETRY_ATTEMPTS` while making real forward progress!).
     - Execute `UX-M03` `total_size` mismatch validation **BEFORE** `dl.apply(DownloadCommand::CompleteProbe { ... })`, and when `total_size` changed mid-resume (`ResResourceChanged`), truncate `sink.reset_to_empty()` alongside `segments = SegmentMap::new(new_size)`.

6. **Ordered Contiguous `WorkerWriteQueue` & `AbortOnDrop` `CheckpointCoordinator` (`C2-032`, `C2-035` — `worker/io_pipeline.rs`, `worker/range_loop.rs`, `worker/checkpoint.rs`):**
   - `WorkerWriteQueue` (`C2-032`):
     - Stores `inflight: VecDeque<InflightWrite { range: ByteRange, handle: JoinHandle<AppResult<()>> }>` (max depth `2`).
     - `await_oldest(&mut self)` pops `oldest = inflight.pop_front()`:
       - On `Ok(Ok(()))`: commits `oldest.range` to `SegmentMap` (contiguous cursor advances strictly monotonically!).
       - On `Err` / `Ok(Err(disk_err))`: iterates remaining `inflight.drain(..)`, calls `h.abort()` on each (safe with `§2.3.1` heap-pinned IOCP ops!), awaits their cancellation without committing their ranges to `SegmentMap`, sets `poisoned_err = Some(disk_err)`, and returns `Err(disk_err)`. Zero unwritten holes can ever enter `SegmentMap::completed`!
   - Unknown-size single-stream retry (`range_loop.rs:297-315`, `C2-032`): when `total_size.is_none()` or `!supports_range` restarts from byte `0`, call `sink.truncate_to_zero(trace_id).await?` and `shared_env.reset_unranged_progress()` *before* streaming byte `0`.
   - `CheckpointCoordinator` (`C2-035`):
     - Honor `cfg.checkpoint_interval_secs.clamp(1, 120)` directly (removing the artificial `.min(2)` cap that caused `30x` excess SSD wear when configured to `60s`!).
     - Store `inflight_bg: Option<JoinHandle<()>>` + `epoch: u64`. `trigger_background` only spawns if `inflight_bg.as_ref().is_none_or(JoinHandle::is_finished)`, incrementing `epoch` and passing `epoch` into `sink.write_sidecar_fenced(&meta, epoch, trace_id)` (`§2.3.2`).
     - `impl Drop for CheckpointCoordinator` calls `if let Some(h) = self.inflight_bg.take() { h.abort(); }`.
     - `finalize_and_persist(&mut self, outcome, ...)`:
       1. If `outcome` is `Cancel`: aborts & awaits `inflight_bg` immediately, fences sidecar (`sink.fence_finalized()`), persists `Cancelled` via `PersistenceCmd::SaveDownload` (with `ack`), and unlinks `.vortex` + `.vortex.meta`.
       2. If `outcome` is `Pause`, `Complete`, `Retry`, or `Error`: awaits (or aborts stale) `inflight_bg`, increments `epoch` (`S_final > S_bg`), commits `PersistenceCmd::CommitCheckpoint` awaiting `ack` (if `ack` fails on `Pause`, logs `ERROR`, keeps `.vortex.meta` fenced on disk, and surfaces `AppResult::Err` to caller rather than silently claiming clean pause!), and preserves any prior `WorkerError` if post-loop sidecar write fails (`first_error.or(checkpoint_err)`).

7. **Cancel Cleanup, Parallel Control Fan-Out, Offloaded Metered Watcher, Seqlock `WorkerLiveTracker` & Deterministic Test Harness (`C2-017`, `C2-020`, `C2-022`, `C2-040`, `C2-041`, `C2-043`):**
   - `EngineSupervisor::cancel` (`C2-020`): when `id` has no live actor (already `Paused`/`Queued`/`NeedsAttention`), fetch `download_repo.find_by_id`, mark `Cancelled` via `PersistenceActor`, fence & unlink `dl.temp_path()` (`.vortex`) and `dl.sidecar_path()` (`.vortex.meta`) inside `spawn_blocking`, and release any scheduler waiting entry. Propagate `3s` actor control timeout in `send_control` by escalating to `actor.cancel.cancel()` + awaiting Reaper exit (`<= 500ms`) or returning `ErrorCode::BugInternalIsolated` instead of silent `Ok(())`.
   - Parallelize `stop_queue` and `pause_all` via `tokio::task::JoinSet` (`O(max_actor_latency) <= 3s` total instead of `N * 3s = 24s+`!), and use `DownloadRepository::list_by_queue(&queue_id, trace_id)` (indexed `idx_downloads_queue_state`) in `start_queue` (`C2-020`).
   - Offload `INetworkCostManager` (`C2-017` + `§2.6.4`): `EngineSupervisor` subscribes to `platform.subscribe_metered_network()` (`tokio::sync::watch::Receiver<bool>` fed every `3s` by the dedicated `vortex-win32-mta` background OS thread — **0 COM calls on Tokio worker threads**!). In `session.rs`, reset `pausing_for_hold = false` inside an error guard if `send_self_pause` fails so the next tick retries cleanly.
   - `WorkerLiveTracker` (`C2-022` — `worker/scaling.rs`): per-worker seqlock (`seq: AtomicU64`) around `(current_offset, ewma_speed_bps, last_mono_ns)` using `clock.monotonic_ns()` elapsed nanoseconds (`elapsed_ns >= 25_000_000`) and `min_rtt_us.fetch_min(sample_rtt_us, Ordering::Relaxed)` (initialized to `u64::MAX`, mapped to `None` when `== u64::MAX`).
   - Remove `MidCheckpointHook` (`C2-040`) from `EngineSupervisor::start`, `EngineContext`, and `crates/vortex-engine/src/lib.rs`, replacing its single test call site in `torture_and_bulkhead.rs:448` with `#[cfg(feature = "failpoints")]` `vortex_io::failpoints::ScopedFailpoint::arm("engine::mid_checkpoint", ...)` (`§2.3.5`).
   - Introduce `TestEngineHarness` RAII wrapper across all 5 `crates/vortex-engine/tests/*.rs` suites (`C2-041`) whose `async fn shutdown(self)` (plus safety `Drop` aborting `TestLabServer` & supervisor tokens) deterministically drains `EngineSupervisor::shutdown_gracefully` and `TestLabServer::shutdown`, eliminating cross-test task/handle leaks.

#### File-by-File Surgical Implementation Plan (`§2.2` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-domain/src/download.rs` | Modify | `C2-031` | `480 → 500` | Permit `PostProcessing -> RetryScheduled / NeedsAttention / Failed` recovery transitions in `Download::apply`. |
| `crates/vortex-engine/src/lib.rs` | Modify | `C2-009`, `C2-040` | `35 → 35` | Export `DualPlaneEventBus` (aliasing `BroadcastEventBus` for compatibility); remove `MidCheckpointHook`. |
| `crates/vortex-engine/src/actors.rs` | Modify | `C2-007`, `C2-009` | `310 → 415` | Replace single broadcast ring with `DualPlaneEventBus` (lossless `4,096` lifecycle plane + coalesced `watch` progress plane); add supervised `PersistenceActor` `JoinHandle`, transactional `CommitCheckpoint`, `SaveDownload`, `UpdateQueueAndPriority`, and `FlushAll`. |
| `crates/vortex-engine/src/scheduler.rs` | Modify | `C2-006`, `C2-014`, `C2-043` | `590 → 560` | Add two-phase `try_reserve_slot`/`rollback_reserved_slot`, preserve `active_ids` in `upsert_queue`, migrate `active_ids` in `delete_queue`, purge `waiting` in `remove_download`, fix `last_schedule_minute` gate, and extract unit tests to `scheduler_tests.rs`. |
| `crates/vortex-engine/src/supervisor.rs` | Modify | `C2-001`, `C2-002`, `C2-006`, `C2-007`, `C2-008`, `C2-020`, `C2-040` | `565 → 540` | Delete `spawn_tx(128)`; introduce `Weak<SupervisorCore>` Reaper + `JoinSet`, `ActorSlot::{Spawning, Active, Stopping}`, RAII `SlotReservationGuard`, non-active `.vortex` cancel cleanup, escalated control timeout, and 3-phase `3.5s + 0.3s + 0.6s` `shutdown_gracefully`. |
| `crates/vortex-engine/src/supervisor_scheduler.rs` | Modify | `C2-002`, `C2-017`, `C2-020`, `C2-043` | `495 → 485` | Parallelize `stop_queue` & `pause_all` via `JoinSet`, index `start_queue` via `list_by_queue`, subscribe to `watch::Receiver<bool>` metered-network feed AND `AppEvent::LowDiskSpace` auto-pause, and add dedicated unit tests. |
| `crates/vortex-engine/src/worker/mod.rs` | Modify | `C2-015`, `C2-031`, `C2-035`, `C2-036`, `C2-040` | `585 → 575` | Guard `ctrl_rx.recv(), if !ctrl_closed`, `MissedTickBehavior::Skip`, cancel-selectable `probe_and_stream`, RAII `SpaceReservationGuard`, pre-`CompleteProbe` `UX-M03`, `FallbackToBrowser -> NeedsAttention`, progress-reset `attempt`, and legal `UX-M10`/`PostProcessing` transitions. |
| `crates/vortex-engine/src/worker/session.rs` | Modify | `C2-015`, `C2-017`, `C2-030`, `C2-035` | `610 → 590` | Guard `ctrl_rx.recv(), if !ctrl_closed`, read zero-cost `metered_rx.borrow()` with retryable `pausing_for_hold`, and drain `report_rx` concurrently inside `tokio::select!` against `worker_join_set.join_next()`. |
| `crates/vortex-engine/src/worker/checkpoint.rs` | Modify | `C2-035`, `C2-043` | `435 → 455` | `AbortOnDrop` `inflight_bg` handle, epoch-fenced `S_bg <= S_final`, honor `1..=120s` interval, surface `Pause` commit errors, preserve prior `WorkerError`, and add unit test suite. |
| `crates/vortex-engine/src/worker/io_pipeline.rs` | Modify | `C2-032`, `C2-043` | `415 → 435` | Abort remaining `inflight` writes immediately when `inflight[0]` fails without advancing `SegmentMap` cursor; add hole-prevention unit tests. |
| `crates/vortex-engine/src/worker/range_loop.rs` | Modify | `C2-030`, `C2-032` | `595 → 610` | Cancel-selectable `report_tx.send`, and truncate `.vortex` + reset `SegmentMap` to byte `0` on unknown-size single-stream retry. |
| `crates/vortex-engine/src/worker/scaling.rs` | Modify | `C2-022` | `605 → 620` | Seqlock `WorkerLiveTracker` with `Clock::monotonic_ns()` elapsed delta and `AtomicU64::fetch_min` `min_rtt_us`. |
| `crates/vortex-engine/tests/*.rs` (`5` files) | Modify | `C2-040`, `C2-041` | Test-only | Wrap `EngineSupervisor` + `TestLabServer` in deterministic `TestEngineHarness` calling `shutdown_gracefully` + `ScopedFailpoint`. |

---

### 2.3 Win32 IOCP Overlapped Disk I/O, Volume Space Ledger, Sidecar Epoch Fencing & `#[cfg(feature = "failpoints")]` (`5` Defects — Wave 2)

**Owned Defects Resolved:** `C2-044`, `C2-046`, `C2-047`, `C2-048`, `C2-050`.

#### Formal `// SAFETY:` Invariants & Architectural Trade-Off Matrix (`§2.3`)

- **Invariant `INV-IO-1` (Kernel-Owned Heap-Pinned `OVERLAPPED` Lifetime — `C2-044`):** An `OVERLAPPED` control block and its DMA payload buffer passed to `WriteFile` / `ReadFile` on a `FILE_FLAG_OVERLAPPED` handle MUST reside at a stable heap address (`Box::into_raw(Box::new(IocpOp))`) and MUST NOT be freed, moved, or mutated in Rust until the Windows kernel dequeues its completion packet from `GetQueuedCompletionStatusEx` (or `WriteFile` returns `FALSE` synchronously with `GetLastError() != ERROR_IO_PENDING`). Dropping or cancelling the awaiting Rust `Future` drops only the `oneshot::Receiver`, NEVER the in-flight `IocpOp` or `Bytes` buffer.
- **Invariant `INV-IO-2` (Monotonic Sidecar Epoch & Post-Finalize Tombstone Fence — `C2-046`):** For any `SparseFileSink`, let $E_1 < E_2 < \dots$ be sidecar epochs assigned under `sidecar_lock`. No sidecar write with epoch $E \le E_{\text{committed}}$ or after `finalized == true` may touch the filesystem; `finalize()` and `verify_hash()` acquire the same async state gate, and `FlushFileBuffers` (`File::sync_data`) completes **strictly before** the `.vortex` handle is closed and renamed.
- **Invariant `INV-IO-3` (Atomic Mount-Point Volume Reservation — `C2-047`):** Every path $P$ maps to its canonical volume mount root $V(P)$ via `GetVolumePathNameW` (or `statvfs`/`st_dev` on Unix), and `available_physical_bytes(V) - (reserved_bytes(V) + requested) >= min_free_reserve` is evaluated and committed atomically inside the per-volume mutex on a `spawn_blocking` worker, returning an RAII `SpaceReservationGuard` whose `Drop` restores any unconsumed reservation bytes.

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **Windows Async Random-Offset Disk Writes (`C2-044`)** | Keep `OverlappedEventPool` (`CreateEventW` + `GetOverlappedResult(TRUE)` inside `spawn_blocking`) with `ResetEvent`. *Fails:* Blocks 1 OS thread per concurrent disk write (`16 downloads * 2 inflight = 32` blocked threads), and aborting `spawn_blocking` handle doesn't prevent thread proliferation. | Synchronous non-overlapped `FileExt::seek_write` inside `spawn_blocking`. *Fails:* Windows serializes concurrent `WriteFile` calls on the same non-overlapped `HANDLE` via the kernel `FO_SYNCHRONOUS_IO` file-object lock, destroying 16-connection NVMe parallelism! | **True Win32 IOCP Dispatcher (`CreateIoCompletionPort` + 1 Dedicated `vortex-io-iocp` Thread Running `GetQueuedCompletionStatusEx(64)` + `#[repr(C)]` Heap-Pinned `IocpWriteOp` Owning `OVERLAPPED` + `Bytes` + `Arc<File>`).** Zero blocked pool threads, true concurrent NVMe scatter-write parallelism, `100%` cancel-safe on future drop, `NULL` `lpNumberOfBytesWritten`. |
| **Sidecar Concurrency & Post-Finalize Fencing (`C2-046`)** | Rely on `CheckpointCoordinator` callers never overlapping `write_sidecar`. *Fails:* Violates defense-in-depth; any retry/cancel interleaving collides on `.vortex.meta.tmp` or resurrects `.vortex.meta` after `finalize()`. | Keep `.vortex.meta` open permanently and overwrite in-place via `seek(0)` + `set_len`. *Fails:* Crash mid-write leaves a half-written corrupt JSON `.vortex.meta` sidecar! | **Per-Sink `tokio::sync::Mutex<SidecarFenceState>` (`last_epoch: u64`, `finalized: bool`) + Unique `<name>.vortex.meta.{epoch}.tmp` + `sync_all()` + Bounded `ERROR_SHARING_VIOLATION` Retry Rename.** Crash-atomic AND strictly serialized against `finalize()`/`verify_hash()`. |
| **Failpoint Infrastructure (`C2-040`, `C2-050`)** | Keep runtime `OnceLock<Mutex<HashMap>>` in release builds with `Ordering::SeqCst`. *Fails:* Exports fault-injection surface in production binaries (`TH-31` tampering vector) and still races parallel tests calling `clear_all()`. | External `fail` crate dependency. *Fails:* Adds new third-party dependency and still uses process-global string state unless scoped. | **Strict `#[cfg(feature = "failpoints")]` Compile Gate (`const fn eval(_) -> Ok(())` in release = `0` instructions, `0` symbols) + Acquire/Release Counter + RAII `ScopedFailpoint` Holding Per-Test Lock.** |

#### 2.3.1 – 2.3.5 Concrete Rust Signatures, `// SAFETY:` Proofs & Algorithms (`vortex-io`)

1. **Win32 IOCP Overlapped Completion Dispatcher (`C2-044` — `crates/vortex-io/src/iocp.rs` & `sink.rs`):**
   ```rust
   /// Heap-pinned I/O control block transferred across the Rust -> NT Kernel IOCP boundary.
   ///
   /// Layout Invariant: `#[repr(C)]` places `overlapped` at byte offset `0`, so the
   /// `*mut OVERLAPPED` returned by `GetQueuedCompletionStatusEx` casts losslessly back
   /// to `*mut IocpIoOp` via `Box::from_raw`.
   #[repr(C)]
   struct IocpIoOp {
       overlapped: OVERLAPPED,
       payload: Bytes,        // Reference-counted immutable slab; valid until IOCP dequeue!
       _file_pin: Arc<File>,  // Prevents `CloseHandle` until kernel DMA completes!
       tx: oneshot::Sender<std::io::Result<usize>>,
   }
   ```
   - **Submission & `// SAFETY:` Proof (`submit_write_chunk`):**
     ```rust
     // SAFETY:
     // 1. `file_handle` was opened via `open_verified_regular_file(..., overlapped: true)`
     //    with `FILE_FLAG_OVERLAPPED` and bound once to `self.iocp_port` via
     //    `CreateIoCompletionPort(file_handle, self.iocp_port, 0, 0)` (with
     //    `SetFileCompletionNotificationModes` NOT setting `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`,
     //    guaranteeing an IOCP packet is queued on BOTH synchronous return != 0 AND `ERROR_IO_PENDING`).
     // 2. `op_ptr` is allocated via `Box::into_raw(Box::new(IocpIoOp { ... }))`; neither `overlapped`
     //    nor `payload` (`Bytes` backing heap buffer) moves or deallocates even if the caller drops
     //    `rx: oneshot::Receiver` before completion.
     // 3. `chunk_len <= 16 * 1024 * 1024` fits losslessly in `u32` and `lpNumberOfBytesWritten`
     //    is `ptr::null_mut()` as mandated by Win32 for overlapped `WriteFile`.
     // 4. If `ok == FALSE && err != ERROR_IO_PENDING`, the kernel queued NO IOCP packet, so we
     //    immediately reclaim `Box::from_raw(op_ptr)` right here without leak or double-free.
     ```
   - **Completion Thread (`vortex-io-iocp`):** Loops on `GetQueuedCompletionStatusEx(iocp_port, entries.as_mut_ptr(), 64, &raw mut removed, INFINITE, FALSE)`. On wakeup:
     - A sentinel packet (`lpOverlapped.is_null()` posted via `PostQueuedCompletionStatus(port, 0, SHUTDOWN_KEY, ptr::null_mut())` in `IocpDispatcher::drop`) terminates the loop and calls `CloseHandle(iocp_port)`.
     - For each real `entry` (`!entry.lpOverlapped.is_null()`), reclaims `let op = unsafe { Box::from_raw(entry.lpOverlapped.cast::<IocpIoOp>()) };`, inspects `GetOverlappedResult(op._file_pin.as_raw_handle(), &raw const op.overlapped, &raw mut transferred, FALSE)` (non-blocking `bWait = FALSE` since completion already arrived!), and sends `Ok(transferred as usize)` or `Err(io::Error::last_os_error())` over `op.tx` (harmless no-op if caller cancelled!).
   - **`allocated_bytes_on_disk` Fix (`C2-044`):**
     ```rust
     // SAFETY: `wide` is NUL-terminated UTF-16; `SetLastError(0)` / checking `GetLastError() != NO_ERROR`
     // disambiguates genuine failure from exact `(4 GiB - 1) + k * 4 GiB` file sizes where low DWORD == `INVALID_FILE_SIZE`.
     let mut high: u32 = 0;
     let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &raw mut high) };
     if low == INVALID_FILE_SIZE {
         let err = unsafe { GetLastError() };
         if err != NO_ERROR {
             return Err(map_win32_code_to_vortex(err, trace_id));
         }
     }
     let total = (u64::from(high) << 32) | u64::from(low);
     ```
   - **Safe `finalize` Handle Lifetime (`C2-044`):** `finalize` locks `sink_state`, verifies `FlushFileBuffers` (`file.sync_data()`) succeeds via `spawn_blocking` *while `SinkState::file` is still `Some(Arc<File>)`*, then drops `Arc<File>` so Windows releases the handle cleanly, unlinks `.vortex.meta`, and atomically renames `.vortex` → final destination via Blueprint 01's `rename_verified_no_overwrite`.

2. **Epoch-Fenced Sidecar Serialization & Bounded Shared `read_at` (`C2-046` — `crates/vortex-io/src/sidecar_io.rs`):**
   - `SidecarCoordinator` holds `tokio::sync::Mutex<SidecarFenceState { last_epoch: u64, finalized: bool }>`.
   - `write_sidecar_fenced(&self, meta: &SidecarMetadata, epoch: u64, trace_id: TraceId) -> AppResult<()>`:
     1. Locks `SidecarFenceState`. If `state.finalized || epoch <= state.last_epoch`, returns `Ok(())` immediately (stale out-of-order checkpoint dropped safely!).
     2. Serializes JSON and offloads to `spawn_blocking`: writes `<file>.vortex.meta.{epoch}.tmp` (via Blueprint 01's `open_verified_regular_file`), calls `tmp_file.sync_all()`, closes `tmp_file`, and renames `.meta.{epoch}.tmp` → `.vortex.meta` with a bounded `5`-attempt (`15ms..120ms`) retry loop ONLY on Win32 `ERROR_SHARING_VIOLATION (32)` / `ERROR_ACCESS_DENIED (5)` (cleaning up `.meta.{epoch}.tmp` on failure).
     3. Updates `state.last_epoch = epoch`.
   - `verify_hash` and `finalize` both acquire `SidecarFenceState` (preventing concurrent `verify_hash` vs `finalize` file-move races); `finalize` sets `state.finalized = true` permanently.
   - `read_at(&self, offset: u64, len: usize, trace_id: TraceId) -> AppResult<Bytes>` enforces `const MAX_SINK_READ_AT_BYTES: usize = 16 * 1024 * 1024` (rejecting `len > MAX_SINK_READ_AT_BYTES` with `ErrorCode::BugInternalIsolated`), and reads directly from the open `Arc<File>` via IOCP `ReadFile` (or opens with `share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)` inside `spawn_blocking`).

3. **Mount-Point-Accurate `VolumeSpaceManager`, RAII `SpaceReservationGuard` & `LowDiskSpace` Auto-Pause (`C2-047` — `crates/vortex-io/src/space.rs`):**
   - `resolve_volume_mount_key(target_dir: &Path) -> String`:
     - On `#[cfg(windows)]`: walks `target_dir.ancestors()` to the deepest existing directory and calls `GetVolumePathNameW` (`Win32::Storage::FileSystem::GetVolumePathNameW`), returning the uppercase-normalized trailing-backslash volume root (e.g., `C:\`, `C:\MOUNTS\DATA\`, `\\SERVER\SHARE\`). If no ancestor exists yet, strips `\\?\UNC\` → `\\SERVER\SHARE\` or `\\?\X:\` → `X:\`.
     - On `#[cfg(unix)]`: stats nearest existing ancestor and keys by `format!("dev:{}", metadata.dev())` while querying free bytes via `statvfs`.
   - Fix `filesystem_max_file_bytes` ordering: evaluate `FAT` / `FAT16` (`2_147_483_647` bytes = `2 GiB - 1`) **before** `FAT32` (`4_294_967_295` bytes = `4 GiB - 1`).
   - Atomic `reserve_guarded(&self, target_dir: PathBuf, bytes: u64, trace_id: TraceId) -> AppResult<SpaceReservationGuard>`:
     - Runs inside `spawn_blocking` (or sync method explicitly documented for `spawn_blocking` callers): locks `self.volumes: Mutex<FxHashMap<String, u64>>`, queries `GetDiskFreeSpaceExW` *while holding the volume ledger mutex* (so 16 concurrent probes on the same mount point never over-commit the last `500 MiB`!), verifies `free_bytes.saturating_sub(*reserved + bytes) >= self.min_free_reserve_bytes`, increments `*reserved += bytes`, and returns `SpaceReservationGuard`.
     - `SpaceReservationGuard::consume(&self, flushed_bytes: u64)` atomically decrements both `self.remaining` (`fetch_update` saturating sub) and the volume's `*reserved` counter as disk slabs commit; `Drop` releases any remaining `self.remaining.swap(0, Ordering::AcqRel)` back to the volume ledger!

4. **Cancel-Aware Bounded `IntegrityVerifier` (`C2-048` — `crates/vortex-io/src/integrity.rs`):**
   - Add `verify_limiter: Semaphore` (`const MAX_CONCURRENT_VERIFIERS: usize = 2`) and `buf_pool: Mutex<Vec<Vec<u8>>>` (`max 4` pooled `2 MiB` buffers) to `IntegrityVerifier`.
   - `verify_file_cancellable(&self, path: &Path, expected: &ExpectedHash, cancel: CancellationToken, trace_id: TraceId) -> AppResult<()>`:
     1. Acquires `Semaphore` permit via `tokio::select! { biased; () = cancel.cancelled() => return Err(...), p = self.limiter.acquire() => p }`.
     2. Inside `spawn_blocking`, pops a pooled `2 MiB` buffer, loops `file.read(&mut buf)`: checks `if cancel.is_cancelled()` on **every `2 MiB` iteration** (returning prompt cancellation error and returning `buf` to `buf_pool`), feeds `hasher.update(&buf[..n])` (avoiding unbounded global Rayon work-stealing saturation across active downloads), and returns `buf` to `buf_pool` before comparing constant-time/exact digest (`ErrorCode::IntgHashMismatch` on mismatch).

5. **Zero-Cost Compile-Gated `failpoints` (`C2-050`, `C2-040` — `crates/vortex-io/src/failpoints.rs`, `Cargo.toml`s):**
   - Add `[features] failpoints = []` to `crates/vortex-io/Cargo.toml`, `crates/vortex-storage/Cargo.toml` (`failpoints = ["vortex-io/failpoints"]`), and `crates/vortex-engine/Cargo.toml` (`failpoints = ["vortex-io/failpoints"]`).
   - Production default (`not(feature = "failpoints")`): `pub mod failpoints` exposes ONLY `#[inline(always)] pub const fn eval(_name: &str) -> std::io::Result<()> { Ok(()) }` (`pub(crate)` or hidden `#[doc(hidden)]`, zero static state!).
   - Feature-enabled (`cfg(feature = "failpoints")`): `ScopedFailpoint::arm(name, action) -> ScopedFailpointGuard` acquires a per-failpoint-or-suite lock, updates `HashMap` under `Mutex`, increments `ACTIVE_COUNT` with `Ordering::Release` (paired with `ACTIVE_COUNT.load(Ordering::Acquire)` in `eval`), and removes `name` + decrements `ACTIVE_COUNT` (`Ordering::Release`) in `Drop`.

#### File-by-File Surgical Implementation Plan (`§2.3` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-io/Cargo.toml`<br>`crates/vortex-engine/Cargo.toml`<br>`crates/vortex-storage/Cargo.toml` | Modify | `C2-040`, `C2-050` | `25 → 30` | Add opt-in `failpoints = []` Cargo feature (disabled by default in release binaries; enabled in integration test targets). |
| `crates/vortex-io/src/iocp.rs` | **New** | `C2-044` | `0 → 260` | Extracted Win32 IOCP completion dispatcher (`CreateIoCompletionPort`, `GetQueuedCompletionStatusEx`, `#[repr(C)]` heap-pinned `IocpIoOp`, `16 MiB` `4 KiB`-aligned chunk loop, clean shutdown sentinel). |
| `crates/vortex-io/src/sidecar_io.rs` | **New** | `C2-046` | `0 → 185` | Extracted `SidecarCoordinator` (`tokio::sync::Mutex<SidecarFenceState>`, monotonic epoch check, `.vortex.meta.{epoch}.tmp` + `sync_all()` + AV sharing-violation retry rename, post-finalize fence). |
| `crates/vortex-io/src/sink.rs` | Modify | `C2-044`, `C2-046`, `C2-047` | `835 → 465` | Delete `OverlappedEventPool`; integrate `IocpDispatcher` + Blueprint 01's `open_verified_regular_file(..., overlapped: true)`; check `GetLastError()` on `GetCompressedFileSizeW == INVALID_FILE_SIZE`; retain `Arc<File>` until `sync_data()` completes; bound `read_at <= 16 MiB`; fix `map_disk_io_error`. |
| `crates/vortex-io/src/space.rs` | Modify | `C2-047` | `380 → 445` | Resolve mount points via `GetVolumePathNameW` / `\\?\UNC\` / Unix `dev()`; fix `FAT16` (`2 GiB - 1`) before `FAT32`; atomic locked `GetDiskFreeSpaceExW` reservation + RAII `SpaceReservationGuard`. |
| `crates/vortex-io/src/integrity.rs` | Modify | `C2-048` | `225 → 275` | Add `CancellationToken`-aware `2 MiB` chunk loop, `Semaphore(2)` concurrency cap, and `4 x 2 MiB` buffer pool. |
| `crates/vortex-io/src/failpoints.rs` | Modify | `C2-050` | `80 → 115` | Gate registry behind `#[cfg(feature = "failpoints")]` (`const fn` no-op in release), Acquire/Release atomics, and RAII `ScopedFailpointGuard`. |

---

### 2.4 SQLite WAL Concurrency, Safe Self-Healing, Unified Sidecar Recovery & Serialized `ConfigManager` (`7` Defects — Wave 2 + `C3-073`)

**Owned Defects Resolved:** `C2-053`, `C2-055`, `C2-056`, `C2-057`, `C2-058`, `C2-059`, `C3-073`.

#### Formal Durability Invariants & Architectural Trade-Off Matrix (`§2.4`)

- **Invariant `INV-DB-1` (Never Quarantine Transient Lock Contention — `C2-053`):** A database file `vortex.db` may be quarantined to `vortex.db.corrupt.<unix_ms>` **if and only if** `rusqlite` reports raw FFI primary result codes `SQLITE_CORRUPT` (`11`) or `SQLITE_NOTADB` (`26`), OR `PRAGMA quick_check(1)` returns a row `!= "ok"`. Transient errors (`DatabaseBusy`, `DatabaseLocked`, `SystemIoFailure`, `DiskFull`, `CannotOpen`) MUST surface `ErrorCode::DiskFileLocked` / `DiskInsufficientSpace` / `DiskPermissionDenied` without renaming or modifying `vortex.db`!
- **Invariant `INV-DB-2` (Crash-Atomic Verified Backups & Numeric Recency — `C2-053`):** Backups write exclusively via SQLite Online Backup API (`rusqlite::backup::Backup`) to `vortex.db.bak.<unix_ms>.tmp`, run `PRAGMA quick_check` + `File::sync_all()` on `.tmp`, atomically `rename` to `vortex.db.bak.<unix_ms>`, and prune older backups sorted by parsed `u64` suffix (`u64::from_str`, never lexicographical ASCII).
- **Invariant `INV-DB-3` (Single Unified Non-Clobbering Sidecar Recovery — `C2-055`, `C3-073`):** Sidecar recovery runs in **one** canonical routine (`recover_orphan_sidecars` in `vortex-storage`, invoked during startup self-healing rather than duplicated in `vortex-platform`):
  1. Walks `scan_dirs` up to **depth `2`** (root + category subfolders) inside `spawn_blocking`, skipping symlinks/reparse points (`file_type().is_symlink() == false`).
  2. Reads `.vortex.meta` with a strict `64 KiB` ceiling (`File::take(65_536)`).
  3. Validates `meta.file_name` through `FilenameSanitizer::sanitize` and verifies `meta.save_dir` is canonically contained within `allowed_roots` (`TH-29`) and `temp_vortex = meta.save_dir.join(format!("{}.vortex", sanitized_name))` exists as a regular file (`std::fs::symlink_metadata(&temp_vortex)` succeeds and `is_file()`).
  4. Inserts using **`INSERT INTO downloads (...) VALUES (...) ON CONFLICT(id) DO NOTHING`** so an older `.vortex.meta` NEVER overwrites a newer row restored from SQLite or `.db.bak`!
  5. Orphan `.vortex` cleanup unlinks a `.vortex` file **ONLY** when `!known_temp_paths.contains(&path) && !companion_meta_exists` **AND** `std::fs::symlink_metadata(&path)` explicitly returns `Ok(m)` with **`m.is_file() && m.len() == 0`** (NEVER `map_or(true, ...)`, so `ERROR_SHARING_VIOLATION` or multi-gigabyte partials are NEVER deleted!).
- **Invariant `INV-CFG-1` (Serialized Full-Fidelity `ConfigManager` — `C2-058`):** All `ConfigManager::update` mutations serialize under `update_lock: tokio::sync::Mutex<()>`, write all **21** `AppConfig` keys via `toml::to_string_pretty` (+ header comments) inside `spawn_blocking` to unique `config.toml.{epoch}.tmp` + `sync_all()`, rotate existing valid `config.toml` → `config.toml.bak` (NEVER overwriting a healthy `config.toml.bak` during fallback default recovery!), and reject `schema_version > CURRENT_CONFIG_SCHEMA_VERSION` with `ErrorCode::DbCorruptOrIncompatible` (`VTX-DB-001`) instead of silently downgrading a newer binary's config.

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **SQLite Connection Concurrency (`C2-053`, `C2-056`)** | Single `Arc<Mutex<Connection>>` shared by readers and writers. *Fails:* Blocks `list_all()` / UI polls behind `IMMEDIATE` checkpoint transactions; wastes WAL's multi-reader capability. | Unbounded per-query `Connection::open` inside `spawn_blocking`. *Fails:* Repeated schema pragma overhead (`~1.5ms`/open) and unbounded file descriptor spike under IPC bursts. | **WAL Single-Writer + Bounded Read-Only Pool (`1` `Mutex<Connection>` Writer with `synchronous = NORMAL`, `busy_timeout = 5,000ms`, `BEGIN IMMEDIATE` + `BoundedReadPool` of `4` `SQLITE_OPEN_READ_ONLY` WAL Connections with `query_only = ON`, `busy_timeout = 5,000ms`).** Zero reader-writer blocking, bounded `5` FDs, `O(1)` batched segment hydration. |
| **Startup Self-Healing & Sidecar Import (`C2-055`, `C3-073`)** | Keep two separate sidecar scanners in `vortex-storage/src/db.rs` and `vortex-platform/src/lifecycle.rs`. *Fails:* Divergent security checks, duplicate disk I/O at cold start, and contradictory `INSERT OR REPLACE` vs `save` semantics. | Delete SQLite recovery in `vortex-storage` and do everything in `vortex-platform`. *Fails:* `vortex-storage` unit/crash tests lose self-contained DB + sidecar recovery verification. | **Single `DownloadRepository::import_orphan_sidecars_safe(&self, scan_dirs, allowed_roots, clock, trace_id)` Implemented Once in `vortex-storage/src/sidecar_recovery.rs` and Invoked by `vortex-platform::run_startup_self_healing` After Dirty-Active-to-`Paused` Reconciliation.** `100%` DRY, `TH-29`-enforced, `ON CONFLICT(id) DO NOTHING`, `0`-byte-verified orphan sweep. |

#### 2.4.1 – 2.4.5 Concrete Schema `v3`, Signatures & Algorithms (`vortex-storage`, `vortex-platform`)

1. **Strict Corruption Classifier, `5,000ms` Busy Timeout & Atomic Verified Backup (`C2-053` — `crates/vortex-storage/src/db.rs`):**
   ```rust
   fn is_confirmed_sqlite_corruption(err: &rusqlite::Error) -> bool {
       use rusqlite::ffi::{SQLITE_CORRUPT, SQLITE_NOTADB};
       err.sqlite_error()
           .is_some_and(|e| matches!(e.extended_code & 0xFF, SQLITE_CORRUPT | SQLITE_NOTADB))
   }
   ```
   - `verify_file_integrity(db_path: &Path)`: opens with `SQLITE_OPEN_READ_WRITE`, immediately configures `conn.busy_timeout(Duration::from_millis(5_000))`, and runs `PRAGMA quick_check(1)` (fast `< 15ms` B-tree & page header verification at cold boot; full `PRAGMA integrity_check` remains available on `DiagnosticsPort::check_health`).
     - If `Ok("ok")` → `IntegrityVerdict::Healthy`.
     - If `Ok(msg)` where `msg != "ok"` or `Err(e)` where `is_confirmed_sqlite_corruption(&e)` → `IntegrityVerdict::Corrupt(detail)` (triggers quarantine rename to `.corrupt.<unix_ms>` + restore from numeric-latest verified `.db.bak.<ts>`).
     - Any other `Err(e)` (`DatabaseBusy`, `DatabaseLocked`, `DiskFull`, `PermissionDenied`) → `IntegrityVerdict::TransientOrIoError(map_rusqlite_err(e, trace_id))` — **aborts open cleanly without touching `vortex.db`**!
   - `create_verified_backup`: writes via `rusqlite::backup::Backup::new(&src, &mut tmp_dst)` (`step(128)` pages with `Duration::from_millis(5)` yield) into `vortex.db.bak.<now_ms>.tmp`, executes `PRAGMA quick_check(1)` on `tmp_dst`, drops `tmp_dst`, opens `std::fs::File` on `.tmp` to call `sync_all()`, atomically `std::fs::rename`s `.tmp` → `vortex.db.bak.<now_ms>`, and prunes backups beyond the newest `3` sorted by `parse_backup_timestamp_u64(filename)`.
   - Provide `pub async fn open_with_self_healing_async(...) -> AppResult<(SqliteDatabase, DbRecoveryReport)>` offloading the entire open + integrity check + backup + depth-2 sidecar scan onto `tokio::task::spawn_blocking` (`C2-056`).

2. **WAL Read Pool, `Schema v3` (`max_chunk_lease_bytes` + `ON DELETE CASCADE`) & `O(1)` Batched Segment Hydration (`C2-056`, `C2-059` — `db.rs`, `repos.rs`):**
   - Bump `CURRENT_SCHEMA_VERSION` from `2` to `3` inside an `IMMEDIATE` migration transaction (setting `PRAGMA foreign_keys = ON` on every writer AND reader connection!):
     - Migration `v2 -> v3`:
       1. Adds `max_chunk_lease_bytes INTEGER` to `downloads` (persisting & restoring `SegmentMap.max_chunk_lease_bytes`, fixing `TH-25` policed-CDN lease loss on restart!).
       2. Rebuilds child tables `download_segments`, `download_events`, and `download_secrets` with `FOREIGN KEY (download_id) REFERENCES downloads(id) ON DELETE CASCADE` (`C2-059`), plus indexes `CREATE INDEX IF NOT EXISTS idx_downloads_active_url ON downloads(state_slug, url)` and `CREATE INDEX IF NOT EXISTS idx_events_download_seq ON download_events(download_id, occurred_at_ms DESC, rowid DESC)`.
   - Wrap `seed_defaults_sync` in `let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?; ... tx.commit()?;` (`32` autocommit fsyncs collapse to **1** single WAL commit, cutting fresh-install cold boot by `~40–120ms`!).
   - Eliminate `N + 1` queries in `list_all` and `list_by_queue` (`C2-056`):
     - Fetch `downloads` rows in query 1, then fetch ALL `download_segments` rows in **1 single query** (`SELECT download_id, start_byte, end_byte FROM download_segments ORDER BY download_id, start_byte ASC` for `list_all`, or `SELECT s.download_id, s.start_byte, s.end_byte FROM download_segments s INNER JOIN downloads d ON d.id = s.download_id WHERE d.queue_id = ?1 AND d.quarantined = 0 ORDER BY s.download_id, s.start_byte ASC` for `list_by_queue`), grouping segments into `FxHashMap<String, Vec<ByteRange>>` in `O(N + S)` single-pass memory!

3. **Unified Depth-2 Sidecar Recovery & Non-Destructive Startup Self-Healing (`C2-055`, `C3-073` — `crates/vortex-storage/src/sidecar_recovery.rs`, `crates/vortex-platform/src/lifecycle.rs`):**
   - Extract `crates/vortex-storage/src/sidecar_recovery.rs` implementing `INV-DB-3`:
     - Bounded depth-2 directory walk (`root` + immediate category subdirectories, skipping symlinks/junctions).
     - `64 KiB` bounded JSON read, `FilenameSanitizer` + `TH-29` `anchor_dir` containment check, companion `.vortex` `is_file()` verification, and `ON CONFLICT(id) DO NOTHING` insert.
     - Safe orphan `.vortex` sweep: unlinks **only** confirmed `0`-byte regular `.vortex` files (`Ok(meta) if meta.is_file() && meta.len() == 0`) with no companion `.vortex.meta` and no matching DB `temp_path`. Any non-empty `.vortex` without a `.vortex.meta` or any file returning `Err` from `symlink_metadata` is logged at `WARN` and **left untouched on disk**!
   - Refactor `vortex-platform::run_startup_self_healing` (`crates/vortex-platform/src/lifecycle.rs:50-151`, `C3-073`):
     - Reconciles dirty active states (`Probing`, `Downloading`, `RetryScheduled`, `Verifying`, `PostProcessing`) cleanly in **one** deterministic step (`dl.reconcile_crash_to_paused(now_ms)` — clearing `active_workers`, setting `DownloadState::Paused { paused_at_ms: now_ms, downloaded_bytes: dl.downloaded_bytes() }`, recording `DomainEvent::DownloadPaused`, without calling a redundant post-mutation `dl.apply(DownloadCommand::Pause)` that previously failed silently!).
     - Delegates sidecar import + `0`-byte orphan cleanup directly to `download_repo.recover_orphan_sidecars(scan_dirs, allowed_roots, trace_id).await?` (executed on `spawn_blocking` inside `vortex-storage`), eliminating `70` lines of duplicated, unsafe `std::fs` code from `lifecycle.rs`!

4. **Poison-Pill Column Extraction, Seeded `quarantined_counter`, Upsert Reset & Clock-Skew-Safe Event Ordering (`C2-057` — `crates/vortex-storage/src/repos.rs`):**
   - Seed `quarantined_counter: AtomicU64` on `SqliteDownloadRepository::new` via `SELECT COUNT(*) FROM downloads WHERE quarantined = 1` (so `DiagnosticsPort::check_health` reports accurate historical quarantine counts across restarts!).
   - In `decode_download_row`, extract columns via `row.get::<_, String>(idx)` inside a fallible closure `try_extract_raw_columns(row) -> Result<RawDownloadColumns, String>` (without propagating `?` out of `list_all`!); any SQLite column-type mismatch (`InvalidColumnType`, `FromSqlConversionFailure`, invalid UTF-8) is caught per-row, marks `UPDATE downloads SET quarantined = 1 WHERE rowid = ?1`, increments `quarantined_counter` **only if `rows_affected == 1`**, and continues `list_all()` without aborting healthy user downloads!
   - In `SqliteDownloadRepository::save` (`INSERT ... ON CONFLICT(id) DO UPDATE`), explicitly include **`quarantined = 0`** in the `DO UPDATE SET` clause (and refresh/decrement `quarantined_counter` if a previously quarantined ID is cleanly re-saved).
   - In `SqliteEventLogRepository::list_for_download(id, limit, trace_id)`: query **`ORDER BY rowid DESC LIMIT ?2`** (or `ORDER BY occurred_at_ms DESC, rowid DESC LIMIT ?2`) and `.reverse()` into chronological order so `limit` always returns the **most recent** `limit` events with deterministic monotonic `rowid` causality even across backward NTP wall-clock adjustments!

5. **Serialized `ConfigManager` with Full 21-Key Persistence, `.bak` Preservation & Future-Schema Guard (`C2-058` — `crates/vortex-storage/src/config_manager.rs`):**
   - Add `update_mutex: tokio::sync::Mutex<()>` and `write_epoch: AtomicU64` to `ConfigManager`.
   - Convert `ConfigPort::update` (or add `async fn update_async` while keeping sync `save_serialized` guarded by an internal `std::sync::Mutex<()>` executed inside `spawn_blocking`) so concurrent config updates serialize strictly without lost updates or `config.toml.tmp` collisions (`config.toml.{epoch}.tmp`).
   - Check `raw_value.get("schema_version").and_then(toml::Value::as_integer)`: if `ver > i64::from(CURRENT_CONFIG_SCHEMA_VERSION)`, return `Err(VortexError::coded(ErrorCode::DbCorruptOrIncompatible, trace_id, format!("config.toml schema_version {ver} is newer than supported {CURRENT_CONFIG_SCHEMA_VERSION}")))` without overwriting `config.toml` or `config.toml.bak`!
   - When `config.toml` is corrupt and `config.toml.bak` is valid: restore from `config.toml.bak` into `config.toml` while **preserving `config.toml.bak` untouched**; when *both* are corrupt, quarantine `config.toml` → `config.toml.corrupt.<ts>` and write fresh defaults to `config.toml` **without clobbering `.bak`**.
   - Replace hand-formatted `build_documented_toml` (which silently dropped 5 fields!) with `toml::to_string_pretty(&validated_cfg)` prefixed by the documented header banner, plus a compile-time/unit round-trip test asserting all `21` non-default `AppConfig` fields survive `save -> reload` identically!

#### File-by-File Surgical Implementation Plan (`§2.4` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-storage/src/sidecar_recovery.rs` | **New** | `C2-055`, `C3-073` | `0 → 215` | Unified depth-2 `.vortex.meta` scanner (`64 KiB` cap, symlink skip, `FilenameSanitizer` + `TH-29` containment, `.vortex` existence gate, `ON CONFLICT(id) DO NOTHING`, verified `0`-byte-only orphan cleanup). |
| `crates/vortex-storage/src/db.rs` | Modify | `C2-053`, `C2-055`, `C2-056`, `C2-059` | `460 → 475` | `5,000ms` `busy_timeout`; strict `SQLITE_CORRUPT`/`SQLITE_NOTADB` classifier; atomic `.db.bak.<ts>.tmp` + `sync_all` + `u64` numeric sort; WAL writer + `4`-reader `BoundedReadPool`; transactional `seed_defaults_sync`; `schema v3` (`max_chunk_lease_bytes`, `ON DELETE CASCADE`); `open_with_self_healing_async`. |
| `crates/vortex-storage/src/repos.rs` | Modify | `C2-056`, `C2-057`, `C2-059` | `620 → 565` | Route reads to `BoundedReadPool`; batched `O(1)` segment `SELECT` in `list_all`/`list_by_queue`; transactional `commit_checkpoint_atomic`; `exists_non_terminal_with_url`; Poison-Pill raw column catch + DB-seeded `quarantined_counter` + `quarantined = 0` upsert reset; `rowid DESC` event query. |
| `crates/vortex-storage/src/config_manager.rs` | Modify | `C2-058` | `210 → 245` | Serialize `update` under mutex + unique `config.toml.{epoch}.tmp` + `sync_all` on `spawn_blocking`; serialize all 21 `AppConfig` keys via `toml::to_string_pretty`; preserve `.bak` on recovery; reject `schema_version > CURRENT`. |
| `crates/vortex-platform/src/lifecycle.rs` | Modify | `C3-073` (plus `C3-072` in §2.7) | `331 → 340` | Remove duplicate unsafe sidecar/orphan scanner from `run_startup_self_healing`; fix single-step `Paused` crash reconciliation; delegate to `download_repo.recover_orphan_sidecars`. |

---

### 2.5 Cancel-Safe IPC Framing, Per-Connection RPC Multiplexing & `vortex-bridge` `CancelIoEx` (`4` Defects — Wave 3)

**Owned Defects Resolved:** `C3-056`, `C3-057`, `C3-063`, `C3-064`.

#### Formal Cancel-Safety Invariants & Architectural Trade-Off Matrix (`§2.5`)

- **Invariant `INV-IPC-1` (Stateful Buffer-Preserving Frame Decoder — `C3-056`):** An async byte stream inside `tokio::select!` MUST NEVER be read via multi-`.await` `AsyncReadExt::read_exact` stack futures. All inbound Named Pipe / UDS bytes are buffered inside a persistent `tokio_util::codec::FramedRead<R, LengthDelimitedCodec>` (`length_field_length = 4`, `little_endian`, `max_frame_length = MAX_PIPE_FRAME_BYTES`), whose `Stream::poll_next` retains partially read header/payload bytes across arbitrary `tokio::select!` cancellations with **zero byte loss and zero stream desynchronization**.
- **Invariant `INV-IPC-2` (Head-of-Line Non-Blocking RPC Multiplexing — `C3-063`):** Over any single Named Pipe connection (especially the long-lived `vortex-bridge.exe` multiplex pipe), slow RPCs (`media.inspect` up to `20s`, `diagnostics.export` up to `10s`) MUST NOT block fast `< 1.4s` `download.handoff` or `ping` frames. `serve_ipc_stream` enforces handshake-first (`Hello` -> `HelloAck`), then dispatches concurrent RPCs via per-connection `Semaphore(8)` tasks funneling replies into a bounded `mpsc::channel::<proto::Envelope>(64)` drained by a dedicated writer half with a `5,000ms` per-frame `tokio::time::timeout`.
- **Invariant `INV-IPC-3` (Strict Truncated-Header Detection — `C3-064`):** Across all 3 frame readers (`FramedRead<_, LengthDelimitedCodec>` in `server.rs`, `SyncPipeClient::recv_envelope` in `client.rs`, and `read_native_json_frame` in `json_bridge.rs`), `0` bytes read at a frame boundary returns clean EOF (`Ok(None)`), whereas **`1..=3` header bytes followed by EOF** MUST return `Err(ErrorCode::IpcFrameInvalid)` (`VTX-IPC-003`).
- **Invariant `INV-IPC-4` (`< 50ms` Symmetric Bridge Teardown via `CancelIoEx` — `C3-057`):** In `vortex-bridge.exe`, `(stdin -> pipe)` and `(pipe -> stdout)` maintain symmetric liveness:
  1. If `stdin` hits EOF (browser closed port), `main` sets `SHUTTING_DOWN = true`, invokes `CancelIoEx(pipe_raw_handle, ptr::null())` to abort any blocking `ReadFile` in `pipe_to_stdout_worker` immediately (`ERROR_OPERATION_ABORTED = 995`), and joins `pipe_to_stdout_worker` in **`< 20ms`**.
  2. If `pipe_reader` hits EOF / broken pipe (`vortex.exe` exited or restarted) while `stdin` is still open, `pipe_to_stdout_worker` either reconnects seamlessly on the next `stdin` request (stateless lazy reconnect!) OR cancels `GetStdHandle(STD_INPUT_HANDLE)` via `CancelIoEx` on fatal error so `vortex-bridge.exe` NEVER becomes a deaf half-open zombie!

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **Async IPC Frame Reader (`C3-056`)** | Spawn a separate reader task forwarding `Vec<u8>` over an MPSC channel using manual `read_exact`. *Fails:* Extra task + channel allocation per connection and custom partial-header edge cases. | Hand-rolled state machine polling `AsyncRead::poll_read` into `[u8; 4]` + `Vec<u8>`. *Fails:* Re-implements `tokio_util::codec::LengthDelimitedCodec` with higher bug surface. | **`tokio_util::codec::FramedRead` + `LengthDelimitedCodec::builder().little_endian().length_field_length(4).max_frame_length(MAX_PIPE_FRAME_BYTES)` (Enabling `"codec"` on Existing `tokio-util = "0.7"` Under `vortex-ipc`'s `server` Feature Only).** Battle-tested cancel-safe `BytesMut` framing; `vortex-bridge.exe` binary weight unchanged (`0` Tokio deps). |
| **`vortex-bridge.exe` Blocking I/O Cancellation (`C3-057`)** | Embed `tokio` single-threaded runtime inside `vortex-bridge.exe`. *Fails:* Violates `ADR-006` `< 1.5 MiB` ultra-thin native bridge binary budget and cold-launch speed (`< 15ms`). | Call `std::process::exit(0)` immediately on `stdin` EOF without joining worker thread. *Fails:* Skips `LogWorkerGuard::drop` (`bridge.jsonl` loses final diagnostic/crash lines) and truncates in-flight `stdout` Native Messaging reply frames! | **Pure Win32 `CancelIoEx(raw_handle, ptr::null())` (`windows-sys` `"Win32_System_IO"`, already enabled) + Reconnectable Pipe Session Handle (`Mutex<Option<SyncPipeClient>>`).** Zero async runtime bloat, `< 20ms` deterministic thread join, clean `LogWorkerGuard` flush, and resilient Core restart recovery! |
| **Core Auto-Spawn Single-Flight (`C3-064`)** | Sleep-retry `100ms x 30` after `Command::spawn` on every `ERROR_FILE_NOT_FOUND`. *Fails:* `5` simultaneous browser downloads spawn `5` competing `vortex.exe` processes and add `100ms` latency tax. | File lock in `%TEMP%`. *Fails:* Stale lock files or cross-session `%TEMP%` collisions. | **Per-SID Named Win32 Mutex `Local\VortexCoreAutoSpawn_<USER_SID>` (`WaitForSingleObject(..., 3_000ms)`) + `WaitNamedPipeW` Event-Driven Readiness + `CREATE_NO_WINDOW` Only (No `DETACHED_PROCESS`).** Exactly 1 process spawns `vortex.exe --background`; peers wait on the mutex and connect in `< 5ms` once pipe appears! |

#### 2.5.1 – 2.5.4 Concrete Rust Signatures & `// SAFETY:` Proofs (`vortex-ipc`, `apps/bridge`)

1. **Cancel-Safe `FramedRead`, `Lagged` Resync, Multiplexed RPCs & Resilient Accept Loop (`C3-056`, `C3-063` — `crates/vortex-ipc/src/server.rs`, `Cargo.toml`):**
   - Enable `"codec"` on `tokio-util` in workspace `Cargo.toml` (`tokio-util = { version = "0.7", features = ["rt", "codec"] }`) and link `tokio-util` inside `crates/vortex-ipc/Cargo.toml` **strictly under `server = ["dep:tokio", "dep:tokio-util", ...]`**.
   - Split `stream` via `let (read_half, write_half) = tokio::io::split(stream);` and wrap `read_half` in `FramedRead::new(read_half, ipc_length_codec())` (rejecting `0`-byte frames and mapping `io::ErrorKind::InvalidData` / truncated headers to `ErrorCode::IpcFrameInvalid`, `C3-056` + `C3-064`).
   - Dedicated connection writer loop receives from `outbound_tx: mpsc::Sender<proto::Envelope>(64)` and `EventSubscription::recv()`:
     - Every `write_all` + `flush` runs inside `tokio::time::timeout(Duration::from_secs(5), ...)` (`C3-063`: a hung/suspended client disconnects cleanly after `5s` instead of leaking a server task forever!).
     - When `event_rx.recv()` returns `EventRecvOutcome::LaggedResyncRequired(skipped)` (`C3-056`), log `tracing::warn!(skipped, "IPC subscriber lagged; pushing state resync signal")` and send a lightweight resync notification (or `StateSnapshot` refresh) and **`continue`** — NEVER breaking the client connection!
   - Per-connection RPC multiplexing (`C3-063`): after `Hello` -> `HelloAck` completes synchronously on frame 1, each subsequent valid inbound RPC frame acquires a permit from `conn_rpc_sem = Arc::new(Semaphore::new(8))` and spawns an instrumented task:
     ```rust
     let rpc_span = tracing::info_span!("ipc_rpc", trace_id = %req_trace_id, msg_id = %msg_id, kind = rpc_kind);
     rpc_tasks.spawn(async move {
         let _permit = permit;
         let reply = dispatch_rpc_envelope(env, &app, &cancel).await;
         let _ = outbound_tx.send(reply).await;
     }.instrument(rpc_span));
     ```
     Now a `20s` `media.inspect` occupies `1 / 8` permits while `7` permits remain wide open to answer `< 1.35s` `download.handoff` requests immediately!
   - Resilient Named Pipe accept loop (`C3-063` — `server.rs:84-149`): if `factory.create_instance(false, trace_id)` fails transiently under resource pressure, log `tracing::error!`, keep `pipe_active` reflecting health accurately, back off exponentially (`50ms -> 100ms -> 250ms`, max `1s`, selectable against `cancel.cancelled()`), and retry `create_instance` instead of killing IPC for the remainder of `vortex.exe`'s lifetime!

2. **Truncated-Header `1..3`-Byte Guard, Single-Flight Auto-Spawn, `> 1 MiB` `ApiError` Reply & Unix UDS Parity (`C3-064` — `client.rs`, `json_bridge.rs`, `apps/bridge/src/main.rs`):**
   - Implement exact helper `fn read_header_or_clean_eof<R: Read>(reader: &mut R, trace_id: TraceId) -> Result<Option<[u8; 4]>, VortexError>` used by **both** `SyncPipeClient::recv_envelope` (`client.rs`) and `read_native_json_frame` (`json_bridge.rs`):
     ```rust
     let mut hdr = [0_u8; 4];
     let mut filled = 0_usize;
     while filled < 4 {
         match reader.read(hdr.get_mut(filled..).unwrap_or(&mut [])) {
             Ok(0) if filled == 0 => return Ok(None), // Clean frame-boundary EOF
             Ok(0) => {
                 return Err(VortexError::coded(
                     ErrorCode::IpcFrameInvalid,
                     trace_id,
                     format!("Truncated IPC frame header: EOF after {filled}/4 bytes"),
                 ));
             }
             Ok(n) => filled += n,
             Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
             Err(e) => return Err(VortexError::coded(ErrorCode::IpcCoreUnreachable, trace_id, e.to_string())),
         }
     }
     Ok(Some(hdr))
     ```
   - Add `#[cfg(unix)]` `std::os::unix::net::UnixStream` implementation to `SyncPipeClient` (`set_read_timeout` / `set_write_timeout` + `0600` peer/owner permission check) matching `server.rs`'s Unix UDS test transport (`C3-064`).
   - Single-flight Core auto-spawn (`apps/bridge/src/main.rs:133-195`, `C3-064`):
     1. Acquire `CreateMutexW(ptr::null(), FALSE, wide("Local\\VortexCoreAutoSpawn_<SID>"))` + `WaitForSingleObject(mtx, 3_000)` (with RAII `ReleaseMutex` + `CloseHandle` guard, handling `WAIT_ABANDONED` safely!).
     2. Re-test `SyncPipeClient::connect_with_timeout(&pipe_path, 100ms)` (if a sibling bridge process just booted Core while we waited on the mutex, connect immediately without spawning!).
     3. Otherwise spawn `vortex.exe --background` with `.creation_flags(CREATE_NO_WINDOW)` ONLY (removing conflicting `DETACHED_PROCESS = 0x0000_0008` per MSDN Process Creation Flags!) and wait via `WaitNamedPipeW` polling loop (`25ms` intervals up to `2,500ms`) before releasing the spawn mutex.
   - Outbound `> 1 MiB` Native Messaging guard (`apps/bridge/src/main.rs:319-339`, `C3-064`): if `proto_to_json_bytes(&envelope)` exceeds `MAX_NATIVE_HOST_TO_EXT_BYTES` (`1 MiB`) and `!envelope.reply_to.is_empty()` (or `message_id` correlates an extension RPC), synthesize and write a compact `< 512`-byte JSON `error` reply frame carrying `ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)` (`reply_to = envelope.reply_to`) so the extension promise rejects immediately instead of hanging for its `10s` RPC timeout!

3. **`CancelIoEx` Symmetric `< 50ms` Shutdown & Pipe Reconnect in `vortex-bridge.exe` (`C3-057` — `apps/bridge/src/main.rs`):**
   - Extract `pipe_raw_handle: Arc<AtomicIsize>` shared between `main` (`stdin` loop) and `pipe_to_stdout_worker` (stored as `raw_handle as isize` while `pipe_reader` is open, and swapped to `0` before `pipe_reader` closes!).
   - **`// SAFETY:` Proof for `CancelIoEx`:**
     ```rust
     // SAFETY: `pipe_handle_lock` (`Mutex<Option<Arc<File>>>`) clones an `Arc<File>` duplicate
     // reference to the open Named Pipe before invoking `CancelIoEx(file.as_raw_handle(), ptr::null())`.
     // Holding `Arc<File>` across `CancelIoEx` guarantees the Win32 `HANDLE` cannot be closed or
     // recycled by the OS on `pipe_to_stdout_worker` concurrently with the `CancelIoEx` syscall.
     // Passing `lpOverlapped = ptr::null()` cancels all pending synchronous/asynchronous `ReadFile`
     // operations on this handle across all threads in the process, waking `pipe_to_stdout_worker`
     // immediately with `ERROR_OPERATION_ABORTED` (`995`).
     ```
   - Symmetric Core-disconnect handling (`C3-057`):
     - When `vortex.exe` closes the Named Pipe (graceful restart or crash), `pipe_to_stdout_worker` notifies `PIPE_DISCONNECTED: AtomicBool = true` and parks on a `Condvar` (`ReconnectSignal`) instead of leaving `vortex-bridge.exe` deaf!
     - On the very next `stdin` message from the browser extension (or immediately if an RPC is in-flight, emitting `VTX-IPC-001` `IpcCoreUnreachable` for any orphaned in-flight request IDs!), `main` transparently reconnects/auto-spawns `vortex.exe`, performs `Hello -> HelloAck`, hands the new `Arc<File>` reader to `pipe_to_stdout_worker` via `ReconnectSignal`, and forwards the browser message!
     - Conversely, when `stdin` reaches clean EOF (browser closed the Native Messaging port), `main` sets `BRIDGE_EXITING = true`, notifies `ReconnectSignal`, calls `cancel_pipe_io(&shared_pipe_file)` (`CancelIoEx`), joins `pipe_to_stdout_worker` (`< 20ms`), drops `LogWorkerGuard` (`<= 250ms` bounded flush), and exits cleanly with `ExitCode::SUCCESS` and **zero zombie `vortex-bridge.exe` processes**!

#### File-by-File Surgical Implementation Plan (`§2.5` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `Cargo.toml`<br>`crates/vortex-ipc/Cargo.toml` | Modify | `C3-056` | `48 → 52` | Enable `"codec"` on workspace `tokio-util = "0.7"`; attach `tokio-util` strictly to `vortex-ipc`'s `server` feature (`vortex-bridge` remains Tokio-free). |
| `crates/vortex-ipc/src/framing.rs` | Modify | `C3-064` | `220 → 260` | Add shared `read_header_or_clean_eof` rejecting `1..=3` truncated header bytes with `ErrorCode::IpcFrameInvalid` (`VTX-IPC-003`). |
| `crates/vortex-ipc/src/server.rs` | Modify | `C3-056`, `C3-063`, `C3-064` | `515 → 545` | Replace `read_async_frame` (`read_exact`) with cancel-safe `FramedRead<_, LengthDelimitedCodec>`; recover `Lagged`; multiplex up to `8` concurrent RPCs per connection with `.instrument(span)` and `5s` writer timeout; make accept loop resilient with backoff. |
| `crates/vortex-ipc/src/client.rs` | Modify | `C3-064` | `155 → 225` | Enforce `1..=3`-byte truncated header `VTX-IPC-003` check and add `#[cfg(unix)]` `UnixStream` (`0600` owner-verified) `SyncPipeClient` parity. |
| `crates/vortex-ipc/src/json_bridge.rs` | Modify | `C3-064` | `525 → 535` | Route `read_native_json_frame` through `read_header_or_clean_eof` so `1..=3` truncated `stdin` bytes return `VTX-IPC-003`. |
| `apps/bridge/src/main.rs` | Modify | `C3-057`, `C3-064` | `515 → 575` | Add `Arc<File>`-pinned `CancelIoEx` on `stdin` EOF (`< 20ms` worker join), reconnectable pipe worker + orphaned-RPC `VTX-IPC-001` error synthesis on Core restart, single-flight `Local\VortexCoreAutoSpawn_<SID>` mutex + `WaitNamedPipeW` + `CREATE_NO_WINDOW` (no `DETACHED_PROCESS`), and `< 512B` `VTX-IPC-003` `ApiError` reply when outbound frame `> 1 MiB`. |

---

### 2.6 Win32 `unsafe` FFI Handle/Socket/Job-Object Ownership & Dedicated Power/MTA OS Worker Threads (`4` Defects — Wave 3)

**Owned Defects Resolved:** `C3-002`, `C3-033`, `C3-070`, `C3-075`.

#### Formal Win32 FFI Ownership & Thread-Affinity Invariants (`§2.6`)

- **Invariant `INV-FFI-1` (Pre-Close `SOCKET` Descriptor Revocation — `C3-002`):** A WinSock `SOCKET` handle borrowed via `AsRawSocket` MUST NEVER be passed to `WSAIoctl(SIO_TCP_INFO)` concurrently with or after `TcpStream::drop` (`closesocket`). By wrapping every `TcpStream` in `TrackedTcpStream` whose `Drop` acquires an exclusive write lock on `Arc<RwLock<Option<RawSocketSlot>>>` and sets it to `None` **strictly before** dropping the inner `TcpStream`, every `WSAIoctl` shared-read caller either completes while `TcpStream` is guaranteed alive or observes `None` after revocation — eliminating WinSock descriptor-reuse (`ABA`) UB by construction.
- **Invariant `INV-FFI-2` (Kernel-Enforced Child Process Tree Containment — `C3-033`):** Every external media subprocess (`yt-dlp.exe`, `ffmpeg.exe`) MUST be assigned immediately after spawn to a dedicated RAII Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Whether the Rust future times out, hits the `16 MiB` `TH-27` stdout cap, is cancelled by user/shutdown, or `vortex.exe` crashes with `SIGKILL`/power loss, closing the Job `HANDLE` causes the NT kernel to terminate the entire child + PyInstaller grandchild process tree immediately.
- **Invariant `INV-FFI-3` (Strict Win32 Thread-Affinity & Scoped Privilege Least-Exposure — `C3-070`, `C3-075`):**
  1. `SetThreadExecutionState` is a **per-OS-thread** kernel flag: all `ES_CONTINUOUS | ES_SYSTEM_REQUIRED` acquisitions and `ES_CONTINUOUS` clears MUST execute on **one single dedicated OS thread (`vortex-win32-power`)** governed by an exact `active_leases: usize` reference count (`0 -> 1` sets `ES_SYSTEM_REQUIRED`; `1 -> 0` clears it).
  2. `INetworkCostManager` (`CLSID_NetworkListManager`) runs on **one dedicated MTA COM thread (`vortex-win32-mta`)** initialized once with `CoInitializeEx(NULL, COINIT_MULTITHREADED)` and `CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER` (never `CLSCTX_ALL` which permits remote DCOM activation!), publishing changes into a zero-cost `tokio::sync::watch::Channel<bool>`.
  3. `SeShutdownPrivilege` (`SE_SHUTDOWN_NAME`) is enabled via an RAII `ScopedPrivilegeGuard` immediately before `SetSuspendState` or `InitiateSystemShutdownExW` (and ONLY *after* `GracefulShutdownCoordinator::execute` flushes SQLite WAL & checkpoints!) and reverted to its prior token state in `Drop` if the OS call fails or returns (e.g., wake from `SetSuspendState` sleep!).

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **`SocketMetricsProbe` Lifetime (`C3-002`)** | Duplicate socket via `WSADuplicateSocketW` into `SocketMetricsProbe`. *Fails:* Keeps TCP connection open in kernel `ESTABLISHED`/`CLOSE_WAIT` even after `hyper` drops the stream, breaking connection pool teardown and leaking kernel sockets! | `Weak<TcpStream>` inside `SocketMetricsProbe`. *Fails:* `TokioIo<TlsStream<TcpStream>>` takes `TcpStream` by value inside `tokio_rustls` and `hyper::conn`, which do not accept `Arc<TcpStream>` for `AsyncWrite`. | **`TrackedTcpStream` Wrapper Implementing `AsyncRead + AsyncWrite + Unpin` Around `Option<TcpStream>` + `Arc<RwLock<Option<u64>>>` Revoked in `Drop` *Before* `self.stream.take()` Calls `closesocket`.** Zero duplicate kernel handles, `100%` compatible with `tokio_rustls` and `hyper`, zero `ABA` race. |
| **`yt-dlp` Process Tree Cleanup (`C3-033`)** | Put `unsafe { CreateJobObjectW(...) }` directly in `vortex-media/src/ytdlp.rs`. *Fails:* Violates `vortex-media`'s `#![forbid(unsafe_code)]` charter! | `taskkill /F /T /PID` shell command on timeout. *Fails:* Slow (`~150ms`), fails if `vortex.exe` itself crashes hard, and spawns extra `taskkill.exe` console processes. | **Safe Hexagonal Port `PlatformIntegration::bind_pid_to_kill_on_close_job(&self, pid: u32, trace_id) -> AppResult<Box<dyn ChildJobGuard>>` Implemented in `vortex-platform/src/job_object.rs` (`windows-sys` `"Win32_System_JobObjects"`).** Preserves `#![forbid(unsafe_code)]` in `vortex-media` AND guarantees kernel-enforced tree termination even on `vortex.exe` crash! |
| **Sleep Inhibition & Metered Network Polling (`C3-070`, `C3-075`, `C2-017`)** | `PowerCreateRequest` / `PowerSetRequest` per guard + `spawn_blocking` per `is_metered_connection` tick. *Fails:* Repeated `CoCreateInstance` COM overhead every second across active downloads. | Single combined STA thread for Shell + Power + NLM. *Fails:* Blocking modal `IFileOpenDialog::Show` on STA (`Blueprint 01 §3.6`) would stall power state transitions and metered-network updates while folder picker is open! | **Dedicated `vortex-win32-power` Thread (Refcounted `SetThreadExecutionState`) + Dedicated `vortex-win32-mta` Thread (Cached `ComPtr<INetworkCostManager>` + `3s` `watch::Sender<bool>` Publisher), Cleanly Joined on `WindowsPlatform::drop`.** Zero modal blocking, zero Tokio COM calls, exact thread-affinity compliance. |

#### 2.6.1 – 2.6.4 Concrete Rust Signatures & `// SAFETY:` Proofs (`vortex-net`, `vortex-media`, `vortex-platform`)

1. **Lifetime-Guarded `SocketMetricsProbe` & Full `TCP_INFO_v1/v0` Validation (`C3-002` — `crates/vortex-net/src/metrics.rs`, `connector.rs`):**
   ```rust
   pub(crate) struct TrackedTcpStream {
       inner: Option<tokio::net::TcpStream>,
       probe: SocketMetricsProbe,
   }

   impl Drop for TrackedTcpStream {
       fn drop(&mut self) {
           // CRITICAL ORDERING: Acquire write lock and clear `raw_socket = None` BEFORE
           // dropping `self.inner` (`closesocket`), waiting for any active microsecond `WSAIoctl`
           // read guard to finish first!
           self.probe.revoke_socket_before_close();
           let _ = self.inner.take();
       }
   }
   ```
   - Pass `TrackedTcpStream` (instead of bare `TcpStream`) into `self.tls_connector.connect(server_name, tracked_tcp)` and `TokioIo::new(tracked_tcp)` at `crates/vortex-net/src/connector.rs:406, 460, 466`.
   - Fix all 3 `query_windows_tcp_info` data bugs (`crates/vortex-net/src/metrics.rs:192-265`):
     1. **Strict `bytes_returned` Bounds Check:** Verify `(bytes_returned as usize) >= std::mem::size_of::<WinTcpInfoV1>()` before reading `v1` fields (`bytes_out`, `bytes_in`, `snd_una`), and for the `v0` fallback verify `(bytes_returned as usize) >= std::mem::size_of::<WinTcpInfoV0>()`!
     2. **Extract `TCP_INFO_v0.min_rtt_us`:** When `v1` is unsupported (`WSAEOPNOTSUPP` / older WinSock stack) and `v0` succeeds with `info_v0.min_rtt_us > 0 && info_v0.min_rtt_us < u32::MAX`, populate `sample.kernel_min_rtt_us = Some(u64::from(info_v0.min_rtt_us))` instead of discarding it!
     3. **Feed `WindowedMinFilter`:** Inside `SocketMetricsProbe::sample(now_ms)`, whenever `query_windows_tcp_info` returns a valid `rtt_us > 0` (preferring `kernel_min_rtt_us` or `rtt_us`), record `f.observe(u64::try_from(now_ms.max(0)).unwrap_or(0), rtt_sample)` into `self.min_filter` so BBRv3 / AIMD concurrency scaling (`scaling.rs`) tracks live `60s` windowed minimum RTT across long transfers instead of freezing on the initial TCP handshake RTT!

2. **RAII Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), Immediate `TH-27` Kill & Single-Tool Verification (`C3-033` — `crates/vortex-platform/src/job_object.rs`, `crates/vortex-media/src/ytdlp.rs`):**
   - Enable `"Win32_System_JobObjects"` on `windows-sys = "0.61"` in root `Cargo.toml`.
   - Implement `Win32ChildJobGuard` in `crates/vortex-platform/src/job_object.rs`:
     ```rust
     // SAFETY:
     // 1. `CreateJobObjectW(ptr::null(), ptr::null())` creates an unnamed per-child Job `HANDLE`.
     // 2. `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is zero-initialized with
     //    `BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, passed with exact
     //    `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()` to `SetInformationJobObject`.
     // 3. `OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid)` opens a scoped handle to
     //    the freshly spawned child, assigns it via `AssignProcessToJobObject(job, proc_handle)`,
     //    and immediately `CloseHandle(proc_handle)`s. If `AssignProcessToJobObject` fails (e.g.,
     //    nested job restriction on pre-Win8 compatibility mode, though Windows 10/11 supports nested
     //    jobs natively), we `TerminateProcess` + `CloseHandle(job)` on fail-closed error.
     // 4. `Win32ChildJobGuard::drop` calls `CloseHandle(self.job_handle)`, triggering immediate NT
     //    kernel termination of `yt-dlp.exe` AND its unpacked PyInstaller Python grandchild tree!
     ```
   - Expose via `PlatformIntegration::bind_pid_to_kill_on_close_job(&self, pid: u32, trace_id: TraceId) -> AppResult<Box<dyn ChildJobGuard>>`.
   - Fix `crates/vortex-media/src/ytdlp.rs:170-222, 424-480`:
     1. Immediately after `cmd.spawn()`, bind `child.id()` to `let _job_guard = self.toolchains.bind_child_job(pid, trace_id)?;` held on the stack frame of `inspect` (so ANY early return, timeout, `TH-27` overflow, or future cancellation drops `_job_guard` and kills the entire tree instantly!).
     2. Wrap `stdout_task` and `stderr_task` in `AbortOnDropHandle`s AND race `stdout_task` inside `tokio::select!` against `child.wait()` so the moment `stdout_task` returns `Err(TH-27 16 MiB cap exceeded)`, `inspect` calls `let _ = child.kill().await;` + drops `_job_guard` immediately in **`< 10ms`** instead of waiting out the `20s` timeout!
     3. Fix `MediaToolchainManager::ensure_verified_ytdlp` (`ytdlp.rs` / `toolchain.rs`): verify/install **only `MediaTool::YtDlp`** (never eagerly downloading `~80 MiB` `ffmpeg.exe` during a lightweight URL metadata inspect!) and offload `verify_sha256_file` onto `tokio::task::spawn_blocking`.

3. **Dedicated `vortex-win32-power` Thread for Refcounted `SetThreadExecutionState` (`C3-070` — `crates/vortex-platform/src/power_worker.rs`):**
   - `PowerExecutionWorker` spawns one lightweight OS thread `vortex-win32-power` listening on `mpsc::channel::<PowerCmd>()` (`Acquire(oneshot::Sender<()>)`, `Release`, `Shutdown`):
     - Maintains `active_count: usize` exclusively on `vortex-win32-power`:
       - `0 -> 1`: calls `unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) }` on `vortex-win32-power`.
       - `1 -> 0`: calls `unsafe { SetThreadExecutionState(ES_CONTINUOUS) }` on **the exact same `vortex-win32-power` OS thread**!
     - `WindowsSleepGuard` holds `tx: mpsc::Sender<PowerCmd>` and sends `PowerCmd::Release` in `Drop` (idempotent `released: bool`), guaranteeing thread-affine Win32 execution state regardless of how Tokio migrates tasks across worker threads!

4. **Dedicated `vortex-win32-mta` `INetworkCostManager` Watcher, Scoped `SE_SHUTDOWN_NAME` Guard & Pre-Power-Action Flush (`C3-075`, `C2-017` — `crates/vortex-platform/src/power_network.rs`, `windows_os.rs`):**
   - `MtaNetworkCostWorker` spawns one dedicated OS thread `vortex-win32-mta`:
     - Calls `CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32)` once via RAII `ComApartmentGuard` (calling `CoUninitialize()` on thread exit), instantiates `INetworkCostManager` once via RAII `ComPtr<INetworkCostManagerRaw>` using **`CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER`** (never `CLSCTX_ALL`!), polls `GetCost` every `3s` (or on `Condvar` wake when connectivity transitions), and publishes `watch_tx.send_if_modified(...)` into `metered_rx: tokio::sync::watch::Receiver<bool>`.
     - `WindowsPlatform::is_metered_connection(&self)` becomes an **`O(1)` lock-free ` *self.metered_rx.borrow() ` read** (`0` COM calls on callers!), and `PlatformIntegration::subscribe_metered_network(&self)` hands clones of `metered_rx` to `EngineSupervisor` (`C2-017`).
   - RAII `ScopedShutdownPrivilegeGuard` (`power_network.rs:189-264`, `C3-075`):
     - Opens current process token with `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`, enables `SeShutdownPrivilege` while capturing `previous_state: TOKEN_PRIVILEGES` and `return_len: u32` from `AdjustTokenPrivileges`, checks `GetLastError() == NO_ERROR`, and in `impl Drop for ScopedShutdownPrivilegeGuard` restores `previous_state` via `AdjustTokenPrivileges` and closes `token`!
     - Acquire `ScopedShutdownPrivilegeGuard` in **both** `request_windows_sleep` (`SetSuspendState` requires `SE_SHUTDOWN_NAME` on Windows systems where legacy hibernate/suspend privilege check applies, and MUST revert privilege immediately upon wake!) and `request_windows_shutdown` (`InitiateSystemShutdownExW`).
   - Pre-Power-Action Flush & Wired `request_app_exit` (`C3-075`):
     - `WindowsPlatform` holds `exit_hook: Arc<OnceLock<Arc<dyn Fn(TraceId) + Send + Sync>>>` + `shutdown_coordinator: Arc<OnceLock<Arc<GracefulShutdownCoordinator>>>` registered during `boot_vortex_core` / `main.rs` setup!
     - Before `request_system_sleep` or `request_system_shutdown` invokes Win32 power APIs, the caller (`EngineSupervisor` post-complete queue action handler / `WindowsPlatform`) flushes active checkpoints (`engine.pause_all` + `db_health.wal_checkpoint_truncate` for sleep; full `GracefulShutdownCoordinator::execute` for OS shutdown and `request_app_exit`), and `request_app_exit` invokes the wired exit callback (`GracefulShutdownCoordinator::execute` + Tauri `AppHandle::exit(0)` or headless shutdown signal) instead of returning a no-op `Ok(())`!

#### File-by-File Surgical Implementation Plan (`§2.6` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `Cargo.toml` | Modify | `C3-033` | `174 → 175` | Add `"Win32_System_JobObjects"` feature to workspace `windows-sys = "0.61"`. |
| `crates/vortex-net/src/metrics.rs` | Modify | `C3-002` | `215 → 285` | Wrap raw socket in `Arc<RwLock<Option<u64>>>` + `TrackedTcpStream` revoking handle in `Drop` *before* `TcpStream` closes; enforce `bytes_returned >= size_of::<WinTcpInfoV1/V0>()`; extract `v0.min_rtt_us`; feed `WindowedMinFilter`. |
| `crates/vortex-net/src/connector.rs` | Modify | `C3-002` | `640 → 645` | Wrap dialed `TcpStream` in `TrackedTcpStream::new(tcp_stream, metrics_probe.clone())` before TLS/HTTP1/HTTP2 handshakes. |
| `crates/vortex-platform/src/job_object.rs` | **New** | `C3-033` | `0 → 145` | RAII `Win32ChildJobGuard` (`CreateJobObjectW`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `AssignProcessToJobObject`, `CloseHandle` on `Drop`). |
| `crates/vortex-media/src/ytdlp.rs` | Modify | `C3-033` | `395 → 435` | Bind spawned `yt-dlp` PID to `ChildJobGuard`, wrap pipe tasks in `AbortOnDropHandle`, kill process immediately on `TH-27` `16 MiB` stdout overflow, verify only `YtDlp` on `spawn_blocking`. |
| `crates/vortex-platform/src/power_worker.rs` | **New** | `C3-070` | `0 → 150` | Dedicated `vortex-win32-power` OS thread executing refcounted `SetThreadExecutionState` transitions (`0 <-> 1`). |
| `crates/vortex-platform/src/power_network.rs` | Modify | `C2-017`, `C3-075` | `245 → 330` | Dedicated `vortex-win32-mta` thread (`CLSCTX_INPROC_SERVER \| CLSCTX_LOCAL_SERVER`, RAII `ComPtr` + `ComApartmentGuard`, `watch::Receiver<bool>`); RAII `ScopedShutdownPrivilegeGuard` reverting `SE_SHUTDOWN_NAME` on `Drop` for both `SetSuspendState` and `InitiateSystemShutdownExW`. |
| `crates/vortex-platform/src/windows_os.rs` | Modify | `C3-033`, `C3-070`, `C3-075` | `610 → 530` | Wire `PowerExecutionWorker`, `MtaNetworkCostWorker`, `bind_pid_to_kill_on_close_job`, and pre-flushed `request_app_exit`/`request_system_sleep`/`request_system_shutdown` (alongside Blueprint 01's `win32_security` & `com_sta` extractions keeping `windows_os.rs <= 530` Prod LOC). |

---

### 2.7 Windows Top-Level `WM_QUERYENDSESSION` Shutdown Barrier, Desktop Tauri Lifecycle & MV3 Cold-Wake Hydration (`4` Defects — Wave 3 `C3-072` + Wave 4 `C4-003`, `C4-004`, `C4-039`)

**Owned Defects Resolved:** `C3-072`, `C4-003`, `C4-004`, `C4-039`.

#### Formal Shutdown & Hydration Invariants & Architectural Trade-Off Matrix (`§2.7`)

- **Invariant `INV-LIFE-1` (Top-Level Window Broadcast Reachability & Synchronous `WM_ENDSESSION` Barrier — `C3-072`):** At canonical location **`crates/vortex-platform/src/lifecycle.rs:267-280`**, Windows broadcasts `WM_QUERYENDSESSION` and `WM_ENDSESSION` **exclusively to top-level windows** (`hWndParent == NULL`, NEVER `HWND_MESSAGE`!). Our listener window MUST be created with `hWndParent = ptr::null_mut()`, `dwStyle = WS_POPUP` (hidden — never calling `ShowWindow`), and `dwExStyle = WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`:
  1. On `WM_QUERYENDSESSION`: calls `ShutdownBlockReasonCreate(hwnd, L"Flushing active download checkpoints and SQLite WAL...")`, triggers `GracefulShutdownCoordinator::trigger_from_os()`, and returns `1` (`TRUE`) so Windows allows shutdown to proceed to `WM_ENDSESSION` while displaying the block reason if flush takes `> 1s`.
  2. On `WM_ENDSESSION`: inspects **`if wparam == 0 { ShutdownBlockReasonDestroy(hwnd); return 0; }`** (aborted logoff/shutdown — MUST NOT terminate Vortex if another app vetoed shutdown!). When `wparam != 0`, blocks the `vortex-wm-endsession` thread on a `Condvar` barrier (`wait_timeout(..., Duration::from_millis(4_800))`) until `GracefulShutdownCoordinator` finishes `PRAGMA wal_checkpoint(TRUNCATE)` + `ObservabilityHandle::flush()`, calls `ShutdownBlockReasonDestroy(hwnd)`, and returns `0`!
- **Invariant `INV-LIFE-2` (Shared Idempotent Shutdown Completion Barrier — `C3-072`, `C4-004`):** `GracefulShutdownCoordinator::execute` MUST NOT return `Ok(())` early to concurrent callers while the first caller is still mid-flush! Using `tokio::sync::OnceCell<Result<(), ShutdownError>>` (or `Mutex<Option<Shared<oneshot::Receiver<()>>>>`), every concurrent caller (`WM_ENDSESSION`, `Ctrl+C`, System Tray `Quit`, `PostCompleteAction::ExitVortex`, Tauri `RunEvent::Exit`) awaits the **exact same completion barrier** and only unblocks *after* all 6 ordered teardown stages finish:
  $$\text{(1) Cancel root token} \to \text{(2) Join 5 bg monitors + IPC} \to \text{(3) Engine } 4.4\text{s drain} \to \text{(4) Purge deletions} \to \text{(5) WAL TRUNCATE} \to \text{(6) Log flush}$$
- **Invariant `INV-MV3-1` (Cold-Wake Hydration Gate & Coalescing Session Write Queue — `C4-039`):** In `extension/src/entrypoints/background.ts`, `const sessionHydratedPromise: Promise<void>` is initiated synchronously at top-level SW evaluation. Every asynchronous listener (`contextMenus.onClicked`, `runtime.onMessage`, `grabTabLinks`, async cookie/bridge continuations) `await`s `sessionHydratedPromise` before reading `engine`, `linkRefresh`, `catalog`, or `ring`; synchronous Chromium `downloads.onDeterminingFilename` returns `true` (async `suggest` hold!) and runs its decision **inside `sessionHydratedPromise.then(...)`** (completing in `< 3ms` from `chrome.storage.session`, well inside the `1,500ms` handoff budget!). Furthermore, `SessionWriteQueue` gates all `chrome.storage.session.set` calls behind `await sessionHydratedPromise` and serializes/coalesces concurrent dirty snapshots into a single in-flight write, making unhydrated default overwrite mathematically impossible!

| Subsystem Decision | Option A (Rejected) | Option B (Rejected) | Option C (**Selected Architecture**) |
| :--- | :--- | :--- | :--- |
| **Win32 OS Shutdown Interception (`C3-072` — `lifecycle.rs:267-280`)** | Keep `HWND_MESSAGE` and add `SetConsoleCtrlHandler`. *Fails:* `vortex.exe` uses `#![windows_subsystem = "windows"]` in release (`apps/desktop/src-tauri/src/main.rs:10`), so it has NO console and receives neither console `CTRL_LOGOFF_EVENT` nor `HWND_MESSAGE` broadcasts! | Rely on Tauri's WebView2 `main` window to catch `WM_QUERYENDSESSION`. *Fails:* Vortex destroys the WebView2 `main` window when minimized to System Tray (`ADR-005` `< 45 MB` Idle RAM), leaving zero Tauri windows open during background downloads! | **Dedicated Hidden Top-Level `WS_POPUP` + `WS_EX_TOOLWINDOW` Window (`hWndParent = NULL`, Never Shown) on `vortex-wm-endsession` Thread + `ShutdownBlockReasonCreate`/`Destroy` + `wparam != 0` Gate + `4.8s` `Condvar` Completion Barrier + Clean `PostMessageW(hwnd, WM_QUIT, 0, 0)` + `DestroyWindow` + `UnregisterClassW` Teardown.** Works in both GUI-open, Tray-only (`0` WebView2 windows), and `--headless-core` modes! |
| **Tauri `App::run` Exit & Cold-Boot URL Delivery (`C4-003`, `C4-004`)** | Let `App::run` call `std::process::exit(0)` and emit `vortex://open-url` immediately on window build. *Fails:* Skips `Drop` of `ObservabilityHandle` & `SingleInstanceGuard`, and drops `vortex://open-url` before SolidJS mounts its IPC listener! | Fixed `tokio::time::sleep(500ms)` before emitting `vortex://open-url`. *Fails:* Sleep-based race that still fails on cold disk/antivirus scan (`> 500ms`) and adds `500ms` latency on warm machines. | **Pending-URL Queue Drained by Explicit Frontend `ui_mark_ready` Command (`PendingOpenUrls: Mutex<VecDeque<String>>`) + Explicit Resource Release in `RunEvent::Exit` Hook (`coordinator.execute_blocking_if_needed()` + `obs.flush()` + `single_instance.release()`).** `0` lost URLs, `0` sleep hacks, `100%` deterministic cleanup despite Tauri's internal `process::exit`. |
| **MV3 `chrome.storage.session` Hydration & Persistence (`C4-039`)** | Register event listeners inside `.then()` after `chrome.storage.session.get` resolves. *Fails:* **Violates Chromium MV3 rule!** Chrome drops cold-wake events unless all `chrome.*` listeners are registered synchronously during the top-level turn of Service Worker startup! | Synchronous `localStorage`. *Fails:* `localStorage` does not exist in MV3 Service Workers (`ServiceWorkerGlobalScope`). | **Synchronous Top-Level Listener Registration + Single-Flight `sessionHydratedPromise` Awaited Inside Each Listener Handler (Async `return true` Hold in `onDeterminingFilename`; Pre-Hydration Buffer Replay in `webRequest`/`tabs`) + Coalescing Single-Flight `SessionWriteQueue`.** `100%` MV3-compliant, zero cold-wake race, zero lost writes. |

#### 2.7.1 – 2.7.3 Concrete Rust / TypeScript Signatures & `// SAFETY:` Proofs

1. **Top-Level Hidden `WS_POPUP` Shutdown Window & Shared `GracefulShutdownCoordinator` Barrier (`C3-072` — `crates/vortex-platform/src/lifecycle.rs:157-303`):**
   - Replace `executed: AtomicBool` in `GracefulShutdownCoordinator` with `completion_cell: tokio::sync::OnceCell<()>` + synchronous `os_barrier: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>` + `bg_joins: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>` + `pre_wal_hooks` (`ApplicationService::purge_expired_deletions(true)` and `ObservabilityHandle::flush_bounded(250ms)`):
     - Any number of concurrent callers invoking `coordinator.execute(trace_id).await` await `self.completion_cell.get_or_init(|| async { self.run_six_stage_shutdown(trace_id).await }).await`, so **no caller returns before `PRAGMA wal_checkpoint(TRUNCATE)` and log flush complete**!
     - Once stage 6 finishes, `os_barrier` sets `*done = true` and calls `cv.notify_all()`, waking both the Win32 `WM_ENDSESSION` thread and any wired `on_shutdown_complete` desktop exit hook (`AppHandle::exit(0)`).
   - Replace `HWND_MESSAGE` at **`crates/vortex-platform/src/lifecycle.rs:267-280`**:
     ```rust
     // SAFETY:
     // 1. `hWndParent = ptr::null_mut()` with `WS_POPUP` and `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`
     //    creates a hidden top-level window (never passed to `ShowWindow`, invisible on desktop and
     //    Alt-Tab) that receives Windows session-wide `WM_QUERYENDSESSION` and `WM_ENDSESSION` broadcasts.
     // 2. `SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr)` binds `Arc::into_raw(wnd_state)` on the
     //    owning thread; `shutdown_wndproc` calls `ShutdownBlockReasonCreate` on `WM_QUERYENDSESSION`,
     //    checks `if wparam == 0` on `WM_ENDSESSION` (cleaning block reason and returning `0` without
     //    exiting Vortex when shutdown is cancelled!), and blocks up to `4,800ms` on `os_barrier` when
     //    `wparam != 0` before calling `ShutdownBlockReasonDestroy(hwnd)`.
     // 3. On normal app exit, `ShutdownWindowHandle::shutdown_and_join()` posts
     //    `PostMessageW(hwnd, WM_QUIT, 0, 0)` (thread-safe Win32 cross-thread post), causing
     //    `GetMessageW` to return `0`, after which the owning thread calls `DestroyWindow(hwnd)`,
     //    `UnregisterClassW(class_name.as_ptr(), hinstance)`, and `Arc::from_raw(state_ptr)`, and
     //    `JoinHandle::join()` reaps the OS thread cleanly!
     ```

2. **Tauri `RecvError::Lagged` Recovery, Cold-Boot URL Handshake & `RunEvent::Exit` Drain (`C4-003`, `C4-004` — `apps/desktop/src-tauri/src/{main.rs, bootstrap.rs, commands.rs}`):**
   - **`EventBus` Forwarder Loop (`C4-003` — `apps/desktop/src-tauri/src/main.rs:307-417`):**
     Replace `while let Ok(ev) = rx.recv().await` with an explicit match over `DualPlaneEventBus`'s `EventRecvOutcome` (or `broadcast::error::RecvError`):
     ```rust
     loop {
         match rx.recv().await {
             EventRecvOutcome::Event(ev) => {
                 handle_desktop_app_event(&fwd_handle, &tray_icon, &pending_urls, &event_shutdown, &event_quit_flag, &mut last_tray_update, ev).await;
             }
             EventRecvOutcome::LaggedResyncRequired(skipped) => {
                 tracing::warn!(skipped, "Desktop EventBus subscriber lagged; requesting UI state resync");
                 if fwd_handle.get_webview_window("main").is_some() {
                     let _ = fwd_handle.emit("vortex://state-resync-required", skipped);
                 }
                 continue; // NEVER break the EventBus forwarder!
             }
             EventRecvOutcome::Closed => break,
         }
     }
     ```
   - **Primary-Launch CLI URL + Cold-Boot WebView2 Ready Handshake (`C4-004` — `main.rs:184-203, 368-380` & `commands.rs`):**
     - Introduce `PendingOpenUrlBuffer` (`Mutex< PendingUrlState { webview_ready: bool, urls: VecDeque<String> } >`) managed in Tauri state:
       1. When the primary instance launches with `cli_open_url = Some(url)` (`main.rs:184-198`), validate scheme (`http://` / `https://`) and push `url` into `PendingOpenUrlBuffer` during setup!
       2. When `AppEvent::BringToFront { open_url: Some(u) }` arrives: call `open_or_focus_main_window(&fwd_handle)`; if `webview_ready` is `true` and `"main"` already existed prior to this call, emit `"vortex://open-url"` immediately; if `"main"` was just cold-created (or `!webview_ready`), push `u` into `PendingOpenUrlBuffer`!
       3. When `"main"` is destroyed on close (`warm_instant_webview == false`), reset `webview_ready = false` in `WindowEvent::Destroyed`!
       4. Expose `#[tauri::command] #[specta::specta] pub fn take_pending_open_urls(state: State<'_, PendingOpenUrlBuffer>) -> Vec<String>` invoked by the SolidJS root shell on mount: sets `webview_ready = true` and atomically drains all queued URLs so cold-launch and tray-wake `BringToFront` URLs open the Add Download modal `100%` of the time with zero sleep delays!
   - **Supervised Background Tasks & Deterministic `RunEvent::Exit` Cleanup (`C4-004` — `bootstrap.rs:256-344`, `main.rs:446-455`):**
     - Register all 5 background `JoinHandle`s (`disk_mon`, `conn_mon`, `clipboard_mon`, `staged_reaper`, `ipc_join`) with `GracefulShutdownCoordinator::register_background_tasks(...)` so `coordinator.execute(...)` awaits their clean termination after `shutdown_token.cancel()` and before `wal_checkpoint(TRUNCATE)`!
     - Wire an OS/Ctrl+C completion callback on `GracefulShutdownCoordinator` that sets `user_quit_requested.store(true, Ordering::SeqCst)` and calls `app_handle.exit(0)` so `WM_ENDSESSION` and `Ctrl+C` exit the Tauri event loop instead of leaving a dead GUI shell running over a closed SQLite database!
     - Wrap `observability: Mutex<Option<Arc<ObservabilityHandle>>>` and `single_instance: Mutex<Option<SingleInstanceGuard>>` inside `ExitCleanupGuard` moved into the `tauri_app.run(move |app_handle, run_ev| { ... })` closure:
       - On `RunEvent::ExitRequested { api, .. }` when `!quit_flag_run.load(Ordering::SeqCst)`: call `api.prevent_exit()` (tray residency preserved!).
       - On `RunEvent::Exit`: synchronously run `rt_handle.block_on(shutdown_coord.execute(TraceId::new()))` (instant no-op via `OnceCell` if already executed, or full drain if triggered externally), explicitly flush & drop `observability.lock().take()`, and drop `single_instance.lock().take()` **before** `tauri::App::run` invokes `std::process::exit(0)`!

3. **MV3 Single-Flight `sessionHydratedPromise` & Coalescing `SessionWriteQueue` (`C4-039` — `extension/src/lib/session-hydration.ts` & `extension/src/entrypoints/background.ts`):**
   ```typescript
   export class CoalescingSessionGate {
     private hydrated = false;
     private readonly hydratedPromise: Promise<void>;
     private writeInFlight: Promise<void> | null = null;
     private pendingSnapshotFn: (() => Record<string, unknown>) | null = null;

     public constructor(hydrateFn: () => Promise<void>) {
       this.hydratedPromise = hydrateFn()
         .catch(() => undefined)
         .finally(() => {
           this.hydrated = true;
         });
     }

     public isHydrated(): boolean {
       return this.hydrated;
     }

     public whenHydrated(): Promise<void> {
       return this.hydrated ? Promise.resolve() : this.hydratedPromise;
     }

     public schedulePersist(buildSnapshot: () => Record<string, unknown>): Promise<void> {
       this.pendingSnapshotFn = buildSnapshot;
       if (this.writeInFlight !== null) {
         return this.writeInFlight;
       }
       this.writeInFlight = (async (): Promise<void> => {
         await this.hydratedPromise;
         while (this.pendingSnapshotFn !== null) {
           const fn = this.pendingSnapshotFn;
           this.pendingSnapshotFn = null;
           try {
             await chrome.storage.session.set(fn());
           } catch {
             // Ignore transient session storage quota errors
           }
         }
         this.writeInFlight = null;
       })();
       return this.writeInFlight;
     }
   }
   ```
   - Merge Rule During Hydration (`background.ts:147-182`): any passive `webRequest.onHeadersReceived` or `tabs.onUpdated` observations queued in a tiny pre-hydration staging array `preHydrationEvents` during the `< 3ms` hydration read are replayed *on top of* hydrated `catalog`/`ring` state (and hydrated `ring` entries prepend any early cold-wake log entries in `tsMs` order instead of overwriting them!).
   - Gate `chrome.downloads.onDeterminingFilename` (`background.ts:293-310`):
     - If `sessionGate.isHydrated()`, call `handleDeterminingFilename(item, suggest, ...)` directly synchronously/asynchronously as today.
     - If `!sessionGate.isHydrated()` (first millisecond of MV3 cold wake!), return `true` synchronously to Chromium (holding `suggest()` legally!) and execute `void sessionGate.whenHydrated().then(() => { const held = handleDeterminingFilename(item, suggest, ...); if (!held) { suggest(); } });` so `excludedHosts`, `linkRefresh` correlation, and user `CaptureRules` are **100% hydrated** before the capture decision runs!
   - Gate `contextMenus.onClicked`, `grabTabLinks`, and `createBackgroundMessageHandler` (`return true` async `sendResponse`) on `await sessionGate.whenHydrated()`.
   - Gate Firefox `webRequest.onHeadersReceived` blocking listener (`firefox-capture.ts`, which legally returns a `Promise<BlockingResponse>` in Firefox WebExtensions!) on `await sessionGate.whenHydrated()`.

#### File-by-File Surgical Implementation Plan (`§2.7` — All Files `<= 650` Prod LOC)

| File Path | Action | Owned Defect IDs | Live → Target Prod LOC | Surgical Change Summary |
| :--- | :---: | :--- | :---: | :--- |
| `crates/vortex-platform/src/lifecycle.rs` | Modify | `C3-072` (plus `C3-073`) | `331 → 340` | Replace `HWND_MESSAGE` at `lifecycle.rs:267-280` with hidden top-level `WS_POPUP` + `WS_EX_TOOLWINDOW` window (`hWndParent = NULL`), `ShutdownBlockReasonCreate`/`Destroy`, `WM_ENDSESSION(wparam == 0)` ignore guard, `4.8s` `Condvar` barrier, clean `WM_QUIT` + `DestroyWindow` + `UnregisterClassW` teardown, and `OnceCell` shared `GracefulShutdownCoordinator::execute` barrier. |
| `apps/desktop/src-tauri/src/bootstrap.rs` | Modify | `C4-004` | `380 → 405` | Register all 5 background task `JoinHandle`s (`disk_mon`, `conn_mon`, `clipboard_mon`, `reaper`, `ipc_join`), `ApplicationService::purge_expired_deletions`, and `ObservabilityHandle` with `GracefulShutdownCoordinator`. |
| `apps/desktop/src-tauri/src/main.rs` | Modify | `C4-003`, `C4-004` | `456 → 510` | Recover `LaggedResyncRequired` via `continue` + `"vortex://state-resync-required"`; queue primary `cli_open_url` and cold-boot `BringToFront` URLs in `PendingOpenUrlBuffer` drained on WebView2 ready; wire OS shutdown → `AppHandle::exit(0)`; flush & release `ObservabilityHandle` and `SingleInstanceGuard` inside `RunEvent::Exit`. |
| `apps/desktop/src-tauri/src/commands.rs` | Modify | `C4-004` | `430 → 450` | Add `take_pending_open_urls` Tauri command marking `webview_ready = true` and returning buffered URLs to SolidJS shell. |
| `extension/src/lib/session-hydration.ts` | **New** | `C4-039` | `0 → 110` | Single-flight `CoalescingSessionGate` (`whenHydrated()`, `isHydrated()`, serialized coalescing `schedulePersist`, pre-hydration event replay queue). |
| `extension/src/entrypoints/background.ts` | Modify | `C4-039` | `483 → 505` | Gate `onDeterminingFilename` (`return true` async `suggest`), Firefox blocking capture, `contextMenus.onClicked`, `grabTabLinks`, `webRequest`/`tabs` observers, `runtime.onMessage`, and `persistSessionState` behind `CoalescingSessionGate`. |

---

## 3. Cross-Blueprint Handshake Contracts (`Blueprints 01, 03, 04, 05`)

Every cross-crate boundary touched by `02-CONCURRENCY-UNSAFE-AND-DURABILITY` aligns strictly with Blueprint 01's Section 3 Handshake Contracts and freezes stable signatures at the end of each Wave for Blueprints 03, 04, and 05.

### 3.1 Alignment with Blueprint 01 (`01-SECURITY-AND-ZERO-LEAKAGE`) Contracts

1. **`vortex-error::ApiError` Private Fields & Getters (Blueprint 01 §3.1 — Wave 1):**
   - `vortex-ipc/src/framing.rs` (`proto_error_from_api`, `proto_error_to_api`) and `apps/bridge/src/main.rs` (`> 1 MiB` error synthesis in `C3-064`) construct `ApiError::new(code, trace_id)` via builder methods and read fields exclusively via `err.code()`, `err.category()`, `err.recoverability()`, `err.trace_id()`, `err.technical_detail()`, `err.message_params()`, and `err.suggested_actions()`.
   - `ErrorCode::COUNT` (`29`), `ErrorCode::ALL`, and `ErrorCode::ordinal(self) -> usize` in `crates/vortex-error/src/codes.rs` remain `100%` orthogonal to `ApiError` encapsulation while powering `LocalMetrics`'s lock-free `[AtomicU64; 29]` error table (`C1-016`).

2. **`vortex-observability` Zero-Leakage Redaction & Worker Offloading (Blueprint 01 §3.2 — Wave 1):**
   - `NonBlockingLogSink` (`C1-015`, `C1-018`) transfers pooled raw formatted lines to the `vortex-log-sink` worker thread, which executes Blueprint 01's `redact_json_line` (preserving `ApiError` `code` via `SensitiveKeyScope::GeneralLog`) and `might_contain_unredacted_secret(&[u8])` (`0` heap allocations on clean lines) before writing to `SizeRotatingFile` (`C1-011`).
   - `FlightRecorder::dump_sanitized_jsonl_async` (`C1-029`) invokes Blueprint 01's `redact_sensitive_text` + `sanitize_path_for_export(text, user_home)` inside `spawn_blocking` prior to atomic temp-rename.

3. **`vortex-io` Hardened File Guard + Win32 IOCP Integration (Blueprint 01 §3.4 — Wave 2):**
   - `SparseFileSink` opens `.vortex` exclusively via Blueprint 01's `fs_guard::open_verified_regular_file(anchor_dir, target_path, SafeOpenMode::CreateOrOpen { write: true, overlapped: true }, allow_unc, trace_id)` (`FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS` denied on reparse points via `FILE_FLAG_OPEN_REPARSE_POINT`), and binds the returned verified `File` handle directly to `IocpDispatcher` (`CreateIoCompletionPort`, `C2-044`).
   - `SparseFileSink::finalize` flushes `File::sync_data()` (`FlushFileBuffers`) while holding `Arc<File>`, drops the handle, sets `SidecarFenceState::finalized = true` (`C2-046`), and invokes Blueprint 01's `fs_guard::rename_verified_no_overwrite` (`FileRenameInfoEx` with `ReplaceIfExists = FALSE`).

4. **`vortex-platform` Dedicated Win32 OS Worker Triad & `ValidatedSid` (Blueprint 01 §3.6 — Wave 3):**
   - `WindowsPlatform` cleanly partitions Win32 thread-affine subsystems into three non-interfering dedicated OS threads, all joined deterministically on shutdown/drop:
     - `vortex-win32-sta` (Blueprint 01 §3.6 `StaComDispatcher`): modal `IFileOpenDialog`, `SHOpenFolderAndSelectItems`, `ShellExecuteExW`, and `IAttachmentExecute`.
     - `vortex-win32-mta` (Blueprint 02 §2.6.4): `COINIT_MULTITHREADED` `INetworkCostManager::GetCost` watcher (`CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER`) feeding `watch::Receiver<bool>` (`C2-017`, `C3-075`).
     - `vortex-win32-power` (Blueprint 02 §2.6.3): refcounted `SetThreadExecutionState` sleep inhibitor (`C3-070`), plus `vortex-wm-endsession` top-level hidden `WS_POPUP` shutdown listener (`C3-072`).
   - `Local\VortexCoreAutoSpawn_<SID>` (`C3-064`) and `SingleInstanceGuard` validate `<SID>` through Blueprint 01's `ValidatedSid` + `try_to_wide_nul` (`0` interior NUL truncation).

---

### 3.2 Contracts Exposed by Blueprint 02 to Blueprints 03, 04 & 05

```rust
// 1. Wave 1 — Deterministic Clock-Backed Correlation IDs (`vortex-error` & `vortex-domain`)
//    Consumed by Blueprint 03 (Domain/Engine/Net/Media) & Blueprint 04 (UI/Extension trace correlation):
impl TraceId {
    pub fn from_unix_ms(unix_ms: i64) -> Self;
    pub fn try_from_uuid(id: uuid::Uuid) -> Result<Self, InvalidTraceIdError>;
}
pub fn trace_id_from_clock(clock: &dyn vortex_domain::Clock) -> TraceId;
impl DownloadId { pub fn from_clock(clock: &dyn Clock) -> Self; }
impl EventId    { pub fn from_clock(clock: &dyn Clock) -> Self; }
impl ByteRange  { pub fn new(start: u64, end: u64, trace_id: TraceId) -> Result<Self, VortexError>; }

// 2. Wave 2 — RAII Volume Space Guard & Cancellable Hash Verifier (`vortex-application` & `vortex-io`)
//    Consumed by Blueprint 03 (`MediaDownloadOrchestrator`, HLS/DASH segment writers, HTTP/FTP workers):
pub struct SpaceReservationGuard { /* RAII: consumes flushed bytes; Drop releases remainder */ }
impl SpaceReservationGuard {
    pub fn consume(&self, flushed_delta_bytes: u64);
    pub fn disarm_completed(self);
}
pub trait VolumeSpaceLedger: Send + Sync {
    fn reserve_guarded(&self, target_dir: &Path, bytes: u64, trace_id: TraceId)
        -> AppResult<SpaceReservationGuard>;
    fn available_bytes(&self, target_dir: &Path, trace_id: TraceId) -> AppResult<u64>;
}

// 3. Wave 2 — Dual-Plane EventBus & Lossless Resync Contract (`vortex-application` & `vortex-engine`)
//    Consumed by Blueprint 04 (SolidJS UI store resync on `vortex://state-resync-required` & IPC subscribers):
pub enum EventRecvOutcome {
    Event(AppEvent),
    LaggedResyncRequired(u64),
    Closed,
}

// 4. Wave 3 — Platform Child Job Containment & Metered Watch (`vortex-application` & `vortex-platform`)
//    Consumed by Blueprint 03 (`ffmpeg.exe` muxing subprocesses in `vortex-media` inherit `ChildJobGuard`!):
pub trait ChildJobGuard: Send + Sync + std::fmt::Debug {}
pub trait PlatformIntegration: Send + Sync {
    fn bind_pid_to_kill_on_close_job(&self, pid: u32, trace_id: TraceId)
        -> AppResult<Box<dyn ChildJobGuard>>;
    fn subscribe_metered_network(&self) -> tokio::sync::watch::Receiver<bool>;
    fn poll_clipboard_if_changed(&self, last_seq: u32, max_utf16_units: usize)
        -> ClipboardPollOutcome;
    // ... existing methods ...
}

// 5. Wave 4 — Desktop Cold-Boot URL Handshake & MV3 Hydration Gate (`apps/desktop`, `extension/`)
//    Consumed by Blueprint 04 (SolidJS `onMount` calls `commands.takePendingOpenUrls()` and listens to
//    `vortex://state-resync-required`; popup/content messaging interacts cleanly with `CoalescingSessionGate`)
//    & Blueprint 05 (`TestEngineHarness`, `#[cfg(feature = "failpoints")]` `ScopedFailpoint`, and zero-leak CI gates).
```

---

## 4. Red → Green Regression Test Matrix (`57 / 57` Owned `P0` & `P1` Defects)

Every owned `P0` (`19`) and `P1` (`38`) defect is gated by a deterministic **Red → Green** automated test (`FakeClock` / `tokio::time::pause()` / `ScopedFailpoint` / deterministic Win32 kernel objects — **zero wall-clock `sleep()` flakiness**). Owned `P2` (`6`: `C1-007`, `C1-018`, `C1-019`, `C1-092`, `C2-043`, `C2-059`) and `P3` (`1`: `C2-040`) defects are additionally verified by the module unit tests and architectural gates in Section 5.

### 4.1 Wave 1 Regression Specifications (`16` Tests: `2 P0`, `14 P1`)

| Test ID | Defect | Sev | Target Test Location & Runner | Deterministic Red Setup (Pre-Fix Failure) | Deterministic Green Assertion (Post-Fix Pass) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W1-T01`** | **`C1-011`** | `P0` | `crates/vortex-observability/src/rotation.rs` (`cargo test -p vortex-observability`) | Inject `ENOSPC` (`io::ErrorKind::StorageFull`) inside `.1.jsonl.gz.tmp` writer when `SizeRotatingFile` crosses `max_file_bytes`, then write 100 subsequent log lines and clear `ENOSPC` after advancing monotonic clock `+5,001ms`. | `active_file` NEVER becomes `None`; 100 lines during `5s` circuit-breaker cooldown drop in `O(1)` with `0` disk syscalls; `.gz.tmp` is unlinked; line 101 after `+5,001ms` emits `"dropped 100 lines due to ENOSPC"` and resumes logging cleanly. |
| **`W1-T02`** | **`C1-012`** | `P1` | `crates/vortex-observability/src/logging.rs` (`cargo test -p vortex-observability`) | Call `enable_debug_mode(80ms)`, advance/wait `50ms`, renew with `enable_debug_mode(500ms)`, wait `50ms` (past first timer's `80ms`), and also test `enable_debug_mode(Duration::MAX)`. | `Duration::MAX` clamps safely via `checked_add` with `0` panic; stale generation-1 timer at `80ms` does NOT revert renewed generation-2 `DEBUG` window; dropping `ObservabilityHandle` wakes `Condvar` and joins `vortex-debug-timer` in `< 20ms`. |
| **`W1-T03`** | **`C1-013`** | `P1` | `crates/vortex-observability/src/logging.rs` (`cargo test -p vortex-observability`) | Enable debug mode (`30m`), immediately call `set_filter("info")`, and inspect `is_debug_mode_active()` from 8 concurrent reader threads; simulate thread-spawn failure hook. | `set_filter("info")` increments `generation`, clears `deadline`, and flips `is_debug_mode_active()` to `false` immediately; spawn failure rolls back filter and leaves `is_debug_mode_active() == false`. |
| **`W1-T04`** | **`C1-015`** | `P1` | `crates/vortex-observability/src/logging.rs` (`cargo test -p vortex-observability`) | Stall underlying `Write` sink on a barrier while saturating all `4,096` `NonBlockingLogSink` slots from 4 producer threads, then drop `LogWorkerGuard`. | Caller threads writing lines return in `< 50 µs` (`try_send` drop counter increments); `LogWorkerGuard::drop` uses non-blocking flush signal and returns cleanly within `<= 300ms` budget without hanging on full channel; idle sink performs `0` wakeups over `200ms`. |
| **`W1-T05`** | **`C1-016`** | `P1` | `crates/vortex-observability/src/metrics.rs` (`cargo test -p vortex-observability`) | Assert `align_of::<CachePaddedAtomicU64>() == 64`; spawn 8 threads recording `10,000` `ErrorCode` events across all 29 variants and latency samples while reader snapshots continuously. | Zero `Mutex` contention, zero heap allocations during `record_error`, exact `80,000` total error counts across `[AtomicU64; 29]`, and tear-free monotonic seqlock snapshots. |
| **`W1-T06`** | **`C1-017`** | `P1` | `crates/vortex-observability/tests/public_api.rs` (`cargo test -p vortex-observability`) | External integration test crate imports `vortex_observability::{LogWorkerGuard, NonBlockingLogSink, SinkLineWriter}` directly by explicit type annotation. | Compiles cleanly outside `vortex-observability`, writes structured lines through `MakeWriter`, and flushes deterministically on `LogWorkerGuard` drop. |
| **`W1-T07`** | **`C1-028`** | `P1` | `crates/vortex-observability/src/flight_recorder.rs` (`cargo test -p vortex-observability`) | Emit `2,000` events with `64 KiB` fields (`128 MiB` raw); emit `TRACE` events; enter outer span `(trace_id = A)` + inner span `(trace_id = B)` + `span.record("stage", "probe")`. | `FlightRecorder` total retained heap bytes stays strictly `<= 2 MiB`; `TRACE` events are filtered out before `on_event`; inner span `trace_id = B` wins over outer `A`; `on_record` field `"stage": "probe"` is captured. |
| **`W1-T08`** | **`C1-029`** | `P1` | `crates/vortex-observability/src/flight_recorder.rs` (`cargo test -p vortex-observability`) | Record events containing `C:\Users\Alice\Downloads\secret.zip?token=xyz` and primitive `u64`/`bool` fields; invoke `dump_sanitized_jsonl_async` on Tokio runtime. | Dump runs off Tokio worker thread (`spawn_blocking`) via `.tmp` + `sync_all` + atomic rename; output JSONL replaces `C:\Users\Alice` with `<USER_HOME>` and `[REDACTED]`, with zero leftover `.tmp` files. |
| **`W1-T09`** | **`C1-038`** | `P1` | `crates/vortex-domain/src/clock.rs` (`cargo test -p vortex-domain`) | Construct pre-1970 `SystemTime` (`UNIX_EPOCH - 86_400s`); run 8 threads calling `FakeClock::advance_ms(u64::MAX)` while 8 reader threads read `(now_unix_ms, monotonic_ns)` and mint `EventId::from_clock` / `DownloadId::from_clock`. | Pre-1970 timestamp yields exact `-86_400_000`; `FakeClock` saturates cleanly without overflow or torn `(unix_ms, mono_ns)` pairs; `EventId`/`DownloadId` embed exact `FakeClock` millisecond prefix. |
| **`W1-T10`** | **`C1-039`** | `P1` | `crates/vortex-domain/src/value_objects.rs` (`cargo test -p vortex-domain`) | Call `ByteRange::new(500, 100, caller_trace_id)` with a deterministic `FakeClock`-minted `caller_trace_id`. | Returned `Err(vortex_err)` has `vortex_err.trace_id() == caller_trace_id` (`ErrorCode::BugInternalIsolated`), invoking zero `SystemTime::now()` syscalls. |
| **`W1-T11`** | **`C1-080`** | `P0` | `crates/vortex-application/src/use_cases.rs` (`cargo test -p vortex-application`) | Delete an active download with `delete_file_on_disk = true`, jump wall clock backward `-1 hour` while advancing monotonic `FakeClock` `+6,001ms`, inject a transient `download_repo.delete` failure once, then retry `purge_expired_deletions`. | `engine.cancel` completes *before* staging deletion; backward wall-clock jump does NOT delay `6s` monotonic expiry; failed `download_repo.delete` preserves `secret_store` credentials intact; retry deletes DB row first, secrets second, and `.vortex`/target file third. |
| **`W1-T12`** | **`C1-081`** | `P1` | `crates/vortex-application/src/use_cases.rs` (`cargo test -p vortex-application`) | Fire two concurrent `handoff_download` calls for `https://cdn.example/ubuntu.iso` (staging mode, `total_size = 4 GiB` on a `5 GiB` volume); also test slow `1,100ms` probe + `800ms` header peek and mid-peek `NetConnectionLost`. | Concurrent handoffs receive distinct reserved names `ubuntu.iso` and `ubuntu (1).iso`; second `4 GiB` staged handoff fails fast with `ErrorCode::DiskInsufficientSpace`; `NetConnectionLost` propagates; total handoff time completes in `<= 1,400ms`. |
| **`W1-T13`** | **`C1-082`** | `P1` | `crates/vortex-application/src/use_cases.rs` (`cargo test -p vortex-application`) | Run single-threaded `#[tokio::test(flavor = "current_thread")]` with a `5ms` heartbeat task while invoking `reveal_in_file_manager`, `open_file`, `pick_folder`, and `delete_download` against a slow `150ms` mock platform/FS adapter. | Heartbeat ticks every `5ms` without stall because all 12 synchronous FS and Win32 Shell operations execute exclusively on `tokio::task::spawn_blocking`. |
| **`W1-T14`** | **`C1-088`** | `P1` | `crates/vortex-application/src/link_refresh.rs` (`cargo test -p vortex-application`) | Call `apply_refreshed_link` on an active `Downloading` item; then pause it and fire 2 concurrent `apply_refreshed_link` calls where call 1 drops TCP after `12 KiB` (`< 64 KiB` overlap) and manual call 2 takes `12s` before serving valid `64 KiB` overlap. | Active item fails fast with `ErrorCode::SecPolicyViolation`; short `12 KiB` read returns transient `ErrorCode::NetConnectionLost` (NOT `ResResourceChanged`); per-`DownloadId` mutex serializes call 2 which succeeds under the `20s` manual timeout. |
| **`W1-T15`** | **`C1-089`** | `P1` | `crates/vortex-application/src/queue_use_cases.rs` (`cargo test -p vortex-application`) | While an active download commits byte progress `[0..4 MiB]` in `PersistenceActor`, call `set_download_priority(High)` and `assign_download_queue`; attempt `upsert_queue(main, enabled = false)`; inject SQLite error during `delete_queue("night")`. | Priority/queue update routes via `EngineControlPort` → `PersistenceActor` preserving `[0..4 MiB]` `SegmentMap` and updating live actor limiter; disabling `"main"` rejects with `ErrorCode::SecPolicyViolation`; failed DB `delete_queue` leaves `MultiQueueScheduler` `"night"` intact. |
| **`W1-T16`** | **`C1-091`** | `P1` | `crates/vortex-application/src/clipboard_monitor.rs` (`cargo test -p vortex-application`) | Return `ClipboardPollOutcome::TransientLockBusy { current_seq: 42 }` on poll 1, then unlocked `https://cdn.example/FileA.zip` and `https://cdn.example/filea.zip` on polls 2 & 3; test staged-cancel re-copy. | Poll 1 does NOT commit `last_seq = 42`, so poll 2 detects `FileA.zip`; case-distinct path `filea.zip` is NOT falsely deduplicated against `FileA.zip`; URL already staged does not poison LRU so cancelling and re-copying re-emits `ClipboardUrlDetected`. |

---

### 4.2 Wave 2 Regression Specifications (`27` Tests: `9 P0`, `18 P1`)

| Test ID | Defect | Sev | Target Test Location & Runner | Deterministic Red Setup (Pre-Fix Failure) | Deterministic Green Assertion (Post-Fix Pass) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W2-T01`** | **`C2-001`** | `P0` | `crates/vortex-engine/src/supervisor.rs` (`cargo test -p vortex-engine`) | Enqueue `200` fast downloads (`> 128` old `spawn_tx` capacity) into a queue with `max_concurrent = 8` and start all `200` simultaneously. | All `200 / 200` downloads drain to `Completed` in `< 2s` with zero Reaper self-deadlock (`spawn_tx(128)` is gone). |
| **`W2-T02`** | **`C2-002`** | `P0` | `crates/vortex-engine/src/supervisor.rs` (`cargo test -p vortex-engine`) | Inject a `50ms` yield inside `DownloadRepository::find_by_id` and fire `16` concurrent `supervisor.start_or_resume(id)` + `start_queue` calls for the same `DownloadId`. | `ActorSlot::Spawning` single-flight guard ensures **exactly `1`** `DownloadActor` spawns (`spawn_count == 1`), zero `.vortex` corruption. |
| **`W2-T03`** | **`C2-006`** | `P1` | `crates/vortex-engine/src/supervisor.rs` (`cargo test -p vortex-engine`) | Configure `max_concurrent = 1`; call `start_or_resume(missing_id)` (`find_by_id -> Ok(None)`) and `start_or_resume(already_completed_id)`, then `start_or_resume(valid_id)`. | `SlotReservationGuard::drop` rolls back reserved slots and `sleep_guard` (`total_active == 0`), allowing `valid_id` to start immediately without starvation. |
| **`W2-T04`** | **`C2-007`** | `P1` | `crates/vortex-engine/src/actors.rs` (`cargo test -p vortex-engine`) | Enqueue 32 `CommitCheckpoint`, `SaveDownload`, and `UpdateQueueAndPriority` commands into `PersistenceHandle`, then invoke `supervisor.shutdown_gracefully()`. | `shutdown_gracefully` drains and joins `PersistenceActor` `JoinHandle` completely; every single checkpoint, event, and queue update is committed atomically in SQLite before return. |
| **`W2-T05`** | **`C2-008`** | `P1` | `crates/vortex-engine/src/supervisor.rs` (`cargo test -p vortex-engine`) | (a) Construct and drop `Arc<EngineSupervisor>` without calling `shutdown_gracefully`; (b) run `shutdown_gracefully` against a wedged mock `ByteSource` actor that ignores `ShutdownFlush`. | (a) `Weak<SupervisorCore>` breaks reference cycle so Reaper & `PersistenceActor` exit in `< 50ms`; (b) `3.5s` phase-1 timeout triggers `hard_kill_cancel` + `PersistenceActor` drain inside `< 4.4s`. |
| **`W2-T06`** | **`C2-009`** | `P1` | `crates/vortex-engine/src/actors.rs` (`cargo test -p vortex-engine`) | Publish `5,000` `AppEvent::ProgressBatch` frames (`500s` of `10 Hz` UI traffic) plus `10` `AppEvent::Domain(DownloadCompleted)` events before reading from an `EventSubscription`. | All `10 / 10` `DomainEvent::DownloadCompleted` envelopes arrive losslessly with `0` `Lagged` drops, followed by the latest coalesced `ProgressBatch` snapshot in `O(1)` memory. |
| **`W2-T07`** | **`C2-014`** | `P0` | `crates/vortex-engine/src/scheduler.rs` (`cargo test -p vortex-engine`) | With 2 active + 3 waiting downloads in queue `"night"`, call `upsert_queue` changing `max_concurrent: 2 -> 1`, `remove_download` on a waiting item, `delete_queue("night")`, and `tick()` across `start_at_minutes`. | `upsert_queue` preserves `active_ids` and emits 1 excess ID in `to_pause`; `remove_download` purges waiting entry; `delete_queue` migrates active slots to `"main"` keeping `total_active == sum(active_ids)`; scheduled start fires on exact minute. |
| **`W2-T08`** | **`C2-015`** | `P0` | `crates/vortex-engine/src/worker/session.rs` (`cargo test -p vortex-engine`) | Drop `ctrl_tx` while `DownloadActor` is inside `run_active_session` (and separately inside retry backoff loop) under `tokio::time::pause()`, counting loop poll iterations. | `ctrl_rx.recv(), if !ctrl_closed` observes `None` **once**, sets `ctrl_closed = true`, initiates clean flush, and exits with `< 5` polls (zero `100%` CPU infinite spin). |
| **`W2-T09`** | **`C2-017`** | `P1` | `crates/vortex-engine/src/worker/session.rs` (`cargo test -p vortex-engine`) | Run 8 active downloads for 10 virtual seconds with `pause_on_metered = true`; count `PlatformIntegration::is_metered_connection` calls on Tokio threads, then flip `metered_tx.send(true)` after 1 failed self-pause attempt. | Zero COM calls execute on Tokio worker threads (`watch::Receiver<bool>` read); failed first pause resets `pausing_for_hold = false` and succeeds on next tick. |
| **`W2-T10`** | **`C2-020`** | `P1` | `crates/vortex-engine/src/supervisor.rs` (`cargo test -p vortex-engine`) | (a) Call `supervisor.cancel(paused_id)` when `.vortex` and `.vortex.meta` exist on disk with no live actor; (b) call `pause_all` across 8 slow (`400ms` flush) active actors. | (a) Both `.vortex` and `.vortex.meta` are unlinked and state is `Cancelled`; (b) parallel `JoinSet` `pause_all` finishes all 8 actors in `< 600ms` (not `8 * 400ms = 3.2s`). |
| **`W2-T11`** | **`C2-022`** | `P1` | `crates/vortex-engine/src/worker/scaling.rs` (`cargo test -p vortex-engine`) | Jump `FakeClock` wall time backward `-3,600s` (`NTP` step) while advancing monotonic clock `+100ms` during `WorkerLiveTracker::record_bytes`; feed RTT samples `[12_000, 4_500, 18_000]`. | Seqlock snapshot never returns torn `(offset, speed)`; EWMA speed reflects exact `+100ms` monotonic delta without spike/freeze; `min_rtt_us()` retains `4_500` (`fetch_min`). |
| **`W2-T12`** | **`C2-030`** | `P0` | `crates/vortex-engine/src/worker/session.rs` (`cargo test -p vortex-engine`) | Spawn 8 range workers flooding `300` progress reports (`> 256` `report_rx` capacity) while simultaneously sending `ActorControlMsg::Pause` to `run_active_session`. | Concurrent `select!` drains `report_rx` while `worker_join_set.join_next()` reaps all 8 workers in `< 50ms` with zero deadlock and zero lost committed byte ranges. |
| **`W2-T13`** | **`C2-031`** | `P0` | `crates/vortex-engine/src/worker/mod.rs` (`cargo test -p vortex-engine`) | (a) Drop `online_flag = false` mid-`Downloading` (`UX-M10`), then restore `online_flag = true`; (b) inject `ErrorCode::DiskFileLocked` during `PostProcessing` final rename. | (a) Actor transitions `Downloading -> RetryScheduled -> Probing -> Downloading -> Completed` cleanly with zero FSM error; (b) `PostProcessing` transitions legally to `RetryScheduled` (or `NeedsAttention` on AV quarantine) and recovers on retry. |
| **`W2-T14`** | **`C2-032`** | `P0` | `crates/vortex-engine/src/worker/io_pipeline.rs` (`cargo test -p vortex-engine` `--features failpoints`) | Queue `inflight[0]` (`[0..2 MiB)`) and `inflight[1]` (`[2..4 MiB)`); fail `inflight[0]` with `ErrorCode::DiskInsufficientSpace` while `inflight[1]` succeeds; also test unknown-size stream reset at `1 MiB`. | `WorkerWriteQueue` aborts `inflight[1]` immediately on `inflight[0]` failure; `SegmentMap.completed` contains **`0` bytes** (zero `[2..4 MiB)` hole!); unknown-size retry truncates `.vortex` and resets cursor to `0`. |
| **`W2-T15`** | **`C2-035`** | `P1` | `crates/vortex-engine/src/worker/checkpoint.rs` (`cargo test -p vortex-engine`) | Delay an in-flight background `CheckpointCoordinator` task (`S_bg` at `2 MiB`), then trigger (a) `Complete` (`S_final` at `4 MiB`) and (b) `Cancel`. | `finalize_and_persist` aborts/fences `S_bg` before writing `S_final`: (a) SQLite holds `Completed` (`4 MiB`), never reverted to `Downloading (2 MiB)`; (b) `Cancel` leaves zero resurrected `.vortex.meta` on disk. |
| **`W2-T16`** | **`C2-036`** | `P1` | `crates/vortex-engine/src/worker/mod.rs` (`cargo test -p vortex-engine`) | (a) Stall `probe_and_stream` on an unanswered promise and send `ActorControlMsg::Cancel`; (b) return `ErrorCode::SecDrmUnsupported` (`FallbackToBrowser`); (c) fail 4 times *with* forward progress between drops (`MAX_RETRY_ATTEMPTS = 3`). | (a) `Cancel` aborts `probe_and_stream` in `< 20ms` and `SpaceReservationGuard::drop` restores `100%` of reserved volume bytes; (b) download enters `NeedsAttention` (not `Failed`); (c) forward progress resets `attempt = 0` so download completes! |
| **`W2-T17`** | **`C2-041`** | `P1` | `crates/vortex-engine/tests/torture_and_bulkhead.rs` (`cargo test -p vortex-engine --features failpoints`) | Run engine integration suite under `TestEngineHarness` tracking live actor/reaper/persistence task counts before and after teardown. | `TestEngineHarness::shutdown` drains `EngineSupervisor` and `TestLabServer` cleanly with `live_engine_tasks == 0` and zero open `.vortex` file handles at test exit. |
| **`W2-T18`** | **`C2-044`** | `P0` | `crates/vortex-io/src/iocp.rs` (`cargo test -p vortex-io`) | Submit 64 concurrent `write_at` overlapped writes across 4 threads and abruptly cancel/drop 32 `write_at` futures after `0..100 µs`, then read back completed offsets and `finalize()`; test `INVALID_FILE_SIZE` (`4 GiB - 1`) `GetCompressedFileSizeW` math. | Zero stack corruption/crash on future cancellation (`IocpIoOp` reclaimed solely by `vortex-io-iocp` after kernel completion); non-cancelled writes + `FlushFileBuffers`-before-close `finalize()` match exact SHA-256; `4 GiB - 1` size returns `0xFFFF_FFFF` when `GetLastError() == NO_ERROR`. |
| **`W2-T19`** | **`C2-046`** | `P1` | `crates/vortex-io/src/sidecar_io.rs` (`cargo test -p vortex-io`) | Spawn 16 concurrent `write_sidecar_fenced` tasks with shuffled epochs `1..=16`, followed by `finalize()` racing a delayed epoch `15` write; verify `read_at(0, 32 MiB)` rejection. | Highest pre-finalize epoch `16` wins deterministically with zero `.tmp` collision; post-`finalize()` epoch `15` write is rejected by `finalized == true` fence (zero resurrected `.vortex.meta`); `read_at(32 MiB)` returns `ErrorCode::BugInternalIsolated`. |
| **`W2-T20`** | **`C2-047`** | `P1` | `crates/vortex-io/src/space.rs` (`cargo test -p vortex-io`) | Test `volume_key` on `\\?\UNC\nas\media\a.bin` vs `\\?\UNC\other\share\b.bin`, `FAT16` vs `FAT32` max file size, 16 concurrent `reserve_guarded(100 MiB)` calls on a `500 MiB`-available mock volume, and `AppEvent::LowDiskSpace` emission. | Distinct UNC shares map to distinct keys; `FAT16` caps at `2 GiB - 1`; locked reservation grants at most `5` guards (`500 MiB`) and rejects the other `11` with `ErrorCode::DiskInsufficientSpace`; dropping guards restores `500 MiB`; `LowDiskSpace` auto-pauses active engine actors. |
| **`W2-T21`** | **`C2-048`** | `P1` | `crates/vortex-io/src/integrity.rs` (`cargo test -p vortex-io`) | Launch 6 concurrent `verify_file_cancellable` calls on `64 MiB` files and cancel token `#1` after `5ms`. | At most `2` verifiers hash concurrently (`Semaphore(2)`), reusing `<= 4` pooled `2 MiB` buffers; cancelled verifier `#1` aborts within one `2 MiB` chunk (`< 15ms`) while `#2..#6` verify exact BLAKE3/SHA-256 digests. |
| **`W2-T22`** | **`C2-050`** | `P1` | `crates/vortex-io/src/failpoints.rs` (`cargo test -p vortex-io` & `--features failpoints`) | (a) Default build (`not(feature = "failpoints")`): assert `failpoints::eval` is a zero-state no-op; (b) `--features failpoints`: run 8 parallel tests arming distinct `ScopedFailpoint`s concurrently. | (a) Default build contains zero active failpoint registry state; (b) `ScopedFailpointGuard` isolates and cleans up each failpoint deterministically with zero cross-test interference or memory-ordering misses. |
| **`W2-T23`** | **`C2-053`** | `P0` | `crates/vortex-storage/src/db.rs` (`cargo test -p vortex-storage`) | Hold an exclusive `BEGIN EXCLUSIVE` write lock on `vortex.db` from a second connection for `600ms` (and separately for `6,000ms` exceeding `5,000ms` `busy_timeout`), while booting `SqliteDatabase::open_with_self_healing`; also test `.db.bak.999` vs `.db.bak.1000` numeric selection. | `600ms` lock waits cleanly inside `5,000ms` `busy_timeout` and opens `100%` of existing rows; `6,000ms` lock returns `Err(ErrorCode::DiskFileLocked)` **WITHOUT** renaming `vortex.db` to `.corrupt`!; true header corruption restores `.db.bak.1000` (numeric max, not ASCII `.999`). |
| **`W2-T24`** | **`C2-055`** | `P1` | `crates/vortex-storage/src/sidecar_recovery.rs` (`cargo test -p vortex-storage`) | Populate DB with download `D1` at `80%` progress, place an older `D1.vortex.meta` (`20%`) on disk, place `D2.vortex.meta` inside depth-2 `Video/` subfolder with `D2.vortex`, place `D3.vortex.meta` with missing `D3.vortex`, and place `D4.vortex.meta` pointing to `..\..\Windows\System32\evil`. | `D1` remains at `80%` (`ON CONFLICT DO NOTHING`); depth-2 `Video/D2` is recovered as `Paused`; `D3` (missing `.vortex`) and `D4` (`TH-29` escape) are rejected and NOT imported. |
| **`W2-T25`** | **`C2-056`** | `P1` | `crates/vortex-storage/src/repos.rs` (`cargo test -p vortex-storage`) | Persist `100` downloads each with `16` segments (`1,600` segments) and `max_chunk_lease_bytes = Some(8_388_608)`; run concurrent `list_all()` readers on `BoundedReadPool` while writer commits checkpoints. | `max_chunk_lease_bytes` round-trips identically (`schema v3`); `list_all()` hydrates all `100` downloads + `1,600` segments in **2 SQL queries total** (not `101`) concurrently with active WAL writer commits. |
| **`W2-T26`** | **`C2-057`** | `P1` | `crates/vortex-storage/src/repos.rs` (`cargo test -p vortex-storage`) | Inject raw SQLite `BLOB` into `url TEXT` column of 1 bad row alongside 5 healthy rows; reopen `SqliteDownloadRepository`; inspect `list_all()` and `quarantined_count()`; then re-save the bad ID cleanly and test `list_for_download(limit = 3)` across backward clock skew. | Raw column type mismatch is caught and quarantined (`list_all()` returns all 5 healthy rows, `quarantined_count() == 1` persists across reopen); re-saving resets `quarantined = 0`; `list_for_download(3)` returns the 3 most recent events by `rowid DESC`. |
| **`W2-T27`** | **`C2-058`** | `P1` | `crates/vortex-storage/src/config_manager.rs` (`cargo test -p vortex-storage`) | Mutate all `21` `AppConfig` fields to non-default values across 16 concurrent `ConfigManager::update` tasks; reload; test corrupt `config.toml` + healthy `config.toml.bak`; test `schema_version = 999`. | All 16 updates serialize cleanly; all `21 / 21` fields (including `enable_http2`, `warm_instant_webview`, `clipboard_*`, `allow_private_network`) round-trip identically; recovery preserves `config.toml.bak`; `schema_version = 999` returns `ErrorCode::DbCorruptOrIncompatible`. |

---

### 4.3 Wave 3 Regression Specifications (`11` Tests: `6 P0`, `5 P1`)

| Test ID | Defect | Sev | Target Test Location & Runner | Deterministic Red Setup (Pre-Fix Failure) | Deterministic Green Assertion (Post-Fix Pass) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W3-T01`** | **`C3-002`** | `P0` | `crates/vortex-net/src/metrics.rs` (`cargo test -p vortex-net`) | Open a real loopback `TcpStream`, construct `TrackedTcpStream` + `SocketMetricsProbe`, sample live `SIO_TCP_INFO` feeding `WindowedMinFilter`, drop `TrackedTcpStream` (`closesocket`), open a brand-new unrelated `TcpListener`/`TcpStream` reusing OS descriptors, and call `probe.sample()` from 4 threads. | Pre-drop sample updates `WindowedMinFilter` and validates `bytes_returned >= size_of::<WinTcpInfoV1>()`; `TrackedTcpStream::drop` revokes `raw_socket = None` *before* `closesocket`, so post-drop `probe.sample()` performs `0` `WSAIoctl` calls on closed/recycled sockets. |
| **`W3-T02`** | **`C3-033`** | `P0` | `crates/vortex-media/src/ytdlp.rs` (`cargo test -p vortex-media` + `vortex-platform`) | Spawn a mock bootloader binary that spawns a grandchild worker process (recording grandchild PID) and streams `20 MiB` (`> 16 MiB` `TH-27` cap) while sleeping `20s`. | `ytdlp.inspect` aborts immediately upon crossing `16 MiB` in **`< 250ms`** (NOT `20s`), and dropping `Win32ChildJobGuard` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) terminates **both** child AND grandchild PIDs immediately (`OpenProcess` / exit check confirms dead). |
| **`W3-T03`** | **`C3-056`** | `P0` | `crates/vortex-ipc/src/server.rs` (`cargo test -p vortex-ipc --features server`) | Write `2` bytes of a `4`-byte IPC frame header (`drip-feed`), flood `100` `EventBus` events to preempt `select!` repeatedly, then write the remaining `2` header bytes + Protobuf `Ping` body + a second `Ping` frame. | Persistent `FramedRead<_, LengthDelimitedCodec>` preserves the 2 partial header bytes across all `100` `select!` preemptions and decodes both `Ping -> Pong` frames with `0` stream desynchronization; simulated `Lagged` resyncs without disconnecting. |
| **`W3-T04`** | **`C3-057`** | `P0` | `apps/bridge/src/main.rs` (`cargo test -p vortex-bridge`) | (a) Connect `vortex-bridge` to a mock Named Pipe server that holds read open, then close `stdin` (EOF) and time process exit; (b) drop and restart the Named Pipe server while `stdin` remains open and send a `Ping` over `stdin`. | (a) `CancelIoEx` aborts blocking pipe `ReadFile` and `vortex-bridge` joins worker + flushes logs + exits in **`< 50ms`**; (b) bridge detects pipe disconnect, synthesizes `ErrorCode::IpcCoreUnreachable` for any in-flight RPC, reconnects on next `stdin` frame, and delivers `Pong`. |
| **`W3-T05`** | **`C3-063`** | `P1` | `crates/vortex-ipc/src/server.rs` (`cargo test -p vortex-ipc --features server`) | Over a **single** multiplexed IPC stream, send an RPC whose mock handler sleeps `5s` (`media.inspect`), immediately followed on the same stream by `5` `Ping` / `download.handoff` frames; also inject 1 transient `create_instance` error in `PipeServerInstanceFactory`. | All `5` `Ping`/handoff replies return in **`< 50ms`** while the `5s` `media.inspect` RPC is still running (`Semaphore(8)` multiplexing); accept loop survives transient `create_instance` failure via backoff and accepts next client. |
| **`W3-T06`** | **`C3-064`** | `P1` | `crates/vortex-ipc/src/framing.rs` & `apps/bridge/src/main.rs` (`cargo test -p vortex-ipc -p vortex-bridge`) | Feed `1`, `2`, and `3` truncated bytes + EOF into `SyncPipeClient::recv_envelope`, `read_native_json_frame`, and `FramedRead`; fire 4 concurrent bridge auto-spawn attempts; return a `1.2 MiB` (`> 1 MiB`) reply frame through bridge. | All 3 readers reject `1..3` truncated bytes with `ErrorCode::IpcFrameInvalid` (`VTX-IPC-003`) while `0` bytes returns `Ok(None)`; `Local\VortexCoreAutoSpawn_<SID>` spawns `vortex.exe` **once** (`spawn_count == 1`); `> 1 MiB` frame returns compact `VTX-IPC-003` `ApiError` JSON reply to extension. |
| **`W3-T07`** | **`C3-070`** | `P1` | `crates/vortex-platform/src/power_worker.rs` (`cargo test -p vortex-platform`) | Acquire `guard_a` on OS Thread 1, acquire `guard_b` on OS Thread 2, drop `guard_a` on OS Thread 3, and drop `guard_b` on OS Thread 4 while recording `(thread_id, es_flags)` in `PowerExecutionWorker`. | Every `SetThreadExecutionState` syscall executes on the **single** `vortex-win32-power` `ThreadId`; `guard_a` drop keeps `ES_SYSTEM_REQUIRED` active (`refcount == 1`), and `guard_b` drop clears to `ES_CONTINUOUS` (`refcount == 0`). |
| **`W3-T08`** | **`C3-072`** | `P0` | `crates/vortex-platform/src/lifecycle.rs` (`cargo test -p vortex-platform`) | Inspect listener `HWND` via `GetAncestor(hwnd, GA_PARENT)` (proving top-level, NOT `HWND_MESSAGE`); send `WM_QUERYENDSESSION`, then `WM_ENDSESSION(wparam = 0)` (aborted), then `WM_QUERYENDSESSION` + `WM_ENDSESSION(wparam = 1)` concurrently with a second `coordinator.execute()` caller while shutdown takes `150ms`. | Window is top-level hidden `WS_POPUP`; `WM_ENDSESSION(0)` clears block reason without shutting down; `WM_ENDSESSION(1)` AND concurrent `execute()` caller both block until the `150ms` 6-stage flush + WAL truncate finishes (`>= 150ms`), then `ShutdownWindowHandle` destroys `HWND` and joins thread cleanly. |
| **`W3-T09`** | **`C3-073`** | `P0` | `crates/vortex-platform/src/lifecycle.rs` (`cargo test -p vortex-platform`) | Create (a) an active `Downloading` DB row with `4 MiB` committed ranges, (b) a `10 MiB` orphan `movie.mp4.vortex` locked with `share_mode(0)` (`ERROR_SHARING_VIOLATION` on metadata/open) and an unlocked `10 MiB` orphan `data.bin.vortex` without `.meta`, and (c) a `0`-byte `empty.vortex` without `.meta`; run `run_startup_self_healing`. | (a) Reconciles cleanly to `Paused` preserving `4 MiB`; (b) **BOTH** `10 MiB` `.vortex` partials (`movie.mp4.vortex` and `data.bin.vortex`) survive `100%` intact on disk; (c) ONLY confirmed `0`-byte `empty.vortex` is unlinked (`cleaned_orphan_files == 1`). |
| **`W3-T10`** | **`C3-075`** | `P1` | `crates/vortex-platform/src/power_network.rs` (`cargo test -p vortex-platform`) | Exercise `ScopedShutdownPrivilegeGuard` acquire + drop (inspecting `GetTokenInformation(TokenPrivileges)` before, during, and after drop); invoke `request_app_exit` and mocked post-complete sleep/shutdown hooks; poll `is_metered_connection` from 8 threads. | `SeShutdownPrivilege` reverts to disabled immediately when `ScopedShutdownPrivilegeGuard` drops; pre-power hook flushes checkpoints + WAL *before* power syscall; `request_app_exit` triggers wired shutdown callback; `vortex-win32-mta` serves `is_metered_connection` in `O(1)` via `watch`. |
| **`W3-T11`** | **`C3-078`** | `P1` | `crates/vortex-platform/src/diagnostics.rs` (`cargo test -p vortex-platform`) | Enable debug mode via `DiagnosticsPort::set_debug_mode(true)` with a `60ms` test duration on `ObservabilityHandle`, verify `check_health().await.debug_mode_active == true`, then wait for the auto-revert timer to fire (`90ms`). | Once `ObservabilityHandle` auto-reverts to `INFO`, `DiagnosticsPort::check_health().await.debug_mode_active` immediately reports **`false`** (`0` stale `debug_fallback_flag` drift). |

---

### 4.4 Wave 4 Regression Specifications (`3` Tests: `2 P0`, `1 P1`)

| Test ID | Defect | Sev | Target Test Location & Runner | Deterministic Red Setup (Pre-Fix Failure) | Deterministic Green Assertion (Post-Fix Pass) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W4-T01`** | **`C4-003`** | `P0` | `apps/desktop/src-tauri/src/main.rs` (`cargo test -p vortex-desktop`) | Overflow a lagged `EventSubscription` (`EventRecvOutcome::LaggedResyncRequired(42)`), then publish `AppEvent::Domain(DownloadCompleted)` and `AppEvent::BringToFront`. | Forwarder loop emits `"vortex://state-resync-required"` (`42`), executes `continue` instead of breaking, and delivers subsequent `DownloadCompleted` toast + `BringToFront` window focus `100%` reliably. |
| **`W4-T02`** | **`C4-004`** | `P1` | `apps/desktop/src-tauri/src/main.rs` & `bootstrap.rs` (`cargo test -p vortex-desktop`) | Boot primary instance with `cli_open_url = Some("https://cdn.example/app.msi")` + cold `BringToFront { open_url: Some("https://cdn.example/patch.zip") }` before WebView2 ready, call `take_pending_open_urls`, then trigger `GracefulShutdownCoordinator::execute` + `ExitCleanupGuard`. | `take_pending_open_urls` returns `["https://cdn.example/app.msi", "https://cdn.example/patch.zip"]` in exact FIFO order; shutdown joins all 5 background tasks, purges expired deletions, truncates WAL, flushes `ObservabilityHandle`, and releases `SingleInstanceGuard` so a new primary instance can acquire the mutex immediately. |
| **`W4-T03`** | **`C4-039`** | `P0` | `extension/src/entrypoints/background.test.ts` (`pnpm --filter vortex-extension test`) | Simulate MV3 cold Service Worker wake where `chrome.storage.session.get` resolves after `25ms` containing `excludedHosts: ["internal.corp.example"]` and an armed `linkRefresh` entry; at `t = 1ms` (pre-hydration!), fire `downloads.onDeterminingFilename` for `https://internal.corp.example/secret.pdf` AND a `linkRefresh` download + `runtime.onMessage("vortex.getState")`. | `onDeterminingFilename` returns `true` synchronously, awaits `sessionHydratedPromise` (`25ms`), honors hydrated `excludedHosts` (`internal.corp.example` is NOT captured!) and matches the hydrated `linkRefresh` entry; `CoalescingSessionGate` prevents any pre-hydration `storage.session.set` from overwriting persisted user rules! |

---

## 5. Wave-by-Wave Concurrency, `unsafe` FFI & Durability Exit Verification Commands

All verification gates execute cleanly on **Windows PowerShell 5.1** using `git grep` and `cargo run -p vortex-arch-check --locked`.

### 5.1 Wave 1 Exit Gate (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`)

```powershell
# 1. Architectural DAG, #![forbid(unsafe_code)] charter, and <= 650 Prod LOC / <= 80 Fn LOC check
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Arch check failed" }

# 2. Verify zero SystemTime::now() or Uuid::now_v7() leaks inside pure Level 1B vortex-domain (excluding SystemClock::new impl)
git grep -n "Uuid::now_v7\|TraceId::new()" crates/vortex-domain/; if ($LASTEXITCODE -eq 0) { throw "Clock bypass found in vortex-domain" }

# 3. Verify zero un-offloaded std::fs calls inside async use_cases.rs
git grep -n "std::fs::" crates/vortex-application/src/use_cases.rs; if ($LASTEXITCODE -eq 0) { throw "Sync std::fs found in use_cases.rs" }

# 4. Run Wave 1 workspace lints (await_holding_lock = deny, unwrap_used = deny, indexing_slicing = deny) & tests
cargo clippy -p vortex-error -p vortex-observability -p vortex-domain -p vortex-application --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Clippy failed" }
cargo test -p vortex-error -p vortex-observability -p vortex-domain -p vortex-application --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 1 tests failed" }
```

### 5.2 Wave 2 Exit Gate (`vortex-engine`, `vortex-io`, `vortex-storage`)

```powershell
# 1. Verify production default build contains zero MidCheckpointHook and zero exported failpoint statics
git grep -n "MidCheckpointHook\|OverlappedEventPool" crates/; if ($LASTEXITCODE -eq 0) { throw "Legacy hook or OverlappedEventPool still present" }

# 2. Compile & test BOTH production default (no failpoints) AND fault-injection (--features failpoints) profiles
cargo clippy -p vortex-io -p vortex-storage -p vortex-engine --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Clippy default failed" }
cargo clippy -p vortex-io -p vortex-storage -p vortex-engine --features failpoints --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Clippy failpoints failed" }
cargo test -p vortex-io -p vortex-storage -p vortex-engine --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 2 default tests failed" }
cargo test -p vortex-io -p vortex-storage -p vortex-engine --features failpoints --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 2 failpoint tests failed" }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Arch check failed" }
```

### 5.3 Wave 3 Exit Gate (`vortex-net`, `vortex-media`, `vortex-ipc`, `vortex-platform`, `apps/bridge`)

```powershell
# 1. Verify HWND_MESSAGE and DETACHED_PROCESS are completely eliminated from lifecycle & bridge
git grep -n "HWND_MESSAGE" crates/vortex-platform/src/lifecycle.rs; if ($LASTEXITCODE -eq 0) { throw "HWND_MESSAGE still present in lifecycle.rs" }
git grep -n "DETACHED_PROCESS\|CLSCTX_ALL" crates/ apps/; if ($LASTEXITCODE -eq 0) { throw "DETACHED_PROCESS or CLSCTX_ALL still present" }

# 2. Verify vortex-bridge.exe dependency tree remains 100% free of tokio, tokio-util, and prost
$bridgeTree = cargo tree -p vortex-bridge --locked
if ($bridgeTree -match "\btokio\b|\bprost\b") { throw "Async/protobuf bloat leaked into vortex-bridge.exe" }

# 3. Verify every unsafe block in modified FFI crates carries a // SAFETY: proof and run full Wave 3 tests
cargo clippy -p vortex-net -p vortex-media -p vortex-ipc --all-features --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Clippy Wave 3 crates failed" }
cargo clippy -p vortex-platform -p vortex-bridge --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Clippy platform/bridge failed" }
cargo test -p vortex-net -p vortex-media -p vortex-ipc -p vortex-platform -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 3 tests failed" }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Arch check failed" }
```

### 5.4 Wave 4 Exit Gate (`apps/desktop/src-tauri`, `extension/`)

```powershell
# 1. Verify Desktop Tauri Rust shell compilation, clippy, and lifecycle/lagged tests
cargo clippy --workspace --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Workspace clippy failed" }
cargo test -p vortex-desktop --locked; if ($LASTEXITCODE -ne 0) { throw "Desktop lifecycle tests failed" }
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Final arch check failed" }

# 2. Verify Browser Extension strict TypeScript & MV3 Cold-Wake Hydration Vitest suite
pnpm --filter vortex-extension typecheck; if ($LASTEXITCODE -ne 0) { throw "Extension typecheck failed" }
pnpm --filter vortex-extension test; if ($LASTEXITCODE -ne 0) { throw "Extension MV3 hydration tests failed" }
```
