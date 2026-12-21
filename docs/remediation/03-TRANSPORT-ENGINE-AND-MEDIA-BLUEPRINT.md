# Blueprint 03 — Transport Protocols, Engine Data Plane, Congestion Control & Streaming Media (`Pass R3`)

- **Document ID:** `VORTEX-REM-2026-BP03`
- **Parent Master Plan:** `docs/remediation/00-MASTER-REMEDIATION-PLAN.md` (`VORTEX-REM-2026-MASTER`)
- **Authoring Pass:** `Pass R3` · Blueprint Key `03-TRANSPORT-ENGINE-AND-MEDIA`
- **Status:** Normative Implementation Blueprint (Zero Production Source Edits in Planning Pass)
- **Owned Defect Scope:** **`64 / 64` Audited Defects** (`100.00%` parity — `0` missing, `0` unowned extras)
  - **By Severity:** **`6` `P0 Critical`** · **`41` `P1 High`** · **`17` `P2 Medium`** · **`0` `P3 Low / Hygiene`** (`47 / 47` `P0 + P1` covered by deterministic Red → Green regression specs in Section 4)
  - **By Audit Cluster:** Cluster 1: `20` · Cluster 2: `18` · Cluster 3: `26` · Cluster 4: `0` · Cluster 5: `0`
  - **By Remediation Wave:** Wave 0: `0` · Wave 1: `20` · Wave 2: `18` · Wave 3: `26` · Wave 4: `0` · Wave 5: `0`

> [!IMPORTANT]
> **Non-Negotiable Architectural Guardrails Enforced Throughout This Blueprint**
> 1. **5-Level Topological Crate DAG:** `Level 0` (`vortex-error`) → `Level 1A` (`vortex-observability`) / `Level 1B` (`vortex-domain`, pure deterministic algorithms, zero OS/network/fs I/O) → `Level 2` (`vortex-application`) → `Level 3` (`vortex-storage`, `vortex-io`, `vortex-engine`, `vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-ipc`, `vortex-platform`) → `Level 4` (`apps/bridge`, `apps/desktop/src-tauri`, `apps/desktop/ui` on **React 19**, `extension/`). No `Level 3` crate may depend on another `Level 3` crate (`vortex-engine` communicates with `vortex-io`, `vortex-net`, `vortex-proto-ftp`, and `vortex-media` strictly across `Level 2` `vortex-application` traits); enforced via `cargo run -p vortex-arch-check --locked`.
> 2. **`#![forbid(unsafe_code)]` Charter:** Preserved unconditionally in `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-proto-ftp`, and `vortex-media`. The `4 KiB` page-aligned `AlignedSlabPool` backing `Bytes::from_owner` resides exclusively inside `crates/vortex-io/src/slab.rs` (where `std::alloc::{alloc, dealloc, Layout}` carries a formal `// SAFETY:` proof) and is leased to `vortex-engine` across `vortex-application::FileSinkFactory` with zero `unsafe` in `vortex-engine`.
> 3. **Zero New External Crates & Canonical Error Taxonomy:** Zero third-party dependencies are added to workspace `Cargo.toml` (`std::collections::{HashMap, BTreeMap, VecDeque, BinaryHeap}` and existing workspace crates only). Every failure maps exclusively to one of the 29 canonical `ErrorCode` variants in `crates/vortex-error/src/codes.rs`.
> 4. **Modularity & Bounded-Memory Ceilings:** Every modified or newly extracted production file stays `<= 650` Prod LOC (target `<= 450` Prod LOC) and every function stays `<= 80` LOC, with explicit process-wide byte semaphores on disk write staging (`32–64 MiB` `EngineWriteBudget`), initial HTTP probe buffering (`16 MiB` `BufferedProbeStream`), windowed HLS/DASH segment assembly (`32 MiB`), and lazy `O(1)`-RAM MPEG-DASH segment expansion (`<= 25,000` segments).

---

## 1. Owned Defect Manifest (`64 / 64` IDs)

### 1.1 Wave × Severity × Subsystem Cross-Tabulation

| Subsystem Specification | Wave | `P0` | `P1` | `P2` | `P3` | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **§2.1 Domain Algorithms, RFC 9110 Validators, Control Theory & Zero-Alloc Data Structures** | `Wave 1` | 2 | 8 | 10 | 0 | **20** |
| **§2.2 Engine Data Plane, Global `32–64 MiB` `AlignedSlabPool`, `100%` HTTP/1.1 Keep-Alive & `BBRv3` Execution** | `Wave 2` | 1 | 12 | 5 | 0 | **18** |
| **§2.3 High-BDP HTTP/2 Transport, RFC 9530/6266/9110 Parsers & Happy Eyeballs v2** | `Wave 3` | 0 | 9 | 1 | 0 | **10** |
| **§2.4 FTP / FTPS Protocol Fidelity, Per-Session TLS Resumption & Control Pooling** | `Wave 3` | 1 | 3 | 1 | 0 | **5** |
| **§2.5 First-Class `vortex-media` Engine Integration, Lazy `u128` DASH/HLS Streaming & Contract-Verified Muxing** | `Wave 3` | 2 | 9 | 0 | 0 | **11** |
| **Total Owned Defects (`03-TRANSPORT-ENGINE-AND-MEDIA`)** | **Waves 1 – 3** | **6** | **41** | **17** | **0** | **64** |

---

### 1.2 Wave 1 Manifest — Domain Algorithms, RFC 9110 Validators, Control Theory & Application Routing (`20` Defects: `2 P0`, `8 P1`, `10 P2`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C1-034`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-domain/src/value_objects.rs:413-485` | §2.1.3 & §2.1.9 · Test `W1-R3-01` (§4.1) |
| **`C1-035`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-domain/src/value_objects.rs:781-901` | §2.1.4 & §2.1.9 · Test `W1-R3-02` (§4.1) |
| **`C1-041`** | `P2 Medium` | `Co-Resolved (Primary: C1-034)` | `crates/vortex-domain/src/value_objects.rs:487-616` | §2.1.3 & §2.1.9 *(P2 — unit & constant-time gate §5.1)* |
| **`C1-045`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/download.rs:584-805` | §2.1.5 & §2.1.9 · Test `W1-R3-03` (§4.1) |
| **`C1-046`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/download.rs:943-1122` | §2.1.5 & §2.1.9 · Test `W1-R3-04` (§4.1) |
| **`C1-049`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/segmentation.rs:101-190, 260-355` | §2.1.6 & §2.1.9 · Test `W1-R3-05` (§4.1) |
| **`C1-050`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-domain/src/segmentation.rs:365-530` | §2.1.6 & §2.1.9 *(P2 — virtual-clock unit gate §5.1)* |
| **`C1-051`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-domain/src/range_set.rs:46-248` | §2.1.6 & §2.1.9 *(P2 — complexity & `proptest` gate §5.1)* |
| **`C1-054`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/concurrency.rs:84-162, 329-341` | §2.1.7 & §2.1.9 · Test `W1-R3-06` (§4.1) |
| **`C1-055`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/concurrency.rs:236-468` | §2.1.7 & §2.1.9 · Test `W1-R3-07` (§4.1) |
| **`C1-056`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/queue.rs:344-505` | §2.1.7 & §2.1.9 · Test `W1-R3-08` (§4.1) |
| **`C1-057`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-domain/src/queue.rs:117-335` | §2.1.7 & §2.1.9 · Test `W1-R3-09` (§4.1) |
| **`C1-058`** | `P2 Medium` | `Co-Resolved (Primary: C1-055)` | `crates/vortex-domain/src/concurrency.rs:470-516` | §2.1.7 & §2.1.9 *(P2 — End-Game unit gate §5.1)* |
| **`C1-060`** | `P2 Medium` | `Co-Resolved (Primary: C1-046)` | `crates/vortex-domain/tests/domain_exhaustive.rs:1-420` | §2.1.6 & §2.1.9 *(P2 — exhaustive `proptest` suite §5.1)* |
| **`C1-067`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-domain/src/url_canonicalizer.rs:24-188` | §2.1.8 & §2.1.9 *(P2 — URL canonicalization suite §5.1)* |
| **`C1-068`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-domain/src/clipboard.rs:40-310` | §2.1.8 & §2.1.9 *(P2 — zero-alloc classifier suite §5.1)* |
| **`C1-076`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-application/src/ports.rs:146-215`<br>`crates/vortex-application/src/router.rs:42-215` | §2.1.8 & §2.1.9 *(P2 — zero-box `poll_next_chunk` gate §5.1)* |
| **`C1-077`** | `P2 Medium` | `Co-Resolved (Primary: C1-076)` | `crates/vortex-application/src/router.rs:28-205` | §2.1.8 & §2.1.9 *(P2 — protocol-scoped router suite §5.1)* |
| **`C1-085`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-application/src/use_cases.rs:1165-1318`<br>`crates/vortex-application/src/ports.rs:320-358` | §2.1.8 & §2.1.9 *(P2 — indexed lookup & pooled matcher §5.1)* |
| **`C1-090`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-application/src/media_use_cases.rs:35-128`<br>`crates/vortex-application/src/media_port.rs:92-210` | §2.1.8 & §2.1.9 · Test `W1-R3-10` (§4.1) |

---

### 1.3 Wave 2 Manifest — Engine Data Plane, Rate Limiting, `BBRv3` Execution & `AlignedSlabPool` (`18` Defects: `1 P0`, `12 P1`, `5 P2`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C2-003`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/rate_limiter.rs:95-198` | §2.2.3 & §2.2.7 · Test `W2-R3-01` (§4.2) |
| **`C2-004`** | `P1 High` | `Co-Resolved (Primary: C2-003)` | `crates/vortex-engine/src/rate_limiter.rs:118-295` | §2.2.3 & §2.2.7 · Test `W2-R3-02` (§4.2) |
| **`C2-005`** | `P1 High` | `Co-Resolved (Primary: C2-003)` | `crates/vortex-engine/src/rate_limiter.rs:300-392`<br>`crates/vortex-engine/src/supervisor.rs:405-495` | §2.2.3 & §2.2.7 · Test `W2-R3-03` (§4.2) |
| **`C2-010`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/host_capability.rs:35-285` | §2.2.4 & §2.2.7 · Test `W2-R3-04` (§4.2) |
| **`C2-011`** | `P2 Medium` | `Co-Resolved (Primary: C2-003)` | `crates/vortex-engine/src/rate_limiter.rs:210-360` | §2.2.3 & §2.2.7 *(P2 — FIFO waiter fairness bench §5.2)* |
| **`C2-016`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/scaling.rs:455-635`<br>`crates/vortex-engine/src/worker/session.rs:315-465` | §2.2.5 & §2.2.7 · Test `W2-R3-05` (§4.2) |
| **`C2-018`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/scheduler.rs:435-610`<br>`crates/vortex-engine/src/supervisor_scheduler.rs:365-510` | §2.2.4 & §2.2.7 · Test `W2-R3-06` (§4.2) |
| **`C2-019`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/scheduler.rs:195-360`<br>`crates/vortex-engine/src/supervisor_scheduler.rs:115-260` | §2.2.4 & §2.2.7 · Test `W2-R3-07` (§4.2) |
| **`C2-021`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/scaling.rs:215-370`<br>`crates/vortex-engine/src/worker/session.rs:255-340` | §2.2.5 & §2.2.7 · Test `W2-R3-08` (§4.2) |
| **`C2-023`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/session.rs:110-250, 350-480` | §2.2.5 & §2.2.7 · Test `W2-R3-09` (§4.2) |
| **`C2-024`** | `P1 High` | `Co-Resolved (Primary: C1-054)` | `crates/vortex-engine/src/worker/scaling.rs:145-310` | §2.2.5 & §2.2.7 · Test `W2-R3-10` (§4.2) |
| **`C2-025`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/scaling.rs:95-210, 375-450` | §2.2.5 & §2.2.7 · Test `W2-R3-11` (§4.2) |
| **`C2-026`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/scaling.rs:25-92`<br>`crates/vortex-engine/src/scheduler.rs:365-430` | §2.2.5 & §2.2.7 *(P2 — `10 Hz` / `64 B` cache-line gate §5.2)* |
| **`C2-033`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/range_loop.rs:215-385` | §2.2.6 & §2.2.7 · Test `W2-R3-12` (§4.2) |
| **`C2-037`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/range_loop.rs:390-615` | §2.2.6 & §2.2.7 · Test `W2-R3-13` (§4.2) |
| **`C2-038`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-engine/src/worker/io_pipeline.rs:25-395` | §2.2.6 & §2.2.7 *(P2 — `32–64 MiB` write-budget gate §5.2)* |
| **`C2-042`** | `P2 Medium` | `Co-Resolved (Primary: C2-033)` | `crates/vortex-engine/tests/steady_rate_and_throughput.rs`<br>`crates/vortex-engine/src/worker/tests.rs` | §2.2.6 & §2.2.7 *(P2 — `CV < 8%` & Keep-Alive gate §5.2)* |
| **`C2-051`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-io/src/slab.rs:1-159`<br>`crates/vortex-io/src/sink.rs:210-375` | §2.2.6 & §2.2.7 *(P2 — `Bytes::from_owner` zero-copy gate §5.2)* |

---

### 1.4 Wave 3 Manifest — High-BDP HTTP/2, RFC Parsers, FTP/FTPS Resumption & `vortex-media` Streaming (`26` Defects: `3 P0`, `21 P1`, `2 P2`)

| Defect ID | Severity | Resolution Role | Target File(s) & Audited Line Ranges | Architectural Section & Test Ref |
| :--- | :---: | :--- | :--- | :--- |
| **`C3-004`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/connector.rs:585-670`<br>`crates/vortex-net/src/client.rs:75-135` | §2.3.3 & §2.3.6 · Test `W3-R3-01` (§4.3) |
| **`C3-005`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/connector.rs:410-584`<br>`crates/vortex-net/src/client.rs:640-830` | §2.3.3 & §2.3.6 · Test `W3-R3-02` (§4.3) |
| **`C3-007`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/client.rs:940-1115` | §2.3.4 & §2.3.6 · Test `W3-R3-03` (§4.3) |
| **`C3-009`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/headers.rs:20-165`<br>`crates/vortex-net/src/client.rs:515-635` | §2.3.4 & §2.3.6 · Test `W3-R3-04` (§4.3) |
| **`C3-010`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/resilience.rs:65-232` | §2.3.4 & §2.3.6 · Test `W3-R3-05` (§4.3) |
| **`C3-011`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/metrics.rs:35-135` | §2.3.4 & §2.3.6 · Test `W3-R3-06` (§4.3) |
| **`C3-012`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/digest.rs:25-285` | §2.3.5 & §2.3.6 · Test `W3-R3-07` (§4.3) |
| **`C3-013`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/headers.rs:168-348` | §2.3.5 & §2.3.6 · Test `W3-R3-08` (§4.3) |
| **`C3-014`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-net/src/client.rs:832-938` | §2.3.5 & §2.3.6 · Test `W3-R3-09` (§4.3) |
| **`C3-015`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-net/src/connector.rs:340-409, 672-790` | §2.3.5 & §2.3.6 *(P2 — RFC 8305 Happy Eyeballs v2 gate §5.3)* |
| **`C3-019`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-proto-ftp/src/client.rs:510-795` | §2.4.3 & §2.4.6 · Test `W3-R3-10` (§4.3) |
| **`C3-020`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-proto-ftp/src/client.rs:145-395, 440-508` | §2.4.4 & §2.4.6 · Test `W3-R3-11` (§4.3) |
| **`C3-023`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-proto-ftp/src/protocol.rs:120-435`<br>`crates/vortex-proto-ftp/src/client.rs:396-439` | §2.4.4 & §2.4.6 · Test `W3-R3-12` (§4.3) |
| **`C3-024`** | `P1 High` | `Co-Resolved (Primary: C3-019)` | `crates/vortex-proto-ftp/tests/ftps_e2e.rs` | §2.4.5 & §2.4.6 · Test `W3-R3-13` (§4.3) |
| **`C3-025`** | `P2 Medium` | `Root-Cause Fix` | `crates/vortex-proto-ftp/src/client.rs:55-144`<br>`crates/vortex-proto-ftp/src/ssrf.rs:245-375` | §2.4.5 & §2.4.6 *(P2 — FTP control pool & RTT gate §5.3)* |
| **`C3-036`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-media/src/port_adapter.rs:125-545`<br>`crates/vortex-application/src/media_use_cases.rs:45-130` | §2.5.3 & §2.5.7 · Test `W3-R3-14` (§4.3) |
| **`C3-038`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/port_mapping.rs:25-298`<br>`crates/vortex-media/src/catalog.rs:395-590` | §2.5.3 & §2.5.7 · Test `W3-R3-15` (§4.3) |
| **`C3-039`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/catalog.rs:270-394`<br>`crates/vortex-media/src/muxer.rs:335-420` | §2.5.3 & §2.5.7 · Test `W3-R3-16` (§4.3) |
| **`C3-040`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/stream_catalog.rs:65-585` | §2.5.3 & §2.5.7 · Test `W3-R3-17` (§4.3) |
| **`C3-044`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/segment_fetcher.rs:280-525`<br>`crates/vortex-media/src/hls_crypto.rs:45-195` | §2.5.4 & §2.5.7 · Test `W3-R3-18` (§4.3) |
| **`C3-045`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/hls.rs:290-580` | §2.5.4 & §2.5.7 · Test `W3-R3-19` (§4.3) |
| **`C3-046`** | `P0 Critical` | `Root-Cause Fix` | `crates/vortex-media/src/dash_segments.rs:35-345`<br>`crates/vortex-media/src/dash.rs:125-390` | §2.5.5 & §2.5.7 · Test `W3-R3-20` (§4.3) |
| **`C3-047`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/dash_segments.rs:85-345`<br>`crates/vortex-media/src/dash_xml.rs:195-330` | §2.5.5 & §2.5.7 · Test `W3-R3-21` (§4.3) |
| **`C3-051`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/muxer.rs:340-520`<br>`tools/ffmpeg-min-build/build-ffmpeg-min.sh:55-155` | §2.5.6 & §2.5.7 · Test `W3-R3-22` (§4.3) |
| **`C3-052`** | `P1 High` | `Root-Cause Fix` | `crates/vortex-media/src/orchestrator.rs:115-415` | §2.5.6 & §2.5.7 · Test `W3-R3-23` (§4.3) |
| **`C3-053`** | `P1 High` | `Co-Resolved (Primary: C3-051)` | `crates/vortex-media/tests/` (FFmpeg / `yt-dlp` contract shims) | §2.5.6 & §2.5.7 · Test `W3-R3-24` (§4.3) |

---

## 2. Subsystem Architecture Specifications

### 2.1 Domain Algorithms, RFC 9110 Validators, Control Theory & Zero-Alloc Data Structures (`Wave 1` — `20` IDs)

#### 2.1.1 Mathematical, RFC & Performance Invariants

1. **Cryptographic Digest Input & Constant-Time Manifest Invariant (`C1-034`, `C1-041`):**
   - `Checksum::parse_user_input(raw)` accepts **strictly single-record** inputs (`raw.trim()` containing any `\r` or `\n` after trimming outer whitespace is rejected immediately so pasting a multi-file `SHA256SUMS` manifest into a single-file verification field never silently binds to line 1). It recognizes raw hex (`64` hex chars for SHA-256, `128` for SHA-512, `32` for MD5, `64` with explicit `blake3:` prefix), standard `<algo>:<hex>` / `<algo>=<hex>`, BSD/OpenSSL tagged lines (`SHA256 (file.iso) = <hex>`, `SHA2-256(file.iso)= <hex>`, `SHA2-512(...)`, `BLAKE2b512` rejected explicitly), and GNU coreutils single-line `<hex>  <filename>` / `<hex> *<filename>`.
   - `parse_checksum_manifest(manifest, target_rel_or_name)` unescapes GNU leading-`\` lines (`\\` $\rightarrow$ `\`, `\n` $\rightarrow$ LF, `\r` $\rightarrow$ CR), matches exact normalized relative paths first (`subdir/ubuntu.iso`) before falling back to unambiguous basename match (rejecting ambiguous multi-directory basename collisions!), folds ASCII hex to lowercase in-place into a stack `[u8; 64]` digest buffer (`0` heap allocations per line), and compares binary digest bytes in branchless constant time:
     $$\Delta = \bigvee_{i=0}^{L-1} (a_i \oplus b_i) = 0$$

2. **RFC 9110 §8.8.2 / §8.8.3 / §13.1.5 Strong Validator Resume Invariant (`C1-035`):**
   - Resuming a partial byte range (`206 Partial Content`) requires **strong** representation identity (`RFC 9110 §13.1.2` & `§13.1.5`):
     - Weak entity tags (`W/"..."`) MUST NEVER satisfy range-resume validation (`strong_eq(W/"x", W/"x") == false`) and MUST NEVER be emitted in `If-Range`.
     - **Validator-Disappearance Rejection:** If the baseline probe stored at least one strong validator (`etag_strong.is_some()` or `last_modified_epoch_s.is_some()`) and a subsequent `206` or refreshed `200` response omits **all** previously recorded strong validators (or downgrades strong `ETag` to weak `W/`), validation MUST fail closed with `ErrorCode::ResResourceChanged` (`VTX-RES-003`) rather than silently splicing unverified bytes.
     - **`Last-Modified` Strong-Equivalence Margin (`RFC 9110 §8.8.2.2`):** When no strong `ETag` exists, `Last-Modified` ($T_{\text{lm}}$) is treated as strong **iff** the response `Date` ($T_{\text{date}}$, falling back to `clock.now_unix_ms() / 1000` only when `Date` is absent) satisfies $T_{\text{date}} - T_{\text{lm}} \ge 60\text{ s}$, preventing sub-second mutation aliasing on 1-second HTTP-date granularity. `select_if_range()` emits a strong `ETag` unconditionally when present, or `Last-Modified` **only** when `etag` is absent AND the `60s` strong-age margin holds.

3. **Contiguous Cursor & Terminal-State FSM Invariants (`C1-045`, `C1-046`):**
   - For every active worker lease $w$ owning `[start, active_lease_end)` with cursor $c_w$:
     $$\text{start} \le c_w \le \text{active\_lease\_end} \le \text{total\_size}$$
     `SegmentMap::commit_chunk(worker_id, chunk)` enforces `chunk.start() <= seg.cursor` (rejecting any forward gap `chunk.start() > seg.cursor` with `ErrorCode::BugInternalIsolated` so out-of-order completions can never advance `seg.cursor` across an unwritten hole) and advances `seg.cursor = seg.cursor.max(chunk.end())` clamped to `seg.active_lease_end`.
   - `SegmentMap::abort_and_reclaim_worker(worker_id)` subtracts `self.completed` from `[seg.assigned_range.start(), seg.active_lease_end)` so every unwritten byte in the lease returns cleanly to `unassigned_gaps` with zero lost tail ranges and zero double-counted completed intervals.
   - `DownloadState::Completed` is strictly absorbing for mutating transport/error commands (`Pause`, `Cancel`, `Fail`, `ScheduleRetry`, `RequireAttention`, `CommitProgress` are rejected; only idempotent post-completion metadata queries/checksum re-verification commands are legal), while `DownloadState::NeedsAttention` permits explicit user recovery (`Resume` $\rightarrow$ `Probing`, `Pause` $\rightarrow$ `Paused`, `Cancel` $\rightarrow$ `Cancelled`), and `CompleteProbe` synchronizes `download.supports_range = cmd.supports_range` alongside `segments.set_total_size(...)`.

4. **Proportional Dynamic Split, Time-Windowed Speed & `O(M + \log K)` `RangeSet` Invariants (`C1-049`, `C1-050`, `C1-051`):**
   - **Stalled-Worker Split Dominance (`C1-049`):** Let $B_{\text{rem}} = \text{lease\_end} - c_{\text{slow}}$ be the remaining bytes on the candidate victim worker moving at speed $v_{\text{slow}} \ge 0$, and let $v_{\text{new}} > 0$ be the estimated speed of a newly spawned connection (median active peer speed, or session speed / active workers). When $v_{\text{slow}} == 0$ (stalled socket with $B_{\text{rem}} \ge 2 \cdot L_{\min}$), $t_{\text{before}} = +\infty$ while $t_{\text{after}} < +\infty$, so $\Delta t_{\text{saved}} = +\infty > \tau_{\text{handshake}}$ (**always worth splitting**!). For $v_{\text{slow}} > 0$, the optimal simultaneous-completion split offset $x \in (c_{\text{slow}}, \text{lease\_end})$ equates remaining finish times $\frac{x - c_{\text{slow}}}{v_{\text{slow}}} = \frac{\text{lease\_end} - x}{v_{\text{new}}}$:
     $$x_{\text{raw}} = c_{\text{slow}} + \left\lfloor B_{\text{rem}} \cdot \frac{v_{\text{slow}}}{v_{\text{slow}} + v_{\text{new}}} \right\rfloor, \qquad x = \text{clamp}\!\left(\text{align\_up}_{64\text{KiB}}(x_{\text{raw}}),\; \text{align\_up}_{64\text{KiB}}(c_{\text{slow}} + L_{\min}),\; \text{lease\_end} - L_{\min}\right)$$
     where `align_up_64kib(v)` uses overflow-safe `v.checked_add(0xFFFF).map_or(u64::MAX & !0xFFFF, |n| n & !0xFFFF)`, and initial multi-worker probing staggers up to 32 workers via Weyl's golden-ratio low-discrepancy phase $\phi_k = ((k \cdot \varphi^{-1}) \bmod 1.0) \cdot 120\text{ ms}$ ($\varphi^{-1} \approx 0.61803398875$, integer fixed-point `k.wrapping_mul(0x9E37_79B9) >> 24`) to prevent distinct workers from synchronizing TCP `SYN` bursts.
   - **Time-Windowed `SlidingWindowSpeed` & Exact `exp_m1` `DualHorizonEwma` (`C1-050`):** `SlidingWindowSpeed` maintains a monotonic-nanosecond ring over a strict $W = 2.5\text{ s}$ (`2_500_000_000 ns`) horizon using cumulative byte totals, evicting samples older than $t_{\text{now}} - W$ in `O(1)` amortized time regardless of whether chunks arrive at `10 Hz` or `50,000 Hz`. `DualHorizonEwma` updates short ($\tau_s = 1.0\text{ s}$) and long ($\tau_\ell = 8.0\text{ s}$) horizons via exact IEEE-754 `(-dt_s / tau).exp_m1()`:
     $$\alpha(\Delta t, \tau) = -\operatorname{expm1}\!\left(-\frac{\Delta t}{\tau}\right), \qquad \hat{v}_{t} = \hat{v}_{t-1} + \alpha(\Delta t, \tau)\cdot(v_{\text{inst}} - \hat{v}_{t-1})$$
     avoiding catastrophic cancellation for sub-millisecond $\Delta t$, and clamping `eta_seconds` cleanly to `Option<u64>` (`None` when $\hat{v}_\ell < 1\text{ B/s}$ or quotient $\ge \texttt{u64::MAX as f64}$).
   - **`O(M + \log K)` `RangeSet::insert` (`C1-051`):** Given $K$ sorted disjoint intervals in `BTreeMap<u64, u64>` (`start -> end`) and an inserted `[s, e)` overlapping $M$ existing intervals, `insert` finds at most one predecessor (`range(..=s).next_back()` with `pred_end >= s`) and collects all keys in `s..=e` in a single range pass (`O(M + \log K)`), removing only those $M$ keys and inserting one coalesced `[merged_start, merged_end)` while updating `covered_bytes` in exact `O(1)` per removed interval.

5. **Kathleen Nichols `60s` `WindowedMinFilter` & Continuous `BBRv3` / Delay-Gradient Control Law (`C1-054`, `C1-055`, `C1-058`):**
   - **True `60s` 3-Point Quarter-Window Min Filter:** Following Kathleen Nichols / Linux `win_minmax.c`, `WindowedMinFilter` stores three `(rtt_us: u64, mono_ns: u64)` estimates $(s_0, s_1, s_2)$ representing the running minimum, 2nd-choice minimum, and 3rd-choice minimum over window $W = 60\text{ s}$ (`60_000_000_000 ns`):
     - If $r \le s_0.v$ (or uninitialized): $s_0 = s_1 = s_2 = (r, t)$.
     - Else if $r \le s_1.v$: $s_1 = s_2 = (r, t)$.
     - Else if $r \le s_2.v$: $s_2 = (r, t)$.
     - **Sub-window separation & expiry:** Let $\Delta_{0} = t - s_0.t$, $\Delta_{10} = t - s_1.t$, $\Delta_{21} = t - s_2.t$. If $\Delta_0 > W$, promote $(s_0, s_1, s_2) \leftarrow (s_1, s_2, (r, t))$ (and if new $t - s_0.t > W$, promote once more). Otherwise, if $s_1.t == s_0.t \land \Delta_0 > W/4$, set $s_1 = s_2 = (r, t)$; else if $s_2.t == s_1.t \land \Delta_{10} > W/2$, set $s_2 = (r, t)$. Thus $s_0$ **never** expires prematurely at $W/4 = 15\text{ s}$!
   - **Continuous Delay-Gradient Scaling & Post-Cruise Probing:** Let $R_{\min} = s_0.v$ and $\hat{R}$ be the outlier-capped EWMA RTT ($\min(r, 4 \cdot \max(\hat{R}, R_{\min}))$ to prevent single OS scheduler hiccups from triggering false congestion). Define normalized queueing inflation:
     $$g = \frac{\hat{R} - R_{\min}}{\max(R_{\min}, 5\_000\;\mu\text{s})}$$
     Instead of a discontinuous `5ms` step cliff, congestion pressure ramps continuously over $g \in [g_{\text{low}}, g_{\text{high}}] = [0.15, 0.45]$ via smooth linear interpolation $\psi(g) = \operatorname{clamp}\!\left(\frac{g - g_{\text{low}}}{g_{\text{high}} - g_{\text{low}}}, 0, 1\right)$. `SteadyCruise` enters a periodic `ProbeBw` cycle every `12` ticks (`6.0s`) when $\psi(g) < 0.25$ and active workers are below `hard_cap`, verifying `actual_active_workers >= target_workers` before committing or rolling back a probe, resetting `cruise_baseline_bps` after any `AIMD` multiplicative decrease (`429` / `503`), and honoring `429 NetRateLimited` backoff **even when** a user bandwidth throttle is active!
   - **End-Game Hedge Trigger (`C1-058`):** `worth_hedging` activates only inside the tail window $B_{\text{rem\_total}} \le \min(0.02 \cdot S_{\text{total}},\; 16\text{ MiB})$, immediately treats $v_{\text{victim}} == 0$ (stalled $> 2 \cdot \max(\hat{R}, 500\text{ ms})$) as infinitely slow, and requires $\frac{B_{\text{rem\_victim}}}{\max(v_{\text{victim}}, 1)} > T_{\text{conn\_est}} + \frac{B_{\text{rem\_victim}}}{v_{\text{peer\_median}}} + 1.0\text{ s}$.

6. **Amortized `O(1)` Tombstone-Compacting `QueuePriorityHeap` & DST-Exact `QueueSchedule` (`C1-056`, `C1-057`):**
   - `QueuePriorityHeap` assigns monotonic `seq: u64` (rejecting/rebaselining before `u64::MAX`), treats duplicate `push_with_seq` for an existing `(id, priority)` as idempotent (or updates priority via lazy tombstone), triggers an `O(N)` `BinaryHeap::from(Vec)` rebuild whenever `heap.len() > 2 * live_entries.len().max(16)`, and returns items from `drain_all()` in strict `(priority DESC, seq ASC)` pop order.
   - `QueueSchedule` validates `start_minute_of_day < 1440`, `1 <= end_minute_of_day <= 1440`, `start_minute_of_day != end_minute_of_day`, and `(days_mask & 0b0111_1111) != 0` on construction and `#[serde(try_from)]` deserialization (emitting a single non-split Specta DTO), and evaluates wall-clock windows against a pure `LocalCivilTime` (`year, month, day, weekday_mon0, minute_of_day, is_dst_ambiguous`) supplied by `Clock` / `TimezoneResolver` (supporting local OS DST rules and POSIX/IANA transition rules across midnight wrap-around and `24:00` = `1440`).

---

#### 2.1.2 Architectural Trade-Off Matrices (`Wave 1`)

| Sub-Problem | Option A (Legacy / Naive) | Option B (Intermediate) | Option C (Chosen Architecture) | Why Option C Wins |
| :--- | :--- | :--- | :--- | :--- |
| **`RangeSet::insert` Interval Coalescing (`C1-051`)** | `Vec<(u64, u64)>` linear scan + `Vec::drain` shift: `O(K)` per chunk commit (`O(K^2)` on fragmented maps). | `BTreeMap` scanning all keys `..=end` from `0`: `O(K)` scan despite logarithmic tree! | **`BTreeMap<u64, u64>` predecessor check `range(..=s).next_back()` + bounded `range(s..=e)` pass:** `O(M + \log K)` where $M$ is merged overlaps ($M \le 1$ on sequential chunks). | Amortized `O(\log K)` per chunk (`< 45 ns` for $K = 4,096$ segments), zero `Vec` memmove, streaming `O(1)`-RAM `unassigned_gaps` iterator. |
| **Min-RTT Tracking for `BBRv3` (`C1-054`, `C3-011`)** | Full timestamped `VecDeque` monotonic queue over `60s`: unbounded samples under `50k chunks/s` unless downsampled. | Broken 3-slot rotation resetting `s[0]` every `15s` (`W/4`): forgets true propagation $R_{\min}$ on sustained queue buildup (latecomer collapse). | **Canonical Kathleen Nichols 3-Slot Quarter-Window `WindowedMinFilter` (`[RttSample; 3]`, `48 B` stack struct):** promotes $s_0 \leftarrow s_1$ **only** when $t - s_0.t > 60\text{ s}$. | Exact `60s` horizon in `48` stack bytes, `O(1)` (`< 5 ns`) per update, zero heap allocations, shared identically by `vortex-domain`, `vortex-engine`, `vortex-net`, and `vortex-proto-ftp`. |
| **Per-Chunk `ByteStream` Polymorphism (`C1-076`)** | `#[async_trait]` `async fn next_chunk(&mut self)` across `WatchdogByteStream` $\rightarrow$ `HyperBodyStream`: `2 × Box::pin` heap allocs per `16 KiB` frame (`~131,000` allocs/GiB!). | Concrete enum inside `vortex-net` only, keeping `#[async_trait]` on `vortex-application::ByteStream`: still `1 × Box::pin` per chunk (`~65,500` allocs/GiB). | **Poll-based `fn poll_next_chunk(Pin<&mut Self>, &mut Context<'_>) -> Poll<AppResult<Option<Bytes>>>` on `ByteStream` + inline monotonic watchdog:** `next_chunk(&mut self)` is a stack `std::future::poll_fn` helper. | **`0` heap allocations per chunk** across the entire trait boundary while remaining `100%` object-safe (`Box<dyn ByteStream>`) under `#![forbid(unsafe_code)]`! |
| **DST Schedule Evaluation in Pure `vortex-domain` (`C1-057`)** | Hardcoded UTC `(unix_ms / 60_000) % 1440`: fires night queues `2–11` hours off local time and misses `end == 1440`. | Pull external `chrono-tz` (`> 1.5 MiB` tzdb crate) into `vortex-domain`: violates zero-new-crate rule. | **Pure `CivilScheduleTime` + RFC 8536 POSIX-TZ / DST rule evaluator in `vortex-domain`, fed by `PlatformLocalTime` (`GetTimeZoneInformation` / `localtime_r`) or explicit UTC/POSIX rule:** zero new crates, zero domain I/O. | `100%` deterministic in `vortex-domain` unit tests across Spring-Forward gap / Fall-Back fold and exact local OS DST parity in runtime `MultiQueueScheduler`. |

---

#### 2.1.3 Cryptographic Checksums & GNU/BSD Manifest Parsing (`C1-034`, `C1-041`)

```rust
// crates/vortex-domain/src/value_objects/checksum.rs (extracted <= 320 Prod LOC)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumAlgorithm {
    Sha256,
    Sha512,
    Blake3,
    Md5, // Legacy compatibility verification only; flagged weak in UI
}

impl Checksum {
    /// Parses a single-file user checksum string. Rejects any multi-line input (`\r` or `\n`
    /// inside trimmed text) with `ErrorCode::SecPolicyViolation` so multi-file manifests
    /// cannot silently bind line 1's hash (`C1-034`).
    pub fn parse_user_input(raw: &str, trace_id: TraceId) -> Result<Self, VortexError>;

    /// Branchless constant-time byte digest equality (`C1-041`).
    #[must_use]
    pub fn ct_eq(&self, computed: &Self) -> bool {
        if self.algorithm != computed.algorithm || self.digest_bytes.len() != computed.digest_bytes.len() {
            return false;
        }
        let mut diff = 0_u8;
        for (&a, &b) in self.digest_bytes.iter().zip(computed.digest_bytes.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

/// Parses GNU coreutils (`<hex>  file`, `<hex> *file`, leading `\` escaped `\\`/`\n`) and
/// BSD/OpenSSL (`SHA256 (file) = <hex>`, `SHA2-256(file)= <hex>`, `SHA512`, `SHA2-512`, `BLAKE3`)
/// manifests. Matches exact normalized relative path first, then unambiguous basename (`C1-041`).
pub fn parse_checksum_manifest(
    manifest_text: &str,
    target_path_or_name: &str,
    trace_id: TraceId,
) -> Result<Checksum, VortexError>;
```

#### 2.1.4 RFC 9110 Strong Resume Validators (`C1-035`)

```rust
// crates/vortex-domain/src/value_objects/validators.rs (extracted <= 260 Prod LOC)
pub const RFC9110_STRONG_LM_MIN_AGE_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeValidators {
    etag: Option<EtagValidator>, // Strong("\"opaque\"") | Weak("W/\"opaque\"")
    last_modified_raw: Option<String>,
    last_modified_unix_s: Option<i64>,
    recorded_response_date_unix_s: Option<i64>,
}

impl ResumeValidators {
    /// RFC 9110 §13.1.5: Emits `If-Range` ONLY for a Strong ETag, or for a strong-aged
    /// `Last-Modified` (`response_date - last_modified >= 60s`) when NO ETag was present.
    #[must_use]
    pub fn select_if_range(&self, now_unix_s: i64) -> Option<&str>;

    /// Validates a `206 Partial Content` or refreshed probe against stored baseline (`C1-035`):
    /// 1. If stored has Strong ETag `E0`: incoming MUST carry Strong ETag `E1` with `E0 == E1`
    ///    (weak `W/` or missing ETag -> `Err(ErrorCode::ResResourceChanged)`).
    /// 2. Else if stored has strong-aged `Last-Modified` `L0`: incoming MUST carry `L1 == L0`
    ///    (missing `Last-Modified` -> `Err(ErrorCode::ResResourceChanged)`).
    /// 3. Else (baseline had only weak ETag or `< 60s` Last-Modified or neither): range resume
    ///    is forbidden (`Err(ErrorCode::ResResourceChanged)`) forcing clean restart from byte 0.
    pub fn verify_resume_continuity(
        &self,
        incoming: &Self,
        now_unix_s: i64,
        trace_id: TraceId,
    ) -> Result<(), VortexError>;
}
```

#### 2.1.5 `SegmentMap` Contiguous Cursor Invariants & `Download` FSM (`C1-045`, `C1-046`)

- **`SegmentMap` State Machine (`C1-045`):**
  - `ActiveSegment { worker_id: WorkerId, assigned_range: ByteRange, cursor: u64, active_lease_end: u64 }` keeps `active_lease_end == assigned_range.end()` tightly synchronized across `assign_segment`, `split_slowest_segment` (updating `victim.assigned_range = ByteRange::new(victim.assigned_range.start(), split_offset, trace_id)?` and `victim.active_lease_end = split_offset` atomically), and `commit_chunk`.
  - `commit_chunk(worker_id, chunk, trace_id)` rejects `chunk.start() > seg.cursor || chunk.end() > seg.active_lease_end` with `ErrorCode::BugInternalIsolated`, merges `chunk` into `self.completed`, advances `seg.cursor = seg.cursor.max(chunk.end())`, and auto-retires the active entry when `seg.cursor == seg.active_lease_end`.
  - `abort_and_reclaim_worker(worker_id)` removes `seg` from `self.active` and returns `self.completed.uncovered_subranges(seg.assigned_range)` so any non-contiguous or partially completed subrange is preserved in `completed` while every unwritten gap becomes immediately assignable.
- **`Download::apply` FSM (`C1-046`):**
  - `DownloadState::Completed` rejects all state-regressing commands with `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`).
  - `DownloadState::NeedsAttention` transitions on `DownloadCommand::BeginProbe` / `Resume` $\rightarrow$ `Probing`, `Pause` $\rightarrow$ `Paused`, and `Cancel` $\rightarrow$ `Cancelled`.
  - `DownloadCommand::CompleteProbe` updates `self.supports_range = supports_range`, rejects `new_total_size < self.segments.completed_bytes()` with `ErrorCode::ResResourceChanged`, and resets `self.segments` cleanly when `!supports_range`.

#### 2.1.6 Dynamic Segmentation, Time-Windowed Speed & `O(M + \log K)` `RangeSet` (`C1-049`, `C1-050`, `C1-051`, `C1-060`)

```rust
// crates/vortex-domain/src/segmentation.rs
#[inline]
#[must_use]
pub const fn align_up_64kib(offset: u64) -> u64 {
    match offset.checked_add(65_535) {
        Some(v) => v & !65_535,
        None => u64::MAX & !65_535, // Overflow-safe max 64 KiB boundary (`C1-049`)
    }
}

#[inline]
#[must_use]
pub const fn initial_worker_stagger_ms(worker_ordinal: u16) -> u64 {
    // 32-worker Weyl golden-ratio low-discrepancy phase in [0, 119] ms (`C1-049`)
    if worker_ordinal == 0 {
        return 0;
    }
    let hash = (worker_ordinal as u64).wrapping_mul(0x9E37_79B9) & 0xFFFF_FFFF;
    (hash * 120) >> 32
}

pub struct SlidingWindowSpeed {
    window_ns: u64, // 2_500_000_000 (2.5s) (`C1-050`)
    samples: VecDeque<(u64 /* mono_ns */, u64 /* cumulative_bytes */)>,
    cumulative_bytes: u64,
}

// crates/vortex-domain/src/range_set.rs (`C1-051`)
pub struct RangeSet {
    intervals: BTreeMap<u64, u64>, // start -> end (strictly disjoint & non-adjacent: next.start > prev.end)
    covered_bytes: u64,
}

impl RangeSet {
    /// O(M + log K) coalescing insert (`C1-051`).
    pub fn insert(&mut self, range: ByteRange);

    /// Streaming zero-Vec iterator yielding unassigned [gap_start, gap_end) intervals (`C1-051`).
    pub fn unassigned_gaps(&self, total_size: u64) -> UnassignedGapsIter<'_>;

    /// Exact 512-bin occupancy bitmap handling `total_size == None`, `0`, and `1..512` bytes
    /// via proportional integer overlap `max(min(seg_end, bin_end) - max(seg_start, bin_start), 0)` (`C1-051`).
    #[must_use]
    pub fn render_512_bins(&self, total_size: Option<u64>) -> [u8; 512];
}
```

#### 2.1.7 Kathleen Nichols `WindowedMinFilter`, `BBRv3` Controller, `QueuePriorityHeap` & DST `QueueSchedule` (`C1-054`, `C1-055`, `C1-056`, `C1-057`, `C1-058`)

```rust
// crates/vortex-domain/src/concurrency/min_filter.rs (shared across domain, engine, net, ftp!)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MinSample {
    val: u64,
    mono_ns: u64,
}

#[derive(Debug, Clone)]
pub struct WindowedMinFilter {
    window_ns: u64, // Default: 60_000_000_000 (60s) (`C1-054`, `C3-011`)
    s: [Option<MinSample>; 3],
}

impl WindowedMinFilter {
    #[must_use]
    pub const fn new(window_ns: u64) -> Self {
        Self { window_ns, s: [None, None, None] }
    }

    /// Canonical Kathleen Nichols 3-point quarter-window min filter (`O(1)`, 0 allocs).
    pub fn observe(&mut self, val: u64, mono_ns: u64) -> u64;

    #[must_use]
    pub fn current_min(&self) -> Option<u64> {
        self.s[0].map(|x| x.val)
    }
}
```

- **`AdaptiveConcurrencyController` State Machine (`C1-054`, `C1-055`, `C1-058`):**
  ```mermaid
  stateDiagram-v2
      [*] --> SlowStart
      SlowStart --> SteadyCruise: Gain < 1.12x or delay_psi >= 0.35
      SteadyCruise --> ProbeBw: Every 12 ticks (6s) if delay_psi < 0.25 & active == target < hard_cap
      ProbeBw --> SteadyCruise: Gain >= 1.06x & delay_psi < 0.40 (commit target + 1, update cruise_baseline)
      ProbeBw --> SteadyCruise: Gain < 1.06x or delay_psi >= 0.40 (revert target - 1 ONLY if active >= probe_target)
      SlowStart --> AimdBackoff: HTTP 429 / 503 (even when rate-limited!) or loss > 5%
      SteadyCruise --> AimdBackoff: HTTP 429 / 503 or delay_psi >= 0.85 for 2 consecutive ticks
      ProbeBw --> AimdBackoff: HTTP 429 / 503
      AimdBackoff --> SteadyCruise: Cooldown elapsed (reset cruise_baseline_bps = current_goodput_bps)
  ```
- **`QueuePriorityHeap` (`C1-056`) & `QueueSchedule` (`C1-057`):**
  - `QueuePriorityHeap::remove(&mut self, id: DownloadId) -> bool` removes `id` from `live: HashMap<DownloadId, (DownloadPriority, u64)>` and calls `self.compact_if_needed()` whenever `self.heap.len() > self.live.len().saturating_mul(2).max(32)`, rebuilding `BinaryHeap::from(Vec)` in `O(N)` so repeated pause/resume/reprioritize churn never leaks unbounded tombstones.
  - `CivilScheduleTime { weekday_mon0: u8 /* 0=Mon..6=Sun */, minute_of_day: u16 /* 0..1439 */ }` is resolved via `Clock::local_civil_time(&self) -> CivilScheduleTime` (implemented on `SystemClock` via OS local-time conversion and configurable on `FakeClock` with explicit UTC offset or DST transition rules). `QueueSchedule::is_active_at(civil)` handles both intra-day (`start < end`, including `end == 1440`) and overnight (`start > end`, testing `(today_in_mask && min >= start) || (yesterday_in_mask && min < end)`) accurately across DST transitions.

#### 2.1.8 URL Canonicalizer, Clipboard Classifier, Zero-Box `ByteStream`, Indexed Lookups & Media Routing (`C1-067`, `C1-068`, `C1-076`, `C1-077`, `C1-085`, `C1-090`)

1. **`UrlCanonicalizer` (`C1-067`):** Strips trailing FQDN dots (`github.com.` $\rightarrow$ `github.com`), preserves non-default ports and query parameters (`?token=...` on private repo raw assets!) during GitHub `/blob/` $\rightarrow$ `raw.githubusercontent.com` rewrites, and rewrites Dropbox `?dl=0` $\rightarrow$ `?dl=1` **only** when path segment depth satisfies `/s/<id>/<file>` or `/scl/fi/<id>/<file>` (never top-level folder/marketing pages).
2. **`ClipboardUrlClassifier` (`C1-068`):** Parses the candidate string **once** through Blueprint 01's `CanonicalUrl::parse_download`, evaluates `excluded_hosts` against parsed `Host` (`IpAddr` literals + case-insensitive suffix domain match without substring false positives), percent-decodes the final path segment on a `256 B` stack buffer to match compound extensions (`.tar.gz`, `.tar.zst`, `.7z.001`) and `%`-encoded extensions (`file%2Eiso`), and recognizes YouTube `/watch`, `/shorts/`, `/embed/`, and `/live/` media paths.
3. **Zero-Box `ByteStream` & Protocol-Scoped `ProtocolRouterByteSource` (`C1-076`, `C1-077`):**
   ```rust
   // crates/vortex-application/src/ports.rs
   pub trait ByteStream: Send {
       fn poll_next_chunk(
           self: Pin<&mut Self>,
           cx: &mut Context<'_>,
       ) -> Poll<AppResult<Option<Bytes>>>;
   }

   pub async fn next_stream_chunk<S: ByteStream + ?Sized>(stream: &mut S) -> AppResult<Option<Bytes>> {
       // SAFETY-FREE pin projection via Pin::new on &mut Box<dyn ByteStream> (Box<T>: Unpin!)
       // Zero Box::pin heap allocation per chunk!
       let mut pinned = Pin::new(&mut *stream); // when S: Unpin (true for Box<dyn ByteStream> and concrete streams)
       std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await
   }
   ```
   `ProtocolRouterByteSource` validates every URL via `CanonicalUrl::parse_download`, redacts unsupported-scheme error parameters, and delegates `quarantine_slow_peer(scheme, ip, ttl)` only to the transport matching `scheme` (`http`/`https` $\rightarrow$ `http_source`, `ftp`/`ftps` $\rightarrow$ `ftp_source`).
4. **Indexed `DownloadRepository` Queries & Pooled `nucleo_matcher::Matcher` (`C1-085`):** Adds `find_active_or_completed_by_normalized_url(&self, canonical_url: &str)` and `list_filtered_page(&self, filter: &DownloadListFilter)` to `DownloadRepository` (backed by SQLite `idx_downloads_norm_url` and `WHERE state = ? / category = ?`), pools reusable `nucleo_matcher::Matcher` instances inside `Mutex<Vec<nucleo_matcher::Matcher>>` (capped at `4`), and keys live progress snapshots by `HashMap<DownloadId, ProgressSnapshotDto>` (`O(1)` lookup instead of `O(N)` linear scan).
5. **`"audio"` Category Routing & First-Class Media Repository Tracking (`C1-090`):** Maps `"audio"` / `MediaFormatChoice::AudioOnly*` / `Mp3Best` to `CategoryId::AUDIO` (`Music/` subfolder, NOT `Video/`), validates caller `save_dir` against UNC/relative-traversal policy (`ErrorCode::SecPolicyViolation`), and persists a first-class `Download` aggregate in `DownloadRepository` before dispatching to `MediaEnginePort`.

---

#### 2.1.9 Exact File-by-File Surgical Implementation Plan (`Wave 1`)

| Target File | Current LOC | Projected Prod LOC | Owned Defects Resolved | Surgical Edit Plan (`<= 650` Prod LOC / `<= 80` Fn LOC) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/vortex-domain/src/value_objects/checksum.rs` *(extracted from `value_objects.rs`)* | `1,204` *(parent)* | `~275` | **`C1-034`**, **`C1-041`** | Extract `Checksum` & `parse_checksum_manifest`; reject `\r`/`\n` in `parse_user_input`; add BSD/OpenSSL `SHA2-256`/`SHA2-512` & GNU filename-prefix stripping, `\\`/`\n` unescaping, relative-path precedence, stack ASCII hex folding, and `ct_eq`. |
| `crates/vortex-domain/src/value_objects/validators.rs` *(extracted from `value_objects.rs`)* | `1,204` *(parent)* | `~240` | **`C1-035`** | Implement `ResumeValidators::select_if_range` (strong-ETag-only or `>= 60s`-aged `Last-Modified` when ETag absent) and `verify_resume_continuity` (rejecting weak `W/` ETags and validator disappearance with `ErrorCode::ResResourceChanged`). |
| `crates/vortex-domain/src/download/segment_map.rs` & `fsm.rs` *(extracted sub-modules)* | `1,531` *(parent)* | `~340` / `~390` | **`C1-045`**, **`C1-046`** | Enforce `chunk.start() <= seg.cursor` and synchronized `active_lease_end` in `SegmentMap`; rewrite `abort_and_reclaim_worker` via `completed.uncovered_subranges`; harden `Download::apply` (`Completed` immutability, `NeedsAttention` recovery, `supports_range` sync). |
| `crates/vortex-domain/src/segmentation.rs` & `speed_estimator.rs` *(split)* | `913` | `~360` / `~260` | **`C1-049`**, **`C1-050`** | Fix `worth_splitting` for `v_slow == 0`, add speed-proportional split offset, saturating `align_up_64kib`, and 32-worker golden-ratio `initial_worker_stagger_ms`; replace sample-count `SlidingWindowSpeed` with `2.5s` monotonic ring and `exp_m1` `DualHorizonEwma` + `u64::MAX` ETA clamp. |
| `crates/vortex-domain/src/range_set.rs` | `497` | `~330` | **`C1-051`** | Rewrite `RangeSet::insert` to `O(M + \log K)` `BTreeMap` range coalescing; add zero-alloc `UnassignedGapsIter`; fix `render_512_bins` for `None`, `0 B`, and `< 512 B` downloads. |
| `crates/vortex-domain/src/concurrency/min_filter.rs` & `controller.rs` *(split from `concurrency.rs`)* | `946` | `~145` / `~420` | **`C1-054`**, **`C1-055`**, **`C1-058`** | Implement canonical Kathleen Nichols `60s` `WindowedMinFilter`; replace `5ms` delay cliff with continuous $\psi(g)$ ramp and outlier-capped `RttEwma`; add post-`SteadyCruise` `ProbeBw` cycle, active-worker verification, `AIMD` baseline reset, throttled `429` handling, and `min(0.02 * S, 16 MiB)` `worth_hedging`. |
| `crates/vortex-domain/src/queue/priority_heap.rs` & `schedule.rs` *(split from `queue.rs`)* | `724` | `~230` / `~290` | **`C1-056`**, **`C1-057`** | Add `2×`-threshold `O(N)` tombstone compaction, idempotent `push_with_seq`, `u64::MAX` guard, and ordered `drain_all` to `QueuePriorityHeap`; add `CivilScheduleTime` DST evaluation (`end == 1440`, `days_mask != 0`) and validated non-split `QueueSchedule` deserialization. |
| `crates/vortex-domain/src/url_canonicalizer.rs` & `clipboard.rs` | `218` / `582` | `~210` / `~340` | **`C1-067`**, **`C1-068`** | Preserve GitHub query tokens/ports, enforce Dropbox file-path depth, and strip trailing dots in `UrlCanonicalizer`; refactor `ClipboardUrlClassifier` to single-parse `CanonicalUrl` with stack `%`-decoded compound extensions, YouTube `/embed`/`/live`, and parsed IP/domain host exclusions. |
| `crates/vortex-domain/tests/domain_exhaustive.rs` | `420` | *(test)* | **`C1-060`** | Add multi-tick `BBRv3` convergence/probe/AIMD tests, `QueuePriorityHeap` `10,000`-tombstone compaction test, `RangeSet` `0 B`/`< 512 B`/`u64::MAX` `proptest`s, and exhaustive `11 × 16` `Download` FSM transition matrix assertions. |
| `crates/vortex-application/src/ports.rs` & `router.rs` | `1,031` / `247` | `~440` *(split)* / `~215` | **`C1-076`**, **`C1-077`** | Convert `ByteStream` to zero-box `poll_next_chunk` (`Unpin` + `poll_fn` helper), remove `#[async_trait]` boxing on `ProtocolRouterByteSource`, validate via `CanonicalUrl::parse_download`, redact scheme error params, and scope `quarantine_slow_peer` by protocol scheme. |
| `crates/vortex-application/src/use_cases.rs`, `media_use_cases.rs` & `media_port.rs` | `1,839` / `131` / `246` | `~420` *(query svc)* / `~210` / `~265` | **`C1-085`**, **`C1-090`** | Wire indexed `find_active_or_completed_by_normalized_url` & `list_filtered_page`, pool `nucleo_matcher::Matcher`, and index live telemetry by `HashMap<DownloadId, _>`; map `"audio"` formats to `CategoryId::AUDIO`, validate `save_dir`, and persist `Download` record prior to media dispatch. |

---
### 2.2 Engine Data Plane, Global `32–64 MiB` `AlignedSlabPool`, `100%` HTTP/1.1 Keep-Alive & `BBRv3` Execution (`Wave 2` — `18` IDs)

#### 2.2.1 Mathematical, Queueing & Memory-Ceiling Invariants

1. **Monotonic-Clamped Multi-Tier Token Bucket & Fair FIFO Wakeup Invariant (`C2-003`, `C2-004`, `C2-005`, `C2-011`):**
   - **No Phantom Token Minting (`C2-003`):** `clock.monotonic_ns()` MUST be sampled **inside** the bucket mutex critical section, and elapsed time computed against a monotonically clamped cursor:
     $$t_{\text{now}} = \max(\text{clock.monotonic\_ns}(),\; t_{\text{last}}), \qquad \Delta B = \min\!\left(B_{\text{burst}},\; B_{\text{avail}} + \frac{(t_{\text{now}} - t_{\text{last}}) \cdot R_{\text{bps}}}{10^9}\right)$$
     Sampling $t_{\text{now}}$ *before* acquiring the lock allowed a thread preempted during mutex contention to arrive after a newer thread had already updated $t_{\text{last}}$, either computing negative $\Delta t$ or double-refilling phantom tokens.
   - **Burst-Clamped Atomic 3-Tier Reservation (`C2-004`):** Any single `acquire(requested)` clamps `effective = requested.min(min_tier_burst_bytes)` (`>= 16 KiB` floor so `requested > burst` never deadlocks forever). Across the 3-tier hierarchy $\mathcal{T} = (\text{Global}, \text{Queue}(q), \text{Download}(d))$, locks are acquired in strict topological order `Global -> Queue -> Download`; tokens are deducted **only** if all active tiers satisfy $B_i \ge \text{effective}$ simultaneously. Otherwise, zero tiers are mutated and the caller computes $\Delta t_{\text{wait}} = \max_{i \in \mathcal{T}} \left\lceil \frac{(\text{effective} - B_i) \cdot 10^9}{R_i} \right\rceil$.
   - **Fair `O(1)` FIFO Waiter Queue (`C2-011`) & Lifecycle Hygiene (`C2-005`):** Instead of `Notify::notify_waiters()` waking all $W$ sleeping workers (`O(W^2)` thundering-herd lock storm causing `> 25%` rate jitter), each limited tier maintains a `VecDeque<Arc<Notify>>` of FIFO waiters and wakes **only** the head waiter when tokens refill or limits increase (cascading to the next waiter once satisfied). Per-download speed caps reside in `configured_caps: RwLock<HashMap<DownloadId, NonZeroU64>>` preserved across `Pause` / metered `Hold` and purged together with `TierMap` buckets exclusively on `Cancel`, `Delete`, or `Completed`.

2. **Victim-Cancelling End-Game Hedge Single-Write Invariant (`C2-016`):**
   - For any hedged tail interval $[a, b)$, at most one worker (`victim` or `hedge`) may commit each sub-chunk $[c_k, c_{k+1}) \subseteq [a, b)$ to `SegmentMap` and `SpaceReservationGuard`:
     $$\forall x \in [a, b),\quad \sum_{w \in \{\text{victim}, \text{hedge}\}} \mathbf{1}_{\text{committed}(w, x)} \le 1$$
     As soon as `hedge` delivers its first byte at `takeover_offset = max(victim.committed_cursor, hedge_start)`, `victim_cancel.cancel()` fires synchronously under the session coordination guard, truncating `victim.active_lease_end = takeover_offset` and aborting `victim`'s in-flight network read before `WorkerWriteQueue` enqueues overlapping disk slabs. Any panic inside the spawned hedge task is caught at `JoinSet::join_next` (`err.is_panic()`), logged with `ErrorCode::BugInternalIsolated`, and isolated so `victim` (or a replacement worker) finishes the download uninterrupted.

3. **HTTP/1.1 Bounded-Lease `100%` Keep-Alive & Global `32–64 MiB` `AlignedSlabPool` Invariants (`C2-033`, `C2-037`, `C2-038`, `C2-051`):**
   - **HTTP/1.1 `206` Clean-EOF Invariant (`C2-033`):** On HTTP/1.1, range workers request bounded leases of size $L_{\text{lease}} = \min(\text{assigned\_len}, L_{\max})$ ($L_{\max} = 8\text{ MiB}$, dynamically adjusted down to `2 MiB` near tail). Upon reading exact `expected_lease_bytes`, the worker performs **one non-allocating EOF drain poll** (`next_stream_chunk`): receiving `Ok(None)` transitions `hyper`'s HTTP/1.1 framing state machine to `Idle` and returns the warm TCP+TLS socket to `TransportPool` (`100%` Keep-Alive reuse, `0` TCP `FIN`/`RST` churn); receiving `Ok(Some(non_empty))` aborts immediately with `ErrorCode::NetMalformedResponse` (`VTX-NET-005`).
   - **Zero-Copy `4 KiB`-Aligned Slab Lifecycle (`C2-038`, `C2-051`):** Let $N_{\text{slabs}} = 16$ (`32 MiB` default, configurable up to `32` slabs = `64 MiB`) of size $S_{\text{slab}} = 2\text{ MiB}$ (`2_097_152 B`, aligned to `4_096 B` physical sector/page boundary). Total staging memory across **all** concurrent downloads and workers is bounded strictly by:
     $$M_{\text{staging}} = N_{\text{slabs}} \cdot S_{\text{slab}} \le 64\text{ MiB}$$
     `AlignedSlabPool` pre-allocates or caches up to $N_{\text{slabs}}$ page-aligned slabs gated by an `Arc<Semaphore>` (`EngineWriteBudget`). Converting a filled `AlignedSlabMut` into `Bytes` via `Bytes::from_owner(AlignedSlabOwner { ... })` transfers ownership through `FileSink::write_at` directly to Win32 `WriteFile` (`IOCP`) with **`0` byte copies** and **`0` `VirtualFree`/heap-dealloc syscalls** on steady-state reuse (`Drop` pushes the raw `4 KiB`-aligned allocation back onto the pool free-list and releases 1 `Semaphore` permit).

---

#### 2.2.2 Architectural Trade-Off Matrices (`Wave 2`)

| Sub-Problem | Option A (Legacy / Naive) | Option B (Intermediate) | Option C (Chosen Architecture) | Why Option C Wins |
| :--- | :--- | :--- | :--- | :--- |
| **Multi-Worker Bandwidth Pacing (`C2-003..005`, `C2-011`)** | Unclamped pre-lock timestamp + `notify_waiters()` broadcast: phantom bursts + `O(W^2)` wake storms (`CV > 35%`). | Per-worker static quota $R / W$: under-utilizes link whenever $k < W$ workers stall on slow CDN edges! | **Shared 3-Tier Monotonic-Clamped Token Bucket + Intrusive `VecDeque<Arc<Notify>>` FIFO Waiter Queue + RAII `RatePermitGuard`:** unused bytes refund on short read/error. | `100%` link utilization across heterogeneous workers with unsmoothed `100ms` rate `CV < 8%` (`C2-042`) and `O(1)` wakeups per refill. |
| **HTTP/1.1 Range Lease Socket Reuse (`C2-033`)** | Request `[cursor, file_end)` and drop stream on dynamic split: forces TCP `close()` on every split (`0%` Keep-Alive, constant slow-start). | Disable dynamic splitting on HTTP/1.1: straggler worker stalls tail indefinitely. | **Bounded `2–8 MiB` HTTP/1.1 range leases + mandatory post-`expected_len` `None`-EOF drain poll (while HTTP/2 uses full-range + `RST_STREAM(CANCEL)`):** dynamic splits align cleanly to upcoming HTTP/1.1 lease boundaries! | **`100%` HTTP/1.1 Keep-Alive TCP+TLS reuse** AND responsive dynamic tail rebalancing without burning TLS handshakes. |
| **Cross-Crate `4 KiB`-Aligned Disk Staging (`C2-038`, `C2-051`)** | Per-worker `BytesMut::with_capacity(2 MiB)` without global cap: `16 downloads × 16 workers × 4 MiB = 1 GiB` unaligned heap bloat! | Direct `vortex-engine -> vortex-io` dependency on `AlignedSlabPool`: violates Level-3 DAG isolation (`vortex-arch-check` failure). | **`WriteSlabPort` / `WriteSlabMut` defined in Level-2 `vortex-application`, implemented by `vortex-io::AlignedSlabPool` (`32–64 MiB` `Semaphore`) yielding `Bytes::from_owner`:** zero Level-3 coupling! | Strict `32–64 MiB` process RAM ceiling, `4 KiB` alignment for Win32 IOCP, `0` copies, `0` steady-state allocations, and `100%` DAG compliance. |

---

#### 2.2.3 `HierarchicalRateLimiter`: Monotonic Under-Lock Refill, Atomic Multi-Tier `reconcile` & Fair FIFO Waiters (`C2-003`, `C2-004`, `C2-005`, `C2-011`)

```rust
// crates/vortex-engine/src/rate_limiter.rs (<= 460 Prod LOC)
struct TokenBucketState {
    rate_bps: u64,          // 0 == unlimited
    burst_bytes: u64,       // max(rate_bps / 4, 65_536) (`250ms` burst window, >= 64 KiB)
    available_fp: u128,     // Fixed-point bytes * 1_000_000_000 (exact integer nanosecond math, 0 f64 drift!)
    last_refill_ns: u64,    // Monotonically clamped under Mutex (`C2-003`)
    fifo_waiters: VecDeque<Arc<tokio::sync::Notify>>, // Fair FIFO wakeup queue (`C2-011`)
}

pub struct RatePermitGuard<'a> {
    limiter: &'a HierarchicalRateLimiter,
    queue_id: QueueId,
    download_id: DownloadId,
    granted_bytes: u64,
    consumed_bytes: u64,
}

impl Drop for RatePermitGuard<'_> {
    fn drop(&mut self) {
        let unused = self.granted_bytes.saturating_sub(self.consumed_bytes);
        if unused > 0 {
            self.limiter.refund_unused(self.queue_id, self.download_id, unused);
        }
    }
}

impl HierarchicalRateLimiter {
    /// Atomically reserves `1..=min(requested, min_burst)` bytes across `(Global, Queue, Download)`
    /// in strict lock order, waiting in per-tier FIFO order until satisfied or `cancel` fires (`C2-003`, `C2-004`, `C2-011`).
    pub async fn acquire_guarded(
        &self,
        queue_id: QueueId,
        download_id: DownloadId,
        requested: u64,
        cancel: &CancellationToken,
    ) -> Result<RatePermitGuard<'_>, ()>;

    /// Preserved across Pause/Hold; invoked ONLY on Cancel, Delete, or Terminal Completion (`C2-005`).
    pub fn purge_download_state(&self, download_id: DownloadId);
}
```

#### 2.2.4 `SmartHostProfileCache`, Post-Action `30s` Safety Gate & Live Queue Migration (`C2-010`, `C2-018`, `C2-019`)

1. **`SmartHostProfileCache` (`C2-010`):**
   - Backed by `Mutex<BoundedLruMap<OriginKey, HostProfileEntry>>` (`capacity = 1,024`, `O(1)` access-ordered promotion via Blueprint 01's safe slab-indexed `BoundedLruMap`).
   - Keys strictly by `(scheme, host, port)` (`OriginKey`, never bare hostname so `http://host:8080` and `https://host:443` never poison each other).
   - Uses `clock.monotonic_ns()` for `cap_expires_mono_ns` (`10 min` decay TTL) and clears `observed_max_concurrency` **only** when `record_verified_probe_success(origin, active_streams, sustained_ns)` proves `active_streams > cap` survived `>= 2_000_000_000 ns` (`2.0s`) without `429`/`503`.
2. **All-Queues-Idle `30s` Post-Action Safety State Machine (`C2-018`):**
   - `PostActionArmCondition` fires **iff**:
     1. Every registered queue has `active_ids.is_empty() && waiting_heap.is_empty()`;
     2. **Zero** queues have `manually_stopped == true` (stopping a queue manually MUST NEVER trigger system shutdown/sleep!);
     3. At least one download transitioned to `Completed` during the active batch AND `batch_failed_or_attention_count == 0` (any failed or `NeedsAttention` item suppresses automatic poweroff so the user can inspect the failure).
   - Emits `AppEvent::PostActionCountdown { action, seconds_remaining: 30..=1 }` every `1.0s` (`clock` / `tokio::time::interval`). Calling `cancel_post_action()` or starting any download at any point up to `seconds_remaining == 0` aborts the countdown immediately. At `0s`, `EngineSupervisor` executes `persistence.flush_and_checkpoint_wal().await` + `observability.flush()` **before** invoking `platform.execute_post_action(action)`.
3. **Queue Sync & Live Actor Migration (`C2-019`):**
   - `MultiQueueScheduler::upsert_queue` preserves `tracks_global_limit = true` unconditionally for `QueueId::MAIN`.
   - `MultiQueueScheduler::remove_queue(qid)` re-keys every entry in `download_to_queue` from `qid` to `QueueId::MAIN` (both `active_ids` and `waiting_heap`).
   - `EngineSupervisor::assign_download_queue(id, new_qid)` updates `MultiQueueScheduler`, sends `ActorControlMsg::MigrateQueue(new_qid)` to any live `DownloadActor` so its `HierarchicalRateLimiter` `queue_id` atomic switches immediately on the next chunk read, and persists via `PersistenceCmd::UpdateQueueAndPriority`.

#### 2.2.5 Victim-Cancelling End-Game Hedges, Atomic CAS Scaling, Slow-Edge Quarantine & `10 Hz` Telemetry (`C2-016`, `C2-021`, `C2-023`, `C2-024`, `C2-025`, `C2-026`)

```rust
// crates/vortex-engine/src/worker/scaling.rs & session.rs
#[repr(align(64))] // 64-byte cache-line isolation across 32 workers (`C2-026`)
pub struct WorkerLiveTracker {
    seq: AtomicU64,               // Seqlock version from Blueprint 02
    current_offset: AtomicU64,
    lease_end: AtomicU64,
    ewma_speed_bps: AtomicU64,
    min_rtt_us: AtomicU64,
    peer_ip_hash: AtomicU64,      // Detects CDN edge IP switch (`C2-025`)
    unflushed_live_bytes: AtomicU64, // Flushes to session_live_bytes in >= 64 KiB batches (`C2-026`)
}

pub struct EndGameHedgeState {
    pub victim_worker: WorkerId,
    pub hedge_worker: WorkerId,
    pub victim_cancel: CancellationToken,
    pub hedge_cancel: CancellationToken,
    pub hedged_range: ByteRange,
    pub winner_claimed: AtomicBool,
}
```

- **Victim-Cancelling End-Game Takeover (`C2-016`):** When `hedge_worker` receives its first valid `206` chunk at `hedge_start`, `winner_claimed.compare_exchange(false, true, AcqRel, Acquire)` succeeds for whichever worker reaches `hedge_start` first:
  - If `hedge_worker` wins: `victim_cancel.cancel()` fires immediately; `SegmentMap::truncate_active_lease(victim_worker, hedge_start)` clamps `victim` so any late chunk from `victim` with `chunk.end() > hedge_start` is discarded **before** `SparseFileSink::write_at` and **before** `SpaceReservationGuard::consume`!
  - If `victim_worker` crosses `hedge_start` before `hedge` connects: `hedge_cancel.cancel()` aborts the pending hedge dial immediately.
- **Atomic CAS Step-Down & Deficit Replenishment (`C2-021`):** When `desired_workers < active_worker_count`, retiring a finishing lease executes:
  ```rust
  let should_retire = active_worker_count
      .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
          (cur > desired_workers.load(Ordering::Acquire)).then_some(cur - 1)
      })
      .is_ok();
  ```
  guaranteeing that at most `cur - desired` workers retire (eliminating the `16 -> 1` simultaneous collapse!), while the `500ms` scaling tick replenishes `desired.saturating_sub(active)` whenever unassigned gaps or splittable segments exist.
- **Lossless Wave-2 Transition & Symmetric `Worker #0` Recovery (`C2-023`):** Initial probe `Worker #0` registers its `[0, total_size)` lease in `SegmentMap` *before* Wave-2 splits occur, uses the exact same exponential-jitter transient retry loop on `NetConnectionLost` as `Worker #1..N`, treats `ErrorCode::ResLinkExpired` as a session-level `NeedsAttention` / `LinkRefresh` trigger (never poisoning `SmartHostProfileCache` concurrency caps), and removes finished `WorkerId`s from `trackers`/`worker_cancels` inside `on_worker_exit`.
- **`hard_cap + 1` Half-Open Probe Ceiling & Live `ConfigPort` Watch (`C2-024`):** Half-Open concurrency-cap probing clamps `probe_target = (cached_host_cap + 1).min(live_config.max_connections_per_download)` (strictly `<= hard_cap`, or `host_cap + 1` bounded by absolute `MAX_WORKERS = 32`), unlocks `AimdBackoff` recovery ticks, subscribes `run_active_session` to `config_watch_rx.changed()`, and feeds every `ResponseInfo.initial_rtt_us` + `SocketMetricsProbe` sample into `AdaptiveConcurrencyController`'s `60s` `WindowedMinFilter`.
- **Multi-IP (`>= 2`) Slow-Edge Quarantine (`C2-025`):** Tracks `observed_distinct_ips: HashSet<IpAddr>` and `quarantined_edges: HashMap<IpAddr, u64 /* expires_mono_ns */>` (`TTL = 60s`). When a worker reconnects to a new `peer_ip`, `WorkerLiveTracker` resets its speed EWMA. Quarantine triggers **only** when `observed_distinct_ips.len() >= 2`, `victim_speed * 4 < median_peer_speed`, and `elapsed_on_ip >= 2.0s` — signalling `StreamCloseDirective::RetireDegradedSocket` so `vortex-net` drops the slow edge socket instead of pooling it, and calling `byte_source.quarantine_slow_peer(scheme, ip, Duration::from_secs(60))`.

#### 2.2.6 `100%` HTTP/1.1 Keep-Alive `206` Drain, Bounded H2 `85%` Prefetch & `AlignedSlabPool` Pipeline (`C2-033`, `C2-037`, `C2-038`, `C2-042`, `C2-051`)

```rust
// crates/vortex-application/src/ports.rs (Level-2 cross-crate zero-copy slab contract)
pub trait WriteSlabPort: Send + Sync {
    /// Acquires a 4 KiB-aligned 2 MiB staging buffer from the process-global 32–64 MiB
    /// EngineWriteBudget, awaiting backpressure cleanly if all slabs are in flight (`C2-038`, `C2-051`).
    fn acquire_slab<'a>(
        &'a self,
        cancel: &'a CancellationToken,
        trace_id: TraceId,
    ) -> Pin<Box<dyn Future<Output = AppResult<AlignedWriteSlabMut>> + Send + 'a>>;
}

// crates/vortex-io/src/slab.rs (`#[allow(unsafe_code)]` isolated to vortex-io, `C2-051`)
struct AlignedSlabOwner {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize, // 2_097_152 (2 MiB), Layout align = 4_096 (4 KiB)
    pool: Arc<AlignedSlabPoolInner>,
    _budget_permit: tokio::sync::OwnedSemaphorePermit,
}

// SAFETY: `ptr` owns a uniquely allocated `cap`-byte block aligned to 4,096 bytes; once frozen into
// `Bytes::from_owner`, it is immutable (`AsRef<[u8]>`) and returned to `pool` or `dealloc` on last ref drop.
unsafe impl Send for AlignedSlabOwner {}
unsafe impl Sync for AlignedSlabOwner {}

impl AsRef<[u8]> for AlignedSlabOwner {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `self.len <= self.cap` initialized contiguously prior to `freeze()`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}
```

- **HTTP/1.1 Exact-Lease EOF Drain (`C2-033`):**
  ```rust
  if bytes_read_in_lease == expected_http1_lease_len {
      // Drain the 0-byte EOF state from hyper::Incoming so HTTP/1.1 returns socket to idle pool!
      match tokio::time::timeout(Duration::from_millis(250), next_stream_chunk(&mut stream)).await {
          Ok(Ok(None)) => {} // 100% Keep-Alive reuse achieved!
          Ok(Ok(Some(extra))) if !extra.is_empty() => {
              return Err(VortexError::coded(ErrorCode::NetMalformedResponse, trace_id));
          }
          _ => {} // Timeout or transport close: hyper discards socket safely; data already verified
      }
      break;
  }
  ```
- **Bounded H2 `85%` Lookahead Prefetch (`C2-037`):** Only eligible on negotiated `HttpVersion::Http2` when `active_workers + active_prefetches < effective_hard_cap` (reserved atomically via `try_acquire_prefetch_slot()`), checks `host_profile.allows_concurrency(active + 1)` and `next_gap.start < next_gap.end` *immediately before* `open_range`, and wraps the spawned prefetch `JoinHandle` in `AbortOnDropHandle` so worker cancellation or victim split aborts the prefetch task instantly.
- **Event-Driven Idle-Worker Wakeup (`C2-038`):** Replaces the `15ms` `tokio::time::sleep` polling loop when waiting for tail-split work with `tokio::select! { _ = cancel.cancelled() => break, _ = session.work_notify.notified() => continue }`, triggered whenever a segment is reclaimed or a slow worker crosses the splittable threshold.

---

#### 2.2.7 Exact File-by-File Surgical Implementation Plan (`Wave 2`)

| Target File | Current LOC | Projected Prod LOC | Owned Defects Resolved | Surgical Edit Plan (`<= 650` Prod LOC / `<= 80` Fn LOC) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/vortex-engine/src/rate_limiter.rs` | `547` | `~445` | **`C2-003`**, **`C2-004`**, **`C2-005`**, **`C2-011`** | Sample `clock.monotonic_ns()` under bucket mutex with `max(last_refill_ns)` clamp; clamp single acquire to tier `burst_bytes`; implement ordered 3-tier atomic reservation + RAII `RatePermitGuard` refund; replace `notify_waiters()` with `VecDeque<Arc<Notify>>` FIFO wakeup; preserve download caps across pause/hold and purge on cancel/delete/complete. |
| `crates/vortex-engine/src/host_capability.rs` | `386` | `~310` | **`C2-010`** | Replace `HashMap` + wall-clock expiry scan with `BoundedLruMap<OriginKey, HostProfileEntry>` (`1,024` cap), monotonic `Clock` TTLs, `(scheme, host, port)` `OriginKey`, and `2.0s` probe-verified cap clearing. |
| `crates/vortex-engine/src/scheduler.rs` & `supervisor_scheduler.rs` | `647` / `527` | `~460` / `~430` | **`C2-018`**, **`C2-019`**, **`C2-026`** | Gate `30s` post-action countdown on all-queues-idle + `!manually_stopped` + `failed == 0`, keep cancellable until `0s`, and flush DB/WAL before OS poweroff (`C2-018`); preserve `"main"` `tracks_global_limit`, complete `remove_queue` re-keying, and send `MigrateQueue` to live actors (`C2-019`); add monotonic wait-time priority aging (`C2-026`). |
| `crates/vortex-engine/src/worker/scaling.rs` & `endgame.rs` *(split)* | `648` | `~410` / `~230` | **`C2-016`**, **`C2-021`**, **`C2-024`**, **`C2-025`**, **`C2-026`** | Extract `endgame.rs` implementing `EndGameHedgeState` immediate victim cancellation, zero duplicate disk writes / space double-deduction, and hedge panic isolation (`C2-016`); use CAS `fetch_update` on `active_worker_count` retirement + deficit replenishment (`C2-021`); bound Half-Open probes to `min(host_cap + 1, hard_cap)`, wire `ConfigPort` watch & `WindowedMinFilter` (`C2-024`); require `>= 2` distinct edge IPs + `60s` expiry + socket retirement for Slow-Edge quarantine (`C2-025`); align `WorkerLiveTracker` to `64 B` and batch `session_live_bytes` (`C2-026`). |
| `crates/vortex-engine/src/worker/session.rs` | `650` | `~470` | **`C2-023`**, **`C2-026`** | Guarantee lossless Wave-1-to-Wave-2 `SegmentMap` handoff, symmetric `Worker #0` transient error retry, non-cap `ResLinkExpired` routing, exited-worker map pruning (`C2-023`), and `100ms` (`10 Hz`) `MissedTickBehavior::Skip` telemetry publishing (`C2-026`). |
| `crates/vortex-engine/src/worker/range_loop.rs` | `645` | `~450` | **`C2-033`**, **`C2-037`** | Use bounded `2–8 MiB` HTTP/1.1 range leases and poll one trailing `None` EOF frame on exact lease completion (`100%` Keep-Alive reuse) while rejecting `TH-27` over-delivery (`C2-033`); bound `active_workers + active_prefetches <= hard_cap` with `AbortOnDropHandle`, pre-dial `probe_cap`/`stop_offset` checks, and `RatePermitGuard` (`C2-037`). |
| `crates/vortex-engine/src/worker/io_pipeline.rs` | `438` | `~365` | **`C2-038`** | Acquire `2 MiB` `4 KiB`-aligned buffers via `WriteSlabPort` (`32–64 MiB` global `EngineWriteBudget`), replace `15ms` idle spin with `work_notify.notified()`, and replace `Instant::now()` with `env.clock.monotonic_ns()`. |
| `crates/vortex-io/src/slab.rs` & `crates/vortex-io/src/sink.rs` | `159` / `1,148` | `~255` / `~480` *(split)* | **`C2-051`** | Upgrade `AlignedSlabPool` with `Semaphore`-backed `EngineWriteBudget` (`32–64 MiB`) and zero-copy `Bytes::from_owner(AlignedSlabOwner)` auto-returning `4 KiB`-aligned `2 MiB` slabs on drop; wire directly into `SparseFileSink::write_at` alongside Blueprint 02's `iocp.rs`/`sidecar_io.rs` split of `sink.rs`. |
| `crates/vortex-engine/tests/steady_rate_and_throughput.rs` & `src/worker/tests.rs` | `~310` / `508` | *(test)* | **`C2-042`** | Assert unsmoothed `100ms`-window instantaneous speed `CV < 8%`, monotonic byte commits, `4 KiB`-aligned `2 MiB` OS write count, `>= 95%` HTTP/1.1 Keep-Alive connection reuse, and `BBRv3` delay-gradient step-down. |

---

### 2.3 High-BDP HTTP/2 Transport, RFC Parsers & Happy Eyeballs v2 (`Wave 3` — `10` IDs)

#### 2.3.1 Mathematical, BDP & RFC Protocol Invariants

1. **High-BDP HTTP/2 Flow-Control Invariant (`C3-004`):**
   - By Little's Law, saturating a $C = 10\text{ Gbps}$ ($1.25\text{ GB/s}$) path at $\text{RTT} = 50\text{ ms}$ requires an in-flight receive window $\text{BDP} = C \cdot \text{RTT} = 62.5\text{ MiB}$ (and per-stream $\ge 16\text{ MiB}$ for 4 multiplexed streams or `2 Gbps` single-stream):
     $$W_{\text{stream}} = 16\text{ MiB}\;(16\_777\_216\text{ B}), \qquad W_{\text{conn}} = 64\text{ MiB}\;(67\_108\_864\text{ B})$$
   - In `hyper-util` / `h2`, calling `.adaptive_window(true)` **unconditionally overrides** `initial_stream_window_size` and `initial_connection_window_size` back down to RFC 9113's default **`65,535 B` (`64 KiB`)** until slow BDP-ping rounds ramp up — throttling `50ms` RTT single-stream starts to $\frac{64\text{ KiB}}{50\text{ ms}} \approx 1.3\text{ MB/s}$! Removing `.adaptive_window(true)` preserves explicit `16 MiB / 64 MiB` `SETTINGS_INITIAL_WINDOW_SIZE` and connection `WINDOW_UPDATE` from byte 0 while keeping `max_frame_size(65_536)` (`64 KiB` frames).

2. **RAII `Http2StreamLease` & Single-Flight Cold Dial Invariant (`C3-005`):**
   - Every multiplexed HTTP/2 stream increments `active_streams` via an RAII `Http2StreamLease` stored inside `HyperBodyStream` so `active_streams` decrements **only when the response body stream drops** (not when response headers arrive!).
   - Concurrent workers hitting a cold HTTP/2 origin coalesce onto a single per-`PoolKey` `tokio::sync::OnceCell` / `Mutex<Option<SharedDialFuture>>` handshake so `16` workers never open `16` redundant TLS+ALPN `h2` TCP sockets before `TransportPool` populates. If a pooled H2 connection returns `SendRequest` `GOAWAY` / broken-pipe error, `send_with_h2_failover` evicts the dead entry and loops (`<= 2` retries) onto a fresh dial, and intermediate `301`/`302`/`307`/`308` redirect bodies (`<= 64 KiB` cap) are drained so HTTP/1.1 redirect sockets return cleanly to the idle Keep-Alive pool.

3. **Bounded `16 MiB` `BufferedProbeStream` Invariant (`C3-007`):**
   - `spawn_probe_ram_pump` decouples initial probe stream consumption using an `Arc<tokio::sync::Semaphore>` initialized with **`16_777_216` byte permits (`16 MiB`)** + `AbortOnDropHandle` on the background pump task:
     $$\sum_{c \in \text{queued\_probe\_chunks}} \text{len}(c) \le 16\text{ MiB}$$
     Each chunk acquires `chunk.len() as u32` permits (splitting chunks `> 1 MiB` if necessary) attached as an `OwnedSemaphorePermit` dropped when the consumer reads the chunk; `BufferedProbeStream::set_stop_offset(new_end)` clips and halts queued delivery immediately at `new_end` when Wave-2 splits `Worker #0`'s tail!

4. **RFC 9110 / 9113 / 9530 / 8941 / 6266 / 8187 / 8305 Compliance Invariants (`C3-009`..`C3-015`):**
   - **Header & URI Hygiene (`C3-009`):** Caller-supplied custom headers matching Vortex-managed security/framing headers (`host`, `content-length`, `transfer-encoding`, `range`, `if-range`, `cookie`, `authorization`, `proxy-authorization`, `te`, `upgrade`, `connection`, `keep-alive`, `proxy-connection`) are deduplicated/stripped; outbound request targets strip `#fragment` and any residual userinfo prior to HTTP/1.1 request-line or HTTP/2 `:path` / `:authority` construction.
   - **Single-Trial Half-Open `HostCircuitBreaker` (`C3-010`):** Keyed by `OriginKey` (`(scheme, host, port)`), timestamps via `clock.monotonic_ns()`, counts **only** `5xx` server failures and transport timeouts/resets toward `Open` (never `404`/`416`/`401`/`403`/`429` client/policy statuses!), and gates `HalfOpen` via `AtomicBool::compare_exchange(false, true, AcqRel, Acquire)` so **strictly 1 probe request** tests recovery while concurrent peers fast-fail or wait.
   - **RFC 9530 / RFC 8941 Representation Digest (`C3-012`):** Parses Structured Fields Byte Sequences (`:<base64>:`, accepting both padded and unpadded Base64 per tolerant SF-binary decoding while rejecting invalid characters), prioritizes `Repr-Digest` over `Content-Digest`, selects strongest supported algorithm (`sha-512` / `sha-256`, ignoring unknown algorithms without failing when a supported algorithm is present or when none match), and **ignores `Content-Digest` and `Repr-Digest` on `206 Partial Content`** unless verifying a full single-range `0..total-1` representation (`RFC 9530 §3` & `§6.2`).
   - **RFC 6266 / 8187 & RFC 9110 Response Metadata (`C3-013`):** Prioritizes `filename*` (`UTF-8''<pct-encoded>`) over `filename` with quoted-string `\"` unescaping; parses `Retry-After` as both `delay-seconds` and RFC 9110 HTTP-date (`retry_unix_s - now_unix_s`, clamped to `[0, 86_400]s`); extracts strong validators on `206` responses; and enforces `Content-Range` consistency across `206` and `416` (`bytes */total`).
   - **Decompressed `8 KiB` Error-Body Sniffer (`C3-014`):** Reads at most `8 KiB` compressed error payload on `4xx`/`5xx`, inflates `Content-Encoding: gzip` / `deflate` via existing workspace `flate2::read::{GzDecoder, ZlibDecoder, DeflateDecoder}` capped strictly via `.take(8_192)` (`TH-27` zip-bomb immunity; zero new crates!), matches `<Code>RequestTimeTooSkewed</Code>` **only** inside XML error bodies (`403` S3/GCS/Azure) so normal HTML pages containing the word `"skew"` never misfire `ErrorCode::AuthClockSkew`, and classifies `401`/`407` $\rightarrow$ `AuthRequired`, `403`+expired-token/signature $\rightarrow$ `ResLinkExpired`, `403`+Cloudflare/WAF challenge $\rightarrow$ `ResQuotaOrCaptcha`, `404`/`410` $\rightarrow$ `ResNotFound` / `ResLinkExpired`, `416` $\rightarrow$ `ResRangeUnsupported`, `429` $\rightarrow$ `NetRateLimited`.
   - **RFC 8305 Happy Eyeballs v2 (`C3-015`):** Interleaves resolved addresses strictly by address family (`v6_0, v4_0, v6_1, v4_1, ...`), launches connection attempts into `FuturesUnordered` with a `250ms` stagger timer (`CONNECTION_ATTEMPT_DELAY = 250ms`) that **immediately advances to the next interleaved candidate whenever an in-flight attempt fails early** (`ECONNREFUSED` / `ENETUNREACH` triggers instant IPv4 fallback in `< 1ms` instead of waiting out `250ms`!), and quarantines individual edge IPs that fail the TLS handshake so retry/parallel workers steer around broken anycast POPs.

---

#### 2.3.2 Architectural Trade-Off Matrices (`Wave 3` — `vortex-net`)

| Sub-Problem | Option A (Legacy / Naive) | Option B (Intermediate) | Option C (Chosen Architecture) | Why Option C Wins |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP/2 Flow-Control Windows (`C3-004`)** | `.adaptive_window(true)` overriding `16/64 MiB` down to `64 KiB` initial window: collapses high-RTT single/few-stream goodput by `> 90%`. | `256 MiB` static window per stream: risks excessive kernel/h2 buffer memory across `32` streams. | **Explicit `16 MiB` stream / `64 MiB` connection windows (`adaptive_window(false)`) + `64 KiB` max frame size + downstream backpressure from `32–64 MiB` `EngineWriteBudget`:** `WINDOW_UPDATE` fires only as `AlignedSlabPool` drains! | Full `10+ Gbps` at `50ms` RTT (`62.5 MiB` BDP) from RTT #1 while `h2` memory stays strictly bounded by `64 MiB` connection window. |
| **Initial Probe Stream Buffering (`C3-007`)** | `mpsc::channel::<Bytes>(256)` item count cap: `256 × 512 KiB` jumbo chunks = `128+ MiB` unbounded RAM spike per download! | No pump (synchronous direct read): stalls HTTP/2 connection window or times out slow metadata inspection during user confirm modal. | **Byte-accounting `Arc<Semaphore>` (`16_777_216` permits) + `AbortOnDropHandle` + dynamic `stop_offset: AtomicU64` ceiling:** exact `16 MiB` byte cap regardless of chunk sizes. | Exact `<= 16 MiB` memory ceiling, zero leaked pump tasks on discard/cancel, and instant clip on Wave-2 tail split. |
| **Dual-Stack Connection Racing (`C3-015`)** | Sequential `for addr` with `timeout(250ms)`: dead IPv6 blackhole × 4 AAAA records wastes `1,000ms` before trying IPv4; immediate `ENETUNREACH` if poorly looped or no parallel race. | Spawn all resolved IPs simultaneously: violates RFC 8305 and hammers CDNs with 8 simultaneous SYN floods. | **RFC 8305 Family-Interleaved `FuturesUnordered` Staggered Racer (`250ms` timer reset OR immediate advance on error):** keeps in-flight attempts alive while starting next family at `+250ms` or `+0ms` on error. | Sub-millisecond fallback on `ENETUNREACH`/`ECONNREFUSED`, `250ms` blackhole resilience, minimal SYN footprint, and per-IP TLS failure quarantine. |

---

#### 2.3.3 High-BDP HTTP/2 Configuration, `Http2StreamLease` & Single-Flight Dial (`C3-004`, `C3-005`)

```rust
// crates/vortex-net/src/connector/h2_pool.rs (extracted <= 310 Prod LOC)
pub const H2_INITIAL_STREAM_WINDOW_BYTES: u32 = 16 * 1024 * 1024;     // 16 MiB (`C3-004`)
pub const H2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 64 * 1024 * 1024; // 64 MiB (`C3-004`)
pub const H2_MAX_FRAME_SIZE_BYTES: u32 = 64 * 1024;                   // 64 KiB

pub struct Http2StreamLease {
    active_streams: Arc<AtomicUsize>,
}

impl Drop for Http2StreamLease {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

// Builder invariant (`C3-004`): NEVER enable `.adaptive_window(true)`!
fn configure_high_bdp_h2_builder() -> hyper::client::conn::http2::Builder<TokioExecutor> {
    let mut b = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    b.initial_stream_window_size(H2_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW_BYTES)
        .max_frame_size(H2_MAX_FRAME_SIZE_BYTES)
        .adaptive_window(false)
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(false);
    b
}
```

#### 2.3.4 `16 MiB` `BufferedProbeStream`, Header/URI Sanitization, `HostCircuitBreaker` & `WindowedMinFilter` (`C3-007`, `C3-009`, `C3-010`, `C3-011`)

```rust
// crates/vortex-net/src/probe_pump.rs (extracted <= 220 Prod LOC) (`C3-007`)
pub const PROBE_RAM_PUMP_MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MiB byte semaphore

struct PermittedChunk {
    bytes: Bytes,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

pub struct BufferedProbeStream {
    rx: tokio::sync::mpsc::Receiver<AppResult<PermittedChunk>>,
    delivered_offset: u64,
    stop_offset: Arc<AtomicU64>, // Updated atomically on Wave-2 split (`C3-007`)
    _pump_abort: AbortOnDropHandle,
}

// crates/vortex-net/src/resilience.rs (`C3-010`)
enum BreakerPhase {
    Closed { consecutive_5xx: u32 },
    Open { opened_at_mono_ns: u64 },
    HalfOpen { trial_in_flight: bool },
}
```

- **Header & Request-Target Hygiene (`C3-009`):** `build_sanitized_headers` rejects/strips caller overrides of managed framing/auth headers, strips all RFC 9113 §8.2.2 forbidden HTTP/2 connection-specific headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `TE` unless exact `"trailers"`), and builds `http::Uri` exclusively from `(scheme, authority_without_userinfo, path_and_query_without_fragment)`.
- **Shared `60s` `WindowedMinFilter` (`C3-011`):** `crates/vortex-net/src/metrics.rs` deletes its duplicate 15s-collapsing filter and re-exports/uses `vortex_domain::concurrency::WindowedMinFilter::new(60_000_000_000)` fed by Blueprint 02's `TrackedTcpStream` `WSAIoctl(SIO_TCP_INFO)` samples.

#### 2.3.5 RFC 9530/8941 Digests, RFC 6266/9110 Headers, Decompressed Error Sniffer & RFC 8305 Happy Eyeballs v2 (`C3-012`, `C3-013`, `C3-014`, `C3-015`)

1. **RFC 9530 / RFC 8941 Digest Extractor (`C3-012`):**
   - `extract_representation_digest(status: StatusCode, headers: &HeaderMap, is_complete_representation: bool) -> Option<Checksum>`:
     - If `status == StatusCode::PARTIAL_CONTENT && !is_complete_representation`, returns `None` immediately (preventing part-digest mismatch against whole-file `IntegrityVerifier`).
     - Evaluates `Repr-Digest` first; only falls back to `Content-Digest` when `Repr-Digest` is absent.
     - Parses RFC 8941 Dictionary members (`sha-512=:...:`, `sha-256=:...:`), stripping optional `=` padding or decoding unpadded Base64 via `base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD}`.
2. **RFC 6266 / 8187 & RFC 9110 Parsers (`C3-013`):**
   - `parse_content_disposition` parses parameter tokens case-insensitively, decodes `filename*=UTF-8''...` percent-encoding with strict UTF-8 validation (`from_utf8`), unescapes RFC 9110 `quoted-pair` (`\"` $\rightarrow$ `"`, `\\` $\rightarrow$ `\`) in `filename="..."`, and feeds the result through `FilenameSanitizer::sanitize_untrusted`.
   - `parse_retry_after_ms(headers, now_unix_ms)` parses integer seconds first, then RFC 9110 IMF-fixdate / RFC 850 / asctime HTTP-date timestamps.
3. **Decompressed `8 KiB` Error Sniffer (`C3-014`):**
   - `classify_http_error_response(status, headers, raw_body_prefix_8k, trace_id)` inspects `Content-Encoding` (`identity`, `gzip`, `x-gzip`, `deflate`), decompresses up to `8,192` output bytes via `flate2` `.take(8_192)` (`Cargo.toml` wires existing workspace `flate2 = { workspace = true }` into `vortex-net` — zero new workspace crates!), checks XML root `<Error>` + `<Code>RequestTimeTooSkewed</Code>` for `ErrorCode::AuthClockSkew`, and classifies `3xx` unhandled / `4xx` / `5xx` deterministically.
4. **RFC 8305 Happy Eyeballs v2 (`C3-015`):**
   - `interleave_rfc8305_families(addrs: Vec<SocketAddr>, quarantined: &BoundedLruMap<IpAddr, u64>, now_ns: u64) -> Vec<SocketAddr>` partitions non-quarantined addresses into `v6` and `v4` queues (placing quarantined IPs only as last-resort fallback if all non-quarantined fail) and alternates families starting with IPv6 (if present).
   - `race_happy_eyeballs_v2` drives `FuturesUnordered` where each `Err(_)` immediately launches the next candidate without waiting for the `250ms` `Sleep` branch, and any post-TCP TLS `rustls` handshake failure records `quarantine_tls_failed_ip(peer_ip, now_ns + 120_000_000_000)` (`120s`) before failing over to the next resolved IP.
   - Replaces stacked `WatchdogByteStream<HyperBodyStream>` with an inline atomic monotonic deadline inside `NetByteStream` (`enum NetByteStream { Hyper(HyperBodyStream), BufferedProbe(BufferedProbeStream) }`) implementing `ByteStream::poll_next_chunk` with `0` per-chunk `Box::pin` allocations (`C1-076`, `C3-015`).

---

#### 2.3.6 Exact File-by-File Surgical Implementation Plan (`Wave 3` — `vortex-net`)

| Target File | Current LOC | Projected Prod LOC | Owned Defects Resolved | Surgical Edit Plan (`<= 650` Prod LOC / `<= 80` Fn LOC) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/vortex-net/src/connector/h2_pool.rs` & `happy_eyeballs.rs` *(split from `connector.rs`)* | `812` *(parent)* | `~295` / `~310` | **`C3-004`**, **`C3-005`**, **`C3-015`** | Remove `.adaptive_window(true)` preserving `16/64 MiB` H2 windows (`C3-004`); add RAII `Http2StreamLease` and per-`PoolKey` single-flight H2 cold dial (`C3-005`); implement RFC 8305 family interleaving, `FuturesUnordered` immediate-error advance, and TLS-failure IP quarantine (`C3-015`). |
| `crates/vortex-net/src/client.rs`, `probe_pump.rs` & `error_classify.rs` *(split from `client.rs`)* | `1,136` *(parent)* | `~440` / `~210` / `~240` | **`C3-005`**, **`C3-007`**, **`C3-009`**, **`C3-014`**, **`C3-015`** | Add looping H2 `GOAWAY` failover & `<= 64 KiB` redirect body drain (`C3-005`); extract `probe_pump.rs` with `16 MiB` byte semaphore, `AbortOnDropHandle`, and `stop_offset` enforcement (`C3-007`); scrub URI `#fragment`/userinfo (`C3-009`); extract `error_classify.rs` with `flate2` `.take(8192)` decompression and XML-scoped `AuthClockSkew` (`C3-014`); inline atomic read watchdog into zero-box `NetByteStream::poll_next_chunk` (`C3-015`). |
| `crates/vortex-net/src/headers.rs` | `350` | `~365` | **`C3-009`**, **`C3-013`** | Deduplicate/strip managed headers and H2 forbidden connection headers (`C3-009`); harden RFC 6266/8187 `filename*`/`filename` unescaping, HTTP-date `Retry-After`, `Content-Range`, and `206` strong validator extraction (`C3-013`). |
| `crates/vortex-net/src/resilience.rs` | `238` | `~225` | **`C3-010`** | Key `HostCircuitBreaker` by `OriginKey`, use `clock.monotonic_ns()`, trigger only on `5xx`/transport faults, and enforce single-trial `HalfOpen` via atomic/locked `trial_in_flight` guard. |
| `crates/vortex-net/src/metrics.rs` | `277` | `~230` | **`C3-011`** | Replace broken `15s`-resetting local min filter with `vortex_domain::concurrency::WindowedMinFilter::new(60_000_000_000)`. |
| `crates/vortex-net/src/digest.rs` | `460` | `~315` | **`C3-012`** | Implement RFC 9530 `Repr-Digest` > `Content-Digest` precedence, ignore partial `206` digests unless full-representation range, and accept padded + unpadded RFC 8941 Base64. |

---
### 2.4 FTP / FTPS Protocol Fidelity, Session Resumption & Control Pooling (`Wave 3` — `5` IDs)

#### 2.4.1 RFC 959 / 1738 / 2228 / 2428 / 3659 / 4217 Protocol Invariants

1. **Mandatory `226`/`250` Completion & `TH-27` Over-Delivery Invariant (`C3-019`):**
   - On **every** FTP/FTPS data transfer — including `SIZE`-known full downloads and `REST`-offset streams finishing at EOF — reaching `bytes_read == expected_len` on the data socket is **necessary but NOT sufficient** for completion:
     1. When the stream expects natural server EOF (`end == total_size - 1` or unknown size), the reader MUST attempt a `+1`-byte probe read after `expected_len`: if the server delivers `>= 1` extra byte instead of clean TCP/TLS EOF, the transfer aborts immediately with `ErrorCode::NetMalformedResponse` (`TH-27` size-spoofing defense); if FTPS is active, TLS `EOF` without authenticated `close_notify` (premature TCP `RST`/`FIN` truncation) maps to `ErrorCode::NetConnectionLost`.
     2. After data-channel EOF, the control channel MUST read and validate a `226` or `250` positive completion reply (`426`, `450`, `451`, `452`, `550` map to `NetConnectionLost` / `DiskInsufficientSpace` / `ResNotFound` instead of silently succeeding!).
     3. When a bounded range lease terminates early (`end < total_size - 1`), the client closes the data stream (sending TLS `close_notify` first on FTPS), issues `ABOR\r\n` on the control channel, drains the resulting `(426 -> 226)` or single `226`/`225` reply pair within `command_timeout`, and returns the clean control session to `FtpControlPool` (sending `QUIT\r\n` + TLS `close_notify` when evicting or closing).

2. **Per-Control-Session FTPS TLS Resumption & Deadlock-Free Handshake Invariant (`C3-020`):**
   - Production FTPS servers (`vsftpd` `require_ssl_reuse=YES`, `ProFTPD` `TLSOptions NoSessionReuseRequired` disabled, `Pure-FTPd`) enforce that every `PROT P` data connection resumes the **exact TLS 1.2 session ID or TLS 1.3 PSK ticket** of its parent control connection (mitigating FTP data-port stealing). Sharing a global `rustls::ClientConfig` across two concurrent workers to the same FTPS origin overwrites or cross-wires session tickets in `ClientSessionMemoryCache`, causing `522 SSL connection failed: session reuse required`!
   - **Isolation Rule:** Each newly dialed FTPS control connection constructs a dedicated `PerSessionTlsConnector` cloning base root store/cipher config with a fresh **`rustls::client::ClientSessionMemoryCache::new(4)`** shared **exclusively** between that single control socket and the sequential data sockets opened by that control session.
   - **Handshake Ordering Rule (Zero Control/Data Deadlock):** Because some FTPS servers (`vsftpd`, `ProFTPD`) do not accept the TCP/TLS `ServerHello` on the passive data port until `RETR` is received on the control channel, while others emit `150` *during* or *after* data TLS accept, `open_ftps_passive_transfer` executes:
     1. `EPSV` (or `PASV`) $\rightarrow$ TCP `connect(data_socket_addr)` (completing TCP 3-way handshake **before** `RETR` so the passive port is claimed);
     2. Write `REST <offset>\r\n` (if `offset > 0` $\rightarrow$ `350`) and `RETR <path>\r\n` on the control channel;
     3. Drive `tokio::try_join!(read_preliminary_150_or_125(&mut control), tls_connector.connect(server_name, data_tcp))` concurrently under `connect_timeout`! Neither server implementation can ever deadlock.
   - **Implicit vs Explicit Port Default:** `ftps://host/path` without an explicit port defaults to **port `990`** (`FtpSecurityMode::ImplicitTls`: immediate TLS handshake upon TCP connect prior to reading `220` greeting, followed by `USER`/`PASS`/`PBSZ 0`/`PROT P`). Explicit FTPS (`AUTH TLS` on port `21`) runs pre-TLS `220` $\rightarrow$ `AUTH TLS` (`234` with empty buffer guard from Blueprint 01) $\rightarrow$ TLS upgrade $\rightarrow$ `PBSZ 0` $\rightarrow$ `PROT P`.

3. **RFC 1738 / 2428 / 3659 Parsing & Mandatory Resume Continuity (`C3-023`):**
   - `parse_epsv_port` scans the final `(<d><d><d><port><d>)` group honoring arbitrary ASCII delimiter $d \in [33, 126]$ (`RFC 2428 §3`); `parse_pasv_addr` extracts the last valid 6-integer `h1,h2,h3,h4,p1,p2` tuple (`u8` octets, non-zero port `(p1 << 8) | p2 >= 1024` verified by Blueprint 01's passive bounce guard).
   - `OriginFtpCapabilities` caches `epsv_supported: AtomicBool` per `OriginKey` so an origin returning `500`/`501`/`502` to `EPSV` falls back directly to `PASV` on subsequent chunk leases without wasting an RTT per lease.
   - `parse_mdtm_response` accepts RFC 3659 §2.3 `213 YYYYMMDDHHMMSS` and fractional `213 YYYYMMDDHHMMSS.fff...`, storing the canonical normalized timestamp string + epoch milliseconds. On **every** `open_range` (`offset > 0`), `FtpByteSource` re-queries `SIZE` and `MDTM` on the pooled/new control session and verifies exact equality against `req.expected_size` / `req.if_range` validator (`Err(ErrorCode::ResResourceChanged)` on mismatch or unsupported `SIZE`!).
   - RFC 1738 §3.2.2 URL path decoding splits URL path segments on raw `/` **before** percent-decoding `%2F` / `%20` inside each segment, strips trailing `;type=i` / `;type=a` / `;type=d` parameters (forcing `TYPE I` binary mode unconditionally), and rejects `\r`, `\n`, or `\0` inside decoded segments with `ErrorCode::SecPolicyViolation`.

---

#### 2.4.2 Architectural Trade-Off Matrices (`Wave 3` — `vortex-proto-ftp`)

| Sub-Problem | Option A (Legacy / Naive) | Option B (Intermediate) | Option C (Chosen Architecture) | Why Option C Wins |
| :--- | :--- | :--- | :--- | :--- |
| **FTPS Data-Channel TLS Session Reuse (`C3-020`)** | One shared `Arc<rustls::ClientConfig>` across all sessions: concurrent workers clobber session cache $\rightarrow$ `522` failure on `vsftpd`. | Disable parallel workers (`max_workers = 1`) for all `ftps://` URLs: limits high-RTT FTPS throughput to `1` TCP window. | **Per-Control-Session `ClientConfig` with isolated `ClientSessionMemoryCache::new(4)` + `tokio::try_join!` concurrent `150` + data TLS handshake:** each worker owns its `(control, session_cache)` pair! | `100%` `require_ssl_reuse=YES` compatibility across `N` parallel FTPS range workers with zero handshake deadlock. |
| **Control-Channel Lifecycle Across Range Leases (`C3-019`, `C3-025`)** | Dial + `AUTH TLS` + `USER`/`PASS` + `FEAT` + `TYPE I` + `SIZE` on every `4 MiB` lease, dropping socket on EOF without `226`/`QUIT`: `5–8` RTT penalty per lease + silent `426` corruption! | Single unpooled eternal stream without `ABOR`: dynamic tail splits force full control teardown anyway. | **`BoundedLruMap<FtpPoolKey, VecDeque<PooledControlSession>>` (`45s` idle TTL) + mandatory `226`/`ABOR` drain before check-in + `NOOP` health check:** `0` re-login RTTs across sequential leases! | Cuts per-lease setup from `7 RTTs` to `2 RTTs` (`REST` + `EPSV`/`RETR`), verifies `226` integrity, and feeds live RTT into `WindowedMinFilter`. |

---

#### 2.4.3 Completion Verification, `ABOR`/`QUIT` & `TH-27` Over-Delivery State Machine (`C3-019`)

```rust
// crates/vortex-proto-ftp/src/transfer_stream.rs (extracted <= 290 Prod LOC)
enum FtpStreamMode {
    /// Expects natural server EOF at `expected_bytes` (probes +1 byte for TH-27 over-delivery, then reads 226/250).
    ToEof { expected_bytes: Option<u64> },
    /// Bounded range lease ending before file EOF (sends ABOR + drains 426/226 on completion or cancel).
    BoundedLease { lease_len: u64 },
}

pub struct FtpDataByteStream {
    data_io: Option<FtpDataIo>,          // Plain(TcpStream) | Tls(tokio_rustls::client::TlsStream<TcpStream>)
    control: Option<AuthenticatedFtpSession>,
    pool_return: Weak<FtpControlPoolInner>,
    mode: FtpStreamMode,
    bytes_delivered: u64,
    finalizing: Option<Pin<Box<dyn Future<Output = AppResult<()>> + Send>>>,
}
```

- When `bytes_delivered == expected_bytes` in `FtpStreamMode::ToEof`, `FtpDataByteStream` transitions into `finalizing` once (allocated **at most once per lease** at EOF, **`0` per-chunk allocations** during steady-state `poll_read`!), verifying clean data EOF (`0` extra bytes), reading the `226`/`250` control reply, and returning `AuthenticatedFtpSession` to `FtpControlPool`.
- If `FtpDataByteStream` is dropped mid-stream (worker cancelled or tail split), `Drop` spawns a bounded `2.0s` cleanup task (or synchronously closes sockets if runtime shutting down) that shuts down `data_io`, sends `ABOR\r\n` + `QUIT\r\n` (if unrecoverable), and prevents orphan half-open server processes.

#### 2.4.4 Isolated FTPS Resumption, Concurrent Handshake & RFC 1738/3659 Fidelity (`C3-020`, `C3-023`)

```rust
// crates/vortex-proto-ftp/src/tls_session.rs (extracted <= 185 Prod LOC)
pub struct IsolatedFtpsConfig {
    /// Cloned per control session with its own `ClientSessionMemoryCache::new(4)` (`C3-020`).
    pub connector: tokio_rustls::TlsConnector,
    pub server_name: rustls::pki_types::ServerName<'static>,
}

impl IsolatedFtpsConfig {
    pub fn new_for_control_session(
        root_store: Arc<rustls::RootCertStore>,
        host: &str,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        let cache = rustls::client::ClientSessionMemoryCache::new(4);
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::store(cache);
        // Enable both TLS 1.2 session IDs and TLS 1.3 tickets for maximum FTPS daemon compatibility
        Ok(Self {
            connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
            server_name: parse_server_name(host, trace_id)?,
        })
    }
}
```

#### 2.4.5 Authenticated Control Pool, Happy Eyeballs Dial & FTPS E2E Harness (`C3-024`, `C3-025`)

- **`FtpControlPool` (`C3-025`):** Partitioned by `FtpPoolKey { origin: OriginKey, security_mode: FtpSecurityMode, username_hash: [u8; 32], enforce_public_ip: bool }`, backed by `Mutex<BoundedLruMap<FtpPoolKey, VecDeque<PooledFtpSession>>>` (`max_origins = 128`, `max_idle_per_origin = 4`, `idle_ttl_ns = 45_000_000_000`). Checkout re-validates Blueprint 01's `is_forbidden_ssrf_ip(session.peer_ip)` when `enforce_public_ip == true`, probes stale (`> 15s` idle) control sockets with `NOOP\r\n` (`200`), and records `t_reply - t_cmd` into a per-origin `WindowedMinFilter` (`60s`). Multi-IP DNS results are dialed with RFC 8305 family-interleaved Happy Eyeballs (`250ms` stagger + immediate error advance).
- **Explicit & Implicit FTPS E2E Verification (`C3-024`):** `crates/vortex-proto-ftp/tests/ftps_e2e.rs` implements a deterministic in-process `rustls::ServerConfig` FTPS test server (`ServerSessionMemoryCache::new(32)`) supporting both Explicit (`220` $\rightarrow$ `AUTH TLS` $\rightarrow$ `PBSZ 0` $\rightarrow$ `PROT P`) and Implicit (`ftps://` immediate TLS $\rightarrow$ `220`) modes, asserting `data_tls.1.handshake_kind() == Some(rustls::HandshakeKind::Resumed)` (rejecting non-resumed data channels with `522 Session reuse required`!) across 4 concurrent range workers, `426` mid-stream server abort detection, and `+1 B` `TH-27` over-delivery rejection.

---

#### 2.4.6 Exact File-by-File Surgical Implementation Plan (`Wave 3` — `vortex-proto-ftp`)

| Target File | Current LOC | Projected Prod LOC | Owned Defects Resolved | Surgical Edit Plan (`<= 650` Prod LOC / `<= 80` Fn LOC) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/vortex-proto-ftp/src/client.rs`, `tls_session.rs`, `transfer_stream.rs` & `pool.rs` *(split from `client.rs`)* | `899` *(parent)* | `~360` / `~175` / `~275` / `~230` | **`C3-019`**, **`C3-020`**, **`C3-023`**, **`C3-025`** | Extract `transfer_stream.rs` enforcing `226`/`250` verification on `SIZE`-known files, `+1 B` `TH-27` probe, `426`/`451` propagation, and `ABOR` + TLS `close_notify` + `QUIT` (`C3-019`); extract `tls_session.rs` with per-control-session `ClientSessionMemoryCache`, `tokio::try_join!` `150` + data TLS handshake, and Implicit `ftps://:990` default (`C3-020`); enforce mandatory `SIZE`+`MDTM` resume checks and stateful `EPSV` fallback (`C3-023`); extract `pool.rs` pooling authenticated sessions with `WindowedMinFilter` RTT tracking (`C3-025`). |
| `crates/vortex-proto-ftp/src/protocol.rs` | `705` | `~440` | **`C3-023`** | Harden `PASV` / `EPSV` last-tuple delimiter parsers, fractional `MDTM` timestamp preservation, and RFC 1738 segment-wise `%2F` decoding + `;type=` stripping. |
| `crates/vortex-proto-ftp/src/ssrf.rs` | `532` | `~390` | **`C3-025`** | Upgrade `connect_verified_ftp_socket` from sequential IP loop to RFC 8305 family-interleaved Happy Eyeballs v2 (`FuturesUnordered` + `250ms` stagger + immediate error advance). |
| `crates/vortex-proto-ftp/tests/ftps_e2e.rs` *(NEW integration suite)* | `0` | *(test)* | **`C3-024`** | Add full Explicit (`AUTH TLS`) + Implicit (`ftps://:990`) `rustls` E2E test server enforcing TLS session ticket reuse (`522` on reuse miss), multi-worker range resume, `426` abort failure, and over-delivery rejection. |

---

### 2.5 First-Class `vortex-media` Engine Integration, Lazy `u128` DASH/HLS Streaming & Contract-Verified Muxing (`Wave 3` — `11` IDs)

#### 2.5.1 Mathematical, Streaming, ISO/IEC 23009-1 / RFC 8216 & Muxing Invariants

1. **First-Class `Download` Aggregate & Bounded Supervision Invariant (`C3-036`):**
   - Every media download (HLS, MPEG-DASH, `yt-dlp`-resolved progressive/adaptive tracks, and each selected playlist item) MUST exist as a persisted `Download` row in `DownloadRepository` **before** network I/O begins, supervised under a bounded concurrency semaphore (`MAX_CONCURRENT_MEDIA_JOBS = 4`, configurable via `AppConfig`), indexed in `ActiveMediaJobRegistry: RwLock<HashMap<DownloadId, MediaJobControl>>` (holding a per-job `CancellationToken` wired directly to `EngineControlPort::{pause, cancel, shutdown_gracefully}`), and emitting canonical `DomainEvent` transitions + `10 Hz` `ProgressSnapshotDto` ticks onto Blueprint 02's `DualPlaneEventBus`.

2. **Lazy `O(1)`-RAM `u128`-Rational MPEG-DASH Segment Bound Invariant (`C3-046`, `C3-047`):**
   - An adversarial `< 50 KiB` `.mpd` specifying `mediaPresentationDuration="PT2844H"` (`10,238,400 s`), `timescale="1"`, `duration="1"` previously caused `expand_segment_template` to allocate a `Vec` of `10,238,400` `DashSegment` structs (`> 1.6 GiB` instant OOM crash!).
   - **Closed-Form Pre-Flight Count & Lazy Cursor Invariant:** Before allocating or fetching a single segment, the segment count $N_{\text{rep}}$ of every selected `Representation` is computed in `O(|S|)` time (`|S|` = XML `<S>` element count, bounded by XML depth/node limits) using exact **`u128` integer arithmetic**:
     - Given period duration $D_{P,\text{ms}} \in \mathbb{N}$ (parsed into exact milliseconds without `f64`), `@timescale` $T_s \ge 1$, and `@duration` $d \ge 1$:
       $$D_{\text{ticks}} = \frac{D_{P,\text{ms}} \cdot T_s + 999}{1000}, \qquad N_{\text{template}} = \frac{D_{\text{ticks}} + d - 1}{d} \quad (\text{in }\texttt{u128})$$
     - Given `<SegmentTimeline>` entries $(t_i^{\text{opt}}, d_i, r_i)$ with running timeline cursor $\tau_0 = t_0^{\text{opt}}.\text{unwrap\_or}(\text{pto})$ (`pto` = `@presentationTimeOffset`):
       - If $r_i \ge 0$: count $c_i = (r_i as u128) + 1$, advancing $\tau_{i+1} = \tau_i + c_i \cdot d_i$.
       - If $r_i == -1$ (`ISO/IEC 23009-1 §5.3.9.6.1` repeat-until-bound): let $\tau_{\text{bound}} = t_{i+1}^{\text{opt}}$ if element $i + 1$ carries an explicit `@t`, else $\text{pto} + D_{\text{ticks}}$ (if `MPD@type="static"` has finite period duration; rejected with `ErrorCode::NetMalformedResponse` if unbounded!). For $\tau_{\text{bound}} > \tau_i$:
         $$c_i = \begin{cases} \dfrac{\tau_{\text{bound}} - \tau_i}{d_i} & \text{if } i + 1 < |\mathcal{S}| \text{ (exact next-}\texttt{@t}\text{ alignment)} \\[8pt] \dfrac{(\tau_{\text{bound}} - \tau_i) + d_i - 1}{d_i} & \text{if } i + 1 == |\mathcal{S}| \text{ (final period tail)} \end{cases}$$
     - **Hard Safety Ceiling (`C3-046`):** If $N_{\text{rep}} > 25\_000$ (approx. `27.7 hours` at `4s` segments or `13.8 hours` at `2s` segments) or $\sum_{\text{tracks}} N_{\text{rep}} > 50\_000$, parsing aborts **in `O(1)` memory** with `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`). Valid representations yield segments lazily one window at a time via `DashSegmentCursor` (`sizeof::<DashSegmentCursor>() <= 256 B`), formatting `$Number%0Nd$` with width $N$ clamped strictly to `1..=32` and percent-encoding `$RepresentationID$` path-unsafe bytes per RFC 3986 (`$$` $\rightarrow$ literal `$`).

3. **Bounded `32 MiB` Windowed Segment Assembly & Offloaded In-Place `AES-128-CBC` Invariant (`C3-044`):**
   - Concurrent HLS/DASH segment workers (`concurrency <= 8`) acquire byte permits from a job-scoped (and process-capped) **`Arc<tokio::sync::Semaphore>` (`33_554_432` permits = `32 MiB`)** as response chunks arrive (`TH-27` single-segment ceiling `64 MiB`, throttling concurrency to `1` streaming segment if an unencrypted fMP4 segment exceeds `16 MiB`).
   - Out-of-order completed segments held in the reorder window retain their `OwnedSemaphorePermit` until written sequentially to the track `.part` file and `fsync`/checkpointed — guaranteeing peak buffered segment RAM never exceeds **`32 MiB`** even if segment `#0` stalls while `#1..#7` finish!
   - `AES-128-CBC` decryption converts `Bytes` $\rightarrow$ `Vec<u8>` (`Bytes::into()` is zero-copy when uniquely owned!) and runs `cbc::Decryptor::<aes::Aes128>::new(&key, &iv).decrypt_padded_mut::<cipher::block_padding::Pkcs7>(&mut buf)` inside `tokio::task::spawn_blocking`, freeing Tokio I/O threads and allocating **`0` duplicate plaintext buffers**.

4. **Container-Faithful Muxing & Dynamic `2×` Volume Space Headroom Invariant (`C3-039`, `C3-051`, `C3-052`):**
   - **Genuine Container Semantics (`C3-039`, `C3-051`):**
     - `.opus` audio output MUST invoke `FFmpeg` (`-vn -c:a copy -f opus`) when the source stream is WebM/Matroska (`ebml`) or MP4 (`Opus` in `mp4`), producing valid RFC 7845 `OggS` + `OpusHead` pages.
     - `.mp4` / `.m4v` / `.mov` outputs carrying WebVTT or SRT subtitle inputs MUST pass **`-c:s mov_text`** (with `-metadata:s:s:{i} language={iso639}`) while `.mkv` keeps `-c:s srt` / `-c:s ass` and `.webm` keeps `-c:s webvtt`.
   - **Dynamic `2×` Space Ledger Growth (`C3-052`):** Because `FfmpegMuxer` reads staging track files ($B_{\text{tracks}}$ bytes on disk) while writing the muxed output container ($\approx B_{\text{tracks}}$ bytes on disk) prior to unlinking the staging tracks, peak disk consumption is $2 \cdot B_{\text{tracks}}$. For unknown-size HLS/DASH streams, `MediaSpaceTracker` reserves an initial `64 MiB` quantum via Blueprint 02's `VolumeSpaceLedger::reserve_guarded`, and whenever `written_track_bytes * 2 > reserved_bytes`, calls `space_guard.try_grow_reservation(64 * 1024 * 1024, trace_id)` in `64 MiB` quanta — failing cleanly with `ErrorCode::DiskInsufficientSpace` (`VTX-DISK-001`) *before* exhausting the user's volume!

---

#### 2.5.2 Architectural Trade-Off Matrices (`Wave 3` — `vortex-media`)

| Sub-Problem | Option A (Legacy / Naive) | Option B (Intermediate) | Option C (Chosen Architecture) | Why Option C Wins |
| :--- | :--- | :--- | :--- | :--- |
| **Media Job Lifecycle & UI Surfacing (`C3-036`)** | Detached `tokio::spawn` inside `VortexMediaEngineAdapter` invisible to `DownloadRepository` and `EventBus`: React 19 UI table shows nothing, crashes lose job, un-cancellable! | Separate `media_jobs` SQLite table + custom UI table: duplicates pause/cancel/delete/retry/error-card pipelines across Rust and React 19. | **First-Class `Download` Aggregate in `DownloadRepository` + `MediaJobSupervisor` (`Semaphore(4)`) wired to `EngineControlPort` & `DualPlaneEventBus` (`PostProcessStage::MediaMux`):** unified domain model! | React 19 `VirtualizedDownloadsTable`, `LiveInspectorDrawer`, `VtxErrorCard`, pause/resume/cancel, and crash self-healing work seamlessly out of the box! |
| **MPEG-DASH Segment Expansion (`C3-046`, `C3-047`)** | Eager `Vec<DashSegment>` materialization with `f64` division: `1.6+ GiB` OOM DoS on `< 50 KiB` `.mpd` + off-by-1 segment drift on long VODs. | Cap eager `Vec` at `25,000`: still allocates `~4 MiB` upfront per representation and fails to share multi-period cursor streaming cleanly. | **Closed-Form `u128`-Rational Pre-Flight Count (`<= 25,000` cap) + Lazy `O(1)`-RAM `DashSegmentCursor` Iterator (`< 256 B` state) across Multi-Period Timelines & `<SegmentBase>`:** zero upfront segment `Vec`! | `O(1)` (`< 256 B`) memory regardless of video length, exact ISO/IEC 23009-1 integer tick alignment, and instant `< 10 µs` rejection of billion-segment MPD bombs. |
| **Windowed Segment Buffering & `AES-128` (`C3-044`)** | `8` concurrent workers pushing full segments into unbounded reorder map + sync AES decrypt on Tokio threads: `8 × 20 MiB = 160+ MiB` RAM per track + Tokio latency spikes. | Strict sequential `1`-segment fetch: collapses HLS throughput by `8×` on `80ms` RTT CDNs. | **`32 MiB` Byte-Semaphore Reorder Window + `spawn_blocking` In-Place `decrypt_padded_mut::<Pkcs7>` + Bitset `.ckpt` Segment Resume:** full `8`-way pipelining under hard `32 MiB` RAM cap! | `8×` pipelined CDN throughput, strict `<= 32 MiB` RAM ceiling, zero extra plaintext allocation, and crash-resumable segment progress. |

---

#### 2.5.3 First-Class Media Supervision, Playlists, Subtitles, WebM-to-Opus & Multi-Period Catalogs (`C3-036`, `C3-038`, `C3-039`, `C3-040`)

```rust
// crates/vortex-media/src/supervisor_bridge.rs (NEW <= 285 Prod LOC) (`C3-036`)
pub struct MediaJobSupervisor {
    concurrency_sem: Arc<tokio::sync::Semaphore>, // Default: 4 concurrent media orchestrations
    active_jobs: RwLock<HashMap<DownloadId, ActiveMediaHandle>>,
    download_repo: Arc<dyn DownloadRepository>,
    event_bus: Arc<dyn EventPublisher>,
    clock: Arc<dyn Clock>,
}

struct ActiveMediaHandle {
    cancel: CancellationToken,
    intent: AtomicU8, // Running | Pausing | Cancelling
    join: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
```

- **Playlist & Subtitle Fidelity (`C3-038`):**
  - `MediaInspectResultDto` carries `is_playlist: bool`, `playlist_title: Option<String>`, and `playlist_entries: Vec<MediaPlaylistEntryDto>` (`index`, `entry_id`, `title`, `duration_secs`, `redacted_display_url`, `thumbnail_url`). `dispatch_media_playlist_batch` validates `selected_indices` (`<= 500` batch cap), resolves non-colliding sanitized filenames per item, persists a `Download` aggregate per item, and enqueues them through `MediaJobSupervisor`.
  - Subtitle language matching preserves `"und"` verbatim and resolves requested BCP-47 tags via `match_subtitle_tracks(available, requested_langs)`: exact case-insensitive tag match first (`"en-US"` == `"en-us"`), followed by primary language subtag match (`"en"` matches `"en-US"` / `"en-GB"`; `"ar"` matches `"ar-SA"` / `"ar-EG"`).
- **WebM-to-Opus Remuxing & Header Hygiene (`C3-039`):**
  - When `format_choice` targets `.opus` and the downloaded audio stream container is WebM/Matroska (`1A 45 DF A3`) or fMP4 (`ftyp`), `MediaDownloadOrchestrator` ALWAYS routes through `FfmpegMuxer` with `-f matroska` (or `-f mov`) input and `-vn -c:a copy -f opus` output, producing compliant Ogg Opus.
  - `dedup_media_request_headers` strips caller headers colliding case-insensitively with managed `User-Agent`, `Referer`, `Cookie`, `Authorization`, `Range`, `Host`, or `Accept-Encoding`.
- **Multi-Period DASH & Muxed-Audio HLS (`C3-040`):**
  - `stream_catalog::analyze_dash_mpd` iterates **all** `<Period>` elements, summing period durations (`u128` milliseconds) and pairing `AdaptationSet`/`Representation` continuity across periods by `(mime_type, codecs_prefix, width, height, lang)` into a `MultiPeriodTrackPlan` (when `EXT-X-MAP` or init segments differ per period, periods stage as per-period `.part` files concatenated losslessly via `FFmpeg` `-f concat -safe 0`).
  - `stream_catalog::analyze_hls_master` marks `#EXT-X-STREAM-INF` variants as `has_muxed_audio = true` whenever `CODECS` includes an audio codec (`mp4a.*`, `ac-3`, `ec-3`, `opus`, `vorbis`, `flac`) OR a referenced `AUDIO="<group-id>"` `#EXT-X-MEDIA` rendition has `DEFAULT=YES` and omits `URI` (meaning audio is muxed inside the video transport stream).

#### 2.5.4 Bounded `32 MiB` Segment Streaming & Strict RFC 8216 HLS Parser (`C3-044`, `C3-045`)

```rust
// crates/vortex-media/src/segment_fetcher.rs (`C3-044`)
pub const MEDIA_SEGMENT_WINDOW_BUDGET_BYTES: usize = 32 * 1024 * 1024; // 32 MiB hard RAM ceiling
pub const MAX_SINGLE_MEDIA_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;      // 64 MiB TH-27 guard

pub async fn decrypt_aes128_cbc_in_place(
    ciphertext: Bytes,
    key: zeroize::Zeroizing<[u8; 16]>,
    iv: [u8; 16],
    trace_id: TraceId,
) -> AppResult<Bytes> {
    let mut owned: Vec<u8> = ciphertext.into(); // Zero-copy when refcount == 1!
    tokio::task::spawn_blocking(move || {
        use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
        let pt_len = cbc::Decryptor::<aes::Aes128>::new((&*key).into(), (&iv).into())
            .decrypt_padded_mut::<Pkcs7>(&mut owned)
            .map_err(|_| VortexError::coded(ErrorCode::NetMalformedResponse, trace_id))?
            .len();
        owned.truncate(pt_len);
        Ok(Bytes::from(owned))
    })
    .await
    .map_err(|_| VortexError::coded(ErrorCode::BugInternalIsolated, trace_id))?
}
```

- **RFC 8216 HLS State Machine (`C3-045`):**
  1. `prev_byterange_by_uri: Option<(String, u64 /* next_offset */)>`: `#EXT-X-BYTERANGE:<len>` without `@<offset>` checks `prev_byterange_by_uri.as_ref().filter(|(u, _)| u == &resolved_seg_uri)` and rejects with `ErrorCode::NetMalformedResponse` if absent or pointing to a different URI (`RFC 8216 §4.3.2.2`); `#EXT-X-MAP:URI="...",BYTERANGE="<len>[@<offset>]"` uses `@0` default only when `@<offset>` is omitted on `EXT-X-MAP` (`§4.3.2.5`) without corrupting media segment byte-range offsets.
  2. `seen_first_segment: bool`: encountering `#EXT-X-MEDIA-SEQUENCE` when `seen_first_segment == true` returns `Err(ErrorCode::NetMalformedResponse)` (`§4.3.3.2`).
  3. `parse_hls_attribute_list(line)` uses a state-machine lexer (`Key` $\rightarrow$ `=` $\rightarrow$ `QuotedValue` | `UnquotedValue` $\rightarrow$ `,` | `EOF`) preserving commas inside `"..."` and flushing the final attribute cleanly at `EOF` without trailing comma.
  4. `#EXT-X-DISCONTINUITY` increments `discontinuity_epoch: u32`, capturing any new `#EXT-X-MAP` init segment for that epoch so multi-epoch fMP4 streams stage per-epoch files for clean `FFmpeg` concatenation rather than writing invalid mid-stream `ftyp`/`moov` boxes into a single raw `.mp4` input!

#### 2.5.5 Lazy `O(1)`-Memory `u128`-Rational MPEG-DASH Segment Engine (`C3-046`, `C3-047`)

```rust
// crates/vortex-media/src/dash_segments.rs (<= 390 Prod LOC)
pub const MAX_DASH_SEGMENTS_PER_REPRESENTATION: u128 = 25_000;
pub const MAX_DASH_TOTAL_JOB_SEGMENTS: u128 = 50_000;
pub const MAX_DASH_PRINTF_WIDTH: usize = 32;

#[derive(Debug, Clone)]
pub enum DashAddressingPlan {
    /// `<SegmentBase>` or single `<BaseURL>` On-Demand representation (`C3-047`).
    SingleBase {
        media_url: String,
        init_range: Option<ByteRange>,
        index_range: Option<ByteRange>,
    },
    /// Explicit `<SegmentList>` (`len <= 25,000`).
    ExplicitList {
        init_url: Option<String>,
        segments: Vec<DashExplicitUrl>,
    },
    /// Lazy `O(1)`-memory `<SegmentTemplate>` (`sizeof <= 256 B`, `0` upfront segment Vec!) (`C3-046`, `C3-047`).
    LazyTemplate(DashLazyTemplateCursor),
}

#[derive(Debug, Clone)]
pub struct DashLazyTemplateCursor {
    base_url: String,
    media_template: String,
    escaped_rep_id: String, // RFC 3986 path-segment escaped `$RepresentationID$` (`C3-047`)
    bandwidth: u64,
    start_number: u64,
    presentation_time_offset: u128,
    verified_total_segments: u32, // Pre-verified `<= 25,000` via u128 integer math!
    mode: DashTemplateTickMode,
}
```

#### 2.5.6 `-c:s mov_text` Subtitle Transcoding, Dynamic `2×` Space Ledger & Contract-Verifying Test Shims (`C3-051`, `C3-052`, `C3-053`)

1. **Subtitle Transcoding & WebVTT Normalization (`C3-051`):**
   - `select_subtitle_codec_for_container(output_container: OutputContainer, sub_fmt: SubtitleFormat) -> &'static str`:
     - `OutputContainer::Mp4 | OutputContainer::M4a` + `(WebVtt | Srt | TtmlConvertedSrt)` $\rightarrow$ **`"mov_text"`** (`tx3g` encoder in `ffmpeg-min`);
     - `OutputContainer::Mkv` $\rightarrow$ `"srt"` / `"ass"` / `"webvtt"`;
     - `OutputContainer::Webm` $\rightarrow$ `"webvtt"`.
   - `normalize_segmented_webvtt_chunk(segment_idx: u32, raw: &[u8], out: &mut Vec<u8>)` strips UTF-8 BOM + `WEBVTT[^\n]*\n` + optional `X-TIMESTAMP-MAP[^\n]*\n` header block on `segment_idx > 0`, ensuring a `\n\n` cue separator precedes cue payloads so `FFmpeg`'s `webvtt` demuxer never drops cues or errors on mid-file headers.
   - `MediaFormatChoice::Mp3Best` emits `-vn -c:a copy -f mp3` when source audio codec is already `mp3`, or `-vn -c:a libmp3lame` only if enabled (note: because `ffmpeg-min` is a strict demux/remux + `mov_text` build without GPL/patent audio encoders like `libmp3lame`, `Mp3Best` selects native MP3/M4A/Opus audio streams or remuxes AAC into `.m4a` / Opus into `.opus` cleanly, reporting exact `expected_output_streams = 1`!).
2. **Dynamic `2×` `SpaceReservationGuard` & Isolated Staging (`C3-052`):**
   - Blueprint 02's `SpaceReservationGuard` exposes `pub fn try_grow_reservation(&self, extra_bytes: u64, trace_id: TraceId) -> AppResult<()>` acquiring `VolumeSpaceManager`'s volume mutex and checking `available_disk_bytes >= total_reserved + extra_bytes` atomically.
   - Staging directory `<save_dir>/.vortex_media_<download_id>/` is created via `spawn_blocking` with Blueprint 01's `open_verified_regular_file` handle checks and wrapped in `StagingCleanupGuard` (`Drop` removes all temp `.part`, `.vtt`, `.ffmeta`, and `.mux.tmp` files and removes the empty staging directory).
   - Output target filename passes through `FilenameSanitizer::sanitize_untrusted(raw_title_with_ext)` + `FilenameSanitizer::resolve_collision` (never raw `title.replace(':', "_")` which left `/` and `\` traversal characters intact!).
3. **Contract-Verifying `FFmpeg` / `yt-dlp` Shims & Real `ffmpeg-min` Gate (`C3-053`):**
   - `crates/vortex-media/tests/support/contract_shims.rs` compiles strict verifier shims that **exit non-zero (`exit(2)`)** if:
     - `-nostdin` or `-protocol_whitelist` `file` is missing;
     - Any `-i` argument lacks a preceding explicit `-f <demuxer>` flag or starts with raw `-`;
     - Output ends in `.mp4` with subtitle input `.vtt`/`.srt` and `-c:s mov_text` is missing (replicating real `FFmpeg`'s codec-tag rejection!);
     - Output ends in `.opus` and `-f opus` is missing;
     - Input media track lacks valid container magic bytes (`ftyp` / `1A 45 DF A3` / `OggS` / `0x47` MPEG-TS sync byte) or WebVTT input contains unstripped mid-file `WEBVTT` headers without cue separation;
     - And writes syntactically valid output container headers (`ftypisom...moov`, `OggS...OpusHead`, `1A 45 DF A3`) verified by test assertions, paired with a real `ffmpeg-min` binary integration test whenever `VORTEX_TEST_REAL_FFMPEG_MIN` / CI `ffmpeg-min` artifact is present.

---

#### 2.5.7 Exact File-by-File Surgical Implementation Plan (`Wave 3` — `vortex-media`)

| Target File | Current LOC | Projected Prod LOC | Owned Defects Resolved | Surgical Edit Plan (`<= 650` Prod LOC / `<= 80` Fn LOC) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/vortex-media/src/port_adapter.rs` & `supervisor_bridge.rs` *(NEW)* | `568` / `0` | `~360` / `~280` | **`C3-036`** | Extract `MediaJobSupervisor` persisting every media job in `DownloadRepository`, bounding concurrency (`Semaphore(4)`), wiring per-`DownloadId` `CancellationToken` to pause/cancel/shutdown, and emitting `DomainEvent` + `10 Hz` `ProgressBatch` frames on `DualPlaneEventBus`. |
| `crates/vortex-media/src/port_mapping.rs` & `catalog.rs` | `325` / `638` | `~330` / `~465` | **`C3-038`**, **`C3-039`** | Map `ResolvedPlaylist` entries into `MediaInspectResultDto.playlist_entries` and add batch playlist dispatch; preserve `"und"` subtitle code and add BCP-47 primary-subtag matching (`C3-038`); deduplicate managed HTTP headers, sanitize `[A-Za-z0-9-]{1,16}` subtitle temp filenames, and enforce genuine FFmpeg `-f opus` remuxing for WebM Opus (`C3-039`). |
| `crates/vortex-media/src/stream_catalog.rs` | `648` | `~475` | **`C3-040`** | Aggregate multi-`<Period>` DASH manifests into `MultiPeriodTrackPlan`, support muxed-audio HLS `#EXT-X-STREAM-INF` / `URI`-less `DEFAULT=YES` variants, fix RFC 8216 `#EXT-X-MAP` vs media sequence IV derivation, and sniff container format from codecs/MIME/magic bytes. |
| `crates/vortex-media/src/segment_fetcher.rs` & `hls_crypto.rs` | `550` / `247` | `~435` / `~210` | **`C3-044`** | Enforce `32 MiB` byte-semaphore across concurrent fetch + reorder buffer, `64 MiB` `TH-27` single-segment cap, `spawn_blocking` in-place `AES-128-CBC` `decrypt_padded_mut`, and per-segment `3`-attempt retry + `.ckpt` bitset resume. |
| `crates/vortex-media/src/hls.rs` | `584` | `~460` | **`C3-045`** | Fix `#EXT-X-BYTERANGE` per-URI contiguous offset tracking, reject post-segment `#EXT-X-MEDIA-SEQUENCE`, replace naive `split(',')` with RFC 8216 quoted-attribute lexer, and stage per-epoch init+segments across `#EXT-X-DISCONTINUITY` / `#EXT-X-MAP` changes. |
| `crates/vortex-media/src/dash_segments.rs`, `dash.rs` & `dash_xml.rs` | `373` / `445` / `367` | `~385` / `~370` / `~355` | **`C3-046`**, **`C3-047`** | Replace eager `Vec<DashSegment>` with closed-form `u128` pre-flight count (`<= 25,000` per-rep / `<= 50,000` per-job ceiling) + lazy `O(1)`-RAM `DashLazyTemplateCursor` (`C3-046`); add `<SegmentBase>`, `SegmentTimeline r="-1"` next-`@t` repeat, `presentationTimeOffset`, `%0Nd`/`%u`/`%x` (`N <= 32`) formatting, and RFC 3986-escaped `$RepresentationID$` (`C3-047`). |
| `crates/vortex-media/src/muxer.rs` & `tools/ffmpeg-min-build/build-ffmpeg-min.sh` | `628` / `158` | `~455` / `~165` | **`C3-039`**, **`C3-051`** | Transcode MP4 WebVTT/SRT subtitles via `-c:s mov_text`, normalize multi-segment WebVTT headers, route `.opus` via `-f opus`, fix `Mp3Best` stream count, and synchronize `build-ffmpeg-min.sh` (`mov_text` encoder/decoder, `opus` muxer, `ffmetadata` demuxer/muxer, `file,pipe` protocols only). |
| `crates/vortex-media/src/orchestrator.rs` | `642` | `~470` | **`C3-052`** | Wire dynamic `2×` `SpaceReservationGuard::try_grow_reservation` (`64 MiB` quanta), sanitize titles via `FilenameSanitizer::sanitize_untrusted` + `resolve_collision`, and isolate per-job staging inside `.vortex_media_<id>/` with RAII `StagingCleanupGuard`. |
| `crates/vortex-media/tests/support/contract_shims.rs` & `crates/vortex-media/tests/muxer_and_streaming_contracts.rs` | *(existing stubs)* | *(test)* | **`C3-053`** | Replace permissive `exit(0)` `rustc` shims with strict CLI-flag, `-c:s mov_text`, `-f opus`, WebVTT-cue, and container-magic verifying shims + real `ffmpeg-min` integration assertions. |

---
## 3. Cross-Blueprint Handshake Contracts (`Blueprints 01, 02, 04, 05`)

### 3.1 Upstream Compile-Time Contracts Consumed from Blueprints `01` & `02`

| Upstream Provider | Wave Boundary | Exact Consumed Types, Traits & Functions | Blueprint 03 Consumer Subsystems & Invariant Alignment |
| :--- | :---: | :--- | :--- |
| **Blueprint 01 (`01-SECURITY-AND-ZERO-LEAKAGE`)** | `Wave 1 → 1..3` | `CanonicalUrl::{parse_download, parse_http}`, `OriginKey`, `is_forbidden_ssrf_ip(IpAddr) -> bool`, `FilenameSanitizer::{sanitize_untrusted, resolve_collision}`, `OriginPinnedCredentials::origin_matches`, `BoundedLruMap<K, V>`, `open_verified_regular_file`, `rename_verified_no_overwrite`, `AuthenticatedToolchainBundle` + `RequiredTool`, `ApiError` getters (`err.code()`, `err.trace_id()`, `err.technical_detail()`). | `UrlCanonicalizer` & `ClipboardUrlClassifier` (§2.1.8) consume `CanonicalUrl` (`ftps://` port `990` normalization); `SmartHostProfileCache` (§2.2.4), `HostCircuitBreaker` (§2.3.4), and `FtpControlPool` (§2.4.5) key strictly by `OriginKey` inside `BoundedLruMap<K, V>`; `MediaDownloadOrchestrator` (§2.5.6) sanitizes titles via `FilenameSanitizer::resolve_collision` and opens staging handles via `open_verified_regular_file` + single-tool `RequiredTool::Ffmpeg` verification. |
| **Blueprint 02 (`02-CONCURRENCY-UNSAFE-AND-DURABILITY`)** | `Wave 1..3 → 1..3` | `Clock::{now_unix_ms, monotonic_ns}`, `TraceId` / `DownloadId::from_clock` / `EventId::from_clock`, `ByteRange::new(start, end, trace_id)`, `VolumeSpaceLedger::reserve_guarded` $\rightarrow$ `SpaceReservationGuard`, `DualPlaneEventBus` (`EventRecvOutcome`), `IocpDispatcher`, `TrackedTcpStream` (`SocketMetricsProbe`), `PlatformIntegration::bind_pid_to_kill_on_close_job` $\rightarrow$ `ChildJobGuard`, `PersistenceHandle` (`PersistenceCmd`). | `WindowedMinFilter` (§2.1.7, §2.3.4, §2.4.5), `SlidingWindowSpeed` (§2.1.6), `HierarchicalRateLimiter` (§2.2.3), `SmartHostProfileCache` (§2.2.4), and `HostCircuitBreaker` (§2.3.4) sample `clock.monotonic_ns()` exclusively; `AlignedSlabPool` `Bytes::from_owner` slabs (§2.2.6) feed `IocpDispatcher` zero-copy; `TrackedTcpStream` feeds live `SIO_TCP_INFO` RTTs into `WindowedMinFilter`; `MediaJobSupervisor` (§2.5.3) publishes onto `DualPlaneEventBus`, grows `SpaceReservationGuard` (`2×`), and binds `ffmpeg-min` children to `ChildJobGuard`. |

---

### 3.2 Downstream Compile-Time Contracts Exposed to Blueprints `04` & `05`

#### 3.2.1 Contracts Exposed to Blueprint 04 (React 19 Desktop UI, `tauri-specta` DTOs & MV3 Extension)

```rust
// 1. Unified Media & HTTP/FTP Download Surfacing for React 19 UI (`apps/desktop/ui`)
// Every dispatched media stream or playlist item registers as a `Download` aggregate in
// `DownloadRepository` and emits standard `AppEvent::Domain(...)` + `10 Hz` `AppEvent::ProgressBatch`
// frames onto `DualPlaneEventBus`:
//   - Probing -> Downloading (segment/track byte progress + 512-bin RangeSet occupancy bitmap)
//   - PostProcessing { stage: PostProcessStage::MediaMux } (FFmpeg remux / mov_text stage)
//   - Completed / Paused / NeedsAttention / Failed / Cancelled
// React 19 `VirtualizedDownloadsTable`, `LiveInspectorDrawer`, and `VtxErrorCard` render media
// downloads through the exact same isolated Zustand row selectors as HTTP/FTP downloads!

// 2. End-to-End Playlist Inspection & Batch Dispatch DTOs (`crates/vortex-application/src/media_port.rs`)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaPlaylistEntryDto {
    pub index: u32,
    pub entry_id: String,
    pub title: String,
    pub duration_secs: Option<u32>,
    pub display_url: String, // Redacted via Zero-Leakage URL scrubber
    pub thumbnail_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaBatchDispatchRequestDto {
    pub source_url: String,
    pub selected_indices: Vec<u32>, // Capped at <= 500 items
    pub format_choice: MediaFormatChoice,
    pub subtitle_languages: Vec<String>, // Preserves "und" and BCP-47 primary/regional tags
    pub save_dir: Option<String>,
    pub queue_id: Option<String>,
}

// 3. Non-Split Validated `QueueSchedule` & Cancellable `30s` Post-Action Countdown Events
// - `QueueSchedule` uses `#[serde(try_from = "QueueScheduleWire")]` without `#[serde(alias)]` so
//   `tauri-specta` generates a single clean TypeScript `QueueSchedule` interface (`end_minute_of_day: 1..=1440`).
// - `AppEvent::PostActionCountdown { action: PostCompleteAction, seconds_remaining: u8 }` streams
//   1 Hz countdown ticks to React 19's `PostActionBanner`, cancellable via `cancel_post_action` command until `0s`.
// - `set_download_speed_limit(download_id, bytes_per_sec: Option<u64>)` persists across Pause/Hold.
```

#### 3.2.2 `FfmpegMuxer` ↔ `tools/ffmpeg-min-build/build-ffmpeg-min.sh` 1:1 Capability Matrix (Blueprint 05 Handshake)

Blueprint 05's reproducible LGPLv3/GPLv3-compliant `tools/ffmpeg-min-build/build-ffmpeg-min.sh` (`--disable-everything --disable-network`) MUST enable the exact demuxer, muxer, parser, bitstream filter, codec, and file-only protocol flags exercised by Blueprint 03's `FfmpegMuxer`:

| `FfmpegMuxer` Runtime Operation (§2.5.3, §2.5.6) | Exact `FFmpeg` CLI Invocation Flags | Required `build-ffmpeg-min.sh` `--enable-*` Flags | Explicitly Disabled (`0` Attack Surface) |
| :--- | :--- | :--- | :--- |
| **Local Sandboxed Input Framing** | `-nostdin -y -loglevel error -protocol_whitelist file -f <demuxer> -i file:<./staged_track>` | `--enable-protocol=file,pipe` | `--disable-network`, **drop** `hls`, `dash`, `http`, `https`, `tcp`, `tls`, `crypto` protocols/demuxers (`0` SSRF capability inside `ffmpeg-min.exe`!) |
| **fMP4 / MP4 / M4A / QuickTime Video+Audio Remux** | `-f mov -i ... -c:v copy -c:a copy -movflags +faststart -f mp4` | `--enable-demuxer=mov,aac,ac3,eac3,flac,mp3,wav,concat` · `--enable-muxer=mp4,mov,ipod,adts,flac,mp3,wav` · `--enable-bsf=aac_adtstoasc,vp9_superframe,av1_metadata,h264_mp4toannexb,hevc_mp4toannexb` | All video encoders (`libx264`, `libx265`, `libvpx`, `libaom`) remain disabled (`0` video transcoding bloat) |
| **WebM / Matroska & Genuine WebM-to-Ogg `.opus` Remux** | `-f matroska -i ... -vn -c:a copy -f opus` (or `-f webm` / `-f matroska`) | `--enable-demuxer=matroska,ogg` · `--enable-muxer=matroska,webm,ogg,opus` · `--enable-parser=opus,vorbis,vp8,vp9,av1,h264,hevc,aac,mpegaudio,flac` | No `libopus` audio re-encoder needed (lossless packet remux from Matroska/MP4 into Ogg Opus `OpusHead`) |
| **MPEG-TS HLS Discontinuity / Multi-Period Concat** | `-f mpegts -i ...` and `-f concat -safe 0 -protocol_whitelist file -i ...` | `--enable-demuxer=mpegts,concat` · `--enable-muxer=mpegts` | No remote `concat` URLs permitted (`-protocol_whitelist file`) |
| **MP4 Timed-Text Subtitle Transcoding & Chapters** | `-f webvtt` / `-f srt` / `-f ffmetadata` $\rightarrow$ `-c:s mov_text` (for `.mp4`) or `-c:s srt` / `-c:s webvtt` (for `.mkv`/`.webm`) | `--enable-demuxer=webvtt,srt,ass,ttml,ffmetadata` · `--enable-muxer=srt,webvtt,ass,ffmetadata` · **`--enable-decoder=webvtt,srt,subrip,ass,ssa,mov_text,ttml`** · **`--enable-encoder=mov_text,srt,subrip,webvtt,ass,ssa`** | `libass` / `freetype` rasterization filters remain disabled (pure text/timed-text packet transcoding only) |

- **Criterion Benchmark & `<= 650` Prod LOC Handshake with Blueprint 05:** Blueprint 05's `tools/bench` adds Criterion microbenchmarks over Blueprint 03's `RangeSet::insert` (`4,096` intervals), `WindowedMinFilter::observe`, `QueuePriorityHeap` `2×` compaction, `AlignedSlabPool` `Bytes::from_owner` round-trip, and `DashLazyTemplateCursor` creation (`PT2844H` rejected in `< 10 µs`), while `tools/arch-check` enforces the `<= 650` Prod LOC and `<= 80` Fn LOC ceilings established in `§2.1.9`, `§2.2.7`, `§2.3.6`, `§2.4.6`, and `§2.5.7`.

---

## 4. Red → Green Regression Test Matrix (`47 / 47` Owned `P0` & `P1` Defects)

Every owned **`P0 Critical` (`6`)** and **`P1 High` (`41`)** defect (**`47 / 47` total**) is gated by a mandatory deterministic **Red → Green** automated test specification below using `FakeClock`, `tokio::time::pause()`, in-process HTTP/1.1, HTTP/2, and Explicit/Implicit FTPS servers, and contract-verifying media shims (**zero wall-clock `sleep` timing flakiness**). The remaining `17` owned `P2 Medium` performance, `proptest`, and hygiene defects are verified by the dedicated module unit/`proptest`/throughput suites in Section 2 and the Wave exit gates in Section 5.

### 4.1 Wave 1 Regression Specifications (`10` Tests: `2 P0`, `8 P1`)

| Test ID | Defect ID | Severity | Target Crate & Test File | Deterministic Adversarial Input (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W1-R3-01`** | **`C1-034`** | `P0` | `crates/vortex-domain/src/value_objects/checksum.rs` | Pass (1) a 2-line `SHA256SUMS` paste `"<64hex_wrong_file>  other.iso\n<64hex_target>  ubuntu.iso"` to `Checksum::parse_user_input`, (2) `"<64hex> *ubuntu.iso"`, and (3) OpenSSL `"SHA2-256(ubuntu.iso)= <64hex>"`. | (1) Multi-line input fails closed with `Err(ErrorCode::SecPolicyViolation)` (never binding `other.iso`'s hash!); (2) & (3) parse cleanly to `ChecksumAlgorithm::Sha256` with exact 32-byte digest. |
| **`W1-R3-02`** | **`C1-035`** | `P0` | `crates/vortex-domain/src/value_objects/validators.rs` | (1) Baseline probe stores `ETag: W/"weak-1"` or `Last-Modified` aged only `10s` (`Date - LM = 10s < 60s`); (2) Baseline stores strong `ETag: "v1"`, then `206` resume response omits `ETag` (or returns `W/"v1"`). | (1) `select_if_range` returns `None` and `verify_resume_continuity` rejects range resume with `Err(ErrorCode::ResResourceChanged)`; (2) Validator disappearance and strong-to-weak downgrade both return `Err(ErrorCode::ResResourceChanged)`. |
| **`W1-R3-03`** | **`C1-045`** | `P1` | `crates/vortex-domain/src/download/segment_map.rs` | Assign worker `W1` `[0, 10 MiB)`; attempt out-of-order `commit_chunk(W1, [2 MiB, 4 MiB))` while `cursor == 0`; then commit `[0, 2 MiB)`, split at `6 MiB`, and call `abort_and_reclaim_worker(W1)`. | Out-of-order `[2 MiB, 4 MiB)` returns `Err(ErrorCode::BugInternalIsolated)` leaving `cursor == 0`; after `[0, 2 MiB)` commit + `6 MiB` split (`active_lease_end == 6 MiB`), `abort_and_reclaim_worker(W1)` preserves `[0, 2 MiB)` in `completed` and returns exact `[2 MiB, 6 MiB)` to `unassigned_gaps`. |
| **`W1-R3-04`** | **`C1-046`** | `P1` | `crates/vortex-domain/src/download/fsm.rs` | (1) Apply `Fail`, `Pause`, `Cancel`, and `ScheduleRetry` to a `Completed` `Download`; (2) Apply `BeginProbe` and `Pause` to a `NeedsAttention` `Download`; (3) Apply `CompleteProbe { supports_range: false, total_size: Some(8 MiB) }` after an earlier `supports_range: true` probe. | (1) Every mutating command on `Completed` returns `Err(ErrorCode::SecPolicyViolation)` leaving state `Completed`; (2) `NeedsAttention` transitions cleanly to `Probing` / `Paused`; (3) `download.supports_range` updates to `false` in lockstep with `SegmentMap`. |
| **`W1-R3-05`** | **`C1-049`** | `P1` | `crates/vortex-domain/src/segmentation.rs` | (1) Evaluate `worth_splitting` on a stalled worker (`v_slow = 0 B/s`, `remaining = 8 MiB`, `v_new = 4 MiB/s`); (2) Compute split offset for `v_slow = 1 MiB/s`, `v_new = 3 MiB/s` on `[0, 16 MiB)`; (3) Call `align_up_64kib(u64::MAX - 10)` and `initial_worker_stagger_ms(0..32)`. | (1) Returns `true` (`t_saved = inf`); (2) Split offset lands at `align_up_64kib(4 MiB)` (`25%` for `1 MiB/s` slow worker, `75%` for `3 MiB/s` fast worker, NOT `50%/50%`); (3) `align_up_64kib` saturates to `u64::MAX & !0xFFFF` without panic, and all 32 workers get low-discrepancy phases in `0..120ms`. |
| **`W1-R3-06`** | **`C1-054`** | `P1` | `crates/vortex-domain/src/concurrency/min_filter.rs` | Using `FakeClock`, observe base `RTT = 20_000 µs` at `t = 0s`, then feed queued `RTT = 45_000 µs` every `1s` for `t = 1s..59s` (crossing `15s`, `30s`, and `45s` quarter-windows), then advance to `t = 61s`; also inject a single `500_000 µs` OS spike into `RttEwma` and sweep delay inflation `g` across `5ms`. | `WindowedMinFilter::current_min()` stays **`20_000 µs` continuously through `t = 59s`** (zero `15s` premature reset!) and promotes to `45_000 µs` only at `t = 61s`; single spike is capped at `4x` baseline and delay pressure $\psi(g)$ ramps smoothly with zero discontinuous step cliff. |
| **`W1-R3-07`** | **`C1-055`** | `P1` | `crates/vortex-domain/src/concurrency/controller.rs` | (1) Reach `SteadyCruise` at `N = 4` (`hard_cap = 16`), then double mock link capacity across `15` ticks while delay stays flat; (2) Trigger `ProbeBw` to `N = 5` while keeping `actual_active_workers = 4` (unspawned); (3) Inject HTTP `429` (`ErrorCode::NetRateLimited`) while user rate limit is active. | (1) Periodic `ProbeBw` unlocks `SteadyCruise` and scales `4 -> 8+`; (2) Unspawned worker (`active < target`) does NOT trigger false gain-failure rollback; (3) `429` triggers immediate `AimdBackoff` multiplicative decrease even under active user rate limit and resets `cruise_baseline_bps`. |
| **`W1-R3-08`** | **`C1-056`** | `P1` | `crates/vortex-domain/src/queue/priority_heap.rs` | Push `16` items into `QueuePriorityHeap`, then execute `5,000` cycles of `push_with_seq` + `remove` on a single churned `DownloadId`, test duplicate `push_with_seq` of an already-live ID, test `next_seq == u64::MAX`, and call `drain_all()`. | Tombstone compaction keeps `heap.len() <= 64` (`O(1)` memory, NOT `5,016`); duplicate push is idempotent; `u64::MAX` rebaselines sequence numbers cleanly without wrap-around inversion; `drain_all()` yields items in strict `(priority DESC, seq ASC)` order. |
| **`W1-R3-09`** | **`C1-057`** | `P1` | `crates/vortex-domain/src/queue/schedule.rs` | Configure `FakeClock` with `UTC+02:00` / DST `UTC+03:00` rule and evaluate `QueueSchedule { start: 22*60, end: 1440, days_mask: MON }` at `23:30` local (`20:30` UTC) and `00:00` next day; also deserialize `days_mask: 0` and `end_minute_of_day: 1441`. | `end == 1440` evaluates `true` at `23:30` local DST time (and `false` at `23:30` UTC when local is `02:30` next day); `days_mask == 0` and `end > 1440` fail deserialization deterministically. |
| **`W1-R3-10`** | **`C1-090`** | `P1` | `crates/vortex-application/src/media_use_cases.rs` | Dispatch `dispatch_media_download` with `format_choice = MediaFormatChoice::AudioOnlyOpus` (and `Mp3Best`) with `save_dir = None`, and separately with `save_dir = Some("\\\\evil-smb\\share")` and `Some("..\\..\\Windows")`. | Audio formats route to `CategoryId::AUDIO` (`Music/` subfolder, NOT `Video/`) and create a persisted `Download` row in `DownloadRepository` prior to `media_engine.dispatch`; UNC and `..` traversal `save_dir` inputs fail closed with `Err(ErrorCode::SecPolicyViolation)`. |

---

### 4.2 Wave 2 Regression Specifications (`13` Tests: `1 P0`, `12 P1`)

| Test ID | Defect ID | Severity | Target Crate & Test File | Deterministic Adversarial Input (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W2-R3-01`** | **`C2-003`** | `P1` | `crates/vortex-engine/src/rate_limiter.rs` | Set `1 MiB/s` limit on `FakeClock`; stall Thread A right before bucket mutex acquisition at `t = 0`, let Thread B acquire at `t = 100ms` draining tokens and setting `last_refill_ns = 100ms`, then let Thread A enter critical section. | Thread A samples `clock.monotonic_ns()` **under** the mutex (`max(100ms, 100ms) -> dt = 0`), minting **`0` phantom tokens** and waiting accurately until `t > 100ms`. |
| **`W2-R3-02`** | **`C2-004`** | `P1` | `crates/vortex-engine/src/rate_limiter.rs` | Configure `Global = 512 KiB/s` (`burst = 128 KiB`), `Queue = 256 KiB/s` (`burst = 64 KiB`), `Download = 0` (unlimited) and call `acquire_guarded(..., requested = 2 MiB)`; also test partial tier exhaustion where `Global` has `64 KiB` and `Queue` has `0 B`. | Single acquire clamps cleanly to `64 KiB` (`min_burst`) instead of hanging forever; when `Queue` has `0 B`, `Global` retains its full `64 KiB` (`0` partial-tier token leak across failed multi-tier check). |
| **`W2-R3-03`** | **`C2-005`** | `P1` | `crates/vortex-engine/src/rate_limiter.rs` & `supervisor.rs` | Set per-download limit `500 KiB/s` on `D1`, pause `D1` (and trigger metered `Hold`), then resume `D1` and measure throughput; finally cancel `D1` and inspect internal `TierMap` / `configured_caps` len. | Resumed `D1` remains strictly capped at `500 KiB/s` (`<= 520 KiB/s`); cancelling `D1` purges `D1` from both `TierMap` and `configured_caps` (`len == 0`). |
| **`W2-R3-04`** | **`C2-010`** | `P1` | `crates/vortex-engine/src/host_capability.rs` | Record `max_concurrency = 2` on `https://cdn.example:443`, query `https://cdn.example:8443` and `http://cdn.example:80`, touch `:443` across `1,030` distinct origin insertions, then send one transient `206` vs a sustained `2.5s` 3-stream Half-Open probe on `FakeClock`. | `:8443` and `http://:80` remain uncapped (distinct `OriginKey`); `O(1)` access-ordered `BoundedLruMap` retains hot `:443` entry across `1,030` evictions; single `206` keeps `cap == 2`, while sustained `>= 2.0s` 3-stream probe clears the cap. |
| **`W2-R3-05`** | **`C2-016`** | `P0` | `crates/vortex-engine/src/worker/endgame.rs` | Stall `victim` worker at `15 MiB` of a `16 MiB` download (`1 MiB` tail), spawn End-Game `hedge` worker delivering `[15 MiB, 16 MiB)` rapidly while `victim` later wakes and tries to emit `[15 MiB, 15.5 MiB)`; separately inject `panic!("boom")` inside `hedge`. | `hedge` first-chunk arrival cancels `victim_cancel` immediately; `SparseFileSink` records **`0` overlapping byte writes** and `SpaceReservationGuard` consumes **exact `16 MiB`** (`0` double-deduction); `hedge` panic is caught at `JoinSet` (`ErrorCode::BugInternalIsolated`) and `victim` finishes `16 MiB` cleanly. |
| **`W2-R3-06`** | **`C2-018`** | `P1` | `crates/vortex-engine/src/supervisor_scheduler.rs` | Arm `PostCompleteAction::Shutdown`: (1) manually call `stop_queue("night")` while `"main"` finishes; (2) let `"main"` finish with `1` `Failed` download; (3) let all queues finish cleanly, advance `29s` on `FakeClock`, call `cancel_post_action()`; (4) let countdown reach `0s`. | (1) & (2) Countdown NEVER arms (`0` countdown events); (3) `cancel_post_action()` at `t = 29s` aborts poweroff (`0` platform shutdown calls); (4) At `0s`, `PersistenceActor` flush + WAL checkpoint completes **strictly before** `platform.execute_post_action`. |
| **`W2-R3-07`** | **`C2-019`** | `P1` | `crates/vortex-engine/src/scheduler.rs` & `supervisor_scheduler.rs` | Call `upsert_queue` on `"main"` with `tracks_global_limit: false`; start active download `D1` in queue `"fast"` (`10 MiB/s`), call `assign_download_queue(D1, "slow")` (`256 KiB/s`), then call `delete_queue("slow")`. | `"main"` retains `tracks_global_limit == true`; live `D1` actor immediately switches rate-limiter bucket to `"slow"` (`256 KiB/s`) within 1 chunk; deleting `"slow"` re-keys `D1` to `"main"` in `download_to_queue` with `total_active` invariant intact. |
| **`W2-R3-08`** | **`C2-021`** | `P1` | `crates/vortex-engine/src/worker/scaling.rs` | Run `16` active workers finishing `2 MiB` leases simultaneously when `BBRv3` steps `desired_workers` down from `16 -> 15`; then drop `3` workers via transient EOF leaving `12 < 15` with `64 MiB` remaining. | Atomic CAS `fetch_update` retires **strictly `1` worker** (`15` remain active — zero `16 -> 1` collapse!); next `500ms` scaling tick replenishes the `3`-worker deficit back to `15`. |
| **`W2-R3-09`** | **`C2-023`** | `P1` | `crates/vortex-engine/src/worker/session.rs` | (1) Buffer `1.5 MiB` in `Worker #0` probe pump during Wave-1-to-Wave-2 split; (2) Drop TCP mid-stream on `Worker #0` (`NetConnectionLost`); (3) Return `403` expired signed URL (`ErrorCode::ResLinkExpired`) on `Worker #2`. | (1) `100%` of `Worker #0` buffered bytes commit with zero gap/re-fetch; (2) `Worker #0` retries transient `NetConnectionLost` symmetrically instead of aborting session; (3) `ResLinkExpired` transitions download to `NeedsAttention` without recording a false host concurrency cap. |
| **`W2-R3-10`** | **`C2-024`** | `P1` | `crates/vortex-engine/src/worker/scaling.rs` | Set `AppConfig.max_connections_per_download = 6` and `host_cap = 6`, run Half-Open probe check, then dynamically update `ConfigPort` to `max_connections_per_download = 4` while active, and inject `429` into `AimdBackoff`. | Half-Open probe never exceeds `hard_cap` (`<= 6`); live `ConfigPort` update scales active session down to `4` within `500ms`; `AimdBackoff` recovers cleanly after cooldown using `60s` `WindowedMinFilter` RTT samples. |
| **`W2-R3-11`** | **`C2-025`** | `P1` | `crates/vortex-engine/src/worker/scaling.rs` | (1) Single-IP origin `203.0.113.10` drops throughput to `20 KiB/s` across workers; (2) Multi-IP origin (`203.0.113.10` at `10 MiB/s`, `203.0.113.11` at `50 KiB/s`) runs for `2.5s`, then advance `FakeClock` `+61s`. | (1) Single-IP origin records **`0` quarantined IPs** (never self-blackholes!); (2) Multi-IP session quarantines `203.0.113.11`, retires its degraded socket without pooling, reconnects onto `.10`, and expires the quarantine cleanly at `+61s`. |
| **`W2-R3-12`** | **`C2-033`** | `P1` | `crates/vortex-engine/src/worker/range_loop.rs` | Download a `32 MiB` file over HTTP/1.1 (`max_chunk_lease_bytes = 2 MiB`, `4` workers = `16` leases) against an instrumented HTTP/1.1 Keep-Alive server counting `accept()` TCP connections; also test server sending `2 MiB + 1 B` on a `2 MiB` `206` lease. | Trailing `None`-EOF drain poll reuses the `4` TCP connections across all `16` leases (**`accept_count == 4`**, `100%` Keep-Alive reuse!); `2 MiB + 1 B` over-delivery fails closed with `Err(ErrorCode::NetMalformedResponse)`. |
| **`W2-R3-13`** | **`C2-037`** | `P1` | `crates/vortex-engine/src/worker/range_loop.rs` | Run `4` HTTP/2 workers at `hard_cap = 4`; cross `85%` lease threshold on all `4` workers simultaneously, then cancel `Worker #2` while its prefetch dial is in flight under a `1 MiB/s` rate limit. | `active_workers + active_prefetches` never exceeds `4` (`0` over-cap dials); cancelling `Worker #2` aborts any armed prefetch via `AbortOnDropHandle` immediately and `RatePermitGuard` refunds unused tokens. |

---

### 4.3 Wave 3 Regression Specifications (`24` Tests: `3 P0`, `21 P1`)

| Test ID | Defect ID | Severity | Target Crate & Test File | Deterministic Adversarial Input (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`W3-R3-01`** | **`C3-004`** | `P1` | `crates/vortex-net/src/connector/h2_pool.rs` | Connect `ReqwestByteSource` / `TransportPool` to an in-process raw `h2::server` recording the client's initial `SETTINGS_INITIAL_WINDOW_SIZE` and connection `WINDOW_UPDATE` frames before sending `12 MiB` without RTT BDP-ping rounds. | Client advertises **`SETTINGS_INITIAL_WINDOW_SIZE = 16_777_216` (`16 MiB`)** and connection window **`67_108_864` (`64 MiB`)** on handshake frame #1 (NOT `65,535`), streaming all `12 MiB` in RTT #1 without window stall. |
| **`W3-R3-02`** | **`C3-005`** | `P1` | `crates/vortex-net/src/connector/h2_pool.rs` & `client.rs` | (1) Fire `16` concurrent cold HTTP/2 `open_range` requests to the same `OriginKey`; (2) Hold `4` response bodies open and inspect `active_streams`; (3) Inject server `GOAWAY` on pooled H2 connection; (4) Serve `302` HTTP/1.1 redirect with a `4 KiB` body. | (1) Single-flight cold dial opens **strictly `1` TCP+TLS socket** (`accept_count == 1`); (2) `active_streams == 4` until body streams drop; (3) `GOAWAY` evicts dead H2 handle and succeeds transparently on fresh retry; (4) `4 KiB` `302` body is drained and HTTP/1.1 socket returns to Keep-Alive pool. |
| **`W3-R3-03`** | **`C3-007`** | `P1` | `crates/vortex-net/src/probe_pump.rs` | Serve a `128 MiB` stream in `1 MiB` chunks to `probe_and_stream` while the consumer pauses reading after chunk `0`; inspect buffered bytes, call `set_stop_offset(2 MiB)` reading remaining chunks, then drop `BufferedProbeStream` early. | Background pump blocks cleanly at **`<= 16 MiB`** (`16` × `1 MiB` permits, never `128 MiB`); `set_stop_offset(2 MiB)` stops delivery at exact byte `2_097_152`; dropping stream aborts pump task immediately via `AbortOnDropHandle`. |
| **`W3-R3-04`** | **`C3-009`** | `P1` | `crates/vortex-net/src/headers.rs` | Build outbound HTTP/1.1 and HTTP/2 requests for `"https://cdn.example/file.bin#secret_frag"` with caller custom headers `{"Host": "spoof.test", "Range": "bytes=0-1", "Connection": "keep-alive", "Keep-Alive": "timeout=5", "Transfer-Encoding": "chunked", "X-Custom": "ok"}`. | Outbound URI `:path` is `"/file.bin"` (`0` `#secret_frag`); `Host`, duplicate `Range`, `Connection`, `Keep-Alive`, and `Transfer-Encoding` are stripped while `"x-custom": "ok"` is preserved; H2 frame validation passes RFC 9113 §8.2.2 cleanly. |
| **`W3-R3-05`** | **`C3-010`** | `P1` | `crates/vortex-net/src/resilience.rs` | (1) Record `10` consecutive `404` / `416` responses on `https://cdn.example:443`; (2) Record `5` `503` responses on `:443`, verify `:8443` is unaffected, advance `FakeClock` past `Open` cooldown into `HalfOpen`, and fire `8` concurrent requests. | (1) `404`/`416` keep breaker **`Closed`**; (2) `:443` trips `Open` while `:8443` stays `Closed`; in `HalfOpen`, **strictly `1` trial request** is admitted via CAS while the other `7` do not stampede the recovering origin. |
| **`W3-R3-06`** | **`C3-011`** | `P1` | `crates/vortex-net/src/metrics.rs` | Feed `25_000 µs` RTT at `t = 0s` into `vortex-net` transport metrics, followed by `80_000 µs` samples at `t = 16s`, `32s`, and `48s` on `FakeClock`. | `vortex-net` delegates to `vortex_domain::concurrency::WindowedMinFilter` (`60s`), reporting **`min_rtt_us == 25_000`** at `t = 16s, 32s, 48s` (eliminating the `15s` collapse bug). |
| **`W3-R3-07`** | **`C3-012`** | `P1` | `crates/vortex-net/src/digest.rs` | (1) `200 OK` with both `Content-Digest: sha-256=:<wrong_gzip_b64>:` and `Repr-Digest: sha-256=:<unpadded_identity_b64>:`; (2) `206 Partial Content` (`bytes 0-1023/4096`) carrying `Content-Digest: sha-256=:<chunk_b64>:`. | (1) `Repr-Digest` wins over `Content-Digest` and unpadded Base64 decodes cleanly to the 32-byte identity SHA-256; (2) Partial `206` digest is ignored (`None`), preventing whole-file hash mismatch. |
| **`W3-R3-08`** | **`C3-013`** | `P1` | `crates/vortex-net/src/headers.rs` | Parse (1) `Content-Disposition: attachment; filename="fallback \"old\".bin"; filename*=UTF-8''%D9%85%D9%84%D9%81%202026.iso`, (2) `Retry-After: Wed, 21 Oct 2026 07:28:05 GMT` (`now = 07:27:05 GMT`), and (3) `206` headers with `ETag: "strong-206"`. | (1) Selects RFC 8187 UTF-8 `"ملف 2026.iso"` (and unescapes `\"` when `filename*` is absent); (2) Computes exact `retry_after_ms == 60_000`; (3) Extracts `"strong-206"` into `ResumeValidators`. |
| **`W3-R3-09`** | **`C3-014`** | `P1` | `crates/vortex-net/src/error_classify.rs` | (1) Serve `403` with `Content-Encoding: gzip` compressing `<Error><Code>RequestTimeTooSkewed</Code></Error>`; (2) Serve `403` `text/html` containing `"clock skew blog post"` without XML `<Code>`; (3) Serve `403` gzipped `<Error><Code>ExpiredToken</Code></Error>` and `429`. | (1) Gzip-decompressed XML classifies as `ErrorCode::AuthClockSkew`; (2) HTML page does NOT misfire `AuthClockSkew` (`AuthRequired` / `ResLinkExpired` per status/headers); (3) `ExpiredToken` maps to `ErrorCode::ResLinkExpired` and `429` to `ErrorCode::NetRateLimited`. |
| **`W3-R3-10`** | **`C3-019`** | `P0` | `crates/vortex-proto-ftp/src/transfer_stream.rs` | Mock FTP server reports `SIZE -> 213 4096`: (1) sends `4096` bytes on data socket, closes data socket, then writes `426 Transfer aborted: disk read error\r\n` on control socket; (2) sends `4097` bytes (`+1 B` `TH-27` over-delivery); (3) client cancels bounded `2048 B` lease at byte `2048`. | (1) Control `426` fails transfer with `Err(ErrorCode::NetConnectionLost)` (NEVER returning `Ok`!); (2) `+1 B` fails with `Err(ErrorCode::NetMalformedResponse)`; (3) Client sends `ABOR\r\n`, drains reply, and sends `QUIT\r\n` on teardown. |
| **`W3-R3-11`** | **`C3-020`** | `P1` | `crates/vortex-proto-ftp/src/tls_session.rs` & `tests/ftps_e2e.rs` | Spawn `4` concurrent FTPS workers against an FTPS server that (a) waits for `RETR` before starting data-socket TLS `ServerHello` AND (b) enforces `data_session_id == control_session_id` (`require_ssl_reuse=YES`); also parse `ftps://files.example/a.bin` default port. | `CanonicalUrl` / `FtpByteSource` defaults `ftps://` to port `990`; each worker's isolated `ClientSessionMemoryCache` resumes its own control TLS session (`4 / 4` workers succeed with `0` `522` cross-session collisions and `0` `RETR`/TLS handshake deadlocks). |
| **`W3-R3-12`** | **`C3-023`** | `P1` | `crates/vortex-proto-ftp/src/protocol.rs` | Test (1) `227 Entering (1,2) Passive (198,51,100,7,8,77)` & `229 Extended (~~~2125~)`, (2) `EPSV -> 502` stateful fallback across 2 leases, (3) `213 20261221041530.789` fractional `MDTM` + changed `MDTM` on `REST 1024`, and (4) URL `/dir/a%2Fb.bin;type=i`. | (1) Extracts `(198.51.100.7, 2125)` and `2125`; (2) Lease 2 skips `EPSV` directly to `PASV`; (3) Preserves `.789` and rejects changed `MDTM`/`SIZE` on resume with `Err(ErrorCode::ResResourceChanged)`; (4) `CWD dir` + `RETR a/b.bin` with `;type=i` stripped. |
| **`W3-R3-13`** | **`C3-024`** | `P1` | `crates/vortex-proto-ftp/tests/ftps_e2e.rs` | Run full end-to-end `4`-worker segmented download + pause/resume against both Explicit (`ftp://` + `AUTH TLS`) and Implicit (`ftps://` TLS-on-connect) `rustls` servers verifying SHA-256 of a `16 MiB` payload. | Both Explicit and Implicit FTPS suites complete `16 MiB` with `100%` data-channel TLS session resumption, verified `226` replies, pooled control-session reuse, and exact SHA-256 integrity. |
| **`W3-R3-14`** | **`C3-036`** | `P0` | `crates/vortex-media/tests/first_class_supervision.rs` | Dispatch `6` concurrent HLS media downloads (`MAX_CONCURRENT_MEDIA_JOBS = 4`), subscribe to `DualPlaneEventBus`, inspect `DownloadRepository::find_by_id`, and invoke `EngineControlPort::cancel(id_2)` mid-stream. | All `6` jobs exist immediately in `DownloadRepository`; at most `4` run concurrently while `2` queue cleanly; `DualPlaneEventBus` receives `DownloadStarted`, `10 Hz` `ProgressBatch`, `PostProcessingStarted`, and `DownloadCompleted`; `cancel(id_2)` aborts `id_2` in `< 100ms` and cleans its staging dir. |
| **`W3-R3-15`** | **`C3-038`** | `P1` | `crates/vortex-media/src/port_mapping.rs` & `catalog.rs` | (1) Inspect a 5-video `yt-dlp` playlist JSON and call `dispatch_media_playlist_batch` with `selected_indices = [0, 2, 4]`; (2) Inspect tracks with subtitle languages `["und", "en-US", "ar-EG"]` and request `["und", "en", "ar"]`. | (1) `MediaInspectResultDto.playlist_entries.len() == 5` and batch dispatch creates `3` tracked `Download` items; (2) `"und"` survives round-trip intact and BCP-47 primary subtags `"en"` / `"ar"` match `"en-US"` and `"ar-EG"`. |
| **`W3-R3-16`** | **`C3-039`** | `P1` | `crates/vortex-media/src/muxer.rs` & `catalog.rs` | Dispatch `AudioOnlyOpus` download whose resolved audio track is a WebM (`1A 45 DF A3` EBML) Opus stream, passing custom headers `{"user-agent": "dup", "Referer": "dup"}` and subtitle language `"en/../../evil"`. | Orchestrator remuxes WebM input through `FFmpeg` (`-vn -c:a copy -f opus`) producing output starting with `OggS` + `OpusHead` magic bytes (NOT raw WebM EBML!); duplicate managed headers are stripped and invalid subtitle tag characters are sanitized/rejected. |
| **`W3-R3-17`** | **`C3-040`** | `P1` | `crates/vortex-media/src/stream_catalog.rs` | Parse (1) a 3-`<Period>` MPEG-DASH VOD `.mpd` (`3 × 10s = 30s`), (2) an HLS master playlist with `#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a1",DEFAULT=YES` (no `URI`) + `#EXT-X-STREAM-INF:...,AUDIO="a1"`, and (3) HLS `#EXT-X-KEY:METHOD=AES-128` without explicit `IV` + `#EXT-X-MAP`. | (1) Aggregates all `3` periods (`total_duration == 30s`, `3` period track plans instead of truncating at `10s`); (2) Variant is classified `has_muxed_audio == true` (`0` missing-URI error); (3) Segment IVs follow big-endian `media_sequence + idx` per RFC 8216 §5.2. |
| **`W3-R3-18`** | **`C3-044`** | `P1` | `crates/vortex-media/src/segment_fetcher.rs` | Stall segment `#0` of an `8`-worker encrypted HLS stream while segments `#1..#15` (`4 MiB` each = `60 MiB`) serve rapidly; inject `1` transient `503` on segment `#3`, then pause at segment `#8` and resume. | `32 MiB` byte semaphore blocks workers `#9+` so buffered reorder RAM stays **strictly `<= 32 MiB`**; `AES-128-CBC` runs in-place on `spawn_blocking`; segment `#3` succeeds on retry; resume skips segments `#0..#7` via `.ckpt` bitset. |
| **`W3-R3-19`** | **`C3-045`** | `P1` | `crates/vortex-media/src/hls.rs` | Parse HLS playlist with: (1) `#EXT-X-MAP:URI="init.mp4",BYTERANGE="800@0"` followed by `#EXT-X-BYTERANGE:1000@800` and implicit `#EXT-X-BYTERANGE:1200` on `"seg.mp4"` then implicit `#EXT-X-BYTERANGE:500` on `"other.mp4"`; (2) mid-playlist `#EXT-X-MEDIA-SEQUENCE:9`; (3) `CODECS="avc1.640028,mp4a.40.2"` at line EOF; (4) `#EXT-X-DISCONTINUITY` with a new `#EXT-X-MAP`. | (1) `"seg.mp4"` implicit offset resolves to `1800` while `"other.mp4"` without `@offset` fails closed (`ErrorCode::NetMalformedResponse`); (2) Mid-playlist `#EXT-X-MEDIA-SEQUENCE` is rejected; (3) Quoted comma inside `CODECS` parses intact; (4) Discontinuity starts epoch `1` with its new init map. |
| **`W3-R3-20`** | **`C3-046`** | `P0` | `crates/vortex-media/src/dash_segments.rs` | Feed a `2 KiB` adversarial `.mpd` with `mediaPresentationDuration="PT2844H" timescale="1" duration="1"` (`10,238,400` segments) and a valid `24,000`-segment `.mpd` while measuring heap allocations. | Adversarial `10.24M`-segment `.mpd` is rejected in **`< 1 ms` and `< 4 KiB` heap** with `Err(ErrorCode::SecPolicyViolation)` (`0` OOM); valid `24,000`-segment `.mpd` constructs `DashLazyTemplateCursor` in `O(1)` (`<= 256 B`) without allocating a `24,000`-element `Vec`. |
| **`W3-R3-21`** | **`C3-047`** | `P1` | `crates/vortex-media/src/dash_segments.rs` | Parse DASH MPDs exercising: (1) `<SegmentBase indexRange="820-940"><Initialization range="0-819"/></SegmentBase>`, (2) `<SegmentTimeline>` with `<S t="1000" d="2000" r="-1"/>` followed by `<S t="9000" d="1000" r="1"/>` and `presentationTimeOffset="1000"`, (3) `u128` high-timescale `timescale="90000000"`, and (4) `$RepresentationID$` = `"video/1080p h264"` + `$Number%05d$` + `$Number%099999d$`. | (1) Yields `DashAddressingPlan::SingleBase` with `[0, 820)` init range; (2) `r="-1"` expands to exact `4` segments `[1000, 3000, 5000, 7000]` before `t=9000` plus `2` tail segments (`6` total); (3) `u128` math has `0` precision drift; (4) Escapes `"video%2F1080p%20h264"`, pads `00001`, and rejects `%099999d` (`> 32` width cap). |
| **`W3-R3-22`** | **`C3-051`** | `P1` | `crates/vortex-media/src/muxer.rs` | Build `FfmpegMuxer` command for (1) `.mp4` output with `1` video track, `1` audio track, `2` multi-segment WebVTT subtitles (each segment starting with `WEBVTT\nX-TIMESTAMP-MAP=...`), and `ffmetadata` chapters; (2) `.mkv` output with SRT subtitle; (3) `Mp3Best` output. | (1) Normalized `.vtt` input has **one** leading `WEBVTT` header and clean `\n\n` cue separators, and CLI passes **`-c:s mov_text`** + `-f ffmetadata`; (2) `.mkv` keeps `-c:s srt`; (3) `Mp3Best` reports `1` audio stream and matches `build-ffmpeg-min.sh` enabled flags 1:1. |
| **`W3-R3-23`** | **`C3-052`** | `P1` | `crates/vortex-media/src/orchestrator.rs` | Run an unknown-size HLS download producing `150 MiB` of tracks on a mock `VolumeSpaceLedger` with only `220 MiB` free (`< 2 × 150 MiB = 300 MiB` mux peak); also test video title `"Lecture 1/2: Intro\\Basics"` when `"Lecture 1_2_ Intro_Basics.mp4"` already exists. | Dynamic `2×` `SpaceReservationGuard::try_grow_reservation` aborts cleanly with `Err(ErrorCode::DiskInsufficientSpace)` once `2 × written > 220 MiB` and `StagingCleanupGuard` deletes `.vortex_media_<id>/` (`0` orphan files); slash/backslash title sanitizes and resolves to `"Lecture 1_2_ Intro_Basics (1).mp4"`. |
| **`W3-R3-24`** | **`C3-053`** | `P1` | `crates/vortex-media/tests/muxer_and_streaming_contracts.rs` | Execute `FfmpegMuxer` against the new contract-verifying `ffmpeg` shim (1) with valid `.mp4` + `.vtt` (`-c:s mov_text`) and `.opus` (`-f opus`) pipelines, and (2) negatively without `-c:s mov_text` or with raw WebM header renamed `.mp4`. | (1) Contract shim verifies all security/demuxer/codec flags + input magic headers and writes valid `ftyp`/`OggS` output; (2) Negative invocations fail with non-zero exit (`ErrorCode::IntgHashMismatch` / `ErrorCode::NetMalformedResponse`), proving false-green stubs are eliminated. |

---

## 5. Wave-by-Wave Transport, Engine & Media Exit Verification Commands

All verification commands execute natively on **Windows PowerShell 5.1** (`;` statement chaining + `$LASTEXITCODE` checks, using `git grep` and `cargo run -p vortex-arch-check --locked`).

### 5.1 Wave 1 Exit Gate (`vortex-domain`, `vortex-application`)

```powershell
# 1. Verify 5-Level Crate DAG, #![forbid(unsafe_code)], and <= 650 Prod LOC / <= 80 Fn LOC ceilings
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 1 arch-check failed" }

# 2. Verify zero stacked #[async_trait] per-chunk boxing remains on ByteStream::poll_next_chunk
git grep -n "async fn next_chunk" crates/vortex-application/ crates/vortex-net/ crates/vortex-proto-ftp/; if ($LASTEXITCODE -eq 0) { throw "Legacy boxed async fn next_chunk still present" }

# 3. Verify canonical Kathleen Nichols WindowedMinFilter lives in vortex-domain
git grep -n "pub struct WindowedMinFilter" crates/vortex-domain/src/; if ($LASTEXITCODE -ne 0) { throw "WindowedMinFilter missing from vortex-domain" }

# 4. Run strict Clippy and full Wave 1 unit + exhaustive proptest suites
cargo clippy -p vortex-domain -p vortex-application --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Wave 1 clippy failed" }
cargo test -p vortex-domain -p vortex-application --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 1 tests failed" }
```

### 5.2 Wave 2 Exit Gate (`vortex-engine`, `vortex-io`)

```powershell
# 1. Verify thundering-herd notify_waiters() and 15ms io_pipeline spin sleep are eliminated
git grep -n "notify_waiters" crates/vortex-engine/src/rate_limiter.rs; if ($LASTEXITCODE -eq 0) { throw "Thundering-herd notify_waiters() still in rate_limiter.rs" }
git grep -n "from_millis(15)" crates/vortex-engine/src/worker/io_pipeline.rs; if ($LASTEXITCODE -eq 0) { throw "15ms polling spin still in io_pipeline.rs" }

# 2. Verify Bytes::from_owner zero-copy wiring in vortex-io AlignedSlabPool
git grep -n "Bytes::from_owner" crates/vortex-io/src/slab.rs; if ($LASTEXITCODE -ne 0) { throw "Bytes::from_owner missing from AlignedSlabPool" }

# 3. Run strict Clippy, architecture check, and Wave 2 rate-CV (< 8%), Keep-Alive (100%), and End-Game suites
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 2 arch-check failed" }
cargo clippy -p vortex-io -p vortex-engine --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Wave 2 clippy failed" }
cargo test -p vortex-io -p vortex-engine --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 2 tests failed" }
```

### 5.3 Wave 3 Exit Gate (`vortex-net`, `vortex-proto-ftp`, `vortex-media`, `tools/ffmpeg-min-build`)

```powershell
# 1. Verify .adaptive_window(true) is completely eliminated so 16/64 MiB High-BDP H2 windows remain intact
git grep -n "adaptive_window(true)" crates/vortex-net/; if ($LASTEXITCODE -eq 0) { throw ".adaptive_window(true) still overrides High-BDP H2 windows" }

# 2. Verify duplicate WindowedMinFilter in vortex-net is removed in favor of vortex-domain's canonical filter
git grep -n "struct WindowedMinFilter" crates/vortex-net/; if ($LASTEXITCODE -eq 0) { throw "Duplicate WindowedMinFilter still in vortex-net" }

# 3. Verify ffmpeg-min recipe enables mov_text, opus muxer, and ffmetadata while disabling network/hls/dash demuxers
git grep -n "mov_text" tools/ffmpeg-min-build/build-ffmpeg-min.sh; if ($LASTEXITCODE -ne 0) { throw "mov_text missing from build-ffmpeg-min.sh" }
git grep -n "enable-demuxer=.*hls\|enable-protocol=.*crypto" tools/ffmpeg-min-build/build-ffmpeg-min.sh; if ($LASTEXITCODE -eq 0) { throw "Forbidden network/crypto demuxer or protocol in build-ffmpeg-min.sh" }

# 4. Run full Wave 3 Clippy, architecture check, HTTP/2 BDP, Explicit+Implicit FTPS E2E, and contract-shim media suites
cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 3 arch-check failed" }
cargo clippy -p vortex-net -p vortex-proto-ftp -p vortex-media --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "Wave 3 clippy failed" }
cargo test -p vortex-net -p vortex-proto-ftp -p vortex-media --locked; if ($LASTEXITCODE -ne 0) { throw "Wave 3 tests failed" }
```
