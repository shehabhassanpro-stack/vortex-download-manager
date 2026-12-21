# Vortex Download Manager — Blueprint 01: Security & Zero-Leakage Architecture (`Pass R1`)

- **Document ID:** `docs/remediation/01-SECURITY-AND-ZERO-LEAKAGE-BLUEPRINT.md`
- **Parent Master Plan:** `docs/remediation/00-MASTER-REMEDIATION-PLAN.md` (`Pass R0` — Authoritative)
- **Authoring Pass / Owner Slug:** `Pass R1` · `01-SECURITY-AND-ZERO-LEAKAGE`
- **Owned Defect Accountability:** **`66 / 66` Verified Audit Defects (`100.00%` parity — `0` dropped, `0` unowned extras)**
  - **By Severity:** **`35` `P0 Critical`** · **`28` `P1 High`** · **`3` `P2 Medium`** · **`0` `P3 Low/Hygiene`** (**`63 / 63` `P0 + P1`** covered in Section 4 Red → Green Regression Test Matrix)
  - **By Forensic Cluster:** **Cluster 1:** `24` · **Cluster 2:** `5` · **Cluster 3:** `28` · **Cluster 4:** `9` · **Cluster 5:** `0`
  - **By Topological Execution Wave:** **Wave 0:** `0` · **Wave 1:** `24` · **Wave 2:** `5` · **Wave 3:** `28` · **Wave 4:** `9` · **Wave 5:** `0`
- **Governing Threat & Architecture Authorities:** `Threat-Model.md` (`TH-01`..`TH-33`) · `Cybersecurity-Layers-And-Misuse-Prevention-Spec.md` (`UX-M01`..`UX-M12`) · `Smart-Capture-And-Anti-Abuse-Spec.md` · `Engineering-Standards.md` · `ADR-0003`, `ADR-0006`, `ADR-0008`, `ADR-0010`, `ADR-0011`, `ADR-0014`, `ADR-0015`, `ADR-0016`, `ADR-0018`, `ADR-0019`, `ADR-0020`.
- **Non-Negotiable Structural & Safety Guardrails:**
  1. **5-Level Topological Crate DAG:** `Level 0` (`vortex-error`) → `Level 1A` (`vortex-observability`) / `Level 1B` (`vortex-domain`, zero I/O, `core::net::*` only) → `Level 2` (`vortex-application`) → `Level 3` (`vortex-storage`, `vortex-io`, `vortex-engine`, `vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-ipc`, `vortex-platform`) → `Level 4` (`apps/bridge`, `apps/desktop/src-tauri`, `apps/desktop/ui`, `extension/`). No `Level 3` implementation crate may depend on another `Level 3` implementation crate.
  2. **Strict `unsafe` FFI Charter:** `#![forbid(unsafe_code)]` remains inviolable across `vortex-error`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-ipc`, `vortex-media`, and `vortex-proto-ftp`. Win32 FFI `unsafe` blocks are isolated strictly inside minimal RAII wrappers in `vortex-io`, `vortex-storage`, `vortex-platform`, and `apps/bridge` with explicit `// SAFETY:` proofs.
  3. **Modularity & Zero-Panic Discipline:** Every new or refactored production file strictly `<= 650` Prod LOC (targeting `<= 450` Prod LOC) and every function `<= 80` LOC, with `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `indexing_slicing = "deny"`, and `await_holding_lock = "deny"`.

---

## 1. Owned Defect Manifest (`66 / 66` IDs)

### 1.1 Wave × Severity × Subsystem Cross-Tabulation

| Subsystem Section | Title & Security Boundary | P0 | P1 | P2 | Total | Wave 1 | Wave 2 | Wave 3 | Wave 4 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`§2.1`** | Zero-Leakage Redaction, Path Anonymization & Diagnostic Export Engine (`TH-08`) | 4 | 7 | 2 | **13** | 12 | 0 | 1 | 0 |
| **`§2.2`** | Single-Source Canonical Security Classifiers, RFC Validators & Aggregate Invariants (`TH-01..04`, `TH-10`, `TH-21`, `TH-26`, `TH-30`) | 3 | 5 | 1 | **9** | 9 | 0 | 0 | 0 |
| **`§2.3`** | Volatile Secret-Memory Hygiene & Origin-Pinned `TH-28` Credentials (`TH-08`, `TH-09`, `TH-28`) | 6 | 2 | 0 | **8** | 3 | 2 | 3 | 0 |
| **`§2.4`** | Handle-Anchored NTFS `TH-29`/`TH-31`/`TH-07` & Win32 OS/COM Security (`TH-03`, `TH-05`, `TH-07`, `TH-23`, `TH-29`, `TH-31`) | 5 | 4 | 0 | **9** | 0 | 3 | 6 | 0 |
| **`§2.5`** | Transport, FTPS & Signed Media Sidecar Sandboxing (`TH-04`, `TH-06`, `TH-19`, `TH-26`, `TH-27`, `ADR-011`) | 6 | 9 | 0 | **15** | 0 | 0 | 15 | 0 |
| **`§2.6`** | Local IPC, Named-Pipe Impersonation Defense & Thin-Bridge Hardening (`TH-05`, `TH-08`, `TH-32`) | 2 | 1 | 0 | **3** | 0 | 0 | 3 | 0 |
| **`§2.7`** | WebView2 Trust Boundaries, Per-Window Tauri Capabilities, UI Shields & MV3 Isolation (`TH-12`, `TH-20`, `TH-23`, `TH-28`, `TH-33`) | 9 | 0 | 0 | **9** | 0 | 0 | 0 | 9 |
| **Total** | **Blueprint 01 Complete Security & Zero-Leakage Scope** | **35** | **28** | **3** | **66** | **24** | **5** | **28** | **9** |

---

### 1.2 Wave 1 Manifest — `L0`–`L2` Core Foundations & Wire Security (`24` Defects: `8 P0`, `13 P1`, `3 P2`)

| Defect ID | Severity | Resolution Role | Target Crate & Live Source Files | Arch Section | Verbatim Scope & Root-Cause Mandate |
|---|---|---|---|---|---|
| `C1-003` | `P1 High` | `Root-Cause Fix` | `vortex-error`: `src/api_error.rs:15-40,67-77,121-123`, new `src/sanitize.rs` | `§2.1` | Privatize `ApiError` fields; enforce `#[serde(try_from = "ApiErrorWire")]` checking `category == code.category()` & non-nil `TraceId`; bound and scrub `message_params` & `technical_detail` at Level 0. |
| `C1-014` | `P1 High` | `Root-Cause Fix` | `vortex-observability`: `src/logging.rs:380-425` | `§2.1` | Guard `install_panic_hook` with `Once`; scrub `location` & `Backtrace` via `sanitize_path_for_export` + `redact_sensitive_text`; write via bounded `SizeRotatingFile` and single bounded `panic-flight-latest.jsonl`. |
| `C1-020` | `P2 Medium` | `Root-Cause Fix` | `vortex-observability`: `src/logging.rs:323-330`, `src/rotation.rs:181-206` | `§2.1` | Attach reloadable `EnvFilter` + `RedactingMakeWriter` to `dev_pretty_console`; restrict `prune_expired_archives` to exact `{stem}.{N}.jsonl.gz` & panic/flight logs with `retention_days.max(1)` & clock-skew safety. |
| `C1-022` | `P0 Critical` | `Root-Cause Fix` | `vortex-observability`: `src/redaction.rs:423-529` → `src/redaction/path_scrub.rs` | `§2.1` | Scrub JSON-escaped doubled-backslash Windows user paths (`C:\\Users\\<user>\\...`) in `sanitize_path_for_export` without empty-username bailout on doubled separators. |
| `C1-023` | `P0 Critical` | `Root-Cause Fix` | `vortex-observability`: `src/redaction.rs:14-51,275,290-305`, `src/rotation.rs:395` → `src/redaction/scanner.rs` | `§2.1` | Cover all sensitive keys (`api_key`, `jwt`, `pwd`, `sig`, `session_id`, `hdnts`, `x-amz-*`, `x-goog-*`, etc.), `Bearer\t`/`Basic\t`, and arbitrary non-UTF-8 `&[u8]` slices in `might_contain_unredacted_secret`. |
| `C1-024` | `P0 Critical` | `Root-Cause Fix` | `vortex-observability`: `src/redaction.rs:81-90,140-235,307-339` → `src/redaction/url_scrub.rs` | `§2.1` | Redact all `#fragment` payloads (key-value & bare keys/JWTs) with or without `?`, `%`-decode query keys, recursively scrub nested URLs, split `&` and `;`, and match `socks5`/`socks5h`/`ws`/`wss`/`rtsp`/`rtsps`. |
| `C1-025` | `P1 High` | `Co-Resolved (Primary: C1-024)` | `vortex-observability`: `src/redaction.rs:341-419` → `src/redaction/header_scrub.rs` | `§2.1` | Scrub quoted `auth="Bearer ..."`, mid-line `Cookie:`/`Set-Cookie:`/`Authorization:`/`X-Api-Key:`/`X-Auth-Token:`, `Digest`/`ApiKey`/`AWS4-HMAC-SHA256`, `&`/`;` chains, and preserve exact whitespace/newlines. |
| `C1-026` | `P1 High` | `Co-Resolved (Primary: C1-022)` | `vortex-observability`: `src/redaction.rs:423-529` → `src/redaction/path_scrub.rs` | `§2.1` | Anonymize space-containing usernames (`John Doe`), UNC `\\HOST\Share`, extended `\\?\C:\` & `\\?\UNC\`, forward-slash `D:/Users/...`, and Unicode-cased profiles (`Ömer`/`ömer`) in single pass. |
| `C1-027` | `P1 High` | `Co-Resolved (Primary: C1-023)` | `vortex-observability`: `src/redaction.rs:50,260-267`, `src/flight_recorder.rs:153,167` | `§2.1` | Split `SensitiveKeyScope::UrlQueryOrFragment` (keeps `"code"`, `"key"`, `"policy"`, `"expires"`) from `StructuredJsonKey` so `ApiError.code` (`"VTX-*"`) and tracing structural fields are never clobbered. |
| `C1-030` | `P1 High` | `Co-Resolved (Primary: C1-023)` | `vortex-observability`: `src/redaction.rs:288-305`, `src/rotation.rs:394-395` | `§2.1` | Eliminate `text.to_ascii_lowercase()` heap `String` allocation in `might_contain_unredacted_secret` via a zero-allocation `O(N)` ASCII case-folding byte-trie/bitmask scanner. |
| `C1-032` | `P2 Medium` | `Co-Resolved (Primary: C1-022)` | `vortex-observability`: `tests/zero_leakage.rs:1-134` | `§2.1` | Expand `tests/zero_leakage.rs` across JSON-escaped paths, `\\?\`/UNC/spaces, `#fragment`s, `%74oken`, `;` params, `socks5://`/`wss://`, `Bearer\t`, all 36+ keys, panic hook, `ApiError.code`, and `--no-default-features`. |
| `C1-036` | `P1 High` | `Root-Cause Fix` | `vortex-domain`: `src/value_objects.rs:748-794,852-857` | `§2.2` | Enforce strict RFC 9110 §8.8.3 `[ "W/" ] DQUOTE 1*etagc DQUOTE` grammar (no quote fabrication, no lowercase `w/`, no inner quotes/CRLF) and IMF-fixdate HTTP-date validation in `select_if_range`. |
| `C1-047` | `P0 Critical` | `Root-Cause Fix` | `vortex-domain`: `src/download.rs:60-64,474-548,956-980` | `§2.2` | Select widest contiguous completed interval up to `64 KiB` in `link_refresh_prefix_window`; block `total_size == None` truncation mismatch; purge cross-origin `Referer`/headers/`max_chunk_lease_bytes` on refresh. |
| `C1-048` | `P1 High` | `Root-Cause Fix` | `vortex-domain`: `src/download.rs:68-92,120-197,349-377,427-442`, `src/range_set.rs:265-318` | `§2.2` | Enforce private fields + `#[serde(try_from)]` across `Download`, `SegmentMap`, and `ActiveSegment`, validating `file_name` containment (`TH-01`), unified `total_size`/`supports_range`, range bounds, and `NonNanF64`. |
| `C1-062` | `P0 Critical` | `Root-Cause Fix` | `vortex-domain`: `src/security.rs:88-157,220-234,288-414,444-545` → `src/security/*` | `§2.2` | Expand `sniff_magic_bytes` to `4 KiB` with UTF-8/UTF-16LE/BE BOM decode, XML-tokenized SVG scripts/handlers, `CompoundMsi`/`CabArchive`/`VHDX`/`ISO`/Mach-O, extensionless `MZ`/`ELF`, `56` exec exts, and triple/spaced double-exts. |
| `C1-063` | `P0 Critical` | `Root-Cause Fix` | `vortex-domain`: `src/sanitization.rs:389-451` → `src/sanitization/ssrf.rs` | `§2.2` | Block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT (`::ffff:0:0/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`), Site-Local (`fec0::/10`), IPv6 doc/bench/discard/IETF, and IPv4 `192.0.0.0/24` & `192.88.99.0/24`. |
| `C1-064` | `P1 High` | `Root-Cause Fix` | `vortex-domain`: `src/security.rs:166-211,462-466` → `src/security/psl.rs` | `§2.2` | Reject `\` authority confusion, support case-insensitive `http`/`https`/`ftp`/`ftps` schemes and closed IPv6 brackets, and replace 2-label `registrable_tail` with an embedded ICANN PSL `eTLD+1` trie. |
| `C1-065` | `P1 High` | `Co-Resolved (Primary: C1-064)` | `vortex-domain`: `src/sanitization.rs:63-143`, `src/clipboard.rs:92-109,144-190` → `src/sanitization/url_guard.rs` | `§2.2` | Normalize non-special `ftps://` via `https://` shadow parse (catching `ftps://127.1`, hex/octal IPv4, `\`), reject raw CTLs, userinfo phishing, and port `0`, return `CanonicalUrl`, and strip trailing `.` in `OriginKey`. |
| `C1-066` | `P1 High` | `Root-Cause Fix` | `vortex-domain`: `src/sanitization.rs:20-56,150-357` → `src/sanitization/filename.rs` | `§2.2` | Block `CONIN$`/`CONOUT$`/`CLOCK$`, `U+00AD`/`U+034F`/`U+2060..2064`/`U+180E`/Unicode Tags `U+E0000..E007F`, parent-dir `..` fallback, `%2F` re-split, strict `Err` on `validate_strict_filename`, and UTF-16 length + `.{ext}` UUID fallback in `resolve_collision`. |
| `C1-069` | `P2 Medium` | `Co-Resolved (Primary: C1-062)` | `vortex-domain`: `src/security/*`, `src/sanitization/*`, `tests/security_adversarial.rs` | `§2.2` | Decompose `WARN-SIZE` `security.rs` (558 LOC) & `sanitization.rs` (572 LOC) into focused `< 250`-LOC submodules and add adversarial unit + Unicode `proptest` suites across `> 512B`/UTF-16 magic, NAT64/`ftps://`, and PSL. |
| `C1-071` | `P1 High` | `Root-Cause Fix` | `vortex-application`: `src/ports.rs:163,226,298-400,511-518,685-774,898-992`, new `src/origin_credentials.rs` | `§2.3` | Remove silent no-op defaults on security/durability port traits (`PlatformIntegration`, `FileSinkFactory::read_existing_slice`, `VolumeSpaceLedger`, `EngineControlPort`) and replace `SecretCredentials` with fail-closed `OriginPinnedCredentials`. |
| `C1-074` | `P1 High` | `Root-Cause Fix` | `vortex-application`: `src/ports.rs:424-490,796-854`, `src/dto.rs:32,68-75,116-118,314,492,504`, `src/media_port.rs:62-79,125-225` | `§2.1` | Remove raw `StagedDownloadDto::url`, redact DTO `Debug` impls, pin `OriginKey` on media commands, enforce `AlwaysFalse` on `ClipboardUrlDetectedDto::auto_start`, fail-closed `QueueRecord`, and wire `LowDiskSpace`/`ConnectivityChanged`/`MediaDetected`. |
| `C1-079` | `P0 Critical` | `Root-Cause Fix` | `vortex-application`: `src/use_cases.rs:395-410,457,490-494,594-608,655-657,840,889-893,965-977` | `§2.3` | Pin `OriginPinnedCredentials` strictly to the initial pre-redirect, pre-canonicalizer `OriginKey` (`TH-28`), strip credentials on cross-origin `UrlCanonicalizer` rewrites, and forbid `origin_key: None` persistence. |
| `C1-087` | `P0 Critical` | `Root-Cause Fix` | `vortex-application`: `src/link_refresh.rs:161-194,202-295,369-410,476-515,530-536` | `§2.3` | Verify `cmd.url` vs `cmd.final_url` origin match before attaching candidate probe credentials; execute cancel-safe SQLite-before-DPAPI commit with compensating rollback after `1,500ms`-bounded probe/prefix verification. |

---

### 1.3 Wave 2 Manifest — `L3` Persistence, Disk I/O & Engine Security (`5` Defects: `3 P0`, `2 P1`)

| Defect ID | Severity | Resolution Role | Target Crate & Live Source Files | Arch Section | Verbatim Scope & Root-Cause Mandate |
|---|---|---|---|---|---|
| `C2-029` | `P0 Critical` | `Root-Cause Fix` | `vortex-engine`: `src/worker/mod.rs:157,265-307,320-326,360-408`, `src/worker/session.rs:162`, `src/worker/range_loop.rs:395,596` | `§2.3` | Re-validate `OriginPinnedCredentials::origin_matches(&probe_info.final_url)` after every probe/retry redirect, stripping `cookies`, `authorization`, cross-origin `referrer`, and custom `headers` before `SessionState::initialize`. |
| `C2-034` | `P1 High` | `Root-Cause Fix` | `vortex-engine`: `src/worker/checkpoint.rs:249-363` | `§2.4` | Verify digest before `record_proven_concurrency`; apply MotW ADS & fail-closed STA `IAttachmentExecute` AV scan on `.vortex` *before* final atomic rename; delete `.vortex`/`.vortex.meta`/secrets & reset segments on hash or AV failure. |
| `C2-045` | `P0 Critical` | `Root-Cause Fix` | `vortex-io`: `src/sink.rs:139-146,377-436,590-690,937-1148`, `src/integrity.rs:42-43`, new `src/fs_guard.rs` | `§2.4` | Fail-closed handle-anchored `TH-29` guard walking all ancestor directories, `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` (`O_NOFOLLOW`), `GetFileInformationByHandle`, `32,767`-UTF16 separator-bounded `GetFinalPathNameByHandleW` (`CompareStringOrdinal`), read-only non-creating `read_existing_slice`, and per-attempt verified non-overwriting rename. |
| `C2-049` | `P1 High` | `Root-Cause Fix` | `vortex-io`: delete `src/motw.rs:1-223`, `src/lib.rs`, `Cargo.toml` | `§2.4` | Delete duplicate fail-open `crates/vortex-io/src/motw.rs` (`0` production callers) and route all MotW/AV checks exclusively through hardened STA `vortex-platform::motw`. |
| `C2-054` | `P0 Critical` | `Root-Cause Fix` | `vortex-storage`: `src/secrets.rs:1-377`, `src/db.rs:91-95` | `§2.3` | Fixed-capacity `Zeroizing` wire encoding, `spawn_blocking` DPAPI with RAII `DpapiBlobGuard` volatile `zeroize` prior to `LocalFree`, Unix `0600` CSPRNG `ring::aead::CHACHA20_POLY1305`, `64 KiB` cap, and `schema v3` `BLOB` + `ON DELETE CASCADE`. |

---

### 1.4 Wave 3 Manifest — `L3` Network, FTPS, Media, IPC, Bridge & Win32 Platform Security (`28` Defects: `15 P0`, `13 P1`)

| Defect ID | Severity | Resolution Role | Target Crate & Live Source Files | Arch Section | Verbatim Scope & Root-Cause Mandate |
|---|---|---|---|---|---|
| `C3-001` | `P0 Critical` | `Root-Cause Fix` | `vortex-net`: `src/connector.rs:345-383,537-555`, `src/client.rs:190-200` | `§2.5` | Tag pooled HTTP/1.1 & HTTP/2 connections with `peer_ip: IpAddr` and re-verify against `is_forbidden_ssrf_ip` & `public_pinned_hosts` on every warm pool checkout (`TH-04` / `TH-26`). |
| `C3-003` | `P0 Critical` | `Root-Cause Fix` | `vortex-net`: `src/client.rs:174-195,285-348,1097-1112`, `src/connector.rs:394-486`, new `src/redirect_policy.rs` | `§2.5` | Enforce `validate_http_url` (`http`/`https` only, blocking `ftp`/`ftps` smuggling), reject `https -> http` TLS downgrades, follow only `301|302|303|307|308` (`10` hops), and strip `Referer` + all custom headers cross-origin. |
| `C3-006` | `P1 High` | `Root-Cause Fix` | `vortex-net`: `src/connector.rs:440-470`, `src/client.rs:270-284,422-578,640-691`, `src/headers.rs:159-183` | `§2.5` | Set `.max_header_size(64 * 1024)` on `http1::Builder`, enforce `64 KiB` / `100`-field chunked trailer cap, reject `end_inclusive == u64::MAX` overflow in `parse_content_range`, require `206` on `open_range`, and honor `max_chunk_lease_bytes` on `200 OK`. |
| `C3-008` | `P1 High` | `Root-Cause Fix` | `vortex-net`: `src/connector.rs:117-126,227,272-277,310-333,527-640`, `src/resilience.rs:76,125-180`, new `src/lru_pin.rs` | `§2.5` | Replace `public_pinned_hosts.clear()` wipe-all with `O(1)` `BoundedLruMap` (`2,048` pins), strip trailing FQDN root dots, and bound `idle_http1_pool`, `active_http2_pool`, `host_min_filters`, `HostCircuitBreaker`, and `quarantined_ips`. |
| `C3-018` | `P0 Critical` | `Root-Cause Fix` | `vortex-proto-ftp`: `src/client.rs:192-199,208-232` | `§2.5` | Assert `session.reader.buffer().is_empty()` strictly before `into_inner()` on `AUTH TLS` `234` upgrade, aborting with `VTX-SEC-001` on any pipelined trailing plaintext bytes (CVE-2011-0411 STARTTLS injection guard). |
| `C3-021` | `P1 High` | `Root-Cause Fix` | `vortex-proto-ftp`: `src/protocol.rs:182-365,466-484,562-564`, `src/client.rs:291,304,421,433` | `§2.5` | Enforce a single monotonic total-reply deadline across `read_ftp_reply` (eliminating 85-day Slowloris), reject premature mid-line EOF & bare `\r`, enforce `100..=599` codes, preserve line-1 multiline payloads, and reject Telnet `IAC` (`0xFF`). |
| `C3-022` | `P1 High` | `Root-Cause Fix` | `vortex-proto-ftp`: `src/ssrf.rs:81,127-146,205-242`, `src/client.rs:172,404,503`, `src/protocol.rs:486-585` | `§2.5` | Replace `FtpResolver` `.clear()` with `O(1)` `BoundedLruMap` + trailing-dot strip, ignore `req.allow_private_redirect` on direct FTP dials, block PASV `data_port < 1024` & control-port bounce, reject non-`Basic` auth headers, and zeroize `%`-decoded passwords. |
| `C3-028` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/toolchain.rs:782-816,914-962,1156-1293` → new `src/fs_guard.rs` | `§2.4` | Eliminate `NotFound` early-return `..` traversal escape; reject UNC/device/relative paths lexically; validate `relative_segments`; open files once with `FILE_FLAG_OPEN_REPARSE_POINT` + `PlatformIntegration::verify_open_file_handle`. |
| `C3-029` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/toolchain.rs:85-97,204-209,296-468,777-817`, `src/port_adapter.rs:141-153` → new `src/trust_state.rs` | `§2.5` | Reject `[0u8; 32]` Ed25519 public key; persist signed `manifest.json` + `manifest.sig` and re-verify Ed25519 signature, `manifest_epoch`, `target_triple`, tool names, and binary `SHA-256` on load; wire single-flight async `ensure_installed`. |
| `C3-030` | `P1 High` | `Co-Resolved (Primary: C3-029)` | `vortex-media`: `src/toolchain.rs:50-65,303-379,544-775,828-833,1020-1138,1295-1325` | `§2.5` | Require `https://` on post-redirect `info.final_url`, propagate `SecPolicyViolation` fail-closed in fast-path, apply Owner-SID DACLs to subdirs, offload sync FS/hash to `spawn_blocking` with unique staging nonces, set Unix `0o755`, and use `ring::constant_time`. |
| `C3-032` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/ytdlp.rs:93-113,139-197,317-367`, `src/models.rs:18-31` | `§2.5` | Pre-resolve and check `is_forbidden_ssrf_ip` before spawning `yt-dlp`, pass `--no-plugin-dirs --no-netrc`, scrub child environment (`env_clear()`), restrict protocols to HTTP(S), and forward validated `MediaAuthContext::headers`. |
| `C3-034` | `P1 High` | `Root-Cause Fix` | `vortex-media`: `src/cookies.rs:47-230`, `src/models.rs:230-235` | `§2.5` | Validate 7-column `<= 64 KiB` domain-scoped Netscape rows, emit host-only (`FALSE`, no leading `.`, unbracketed IPv6) cookies from `Cookie:`, merge both cookie sources, zero-wipe via held open `File` handle, require Windows DACL, and purge crash-orphan `cookies-*.txt` on boot. |
| `C3-035` | `P1 High` | `Co-Resolved (Primary: C3-029)` | `vortex-media`: `src/manifest.rs:51-67,180-260,333-423`, `src/toolchain.rs:483-484,605-622` | `§2.5` | Derive receipt path via `{filename}.verified.json` while rejecting leading-`.` basenames, block Windows reserved devices (`CON`..`CONOUT$`, trimmed stems) in version/filename segments, require `https://` in `ArtifactSpec`, and map Unix target triples. |
| `C3-037` | `P1 High` | `Root-Cause Fix` | `vortex-media`: `src/port_adapter.rs:36-95,155-301,371-399,466-525`, `src/port_mapping.rs:20-122` | `§2.5` | Key `O(1)` LRU `InspectionCache` by `(url, blake3_auth_tag, kind, is_playlist)` with `403` eviction, stop fabricating `Referer` from signed `media_url`, preserve `top_level_site`, validate `page_url`/`referrer`, and enforce a strict media-extension allowlist on `Direct` jobs. |
| `C3-043` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/segment_fetcher.rs:38-115,145-257,478-544`, `src/hls_crypto.rs:81-109` | `§2.3` | Scope manifest/segment/key credentials & headers strictly to matching `OriginKey` (both pre-dial and post-redirect `final_url`), block `https -> http` downgrades, read `AES-128` keys directly into `Zeroizing<[u8; 16]>`, and bound `AesKeyCache` (`64` LRU, evicting failed cells). |
| `C3-048` | `P1 High` | `Root-Cause Fix` | `vortex-media`: `src/dash_xml.rs:16-30,326-355`, `src/dash.rs:212-268` | `§2.5` | Convert `is_drm_content_protection` to a fail-closed `ADR-011` allowlist rejecting W3C ClearKey (`e2719d58-a985-b3c9-781a-b030af78d30e`), Marlin, PrimeTime, WisePlay, and every non-clear `<ContentProtection>` element with `VTX-SEC-002`. |
| `C3-049` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/muxer.rs:130-147,297-396,488-567`, `src/orchestrator.rs:266-296,377`, `src/streaming.rs:75-101` | `§2.5` | Pass `-nostdin -protocol_whitelist file` + explicit `-f <fmt>` + `file:`-prefixed canonical paths per input under `env_clear()`, attach RAII Win32 Job Object (`KILL_ON_JOB_CLOSE`) + `AbortOnDrop` stderr reader, and run single-tool `spawn_blocking` verification once. |
| `C3-050` | `P0 Critical` | `Root-Cause Fix` | `vortex-media`: `src/track_transfer.rs:22-49,102-103,145-248,279-309`, `src/orchestrator.rs:396-473,549-587` | `§2.3` | Strip cross-origin cookies/`Referer`/auth headers after `track_transfer` probe redirects, stream unknown-total `206` (`bytes 0-N/*`) to EOF without `9 MiB` truncation, seed `next_offset` from `probe_body_len`, and isolate per-track child `CancellationToken`s. |
| `C3-058` | `P0 Critical` | `Root-Cause Fix` | `apps/bridge`: `src/main.rs:53-246,329-450,514`, `vortex-ipc`: `src/client.rs:101-138` | `§2.6` | Debug-gate `VORTEX_CORE_EXE` & `VORTEX_PIPE_SID_OVERRIDE`, open Named Pipes with `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`, verify server pipe Owner SID via `GetSecurityInfo`, fix `TOKEN_USER` `>= size_of` UB, and pass `NULL` `lpNumberOfBytes` + `CancelIoEx` on drop. |
| `C3-060` | `P0 Critical` | `Root-Cause Fix` | `vortex-ipc`: `src/server.rs:119-127,165-197,257-346`, `src/rate_limit.rs:25-82` | `§2.6` | Enforce connection-wide `2.0s` monotonic `Hello` deadline (disconnecting immediately on non-`Hello`/bad version), run token-bucket + global flood limiter *before* `validate_envelope_header`, replace resettable 3-violation counter with decaying window strikes, and guard finite `rate_per_sec`. |
| `C3-061` | `P1 High` | `Root-Cause Fix` | `vortex-ipc`: `src/validation.rs:42-376`, `src/server.rs:265-450,546`, `src/media_rpc.rs`, `src/link_refresh_rpc.rs`, `apps/bridge/src/main.rs:307-326,519-614` | `§2.6` | Require post-handshake validated `BringToFront.open_url`, complete RFC/CTL validation across all IPC messages, extract `Authorization`/`Cookie` headers into `SecretString`, zeroize wire & rejected proto buffers, omit raw rejected `data:`/`file:` URLs from errors, and bound/redact `bridge.jsonl` IDs. |
| `C3-068` | `P0 Critical` | `Root-Cause Fix` | `vortex-platform`: `src/windows_os.rs:68-306,1126-1214` → new `src/win32_security.rs` | `§2.4` | Enforce `ValidatedSid` (`^S-1-\d+(-\d+){1,15}$`) & interior-NUL-rejecting `try_to_wide_nul` (blocking SDDL ACE injection), check `needed >= size_of::<TOKEN_USER>()` with RAII guards, apply DACLs via handle-based `SetSecurityInfo` (`FILE_FLAG_OPEN_REPARSE_POINT`), and harden Single-Instance Mutex DACL. |
| `C3-069` | `P0 Critical` | `Root-Cause Fix` | `vortex-platform`: `src/windows_os.rs:753-785,799-1119` → new `src/com_sta.rs` | `§2.4` | Execute `IFileOpenDialog` (`FOS_NOCHANGEDIR` + owner `HWND`), `SHOpenFolderAndSelectItems` (qualified `%SystemRoot%\System32\explorer.exe` fallback), and `ShellExecuteW` (canonical `Url::as_str()`, UNC/reparse/exec guards) on dedicated `vortex-win32-sta` OS thread. |
| `C3-071` | `P1 High` | `Root-Cause Fix` | `vortex-platform`: `src/windows_os.rs:368-530,615-727` | `§2.4` | Enforce non-empty `^[a-p]{32}$` Chromium & strict Gecko extension IDs, deep tamper-check `allowed_origins`/`allowed_extensions` with case-insensitive Windows path matching, write manifests atomically, and handle `ERROR_MORE_DATA`/`REG_EXPAND_SZ` in registry reads. |
| `C3-074` | `P0 Critical` | `Root-Cause Fix` | `vortex-platform`: `src/motw.rs:9-181`, `src/windows_os.rs:605-613` | `§2.4` | Run `IAttachmentExecute` on dedicated `vortex-win32-sta` thread with RAII `ComPtr`, fail closed on all negative `CoInitializeEx`/`CoCreateInstance`/setter/`Save` `HRESULT`s, strip `\r\n\0` from `[ZoneTransfer]`, write `:Zone.Identifier` via `\\?\` `FILE_FLAG_OPEN_REPARSE_POINT`, and gate `#[cfg(windows)]`. |
| `C3-076` | `P0 Critical` | `Root-Cause Fix` | `vortex-platform`: `src/diagnostics.rs:3-8,116-240,257-472` | `§2.1` | Stream bounded log tails (`<= 1,000` lines / `2 MiB`) on `spawn_blocking`, scrub JSON-escaped paths + `target`/`trace_id`, enforce `!might_contain_unredacted_secret` fail-closed gate, freeze previewed snapshot token for export, check PKZIP `u16`/`u32` bounds, and block UNC/reparse destination paths. |
| `C3-077` | `P1 High` | `Root-Cause Fix` | `vortex-platform`: `src/clipboard.rs:53,73-109,180-206,226-282` | `§2.3` | Two-pass exact-length decode UTF-16LE directly into `Zeroizing<Vec<u8>>` -> zero-reallocation `SecretString` on `spawn_blocking`, retry transient `RegisterClipboardFormatW` failures, reject split-surrogate/oversized entries, and make `ClipboardOpenGuard` `!Send + !Sync`. |
| `C3-079` | `P1 High` | `Co-Resolved (Primary: C3-068)` | `vortex-platform`: `tests/platform_and_cqrs.rs`, `src/{windows_os,lifecycle,motw,power_network,clipboard}.rs` | `§2.4` | Add real Win32 `GetSecurityInfo` DACL/`SE_DACL_PROTECTED` & pipe-squatting assertions, JSON-escaped `Users\\` Zero-Leakage checks, live STA `motw` & `Win32ClipboardBackend` tests with RAII `HKCU` cleanup, and `#[cfg(windows)]`/`#[cfg(not(windows))]` Unix build parity. |

---

### 1.5 Wave 4 Manifest — `L4` Desktop Tauri Shell, React UI Shields & MV3 Extension Isolation (`9` Defects: `9 P0`)

| Defect ID | Severity | Resolution Role | Target Crate & Live Source Files | Arch Section | Verbatim Scope & Root-Cause Mandate |
|---|---|---|---|---|---|
| `C4-001` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/src-tauri`: `src/main.rs:79-103,114-128,154-171` | `§2.7` | Lock `is_allowed_webview_navigation` strictly to `http://tauri.localhost` (`port() == None`), `tauri://localhost`, `about:blank`, and debug-only `http://localhost:5173`; disable WebView2 autofill, default context menus, browser accelerators, release DevTools, and native drag-drop handler. |
| `C4-002` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/src-tauri`: `src/bootstrap.rs:81-148,161-162,209-214,314-344`, `src/main.rs:190-194` | `§2.7` | Embed real non-zero Ed25519 toolchain public key; run `enforce_owner_only_directory_acl(data_dir)` synchronously & fail-closed *before* opening logs/config/SQLite/manifests/IPC; gate `VORTEX_ALLOW_PRIVATE_NETWORK`, `VORTEX_PIPE_SID_OVERRIDE`, and `VORTEX_DATA_DIR` to `#[cfg(any(test, debug_assertions))]`. |
| `C4-006` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/src-tauri`: `src/commands.rs:61-618`, `src/queue_commands.rs`, `src/link_refresh_commands.rs`, new `src/authz.rs` | `§2.7` | Enforce `WindowAuthorizationGuard` (`MainOnly` on 34 commands vs `MainOrConfirm` on 10 staged-confirm commands), restrict `cmd_export_diagnostic_bundle` via Save-Dialog / validated local `.zip` path, bound/rate-limit/redact `cmd_log_frontend_error` `component`+`message`, and enforce backend `Completed` + `TH-23` exec check on `cmd_open_downloaded_file`. |
| `C4-008` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/src-tauri`: `tauri.conf.json:14-16`, replace `capabilities/default.json` with `capabilities/{main,confirm}.json` | `§2.7` | Split least-privilege `main.json` & `confirm.json` (dropping `core:default`, `core:event:allow-emit*`, `core:tray:*`, `core:menu:*`, and `notification:default`), remove `'unsafe-inline'` from `style-src`, add `base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'`, and set `"freezePrototype": true`. |
| `C4-018` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/ui`: `src/App.tsx:229-258,319-325,788-832`, `src/shared/ui/FileTypeBadge.tsx:7-41`, `VirtualizedDownloadsTable.tsx:241-254`, `LiveInspectorDrawer.tsx:174-182`, new `src/shared/security/executable-policy.ts` & `ExecutableLaunchDialog.tsx` | `§2.7` | Unify all `56` high-risk Windows execution extensions + Win32 `[. ]+$` & `:stream` ADS stripping in `isExecutableFilename`, make `[Reveal in Folder]` the primary CTA for completed executables, and render a focus-trapped provenance-showing `ExecutableLaunchDialog` blocking background shortcuts. |
| `C4-022` | `P0 Critical` | `Root-Cause Fix` | `apps/desktop/ui`: `src/features/capture/SmartConfirmModal.tsx:75-330,448-485,633-691`, new `src/features/capture/useGraceLock.ts` | `§2.7` | Lock `Enter` & promote auto-focused `[Discard]` primary CTA on `Danger`, `WeaponizedScriptOrShortcut`, and `HtmlTrap`; enforce render-synchronous monotonic `performance.now()` `350ms` `TH-20` lock across burst transitions; clear `manualPreview` synchronously on URL edit and discard unused `16 MiB` warm probes immediately. |
| `C4-043` | `P0 Critical` | `Root-Cause Fix` | `extension`: `src/lib/cookies.ts:18-90`, `src/lib/live-handoff.ts:504-505`, `src/entrypoints/background.ts:242-253,331-360`, `src/lib/background-router.ts:510-558`, `src/lib/batch-dispatch.ts:112-115`, `src/lib/ring-buffer.ts:18-102`, new `src/lib/cookie-isolation.ts` | `§2.7` | Resolve explicit `storeId` / `tab.cookieStoreId` (blocking normal-to-Incognito & Firefox Container cookie leaks), enforce `captureInIncognito` on all 5 routes, compute PSL `scheme://eTLD+1` CHIPS `topLevelSite`, preserve longest-path RFC 6265 cookies (`!\0`), and scrub AWS/GCS/CloudFront/OAuth/#fragment/headers in `ExtensionRingBuffer`. |
| `C4-046` | `P0 Critical` | `Root-Cause Fix` | `extension`: `src/lib/background-router.ts:209-223,307-370,414-585`, `src/lib/media-target-selector.ts:133-154`, `src/entrypoints/background.ts:107-128`, new `src/lib/sender-guard.ts` | `§2.7` | Close `pillDownload`/`pillInspect` cross-origin cookie confused-deputy by requiring `catalog.hasTabMediaUrl(tabId, url)` OR exact `sender.tab.url` SOP origin match; enforce same-origin on `spaNavigate`, `isAllowedTransferUrl` on `quickDownload`, schema validation on `updateRules`, and tab-scoped `siteExcluded: boolean` instead of global `excludedHosts`. |
| `C4-050` | `P0 Critical` | `Root-Cause Fix` | `extension`: `src/lib/link-refresh-state.ts:116-171,286-333`, `src/lib/live-handoff.ts:443-459`, `src/lib/firefox-capture.ts:220-235`, `src/entrypoints/background.ts:374-436` | `§2.7` | Gate `LinkRefreshRegistry` behind `rules.enabled`, `captureInIncognito`, and `excludedHosts`; require non-wildcard MIME/ext + filename stem on same-origin refresh and exact `expectedSizeBytes > 0` + basename on cross-origin refresh (staging 0-byte disk refreshes for confirmation); and gate passive `webRequest` & `tabs.onUpdated` observers on Incognito/exclusion rules. |

---

## 2. Subsystem Architecture Specifications (`§2.1` .. `§2.7`)

### 2.1 Zero-Leakage Redaction, Path Anonymization & Diagnostic Export Engine (`vortex-error`, `vortex-observability`, `vortex-application`, `vortex-platform/diagnostics`)

**Owned Defects Addressed (`13`):** `C1-003`, `C1-014`, `C1-020`, `C1-022`, `C1-023`, `C1-024`, `C1-025`, `C1-026`, `C1-027`, `C1-030`, `C1-032`, `C1-074`, `C3-076`.

#### 2.1.1 Threat Model & Formal Invariants (`TH-08`, `TH-03`, `TH-14`, `TH-29`, `ADR-014`..`016`)

Every string crossing into JSONL logs (`core.jsonl`, `bridge.jsonl`, `panic-report.jsonl`, `core-flight-recorder.jsonl`), SQLite error columns (`ApiError`), Tauri/Extension DTOs, stdout dev consoles, or exported `.zip` diagnostic bundles is treated as untrusted potential secret material under `TH-08`:

- **`INV-ZL-01` (Zero-Allocation Clean Fast-Path & Zero False Negatives):** `might_contain_unredacted_secret(bytes: &[u8]) -> bool` MUST execute in `O(N)` time and `O(1)` stack space (`0` heap allocations), returning `true` for any byte slice containing non-UTF-8 sequences (`>= 0x80` invalid UTF-8), URI scheme markers (`://`), any of the `38` sensitive parameter/header/JSON tokens (case-insensitively), or auth-scheme prefixes (`Bearer`/`Basic`/`Digest`/`ApiKey`/`Token`/`AWS4-HMAC-SHA256`) followed by any ASCII whitespace (`' '` or `'\t'`).
- **`INV-ZL-02` (Context-Separated Key Classification):** OAuth/CDN query & fragment keys (`"code"`, `"key"`, `"policy"`, `"expires"`) MUST be scrubbed inside `SensitiveKeyScope::UrlQueryOrFragment`, whereas JSON/tracing structural keys (`SensitiveKeyScope::StructuredJsonKey`) MUST preserve `ApiError.code` (`"VTX-*"`), config `"policy"`, and non-secret identifiers unless their string values independently trigger `might_contain_unredacted_secret`.
- **`INV-ZL-03` (Separator-Agnostic & Unicode-Folded Path Anonymization):** `sanitize_path_for_export` MUST scrub single-backslash (`C:\Users\Alice`), JSON-escaped (`C:\\Users\\Alice`), forward-slash (`D:/Users/Alice`), extended-length (`\\?\C:\Users\Alice`), space-containing (`C:\Users\John Doe`), non-ASCII Unicode (`C:\Users\Ömer` vs `ömer`), and UNC (`\\HOST\Share` / `\\?\UNC\HOST\Share` → `\\<REDACTED_HOST>\<REDACTED_SHARE>`) paths in a single structural pass while applying *both* `explicit_user_profile` and OS `USERPROFILE`/`HOME`.
- **`INV-ZL-04` (Recursive URL, Fragment & Whitespace-Preserving Header Scrubbing):** Both `url::Url` (`full` feature) and zero-dep `fallback_redact_raw_url` (`default-features = false`) MUST scrub `user:pass@`, split query parameters on both `&` and `;`, percent-decode parameter names before sensitivity matching, recursively scrub percent-decoded nested URLs (`depth <= 2`) while neutralizing CRLF (`%0D`/`%0A`), scrub 100% of non-empty `#fragment` values (`#REDACTED`), recognize `http(s)`, `ftp(s)`, `sftp`, `socks4/5/5h`, `ws(s)`, and `rtsp(s)`, and scrub plain-text headers/tokens in-place without collapsing `\r\n`, `\n`, `\t`, or multi-space indentation.
- **`INV-ZL-05` (Level-0 `ApiError` Boundary Containment):** `ApiError` fields MUST be private, validated on construction and deserialization (`category == code.category()`, `!trace_id.is_nil()`), and bounded + scrubbed at `Level 0` (`<= 16` params, keys `<= 64 B`, values `<= 512 B`, `technical_detail <= 2,048 B`) without introducing any upward DAG dependency on `vortex-observability`.
- **`INV-ZL-06` (Fail-Closed Streaming Diagnostic Snapshot Parity):** `DiagnosticBundleBuilder` MUST read bounded log tails (`<= 1,000` lines / `<= 2 MiB` per file) via handle-verified `spawn_blocking` I/O, assert `!might_contain_unredacted_secret(entry.as_bytes())` (failing closed with `VTX-SEC-001`), cache an immutable previewed snapshot (`60s` TTL) so `export_bundle` exports the exact bytes reviewed by the user, and reject UNC/reparse export targets.

#### 2.1.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: `to_ascii_lowercase()` + Sequential `contains` (Live Broken Design) | Option B: Unconditional Full JSON AST + Regex Engine on Every Log Event | Option C (Chosen): 256-Byte ASCII-Folded Bitmask/Trie Pre-Filter + Context-Scoped AST/Span Scrubbers + Token-Bound Streaming ZIP Gate |
|---|---|---|---|
| **Time & Memory Complexity** | `O(10 · N)` time + **`1` full-line heap `String` allocation** per clean event (`C1-030`). | `O(N)` high-constant regex NFA/AST parse + `3–8` heap allocations on 100% of clean events; pulls `regex` (`~1.5 MiB`) into `< 1 MiB` `vortex-bridge.exe`. | **`O(N)` single-pass byte scan, `O(1)` (`0` heap bytes) on clean lines**; allocates only when a candidate secret marker is actually present; zero `regex` dependency. |
| **Threat Resistance (`TH-08`)** | Misses 17 `SENSITIVE_KEYS`, `Bearer\t`, `#fragment`s, `%74oken`, `;`, `socks5://`, `C:\\Users\\`, spaces in usernames, and non-UTF-8 slices (`C1-022..026`). | Regex catastrophic backtracking / clobbering of `ApiError.code` (`C1-027`) unless AST-aware. | **100% coverage** of all 38+ keys, `\t`/quoted auth tokens, `#fragment`s, `%`-encoded keys/nested URLs, JSON-escaped/UNC/Unicode paths, and invalid UTF-8 slices; preserves `ApiError.code`. |
| **TOCTOU & Failure Modes** | `diagnostics.rs` dead idempotence check (`redact(x) != x` after `x = redact(y)`); preview vs export re-reads live files (`C3-076`). | Unbounded `fs::read_to_string` OOMs on large/symlinked logs. | Streaming `2 MiB` tail reader over `SafeHandlePath`; fail-closed `!might_contain_unredacted_secret` verifier; immutable `PreviewSnapshotId` (`60s` TTL). |
| **Portability & DAG Fit** | Couples `ApiError` to unvalidated `pub` fields (`C1-003`). | Cannot link `vortex-observability` into `Level 0` `vortex-error`. | Zero-dep `vortex-error/src/sanitize.rs` at `Level 0`; `no-default-features` parity in `vortex-observability` keeps `vortex-bridge.exe < 400 KiB`. |

#### 2.1.3 Concrete Type Signatures & Algorithm Specifications

```rust
// ============================================================================
// 1. Level 0 Boundary Sanitizer & Private-Field `ApiError` (`crates/vortex-error`)
// ============================================================================
pub const MAX_API_ERROR_PARAMS: usize = 16;
pub const MAX_API_ERROR_PARAM_KEY_BYTES: usize = 64;
pub const MAX_API_ERROR_PARAM_VAL_BYTES: usize = 512;
pub const MAX_API_ERROR_DETAIL_BYTES: usize = 2_048;
pub const MAX_API_ERROR_ACTIONS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(try_from = "ApiErrorWire", into = "ApiErrorWire")]
pub struct ApiError {
    code: ErrorCode,
    category: ErrorCategory,
    recoverability: Recoverability,
    user_message_key: String,
    message_params: BTreeMap<String, String>,
    suggested_actions: Vec<SuggestedAction>,
    technical_detail: String,
    trace_id: TraceId,
}

impl ApiError {
    #[must_use]
    pub fn new(code: ErrorCode, trace_id: TraceId) -> Self { /* enforces non-nil TraceId fallback */ }
    #[must_use] pub const fn code(&self) -> ErrorCode { self.code }
    #[must_use] pub const fn category(&self) -> ErrorCategory { self.category }
    #[must_use] pub const fn recoverability(&self) -> Recoverability { self.recoverability }
    #[must_use] pub fn user_message_key(&self) -> &str { &self.user_message_key }
    #[must_use] pub const fn message_params(&self) -> &BTreeMap<String, String> { &self.message_params }
    #[must_use] pub fn suggested_actions(&self) -> &[SuggestedAction] { &self.suggested_actions }
    #[must_use] pub fn technical_detail(&self) -> &str { &self.technical_detail }
    #[must_use] pub const fn trace_id(&self) -> TraceId { self.trace_id }

    #[must_use]
    pub fn with_param(mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if self.message_params.len() < MAX_API_ERROR_PARAMS {
            let k = crate::sanitize::sanitize_param_key(key.as_ref());
            let v = crate::sanitize::scrub_and_truncate_l0(value.as_ref(), MAX_API_ERROR_PARAM_VAL_BYTES);
            if !k.is_empty() {
                self.message_params.insert(k, v);
            }
        }
        self
    }

    #[must_use]
    pub fn with_technical_detail(mut self, detail: impl AsRef<str>) -> Self {
        self.technical_detail =
            crate::sanitize::scrub_and_truncate_l0(detail.as_ref(), MAX_API_ERROR_DETAIL_BYTES);
        self
    }
}
```

```rust
// ============================================================================
// 2. Level 1A Zero-Allocation Pre-Filter & Context-Scoped Scrubbers (`vortex-observability`)
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveKeyScope {
    /// URL `?query` and `#fragment` parameters (includes `"code"`, `"key"`, `"policy"`, `"expires"`).
    UrlQueryOrFragment,
    /// HTTP header names (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, ...).
    HttpHeaderName,
    /// JSON AST object keys & `tracing::Event` field names (preserves `ApiError.code` `"VTX-*"`, `"policy"`, `"expires"`).
    StructuredJsonKey,
}

/// Zero-allocation `O(N)` ASCII case-folding byte scanner (`0` heap allocations on clean lines).
///
/// Algorithm:
/// 1. Validates UTF-8 chunk continuity in-register; any invalid UTF-8 byte returns `true` (fail-closed -> lossy scrub).
/// 2. Folds ASCII uppercase `b'A'..=b'Z'` via `b | 0x20` and probes a compile-time `FIRST_BYTE_MASK: [u64; 4]`
///    anchoring static needle tables:
///    - Scheme & path markers: `b"://"`, `b"\\users\\"`, `b"/users/"`, `b"/home/"`, `b"\\\\"` (UNC/JSON-escaped)
///    - Whitespace-followed auth schemes (`' '` | `'\t'` | `'\\'` for `\t` in JSON):
///      `bearer`, `basic`, `digest`, `negotiate`, `aws4-hmac-sha256`
///    - Exact/substring secret keys followed within `<= 6` bytes by `'='` or `':'` or `'"'`:
///      `token`, `auth`, `sig`, `key`, `apikey`, `api_key`, `api-key`, `secret`, `pass`, `pwd`,
///      `session`, `sid`, `cookie`, `jwt`, `credential`, `hdnts`, `policy`, `expires`, `code`, `client_secret`
#[must_use]
pub fn might_contain_unredacted_secret(bytes: &[u8]) -> bool;

/// Post-export verification predicate: returns `true` if `bytes` still contains any *unredacted*
/// secret assignment (ignoring tokens whose immediate value is `[REDACTED]` / `REDACTED` or `<USERPROFILE>`
/// or `<REDACTED_HOST>`), enabling `DiagnosticBundleBuilder` to assert 0 residual leaks fail-closed (`C3-076`).
#[must_use]
pub fn contains_residual_unredacted_secret(bytes: &[u8]) -> bool;
```

**Canonical Path Scrubber Algorithm (`sanitize_path_for_export` — `C1-022`, `C1-026`):**
1. Collect explicit profile (`explicit_user_profile`) **and** live environment profiles (`USERPROFILE`, `HOME`), normalizing each profile into its canonical segment tuple `(drive_opt, ["Users", "<username>"])`. For every known profile, match any separator run (`\` | `\\` | `\\\\` | `/`) between components using Unicode case-folding (`char::to_lowercase` eq) so `C:\\Users\\John Doe\\Downloads`, `c:/users/john doe/Downloads`, and `\\?\C:\Users\Ömer\a.zip` collapse cleanly to `<USERPROFILE>\Downloads` (preserving the caller's separator style: `\\` inside JSON strings, `\` or `/` in plain text!).
2. Run a single-pass state-machine scanner over remaining paths:
   - **Extended-length & UNC prefix recognition:**
     - `\\?\UNC\<host>\<share>` or `\\\\?\\UNC\\<host>\\<share>` → `\\<REDACTED_HOST>\<REDACTED_SHARE>` (or JSON-escaped `\\\\<REDACTED_HOST>\\\\<REDACTED_SHARE>`).
     - `\\?\<Drive>:\Users\<User>` or `\\\\?\\<Drive>:\\Users\\<User>` → `<USERPROFILE>` (consuming both `\\?\` and `<Drive>:`, never emitting corrupted `\\?\<USERPROFILE>`!).
     - Standard UNC `\\<host>\<share>` (where `<host>` is not `.` or `?`) → `\\<REDACTED_HOST>\<REDACTED_SHARE>` (and if `<share>` is `Users\<User>`, collapses the user segment as well).
   - **Generic `<Drive>:(/+|\+)Users(/+|\+)<User>(/+|\+)` and `/home/<User>/`:** Consumes `<Drive>:` across both `\` and `/` (`D:/Users/Other/file.iso` → `<USERPROFILE>/file.iso`), consumes consecutive separator runs (`\\` in JSONL), and advances `<User>` up to the **next path separator or closing quote/control char** (`\` | `/` | `"` | `'` | `\r` | `\n` | `\0`) — **never stopping on `' '` (ASCII space)** when followed by a valid path separator `\`/`/` before a quote/newline, so `D:\Users\John Doe\Downloads\a.zip` anonymizes to `<USERPROFILE>\Downloads\a.zip`!

#### 2.1.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`crates/vortex-error/src/sanitize.rs` (NEW — `~135` Prod LOC, `#![forbid(unsafe_code)]`) & `crates/vortex-error/src/api_error.rs` (`155` → `~210` Prod LOC) [`C1-003`]:**
   - Extract `ApiErrorWire` (`Deserialize`/`Serialize`) in `api_error.rs`; change all 8 `ApiError` fields from `pub` to private with const/borrowed getters (`code()`, `category()`, `recoverability()`, `user_message_key()`, `message_params()`, `suggested_actions()`, `technical_detail()`, `trace_id()`); update workspace read sites from `err.code` to `err.code()` (or coordinate getter migration cleanly in Wave 1).
   - In `TryFrom<ApiErrorWire> for ApiError`, reject `wire.category != wire.code.category()`, `wire.trace_id.is_nil()`, `wire.user_message_key.trim().is_empty()`, and `wire.suggested_actions.len() > MAX_API_ERROR_ACTIONS`; pass every `message_params` entry and `technical_detail` through `sanitize::scrub_and_truncate_l0`.
2. **`crates/vortex-observability/src/redaction/` (Split `530`-LOC `WARN-SIZE` `redaction.rs` into 5 focused submodules, each `<= 210` Prod LOC) [`C1-022`, `C1-023`, `C1-024`, `C1-025`, `C1-026`, `C1-027`, `C1-030`]:**
   - `redaction/mod.rs` (`~110` LOC): Public facade re-exporting `RedactedUrl`, `SensitiveKeyScope`, `is_sensitive_key_in_scope`, `might_contain_unredacted_secret`, `contains_residual_unredacted_secret`, `redact_sensitive_text`, `sanitize_path_for_export`, and `secret_string_from_exact_utf8`.
   - `redaction/scanner.rs` (`~185` LOC): `FIRST_BYTE_MASK` + static lowercase needle trie `might_contain_unredacted_secret(&[u8])` (`0` heap allocs, handles non-UTF-8 & `Bearer\t`) and `contains_residual_unredacted_secret(&[u8])`, plus `is_sensitive_key_in_scope(key, scope)` separating `UrlQueryOrFragment` from `StructuredJsonKey` (fixing `ApiError.code` destruction in `redact_json_value` and `flight_recorder.rs:153,167`).
   - `redaction/url_scrub.rs` (`~205` LOC): Unified `SCHEMES` (`https`, `http`, `ftps`, `ftp`, `sftp`, `socks5`, `socks5h`, `socks4`, `ws`, `wss`, `rtsp`, `rtsps`); both `redact_parsed_url` and `fallback_redact_raw_url` unconditionally scrub any `#fragment` (`#REDACTED`) regardless of whether `?` or `=` is present, split query pairs on `&` and `;`, percent-decode keys before `is_sensitive_key_in_scope(..., UrlQueryOrFragment)`, and recursively scrub/re-encode nested `http(s)`/`ftp(s)`/`socks5` query values (`depth <= 2`) while stripping `%0d`/`%0a` CRLF.
   - `redaction/header_scrub.rs` (`~175` LOC): Index-cursor scanner over `&str` preserving exact original whitespace (`\r\n`, `\n`, `\t`, multi-space alignment); scrubs line-start and mid-line `Cookie:`, `Set-Cookie:`, `Authorization:`, `Proxy-Authorization:`, `X-Api-Key:`, `X-Auth-Token:`, `X-Amz-Security-Token:`; handles `k="Bearer SECRET"` / `k='Basic SECRET'` / `Authorization: Digest ...` / `AWS4-HMAC-SHA256 ...`; and splits unspaced `&`/`;` `k=v` chains token-by-token.
   - `redaction/path_scrub.rs` (`~195` LOC): Separator-run-aware (`\`, `\\`, `/`), Unicode-case-folded path scrubber handling `C:\\Users\\Alice`, `D:\Users\John Doe\...`, `\\?\C:\Users\...`, `D:/Users/...`, `\\HOST\Share`, and `\\?\UNC\HOST\Share`, applying both explicit and env profiles.
3. **`crates/vortex-observability/src/logging.rs` (`426` → `~435` Prod LOC), `src/rotation.rs` (`429` → `~445` Prod LOC) & `tests/zero_leakage.rs` [`C1-014`, `C1-020`, `C1-032`]:**
   - `logging.rs:323-330`: Wrap `dev_pretty_console` writer in `RedactingMakeWriter` (scrubbing every formatted console event via `might_contain_unredacted_secret` -> `redact_sensitive_text`) and filter it with an `EnvFilter` cloned from `config.default_filter`.
   - `logging.rs:380-425`: Guard `install_panic_hook` with `static PANIC_HOOK_INSTALLED: Once = Once::new();`; scrub both `location` and `Backtrace::force_capture().to_string()` through `sanitize_path_for_export(..., None)` + `redact_sensitive_text`; write panic records through a bounded `Mutex<SizeRotatingFile>` (`panic-report.jsonl`, `2 MiB × 3` archives) and dump Flight Recorder atomically to a single bounded `panic-flight-latest.jsonl` (`<= 2 MiB`) so caught actor panics under `panic = "unwind"` never leak PII or exhaust disk.
   - `rotation.rs:181-206`: Match rotated archives strictly against `is_numbered_archive_filename(file_name, stem)` (`{stem}.{u32}.jsonl.gz`, plus `panic-report.{u32}.jsonl.gz` and `panic-flight-latest.jsonl`); clamp `let effective_days = retention_days.max(1);`; treat `modified > now` (backward clock jump) safely without permanent retention leak.
   - `tests/zero_leakage.rs`: Add comprehensive multi-surface adversarial regression tests covering all 10 `C1-032` blind spots and `--no-default-features`.
4. **`crates/vortex-application/src/{dto.rs, ports.rs, media_port.rs}` [`C1-074`]:**
   - Remove `pub url: String` from `StagedDownloadDto` (retaining `staged_id` + redacted `display_url`); encapsulate `ClipboardUrlDetectedDto` with redacted `fmt::Debug`, validated URL, and `auto_start()` returning constant `false` (deserializing `true` fails closed); implement custom redacted `fmt::Debug` (`RedactedUrl`) on `MediaInspectResultDto`, `MediaDownloadDispatchAckDto`, and `MediaDetectedNoticeDto`; add mandatory `origin_key: OriginKey` to `MediaInspectCommand` and `MediaDownloadDispatchCommand`; persist `NeedsAttention.trace_id` on `DownloadState::NeedsAttention` instead of minting fresh `TraceId::new()` per UI poll; clamp non-finite `f64` speeds to `0.0`; make `QueueRecord::{from_domain, to_domain}` return `AppResult<_>` failing closed on corrupt `schedule_json` / invalid `QueueId`; and wire `AppEvent::LowDiskSpace` (in `vortex-engine` supervisor volume auto-pause), `AppEvent::ConnectivityChanged` (in `vortex-engine` retry unfreeze + Tauri relay), and `AppEvent::MediaDetected` (Tauri UI notification relay).
5. **`crates/vortex-platform/src/diagnostics.rs` (`502` → `~490` Prod LOC) [`C3-076`]:**
   - Offload `collect_sanitized_entries` file reads and `export_bundle` writes to `tokio::task::spawn_blocking`; replace `std::fs::read_to_string(&log_file)` with `read_verified_tail_lines(&log_file, &self.log_dir, 1_000, 2 * 1024 * 1024, trace_id)` (opening via `FILE_FLAG_OPEN_REPARSE_POINT` and seeking from `EOF` in `64 KiB` chunks — `O(1)` `<= 2 MiB` bounded RAM); scrub `ev.target` and `trace_id` in `recent_logs`; replace the dead `redact_sensitive_text(&final_scrubbed) != final_scrubbed` check in `make_entry:220` with `if contains_residual_unredacted_secret(final_scrubbed.as_bytes()) { return Err(VortexError::coded(ErrorCode::SecPolicyViolation, ...)); }`; store the built archive inside `Mutex<Option<CachedDiagnosticPreview>>` (`60s` monotonic TTL) during `preview_bundle` so `export_bundle` writes the exact reviewed bytes; replace `.unwrap_or(0)` in `build_pkzip_archive` (`295-297, 323-325, 347-350`) with `map_err` returning `VTX-BUG-001`; remove `create_dir_all` side-effect from `check_health:370`; and validate `dest_zip_path` (rejecting UNC `\\`, device prefixes, non-`.zip` extension, `data_dir` overwrites, and ancestor/target reparse points) while writing to a CSPRNG/trace-unique `.zip.{tid}.tmp` + `file.sync_all()` + RAII temp cleanup guard on rename error.

---

### 2.2 Single-Source Canonical Security Classifiers, RFC Validators & Aggregate Invariants (`vortex-domain` → `@vortex/protocol` & Desktop UI)

**Owned Defects Addressed (`9`):** `C1-036`, `C1-047`, `C1-048`, `C1-062`, `C1-063`, `C1-064`, `C1-065`, `C1-066`, `C1-069`.

#### 2.2.1 Threat Model & Formal Invariants (`TH-01`..`TH-04`, `TH-10`, `TH-21`..`TH-23`, `TH-26`, `TH-30`)

`vortex-domain` (`Level 1B`, `#![forbid(unsafe_code)]`, `0` I/O dependencies, `core::net::*`) is the **single canonical mathematical source of truth** for every URL, IP, domain-origin, filename, magic-byte, extension, HTTP validator, and `Download` aggregate security invariant:

- **`INV-DOM-01` (Complete RFC 6890 + IPv6-Transition SSRF Closure):** `is_forbidden_ssrf_ip(ip: core::net::IpAddr) -> bool` MUST return `true` for every non-global IPv4 range (including `192.0.0.0/24` and `192.88.99.0/24`), every non-global native IPv6 range (`::/128`, `::1/128`, `::/96`, `100::/64`, `2001::/23` including Teredo `2001:0000::/32` and Benchmarking `2001:2::/48`, `2001:db8::/32`, `3fff::/20`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`), and every IPv4-embedding IPv6 transition address whose embedded 32-bit IPv4 satisfies `is_forbidden_v4` across Mapped (`::ffff:0:0/96`), SIIT (`::ffff:0:0:0/96`), NAT64 Well-Known (`64:ff9b::/96`), NAT64 Local-Use (`64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001:0000::/32` XOR `0xffff_ffff`).
- **`INV-DOM-02` (Canonical URL & Non-Special `ftps://` Parity):** Raw URL strings MUST NEVER be used downstream after validation. `CanonicalUrl::parse_download` and `CanonicalUrl::parse_http` MUST reject raw CTLs (`0x00..=0x1F`, `0x7F`), `\` anywhere in scheme/authority, protocol-relative `//` or UNC `\\`, port `0`, and (for `parse_http`) embedded userinfo; `ftps://` MUST be normalized via an `https://` shadow parse so WHATWG IPv4 octal/hex/integer canonicalization (`ftps://127.1`, `ftps://0x7f000001`), Punycode IDNA, and default port `990` apply identically to special schemes; `OriginKey` MUST strip all trailing DNS root dots (`.`).
- **`INV-DOM-03` (PSL `eTLD+1` Cross-Origin Classification):** `is_cross_origin_host(a, b)` MUST compare IPv4/IPv6 literals by exact normalized IP equality (never suffix-splitting octets!) and compare domain names by registrable `eTLD+1` against a compact embedded ICANN + private-cloud (`github.io`, `githubusercontent.com`, `amazonaws.com`, `cloudfront.net`, `pages.dev`, `vercel.app`, `co.uk`, `com.au`, etc.) Public Suffix trie.
- **`INV-DOM-04` (`4 KiB` BOM-Aware Magic & `56`-Extension Execution Shield):** `ContentSecurityInspector` MUST inspect up to `4,096` header bytes after decoding UTF-8/UTF-16LE/UTF-16BE BOMs, detect XML-tokenized SVG scripts/event-handlers/`<foreignObject>`, classify `CompoundMsi` and `CabArchive` as executable binaries, flag extensionless `MZ`/`ELF`/`Mach-O` payloads, check all `56` Windows high-risk execution extensions and multi-dot/space-padded double extensions, and lock `block_enter_shortcut = true` on `Danger`, `WeaponizedScriptOrShortcut`, and `HtmlTrap`.
- **`INV-DOM-05` (Strict Filename Containment & UTF-16 Collision Bounds):** `FilenameSanitizer` MUST neutralize `CONIN$`, `CONOUT$`, `CLOCK$` alongside `CON`..`LPT³`, strip all Unicode Bidi/invisible/Tag characters (`U+00AD`, `U+034F`, `U+180E`, `U+2060..2064`, `U+E0000..E007F`), return `Err(VTX-SEC-001)` without silent mutation in `validate_strict_filename`/`safe_join`, and guarantee `resolve_collision` never exceeds `MAX_FILENAME_UTF16_UNITS = 180` / `MAX_FILENAME_BYTES = 200` and always preserves `.{ext}` on `UUIDv7` fallback.
- **`INV-DOM-06` (RFC 9110 Validator & Aggregate Deserialization Safety):** `EtagValidator::parse` and `LastModifiedValidator` MUST enforce strict CTL-free RFC 9110 §8.8.3 / §5.6.7 syntax; `Download` and `SegmentMap` MUST enforce private fields + validated deserialization; and `link_refresh_prefix_window` MUST select the widest contiguous completed interval up to `64 KiB` while `apply_link_refresh` prevents `total_size == None` truncation and purges cross-origin metadata.

#### 2.2.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: Ad-Hoc String Splits, 2-Label Tail & `512 B` ASCII Prefix (Live Broken Design) | Option B: Heavy Runtime Crates (`publicsuffix`, `regex`, `xmltree`) Across Domain & Extension | Option C (Chosen): `const fn` CIDR Bitmask SSRF + Shadow-Parsed `CanonicalUrl` + Static Binary-Searched PSL Table + `4 KiB` Streaming Tokenizer + Codegen-Verified `56`-Ext Registry |
|---|---|---|---|
| **Time & Memory Complexity** | `O(N)` with multiple `String` lowercasing allocs; `resolve_collision` runs up to `100,000` sync probes (`C1-066`). | Full PSL list adds `~220 KiB` uncompressed data (breaching MV3 `< 200 KiB` extension budget!) + DOM tree heap allocations. | **`O(1)` (`< 15 ns`) `const fn` IP bitmasks**; **`O(L · log P)` (`< 80 ns`, `0` allocs)** static sorted PSL table (`~14 KiB` compact multi-label ccTLD + cloud suffix table); **`O(W)` (`W <= 4096 B`)** zero-DOM byte/XML state machine; `resolve_collision` bounded at `<= 64` probes before `UUIDv7`. |
| **Threat Resistance** | Bypassed by NAT64/SIIT/6to4/Teredo (`C1-063`), `ftps://127.1` & `\` (`C1-064/065`), `> 512B` comments / UTF-16 BOM / `onload =` / `.msi` as `.mp4` (`C1-062`), `CONIN$` / `U+2060` (`C1-066`), and `1..4B` prefix refresh splices (`C1-047`). | Closes PSL/XML gaps but bloats thin targets and violates `vortex-domain` minimalism. | **100% closure** across all RFC 6890/6052/8215/2765/3056/4380 vectors, `ftps://` host tricks, UTF-16/4KiB HTML/SVG smuggling, 56 Windows exec extensions, CRLF ETag injection, and `64 KiB` prefix verification. |
| **Cross-Language Parity** | Rust has `40` extensions, `FileTypeBadge.tsx` has `20` (`C4-018`), `@vortex/protocol` has loose `.trim()` URL check (Blueprint 04 `@vortex/protocol` boundary). | Separate Rust and npm libraries diverge on edge cases. | Single canonical Rust registry in `vortex-domain/src/security/extensions.rs` verified at `cargo test` time against `@vortex/protocol` & Desktop UI TypeScript constants (`0` drift possible). |

#### 2.2.3 Concrete Type Signatures & Algorithm Specifications

```rust
// ============================================================================
// 1. Complete RFC 6890 + IPv6 Transition SSRF Classifier (`vortex-domain/src/sanitization/ssrf.rs`)
// ============================================================================
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[must_use]
pub const fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

#[must_use]
pub const fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()                    // 127.0.0.0/8 (RFC 1122)
        || v4.is_private()              // 10/8, 172.16/12, 192.168/16 (RFC 1918)
        || v4.is_link_local()           // 169.254.0.0/16 incl. IMDS 169.254.169.254 (RFC 3927)
        || v4.is_broadcast()            // 255.255.255.255/32
        || v4.is_documentation()        // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737)
        || v4.is_unspecified()          // 0.0.0.0/32
        || v4.is_multicast()            // 224.0.0.0/4
        || a == 0                       // 0.0.0.0/8 "This network" (RFC 791 / RFC 6890)
        || (a == 100 && (b & 0xC0) == 64) // 100.64.0.0/10 Shared CGNAT (RFC 6598)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF Protocol Assignments (RFC 6890)
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 Deprecated 6to4 Relay Anycast (RFC 7526)
        || (a == 198 && (b & 0xFE) == 18) // 198.18.0.0/15 Benchmarking (RFC 2544)
        || a >= 240                     // 240.0.0.0/4 Reserved for Future Use (RFC 1112)
}

#[must_use]
pub const fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();

    // 1. Deprecated IPv4-compatible `::/96` (including `::` unspecified and `::1` loopback) -> ALWAYS block!
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return true;
    }
    // 2. IPv4-mapped `::ffff:0:0/96` (RFC 4291) AND SIIT IPv4-translated `::ffff:0:0:0/96` (RFC 2765)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && ((s4 == 0 && s5 == 0xffff) || (s4 == 0xffff && s5 == 0)) {
        return is_forbidden_v4(segments_to_v4(s6, s7));
    }
    // 3. NAT64 Well-Known Prefix `64:ff9b::/96` (RFC 6052) AND Local-Use `64:ff9b:1::/48` (RFC 8215)
    if s0 == 0x0064 && s1 == 0xff9b && ((s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) || s2 == 0x0001) {
        return is_forbidden_v4(segments_to_v4(s6, s7));
    }
    // 4. 6to4 `2002::/16` (RFC 3056) embeds IPv4 in `s1, s2`
    if s0 == 0x2002 {
        return is_forbidden_v4(segments_to_v4(s1, s2));
    }
    // 5. Teredo `2001:0000::/32` (RFC 4380, obfuscated client IPv4 in `~s6, ~s7`) & IETF `2001::/23` (RFC 2928 / 5180 Benchmarking `2001:2::/48`)
    if s0 == 0x2001 && (s1 & 0xfe00) == 0x0000 {
        return true;
    }
    // 6. Discard-Only `100::/64` (RFC 6666)
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return true;
    }
    // 7. Documentation `2001:db8::/32` (RFC 3849) and `3fff::/20` (RFC 9637)
    if (s0 == 0x2001 && s1 == 0x0db8) || (s0 == 0x3fff && (s1 & 0xf000) == 0) {
        return true;
    }
    // 8. Unique-Local `fc00::/7` (RFC 4193), Link-Local `fe80::/10`, Deprecated Site-Local `fec0::/10` (RFC 3879), Multicast `ff00::/8`
    (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 & 0xff00) == 0xff00
}

const fn segments_to_v4(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}
```

```rust
// ============================================================================
// 2. Canonical URL, OriginKey & Non-Special `ftps://` Shadow Normalization (`url_guard.rs`)
// ============================================================================
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(try_from = "String", into = "String")]
pub struct OriginKey(String); // Guaranteed canonical `"scheme://normalized_host_no_trailing_dot:port"`

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrl {
    parsed: Url,
    origin: OriginKey,
    parsed_host_ip: Option<IpAddr>,
}

impl CanonicalUrl {
    /// Parses & normalizes `http`, `https`, `ftp`, or `ftps` URLs:
    /// 1. Rejects empty, `> 8,192` UTF-8 bytes, ANY ASCII control char (`0x00..=0x1F`, `0x7F` — blocking
    ///    silent `\r`/`\n`/`\t` stripping), leading `\\` or `//`, and `\` before `?`/`#` (`C1-064`, `C1-065`).
    /// 2. If scheme is case-insensitive `ftps://`, replaces the 4-byte prefix with `https://` for WHATWG
    ///    special-scheme authority parsing (normalizing `127.1` -> `127.0.0.1`, `0x7f000001`, Punycode,
    ///    rejecting invalid IPv6 brackets), checks `port != Some(0)`, computes default port `990`
    ///    (`80` for `http`, `443` for `https`, `21` for `ftp`), and reconstructs the canonical `ftps://` `Url`.
    /// 3. Strips trailing `.` from `host_str()` when minting `OriginKey` (`https://cdn.example.com:443`).
    pub fn parse_download(raw: &str, allow_userinfo: bool) -> DomainResult<Self>;

    /// Strictly allows ONLY `http` and `https` with `allow_userinfo = false` (blocks `https://trusted.com@evil.example`).
    pub fn parse_http(raw: &str) -> DomainResult<Self>;

    #[must_use] pub fn as_str(&self) -> &str { self.parsed.as_str() }
    #[must_use] pub const fn url(&self) -> &Url { &self.parsed }
    #[must_use] pub const fn origin_key(&self) -> &OriginKey { &self.origin }
    #[must_use] pub const fn host_ip(&self) -> Option<IpAddr> { self.parsed_host_ip }
}
```

```rust
// ============================================================================
// 3. Unified 56-Extension High-Risk Windows Execution Registry & 4 KiB Sniffer (`security/*`)
// ============================================================================
pub const MAGIC_SNIFF_WINDOW_BYTES: usize = 4_096;

/// Canonical 56-entry Windows executable, installer, script, macro, shortcut, and disk-image registry.
/// Exported for compile/test-time parity verification against `@vortex/protocol` & Desktop UI (`C4-018`).
pub const HIGH_RISK_EXECUTABLE_EXTENSIONS: &[&str] = &[
    // Native binaries, drivers & control applets (8)
    "exe", "dll", "sys", "scr", "cpl", "com", "pif", "xll",
    // Windows Installers, packages & cabinet containers (10)
    "msi", "msp", "msu", "msix", "msixbundle", "appx", "appxbundle", "appinstaller", "cab", "diagcab",
    // Command shells, PowerShell, WSH, HTA & scriptlets (14)
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sct", "wsc",
    // Registry, setup, management console & Java (5)
    "reg", "inf", "msc", "jar", "one",
    // Shell shortcuts, ClickOnce, search/library connectors & themes (11)
    "lnk", "scf", "url", "website", "chm", "application", "appref-ms",
    "library-ms", "search-ms", "settingcontent-ms", "deskthemepack",
    // Macro-enabled Office containers (4)
    "docm", "xlsm", "pptm", "dotm",
    // Mountable disk images (4)
    "iso", "img", "vhd", "vhdx",
];
```

#### 2.2.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`crates/vortex-domain/src/sanitization/` (Split `572`-LOC `WARN-SIZE` `sanitization.rs` into 4 submodules, each `<= 230` Prod LOC) [`C1-063`, `C1-065`, `C1-066`, `C1-069`]:**
   - `sanitization/ssrf.rs` (`~135` LOC): `is_forbidden_ssrf_ip`, `is_forbidden_v4`, `is_forbidden_v6` covering NAT64, SIIT, 6to4, Teredo, Site-Local, Discard, Benchmarking, Documentation, `::/96`, `192.0.0.0/24`, and `192.88.99.0/24`.
   - `sanitization/url_guard.rs` (`~195` LOC): `OriginKey`, `CanonicalUrl::{parse_download, parse_http}`, non-special `ftps://` shadow normalization (updating `clipboard.rs:144-190` to classify via `CanonicalUrl::parse_download` so `ftps://127.1/a.zip` returns `ClipboardUrlMatch::Ignore`!).
   - `sanitization/filename.rs` (`~225` LOC): Adds `CONIN$`, `CONOUT$`, `CLOCK$`; expands `is_bidi_or_zero_width_spoof` (`U+00AD`, `U+034F`, `U+180E`, `U+2060..2064`, `U+FE00..FE0F`, `U+E0000..E007F`); fixes `sanitize_untrusted` trailing-`..`/separator fallback to `"download.bin"`; re-splits percent-decoded URL path segments on `/` and `\`; makes `validate_strict_filename` & `safe_join` fail closed with `Err(VTX-SEC-001)` on any disallowed character, reserved device, or spoofing codepoint; enforces `MAX_FILENAME_UTF16_UNITS = 180` & `MAX_FILENAME_BYTES = 200` with Unicode-whitespace post-cut trimming; and bounds `resolve_collision` at `64` probes before deterministic `.{ext}`-preserving, length-clamped `UUIDv7` fallback.
   - `sanitization/mod.rs` (`~110` LOC): Re-exports `FilenameSanitizer`, `CategorizationPolicy`, `OriginKey`, `CanonicalUrl`, `is_forbidden_ssrf_ip`.
2. **`crates/vortex-domain/src/security/` (Split `558`-LOC `WARN-SIZE` `security.rs` into 4 submodules, each `<= 240` Prod LOC) [`C1-062`, `C1-064`, `C1-069`]:**
   - `security/extensions.rs` (`~150` LOC): `HIGH_RISK_EXECUTABLE_EXTENSIONS` (`56` exts), `WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS`, `BAIT_INNER_EXTENSIONS` (expanded with `svg`, `iso`, `rtf`, `csv`, `m4a`, `tar`, `gz`, `xz`), Win32 trailing `[. ]+$` + `:ads` stripper, and multi-segment whitespace-trimmed `has_deceptive_double_extension` (catching `"Invoice.pdf .exe"`, `"Movie.mp4.2026.exe"`, `"archive.tar.gz.exe"`).
   - `security/magic.rs` (`~235` LOC): `4,096`-byte `sniff_magic_bytes` with UTF-8/UTF-16LE/UTF-16BE BOM decoder, `CompoundMsi` & `CabArchive` included in `is_executable_binary()`, `VhdxImage` (`vhdxfile`), `MachO`, `RegScript`, `InternetShortcut`, `ShebangScript`, polyglot secondary scan preventing false `VerifiedMatch`, comment/XML-skipping HTML root detector (`<body`, `<iframe`, `<meta`, `<title`, `<div`), and XML-tokenized `SvgWithScript` detector (`on[a-z]+\s*=`, `<*:script`, `<*:foreignobject`, entity-decoded `javascript:`).
   - `security/psl.rs` (`~180` LOC): `extract_url_host` delegating to `CanonicalUrl::parse_download` (blocking `\` confusion and handling uppercase `HTTPS://`/`FTP://`/`FTPS://` + strict `[IPv6]`), IPv4/IPv6-safe `is_cross_origin_host`, and binary-searched static PSL suffix table (`registrable_domain`).
   - `security/mod.rs` (`~145` LOC): `ContentSecurityInspector` checking `application/xhtml+xml` & `image/svg+xml`, flagging extensionless `MZ`/`ELF`/`MachO`, and setting `block_enter_shortcut = is_danger || is_weaponized_container || has_html_trap`.
   - `crates/vortex-domain/tests/security_adversarial.rs` (NEW — `~280` Test LOC): Exhaustive adversarial unit + Unicode `proptest` suites (`C1-069`).
3. **`crates/vortex-domain/src/value_objects.rs` (`748-859`), `src/download.rs` (`60-197, 349-548, 956-980`), `src/range_set.rs` (`265-366`) [`C1-036`, `C1-047`, `C1-048`]:**
   - `EtagValidator::parse`: Require exact `"..."` or `W/"..."` (case-sensitive `W/`, zero inner whitespace, length `>= 3` inside quotes, every interior byte matching `b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80`); validate `LastModifiedValidator::raw_http_date` against strict 29-char ASCII IMF-fixdate grammar (`!contains_ctl`) before emitting `IfRangeDirective::SendHeader` (`C1-036`).
   - `link_refresh_prefix_window`: Select `completed.iter().max_by_key(|r| (r.len().min(LINK_REFRESH_PREFIX_BYTES), std::cmp::Reverse(r.start())))` so `[0, 4), [1 MiB, 10 MiB)` verifies a full `64 KiB` window `[1 MiB, 1 MiB + 64 KiB)` instead of `4` bytes; in `apply_link_refresh`, reject `update.total_size.is_some_and(|t| t < self.segments.completed.max_end())` when `self.total_size.is_none()`, allow updating `total_size` when `downloaded_bytes() == 0`, purge `referrer`, `top_level_site`, `user_agent`, `headers`, and `max_chunk_lease_bytes` whenever `OriginKey` changes, and unify `DownloadCommand::RefreshLink` with `apply_link_refresh` (`C1-047`).
   - Privatize fields of `Download`, `ActiveSegment`, and `SegmentMap` behind validated constructors and `#[serde(try_from)]` persistence DTOs enforcing `FilenameSanitizer::validate_strict_filename(&file_name)`, single-source `total_size()`/`supports_range()`/`downloaded_bytes()`, `assigned_range.start() <= cursor <= active_lease_end <= assigned_range.end() <= total_size`, unique `WorkerId`s, and finite non-negative `NonNanF64` speeds (`C1-048`).

---

### 2.3 Volatile Secret-Memory Hygiene & Origin-Pinned `TH-28` Credential Architecture (`vortex-application`, `vortex-storage`, `vortex-engine`, `vortex-media`, `vortex-platform/clipboard`)

**Owned Defects Addressed (`8`):** `C1-071`, `C1-079`, `C1-087`, `C2-029`, `C2-054`, `C3-043`, `C3-050`, `C3-077`.

#### 2.3.1 Threat Model & Formal Invariants (`TH-04`, `TH-08`, `TH-09`, `TH-28`, `TH-31`, `ADR-008`, `ADR-019`)

- **`INV-MEM-01` (Zero Hidden Heap Reallocations & Zero `shrink_to_fit` Freed-Slab Residues):** Secret strings (`Cookie`, `Authorization`, FTP passwords, Win32 `CF_UNICODETEXT` clipboard buffers, IPC credential frames, DPAPI wire envelopes, and HLS `AES-128` 16-byte keys) MUST NEVER be constructed through growing `String`/`Vec` reallocations or `SecretString::from(String)` (which invokes `String::into_boxed_str()` → `Vec::shrink_to_fit()`, leaving an un-zeroized plaintext copy in `mimalloc` freelists whenever `capacity > len`). Every secret buffer MUST be allocated once at its exact pre-computed byte capacity inside `Zeroizing<Vec<u8>>` / `Zeroizing<Box<[u8]>>`.
- **`INV-MEM-02` (Volatile DSE-Proof Zeroization Before `LocalFree` & Async Offloading):** All Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`) and clipboard (`OpenClipboard` / `GetClipboardData`) calls MUST execute inside `tokio::task::spawn_blocking`, and every Win32 `LocalAlloc` plaintext blob MUST be wrapped in an RAII guard calling `zeroize::Zeroize::zeroize` (volatile memory barrier immune to LLVM ThinLTO Dead-Store Elimination) strictly prior to `LocalFree` on every normal, error, and panic-unwind exit.
- **`INV-MEM-03` (Authenticated CSPRNG Non-Windows Secret Store):** Non-Windows builds MUST seal secrets using `ring::aead::CHACHA20_POLY1305` with a `32`-byte `ring::rand::SystemRandom` master key persisted at `<data_dir>/.vortex.master.key` (`0600`, `O_NOFOLLOW`), a fresh `12`-byte CSPRNG nonce per write, and `Aad::from(download_id)` — never deriving keys from `$USER || download_id`.
- **`INV-TH28-01` (Non-Nullable Pre-Redirect Origin Pinning):** `OriginPinnedCredentials` MUST be impossible to construct without a validated `OriginKey` (`origin_key: None` is unrepresentable at compile time). Credentials MUST be pinned strictly to the **initial pre-redirect, pre-canonicalizer URL's `OriginKey`**, and `origin_matches(&target_url)` MUST fail closed (`false`) on any parse failure or origin mismatch.
- **`INV-TH28-02` (Every-Hop Re-Verification & Cancel-Safe Rotation):** `origin_matches(&final_url)` MUST be re-verified after every HTTP probe redirect (`DownloadActor`, `SegmentFetcher`, `AesKeyCache`, `track_transfer`), stripping `Cookie`, `Authorization`, cross-origin `Referer`, and custom auth headers whenever `final_url` crosses origins or downgrades `https -> http`; `LinkRefresh` credential rotation MUST commit SQLite aggregate state *before* rotating DPAPI secrets inside a non-cancellable commit section with compensating rollback.

#### 2.3.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: `SecretString::from(String)` + `Option<String>` Origin Key + `ptr::write_bytes` (Live Broken Design) | Option B: Per-Range-Request Live DPAPI / OS Keyring Lookup Without In-Memory Session Cache | Option C (Chosen): Exact-Capacity `Zeroizing<Box<[u8]>>` + RAII Volatile `DpapiBlobGuard` / `ChaCha20-Poly1305` + Compile-Time Non-Nullable `OriginPinnedCredentials` |
|---|---|---|---|
| **Time & Memory Complexity** | `O(N)` with `2–4` un-zeroized heap copies per decode (`C2-054`, `C3-077`); Unix cipher runs `65,536` SHA-256 hashes for `64 KiB` (`32×` CPU waste). | `5–30 ms` synchronous `LSASS.exe` ALPC round-trip on every `2–9 MiB` range lease, collapsing multi-worker 10 Gbps throughput. | **`O(N)` single exact-capacity allocation (`0` reallocations)**; `ChaCha20-Poly1305` seals `64 KiB` in `< 40 µs`; `O(1)` (`< 25 ns`) in-memory `OriginKey` check per range hop. |
| **Threat Resistance (`TH-08` / `TH-28`)** | ThinLTO eliminates `ptr::write_bytes` before `LocalFree`; `origin_key: None` fails open (`true`); post-redirect `final_url` pins Origin A cookies to Origin B (`C1-079`, `C2-029`, `C3-043`, `C3-050`). | Still vulnerable to cross-origin redirect replay if `final_url` overwrites `base_req.url`. | **Zero plaintext heap residue**; LLVM-DSE-proof `zeroize`; compile-time impossibility of unpinned credentials; automatic stripping across all redirect, HLS/DASH, and media track hops. |
| **Crash & Timeout Atomicity** | `LinkRefresh` wipes DPAPI secrets *before* `download_repo.save` under a `1,500ms` cancel-dropping `timeout` (`C1-087`). | N/A | Probe + `64 KiB` prefix check bounded by `1,500ms`; subsequent SQLite-first + compensating-DPAPI commit executes inside an uncancellable commit guard + `ON DELETE CASCADE` FK. |

#### 2.3.3 Concrete Type Signatures & Algorithm Specifications

```rust
// ============================================================================
// 1. Zero-Reallocation Secret Constructor (`vortex-observability/src/redaction/mod.rs`)
// ============================================================================
/// Converts an exact-capacity `Zeroizing<Vec<u8>>` into `secrecy::SecretString` with ZERO
/// `shrink_to_fit()` reallocation (`len == capacity` invariant).
pub fn secret_string_from_zeroizing_utf8(mut raw: Zeroizing<Vec<u8>>) -> Option<SecretString> {
    if raw.is_empty() || std::str::from_utf8(&raw).is_err() {
        raw.zeroize();
        return None;
    }
    // Allocate exact-sized `Box<[u8]>` (`capacity == len`), copy once, and zeroize `raw` immediately.
    let mut exact: Box<[u8]> = vec![0_u8; raw.len()].into_boxed_slice();
    exact.copy_from_slice(&raw);
    raw.zeroize();

    // `Vec::from(Box<[u8]>)` preserves `capacity == len`, so `String::into_boxed_str()` is a 0-alloc no-op.
    match String::from_utf8(Vec::from(exact)) {
        Ok(s) => {
            debug_assert_eq!(s.len(), s.capacity());
            Some(SecretString::new(s.into_boxed_str()))
        }
        Err(err) => {
            let mut leaked = err.into_bytes();
            leaked.zeroize();
            None
        }
    }
}
```

```rust
// ============================================================================
// 2. Compile-Time Non-Nullable `OriginPinnedCredentials` (`vortex-application/src/origin_credentials.rs`)
// ============================================================================
#[derive(Clone)]
pub struct OriginPinnedCredentials {
    cookies: Option<SecretString>,
    authorization: Option<SecretString>,
    pinned_origin: OriginKey, // Private & non-optional: illegal `None` state is unrepresentable!
}

impl OriginPinnedCredentials {
    pub fn try_new(
        initial_pre_redirect_url: &str,
        cookies: Option<SecretString>,
        authorization: Option<SecretString>,
    ) -> AppResult<Option<Self>> {
        if cookies.is_none() && authorization.is_none() {
            return Ok(None);
        }
        let canonical = CanonicalUrl::parse_download(initial_pre_redirect_url, true)?;
        Ok(Some(Self {
            cookies,
            authorization,
            pinned_origin: canonical.origin_key().clone(),
        }))
    }

    #[must_use]
    pub fn with_verified_origin(
        pinned_origin: OriginKey,
        cookies: Option<SecretString>,
        authorization: Option<SecretString>,
    ) -> Option<Self> {
        (cookies.is_some() || authorization.is_some()).then_some(Self {
            cookies,
            authorization,
            pinned_origin,
        })
    }

    /// Strictly fail-closed (`TH-28`): returns `true` ONLY if `target_url` parses cleanly and its
    /// normalized `scheme://host:port` (without trailing `.`) equals `self.pinned_origin` AND
    /// never downgrades `https -> http`.
    #[must_use]
    pub fn origin_matches(&self, target_url: &str) -> bool {
        CanonicalUrl::parse_download(target_url, true)
            .is_ok_and(|u| u.origin_key() == &self.pinned_origin)
    }

    #[must_use] pub const fn pinned_origin(&self) -> &OriginKey { &self.pinned_origin }
    #[must_use] pub const fn cookies(&self) -> Option<&SecretString> { self.cookies.as_ref() }
    #[must_use] pub const fn authorization(&self) -> Option<&SecretString> { self.authorization.as_ref() }
}
```

```rust
// ============================================================================
// 3. RAII Volatile DPAPI Guard & Length-Prefixed Fixed-Capacity Wire Codec (`vortex-storage/src/secrets.rs`)
// ============================================================================
pub const MAX_SECRET_WIRE_BYTES: usize = 64 * 1024;

#[cfg(windows)]
struct DpapiLocalBlobGuard {
    ptr: *mut u8,
    len: usize,
    zeroize_on_drop: bool,
}

#[cfg(windows)]
impl Drop for DpapiLocalBlobGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.zeroize_on_drop && self.len > 0 {
                // SAFETY: `self.ptr` points to `self.len` writable bytes allocated by Win32 `LocalAlloc`
                // inside `CryptUnprotectData`; `zeroize` issues volatile writes that LLVM LTO cannot elide.
                unsafe {
                    std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                }
            }
            // SAFETY: Releases Win32 `LocalAlloc` heap block exactly once on all return & unwind paths.
            unsafe {
                let _ = windows_sys::Win32::Foundation::LocalFree(self.ptr.cast());
            }
        }
    }
}
```

**Fixed-Capacity Binary Secret Envelope (`encode_secret_envelope_fixed` — `C2-054`):**
Instead of `serde_json::to_vec` (which reallocates `Vec` multiple times and escapes quotes), `DpapiSecretStore` encodes `[version: 1B = 0x02][origin_len: u16 LE][cookies_len: u32 LE][auth_len: u32 LE][origin_bytes][cookies_bytes][auth_bytes]` into `Zeroizing::new(Vec::with_capacity(11 + origin.len() + cookies.len() + auth.len()))`, rejecting `total > 65_536` (`VTX-SEC-001`) before allocation (`0` reallocations!). On `load()`, slices are copied directly into exact-sized `Box<[u8]>` via `secret_string_from_zeroizing_utf8` before `DpapiLocalBlobGuard` drops.

#### 2.3.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`crates/vortex-application/src/origin_credentials.rs` (NEW — `~155` Prod LOC) & `src/ports.rs` (`1031` → `~890` Prod LOC) [`C1-071`]:**
   - Replace `SecretCredentials` with `OriginPinnedCredentials`; remove all 34 silent no-op default bodies on security and durability port traits (`PlatformIntegration::enforce_owner_only_dir_acl`, `open_file_safely`, `open_url_in_browser`, `reveal_in_file_manager`, `pick_folder`, `free_disk_bytes`, `clipboard_sequence_number`, `read_clipboard_unprotected_text`, `request_system_sleep`, `request_system_shutdown`, `request_app_exit`, `is_metered_connection`; `FileSinkFactory::read_existing_slice` & `compute_file_hash`; `VolumeSpaceLedger::check_file_size_supported`; `FileSink::flush_durable_concurrent`; `ByteStream::set_stop_offset`; `ByteSource::report_slow_peer`; and `EngineControlPort` methods), updating test mocks explicitly so missing production adapter wiring fails at compile time.
2. **`crates/vortex-application/src/use_cases.rs` (`391-410, 457, 490-494, 594-608, 840, 889-893, 965-977`) [`C1-079`]:**
   - Compute `initial_canonical = CanonicalUrl::parse_download(&input.url, true)?` **before** `UrlCanonicalizer::canonicalize`; construct `OriginPinnedCredentials` pinned strictly to `initial_canonical.origin_key()`; if `UrlCanonicalizer` rewrites `input.url` to a different `OriginKey` (e.g., `github.com` → `raw.githubusercontent.com`), do **not** attach `input.cookies` or `input.authorization` to `probe_req`; in `handoff_from_browser` and `add_download`, pin credentials strictly to the initial `cmd.url` origin (never `info.final_url`!), rejecting any credential persistence without a valid `OriginKey`.
3. **`crates/vortex-application/src/link_refresh.rs` (`161-295, 369-410, 476-536`) [`C1-087`]:**
   - In `build_candidate_probe_request`, verify `OriginKey` equality between `cmd.url` and `probe_target` (`cmd.final_url`) before attaching `cmd.cookies`/`cmd.authorization` (stripping them when `cmd.final_url` already crossed origins!).
   - Bound **only** the network probe + `64 KiB` byte-prefix read inside `tokio::time::timeout(Duration::from_millis(1_500), ...)`. Once byte-prefix verification succeeds, execute the state commit outside the timeout inside a cancel-safe commit block:
     1. Snapshot existing `prev_creds = self.secret_store.load(download.id, trace_id).await?`.
     2. Compute new `OriginPinnedCredentials` pinned to `cmd.url`'s `OriginKey` (when `new_cookies`/`new_auth` are `None` and `probe_origin == old_origin` redirected to a CDN `final_origin != old_origin`, retain `prev_creds` intact instead of deleting!).
     3. Commit `download_repo.save(&download, trace_id).await?` and `event_repo.append(&events, trace_id).await?` **FIRST**.
     4. Commit `secret_store.store` / `delete`; if step 4 returns `Err`, roll back `download_repo.save(&original_download)` + restore `prev_creds` before returning `Err`.
4. **`crates/vortex-storage/src/secrets.rs` (`377` → `~340` Prod LOC), `src/db.rs` (`91-95`), & `Cargo.toml` [`C2-054`]:**
   - Add `ring.workspace = true` and `zeroize.workspace = true` to `vortex-storage/Cargo.toml` (dropping `sha2` on non-Windows).
   - Migrate SQLite schema to `v3`: `CREATE TABLE encrypted_secrets_v3 (download_id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE, ciphertext BLOB NOT NULL, updated_at_ms INTEGER NOT NULL)` (migrating existing `ciphertext_b64` rows once during `v2 -> v3` migration).
   - Offload `seal_bytes` / `unseal_bytes` to `tokio::task::spawn_blocking` using fixed-capacity binary wire encoding (`<= 64 KiB`, checked `u32::try_from`), `DpapiLocalBlobGuard` on Windows, and `0600` `O_NOFOLLOW` `.vortex.master.key` + `ring::aead::CHACHA20_POLY1305` (`12`-byte CSPRNG nonce + `download_id` AAD) on non-Windows.
5. **`crates/vortex-engine/src/worker/mod.rs` (`157, 265-408`) [`C2-029`]:**
   - Store `pinned_creds: Option<OriginPinnedCredentials>` alongside `base_req`; introduce `sync_request_for_target_url(base_req: &mut ResourceRequest, initial_origin: &OriginKey, creds: Option<&OriginPinnedCredentials>, target_url: &str)` called both in `resolve_probe_stream` and at the end of `apply_probe_and_guard_partial` after `probe_info.final_url` is applied — setting `base_req.cookies` and `base_req.authorization` ONLY when `c.origin_matches(target_url)` is `true`, and clearing `base_req.cookies`, `base_req.authorization`, `base_req.referrer`, and `base_req.headers` whenever `OriginKey` of `target_url` differs from `initial_origin`.
6. **`crates/vortex-media/src/segment_fetcher.rs` (`38-257, 478-544`), `src/hls_crypto.rs` (`81-109`), `src/track_transfer.rs` (`22-248`), `src/orchestrator.rs` (`396-473, 549-587`) [`C3-043`, `C3-050`]:**
   - `segment_fetcher.rs` & `hls_crypto.rs` (`C3-043`): Pass `manifest_origin: &OriginKey` and `manifest_is_https: bool` into `resolve_and_validate_stream_url` and `build_stream_request`; reject `https -> http` scheme downgrades (`VTX-SEC-001`) on variant playlists, init maps, segments, and `#EXT-X-KEY` URIs (both pre-request and on `info.final_url` / `open_range` response!); attach `auth.cookies`, `auth.referrer`, and `auth.headers` ONLY when `resolved_url.origin_key() == manifest_origin`; replace unbounded `AesKeyCache` `BTreeMap` with a `64`-entry `BoundedLruMap` that removes failed `OnceCell` entries on error and reads `16`-byte keys directly into a pre-zeroed `Zeroizing<[u8; 16]>` stack/box buffer (zero intermediate un-zeroized `Vec<u8>`, returning `VTX-NET-005` on `!= 16` bytes).
   - `track_transfer.rs` & `orchestrator.rs` (`C3-050`): Scope `build_track_request` credentials to matching origin (`stream_headers` never overwriting security headers without validation); after `probe_and_stream`, validate `info.final_url` scheme (`!https_to_http`) and strip `job.req.cookies`, `job.req.referrer`, and `Authorization`/custom auth headers if `OriginKey` changed; when `supports_range && total_size.is_none()` (`Content-Range: bytes 0-N/*`), continue sequential capped range requests (`[probe_len, probe_len + cap)`, ...) until EOF/`416` instead of truncating at `9 MiB`; initialize `next_offset` to actual `probe_bytes_written` when a CDN returns `< cap` on a `206` probe; and pass `job_cancel.child_token()` per track while recording `first_root_error: OnceLock<VortexError>` before signalling sibling cancellation so `collect_track_outcomes` always reports the true root cause.
7. **`crates/vortex-platform/src/clipboard.rs` (`53, 73-109, 180-282`) [`C3-077`]:**
   - Replace `OnceLock<Option<ClipboardPrivacyFormats>>` with `OnceLock<ClipboardPrivacyFormats>` + `try_init_privacy_formats()` (caching only when all 3 `RegisterClipboardFormatW` calls return `!= 0`, retrying cleanly on next poll if early boot returned `0`).
   - Add `_not_send_sync: PhantomData<*const ()>` to `ClipboardOpenGuard` and `GlobalLockGuard`; execute clipboard polling inside `tokio::task::spawn_blocking` with bounded `OpenClipboard` retry (`<= 3` attempts × `15ms` <= `45ms`); scan raw UTF-16LE units up to NUL — if NUL is not reached within `max_utf16_units` (or `units.last()` is an unpaired high surrogate `0xD800..=0xDBFF`), return `None` (never classifying a truncated URL!); compute exact UTF-8 byte length in pass 1, encode into `Zeroizing::new(Vec::with_capacity(exact_utf8_len))` in pass 2, and return `secret_string_from_zeroizing_utf8(utf8)`.

---

### 2.4 Handle-Anchored NTFS `TH-29` / `TH-31` / `TH-07` & Win32 OS/COM Security (`vortex-io`, `vortex-media`, `vortex-engine`, `vortex-platform`)

**Owned Defects Addressed (`9`):** `C2-034`, `C2-045`, `C2-049`, `C3-028`, `C3-068`, `C3-069`, `C3-071`, `C3-074`, `C3-079`.

#### 2.4.1 Threat Model & Formal Invariants (`TH-01`..`TH-03`, `TH-05`, `TH-07`, `TH-23`, `TH-29`, `TH-31`)

- **`INV-NTFS-01` (Zero Path-Based TOCTOU & Full Ancestor Reparse Closure):** No security-sensitive file or directory operation (`SparseFileSink`, `IntegrityVerifier`, `MediaToolchainManager`, `EphemeralCookieFile`, `DiagnosticBundleBuilder`, `enforce_owner_only_directory_acl`, `apply_motw_and_av`) may rely on `symlink_metadata` followed by `File::open` or post-open `fs::canonicalize(parent)`. Every path MUST: (1) pass full lexical `Component` inspection (zero `..`, zero relative CWD paths, zero `\\.\` device prefixes, zero UNC `\\server\share` on local-only operations); (2) verify every existing ancestor directory has `FILE_ATTRIBUTE_REPARSE_POINT == 0` (rejecting `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` fail-closed on any Win32 error); (3) open the target handle with `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW` on Unix); (4) assert `GetFileInformationByHandle` succeeds and `(dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0`; and (5) query `GetFinalPathNameByHandleW` into a `32,767`-`u16` buffer (failing closed if `len == 0 || len >= 32767`) and match the pre-resolved anchor directory prefix terminated by `\` via Win32 `CompareStringOrdinal(..., TRUE) == CSTR_EQUAL`.
- **`INV-NTFS-02` (Strict `ValidatedSid` & Handle-Based `SetSecurityInfo` DACLs):** Raw `&str` SIDs MUST NEVER be interpolated into SDDL strings. `ValidatedSid` MUST enforce `^S-1-\d+(-\d+){1,15}$` (`<= 184` ASCII bytes), `try_to_wide_nul` MUST reject interior `\0` bytes, `GetTokenInformation(TokenUser)` MUST verify `GetLastError() == ERROR_INSUFFICIENT_BUFFER && (needed as usize) >= size_of::<TOKEN_USER>()` + `IsValidSid(sid_ptr)`, and `%LOCALAPPDATA%\Vortex` DACLs MUST be applied to an open `FILE_FLAG_OPEN_REPARSE_POINT` directory handle via `SetSecurityInfo` (`DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`).
- **`INV-NTFS-03` (Pre-Rename Fail-Closed STA MotW & Defender Scan):** Duplicate `vortex-io/src/motw.rs` is deleted (`1` single implementation in `vortex-platform/src/motw.rs`). `:Zone.Identifier` (`\r\n\0`-stripped INI values, `\\?\` long-path ADS) and `IAttachmentExecute::Save()` MUST run on a dedicated long-lived STA COM thread (`vortex-win32-sta`) **on the closed `.vortex` staging file BEFORE final atomic rename**, failing closed on **every** negative `HRESULT` and purging `.vortex`/`.vortex.meta`/secrets + resetting segments on AV block or hash mismatch.
- **`INV-NTFS-04` (CWD-Immune STA Shell & Tamper-Verified Native Hosts):** `IFileOpenDialog` MUST set `FOS_NOCHANGEDIR` and pass owner `HWND` on `vortex-win32-sta`; Explorer fallback MUST resolve `%SystemRoot%\System32\explorer.exe` explicitly; `ShellExecuteW` MUST receive `CanonicalUrl::as_str()`; and Native Host manifests MUST enforce `^[a-p]{32}$` Chromium / strict Gecko extension IDs with deep JSON tamper verification.

#### 2.4.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: `symlink_metadata` + `File::open` + Post-Open `canonicalize` + `SetNamedSecurityInfoW` (Live Broken Design) | Option B: NtCreateFile Native NT Root-Relative Object-Manager Opens Only | Option C (Chosen): Pre-Resolved Anchor Handle + `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` (`O_NOFOLLOW`) + `32,767`-UTF16 `GetFinalPathNameByHandleW` (`CompareStringOrdinal`) + Handle-Based `SetSecurityInfo` + Dedicated STA Worker |
|---|---|---|---|
| **Time & Memory Complexity** | `O(D)` metadata probes; `4,096`-`u16` stack buffer truncates/fails open on deep NTFS paths (`C2-045`). | `O(D)` `NtCreateFile` relative hops; undocumented NT status edge cases with Cloud Files (`OneDrive` `IO_REPARSE_TAG_CLOUD_*`). | **`O(D)` cold open (`< 60 µs`), `O(1)` hot overlapped I/O** on the verified `File` handle; `64 KiB` scratch buffer only during open/finalize. |
| **TOCTOU & Threat Resistance** | Defeated by ancestor junctions, post-open `canonicalize` self-match, sibling `downloads_evil` prefix collision, `NotFound` `..` early return (`C3-028`), `SetNamedSecurityInfoW` junction follow (`C3-068`), and post-rename unscanned `final_path` exposure (`C2-034`). | High TOCTOU resistance, but requires `ntdll` undocumented FFI disallowed in safe crates. | **Complete TOCTOU closure**: anchor canonical path captured from verified non-junction directory handle *before* child open; child handle verified via `GetFileInformationByHandle` + separator-bounded `CompareStringOrdinal`; `SetSecurityInfo` operates directly on the open handle; MotW/AV runs *before* atomic rename. |
| **COM & `unsafe` Portability** | Pollutes Tokio `spawn_blocking` threads with conflicting STA/MTA COM modes (`RPC_E_CHANGED_MODE` fail-open, `C3-069`, `C3-074`); breaks non-Windows builds (`C3-079`). | Windows-only `ntdll`. | Dedicated `vortex-win32-sta` OS thread owns all STA COM calls with RAII `ComPtr`; Unix uses `libc::O_NOFOLLOW` + `fstat` (`S_IFLNK` / `(dev, ino)` anchor check); `vortex-media` remains `100%` `#![forbid(unsafe_code)]` via `OpenOptionsExt` + `PlatformIntegration::verify_open_file_handle`. |

#### 2.4.3 Concrete Type Signatures, `// SAFETY:` Preconditions & Algorithm Specifications

```rust
// ============================================================================
// 1. Strict `ValidatedSid` & NUL-Safe Wide-String FFI (`vortex-platform/src/win32_security.rs`)
// ============================================================================
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedSid(String);

impl ValidatedSid {
    /// Enforces canonical Windows SID syntax `^S-1-\d{1,15}(-\d{1,10}){1,15}$` (`<= 184` ASCII bytes).
    /// Blocks SDDL ACE injection (`"S-1-5-18)(A;;GA;;;WD"` -> `Err(VTX-SEC-001)` — `C3-068`).
    pub fn parse(raw: &str, trace_id: TraceId) -> AppResult<Self> {
        let b = raw.as_bytes();
        if b.len() < 6 || b.len() > 184 || !raw.starts_with("S-1-") {
            return Err(VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, "Invalid Windows SID prefix or length"));
        }
        let tail = &raw[4..];
        let mut sub_count = 0_usize;
        for part in tail.split('-') {
            if part.is_empty() || part.len() > 15 || !part.bytes().all(|c| c.is_ascii_digit()) {
                return Err(VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, "Malformed Windows SID authority/RID component"));
            }
            sub_count += 1;
        }
        if !(2..=16).contains(&sub_count) {
            return Err(VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, "Windows SID sub-authority count out of bounds"));
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use] pub fn as_str(&self) -> &str { &self.0 }
}

/// Rejects interior NUL (`\0`) characters before UTF-16 encoding so Win32 C-string APIs can NEVER truncate (`C3-068`).
pub fn try_to_wide_nul(s: &str, trace_id: TraceId) -> AppResult<Vec<u16>> {
    if s.contains('\0') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected string containing embedded NUL byte at Win32 FFI boundary",
        ));
    }
    Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
}
```

```rust
// ============================================================================
// 2. Fail-Closed Handle-Anchored `TH-29` Open & Verification (`vortex-io/src/fs_guard.rs`)
// ============================================================================
pub const NTFS_MAX_EXTENDED_PATH_UTF16: usize = 32_767;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeOpenMode {
    /// Existing file read-only (`create = false`, returns `VTX-DISK-006` / `VTX-RES-001` if missing — never creates 0-byte `.vortex`!).
    ReadExisting,
    /// Active `.vortex` / staging file (`read + write + create`, optional post-verify truncate, optional `FILE_FLAG_OVERLAPPED`).
    ReadWriteCreate { truncate_after_verify: bool, overlapped: bool },
    /// Exclusive temp/cookie creation (`write + create_new`).
    CreateNewExclusive,
}

/// Opens `target_path` strictly inside `anchor_dir` with zero TOCTOU window (`C2-045`):
/// 1. Lexical validation: `target_path` and `anchor_dir` must be absolute, contain zero `Component::ParentDir` (`..`)
///    or `Component::CurDir` (`.`), and reject `\\.\` device namespaces (and UNC when `allow_unc == false`).
/// 2. Pre-open ancestor walk: walks every ancestor of `anchor_dir` (and intermediate dirs to `target_path.parent()`),
///    failing closed (`Err(VTX-SEC-001)`) on any `FindFirstFileW` error or `IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT`.
/// 3. Anchor handle resolution: opens `target_path.parent()` with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`,
///    verifies `(GetFileInformationByHandle.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0` (unless benign cloud tag),
///    and queries `GetFinalPathNameByHandleW` (`32,767` `u16` buffer, fail-closed on `0` or `>= 32767`), appending trailing `\`.
/// 4. Target handle open: opens `target_path` with `FILE_FLAG_OPEN_REPARSE_POINT` (`libc::O_NOFOLLOW` on Unix),
///    verifies `GetFileInformationByHandle` succeeds with `(dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0`
///    and `(dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0`, queries `GetFinalPathNameByHandleW` (`32,767` `u16`),
///    and asserts `CompareStringOrdinal(final_ptr, anchor_len, anchor_ptr, anchor_len, TRUE) == CSTR_EQUAL`.
pub fn open_verified_regular_file(
    anchor_dir: &Path,
    target_path: &Path,
    mode: SafeOpenMode,
    allow_unc: bool,
    trace_id: TraceId,
) -> AppResult<std::fs::File>;
```

#### 2.4.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`crates/vortex-io/src/fs_guard.rs` (NEW — `~270` Prod LOC), `src/sink.rs` (`1148` → `~910` Prod LOC), `src/integrity.rs` (`42-43`), & DELETE `crates/vortex-io/src/motw.rs` (`-223` Prod LOC) [`C2-045`, `C2-049`]:**
   - Delete `crates/vortex-io/src/motw.rs` and remove `pub mod motw;` / `apply_mark_of_the_web_and_av_scan` from `crates/vortex-io/src/lib.rs` (updating the 2 engine test stubs to use a trait mock or `vortex-platform::motw`, `C2-049`).
   - Extract all `TH-29` reparse/handle logic out of `sink.rs:935-1148` into `fs_guard.rs` implementing `open_verified_regular_file` and `rename_verified_no_overwrite`.
   - Route `SparseFileSink::open_sync` (`ReadWriteCreate`), `SparseFileSink::read_at` (`ReadExisting`), `SparseFileSink::verify_hash` (`ReadExisting`), `SparseFileSinkFactory::read_existing_slice` (`ReadExisting`, returning `ErrorCode::DiskPartialFileMissing` on `NotFound` without ever creating an empty `.vortex`!), and `IntegrityVerifier::compute_file_digest_sync` (`ReadExisting`) through `open_verified_regular_file`.
   - In `rename_verified_no_overwrite`: on **every** AV-lock retry iteration, re-verify both source and destination parent handles via `fs_guard`, and call `MoveFileExW(src_wide, dst_wide, MOVEFILE_WRITE_THROUGH)` **without** `MOVEFILE_REPLACE_EXISTING` unless `overwrite_existing == true` (`C2-045`).
2. **`crates/vortex-media/src/fs_guard.rs` (NEW — `~205` Prod LOC, `#![forbid(unsafe_code)]`) & `crates/vortex-application/src/ports.rs` [`C3-028`]:**
   - Add `fn verify_open_file_handle(&self, file: &std::fs::File, anchor_dir: &Path, trace_id: TraceId) -> AppResult<PathBuf>` to `PlatformIntegration` (implemented in `vortex-platform` via `GetFileInformationByHandle` + `32,767`-UTF16 `GetFinalPathNameByHandleW` + `CompareStringOrdinal`).
   - Replace `ensure_no_reparse_components` in `vortex-media` with `fs_guard::validate_lexical_and_ancestors(anchor_root, target_path, trace_id)`:
     1. Walk **all** `target_path.components()` first with zero early return — rejecting relative paths, `Component::ParentDir` (`..`), `Component::CurDir` (`.`), `Prefix::UNC`, `Prefix::VerbatimUNC`, and `Prefix::DeviceNS`.
     2. Validate every `relative_segments` entry in `ensure_safe_directory` via `FilenameSanitizer::validate_strict_filename`.
     3. In `verify_file_bytes_and_sha256` and `load_state_file`, open the file **once** with `OpenOptionsExt::custom_flags(0x0020_0000 /* FILE_FLAG_OPEN_REPARSE_POINT */)`, inspect `file.metadata()?` (`!is_symlink()`, `(file_attributes() & 0x0400) == 0`, `is_file()`, `len() == expected_size`), invoke `platform.verify_open_file_handle(&file, anchor_root, trace_id)?`, and stream-hash that exact open `File` handle (`0` reopen TOCTOU!).
3. **`crates/vortex-platform/src/win32_security.rs` (NEW — `~265` Prod LOC) & `src/windows_os.rs` (`1215` → `~740` Prod LOC) [`C3-068`, `C3-071`]:**
   - Implement `ValidatedSid`, `try_to_wide_nul`, RAII `OwnedWin32Handle(HANDLE)` + `LocalAllocGuard(*mut c_void)`, fixed `query_current_user_sid` (`GetLastError() == ERROR_INSUFFICIENT_BUFFER && (needed as usize) >= size_of::<TOKEN_USER>()` + `!sid_ptr.is_null()` + `IsValidSid`), `create_owner_only_pipe_server` taking `&ValidatedSid` and capturing `GetLastError()` on SDDL failure, hardened `SingleInstanceGuard::try_acquire` taking `&ValidatedSid` with Owner-SID `SECURITY_ATTRIBUTES` (`D:P(A;;GA;;;<SID>)(A;;GA;;;SY)`) + `WaitForSingleObject` (`WAIT_OBJECT_0 | WAIT_ABANDONED`), and handle-based `enforce_owner_only_directory_acl` opening the directory with `CreateFileW(..., READ_CONTROL | WRITE_DAC, ..., FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)` -> `GetFileInformationByHandle` (`!REPARSE_POINT`) -> `SetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, ...)` (`C3-068`).
   - In Native Host registry/manifest management (`C3-071`): validate every Chromium ID against `^[a-p]{32}$` (falling back to `[OFFICIAL_EXTENSION_ID]` if filtered list is empty — never emitting `"allowed_origins": []`!) and every Firefox ID against strict `^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$` or canonical `{UUID}`; verify `bridge_exe.is_absolute() && bridge_exe.is_file()`; write JSON manifests atomically via `.tmp.{tid}` + `sync_all()` + `rename` with sanitized error paths; loop `RegQueryValueExW` on `ERROR_MORE_DATA` up to `32 KiB` while supporting `REG_EXPAND_SZ` (`ExpandEnvironmentStringsW`) and checked `u32::try_from` in `write_hkcu_default_sz`; and make `check_native_hosts` verify `m.allowed_origins.contains("chrome-extension://<OFFICIAL_EXTENSION_ID>/")`, `m.allowed_extensions.contains(OFFICIAL_FIREFOX_EXTENSION_ID)`, and Windows case-insensitive path equivalence across both runtime `%LOCALAPPDATA%\Vortex\manifests` and installer `[INSTALLDIR]` manifest locations.
4. **`crates/vortex-platform/src/com_sta.rs` (NEW — `~230` Prod LOC) & `src/motw.rs` (`181` → `~215` Prod LOC) [`C3-069`, `C3-074`]:**
   - Spawn a lazy singleton dedicated OS thread `vortex-win32-sta` calling `CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)` once and processing `StaJob` closures over a bounded channel with RAII `ComPtr<T>` and `CoTaskMemGuard` (`0` STA/MTA collisions on Tokio workers, `0` unwind leaks!).
   - Move `pick_folder_com_sta` (adding `FOS_NOCHANGEDIR = 0x0000_0008`, owner `HWND`, checked `get_options`/`set_options`/`get_result`/`get_display_name` `HRESULT`s), `reveal_in_windows_explorer` (running `SHOpenFolderAndSelectItems` on `vortex-win32-sta`, with fallback resolved strictly via `GetSystemDirectoryW` / `%SystemRoot%\System32\explorer.exe` opening the parent folder cleanly if `SHOpenFolderAndSelectItems` fails), `open_file_with_shell_execute` (blocking UNC/device/reparse paths, verifying `:Zone.Identifier` on `56` high-risk extensions, using `ptr::null()` default verb fallback, `\\?\`-normalized DOS path, and sanitized error paths), and `open_safe_url_with_shell_execute` (passing `CanonicalUrl::parse_http(trimmed)?.as_str()` — **never** raw `trimmed`!) onto `vortex-win32-sta`; reject UNC/reparse paths and resolve file-to-parent directories cleanly in `query_free_disk_bytes` (`C3-069`).
   - Harden `vortex-platform/src/motw.rs` (`C3-074`): gate Win32 implementation under `#[cfg(windows)]` with a clean `#[cfg(not(windows))]` no-op `Ok(())` stub; strip all `\r`, `\n`, and `\0` characters from `clean_host` and `clean_ref` in `build_zone_identifier_content` (eliminating `[ZoneTransfer]` INI injection); write `<extended_path>:Zone.Identifier` using lossless `OsString` concatenation (`\\?\` long-path safe) with `FILE_FLAG_OPEN_REPARSE_POINT` (treating only `ERROR_INVALID_FUNCTION` / `ERROR_NOT_SUPPORTED` on verified FAT32/exFAT volumes as non-ADS warnings, failing closed on NTFS errors); execute `IAttachmentExecute` on `vortex-win32-sta` passing `staged_vortex_path` to `SetLocalPath` and `final_file_name` to `SetFileName`, checking **every** setter `HRESULT` and `Save()` `HRESULT` — returning `ErrorCode::SecAntivirusQuarantined` (`VTX-SEC-003`) on virus/policy `HRESULT`s and `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`) on **any** other `hr < 0` or `CoCreateInstance` failure!
5. **`crates/vortex-engine/src/worker/checkpoint.rs` (`249-363`) [`C2-034`]:**
   - Reorder `complete_and_finalize_file` into a strict fail-closed pre-rename pipeline:
     1. Run `execute_durable_checkpoint` (`100%` bytes flushed to `.vortex`).
     2. Verify `sink.verify_hash` (if `expected_hash` configured) **before** `record_proven_concurrency`. On mismatch: `drop(sink)`, unlink `.vortex` & `.vortex.meta`, call `download.segments.reset_all()`, `ctx.secret_store.delete(download.id, trace_id).await`, transition to `Failed(IntgHashMismatch)`, and persist!
     3. Record `record_proven_concurrency` only after integrity succeeds.
     4. Close write handle (`sink.close_for_scan().await?`) and run `ctx.platform.apply_motw_and_av_scan(&temp_vortex_path, &download.file_name(), download.resource.effective_url(), download.resource.referrer.as_deref(), trace_id).await` **on `.vortex` BEFORE `sink.finalize`**. On `Err(av_err)`: unlink `.vortex` & `.vortex.meta`, call `download.segments.reset_all()`, `ctx.secret_store.delete(download.id, trace_id).await`, transition to `Failed(av_err)`, and persist!
     5. Execute `sink.finalize(&final_path, trace_id).await?` (atomic same-volume rename preserving `:Zone.Identifier` ADS!), delete `secret_store` credentials, and persist `Completed`.
6. **`crates/vortex-platform/tests/platform_and_cqrs.rs` & OS modules [`C3-079`]:**
   - Add `#[cfg(windows)]` / `#[cfg(not(windows))]` compilation parity across `windows_os.rs`, `lifecycle.rs`, `power_network.rs`, `motw.rs`, and `clipboard.rs`; wrap `HKCU\Software\VortexAutomatedTest\<uuid>` test keys in an RAII `RegDeleteTreeW` drop guard; assert `GetSecurityInfo` `SE_DACL_PROTECTED` and `0` `Everyone`/`Users` ACEs on hardened directories and Named Pipes; test `FILE_FLAG_FIRST_PIPE_INSTANCE` squatting rejection; assert `!zip_entry.contains("Users\\\\")` on JSON-escaped log lines; and add live Windows STA `motw` (`:Zone.Identifier` readback + `\r\n` injection block) and `Win32ClipboardBackend` (`ADR-019` format exclusion) tests.

---

### 2.5 Transport, FTPS & Signed Media Sidecar Sandboxing (`vortex-net`, `vortex-proto-ftp`, `vortex-media`)

**Owned Defects Addressed (`15`):** `C3-001`, `C3-003`, `C3-006`, `C3-008`, `C3-018`, `C3-021`, `C3-022`, `C3-029`, `C3-030`, `C3-032`, `C3-034`, `C3-035`, `C3-037`, `C3-048`, `C3-049`.

#### 2.5.1 Threat Model & Formal Invariants (`TH-04`, `TH-06`, `TH-17`, `TH-19`, `TH-26`..`TH-28`, `ADR-011`, `ADR-020`)

- **`INV-NET-01` (Warm-Pool Peer-IP SSRF & Pin Re-Verification):** Checking out a pooled HTTP/1.1 or HTTP/2 connection MUST enforce identical `is_forbidden_ssrf_ip(conn.peer_ip)` and `public_pinned_hosts` invariants as a cold TCP dial (`C3-001`).
- **`INV-NET-02` (`O(1)` Bounded Anti-Rebinding Pin Memory):** Neither `TransportPool` nor `FtpResolver` may ever execute `.clear()` on `public_pinned_hosts`. Host pins, idle connection maps, RTT min-filters, circuit breakers, and quarantined IP sets MUST use `O(1)` bounded LRU eviction over trailing-dot-stripped FQDNs (`C3-008`, `C3-022`).
- **`INV-NET-03` (Strict HTTP Redirect Protocol & Header Hygiene + `64 KiB` Pre-Parse Ceiling):** HTTP redirects MUST target `http://` or `https://` exclusively (never `ftp://`/`ftps://`), forbid `https -> http` downgrades, follow only `301|302|303|307|308` up to `10` hops, and strip `Cookie`, `Authorization`, `Proxy-Authorization`, `Referer`, and all custom headers on cross-origin hops (`C3-003`); HTTP/1.1 connections MUST enforce `.max_header_size(64 * 1024)` pre-parse and `<= 64 KiB` chunked trailers with `u64::MAX`-safe `Content-Range` bounds (`C3-006`).
- **`INV-FTP-01` (STARTTLS Buffer Purity, Total-Reply Deadline & PASV Port Guard):** Explicit FTPS `AUTH TLS` MUST abort with `VTX-SEC-001` if `!reader.buffer().is_empty()` after reading `234` (`C3-018`); control replies MUST complete within a single total monotonic deadline (`<= 15s`) with strict `\r\n` framing and `100..=599` codes (`C3-021`); direct FTP connects MUST ignore `req.allow_private_redirect`, and `PASV`/`EPSV` MUST reject `port < 1024` or `port == control_port` (`C3-022`).
- **`INV-MEDIA-01` (End-to-End Ed25519 Sidecar Trust Chain):** `MediaToolchainConfig` MUST reject `[0u8; 32]` public keys; `state.json` MUST be accompanied by the raw signed `manifest.json` + detached `manifest.sig`, re-verified against the pinned Ed25519 public key (`epoch >= min_accepted_epoch`, `target_triple`, tool names, `https://`-only artifact URLs, `{exe}.verified.json` non-colliding receipts, and per-tool `spawn_blocking` `SHA-256`) on every load (`C3-029`, `C3-030`, `C3-035`).
- **`INV-MEDIA-02` (Zero-Trust `yt-dlp` & `FFmpeg` Sandboxing + Fail-Closed `ADR-011` DRM):** `yt-dlp` MUST pass pre-resolved `is_forbidden_ssrf_ip` checks, run under `env_clear()`, `--no-plugin-dirs --no-netrc`, and domain-scoped/host-only `EphemeralCookieFile` (`C3-032`, `C3-034`); `FFmpeg` MUST run under a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), `env_clear()`, `-nostdin -protocol_whitelist file`, and explicit `-f <demuxer>` + `file:`-prefixed inputs (`C3-049`); DASH `<ContentProtection>` MUST fail closed (`VTX-SEC-002`) on every non-`clear` scheme (`C3-048`); and `InspectionCache` MUST key on `(url, blake3_auth_tag, kind, is_playlist)` (`C3-037`).

#### 2.5.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: Unchecked Warm Pool + `.clear()` Map Wipes + Plaintext `state.json` + Raw `-i <path>` Sidecars (Live Broken Design) | Option B: Disable Connection Pooling on Redirects + Re-Download Sidecars Every Run + Compile Custom Patched FFmpeg Only | Option C (Chosen): `peer_ip`-Tagged Pool Guard + Safe Slab-Indexed `BoundedLruMap` + Persisted `manifest.json`+`.sig` Re-Verification + Pre-Resolved SSRF / `-protocol_whitelist file` Job-Object Sidecars |
|---|---|---|---|
| **Time & Memory Complexity** | `O(1)` pool lookup until `2,049` hosts trigger `pins.clear()` (`C3-008`); `O(N^2)` `quarantined_ips` growth; `256 MiB` double sync SHA-256 hashing on Tokio workers (`C3-049`). | Destroys Keep-Alive/H2 throughput; `~40 MiB` sidecar re-download on every boot. | **`O(1)` (`< 20 ns`) LRU touch/evict** with bounded memory ceiling; single-tool `spawn_blocking` SHA-256 verification cached safely by handle/receipt; `< 50 µs` Ed25519 signature check via `ring`. |
| **Threat Resistance** | Warm private socket SSRF (`C3-001`), `ftp://` redirect TLS strip (`C3-003`), `512 KiB` header bomb (`C3-006`), FTPS STARTTLS injection (`C3-018`), 85-day FTP Slowloris (`C3-021`), `state.json` arbitrary binary exec (`C3-029`), `yt-dlp` IMDS SSRF & plugin RCE (`C3-032`), `FFmpeg` `hls` local-file read (`C3-049`), ClearKey DRM bypass (`C3-048`). | Still vulnerable to `FFmpeg` local-file demuxer probing if `-protocol_whitelist` and `-f` are omitted. | **Defense-in-depth closure at every boundary**: socket, pool, HTTP parser, FTPS upgrade, Ed25519 manifest, `yt-dlp` args/env/cookies, DASH XML allowlist, and `FFmpeg` CLI + `ffmpeg-min` binary recipe. |

#### 2.5.3 Concrete Type Signatures & Algorithm Specifications

```rust
// ============================================================================
// 1. Safe `O(1)` Slab-Indexed Bounded LRU (`vortex-net/src/lru_pin.rs`, mirrored in `vortex-proto-ftp`)
// ============================================================================
/// `100%` safe Rust (`#![forbid(unsafe_code)]`-compatible) `O(1)` access-ordered bounded LRU map
/// eliminating `pins.clear()` wipe-alls (`C3-008`, `C3-022`, `C3-037`, `C3-043`).
pub struct BoundedLruMap<K, V> {
    index: rustc_hash::FxHashMap<K, u32>,
    nodes: Vec<LruSlot<K, V>>,
    free_head: Option<u32>,
    head: Option<u32>, // Most-recently used
    tail: Option<u32>, // Least-recently used (evicted in O(1) at `len == capacity`)
    capacity: usize,
}
```

```rust
// ============================================================================
// 2. Pooled Connection Peer-IP SSRF Re-Verification (`vortex-net/src/connector.rs` — `C3-001`)
// ============================================================================
impl TransportPool {
    fn verify_pooled_peer_ip(
        &self,
        origin_host: &str,
        peer_ip: IpAddr,
        enforce_public_ip: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let normalized = normalize_fqdn(origin_host); // trims `[` `]`, trailing `.`, ASCII lowercases
        let pinned_public = self.public_pinned_hosts.lock()
            .map_or(false, |mut lru| lru.get(&normalized).copied().unwrap_or(false));
        if (enforce_public_ip || pinned_public) && is_forbidden_ssrf_ip(peer_ip) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Blocked warm-pool connection reuse to non-global IP `{peer_ip}` for `{normalized}` (TH-04 / TH-26)"),
            ));
        }
        Ok(())
    }
}
```

```rust
// ============================================================================
// 3. Authenticated Ed25519 Toolchain Trust State (`vortex-media/src/trust_state.rs` — `C3-029..035`)
// ============================================================================
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedToolchainBundle {
    pub schema_version: u32,
    /// Raw canonical JSON bytes of the signed release manifest (`<= 64 KiB`).
    pub raw_manifest_json: String,
    /// Lowercase 128-hex-char detached Ed25519 signature over `raw_manifest_json`.
    pub detached_signature_hex: String,
    /// Highest verified anti-rollback epoch observed on this installation.
    pub highest_seen_epoch: u64,
}

impl MediaToolchainManager {
    /// Fails closed on load (`C3-029`):
    /// 1. Asserts `self.config.public_key != [0_u8; 32]` (also enforced in `MediaToolchainConfig::try_new`).
    /// 2. Reads `state.json` via handle-verified `fs_guard` (`<= 128 KiB`), verifies `detached_signature_hex`
    ///    over `raw_manifest_json.as_bytes()` using `ring::signature::UnparsedPublicKey::new(&ED25519, &self.config.public_key)`.
    /// 3. Parses `SignedToolchainManifest` from `raw_manifest_json`, enforcing:
    ///    `manifest.manifest_epoch >= self.config.min_accepted_epoch.max(bundle.highest_seen_epoch)`
    ///    and matching `current_target_triple()`.
    /// 4. Derives exact tool paths strictly from `self.config.toolchains_root` + validated manifest
    ///    `(tool_name, version, filename)` — NEVER trusting self-declared paths or SHA-256 digests!
    pub async fn ensure_verified_tool(
        &self,
        required: RequiredTool, // `YtDlpOnly` | `FfmpegOnly` | `Both` (`C3-049`: HLS/DASH mux verifies ONLY FFmpeg!)
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<InstalledToolchains>;
}
```

```rust
// ============================================================================
// 4. Fail-Closed `ADR-011` DASH DRM Guard & Protocol-Whitelisted `FFmpeg` (`C3-048`, `C3-049`)
// ============================================================================
/// Fail-closed `ADR-011` allowlist (`C3-048`): ANY `<ContentProtection>` node triggers `VTX-SEC-002`
/// UNLESS it is explicitly an unencrypted `mp4protection:2011` marker (`value="none" | "clear"`)
/// with zero `default_KID` attributes and zero `<pssh>`/`<pro>`/`<laurl>` children.
pub(crate) fn is_drm_content_protection(cp: &XmlNode) -> bool {
    let has_kid_or_drm_child = cp.attrs.iter().any(|(k, _)| local_name(k).eq_ignore_ascii_case("default_kid"))
        || cp.children.iter().any(|c| !c.name.trim().is_empty());
    if has_kid_or_drm_child {
        return true;
    }
    let scheme = cp.attr("schemeIdUri").map_or_default(|s| s.trim().to_ascii_lowercase());
    let val = cp.attr("value").map_or_default(|s| s.trim().to_ascii_lowercase());
    !(scheme == "urn:mpeg:dash:mp4protection:2011" && matches!(val.as_str(), "none" | "clear"))
}

// Per-input hardened `FFmpeg` invocation (`C3-049`):
// `ffmpeg.exe -nostdin -y -loglevel error`
//   `-protocol_whitelist file -f <explicit_input_demuxer> -i file:<canonical_forward_or_win_path>` ...
//   `-c:v copy -c:a copy ... -f <explicit_output_muxer> file:<canonical_muxing_staging_path>`
```

#### 2.5.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`crates/vortex-net/src/lru_pin.rs` (NEW — `~145` Prod LOC), `src/redirect_policy.rs` (NEW — `~155` Prod LOC), `src/connector.rs` (`774` → `~620` Prod LOC), `src/client.rs` (`1136` → `~960` Prod LOC), `src/headers.rs` (`159-183`), `src/resilience.rs` (`76-180`) [`C3-001`, `C3-003`, `C3-006`, `C3-008`]:**
   - Store `peer_ip: IpAddr` on `PooledHttp1Conn` and `PooledHttp2Conn`; call `self.verify_pooled_peer_ip(&origin.host, conn.peer_ip, enforce_public_ip, trace_id)?` in Steps 1 and 2 of `checkout_or_connect` (`C3-001`).
   - Replace `HashMap` + `.clear()` on `public_pinned_hosts` (`2,048` cap), `host_rr_cursors` (`2,048` cap), `host_min_filters` (`1,024` cap), `HostCircuitBreaker::hosts` (`1,024` cap, inserting only on failure!), and `quarantined_ips` (`1,024` cap with expired-first eviction) with `BoundedLruMap`, normalizing all hostnames via `normalize_fqdn` (stripping trailing `.`) and removing empty `OriginKey` `Vec`s on pool pop (`C3-008`).
   - Extract redirect validation to `redirect_policy.rs`: enforce `CanonicalUrl::parse_http` (`http`/`https` only), reject `https -> http` downgrades (`VTX-SEC-001`), match `matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)` across `0..MAX_REDIRECT_HOPS` (`10` real redirects), and strip `Cookie`, `Authorization`, `Proxy-Authorization`, `Referer`, and all custom `req.headers` when crossing origins (`C3-003`).
   - Add `.max_header_size(MAX_HTTP1_HEADER_BUF_BYTES)` (`64 * 1024`) to both `http1::Builder::new()` sites in `connector.rs:440,467`; enforce `<= 64 KiB` / `<= 100`-field trailer checks inside `HyperBodyStream::next_chunk`; reject `end_inclusive == u64::MAX` via `.checked_add(1).ok_or(...)` in `parse_content_range`; enforce `status == StatusCode::PARTIAL_CONTENT` (`206`) and matching `Content-Length` in `open_range`; and apply `set_stop_offset(cap)` on `200 OK` fallback when `max_chunk_lease_bytes` is set (`C3-006`).
2. **`crates/vortex-proto-ftp/src/client.rs` (`172, 192-232, 291-553`), `src/protocol.rs` (`182-365, 486-585`), `src/ssrf.rs` (`81, 127-146, 205-242`) [`C3-018`, `C3-021`, `C3-022`]:**
   - In `open_control_session` (`client.rs:219-220`), check `if !session.reader.buffer().is_empty() { return Err(VortexError::coded(ErrorCode::SecPolicyViolation, req.trace_id, "FTPS AUTH TLS pipelined bytes detected before TLS handshake")); }` before `into_inner()` (`C3-018`).
   - Pass `deadline: Instant = Instant::now() + timeout` into `read_ftp_reply` and `read_bounded_line` (`tokio::time::timeout_at(deadline.into(), reader.fill_buf())`); return `Err(NetConnectionLost)` on mid-line EOF (`available.is_empty()`) unless `buf` ended with `\r\n`; reject interior bare `\r`, Telnet `IAC` (`0xFF`), and status codes outside `100..=599`; and expose `FtpReply::first_line()` / `all_text()` so multiline `213-`/`227-`/`229-` payloads on line 1 are parsed intact (`C3-021`).
   - Replace `FtpResolver` `pins.clear()` and `quarantine_ip` with `BoundedLruMap` + `normalize_fqdn`; change `client.rs:172,404,503` to `let allow_private = self.config.allow_private_network;` (never allowing `req.allow_private_redirect` to disable SSRF on direct FTP connects); reject `data_port < 1024 || data_port == control_port` in `verify_passive_data_target`; reject non-`Basic` `req.authorization` with `VTX-AUTH-001` instead of sending `USER Bearer <jwt>`; and rewrite `percent_decode_utf8` to decode directly into `Zeroizing<Vec<u8>>` -> `secret_string_from_zeroizing_utf8` (`C3-022`).
3. **`crates/vortex-media/src/trust_state.rs` (NEW — `~230` Prod LOC), `src/toolchain.rs` (`1325` → `~890` Prod LOC), `src/manifest.rs`, `src/ytdlp.rs`, `src/cookies.rs`, `src/port_adapter.rs`, `src/port_mapping.rs`, `src/dash_xml.rs`, `src/muxer.rs`, `src/orchestrator.rs`, `src/streaming.rs` [`C3-029`, `C3-030`, `C3-032`, `C3-034`, `C3-035`, `C3-037`, `C3-048`, `C3-049`]:**
   - `trust_state.rs` & `manifest.rs` & `toolchain.rs` (`C3-029`, `C3-030`, `C3-035`): Reject `public_key == [0u8; 32]`; persist `AuthenticatedToolchainBundle` (`raw_manifest_json` + `detached_signature_hex`); wire single-flight async `ensure_verified_tool` (`tokio::sync::Mutex`) into `VortexMediaEngineAdapter::resolve_toolchains`; require `https://` on `ArtifactSpec::validate` and post-redirect `info.final_url`; propagate `SecPolicyViolation`/`DiskPermissionDenied` fail-closed in `try_verified_fast_path`; apply Owner-SID DACLs to tool subdirectories; run all FS/SHA-256 work on `spawn_blocking` with CSPRNG/atomic counter staging suffixes and cleanup guards; set `0o755` on Unix and fix `default_toolchains_root` empty-env XDG fallback + `current_target_triple()` Linux/macOS arms; replace `constant_time_eq` with `ring::constant_time::verify_slices_are_equal`; format receipts as `{exe_name}.verified.json` while rejecting leading-`.` basenames and all Windows reserved device names (`CON`..`CONOUT$`, trimmed stems).
   - `ytdlp.rs` & `cookies.rs` (`C3-032`, `C3-034`): Pre-resolve `validated_url` host via `tokio::net::lookup_host` (on `spawn_blocking` or async resolver) and reject any `is_forbidden_ssrf_ip(ip)` when `!auth.allow_private_redirect`; pass `--no-plugin-dirs`, `--no-netrc`, and `--compat-options no-external-downloader` under `cmd.env_clear()` (retaining only `SystemRoot`/`SYSTEMDRIVE` on Windows and `PATH=/usr/bin:/bin` on Unix); forward validated `auth.headers` via `--add-header`; validate `<= 64 KiB` 7-column domain-scoped Netscape rows and host-only unbracketed IPv6 `Cookie:` entries (merging both sources and returning `Ok(None)` when empty); keep the open `FILE_FLAG_OPEN_REPARSE_POINT` (`FILE_SHARE_READ | FILE_SHARE_DELETE`) `File` handle inside `EphemeralCookieFile` for TOCTOU-free handle-based zero-wipe + `sync_all` + unlink; require `platform.is_some()` on Windows for DACL hardening; and run `purge_orphaned_cookie_files(&toolchains_root)` on adapter startup.
   - `port_adapter.rs` & `port_mapping.rs` (`C3-037`): Replace `VecDeque` `InspectionCache` with `BoundedLruMap<InspectionCacheKey, CachedCatalog>` (`16` entries, `into_inner` poison recovery, `403`/`ResLinkExpired` cache invalidation + single retry) keyed by `(media_url, blake3::keyed_hash(&self.cache_secret, auth_material), kind, is_playlist)`; stop defaulting `page_url` / `Referer` to `cmd.media_url` when `cmd.referrer` and `cmd.page_url` are `None`; validate `cmd.page_url`/`cmd.referrer` and thread `cmd.top_level_site`; and restrict `infer_media_ext` / `is_direct_media_ext` strictly to `["mp4", "mkv", "webm", "mov", "m4v", "avi", "ts", "mp3", "m4a", "flac", "wav", "ogg", "opus", "aac"]` (rejecting `.exe`/`.bat`/`.ps1` with `VTX-SEC-001`!).
   - `dash_xml.rs` (`C3-048`) & `muxer.rs` / `orchestrator.rs` / `streaming.rs` (`C3-049`): Replace `is_drm_content_protection` with the fail-closed `mp4protection:2011` `none`/`clear`-only allowlist; harden `build_ffmpeg_command` with `cmd.env_clear()`, `-nostdin -y -loglevel error`, and per-input `-protocol_whitelist file -f <input_demuxer> -i file:<canonical_path>`; bind spawned `FFmpeg` child to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) via `PlatformIntegration` and wrap `stderr_task` in an RAII `AbortOnDrop` handle; and verify only the required binary (`RequiredTool::FfmpegOnly` for HLS/DASH muxing, `Once` per job on `spawn_blocking`).

---

### 2.6 Local IPC, Named-Pipe Impersonation Defense & Thin-Bridge Hardening (`vortex-ipc`, `apps/bridge`)

**Owned Defects Addressed (`3`):** `C3-058`, `C3-060`, `C3-061`.

#### 2.6.1 Threat Model & Formal Invariants (`TH-03`, `TH-05`, `TH-08`, `TH-14`, `TH-19`, `TH-28`, `TH-32`, `ADR-006`, `ADR-010`)

- **`INV-IPC-01` (Zero Token Impersonation & Verified Pipe Server Ownership):** Every client Named Pipe `CreateFileW` open (`apps/bridge` and `vortex-ipc::client`) MUST pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (preventing `ImpersonateNamedPipeClient` privilege abuse by any squatted pipe), verify `pipe_path.starts_with(r"\\.\pipe\vortex-core-")`, and verify the connected pipe server handle's Owner SID via `GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, ...)` + `EqualSid` before transmitting any payload; `VORTEX_CORE_EXE` and `VORTEX_PIPE_SID_OVERRIDE` MUST be compiled out of release builds (`#[cfg(any(test, debug_assertions))]`) (`C3-058`).
- **`INV-IPC-02` (Connection-Wide `2.0s` Handshake Deadline & Pre-Validation Flood Defense):** A single monotonic `handshake_deadline = Instant::now() + 2.0s` MUST govern the entire pre-handshake lifetime of each of the `16` Named Pipe slots, disconnecting immediately (`disconnect = true`) on any non-`Hello` message or version mismatch; token-bucket rate limiting + global `GlobalPipeFloodBudget` strike accounting MUST execute **before** `validate_envelope_header` using a decaying window strike counter immune to `2-fail / 1-pass` reset oscillation or rapid reconnect loops (`C3-060`).
- **`INV-IPC-03` (Complete Wire Field Hygiene & Zero-Residue IPC Secret Buffers):** `BringToFront` MUST execute strictly post-`Hello` with a validated `http(s)://` or `vortex://staged/<uuid>` `open_url`; every RPC string/map field MUST enforce strict length, CTL-free, and RFC 9110 `tchar` bounds; `Authorization`/`Proxy-Authorization`/`Cookie` headers inside `headers` maps MUST be promoted into `SecretString`s; wire byte buffers and rejected protobuf credential fields MUST be volatile-zeroized on drop; rejected `data:`/`javascript:`/`file:` URLs MUST NEVER be echoed in `ApiError.technical_detail`; and `BridgeLogger` MUST truncate and redact `trace_id` and `msg_id` (`C3-061`).

#### 2.6.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: Default `CreateFileW` + First-Frame `2s` Timeout + Post-Header Resetting Counter (Live Broken Design) | Option B: Loopback TCP + Mutual TLS Certificates Between Bridge & Core | Option C (Chosen): `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` + `GetSecurityInfo` Server-SID Verification + Monotonic `2.0s` `Hello` Deadline + Pre-Decode Decaying Window Strike Limiter |
|---|---|---|---|
| **Time & Memory Complexity** | Invalid-header `4 MiB` frames run unthrottled Protobuf decode + reply encode (`C3-060`); `16` single-frame clients exhaust `16/16` slots forever. | Violates `TH-05` zero-TCP-ports constitution; `~2–5 ms` TLS handshake per bridge wake + cert storage complexity. | **`O(1)` (`< 30 ns`) pre-validation token/strike check**; `< 80 µs` one-time `GetSecurityInfo` kernel check on pipe connect; guaranteed `<= 2.0s` reclamation of unauthenticated pipe slots. |
| **Threat Resistance (`TH-05` / `TH-32`)** | Squatted/redirected pipe steals user impersonation token + browser cookies (`C3-058`); `VORTEX_CORE_EXE` achieves release RCE; `BringToFront` injects unauthenticated `file://` URLs (`C3-061`). | Any local process can probe loopback TCP ports; Windows Firewall prompts degrade UX. | **Zero TCP ports**; kernel-enforced `Owner-SID` DACL verified mutually by server and client; zero impersonation rights granted; deterministic flood disconnection across reconnects. |
| **Win32 `unsafe` Memory Safety** | `needed <= 8` causes `TOKEN_USER` out-of-bounds heap read (UB); non-null `&mut transferred` + uncancelled stack `OVERLAPPED` violates MSDN contract (`C3-058`). | N/A | Strict `needed >= size_of::<TOKEN_USER>()`, `NULL` `lpNumberOfBytes`, mandatory `CancelIoEx` + `GetOverlappedResult` wait before stack frame unwind, and immediate `GetLastError()` capture. |

#### 2.6.3 Concrete Type Signatures, `// SAFETY:` Preconditions & Algorithm Specifications

```rust
// ============================================================================
// 1. Impersonation-Safe Named Pipe Open & Mutual Owner-SID Check (`apps/bridge/src/pipe_security.rs`)
// ============================================================================
const PIPE_CLIENT_FLAGS: u32 =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

/// Verifies that the connected Named Pipe server kernel object is owned by the exact same user SID
/// as the current `vortex-bridge.exe` process token before writing any cookies (`TH-05` / `C3-058`).
pub fn verify_connected_pipe_owner_matches_current_user(raw_pipe: HANDLE) -> Result<(), u32> {
    // 1. Query current process `TOKEN_USER` verifying `GetLastError() == ERROR_INSUFFICIENT_BUFFER`
    //    and `(needed as usize) >= std::mem::size_of::<TOKEN_USER>()` + `!user_sid.is_null()` + `IsValidSid`.
    // 2. Call `GetSecurityInfo(raw_pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &raw mut pipe_owner_sid,
    //    ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &raw mut sd_ptr)` wrapped in RAII `LocalFreeGuard(sd_ptr)`.
    // 3. Assert `EqualSid(user_sid, pipe_owner_sid) != FALSE` (allowing `SYSTEM` only under explicit test cfg).
}
```

```rust
// ============================================================================
// 2. Pre-Validation Decaying Window Strike Limiter & `2.0s` Handshake Gate (`vortex-ipc/src/rate_limit.rs`)
// ============================================================================
pub const STRIKE_DECAY_WINDOW: Duration = Duration::from_secs(5);
pub const MAX_STRIKE_POINTS: u32 = 3;

pub struct IpcRateLimiter {
    capacity: f64,
    tokens: f64,
    rate_per_sec: f64,      // Strictly validated: `rate_per_sec.is_finite() && rate_per_sec >= 1.0`
    last_refill: Instant,
    strike_points: u32,     // Increments on every rate-limit or pre-handshake/header violation;
    last_violation: Option<Instant>, // Decays `-1` ONLY after `5.0s` of violation-free elapsed time!
}

/// Shared across all `16` concurrent Named Pipe server tasks (`C3-060`) so rapid reconnect loops
/// cannot multiply the `40`-token burst to `640` or erase strike history.
pub struct GlobalPipeFloodBudget {
    aggregate_limiter: std::sync::Mutex<IpcRateLimiter>, // 400 msg/s aggregate, burst 120 across 16 slots
}
```

#### 2.6.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`apps/bridge/src/pipe_security.rs` (NEW — `~185` Prod LOC), `apps/bridge/src/main.rs` (`637` → `~465` Prod LOC), & `crates/vortex-ipc/src/client.rs` (`101-155`) [`C3-058`, `C3-061`]:**
   - Gate `VORTEX_CORE_EXE` (`main.rs:403`) and `VORTEX_PIPE_SID_OVERRIDE` (`main.rs:330`) strictly behind `#[cfg(any(test, debug_assertions))]`, validating any debug SID override via `ValidatedSid`-equivalent grammar (`^S-1-\d+(-\d+){1,15}$`).
   - Capture `let last_err = unsafe { GetLastError() };` on the line immediately following `CreateFileW` (`main.rs:223`) before calling `Instant::now()`; pass `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`; immediately call `verify_connected_pipe_owner_matches_current_user(raw_pipe)` before constructing `SharedPipeHandle`.
   - Fix `current_user_sid` (`main.rs:343-385`): check `probe_ok == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && (needed as usize) >= size_of::<TOKEN_USER>()`, guard `token` and `wide_sid` with RAII drop wrappers, and check `!sid_ptr.is_null() && IsValidSid(sid_ptr) != FALSE`.
   - In `OverlappedPipeReader::read` and `OverlappedPipeWriter::write`: pass `ptr::null_mut()` for `lpNumberOfBytesRead`/`lpNumberOfBytesWritten` in `ReadFile`/`WriteFile`, `ResetEvent(self.event)` prior to issue, and invoke `CancelIoEx(self.pipe.0, &raw const ov)` + blocking `GetOverlappedResult(..., TRUE)` inside an RAII `ArmedOverlappedGuard` if returning early before kernel completion.
   - In `crates/vortex-ipc/src/client.rs`: require `pipe_path.starts_with(r"\\.\pipe\vortex-core-")` on Windows, open with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, serialize/overlap full-duplex I/O so `try_clone` never deadlocks on `FO_SYNCHRONOUS_IO`, and wrap wire buffers in `Zeroizing<Vec<u8>>`.
   - In `BridgeLogger::log` (`apps/bridge/src/main.rs:307-325`): truncate `trace_id` and `msg_id` to `<= 128` control-free ASCII bytes and pass both through `redact_sensitive_text` + `sanitize_path_for_export`.
2. **`crates/vortex-ipc/src/rate_limit.rs` (`84` → `~145` Prod LOC) & `src/server.rs` (`584` → `~520` Prod LOC) [`C3-060`, `C3-061`]:**
   - Guard `rate_per_sec` (`if !rate_per_sec.is_finite() || rate_per_sec < 1.0 { 100.0 }`); compute exact `retry_after_ms = ((1.0 - self.tokens).max(0.0) / self.rate_per_sec * 1000.0).ceil() as u64` on `Recoverability::Transient` for `VTX-IPC-004` with formatted configured rate; implement `5.0s` decaying `strike_points` + `GlobalPipeFloodBudget`.
   - In `serve_ipc_stream`: replace the single-frame `timeout(2s)` (`server.rs:166-197`) with `let handshake_deadline = Instant::now() + Duration::from_secs(2);`, requiring `handshake_done == true` before `handshake_deadline` elapses — any pre-handshake frame other than a valid `Hello` (including `BringToFront`, `HealthReq`, `Ping`, invalid header, or version mismatch) returns its error frame and **immediately disconnects (`return Ok(())`)** so no unauthenticated client can hold any of the `16` pipe permits past `2.0s`! (Secondary CLI instances send `Hello(client_kind="cli")` → `BringToFront` on the same pipe in `< 5 ms`).
   - Move `limiter.check_and_consume` + `global_budget.check_and_consume` **above** `validate_envelope_header(&env)` so malformed envelope floods consume tokens, accumulate strikes, and disconnect at `3` strikes.
3. **`crates/vortex-ipc/src/validation.rs` (`414` → `~475` Prod LOC), `src/media_rpc.rs`, `src/link_refresh_rpc.rs` [`C3-061`]:**
   - Enforce `env.protocol_version == negotiated_version` on all post-handshake envelopes; validate `HelloRequest` (`client_kind` allowlist, `client_version <= 64 B` CTL-free, `capabilities.len() <= 32` each `<= 64 B`); validate `BringToFront.open_url` (`<= MAX_URL_BYTES`, `!contains_ctl`, exact `http://`/`https://` host or `vortex://staged/<valid-uuid>`); remove `.trim()` bypass from `is_allowed_scheme` and require non-empty host; add `contains_ctl` checks to `handoff.{url, final_url, referrer, suggested_name}`, RFC 9110 `tchar` check to `handoff.headers` names, `<= 8 KiB` CTL-free `user_agent`, `<= 256 B` CTL-free `mime_type`, strict `HandoffSource` allowlist (`"determining-filename" | "context-menu" | "video-button" | "cli"`), `validate_optional_http_url` on `handoff.top_level_site`, `!lang.starts_with('-')` on `subtitle_langs`, and `<= 64` options / `<= 256 B` `mime_type` on `MediaDetected`.
   - Extract `authorization`, `proxy-authorization`, and `cookie` case-insensitively out of `handoff.headers` and `cand.headers` into `SecretString`s (`secret_string_from_zeroizing_utf8`), zeroizing the removed `String` buffers; wrap incoming wire byte frames in `Zeroizing<Vec<u8>>` and zeroize `cookies`/`headers` inside an RAII `ZeroizeProtoOnDrop` guard on validation errors; and emit scheme-only diagnostic text (never echoing raw `data:`/`javascript:`/`file:` strings!) in `ApiError`.

---

### 2.7 WebView2 Trust Boundaries, Per-Window Tauri Capabilities, Desktop UI Shields & MV3 Extension Isolation (`apps/desktop`, `extension/`)

**Owned Defects Addressed (`9`):** `C4-001`, `C4-002`, `C4-006`, `C4-008`, `C4-018`, `C4-022`, `C4-043`, `C4-046`, `C4-050`.

#### 2.7.1 Threat Model & Formal Invariants (`TH-03`, `TH-04`, `TH-06`, `TH-08`, `TH-10`, `TH-12`, `TH-14`, `TH-20`, `TH-21`, `TH-23`, `TH-28`, `TH-30`, `TH-31`, `TH-33`)

- **`INV-UI-01` (Exact-Port WebView2 Custom-Protocol Lock & Browser-Feature Lockdown):** `is_allowed_webview_navigation` MUST accept ONLY `http://tauri.localhost` with `url.port().is_none()`, `tauri://localhost` with `url.port().is_none()`, `about:blank`, and `#[cfg(debug_assertions)]` `http://localhost:5173` — blocking `https://tauri.localhost*`, arbitrary ports on `tauri.localhost`, and top-level `ipc.localhost` navigation; WebView2 autofill, password autosave, default context menus, browser accelerator keys, release DevTools, and native Win32 drag-drop interception MUST be disabled (`C4-001`).
- **`INV-UI-02` (Synchronous Pre-DB `%LOCALAPPDATA%\Vortex` DACL, Pinned Ed25519 Key & Release Env Isolation):** `boot_vortex_core` MUST embed a real non-zero `32`-byte Ed25519 public key, apply `enforce_owner_only_directory_acl(data_dir)` **synchronously and fail-closed before creating or opening any log, config, SQLite DB, manifest, or Named Pipe**, and strip `VORTEX_ALLOW_PRIVATE_NETWORK`, `VORTEX_PIPE_SID_OVERRIDE`, and `VORTEX_DATA_DIR` from release builds (`C4-002`).
- **`INV-UI-03` (Per-Window Capability Split, 44-Command Role Guard & Strict Non-Inline CSP):** `capabilities/default.json` is replaced by separate least-privilege `capabilities/main.json` and `capabilities/confirm.json` (zero `core:default`, zero `allow-emit*`, zero `core:tray:*`, zero `notification:default`); every one of the `44` Tauri commands MUST validate `WindowAuthorizationGuard` (`34 MainOnly` vs `10 MainOrConfirm`) as its first statement; `tauri.conf.json` MUST enforce `style-src 'self'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, `object-src 'none'`, `frame-src 'none'`, `worker-src 'none'`, and `"freezePrototype": true` (`C4-006`, `C4-008`).
- **`INV-UI-04` (`56`-Extension `TH-23` Launch Guard & Render-Synchronous `350ms` `TH-20` Lock):** Both Rust (`cmd_open_downloaded_file`) and React (`isExecutableFilename`, stripping `[. ]+$` and `:ads`) MUST enforce all `56` high-risk Windows execution extensions with `[Reveal in Folder]` as primary CTA and a focus-trapped provenance `ExecutableLaunchDialog` (`C4-006`, `C4-018`); `SmartConfirmModal` MUST lock `Enter` and auto-focus `[Discard]` on `Danger`, `WeaponizedScriptOrShortcut`, and `HtmlTrap`, compute its `350ms` `TH-20` grace lock synchronously during render via `performance.now()` on every `activeStagedId` transition (`0ms` post-paint gap), clear stale `manualPreview` synchronously on URL edits, and release unused `16 MiB` warm probes immediately (`C4-022`).
- **`INV-EXT-01` (Store-Scoped Cookie Isolation, Confused-Deputy SOP Guard & Gated `LinkRefresh`/Passive Sniffer):** Every `chrome.cookies.getAll` call across all `5` MV3 routes MUST pass explicit verified `storeId` / `tab.cookieStoreId` (failing closed to `""` if an Incognito store cannot be resolved — never falling back to default store `"0"` / `"firefox-default"`) and honor `captureInIncognito` (`C4-043`); `vortex.pillInspect` and `vortex.pillDownload` MUST reject any URL neither passively cataloged for `sender.tab.id` nor sharing `sender.tab.url`'s exact `scheme://host:port` origin, while exposing only `siteExcluded: boolean` to content scripts (`C4-046`); and both `LinkRefreshRegistry` and passive `webRequest`/`tabs.onUpdated` observers MUST respect `rules.enabled`, `captureInIncognito`, and `excludedHosts`, requiring non-wildcard MIME/extension + filename stem matching (`C4-050`).

#### 2.7.2 Architectural Trade-Off Matrix

| Engineering Criterion | Option A: Shared `core:default` + Host-Only `on_navigation` + Post-Paint `useEffect` Lock + Default `cookies.getAll({ url })` + Unchecked Content-Script `mediaUrl` (Live Broken Design) | Option B: Separate Native Win32 Confirm Process + Prompting User for Every Cookie Read + Disabling Content-Script Video Pill | Option C (Chosen): Exact-Port `on_navigation` + Split Capabilities & 44-Command `WindowAuthorizationGuard` + Render-Sync `performance.now()` Grace Lock + `storeId`-Scoped & Tab-Catalog/SOP-Pinned MV3 Guards |
|---|---|---|---|
| **Time & Memory Complexity** | Leaked manual previews exhaust `8 × 16 MiB = 128 MiB` staged slots (`C4-022`); unbounded `ExtensionRingBuffer` bloats `chrome.storage.session`. | Separate native confirm process adds binary complexity; disabling video pill breaks flagship media UX. | **`O(1)` (`< 1 µs`) window-label & render-sync monotonic lock**; immediate `0ms` `16 MiB` probe release on URL edit; `O(1)` tab-catalog `Set` membership check in MV3 SW. |
| **Threat Resistance (`TH-12`, `TH-20`, `TH-28`, `TH-33`)** | `https://tauri.localhost:8443` loads local attacker origin with Tauri IPC (`C4-001`); `"confirm"` window can call `cmd_update_settings` (`allow_private_network=true`) or `cmd_open_downloaded_file` (`C4-006/008`); `.chm`/`.appref-ms` launch unprompted & accept `Enter` (`C4-018/022`); normal `HttpOnly` cookies leak to Incognito/Containers & evil `<video src>` cross-origin SOP bypass (`C4-043/046/050`). | High isolation at unacceptable UX/memory cost. | **100% privilege & origin isolation**: WebView2 bound exclusively to `wry`'s intercepted `http://tauri.localhost` (port `None`); `"confirm"` physically & programmatically restricted to 10 safe staging commands; `0ms` clickjacking window; strict browser cookie-jar & SOP isolation. |

#### 2.7.3 Concrete Type Signatures & Algorithm Specifications

```rust
// ============================================================================
// 1. Exact Origin+Port WebView2 Navigation Guard (`apps/desktop/src-tauri/src/main.rs` — `C4-001`)
// ============================================================================
fn is_allowed_webview_navigation(url: &tauri::Url) -> bool {
    if url.as_str() == "about:blank" {
        return true;
    }
    let host = url.host_str();
    let no_port_or_creds = url.port().is_none() && url.username().is_empty() && url.password().is_none();
    match url.scheme() {
        // `wry` on Windows registers `AddWebResourceRequestedFilter` strictly for `http://tauri.*` (default port).
        // `https://tauri.localhost` or any explicit port misses `wry` and hits loopback TCP (`127.0.0.1`)!
        "http" if host == Some("tauri.localhost") && no_port_or_creds => true,
        "tauri" if host == Some("localhost") && no_port_or_creds => true,
        #[cfg(debug_assertions)]
        "http" if host == Some("localhost") && url.port() == Some(5173)
            && url.username().is_empty() && url.password().is_none() => true,
        _ => {
            tracing::warn!(
                scheme = url.scheme(),
                host = host.unwrap_or("<none>"),
                port = ?url.port(),
                "Blocked unauthorized WebView2 navigation (TH-33)"
            );
            false
        }
    }
}
```

```rust
// ============================================================================
// 2. Per-Window Command Authorization Guard (`apps/desktop/src-tauri/src/authz.rs` — `C4-006`)
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRole {
    /// Restricted strictly to the primary `"main"` workspace window (`34 / 44` commands).
    MainOnly,
    /// Permitted from either `"main"` or the compact Tray `"confirm"` popup (`10 / 44` commands).
    MainOrConfirm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerWindow {
    Main,
    Confirm,
}

pub fn authorize_window(
    window: &tauri::WebviewWindow,
    required: WindowRole,
    trace_id: TraceId,
) -> Result<CallerWindow, ApiError> {
    let caller = match window.label() {
        "main" => CallerWindow::Main,
        "confirm" => CallerWindow::Confirm,
        other => {
            return Err(ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail(format!("Rejected IPC invocation from unknown window `{other}`")));
        }
    };
    if required == WindowRole::MainOnly && caller != CallerWindow::Main {
        return Err(ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
            .with_technical_detail("Privileged command denied to compact confirmation window (TB4)"));
    }
    Ok(caller)
}
```

```typescript
// ============================================================================
// 3. Render-Synchronous Monotonic `350ms` `TH-20` Grace Lock (`SmartConfirmModal` / `useGraceLock.ts` — `C4-022`)
// ============================================================================
export function useSynchronousGraceLock(activeStagedId: string | null, graceMs = 350): boolean {
  const prevIdRef = useRef<string | null>(null);
  const unlockAtMonoRef = useRef<number>(0);
  const [, forceRender] = useReducer((n: number) => n + 1, 0);

  // SYNCHRONOUS during render commit: zero post-paint click/Enter gap when `[Item1, Item2]` advances!
  if (prevIdRef.current !== activeStagedId) {
    prevIdRef.current = activeStagedId;
    unlockAtMonoRef.current = activeStagedId !== null ? performance.now() + graceMs : 0;
  }

  useEffect(() => {
    if (activeStagedId === null) return undefined;
    const remaining = Math.max(0, unlockAtMonoRef.current - performance.now());
    const timer = window.setTimeout(forceRender, remaining + 4);
    return () => window.clearTimeout(timer);
  }, [activeStagedId, graceMs]);

  return activeStagedId !== null && performance.now() < unlockAtMonoRef.current;
}
```

```typescript
// ============================================================================
// 4. MV3 Store-Scoped Cookie Isolation & Confused-Deputy SOP Guard (`extension/src/lib/cookie-isolation.ts` & `sender-guard.ts` — `C4-043`, `C4-046`)
// ============================================================================
export interface CookieIsolationContext {
  readonly incognito: boolean;
  /** Explicit `DownloadItem.storeId` (Chromium/Firefox) or `Tab.cookieStoreId` (`firefox-container-*`). */
  readonly explicitStoreId?: string;
  readonly tabId?: number;
}

/**
 * Resolves the exact isolated cookie `storeId` (`C4-043`):
 * 1. If `ctx.incognito && !rules.captureInIncognito`, returns `null` (caller aborts capture/RPC).
 * 2. If `ctx.explicitStoreId` is non-empty, returns it verbatim (preserving Firefox Containers & Incognito jars).
 * 3. Queries `cookiesApi.getAllCookieStores()`: if `ctx.tabId !== undefined`, selects the store containing `tabId`;
 *    otherwise selects the store matching `ctx.incognito` (`store.id === "1"` / incognito store).
 * 4. FAIL-CLOSED: if `ctx.incognito === true` and no isolated incognito store ID can be proven, returns `null`
 *    (zero cookies attached — NEVER calls `cookies.getAll({ url })` without `storeId`, which leaks store `"0"`!).
 */
export async function resolveIsolatedCookieStoreId(
  cookiesApi: CookiesApiWithStores,
  rules: CaptureRules,
  ctx: CookieIsolationContext,
): Promise<string | null>;

/**
 * Confused-Deputy SOP Guard for untrusted content-script `vortex.pillInspect` / `vortex.pillDownload` (`C4-046`):
 * Permits cookie attachment & Core RPC ONLY when `candidateMediaUrl` was either:
 * (a) Passively observed by `webRequest` inside `senderTabId` (`catalog.hasTabMediaUrl(senderTabId, candidateMediaUrl)`), OR
 * (b) Shares the exact `protocol + hostname + port` Web Origin as the browser-verified `senderTabUrl`.
 */
export function authorizeContentScriptMediaTarget(
  senderTabId: number,
  senderTabUrl: string,
  candidateMediaUrl: string,
  catalog: TabMediaCatalog,
): boolean;
```

#### 2.7.4 File-by-File Surgical Implementation Plan (`<= 650` Prod LOC / File, `<= 80` LOC / Fn)

1. **`apps/desktop/src-tauri/src/main.rs` (`79-215`) & `src/bootstrap.rs` (`80-345`) [`C4-001`, `C4-002`]:**
   - Replace `is_allowed_webview_navigation` (`main.rs:79-103`) with the exact scheme+host+`port() == None` guard; chain `.general_autofill_enabled(false)` and `.disable_drag_drop_handler()` on both `main` and `confirm` `WebviewWindowBuilder`s, and configure `ICoreWebView2Settings` (`AreDefaultContextMenusEnabled = FALSE`, `AreBrowserAcceleratorKeysEnabled = FALSE`, `IsPasswordAutosaveEnabled = FALSE`, `IsGeneralAutofillEnabled = FALSE`, and `#[cfg(not(debug_assertions))] AreDevToolsEnabled = FALSE`) (`C4-001`).
   - In `bootstrap.rs` & `main.rs` (`C4-002`): replace `[0_u8; ED25519_PUBLIC_KEY_LEN]` (`211`) with the real pinned `VORTEX_TOOLCHAIN_ED25519_PUBKEY: [u8; 32]`; remove the detached post-boot `spawn_blocking` DACL task (`333-343`) and execute `enforce_owner_only_directory_acl(data_dir, boot_trace)?;` **synchronously at line 108** before creating/opening `logs/`, `config.toml`, `vortex.db`, `manifests/`, `toolchains/`, or `spawn_ipc_server` (also hardening subdirectories immediately on creation); gate `VORTEX_DATA_DIR`, `VORTEX_PIPE_SID_OVERRIDE`, and `VORTEX_ALLOW_PRIVATE_NETWORK` strictly under `#[cfg(any(test, debug_assertions))]`; and remove `"S-1-5-21-LOCAL"` fallback in `main.rs:194` so release startup fails closed if OS token SID query fails.
2. **`apps/desktop/src-tauri/src/authz.rs` (NEW — `~135` Prod LOC), `src/commands.rs`, `src/queue_commands.rs`, `src/link_refresh_commands.rs`, `tauri.conf.json`, & `capabilities/{main,confirm}.json` (DELETE `capabilities/default.json`) [`C4-006`, `C4-008`]:**
   - Inject `window: tauri::WebviewWindow` into all `44` `#[tauri::command]` functions and invoke `authorize_window(&window, role, tid)?` at entry:
     - `WindowRole::MainOrConfirm` (`10` commands): `cmd_list_staged_downloads`, `cmd_add_download` (when `caller == CallerWindow::Confirm`, require `req.staged_id` to resolve to an existing browser-captured `StagedProbeEntry` — rejecting un-staged manual URLs!), `cmd_discard_staged_download`, `cmd_discard_all_staged_downloads`, `cmd_block_capture_host`, `cmd_pick_folder`, `cmd_free_disk_bytes`, `cmd_get_settings`, `cmd_log_frontend_error`, `cmd_open_main_window`.
     - `WindowRole::MainOnly` (`34` commands): all remaining `23` commands in `commands.rs`, all `8` commands in `queue_commands.rs`, and all `3` commands in `link_refresh_commands.rs`.
   - Harden `cmd_export_diagnostic_bundle`: require `.zip` extension, non-UNC/non-device/non-reparse local path outside `data_dir` (or STA `IFileSaveDialog` when `dest_zip_path` is `None`), passing `preview_token: Option<String>` to export the cached previewed bundle.
   - Harden `cmd_log_frontend_error`: enforce a static `Mutex<FrontendLogLimiter>` (`10/min`, burst `5`), truncate `component` (`<= 128 B`) and `message` (`<= 2,048 B`) on UTF-8 char boundaries, and scrub **both** `component` and `message` via `redact_sensitive_text` + `sanitize_path_for_export`.
   - Harden `cmd_open_downloaded_file(window, state, id, confirm_high_risk: bool)` & `ApplicationService::open_downloaded_file`: enforce `WindowRole::MainOnly`, verify `matches!(download.state(), DownloadState::Completed { .. })`, and if `is_high_risk_executable_extension(download.file_name())` require `confirm_high_risk == true` (`VTX-SEC-001` otherwise).
   - Delete `capabilities/default.json`; author `capabilities/main.json` (`"windows": ["main"]`, granting only `core:event:allow-listen`, `core:event:allow-unlisten`, `core:window:allow-{close,hide,show,set-focus,unminimize}`) and `capabilities/confirm.json` (`"windows": ["confirm"]`, granting only `core:event:allow-listen`, `core:event:allow-unlisten`, `core:window:allow-{close,hide,set-focus}`); update `tauri.conf.json` `app.security` with `"freezePrototype": true` and `"csp": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src ipc: http://ipc.localhost; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'"` (replacing inline `style={{...}}` in `FileTypeBadge.tsx` and `App.tsx:798` with CSS classes in `styles.css`).
3. **`apps/desktop/ui/src/shared/security/executable-policy.ts` (NEW — `~120` Prod LOC), `src/features/downloads/ExecutableLaunchDialog.tsx` (NEW — `~145` Prod LOC), `src/features/capture/useGraceLock.ts` (NEW — `~75` Prod LOC), `src/App.tsx`, `src/shared/ui/FileTypeBadge.tsx`, `VirtualizedDownloadsTable.tsx`, `LiveInspectorDrawer.tsx`, `SmartConfirmModal.tsx` [`C4-018`, `C4-022`]:**
   - `executable-policy.ts`: Export all `56` `HIGH_RISK_EXECUTABLE_EXTENSIONS` + `normalizeWin32FilenameForExt(raw)` stripping `:stream` ADS suffixes and trailing Win32 dots, spaces, and Bidi/zero-width chars before extracting lowercase extension; delegate `FileTypeBadge.tsx::isExecutableFilename` to `executable-policy.ts`.
   - In `VirtualizedDownloadsTable.tsx` and `LiveInspectorDrawer.tsx`: when `isExecutableFilename(item.file_name)` is `true` on a completed item, render `[Reveal in Folder]` as the primary action CTA and `[Open File]` as secondary; extract `ExecutableLaunchDialog.tsx` out of `App.tsx:788-832` displaying `item.display_url` provenance (`dir="ltr"`), keyboard focus trapping (`Tab`/`Shift+Tab`, auto-focusing `[Cancel]`), non-primary warning styling on `[Launch File]`, passing `confirmHighRisk: true` to `vortexApi.openDownloadedFile`, and adding `pendingExecOpen !== null` to the global keydown guard in `App.tsx:250` (`C4-018`).
   - In `SmartConfirmModal.tsx`: compute `const enterLocked = (effectiveSecurity?.block_enter_shortcut ?? false) || isDanger || isWeaponized || isHtmlTrap;`; block form `onSubmit` whenever `enterLocked || graceLocked`; when `enterLocked`, render auto-focused `[Discard]` (`type="button"`) as the primary prominent CTA and style `[Download Anyway]` as secondary ghost/outline button requiring explicit pointer click or `Space` after Tab navigation; replace `useState`/`useEffect` `graceLocked` (`181-200`) with `useSynchronousGraceLock(activeStagedId, 350)`; clear `setManualPreview(null)` synchronously inside URL `onChange`, track `activeManualProbeIdRef`, and invoke `void vortexApi.discardStagedDownload(oldId)` immediately on URL edit, on late cancelled `.then((p) => { if (cancelled) { void vortexApi.discardStagedDownload(p.staged_id); return; } ... })`, and on component unmount (`C4-022`).
4. **`extension/src/lib/cookie-isolation.ts` (NEW — `~140` Prod LOC), `src/lib/sender-guard.ts` (NEW — `~145` Prod LOC), `src/lib/cookies.ts`, `src/lib/ring-buffer.ts`, `src/lib/background-router.ts`, `src/lib/media-target-selector.ts`, `src/lib/link-refresh-state.ts`, `src/lib/live-handoff.ts`, `src/lib/firefox-capture.ts`, `src/entrypoints/background.ts` [`C4-043`, `C4-046`, `C4-050`]:**
   - `cookies.ts` & `cookie-isolation.ts` & `ring-buffer.ts` (`C4-043`): Enforce `resolveIsolatedCookieStoreId` across all `5` cookie-reading call sites (`live-handoff.ts:505` passing `item.storeId`, `firefox-capture.ts` passing `details.cookieStoreId`, `background.ts:248` `grabTabLinks` -> `batch-dispatch.ts:115` passing `tab.cookieStoreId`, `background.ts:343` `contextMenus` checking `captureInIncognito` + passing `tab.cookieStoreId`, and `background-router.ts:512,554` checking `captureInIncognito` + passing `ctx.cookieStoreId`); upgrade `deriveTopLevelSite(referrerUrl, fallbackUrl)` to compute `scheme://eTLD+1` using a shared compact PSL matcher; fix `appendSafeCookies` to filter `\0` alongside `\r`/`\n` and preserve RFC 6265 longest-path precedence via `if (!target.has(c.name)) { target.set(c.name, c.value); }`; and upgrade `redactForExtensionLog` + `ExtensionRingBuffer` to scrub `X-Amz-*`, `AWSAccessKeyId`, `X-Goog-*`, `Policy`, `Key-Pair-Id`, `refresh_token`, `id_token`, `client_secret`, `#fragment` secrets, and inline `Bearer`/`Basic`/`Cookie:` headers, scrub `seed` entries in the constructor, cap `detail` at `1,024` UTF-8 bytes, and return `""` when `maxEntries <= 0 || !Number.isFinite(maxEntries)`.
   - `sender-guard.ts`, `background-router.ts`, `media-target-selector.ts`, & `background.ts` (`C4-046`): Enforce `authorizeContentScriptMediaTarget(ctx.tabId, ctx.pageUrl, candidateUrl, deps.catalog)` on both `vortex.pillInspect` (`msg.videoSrc`) and `vortex.pillDownload` (`msg.mediaUrl` / `msg.videoSrc`), rejecting cross-origin uncataloged `<video src>` elements with `VTX-SEC-001` before `collectMergedCookies`; validate `msg.mediaKind` against `MEDIA_KINDS`; apply `resolveSameOriginPageUrl(ctx.pageUrl, msg.url)` in `vortex.spaNavigate` (`211`); enforce `isAllowedTransferUrl(targetUrl)` in `vortex.quickDownload` (`337`); validate `msg.rules` with a strict runtime guard `isValidCaptureRules(msg.rules)` in `vortex.updateRules` (`307`); and replace `rules: deps.engine.currentRules()` in `vortex.pillGetState` (`417`) and `broadcastSettingsToTabs` (`background.ts:113`) with `{ enabled: rules.enabled, siteExcluded: deps.engine.isHostExcluded(tabHost) }` (`0` global `excludedHosts` exposure to web pages!).
   - `link-refresh-state.ts`, `live-handoff.ts`, `firefox-capture.ts`, & `background.ts` (`C4-050`): Evaluate `rules.enabled`, `!(incognito && !rules.captureInIncognito)`, and `!engine.isExcludedTransfer(url, finalUrl, referrer)` **strictly BEFORE** `linkRefreshRegistry.findMatchingEntry(...)` in both Chromium and Firefox capture pipelines; inside `LinkRefreshRegistry`, scope entries by `incognito: boolean`, reject `application/octet-stream` and empty strings as wildcard MIME matches, require non-empty matching extensions (`candParts.ext.length > 0 && expParts.ext === candParts.ext`) in `isNameMatch`, require `originAndTypeMatch` to **also** satisfy `isNameMatch`, and require cross-origin mirror `nameMatch` to satisfy `expectedSizeBytes !== undefined && expectedSizeBytes > 0 && candSize === expectedSizeBytes` + explicit non-HTML compatible MIME (and in `vortex-application/src/link_refresh.rs`, require user confirmation via `staged_probes` when `0` partial bytes exist on disk and candidate origin differs from original origin!); finally, gate passive `chrome.webRequest.onHeadersReceived` (`details.incognito`, `details.cookieStoreId`) and `chrome.tabs.onUpdated` (`tab.incognito`) behind `rules.enabled && (!isIncognito || rules.captureInIncognito) && !engine.isUrlExcluded(url, pageUrl)`.

---

## 3. Cross-Blueprint Handshake Contracts (`Blueprints 02, 03, 04, 05`)

Every Wave boundary exposes immutable compile-time Rust types, traits, and TypeScript contracts shared with sibling blueprints so integration requires zero signature rework:

| Wave Transition | Provider (`Blueprint 01`) | Consumer Blueprint(s) | Exact Compile-Time Type / Trait Contract & Invariant Guarantee |
|---|---|---|---|
| **Wave 1 → Wave 1 / 4** | `vortex-error` (`api_error.rs`, `sanitize.rs`) | **Blueprint 04** (Wire Contracts & Specta DTOs), **Blueprint 02** (Storage Row Persistence) | `ApiError` private fields + getters (`err.code()`, `err.category()`, `err.recoverability()`, `err.trace_id()`, `err.technical_detail()`, `err.message_params()`, `err.suggested_actions()`) + `TryFrom<ApiErrorWire>` enforcing `category == code.category()`, non-nil `TraceId`, and Level-0 `<= 2 KiB` secret scrubbing. `vortex-storage` maps legacy snake_case SQLite rows into `ApiErrorWire` without `#[serde(alias)]` on `ApiError`. |
| **Wave 1 → Wave 1..3** | `vortex-observability` (`redaction/*`) | **Blueprint 02** (`NonBlockingLogSink`, `FlightRecorder`, `ClipboardMonitor`), **Blueprint 03** (`vortex-net`, `vortex-proto-ftp`) | `might_contain_unredacted_secret(&[u8]) -> bool` (`0` heap allocs), `contains_residual_unredacted_secret(&[u8]) -> bool`, `is_sensitive_key_in_scope(&str, SensitiveKeyScope) -> bool` (preserving `ApiError.code`), `sanitize_path_for_export(&str, Option<&str>) -> String` (JSON-`\\`/UNC/Unicode-safe), and `secret_string_from_zeroizing_utf8(Zeroizing<Vec<u8>>) -> Option<SecretString>` (`0` `shrink_to_fit` reallocs). |
| **Wave 1 → Wave 2..4** | `vortex-domain` (`sanitization/*`, `security/*`, `download.rs`) | **Blueprint 03** (`TransportPool`, `UrlCanonicalizer`, `ClipboardUrlClassifier`, `Download` FSM), **Blueprint 04** (`@vortex/protocol`, Desktop UI) | `is_forbidden_ssrf_ip(core::net::IpAddr) -> bool` (`const fn` RFC 6890 + NAT64/SIIT/6to4/Teredo/Site-Local); `CanonicalUrl::{parse_download, parse_http}` (normalizing `ftps://` port `990`, blocking `\`, CTLs, userinfo, port `0`); `OriginKey` (trailing-`.` stripped); `HIGH_RISK_EXECUTABLE_EXTENSIONS` (`56` exts); `MAGIC_SNIFF_WINDOW_BYTES = 4096`; `ContentSecurityAssessment` (`block_enter_shortcut: true` on `Danger` \| `Weaponized` \| `HtmlTrap`); private-field validated `Download` / `SegmentMap`. |
| **Wave 1 → Wave 2 / 3** | `vortex-application` (`origin_credentials.rs`, `ports.rs`) | **Blueprint 02** (`DpapiSecretStore`, `LinkRefreshCoordinator`, `SparseFileSink`), **Blueprint 03** (`DownloadActor`, `vortex-media`) | `OriginPinnedCredentials` (non-nullable `OriginKey`, fail-closed `origin_matches(&str) -> bool`); default-free `PlatformIntegration` (including `verify_open_file_handle` & `bind_child_to_kill_on_close_job`) and `FileSinkFactory::read_existing_slice` (read-only, non-creating). |
| **Wave 2 → Wave 2 / 3** | `vortex-io` (`fs_guard.rs`) & `vortex-storage` (`secrets.rs`) | **Blueprint 02** (Win32 IOCP `SparseFileSink`, Sidecar Recovery, WAL Pool), **Blueprint 03** (`EngineWriteBudget`) | `open_verified_regular_file(anchor_dir, target_path, SafeOpenMode, allow_unc, trace_id)` returning a `FILE_FLAG_OPEN_REPARSE_POINT`-verified `std::fs::File` (supports `overlapped: true` directly for Blueprint 02's Win32 IOCP completion port!); `rename_verified_no_overwrite`; `encrypted_secrets_v3` `BLOB` + `ON DELETE CASCADE` table; pre-rename staged `apply_motw_and_av_scan` hook in `complete_and_finalize_file`. |
| **Wave 3 → Wave 3..5** | `vortex-net` (`lru_pin.rs`), `vortex-ipc` (`rate_limit.rs`), `vortex-platform` (`win32_security.rs`, `com_sta.rs`) | **Blueprint 02** (`LengthDelimitedCodec` IPC multiplexing, `CancelIoEx`, `WM_QUERYENDSESSION`), **Blueprint 03** (`Http2StreamLease`, `FTPS`, `vortex-media`), **Blueprint 05** (NSIS/WiX Native Host parity & `<= 650` LOC gate) | `BoundedLruMap<K, V>` (`100%` safe `O(1)` slab LRU reusable across transport/host caches); `ValidatedSid` & `try_to_wide_nul` consumed by `SingleInstanceGuard`, Named Pipe server/client, and installers; `StaComDispatcher` (`vortex-win32-sta` dedicated thread) shared cleanly alongside Blueprint 02's dedicated MTA `INetworkCostManager` & power threads; `AuthenticatedToolchainBundle` + `RequiredTool` single-tool verifier. |
| **Wave 4 → Wave 4 / 5** | `apps/desktop` (`authz.rs`, `executable-policy.ts`, `useGraceLock.ts`) & `extension/` (`cookie-isolation.ts`, `sender-guard.ts`) | **Blueprint 04** (`tauri-specta` `generated.ts` client, WCAG 2.2 AA dialogs, MV3 `sessionHydratedPromise` & `SafeSuggestGuard`), **Blueprint 05** (FSD modularization & E2E harness) | `authorize_window(&WebviewWindow, WindowRole, TraceId)` wired uniformly across all `44` commands (transparent to `tauri-specta` TS arguments because `tauri::WebviewWindow` is injected by Tauri runtime!); `capabilities/main.json` & `capabilities/confirm.json`; `resolveIsolatedCookieStoreId` & `authorizeContentScriptMediaTarget` invoked inside Blueprint 04's `sessionHydratedPromise`-gated MV3 handlers. |


---

## 4. Red → Green Regression Test Matrix (`63 / 63` Owned `P0` & `P1` Defects)

Every owned `P0 Critical` (`35`) and `P1 High` (`28`) defect (`63 / 63` total; the `3` Wave 1 `P2 Medium` architecture/test-hygiene items are covered by `§2.1`–`§2.2` structural gates and `xtask arch-check`) has a mandatory deterministic **Red → Green** regression test specification below. All time-dependent assertions use `FakeClock` or `tokio::time::pause()` + `tokio::time::advance(...)` (zero `std::thread::sleep` timing hacks).

### 4.1 Wave 1 Red → Green Regression Tests (`21` Owned `P0`/`P1` Defects: `8 P0 + 13 P1`)

| Defect ID | Severity | Target Test Crate & File | Test Function Name | Adversarial Input Vector Reproducing Failure (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `C1-003` | `P1 High` | `crates/vortex-error/src/api_error.rs` | `api_error_deserialization_enforces_category_and_redacts_secrets` | Deserialize JSON `{"code":"VTX-DISK-001","category":"network","user_message_key":"","trace_id":"00000000-0000-0000-0000-000000000000","technical_detail":"Authorization: Bearer SECRET_JWT"}` and call `ApiError::new(...).with_param("url", "https://u:pw@ex.test/f?token=SEC").with_technical_detail("x".repeat(5000))`. | Contradictory `category`, empty `user_message_key`, and nil `trace_id` return `Err` on `serde_json::from_str::<ApiError>`; valid builder scrubs `"SECRET_JWT"`, `"u:pw"`, and `"SEC"` to `"[REDACTED]"` and truncates `technical_detail` to `<= 1,024` UTF-8 bytes on a char boundary. |
| `C1-014` | `P1 High` | `crates/vortex-observability/tests/panic_hook_isolation.rs` | `panic_hook_redacts_paths_rotates_bounded_and_skips_worker_dump_amplification` | Install `install_panic_hook` twice (testing idempotency), trigger `std::panic::catch_unwind` on a simulated actor worker thread with panic message `"failed at C:\\Users\\Alice\\Downloads\\a.zip?token=SECRET_99"`, then trigger a main-thread panic hook invocation. | Hook executes once per panic; `panic-report.jsonl` contains `<USERPROFILE>\\Downloads\\a.zip` and `[REDACTED]` (`0` occurrences of `"Alice"` or `"SECRET_99"`), rotates under `SizeRotatingFile` (`2 MiB × 2`), and caught worker panics emit `0` `panic-flight-*.jsonl` files. |
| `C1-022` | `P0 Critical` | `crates/vortex-observability/tests/zero_leakage.rs` | `sanitize_path_scrubs_json_double_escaped_windows_user_paths` | `sanitize_path_for_export(r#"{"save_path":"C:\\Users\\Alice\\Downloads\\file.zip"}"#, Some(r"C:\Users\Alice"))` and `None` (heuristic `\Users\` fallback). | Both calls return `r#"{"save_path":"<USERPROFILE>\\Downloads\\file.zip"}"#` with `0` occurrences of `"Alice"` or `"C:\\\\Users"`. |
| `C1-023` | `P0 Critical` | `crates/vortex-observability/tests/zero_leakage.rs` | `prefilter_catches_all_36_sensitive_keys_tab_bearer_and_non_utf8_lines` | Pass (1) `br#"{"fields":{"api_key":"AK_99","jwt":"EYJ_1","pwd":"PW_2","sig":"SIG_3","session_id":"SID_4","hdnts":"HMAC_5","x-amz-credential":"AKIA_6"}}"#`, (2) `b"header: Bearer\tSUPER_SECRET_JWT"`, and (3) `[0xFF, b' ', ..b"Authorization: Bearer RAW_SEC"]` through `might_contain_unredacted_secret` and `SinkLineWriter`. | `might_contain_unredacted_secret` returns `true` for all 3 inputs; flushed `SinkLineWriter` output contains `0` occurrences of `"AK_99"`, `"EYJ_1"`, `"PW_2"`, `"SIG_3"`, `"SID_4"`, `"HMAC_5"`, `"AKIA_6"`, `"SUPER_SECRET_JWT"`, or `"RAW_SEC"`. |
| `C1-024` | `P0 Critical` | `crates/vortex-observability/tests/zero_leakage.rs` | `url_redactor_scrubs_fragments_percent_keys_semicolons_nested_urls_and_proxy_schemes` | Run under both default features and `--no-default-features` on: `"https://app.test/cb#access_token=SEC_F1"`, `"https://mega.nz/file/ID#BARE_DEC_KEY"`, `"https://cdn.test/f?%74oken=SEC_P1;secret=SEC_S1&next=https%3A%2F%2Fu%3APW_N%40o.test%2Fx%3Fkey%3DSEC_N"`, `"socks5://u:PW_S@127.0.0.1:1080"`, and `"wss://u:PW_W@h.test/ws?token=SEC_W"`. | Every output replaces userinfo, fragments (`#[REDACTED]`), `%74oken`, `;secret`, nested `PW_N`/`SEC_N`, and `socks5`/`wss` credentials with `[REDACTED]`; `0` secret substrings survive in either feature mode. |
| `C1-025` | `P1 High` | `crates/vortex-observability/tests/zero_leakage.rs` | `header_and_token_redactor_preserves_whitespace_and_scrubs_quoted_and_midline_secrets` | Pass `"  frame 1:\tfailed auth=\"Bearer SUPER_JWT\" upstream Cookie: cf_clearance=SEC_CF;session=SEC_SESS X-Api-Key: SEC_API Authorization: AWS4-HMAC-SHA256 Credential=AKIA_99 body user=bob&password=SEC_PW\n"` to `redact_sensitive_text`. | Leading spaces, `\t`, and trailing `\n` remain intact while `"SUPER_JWT"`, `"SEC_CF"`, `"SEC_SESS"`, `"SEC_API"`, `"AKIA_99"`, and `"SEC_PW"` are all scrubbed to `[REDACTED]`. |
| `C1-026` | `P1 High` | `crates/vortex-observability/tests/zero_leakage.rs` | `path_scrubber_handles_spaces_unc_verbatim_forward_slash_and_unicode_case_folding` | Pass `r"D:\Users\John Doe\Downloads\a.zip"`, `r"\\ALICE-PC\Users\Alice\a.zip"`, `r"\\?\UNC\CORP-SRV\Finance\q4.xlsx"`, `r"\\?\C:\Users\Alice\a.zip"`, `"D:/Users/Other/a.iso"`, and `r"C:\Users\ömer\a.zip"` (with profile `r"C:\Users\Ömer"`) to `sanitize_path_for_export`. | Outputs `<USERPROFILE>\Downloads\a.zip`, `\\<UNC_HOST>\<UNC_SHARE>\...`, `\\?\<USERPROFILE>\a.zip`, `<USERPROFILE>/a.iso`, and `<USERPROFILE>\a.zip` with `0` occurrences of `"John Doe"`, `"ALICE-PC"`, `"CORP-SRV"`, `"Finance"`, `"Other"`, `"ömer"`, or `"D:<USERPROFILE>"`. |
| `C1-027` | `P1 High` | `crates/vortex-observability/tests/zero_leakage.rs` | `json_and_flight_recorder_preserve_api_error_code_while_redacting_url_query_code` | Redact JSON line `{"code":"VTX-RES-002","policy":"exponential","expires":1700000000,"url":"https://auth.test/cb?code=OAUTH_AUTH_CODE_99&token=SEC_T"}` through `redact_json_value` and `FlightRecorderLayer`. | Structural fields `"code":"VTX-RES-002"`, `"policy":"exponential"`, and `"expires":1700000000` remain completely intact, while URL query `code` and `token` become `code=[REDACTED]&token=[REDACTED]`. |
| `C1-030` | `P1 High` | `crates/vortex-observability/tests/zero_leakage.rs` | `clean_log_line_prefilter_performs_zero_heap_allocations` | Wrap a counting global allocator around `10,000` calls to `might_contain_unredacted_secret(b"{\"level\":\"INFO\",\"target\":\"vortex_engine\",\"msg\":\"chunk lease committed\",\"bytes\":2097152}")`. | Returns `false` on every iteration and records **`0` heap allocations / `0` allocated bytes** across all `10,000` invocations. |
| `C1-036` | `P1 High` | `crates/vortex-domain/src/value_objects.rs` | `rfc9110_etag_and_http_date_validators_reject_crlf_unquoted_and_malformed_inputs` | Call `EtagValidator::parse` on `"\"abc\"\r\nX-Inj: 1"`, `"\"a\"b\""`, `"\"\""`, `"foo"`, `"w/\"abc\""`, `"W/ \"abc\""`, and `HttpDateValidator::parse` on `"invalid\r\nHeader: 1"`, then test `W/"abc"` and `"\"strong-1\""`. | All 7 malformed/CRLF/unquoted/lowercase-weak inputs return `None`; `"W/\"abc\""` yields `Weak` (`select_if_range` refuses weak ETag per RFC 9110 §13.1.5) and `"\"strong-1\""` yields `Strong("\"strong-1\"")`. |
| `C1-047` | `P0 Critical` | `crates/vortex-domain/src/download.rs` | `link_refresh_selects_widest_window_rejects_shrunk_unknown_total_and_purges_cross_origin_metadata` | (1) Partial download with `completed = {[0, 4), [1_048_576, 10_485_760)}` calls `link_refresh_verification_window()`; (2) `total_size == None` with `10 MiB` on disk receives `apply_link_refresh` with `total_size = Some(5 MiB)`; (3) Refresh from `origin-a.test` (bearing `Referer`, `User-Agent`, custom `X-Mirror-Token`) to `mirror-b.test` with `referrer: None, headers: None`. | (1) Returns `Some([1_048_576, 1_114_112))` (`64 KiB` window, NOT `[0, 4)`); (2) Rejects shrunk `5 MiB` total with `ErrorCode::ResSizeMismatch`; (3) Purges prior origin's `referrer`, `top_level_site`, `user_agent`, `headers`, `validators`, and `max_chunk_lease_bytes` on cross-origin transition. |
| `C1-048` | `P1 High` | `crates/vortex-domain/src/download.rs` | `download_and_segment_map_deserialization_reject_path_escape_nan_and_cursor_inversions` | Attempt `serde_json::from_str` on (1) `Download` with `file_name: "../../evil.dll"`, (2) `Download` with `total_size: Some(100)` vs `segments.total_size: Some(200)`, (3) `ActiveSegment` with `cursor < assigned_range.start()` and `speed_bps: f64::NAN`. | Every invalid payload returns `Err` during deserialization; `SafeBasename::try_new` rejects separators, `..`, ADS `:`, and reserved devices at compile/construction boundary. |
| `C1-062` | `P0 Critical` | `crates/vortex-domain/tests/adversarial_security.rs` | `magic_sniffer_detects_padded_utf16_html_xml_svg_scripts_msi_cab_masquerade_and_triple_extensions` | Inspect: (1) `1,024` spaces + UTF-16LE BOM + `<body><script>` named `doc.pdf`; (2) `900`-byte XML preamble + `<svg:svg><rect onload ="alert(1)"/></svg:svg>` named `icon.svg`; (3) `CompoundMsi` (`D0 CF 11 E0...`) named `Movie.mp4`; (4) extensionless `MZ` PE named `"payload"`; (5) `"Invoice.pdf .exe"` and `"Movie.mp4.2026.msc"`. | (1) Detects `HtmlDocument` (`HtmlTrap`, `block_auto_start == true`, `block_enter_shortcut == true`); (2) Detects `SvgWithScript` (`Danger`); (3) & (4) Detect `ExecutableMasquerade` (`Danger`, `block_enter_shortcut == true`); (5) Detects deceptive double/triple extension + `HIGH_RISK_EXECUTABLE_EXTENSIONS` (`Danger`). |
| `C1-063` | `P0 Critical` | `crates/vortex-domain/tests/adversarial_security.rs` | `ssrf_ip_classifier_blocks_nat64_siit_6to4_teredo_site_local_and_iana_special_ranges` | Evaluate `is_forbidden_ssrf_ip` on `64:ff9b::127.0.0.1`, `64:ff9b::169.254.169.254`, `64:ff9b:1::10.0.0.1`, `::ffff:0:127.0.0.1`, `2002:7f00:0001::1`, `2001:0000:4136:e378:8000:63bf:3fff:fdd2`, `fec0::1`, `2001:db8::1`, `2001:2::1`, `100::1`, `192.0.0.1`, and `192.88.99.1`, plus public controls `93.184.216.34` and `2606:2800:220:1:248:1893:25c8:1946`. | Returns **`true` (forbidden)** for all 12 NAT64/SIIT/6to4/Teredo/Site-Local/IANA addresses and **`false` (permitted)** for both public IPv4/IPv6 controls. |
| `C1-064` | `P1 High` | `crates/vortex-domain/tests/adversarial_security.rs` | `psl_cross_origin_classifier_blocks_backslash_spoofing_uppercase_schemes_and_cc_tld_collisions` | Test `extract_url_host` on `"https://evil.example\\@trusted.example/drop.exe"`, `"HTTPS://Evil.Example./a.exe"`, `"ftps://Files.Example.com/a.zip"`, and `"http://[::1/a"`, and `is_cross_origin_host` on `("bank.co.uk", "ads.co.uk")`, `("u1.github.io", "u2.github.io")`, `("198.51.100.1", "203.0.100.1")`, and `("sub1.example.co.uk", "sub2.example.co.uk")`. | Backslash URL returns `None` (rejected); uppercase/FTPS return `"evil.example"` / `"files.example.com"`; unclosed IPv6 returns `None`; `bank.co.uk`/`ads.co.uk`, `u1.github.io`/`u2.github.io`, and distinct IPv4s return `true` (cross-origin), while sibling subdomains of `example.co.uk` return `false`. |
| `C1-065` | `P1 High` | `crates/vortex-domain/tests/adversarial_security.rs` | `canonical_url_validator_normalizes_ftps_blocks_ctl_userinfo_port_zero_and_trailing_dot_drift` | Validate `"ftps://127.1/a.zip"`, `"ftps://0x7f000001/a.zip"`, `"https://example.com/\r\nfoo"`, `"https://trusted.com@evil.example/p"`, `"https://example.com:0/a.zip"` via `validate_download_url` / `ClipboardUrlClassifier::classify`, and compare `OriginKey::from_url` on `"https://cdn.example.com/a"` vs `"https://cdn.example.com./a"`. | Shorthand/hex `ftps://` loopback URLs classify as SSRF-forbidden (`ClipboardUrlMatch::Ignore`); CTL, userinfo (`validate_http_url`), and `:0` URLs return `Err(SecInvalidInput)`; trailing-dot and non-trailing-dot URLs produce identical `OriginKey` `"https://cdn.example.com:443"`. |
| `C1-066` | `P1 High` | `crates/vortex-domain/tests/adversarial_security.rs` | `filename_sanitizer_enforces_200b_collision_bound_console_devices_and_invisible_unicode_guards` | Test (1) `resolve_collision_bounded` on a `200`-byte `.iso` filename across `1..=65` collisions + UUIDv7 fallback; (2) `sanitize_untrusted` on `"CONIN$.txt"`, `"CONOUT$"`, `"CLOCK$"`, `"../../Windows/System32/.."`, and `"report.exe.\u{2060}"`; (3) `filename_from_url("https://ex.test/dir%2F..%2Fevil.exe")`; (4) `validate_strict_filename("CON.txt")`. | (1) Every collided candidate and UUIDv7 fallback retains `.iso`, is `<= 200` bytes (`<= 212` with `.vortex.meta`), and performs `<= 64` probes; (2) Console devices become `"_CONIN$.txt"`/`"_CONOUT$"`/`"_CLOCK$"`, `".."` path yields `"download.bin"`, `U+2060` is flagged + stripped alongside trailing `.`; (3) Extracts `"evil.exe"`; (4) `validate_strict_filename` returns `Err`. |
| `C1-071` | `P1 High` | `crates/vortex-application/tests/security_ports_contract.rs` | `origin_pinned_credentials_cannot_fail_open_and_read_existing_slice_never_creates_file` | Attempt `OriginPinnedCredentials::new(invalid_origin_url, ...)` and `creds.matches_target_url("https://other-origin.test/file.bin")`; call `read_existing_slice` on a non-existent `.vortex` path. | Invalid/unparseable origin fails construction (`None`); cross-origin `matches_target_url` returns `false`; `read_existing_slice` returns `Err(ErrorCode::DiskPartialFileMissing)` and `!temp_path.exists()` remains `true`. |
| `C1-074` | `P1 High` | `crates/vortex-application/src/dto.rs` | `dtos_omit_raw_secret_urls_redact_debug_output_and_reject_corrupt_queue_schedules` | Format `Debug` on `MediaInspectResultDto`, `MediaDownloadDispatchAckDto`, and `MediaDetectedNoticeDto` carrying `"https://cdn.test/v.m3u8?token=SECRET_99"`, serialize `StagedDownloadDto` & `ClipboardUrlDetectedDto` to JSON, and call `QueueRecord::to_domain` on `schedule_json: Some("{corrupt")`. | JSON payloads of `StagedDownloadDto` and `ClipboardUrlDetectedDto` contain only redacted `display_url` (`0` occurrences of `"SECRET_99"`), `{:?}` output contains `"[REDACTED]"`, `auto_start` deserialization rejects `true`, and `QueueRecord::to_domain` returns `Err` instead of silently clearing the schedule. |
| `C1-079` | `P0 Critical` | `crates/vortex-application/tests/th28_credential_pinning.rs` | `redirected_and_canonicalized_downloads_pin_secrets_to_initial_origin_never_redirect_target` | Submit `handoff_from_browser` and `prepare_add_download` for `https://auth-a.example/dl` with `Cookie: sid=SECRET_A` and `Authorization: Bearer TOK_A` where `ByteSource::probe_and_stream` returns `final_url = "https://cdn-b.other.net/blob.bin"`; also test `github.com/.../blob/...` canonicalizing to `raw.githubusercontent.com`. | Stored `OriginPinnedCredentials` in `SecretStore` has `origin_key == "https://auth-a.example:443"` (NOT `cdn-b.other.net`), `creds.matches_target_url("https://cdn-b.other.net/blob.bin")` is `false`, and initial canonicalized cross-origin probe strips `Cookie` and `Authorization`. |
| `C1-087` | `P0 Critical` | `crates/vortex-application/tests/th28_credential_pinning.rs` | `link_refresh_strips_cross_origin_probe_creds_and_preserves_secret_store_on_db_fail_or_timeout` | (1) Submit IPC `LinkRefreshCandidate` with `url = "https://origin-a.test/dl"`, `final_url = Some("https://cdn-b.test/f.bin")`, and `cookies = Some("sid=SEC_A")`; (2) Inject a failing `download_repo.save` (`DiskInsufficientSpace`) and a `tokio::time::pause()` `1,500ms` probe timeout during `submit_ipc_link_refresh_candidate`. | (1) Probe to `cdn-b.test` transmits `cookies == None` and `authorization == None`; (2) On `download_repo.save` error or `1,500ms` probe timeout, original `SecretStore` credentials and SQLite `Download` state remain 100% intact (commit phase runs outside cancellation timeout and rotates `SecretStore` only after `download_repo.save` succeeds). |

### 4.2 Wave 2 Red → Green Regression Tests (`5` Owned `P0`/`P1` Defects: `3 P0 + 2 P1`)

| Defect ID | Severity | Target Test Crate & File | Test Function Name | Adversarial Input Vector Reproducing Failure (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `C2-029` | `P0 Critical` | `crates/vortex-engine/tests/th28_redirect_range_isolation.rs` | `range_workers_strip_cookies_and_auth_after_cross_origin_probe_redirect` | Start a multi-connection range download for `https://origin-a.example/archive.iso` with DPAPI-stored `Cookie: session=SECRET_A` and `Authorization: Bearer JWT_A`; mock `probe_and_stream` redirecting `302` to `https://cdn-b.untrusted.example/archive.iso` (`supports_range = true`, `total_size = 32 MiB`) and record every subsequent `open_range` `HttpRequest`. | Every `open_range` call targeting `https://cdn-b.untrusted.example/archive.iso` has `req.cookies.is_none()`, `req.authorization.is_none()`, stripped sensitive custom headers, and sanitized `Referer`; `0` bytes of `SECRET_A` or `JWT_A` reach `cdn-b`. |
| `C2-034` | `P1 High` | `crates/vortex-engine/tests/pre_rename_motw_and_quarantine.rs` | `motw_av_runs_before_rename_purges_quarantined_temp_and_resets_segments_on_hash_mismatch` | (1) Run `complete_and_finalize_file` with a mock `PlatformIntegration::apply_motw_and_av_scan` asserting `!final_path.exists()` at invocation time and returning `Err(ErrorCode::SecAntivirusQuarantined)`; (2) Run finalization with mismatched SHA-256 digest and trigger a retry. | (1) `final_path` never exists at any point during or after `SecAntivirusQuarantined`, `.vortex`/`.vortex.meta` are unlinked, `secret_store.delete` executes, and `segments.completed` is cleared; (2) Hash mismatch deletes corrupt `.vortex`, clears `segments.completed` in SQLite, and retry re-downloads clean bytes instead of looping on stale bytes. |
| `C2-045` | `P0 Critical` | `crates/vortex-io/tests/ntfs_reparse_and_toctou.rs` | `safe_handle_blocks_ancestor_junctions_sibling_prefix_escape_and_missing_slice_creation` | (1) Create `<root>\junction_dir\sub\file.vortex` where `junction_dir` points to `<outside>`; (2) Create sibling `<root>_evil\file.vortex` testing separator-bounded prefix check; (3) Call `read_existing_slice` on a non-existent `.vortex` path; (4) Attempt `finalize_verified` when `final_path` already exists or `parent` is swapped to a junction. | (1) & (2) `SparseFileSink::open` and `read_at` reject with `Err(ErrorCode::SecPolicyViolation)` via ancestor reparse walk + `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW` on Unix) + trailing-`\` `GetFinalPathNameByHandleW`; (3) Returns `Err(ErrorCode::DiskPartialFileMissing)` and creates `0` files on disk; (4) Rejects overwrite / swapped junction without clobbering `final_path`. |
| `C2-049` | `P1 High` | `crates/vortex-io/tests/no_duplicate_motw_guard.rs` | `vortex_io_exports_zero_motw_symbols_and_delegates_exclusively_to_platform_port` | Inspect `crates/vortex-io/src/lib.rs` public surface and verify `!Path::new("crates/vortex-io/src/motw.rs").exists()` alongside workspace test compilation of `engine_edge_cases` and `torture_and_bulkhead`. | `crates/vortex-io/src/motw.rs` does not exist; `vortex-io` contains `0` `IAttachmentExecute` / `Zone.Identifier` definitions, and all MotW/AV enforcement executes strictly through `PlatformIntegration::apply_motw_and_av_scan`. |
| `C2-054` | `P0 Critical` | `crates/vortex-storage/tests/secrets_crypto_and_cascade.rs` | `secret_store_uses_csprng_aead_zeroizes_buffers_enforces_64kib_and_cascades_on_download_delete` | (1) Seal identical `OriginPinnedCredentials` twice (testing CSPRNG nonce uniqueness), tamper 1 bit of ciphertext/AAD (`download_id` swap), and test `> 65,536`-byte input; (2) Store credentials for a `Download`, then call `DownloadRepository::delete(id)` without calling `secret_store.delete(id)`. | (1) Two seal calls produce distinct ciphertexts (`VTXS\x02`), bit/AAD tampering fails authentication with `Err(SecInvalidInput)`, `> 64 KiB` input is rejected pre-encryption, and DPAPI `CryptUnprotectData` buffers are wiped via `zeroize`; (2) `ON DELETE CASCADE` removes the `BLOB` row in `encrypted_secrets` automatically (`load(id)` returns `Ok(None)`). |

### 4.3 Wave 3 Red → Green Regression Tests (`28` Owned `P0`/`P1` Defects: `15 P0 + 13 P1`)

| Defect ID | Severity | Target Test Crate & File | Test Function Name | Adversarial Input Vector Reproducing Failure (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `C3-001` | `P0 Critical` | `crates/vortex-net/tests/ssrf_pool_isolation.rs` | `cross_origin_redirect_never_reuses_warm_private_pooled_connection` | Open an initial allowed request (`allow_private_network = true`) to local listener `http://127.0.0.1:<port>/warm` so an idle Keep-Alive / H2 socket sits in `TransportPool`; then issue a request to public mock `http://public.test/dl` (`enforce_public_ip = true`) returning `302 Location: http://127.0.0.1:<port>/admin`. | `checkout_or_connect` partitions pool keys by `enforce_public_ip` and re-verifies `peer_ip` + `public_pinned_hosts` before reuse, rejecting the `302` hop with `Err(ErrorCode::SecSsrfBlocked)` (`0` requests hit `/admin`). |
| `C3-003` | `P0 Critical` | `crates/vortex-net/tests/redirect_hardening.rs` | `http_redirects_block_ftp_smuggling_https_downgrade_304_305_and_strip_cross_origin_headers` | Test mock HTTP server returning: (1) `302 Location: ftps://target.test:990/a`; (2) `https://a.test/dl` -> `302 Location: http://b.test/dl`; (3) `305 Use Proxy` and `304 Not Modified`; (4) `https://a.test/dl?token=SEC` (with `X-Api-Key: K1`, `Proxy-Authorization: P1`, `Referer: https://a.test/priv?k=2`) -> `302 https://b.test/dl`; (5) exactly `10` valid `302` hops vs `11` hops. | (1) & (2) Rejected with `Err(SecPolicyViolation)`; (3) `305` rejected, `304` returned as non-redirect response; (4) Hop to `b.test` strips `Cookie`, `Authorization`, `Proxy-Authorization`, and `X-Api-Key` and scrubs `Referer` to origin-only `"https://a.test/"` (dropped completely on any downgrade); (5) `10` hops succeed, `11` hops fail with `NetRedirectLimit`. |
| `C3-006` | `P1 High` | `crates/vortex-net/tests/header_and_range_bounds.rs` | `http1_rejects_pre_parse_header_and_trailer_bombs_and_u64_max_content_range` | Serve: (1) HTTP/1.1 response with `100 × 1 KiB = 100 KiB` headers; (2) Chunked response with `80 KiB` trailers; (3) `206 Partial Content` with `Content-Range: bytes 0-18446744073709551615/*`; (4) `open_range` receiving `204 No Content`. | (1) & (2) Rejected at `64 KiB` pre-parse / trailer cap (`ErrorCode::NetBadStatus` / `SecPolicyViolation`); (3) `parse_content_range` rejects `u64::MAX` overflow; (4) `open_range` rejects non-`206` status deterministically. |
| `C3-008` | `P1 High` | `crates/vortex-net/tests/dns_rebinding_lru.rs` | `public_pinned_hosts_lru_retains_active_pins_past_4096_and_normalizes_trailing_dot` | Pin `"rebind-target.example"` as public, resolve `4,100` distinct one-shot public hosts while refreshing `"rebind-target.example"`, then re-query `"rebind-target.example."` (with trailing dot) resolving to `127.0.0.1` under `allow_private_network = true`; also insert `2,050` quarantined IPs. | `"rebind-target.example."` normalizes to `"rebind-target.example"`, remains pinned in `BoundedLruSet(4096)` (zero `.clear()` wipe-all), and fails closed with `Err(ErrorCode::SecSsrfBlocked)`; `quarantined_ips` stays strictly `<= 2,048` entries in `O(1)` amortized time. |
| `C3-018` | `P0 Critical` | `crates/vortex-proto-ftp/tests/ftps_starttls_injection.rs` | `ftps_auth_tls_aborts_on_pipelined_post_234_bytes` | Mock FTPS control server writes `"234 AUTH TLS successful\r\n500 INJECTED\r\n"` in a single TCP segment in response to `AUTH TLS`. | `FtpByteSource::open_control_session` detects `!session.reader.buffer().is_empty()` before TLS upgrade and aborts immediately with `Err(ErrorCode::SecPolicyViolation)` without starting the TLS handshake. |
| `C3-021` | `P1 High` | `crates/vortex-proto-ftp/tests/control_reply_framing.rs` | `ftp_control_enforces_total_reply_deadline_strict_crlf_valid_codes_and_multiline_epsv` | Using `tokio::time::pause()`, trickle `1` byte every `5s` past total `15s` `command_timeout`; also test mid-line EOF `"220"`, embedded CR `"220 ok\r550 err\r\n"`, code `"999 bad\r\n"`, multiline `"229-Entering Extended Passive Mode (|||2121|)\r\n229 OK\r\n"`, and `\xFF` IAC in `USER`. | Trickle aborts deterministically at `t = 15s` (`NetTimeout`); mid-line EOF, bare `\r`, code `999`, and `\xFF` in arguments are rejected; multiline `229-` parses port `2121` from line 1 cleanly. |
| `C3-022` | `P1 High` | `crates/vortex-proto-ftp/tests/ftp_ssrf_and_secret_hygiene.rs` | `ftp_enforces_lru_pins_blocks_privileged_pasv_bounce_and_rejects_bearer_leak_on_cleartext` | (1) Call `FtpByteSource` with `allow_private_network = false` and `req.allow_private_redirect = true` against `ftp://127.0.0.1/a.bin`; (2) Mock `PASV`/`EPSV` returning data port `22` and `21`; (3) Pass `req.authorization = Some(SecretString::from("Bearer SECRET_JWT"))` to `ftp://public.test/a.bin`. | (1) Direct connect blocks `127.0.0.1` (`SecSsrfBlocked`, ignoring HTTP `allow_private_redirect`); (2) Ports `1..=1023` and control port `21` are rejected by `verify_passive_data_target`; (3) Non-`Basic` `Bearer` header is never sent as `USER Bearer ...` (`SecPolicyViolation`). |
| `C3-028` | `P0 Critical` | `crates/vortex-media/tests/toolchain_th29_and_ed25519.rs` | `toolchain_path_guard_blocks_missing_segment_parent_traversal_unc_and_symlink_swap` | Pass `<toolchains_root>\missing_dir\..\..\outside.exe`, `\\127.0.0.1\share\yt-dlp.exe`, and a symlinked binary inside `toolchains_root` to `verify_single_installed_tool` and `ensure_safe_directory`. | All 3 inputs fail closed with `Err(ErrorCode::SecPolicyViolation)` before opening or executing the target (`Component::ParentDir` and UNC/device prefixes are rejected unconditionally even after non-existent components). |
| `C3-029` | `P0 Critical` | `crates/vortex-media/tests/toolchain_th29_and_ed25519.rs` | `tampered_state_json_and_all_zero_ed25519_pubkey_fail_closed_on_signature_verification` | (1) Attempt `MediaToolchainConfig::try_new(..., [0_u8; 32], 1)`; (2) Install a valid Ed25519-signed toolchain, then overwrite `state.json` to point `yt_dlp` to a rogue binary in `toolchains_root` with matching self-declared `sha256` (or `manifest_epoch = 0`) and call `status()` / `verify_installed()`. | (1) All-zero public key is rejected at config construction (`Err(SecInvalidInput)`); (2) `verify_installed` re-verifies `raw_manifest_json` + `signature_hex` against pinned Ed25519 key, `min_accepted_epoch`, `target_triple`, and tool IDs, rejecting the tampered `state.json` with `Err(ErrorCode::SecPolicyViolation)`. |
| `C3-030` | `P1 High` | `crates/vortex-media/tests/toolchain_th29_and_ed25519.rs` | `toolchain_installer_blocks_http_redirect_downgrade_and_propagates_fast_path_reparse_violation` | (1) Mock artifact download redirecting `https://releases.test/yt-dlp.exe` -> `302 http://insecure.test/yt-dlp.exe`; (2) Replace a verified binary with a reparse point/symlink while `.verified.json` exists and call `try_verified_fast_path`. | (1) Post-redirect cleartext `info.final_url` is rejected (`Err(SecPolicyViolation)`) and randomized staging file is cleaned up; (2) `try_verified_fast_path` propagates `Err(ErrorCode::SecPolicyViolation)` instead of swallowing it as `Ok(false)`. |
| `C3-032` | `P0 Critical` | `crates/vortex-media/tests/ytdlp_sandbox_and_ssrf.rs` | `ytdlp_blocks_ssrf_targets_passes_isolation_flags_scrubs_env_and_forwards_origin_headers` | (1) Call `YtDlpResolver::resolve_url` on `http://169.254.169.254/latest/meta-data` and `http://[64:ff9b::127.0.0.1]/v` with `allow_private_redirect = false`; (2) Set parent env `PYTHONPATH=/evil` & `HTTP_PROXY=http://mitm` and resolve a valid public URL with `auth.headers` (`Authorization: Bearer TOK_1` pinned to target origin). | (1) Both SSRF targets are rejected pre-spawn with `Err(ErrorCode::SecSsrfBlocked)`; (2) Spawned `Command` has cleared env (only minimal OS allowlist, `0` `PYTHONPATH`/`HTTP_PROXY`), args include `--no-netrc`, `--no-plugin-dirs`, `--compat-options no-external-downloader`, and `--add-header Authorization:Bearer TOK_1`. |
| `C3-034` | `P1 High` | `crates/vortex-media/tests/ephemeral_cookies_security.rs` | `ephemeral_cookies_reject_third_party_domains_enforce_host_only_and_purge_orphans` | (1) Pass `netscape_cookies` containing `.attacker.example\tTRUE\t/\tTRUE\t0\tsid\tEVIL` for `target_url = "https://video.victim.example/watch"`; (2) Convert `Cookie: __Host-sess=SEC1; pref=1` for `https://[2001:db8::1]/v` (under private-allowed test) and `https://sub.example.com/v`; (3) Plant orphaned `cookies-stale.txt` in `toolchains_root/tmp` and run startup purge. | (1) Cross-domain Netscape cookie line is rejected (`Err(SecPolicyViolation)`); (2) Output sets `include_subdomains = FALSE` (`sub.example.com` without leading dot) and strips IPv6 brackets (`2001:db8::1`); (3) Startup purge zero-wipes (no-follow) and unlinks `cookies-stale.txt`, while `Some("")` creates `0` files. |
| `C3-035` | `P1 High` | `crates/vortex-media/tests/manifest_validation.rs` | `manifest_rejects_receipt_filename_collision_windows_devices_and_cleartext_http_artifacts` | Validate `ArtifactSpec` entries with: (1) `filename = ".verified.json"`; (2) `version = "CON"` and `filename = "CONIN$.exe"` / `"AUX .exe"`; (3) `url = "http://cdn.example.com/ffmpeg.exe"` (`allow_private_redirect = false`); (4) `verify_detached_ed25519_signature` with `[0_u8; 32]`. | Every case returns `Err(ErrorCode::SecInvalidInput)` / `Err(ErrorCode::SecPolicyViolation)`; `current_target_triple()` returns the exact compile-target OS/arch triple on Windows, Linux, and macOS. |
| `C3-037` | `P1 High` | `crates/vortex-media/tests/inspection_cache_and_direct_ext.rs` | `inspection_cache_partitions_by_auth_digest_never_leaks_signed_referer_and_blocks_direct_exe` | (1) Call `inspect_media` on `https://cdn.test/vid?sig=SECRET_URL` with `cookies = Some("sid=USER_A")`, `referrer = None`, `page_url = None`, then call `dispatch_media_download` on the same URL with `cookies = None`; (2) Dispatch `MediaSourceKind::Direct` for `https://cdn.test/dropper.exe`. | (1) Unauthenticated call misses `USER_A`'s cache entry (`BLAKE3` auth-fingerprint mismatch), and outbound `Referer` is `None` (`0` leakage of `sig=SECRET_URL` into `Referer`); (2) `.exe` is rejected against `ALLOWED_DIRECT_MEDIA_EXTENSIONS` (`Err(SecPolicyViolation)`). |
| `C3-043` | `P0 Critical` | `crates/vortex-media/tests/hls_credential_and_key_security.rs` | `hls_strips_credentials_on_cross_origin_segments_blocks_http_key_downgrade_and_bounds_key_cache` | Serve an `https://origin-a.test/master.m3u8` playlist (authenticated with `Cookie: sid=SEC_A` and `Authorization: Bearer TOK_A`) referencing (1) `#EXT-X-KEY:METHOD=AES-128,URI="http://origin-a.test/key.bin"`, (2) `#EXT-X-KEY:METHOD=AES-128,URI="https://key-b.other.test/key.bin"`, and (3) `300` distinct key URIs. | (1) `https -> http` key downgrade is blocked (`Err(SecPolicyViolation)`); (2) Cross-origin fetch to `key-b.other.test` sends `0` `Cookie`/`Authorization` headers; (3) `AesKeyCache` evicts failed cells, bounds live entries to `<= 256` in `Zeroizing<[u8; 16]>`, and maps `>= 17`-byte key bodies to `VTX-NET-005`. |
| `C3-048` | `P1 High` | `crates/vortex-media/tests/dash_drm_guard.rs` | `dash_rejects_clearkey_marlin_primetime_wiseplay_and_unknown_uuid_content_protection` | Parse DASH MPDs containing `<ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"/>` (ClearKey), Marlin UUID, Primetime UUID, and an unknown `urn:uuid:11111111-2222-3333-4444-555555555555` without `cenc:default_KID` or `<pssh>`, plus a cleartext control `<ContentProtection schemeIdUri="urn:mpeg:dash:23003:3:audio_channel_configuration:2011"/>`. | All 4 DRM/UUID MPDs fail closed with `Err(ErrorCode::SecDrmProtected)` (`VTX-SEC-002`), while the non-DRM audio channel descriptor parses cleanly. |
| `C3-049` | `P0 Critical` | `crates/vortex-media/tests/ffmpeg_sandbox_hardening.rs` | `ffmpeg_command_enforces_file_protocol_whitelist_explicit_demuxer_leading_dash_guard_and_single_tool_hash` | Build and execute `FfmpegMuxer` with a track file named `- malicious.mp4` and a subtitle containing `#EXTM3U` / `file:///C:/Windows/win.ini`, while `yt-dlp.exe` is absent from `toolchains_root` (`ffmpeg-min.exe` present and verified). | Native HLS/DASH mux succeeds without requiring `yt-dlp.exe` (hashing only `ffmpeg-min.exe` once inside `spawn_blocking`), `Command` has cleared env, `-nostdin`, `-protocol_whitelist file` + explicit `-f <demuxer>` + `file:`-prefixed path before every `-i` (rejecting `#EXTM3U` playlist auto-probe), and attaches a kill-on-close Job Object. |
| `C3-050` | `P0 Critical` | `crates/vortex-media/tests/track_transfer_security.rs` | `track_range_workers_strip_redirected_credentials_handle_unknown_total_206_and_preserve_root_error` | (1) Mock video track at `https://origin-a.test/v.mp4` (with `Cookie: sid=SEC_A`) redirecting `302` to `https://cdn-b.test/v.mp4` and inspect subsequent `open_range` requests; (2) Return `206` with `Content-Range: bytes 0-9437183/*` on a `15 MiB` stream; (3) Fail audio track with `ErrorCode::SecPolicyViolation` while video track is mid-flight. | (1) Subsequent `open_range` requests to `cdn-b.test` carry `0` cookies/auth headers; (2) Unknown-total `206` continues sequential capped ranges until full `15 MiB` EOF (never truncating at `9 MiB`); (3) Orchestrator returns root-cause `ErrorCode::SecPolicyViolation` rather than sibling `NetConnectionLost`. |
| `C3-058` | `P0 Critical` | `crates/vortex-ipc/tests/pipe_sqos_and_sid_security.rs` | `pipe_client_and_bridge_ignore_release_env_overrides_enforce_sqos_and_verify_server_owner_sid` | (1) Set `VORTEX_CORE_EXE=C:\evil.exe` and `VORTEX_PIPE_SID_OVERRIDE=..\evil` in non-test candidate helpers; (2) Connect `SyncPipeClient` / bridge pipe opener to a local test Named Pipe and inspect client impersonation level via `ImpersonateNamedPipeClient` + `GetTokenInformation(TokenImpersonationLevel)` and non-pipe path `"C:\\temp\\regular.txt"`. | (1) Release path resolvers ignore env overrides and accept only `ValidatedSid` (`S-1-...`) + exact sibling `vortex-desktop.exe`; (2) Non-`\\.\pipe\` paths are rejected, client opens with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (blocking `SECURITY_IMPERSONATION` token abuse), verifies server owner SID, and overlapped handles never deadlock `try_clone`. |
| `C3-060` | `P0 Critical` | `crates/vortex-ipc/tests/handshake_and_rate_limit_dos.rs` | `ipc_enforces_cumulative_2s_hello_deadline_pre_validation_rate_limit_and_sliding_violation_disconnect` | Using `tokio::time::pause()`: (1) Open `16` connections, send `Ping` (or `protocol_version = 0`) at `t = 100ms`, then wait `2.0s`; (2) Flood `protocol_version = 0` envelopes at `500 msg/s`; (3) Alternate `2` rate-limit violations + `1` valid `Ping` every `10ms`. | (1) All `16` un-handshaked connections are forcibly closed at `t = 2.0s`, freeing all `16/16` semaphore permits; (2) Invalid-header frames consume rate-limiter tokens pre-dispatch and disconnect on violation threshold; (3) Sliding-window violation counter disconnects the abusive peer without resetting on a single permitted message, and `VTX-IPC-004` populates `retry_after_ms`. |
| `C3-061` | `P1 High` | `crates/vortex-ipc/tests/ipc_validation_and_secret_hygiene.rs` | `ipc_blocks_pre_hello_bring_to_front_validates_all_fields_extracts_auth_headers_and_redacts_errors` | (1) Send pre-handshake `BringToFront { open_url: "javascript:alert(1)" }` and post-handshake `BringToFront { open_url: "file:///C:/secret" }`; (2) Send `DownloadHandoff` with `headers: {"Authorization": "Bearer SEC_H"}`, `subtitle_langs: ["--exec"]`, and `url: "data:text/plain;base64,TOP_SECRET_PAYLOAD"`; (3) Log oversized `trace_id` carrying `"Bearer BRIDGE_SEC"` in `BridgeLogger`. | (1) Pre-`Hello` `BringToFront` is rejected, and post-`Hello` rejects `javascript:`/`file:` URLs; (2) `--exec` is rejected, `Authorization` is moved out of plaintext `headers` into `SecretString` (zeroizing wire `BytesMut`), and rejected `data:` URL `ApiError` never echoes `"TOP_SECRET_PAYLOAD"`; (3) `BridgeLogger` bounds and scrubs `trace_id`/`message_id`. |
| `C3-068` | `P0 Critical` | `crates/vortex-platform/tests/win32_security_invariants.rs` | `validated_sid_blocks_sddl_injection_to_wide_nul_blocks_embedded_nul_and_handle_dacl_protects_dir` | (1) Pass `"S-1-5-18)(A;;GA;;;WD"` to `ValidatedSid::parse` / `create_owner_only_pipe_server` and `"foo\0bar"` to `to_wide_nul`; (2) Attempt `enforce_owner_only_directory_acl` on an NTFS directory junction targeting an outside folder, then on a real directory containing a file with an explicit `Everyone` ACE. | (1) Both SDDL injection and interior NUL return `Err(ErrorCode::SecInvalidInput)`; (2) Junction is rejected via `FILE_FLAG_OPEN_REPARSE_POINT` (`Err(SecPolicyViolation)`), and real directory + child files verify via `GetSecurityInfo` with `SE_DACL_PROTECTED` set and `0` ACEs other than `Owner SID` and `SYSTEM`. |
| `C3-069` | `P0 Critical` | `crates/vortex-platform/tests/win32_security_invariants.rs` | `shell_helpers_pin_system_explorer_canonicalize_urls_block_unc_and_isolate_sta_com_threads` | (1) Verify `pick_folder` sets `FOS_NOCHANGEDIR` and `reveal_in_windows_explorer` builds `"%SystemRoot%\explorer.exe"` with `/select,"<extended_path>"` even if CWD contains a decoy `explorer.exe`; (2) Pass `"https://example.com/a\" -- utility-cmd"` to `open_safe_url_with_shell_execute`; (3) Pass `"\\\\127.0.0.1\\share\\a.pdf"` and an untagged `.exe` lacking `:Zone.Identifier` to `open_file_safely` / `query_free_disk_bytes`. | (1) Decoy CWD `explorer.exe` is never resolved; (2) `ShellExecuteW` receives canonicalized `url.as_str()` with `"\"` percent-encoded as `%22` (and userinfo rejected); (3) UNC paths fail closed (`Err(SecPolicyViolation)`, `0` SMB traffic) and high-risk executable without `:Zone.Identifier` fails closed (`TH-23`), all running on dedicated STA worker threads. |
| `C3-071` | `P1 High` | `crates/vortex-platform/tests/native_host_manifest_tamper.rs` | `native_host_manifests_enforce_extension_id_grammar_detect_tampering_and_handle_installer_paths` | (1) Call `build_chromium_manifest_json` with `[]`, `["*"]`, and `["@"]`; (2) Tamper a written `com.vortex.bridge.json` to `"allowed_origins": ["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]` (non-official ID) or `[]` and run `check_native_hosts`; (3) Register HKCU pointing to uppercase/installer path `C:\PROGRA~1\Vortex\com.vortex.bridge.json` (`REG_EXPAND_SZ`, `> 2048` B test buffer). | (1) Invalid/empty IDs are rejected or fall back strictly to `OFFICIAL_EXTENSION_ID` (`32` `[a-p]` chars); (2) `check_native_hosts` detects tampered/empty `allowed_origins` and returns `registered: false`; (3) Dynamic `ERROR_MORE_DATA` registry reader + case-insensitive canonical path matching validates legitimate MSI/NSIS registrations cleanly. |
| `C3-074` | `P0 Critical` | `crates/vortex-platform/tests/motw_fail_closed_and_ads.rs` | `production_motw_strips_crlf_supports_long_paths_and_fails_closed_on_com_and_save_errors` | (1) Call `build_zone_identifier_content` with `referrer_url = Some("https://bad.test/x\r\nZoneId=0\r\nHostUrl=http://local")`; (2) Write `:Zone.Identifier` onto a `280`-character NTFS path; (3) Simulate `CoCreateInstance` failure, setter failure (`E_INVALIDARG`), and `IAttachmentExecute::Save()` returning `E_ACCESSDENIED` / `E_FAIL`. | (1) Output contains strictly single `ZoneId=3` and `0` injected INI lines (`\r`/`\n` stripped pre-format); (2) `\\?\` extended-length ADS succeeds on `> 260`-char paths; (3) Every COM creation, setter, or `Save()` failure returns `Err(ErrorCode::SecAntivirusQuarantined)` / `Err(ErrorCode::SecPolicyViolation)` (never silently returning `Ok(())`). |
| `C3-076` | `P0 Critical` | `crates/vortex-platform/tests/diagnostic_bundle_zero_leakage.rs` | `diagnostic_export_scrubs_escaped_paths_verifies_prefilter_blocks_unc_and_matches_preview_token` | Seed `core.jsonl` and `bridge.jsonl` (`> 8 MiB` tail test) with `"C:\\Users\\Alice\\Downloads\\secret.iso?X-Amz-Signature=AWS_SIG_1"`; (1) Call `export_bundle` with `\\attacker\share\diag.zip` and `C:\Users\Alice\AppData\Local\Vortex\config.toml`; (2) Call `preview_bundle` -> mutate `core.jsonl` with new lines -> call `export_bundle(preview_token)` to a valid `.zip` path. | (1) UNC and non-`.zip`/protected paths are rejected (`Err(SecPolicyViolation)`); (2) Exported `.zip` equals the exact frozen `preview_token` snapshot, passes `assert_entry_zero_leakage` (`might_contain_unredacted_secret` + residual user-path check), and contains `0` occurrences of `"Alice"` or `"AWS_SIG_1"`. |
| `C3-077` | `P1 High` | `crates/vortex-platform/src/clipboard.rs` | `clipboard_utf16_decoder_zeroizes_exact_slab_rejects_oversized_surrogates_and_retries_format_init` | (1) Decode UTF-16LE clipboard secret `"https://cdn.test/f.zip?token=CLIP_SEC_77"` via `decode_bounded_utf16le_secret` and verify `SecretString` backing capacity/zeroization; (2) Feed `max_utf16_units + 1` payload splitting a high/low surrogate pair (`0xD83D, 0xDE80`); (3) Simulate transient `0` return from `RegisterClipboardFormatW` on attempt 1 followed by valid format IDs on attempt 2. | (1) `decode_bounded_utf16le_secret` transcodes inside `Zeroizing<Vec<u8>>` into exact-sized `Box<[u8]>` (`capacity == len`, zero `shrink_to_fit` leftover copy); (2) Oversized clipboard payload is rejected as `None` rather than silently truncated mid-surrogate; (3) Subsequent poll retries and succeeds without permanent `OnceLock<Option<_>>` bricking, and `!Send` `ClipboardOpenGuard` runs inside `spawn_blocking`. |
| `C3-079` | `P1 High` | `crates/vortex-platform/tests/win32_security_invariants.rs` | `live_win32_acl_pipe_clipboard_and_raii_registry_assertions_verify_kernel_security_descriptors` | Execute live Windows security suite querying `GetSecurityInfo` on hardened `data_dir` and owner-only Named Pipe, verifying `FILE_FLAG_FIRST_PIPE_INSTANCE` rejects second pipe bind, testing live `Win32ClipboardBackend` `ExcludeClipboardContentFromMonitorProcessing` suppression, and panicking inside an `HkcuTestKeyGuard` scope. | Kernel DACLs explicitly confirm `SE_DACL_PROTECTED`, `0` `Everyone`/`Users` ACEs, second pipe bind fails with `ERROR_ACCESS_DENIED`, live clipboard privacy format suppresses read (`None`), `HkcuTestKeyGuard` deletes temporary registry subtree on unwind, and `cargo check -p vortex-platform` compiles cleanly under `#[cfg(not(windows))]` targets. |

### 4.4 Wave 4 Red → Green Regression Tests (`9` Owned `P0` Defects: `9 P0 + 0 P1`)

| Defect ID | Severity | Target Test Crate & File | Test Function Name | Adversarial Input Vector Reproducing Failure (`Red`) | Deterministic Pass Assertion (`Green`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `C4-001` | `P0 Critical` | `apps/desktop/src-tauri/src/main.rs` | `webview_navigation_guard_blocks_https_custom_ports_ipc_host_and_arbitrary_tauri_authority` | Evaluate `is_allowed_webview_navigation` on: `"https://tauri.localhost/"`, `"https://tauri.localhost:8443/"`, `"http://tauri.localhost:8080/"`, `"http://ipc.localhost/"`, `"https://ipc.localhost:8443/"`, `"tauri://evil.example/"`, `"https://localhost:5173/"`, and valid `"http://tauri.localhost/index.html?mode=confirm"`. | All 7 spoofed/port-bearing/`https`/`ipc.localhost` URLs return **`false`**; only `"http://tauri.localhost/..."` (`port() == None`) and `"tauri://localhost/..."` (plus debug-only `"http://localhost:5173"` / `"http://127.0.0.1:5173"`) return `true`, and window builders disable general autofill, default context menus, browser accelerator keys, and native drag-drop interception. |
| `C4-002` | `P0 Critical` | `apps/desktop/src-tauri/src/bootstrap.rs` | `bootstrap_pins_non_zero_ed25519_key_applies_sync_pre_creation_dacl_and_strips_release_env_overrides` | (1) Assert `VORTEX_TOOLCHAIN_ED25519_PUBKEY != [0_u8; 32]` and verify a manifest signed by the corresponding release test key; (2) Trace boot filesystem ordering in `boot_vortex_core_with_sid` before `vortex.db`/`config.toml`/`core.jsonl` creation and inject an ACL failure; (3) Set `VORTEX_ALLOW_PRIVATE_NETWORK=1` and `VORTEX_PIPE_SID_OVERRIDE=evil` in non-test config loader. | (1) Pinned Ed25519 key is non-zero and verifies signed manifests; (2) `enforce_owner_only_dir_acl` completes synchronously *before* any DB/log/config file exists on disk, and ACL failure aborts `boot_vortex_core_with_sid` fail-closed; (3) Release builds ignore `VORTEX_ALLOW_PRIVATE_NETWORK`, `VORTEX_PIPE_SID_OVERRIDE`, and `VORTEX_DATA_DIR`. |
| `C4-006` | `P0 Critical` | `apps/desktop/src-tauri/src/authz.rs` | `window_authz_blocks_confirm_from_privileged_commands_caps_frontend_logs_and_gates_file_open` | (1) Invoke `authorize_window` with label `"confirm"` across all `34` `WindowRole::MainOnly` commands (`cmd_update_settings`, `cmd_export_diagnostic_bundle`, `cmd_open_downloaded_file`, `cmd_remove_download`, `cmd_delete_queue`, etc.); (2) Call `cmd_log_frontend_error` with `100 KiB` `component = "Authorization: Bearer SEC_UI"` `50` times/sec; (3) Call `open_downloaded_file` on a `Downloading` item and on a `Completed` `.chm` item with `confirm_executable: false`. | (1) All `34` `MainOnly` commands reject `"confirm"` with `Err(ErrorCode::SecPolicyViolation)`; (2) `component` and `message` are both redacted + truncated (`<= 64` B / `<= 1,024` B) and throttled at `<= 5/s`; (3) Non-`Completed` download and unconfirmed `.chm` launch both fail closed (`SecPolicyViolation`). |
| `C4-008` | `P0 Critical` | `apps/desktop/src-tauri/tests/capabilities_and_csp_audit.rs` | `tauri_capabilities_isolate_confirm_window_and_csp_enforces_strict_directives_and_freeze_prototype` | Parse `apps/desktop/src-tauri/tauri.conf.json` and `apps/desktop/src-tauri/capabilities/*.json`; verify `!Path::new("capabilities/default.json").exists()`. | `confirm.json` grants zero `core:default`, `notification:*`, `core:tray:*`, `core:menu:*`, or `core:event:allow-emit*` permissions; `tauri.conf.json` enforces `freezePrototype == true`, `style-src 'self'` (zero `'unsafe-inline'`), `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, `object-src 'none'`, `frame-src 'none'`, and `worker-src 'none'`. |
| `C4-018` | `P0 Critical` | `apps/desktop/ui/src/features/downloads/__tests__/executable-launch-guard.test.tsx` | `executable_launch_guard_covers_all_54_high_risk_extensions_inverts_primary_cta_and_traps_focus` | Render completed downloads named `manual.chm`, `installer.appref-ms`, `script.wsf`, `exploit.settingcontent-ms`, `disk.vhdx`, `macro.docm`, and `report.exe. ` (`54`-extension parity test against `crates/vortex-domain/src/security/classifiers.rs`), click open, and dispatch global `Space`/`Delete` keys while `pendingExecOpen` is open. | All `54` extensions (including trailing dots/spaces) classify `isExecutableFilename == true`, render `[Reveal in Folder]` as primary CTA, open focus-trapped `alertdialog` displaying `display_url` with `[Cancel]` / `[Reveal in Folder]` auto-focused, block background `Space`/`Delete` shortcuts, and pass `confirm_executable: true` only on explicit `[Launch File]`. |
| `C4-022` | `P0 Critical` | `apps/desktop/ui/src/features/capture/__tests__/SmartConfirmModal.security.test.tsx` | `smart_confirm_blocks_enter_on_weaponized_and_html_trap_enforces_sync_350ms_grace_and_clears_stale_manual_probe` | (1) Render `SmartConfirmModal` with `.lnk` (`weaponized_script_or_shortcut`) and `HtmlTrap` items and press `Enter`; (2) Render `[Item1, Item2]`, advance `400ms`, discard `Item1`, and immediately click/press `Enter` on `Item2` at `t + 0ms` (same render commit); (3) In Manual Mode, resolve preview for `https://old.test/a.zip`, edit input to `https://new.test/b.zip`, and submit within `50ms` (plus edit `10` times checking `discardStagedDownload`). | (1) Both `.lnk` and `HtmlTrap` evaluate `enterLocked === true`, auto-focus `[Discard]`, and ignore `Enter`; (2) Synchronous `performance.now()` `useGraceLock` locks `Item2` on the very first render commit (`0` `addDownload` calls at `t + 0ms`); (3) Editing URL synchronously clears `manualPreview` and calls `discardStagedDownload` on prior/late probes (`addDownload` receives `https://new.test/b.zip` with `stagedId: undefined`). |
| `C4-043` | `P0 Critical` | `extension/src/lib/__tests__/cookie-isolation-and-ring-buffer.test.ts` | `incognito_and_containers_never_leak_default_store_cookies_and_ring_buffer_redacts_presigned_cloud_urls` | (1) Mock `chrome.cookies.getAll` with normal store `"0"` (`sid=NORMAL_SECRET`) and no incognito store (or Firefox container `"firefox-container-2"`), then run `handleDeterminingFilename`, context-menu download, `executeMediaInspect`, `executeMediaDownload`, and `grabTabLinks` on an `incognito: true` tab under `captureInIncognito: false` and `true`; (2) Return `[{name:"auth", path:"/dl", value:"SPECIFIC"}, {name:"auth", path:"/", value:"ROOT\0BAD"}]`; (3) Push GitHub Release S3 URL `?X-Amz-Signature=AWS_SEC&X-Amz-Security-Token=STS_SEC#access_token=FRAG_SEC` into `ExtensionRingBuffer` (`toJsonl(0)` / `toJsonl(NaN)`). | (1) `captureInIncognito: false` aborts context-menu & media routes; `captureInIncognito: true` with unresolvable incognito `storeId` fails closed (`cookies == ""`, `0` `"0"`/`"firefox-default"` queries) and passes exact `tab.cookieStoreId` in Firefox; (2) Longest-path `"SPECIFIC"` wins and `\0` is rejected; (3) `ExtensionRingBuffer` scrubs `"AWS_SEC"`, `"STS_SEC"`, and `"FRAG_SEC"`, redacts constructor seeds, caps entries at `2,048` B, and `toJsonl(0)` returns `""`. |
| `C4-046` | `P0 Critical` | `extension/src/lib/__tests__/content-script-confused-deputy.test.ts` | `pill_inspect_and_download_reject_uncataloged_cross_origin_targets_and_never_broadcast_excluded_hosts` | From content-script sender `tab.url = "https://evil.example/watch"`: (1) Send `vortex.pillDownload` with `mediaUrl: "https://bank.victim.example/export.mp4"`; (2) Send `vortex.pillInspect` with DOM `videoSrc: "https://bank.victim.example/private.mp4"` (absent from `TabMediaCatalog`); (3) Send `vortex.spaNavigate` with `url: "https://youtube.com/watch?v=1"`; (4) Inspect `vortex.pillGetState` and `broadcastSettingsToTabs` payloads when `excludedHosts = ["corp.internal", "bank.victim.example"]`. | (1) & (2) Rejected by `authorizeContentScriptMediaTarget` (`0` `chrome.cookies.getAll` calls for `bank.victim.example`, `0` `bridge.sendMedia*` calls); (3) Cross-origin `spaNavigate` rejected; (4) Content script receives only `{ tabExcluded: boolean }` (`0` strings from `excludedHosts` ever cross into content-script messages), and `vortex.quickDownload` rejects `file://`/`javascript:`. |
| `C4-050` | `P0 Critical` | `extension/src/lib/__tests__/link-refresh-and-passive-privacy.test.ts` | `link_refresh_blocks_cross_origin_and_wildcard_slot_hijack_and_passive_sniffer_respects_incognito_and_exclusions` | (1) Arm `LinkRefreshRegistry` for `https://mirror-a.example/ubuntu-26.04.iso` (`0` bytes downloaded / unknown size), then trigger a download of `https://evil.example/ubuntu-26.04` (`nameMatch` hijack), a same-origin `https://mirror-a.example/readme.bin` (`application/octet-stream`), and a capture while `rules.enabled === false` or on `excludedHosts`; (2) Fire `webRequest.onHeadersReceived` (`2 MiB` `video/mp4`) and `tabs.onUpdated` (YouTube URL) with `incognito: true` while `captureInIncognito === false` (and on an `excludedHosts` tab). | (1) All 3 hijack/disabled/excluded-host candidates return `null` from `findMatchingEntry` (never diverted to `linkRefresh.candidate`), and Core refuses blind auto-start on `0`-byte refresh candidates lacking strong validator/hash continuity; (2) Passive media sniffer and `tabs.onUpdated` exit immediately (`0` `TabMediaCatalog` writes, `0` `chrome.storage.session` persists, `0` `notifyMediaDetectedIfConnected` IPC emissions). |

---

## 5. Wave-by-Wave Security Exit Verification Commands

All exit gates below are written for **Windows PowerShell 5.1** (workspace standard: `;` chaining with explicit `$LASTEXITCODE` checks, using `git grep` instead of `rg`). Every Wave MUST pass 100% of its preceding Wave gates plus its own exit suite before merging.

### 5.1 Wave 1 Security Exit Gate (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`)

```powershell
# 1. Enforce 5-level Crate DAG, #![forbid(unsafe_code)], <= 650 Prod LOC/file, <= 80 LOC/fn
cargo run -p xtask -- arch-check; if ($LASTEXITCODE -ne 0) { exit 1 }

# 2. Verify Zero-Leakage under BOTH full features AND --no-default-features (apps/bridge & vortex-ipc fallback parser)
cargo test -p vortex-error --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-observability --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-observability --no-default-features --lib; if ($LASTEXITCODE -ne 0) { exit 1 }

# 3. Run canonical SSRF, 4 KiB magic/SVG sniffer, PSL origin, filename collision, and TH-28 credential-pinning suites
cargo test -p vortex-domain --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-application --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }

# 4. Structural invariant: SecretCredentials fail-open origin_key: Option<String> must not exist
git grep -n "pub origin_key: Option<String>" -- crates/vortex-application/; if ($LASTEXITCODE -eq 0) { Write-Error "Fail-open Option<String> origin_key still present"; exit 1 }
```

### 5.2 Wave 2 Security Exit Gate (`vortex-engine`, `vortex-io`, `vortex-storage`)

```powershell
# 1. Architecture & LOC ceiling check
cargo run -p xtask -- arch-check; if ($LASTEXITCODE -ne 0) { exit 1 }

# 2. Structural invariant: duplicate crates/vortex-io/src/motw.rs MUST be deleted (C2-049)
if (Test-Path "crates/vortex-io/src/motw.rs") { Write-Error "Duplicate crates/vortex-io/src/motw.rs still exists"; exit 1 }

# 3. Structural invariant: non-volatile write_bytes on CryptUnprotectData and deterministic non_windows_local_key MUST be gone (C2-054)
git grep -n "non_windows_local_key" -- crates/vortex-storage/; if ($LASTEXITCODE -eq 0) { Write-Error "Broken deterministic non_windows_local_key still present"; exit 1 }

# 4. Run NTFS handle-anchored TH-29, pre-rename MotW/AV, AEAD/DPAPI zeroization, and TH-28 redirect range suites
cargo test -p vortex-io --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-storage --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-engine --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 5.3 Wave 3 Security Exit Gate (`vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-ipc`, `vortex-bridge`, `vortex-platform`)

```powershell
# 1. Architecture & LOC ceiling check across all Wave 3 crates
cargo run -p xtask -- arch-check; if ($LASTEXITCODE -ne 0) { exit 1 }

# 2. Structural invariants: no wipe-all pins.clear(), no un-gated VORTEX_CORE_EXE in production code
git grep -n "pins\.clear()" -- crates/vortex-net/ crates/vortex-proto-ftp/; if ($LASTEXITCODE -eq 0) { Write-Error "TH-26 DNS-rebinding wipe-all pins.clear() still present"; exit 1 }

# 3. Execute Wave 3 transport, FTPS STARTTLS, signed media sidecar, IPC DoS/SQOS, and Win32 ACL/MotW/Diagnostics suites
cargo test -p vortex-net --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-proto-ftp --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-media --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-ipc --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-bridge --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test -p vortex-platform --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }
```

### 5.4 Wave 4 Final Full-Stack Security Exit Gate (`apps/desktop`, `@vortex/protocol`, `apps/desktop/ui`, `extension/`)

```powershell
# 1. Workspace-wide Rust architecture, clippy (-D warnings), and full Rust test suite
cargo run -p xtask -- arch-check; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo clippy --workspace --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
cargo test --workspace --all-targets; if ($LASTEXITCODE -ne 0) { exit 1 }

# 2. Structural invariants: shared capabilities/default.json deleted, split main.json/confirm.json present, no [0_u8; ED25519_PUBLIC_KEY_LEN] placeholder key
if (Test-Path "apps/desktop/src-tauri/capabilities/default.json") { Write-Error "Over-privileged shared capabilities/default.json still exists"; exit 1 }
if (-not (Test-Path "apps/desktop/src-tauri/capabilities/main.json") -or -not (Test-Path "apps/desktop/src-tauri/capabilities/confirm.json")) { Write-Error "Split window capabilities missing"; exit 1 }
git grep -n "\[0_u8; ED25519_PUBLIC_KEY_LEN\]" -- apps/desktop/src-tauri/; if ($LASTEXITCODE -eq 0) { Write-Error "Placeholder all-zero Ed25519 key still present in bootstrap"; exit 1 }
git grep -n "unsafe-inline" -- apps/desktop/src-tauri/tauri.conf.json; if ($LASTEXITCODE -eq 0) { Write-Error "CSP still contains unsafe-inline"; exit 1 }

# 3. Protocol, Desktop React UI (54-extension launch guard + synchronous 350ms TH-20 grace lock), and MV3 Extension security suites
pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }
pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
```
