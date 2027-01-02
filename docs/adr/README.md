# 📜 سجل القرارات المعمارية — Vortex Architecture Decision Records (ADRs)

كل قرار معماري جوهري في مشروع **Vortex Download Manager** موثّق هنا وفق منهجية **MADR / Michael Nygard** المعتمدة في كبرى شركات التقنية (Google، Microsoft، Uber، Spotify).

> **قاعدة الحوكمة:** القرارات المعتمدة (`Accepted`) **ملزمة** لكل كود يُكتب في المشروع. تغيير أي قرار يتطلب إنشاء ADR جديد يحمل حالة `Supersedes ADR-XXX` ومبررات هندسية موثّقة.

---

## الفهرس الرسمي

| # | القرار | الحالة | العلاقات | الملف |
|---|---|---|---|---|
| ADR-001 | استخدام Rust (Edition 2024) للمحرك والمكونات الأصلية | ✅ Accepted & Implemented | — | [0001-rust-core-engine.md](./0001-rust-core-engine.md) |
| ADR-002 | استخدام Tauri 2 + React 19 + TypeScript لواجهة سطح المكتب | ✅ Accepted & Implemented | — | [0002-tauri-react-desktop-ui.md](./0002-tauri-react-desktop-ui.md) |
| ADR-003 | معمارية Hexagonal + Layered + DDD مع فرض الاعتماديات آلياً | ✅ Accepted & Implemented | — | [0003-hexagonal-layered-ddd.md](./0003-hexagonal-layered-ddd.md) |
| ADR-004 | نموذج التزامن Actor Model مع Backpressure وBulkhead | ✅ Accepted & Implemented | — | [0004-actor-model-concurrency.md](./0004-actor-model-concurrency.md) |
| ADR-005 | فصل Core / UI / Bridge وتدمير WebView2 عند الإغلاق مع ميزانيات زمنية واقعية | ✅ Accepted & Implemented | — | [0005-process-isolation-webview-lifecycle.md](./0005-process-isolation-webview-lifecycle.md) |
| ADR-006 | Native Messaging + Named Pipes ومنع أي منفذ TCP محلي | ✅ Accepted & Implemented | — | [0006-native-messaging-named-pipes.md](./0006-native-messaging-named-pipes.md) |
| ADR-007 | الكتابة الموضعية المتناثرة (FSCTL_SET_SPARSE) مع حجز المساحة المنطقي وإلغاء التجميع | ✅ Accepted & Implemented | Extended by: ADR-021, ADR-022 | [0007-positional-writes-no-assembling.md](./0007-positional-writes-no-assembling.md) |
| ADR-008 | SQLite WAL ونموذج المتانة ثنائي المستوى (Two-Tier Crash-Safe Durability) | ✅ Accepted & Implemented | Extended by: ADR-022 | [0008-sqlite-wal-crash-safe-checkpoint.md](./0008-sqlite-wal-crash-safe-checkpoint.md) |
| ADR-009 | التقسيم الهجين بالعقود التكيّفية (Keep-Alive) + End-Game + BBR/Gradient2 Concurrency | ✅ Accepted & Implemented | Extended by: ADR-021, ADR-022 | [0009-dynamic-segmentation-endgame-aimd.md](./0009-dynamic-segmentation-endgame-aimd.md) |
| ADR-010 | Protobuf v3 لبروتوكول IPC الداخلي بنهج Contract-First | ✅ Accepted & Implemented | — | [0010-protobuf-ipc-contract-first.md](./0010-protobuf-ipc-contract-first.md) |
| ADR-011 | عدم دعم كسر حماية DRM أو تجاوز CAPTCHA نهائياً | ✅ Accepted & Implemented | — | [0011-no-drm-bypass.md](./0011-no-drm-bypass.md) |
| ADR-012 | WebAssembly Component Model (wasmtime) لنظام الإضافات | 📋 Proposed (Phase 3) | — | [0012-wasm-plugin-sandbox.md](./0012-wasm-plugin-sandbox.md) |
| ADR-013 | اعتماد ترخيص GNU GPL-3.0-or-later مع استراتيجية توافق الإضافات | ✅ Accepted & Implemented | — | [0013-gpl3-license.md](./0013-gpl3-license.md) |
| ADR-014 | صفر Telemetry افتراضياً وخصوصية كاملة بالتصميم | ✅ Accepted & Implemented | — | [0014-zero-telemetry-privacy.md](./0014-zero-telemetry-privacy.md) |
| ADR-015 | تصنيف الأخطاء الموحّد (VTX-*) + Zero-Panic + React Error Boundaries | ✅ Accepted & Implemented | — | [0015-error-taxonomy-zero-panic.md](./0015-error-taxonomy-zero-panic.md) |
| ADR-016 | التتبع الموزّع (trace_id) + JSONL + Flight Recorder + Zero-Leakage Redaction | ✅ Accepted & Implemented | — | [0016-observability-flight-recorder-redaction.md](./0016-observability-flight-recorder-redaction.md) |
| ADR-017 | دورة الحياة والتعافي الذاتي والإعدادات الذرية | ✅ Accepted & Implemented | — | [0017-lifecycle-graceful-shutdown-self-healing.md](./0017-lifecycle-graceful-shutdown-self-healing.md) |
| ADR-018 | تجريد الوقت (Clock Trait) وحقن الأعطال (Failpoints) | ✅ Accepted & Implemented | — | [0018-deterministic-clock-failpoints.md](./0018-deterministic-clock-failpoints.md) |
| ADR-019 | الحماية من SSRF / UNC NTLM Leak وخصوصية مراقبة الحافظة | ✅ Accepted & Implemented | — | [0019-ssrf-unc-clipboard-privacy.md](./0019-ssrf-unc-clipboard-privacy.md) |
| ADR-020 | محرك YouTube والوسائط الهجين (v1.0 First-Class Media Pipeline) | ✅ Accepted & Implemented | — | [0020-youtube-hybrid-media-engine.md](./0020-youtube-hybrid-media-engine.md) |
| ADR-021 | محرك السرعة القصوى — التجميع المستقل لكل عامل بـ Overlapped IOCP، النقل الهجين HTTP/2 عالي الـ BDP، والتوسع التكيّفي الذكي | ✅ Accepted & Implemented | Extends: ADR-007, ADR-009 · Extended by: ADR-022 | [0021-ultra-high-throughput-iocp-and-adaptive-transport.md](./0021-ultra-high-throughput-iocp-and-adaptive-transport.md) |
| ADR-022 | استقرار السرعة القصوى بالكتابة المزدوجة غير المتزامنة، التثبيت الخلفي غير الحاجب، والعقود طويلة الأمد مع `BBRv3 PROBE_CRUISE` | ✅ Accepted & Implemented | Extends: ADR-007, ADR-008, ADR-009, ADR-021 | [0022-zero-stall-pipelined-io-and-steady-line-rate.md](./0022-zero-stall-pipelined-io-and-steady-line-rate.md) |

> **ملاحظة التزامن (`ADR-008` + `ADR-022`):** يُنفَّذ التثبيت الدوري عبر `AbortOnDrop` `CheckpointCoordinator` غير حاجب (`RwLock::read()`) عند بلوغ `128 MiB` متسخة (`min 4s`) أو انقضاء `cfg.checkpoint_interval_secs` (الافتراضي `20s`، قابل للضبط `5..=120s` دون قيد `10s` اصطناعي وفق `C2-035`) مع حاجز تفريغ حصري عند `Pause`/`Shutdown`/`Cancel`/`Finalize`.

---

## قالب إنشاء ADR جديد (`template.md`)

```markdown
# ADR-XXX: <عنوان مختصر وحاسم>
- **Status:** Proposed (Phase N) | Accepted & Implemented | Superseded by ADR-YYY
- **Date:** YYYY-MM-DD
- **Extends:** ADR-XXX (اختياري)
- **Extended by:** ADR-YYY (اختياري)

## Context
ما المشكلة والقيود التقنية والتشغيلية؟

## Decision Drivers
العوامل الحاسمة (الأداء، الأمان، البساطة، الصيانة...).

## Considered Options
1. الخيار أ — المميزات / العيوب
2. الخيار ب — المميزات / العيوب

## Decision
القرار المعتمد بوضوح.

## Consequences
- **إيجابيات:** ...
- **سلبيات ومقايضات:** ...
- **التحقق والفرض:** كيف يُفرض هذا القرار في الكود أو CI؟
```
