# ADR-004: نموذج التزامن Actor Model مع Backpressure وBulkhead

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
إدارة عشرات التحميلات المتزامنة مع مئات الاتصالات وكتابات القرص وتحديثات الواجهة عبر أقفال مشتركة (`Arc<Mutex<...>>`) تُنتج Deadlocks وLock Contention وتضخم ذاكرة عند بطء القرص.

## Decision Drivers
- صفر Deadlocks وRace Conditions وLivelocks.
- استهلاك ذاكرة ثابت مهما ارتفعت سرعة الإنترنت (حتى 10 Gbps).
- عزل الأعطال (Bulkhead): سقوط تحميل واحد أو عامل نطاق واحد لا يؤثر على الباقي.

## Considered Options
1. **Actor Model فوق Tokio مع Bounded MPSC Channels + Supervision Tree + Direct Overlapped IOCP Sink** — ملكية حصرية للحالة (Single Writer)، ضغط عكسي عالمي موزون بالبايتات، وعزل كامل للأعطال.
2. **Shared-State Locking (`Arc<RwLock/Mutex>`)** — عرضة للـ Deadlocks والازدحام على الأقفال في المسار الساخن.

## Decision
اعتماد **Actor Model** المكوَّن من: **`EngineSupervisor`** (`crates/vortex-engine/src/supervisor/`), **`MultiQueueScheduler`** (`scheduler/`), **`DownloadActor`** (الذي يشرف على عمال النطاقات الذين يكتبون مباشرةً إلى `SparseFileSink` عبر Win32 `IocpDispatcher` + `AlignedSlabPool` ضمن ميزانية `EngineWriteBudget` العالمية `32 MiB`، مع `AbortOnDrop` `CheckpointCoordinator` للتثبيت الخلفي غير الحاجب), **`PersistenceActor`** (`actors/persistence.rs` — كاتب SQLite الوحيد)، و**`BroadcastEventBus`** (`actors/event_bus.rs`) — مع قنوات **Bounded MPSC** وإلغاء منظم بـ `CancellationToken` ونقل Zero-Copy عبر `bytes::Bytes` (`Download` مضغوط إلى `312 B < 320 B` و`AppEvent` إلى `48 B <= 96 B`).

## Consequences
- **إيجابيات:** استقرار فائق بعد معالجات `Wave 2` لمنع الـ Deadlock والـ Livelock في `worker/session.rs`، ذاكرة مقيدة رياضياً عبر `EngineWriteBudget`، كود معياري مفكّك (`<= 650` Prod LOC)، وعزل تام لأي Panic داخل `DownloadActor` أو عامل فرعي (`VTX-BUG-001` مع الحفاظ على `panic = "unwind"` في `[profile.release]`).
- **سلبيات ومقايضات:** تصميم رسائل بين الـ Actors يتطلب انضباطاً وتحديد سعات القنوات وميزانية الـ Slabs بعناية.
- **التحقق والفرض:** قاعدة `clippy::await_holding_lock = "deny"`، اختبارات `vortex-engine` الشاملة (`r2_t03`/`r2_t06`/`steady_line_rate`)، ووظيفة `mvp-budgets` الفعلية في `.github/workflows/ci.yml` (`tools/bench/tests/mvp_budgets.rs`).
