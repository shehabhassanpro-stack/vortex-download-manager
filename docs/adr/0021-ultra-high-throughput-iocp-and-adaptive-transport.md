# ADR-021: محرك السرعة القصوى — التجميع المستقل لكل عامل بـ Overlapped IOCP، النقل الهجين HTTP/2 عالي الـ BDP، والتوسع التكيّفي الذكي

- **Status:** Accepted & Implemented (`Phase 1.7` + Waves 2/3/5 ✅)
- **Date:** 2026-11-27 (Updated: 2027-01-02)
- **Extends:** [ADR-007](./0007-positional-writes-no-assembling.md), [ADR-009](./0009-dynamic-segmentation-endgame-aimd.md)
- **Extended by:** [ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md)

## Context

كشف الاختبار الميداني بعد `Phase 1.6` أن الحماية ضد الخوادم المقيدة للتوازي (`pixeldrain.com`) عملت بنجاح `100%`، إلا أن سرعة التحميل على المواقع السريعة الأخرى تراجعت بسبب تفاعل **7 اختناقات** في المسار الساخن (`Hot Path`):
1. تطبيق `hyper::http1::Builder::max_buf_size(64 KiB)` لتطبيق `TH-27` خنق مخزن قراءة جسم البيانات (Body) نفسه وقطّع القراءات إلى شرائح `8–16 KiB`.
2. إدراج `ErrorCode::NetConnectionLost` داخل شرط خفض التوازي الدائم (`Non-Fatal Step-Down`) أدى لتسميم `HostCapabilityCache` وتجميد مواقع سريعة عند اتصال واحد لمدة `30` دقيقة بسبب أي تذبذب شبكة عابر.
3. مشاركة مخزن تجميع واحد (`Single AlignedStagingBuffer`) في `SparseFileSink` عبر `8` عمال يكتبون في إزاحات متباعدة تسبب في تدمير التجميع (`~0% Hit Rate`) وإطلاق `~65,000` استدعاء `spawn_blocking` + `WriteFile` + فحص `WdFilter.sys` لكل `1 GB`، مع قناة كتابة بسعة `~1 MiB` فقط.
4. قفل `shared_map` وتكرار تحديث `BTreeMap` على كل `16 KiB`، والإبقاء على `ALPN: http/1.1` فقط، والاتصال بـ Edge IP واحد فقط، وإهدار بايتات `Range: bytes=0-` بعد تقسيم نطاق `Worker #1`.

## Decision Drivers

- الوصول إلى **`98–100%` من السقف الفيزيائي الحقيقي** للخط والخادم (مستوى سرعة `Steam` و`IDM` وأعلى) على كافة المواقع السريعة والبطيئة والمقيدة.
- خفض استدعاءات القرص وفحص مضاد الفيروسات الفوري (`WdFilter.sys`) بنسبة `> 99%` مع استقرار استهلاك المعالج (`< 5%` عند `1 Gbps`) والذاكرة (`< 150 MB` لـ 10 تحميلات).
- الحفاظ التام على **`100%` من متانة `ADR-008` (Crash-Safe Checkpoint)** و**`100%` من الطبقات الأمنية `TH-26` → `TH-33`** بـ `0%` ضريبة أداء في المسار الساخن، مع عدم كسر حماية الخوادم المقيدة (`Pixeldrain`).

## Considered Options

1. **الحل المتكامل المعتمد (`Per-Worker 2 MiB AlignedSlabPool + Win32 IocpDispatcher + Global 32 MiB EngineWriteBudget + Decoupled 512 KiB Read Buffer + High-BDP HTTP/2 (.adaptive_window(false)) + BBR/Gradient2 Auto-Scaler + Multi-IP Striping + Lock-Free Hot Path + End-Game Hedging`):**
   - كل عامل يجمّع شرائح `2 MiB` محاذاة لـ `4 KiB` من **`AlignedSlabPool`** (`crates/vortex-io/src/slab.rs`, `Bytes::from_owner`) ثم يرسلها لكتابة موضعية متوازية حقيقية عبر Win32 **`IocpDispatcher`** (`CreateIoCompletionPort` + `GetQueuedCompletionStatusEx` في `crates/vortex-io/src/iocp.rs`) محكومة بميزانية عالمية على مستوى العملية **`EngineWriteBudget`** (`32 MiB` مشتركة بين جميع التحميلات النشطة — `C2-038`/`C2-051`).
   - فصل فحص الترويسات (`.max_header_size(64 KiB)` في `crates/vortex-net/src/connector/dial.rs` / `≤ 100` ترويسة — `TH-27`) عن مخزن قراءة البيانات (`512 KiB`) وتقييد `BufferedProbeStream` بـ `16 MiB`، وتفعيل `ALPN: ["h2", "http/1.1"]` مع نوافذ HTTP/2 ضخمة (`16 MiB` للتيار / `64 MiB` للاتصال) و**`.adaptive_window(false)`** صراحةً في `crates/vortex-net/src/connector/h2_pool.rs` (تحذير `C3-004`: استدعاء `.adaptive_window(true)` في `hyper 1.13` يطمس النوافذ ويُعيدها إلى `65,535 B`!).
   - قصر خفض التوازي الصارم على `403`/`429`/`503` فقط (دون `NetConnectionLost`)، وترقية الكاش إلى `SmartHostProfileCache` (`hard_cap` مع `Half-Open Probe` + `proven_optimal_workers`)، وتفعيل توسع ديناميكي `BBR/Gradient2` (`1..32` اتصالاً عبر `WSAIoctl(SIO_TCP_INFO)` و`60s WindowedMinFilter`)، وتوزيع Round-Robin على كل Edge IPs، و`End-Game Hedged Requests` لآخر `2%`.
2. **زيادة عدد الاتصالات الثابت عشوائياً إلى 32 مع الإبقاء على نفس مسار القرص و`hyper`:**
   - سيزيد تنافس الأقفال وتدمير التجميع في القرص ويسبّب Bufferbloat وحظر WAF على المواقع الحساسة.

## Decision

اعتماد **الخيار (1)** بالكامل وتنفيذه في **`Phase 1.7`** وتحصينه بالكامل في **`Waves 2–3`** وفق المواصفة المرجعية [Ultra-High-Throughput-Engine-Spec.md](../Ultra-High-Throughput-Engine-Spec.md).

## Consequences

- **إيجابيات:** قفزة هائلة في سرعة التحميل واستقرارها على جميع أنواع المواقع والخطوط السريعة (100 Mbps – 10 Gbps)، تخفيض `> 99%` في استدعاءات نواة Windows للقرص عبر `IocpDispatcher` و`AlignedSlabPool`، قضاء نهائي على تباطؤ `99%`، وحماية كاملة للخوادم المقيدة (`Pixeldrain`) ولطبقات الأمان `TH-26..TH-33`.
- **سلبيات ومقايضات:** ارتفاع طفيف ومضبوط في ذاكرة التحميل النشط (`32 MiB` عبر `EngineWriteBudget` العالمي لكل العملية — يبقى أقل بكثير من ميزانية `< 150 MB` ولا يمس ذاكرة الخمول `< 45–60 MiB` لأن كل الشرائح تُعاد للـ `AlignedSlabPool` فور اكتمال الكتابة أو التوقف).
- **التحقق والفرض:** اختبارات `tools/test-lab` ووظيفة **`mvp-budgets`** المُشغَّلة في `.github/workflows/ci.yml` (`tools/bench/tests/mvp_budgets.rs` شاملة قياس `< 5%` CPU عند `1 Gbps` عبر `GetProcessTimes` + تفريغ `20 GiB` + `3` حزم Criterion في `tools/bench/benches/`)، واختبارات `vortex-io` (`iocp.rs`, `slab.rs`) و`vortex-net` (`h2_pool.rs` نوافذ `16/64 MiB` بلا `.adaptive_window(true)` + رفض `Header Bomb` `TH-27`) و`vortex-engine` (`Pixeldrain` 1-stream و`r2_t06_remediation_harness.rs`).
