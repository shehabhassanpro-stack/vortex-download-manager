# 📈⚡ Vortex Download Manager — مواصفة استقرار السرعة القصوى ومنع التذبذب وتوقفات القرص
**(Steady Line-Rate, Zero-Stall Pipelined I/O, Non-Blocking Checkpoints & BBRv3 Cruise Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened)` — **المرحلة:** `Phase 1.8` (`v0.1.1` — **مكتملة ومُحصَّنة بالكامل عبر `Waves 2–3` و`Wave 5` ✅**)
> **الهدف الهندسي القياسي:** تحويل منحنى سرعة التحميل من موجة منشارية متذبذبة (`12 → 21 → 18 → 12 MB/s`) إلى **خط ثابت مستقر عند السقف الفيزيائي الحقيقي (`20–21 MB/s` / `≥ 97%` من خط الإنترنت بـ معامل تباين `CV < 8%`)** — مساوياً أو متفوقاً على `IDM` و`Steam` في ثبات الخط، مع **صفر تجميد لـ `DownloadActor` أو العمال أثناء الـ Checkpoint**، والحفاظ بنسبة **`100%`** على متانة `ADR-008` (Zero-Corruption) وحماية `Pixeldrain` والطبقات الأمنية `TH-01` → `TH-33`.
> **المرجعية العلمية والصناعية:** **Google BBRv3 (`PROBE_CRUISE` & Saturation Rollback)** · **RocksDB / PostgreSQL Non-Blocking Background Checkpointer (`bgwriter`)** · **AWS CRT Double-Buffered Async S3 Transfer Pipeline** · **RFC 9113 HTTP/2 Multiplexed Stream Lookahead Prefetch** · **Windows NTFS `FILE_FLAG_OVERLAPPED` / Cache Manager Dirty-Page Pacing**.
> **المراجع المرتبطة:** [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§8, §10, §11, §12) · [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) · [ADR-007](./adr/0007-positional-writes-no-assembling.md) · [ADR-008](./adr/0008-sqlite-wal-crash-safe-checkpoint.md) · [ADR-009](./adr/0009-dynamic-segmentation-endgame-aimd.md) · [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md) · [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)

---

## 1. السياق التاريخي: التشخيص الجنائي الميداني لتذبذب السرعة (ما قبل `Phase 1.8` — تم علاجه بالكامل ✅)

بعد إصدار `v0.1.0` (`Phase 1.7`)، وصل Vortex إلى ذروة الخط الفيزيائي (`20–21 MB/s` على خط `~170 Mbps`) لكنه أظهر نمط تذبذب منشاري (`12 → 21 → 18 MB/s`). كشف التشريح الجنائي **5 أسباب جذرية متداخلة** عُولجت جذرياً في الوحدات المفكّكة حالياً (`worker/{checkpoint,session,io_pipeline,range_loop,lease_pump,prefetch,scaling,adaptation}.rs`, `vortex-io/src/{sink,iocp,slab}.rs`, `vortex-domain/src/{segmentation/*,concurrency/*}.rs`, `vortex-net/src/connector/*`):

| # | السبب الجذري التاريخي والوحدة الحية التي عالجته | الأثر الفيزيائي الذي أُزيل |
|---|---|---|
| **O1** | **تجميد شامل عند `FlushFileBuffers` بقفل حصري داخل `DownloadActor`** *(عُولج في `crates/vortex-engine/src/worker/checkpoint.rs` و`crates/vortex-io/src/sink.rs`)* | استُبدل بـ `AbortOnDrop` `CheckpointCoordinator` يعمل خلفياً بقفل مشاركة `RwLock::read()` (`flush_durable_fenced(..., concurrent = true)`) مع إيقاع `128 MiB / min 4s` أو `cfg.checkpoint_interval_secs` (`5..=120s`, افتراضي `20s`). |
| **O2** | **كتابة القرص المتزامنة داخل حلقة القراءة من الشبكة** *(عُولج في `crates/vortex-engine/src/worker/io_pipeline.rs` و`crates/vortex-io/src/{iocp,slab}.rs`)* | استُبدل بأنبوب كتابة مزدوج (`depth = 2`) فوق `AlignedSlabPool` (`2 MiB`, `4 KiB`-aligned, `Bytes::from_owner`) و`IocpDispatcher` الحقيقي وميزانية `EngineWriteBudget` العالمية (`32 MiB`). |
| **O3** | **عقود قصيرة متزامنة كل `3.0s` بلا إزاحة طور أو استباق H2** *(عُولج في `crates/vortex-domain/src/segmentation/lease.rs` و`crates/vortex-engine/src/worker/{range_loop,lease_pump,prefetch}.rs`)* | رُفعت إلى `12.0s` لـ HTTP/1.1 و`25.0s` لـ HTTP/2 مع إزاحة طور حتمية $\phi(w) \in [0.72, 1.28]$ واستباق H2 عند `85%` مقيد بـ `effective_hard_cap`. |
| **O4** | **تذبذب `BBR/Gradient2` + RTT متقادم + غياب عزل Edge IPs البطيئة** *(عُولج في `crates/vortex-domain/src/concurrency/{controller,min_filter}.rs` و`crates/vortex-engine/src/worker/{scaling,adaptation,tracker}.rs`)* | أُضيف `BBRv3 PROBE_CRUISE`, مرشح `60s` Kathleen Nichols `WindowedMinFilter` + `RttEwma` حي كل `500ms` عبر seqlock `WorkerLiveTracker`, وعزل Edge IP البطيء بحارس تعدد العناوين (`observed_distinct_ips >= 2`). |
| **O5** | **توتر عدّاد السرعة المرئي (`EWMA τ_fast = 1.5s`)** *(عُولج في `crates/vortex-domain/src/segmentation/speed.rs` و`crates/vortex-engine/src/worker/session.rs`)* | أُضيف `SlidingWindowSpeed` (مصفوفة حلقية `50 × 50ms = 2.5s` بصفر تخصيص) مع بث `RATE_TICK_INTERVAL_MS = 100ms` (`10 Hz`). |

---

## 2. المعمارية المنفّذة والمُحصَّنة: 5 ركائز لهندسة خط مستقيم ثابت (`Zero-Stall Steady Line-Rate`)

```mermaid
flowchart TB
    subgraph P1["1. AbortOnDrop Epoch-Snapshot Checkpointer (ADR-008 + ADR-022)"]
        SNAP["CheckpointCoordinator clones completed RangeSet S_cand + monotonic epoch"]
        BG["Detached Single-In-Flight Task: flush_durable_fenced(concurrent=true -> RwLock::read!)"]
        PACE["Dirty-Byte Pacer: >= cfg.checkpoint_interval_secs (20s def, 5..=120s) OR (>= 128 MiB & >= min(4s, T_cfg))"]
        COMMIT["Strict Order: FlushFileBuffers -> Fenced .vortex.meta -> SQLite WAL COMMIT"]
        SNAP --> PACE --> BG --> COMMIT
    end

    subgraph P2["2. Per-Worker Double-Buffered Async Write Pipeline (depth = 2)"]
        NETR["stream.next_chunk() -> AlignedSlabPool Slab A (2 MiB, 4KiB-aligned)"]
        SPAWN["IocpDispatcher write_at(Bytes::from_owner) under Global 32 MiB EngineWriteBudget"]
        SLABB["Immediate Read -> Slab B (Zero Wait Across Mid-Assignment Leases!)"]
        NETR --> SPAWN --> SLABB
    end

    subgraph P3["3. Long Desynchronized Leases + Hard-Cap-Bounded H2 85% Lookahead"]
        H1["HTTP/1.1: 12s target + Phase Stagger phi(w) in 0.72..1.28"]
        H2["HTTP/2 (.adaptive_window(false) 16/64 MiB): 25s target + AbortOnDrop 85% Lookahead"]
    end

    subgraph P4["4. BBRv3 PROBE_CRUISE + Live 500ms 60s WindowedMinFilter + Multi-IP Slow-Edge"]
        RTT["500ms Seqlock WSAIoctl(SIO_TCP_INFO) -> Median -> 60s WindowedMinFilter + RttEwma"]
        CRUISE["ScaleUp -> 1.5s Settle -> Rollback to N_prev if Gain < +5% -> 30s SteadyCruise"]
        QIP["Multi-IP (>=2 IPs) Slow Edge (< 25% median for >= 2s) -> 60s Quarantine + Retire"]
        RTT --> CRUISE
    end

    subgraph P5["5. Dual-Purpose Telemetry (2.5s SlidingWindowSpeed)"]
        RING["50 x 50ms Zero-Alloc Ring Buffer -> Smooth 10Hz Display & Stable BBR Input"]
        ETA["DualHorizonEwma (tau_slow = 8.0s) -> Rock-Steady ETA"]
    end

    P3 --> P2 --> P1
    P4 --> P3
    P5 --> P4
```

---

### 2.1 الركيزة الأولى: نقطة التثبيت غير الحاجبة باللقطة الزمنية (`AbortOnDrop` `CheckpointCoordinator`)

مستوحاة من **`RocksDB` Background Flush** و**`PostgreSQL bgwriter`** لتوفير **`0.0 ms` توقف** للتحميل مع إثبات رياضي كامل لسلامة **`ADR-008`**:

1. **التفريغ المشارَك المقيَّد بحقبة رتيبة (`FileSink::flush_durable_fenced` في `crates/vortex-io/src/sink.rs` و`sidecar_io.rs`):**
   - في المسار الدوري الخلفي (`concurrent = true`): تستحوذ `flush_durable_fenced` على قفل القراءة المشارَك **`io_gate.read().await`** (نفس القفل المستخدم في `write_at`!) وتنفّذ `sync_file_data` (`FlushFileBuffers`) ثم تكتب `.vortex.meta` عبر `SidecarCoordinator::write_sidecar_fenced(sidecar, epoch, trace_id)` بحيث يُرفض تلقائياً أي تداخل قديم (`S_bg <= S_final`).
   - في المسار الحصري (`Pause` / `Shutdown` / `Finalize`, `concurrent = false`): تستحوذ على قفل الكتابة الحصري **`io_gate.write().await`** لضمان تفريغ كامل قبل إغلاق المقبض أو التسمية.
2. **التشغيل الخلفي الآمن ضد الإلغاء (`CheckpointCoordinator` في `crates/vortex-engine/src/worker/checkpoint.rs`):**
   - يغلّف `CheckpointCoordinator` المهمة الخلفية `in_flight: Option<JoinHandle<AppResult<u64>>>` و`epoch` و`bg_cancel` مع تنفيذ **`Drop` (`AbortOnDrop`)** يمنع بقاء أي مهمة خلفية يتيمة بعد إلغاء أو تعطل `DownloadActor` (`C2-035`).
   - عند `Pause` أو `Graceful Shutdown` أو `Finalize`: ينتظر `await_inflight` ثم ينفّذ `execute_durable_checkpoint` الحصري المتزامن؛ وعند `Cancel`: ينفّذ `abort_and_fence_for_cancel` (`bg_cancel.cancel()` + `abort()` + `sink.fence_cancelled().await`) لمنع كتابة أي `.vortex.meta` شبحية بعد الحذف!
   - تبقى نقطة حقن الأعطال `eval_failpoint!("engine::mid_checkpoint")` محصورة خلف `#[cfg(feature = "failpoints")]` (صفر كلفة في `Release` — `C2-040`).
3. **إيقاع تفريغ الصفحات المتسخة (`Adaptive Dirty-Page Pacing` — يحترم `cfg.checkpoint_interval_secs` بدون قصر مصطنع على `10s` وفق `C2-035`):**
   - تُطلق نقطة التثبيت الخلفية عند تحقق أيٍّ من الشرطين:
     $$\big(\Delta t \ge T_{\text{cfg}} \;\land\; \Delta B_{\text{dirty}} > 0\big) \;\;\lor\;\; \big(\Delta B_{\text{dirty}} \ge 128\text{ MiB} \;\land\; \Delta t \ge \min(4\text{ s},\; T_{\text{cfg}})\big)$$
     حيث $T_{\text{cfg}} = \text{cfg.checkpoint\_interval\_secs}$ (`5..=120s`، الافتراضي **`20s`** في `AppConfig::default()`).
   - على خط `21 MB/s`: يطلق شرط `128 MiB` (بعد `min(4s, T_cfg)`) التفريغ الخلفي تلقائياً كل `~6s` بسلاسة تامة دون تجميد؛ بينما على الخطوط البطيئة يُحترم تفضيل المستخدم (`5..=120s`) بدقة 100%!
4. **البرهان الرياضي لبقاء متانة `ADR-008` بنسبة `100%`:**
   - لكل مدى $R \in S_{\text{cand}}$: لم يُدرَج $R$ في `completed` إلا بعد عودة `FileSink::write_at` بـ `Ok(())` إلى OS Page Cache قبل $T_0$. يبدأ `FlushFileBuffers` في $T_{\text{flush\_start}} \ge T_0$، ولا تُكتب `.vortex.meta` (بحقبة رتيبة `epoch`) ولا يُنفَّذ `SQLite COMMIT` إلا بعد عودة `FlushFileBuffers` بـ `TRUE` ← يستحيل تسجيل بايت غير مثبّت فيزيائياً!

---

### 2.2 الركيزة الثانية: أنبوب الكتابة غير المتزامن مزدوج المخازن لكل عامل (`Per-Worker Double-Buffered Async Write Pipeline`)

مستوحاة من **AWS CRT S3 Transfer Manager** و**`io_uring` Double Buffering** (`crates/vortex-engine/src/worker/io_pipeline.rs`):

1. **خط أنابيب بعمق `2` لكل عامل (`MAX_INFLIGHT_WRITES_PER_WORKER = 2`) فوق `AlignedSlabPool` و`IocpDispatcher`:**
   - يمتلك كل عامل طابور كتابات طائرة منظم ومحدود بعمق `2` (`PendingDiskWrite` بترتيب خالٍ من الفجوات `C2-032`)، ويستأجر شرائحه الـ `2 MiB` المحاذية لـ `4 KiB` من **`AlignedSlabPool` (`WriteSlabPort` — ميزانية `EngineWriteBudget` عالمية على مستوى العملية بسعة `32 MiB` افتراضياً وحتى `64 MiB`)**.
   - عند امتلاء الشريحة (`2 MiB`) أو انتهاء العقد أو مؤقت الخط البطيء (`750ms` / `256 KiB`)، تُجمَّد الشريحة بصفر نسخ عبر `Bytes::from_owner` وتُرسل إلى `IocpDispatcher::write_all` (`CreateIoCompletionPort` + `GetQueuedCompletionStatusEx`) بينما يعود العامل فوراً في `0 ms` إلى `stream.next_chunk()` لملء الشريحة التالية!
2. **التزامن الصارم بين مؤشر الشبكة ومؤشر القرص عند عبور حدود العقود (`Net Cursor vs Disk Cursor Invariant`):**
   - يظل `ActiveSegment::cursor` يمثّل **المؤشر المكتوب فعلياً على القرص فقط**؛ وتتقدم `SegmentationPolicy::advance_active_lease` مباشرةً من `active_lease_end` إلى نهاية العقد التالي بحيث تتداخل كتابة آخر `2 MiB` مع طلب HTTP التالي بصفر إعادة جلب وبصفر بايتات مفقودة عند الإلغاء أو فشل `ENOSPC`.

---

### 2.3 الركيزة الثالثة: العقود الطويلة مُزاحة الطور + الاستباق المتوازي لـ `HTTP/2` (`Long Desynchronized Leases + H2 85% Lookahead`)

1. **مدة عقد واعية بالبروتوكول في `crates/vortex-domain/src/segmentation/lease.rs`:**
   - **HTTP/1.1:** `TARGET_CHUNK_DURATION_SECS = 12.0s` (`[2 MiB, 64 MiB]`) — خفض تجديد العقود بنسبة `75%` مع الحفاظ `100%` على Keep-Alive وWork Stealing.
   - **HTTP/2 (`is_http2 == true` فوق نوافذ `16/64 MiB` مع `.adaptive_window(false)`):** `HTTP2_TARGET_CHUNK_DURATION_SECS = 25.0s` (`[4 MiB, 64 MiB]`) عبر `compute_chunk_lease_bytes_for_protocol`.
2. **إزاحة الطور الحتمية للعقد الأول (`Deterministic Phase-Staggered First Lease`):**
   - يُضرب العقد الأول للملفات `≥ 16 MiB` بمعامل طور حتمي $\phi(w) = 0.72 + 0.08 \cdot ((w - 1) \bmod 8) \in [0.72, 1.28]$ لمنع تزامن نهايات العقود.
3. **الاستباق التنبؤي لتيار `HTTP/2` عند `85%` المقيَّد بسقف المضيف (`crates/vortex-engine/src/worker/prefetch.rs` — `C2-037`):**
   - عند اجتياز `85%` من العقد الحالي فوق `HTTP/2`، يحاول العامل حجز خانة RAII عبر **`PrefetchSlotGuard`** التي تفرض ذرياً:
     $$\max(\text{active\_workers},\; \text{desired}) + \text{active\_prefetches} < \text{effective\_hard\_cap}$$
     بحيث **يستحيل تجاوز أي `hard_cap` للخادم** (سواء `1` أو `2` أو `N`!)، مع إغلاق فوري **`AbortOnDrop`** عبر `PrefetchedStreamHandle` واسترداد `rollback_prefetched_lease` عند أي إلغاء أو خطأ!

---

### 2.4 الركيزة الرابعة: متحكم `BBRv3 PROBE_CRUISE` + قياس RTT حي (`60s` `WindowedMinFilter`) + عزل الـ Edge IPs البطيئة

1. **قياس `WSAIoctl(SIO_TCP_INFO)` الحي كل `500ms` بدون أقفال + `60s` `WindowedMinFilter` (`crates/vortex-domain/src/concurrency/min_filter.rs` و`crates/vortex-engine/src/worker/{tracker,scaling}.rs`):**
   - يحتفظ كل عامل بـ `WorkerLiveTracker` (seqlock محاذي لـ `64 B`) يُحدَّث كل `500ms` من `stream.transport_metrics()`.
   - يجمع `DownloadActor` الوسيط (Median) لقراءات `RTT` النشطة ويمرّره عبر **مرشح Kathleen Nichols ثلاثي النقاط `WindowedMinFilter` بنافذة `60s` كاملة** (دون الانهيار السابق إلى `15s` — `C3-011`) ومرشح التنعيم **`RttEwma` ($\alpha = 0.25$)** قبل إرساله إلى `AdaptiveConcurrencyController`.
2. **التراجع الفوري عند الإشباع وقفل الإبحار المستقر (`BBRv3 PROBE_CRUISE` في `crates/vortex-domain/src/concurrency/controller.rs`):**
   - عند إطلاق `ScaleUp` من $N_{\text{prev}}$ إلى $N_{\text{new}}$: `WarmupSettle (1.5s)` ← `EvaluateProbe` ← إن كان المكسب `< +5%` أو المنفعة أقل يتراجع فوراً عبر **`StepDownReason::ProbeSaturationRollback`** (بتقاعد ذري CAS عبر `try_claim_retirement_slot` يمنع انهيار العمال) ويدخل **`SteadyCruise` لمدة `20` نبضة (`30s`)**!
   - يخرج مبكراً من `SteadyCruise` فقط عند `hard_cap` جديد، أو `429`/`503`، أو Bufferbloat ($g_t < 0.72$)، أو هبوط سرعة مستدام `> 18%` لنبضتين متتاليتين.
3. **عزل عناوين CDN Edge البطيئة بحارس تعدد العناوين (`crates/vortex-engine/src/worker/adaptation.rs` — `C2-025`):**
   - يُفعَّل العزل **حصراً** عندما يكون **`observed_distinct_ips.len() >= 2`** (منع العزل الذاتي لمضيف أحادي الـ IP!) و`active_workers >= 2` و`hard_cap != Some(1)` و`HierarchicalRateLimiter` غير مقيِّد للسرعة، وعندما يظل عامل بسرعة **`< 25%`** من وسيط أقرانه (`>= 512 KiB/s`) لمدة **`>= 2s` (`SLOW_EDGE_SUSTAINED_NS = 2_000_000_000`)** ← يُعزل الـ IP لمدة **`60s`** عبر `quarantine_slow_peer` ويُتقاعد المقبس البطيء فوراً ويُستبدل بعامل جديد على Edge IP سريع!

---

### 2.5 الركيزة الخامسة: مقدّر النافذة المنزلقة لعرض السرعة المستقرة (`2.5s SlidingWindowSpeed` في `crates/vortex-domain/src/segmentation/speed.rs`)

- مصفوفة حلقية ثابتة بصفر تخصيص ذاكرة (`50` دلو × `50ms` = **`2.5 ثانية`**) بتعقيد `O(1)` حتمي مع `FakeClock` ومختبر بـ `proptest`، بينما يظل `DualHorizonEwma` ($\tau_{\text{slow}} = 8.0\text{s}$) مسؤولاً عن ثبات `ETA`.
- يغذّي `SlidingWindowSpeed::bytes_per_sec()` كلاً من `ProgressSnapshotDto.speed_fast_bps` (`10 Hz` عبر `RATE_TICK_INTERVAL_MS = 100ms`) ومتحكم `BBRv3` (`ConcurrencyObservation.throughput_bps`).

---

## 3. مصفوفة التحقق والاختبارات الآلية الإلزامية (`Phase 1.8 Verification & PRR Gate`)

لا تُغلق `Phase 1.8` إلا بعد اجتياز جميع الاختبارات الآلية الجديدة التالية **بنسبة `100%`** إلى جانب عدم تراجع أي اختبار من المراحل `0` → `1.7`:

| # | الاختبار الآلي والموقع | الشرط الكمي للنجاح (Hard Pass Criterion) |
|---|---|---|
| **V1** | **ثبات السرعة القصوى بلا تذبذب (`steady_line_rate_cv_under_8_percent`)** في `crates/vortex-engine/tests/steady_line_rate.rs` | تحميل عبر `TestLab` بحد خط إجمالي ثابت (مثلاً `20 MiB/s` على `test-lab` الجديد `/aggregate-cap/{bps}/{size}` لمدة `~12–15s` عبر `8` عمال): معامل التباين للسرعة بعد أول `2s` تسخين **`CV = σ / μ < 8%`** (`p10 / p50 ≥ 0.88`) وتطابق `SHA-256` `100%`! |
| **V2** | **صفر توقف أثناء `FlushFileBuffers` البطيء (`non_blocking_checkpoint_zero_stall`)** | حقن `FileSink` اختباري يتأخر فيه `flush_durable_concurrent` بمقدار **`400 ms`** مع تأكيد أن: (أ) استدعاءات `write_at` المتوازية تستمر دون حجب طوال الـ `400 ms` (`concurrent_writes_during_flush >= 2`)، (ب) `rate_ticker` و`ProgressSnapshotDto` يستمران في البث بمعدل منتظم بلا تجميد، (ج) الترتيب الصارم `ADR-008` (`FlushFileBuffers` ← `.vortex.meta` ← `SQLite COMMIT`) محفوظ `100%` (بما فيه نجاح اختبار `failpoint` + `100× kill -9`)! |
| **V3** | **التداخل المزدوج للكتابة غير المتزامنة (`double_buffered_async_write_overlap`)** | إثبات آلي أن عاملاً يكتب عبر `DelayedWriteFileSink` (`40 ms` لكل شريحة `2 MiB`) ينجز `16 MiB` (`8` شرائح) بزمن أسرع بكثير من التنفيذ المتسلسل وبحد أقصى `2` كتابة متزامنة لكل عامل (`peak_inflight_per_worker == 2`)، مع صفر إعادة جلب لآخر `2 MiB` عند عبور العقد واسترداد سليم من `disk_cursor` عند حقن خطأ `ENOSPC`! |
| **V4** | **استباق `HTTP/2` عند `85%` وعقود `12s` مُزاحة الطور (`h2_lookahead_and_staggered_leases`)** | ① اختبار `proptest` في `vortex-domain` يثبت تغطية `100%` بلا تداخل ولا فجوات مع عقود `12s/25s` + إزاحة الطور $\phi(w)$ + `advance_active_lease`. ② اختبار تكامل ضد `TestLabServer::spawn_h2()` يثبت فتح تيار العقد التالي مسبقاً عند `85%` من العقد الحالي واكتمال `100% SHA-256` مع إلغاء نظيف عند `Pause`! |
| **V5** | **تراجع `BBRv3 PROBE_CRUISE` عند الإشباع + `60s` `WindowedMinFilter` + عزل Edge IP البطيء** | ① اختبار وحدة في `vortex-domain`: توسع `8 → 12` بلا مكسب سرعة يتراجع فوراً إلى `8` (`ProbeSaturationRollback`) ويثبت في `SteadyCruise` لمدة `20` نبضة دون مطاردة. ② اختبار تكامل (`steady_line_rate.rs` و`r2_t05_remediation_harness.rs`): عزل Edge IP البطيء لمدة `60s` عند `observed_distinct_ips >= 2` (`>= 2s` تحت `25%`) مع منع العزل الذاتي على IP وحيد! |
| **V6** | **دقة `SlidingWindowSpeed` واستقرار العداد** | اختبارات Unit + `proptest` في `vortex-domain/src/segmentation/speed.rs`: نبضات `50ms` متقطعة حول معدل ثابت تنتج قراءة سلسة، وتعود القراءة إلى `0` بدقة بعد `2.5s` من التوقف التام، وبصفر تخصيصات Heap. |
| **V7** | **بوابة عدم التراجع والتحصين الشاملة (`Wave 5` Verified Gate ✅)** | نجاح `100%` لـ `just ci` (`cargo fmt`, `pnpm format:check`, `clippy -D warnings`, `vortex-arch-check` بـ `0` استثناء `<= 650` Prod LOC, `cargo deny`, `cargo audit`, `pnpm audit`, `generated.ts`), تغطية `14` حزمة إنتاجية (`≥ 90%` لـ `error`/`domain`/`engine`), `3` حزم Criterion (`7` مسارات ساخنة), `mvp_budgets` (`< 5%` CPU و`20 GiB` flushed), `35/35` H1 + `3/3` H2 `test-lab`, `100× kill -9` (`ADR-008` مع `#[cfg(feature = "failpoints")]`), `vortex-bridge.exe` (`701.50 KiB`), الواجهة (`176.06 KiB` gzip), الإضافتان (`chrome-mv3` `194.27 KiB`, `firefox-mv3` `196.15 KiB`), والمثبّتان (`NSIS 7.71 MiB`, `MSI 11.01 MiB < 15 MiB`)! |
