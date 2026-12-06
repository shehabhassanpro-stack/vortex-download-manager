# 📈⚡ Vortex Download Manager — مواصفة استقرار السرعة القصوى ومنع التذبذب وتوقفات القرص
**(Steady Line-Rate, Zero-Stall Pipelined I/O, Non-Blocking Checkpoints & BBRv3 Cruise Spec)**

> **الإصدار:** `1.0` — **المرحلة المستهدفة:** `Phase 1.8` (`v0.1.1` — بوابة استقرار الخط الساخن قبل `Phase 2`) — **الحالة:** ✅ مكتملة ومحققة بالكامل (`100%`)
> **الهدف الهندسي القياسي:** تحويل منحنى سرعة التحميل من موجة منشارية متذبذبة (`12 → 21 → 18 → 12 MB/s`) إلى **خط ثابت مستقر عند السقف الفيزيائي الحقيقي (`20–21 MB/s` / `≥ 97%` من خط الإنترنت بـ معامل تباين `CV < 8%`)** — مساوياً أو متفوقاً على `IDM` و`Steam` في ثبات الخط، مع **صفر تجميد لـ `DownloadActor` أو العمال أثناء الـ Checkpoint**، والحفاظ بنسبة **`100%`** على متانة `ADR-008` (Zero-Corruption) وحماية `Pixeldrain` والطبقات الأمنية `TH-01` → `TH-33`.
> **المرجعية العلمية والصناعية:** **Google BBRv3 (`PROBE_CRUISE` & Saturation Rollback)** · **RocksDB / PostgreSQL Non-Blocking Background Checkpointer (`bgwriter`)** · **AWS CRT Double-Buffered Async S3 Transfer Pipeline** · **RFC 9113 HTTP/2 Multiplexed Stream Lookahead Prefetch** · **Windows NTFS `FILE_FLAG_OVERLAPPED` / Cache Manager Dirty-Page Pacing**.
> **المراجع المرتبطة:** [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§8, §10, §11, §12) · [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) · [ADR-007](./adr/0007-positional-writes-no-assembling.md) · [ADR-008](./adr/0008-sqlite-wal-crash-safe-checkpoint.md) · [ADR-009](./adr/0009-dynamic-segmentation-endgame-aimd.md) · [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md) · [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)

---

## 1. التشخيص الجنائي الميداني لتذبذب السرعة (Forensic Sawtooth Oscillation Post-Mortem)

بعد إصدار `v0.1.0` (`Phase 1.7`)، وصل Vortex بالفعل إلى ذروة الخط الفيزيائي (`20–21 MB/s` على خط `~170 Mbps` — مطابقة لذروة IDM)، لكن المراقبة الميدانية كشفت **نمط تذبذب دوري (Sawtooth Oscillation)**: هبوط إلى `~12 MB/s` ← قفز إلى `20–21 MB/s` ← تراجع إلى `18 MB/s` ← هبوط متكرر دون خط مستقيم ثابت.

التشريح الكامل للكود الفعلي (`worker/` — سابقاً `worker.rs` — و`sink.rs`, `segmentation.rs`, `concurrency.rs`, `connector.rs`, `metrics.rs`) أثبت وجود **5 أسباب جذرية متداخلة**:

| # | السبب الجذري وموقعه الفعلي في الكود | الأثر الفيزيائي الدقيق على منحنى السرعة |
|---|---|---|
| **O1** | **تجميد شامل للنظام كل `20s` بسبب `FlushFileBuffers` بقفل حصري داخل حلقة `DownloadActor`** (تاريخياً `worker.rs:1166-1179` — now split under `worker/checkpoint.rs` & `worker/session.rs` — و`crates/vortex-io/src/sink.rs:288-305`) | عند `21 MB/s` تتراكم `~420 MiB` من الصفحات المتسخة (Dirty Pages) في Windows Cache Manager خلال `20s`. كل `20s` يستدعي `DownloadActor` دالة `execute_durable_checkpoint(...).await` **بشكل مباشر داخل `tokio::select!`** (فيجمّد `report_rx` و`rate_ticker` و`bbr_ticker`!)، وتستحوذ `SparseFileSink::flush_durable` على **قفل الكتابة الحصري `inner.write()`** مانعةً كل العمال من تنفيذ `WriteFile` (`inner.read()`) طوال `200ms–1.5s` أثناء تفريغ `420 MiB` إلى القرص ← هبوط فوري للسرعة إلى `12 MB/s` ثم ارتداد! |
| **O2** | **كتابة القرص المتزامنة داخل حلقة القراءة من الشبكة (`Synchronous Slab Flush`)** (تاريخياً `worker.rs:1811-1834` — now split under `worker/io_pipeline.rs` & `worker/range_loop.rs`) | كل عامل يملأ شريحة `2 MiB` ثم يتوقف عن استدعاء `stream.next_chunk()` منتظراً انتهاء `flush_coalesced_slab(...).await` (بما فيه `spawn_blocking` + `WriteFile` + فحص `WdFilter.sys`). أي نبضة تأخير قرص `30–150ms` توقف سحب البايتات من الـ TCP Socket وتضغط نافذة الاستقبال. كما ينتظر العامل انتهاء كتابة آخر شريحة قبل فتح عقد HTTP التالي! |
| **O3** | **عقود قصيرة متزامنة كل `3.0s` (`Synchronized 3s Lease Renewals`) بدون إزاحة طور أو استباق H2** (`crates/vortex-domain/src/segmentation.rs:19` وتاريخياً `worker.rs:1615-1721` — now split under `worker/range_loop.rs`) | عند `21 MB/s` موزعة على `8–12` عاملاً (`~2.2 MB/s` للعامل)، يكون حجم العقد `6–8 MiB` فقط (`3s`). ولأن العمال ينطلقون معاً (`Parallel Burst`)، يصل عدة عمال إلى `lease_end` **في نفس اللحظة كل 3 ثوانٍ**، فيتوقفون معاً لطلب `Range` جديد وانتظار RTT وإعادة تسخين نوافذ التدفق (`18 → 12 → 21 MB/s`)! |
| **O4** | **تذبذب متحكم `BBR/Gradient2` عند الإشباع + قراءة RTT غير ملساء ومتقادمة + عدم عزل Edge IPs البطيئة حياً** (`crates/vortex-domain/src/concurrency.rs:202-311`, تاريخياً `worker.rs:997-1060` — now split under `worker/scaling.rs` — و`connector.rs:325`) | ① `latest_rtt_us` يُحدَّث فقط عند `StreamOpened`/`LeaseFinished` بقيمة خام مفردة (وليس عبر مسح دوري حي كل `500ms` ملسّى بـ EWMA!). ② عند استكشاف التوسع (`8 → 12 → 16`) على خط ISP مُشبع فعلاً عند `21 MB/s`، لا يتراجع المتحكم فوراً للعدد الأنسب `N_prev` بل يبقى مثقلاً باتصالات زائدة حتى ينشط كابح Bufferbloat ثم يعيد التوسع (Sawtooth Hunting!). ③ `quarantine_ip` يعزل فقط فشل الاتصال الأولي ولا يعزل عناوين CDN Edge البطيئة أثناء النقل. |
| **O5** | **توتر عدّاد السرعة المرئي (`EWMA τ_fast = 1.5s`)** (`crates/vortex-domain/src/segmentation.rs:28`, تاريخياً `worker.rs:1126,1155` — now split under `worker/session.rs`) | معامل اضمحلال `1.5s` يستجيب بعصبية زائدة لاندفاعات حزم `TCP ACK` اللحظية (`100–200ms`) فتظهر السرعة قافزة في الواجهة حتى حين يكون التدفق المتوسط ثابتاً، بخلاف `IDM` الذي يعرض نافذة منزلقة ناعمة وصادقة (`2.5s`). |

---

## 2. المعمارية المستهدفة: 5 ركائز لهندسة خط مستقيم ثابت (`Zero-Stall Steady Line-Rate`)

```mermaid
flowchart TB
    subgraph P1["1. Non-Blocking Epoch-Snapshot Checkpointer (ADR-008 Intact)"]
        SNAP["DownloadActor clones completed RangeSet S_cand (t = T0)"]
        BG["Detached Single-In-Flight Task: flush_durable_concurrent (RwLock::read!)"]
        PACE["Dirty-Byte Pacer: >= 10s OR (>= 128 MiB & >= 4s)"]
        COMMIT["Strict Order: FlushFileBuffers -> Atomic .vortex.meta -> SQLite WAL COMMIT"]
        SNAP --> PACE --> BG --> COMMIT
    end

    subgraph P2["2. Per-Worker Double-Buffered Async Write Pipeline (depth = 2)"]
        NETR["stream.next_chunk() -> Slab A (2 MiB)"]
        SPAWN["Spawn Overlapped write_at(Slab A) under 32 MiB Semaphore"]
        SLABB["Immediate Read -> Slab B (Zero Wait Across Mid-Assignment Leases!)"]
        NETR --> SPAWN --> SLABB
    end

    subgraph P3["3. Long Desynchronized Leases + H2 85% Lookahead Prefetch"]
        H1["HTTP/1.1: 12s target + Phase Stagger phi(w) in 0.72..1.28"]
        H2["HTTP/2: 25s target + 85% Lookahead Stream Prefetch (0.0 ms RTT Gap)"]
    end

    subgraph P4["4. BBRv3 PROBE_CRUISE + Live 500ms RTT EWMA + Slow-IP Quarantine"]
        RTT["500ms Atomic WSAIoctl(SIO_TCP_INFO) -> Median -> RTT_ewma (alpha=0.25)"]
        CRUISE["ScaleUp -> 1.5s Settle -> Rollback to N_prev if Gain < +5% -> 30s SteadyCruise"]
        QIP["Slow Edge IP (< 25% median for >= 4s) -> 60s Quarantine"]
        RTT --> CRUISE
    end

    subgraph P5["5. Dual-Purpose Telemetry (2.5s SlidingWindowSpeed)"]
        RING["50 x 50ms Zero-Alloc Ring Buffer -> Smooth Display & Stable BBR Input"]
        ETA["DualHorizonEwma (tau_slow = 8.0s) -> Rock-Steady ETA"]
    end

    P3 --> P2 --> P1
    P4 --> P3
    P5 --> P4
```

---

### 2.1 الركيزة الأولى: نقطة التثبيت غير الحاجبة باللقطة الزمنية (`Epoch-Snapshot Non-Blocking Background Checkpointer`)

مستوحاة من **`RocksDB` Background Flush** و**`PostgreSQL bgwriter`** لتوفير **`0.0 ms` توقف** للتحميل مع إثبات رياضي كامل لسلامة **`ADR-008`**:

1. **إلغاء القفل الحصري أثناء التثبيت الدوري (`FileSink::flush_durable_concurrent`):**
   - إضافة دالة جديدة على سمة `FileSink` في `crates/vortex-application/src/ports.rs`:
     ```rust
     /// Executes a non-blocking periodic checkpoint flush while concurrent overlapped `write_at`
     /// operations proceed unhindered (`ADR-008` + `ADR-022`). Defaults to `flush_durable`.
     async fn flush_durable_concurrent(
         &self,
         sidecar: &SidecarMetadata,
         trace_id: TraceId,
     ) -> AppResult<()> {
         self.flush_durable(sidecar, trace_id).await
     }
     ```
   - في `SparseFileSink` (`crates/vortex-io/src/sink.rs`):
     - `flush_durable_concurrent` يستحوذ على **`inner.read()`** (قفل مشاركة — نفس القفل المستخدم في `write_at`!) ويستدعي `file.sync_data()` (`FlushFileBuffers`) ثم `write_sidecar_atomic(&meta_path, &sidecar_json)`.
     - يبقى قفل الكتابة الحصري **`inner.write()`** حصراً لعمليات تغير حالة المقبض أو تتطلب تفريغاً حصرياً (`prepare`, `flush_durable` عند `Pause`/`Shutdown`/`Complete`, `read_at`, `verify_hash`, `finalize`).
2. **التشغيل في مهمة خلفية منفردة الطيران (`Single-In-Flight Detached Checkpointer`) داخل `DownloadActor`:**
   - يحتفظ `DownloadActor` بـ `checkpoint_task: Option<JoinHandle<AppResult<RangeSet>>>`.
   - عندما يحين موعد التثبيت ولا توجد مهمة خلفية قيد التنفيذ (`checkpoint_task.is_none()`):
     1. يأخذ لقطة ثابتة `candidate = download.segments.completed.clone()` (التي تحتوي رياضياً فقط على النطاقات التي عاد فيها `WriteFile` بـ `Ok(())` إلى OS Page Cache قبل اللحظة $T_0$).
     2. يبني `SidecarMetadata` للّقطة `candidate`.
     3. يُطلق `tokio::spawn` لتنفيذ: `sink.flush_durable_concurrent(&sidecar, trace_id).await?` ← ثم `mid_checkpoint_hook` ← ثم `persistence.commit_checkpoint(id, &candidate, ...)`.
     4. يعود `DownloadActor` فوراً في **`< 0.05 ms`** لمواصلة سحب `report_rx` وتحديث `rate_ticker` وخدمة العمال!
   - يُراقَب اكتمال `checkpoint_task` كفرع داخل `tokio::select!`؛ وعند عودته بـ `Ok(committed)` يحدّث `durable_ranges = committed` و`last_checkpoint_bytes` و`last_checkpoint_ns`.
   - **قاعدة الحاجز الإلزامي عند التوقف/الإغلاق/الاكتمال:** قبل تنفيذ `Pause` أو `Graceful Shutdown` (`WM_QUERYENDSESSION`) أو `Cancel` أو `Finalize (100%)`، ينتظر `DownloadActor` اكتمال أي `checkpoint_task` طائر أولاً (لضمان أحادية الترتيب $S_1 \subseteq S_2 \subseteq S_{\text{final}}$ ومنع أي سباق على `.vortex.meta` أو SQLite!) ثم ينفذ `execute_durable_checkpoint` الحصري المتزامن.
3. **إيقاع تفريغ الصفحات المتسخة (`Adaptive Dirty-Page Pacing`):**
   - بدلاً من انتظار `20s` وتراكم `420 MiB–2 GiB` (مما يضرب سقف Cache Manager `CcCanIWrite` وكاش SLC في أقراص SSD)، تُطلق نقطة التثبيت الخلفية عند تحقق أيٍّ من الشرطين:
     $$\big(\Delta t \ge \min(T_{\text{cfg}},\; 10\text{ s}) \;\land\; \Delta B_{\text{dirty}} > 0\big) \;\;\lor\;\; \big(\Delta B_{\text{dirty}} \ge 128\text{ MiB} \;\land\; \Delta t \ge 4\text{ s}\big)$$
   - على خط `21 MB/s`: تُفرَّغ `~128–160 MiB` كل `~6–8s` في الخلفية فتستغرق `FlushFileBuffers` نحو `15–40ms` فقط (يُمتصّ أثرها بالكامل داخل مخازن العمال المزدوجة!)، وينخفض أسوأ فقد محتمل عند انقطاع الكهرباء المفاجئ إلى النصف (`≤ 10s`).
   - على خط `1–10 Gbps`: يحمي الحد الأدنى `4s` عمر SSD (`≤ 15` عملية flush في الدقيقة فقط).
4. **البرهان الرياضي لبقاء متانة `ADR-008` بنسبة `100%`:**
   - لكل مدى $R \in S_{\text{cand}}$: لم يُدرَج $R$ في `download.segments.completed` إلا بعد عودة `FileSink::write_at` بـ `Ok(())` (أي دخول $R$ إلى OS Kernel Page Cache في زمن $t_w < T_0$).
   - يبدأ `FlushFileBuffers` في زمن $T_{\text{flush\_start}} \ge T_0$ ولا يعود بـ `TRUE` (في $T_{\text{flush\_end}}$) إلا بعد تثبيت كل الصفحات المتسخة المكتوبة قبل $T_{\text{flush\_start}}$ على الوسيط الفيزيائي.
   - أي كتابات متزامنة تقع خلال $[T_0, T_{\text{flush\_end}}]$ **ليست** ضمن $S_{\text{cand}}$.
   - لا تُكتب `.vortex.meta` ولا تُنفَّذ `SQLite COMMIT` إلا بعد عودة `FlushFileBuffers` بـ `TRUE`.
   - إذن: **يستحيل نظرياً وعملياً** تسجيل بايت واحد غير مثبَّت فيزيائياً في SQLite أو `.vortex.meta`!

---

### 2.2 الركيزة الثانية: أنبوب الكتابة غير المتزامن مزدوج المخازن لكل عامل (`Per-Worker Double-Buffered Async Write Pipeline`)

مستوحاة من **AWS CRT S3 Transfer Manager** و**`io_uring` Double Buffering**:

1. **خط أنابيب بعمق `2` لكل عامل (`MAX_INFLIGHT_WRITES_PER_WORKER = 2`):**
   - يمتلك كل عامل طابور كتابات طائرة محدوداً `inflight_writes: VecDeque<JoinHandle<AppResult<()>>>` بسعة قصوى **`2`** (`4 MiB` لكل عامل، وتظل جميع العمال مقيدة بالسقف العالمي `BYTE_BACKPRESSURE_BUDGET_BYTES = 32 MiB` عبر `Semaphore`).
   - عندما تمتلئ شريحة `coalesced` (`2 MiB`) أو ينتهي العقد أو مؤقت الخط البطيء (`750ms`):
     1. إذا بلغت الكتابات الطائرة للعامل `inflight_writes.len() >= 2`: ينتظر أقدم مهمة `inflight_writes.pop_front()` فقط (تضغط عكسياً بسلاسة وتُبلّغ فوراً عن أي خطأ قرص `VTX-DISK-*`).
     2. يحصل على تصاريح البايتات المملوكة (`acquire_many_owned(permits)`) من الـ `Semaphore` العالمي.
     3. يفصل الشريحة بصفر نسخ (`let payload = coalesced.split().freeze()`), ويطلق مهمة كتابة `tokio::spawn` تنفّذ `sink.write_at(slab_start, payload)` ← `shared_map.record_written` ← `report_tx.send(ChunkWritten)` ثم تحرّر تصاريح الـ Semaphore تلقائياً عند الانتهاء.
     4. يعود العامل **فوراً في `0 ms`** إلى `stream.next_chunk()` لملء الشريحة التالية بالتوازي الكامل مع القرص!
2. **التزامن الصارم بين مؤشر الشبكة ومؤشر القرص عند عبور حدود العقود (`Net Cursor vs Disk Cursor Invariant`):**
   - يظل `ActiveSegment::cursor` في `vortex-domain` يمثّل **المؤشر المكتوب فعلياً على القرص فقط** (للحفاظ على 100% من خصائص `SegmentMap` و`proptest` و`abort_and_reclaim_worker`!).
   - نضيف دالة نقية في `SegmentationPolicy` (`crates/vortex-domain/src/segmentation.rs`):
     `SegmentationPolicy::advance_active_lease(map, worker_id, lease_span)` التي تتقدم مباشرةً من `existing.active_lease_end` إلى `min(active_lease_end + lease_span, assigned_range.end())` دون انتظار تحديث `existing.cursor` من آخر شريحة `2 MiB` طائرة نحو القرص!
   - **النتيجة:**
     - **لا يُعاد جلب آخر `2 MiB`** أبداً.
     - **تتداخل كتابة آخر `2 MiB` للقرص 100%** مع إرسال طلب HTTP التالي.
     - إذا استُنزف `assigned_range` بالكامل واحتاج العامل للمطالبة بفجوة جديدة أو سرقة عمل (حدث نادر: 1–2 مرة في الملف كله)، يُفرّغ `drain_inflight_writes(&mut inflight_writes)` قبل تحرير فتحته في `SegmentMap`.
     - عند أي `Cancel` أو `Pause` أو خطأ أو خروج عامل، يُنفَّذ `drain_inflight_writes` إلزامياً قبل الخروج، ولو فشل أي `write_at` يبدأ الاسترداد من `existing.cursor` (المؤشر المثبّت على القرص) — **صفر بايتات مفقودة!**

---

### 2.3 الركيزة الثالثة: العقود الطويلة مُزاحة الطور + الاستباق المتوازي لـ `HTTP/2` (`Long Desynchronized Leases + H2 85% Lookahead Prefetch`)

1. **مدة عقد واعية بالبروتوكول في `crates/vortex-domain/src/segmentation.rs`:**
   - **HTTP/1.1:** رفع `TARGET_CHUNK_DURATION_SECS` من `3.0s` إلى **`12.0s`** (`MIN_CHUNK_LEASE_BYTES = 2 MiB`, `MAX_CHUNK_LEASE_BYTES = 64 MiB`). على خط `21 MB/s` بـ `8` عمال (`~2.6 MB/s` للعامل)، يرتفع حجم العقد من `~7.8 MiB` (`3s`) إلى **`~31 MiB` (`12s`)** — أي تخفيض مرات التجديد بنسبة **`75%`** (أقل من `0.3%` زمن فجوة RTT!) مع الحفاظ `100%` على **Keep-Alive** و**Work Stealing** على الذيل غير المؤجّر.
   - **HTTP/2 (`is_http2 == true`):** إضافة `HTTP2_TARGET_CHUNK_DURATION_SECS = 25.0s` (`[4 MiB, 64 MiB]`) عبر دالة `compute_chunk_lease_bytes_for_protocol(speed_bps, is_http2, worker_id, is_first_lease)`، لأن أي ذيل زائد في H2 قابل للإلغاء الفوري النظيف بـ `RST_STREAM` دون إغلاق الـ TCP Socket!
2. **إزاحة الطور الحتمية للعقد الأول (`Deterministic Phase-Staggered First Lease`):**
   - لمنع وصول العمال الثمانية لنهاية عقودهم في نفس الميلي ثانية، يُضرب حجم العقد الأول (`is_first_lease == true` للملفات `≥ 16 MiB`) بمعامل طور حتمي لكل عامل:
     $$\phi(w) = 0.72 + 0.08 \cdot \big((w - 1) \bmod 8\big) \in [0.72,\; 1.28]$$
   - تتوزع نقاط تجديد العقود بانتظام تام عبر الزمن (عامل واحد فقط يجدّد في أي لحظة، بينما الـ `7` الآخرون يضخون بأقصى سرعة ويمتصون سعة الخط تلقائياً!).
   - الإبقاء على `compute_chunk_lease_bytes(speed)` متوافقاً مع كل اختبارات النطاق الحالية ومضبوطاً على الثابت المحدث (`12.0s`) مع تحديث اختبارات `segmentation.rs` وتغطية الدالة الجديدة بـ `proptest`.
3. **الاستباق التنبؤي لتيار `HTTP/2` عند `85%` (`H2 85% Lookahead Stream Prefetch`):**
   - عندما يعمل العامل فوق `HTTP/2` (`using_http2 && !using_continuous_probe`) ويجتاز `85%` من العقد الحالي (`cursor >= lease_start + (lease_len * 85) / 100`) ولم يكن `prefetched_next` قد أُطلق بعد:
     1. يفحص العامل أن `active_worker_count <= target_workers_atomic` (ليس مطلوباً تقاعده من BBR) وأن لديه ذيلاً غير مؤجّر داخل `assigned_range` (`active_lease_end < assigned_range.end()`).
     2. يحجز العقد التالي `next_lease` ذرياً في `shared_map` عبر `advance_active_lease`.
     3. يُطلق `tokio::spawn` لـ `env.byte_source.open_range(&env.req, next_lease)` على **نفس اتصال HTTP/2 المُضاعَف (Multiplexed)** بالتوازي مع قراءة آخر `15%` من العقد الحالي!
     4. فور وصول `cursor == lease_end`، يستلم العامل تيار `next_lease` المفتوح مسبقاً (وقد وصلت رؤوس `206` وأولى إطارات البيانات فعلياً إلى مخزن الـ H2!) ← **فجوة RTT = `0.0 ms` حرفياً!**
   - **أمان الإلغاء والاسترداد:** إذا أُلغي العامل أو حدث خطأ أثناء آخر `15%`، يُلغى مقبض الاستباق (`prefetched_next.abort()`) ويسترد `abort_and_reclaim_worker` كامل `[cursor, assigned_end)` شاملاً `next_lease` بالكامل — صفر تسرّب تيارات ولا فجوات!
   - **حماية الخوادم المقيدة:** يُعطَّل الاستباق تلقائياً إذا كان `hard_cap == Some(1)` (مثل `Pixeldrain`) أو إذا لم يكن البروتوكول `HTTP/2`!

---

### 2.4 الركيزة الرابعة: متحكم `BBRv3 PROBE_CRUISE` بالتراجع عند الإشباع + قياس RTT حي كل `500ms` + عزل الـ Edge IPs البطيئة

1. **قياس `WSAIoctl(SIO_TCP_INFO)` الحي كل `500ms` بدون أقفال + تنعيم `RTT_ewma`:**
   - توسيع `WorkerLiveTracker` (`crates/vortex-engine/src/worker/scaling.rs`) بحقلين ذريين `latest_rtt_us: AtomicU64` و`min_rtt_us: AtomicU64` (صفر Mutex، صفر رسائل قناة!).
   - كل `500ms` داخل حلقة قراءة العامل (`last_rtt_poll.elapsed() >= 500ms`) يستدعي `stream.transport_metrics()` — الذي يقرأ `TCP_INFO_v1` / `v0` الحقيقي من نواة Windows — ويخزنه ذرياً في `WorkerLiveTracker`.
   - عند كل نبضة `bbr_ticker` (`1.5s`)، يجمع `DownloadActor` الوسيط (Median) لقراءات `RTT` النشطة عبر كل العمال (لطرد أي قراءة شاذة لعامل منفرد!) ويُمرّره عبر مرشح تنعيم **`RttEwma` ($\alpha = 0.25$)** قبل إرساله إلى `AdaptiveConcurrencyController`:
     $$\text{RTT}_{\text{ewma}, t} = 0.25 \cdot \text{RTT}_{\text{median}, t} + 0.75 \cdot \text{RTT}_{\text{ewma}, t-1}$$
   - هذا يضمن حداثة قراءة `RTT` خلال `≤ 500ms` حتى داخل عقود `12s` و`25s` وملفات الاتصال الواحد!
2. **التراجع الفوري عند الإشباع وقفل الإبحار المستقر (`Google BBRv3 PROBE_CRUISE` في `crates/vortex-domain/src/concurrency.rs`):**
   - إضافة سبب خطوة جديد `StepDownReason::ProbeSaturationRollback` وحالة استكشاف منظمة `ProbeState`:
     - عند إطلاق `ScaleUp` من $N_{\text{prev}}$ إلى $N_{\text{new}}$ (بسرعة مرجعية $V_{\text{prev}}$ ومنفعة $U_{\text{prev}}$):
       1. **`WarmupSettle (1 tick = 1.5s)`:** يُمسك القرار لثانية ونصف واحدة حتى تتسارع نوافذ TCP/H2 للعمال الجدد (بدلاً من الحكم المتسرع قبل وصول البيانات!).
       2. **`EvaluateProbe (tick #2)`:**
          - إذا حققت الزيادة نمواً حقيقياً $\frac{V_{\text{now}} - V_{\text{prev}}}{V_{\text{prev}}} \ge 0.05$ **مع** منفعة صحية $U_{\text{now}} \ge U_{\text{prev}} \cdot 1.02$ و$g_t \ge 0.80$ ← **ثبّت $N_{\text{new}}$** واسمح باستكشاف تالٍ إن أمكن.
          - **غير ذلك (الخط مُشبع بالفعل عند $N_{\text{prev}}$!):** **تراجع فوراً إلى $N_{\text{prev}}$** (`StepDown { target_workers: N_prev, reason: ProbeSaturationRollback }`) وادخل حالة **`SteadyCruise` لمدة `20` نبضة (`30 ثانية`)**!
     - **أثناء `SteadyCruise` (`30s`):**
       - يبقى عدد العمال ثابتاً كالصخر عند $N_{\text{opt}}$ (`0` محاولات توسع متذبذبة!).
       - يُسمح بالخروج المبكر من `SteadyCruise` **فقط** عند:
         - فرض `hard_cap` جديد، أو
         - `rate_limited` (`429`/`503`)، أو
         - ظهور Bufferbloat حقيقي ($g_t < 0.72$)، أو
         - هبوط مستدام في السرعة بأكثر من **`18%`** عن متوسط الإبحار لنبضتين متتاليتين (`3s` — مما يدل على تغير حقيقي في ظروف الشبكة أو السيرفر!).
   - **النتيجة المباشرة على خط `21 MB/s`:** يكتشف Vortex أن `8` اتصالات تشبع الخط `100%`، فإذا جرّب `12` ورأى السرعة بقيت `21 MB/s` (`< +5%`) يتراجع فوراً إلى `8` ويُقفل في `SteadyCruise` لـ `30s` — **صفر تنافس مآخذ وصفر تذبذب!**
3. **عزل عناوين CDN Edge البطيئة حياً (`Live Slow-Edge IP Quarantine`):**
   - إضافة حقل `pub remote_ip: Option<IpAddr>` إلى `TransportMetrics` (`crates/vortex-application/src/ports.rs`) وملئه من `TcpStream::peer_addr()` داخل `SocketMetricsProbe` (`crates/vortex-net/src/metrics.rs`).
   - إضافة دالة افتراضية `fn report_slow_peer(&self, _ip: IpAddr) {}` على سمة `ByteSource` تُستدعى في `HttpByteSource` لتمرير العنوان إلى `TransportPool::quarantine_ip(ip)` (`60s` TTL).
   - داخل `DownloadActor` (كل `500ms`): إذا كانت `active_workers >= 3` و`hard_cap != Some(1)`، وأي عامل بقي بسرعة **`< 25%` من وسيط أقرانه لمدة `≥ 4s` متواصلة** (بينما الوسيط `≥ 512 KiB/s`)، يُبلَّغ `byte_source.report_slow_peer(ip)` لعزل هذا الـ Edge IP البطيء لمدة `60s` بحيث تتجه العقود الجديدة والعمال البديلة فوراً إلى عناوين الـ CDN السريعة!

---

### 2.5 الركيزة الخامسة: مقدّر النافذة المنزلقة لعرض السرعة المستقرة (`2.5s SlidingWindowSpeed Ring Buffer`)

- في `crates/vortex-domain/src/segmentation.rs`:
  - الحفاظ على `DualHorizonEwma` بالكامل (دون كسر أي واجهة أو اختبار قائم، وإبقاء `eta_secs()` يعتمد على $\tau_{\text{slow}} = 8.0\text{ s}$ لاستقرار الوقت المتبقي).
  - إضافة هيكل نقي بصفر تخصيص ذاكرة **`SlidingWindowSpeed`**:
    - مصفوفة حلقية ثابتة من `50` دلو × `50ms` = **`2.5 ثانية`** (`buckets: [(u64, f64); 50]`, `total_bytes: u64`, `total_secs: f64`).
    - تعقيد `O(1)` للإدخال والاستعلام، مع احترام الوقت الفعلي `dt_s` (حتمي 100% مع `FakeClock` ومختبر بـ `proptest`!).
    - عند اللحظة الأولى للبدء (`elapsed < 2.5s`) يقسم على الزمن المنقضي الفعلي `total_secs` (تدرج فوري صادق بدون بطء مصطنع في الثانية الأولى!)، وبمجرد امتلاء النافذة يعرض المعدل الصادق لآخر `2.5s`.
- في `DownloadActor` (`crates/vortex-engine/src/worker/session.rs` و`crates/vortex-engine/src/worker/scaling.rs`):
  - تغذية `ProgressSnapshotDto.speed_fast_bps` و`DownloadState::Downloading.speed_fast_bps` و`bbr_ticker` (`ConcurrencyObservation.throughput_bps`) من `SlidingWindowSpeed::bytes_per_sec()` ← عدّاد سرعة ثابت وسلس كـ IDM، صادق 100% عند أي هبوط حقيقي، ويمنح متحكم BBRv3 إشارة نظيفة غير مشوشة بنبضات `50ms`!

---

## 3. مصفوفة التحقق والاختبارات الآلية الإلزامية (`Phase 1.8 Verification & PRR Gate`)

لا تُغلق `Phase 1.8` إلا بعد اجتياز جميع الاختبارات الآلية الجديدة التالية **بنسبة `100%`** إلى جانب عدم تراجع أي اختبار من المراحل `0` → `1.7`:

| # | الاختبار الآلي والموقع | الشرط الكمي للنجاح (Hard Pass Criterion) |
|---|---|---|
| **V1** | **ثبات السرعة القصوى بلا تذبذب (`steady_line_rate_cv_under_8_percent`)** في `crates/vortex-engine/tests/steady_line_rate.rs` | تحميل عبر `TestLab` بحد خط إجمالي ثابت (مثلاً `20 MiB/s` على `test-lab` الجديد `/aggregate-cap/{bps}/{size}` لمدة `~12–15s` عبر `8` عمال): معامل التباين للسرعة بعد أول `2s` تسخين **`CV = σ / μ < 8%`** (`p10 / p50 ≥ 0.88`) وتطابق `SHA-256` `100%`! |
| **V2** | **صفر توقف أثناء `FlushFileBuffers` البطيء (`non_blocking_checkpoint_zero_stall`)** | حقن `FileSink` اختباري يتأخر فيه `flush_durable_concurrent` بمقدار **`400 ms`** مع تأكيد أن: (أ) استدعاءات `write_at` المتوازية تستمر دون حجب طوال الـ `400 ms` (`concurrent_writes_during_flush >= 2`)، (ب) `rate_ticker` و`ProgressSnapshotDto` يستمران في البث بمعدل منتظم بلا تجميد، (ج) الترتيب الصارم `ADR-008` (`FlushFileBuffers` ← `.vortex.meta` ← `SQLite COMMIT`) محفوظ `100%` (بما فيه نجاح اختبار `failpoint` + `100× kill -9`)! |
| **V3** | **التداخل المزدوج للكتابة غير المتزامنة (`double_buffered_async_write_overlap`)** | إثبات آلي أن عاملاً يكتب عبر `DelayedWriteFileSink` (`40 ms` لكل شريحة `2 MiB`) ينجز `16 MiB` (`8` شرائح) بزمن أسرع بكثير من التنفيذ المتسلسل وبحد أقصى `2` كتابة متزامنة لكل عامل (`peak_inflight_per_worker == 2`)، مع صفر إعادة جلب لآخر `2 MiB` عند عبور العقد واسترداد سليم من `disk_cursor` عند حقن خطأ `ENOSPC`! |
| **V4** | **استباق `HTTP/2` عند `85%` وعقود `12s` مُزاحة الطور (`h2_lookahead_and_staggered_leases`)** | ① اختبار `proptest` في `vortex-domain` يثبت تغطية `100%` بلا تداخل ولا فجوات مع عقود `12s/25s` + إزاحة الطور $\phi(w)$ + `advance_active_lease`. ② اختبار تكامل ضد `TestLabServer::spawn_h2()` يثبت فتح تيار العقد التالي مسبقاً عند `85%` من العقد الحالي واكتمال `100% SHA-256` مع إلغاء نظيف عند `Pause`! |
| **V5** | **تراجع `BBRv3 PROBE_CRUISE` عند الإشباع + `RTT_ewma` الحي + عزل Edge IP البطيء** | ① اختبار وحدة في `vortex-domain`: توسع `8 → 12` بلا مكسب سرعة (`+1% < +5%`) يتراجع فوراً إلى `8` (`ProbeSaturationRollback`) ويثبت في `SteadyCruise` لمدة `20` نبضة دون مطاردة؛ ثم يخرج مبكراً فقط عند هبوط `> 18%` أو Bufferbloat أو `429`. ② اختبار تكامل: خادم بمعدل إجمالي مقفول يستقر عند العدد الأصغر، وعامل يخدمه IP بطيء (`< 25%`) يُعزل لمدة `60s` في `TransportPool`! |
| **V6** | **دقة `SlidingWindowSpeed` واستقرار العداد** | اختبارات Unit + `proptest` في `vortex-domain`: نبضات `50ms` متقطعة حول معدل ثابت تنتج قراءة سلسة (`jitter < 5%`)، وتعود القراءة إلى `0` بدقة بعد `2.5s` من التوقف التام، وبصفر تخصيصات Heap. |
| **V7** | **بوابة عدم التراجع الكاملة (`Zero-Regression Gate`)** | نجاح `100%` لـ `just ci` (`fmt`, `clippy -D warnings`, `vortex-arch-check`, `cargo deny`, `cargo audit`, `pnpm audit`, `generated.ts`), تغطية `≥ 90%` (`error`, `domain`, `engine`) و`≥ 75%` للـ 6 حزم، `mvp_budgets` (`3/3`), `throughput_and_bbr`, `100× kill -9` (`ADR-008`), `Brave E2E` (`5/5` شاملاً `Pixeldrain 8 MiB`), وأحجام `Bridge < 1 MB`, `UI < 200 KB`, `NSIS/MSI < 15 MB`! |
