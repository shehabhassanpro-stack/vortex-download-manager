# ADR-005: فصل Core / UI / Bridge وتدمير WebView2 عند الإغلاق مع ميزانيات زمنية واقعية

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
المتصفح يغلق عملية الـ Native Messaging Host فور إغلاق المتصفح، كما أن إبقاء نافذة WebView2 مخفية في الذاكرة يستهلك 50–120 MB RAM بلا فائدة بينما المستخدم يستخدم برامج أخرى. في المقابل، تشغيل WebView2 من الصفر (Cold Spawn) على Windows يستغرق فيزيائياً ~300–450ms.

## Decision Drivers
- بقاء التحميلات شغالة حتى لو أُغلق المتصفح أو النافذة الرئيسية.
- ذاكرة Idle في الخلفية `< 45 MiB` نموذجياً (وسقف صارم `< 60 MiB`).
- صفر تأخير فعلي في بدء التحميل (`0ms Effective Stream Start`) حتى أثناء فتح النافذة.

## Considered Options
1. **3 وحدات معزولة:** `vortex-bridge.exe` (`701.50 KiB` / `718 KB < 760 KB < 1 MB` للمتصفح) + **`vortex-desktop.exe`** (Core + Tray دائماً في الخلفية) + نافذة WebView2 تُنشأ عند الطلب وتُدمَّر عند الإغلاق للـ Tray (`warm_instant_webview: false` افتراضياً)، مع ضخ الـ Probe عبر **`BufferedProbeStream`** مقيد صارماً بسقف **`16 MiB`** (بعد إصلاح `C3-007`) منذ اللحظة صفر، وخيار إعداد اختياري (`warm_instant_webview: true`) لإبقاء WebView دافئاً لمن يملك ≥ 16GB RAM.
2. **عملية واحدة تضم كل شيء وتخفي النافذة فقط** — تستهلك RAM عالية دائماً وتموت التحميلات إذا شغّلها المتصفح كـ Native Host.
3. **بناء نافذة إضافة ثانية بـ Win32 خام في الـ MVP** — يضاعف صيانة الواجهة والـ RTL والثيمات مبكراً (يُؤجل كتحسين اختياري لاحقاً).

## Decision
اعتماد الفصل الثلاثي (`vortex-bridge.exe` ↔ `vortex-desktop.exe` ↔ WebView2 عند الطلب) مع تدمير WebView2 افتراضياً عند الإغلاق، وميزانية **`< 80ms` (Warm)** و**`< 450ms` (Cold)** لنافذة الإضافة مع **`0ms` إهدار في بدء الدفق الفعلي**.

## Consequences
- **إيجابيات:** ذاكرة Idle حقيقية ~15–35 MiB (`< 60 MiB`)، استمرار التحميلات بعد إغلاق المتصفح، صفر ضياع للسرعة أثناء فتح النافذة، وميزانيات صادقة قابلة للقياس.
- **سلبيات ومقايضات:** أول نافذة باردة تستغرق ~350ms للرسم البصري (مغطاة بالكامل بضخ `BufferedProbeStream` المقيد بـ `16 MiB` في الخلفية).
- **التحقق والفرض:** وظيفة `mvp-budgets` الفعلية في `.github/workflows/ci.yml` عبر `tools/bench/tests/mvp_budgets.rs` (`cold_start_under_300ms_idle_ram_under_60mb_and_bridge_under_1mb`, `zero_ms_add_download_stream_start_95_percent_throughput_and_cpu_budget`, واختبار `opt_in_webview2_ram_lifecycle_budget` عبر `VORTEX_BENCH_WEBVIEW=1` للتحقق من دورة ذاكرة WebView2 قبل/أثناء/بعد التدمير).
