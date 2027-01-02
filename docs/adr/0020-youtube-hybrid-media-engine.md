# ADR-020: محرك YouTube والوسائط الهجين (v1.0 First-Class Media Pipeline)

- **Status:** Accepted & Implemented (`P2-T07` + `P2-T08a` + `P2-T08b` + Waves 3 & 5 ✅)
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
تحميل الفيديوهات وقوائم التشغيل من YouTube ومنصات الفيديو العامة بجودات عالية (`4K/8K 60fps`، `1080p60`، وصوت `MP3/M4A` نقي، مع الترجمات والفصول) هو أحد أهم أسباب استخدام المستخدمين لمديري التحميل. IDM يتعثر كثيراً مع تدفقات يوتيوب المنفصلة (DASH Video + Audio) ومع خنق سرعة طلبات `GET` المفتوحة ومع التغييرات الأسبوعية في سكربتات يوتيوب.

## Decision Drivers
- تجربة مستخدم بضغطة واحدة أجمل وأسهل من IDM (كبسولة عائمة معزولة `Closed Shadow DOM` + نافذة جودات واضحة).
- سرعة خارقة تتجاوز خنق يوتيوب لطلبات التحميل المفتوحة.
- مواكبة تغييرات يوتيوب المستمرة دون الحاجة لإصدار تحديث كامل لـ Vortex كل أسبوع.
- التزام قانوني وأمني صارم (صفر كسر DRM، صفر ثغرات Command/Argument Injection، وبناء FFmpeg قابل لإعادة الإنتاج ومتوافق 100% مع `GPL-3.0-or-later`).

## Considered Options
1. **المعمارية الهجينة ثلاثية المراحل في `vortex-media` (ضمن `v1.0`):**
   - **المرحلة 1 (الاستخراج المرن):** تشغيل محرك `yt-dlp` مُدار ومفحوص البصمة (`Ed25519` + `SHA-256`) داخل Win32 Job Object بوضع `--dump-single-json --no-exec --no-config-locations --ignore-config --` لاستخراج روابط البث المباشرة والجودات والترجمات والفصول بأمان.
   - **المرحلة 2 (التسريع الفائق بـ Rust):** يتولى **محرك Vortex الأصلي** تحميل مسار الفيديو ومسار الصوت بالتوازي عبر **طلبات Range محدودة (`9 MiB` chunks)** — مما يتجاوز خنق سرعة يوتيوب على الطلبات المفتوحة ويستغل كامل سرعة الخط!
   - **المرحلة 3 (الدمج الفوري):** دمج الفيديو والصوت والترجمة والفصول عبر **`FFmpeg` Sidecar** بوضع `-c copy` (بدون إعادة ترميز = ثوانٍ معدودة) أو تحويل صوتي بـ `libmp3lame`/`libopus`.
2. **كتابة مستخرج YouTube يدوي بالكامل من الصفر بـ Rust** — ينكسر كل بضعة أسابيع عند تغيير يوتيوب لتشويش JavaScript ويستنزف وقت الفريق.
3. **ترك `yt-dlp` يحمّل بنفسه بدون محرك Vortex** — يفقد شريط الأجزاء، والجدولة، ومحدد السرعة الهرمي، وتكامل استكمال Vortex الموحد.

## Decision
اعتماد **المعمارية الهجينة ثلاثية المراحل** كميزة أساسية من الدرجة الأولى في **Phase 2 (`v1.0`)**، مع تثبيت مفتاح تحقق عام حقيقي غير صفري (`VORTEX_TOOLCHAIN_ED25519_PUBKEY`)، وبناء FFmpeg مصغّر قابل لإعادة الإنتاج ومتوافق مع `GPL-3.0-or-later`، وحظر قاطع لأي محتوى محمي بـ DRM (`VTX-SEC-002`).

## Consequences
- **إيجابيات:** تفوق ساحق على IDM في الجودة (حتى 4K/8K AV1/VP9 + ترجمات + قوائم تشغيل مربوطة عبر `port_adapter/playlist.rs`) وفي السرعة والاعتمادية، مع بقاء المُثبّت الأساسي خفيفاً جداً (**`NSIS 7.71 MiB` و`WiX MSI 11.01 MiB < 15 MiB`**).
- **ضوابط الحجم والترخيص والأمان (`MediaToolchainManager`):**
  1. **التنزيل عند الطلب حصراً (On-Demand Only):** لا يُدمج `yt-dlp` ولا `ffmpeg` داخل مُثبّت Vortex الأساسي أبداً؛ يُنزَّلان إلى `%LOCALAPPDATA%\Vortex\toolchains\` عبر `ensure_installed` بتوثيق مزدوج (**توقيع `Ed25519` مفصول قبل الشبكة بالمفتاح المثبّت الحقيقي `VORTEX_TOOLCHAIN_ED25519_PUBKEY` في `apps/desktop/src-tauri/src/runtime_adapters.rs` + التحقق المستمر من `SHA-256` قبل كل تشغيل عبر `verify_installed` + حماية `manifest_epoch` الموقّعة ضد التراجع**).
  2. **توافق ترخيص `GPL-3.0-or-later` وإعادة الإنتاج (`tools/ffmpeg-min-build/`):** نعتمد وصفة `tools/ffmpeg-min-build/build-ffmpeg-min.sh` القابلة لإعادة الإنتاج (`--prefix="../prefix"`, `repro.specs`, `-Wl,--no-insert-timestamp`, `PKG_CONFIG_LIBDIR`) المبنية بـ `--enable-gpl --enable-version3` و`--enable-libmp3lame` و`--enable-libopus` ودعم `ffmetadata`/`opus`/`mov_text`/`ttml` المطابق لـ `FfmpegMuxer` (بصفر أعلام `hls`/`dash`/`crypto`/`nonfree`) مع حزم إشعارات GPLv3 + LAME LGPLv2.1 + Opus BSD-3 وحزم CCS.
- **التحقق والفرض:** اختبارات `TH-19` ضد Argument Injection + بوابة **`tools/ffmpeg-min-build/verify-gpl-compliance.ps1`** في `.github/workflows/ci.yml` و`security.yml` + وظيفة **`windows-installer-gate`** (`scripts/verify-installers.ps1` تفرض `< 15 MiB`) + اختبارات `crates/vortex-media/tests/{muxer_and_streaming_contracts,r3_t04_remediation_harness,hls_dash_pipeline}.rs`.

## Implementation Notes (`crates/vortex-media` — Hardened & Modularized ✅)
- **هيكل الوحدات (`#![forbid(unsafe_code)]`، وكل ملف إنتاجي `<= 650` Prod LOC مفروض بـ `vortex-arch-check` بـ `0` استثناءات):**
  - `manifest.rs` + **`toolchain/{mod,types,verify,install,stream}.rs`** (`P2-T07` + `Wave 3`/`5B`): `MediaToolchainManager` أحادي الطيران بتحقق `ring::digest::SHA256` و`Ed25519` مفصول قبل الشبكة بالمفتاح الحقيقي `VORTEX_TOOLCHAIN_ED25519_PUBKEY`، فحص رخص SPDX (`GPL-3.0-or-later` / `Unlicense` فقط)، حارس `TH-29` لنقاط إعادة التحليل، و`verify_installed` قبل كل تشغيل.
  - `models.rs` + `catalog/*` + `cookies.rs` + `ytdlp/*` + `muxer/*` + `track_transfer.rs` + `orchestrator/{mod,space,streaming,tracks}.rs` + `port_adapter/{mod,cache,dispatch,mapping,playlist,subtitles}.rs` (`P2-T08a` + `Waves 3/5B`): سقف `9 MiB` للطلبات (`YOUTUBE_RANGE_LEASE_CAP_BYTES`)، تشغيل `yt-dlp` بلا Shell داخل Win32 Job Object، `EphemeralCookieFile` (صلاحيات المالك `TH-31` ومسح صفري عند `Drop` وتنظيف اليتامى عند الإقلاع)، حارس مساحة القرص الديناميكي `SpaceReservationGuard` (`2× + 256 MiB` مع شرائح نمو `64 MiB` للمسارات مجهولة الحجم → `VTX-DISK-001`)، ربط كامل لقوائم التشغيل عبر `port_adapter/playlist.rs`، ودمج ذري عبر `FfmpegMuxer` (`-c copy` / `-movflags +faststart` / `libmp3lame -q:a 0` مع `FFMETADATA1` وترجمات `en`/`ar`).
  - `hls/*` + `hls_crypto.rs` + `dash/*` + `stream_catalog/*` + `segment_fetcher/*` (`P2-T08b` + `Waves 3/5B`): محللات Rust أصلية لـ HLS (`.m3u8`) وDASH (`.mpd` بما فيها `DashLazyTemplateCursor`) بسقوف `≤ 4 MiB` و`≤ 20,000` مقطع ورفض البث الحي، رفض فوري للـ DRM (`VTX-SEC-002`) قبل أي مقطع، فك تشفير `HLS AES-128-CBC` في الذاكرة حصراً عبر `AesKeyCache` (`Zeroizing<[u8; 16]>` مع عزل بيانات الاعتماد عبر الأصول)، وتجميع متوازٍ محكوم (`1..=8` عمال) يغذّي `FfmpegMuxer` مباشرةً.
