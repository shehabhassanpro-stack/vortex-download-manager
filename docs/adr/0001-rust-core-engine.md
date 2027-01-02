# ADR-001: استخدام Rust (Edition 2024) للمحرك والمكونات الأصلية

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
محرك Vortex يتعامل مع مدخلات شبكية غير موثوقة، اتصالات متوازية بسرعات تصل إلى 10 Gbps، وعمليات قرص منخفضة المستوى، مع ميزانية ذاكرة صارمة (< 60 MB في الخلفية) وهدف دعم Windows ثم macOS وLinux (`Phase 4`).

## Decision Drivers
- أمان الذاكرة (منع Buffer Overflows وUse-After-Free وData Races).
- أداء أصلي (Native) بدون توقفات Garbage Collector.
- استهلاك منخفض جداً للذاكرة وحجم تنفيذي صغير.
- منظومة Async وشبكات ناضجة (`Tokio`, `hyper`, `rustls`، ولاحقاً `quinn` في `Phase 3`).

## Considered Options
1. **Rust (Edition 2024) + Tokio** — أداء C++، أمان ذاكرة وقت الترجمة، بدون GC، متعدد المنصات، تكامل ممتاز مع Tauri.
2. **C++23** — أداء مماثل، لكن ~70% من الثغرات الحرجة ناتجة عن أخطاء الذاكرة، وإدارة الاعتماديات وبناء متعدد المنصات أعقد.
3. **Go** — سريع التطوير، لكن الـ GC يستهلك ذاكرة أعلى ويضيف تأخيراً في المسار الساخن، والتكامل مع Win32/WebView أقل سلاسة.
4. **C# / .NET** — ممتاز على Windows فقط، لكن الـ Runtime أكبر حجماً ومرتبط بـ GC.

## Decision
اعتماد **Rust (Edition 2024 | MSRV `1.100` | Pinned `1.100.0`)** كلغة وحيدة للـ `17` عضواً في Cargo Workspace (`14` production crates/binaries عبر `crates/*`, `apps/bridge`, `apps/desktop/src-tauri` + `3` أدوات هندسية `tools/{arch-check,test-lab,bench}`، وإضافةً إلى `apps/cli` المخططة لـ `(Phase 3)`).

## Consequences
- **إيجابيات:** صفر ثغرات ذاكرية في الكود الآمن، استهلاك RAM منخفض (~15–25 MB للـ Core)، حزم تنفيذية مستقلة بدون Runtime خارجي (`vortex-bridge.exe` بحجم `701.50 KiB` / `718 KB`).
- **سلبيات ومقايضات:** أزمنة بناء (Compile times) أطول نسبياً — نُخففها بتقسيم الـ Workspace لـ Crates صغيرة واستخدام `sccache` و`cargo-nextest`.
- **التحقق والفرض:** مثبت بدقة في `rust-toolchain.toml` (`channel = "1.100.0"`) و`Cargo.toml` (`edition = "2024"`, `rust-version = "1.100"`) مع فحص تطابق MSRV الآلي و`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` و`cargo run -p vortex-arch-check --locked` في CI (`.github/workflows/ci.yml`).
