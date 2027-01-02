# ADR-013: اعتماد ترخيص GNU GPL-3.0-or-later مع استراتيجية توافق الإضافات

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
نريد ترخيصاً يحفظ حقوق المؤلف الأصلية وبراءات الاختراع، ويضمن قانونياً أن يظل Vortex وأي نسخة معدّلة منه **مجانيين ومفتوحي المصدر للأبد**، مع مراعاة التوزيع المستقبلي على جميع المنصات بما فيها macOS وSafari في `Phase 4`.

## Decision Drivers
- Strong Copyleft يمنع الشركات من إغلاق الكود وبيعه.
- توافق كامل مع مكتبات Rust/JS (`Apache-2.0`, `MIT`, `MPL-2.0`) واستبعاد التراخيص المتعارضة مثل `OpenSSL` و`CDLA-Permissive-2.0`.
- خطة قانونية نظيفة لـ macOS وإضافات المتصفحات مستقبلاً وتوافق صارم لبناء FFmpeg المصغّر (`tools/ffmpeg-min-build/`).

## Considered Options
1. **`GPL-3.0-or-later` للمحرك والتطبيق المكتبي والـ Bridge (ولاحقاً `apps/cli` في `Phase 3`)**، مع:
   - توزيع macOS عبر حزمة موقّعة وموثّقة من Apple (**Notarized `.dmg` + Homebrew Cask**) خارج Mac App Store (قانوني 100% مع GPLv3 مثل OBS وBlender) في `Phase 4`.
   - ترخيص مزدوج متوافق لمجلد إضافة المتصفح الرقيق `extension/` (`MPL-2.0 OR GPL-3.0-or-later` في `extension/LICENSE`) بحيث يبقى مفتوح المصدر ومجانياً للأبد، مع إبقاء الباب مفتوحاً قانونياً لتغليف Safari Web Extension إذا لزم الأمر مستقبلاً (كونه يتواصل مع المحرك كعملية منفصلة عبر stdio JSON قياسي).
2. **`MIT` / `Apache-2.0` بالكامل** — يسمح بنسخ تجارية مغلقة المصدر (مرفوض).

## Decision
اعتماد **`GPL-3.0-or-later`** للمشروع (`LICENSE` و`Cargo.toml`)، وترخيص مجلد `extension/` بـ `MPL-2.0 OR GPL-3.0-or-later` (`extension/LICENSE`)، وتقييد بناء `tools/ffmpeg-min-build/` بـ `--enable-gpl --enable-version3` وحزم إشعارات GPLv3 + LAME LGPLv2.1 + Opus BSD-3 وحزم المصدر المقابل (CCS) مع حظر قاطع لـ `--enable-nonfree`.

## Consequences
- **إيجابيات:** حماية حديدية للمجانية وحقوق المؤلف، مع صفر عوائق قانونية في كل متاجر الإضافات ومنصات التشغيل.
- **سلبيات ومقايضات:** لا يوجد — `MPL-2.0` متوافق رسمياً مع `GPL-3.0-or-later` باتجاه واحد يحمي المحرك بالكامل.
- **التحقق والفرض:** ملف `deny.toml` المحصَّن (`0` `"OpenSSL"` و`0` `"CDLA-Permissive-2.0"`, `all-features = true`, `yanked = "deny"`, `unsound = "all"`, `unused-allowed-license = "deny"`) عبر `cargo deny check advisories licenses bans sources` + بوابة **`tools/ffmpeg-min-build/verify-gpl-compliance.ps1`** المُشغَّلة إلزامياً في `.github/workflows/ci.yml` و`security.yml` و`just ci`.
