# PUBLISH v20 «مراقبة الدومينات الشبيهة» — خطوات النشر (تتنفذ في جلسة نشر مجمّعة بحضور المالك)

> الحالة: **مبني ومختبَر محليًا فقط — لم يُنشر بعد** (حسب اتفاق العمل:
> النشرات بتتجمع وتتنفذ والمالك حاضر عشان بطاقات موافقة GitHub تيجي مرة واحدة).

## أولاً: تثبيت الـ workflows بالمتصفح على main (قبل الدمج — كالعادة)

ملفان (الموصّل مبيكتبش `.github/workflows/`):

| الملف | الحجم (بايت) | SHA-256 |
|---|---|---|
| `.github/workflows/scan.yml` (معدّل: وظيفة lookalike مخصصة + استبعادها من العامة + وصف الأدوات) | 129812 | `f44828f8bd7b7004eb89c5d3e4243aa2a1f2c9f3c1195280787ebf90f53054bd` |
| `.github/workflows/lookalike-watch.yml` (جديد: متابعة أسبوعية cron ‏`41 7 * * 3`) | 3662 | `b0f0d755efbabc503fbe02480ef6df936a85b7c5c8d4ea612f0fcfa7a111a0a5` |

## ثانيًا: حمولة الـ push (14 ملف — دفعة push واحدة)

| الملف | الحجم (بايت) | SHA-256 |
|---|---|---|
| `bot/bot.py` | 317794 | `190db8b8b6ee212369bb5315cc205e324b79eda1f85cc3851eccd28b1ac45bd4` |
| `scanner/lookalike_check.py` (جديد) | 20845 | `93262ff515f0ab3270176288b585be23bcf2cb433c2926453bd6240971fc2efd` |
| `scanner/lookalike_track.py` (جديد) | 7173 | `c0af9164f11e27725d0f13c632d51eb3d7280d9dde421cb5f1aca5c6dbcc6e87` |
| `tests/test_v20.py` (جديد) | 26704 | `dc779d6e6daccd14be5768e3984a4be53246d70732bd5c71c8693205f32e976e` |
| `tests/test_v19.py` (تكييف موثّق) | 23853 | `6c065cf143edd02ea0c51c9bbf5560cb0a4839611c291d6c5758c238fa39b435` |
| `tests/test_v5.py` (تكييف موثّق) | 15000 | `a3e8cb66e270310259a721b2517ead1d54d99cac4da34a8117c23f17f29d8ad6` |
| `tests/test_v4.py` (تكييف موثّق) | 25637 | `93569cf5d0674921c1d30ec8b0bdea12eec3a70fbdfd9947095c72f1737a835c` |
| `tests/test_v14.py` (تكييف موثّق) | 23823 | `10744b92cf72b13a6c3e93549e93c8711aeab2480b9897ac674d5ffb6839d382` |
| `tests/samples/doh_a_google_com.json` (جديد) | 516 | `bd48bd56daad8c260e806f0d941d4cb3387f60712cfa0228043a2da9ba01751e` |
| `tests/samples/doh_mx_google_com.json` (جديد) | 192 | `1300f91b49529e8a0a3c1613ec66fbb1c3948ffbe5bc97e90e5ff765768a8651` |
| `tests/samples/doh_nxdomain.json` (جديد) | 257 | `10b30b7f66e024e644abe531ba2696cbcdd8240248486fe2e9b58244` |
| `tests/samples/dnstwist_gen_example_com.json` (جديد) | 4168 | `8db2c14db1f8479542636db320b4ab33e647b6710a2377c09501381f3eab15bb` |
| `TESTS-V20.md` | 13343 | `6efdfe2c01d4dc51a3682fa0195a8368020f8b06215f936cc4721ee91aeede03` |
| `PUBLISH-V20.md` | (self) | (self) |

(الجدول 14 صفًا بما فيهم ‏PUBLISH-V20.md نفسه = 14 ملف في الدفعة.)

## خطوات النشر

1. تثبيت ملفي الـ workflows على main بالمتصفح (الجدول الأول) — scan.yml
   بيتبدّل وlookalike-watch.yml بيتنشئ، والتحقق من SHA-256 بعد الرفع.
2. إنشاء فرع `feat/lookalike-watch-v20` من main الحالي ودفعة push **واحدة**
   للملفات الـ 14 (push-files).
3. تحقق واحد على مستوى الشجرة (directory listing + مقارنة SHA-256
   لـ bot.py وlookalike_check.py وlookalike_track.py) — مش قراءات لكل ملف.
4. فتح PR من الفرع لـ main، التأكد إن الفرق = ملفات v20 بس (الـ workflows
   مش في الفرق — اتثبتت في الخطوة 1)، ثم الدمج.
5. التحقق من نشر Render التلقائي (deploy live) + الـ webhook (pending 0).
6. إعادة مزامنة أوامر تيليجرام: إضافة `lookalike` → **28 أمرًا** إجمالًا
   (الوصف: «🎭 مراقبة الدومينات الشبيهة — مين سجّل دومين شبه دومينك؟
   + تتبّع أسبوعي بتنبيه التسجيلات الجديدة»).
7. اختبار دخان حي من المالك:
   - من قسم المراقبة: بطاقة الشبيهات ← تشغيل ← `tuttosport.ly` ← تأكيد
     عادي → متوقع رسالة تشغيل + تقرير من الـ workflow بالشبيهات اللي
     بتحل فعليًا (أو «مفيش أي دومين شبيه بيحل فعليًا دلوقتي») — ودي
     كمان أول إثبات حي لزمن مجموعة dnstwist الكاملة على Actions.
   - ‏`/lookalike track tuttosport.ly` → متوقع إنشاء
     `lookalike-watch.json` على برانش intel-data بخط أساس التشغيلة.
   - تشغيل lookalike-watch يدويًا من تبويب Actions → متوقع خروج صامت
     (مفيش جديد) وحفظ الأساس المحدّث على intel-data.

## ملحوظات

- مفيش أسرار أو متغيرات بيئة جديدة — DoH علني من غير مفتاح، وdnstwist
  مفتوح المصدر بيتثبّت جوه التشغيلة مثبّت الإصدار، والتنبيهات بتستخدم
  `OWNER_CHAT_ID` الموجود من v12.
- الاختبارات: 21/21 ملف بكود خروج 0، 1860 سطر ✅ (خط أساس v19:
  20 ملف و1774) — التكييفات الأربعة (test_v5/v4/v14/v19) موثقة في
  TESTS-V20.md.
- الفحص DNS بس بالتصميم: مفيش أي زيارة HTTP لأي دومين شبيه في أي
  مسار (تشغيلة واحدة أو تتبّع).
