# PUBLISH-V4 — خطة نشر توسيعة v4

## الفرع

- فرع جديد: `feat/tool-expansion-v4` **مبني فوق** `feat/tool-expansion-v3`
  (stacked — مش فوق main)، بنفس أسلوب v2/v3.
- النشر عبر أدوات GitHub connector (`push-files`) للملفات النصية، مع تحقق
  SHA-256 لكل ملف بعد الرفع زي ما اتعمل في v2/v3.
- **`README.md` مستبعد من الحمولة** (بيفضل بصيغته الإنجليزية المصقولة على main).
- **`.github/workflows/scan.yml` بيتركب عبر جلسة المتصفح** (مسار GitHub web
  editor بحساب المالك) — كتابة الـ API على مسارات workflows محظورة 403
  بصلاحيات GitHub App الحالية، زي v1/v2/v3 بالظبط.

## الحمولة (ملفات اتغيرت/اتضافت عن شجرة v3)

| الملف | الحالة |
|---|---|
| `bot/bot.py` | اتعدّل: أدوات reconx/masscan/watch في القائمة، وضع identity كامل (`/identity` + `start_identity_scan` + اعتماد بالإقرار + إعادة فحص)، `/watch`، مهلات جديدة، HELP موسّع |
| `bot/explainers.json` | اتعدّل: 63 ← 87 شارحاً (24 جديداً + توسيع matches لشارحات قديمة) |
| `scanner/summarize.py` | اتعدّل: ~31 محوّلاً و~22 جامعاً جديداً + تسجيلاتهم + أوضاع collect جديدة (reconx/identity/watch) + تصنيفات مؤكد/محتمل موسّعة |
| `scanner/iamprep.py` | **جديد**: تحضير auth-details لـ Cloudsplaining/Parliament من سياسات IAM في الريبو |
| `scanner/policies/dockerfile.rego` | **جديد**: سياسة Conftest للـ Dockerfile |
| `scanner/policies/kubernetes.rego` | **جديد**: سياسة Conftest لـ Kubernetes |
| `scanner/policies/cfn.guard` | **جديد**: قواعد cfn-guard لـ CloudFormation |
| `scanner/rules/basic.yar` | **جديد**: قواعد YARA مدمجة صغيرة (EICAR + مفاتيح خاصة + PE مدمج) |
| `.github/workflows/scan.yml` | اتعدّل (**عبر المتصفح**): 4 وظايف (scan/code/identity/watch)، أوامر v4 كلها ببوابات صارمة، مفاتيح كاش v4، دمج أقسام موسّع |
| `tests/test_v4.py` | **جديد**: 103 فحوص |
| `tests/samples/*` | **اتوسّع**: عيّنات v4 (حقيقية + موثّقة موسومة) |
| `tests/test_v2.py` / `tests/test_v3.py` | تعديلان بنيويان موثقان (عدد الوظايف/الكاش) |
| `TESTS-V4.md` | **جديد**: أدلة التوصيل الكاملة + المسقّطات بأسبابها |
| `PUBLISH-V4.md` | هذا الملف |

## التحقق قبل أي نشر

- الأجنحة الأربعة خضراء محلياً: v1 ‏70/70 + v2 ‏91/91 + v3 ‏90/90 + v4 ‏103/103.
- الـ workflow: YAML سليم + `bash -n` على كل كتل `run:` الـ 16 ناجح.
- `bot.py` و`summarize.py` و`iamprep.py`: تحليل AST سليم + تحميل فعلي ناجح.

## ترتيب النشر المقترح

1. إنشاء الفرع `feat/tool-expansion-v4` من رأس `feat/tool-expansion-v3`.
2. رفع الحمولة بـ push-files (من غير scan.yml وREADME) + تحقق SHA-256.
3. تركيب scan.yml عبر المتصفح على الفرع نفسه.
4. فتح PR فوق PR بتاع v3 (stacked) — الدمج قرار المالك، وورا إثبات حي
   (أول /reconx و/identity و/watch و/code على هدف حقيقي).
