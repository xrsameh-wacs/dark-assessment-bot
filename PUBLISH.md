# PUBLISH — قائمة النشر

المشروع جاهز في `~/workspace/assessment-bot-project/` ولسه **ما اتنشرش
حاجة منه** — القائمة دي لخطوة النشر نفسها.

## بتتنشر عن طريق كونكتور GitHub (ملفات نصية عادية)

| الملف | ملحوظة |
|---|---|
| `bot/bot.py` | البوت |
| `bot/explainers.json` | محرك الشرح (32 مدخل) |
| `scanner/summarize.py` | محرك الملخص والتقارير |
| `tests/test_local.py` | الاختبارات المحلية |
| `README.md` | التوثيق والإعداد |
| `TESTS.md` | إثباتات الاختبار |
| `PUBLISH.md` | الملف ده |
| `render.yaml` | إعداد Render |
| `.gitignore` | استبعاد bot.db وملفات الكاش |

## بتتنشر من متصفح GitHub نفسه (مسار المتصفح فقط)

| الملف | السبب |
|---|---|
| `.github/workflows/scan.yml` | صلاحيات GitHub App بتاعة الكونكتور ما فيهاش كتابة على مسارات `.github/workflows/` (بتفشل 403) — بيتحط من واجهة GitHub الويب تحت حساب المالك، زي ما اتعمل قبل كده في مشاريع البوت. |

## خطوات يدوية بعد النشر (مش ملفات)

1. أسرار الريبو (Settings → Secrets and variables → Actions):
   `SCAN_KEY` (قيمة عشوائية طويلة)، `TELEGRAM_TOKEN` (توكن البوت)،
   و`WPSCAN_API_TOKEN` (اختياري).
2. Fine-grained PAT بصلاحية Actions Read/Write على الريبو → بيتحط
   في بيئة Render باسم `GH_ACTIONS_TOKEN`.
3. خدمة Render من `render.yaml` + المتغيرات اللي في README
   (منها `WEBHOOK_URL` بعد أول نشر + redeploy).
4. أول تجربة حية: `/approve` لدومين مملوك ثم `/fullscan` — ودي
   الإثبات النهائي end-to-end (dispatch موقّع → workflow → رسالة
   مصرية متصفحه + report_ar.txt).

## ممنوعات النشر

- مفيش `bot.db` في المشروع أصلاً (بتتولد وقت التشغيل ومتستبعدة
  في `.gitignore`).
- مفيش أي أسرار أو توكنات جوه أي ملف — كلها من البيئة/الأسرار بس.
