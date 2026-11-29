# PUBLISH-V11 — تعليمات نشر v11 «تقرير PDF»

## الفرع والهدف

- **الفرع الجديد**: `feat/pdf-report-v11`
- **مكدّس على**: `feat/my-numbers-v10` (رأس v10 — بعده يُعاد توجيه
  الـ PR لـ `main` زي النمط المعتاد)
- **مفيش أي تعديل في `.github/workflows/scan.yml`** — الـ PDF
  بيتبني جوه خطوة التلخيص الحالية وبيترفع مع `out/` تلقائيًا.
  **مفيش خطوة تركيب متصفح مطلوبة في v11.**

## ⚠️ تنبيه ملفات ثنائية (binary) — اقرأ قبل الدفع

الحمولة فيها **4 ملفات خطوط TTF ثنائية** (~1.36MB) تحت
`scanner/fonts/`. أدوات الدفع النصية (push-files) بتقرأ UTF-8
وهتخرب الملفات دي لو اتدفعت كنص. لازم تتدفع بمسار آمن للثنائيات
(رفع ملفات من واجهة GitHub زي ما اتعمل في تركيب scan.yml في v10،
أو Git Data API blobs بـ base64 لو متاحة)، وبعد الدفع **اتحقق من
بصمات SHA-256 اللي تحت حرفيًا** — أي اختلاف = الملف وصل بايظ
ومينفعش الدمج قبل إصلاحه. الخطوط مش اختيارية: من غيرها أو بتلفها
الـ PDF مش هيتولّد (وهيتخطّى بهدوء — فالتحقق بالبصمة هو الضمان
الوحيد إن الميزة هتشتغل فعليًا بعد الدمج).

## ملفات الحمولة (11 ملف)

| # | الملف | الحالة | SHA-256 |
|---|---|---|---|
| 1 | `bot/bot.py` | معدّل | `d82c5fb44db3b5f94c665e0d22e6abb81a81ca3e57422ad1d8d4dbb0bc9709a7` |
| 2 | `scanner/summarize.py` | معدّل | `29de12e792e4a72e3ea54ed0810206f9d9dfef210842c57b20f1671a44d455ce` |
| 3 | `scanner/pdfreport.py` | جديد | `52714d7b8d2a961c8d97fde88bfc07f74061ac7d775d6661f27df67968597f7d` |
| 4 | `scanner/fonts/NotoNaskhArabic-Regular.ttf` | جديد (binary) | `8c67eaa2f0086872628fc3f7f760386f83c8be5c5e9a1ba3a38891237b2ac7cb` |
| 5 | `scanner/fonts/NotoNaskhArabic-Bold.ttf` | جديد (binary) | `b5cbcb561b4b540ff11d7b6934577dbbbbb9e1d152d47f6f31f19176d58ff39c` |
| 6 | `scanner/fonts/NotoSans-Regular.ttf` | جديد (binary) | `89c3c497f618fdaa0b2d1e98fef93582f28c71debd2c4a8cdf41f190ced2909d` |
| 7 | `scanner/fonts/NotoSans-Bold.ttf` | جديد (binary) | `e83493c945848ecd4a9ad0f6d19164541a0d3e23a9c952304a00a46e00272ac5` |
| 8 | `scanner/fonts/FONTS-NOTICE.md` | جديد | `a80faf68e7d85bdc11a4c14c3ffdee83e276bdde8d9ed5223e9902dbbb28aab8` |
| 9 | `tests/test_v11.py` | جديد | `20b33da43a40926b9640beb4621a1609c2437ea3f6b318065b719b13b9754ba7` |
| 10 | `TESTS-V11.md` | جديد | `b3c918eea33e2a3b908741c38b9f7e092c69f09ed249abf6ac206d108074ae17` |
| 11 | `PUBLISH-V11.md` | جديد (الملف ده) | — (بيتولّد بعد كتابة الجدول) |

ملفات الإثبات `proof/report-tuttosport.pdf` و`proof/report-numbers.pdf`
موجودة في الشجرة المحلية للتوثيق بس — **مش جزء من الحمولة**
(بتتولّد من البيانات في أي وقت).

## ملخص التغييرات

- `bot/bot.py` (+61 سطر تقريبًا): `run_files` بيقرأ `report.pdf`
  من الـ artifact؛ معالج كولباك `pdf:<run>` ودالة
  `send_report_pdf` (تنزيل آمن بنمط v9 + إرسال مستند باسم
  `report-<الهدف>.pdf` + رد صريح للتشغيلات القديمة + رسالة سبب
  عند الفشل)؛ زرار «📄 تقرير PDF» في صفحات النتائج والشرح؛
  رسالة زرار PDF بعد مستند التقرير في `/report`.
- `scanner/summarize.py` (+204 أسطر تقريبًا): باني كتل PDF
  (`build_pdf_blocks` + `build_numbers_pdf_blocks` +
  `_pdf_blocks_from_ar_text` + `_write_pdf` المتحمّل) وتوصيله في
  `main()` و`main_numbers()` بعد كتابة explained.txt — باقي
  المخرجات من غير أي تغيير.
- `scanner/pdfreport.py` (جديد، 341 سطر): مولّد PDF عربي مستقل —
  تحميل كسول لحزمة fpdf2/arabic-reshaper/python-bidi مع تثبيت
  pip تلقائي مرة واحدة عند غيابها (مفيش تعديل workflow)،
  تكسير يدوي على حدود الكلمات، تقسيم مقاطع عربي/لاتيني يدوي
  (من غير fallback fonts بتاعة fpdf2 — فيها عطل موثّق في
  TESTS-V11.md)، فوتر مرقّم باسم مستعار رقمي.
- `scanner/fonts/` (جديد): خطوط Noto Naskh Arabic وNoto Sans
  (Regular+Bold) بترخيص OFL-1.1 + ملف إشعار الترخيص.

## التحقق بعد النشر (قبل الدمج)

1. بصمات الملفات الـ 11 مطابقة للجدول (والخطوط بالذات).
2. تشغيل `python3 tests/test_v11.py` على الفرع — الكل أخضر
   (فحوصات التوليد بتتخطى بصراحة لو الحزمة مش في مفسر الـ CI
   المحلي؛ الإثبات الكامل في TESTS-V11.md).
3. بعد الدمج والنشر على Render: أول فحص فعلي → زرار «📄 تقرير
   PDF» في صفحات النتائج بيبعت مستند PDF سليم (اختبار دخان المالك).
