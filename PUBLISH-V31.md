# PUBLISH-V31 — نشر «مراقبة اسمي»

الحالة: مبني ومختبَر محليًا (32/32 ملف، 2357 ✅ بعدّ بيئة
البناء — انظر TESTS-V31.md) — **مش منشور**. النشر بيتم في
جلسة الموافقات المجمّعة مع باقي النسخ الجاهزة، من أحدث
شجرة تراكمية مقابل main الحالي وقتها.

## الحمولة (push واحد مجمّع)

| الملف | الحالة | SHA-256 |
|---|---|---|
| `bot/bot.py` | معدّل | `ac08696f3bc024300a05243a9cda0305fffd256cc292ad9d585619bd751946fa` |
| `scanner/name_track.py` | جديد | `2042ff6fa256b49dd94fd8c8de70a72ce7308637579b8a3cc1cd05dbffde6523` |
| `.github/workflows/scan.yml` | معدّل | `8f7872062580f067d5605a4f985775e767e73db3ddd78604cb3b6b5373d092ca` |
| `.github/workflows/namewatch-weekly.yml` | جديد | `b62ebc3499c36bac1fb674b35030e517a75827413c79be6aded709e94c04714f` |
| `tests/test_v31.py` | جديد | `c63b32cd4a4fb1ee82cb4db2810fea8ce28500e70009d06912520ee28ef47304` |
| `tests/test_v4.py` | معدّل (تكييف موثق) | `340c00bc598cd8d6e83c7861d3da2dd2fc037e1a39bd8e305cd38001e16b7d3d` |
| `tests/test_v14.py` | معدّل (تكييف موثق) | `7974e3ad7be1500e6f1354951f094ccd3b1538950f637245d7698400c2fcc01d` |
| `tests/test_v19.py` | معدّل (تكييف موثق) | `fa4f982b6bbfb03adfe3974454dac6b04332369fe2bc146f7d9735ccdc8bae71` |
| `tests/test_v20.py` | معدّل (تكييف موثق) | `7eb10e2b91baeca3a46d51d631aa87e238794e4cec0d1d72e6749d06f11e6eba` |
| `tests/test_v24.py` | معدّل (تكييف موثق) | `4ff8c46585dbed77c2715fb002c9ba4ea75b6cdf882c956d92405990e370bd62` |
| `tests/test_v29.py` | معدّل (تكييف موثق) | `7f11efc6192a5dc76f5f4f4ede269fa4fb5ca55fe19199780c401f596986b6` |
| `tests/samples/namewatch_gdelt_artlist.json` | جديد | `6406df67019c97ffdb0e49ff7d7d0da78b7eaed43a37524946da16b1639f970e` |
| `tests/samples/namewatch_gdelt_empty.json` | جديد | `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a` |
| `tests/samples/namewatch_gdelt_ratelimit.txt` | جديد | `44c03f8dd984184218c90dc7e64aed9e6e2d8b17426feb5aa7933b3c44df64c6` |
| `tests/samples/namewatch_ddg_results.html` | جديد | `f6fc49f6cc88be635a4083aa00ae55c52c3b8e315aa3449ef826d6ea8ae683ce` |
| `tests/samples/namewatch_ddg_challenge.html` | جديد | `13f812c3b1166725f9a43782e8672a5fec77d91c669dc20f252a58e09cb099de` |
| `TESTS-V31.md` | جديد | (بيتحسب وقت الدفع) |
| `PUBLISH-V31.md` | جديد | (بيتحسب وقت الدفع) |

**تثبيت workflow بالمتصفح مطلوب قبل الدمج** (اتنين المرة
دي): `scan.yml` المعدّل (وظيفة namewatch المخصصة)
و`namewatch-weekly.yml` الجديد — الاتنين لازم يبقوا على
main قبل دمج الـ PR، بنفس ترتيب الدفعات اللي فاتت (تثبيت
بالمتصفح الأول، وبعدين push الحمولة + PR + دمج). التثبيت
بالمتصفح خطوة parent — البنّاء هنا ملوش متصفح حي.

ملحوظة أسرار: مفيش سر جديد — المشغّل الأسبوعي بيستخدم
`TELEGRAM_TOKEN` و`OWNER_CHAT_ID` الموجودين، ووظيفة
التسجيل بتستخدم `SCAN_KEY` و`TELEGRAM_TOKEN` الموجودين.
مفيش أي مفتاح API للمصادر (GDELT وDDG من غير مفاتيح).

## خطوات النشر بالترتيب

1. تثبيت `scan.yml` و`namewatch-weekly.yml` على main
   بالمتصفح (Upload-files تحت تسجيل دخول المالك) والتحقق
   من الكوميتات.
2. دفع الحمولة فوق في **push-files واحد مجمّع** لفرع
   `feat/namewatch-v31` (من أحدث main).
3. التحقق من الشجرة بمقارنة blob hashes بقائمة الدليل
   (metadata بس — من غير قراءة محتوى ملف ملف).
4. فتح PR ودمجه في main (merge commit — اصطلاح الريبو).
5. التحقق من نشر Render (deploy live على كوميت الدمج)
   وسلامة الـ webhook (pending 0) بـ `tgbot2.py get-webhook`.
6. إعادة مزامنة أوامر تيليجرام: إضافة `namewatch` →
   **37 أمرًا** (36 الحالية + namewatch)، بوصف مصري:
   «مراقبة اسمي — تنبيه أسبوعي لو ذِكر علني جديد ظهر
   لاسمك في الأخبار والويب»، والتحقق بـ `get-commands`
   إن العدد 37.

## تجربة المالك بعد النشر (smoke)

1. `/namewatch` — المتوقع: رسالة المفهوم وطلب الصيغ
   (السقف 5 + المصادر + نطاق الصدق مكتوبين في الرسالة
   نفسها).
2. ابعت صيغ اسمك (سطر لكل صيغة) — المتوقع: عرض تأكيد
   بالصيغ اللي اتنضفت وزرار «📌 تأكيد + تتبّع الاسم».
3. دوس التأكيد — المتوقع: رسالة «اتشغل تسجيل مراقبة
   الاسم» وبعد دقيقة أو اتنين رسالة حالة التسجيل من
   الوظيفة فيها عدد الذِكر الحالي اللي اتزرع كأساس لكل
   اسم، وكوميت `name-watch.json` جديد على intel-data.
   **دي أول مرة GDELT بيرد حي من IP بتاعة Actions** —
   لو رسالة الحالة قالت المصادر مردتش لاسم معيّن، ده
   معناه الحجب/حد المعدل وصل لـ Actions كمان والاسم
   هيتزرع بصمت أول فحص ناجح (مش عطل في الكود).
4. من GitHub: شغّل `namewatch-weekly` يدويًا
   (workflow_dispatch) — المتوقع: صمت كامل (الأساس لسه
   مزروع) وكوميت تحديث الأساس على intel-data.
5. اختبار تنبيه اختياري: استنى ذِكر جديد حقيقي أو عدّل
   الأساس يدويًا على intel-data (شيل رابط واحد من
   `urls` بتاعة اسم) وشغّل الأسبوعي يدويًا — المتوقع:
   تنبيه «🔤 ذِكر جديد لاسمك» بالعنوان والمصدر والتاريخ
   والرابط للرابط اللي اتشال بس.
