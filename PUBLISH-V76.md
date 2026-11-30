# نشر v76 — تعميق فحص الويب في الفحص الشامل

الإصدار التاني في سلسلة «الفحص الشامل لأقصى حد». الأوامر لسه 73.

## اللي اتغير

### كود (push عادي)
- `scanner/header_audit.py` (جديد): تدقيق ترويسات/كوكيز معمّق من
  dump بتاع `curl -sI` — ترويسات الحماية الغايبة (HSTS/CSP/XFO/
  XCTO/Referrer/Permissions)، أعلام الكوكيز (**الاسم بس — القيمة
  ما بتتقراش ولا بتتكتب أبدًا**)، وكشف إصدارات Server/X-Powered-By.
  سطوره مصممة تطابق مداخل الشرح المؤكدة الموجودة أصلًا.
- `scanner/summarize.py`: جرابران جداد `webexposure` (سطور
  EXPOSED) و`headeraudit` (سطور HEADER/COOKIE) + قيداهما في
  GRABBERS، وإضافة `env-file-exposure` و`git-exposure`
  و`referrer-policy-missing` لـ CONFIG_CONFIRMED_IDS (وجود موثّق
  برد الخادم نفسه).
- `bot/explainers.json`: 3 شروحات جديدة (env-file-exposure
  وgit-exposure **قبل** sensitive-paths العام لأنهما أخص،
  وreferrer-policy-missing).

### workflow (⚠️ محضّر — `workflows-prepared/scan.yml` تراكمي فوق v75)
- **Nuclei بتغطية مجموعات كاملة**: لو شجرة القوالب المخزنة فيها
  المجموعات، التشغيلة بتتقيّد بـ http/cves + http/vulnerabilities
  + http/exposures + http/misconfiguration + http/technologies
  + http/exposed-panels + ssl + dns + network (وtoken-spray
  مستبعد صراحة — بره النطاق الدفاعي). لو المجموعات مش متاحة
  بيقع للتشغيل الافتراضي زي ما هو.
- مرحلة **webexposure**: فحص وجود بالحالة+الحجم بس لمسارات
  /.git/HEAD و/.git/config و/.env وswagger/openapi وapi-docs
  (مقارنة بخط أساس عشوائي ضد صفحات الـ SPA الوهمية) — **المحتوى
  ما بيتنزّلش ولا بيتقرا أبدًا** (`-o /dev/null`).
- مرحلة **headeraudit**: بتبني الـ dump من الأبيكس (http+https)
  وبتشغّل header_audit.py.
- **ffuf واعي بالتقنية**: امتدادات PHP (.php/.bak/.old/.zip/
  .txt/.sql) لما الاستطلاع يبين مكدّس PHP، وكلمات ووردبريس
  إضافية لما الموقع WP.

### اختبارات
- `tests/test_v76.py` (جديد، 26 فحصًا) + فيكستشرات:
  headers-dump.txt (صيغة curl -sI)، webexposure-sec.txt،
  nuclei-groups.txt + عينة CMSeeK الحقيقية من tests/samples.
- الطقم الكامل على شجرة v76: **77/77 PASS** (سيُحدّث الرقم بعد
  اكتمال التشغيلة — خط الأساس v75 كان 76/76).

## الإثبات الحي بعد النشر

1. `/fullscan` على موقع فيه .git أو .env مكشوف فعلًا (موقع
   المالك التجريبي) → بند EXPOSED بيظهر مؤكد بشرحه المخصص،
   والمحتوى نفسه مش بيظهر في أي حتة من التقرير.
2. موقع من غير CSP/HSTS → بنود headeraudit بتظهر مؤكدة
   بأسماء الكوكيز بس (من غير قيم).
3. تقرير nuclei لازم يورّي نتائج من مجموعات غير افتراضية
   (exposed-panels / dns / ssl) على موقع ينطبق عليه.
4. موقع ووردبريس → قائمة ffuf فيها مسارات wp-content وكلمات
   WP الإضافية (باينة في سطر ffuf الافتتاحي بعدد الكلمات).
