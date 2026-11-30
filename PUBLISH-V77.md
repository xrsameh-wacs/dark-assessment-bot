# نشر v77 — أمان الدومين والبنية جوه الفحص الشامل

الإصدار التالت في سلسلة «الفحص الشامل لأقصى حد». الأوامر لسه 73،
ووضع /exposure المستقل زي ما هو بالحرف — اللي اتغير إن محركه بقى
بيشتغل كمان جوه /fullscan.

## اللي اتغير

### كود (push عادي)
- `scanner/summarize.py`:
  - محوّل جديد `convert_exposurecheck`: بيقرا status.txt بصيغة
    `exposure_check.build_status` الحقيقية وبيطلع سطور
    DANGLING/CLOUDLIST القانونية من العناوين الموثّقة بس —
    الملاحظات (ℹ️) مش نتائج وبتتساب، وجسم الشرح بيتبدل بشرح
    summarize الموحد.
  - جرابر `grab_exposurecheck` + قيده في GRABBERS.
  - `dangling-cname` و`cloud-listing-public` اتضافوا لـ
    CONFIG_CONFIRMED_IDS (وقائع DNS/رد خدمة موثّقة من المحرك).
- `bot/explainers.json`: شرحان جداد (dangling-cname و
  cloud-listing-public — CVSS 7.5 لكل منهما).
- أمان البريد/DNS (SPF/DMARC/DKIM/DNSSEC/CAA) كان داخل الشامل
  أصلًا عبر mailsec (checkdmarc) وzdns وtrustymail — v77 أثبته
  باختبارات على العينات الحقيقية بدل ما يكرر المنطق: DNSSEC off
  بيتصنف مؤكد، سطور check-error بتتصفى (فشل الفحص مش غياب
  سجل)، والحالات السليمة (SPF valid/DNSSEC on) ما بتتحولش
  نتائج.

### workflow (⚠️ محضّر — `workflows-prepared/scan.yml` تراكمي)
- مرحلة **exposurecheck** جديدة في المرحلة 4 من الفحص الشامل
  (بالتوازي مع اكتشاف المحتوى): بتشغّل `exposure_check.py`
  نفسه على الدومين وبتحوّل نتيجته لقسم في التقرير الموحد.
  الكشف وجود/حالة بس — مفيش تنزيل أي محتوى حاوية (نفس حد v48).

### اختبارات
- `tests/test_v77.py` (جديد، 18 فحصًا) + فيكستشرات
  exposure-status.txt وexposure-status-clean.txt **متولّدة من
  `build_status` بتاعة المحرك نفسه** (صيغة حقيقية بالتعريف) +
  عينات checkdmarc الحقيقية من tests/samples.
- الطقم الكامل على شجرة v77: **78/78 PASS** (يُحدّث بعد اكتمال
  التشغيلة؛ خط الأساس v76 كان 77/77).

## الإثبات الحي بعد النشر

1. `/fullscan` على دومين فيه نطاق فرعي متدلّي معروف → بند
   DANGLING بيظهر مؤكد في الرسالة والتقرير بشرح الاستيلاء.
2. `/fullscan` على دومين نضيف → قسم exposurecheck بيطلع فاضي
   (سطر الحالة بيتصفى) ومفيش أي نتيجة وهمية.
3. `/exposure` المستقل على نفس الدومين لازم يفضل يرد بنفس
   رسالته المشروحة زي قبل v77 بالظبط (مفيش تغيير سلوك).
4. دومين من غير DNSSEC → بند dnssec-off المؤكد بيظهر من قسم
   mailsec جوه الشامل.
