# PUBLISH-V3 — بيان حمولة فرع التوسعة v3 (للنشر اللاحق — لم يُنشر شيء)

## الفرع

- الاسم: `feat/tool-expansion-v3`
- مكدّس على: `feat/orchestrator-expansion` (فرع v2 — لازم يتنشر/يندمج الأول)
- رسالة الكوميت المقترحة:
  `Expansion v3: 22 more detection tools, RDAP/ASN enrichment, performance pass (parallel + cache + stage timings)`

## الحمولة (ملفات تُدفع عبر push-files زي v2)

| الملف | التغيير |
|---|---|
| `bot/bot.py` | أوضاع جديدة في القائمة (dnsrecon, harvester, cmseek, sslyze, corsy, mailsec, dnstwist, jsdeep, cloud) + مهلات زمنية + نص مساعدة محدّث (58 أداة) |
| `bot/explainers.json` | 26 مدخلة شرح جديدة (الإجمالي 63، `version: 3`) — 4 حقول مصرية + cvss + retest لكل نتيجة جديدة |
| `scanner/summarize.py` | 16 محوّل جديد + 6 جمعات + تصنيفات Confirmed/Potential للأنواع الجديدة + دمج jsdeep/cloud في الأوضاع المدمجة + أقسام التقرير بتستهلك RDAP/ASN و HARVEST و CMSEEK و SSLYZE |
| `scanner/enrich.py` | **جديد** — إثراء RDAP (rdap.org) + ASN/geo (ip-api.com)، مجاني، تدهور رشيق، مكتبة قياسية بس |
| `tests/test_v3.py` | **جديد** — 90 فحص |
| `tests/samples/` (23 ملف جديد) | عيّنات v3: sslyze, corsy, arjun, subjs, linkfinder, secretfinder, cmseek, graphqlcop, bandit, pipaudit, hadolint, shellcheck, trufflehog, checkov, cloudenum, checkdmarc, checkdmarc-ok, dnsrecon, harvester, paramspider, s3scanner, crlfuzz, dnstwist |
| `TESTS-V3.md` | **جديد** — الأدلة الكاملة + حالة كل أداة + قسم الأداء + تدقيق المجانية |

## ملف الـ workflow — طريق المتصفح فقط

- `.github/workflows/scan.yml` **لازم** يتركّب على الفرع عبر جلسة متصفح بحساب المالك
  (GitHub App مفيهوش صلاحية Workflows — 403 مؤكد من v1/v2).
- التغييرات فيه: أوضاع جديدة + أوامر 22 أداة + إثراء + **حزمة الأداء**
  (خطوتا actions/cache + توازي job الكود + ضبط سرعات + توقيتات مراحل في المانيفست).

## مستبعد من الحمولة عمداً

- `README.md` — نسخة main الإنجليزية المصقولة بتفضل زي ما هي (الفرع مبني على أساس أقدم؛
  التسوية عند الدمج).
- أي ملفات `__pycache__` (متجاهلة بـ .gitignore أصلاً).

## قواعد ثابتة مطبقة في v3

- **المجانية الكاملة** (حكم المالك 2026-11-28 21:20 EET): كل الأدوات مفتوحة المصدر،
  كل الخدمات مجانية من غير مفاتيح مدفوعة (rdap.org / ip-api.com)، مصادر theHarvester
  الـ 18 كلهم keyless وتم إسقاط المصادر المدفوعة من القائمة، الاستضافة على الطبقات
  المجانية (GitHub Actions + Render free). أي مرشح مستقبلي بيحتاج دفع = يُسقَط ويتوثق.
- **السرعة أولوية قصوى** (21:22 EET): توازي + كاش + ضبط تزامن + بوابات شروط + قياس
  مراحل في المانيفست — التفاصيل في TESTS-V3.md قسم «الأداء».
- الحدود الثابتة: كشف وتقييم وشرح بس؛ مفيش sqlmap/hydra/metasploit/hashcat/john؛
  مفيش تنزيل محتوى حساس (S3Scanner فحص أذونات بس، من غير dump ومن غير العلم الخطير)؛
  قيم الأسرار مش بتتطبع ولا بتتخزن (الخام بيتمسح بعد التحويل)؛ OpenVAS SKIPPED-by-design.
- مفيش حذف أو تعطيل لأي أداة أو دالة من v1/v2.

## التحقق قبل النشر (اتعمل محلياً)

- الاختبارات: 70 (v1) + 91 (v2) + 90 (v3) = **251/251 ✅**
- YAML + `bash -n` لكل بلوكات التشغيل + `ast.parse` لكل ملفات بايثون.
- بعد الدفع: إعادة قراءة كل ملف ومقارنة SHA-256 زي v2 بالظبط، وبعدين PR لـ main
  (الدمج قرار المالك).
