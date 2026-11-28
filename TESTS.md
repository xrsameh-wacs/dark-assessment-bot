# TESTS — إثباتات الاختبار المحلي

التشغيل: `python3 tests/test_local.py` — النتيجة النهائية: **كل الفحوصات
عدّت (exit code 0)**. الاختبارات معالجة نصوص بس: مفيش كود من أي ريبو
تاني اتنفذ، والمحاكاة اتعملت على ملف فحص حقيقي
(`full-tuttosport.ly-08fb8532.txt` — تشغيلة fullscan فعلية على tuttosport.ly).

## 1) سلامة البناء والسطح الآمن

- ✅ `ast.parse` لـ `bot/bot.py` و `scanner/summarize.py` — سليم.
- ✅ الملفين خاليين تماماً من `subprocess` و `os.system` و `popen` —
  البوت والمحرك معالجة نصوص وشبكة بس، مفيش تنفيذ أوامر نظام.
- ✅ `yaml.safe_load` للـ workflow — سليم. والـ inputs بالظبط:
  `tool, domain, chat, ts, sig`.
- ✅ أنماط مثبتة موجودة في الـ workflow: صورة
  `ghcr.io/testssl/testssl.sh:3.2`، و`--enumerate vp,vt,cb,dbe` لـ
  WPScan، وتدقيق `openssl dgst -sha256 -hmac`، و`upload-artifact@v4`،
  وأزرار `pg:` و`rs:`.
- ✅ الـ workflow خالي من: sqlmap, hydra, metasploit, hashcat, john,
  msfvenom. وكلمة bruteforce الوحيدة فيه داخل قائمة استبعاد قوالب
  Nuclei: `-etags dos,fuzz,intrusive,bruteforce,dast` (فحص إيجابي منفصل
  بيأكد وجود الاستبعاد).

## 2) تغطية محرك الشرح على تنبيهات ZAP حقيقية — 21/21

اتستخرجت التنبيهات من جدول `## Alerts` في قسم ZAP بالملف الحقيقي
(21 نوع تنبيه)، وكل واحد اتطابق مع شرح:

| تنبيه ZAP الحقيقي | الشرح المطابق |
|---|---|
| PII Disclosure (High) | pii-disclosure |
| Absence of Anti-CSRF Tokens | csrf-missing |
| CSP: Failure to Define Directive with No Fallback | csp-weak |
| CSP: Wildcard Directive | csp-weak |
| CSP: script-src unsafe-inline | csp-unsafe-inline |
| CSP: style-src unsafe-inline | csp-unsafe-inline |
| Content Security Policy (CSP) Header Not Set | csp-missing |
| Sub Resource Integrity Attribute Missing | sri-missing |
| Cookie No HttpOnly Flag | cookie-httponly |
| Cookie Without Secure Flag | cookie-secure |
| Cross-Domain JavaScript Source File Inclusion | cross-domain-js |
| Cross-Origin-Embedder-Policy Header Missing or Invalid | cross-origin-policies |
| Cross-Origin-Opener-Policy Header Missing or Invalid | cross-origin-policies |
| Cross-Origin-Resource-Policy Header Missing or Invalid | cross-origin-policies |
| Permissions Policy Header Not Set | permissions-policy |
| Strict-Transport-Security Header Not Set | hsts-missing |
| Timestamp Disclosure - Unix | info-disclosure |
| Modern Web Application | modern-web-app |
| Non-Storable Content | caching-notes |
| Re-examine Cache-control Directives | caching-notes |
| Session Management Response Identified | session-response |

**التغطية: 21 من 21 (100%)** — ومحرك الشرح فيه 32 مدخل إجمالاً.
مطابقات إضافية متجربة بمدخلات اصطناعية: CORS wildcard، DNSSEC،
GraphQL، مسارات حساسة (/.env)، ثغرة WPScan (VULN)، TLS 1.0، انتهاء
شهادة، Directory Listing، Mixed Content، بورتات مفتوحة، إصدار
ووردبريس قديم — كلها اتطابقت صح.

## 3) محاكاة الملخص والتصفح على الملف الحقيقي (TOOL=full)

- أسطر findings: **142** — بنود فعلية: **134** — صفحات (10 في الصفحة):
  **15**، و`FIND_PAGES=15` اتكتبت في GITHUB_ENV.
- عدّ الخطورة في الملخص طابق جدول ZAP الحقيقي: حرجة 0 | عالية **1** |
  متوسطة **7** | منخفضة **9**.
- طول `summary.txt` (الصفحة 1): **1478 حرف** — أقل من حد تيليجرام 4000.
- recon: اتعدّت **22 نطاق فرعي** صح، وروابط katana اتعرضت بعدّاد فريد
  + أول 10 بس. واختبار منفصل بأكواد ANSI ملوّنة في مدخلات dnsx أثبت
  إن التنضيف بيشتغل (العدّ صح رغم الأكواد).
- `report_ar.txt`: فيه **31 كتلة شرح كاملة** (يعني إيه؟ / ممكن تتستغل
  إزاي؟ / الهاكر يوصل لإيه؟ / تتصلح إزاي؟)، وبيتضمن تحفظ الإنذار
  الكاذب لتنبيه الـ PII صراحة.
- محاكاة تصفح البوت: الصفحة 2 = الأسطر 11–20 بالظبط (10 أسطر).

## 4) تحويل WPScan

مدخل JSON اصطناعي بشكل مخرجات WPScan الحقيقية (نواة 6.4.2 insecure +
ثغرة Core XSS بـ CVE + قالب + إضافة): التحويل طلع سطور `WP/VULN/THEME/
PLUGIN/TOKEN` صح، والاستخراج عرض الثغرة بصيغة «اتصلحت في 6.4.3 — CVE»،
وملحوظة غياب `WPSCAN_API_TOKEN` ظهرت زي ما هي مصممة.

## اللي لسه محتاج إثبات حي (مش متدعي هنا)

- أول تشغيلة end-to-end من تيليجرام بعد النشر (dispatch → workflow →
  رسالة + تصفح فعلي) — دي خطوة ما بعد النشر ومتسجلة في `PUBLISH.md`.
