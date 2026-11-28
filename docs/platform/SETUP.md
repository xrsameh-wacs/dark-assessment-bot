# الإعداد — طبقة المنصات من غير سيرفر ومن غير كارت

## الحل في سطرين

مفيش استضافة مجانية دايمة من غير كارت بتستحمل المنصات دي (التفاصيل والأدلة في
`RESEARCH.md`). الحل: المنصات بتشتغل **نوبتياً جوه GitHub Actions** — الريبو
عام، والتشغيل على الـ runners القياسية مجاني وغير محدود للريبووات العامة
(4 أنوية / 16GB رام / لحد 6 ساعات للشغلانة). الحالة اللي لازم تعيش بين
التشغيلات بتتحفظ في كاش Actions وبرانش بيانات. **صفر كارت، صفر أجهزة عندك،
صفر حسابات جديدة.**

## الخطوة الوحيدة اللي محتاجة المالك

تثبيت الملفات دي في الريبو `xrsameh-wacs/dark-assessment-bot` — لأن صلاحيات
GitHub App بتاعة Muse مبتقدرش تكتب جوه `.github/workflows/` (نفس القيد
المعروف في المشروع)، فالملفات بتتثبت من متصفح GitHub بحسابك زي ما اتعمل قبل
كده. غير كده مفيش أي خطوة عليك: السيكرتس اللي الشغلانات محتاجاها
(`SCAN_KEY` و `TELEGRAM_TOKEN`) موجودة أصلاً من إعداد المشروع الأساسي.

## خطوات التثبيت

1. انسخ ملفات الـ workflows الستة لأماكنها في الريبو (من متصفح GitHub:
   `Add file → Create new file` أو رفع مباشر):
   - `workflows/greenbone.yml` ← `.github/workflows/platform-greenbone.yml`
   - `workflows/mobsf.yml` ← `.github/workflows/platform-mobsf.yml`
   - `workflows/logcheck.yml` ← `.github/workflows/platform-logcheck.yml`
   - `workflows/intel-sync.yml` ← `.github/workflows/platform-intel-sync.yml`
   - `workflows/monitor.yml` ← `.github/workflows/platform-monitor.yml`
   - `workflows/vulnmgt.yml` ← `.github/workflows/platform-vulnmgt.yml`
2. انسخ مجلد `platform/` كله لروت الريبو (5 ملفات: `convert.py`,
   `openvasd_run.py`, `monitor.py`, `intel.py`, `send_summary.py`) — الشغلانات
   بتستدعيهم من `platform/...` وبيعتمدوا كمان على `scanner/guard.py` الموجود
   أصلاً في المشروع.
3. انسخ `monitor/watchlist.example.json` إلى `monitor/watchlist.json` وعدّل
   محتواه (شرحه تحت). من غير الملف ده شغلانة المراقبة هتبعت تنبيه واحد يقولك
   إنه ناقص ومش هتعمل حاجة.
4. (اختياري لكن مهم للجدولة) أضف سيكرت ريبو جديد `OWNER_CHAT_ID` = رقم الشات
   بتاعك في تيليجرام — ده اللي شغلانات الجدولة (المراقبة ومزامنة المعلومات)
   بتبعت عليه. الشغلانات اليدوية من البوت مش محتاجاه.

## إضافات البوت (توثيق — الحزمة دي مش بتعدّل البوت)

عشان الأوامر تشتغل من تيليجرام، البوت محتاج إدخالات dispatch بنفس دالة
`sign()` الحالية، بأسماء الملفات اللي فوق:

| الأمر المقترح | الـ workflow | tool | domain بيحمل |
|---|---|---|---|
| `/greenbone <domain>` | platform-greenbone.yml | `greenbone` | الدومين المعتمد |
| `/mobsf` (بعد رفع التطبيق) | platform-mobsf.yml | `mobsf` | مسار الرفع `uploads/<chat>/<file>` |
| `/logcheck` (بعد رفع ملف) | platform-logcheck.yml | `logcheck` | مسار الرفع |
| `/vulnmgt dojo` / `/vulnmgt dtrack` | platform-vulnmgt.yml | `vulnmgt` | `dojo` أو `dtrack` |
| `/intel` (يدوي) | platform-intel-sync.yml | `intel` | فاضي |
| `/monitor` (يدوي) | platform-monitor.yml | `monitor` | فاضي |

رفع الملفات لـ MobSF و logcheck بيستخدم نفس آلية الرفع الموجودة في المشروع
(برانش `tool-uploads`) — الشغلانة بتنزّل الملف، تحلّله، وبتمسحه بعد ما تخلص.

## ملف المراقبة watchlist.json

```json
{
  "domains":  [{"domain": "example.com", "brand": "example"}],
  "urls":     ["https://example.com/"],
  "web_watch":[{"name": "الصفحة الرئيسية", "url": "https://example.com/"}],
  "repos":    ["xrsameh-wacs/dark-assessment-bot"],
  "sbom_repo": "xrsameh-wacs/dark-assessment-bot"
}
```

- `domains`: دوميناتك لمراقبة الشهادات + أسماء شبيهة بالبراند (تصيّد).
- `urls`: روابط فحص الـ uptime (تنبيه عند الوقوع/الرجوع بس).
- `web_watch`: صفحات مراقبة التغيّر (محرك urlwatch).
- `repos`: ريبوواتك لمراقبة تسريب الأسرار بـ Gitleaks.
- `sbom_repo`: الريبو اللي DependencyTrack بيتتبّع مكوّناته.

## أول تشغيل = اختبار فعلي (نقاط لازم تتراجع في أول مرة)

الحزمة متظبطة على الوثائق الرسمية، بس النقاط دي بالذات متقدرش تتأكد 100%
غير بتشغيلة حقيقية — وكل شغلانة مصممة تفشل بصراحة (سطر FAILED في الـ
manifest + آخر سطور اللوج في التقرير) لو نقطة منها اختلفت:

1. **Greenbone**: شكل نداء بدء الفحص في openvasd (السكربت بيجرب الشكلين
   الموثقين)، وحجم خلاصة Community Feed الحالية (الشغلانة بتطبع عدد ملفات
   NASL فعلياً — الخلاصة المجانية اتقلّصت مؤخراً لصالح Notus).
2. **MobSF**: سطر مفتاح الـ API في لوج الحاوية (الاستخراج بيجرب كذا نمط).
3. **vulnmgt/dojo**: استخراج توكن الـ API من الحاوية وخطوات أول إقلاع.
4. **vulnmgt/dtrack**: تاج الصورة `4.13.4` وتدفق تغيير كلمة سر أول مرة.
5. **logcheck**: روابط أصول Chainsaw/Sigma المضغوطة في الخطوة.
6. **monitor**: أول تشغيلة بتبني خط الأساس — التنبيهات الحقيقية من تاني مرة.

## حدود لازم تبقى عارفها

- **الكاش ميزانية مش ديسك**: 10GB لكل الريبو بتتشارك بين خلاصة Greenbone
  وحالة المراقبة وحالة إدارة الثغرات. لو عدّت الحد، GitHub بيمسح الأقدم
  استخداماً — وتشغيلة Greenbone اللي بعدها هتدفع مزامنة كاملة من الأول.
- **الجدولة best-effort**: GitHub ممكن يأخر أو يسقط تشغيلة مجدولة وقت الضغط،
  والجداول بتتوقف بعد 60 يوم من غير نشاط في الريبو (كوميتات برانش
  `intel-data` نفسه نشاط وبيخليها حية).
- **المراقبة كل 6 ساعات**: دي مش مراقبة لحظية — زمن الكشف هو فاصل الجدولة.
- **Wazuh الحقيقي مش موجود هنا**: البديل تحليل ملفات عند الطلب (logcheck)،
  ومفيش وكلاء ولا SIEM حي من غير مضيف — ده مكتوب بصراحة في README.
