# -*- coding: utf-8 -*-
"""v80.5 (إغلاق P1) — تصنيف nuclei: فصل مطابقة القالب عن الإثبات.

العيب اللي اترصد في V80.5-REVIEW.md §6: قاعدة classify() القديمة
كانت بتختم Confirmed لأي سطر nuclei شدته [critical|high]، وأي
سطر بيلمس شرح من CONFIG_CONFIRMED_IDS كان بياخد Confirmed من
اسم الشرح — مطابقة قالب (أو اسم) من غير أي دليل من الاستجابة.

الإصلاح:
- grab_nuclei بيحتفظ بوجود حقل البيانات المستخرجة (extractor) في
  السطر الخام كعلامة [extracted] — القيم نفسها ممنوع تتسوّد.
- _nuclei_evidence_class بيصنف الدليل: verified-response
  (شدة عالية/حرجة + [extracted]) / extracted-match / detection
  (كشفي/معلوماتي) / template-match (مطابقة عارية).
- classify(): قاعدة nuclei قبل كتلة الـ explainer؛ Confirmed
  لفئة verified-response بس، والباقي Potential.
- apply_v805_classification: evidence_class + not_confirmed_reason
  على النتيجة نفسها + فرض القاعدة كثابت أخير (باستثناء عيلة
  الرؤوس اللي تأكيدها من حقائق v80.4 الموثقة).
- الثقة من فئة الدليل (template-match/detection ⇒ low) والخطورة
  الاسمية ما بتتغيرش بانخفاض الثقة (نموذج P3).

الحالات (أ)–(هـ) من أمر الإغلاق + حالة الأسبقية:
(أ) قالب عالي من غير دليل مستخرج ⇒ مش Confirmed.
(ب) قالب حرج من غير دليل مستخرج ⇒ مش Confirmed.
(ج) قالب + دليل تحقق قوي (بيانات مستخرجة) ⇒ Confirmed شغال.
(د) قالب معلوماتي ⇒ مش ثغرة أبدًا (نوعه informational).
(هـ) نتائج Confirmed غير nuclei (ترويسات موثقة) ⇒ مش بتتأثر.
(و) سطر nuclei بيلمس شرح CONFIG_CONFIRMED (قالب axfr الحقيقي
    بيطابق شرح dns-zone-transfer) من غير دليل مستخرج ⇒
    Potential (الأسبقية اتصلحت).

التشغيل:  python3 tests/test_v80_5_closure_nuclei.py
"""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = load('summarize_v805_nuclei', 'scanner/summarize.py')
DOM = 'example.test'


def nuclei_findings(rep):
    fs = S.build_structured('full', DOM, rep)
    return [f for f in fs if 'nuclei' in (f.get('tools') or [])], fs


# --- وحدة الإمساك: علامة [extracted] من غير القيم ---
g = S.grab_nuclei('[tls-version] [ssl] [info] example.test:443 '
                  '["tls12"]')
check('grab: حقل مستخرج بيتحول لعلامة [extracted]',
      len(g) == 1 and '[extracted]' in g[0], g)
check('grab: قيمة المستخرج نفسها ممنوع تتسوّد في الدليل',
      g and 'tls12' not in g[0].replace('[extracted]', ''), g)
g2 = S.grab_nuclei('[log4shell] [http] [high] https://example.test/a')
check('grab: سطر من غير مستخرج بيعدي زي ما هو (من غير العلامة)',
      len(g2) == 1 and '[extracted]' not in g2[0], g2)

# --- (أ) قالب عالي، دليل غير كافٍ ⇒ Potential ---
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[log4shell] [http] [high] https://example.test/app\n')
check('(أ) قالب high من غير مستخرج: نتيجة nuclei واحدة',
      len(fs_n) == 1, fs_n)
if fs_n:
    f = fs_n[0]
    check('(أ) مش Confirmed — Potential',
          f['status'] == 'Potential', f['status'])
    check('(أ) فئة الدليل template-match',
          f.get('evidence_class') == 'template-match',
          f.get('evidence_class'))
    check('(أ) سبب عدم التأكيد مسجل على النتيجة',
          bool(f.get('not_confirmed_reason'))
          and 'مطابقة قالب' in f['not_confirmed_reason']
          and 'مطابقة قالب' in (f.get('limitations') or ''),
          f.get('not_confirmed_reason'))
    check('(أ) الثقة low (من طبيعة الدليل)',
          f.get('confidence') == 'low', f.get('confidence'))
    check('(أ) الخطورة الاسمية ما نزلتش مع انخفاض الثقة '
          '(CVSS عالي زي ما هو)',
          f['cvss'] == 7.5, f['cvss'])
    check('(أ) أساس التأثير expected مش proven',
          f.get('impact_basis') == 'expected', f.get('impact_basis'))

# --- (ب) قالب حرج، دليل غير كافٍ ⇒ Potential ---
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[cve-2099-0001-rce] [http] [critical] https://example.test/x\n')
check('(ب) قالب critical من غير مستخرج: Potential مش Confirmed',
      len(fs_n) == 1 and fs_n[0]['status'] == 'Potential', fs_n)
if fs_n:
    check('(ب) CVSS الحرج ثابت 9.0 رغم الثقة المنخفضة',
          fs_n[0]['cvss'] == 9.0
          and fs_n[0].get('confidence') == 'low',
          (fs_n[0]['cvss'], fs_n[0].get('confidence')))

# --- (ج) قالب + دليل تحقق قوي ⇒ Confirmed ---
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[cve-2099-0001-rce] [http] [critical] https://example.test/x '
    '["SYNTHETIC-EXTRACTED-PROOF"]\n')
check('(ج) قالب critical + بيانات مستخرجة: Confirmed',
      len(fs_n) == 1 and fs_n[0]['status'] == 'Confirmed', fs_n)
if fs_n:
    f = fs_n[0]
    check('(ج) فئة الدليل verified-response وثقة high وتأثير proven',
          f.get('evidence_class') == 'verified-response'
          and f.get('confidence') == 'high'
          and f.get('impact_basis') == 'proven',
          (f.get('evidence_class'), f.get('confidence'),
           f.get('impact_basis')))
    check('(ج) قيمة الدليل المستخرج مش موجودة في نص الدليل',
          'SYNTHETIC-EXTRACTED-PROOF' not in (f.get('evidence') or ''),
          f.get('evidence'))

# --- (د) قالب معلوماتي ⇒ مش ثغرة أبدًا ---
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[tech-detect:nginx] [http] [info] https://example.test '
    '["nginx/1.24.0"]\n'
    '[rdap-whois:status] [http] [info] '
    'https://rdap.example.test/domain/example.test ["active"]\n')
check('(د) القالبان المعلوماتيان: ولا واحد Confirmed',
      len(fs_n) == 2
      and all(f['status'] != 'Confirmed' for f in fs_n), fs_n)
check('(د) نوع النتيجتين informational (كشف مش ثغرة)',
      all(f.get('finding_kind') == 'informational' for f in fs_n),
      [f.get('finding_kind') for f in fs_n])
check('(د) فئة الدليل detection للاتنين (حتى اللي شايل مستخرج)',
      all(f.get('evidence_class') == 'detection' for f in fs_n),
      [f.get('evidence_class') for f in fs_n])

# --- (هـ) Confirmed غير nuclei (ترويسة موثقة) ⇒ مش بتتأثر ---
_, fs_all = nuclei_findings(
    '=== headeraudit ===\n'
    'COOKIE sessionid without SameSite on https://example.test/\n'
    '=== nuclei ===\n'
    '[log4shell] [http] [high] https://example.test/app\n')
ss = [f for f in fs_all if f.get('explainer_id') == 'cookie-samesite']
check('(هـ) كوكي الجلسة من ترويسة فعلية: لسه Confirmed',
      len(ss) == 1 and ss[0]['status'] == 'Confirmed', ss)

# --- (ز) واقعة سجل موثقة بمستخرج: تأكيد RDAP بيتصان ---
# دي حالة تشغيلة #9 الحقيقية: قالب rdap-whois:secureDNS شايل
# قيمة مستخرجة (secureDNS=false) وطابق شرح dnssec-off من
# CONFIG_CONFIRMED_IDS — الواقعة مثبتة بالبيانات المستخرجة
# نفسها، وكانت Confirmed في التشغيلة والجولة الأولى. كسرها
# كان هيبقى تراجع مش إصلاح.
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[rdap-whois:secureDNS] [http] [info] '
    'https://rdap.example.test/domain/example.test ["false"]\n')
check('(ز) نتيجة RDAP secureDNS: طابقت شرح dnssec-off',
      len(fs_n) == 1
      and fs_n[0].get('explainer_id') == 'dnssec-off', fs_n)
if fs_n:
    check('(ز) لسه Confirmed — فئة الدليل verified-response '
          'بمسار الواقعة الموثقة',
          fs_n[0]['status'] == 'Confirmed'
          and fs_n[0].get('evidence_class') == 'verified-response'
          and fs_n[0].get('confidence') == 'high',
          (fs_n[0]['status'], fs_n[0].get('evidence_class')))

# --- (و) الأسبقية: nuclei × شرح CONFIG_CONFIRMED ---
# قالب axfr الحقيقي في nuclei بيطابق شرح dns-zone-transfer
# (عبارة المطابقة «axfr») وهو في CONFIG_CONFIRMED_IDS — بالكود
# القديم السطر ده كان بياخد Confirmed من اسم الشرح مباشرة.
fs_n, _ = nuclei_findings(
    '=== nuclei ===\n'
    '[axfr] [dns] [critical] https://example.test/\n')
check('(و) سطر axfr طابق شرح dns-zone-transfer فعلًا '
      '(الاختبار له معنى)',
      len(fs_n) == 1
      and fs_n[0].get('explainer_id') == 'dns-zone-transfer', fs_n)
if fs_n:
    check('(و) رغم الشرح المؤكد الاسمي: Potential (مفيش مستخرج)',
          fs_n[0]['status'] == 'Potential', fs_n[0]['status'])

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
