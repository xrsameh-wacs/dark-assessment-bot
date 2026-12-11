# -*- coding: utf-8 -*-
"""v80.5 — P3: الخطورة ≠ الثقة.

المشكلة من تشغيلة لايف #9: النتائج العشر «عالية الخطورة» كلها
كانت Potential، وثقتها جاية من جدول حالة ثابت (_STATUS_CONFIDENCE)
فأي محتملة واخدة «متوسطة» مهما كان دليلها ضعيف — والخطورة
التقديرية العالية بتتقرأ كأنها إثبات.

الإصلاح: _confidence_for بيحسب الثقة من طبيعة الدليل بس (نوع
النمط/طريقة التحقق)، الخطورة ما بتدخلش الحساب أبدًا، وحقل
impact_basis منفصل: proven للمؤكدة بس وexpected للمحتملة.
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


S = load('summarize_v805_conf', 'scanner/summarize.py')
DOM = 'lilikids1.com'

# --- 1: نمط سر عالي الخطورة + محتمل = ثقة منخفضة وتأثير متوقع ---
rep = ('=== secretfinder ===\n'
       'SECFIND authorization_api in https://lilikids1.com/assets/app.js x1\n')
f = S.build_structured('full', DOM, rep)[0]
check('سر محتمل عالي الخطورة: cvss بيبقى 7.0 (الخطورة ما اتغيرتش)',
      f['cvss'] == 7.0 and f['severity'] == 'عالية', f['cvss'])
check('بس الثقة low (دليل regex بس) — الخطورة ما رفعتش الثقة',
      f['confidence'] == 'low', f['confidence'])
check('impact_basis = expected (تأثير متوقع لو ثبت — مش مثبت)',
      f['impact_basis'] == 'expected', f.get('impact_basis'))
check('الحالة لسه Potential — ما اتقدمتش كثغرة مثبتة',
      f['status'] == 'Potential')

# --- 2: نتيجة مؤكدة (كوكي جلسة من غير SameSite — إثبات من رأس
# فعلي) = ثقة عالية وتأثير مثبت مهما كانت الخطورة ---
rep2 = ('=== headeraudit ===\n'
        'COOKIE sessionid without SameSite on https://lilikids1.com/\n')
fs2 = S.build_structured('full', DOM, rep2)
conf = [x for x in fs2 if x['status'] == 'Confirmed']
check('الفيكستشر بينتج نتيجة مؤكدة فعلًا من خط الأنابيب الكامل',
      len(conf) == 1, fs2)
if conf:
    c0 = conf[0]
    check('مؤكدة: الثقة high',
          c0['confidence'] == 'high', c0['confidence'])
    check('مؤكدة: impact_basis = proven',
          c0['impact_basis'] == 'proven')
    check('تصنيفها hardening (ملاحظة تقوية) مش «ثغرة استغلال»',
          c0['finding_kind'] == 'hardening', c0.get('finding_kind'))

# --- 3: الدالة نفسها — الخطورة بره الحساب نهائيًا ---
hi = {'status': 'Potential', 'explainer_id': 'js-secret-pattern',
      'type': 'secretfinder:x', 'cvss': 9.8, 'severity': 'حرجة'}
lo = {'status': 'Potential', 'explainer_id': 'js-secret-pattern',
      'type': 'secretfinder:x', 'cvss': 2.0, 'severity': 'منخفضة'}
check('_confidence_for: نفس الدليل بنفس الثقة مهما اختلفت الخطورة',
      S._confidence_for(hi) == S._confidence_for(lo) == 'low')
mid = {'status': 'Potential', 'explainer_id': 'csp',
       'type': 'headeraudit:x', 'cvss': 5.0}
check('محتملة بدليل أقوى (رأس فعلي): ثقة medium — التدرج بالدليل',
      S._confidence_for(mid) == 'medium')
check('محجوبة/معلوماتية: ثقة low دايمًا (مفيش ادعاء إثبات)',
      S._confidence_for({'status': 'Blocked / Unverified',
                         'explainer_id': 'x', 'type': 'y'}) == 'low'
      and S._confidence_for({'status': 'Out of Scope',
                             'explainer_id': 'x', 'type': 'y'}) == 'low')

# --- 4: صياغة الملخص — محتملة عالية مش «نتائج خطيرة» مثبتة ---
# (الملخص بيتبني جوه main() — اختبار نهاية لنهاية على summary.txt)
import subprocess
import sys
import tempfile
rep3 = ('=== secretfinder ===\n'
        'SECFIND authorization_api in https://lilikids1.com/a.js x1\n'
        'SECFIND authorization_basic in https://lilikids1.com/b.js x1\n')
_td = tempfile.mkdtemp(prefix='v805summ-')
with open(os.path.join(_td, 'report.txt'), 'w', encoding='utf-8') as _f:
    _f.write(rep3)
_env = dict(os.environ)
_env['TOOL'] = 'full'
_env['DOMAIN'] = DOM
subprocess.run([sys.executable,
                os.path.join(ROOT, 'scanner', 'summarize.py')],
               cwd=_td, env=_env, capture_output=True, text=True,
               timeout=300)
summ = open(os.path.join(_td, 'summary.txt'),
            encoding='utf-8').read()
check('ملخص فيه عاليات محتملة بس: الصياغة بتقول اشتباه ومحتاج تحقق',
      'مش ثغرات مثبتة' in summ, summ[:400])
check('ومفيش سطر بيقدمهم كخطر مثبت',
      'نتائج خطيرة تستاهل' not in summ)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
