# -*- coding: utf-8 -*-
"""v80.5 — P5: جودة التقرير واتساق العدّات من مصدر واحد.

نهاية لنهاية: بنشغّل main() الحقيقي على تقرير تركيبي في مجلد
مؤقت وبنتحقق إن:
- findings.json وreport_ar.txt بيحملوا نفس العدّات بالظبط
  (نفس القائمة، + حقل counts_consistent في الـ JSON).
- قسم «مراجع خارج النطاق» موجود بمالك الطرف التالت، والمراجع
  مش محسوبة في إجمالي النتائج ولا في عدّ الخطورة.
- مجموعات التقوية متوسمة «ملاحظات تقوية (Hardening)».
- سطر «الخطورة حسب الإثبات» بيفرّق مؤكدة (مثبت) عن محتملة
  (متوقع).
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


REP = """=== scope ===
SCOPE lilikids1.com | معتمد للفحص | الدومين المعتمد نفسه
=== secretfinder ===
SECFIND authorization_api in https://cdn.assets.salla.network/js/ticketing-system.es.js x1
SECFIND authorization_basic in https://cdn.assets.salla.network/js/ticketing-system.es.js x2
SECFIND possible_Creds in https://cdn.assets.salla.network/js/ticketing-system.es.js x1
SECFIND twilio_account_sid in https://cdn.assets.salla.network/js/ticketing-system.es.js x1
SECFIND twilio_app_sid in https://cdn.assets.salla.network/js/ticketing-system.es.js x1
SECFIND authorization_api in https://lilikids1.com/assets/app.js x1
=== headeraudit ===
COOKIE sessionid without SameSite on https://lilikids1.com/
=== subjs ===
https://cdn.assets.salla.network/js/ticketing-system.es.js
https://lilikids1.com/assets/app.js
"""

td = tempfile.mkdtemp(prefix='v805rep-')
with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
    f.write(REP)
env = dict(os.environ)
env['TOOL'] = 'full'
env['DOMAIN'] = 'lilikids1.com'
r = subprocess.run([sys.executable,
                    os.path.join(ROOT, 'scanner', 'summarize.py')],
                   cwd=td, env=env, capture_output=True, text=True,
                   timeout=300)
check('main() خلص من غير أخطاء اتساق على stderr',
      r.returncode == 0 and 'عدم اتساق' not in r.stderr,
      r.stderr[:300])

data = json.load(open(os.path.join(td, 'findings.json'),
                      encoding='utf-8'))
ar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
fs = data['findings']

check('counts_consistent = true في الـ JSON',
      data.get('counts_consistent') is True)
n_oos = len([f for f in fs if f['status'] == 'Out of Scope'])
check('المراجع الخارجية موجودة في الـ JSON بحالتها الخاصة',
      n_oos >= 2 and data['status_counts'].get('Out of Scope') == n_oos,
      data['status_counts'])
check('عدّات الخطورة في الـ JSON بتطابق إعادة حسابها من القائمة',
      data['counts'] == {
          'critical': len([f for f in fs if f['cvss'] >= 9]),
          'high': len([f for f in fs if 7 <= f['cvss'] < 9]),
          'medium': len([f for f in fs if 4 <= f['cvss'] < 7]),
          'low': len([f for f in fs if 0 < f['cvss'] < 4])},
      data['counts'])
check('ولا مرجع خارجي واخد CVSS موجب',
      all(f['cvss'] == 0.0 for f in fs if f['status'] == 'Out of Scope'))

import re
m = re.search(r'إجمالي النتائج الموحدة بعد إزالة التكرار: (\d+)', ar)
check('إجمالي التقرير العربي = عدد النتائج من غير المراجع',
      m and int(m.group(1)) == len(fs) - n_oos,
      (m.group(1) if m else None, len(fs), n_oos))
check('قسم مراجع خارج النطاق موجود في التقرير العربي بمالك Salla',
      '=== مراجع خارج النطاق (سياقية — لم تُفحص) ===' in ar
      and 'Salla' in ar)
check('سطر عدد المراجع ظاهر في ترويسة التقرير',
      'مراجع خارج النطاق المعتمد: %d' % n_oos in ar)
check('مجموعة الكوكيز متوسمة ملاحظات تقوية (Hardening)',
      'ملاحظات تقوية (Hardening)' in ar)
check('سطر الخطورة حسب الإثبات بيفرّق مثبت عن متوقع',
      'المؤكدة (تأثير مثبت)' in ar and 'تأثير متوقع' in ar)
_tick_secret = [f for f in fs
                if 'ticketing' in (f.get('asset_url') or '')
                and f.get('secret_class')]
check('الخمس ضربات سر على ticketing بقت نتيجة سرية واحدة مجمعة',
      len(_tick_secret) == 1
      and _tick_secret[0]['occurrence_count'] == 6
      and _tick_secret[0]['status'] == 'Out of Scope',
      _tick_secret)
check('تصنيف السر ظاهر على سطر النتيجة الداخلية في التقرير',
      'تصنيف السر: Secret Pattern' in ar)

# صفحات الشرح: المراجع بره الصفحات، وعددها مذكور في سطر الإجمالي
spec = importlib.util.spec_from_file_location(
    'summarize_v805_rep', os.path.join(ROOT, 'scanner', 'summarize.py'))
Sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Sm)
pages = Sm.build_explained_pages('full', 'lilikids1.com', fs,
                                 when='2026-12-02 00:00 UTC')
joined = '\n'.join(pages)
check('صفحات الشرح: مفيش صفحة لمرجع خارج النطاق',
      'ticketing-system' not in joined)
check('صفحات الشرح: سطر الإجمالي بيذكر عدد المراجع بره العدّ',
      'مرجع خارج النطاق' in joined)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
