#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v53 — فحص XSS العميق (Dalfox JSON + Wapiti الكامل).

القاعدة الدائمة: أنماط الاستخراج متجربة على عينات
حقيقية الشكل — tests/samples/dalfox-sample.json (شكل
مخرجات dalfox v2 --format json الموثق) وdalfox-sample.txt
(النص الأصلي). التحويل والاستخراج والدمج في النتائج
الموحدة متجربين من أول الآخر:
- convert_dalfox: JSON → سطور DALFOX ثابتة + إزالة
  تكرار (رابط+باراميتر+نوع).
- grab_dalfox: بيقرا الشكلين وبيطلع رابط الإثبات.
- build_structured: [V] → xss-verified + Confirmed،
  و[V] في مصفوفة OWASP بتتربط A03/CWE-79.
- Wapiti: قائمة وحداته في scan.yml فيها xss و
  permanentxss وكل الوحدات الأساسية (كانت كاملة أصلًا —
  الاختبار بيقفلها ضد التراجع).
  (v80: الوحدات النشطة اتنقلت لقائمة CMD_WAPITI_ACTIVE
  المبوبة بـ WAPITI_ACTIVE=on بس — الاختبار بقى بيتحقق إن
  القائمة الافتراضية مفيهاش أي وحدة نشطة، وإن الوحدات دي
  لسه موجودة في القائمة المبوبة مش محذوفة.)

التشغيل:  python3 tests/test_v53.py
"""
import importlib.util
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = load('summ53', 'scanner/summarize.py')
SMP = os.path.join(ROOT, 'tests', 'samples')

with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, 'conv.txt')
    ok = S.convert_dalfox(os.path.join(SMP, 'dalfox-sample.json'), out)
    conv = open(out, encoding='utf-8').read()
    check('التحويل نجح', ok)
    lines = [l for l in conv.splitlines() if l.startswith('DALFOX')]
    check('4 نتائج → 3 سطور بعد إزالة التكرار', len(lines) == 3, len(lines))
    check('سطر V فيه الباراميتر ورابط الإثبات', any('[V] param=q' in l and 'example.com/search' in l for l in lines))
    bad = os.path.join(td, 'bad.json')
    open(bad, 'w').write('not json')
    ok2 = S.convert_dalfox(bad, out)
    check('JSON تالف → سطر «مفيش مخرجات صالحة»', (not ok2) and 'مفيش مخرجات JSON صالحة' in open(out, encoding='utf-8').read())

body = open(os.path.join(SMP, 'dalfox-sample.txt'), encoding='utf-8').read() + conv.replace('DALFOX مفيش نتائج XSS مسجلة في التقرير', '')
items = S.grab_dalfox(body)
check('الاستخراج بيقرا الشكلين', len(items) >= 4, len(items))
check('رابط إثبات الـ V موجود', any('example.com/search' in i for i in items) and any('[V]' in i for i in items))

rep = '=== dalfox ===\n' + body
structured = S.build_structured('dalfox', 'example.com', rep)
xs = [f for f in structured if f.get('explainer_id') == 'xss-verified']
check('النتيجة الموحدة: xss-verified موجودة', len(xs) >= 1, len(xs))
check('الـ V حالته Confirmed', any(f['status'] == 'Confirmed' for f in xs))
check('رابط الإثبات محفوظ في الهدف/الدليل', any('example.com' in (f.get('target') or '') or 'example.com' in (f.get('evidence') or '') for f in xs))

M = load('owasp53', 'scanner/owasp_matrix.py')
mx = M.build_matrix(structured)
check('مصفوفة OWASP: XSS مربوط A03', mx['counts']['A03'] >= 1)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml: Dalfox بيطلع JSON وبيتحوّل', '--format json' in wf and '--convert dalfox' in wf)
check('scan.yml: سقف روابط Dalfox بقى 40', 'head -40 > dalfox-urls.txt' in wf)
import re as _re
_lists = _re.findall(r"-m ([a-z0-9,_]+) -f json", wf)
check('Wapiti: قائمتين موجودين (افتراضية سلبية + نشطة مبوّبة)', len(_lists) == 2, str(len(_lists)))
_default_mods = _lists[0].split(',') if _lists else []
_active_mods = _lists[1].split(',') if len(_lists) > 1 else []
# تحديث v80.5 (إفصاح بنمط ج-4): القائمتان الأصليتان كانتا بتوثقا
# العيب نفسه اللي أمر المالك بإصلاحه في P4 — «wappalyzer» مش وحدة
# في Wapiti 3.3.5 (اسمها الحقيقي wapp) و«blindsql» مش موجودة في
# أي إصدار (sql/timesql بيغطوها)، والخطأ ده فشّل تشغيلة لايف #9
# كلها. التحديث هنا على الاسمين دول بس؛ باقي الفحوص زي ما هي.
for mod in ('backup', 'cms', 'cookieflags', 'csp', 'csrf', 'http_headers',
            'https_redirect', 'methods', 'nikto', 'ssl', 'takeover', 'wapp'):
    check('Wapiti الافتراضي: وحدة الكشف %s موجودة' % mod, mod in _default_mods)
for mod in ('xss', 'permanentxss', 'sql', 'ssrf', 'xxe', 'upload', 'exec', 'file',
            'timesql', 'crlf', 'htaccess', 'log4shell', 'redirect',
            'shellshock', 'spring4shell'):
    check('Wapiti الافتراضي: الوحدة النشطة %s غايبة من الافتراضي' % mod,
          mod not in _default_mods)
    check('Wapiti المبوب: الوحدة النشطة %s محفوظة في CMD_WAPITI_ACTIVE' % mod,
          mod in _active_mods)
check('Wapiti: القائمة النشطة مش بتتستدعى إلا ورا بوابة WAPITI_ACTIVE=on',
      wf.count('CMD_WAPITI_ACTIVE') >= 3
      and 'WAPITI_ACTIVE" = "on" ]; then run_tool wapiti 1500 "$CMD_WAPITI_ACTIVE"' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v53 عدّت')
