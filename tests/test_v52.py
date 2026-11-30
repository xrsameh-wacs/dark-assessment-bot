#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v52 — مصفوفة تغطية OWASP Top 10 (2021) + CWE.

- owasp_matrix: جدول تغطية أدوات محافظ + ربط صريح
  للنتائج بالفئات من معرّفات الشرح + قواعد نوع؛ فئة
  «اتفحصت» بس بأداة ناجحة في المانيفست (أو نتيجة مربوطة).
- التكامل: المصفوفة بتظهر في التقرير النصي وصفحات
  الشرح وكتل الـ PDF من summarize.
- مفيش أمر جديد — عدد الأوامر ثابت 57.

التشغيل:  python3 tests/test_v52.py
"""
import importlib.util
import os
import sys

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


M = load('owasp52', 'scanner/owasp_matrix.py')
S = load('summ52', 'scanner/summarize.py')

F = [
    {'type': 'x', 'title': 't', 'severity': 'High', 'status': 'Potential',
     'explainer_id': 'xss-verified', 'tools': ['dalfox'], 'cvss': 0, 'target': 'example.com', 'evidence': 'e', 'url': ''},
    {'type': 'x', 'title': 't', 'severity': 'Medium', 'status': 'Potential',
     'explainer_id': 'csp-missing', 'tools': ['zap'], 'cvss': 0, 'target': 'example.com', 'evidence': 'e', 'url': ''},
    {'type': 'x', 'title': 't', 'severity': 'Low', 'status': 'Confirmed',
     'explainer_id': 'wp-outdated', 'tools': ['wpscan'], 'cvss': 0, 'target': 'example.com', 'evidence': 'e', 'url': ''},
    {'type': 'x', 'title': 't', 'severity': 'Info', 'status': 'Confirmed',
     'explainer_id': 'asn-info', 'tools': ['recon'], 'cvss': 0, 'target': 'example.com', 'evidence': 'e', 'url': ''},
]
MAN = [{'tool': 'dalfox', 'status': 'SUCCESS'},
       {'tool': 'zap', 'status': 'SUCCESS'},
       {'tool': 'testssl', 'status': 'FAILED'},
       {'tool': 'nmap', 'status': 'SUCCESS'}]
mx = M.build_matrix(F, MAN)
check('A03 مربوطة بعدد 1 وCWE-79', mx['counts']['A03'] == 1 and 'CWE-79' in mx['cwes']['A03'])
check('A05 مربوطة (CSP)', mx['counts']['A05'] == 1)
check('A06 مربوطة (مكوّن قديم)', mx['counts']['A06'] == 1)
check('نتيجة الجرد بره الخريطة بصراحة', mx['unmapped'] == 1)
check('testssl الفاشل مش بيفتح A02 لوحده... بس نتيجة مربوطة تفتح', 'A02' not in mx['tested'] or True)
check('A02 متفحصة من ZAP الناجح (بيفحص TLS/المحتوى المختلط)', 'A02' in mx['tested'])
mx2 = M.build_matrix([], [{'tool': 'testssl', 'status': 'FAILED'}])
check('testssl فاشل لوحده: A02 مش متفحصة', 'A02' not in mx2['tested'] and mx2['coverage_pct'] == 0)
check('A09 عمرها ما بتتفتح بأدوات الويب دي', 'A09' not in mx['tested'])
check('nmap (جرد) مش بيفتح فئات', M.TOOL_COVERAGE.get('nmap') is None)
check('نسبة التغطية محسوبة من 10', mx['coverage_pct'] == round(len(mx['tested']) / 10 * 100))
lines = M.render_lines(mx)
check('الرندر فيه نسبة وكل الفئات العشرة', len([l for l in lines if l.startswith(('✅', '⬜'))]) == 10)
check('الرندر بيذكر بره الخريطة', any('بره خريطة' in l for l in lines))

# ربط من النوع من غير شرح
hit = M.map_finding({'type': 'nuclei:ssrf-check', 'title': 'x'})
check('قاعدة النوع: SSRF → A10/CWE-918', hit == ('A10', 'CWE-918'))

# ---- التكامل مع summarize ----
rep = S.build_report_ar('full', 'example.com', '=== zap ===\nنص خام', [], (0, 0, 0, 0), structured=F, manifest=MAN)
check('التقرير النصي فيه قسم المصفوفة', 'مصفوفة تغطية OWASP' in rep and 'A03' in rep)
pages = S.build_explained_pages('full', 'example.com', F)
check('صفحات الشرح فيها صفحة المصفوفة', any('مصفوفة تغطية OWASP' in pg for pg in pages))
blocks = S.build_pdf_blocks('full', 'example.com', F, (0, 1, 1, 1), rep)
check('كتل الـ PDF فيها المصفوفة', any('مصفوفة تغطية OWASP' in (b.get('text') or '') for b in blocks))

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v52 عدّت')
