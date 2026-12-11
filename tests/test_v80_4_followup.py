#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات متابعة v80.4 — الجولة اللي طلبها المالك بعد مراجعة v80.4:

(أ) run_status: الأداة الأساسية المفقودة من المانيفست أو المتخطاة
وهي منطبقة = Partial Success (مش الفشل المسجل بس)، مع تصنيف
NOT-APPLICABLE صريح لتخطي عدم الانطباق (المنسّق فحص حالة الهدف
ولقى إن الأداة ملهاش حاجة تختبرها) — عدم الانطباق محايد ومش
بيوطّي حالة التشغيل.

(ب) Wapiti: سلسلة التثبيت في CMD_WAPITI/CMD_WAPITI_ACTIVE كانت
`pip install -q wapiti3 2>&1 | tail -2` — من غير pipefail حالة
خروج الأنبوب هي حالة tail (صفر دايمًا)، وtail -2 بيقص خطأ pip
الحقيقي. الإصلاح: سجل تثبيت كامل + بوابة `|| { ...; exit 1; }`
ففشل التثبيت بيخلي run_tool يسجل FAILED وذيل الخطأ الحقيقي
بيوصل لسبب الفشل في المانيفست. الاختبار بيشغّل كتلة run_tool
الحقيقية من scan.yml مع pip/wapiti وهميين.

التشغيل:  python3 tests/test_v80_4_followup.py
"""
import importlib.util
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


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


S = load('summarize_fu', os.path.join('scanner', 'summarize.py'))
DOM = 'example.test'

# ================= (أ) run_status_detail =================
EXP = sorted(S.EXPECTED_MANIFEST_TOOLS)


def full_manifest(**over):
    """مانيفست full كامل: كل المتوقع ناجح، والتعديلات من over
    (قيمة None = احذف الأداة من المانيفست)."""
    man = [{'tool': t, 'status': 'SUCCESS', 'reason': ''}
           for t in EXP]
    for t, st in over.items():
        man = [e for e in man if e['tool'] != t]
        if st is not None:
            status, reason = st if isinstance(st, tuple) else (st, '')
            man.append({'tool': t, 'status': status, 'reason': reason})
    return man


d = S.run_status_detail(full_manifest(), 'full')
check('أ-1: كل الأساسي المتوقع ناجح (full) = Success وبلا قوائم',
      d['status'] == 'Success' and not d['failed']
      and not d['missing'] and not d['skipped'], d)
check('أ-1ب: الأدوات المطوية (naabu/subfinder/katana/wafw00f) '
      'غيابها مش نقص — ملهاش سطر مانيفست أصلًا',
      all(t not in d['missing']
          for t in ('naabu', 'subfinder', 'katana', 'wafw00f')), d)

d = S.run_status_detail(full_manifest(recon=('FAILED', 'x')), 'full')
check('أ-2: فشل أساسي مسجل = Partial + في قائمة failed',
      d['status'] == 'Partial Success' and d['failed'] == ['recon'], d)

d = S.run_status_detail(full_manifest(zap=None), 'full')
check('أ-3: أساسي مفقود من المانيفست أصلًا = Partial + missing',
      d['status'] == 'Partial Success' and d['missing'] == ['zap'], d)

d = S.run_status_detail(
    full_manifest(wapiti=('SKIPPED', 'بروفايل سريع: Wapiti للقياسي والعمق')),
    'full')
check('أ-4: أساسي متخطي وهو منطبق (تخطي بروفايل) = Partial + skipped',
      d['status'] == 'Partial Success' and d['skipped'] == ['wapiti'], d)

d = S.run_status_detail(full_manifest(zap=('NOT-APPLICABLE', '')), 'full')
check('أ-5: أساسي بحالة NOT-APPLICABLE الصريحة = Success محفوظ',
      d['status'] == 'Success' and not d['skipped'], d)

d = S.run_status_detail(
    full_manifest(zap=('SKIPPED', 'المنسّق: الهدف ما بيقدمش واجهة ويب')),
    'full')
check('أ-6: أساسي SKIPPED بسبب عدم انطباق (مانيفست أقدم) = Success',
      d['status'] == 'Success' and not d['skipped'], d)

man = full_manifest()
man.append({'tool': 'dalfox', 'status': 'SKIPPED',
            'reason': 'بره نطاق الفحص المعتمد'})
d = S.run_status_detail(man, 'full')
check('أ-7: تخطي حقيقي لأداة غير أساسية = Success محفوظ',
      d['status'] == 'Success', d)

d = S.run_status_detail(full_manifest(wpscan=('FAILED', 'x')), 'full')
check('أ-8: فشل أداة غير أساسية (سطر إضافي) ما بيوطّيش الحالة',
      d['status'] == 'Success', d)

st, failed = S.run_status(full_manifest(zap=None), 'full')
check('أ-9: run_status المتوافقة: غياب أساسي = Partial والحالة '
      'محسوبة بالحكم الكامل (قائمة failed للفاشلة بس)',
      st == 'Partial Success' and failed == [], (st, failed))
st, failed = S.run_status([{'tool': 'recon', 'status': 'FAILED'},
                           {'tool': 'zap', 'status': 'SUCCESS'}])
check('أ-9ب: run_status من غير وضع: فشل أساسي = Partial (توافق خلفي)',
      st == 'Partial Success' and failed == ['recon'], (st, failed))

d = S.run_status_detail([{'tool': 'zap', 'status': 'SUCCESS'}], 'zap')
check('أ-10: وضع أداة واحدة أساسية ناجحة = Success',
      d['status'] == 'Success', d)
d = S.run_status_detail([{'tool': 'zap', 'status': 'SUCCESS'}], 'nuclei')
check('أ-10ب: وضع أداة واحدة والأداة المطلوبة غايبة = Partial + missing',
      d['status'] == 'Partial Success' and d['missing'] == ['nuclei'], d)

d = S.run_status_detail([], 'full')
check('أ-11: مانيفست فاضي = Unknown (مش نجاح مزيف)',
      d['status'] == 'Unknown', d)

check('أ-12: is_not_applicable بيفرّق الصياغات صح',
      S.is_not_applicable({'status': 'NOT-APPLICABLE', 'reason': 'أي حاجة'})
      and S.is_not_applicable({'status': 'SKIPPED',
                               'reason': 'المنسّق: بورت 22 مش مفتوح'})
      and S.is_not_applicable({'status': 'SKIPPED',
                               'reason': 'مفيش ملفات Go في الريبو'})
      and S.is_not_applicable({'status': 'SKIPPED',
                               'reason': 'الهدف رقم هاتف — أدوات أسماء المستخدمين مش منطبقة'})
      and not S.is_not_applicable({'status': 'SKIPPED',
                                   'reason': 'بروفايل سريع: مرحلة اختيارية'})
      and not S.is_not_applicable({'status': 'SKIPPED',
                                   'reason': 'بره نطاق الفحص المعتمد'})
      and not S.is_not_applicable({'status': 'SUCCESS', 'reason': ''}))

# ---- طبقة التقرير ----
rep_ar = S.build_report_ar('full', DOM, '=== zap ===\n', [], (0, 0, 0, 0),
                           [], full_manifest(zap=None))
check('أ-13: التقرير بيعلن نجاح جزئي وبيسمي الأداة الغايبة بصراحة',
      'نجاح جزئي' in rep_ar and 'ما اتسجلتش في المانيفست أصلًا: zap'
      in rep_ar, rep_ar[:500])

man = full_manifest()
man.append({'tool': 'sshaudit', 'status': 'NOT-APPLICABLE',
            'reason': 'المنسّق: بورت 22 مش مفتوح في نتائج nmap'})
man.append({'tool': 'wpscan', 'status': 'SKIPPED',
            'reason': 'المنسّق: الموقع لا يبدو ووردبريس (مفيش بصمة WP في الاستطلاع)'})
rep_ar = S.build_report_ar('full', DOM, '=== zap ===\n', [], (0, 0, 0, 0),
                           [], man)
check('أ-14: التقرير بيعرض عدم الانطباق في قسم مستقل والحالة مكتملة',
      'غير منطبقة على الهدف ده' in rep_ar and 'sshaudit' in rep_ar
      and 'wpscan' in rep_ar and 'حالة التشغيل: مكتمل' in rep_ar,
      rep_ar[:600])

rep_ar = S.build_report_ar(
    'full', DOM, '=== zap ===\n', [], (0, 0, 0, 0), [],
    full_manifest(wapiti=('SKIPPED', 'بروفايل سريع: Wapiti للقياسي والعمق')))
check('أ-15: التخطي المنطبق بيظهر في قائمة المتخطاة وبيوطّي الحالة',
      '• wapiti — SKIPPED' in rep_ar and 'نجاح جزئي' in rep_ar
      and 'اتخطت وهي منطبقة: wapiti' in rep_ar, rep_ar[:600])

# ================= (ب) Wapiti: سلسلة التثبيت =================
import yaml  # noqa: E402

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('ب-0: نسختا scan.yml متطابقتان', wf_text == prep_text)


def extract_cmd(name):
    m = re.search(r"%s='([^']*)'" % name, wf_text)
    return m.group(1) if m else None


import re  # noqa: E402

cmd_w = extract_cmd('CMD_WAPITI')
cmd_wa = extract_cmd('CMD_WAPITI_ACTIVE')
check('ب-1: أمرا Wapiti موجودين وقابلين للاستخراج',
      bool(cmd_w) and bool(cmd_wa))
for lbl, c in (('السلبي', cmd_w), ('النشط', cmd_wa)):
    seg = c.split(';', 1)[0]
    # تحديث v80.5 (إفصاح بنمط ج-4): النص الحرفي اتغير بس عشان
    # تثبيت الإصدار اللي أمر بيه المالك في P4 (wapiti3==3.3.5 —
    # التثبيت من غير رقم كان سبب إن إصدار غير متوقع يتركب
    # وتتكسر قائمة الوحدات). قصد الفحص زي ما هو بالظبط: مفيش
    # أنبوب tail، مفيش إخفاء خروج، بوابة exit 1، سجل كامل.
    check('ب-2 (%s): مقطع التثبيت من غير أنبوب tail ومن غير إخفاء '
          'حالة الخروج، ومعاه بوابة exit 1 وسجل تثبيت كامل' % lbl,
          '| tail' not in seg and '>/dev/null' not in seg
          and 'wapiti-install.log' in seg and 'exit 1' in c
          and 'pip install -q wapiti3==3.3.5 > wapiti-install.log 2>&1 ||' in c,
          seg)

# ---- محاكاة run_tool الحقيقية مع pip/wapiti وهميين ----
wf = yaml.safe_load(wf_text)
_run_block = [st for st in wf['jobs']['scan']['steps']
              if (st.get('name') or '').startswith('Run orchestrated')
              ][0]['run']
_i = _run_block.index('run_tool() {')
_j = _run_block.index('RT_ROOT=$(pwd -P)', _i)
_j = _run_block.index('\n', _j)
RT_BLOCK = _run_block[_i:_j]

STUBS = r'''
MANIFEST="$RT_MANIFEST"
mtool() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$MANIFEST"; }
_tool_err_tail() { tail -n 20 "$1" 2>/dev/null | tail -c 900 | tr '\n' ' '; }
'''


def wapiti_sandbox(pip_body, wapiti_body):
    td = tempfile.mkdtemp(prefix='v804fu-')
    out = os.path.join(td, 'out')
    os.makedirs(out)
    os.symlink(os.path.join(ROOT, 'scanner'), os.path.join(td, 'scanner'))
    bin_dir = os.path.join(td, 'bin')
    os.makedirs(bin_dir)
    for name, body in (('pip', pip_body), ('wapiti', wapiti_body)):
        p = os.path.join(bin_dir, name)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(body)
        os.chmod(p, 0o755)
    return td, out, bin_dir


def run_driver(driver, cwd, bin_dir):
    env = dict(os.environ)
    env['RT_MANIFEST'] = os.path.join(cwd, 'rt-manifest.tsv')
    env['DOMAIN'] = DOM
    env['PATH'] = bin_dir + ':' + env['PATH']
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', STUBS + RT_BLOCK + '\n' + driver],
                       cwd=cwd, env=env, capture_output=True,
                       text=True, timeout=300)
    man = {}
    mp = env['RT_MANIFEST']
    if os.path.exists(mp):
        for line in open(mp, encoding='utf-8'):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 2:
                man[parts[0]] = {'status': parts[1],
                                 'reason': parts[2] if len(parts) > 2 else ''}
    return r, man


PIP_FAIL = ('#!/bin/sh\n'
            'echo "SIM-PIP-FAIL-ZQX: Could not find a version that '
            'satisfies the requirement wapiti3" >&2\n'
            'echo "SIM-PIP-FAIL-ZQX: No matching distribution found '
            'for wapiti3" >&2\n'
            'exit 1\n')
WAPITI_MARK = ('#!/bin/sh\n'
               'touch wapiti-invoked.marker\n'
               'echo stub-wapiti-should-not-run\n'
               'exit 0\n')

td, out, bin_dir = wapiti_sandbox(PIP_FAIL, WAPITI_MARK)
driver = "CMD_WAPITI='%s'\nrun_tool wapiti 60 \"$CMD_WAPITI\" 'wapiti.json,sec-wapiti.txt'\n" % cmd_w
r, man = run_driver(driver, out, bin_dir)
log = ''
lp = os.path.join(out, 'log-wapiti.txt')
if os.path.exists(lp):
    log = open(lp, encoding='utf-8').read()
check('ب-3: فشل pip install = ‏FAILED في المانيفست وسبب الفشل '
      'الحقيقي (خطأ pip نفسه) مسجل في السبب وفي سجل الأداة',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'SIM-PIP-FAIL-ZQX' in man.get('wapiti', {}).get('reason', '')
      and 'SIM-PIP-FAIL-ZQX' in log
      and 'فشل تثبيت حزمة wapiti3' in log,
      str(man.get('wapiti'))[:300])
check('ب-4: فشل التثبيت بيوقف السلسلة — ثنائي wapiti ما بيتنفذش أصلًا',
      not os.path.exists(os.path.join(out, 'wapiti-invoked.marker')))

PIP_OK = '#!/bin/sh\nexit 0\n'
WAPITI_OK = ('#!/bin/sh\n'
             'if [ "$1" = "--version" ]; then echo "Wapiti 3.2.0"; '
             'exit 0; fi\n'
             'printf "{\\"infos\\": {}, \\"vulnerabilities\\": {}}" '
             '> wapiti.json\n'
             'exit 0\n')
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_OK)
r, man = run_driver(driver, out, bin_dir)
check('ب-5: تثبيت ناجح + تشغيل ناجح = SUCCESS (البوابة مش بتكسر '
      'المسار السليم)',
      man.get('wapiti', {}).get('status') == 'SUCCESS'
      and os.path.exists(os.path.join(out, 'wapiti.json')),
      str(man.get('wapiti'))[:300])

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات متابعة v80.4 عدّت')
