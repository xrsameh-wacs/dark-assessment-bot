#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات بوابة إصدار v80.4 — حالات Wapiti الإضافية اللي طلبها المالك
في مراجعة الإصدار النهائي (Final Release Gate):

(1) تثبيت ناجح + تشغيل ناجح = SUCCESS والمخرجات موجودة.
(2) فشل التثبيت: متغطي أصلًا في tests/test_v80_4_followup.py
    (ب-3/ب-4: فشل pip = FAILED وسبب حقيقي والثنائي ما بيتنفذش) —
    هنا فحص إحالة/مؤشر بس، من غير تكرار للمحاكاة.
(3) تثبيت ناجح + فشل تنفيذ الفحص (خروج غير صفري، بلا مخرجات)
    = FAILED، أبدًا مش SUCCESS.
(4) فشل الفحص مع بقاء ملف JSON جزئي (حالة ج-4): كانت موثقة هنا
    كاكتشاف — العقد القديم كان بيحكم SUCCESS شكلي لأن CMD_WAPITI
    بيبتلع خروج الفاحص بـ`|| echo`. المالك قرر الإصلاح صراحة
    (2026-12-01 21:13 EET: «صلّح ج-4 وكمّل البوابة»)، فالأمر بقى
    بيمرّر كود خروج الفاحص (WAPITI_RC) وخروج الأمر النهائي هو
    الكود ده، والفحص ده بيأكد السلوك بعد الإصلاح: FAILED بسبب
    حقيقي (exit 3) رغم وجود الـJSON الجزئي والمخرجات المعلنة.
    انظر V80.4-RELEASE-READINESS-ADDENDUM.md.
(5) الفحص بيخرج 0 لكن المخرجات المعلنة المطلوبة غايبة = FAILED
    (قاعدة المخرجات المفقودة)، مش SUCCESS.
(6) سجل التثبيت wapiti-install.log بيتحفظ بمحتواه الحقيقي بعد
    التثبيت الناجح وبعد الفاشل على السواء.

المحاكاة بتشغّل كتلة run_tool الحقيقية من scan.yml مع pip/wapiti
وهميين — نفس نمط test_v80_4_followup.py. مفيش أي تغيير في عقد
الأدوات أو شروط نجاحها في الملف ده.

التشغيل:  python3 tests/test_v80_4_wapiti_gate.py
"""
import os
import re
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


import yaml  # noqa: E402

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('ج-0: نسختا scan.yml متطابقتان', wf_text == prep_text)


def extract_cmd(name):
    m = re.search(r"%s='([^']*)'" % name, wf_text)
    return m.group(1) if m else None


cmd_w = extract_cmd('CMD_WAPITI')
check('ج-0ب: CMD_WAPITI قابل للاستخراج', bool(cmd_w))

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

DOM = 'example.test'
DRIVER = ("CMD_WAPITI='%s'\n"
          "run_tool wapiti 60 \"$CMD_WAPITI\" "
          "'wapiti.json,sec-wapiti.txt'\n") % cmd_w


def wapiti_sandbox(pip_body, wapiti_body):
    td = tempfile.mkdtemp(prefix='v804wg-')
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


def run_driver(cwd, bin_dir):
    env = dict(os.environ)
    env['RT_MANIFEST'] = os.path.join(cwd, 'rt-manifest.tsv')
    env['DOMAIN'] = DOM
    env['PATH'] = bin_dir + ':' + env['PATH']
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', STUBS + RT_BLOCK + '\n' + DRIVER],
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
    log = ''
    lp = os.path.join(cwd, 'log-wapiti.txt')
    if os.path.exists(lp):
        log = open(lp, encoding='utf-8').read()
    return r, man, log


def read_out(out, name):
    p = os.path.join(out, name)
    return open(p, encoding='utf-8').read() if os.path.exists(p) else None


# ---------- (2) إحالة لفشل التثبيت المتغطي في ملف المتابعة ----------
fu = open(os.path.join(ROOT, 'tests', 'test_v80_4_followup.py'),
          encoding='utf-8').read()
check('ج-2 (إحالة): فشل التثبيت متغطي في test_v80_4_followup.py '
      '(ب-3/ب-4: FAILED + خطأ pip الحقيقي + الثنائي ما بيتنفذش) — '
      'مؤشر بس، من غير تكرار المحاكاة',
      'ب-3' in fu and 'ب-4' in fu and 'SIM-PIP-FAIL-ZQX' in fu
      and 'wapiti-invoked.marker' in fu)

# ---------- (1) تثبيت ناجح + تشغيل ناجح ----------
PIP_OK_LOUD = ('#!/bin/sh\n'
               'echo "Successfully installed wapiti3-3.2.0 (SIM)"\n'
               'exit 0\n')
WAPITI_OK = ('#!/bin/sh\n'
             'if [ "$1" = "--version" ]; then echo "Wapiti 3.2.0"; '
             'exit 0; fi\n'
             'out=""; prev=""; for a in "$@"; do '
             'if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done\n'
             'printf "{\\"infos\\": {}, \\"vulnerabilities\\": {}}" '
             '> "$out"\n'
             'exit 0\n')
td, out, bin_dir = wapiti_sandbox(PIP_OK_LOUD, WAPITI_OK)
r, man, log = run_driver(out, bin_dir)
check('ج-1: تثبيت ناجح + تشغيل ناجح = SUCCESS والمخرجات المعلنة '
      'موجودة فعلًا',
      man.get('wapiti', {}).get('status') == 'SUCCESS'
      and os.path.exists(os.path.join(out, 'wapiti.json'))
      and os.path.exists(os.path.join(out, 'sec-wapiti.txt')),
      str(man.get('wapiti'))[:200])

# ---------- (6-أ) سجل التثبيت بعد نجاح ----------
ilog = read_out(out, 'wapiti-install.log')
check('ج-6أ: wapiti-install.log محفوظ بمحتوى التثبيت الحقيقي '
      'بعد تثبيت ناجح',
      ilog is not None and 'Successfully installed wapiti3-3.2.0' in ilog,
      (ilog or 'MISSING')[:120])

# ---------- (3) تثبيت ناجح + فشل تنفيذ الفحص (بلا مخرجات) ----------
WAPITI_SCANFAIL = ('#!/bin/sh\n'
                   'if [ "$1" = "--version" ]; then '
                   'echo "Wapiti 3.2.0"; exit 0; fi\n'
                   'echo "SIM-SCAN-CRASH-ZQX: engine died" >&2\n'
                   'exit 2\n')
td, out, bin_dir = wapiti_sandbox(PIP_OK_LOUD, WAPITI_SCANFAIL)
r, man, log = run_driver(out, bin_dir)
check('ج-3: فشل تنفيذ الفحص (خروج 2، بلا wapiti.json) = FAILED '
      'مش SUCCESS — قاعدة المخرجات المفقودة بتمسك اللي الأمر ابتلعه',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'wapiti.json' in man.get('wapiti', {}).get('reason', ''),
      str(man.get('wapiti'))[:300])

# ---------- (5) خروج 0 من الفاحص لكن المخرجات المعلنة غايبة ----------
WAPITI_SILENT_OK = ('#!/bin/sh\n'
                    'if [ "$1" = "--version" ]; then '
                    'echo "Wapiti 3.2.0"; exit 0; fi\n'
                    'exit 0\n')
td, out, bin_dir = wapiti_sandbox(PIP_OK_LOUD, WAPITI_SILENT_OK)
r, man, log = run_driver(out, bin_dir)
check('ج-5: الفاحص خرج 0 بس ما سابش wapiti.json = FAILED '
      '(مخرجات معلنة مفقودة)، مش SUCCESS شكلي',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'wapiti.json')),
      str(man.get('wapiti'))[:300])

# ---------- (4) فشل الفحص مع ملف JSON جزئي — ج-4 بعد إصلاح المالك ----------
WAPITI_PARTIAL = r'''#!/bin/sh
if [ "$1" = "--version" ]; then echo "Wapiti 3.2.0"; exit 0; fi
out=""; prev=""; for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done
printf '%s' '{"infos": {"target": "https://example.test/"}, "vulnerabilities": {"SQL Injection": [{"level": 2, "parameter": "id' > "$out"
echo "SIM-SCAN-DIED-MIDWRITE-ZQX" >&2
exit 3
'''
td, out, bin_dir = wapiti_sandbox(PIP_OK_LOUD, WAPITI_PARTIAL)
r, man, log = run_driver(out, bin_dir)
partial = read_out(out, 'wapiti.json')
check('ج-4 (بعد إصلاح المالك 2026-12-01): فشل الفحص (خروج 3) '
      'مع JSON جزئي موجود + sec-wapiti.txt موجود = FAILED بسبب '
      'حقيقي (exit 3) — خروج الفاحص ما عادش بيتبتلع بـ|| echo، '
      'والأمر بيخرج بكود الفاحص نفسه (WAPITI_RC)، فالعقد بيحكم '
      'فشل رغم وجود المخرجات المعلنة. (قبل الإصلاح كان الحكم '
      'SUCCESS شكلي — اكتشاف موثق في V80.4-RELEASE-READINESS.md)',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'exit 3' in man.get('wapiti', {}).get('reason', '')
      and partial is not None and 'SQL Injection' in partial
      and 'فشل التشغيل الأساسي' in log,
      str(man.get('wapiti'))[:200])
print('✅ اكتشاف ج-4 اتصلح بقرار المالك (2026-12-01): فحص Wapiti '
      'فاشل ساب JSON جزئي بيتحكم FAILED دلوقتي — ابتلاع || echo '
      'و|| true اتشال من CMD_WAPITI/CMD_WAPITI_ACTIVE وخروج الأمر '
      'بقى كود خروج الفاحص/التحويل نفسه. انظر '
      'V80.4-RELEASE-READINESS-ADDENDUM.md')

# ---------- (6-ب) سجل التثبيت بعد فشل ----------
PIP_FAIL_LOUD = ('#!/bin/sh\n'
                 'echo "SIM-PIP-DEATH-ZQX: network unreachable" >&2\n'
                 'exit 1\n')
td, out, bin_dir = wapiti_sandbox(PIP_FAIL_LOUD, WAPITI_OK)
r, man, log = run_driver(out, bin_dir)
ilog = read_out(out, 'wapiti-install.log')
check('ج-6ب: فشل التثبيت = FAILED، وwapiti-install.log محفوظ '
      'بخطأ pip الحقيقي، والخطأ واصل سجل الأداة كمان',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and ilog is not None and 'SIM-PIP-DEATH-ZQX' in ilog
      and 'SIM-PIP-DEATH-ZQX' in log,
      str(man.get('wapiti'))[:200])

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات بوابة Wapiti الإضافية عدّت '
      '(واكتشاف ج-4 اتصلح بقرار المالك — الفحص الفاشل بقى FAILED)')
