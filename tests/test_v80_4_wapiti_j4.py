#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات إصلاح ج-4 (قرار المالك 2026-12-01 21:13 EET:
«صلّح ج-4 وكمّل البوابة»).

العيب الأصلي (موثق في V80.4-RELEASE-READINESS.md §5): فحص Wapiti
فاشل (خروج غير صفري) يسيب ملف wapiti.json جزئي كان بيتحكم SUCCESS،
لأن CMD_WAPITI/CMD_WAPITI_ACTIVE كانوا بيبتلعوا خروج الفاحص
بـ`|| echo` وخروج التحويل بـ`|| true`، فالأمر بيخرج 0 والمخرجات
المعلنة موجودة فعقد run_tool بيعدّيه.

الإصلاح: الأمر بيحتفظ بكود خروج الفاحص في WAPITI_RC (وبيكويه بكود
خروج التحويل لو التحويل فشل والفاحص كان سليم)، وبيخرج في الآخر
بـ`exit $WAPITI_RC` — فشل الفاحص ⇒ خروج غير صفري من الأمر ⇒
run_tool FAILED بسبب حقيقي (exit N)، والـJSON الجزئي بيبقى دليل
محفوظ مش سبب نجاح شكلي.

الحالات هنا (نفس نمط محاكاة test_v80_4_wapiti_gate.py — كتلة
run_tool الحقيقية من scan.yml مع pip/wapiti وهميين):
- د-1: CMD_WAPITI (سلبي): خروج 3 + JSON جزئي ⇒ FAILED (exit 3).
- د-2: CMD_WAPITI_ACTIVE (نشط): خروج 3 + JSON جزئي ⇒ FAILED.
- د-3: CMD_WAPITI_ACTIVE (نشط): تثبيت + تشغيل ناجحان ⇒ SUCCESS
  (ضابط: الإصلاح ما كسرش المسار السليم للوضع النشط).
- د-4: CMD_WAPITI (سلبي): خروج 1 + JSON جزئي ⇒ FAILED (exit 1) —
  الإصلاح مربوط بكود الخروج نفسه مش برقم 3 بالذات.

التشغيل:  python3 tests/test_v80_4_wapiti_j4.py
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
check('د-0: نسختا scan.yml متطابقتان', wf_text == prep_text)


def extract_cmd(name):
    m = re.search(r"%s='([^']*)'" % name, wf_text)
    return m.group(1) if m else None


cmd_w = extract_cmd('CMD_WAPITI')
cmd_wa = extract_cmd('CMD_WAPITI_ACTIVE')
check('د-0ب: الأمران قابلان للاستخراج',
      bool(cmd_w) and bool(cmd_wa))
check('د-0ج: مفيش ابتلاع خروج باقي في الأمرين (لا || echo على '
      'الفاحص ولا || true على التحويل) وخروج الأمر هو WAPITI_RC',
      '|| echo "WAPITI فشل التشغيل الأساسي' not in cmd_w
      and '|| echo "WAPITI فشل التشغيل الأساسي' not in cmd_wa
      and '--convert wapiti wapiti.json sec-wapiti.txt || true'
      not in cmd_w
      and '--convert wapiti wapiti.json sec-wapiti.txt || true'
      not in cmd_wa
      and cmd_w.endswith('exit $WAPITI_RC')
      and cmd_wa.endswith('exit $WAPITI_RC'))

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


def wapiti_sandbox(pip_body, wapiti_body):
    td = tempfile.mkdtemp(prefix='v804j4-')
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


def run_driver(cwd, bin_dir, cmd, cmd_name):
    driver = ("CMD_WAPITI='%s'\n"
              "run_tool wapiti 60 \"$CMD_WAPITI\" "
              "'wapiti.json,sec-wapiti.txt'\n") % cmd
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
    log = ''
    lp = os.path.join(cwd, 'log-wapiti.txt')
    if os.path.exists(lp):
        log = open(lp, encoding='utf-8').read()
    return r, man, log


def read_out(out, name):
    p = os.path.join(out, name)
    return open(p, encoding='utf-8').read() if os.path.exists(p) else None


PIP_OK = ('#!/bin/sh\n'
          'echo "Successfully installed wapiti3-3.2.0 (SIM)"\n'
          'exit 0\n')


def wapiti_partial(rc):
    return r'''#!/bin/sh
if [ "$1" = "--version" ]; then echo "Wapiti 3.2.0"; exit 0; fi
out=""; prev=""; for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done
printf '%%s' '{"infos": {"target": "https://example.test/"}, "vulnerabilities": {"SQL Injection": [{"level": 2, "parameter": "id' > "$out"
echo "SIM-SCAN-DIED-MIDWRITE-ZQX" >&2
exit %d
''' % rc


WAPITI_OK = ('#!/bin/sh\n'
             'if [ "$1" = "--version" ]; then echo "Wapiti 3.2.0"; '
             'exit 0; fi\n'
             'out=""; prev=""; for a in "$@"; do '
             'if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done\n'
             'printf "{\\"infos\\": {}, \\"vulnerabilities\\": {}}" '
             '> "$out"\n'
             'exit 0\n')

# ---------- د-1: سلبي — خروج 3 + JSON جزئي ⇒ FAILED ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, wapiti_partial(3))
r, man, log = run_driver(out, bin_dir, cmd_w, 'CMD_WAPITI')
partial = read_out(out, 'wapiti.json')
check('د-1 (ج-4، سلبي): فشل الفحص (خروج 3) مع JSON جزئي موجود '
      '= FAILED بسبب exit 3، والـJSON الجزئي محفوظ كدليل وسطر '
      'الفشل الأصلي في السجل',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'exit 3' in man.get('wapiti', {}).get('reason', '')
      and partial is not None and 'SQL Injection' in partial
      and 'فشل التشغيل الأساسي' in log
      and 'FAILED مش SUCCESS' in log,
      str(man.get('wapiti'))[:300])

# ---------- د-2: نشط — خروج 3 + JSON جزئي ⇒ FAILED ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, wapiti_partial(3))
r, man, log = run_driver(out, bin_dir, cmd_wa, 'CMD_WAPITI_ACTIVE')
partial = read_out(out, 'wapiti.json')
check('د-2 (ج-4، نشط): فشل الفحص (خروج 3) مع JSON جزئي موجود '
      '= FAILED بسبب exit 3 في CMD_WAPITI_ACTIVE كمان',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'exit 3' in man.get('wapiti', {}).get('reason', '')
      and partial is not None and 'SQL Injection' in partial
      and 'فشل التشغيل الأساسي' in log,
      str(man.get('wapiti'))[:300])

# ---------- د-3: نشط — المسار السليم ⇒ SUCCESS ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_OK)
r, man, log = run_driver(out, bin_dir, cmd_wa, 'CMD_WAPITI_ACTIVE')
check('د-3 (ضابط، نشط): تثبيت ناجح + تشغيل ناجح في الوضع النشط '
      '= SUCCESS والمخرجات موجودة (الإصلاح ما كسرش المسار السليم)',
      man.get('wapiti', {}).get('status') == 'SUCCESS'
      and os.path.exists(os.path.join(out, 'wapiti.json'))
      and os.path.exists(os.path.join(out, 'sec-wapiti.txt')),
      str(man.get('wapiti'))[:200])

# ---------- د-4: سلبي — خروج 1 + JSON جزئي ⇒ FAILED ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, wapiti_partial(1))
r, man, log = run_driver(out, bin_dir, cmd_w, 'CMD_WAPITI')
check('د-4 (ج-4، كود مختلف): فشل الفحص (خروج 1) مع JSON جزئي '
      '= FAILED بسبب exit 1 — الحكم مربوط بكود الخروج نفسه',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'exit 1' in man.get('wapiti', {}).get('reason', ''),
      str(man.get('wapiti'))[:300])

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات إصلاح ج-4 عدّت — الفحص الفاشل بقى FAILED '
      'في الوضعين السلبي والنشط')
