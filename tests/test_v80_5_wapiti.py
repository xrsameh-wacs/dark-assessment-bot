#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v80.5 — P4: إصلاح Wapiti.

العيب من تشغيلة لايف #9 (log-wapiti.txt سطر 10، حرفيًا):
  Invalid argument for option -m: Invalid module specified:
  [!] Unable to find a module named wappalyzer
الـ workflow كان بيحط «wappalyzer» في قائمة -m للوضع السلبي
و«blindsql» في النشط، والحزمة كانت بتتثبت من غير تثبيت إصدار
(pip install wapiti3) — فالإصدار الفعلي وقت التشغيلة كان
3.3.5 (ver-wapiti.txt في أدلة التشغيلة)، والوحدتين مش موجودتين
في 3.3.5: فحص الوحدات اتعمل على حزمة wapiti3==3.3.5 نفسها
(pip download + قراءة wapitiCore/attack/mod_*.py وكل خاصية
name و presets في core.py) — قائمة 3.3.5 الكاملة 38 وحدة
مضمّنة تحت.

الإصلاح: تثبيت wapiti3==3.3.5 + wappalyzer→wapp (اسم الوحدة
الحقيقي في 3.3.5) + حذف blindsql (sql وtimesql بيغطوا المجال).
العقد القديم (ج-4) زي ما هو: فشل الفاحص أو التحويل ⇒ FAILED.

الحالات:
- هـ-0: النسختان متطابقتان + التثبيت موجود في الأمرين.
- هـ-1: قوائم -m في الأمرين ⊆ وحدات 3.3.5 الحقيقية،
  وwappalyzer/blindsql غايبين وwapp حاضرة في السلبي.
- هـ-2: محاكاة خطأ التشغيلة #9 حرفيًا (خروج 2 + رسالة الوحدة
  + JSON جزئي) ⇒ FAILED exit 2.
- هـ-3: خروج 0 + JSON سليم ⇒ SUCCESS والتحويل طلع نتائج.
- هـ-4: خروج 0 + JSON فاسد (التحويل يفشل) ⇒ FAILED — النجاح
  مشروط بنجاح التحويل مش بخروج الفاحص بس.

التشغيل:  python3 tests/test_v80_5_wapiti.py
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

# وحدات Wapiti 3.3.5 الحقيقية — من الحزمة نفسها (38 وحدة):
# presets["all"] في wapitiCore/attack/modules/core.py + خاصية
# name في كل mod_*.py (mod_wapp.py اسمه "wapp" مش wappalyzer،
# ومفيش أي ملف في الحزمة فيه "blindsql")
MODULES_335 = {
    'backup', 'brute_login_form', 'buster', 'cms', 'cookieflags',
    'crlf', 'csp', 'csrf', 'exec', 'file', 'htaccess', 'htp',
    'http_headers', 'https_redirect', 'inconsistent_redirection',
    'information_disclosure', 'ldap', 'log4shell', 'methods',
    'network_device', 'nikto', 'permanentxss', 'printer', 'redirect',
    'shellshock', 'spring4shell', 'sql', 'ssl', 'ssrf',
    'stacktrace_disclosure', 'takeover', 'timesql',
    'unsecure_password', 'upload', 'wapp', 'wp_enum', 'xss', 'xxe',
}

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('هـ-0: نسختا scan.yml متطابقتان', wf_text == prep_text)


def extract_cmd(name):
    m = re.search(r"%s='([^']*)'" % name, wf_text)
    return m.group(1) if m else None


cmd_w = extract_cmd('CMD_WAPITI')
cmd_wa = extract_cmd('CMD_WAPITI_ACTIVE')
check('هـ-0ب: الأمران قابلان للاستخراج', bool(cmd_w) and bool(cmd_wa))
check('هـ-0ج: تثبيت الإصدار wapiti3==3.3.5 في الأمرين',
      'wapiti3==3.3.5' in cmd_w and 'wapiti3==3.3.5' in cmd_wa)


def modules_of(cmd):
    m = re.search(r'-m\s+([a-z0-9_,]+)', cmd)
    return set(m.group(1).split(',')) if m else set()


mw, mwa = modules_of(cmd_w), modules_of(cmd_wa)
check('هـ-1: وحدات الوضع السلبي كلها موجودة في 3.3.5',
      mw and mw <= MODULES_335, sorted(mw - MODULES_335))
check('هـ-1ب: وحدات الوضع النشط كلها موجودة في 3.3.5',
      mwa and mwa <= MODULES_335, sorted(mwa - MODULES_335))
check('هـ-1ج: wappalyzer وblindsql اختفوا وwapp حاضرة في السلبي',
      'wappalyzer' not in mw | mwa and 'blindsql' not in mw | mwa
      and 'wapp' in mw)
check('هـ-1د: الوضع النشط لسه مقفول افتراضيًا (البوابة زي ما هي)',
      'WAPITI_ACTIVE' in wf_text)

# ---------------- محاكاة run_tool (نفس نمط اختبار ج-4) ----------------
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
    td = tempfile.mkdtemp(prefix='v805wap-')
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


def run_driver(cwd, bin_dir, cmd):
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


PIP_OK = ('#!/bin/sh\n'
          'echo "Successfully installed wapiti3-3.3.5 (SIM)"\n'
          'exit 0\n')

# خطأ التشغيلة #9 حرفيًا (من log-wapiti.txt) + JSON جزئي + خروج 2
WAPITI_BAD_MODULE = r'''#!/bin/sh
if [ "$1" = "--version" ]; then echo "Wapiti 3.3.5"; exit 0; fi
out=""; prev=""; for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done
printf '%%s' '{"infos": {"target": "https://example.test/"}, "vulnerabilities": {}}' > "$out"
echo "Invalid argument for option -m: Invalid module specified: [!] Unable to find a module named wappalyzer" >&2
exit 2
'''

WAPITI_OK = ('#!/bin/sh\n'
             'if [ "$1" = "--version" ]; then echo "Wapiti 3.3.5"; '
             'exit 0; fi\n'
             'out=""; prev=""; for a in "$@"; do '
             'if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done\n'
             'printf "{\\"infos\\": {\\"target\\": '
             '\\"https://example.test/\\"}, \\"vulnerabilities\\": {}}" '
             '> "$out"\n'
             'exit 0\n')

WAPITI_CORRUPT = ('#!/bin/sh\n'
                  'if [ "$1" = "--version" ]; then echo "Wapiti 3.3.5"; '
                  'exit 0; fi\n'
                  'out=""; prev=""; for a in "$@"; do '
                  'if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; '
                  'done\n'
                  'printf "NOT-JSON-AT-ALL{{{" > "$out"\n'
                  'exit 0\n')

# ---------- هـ-2: خطأ الوحدة (تشغيلة #9) ⇒ FAILED ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_BAD_MODULE)
r, man, log = run_driver(out, bin_dir, cmd_w)
check('هـ-2: خطأ «Invalid module» (خروج 2) مع JSON جزئي موجود '
      '= FAILED exit 2 ورسالة الخطأ الأصلية في السجل',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'exit 2' in man.get('wapiti', {}).get('reason', '')
      and 'Unable to find a module named wappalyzer' in log,
      str(man.get('wapiti'))[:300])

# ---------- هـ-3: مسار سليم كامل ⇒ SUCCESS ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_OK)
r, man, log = run_driver(out, bin_dir, cmd_w)
sec = os.path.join(out, 'sec-wapiti.txt')
check('هـ-3: خروج 0 + JSON سليم + تحويل ناجح = SUCCESS',
      man.get('wapiti', {}).get('status') == 'SUCCESS'
      and os.path.exists(os.path.join(out, 'wapiti.json'))
      and os.path.exists(sec)
      and 'WAPITI' in open(sec, encoding='utf-8').read(),
      str(man.get('wapiti'))[:200])

# ---------- هـ-4: خروج 0 + JSON فاسد ⇒ FAILED (التحويل شرط) ----------
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_CORRUPT)
r, man, log = run_driver(out, bin_dir, cmd_w)
check('هـ-4: الفاحص خرج 0 لكن التحويل فشل (JSON فاسد) = FAILED — '
      'النجاح مشروط باكتمال الفحص ونجاح التحويل معًا',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'فشل تحويل' in log,
      str(man.get('wapiti'))[:300] + ' | log: ' + log[:200])

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات Wapiti v80.5 عدّت')
