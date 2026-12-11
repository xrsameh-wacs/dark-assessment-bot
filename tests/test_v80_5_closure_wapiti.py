# -*- coding: utf-8 -*-
"""v80.5 (إغلاق P3) — إعادة التحقق من إصلاح Wapiti على الحزمة.

إعادة فحص مستقلة لإصلاح الجولة الأولى، على الحزمة الحقيقية
wapiti3==3.3.5 نفسها (pip download للـ wheel وقراءة
wapitiCore/attack/modules/core.py: مجموعة all_modules = ٣٨ اسم
بالضبط، وmod_wapp.py اسمه «wapp»، ومفيش أي وحدة اسمها
«blindsql» أو «wappalyzer» في الحزمة كلها — wappalyzer دي
مكتبة البصمات الداخلية wapitiCore/wappalyzer مش وحدة فحص).

اللي بيتحقق هنا:
- التثبيت wapiti3==3.3.5 موجود في الأمرين وقوائم -m ⊆ الـ٣٨
  الحقيقية، وwapp حاضرة وwappalyzer/blindsql غايبين.
- فشل التثبيت (pip يخرج 1): FAILED وخروج pip مش مقنّع —
  رسالة الفشل وذيل سجل التثبيت ظاهرين في سجل الأداة.
- فشل الفحص من غير أي JSON: FAILED (مفيش نجاح شكلي).
(حالات خطأ الوحدة ونجاح المسار الكامل وفساد JSON متغطية في
test_v80_5_wapiti.py بتاع الجولة الأولى وبتفضل شغالة.)

التشغيل:  python3 tests/test_v80_5_closure_wapiti.py
"""
import os
import re
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


import yaml  # noqa: E402

# وحدات wapiti3==3.3.5 الحقيقية — all_modules من
# wapitiCore/attack/modules/core.py في الـ wheel نفسه (٣٨):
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
assert len(MODULES_335) == 38

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('نسختا scan.yml متطابقتان', wf_text == prep_text)


def extract_cmd(name):
    m = re.search(r"%s='([^']*)'" % name, wf_text)
    return m.group(1) if m else None


cmd_w = extract_cmd('CMD_WAPITI')
cmd_wa = extract_cmd('CMD_WAPITI_ACTIVE')
check('التثبيت المثبّت wapiti3==3.3.5 في الأمرين',
      'pip install -q wapiti3==3.3.5' in cmd_w
      and 'pip install -q wapiti3==3.3.5' in cmd_wa)
check('خروج pip مش مقنّع بأنبوبة: مفيش «| tail» على سطر التثبيت '
      'وذيل السجل بيظهر في فرع الفشل بس',
      'wapiti3==3.3.5 > wapiti-install.log 2>&1 || {' in cmd_w
      and 'tail -n 15 wapiti-install.log' in cmd_w)


def modules_of(cmd):
    m = re.search(r'-m\s+([a-z0-9_,]+)', cmd)
    return set(m.group(1).split(',')) if m else set()


mw, mwa = modules_of(cmd_w), modules_of(cmd_wa)
check('قائمة السلبي (١٢) ⊆ وحدات 3.3.5 الحقيقية',
      len(mw) == 12 and mw <= MODULES_335, sorted(mw - MODULES_335))
check('قائمة النشط (١٥) ⊆ وحدات 3.3.5 الحقيقية',
      len(mwa) == 15 and mwa <= MODULES_335,
      sorted(mwa - MODULES_335))
check('wapp حاضرة في السلبي وwappalyzer وblindsql غايبين من الاتنين',
      'wapp' in mw and 'wappalyzer' not in mw | mwa
      and 'blindsql' not in mw | mwa)
check('مفيش إخفاء خروج في سلسلة الأمرين (|| true / || echo على '
      'مسار الفاحص أو التحويل)',
      '|| true' not in cmd_w and '|| true' not in cmd_wa
      and 'WAPITI_RC' in cmd_w and 'exit $WAPITI_RC' in cmd_w)

# ---------------- محاكاة run_tool ----------------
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
    td = tempfile.mkdtemp(prefix='v805cwap-')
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
    subprocess.run(['bash', '--noprofile', '--norc', '-eo',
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
                                 'reason': parts[2] if len(parts) > 2
                                 else ''}
    log = ''
    lp = os.path.join(cwd, 'log-wapiti.txt')
    if os.path.exists(lp):
        log = open(lp, encoding='utf-8').read()
    return man, log


PIP_FAIL = ('#!/bin/sh\n'
            'echo "ERROR: Could not find a version that satisfies '
            'the requirement wapiti3==3.3.5 (SIM)" >&2\n'
            'exit 1\n')
WAPITI_OK = ('#!/bin/sh\n'
             'if [ "$1" = "--version" ]; then echo "Wapiti 3.3.5"; '
             'exit 0; fi\n'
             'out=""; prev=""; for a in "$@"; do '
             'if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done\n'
             'printf "{\\"infos\\": {\\"target\\": '
             '\\"https://example.test/\\"}, \\"vulnerabilities\\": {}}" '
             '> "$out"\n'
             'exit 0\n')
WAPITI_FAIL_NOJSON = ('#!/bin/sh\n'
                      'if [ "$1" = "--version" ]; then '
                      'echo "Wapiti 3.3.5"; exit 0; fi\n'
                      'echo "Traceback (SIM): scanner crashed" >&2\n'
                      'exit 1\n')
PIP_OK = ('#!/bin/sh\n'
          'echo "Successfully installed wapiti3-3.3.5 (SIM)"\n'
          'exit 0\n')

# فشل التثبيت ⇒ FAILED ورسالة pip ظاهرة في السجل
td, out, bin_dir = wapiti_sandbox(PIP_FAIL, WAPITI_OK)
man, log = run_driver(out, bin_dir, cmd_w)
check('فشل تثبيت pip (خروج 1) = FAILED ورسالة التثبيت في السجل',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'فشل تثبيت' in log
      and 'Could not find a version' in log,
      str(man.get('wapiti'))[:200] + ' | ' + log[:160])

# فشل الفحص من غير JSON خالص ⇒ FAILED
# (تصميم الأمر: sec-wapiti.txt بيتحمل سطر حالة «WAPITI مفيش
# مخرجات JSON صالحة» الموثق بس — سطر حالة بيتصفى من النتائج —
# والحكم النهائي FAILED من كود الخروج، مش نجاح شكلي.)
td, out, bin_dir = wapiti_sandbox(PIP_OK, WAPITI_FAIL_NOJSON)
man, log = run_driver(out, bin_dir, cmd_w)
sec = ''
sp = os.path.join(out, 'sec-wapiti.txt')
if os.path.exists(sp):
    sec = open(sp, encoding='utf-8').read()
check('فشل الفاحص (خروج 1) من غير أي JSON = FAILED مش نجاح شكلي، '
      'والمخرجات سطر حالة موثق بس (مفيش نتائج)',
      man.get('wapiti', {}).get('status') == 'FAILED'
      and 'مفيش مخرجات JSON صالحة' in sec
      and 'WAPITI [' not in sec
      and 'فشل التشغيل الأساسي' in log,
      str(man.get('wapiti'))[:200] + ' | sec: ' + sec[:80])

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
