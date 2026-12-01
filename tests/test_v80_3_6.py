# -*- coding: utf-8 -*-
"""اختبارات v80.3.6 — إصلاحا قبول GitHub Actions.

المشكلتان (مؤكدتان من سجلات تشغيل حقيقية في مستودع التحقق):
1. scan.yml كان 645,815 بايت — فوق حد GitHub Actions الأقصى
   500KB لملف الـworkflow — بسبب 7 كتل base64 مضمّنة (واحدة في
   كل كتلة run_tool) من مصدر scanner/rtclean.c.
2. rtclean-verify.yml كان مرفوضًا عند التحقق: السطر 42 عرّف
   VERIFY_LOG_DIR بتعبير سياق runner داخل env على مستوى الـjob،
   وسياق runner غير متاح في ذلك الموضع.

عقد v80.3.6:
- الـbase64 اتنقل لملف مستقل واحد scanner/rtclean.b64 يفكّ إلى
  rtclean.c بايت بايت. مسار الـfallback في _rt_helper_bin بيحلّ
  مسار الملف (RT_CLEAN_B64_FILE ← أخ RT_ROOT/scanner ← بحث
  صاعد ← مسار نسبي للـcheckout) وبيتحقق fail-closed من هاش
  ملف الـblob ومن هاش المفكوك قبل أي تصريف.
- scan.yml النهائي < 500,000 بايت بهامش موثّق، والنسختان
  متطابقتان، ومفيش أي كتلة مضمّنة فاضلة.
- rtclean-verify.yml: مفيش تعبير runner برّه مستوى الخطوات؛
  VERIFY_LOG_DIR بيُضبط بخطوة تهيئة عبر $GITHUB_ENV من
  $RUNNER_TEMP، والرفع بيستخدم تعبير env في with:، وpin-check
  بيغطي 5 ملفات بقيم v80.3.6 (منها الـblob والاختبار المكيّف).
"""
import base64 as _b64
import hashlib
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


import yaml  # noqa: E402

SRC_SHA = 'f77dc2cc8f10c164ac1d22a1ed6a6f19f2e2ed788c0005a1ab9514ad6ca44166'
LIMIT = 500000

wf_path = os.path.join(ROOT, '.github', 'workflows', 'scan.yml')
prep_path = os.path.join(ROOT, 'workflows-prepared', 'scan.yml')
blob_path = os.path.join(ROOT, 'scanner', 'rtclean.b64')
csrc_path = os.path.join(ROOT, 'scanner', 'rtclean.c')
verify_path = os.path.join(ROOT, '.github', 'workflows',
                           'rtclean-verify.yml')

wf_bytes = open(wf_path, 'rb').read()
prep_bytes = open(prep_path, 'rb').read()
wf_text = wf_bytes.decode('utf-8')

# ============ أ) الحجم والهامش والتطابق =====================
check('أ: نسختا scan.yml متطابقتان بايت بايت', wf_bytes == prep_bytes)
_size = len(wf_bytes)
_margin = LIMIT - _size
check('أ: scan.yml تحت حد GitHub 500,000 بايت بهامش موثّق '
      '(الحجم=%d، الهامش=%d بايت = %.1f%%)'
      % (_size, _margin, 100.0 * _margin / LIMIT),
      _size < LIMIT and _margin > 0,
      'size=%d margin=%d' % (_size, _margin))
print('   [حجم] scan.yml = %d بايت، الهامش تحت الحد = %d بايت '
      '(%.1f%%)' % (_size, _margin, 100.0 * _margin / LIMIT))
check('أ: مفيش أي كتلة base64 مضمّنة فاضلة في النسختين',
      '_RT_CLEAN_SRC_B64' not in wf_text
      and '_RT_CLEAN_SRC_B64' not in prep_bytes.decode('utf-8'))

# ============ ب) الـblob الخارجي وفك الترميز =================
_blob = open(blob_path, 'rb').read()
_csrc = open(csrc_path, 'rb').read()
_blob_sha = hashlib.sha256(_blob).hexdigest()
check('ب: هاش المصدر نفسه ثابت كما هو (rtclean.c لم يتغير)',
      hashlib.sha256(_csrc).hexdigest() == SRC_SHA)
_decoded = _b64.b64decode(re.sub(rb'\s+', b'', _blob))
check('ب: scanner/rtclean.b64 يفكّ (python) == rtclean.c بايت بايت',
      _decoded == _csrc,
      '%d مقابل %d بايت' % (len(_decoded), len(_csrc)))
_cli = subprocess.run("tr -d '[:space:]' < %s | base64 -d"
                      % blob_path, shell=True, capture_output=True)
check('ب: فك الـblob بأدوات النظام (base64 -d) == rtclean.c '
      'بايت بايت وهاشه f77dc2cc…',
      _cli.returncode == 0 and _cli.stdout == _csrc
      and hashlib.sha256(_cli.stdout).hexdigest() == SRC_SHA)

# ============ ج) ثوابت الهاش وفحوص fail-closed في الكتل ======
_blocks = []
_idx = 0
while True:
    _i = wf_text.find('run_tool() {', _idx)
    if _i < 0:
        break
    _j = wf_text.find('\n          }', _i)
    _blocks.append(wf_text[_i:_j])
    _idx = _j
check('ج: الكتل السبع متطابقة وكلها بتحمل حلّال الـblob وثوابت '
      'هاش الـblob والمصدر مثبّتة',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and all('_rt_clean_b64_file' in _b for _b in _blocks)
      and all(_blob_sha in _b for _b in _blocks)
      and all(SRC_SHA in _b for _b in _blocks),
      '%d نسخ' % len(_blocks))
check('ج: مسار الـfallback مربوط fail-closed (حلّال بيرجع 1 على '
      'أي اختلاف + فحص هاش المفكوك قبل التصريف)',
      all('_rt_clean_b64_file || return 1' in _b for _b in _blocks)
      and all('[ "$(_rt_sha256 "$_src")" = "$_RT_CLEAN_SRC_SHA256" ]'
              ' || return 1' in _b for _b in _blocks)
      and all('[ "$(_rt_sha256 "$_cand")" = "$_RT_CLEAN_B64_SHA256" ]'
              ' || return 1' in _b for _b in _blocks))
check('ج: خطوات بناء المساعد في الوظائف السبع بتتحقق من هاش '
      'المصدر قبل التصريف (sha256sum -c)',
      wf_text.count("sha256sum -c -") == 7
      and wf_text.count(SRC_SHA + '  scanner/rtclean.c') == 7)

# ============ د) سلوك fail-closed فعلي عبر run_tool ==========
wf = yaml.safe_load(wf_text)
_run = [st for st in wf['jobs']['scan']['steps']
        if (st.get('name') or '').startswith('Run orchestrated')
        ][0]['run']
_a = _run.index('run_tool() {')
_b = _run.index('RT_ROOT=$(pwd -P)', _a)
_b = _run.index('\n', _b)
RT_BLOCK = _run[_a:_b]

STUBS = r'''
MANIFEST="$RT_MANIFEST"
mtool() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$MANIFEST"; }
_tool_err_tail() { tail -n 20 "$1" 2>/dev/null | tail -c 900 | tr '\n' ' '; }
'''


def run_harness(driver, cwd, extra_env=None):
    env = dict(os.environ)
    env['RT_MANIFEST'] = os.path.join(cwd, 'rt-manifest.tsv')
    if extra_env:
        env.update(extra_env)
    script = STUBS + RT_BLOCK + '\n' + driver
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', script],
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
    return r, man


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def sandbox(blob_mode):
    td = tempfile.mkdtemp(prefix='v8036-')
    out = os.path.join(td, 'out')
    os.makedirs(os.path.join(out, 'src'))
    write(os.path.join(out, 'sec-y.txt'), 'STALE\n')
    if blob_mode in ('sibling', 'corrupt'):
        dst = os.path.join(td, 'scanner', 'rtclean.b64')
        data = _blob
        if blob_mode == 'corrupt':
            data = data.replace(b'A', b'B', 1)
        os.makedirs(os.path.dirname(dst))
        with open(dst, 'wb') as f:
            f.write(data)
    return td, out


DRV = ("run_tool y 30 'printf \"FRESH\\n\" > sec-y.txt' "
       "'sec-y.txt'\n")

# د-1: مفيش blob في أي مكان → فشل مغلق: الأداة ما اشتغلتش والقديم باقي
td, out = sandbox('none')
r, man = run_harness(DRV, out)
check('د-1: غياب الـblob تمامًا → FAILED مغلق والأداة ما اشتغلتش '
      'والقديم باقي',
      man.get('y', {}).get('status') == 'FAILED'
      and read(os.path.join(out, 'sec-y.txt')) == 'STALE\n',
      str(man.get('y')))

# د-2: blob سليم عند أخ RT_ROOT (تخطيط الـcheckout) → التنظيف
#      بيتبني من الـblob والأداة بتشتغل وSUCCESS
td, out = sandbox('sibling')
r, man = run_harness(DRV, out)
check('د-2: blob سليم بتخطيط الـcheckout → SUCCESS والمحتوى '
      'الجديد مكتوب (المساعد اتبنى من الـblob الخارجي)',
      man.get('y', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'sec-y.txt')) == 'FRESH\n',
      str(man.get('y')))

# د-3: blob تالف (بايت واحد متغير → هاش مختلف) → فشل مغلق
td, out = sandbox('corrupt')
r, man = run_harness(DRV, out)
check('د-3: blob تالف بهاش مختلف → FAILED مغلق والأداة ما '
      'اشتغلتش والقديم باقي (مفيش تخطّي لمرشّح تاني)',
      man.get('y', {}).get('status') == 'FAILED'
      and read(os.path.join(out, 'sec-y.txt')) == 'STALE\n',
      str(man.get('y')))

# د-4: RT_CLEAN_B64_FILE صريح: سليم بيشتغل، وتالف/مفقود بيفشل مغلق
td, out = sandbox('none')
r, man = run_harness(DRV, out,
                     {'RT_CLEAN_B64_FILE': blob_path})
_ok_env = man.get('y', {}).get('status') == 'SUCCESS' \
    and read(os.path.join(out, 'sec-y.txt')) == 'FRESH\n'
td, out = sandbox('none')
_bad = os.path.join(td, 'bad.b64')
with open(_bad, 'wb') as f:
    f.write(_blob.replace(b'A', b'B', 1))
r, man = run_harness(DRV, out, {'RT_CLEAN_B64_FILE': _bad})
_bad_env = man.get('y', {}).get('status') == 'FAILED' \
    and read(os.path.join(out, 'sec-y.txt')) == 'STALE\n'
td, out = sandbox('none')
r, man = run_harness(DRV, out,
                     {'RT_CLEAN_B64_FILE': '/nonexistent/x.b64'})
_miss_env = man.get('y', {}).get('status') == 'FAILED' \
    and read(os.path.join(out, 'sec-y.txt')) == 'STALE\n'
check('د-4: RT_CLEAN_B64_FILE — سليم → SUCCESS، تالف → FAILED '
      'مغلق، مفقود → FAILED مغلق',
      _ok_env and _bad_env and _miss_env)

# ============ هـ) rtclean-verify.yml المصحّح =================
v_text = open(verify_path, encoding='utf-8').read()
v = yaml.safe_load(v_text)
check('هـ: الملف المصحّح موجود وبيتحلّل وحدثه الوحيد '
      'workflow_dispatch وصلاحياته contents: read',
      v['name'] == 'rtclean-verify'
      and list(v[True].keys()) == ['workflow_dispatch']
      and v['permissions'] == {'contents': 'read'})
job = v['jobs']['verify']
check('هـ: مفيش env على مستوى الـjob (موضع خطأ النسخة السابقة) '
      'ومفيش أي تعبير runner في الملف كله',
      job.get('env') is None
      and '${{ runner' not in v_text
      and 'runner.temp' not in v_text)
_exprs = re.findall(r'\$\{\{.*?\}\}', v_text)
check('هـ: التعبير الوحيد الباقي هو env.VERIFY_LOG_DIR في with: '
      'خطوة الرفع (موضع صالح على مستوى الخطوة)',
      _exprs == ['${{ env.VERIFY_LOG_DIR }}'],
      str(_exprs))
_steps = job['steps']
_names = [s.get('name') or '' for s in _steps]
_i_init = next(i for i, n in enumerate(_names)
               if n.startswith('Init verify log dir'))
_i_pin = next(i for i, n in enumerate(_names)
              if n.startswith('Pin-check'))
_init_run = _steps[_i_init]['run']
check('هـ: خطوة التهيئة قبل pin-check وبتضبط VERIFY_LOG_DIR '
      'من $RUNNER_TEMP عبر $GITHUB_ENV (shell مش تعبير)',
      _i_init < _i_pin
      and 'VERIFY_LOG_DIR=$RUNNER_TEMP/verify-logs' in _init_run
      and '>> "$GITHUB_ENV"' in _init_run
      and '${{' not in _init_run)
_up = [s for s in _steps if 'upload-artifact' in str(s.get('uses'))]
check('هـ: خطوة الرفع بتستخدم ${{ env.VERIFY_LOG_DIR }}/ في '
      'with.path',
      len(_up) == 1
      and _up[0]['with']['path'] == '${{ env.VERIFY_LOG_DIR }}/')
_pin_run = _steps[_i_pin]['run']
_live = {}
for _p in ('scanner/rtclean.c', 'scanner/rtclean.b64',
           '.github/workflows/scan.yml',
           'workflows-prepared/scan.yml', 'tests/test_v80_3_5.py'):
    _live[_p] = hashlib.sha256(
        open(os.path.join(ROOT, _p), 'rb').read()).hexdigest()
check('هـ: pin-check بيغطي 5 ملفات بقيم الشجرة الحالية فعلًا '
      '(منها الـblob والاختبار المكيّف وscan.yml الجديد)',
      all(('%s  %s' % (_live[_p], _p)) in _pin_run for _p in _live),
      str(_live))
_blob_step = [s for s in _steps if 'blob' in (s.get('name') or '')]
check('هـ: خطوة تحقق الـblob الخارجي موجودة وبتفحص الملف '
      'المستقل، ومفيش أي خطوة بتستخرج كتل مضمّنة من scan.yml',
      len(_blob_step) == 1
      and 'scanner/rtclean.b64' in _blob_step[0]['run']
      and "_RT_CLEAN_SRC_B64='" not in v_text
      and '${{ secrets' not in v_text)
_bn_bad = 0
for _s in _steps:
    if isinstance(_s, dict) and _s.get('run'):
        _r = subprocess.run(['bash', '-n'],
                            input=_s['run'].encode(),
                            capture_output=True)
        if _r.returncode != 0:
            _bn_bad += 1
check('هـ: bash -n نضيف على كل بلوكات run في الملف المصحّح',
      _bn_bad == 0)

# ============ و) نفس فئة الخطأ في scan.yml ==================
check('و: scan.yml — مفيش سياق runner في env مستوى الـworkflow '
      'أو أي job (نفس فئة خطأ verify القديم)',
      not (isinstance(wf.get('env'), dict)
           and any('runner' in str(x)
                   for x in wf['env'].values()))
      and all(not (isinstance(j.get('env'), dict)
                   and any('runner' in str(x)
                           for x in j['env'].values()))
              for j in wf['jobs'].values()))
_runner_exprs = re.findall(r'\$\{\{\s*runner\.[A-Za-z]+\s*\}\}',
                           wf_text)
check('و: تعبيرات runner في scan.yml كلها runner.os داخل '
      'خطوات (with مفاتيح cache) — مواضع صالحة على مستوى الخطوة',
      len(_runner_exprs) == 16
      and all(e == '${{ runner.os }}' for e in _runner_exprs),
      str(len(_runner_exprs)))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.6 عدّت')
