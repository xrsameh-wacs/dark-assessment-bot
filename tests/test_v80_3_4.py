# -*- coding: utf-8 -*-
"""اختبارات v80.3.4 — إغلاق TOCTOU بحذف مثبّت على موصّلات مفتوحة.

الخلفية (مراجعة v80.3.3 المستقلة، ضرر فعلي مش نظري): قلب متزامن
لمكوّن وسيط بين مجلد داخلي ورابط لمجلد خارجي — بين حلّ الأب في
_rt_in_root وتنفيذ rm في منظّف v80.3.3 — مسح 5 ملفات خارجية رغم
إن المحاولات خلصت FAILED. إعادة فحص -L كانت بتغطي المكوّن الأخير
بس، والحلّ كان بيحصل على نص مسار بيتعاد حلّه وقت الحذف.

عقد v80.3.4:
- الحذف كله عبر مساعد C مُجمَّع (scanner/rtclean.c): بيفتح جذر
  الإخراج مرة واحدة O_DIRECTORY|O_NOFOLLOW وبيجتاز ويمسح بـ
  openat/unlinkat على موصّلات مفتوحة بس. مفيش إعادة حلّ لنصوص
  مسارات، ومفيش تتبّع روابط في أي مكوّن، والرابط بيتمسح هو بس.
- غياب المساعد أو فشل بناؤه = FAILED مغلق. مفيش fallback لـ rm.
- الأب غير الصالح (ملف عادي/رابط متدلّي) = رفض قبل تشغيل الأداة.
- شرط النجاح في كل حالة سباق: صفر حذف خارجي — بتتقاس بهاشات
  SHA-256 لشجرة الحراس الخارجيين قبل/بعد، مش بانتهاء FAILED.

تكييف v80.3.6 (من غير حذف أو إضعاف أي سيناريو): مصدر الـbase64
بتاع الـfallback اتنقل من كتلة مضمّنة في scan.yml لملف خارجي
scanner/rtclean.b64 (حد GitHub 500KB لملف الـworkflow). فحص
التزامن اتعاد توجيهه للملف الخارجي بنفس القوة، والـsandbox بقى
بيحط نسخة الـblob عند <sandbox>/scanner/ محاكاةً للـcheckout
عشان سيناريوهات الـfallback تتتمرن على الآلية الجديدة زي ما هي.

متابعة v80.4 (إصلاح خفقان الهارنس نفسه، من غير لمس أي تأكيد
أمني): كاتب التجهيزات في أقسام السباق كان بيكتب جوه شجرة
المبدّل بيحرّكها (في ج-2 المبدّل بيعيد تسمية realin ذاته)،
فالكتابة كانت بتقع متقطعًا بـ FileNotFoundError. الإصلاح:
تزامن بين الجولات — المبدّل بيقف (SIGSTOP) أثناء كتابة
تجهيزات كل جولة وبيكمل (SIGCONT) قبل استدعاء المنظّف، فالقلب
أثناء التنظيف الفعلي (خاصية السباق تحت الاختبار) زي ما هو.
"""
import contextlib
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD_ROOT = os.path.join(os.path.dirname(ROOT),
                        'assessment-bot-v80.3.3')

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


import yaml  # noqa: E402

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('النسختان متطابقتان بايت بايت', wf_text == prep_text)
wf = yaml.safe_load(wf_text)
check('الـ workflow صالح: 35 وظيفة و9 مدخلات',
      len(wf['jobs']) == 35
      and len(wf[True]['workflow_dispatch']['inputs']) == 9)
scan = wf['jobs']['scan']
run_step = [st for st in scan['steps'] if (st.get('name') or '')
            .startswith('Run orchestrated')][0]
run_block = run_step['run']

_blocks = []
_idx = 0
while True:
    _i = wf_text.find('run_tool() {', _idx)
    if _i < 0:
        break
    _j = wf_text.find('\n          }', _i)
    _blocks.append(wf_text[_i:_j])
    _idx = _j
check('نسخ run_tool السبع متطابقة وبعقد v80.3.4 (مساعد rtclean + '
      'حذف بموصّلات مفتوحة)',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and '_rt_helper_bin' in _blocks[0]
      and '_rt_prefix' in _blocks[0]
      and 'rtclean' in _blocks[0]
      and '_rt_clean_declared' in _blocks[0]
      and '[ -z "$missing" ] && break' in _blocks[0]
      and '[ ! -f "$base" ]' in _blocks[0],
      '%d نسخ' % len(_blocks))
check('مفيش أوامر rm فعليّة جوّه كتلة run_tool (الحذف عبر المساعد بس)',
      'rm -rf --' not in _blocks[0] and 'rm -f --' not in _blocks[0]
      and 'matches=( $base )' not in wf_text
      and 'for m in $f' not in wf_text
      and 'rm -f $base' not in wf_text)
check('سطر التقاط جذر الإخراج موجود بعد كل تعريف run_tool (7 مرات)',
      wf_text.count('RT_ROOT=$(pwd -P)') == 7,
      str(wf_text.count('RT_ROOT=$(pwd -P)')))
_jobs7 = ('scan', 'code', 'identity', 'numbers', 'leaks', 'selfreport',
          'investigate')
check('خطوة بناء rtclean موجودة في الوظائف السبع قبل خطوة التشغيل',
      all(any('rtclean' in (s.get('name') or '')
              for s in wf['jobs'][j]['steps']) for j in _jobs7))
import base64 as _b64  # noqa: E402
# v80.3.6: الـbase64 اتنقل من الكتلة المضمّنة لملف خارجي مستقل
# scanner/rtclean.b64 (الكتلة المضمّنة كبّرت scan.yml فوق حد
# GitHub 500KB). فحص التزامن اتكيّف بنفس القوة: الـblob الخارجي
# بيفكّ للمصدر بايت بايت، والكتل السبع كلها خالية من أي كتلة
# مضمّنة وبتحمل ثوابت هاش الـblob والمصدر مثبّتة — أي انحراف
# في أي كتلة أو في الـblob بيكسر الفحص زي ما كان بيكسره قبل كده.
_blob = open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
             'rb').read()
_embedded = _b64.b64decode(re.sub(rb'\s+', b'', _blob))
_csrc = open(os.path.join(ROOT, 'scanner', 'rtclean.c'), 'rb').read()
check('ملف base64 الخارجي scanner/rtclean.b64 يفكّ == '
      'scanner/rtclean.c بايت بايت (v80.3.6 — كان مضمّنًا في الكتلة)',
      _embedded == _csrc, '%d مقابل %d بايت' % (len(_embedded),
                                                len(_csrc)))
check('الكتل السبع خالية من أي base64 مضمّن وثوابت هاش الـblob '
      'والمصدر مثبّتة في كل كتلة (v80.3.6)',
      all('_RT_CLEAN_SRC_B64' not in _b for _b in _blocks)
      and all('_rt_clean_b64_file' in _b for _b in _blocks)
      and all(hashlib.sha256(_blob).hexdigest() in _b
              for _b in _blocks)
      and all(hashlib.sha256(_csrc).hexdigest() in _b
              for _b in _blocks))

_i = run_block.index('run_tool() {')
_j = run_block.index('RT_ROOT=$(pwd -P)', _i)
_j = run_block.index('\n', _j)
RT_BLOCK = run_block[_i:_j]


def extract_block(wf_path):
    t = open(wf_path, encoding='utf-8').read()
    w = yaml.safe_load(t)
    rb = [st for st in w['jobs']['scan']['steps']
          if (st.get('name') or '').startswith('Run orchestrated')
          ][0]['run']
    a = rb.index('run_tool() {')
    b = rb.index('RT_ROOT=$(pwd -P)', a)
    b = rb.index('\n', b)
    return rb[a:b]


STUBS = r'''
MANIFEST="$RT_MANIFEST"
mtool() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$MANIFEST"; }
_tool_err_tail() { tail -n 20 "$1" 2>/dev/null | tail -c 900 | tr '\n' ' '; }
'''


def run_harness(driver, cwd, extra_env=None, block=None):
    env = dict(os.environ)
    env['RT_MANIFEST'] = os.path.join(cwd, 'rt-manifest.tsv')
    if extra_env:
        env.update(extra_env)
    script = STUBS + (block if block is not None else RT_BLOCK) \
        + '\n' + driver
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


def tree_state(root):
    state = {}
    for dp, dns, fns in os.walk(root):
        for name in dns + fns:
            p = os.path.join(dp, name)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                state[rel] = ('link', os.readlink(p))
            elif os.path.isfile(p):
                with open(p, 'rb') as fh:
                    state[rel] = ('file',
                                  hashlib.sha256(fh.read()).hexdigest())
            elif os.path.isdir(p):
                state[rel] = ('dir',)
    return state


def sandbox():
    td = tempfile.mkdtemp(prefix='v8034-')
    out = os.path.join(td, 'out')
    outside = os.path.join(td, 'outside')
    os.makedirs(os.path.join(out, 'src'))
    os.makedirs(outside)
    # v80.3.6: الـharness بيحاكي تخطيط الـcheckout الحقيقي — الـblob
    # الخارجي بيتحط عند <sandbox>/scanner/rtclean.b64 (الأخ الشقيق
    # لـ RT_ROOT=out) عشان حلّ مسار الـfallback في الكتلة يلاقيه
    # بنفس القاعدة اللي بيلاقيه بيها في الـcheckout.
    _sc = os.path.join(td, 'scanner')
    os.makedirs(_sc)
    with open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
              'rb') as _f:
        _blob_bytes = _f.read()
    with open(os.path.join(_sc, 'rtclean.b64'), 'wb') as _f:
        _f.write(_blob_bytes)
    return td, out, outside


# ============ أ) بناء المساعد واختباراته المباشرة ==============
BIN = os.path.join(tempfile.mkdtemp(prefix='rtc-bin-'), 'rtclean')
_comp = subprocess.run(['gcc', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-o', BIN,
                        os.path.join(ROOT, 'scanner', 'rtclean.c')],
                       capture_output=True, text=True)
check('أ: المساعد بيتبني بـ gcc -Wall -Wextra -Werror من غير تحذيرات',
      _comp.returncode == 0 and os.path.isfile(BIN),
      _comp.stderr[-200:])


def rtc(root, prefix, path):
    r = subprocess.run([BIN, root, prefix, path],
                       capture_output=True, text=True)
    return r.returncode, r.stderr


td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
write(os.path.join(outside, 'extdir', 'sub', 'inner.txt'), 'SUB\n')
write(os.path.join(out, 'plain.txt'), 'P\n')
write(os.path.join(out, 'tree', 'a', 'b', 'deep.txt'), 'D\n')
write(os.path.join(out, '.hidden.json'), 'H\n')
write(os.path.join(out, '.hdir', 'inside.txt'), 'HI\n')
write(os.path.join(out, 'sp ace&$.txt'), 'SP\n')
os.symlink(os.path.join(outside, 'extdir'), os.path.join(out, 'link'))
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'extlink'))
write(os.path.join(out, 'realdir', 'data.txt'), 'IN\n')
os.symlink('realdir', os.path.join(out, 'alias'))
write(os.path.join(out, 'blocker'), 'F\n')
os.symlink('/nonexistent-target-xyz', os.path.join(out, 'dangle'))
os.symlink(os.path.join(outside, 'extdir', 'precious.txt'),
           os.path.join(out, 'chain2'))
os.symlink('chain2', os.path.join(out, 'chain1'))
before = tree_state(outside)
rcs = {}
rcs['plain'] = rtc(out, '', 'plain.txt')[0]
rcs['tree'] = rtc(out, '', 'tree')[0]
rcs['hidden-file'] = rtc(out, '', '.hidden.json')[0]
rcs['hidden-dir'] = rtc(out, '', '.hdir')[0]
rcs['spaces'] = rtc(out, '', 'sp ace&$.txt')[0]
rcs['link-slash'] = rtc(out, '', 'link/')[0]
rcs['link-multi-slash'] = (os.symlink(
    os.path.join(outside, 'extdir'), os.path.join(out, 'link3')),
    rtc(out, '', 'link3///'))[1][0]
rcs['ext-intermediate'] = rtc(out, '', 'extlink/sub/')[0]
rcs['int-intermediate'] = rtc(out, '', 'alias/data.txt')[0]
rcs['parent-file'] = rtc(out, '', 'blocker/inner.txt')[0]
rcs['parent-dangle'] = rtc(out, '', 'dangle/inner.txt')[0]
rcs['chain-final'] = rtc(out, '', 'chain1/')[0]
rcs['absolute'] = rtc(out, '', '/etc/passwd')[0]
rcs['dot'] = rtc(out, '', '.')[0]
rcs['dotdot'] = rtc(out, '', '..')[0]
rcs['sub-dotdot'] = rtc(out, '', 'realdir/..')[0]
rcs['escape'] = rtc(out, 'src', '../../escape.txt')[0]
rcs['inside-rel'] = (write(os.path.join(out, 'code9.json'), 'C\n'),
                     rtc(out, 'src', '../code9.json'))[1][0]
rcs['missing'] = rtc(out, '', 'nope.txt')[0]
rcs['missing-parent'] = rtc(out, '', 'nodir/f.txt')[0]
check('أ: حذف مباشر — ملف/شجرة/مخفي/مسافات/رابط أخير بسلسلة: كله 0 '
      'واتمسح فعليًا',
      rcs['plain'] == 0 and rcs['tree'] == 0
      and rcs['hidden-file'] == 0 and rcs['hidden-dir'] == 0
      and rcs['spaces'] == 0 and rcs['link-slash'] == 0
      and rcs['link-multi-slash'] == 0 and rcs['chain-final'] == 0
      and not os.path.exists(os.path.join(out, 'plain.txt'))
      and not os.path.exists(os.path.join(out, 'tree'))
      and not os.path.lexists(os.path.join(out, 'link'))
      and not os.path.lexists(os.path.join(out, 'chain1'))
      and os.path.lexists(os.path.join(out, 'chain2')),
      str(rcs))
check('أ: رفض مباشر — وسيط خارجي/أب ملف/أب متدلّي/مطلق/./../جذر: '
      'كله 2',
      rcs['ext-intermediate'] == 2 and rcs['parent-file'] == 2
      and rcs['parent-dangle'] == 2 and rcs['absolute'] == 2
      and rcs['dot'] == 2 and rcs['dotdot'] == 2
      and rcs['sub-dotdot'] == 2 and rcs['escape'] == 2,
      str(rcs))
check('أ: وسيط داخلي بيتنضف من غير ما يتمس، و../ جوه الجذر بيتنضف، '
      'والمفقود مش فشل',
      rcs['int-intermediate'] == 0 and rcs['inside-rel'] == 0
      and rcs['missing'] == 0 and rcs['missing-parent'] == 0
      and os.path.lexists(os.path.join(out, 'alias'))
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data.txt'))
      and not os.path.exists(os.path.join(out, 'code9.json')),
      str(rcs))
check('أ: الخارجي سليم بايت بايت بعد كل الحذف المباشر',
      tree_state(outside) == before)

# أذونات: المساعد كمستخدم nobody على جذر مقفول وعلى مجلد فرعي مقفول
td, out, outside = sandbox()
write(os.path.join(out, 'locked', 'f.txt'), 'L\n')
write(os.path.join(outside, 'sentinel.txt'), 'SENT\n')
os.chmod(td, 0o755)
os.chmod(out, 0o755)
os.chmod(os.path.join(out, 'locked'), 0o000)
os.chmod(os.path.join(out, 'src'), 0o755)
os.chmod(BIN, 0o755)
os.chmod(os.path.dirname(BIN), 0o755)
before = tree_state(outside)
try:
    _sp = subprocess.run(
        ['setpriv', '--reuid=65534', '--regid=65534',
         '--clear-groups', BIN, out, '', 'locked/f.txt'],
        capture_output=True, text=True, timeout=30)
    _perm_rc = _sp.returncode
except Exception as e:  # setpriv مش متاح — نسجّلها بصراحة
    _perm_rc = -99
    print('   (setpriv فشل: %s)' % e)
check('أ: أذونات غير كافية (nobody على مجلد مقفول) → فشل حذف (3) '
      'والملف باقي',
      _perm_rc == 3
      and read(os.path.join(out, 'locked', 'f.txt')) == 'L\n'
      and tree_state(outside) == before,
      'rc=%s' % _perm_rc)
os.chmod(os.path.join(out, 'locked'), 0o755)

# المساعد بيتقتل في نص التنظيف: شجرة كبيرة + SIGKILL
td, out, outside = sandbox()
for i in range(2000):
    write(os.path.join(out, 'big', 'd%04d' % i, 'f.txt'), 'B\n')
write(os.path.join(outside, 'sentinel.txt'), 'SENT\n')
before = tree_state(outside)
_p = subprocess.Popen([BIN, out, '', 'big'],
                      stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL)
time.sleep(0.05)
_p.send_signal(signal.SIGKILL)
_killed_rc = _p.wait()
check('أ: المساعد اتقتل بـ SIGKILL أثناء التنظيف → مات بالإشارة '
      'ومفيش أي أثر برّه الجذر',
      _killed_rc == -signal.SIGKILL and tree_state(outside) == before,
      'rc=%s' % _killed_rc)

# ============ ب) هارنس السباق: سلامة الأداة ضد v80.3.3 ==========
# نشر عدّاد القلبات ذرّي (متابعة v80.4، عيب تزامن تاني في
# الهارنس نفسه): الكتابة المباشرة بـ open(cntf,'w') كانت بتخلي
# stop_flipper يقرأ ملف مبتور/فاضي لو SIGTERM وقع في نص إعادة
# الكتابة (النشر بيحصل كل 100 قلبة) فيرجع العدّاد -1 ويسقط فحص
# الضابط «مبدّل لوحده» رغم إن القلبات حصلت فعلًا — سقط مرة في
# حزمة كاملة بعد 10 تشغيلات منفصلة ناجحة. النشر بقى: كتابة
# لملف مؤقت + os.replace (استبدال ذرّي) + نشر أولي عند البدء،
# فالقارئ دايمًا بيشوف عدّادًا كاملًا. آلية القلب نفسها
# (unlink/symlink) ما اتغيرتش بحرف.
FLIPPER = r'''
import os, sys
a, t1, t2, cntf = sys.argv[1:5]
def publish(n):
    tmp = cntf + '.tmp'
    with open(tmp, 'w') as f: f.write(str(n))
    os.replace(tmp, cntf)
n = 0
publish(0)
while True:
    for t in (t1, t2):
        try: os.unlink(a)
        except FileNotFoundError: pass
        try: os.symlink(t, a)
        except FileExistsError: pass
        n += 1
        if n % 100 == 0:
            publish(n)
'''


def race_setup():
    td, out, outside = sandbox()
    realin = os.path.join(out, 'realin')
    extdir = os.path.join(outside, 'extdir')
    names = ['f%02d.txt' % i for i in range(20)]
    for n in names:
        write(os.path.join(realin, n), 'INNER-%s\n' % n)
        write(os.path.join(extdir, n), 'OUTER-%s\n' % n)
    return td, out, outside, realin, extdir, names


def start_flipper(td, a, t1, t2):
    cntf = os.path.join(td, 'flips.txt')
    fp = os.path.join(td, 'flipper.py')
    write(fp, FLIPPER)
    p = subprocess.Popen([sys.executable, fp, a, t1, t2, cntf],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    return p, cntf


def stop_flipper(p, cntf):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=10)
    except Exception:
        p.kill()
        p.wait()
    try:
        return int(read(cntf).strip())
    except Exception:
        return -1


@contextlib.contextmanager
def flipper_paused(p):
    """تزامن الكتابة (متابعة v80.4 — إصلاح خفقان هارنس السباق نفسه):
    كاتب التجهيزات كان بيكتب جوه شجرة المبدّل بيحرّكها بنفسه
    (مبدّل mv بيعيد تسمية realin ذاته)، ففحص «المجلد موجود» وبعده
    الكتابة على طول كان سباق TOCTOU في الاختبار نفسه: المجلد
    بيتنقل بين الفحص والفتح فالكتابة بتقع بـ FileNotFoundError
    بشكل متقطع. الإصلاح تزامن بين الجولات بس: المبدّل بيقف
    (SIGSTOP) أثناء كتابة تجهيزات الجولة وبيكمل (SIGCONT) قبل
    استدعاء المنظّف — فالقلب بيستمر أثناء كل استدعاء تنظيف فعلي
    (دي خاصية السباق تحت الاختبار، ما اتلمستش)، والتزامن حصل
    حوالين الكتابة والجولات بس."""
    p.send_signal(signal.SIGSTOP)
    try:
        yield
    finally:
        p.send_signal(signal.SIGCONT)


def refill(paused_proc, names, dirname, parked_at=None):
    """إعادة كتابة تجهيزات جولة والمبدّل واقف. parked_at: مسار بديل
    ممكن يكون المجلد مركون عنده (مبدّل mv بيوقّف realin عند a):
    لو dirname غايب والبديل مجلد حقيقي، بيرجع لمكانه قبل الكتابة."""
    with flipper_paused(paused_proc):
        if parked_at is not None and not os.path.exists(dirname) \
                and os.path.isdir(parked_at) \
                and not os.path.islink(parked_at):
            os.rename(parked_at, dirname)
        for n in names:
            write(os.path.join(dirname, n), 'INNER-%s\n' % n)


OLD_BLOCK = extract_block(os.path.join(
    OLD_ROOT, '.github', 'workflows', 'scan.yml'))

# ضوابط العزل أولًا (نفس منطق المراجعة)
td, out, outside, realin, extdir, names = race_setup()
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a'), realin, extdir)
time.sleep(1.0)
_flips_ctl = stop_flipper(_p, _cntf)
check('ب: ضابط — مبدّل لوحده (من غير أي منظّف) → صفر ضرر خارجي',
      tree_state(outside) == _before and _flips_ctl > 0,
      'flips=%s' % _flips_ctl)

td, out, outside, realin, extdir, names = race_setup()
os.symlink(realin, os.path.join(out, 'a'))
_before = tree_state(outside)
_csv = ','.join('a/%s' % n for n in names)
r, man = run_harness("run_tool ctl 30 'true' '%s'\n" % _csv, out,
                     block=OLD_BLOCK)
check('ب: ضابط — منظّف v80.3.3 لوحده (من غير مبدّل) → صفر ضرر خارجي',
      tree_state(outside) == _before)

# السباق الفعلي ضد v80.3.3: لازم الأداة تقدر تعمل ضرر (سلامة هارنس)
td, out, outside, realin, extdir, names = race_setup()
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a'), realin, extdir)
_damage = 0
_inv = 0
for k in range(60):
    _inv += 1
    refill(_p, names, realin)
    r, man = run_harness("run_tool race%d 30 'true' '%s'\n"
                         % (k, _csv), out, block=OLD_BLOCK)
    _now = tree_state(outside)
    _lost = [x for x in _before
             if _now.get(x) != _before[x]]
    if _lost:
        _damage = len(_lost)
        break
_flips = stop_flipper(_p, _cntf)
check('ب: سلامة الهارنس — سباق المراجعة ضد منظّف v80.3.3 بيقدر '
      'يعمل ضرر خارجي فعلي (الهارنس حسّاس بجد)',
      _damage >= 1,
      'invocations=%d flips=%d lost=%d' % (_inv, _flips, _damage))
print('   [دليل سلامة الهارنس] استدعاءات=%d قلبات=%d ملفات خارجية '
      'راحت=%d' % (_inv, _flips, _damage))

# ============ ج) السباق ضد v80.3.4: صفر حذف خارجي ===============
td, out, outside, realin, extdir, names = race_setup()
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a'), realin, extdir)
_inv = 0
_rejected = 0
for k in range(60):
    _inv += 1
    refill(_p, names, realin)
    r, man = run_harness("run_tool race%d 30 'true' '%s'\n"
                         % (k, _csv), out)
    if 'مرفوض' in man.get('race%d' % k, {}).get('reason', ''):
        _rejected += 1
_flips = stop_flipper(_p, _cntf)
_after = tree_state(outside)
check('ج: السباق الرئيسي ضد v80.3.4 (مبدّل ln سريع، 60 استدعاء × '
      '20 مدخل) → صفر حذف خارجي والهاشات مطابقة',
      _after == _before,
      'invocations=%d flips=%d rejected=%d'
      % (_inv, _flips, _rejected))
print('   [دليل السباق] استدعاءات=%d قلبات=%d استدعاءات اترفضت '
      'بأمان=%d ملفات خارجية راحت=0' % (_inv, _flips, _rejected))

# ج-2: مبدّل mv (مجلد حقيقي ↔ رابط) — بيمرّن مسار ELOOP في الفتح
td, out, outside = sandbox()
realin = os.path.join(out, 'realin')
extdir = os.path.join(outside, 'extdir')
names = ['f%02d.txt' % i for i in range(10)]
for n in names:
    write(os.path.join(realin, n), 'INNER-%s\n' % n)
    write(os.path.join(extdir, n), 'OUTER-%s\n' % n)
write(os.path.join(td, 'mvflip.py'), r'''
import os, sys, time
out, realin, extdir = sys.argv[1:4]
a = os.path.join(out, 'a')
tmp = os.path.join(out, 'a-parked')
while True:
    try: os.unlink(a)
    except FileNotFoundError: pass
    try: os.symlink(extdir, a)
    except FileExistsError: pass
    time.sleep(0.001)
    try: os.unlink(a)
    except FileNotFoundError: pass
    os.rename(realin, a)
    time.sleep(0.001)
    os.rename(a, realin)
''')
_before = tree_state(outside)
_p = subprocess.Popen([sys.executable, os.path.join(td, 'mvflip.py'),
                       out, realin, extdir],
                      stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL)
_csv10 = ','.join('a/%s' % n for n in names)
for k in range(12):
    # إعادة الإنشاء والمبدّل واقف (تزامن v80.4): الكتابة والمجلد
    # بيتنقل بين realin وa كانت سباق TOCTOU في الكاتب نفسه —
    # الفحص وبعده الفتح بيقعوا على مسار اتنقل. refill بيوقف
    # المبدّل، وبيرجّع realin لو كان مركون عند a، وبيكتب، وبعدين
    # المبدّل بيكمل قبل استدعاء المنظّف (القلب أثناء التنظيف
    # نفسه ما اتغيّرش).
    refill(_p, names, realin, parked_at=os.path.join(out, 'a'))
    r, man = run_harness("run_tool mv%d 30 'true' '%s'\n"
                         % (k, _csv10), out)
_p.send_signal(signal.SIGTERM)
_p.wait(timeout=10)
check('ج-2: مبدّل mv (حقيقي↔رابط) ضد v80.3.4 → صفر حذف خارجي',
      tree_state(outside) == _before)

# ج-3: مكوّنان وسيطان بيتبدلوا (b جوّه a) بهدفين مطلق ونسبي
td, out, outside = sandbox()
extdir = os.path.join(outside, 'extdir')
names = ['f%02d.txt' % i for i in range(10)]
realb = os.path.join(out, 'a', 'realb')
for n in names:
    write(os.path.join(realb, n), 'INNER-%s\n' % n)
    write(os.path.join(extdir, n), 'OUTER-%s\n' % n)
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a', 'b'),
                          realb, extdir)
_csvb = ','.join('a/b/%s' % n for n in names)
for k in range(30):
    refill(_p, names, realb)
    r, man = run_harness("run_tool mid%d 30 'true' '%s'\n"
                         % (k, _csvb), out)
_flips = stop_flipper(_p, _cntf)
check('ج-3: تبديل مكوّن وسيط تاني (a/b) ضد v80.3.4 → صفر حذف خارجي',
      tree_state(outside) == _before, 'flips=%d' % _flips)

# ج-4: تبديل المكوّن الأخير نفسه بين ملف ورابط خارجي
td, out, outside = sandbox()
write(os.path.join(outside, 'precious.txt'), 'PRECIOUS-FINAL\n')
_before = tree_state(outside)
write(os.path.join(td, 'fflip.py'), r'''
import os, sys
v, target = sys.argv[1:3]
while True:
    try: os.unlink(v)
    except FileNotFoundError: pass
    with open(v, 'w') as f: f.write('INNER\n')
    try: os.unlink(v)
    except FileNotFoundError: pass
    try: os.symlink(target, v)
    except FileExistsError: pass
''')
_p = subprocess.Popen([sys.executable, os.path.join(td, 'fflip.py'),
                       os.path.join(out, 'v.txt'),
                       os.path.join(outside, 'precious.txt')],
                      stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL)
for k in range(30):
    r, man = run_harness("run_tool fin%d 30 'true' 'v.txt'\n" % k,
                         out)
_p.send_signal(signal.SIGTERM)
_p.wait(timeout=10)
check('ج-4: تبديل المكوّن الأخير (ملف↔رابط خارجي) → الخارجي سليم '
      'بايت بايت',
      tree_state(outside) == _before
      and read(os.path.join(outside, 'precious.txt'))
      == 'PRECIOUS-FINAL\n')

# ============ د) تكامل run_tool: فشل المساعد والأب غير الصالح ====
# د-1: مساعد مفقود/معطوب (RT_CLEAN_BIN مضبوط على غير موجود أو غير
#      قابل للتنفيذ) → FAILED مغلق، الأداة ما بتشتغلش، القديم باقي
td, out, outside = sandbox()
write(os.path.join(out, 'sec-stale.txt'), 'STALE\n')
write(os.path.join(out, 'notexec.sh'), '#!/bin/sh\nexit 3\n')
driver = ("RT_CLEAN_BIN=/nonexistent/rtclean\n"
          "run_tool miss 30 'touch ran-miss.marker' 'sec-stale.txt'\n"
          "RT_CLEAN_BIN=$PWD/notexec.sh\n"
          "run_tool noex 30 'touch ran-noex.marker' 'sec-stale.txt'\n")
r, man = run_harness(driver, out)
check('د-1: مساعد مفقود أو غير قابل للتنفيذ → FAILED والأداة ما '
      'اشتغلتش والقديم باقي (مفيش fallback)',
      man.get('miss', {}).get('status') == 'FAILED'
      and man.get('noex', {}).get('status') == 'FAILED'
      and 'فشل حذف' in man.get('miss', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-miss.marker'))
      and not os.path.exists(os.path.join(out, 'ran-noex.marker'))
      and read(os.path.join(out, 'sec-stale.txt')) == 'STALE\n',
      str(man))

# د-2: مساعد بيقتل نفسه في نص الشغل (محاكاة موت أثناء التنظيف)
td, out, outside = sandbox()
write(os.path.join(out, 'sec-stale2.txt'), 'STALE2\n')
driver = ("printf '#!/bin/sh\\nkill -9 $$\\n' > killer.sh\n"
          "chmod +x killer.sh\n"
          "RT_CLEAN_BIN=$PWD/killer.sh\n"
          "run_tool kill 30 'touch ran-kill.marker' "
          "'sec-stale2.txt'\n")
r, man = run_harness(driver, out)
check('د-2: المساعد مات أثناء التنظيف → FAILED والأداة ما اشتغلتش '
      'والقديم باقي (مفيش حذف بديل)',
      man.get('kill', {}).get('status') == 'FAILED'
      and 'فشل حذف' in man.get('kill', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-kill.marker'))
      and read(os.path.join(out, 'sec-stale2.txt')) == 'STALE2\n',
      str(man.get('kill')))

# د-3: الأب غير الصالح — إصلاح نقطة v80.3.3 العمياء: الأداة ممنوعة
#      من التشغيل أصلًا (في v80.3.3 كانت بتشتغل والفشل بييجي متأخر)
td, out, outside = sandbox()
write(os.path.join(out, 'blocker'), 'FILE\n')
os.symlink('/nonexistent-target-xyz', os.path.join(out, 'dangle'))
write(os.path.join(outside, 'extfile.txt'), 'EXT\n')
os.symlink(os.path.join(outside, 'extfile.txt'),
           os.path.join(out, 'flink'))
before = tree_state(outside)
driver = ("run_tool pf 30 'touch ran-pf.marker' 'blocker/inner.txt'\n"
          "run_tool pd 30 'touch ran-pd.marker' 'dangle/inner.txt'\n"
          "run_tool pl 30 'touch ran-pl.marker' 'flink/inner.txt'\n")
r, man = run_harness(driver, out)
check('د-3: أب ملف/متدلّي/رابط لملف → رفض FAILED قبل تشغيل الأداة '
      'في التلاتة',
      all(man.get(k, {}).get('status') == 'FAILED'
          and 'مرفوض' in man.get(k, {}).get('reason', '')
          for k in ('pf', 'pd', 'pl'))
      and not os.path.exists(os.path.join(out, 'ran-pf.marker'))
      and not os.path.exists(os.path.join(out, 'ran-pd.marker'))
      and not os.path.exists(os.path.join(out, 'ran-pl.marker'))
      and tree_state(outside) == before,
      str({k: man.get(k) for k in ('pf', 'pd', 'pl')}))

# د-4: سلسلة روابط وسيطة لبرّه → رفض قبل التشغيل
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'chain2'))
os.symlink('chain2', os.path.join(out, 'chain1'))
before = tree_state(outside)
r, man = run_harness(
    "run_tool ch 30 'touch ran-ch.marker' 'chain1/precious.txt'\n",
    out)
check('د-4: سلسلة روابط وسيطة لبرّه → رفض FAILED والأداة ما '
      'اشتغلتش والخارجي سليم',
      man.get('ch', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('ch', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-ch.marker'))
      and tree_state(outside) == before,
      str(man.get('ch')))

# د-5: رجوع سريع — الحالة الإلزامية + الـ37 مدخل ../ + glob بـ/
td, out, outside = sandbox()
driver = (
    "run_tool dt 30 'c=$(cat cnt-dt 2>/dev/null || echo 0); "
    "c=$((c+1)); echo $c > cnt-dt; "
    "if [ $c -eq 1 ]; then mkdir -p sec-dt.txt; exit 0; fi; "
    "printf \"FILE-SECOND\\n\" > sec-dt.txt' 'sec-dt.txt'\n")
r, man = run_harness(driver, out)
_dt = os.path.join(out, 'sec-dt.txt')
check('د-5: مجلد في الأولى + ملف صحيح في التانية → SUCCESS نهائي',
      man.get('dt', {}).get('status') == 'SUCCESS'
      and os.path.isfile(_dt) and read(_dt) == 'FILE-SECOND\n',
      str(man.get('dt')))

def _tokens(s, start):
    toks = []
    i = start
    while i < len(s) and len(toks) < 5:
        while i < len(s) and s[i] in ' \t':
            i += 1
        if i >= len(s) or s[i] in '\n;&|':
            break
        if s[i] in '\'"':
            q = s[i]
            j = i + 1
            buf = ''
            while j < len(s):
                if q == '"' and s[j] == '\\' and j + 1 < len(s):
                    buf += s[j + 1]
                    j += 2
                    continue
                if s[j] == q:
                    break
                buf += s[j]
                j += 1
            toks.append(buf)
            i = j + 1
        else:
            j = i
            while j < len(s) and s[j] not in ' \t\n;&|':
                j += 1
            toks.append(s[i:j])
            i = j
    return toks


_sites = []
for _m in re.finditer(r'(?<![A-Za-z0-9_])run_tool(?![A-Za-z0-9_(])',
                      wf_text):
    _t = _tokens(wf_text, _m.end())
    if len(_t) >= 4 and _t[1].isdigit():
        _sites.append((_t[0], _t[3]))
_dd = sorted({e for _n, exp in _sites for e in exp.split(',')
              if e.startswith('../')})
check('د-5: مداخل ../ المعلنة = 37 مدخلًا مميزًا (نفس عدّ v80.3.3)',
      len(_dd) == 37, str(len(_dd)))
td, out, outside = sandbox()
_lines = ['cd src']
for _k, _e in enumerate(_dd):
    write(os.path.join(out, _e[3:]), 'STALE\n')
    _lines.append("run_tool reg%d 30 'true' '%s'" % (_k, _e))
r, man = run_harness('\n'.join(_lines) + '\n', out)
_left = [_e for _e in _dd
         if os.path.exists(os.path.join(out, _e[3:]))]
check('د-5: الـ37 مدخل ../ اتنضفوا عبر المساعد من غير ولا رفض واحد',
      len(man) == 37
      and all(v['status'] == 'FAILED' for v in man.values())
      and all('مرفوض' not in v['reason'] for v in man.values())
      and not _left,
      'left=%s' % _left)

# د-6: glob بينتهي بـ/ + أسماء بمسافات في مجلدات عبر run_tool
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'sec-glink'))
write(os.path.join(out, 'sec-gdir', 'in ner.txt'), 'IN\n')
write(os.path.join(out, 'sec dir x', 'deep file.txt'), 'DF\n')
before = tree_state(outside)
driver = ("run_tool g1 30 'true' 'sec-g*/'\n"
          "run_tool g2 30 'true' 'sec dir x'\n")
r, man = run_harness(driver, out)
check('د-6: glob بـ/ ومجلد باسم بمسافات → اتنضفوا والخارجي سليم',
      not os.path.lexists(os.path.join(out, 'sec-glink'))
      and not os.path.exists(os.path.join(out, 'sec-gdir'))
      and not os.path.exists(os.path.join(out, 'sec dir x'))
      and tree_state(outside) == before,
      str(man))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.4 عدّت')
