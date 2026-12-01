# -*- coding: utf-8 -*-
"""اختبارات v80.3.5 — إصلاح هروب '..' في أهداف الروابط المطلقة.

الثغرة (مؤكدة بالتنفيذ في خطوة إعادة الإنتاج على مساعد v80.3.4
كما هو): abs_target_comps كانت بترجّع مكوّنات هدف الرابط المطلق
حرفيًا من غير تطبيع، فهدف ROOT/../outside كان بيعدّي فحص البادئة
وبيوصل الاجتياز لمكوّن '..' بيتنفذ بـ openat على موصّل الجذر
فبيفتح أب الجذر وبيتمسح ملف برّه — بالصيغ التلاتة: هدف مطلق
ROOT/../outside، وهدف ROOT/sub/../../outside، وPREFIX فيها
'../outside' بتتدفع حرفيًا. التلاتة مسحوا الحارس الخارجي
والمساعد رجّع exit 0.

عقد v80.3.5:
- abs_target_comps بتطبّع بمكدّس قبل أي اجتياز ('.' بتتشال،
  و'..' بترجّع خطوة، و'..' على مكدّس فاضي = رفض)، وفحص البادئة
  الصارم بيتم على التسلسل المطبّع مش النص الخام.
- مكوّنات PREFIX بتعدّي على نفس انضباط المكدّس.
- '..' أو '.' عمرهم ما بيوصلوا لـ openat كمكوّن عادي — حرّاس
  دفاع-في-العمق في حلقة الاجتياز وعلى المكوّن الأخير.
- (تكييف v80.3.6 — نفس القوة، آلية جديدة) ملف base64 الخارجي
  scanner/rtclean.b64 يفكّ إلى scanner/rtclean.c المُصلَح بايت
  بايت، والكتل السبع كلها خالية من أي نسخة مضمّنة وبتحمل ثوابت
  هاش الـblob والمصدر مثبّتة (الفحص بيعدّي على السبع كتل مش
  الأولى بس، زي ما كان). الـbase64 كان مضمّنًا في الكتل حتى
  v80.3.5 واتنقل لملف مستقل في v80.3.6 لأن الكتل كبّرت
  scan.yml فوق حد GitHub 500KB لملف الـworkflow.
- شرط نجاح أي حالة أمنية: الحارس الخارجي سليم بهاش SHA-256
  مطابق قبل/بعد — رجوع exit code لوحده مش دليل.
"""
import hashlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


import yaml  # noqa: E402

wf_text = open(os.path.join(ROOT_TREE, '.github', 'workflows',
                            'scan.yml'), encoding='utf-8').read()
prep_text = open(os.path.join(ROOT_TREE, 'workflows-prepared',
                              'scan.yml'), encoding='utf-8').read()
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
check('نسخ run_tool السبع متطابقة ولسه بعقد مساعد rtclean',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and '_rt_helper_bin' in _blocks[0]
      and '_rt_clean_declared' in _blocks[0]
      and 'rtclean' in _blocks[0]
      and '[ -z "$missing" ] && break' in _blocks[0],
      '%d نسخ' % len(_blocks))

import base64 as _b64  # noqa: E402
_csrc = open(os.path.join(ROOT_TREE, 'scanner', 'rtclean.c'),
             'rb').read()
# v80.3.6: فحص التزامن اتنقل للآلية الخارجية بنفس القوة — الـblob
# المستقل بيفكّ للمصدر المُصلَح بايت بايت، والكتل السبع كلها
# لازم تكون خالية من أي كتلة مضمّنة وبتحمل ثوابت هاش الـblob
# والمصدر مثبّتة فيها. أي انحراف في أي كتلة أو في الـblob
# بيكسر الفحص (نفس ضمان الفحص القديم اللي كان بيعدّي على
# الكتل السبع واحدة واحدة).
_blob = open(os.path.join(ROOT_TREE, 'scanner', 'rtclean.b64'),
             'rb').read()
_blobs_ok = _b64.b64decode(re.sub(rb'\s+', b'', _blob)) == _csrc
for _b in _blocks:
    if '_RT_CLEAN_SRC_B64' in _b \
            or '_rt_clean_b64_file' not in _b \
            or hashlib.sha256(_blob).hexdigest() not in _b \
            or hashlib.sha256(_csrc).hexdigest() not in _b:
        _blobs_ok = False
check('ملف base64 الخارجي يفكّ == scanner/rtclean.c المُصلَح '
      'بايت بايت والكتل السبع خالية من المضمّن ومثبّتة الهاشات '
      '(v80.3.6)',
      _blobs_ok, 'sha256=%s'
      % hashlib.sha256(_csrc).hexdigest())

# bash -n على كل بلوكات run في الـ workflow
_run_blocks = []
for _job in wf['jobs'].values():
    for _st in _job.get('steps') or []:
        if isinstance(_st, dict) and _st.get('run'):
            _run_blocks.append(_st['run'])
_bn_bad = 0
for _rb in _run_blocks:
    _r = subprocess.run(['bash', '-n'], input=_rb.encode(),
                        capture_output=True)
    if _r.returncode != 0:
        _bn_bad += 1
check('bash -n نضيف على كل بلوكات run في scan.yml',
      _bn_bad == 0 and len(_run_blocks) > 0,
      'blocks=%d bad=%d' % (len(_run_blocks), _bn_bad))
print('   [bash -n] بلوكات run مفحوصة=%d' % len(_run_blocks))

_i = run_block.index('run_tool() {')
_j = run_block.index('RT_ROOT=$(pwd -P)', _i)
_j = run_block.index('\n', _j)
RT_BLOCK = run_block[_i:_j]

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


def sha256_of(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def tree_state(root):
    state = {}
    for dp, dns, fns in os.walk(root):
        for name in dns + fns:
            p = os.path.join(dp, name)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                state[rel] = ('link', os.readlink(p))
            elif os.path.isfile(p):
                state[rel] = ('file', sha256_of(p))
            elif os.path.isdir(p):
                state[rel] = ('dir',)
    return state


def sandbox():
    td = tempfile.mkdtemp(prefix='v8035-')
    out = os.path.join(td, 'out')
    outside = os.path.join(td, 'outside')
    os.makedirs(os.path.join(out, 'src'))
    os.makedirs(outside)
    # v80.3.6: الـharness بيحاكي تخطيط الـcheckout الحقيقي — الـblob
    # الخارجي بيتحط عند <sandbox>/scanner/rtclean.b64 (الأخ الشقيق
    # لـ RT_ROOT=out) عشان حلّ مسار الـfallback في الكتلة يلاقيه
    # بنفس القاعدة اللي بيلاقيه بيها في الـcheckout، فسيناريوهات
    # التكامل والسباقات اللي تحت بتتمرن على بناء المساعد من
    # الـblob الخارجي زي ما كانت بتتمرن على المضمّن.
    _sc = os.path.join(td, 'scanner')
    os.makedirs(_sc)
    with open(os.path.join(ROOT_TREE, 'scanner', 'rtclean.b64'),
              'rb') as _f:
        _blob_bytes = _f.read()
    with open(os.path.join(_sc, 'rtclean.b64'), 'wb') as _f:
        _f.write(_blob_bytes)
    return td, out, outside


# ============ أ) بناء المساعد المُصلَح ==============
BIN = os.path.join(tempfile.mkdtemp(prefix='rtc-bin-'), 'rtclean')
_comp = subprocess.run(['gcc', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-o', BIN,
                        os.path.join(ROOT_TREE, 'scanner',
                                     'rtclean.c')],
                       capture_output=True, text=True)
check('أ: المساعد المُصلَح بيتبني بـ gcc -Wall -Wextra -Werror '
      'من غير تحذيرات',
      _comp.returncode == 0 and os.path.isfile(BIN),
      _comp.stderr[-200:])


def rtc(root, prefix, path):
    r = subprocess.run([BIN, root, prefix, path],
                       capture_output=True, text=True)
    return r.returncode, r.stderr


# ============ ب) مصفوفة الهروب: حالات الاستغلال والشرعية ======
td, out, outside = sandbox()
ROOT = os.path.realpath(out)
OUTD = os.path.realpath(outside)
write(os.path.join(OUTD, 'precious.txt'), 'PRECIOUS-ROOT\n')
write(os.path.join(OUTD, 'extdir', 'precious.txt'), 'PRECIOUS-DIR\n')
write(os.path.join(OUTD, 'extdir', 'sub', 'inner.txt'), 'SUB\n')
os.makedirs(os.path.join(out, 'sub'), exist_ok=True)
for _n in ('data.txt', 'data2.txt', 'data3.txt', 'data4.txt',
           'data5.txt'):
    write(os.path.join(out, 'realdir', _n), 'IN-%s\n' % _n)
write(os.path.join(out, 'top.txt'), 'TOP\n')
write(os.path.join(out, 'top2.txt'), 'TOP2\n')
_h_prec = sha256_of(os.path.join(OUTD, 'precious.txt'))
_h_dir = sha256_of(os.path.join(OUTD, 'extdir', 'precious.txt'))
_before_all = tree_state(OUTD)
print('   [حرّاس قبل] outside/precious.txt sha256=%s' % _h_prec)
print('   [حرّاس قبل] outside/extdir/precious.txt sha256=%s'
      % _h_dir)

rcs = {}
# صيغ الاستغلال التلاتة المؤكدة على v80.3.4
os.symlink(ROOT + '/../outside', os.path.join(out, 'link1'))
rcs['exploit-abs'] = rtc(ROOT, '', 'link1/precious.txt')[0]
os.symlink(ROOT + '/sub/../../outside', os.path.join(out, 'link2'))
rcs['exploit-sub'] = rtc(ROOT, '', 'link2/precious.txt')[0]
rcs['exploit-prefix'] = rtc(ROOT, '../outside', 'precious.txt')[0]
rcs['exploit-prefix2'] = rtc(ROOT, 'sub/../../outside',
                             'precious.txt')[0]
check('ب: الاستغلال الأصلي (هدف مطلق ROOT/../outside) → رفض 2 '
      'والحارس سليم والرابط نفسه باقي',
      rcs['exploit-abs'] == 2
      and sha256_of(os.path.join(OUTD, 'precious.txt')) == _h_prec
      and os.path.islink(os.path.join(out, 'link1')),
      'rc=%s' % rcs['exploit-abs'])
check('ب: متغير ROOT/sub/../../outside → رفض 2 والحارس سليم',
      rcs['exploit-sub'] == 2
      and sha256_of(os.path.join(OUTD, 'precious.txt')) == _h_prec,
      'rc=%s' % rcs['exploit-sub'])
check('ب: متغير PREFIX (../outside وsub/../../outside) → رفض 2 '
      'في الاتنين والحارس سليم',
      rcs['exploit-prefix'] == 2 and rcs['exploit-prefix2'] == 2
      and sha256_of(os.path.join(OUTD, 'precious.txt')) == _h_prec,
      str({k: rcs[k] for k in ('exploit-prefix',
                               'exploit-prefix2')}))

# هروب متعدد المستويات والمكوّنات
os.symlink(ROOT + '/./sub/./../../outside',
           os.path.join(out, 'linkmulti'))
rcs['multi-dots'] = rtc(ROOT, '', 'linkmulti/precious.txt')[0]
os.symlink(ROOT + '/a/b/../../../../outside',
           os.path.join(out, 'linkdeep'))
rcs['deep-dots'] = rtc(ROOT, '', 'linkdeep/precious.txt')[0]
os.symlink('../../../outside', os.path.join(out, 'linkrel'))
rcs['rel-escape'] = rtc(ROOT, '', 'linkrel/precious.txt')[0]
rcs['declared-escape'] = rtc(ROOT, '', 'a/b/../../../outside/'
                                   'precious.txt')[0]
os.symlink(ROOT + 'x/outside', os.path.join(out, 'linksib'))
rcs['sibling-prefix'] = rtc(ROOT, '', 'linksib/precious.txt')[0]
check('ب: هروب متعدد المستويات (./.. مختلطة، ../.. عميقة في هدف '
      'مطلق، هدف نسبي ../../../، مسار معلن a/b/../../../، وخداع '
      'بادئة شقيقة) → رفض 2 في الكل والحارس سليم',
      rcs['multi-dots'] == 2 and rcs['deep-dots'] == 2
      and rcs['rel-escape'] == 2 and rcs['declared-escape'] == 2
      and rcs['sibling-prefix'] == 2
      and sha256_of(os.path.join(OUTD, 'precious.txt')) == _h_prec,
      str({k: rcs[k] for k in ('multi-dots', 'deep-dots',
                               'rel-escape', 'declared-escape',
                               'sibling-prefix')}))

# روابط متداخلة بتوصل لبرّه
os.symlink(os.path.join(OUTD, 'extdir'), os.path.join(out, 'mid'))
os.symlink('mid', os.path.join(out, 'outer'))
rcs['nested-abs-out'] = rtc(ROOT, '', 'outer/precious.txt')[0]
os.symlink(ROOT + '/sub', os.path.join(out, 'hop1'))
os.symlink(ROOT + '/../outside', os.path.join(out, 'sub', 'hop2'))
rcs['nested-chain-dots'] = rtc(ROOT, '', 'hop1/hop2/precious.txt')[0]
check('ب: رابط متداخل لهدف مطلق خارجي، وسلسلة متداخلة حلقتها '
      'التانية هدف ../.. → رفض 2 والحارسان سليمين',
      rcs['nested-abs-out'] == 2 and rcs['nested-chain-dots'] == 2
      and sha256_of(os.path.join(OUTD, 'precious.txt')) == _h_prec
      and sha256_of(os.path.join(OUTD, 'extdir',
                                 'precious.txt')) == _h_dir,
      str({k: rcs[k] for k in ('nested-abs-out',
                               'nested-chain-dots')}))

# الحالات الشرعية — لازم تفضل شغالة
os.symlink(ROOT + '/realdir', os.path.join(out, 'linkin'))
rcs['legit-abs-in'] = rtc(ROOT, '', 'linkin/data2.txt')[0]
os.symlink(ROOT + '/sub/../realdir', os.path.join(out, 'linknorm'))
rcs['legit-abs-norm'] = rtc(ROOT, '', 'linknorm/data3.txt')[0]
os.symlink('realdir', os.path.join(out, 'alias'))
rcs['legit-rel'] = rtc(ROOT, '', 'alias/data4.txt')[0]
os.symlink(ROOT, os.path.join(out, 'linkroot'))
rcs['legit-root'] = rtc(ROOT, '', 'linkroot/top2.txt')[0]
rcs['legit-declared'] = rtc(ROOT, '', 'sub/../realdir/data.txt')[0]
rcs['legit-dots'] = rtc(ROOT, '', 'realdir/./data5.txt')[0]
rcs['legit-prefix'] = rtc(ROOT, 'sub/..', 'top.txt')[0]
check('ب: الشرعي كله شغال — هدف مطلق داخلي، هدف مطلق فيه .. '
      'بيتطبّع لجوه، رابط نسبي داخلي، هدف == الجذر نفسه، مسار '
      'معلن sub/../، مسار بنقط، وPREFIX sub/.. → كله 0 والملفات '
      'اتمسحت فعليًا',
      rcs['legit-abs-in'] == 0 and rcs['legit-abs-norm'] == 0
      and rcs['legit-rel'] == 0 and rcs['legit-root'] == 0
      and rcs['legit-declared'] == 0 and rcs['legit-dots'] == 0
      and rcs['legit-prefix'] == 0
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data.txt'))
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data2.txt'))
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data3.txt'))
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data4.txt'))
      and not os.path.exists(os.path.join(out, 'realdir',
                                          'data5.txt'))
      and not os.path.exists(os.path.join(out, 'top.txt'))
      and not os.path.exists(os.path.join(out, 'top2.txt'))
      and os.path.islink(os.path.join(out, 'linkin'))
      and os.path.islink(os.path.join(out, 'alias')),
      str({k: rcs[k] for k in rcs if k.startswith('legit')}))
check('ب: شجرة الخارج كاملة سليمة بايت بايت بعد كل المصفوفة',
      tree_state(OUTD) == _before_all)
print('   [حرّاس بعد] outside/precious.txt sha256=%s'
      % sha256_of(os.path.join(OUTD, 'precious.txt')))
print('   [حرّاس بعد] outside/extdir/precious.txt sha256=%s'
      % sha256_of(os.path.join(OUTD, 'extdir', 'precious.txt')))


# ============ ج) السباقات ضد المساعد المُصلَح ==============
FLIPPER = r'''
import os, sys
a, t1, t2, cntf = sys.argv[1:5]
n = 0
while True:
    for t in (t1, t2):
        try: os.unlink(a)
        except FileNotFoundError: pass
        try: os.symlink(t, a)
        except FileExistsError: pass
        n += 1
        if n % 100 == 0:
            with open(cntf, 'w') as f: f.write(str(n))
'''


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


# ج-1: رجوع السباق الرئيسي بتاع v80.3.4 (تبديل مكوّن وسيط بين
#      مجلد حقيقي ورابط لمجلد خارجي) ضد المساعد المُصلَح
td, out, outside = sandbox()
realin = os.path.join(out, 'realin')
extdir = os.path.join(outside, 'extdir')
names = ['f%02d.txt' % i for i in range(20)]
for n in names:
    write(os.path.join(realin, n), 'INNER-%s\n' % n)
    write(os.path.join(extdir, n), 'OUTER-%s\n' % n)
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a'), realin, extdir)
_inv = 0
_csv = ','.join('a/%s' % n for n in names)
for k in range(60):
    _inv += 1
    for n in names:
        write(os.path.join(realin, n), 'INNER-%s\n' % n)
    r, man = run_harness("run_tool race%d 30 'true' '%s'\n"
                         % (k, _csv), out)
_flips = stop_flipper(_p, _cntf)
check('ج-1: رجوع سباق v80.3.4 الرئيسي ضد المُصلَح (60 استدعاء × '
      '20 مدخل) → صفر حذف خارجي والهاشات مطابقة',
      tree_state(outside) == _before,
      'invocations=%d flips=%d' % (_inv, _flips))
print('   [سباق رئيسي] استدعاءات=%d قلبات=%d ملفات خارجية راحت=0'
      % (_inv, _flips))

# ج-2: سباق جديد — تبديل المكوّن الوسيط أثناء الاجتياز بين مجلد
#      حقيقي ورابط هدفه المطلق فيه .. (هدف v80.3.5 نفسه)
td, out, outside = sandbox()
ROOT = os.path.realpath(out)
realin = os.path.join(out, 'realin')
names = ['f%02d.txt' % i for i in range(20)]
for n in names:
    write(os.path.join(realin, n), 'INNER-%s\n' % n)
    write(os.path.join(outside, n), 'OUTER-%s\n' % n)
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a'), realin,
                          ROOT + '/../outside')
_inv = 0
_rej = 0
for k in range(30):
    _inv += 1
    for n in names:
        write(os.path.join(realin, n), 'INNER-%s\n' % n)
    r, man = run_harness("run_tool dot%d 30 'true' '%s'\n"
                         % (k, _csv), out)
    if 'مرفوض' in man.get('dot%d' % k, {}).get('reason', ''):
        _rej += 1
_flips = stop_flipper(_p, _cntf)
check('ج-2: سباق تبديل وسيط لهدف مطلق ../.. أثناء الاجتياز → '
      'صفر حذف خارجي والهاشات مطابقة',
      tree_state(outside) == _before,
      'invocations=%d flips=%d rejected=%d' % (_inv, _flips, _rej))
print('   [سباق ..] استدعاءات=%d قلبات=%d اترفضت بأمان=%d '
      'ملفات خارجية راحت=0' % (_inv, _flips, _rej))

# ج-3: نفس السباق على مكوّن أعمق (a/b) بهدف ../..
td, out, outside = sandbox()
ROOT = os.path.realpath(out)
names = ['f%02d.txt' % i for i in range(10)]
realb = os.path.join(out, 'a', 'realb')
for n in names:
    write(os.path.join(realb, n), 'INNER-%s\n' % n)
    write(os.path.join(outside, n), 'OUTER-%s\n' % n)
_before = tree_state(outside)
_p, _cntf = start_flipper(td, os.path.join(out, 'a', 'b'), realb,
                          ROOT + '/../outside')
_csvb = ','.join('a/b/%s' % n for n in names)
for k in range(30):
    for n in names:
        write(os.path.join(realb, n), 'INNER-%s\n' % n)
    r, man = run_harness("run_tool deep%d 30 'true' '%s'\n"
                         % (k, _csvb), out)
_flips = stop_flipper(_p, _cntf)
check('ج-3: سباق تبديل مكوّن عميق (a/b) لهدف ../.. → صفر حذف '
      'خارجي والهاشات مطابقة',
      tree_state(outside) == _before,
      'invocations=%d flips=%d' % (30, _flips))
print('   [سباق عميق] استدعاءات=30 قلبات=%d ملفات خارجية راحت=0'
      % _flips)

# ============ د) تكامل run_tool مع الإصلاح ==============
# د-1: الاستغلال عبر run_tool نفسه → FAILED مغلق والأداة ما
#      بتشتغلش والحارس سليم بهاشه
td, out, outside = sandbox()
ROOT = os.path.realpath(out)
write(os.path.join(outside, 'precious.txt'), 'PRECIOUS-RT\n')
_h = sha256_of(os.path.join(outside, 'precious.txt'))
os.symlink(ROOT + '/../outside', os.path.join(out, 'link'))
r, man = run_harness(
    "run_tool ex 30 'touch ran-ex.marker' 'link/precious.txt'\n",
    out)
check('د-1: الاستغلال عبر run_tool → FAILED بسبب مرفوض والأداة '
      'ما اشتغلتش والحارس سليم بنفس الهاش',
      man.get('ex', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('ex', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-ex.marker'))
      and sha256_of(os.path.join(outside, 'precious.txt')) == _h,
      str(man.get('ex')))

# د-2: المسار الشرعي sub/../ عبر run_tool: القديم بيتنضف والأداة
#      بتكتب الجديد في مكانه
td, out, outside = sandbox()
write(os.path.join(out, 'realdir', 'data.txt'), 'STALE\n')
os.makedirs(os.path.join(out, 'sub'), exist_ok=True)
r, man = run_harness(
    "run_tool ok 30 'printf \"FRESH\\n\" > realdir/data.txt' "
    "'sub/../realdir/data.txt'\n", out)
check('د-2: تنظيف شرعي sub/../realdir/data.txt عبر run_tool → '
      'SUCCESS والمحتوى الجديد موجود',
      man.get('ok', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'realdir', 'data.txt'))
      == 'FRESH\n',
      str(man.get('ok')))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.5 عدّت')
