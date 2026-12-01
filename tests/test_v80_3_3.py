# -*- coding: utf-8 -*-
"""اختبارات v80.3.3 — ثغرة الرابط الرمزي مع الشرطة الأخيرة + glob آمن.

الثغرة المؤكدة (أعيد إنتاجها على كتلة v80.3.2 الحقيقية قبل الإصلاح):
  p = "link/" و link رابط لمجلد برّه الجذر:
  [ -L "link/" ] = false (الشرطة بتجبر تتبّع الرابط)،
  [ -d "link/" ] = true، dirname "link/" = "." ففحص الحصر بيعدّي،
  و rm -rf -- "link/" مسح ملف المجلد الخارجي وسيب الرابط نفسه.

عقد v80.3.3:
- _rt_norm بيطبّع المسار معجميًا (شيل الشرطات الأخيرة بس، من غير
  حلّ أي رابط) قبل أي فحص نوع، و_rt_clean_path بيفحص -L على النص
  المطبّع وبيعاين -L تاني مباشرة قبل rm -rf على نفس النص.
- الرابط بيتمسح هو بس — محتوى الهدف عمره ما بيتمس، بأي صيغة مسار.
- _rt_expand المشتركة (مصفوفة + nullglob + IFS فاضي) هي آلية
  توسيع الـ glob الوحيدة في التنظيف والتقييم: مفيش تقسيم كلمات.
- أي رفض تحقق أو فشل حذف = FAILED بسبب واضح والأداة ما بتشتغلش.
- كل حالة هنا بتقارن شجرة الحراس الخارجيين بهاشات SHA-256 قبل
  وبعد — انتهاء أمر الحذف من غير خطأ مش دليل نجاح لوحده.
"""
import hashlib
import json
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
check('نسخ run_tool السبع متطابقة وبعقد v80.3.3 (تطبيع + فحص -L على '
      'المطبّع + توسيع مشترك)',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and '_rt_norm' in _blocks[0]
      and '_rt_expand' in _blocks[0]
      and '_rt_clean_declared' in _blocks[0]
      and '[ -z "$missing" ] && break' in _blocks[0]
      and '[ ! -f "$base" ]' in _blocks[0],
      '%d نسخ' % len(_blocks))
check('صيغ التوسيع غير الآمنة اختفت من الملف كله '
      '(matches=( $base ) و for m in $f و rm -f $base)',
      'matches=( $base )' not in wf_text
      and 'for m in $f' not in wf_text
      and 'rm -f $base' not in wf_text)
check('سطر التقاط جذر الإخراج موجود بعد كل تعريف run_tool (7 مرات)',
      wf_text.count('RT_ROOT=$(pwd -P)') == 7,
      str(wf_text.count('RT_ROOT=$(pwd -P)')))

_i = run_block.index('run_tool() {')
_j = run_block.index('RT_ROOT=$(pwd -P)', _i)
_j = run_block.index('\n', _j)
RT_BLOCK = run_block[_i:_j]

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
                       text=True, timeout=120)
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
    """حالة شجرة كاملة: هاش SHA-256 لكل ملف، وهدف كل رابط رمزي."""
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
    td = tempfile.mkdtemp(prefix='v8033-')
    out = os.path.join(td, 'out')
    outside = os.path.join(td, 'outside')
    os.makedirs(os.path.join(out, 'src'))
    os.makedirs(outside)
    # v80.3.6: نسخة الـblob الخارجي عند <td>/scanner/rtclean.b64
    # (أخ RT_ROOT) محاكاةً لتخطيط الـcheckout — الـfallback بقى
    # بيقرأ ملفًا خارجيًا بدل كتلة مضمّنة في الكتلة نفسها.
    _sc = os.path.join(td, 'scanner')
    os.makedirs(_sc)
    with open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
              'rb') as _f:
        _blob_bytes = _f.read()
    with open(os.path.join(_sc, 'rtclean.b64'), 'wb') as _f:
        _f.write(_blob_bytes)
    return td, out, outside


# ================== أ) مصفوفة الروابط والشرطة الأخيرة ==========
# أ-1 (الحالة 1): رابط خارجي لمجلد معلن بصيغة link/ — الثغرة نفسها
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
write(os.path.join(outside, 'extdir', 'deep', 'keep.txt'), 'KEEP\n')
os.symlink(os.path.join(outside, 'extdir'), os.path.join(out, 'link'))
before = tree_state(outside)
r, man = run_harness("run_tool t1 30 'true' 'link/'\n", out)
check('أ-1: link/ لرابط خارجي → الرابط نفسه اتشال بس',
      man.get('t1', {}).get('status') == 'FAILED'
      and not os.path.lexists(os.path.join(out, 'link')),
      str(man.get('t1')))
check('أ-1: محتوى المجلد الخارجي سليم بايت بايت (هاش قبل/بعد)',
      tree_state(outside) == before)

# أ-1ب: رابط خارجي لملف معلن بصيغة flink/
td, out, outside = sandbox()
write(os.path.join(outside, 'precious-file.txt'), 'PFILE\n')
os.symlink(os.path.join(outside, 'precious-file.txt'),
           os.path.join(out, 'flink'))
before = tree_state(outside)
r, man = run_harness("run_tool t1b 30 'true' 'flink/'\n", out)
check('أ-1ب: flink/ لرابط ملف خارجي → الرابط اتشال والملف سليم',
      not os.path.lexists(os.path.join(out, 'flink'))
      and tree_state(outside) == before,
      str(man.get('t1b')))

# أ-2 (الحالة 2): glob بينتهي بـ/ بيطابق رابط خارجي + مجلد حقيقي
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'sec-link'))
write(os.path.join(out, 'sec-ldir', 'inner.txt'), 'INNER\n')
before = tree_state(outside)
r, man = run_harness("run_tool t2 30 'true' 'sec-l*/'\n", out)
check('أ-2: glob بـ/ → الرابط اتشال بس والمجلد الحقيقي اتنضف تكراريًا',
      not os.path.lexists(os.path.join(out, 'sec-link'))
      and not os.path.exists(os.path.join(out, 'sec-ldir')),
      str(man.get('t2')))
check('أ-2: الخارجي سليم بايت بايت بعد glob الشرطة الأخيرة',
      tree_state(outside) == before)

# أ-3 (الحالة 3): رابط داخلي لمجلد معلن بصيغة inlink/
td, out, outside = sandbox()
write(os.path.join(out, 'realdir', 'data.txt'), 'INTERNAL\n')
os.symlink('realdir', os.path.join(out, 'inlink'))
before = tree_state(outside)
r, man = run_harness("run_tool t3 30 'true' 'inlink/'\n", out)
check('أ-3: inlink/ داخلي → الرابط اتشال والهدف الداخلي سليم بالكامل',
      not os.path.lexists(os.path.join(out, 'inlink'))
      and read(os.path.join(out, 'realdir', 'data.txt')) == 'INTERNAL\n'
      and tree_state(outside) == before,
      str(man.get('t3')))

# أ-4 (الحالة 4): رابط خارجي قاعد جوه مجلد معلن بيتنضف
td, out, outside = sandbox()
write(os.path.join(outside, 'keep-dir', 'deep', 'keep.txt'), 'KEEP\n')
write(os.path.join(out, 'sec-trap.txt', 'own.txt'), 'OWN\n')
os.symlink(os.path.join(outside, 'keep-dir'),
           os.path.join(out, 'sec-trap.txt', 'inner-link'))
write(os.path.join(out, 'sec-trap2.txt', 'own.txt'), 'OWN2\n')
os.symlink(os.path.join(outside, 'keep-dir'),
           os.path.join(out, 'sec-trap2.txt', 'inner-link'))
before = tree_state(outside)
driver = "run_tool t4 30 'true' 'sec-trap.txt,sec-trap2.txt/'\n"
r, man = run_harness(driver, out)
check('أ-4: مجلد معلن (وبصيغة / كمان) جواه رابط خارجي → اتنضف من '
      'غير تتبّع الرابط',
      not os.path.exists(os.path.join(out, 'sec-trap.txt'))
      and not os.path.exists(os.path.join(out, 'sec-trap2.txt')),
      str(man.get('t4')))
check('أ-4: هدف الرابط الداخلي الخارجي سليم بايت بايت',
      tree_state(outside) == before)

# أ-5: صيغ مسار إضافية — شرطة مزدوجة، /..، ومكوّن وسيط رابط لبرّه
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
write(os.path.join(outside, 'extdir', 'sub', 'inner.txt'), 'SUB\n')
os.symlink(os.path.join(outside, 'extdir'), os.path.join(out, 'link'))
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'extlink'))
before = tree_state(outside)
driver = ("run_tool dslash 30 'true' 'link//'\n"
          "run_tool dotc 30 'touch ran-dotc.marker' 'link/.'\n"
          "run_tool mid 30 'touch ran-mid.marker' 'extlink/sub/'\n")
r, man = run_harness(driver, out)
check('أ-5: link// (شرطة مزدوجة) → الرابط اتشال بس والخارجي سليم',
      not os.path.lexists(os.path.join(out, 'link'))
      and tree_state(outside) == before,
      str(man.get('dslash')))
check('أ-5: link/. → رفض FAILED والأداة ما اشتغلتش والرابط باقي',
      man.get('dotc', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('dotc', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-dotc.marker'))
      and os.path.lexists(os.path.join(out, 'extlink')),
      str(man.get('dotc')))
check('أ-5: extlink/sub/ (مكوّن وسيط رابط لبرّه) → رفض FAILED '
      'والأداة ما اشتغلتش والخارجي سليم',
      man.get('mid', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('mid', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-mid.marker'))
      and tree_state(outside) == before,
      str(man.get('mid')))

# أ-6: سلسلة روابط link1 → link2 → مجلد خارجي، معلنة link1/
td, out, outside = sandbox()
write(os.path.join(outside, 'extdir', 'precious.txt'), 'PRECIOUS\n')
os.symlink(os.path.join(outside, 'extdir'),
           os.path.join(out, 'link2'))
os.symlink('link2', os.path.join(out, 'link1'))
before = tree_state(outside)
r, man = run_harness("run_tool t6 30 'true' 'link1/'\n", out)
check('أ-6: سلسلة روابط → link1 بس اتشال، link2 والخارجي سليمين',
      not os.path.lexists(os.path.join(out, 'link1'))
      and os.path.lexists(os.path.join(out, 'link2'))
      and tree_state(outside) == before,
      str(man.get('t6')))

# ================== ب) glob والمسافات والمحارف الخاصة ==========
# ب-1 (الحالة 6): glob بيطابق ملف ومجلد بأسماء فيها مسافات
td, out, outside = sandbox()
write(os.path.join(out, 'sec sp-1.txt'), 'F1\n')
write(os.path.join(out, 'sec sp-2.txt', 'inside.txt'), 'D1\n')
before = tree_state(outside)
r, man = run_harness("run_tool sp 30 'true' 'sec sp-*.txt'\n", out)
check('ب-1: glob بمسافات → الملف والمجلد اتنضفوا (مفيش تقسيم كلمات)',
      not os.path.exists(os.path.join(out, 'sec sp-1.txt'))
      and not os.path.exists(os.path.join(out, 'sec sp-2.txt'))
      and tree_state(outside) == before,
      str(man.get('sp')))

# ب-2 (الحالة 6): إنتاج حقيقي باسم بمسافة عبر glob → SUCCESS
#     (التقييم القديم for m in $f كان بيقسم الاسم ويفشل)
td, out, outside = sandbox()
driver = ("run_tool spo 30 'printf \"NEW\\n\" > \"my out-1.txt\"' "
          "'my out-*.txt'\n")
r, man = run_harness(driver, out)
check('ب-2: تقييم glob بمسافات → SUCCESS بمحتوى المحاولة',
      man.get('spo', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'my out-1.txt')) == 'NEW\n',
      str(man.get('spo')))

# ب-3 (الحالة 7): محارف خاصة — glob بأقواس و+ ومسافة، واسم بـ$ و&
td, out, outside = sandbox()
write(os.path.join(out, 'sec-a+b (1).txt'), 'S1\n')
write(os.path.join(out, 'sec-a+b (2).txt'), 'S2\n')
write(os.path.join(out, 'sec-$&!.txt'), 'STALE\n')
driver = ("run_tool sc1 30 'true' 'sec-a+b (*).txt'\n"
          "run_tool sc2 30 'printf \"FRESH\\n\" > \"sec-$&!.txt\"' "
          "'sec-$&!.txt'\n")
r, man = run_harness(driver, out)
check('ب-3: glob بمحارف خاصة (أقواس و+) → المطابقين اتنضفوا',
      not os.path.exists(os.path.join(out, 'sec-a+b (1).txt'))
      and not os.path.exists(os.path.join(out, 'sec-a+b (2).txt')),
      str(man.get('sc1')))
check('ب-3: اسم بـ$ و& → تنظيف + إنتاج → SUCCESS بالمحتوى الجديد',
      man.get('sc2', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'sec-$&!.txt')) == 'FRESH\n',
      str(man.get('sc2')))

# ب-4 (الحالة 8): glob مش بيطابق حاجة → التنظيف بيعدّي والأداة
#     بتشتغل، والفشل بيبقى غياب مخرَج مش رفض تنظيف
td, out, outside = sandbox()
driver = "run_tool none 30 'touch ran-none.marker' 'sec-none-*.txt'\n"
r, man = run_harness(driver, out)
check('ب-4: glob فاضي → الأداة اشتغلت فعلًا (marker موجود)',
      os.path.exists(os.path.join(out, 'ran-none.marker')))
check('ب-4: glob فاضي → FAILED لغياب المخرَج، مش رفض تنظيف',
      man.get('none', {}).get('status') == 'FAILED'
      and 'مرفوض' not in man.get('none', {}).get('reason', '')
      and 'sec-none-*.txt' in man.get('none', {}).get('reason', ''),
      str(man.get('none')))

# ================== ج) فشل التحقق/الحذف بيوقف الأداة ===========
# ج-1 (الحالة 9): ../ جوه النطاق بيتنضف، و../ برّه بيترفض
td, out, outside = sandbox()
write(os.path.join(out, 'code1.json'), 'STALE\n')
write(os.path.join(td, 'escape.txt'), 'SENTINEL-OUT\n')
before = tree_state(outside)
driver = ("cd src\n"
          "run_tool in 30 'true' '../code1.json'\n"
          "run_tool esc 30 'touch ../ran-esc.marker' '../../escape.txt'\n")
r, man = run_harness(driver, out)
check('ج-1: ../ جوه النطاق → اتنضف فعليًا (FAILED لغياب إنتاج بس)',
      man.get('in', {}).get('status') == 'FAILED'
      and 'مرفوض' not in man.get('in', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'code1.json')),
      str(man.get('in')))
check('ج-1: ../ برّه النطاق → FAILED رفض + الأداة ما اشتغلتش + '
      'الحارس سليم',
      man.get('esc', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('esc', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-esc.marker'))
      and read(os.path.join(td, 'escape.txt')) == 'SENTINEL-OUT\n'
      and tree_state(outside) == before,
      str(man.get('esc')))

# ج-2 (الحالة 10): فشل الحذف نفسه → FAILED بسبب «فشل حذف» والأداة
#     ما بتشتغلش والقديم باقي.
#     [تعديل v80.3.4 موثّق: الحذف ما بقاش عبر rm أصلًا — اتنقل
#     لمساعد rtclean — فحقن الفشل بقى عند نقطة الحذف الجديدة بنفس
#     القوة: RT_CLEAN_BIN بيشاور على stub بيرجع 3 (فشل حذف) لنفس
#     المسار، ونفس الفحصين اللي تحت من غير أي تغيير.]
td, out, outside = sandbox()
write(os.path.join(out, 'sec-faildel.txt'), 'STALE\n')
driver = (
    "printf '#!/bin/sh\\nfor a in \"$@\"; do case \"$a\" in "
    "*sec-faildel.txt*) echo \"rtclean stub: simulated helper "
    "failure\" >&2; exit 3;; esac; done\\nexit 0\\n' "
    "> rtclean-stub.sh\n"
    "chmod +x rtclean-stub.sh\n"
    "RT_CLEAN_BIN=$PWD/rtclean-stub.sh\n"
    "run_tool fd 30 'touch ran-fd.marker' 'sec-faildel.txt'\n")
r, man = run_harness(driver, out)
check('ج-2: فشل حذف → FAILED بسبب فشل حذف واضح',
      man.get('fd', {}).get('status') == 'FAILED'
      and 'فشل حذف' in man.get('fd', {}).get('reason', ''),
      str(man.get('fd')))
check('ج-2: فشل حذف → الأداة ما اشتغلتش والملف القديم باقي زي ما هو',
      not os.path.exists(os.path.join(out, 'ran-fd.marker'))
      and read(os.path.join(out, 'sec-faildel.txt')) == 'STALE\n')

# ================== د) رجوع: حالات v80.3.2/v80.3.1 =============
# د-1: الحالة الإلزامية — مجلد في المحاولة الأولى + ملف صحيح في
#      التانية → SUCCESS بمحتوى التانية
td, out, outside = sandbox()
driver = (
    "run_tool dt 30 'c=$(cat cnt-dt 2>/dev/null || echo 0); "
    "c=$((c+1)); echo $c > cnt-dt; "
    "if [ $c -eq 1 ]; then mkdir -p sec-dt.txt; exit 0; fi; "
    "printf \"FILE-SECOND\\n\" > sec-dt.txt' 'sec-dt.txt'\n")
r, man = run_harness(driver, out)
_dt = os.path.join(out, 'sec-dt.txt')
check('د-1: مجلد في الأولى + ملف صحيح في التانية → SUCCESS نهائي',
      man.get('dt', {}).get('status') == 'SUCCESS'
      and os.path.isfile(_dt) and read(_dt) == 'FILE-SECOND\n',
      str(man.get('dt')))

# د-2: مواقع الاستدعاء والـ37 مدخل ../ (نفس منطق v80.3.2 قسم ب)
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
check('د-2: كل مواقع الاستدعاء (158) شايلة وسيط المخرجات المعلنة',
      len(_sites) == 158, str(len(_sites)))
_dd = sorted({e for _n, exp in _sites for e in exp.split(',')
              if e.startswith('../')})
check('د-2: مداخل ../ المعلنة = 37 مدخلًا مميزًا',
      len(_dd) == 37, str(len(_dd)))
td, out, outside = sandbox()
_lines = ['cd src']
for _k, _e in enumerate(_dd):
    write(os.path.join(out, _e[3:]), 'STALE\n')
    _lines.append("run_tool reg%d 30 'true' '%s'" % (_k, _e))
r, man = run_harness('\n'.join(_lines) + '\n', out)
_left = [_e for _e in _dd
         if os.path.exists(os.path.join(out, _e[3:]))]
check('د-2: الـ37 مدخل ../ اتنضفوا فعليًا من غير ولا رفض مسار واحد',
      len(man) == 37
      and all(v['status'] == 'FAILED' for v in man.values())
      and all('مرفوض' not in v['reason'] for v in man.values())
      and not _left,
      'left=%s' % _left)

# د-3: درايفر v80.3.1 على المقدمة الحقيقية لوظيفة scan
prelude = run_block.split('# ---------- أوامر الأدوات')[0]


def run_block_sh(block, env_extra, workdir):
    bindir = os.path.join(workdir, 'bin')
    os.makedirs(bindir, exist_ok=True)
    for tool in ('curl', 'sudo'):
        p = os.path.join(bindir, tool)
        with open(p, 'w') as f:
            f.write('#!/bin/sh\nexit 0\n')
        os.chmod(p, 0o755)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    env.update(env_extra)
    return subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                           'pipefail', '-c', block],
                          cwd=workdir, env=env, capture_output=True,
                          text=True, timeout=120)


def read_manifest(workdir, sub='out'):
    mp = os.path.join(workdir, sub, 'tools-manifest.jsonl')
    if not os.path.exists(mp):
        return []
    res = []
    for line in open(mp, encoding='utf-8'):
        line = line.strip()
        if line:
            res.append(json.loads(line))
    return res


DRIVER_8031 = r'''
run_tool noout 30 'c=$(cat cnt-noout 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-noout; if [ $c -ge 2 ]; then printf "OK-SECOND\n" > sec-noout.txt; fi; exit 0' 'sec-noout.txt'
run_tool neverout 30 'exit 0' 'sec-neverout.txt'
run_tool dirout 30 'mkdir -p sec-dirout.txt; exit 0' 'sec-dirout.txt'
run_tool dirplus 30 'mkdir -p sec-dirplus.txt; exit 0' 'sec-dirplus.txt+'
run_tool globdir 30 'mkdir -p sec-globdir-1.txt; exit 0' 'sec-globdir-*.txt'
run_tool flaky 30 'c=$(cat cnt-flaky 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-flaky; if [ $c -eq 1 ]; then printf "PARTIAL" > sec-flaky.txt; exit 1; fi; printf "FULL-RESULT\n" > sec-flaky.txt' 'sec-flaky.txt'
run_tool alwaysfail 30 'c=$(cat cnt-af 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-af; if [ $c -eq 1 ]; then printf "STALE-PARTIAL" > sec-alwaysfail.txt; fi; exit 1' 'sec-alwaysfail.txt'
'''


def run_prelude(driver=DRIVER_8031):
    td = tempfile.mkdtemp(prefix='v8033-tools-')
    work = os.path.join(td, 'work')
    os.makedirs(os.path.join(work, 'scanner'))
    with open(os.path.join(work, 'scanner', 'guard.py'), 'w') as f:
        f.write('# stub guard (recheck passes)\n')
    # v80.3.6: الـblob الخارجي scanner/rtclean.b64 بيتحط في
    # scanner/ بتاعة بيئة الشغل (نفس تخطيط الـcheckout الحقيقي)
    # عشان مسار الـfallback في الكتلة يلاقيه — قبل v80.3.6 كان
    # الـbase64 مضمّنًا في الكتلة نفسها فمكنش محتاج ملف خارجي.
    with open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
              'rb') as f:
        _b64data = f.read()
    with open(os.path.join(work, 'scanner', 'rtclean.b64'),
              'wb') as f:
        f.write(_b64data)
    with open(os.path.join(work, 'guard-pin.txt'), 'w') as f:
        f.write('93.184.216.34\n')
    with open(os.path.join(work, 'guard-pins.txt'), 'w') as f:
        f.write('93.184.216.34 example.com\n')
    env = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
           'TG': 'stub', 'WAPITI_ACTIVE': 'off', 'OWNER_CHAT_ID': '123'}
    r = run_block_sh(prelude + driver, env, work)
    man = {e['tool']: e for e in read_manifest(work)}
    return r, man, os.path.join(work, 'out')


r, man, outdir = run_prelude()
check('د-3: المقدمة الحقيقية + درايفر v80.3.1 بيكملوا من غير أخطاء شل',
      r.returncode == 0, r.stderr[-200:] if r.returncode else '')
check('د-3: رجوع v80.3.1 — إنتاج في التانية → SUCCESS، وغياب دائم '
      'ومجلد وglob-مجلد → FAILED بأسمائهم',
      man.get('noout', {}).get('status') == 'SUCCESS'
      and man.get('neverout', {}).get('status') == 'FAILED'
      and 'sec-neverout.txt' in man['neverout'].get('reason', '')
      and man.get('dirout', {}).get('status') == 'FAILED'
      and man.get('dirplus', {}).get('status') == 'FAILED'
      and man.get('globdir', {}).get('status') == 'FAILED',
      str({k: man.get(k, {}).get('status') for k in
           ('noout', 'neverout', 'dirout', 'dirplus', 'globdir')}))
check('د-3: رجوع v80.3.1 — جزئي ثم كامل → SUCCESS، وفشل مزدوج → '
      'FAILED والجزئي اتمسح',
      man.get('flaky', {}).get('status') == 'SUCCESS'
      and read(os.path.join(outdir, 'sec-flaky.txt')) == 'FULL-RESULT\n'
      and man.get('alwaysfail', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(outdir,
                                          'sec-alwaysfail.txt')),
      str({k: man.get(k, {}).get('status') for k in
           ('flaky', 'alwaysfail')}))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.3 عدّت')
