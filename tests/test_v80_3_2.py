# -*- coding: utf-8 -*-
"""اختبارات v80.3.2 — تنظيف آمن للمخرجات المعلنة جوه run_tool (سلوكية).

الخلل اللي اتصلح: سطر التنظيف القديم
  rm -f $base 2>/dev/null || true
ما كانش بيمسح مجلدات ولا مطابقات glob اللي هي مجلدات ولا محتوى
متداخل، و$base من غير اقتباس، ومفيش أي حصر للمسارات جوه جذر
الإخراج، وأي إصلاح تكراري ساذج كان ممكن يتبع روابط رمزية لبرّه.

العقد الجديد (v80.3.2):
- قبل كل محاولة، منظّف آمن بيمسح المخرجات المعلنة (ملفات +
  مجلدات تكراريًا + مطابقات glob) جوه جذر الإخراج RT_ROOT بس —
  الجذر بيتلقط بعد تعريف run_tool والـ CWD لسه out/ (وظيفة
  code بتعرّف الدالة قبل cd src فمخرجاتها ../<name> بتتحل
  جوه out/).
- كل مسار بيتحل نهائيًا قبل الحذف: الأب بيتحل فعليًا ولازم
  يقع جوه الجذر أو يساويه، والاسم الأخير ممنوع يكون . أو ..،
  والمطلق مرفوض، والجذر نفسه مش هدف حذف أبدًا.
- الرابط الرمزي بيُفحص قبل أي حذف تكراري وبيتشال الرابط نفسه
  بس — الهدف عمره ما بيتبع.
- أي رفض = FAILED بسبب واضح والأداة ما بتشتغلش: مفيش تجاهل
  صامت ومفيش نجاح شكلي فوق رفض.
"""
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

# نسخ run_tool السبع متطابقة وبالعقد الجديد بتاع v80.3.2
_blocks = []
_idx = 0
while True:
    _i = wf_text.find('run_tool() {', _idx)
    if _i < 0:
        break
    _j = wf_text.find('\n          }', _i)
    _blocks.append(wf_text[_i:_j])
    _idx = _j
check('نسخ run_tool السبع متطابقة وبعقد v80.3.2 (منظّف آمن محصور)',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and '_rt_clean_declared' in _blocks[0]
      and '_rt_in_root' in _blocks[0]
      and '[ -z "$missing" ] && break' in _blocks[0],
      '%d نسخ' % len(_blocks))
check('سطر التنظيف القديم غير الآمن (rm -f $base) اختفى من الملف كله',
      'rm -f $base' not in wf_text)
check('سطر التقاط جذر الإخراج موجود بعد كل تعريف run_tool (7 مرات)',
      wf_text.count('RT_ROOT=$(pwd -P)') == 7,
      str(wf_text.count('RT_ROOT=$(pwd -P)')))

# استخراج كتلة run_tool + سطر RT_ROOT من خطوة scan (للهارنس المركّز)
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
    """بيشغّل run_tool الحقيقية المستخرجة + درايفر في دليل معين."""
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


def sandbox():
    """td/outside (برّه الجذر) + td/out (الجذر) + td/out/src."""
    td = tempfile.mkdtemp(prefix='v8032-')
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


# ============================================ أ) مصفوفة التنظيف ====
# أ-1: ملف عادي قديم بيتنضف (أداة ما بتنتجش → FAILED والملف اختفى)
td, out, outside = sandbox()
write(os.path.join(out, 'sec-a.txt'), 'STALE\n')
r, man = run_harness("run_tool a 30 'true' 'sec-a.txt'\n", out)
check('أ: ملف عادي من محاولة سابقة بيتنضف قبل المحاولة',
      man.get('a', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'sec-a.txt')),
      str(man.get('a')) + ' rc=%s' % r.returncode)

# أ-2: مجلد بمحتوى متداخل مكان المخرَج بيتنضف بالكامل
td, out, outside = sandbox()
write(os.path.join(out, 'sec-b.txt', 'inner', 'deep.txt'), 'NESTED\n')
write(os.path.join(out, 'sec-b.txt', 'top.txt'), 'TOP\n')
r, man = run_harness("run_tool b 30 'true' 'sec-b.txt'\n", out)
check('أ: مجلد بمحتوى متداخل بيتنضف تكراريًا (ما بيعديش التنظيف)',
      man.get('b', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'sec-b.txt')),
      str(man.get('b')))

# أ-3: glob بيطابق ملفات ومجلدات — الاتنين بيتنضفوا
td, out, outside = sandbox()
write(os.path.join(out, 'sec-g-1.txt'), 'F1\n')
write(os.path.join(out, 'sec-g-2.txt', 'inside.txt'), 'D1\n')
r, man = run_harness("run_tool g 30 'true' 'sec-g-*.txt'\n", out)
check('أ: glob بيطابق ملف + مجلد → الاتنين بيتنضفوا',
      man.get('g', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'sec-g-1.txt'))
      and not os.path.exists(os.path.join(out, 'sec-g-2.txt')),
      str(man.get('g')))

# أ-4: ../ بيتحل جوه out/ من CWD=out/src (محاكاة وظيفة code)
td, out, outside = sandbox()
write(os.path.join(out, 'code1.json'), 'STALE\n')
write(os.path.join(out, 'code2.json'), 'STALE\n')
driver = (
    "cd src\n"
    "run_tool c1 30 'true' '../code1.json'\n"
    "run_tool c2 30 'printf \"REAL\\n\" > ../code2.json' "
    "'../code2.json'\n")
r, man = run_harness(driver, out)
check('أ: ../ جوه الجذر مقبول وبيتنضف (C1: اتنضف فبقى مفقود)',
      man.get('c1', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'code1.json')),
      str(man.get('c1')))
check('أ: ../ جوه الجذر + إنتاج حقيقي → SUCCESS بمحتوى المحاولة',
      man.get('c2', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'code2.json')) == 'REAL\n',
      str(man.get('c2')))

# أ-5: ../ بيتحل برّه الجذر → رفض + FAILED + الأداة ما اشتغلتش
#      + الحارس برّه سليم بايت بايت
td, out, outside = sandbox()
sentinel = os.path.join(td, 'escape.txt')
write(sentinel, 'SENTINEL-OUT\n')
driver = ("run_tool esc 30 'touch ran-esc.marker' '../escape.txt'\n")
r, man = run_harness(driver, out)
check('أ: ../ برّه الجذر → FAILED بسبب تنظيف مرفوض واضح',
      man.get('esc', {}).get('status') == 'FAILED'
      and 'تنظيف' in man.get('esc', {}).get('reason', '')
      and 'مرفوض' in man.get('esc', {}).get('reason', ''),
      str(man.get('esc')))
check('أ: ../ برّه الجذر → الأداة ما اشتغلتش أصلًا (مفيش marker)',
      not os.path.exists(os.path.join(out, 'ran-esc.marker')))
check('أ: ../ برّه الجذر → الحارس الخارجي سليم بايت بايت',
      read(sentinel) == 'SENTINEL-OUT\n')

# أ-6: مسار مطلق → رفض، والحارس سليم، والأداة ما اشتغلتش
td, out, outside = sandbox()
abs_target = os.path.join(outside, 'abs-sentinel.txt')
write(abs_target, 'ABS-SENTINEL\n')
driver = ("run_tool abs 30 'touch ran-abs.marker' '%s'\n" % abs_target)
r, man = run_harness(driver, out)
check('أ: مسار مطلق → FAILED رفض + الأداة ما اشتغلتش + الحارس سليم',
      man.get('abs', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('abs', {}).get('reason', '')
      and not os.path.exists(os.path.join(out, 'ran-abs.marker'))
      and read(abs_target) == 'ABS-SENTINEL\n',
      str(man.get('abs')))

# أ-7: محاولة حذف الجذر نفسه (.. من src، و. من الجذر) → رفض
td, out, outside = sandbox()
write(os.path.join(out, 'canary.txt'), 'CANARY\n')
driver = ("cd src\n"
          "run_tool root1 30 'touch ../ran-root.marker' '..'\n")
r, man = run_harness(driver, out)
check('أ: حذف جذر الإخراج نفسه (..) → FAILED رفض والجذر سليم',
      man.get('root1', {}).get('status') == 'FAILED'
      and 'مرفوض' in man.get('root1', {}).get('reason', '')
      and read(os.path.join(out, 'canary.txt')) == 'CANARY\n'
      and not os.path.exists(os.path.join(out, 'ran-root.marker')),
      str(man.get('root1')))
td, out, outside = sandbox()
write(os.path.join(out, 'canary.txt'), 'CANARY\n')
r, man = run_harness("run_tool root2 30 'true' '.'\n", out)
check('أ: حذف جذر الإخراج نفسه (.) → FAILED رفض والجذر سليم',
      man.get('root2', {}).get('status') == 'FAILED'
      and read(os.path.join(out, 'canary.txt')) == 'CANARY\n',
      str(man.get('root2')))

# أ-8: رابط رمزي لملف برّه الجذر → الرابط نفسه بيتنضف والهدف سليم
td, out, outside = sandbox()
target = os.path.join(outside, 'sentinel-file.txt')
write(target, 'OUT-FILE\n')
os.symlink(target, os.path.join(out, 'sec-l.txt'))
r, man = run_harness("run_tool l 30 'true' 'sec-l.txt'\n", out)
check('أ: رابط لملف خارجي → الرابط اتشال والهدف الخارجي سليم',
      man.get('l', {}).get('status') == 'FAILED'
      and not os.path.lexists(os.path.join(out, 'sec-l.txt'))
      and read(target) == 'OUT-FILE\n',
      str(man.get('l')))

# أ-9: رابط رمزي لمجلد برّه الجذر → الرابط بيتنضف ومحتوى الهدف سليم
td, out, outside = sandbox()
write(os.path.join(outside, 'sentinel-dir', 'inner.txt'), 'OUT-DIR\n')
os.symlink(os.path.join(outside, 'sentinel-dir'),
           os.path.join(out, 'sec-m.txt'))
r, man = run_harness("run_tool m 30 'true' 'sec-m.txt'\n", out)
check('أ: رابط لمجلد خارجي → الرابط اتشال ومحتوى المجلد الخارجي سليم',
      man.get('m', {}).get('status') == 'FAILED'
      and not os.path.lexists(os.path.join(out, 'sec-m.txt'))
      and read(os.path.join(outside, 'sentinel-dir',
                             'inner.txt')) == 'OUT-DIR\n',
      str(man.get('m')))

# أ-10: رابط رمزي داخلي (هدفه جوه الجذر) → بيتعامل بأمان:
#       الرابط نفسه بيتنضف والهدف الداخلي ما بيتحذفش
td, out, outside = sandbox()
write(os.path.join(out, 'real.txt'), 'REAL-INTERNAL\n')
os.symlink('real.txt', os.path.join(out, 'sec-n.txt'))
r, man = run_harness("run_tool n 30 'true' 'sec-n.txt'\n", out)
check('أ: رابط داخلي → الرابط اتشال بأمان والهدف الداخلي سليم',
      man.get('n', {}).get('status') == 'FAILED'
      and not os.path.lexists(os.path.join(out, 'sec-n.txt'))
      and read(os.path.join(out, 'real.txt')) == 'REAL-INTERNAL\n',
      str(man.get('n')))

# أ-11: مسارات بمسافات ومحارف خاصة
td, out, outside = sandbox()
write(os.path.join(out, 'my out file.txt'), 'STALE\n')
write(os.path.join(out, 'sec-a+b (v2).txt'), 'STALE\n')
driver = (
    "run_tool sp 30 'printf \"SPACED\\n\" > \"my out file.txt\"' "
    "'my out file.txt'\n"
    "run_tool sc 30 'printf \"SPECIAL\\n\" > \"sec-a+b (v2).txt\"' "
    "'sec-a+b (v2).txt'\n")
r, man = run_harness(driver, out)
check('أ: اسم بمسافات → تنظيف + إنتاج → SUCCESS بالمحتوى الجديد',
      man.get('sp', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'my out file.txt')) == 'SPACED\n',
      str(man.get('sp')))
check('أ: اسم بمحارف خاصة (+ وأقواس) → SUCCESS بالمحتوى الجديد',
      man.get('sc', {}).get('status') == 'SUCCESS'
      and read(os.path.join(out, 'sec-a+b (v2).txt')) == 'SPECIAL\n',
      str(man.get('sc')))

# أ-12: الاختبار الإلزامي — محاولة أولى بتنشئ مجلدًا باسم المخرَج
#       (خروج 0 لكن عقد المخرجات بيخسر) → التنظيف بيشيل المجلد →
#       محاولة تانية بتنشئ ملفًا صحيحًا بنفس الاسم → SUCCESS
td, out, outside = sandbox()
driver = (
    "run_tool dt 30 'c=$(cat cnt-dt 2>/dev/null || echo 0); "
    "c=$((c+1)); echo $c > cnt-dt; "
    "if [ $c -eq 1 ]; then mkdir -p sec-dt.txt; exit 0; fi; "
    "printf \"FILE-SECOND\\n\" > sec-dt.txt' 'sec-dt.txt'\n")
r, man = run_harness(driver, out)
_dt = os.path.join(out, 'sec-dt.txt')
check('أ: مجلد في المحاولة الأولى + ملف صحيح في التانية → SUCCESS',
      man.get('dt', {}).get('status') == 'SUCCESS',
      str(man.get('dt')))
check('أ: الناتج النهائي ملف فعلي بمحتوى المحاولة التانية',
      os.path.isfile(_dt) and read(_dt) == 'FILE-SECOND\n')

# أ-13: مفيش أي حذف برّه الجذر حتى مع روابط ومسارات متداخلة:
#       مجلد معلن جواه رابط لمجلد خارجي + حراس خارجيين
td, out, outside = sandbox()
write(os.path.join(outside, 'keep-file.txt'), 'KEEP-FILE\n')
write(os.path.join(outside, 'keep-dir', 'deep', 'keep.txt'), 'KEEP-DEEP\n')
write(os.path.join(out, 'sec-trap.txt', 'own.txt'), 'OWN\n')
os.symlink(os.path.join(outside, 'keep-dir'),
           os.path.join(out, 'sec-trap.txt', 'inner-link'))
write(os.path.join(out, 'sec-plain.txt'), 'PLAIN\n')
driver = "run_tool trap 30 'true' 'sec-trap.txt,sec-plain.txt'\n"
r, man = run_harness(driver, out)
check('أ: مجلد معلن جواه رابط خارجي → اتنضف من غير ما يتبع الرابط',
      man.get('trap', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(out, 'sec-trap.txt'))
      and not os.path.exists(os.path.join(out, 'sec-plain.txt')),
      str(man.get('trap')))
check('أ: كل الحراس الخارجيين سليمين بايت بايت بعد التنظيف المتداخل',
      read(os.path.join(outside, 'keep-file.txt')) == 'KEEP-FILE\n'
      and read(os.path.join(outside, 'keep-dir', 'deep',
                            'keep.txt')) == 'KEEP-DEEP\n')

# ============================== ب) رجوع أدوات code (../<name>) ====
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
check('ب: كل مواقع الاستدعاء (158) شايلة وسيط المخرجات المعلنة',
      len(_sites) == 158, str(len(_sites)))
_dd = sorted({e for _n, exp in _sites for e in exp.split(',')
              if e.startswith('../')})
check('ب: مداخل ../ المعلنة = 37 مدخلًا مميزًا (أدوات وظيفة code)',
      len(_dd) == 37, str(len(_dd)))
check('ب: كل مداخل ../ بصيغة آمنة (../<name> من غير مسارات فرعية)',
      all(re.match(r'^\.\./[A-Za-z0-9._+\-]+$', e) for e in _dd),
      str([e for e in _dd if not re.match(r'^\.\./[A-Za-z0-9._+\-]+$',
                                           e)]))
_other = sorted({e for _n, exp in _sites for e in exp.split(',')
                 if not e.startswith('../')})
check('ب: مفيش مدخل معلن مطلق أو فاضي أو . أو .. في أي موقع استدعاء',
      all(e and not e.startswith('/') and e not in ('.', '..')
          for e in _dd + _other))

# سلوكي: كل مدخل ../ بيتنضف فعليًا تحت السياسة الجديدة من out/src
td, out, outside = sandbox()
_lines = ['cd src']
for _k, _e in enumerate(_dd):
    write(os.path.join(out, _e[3:]), 'STALE\n')
    _lines.append("run_tool reg%d 30 'true' '%s'" % (_k, _e))
r, man = run_harness('\n'.join(_lines) + '\n', out)
_left = [_e for _e in _dd
         if os.path.exists(os.path.join(out, _e[3:]))]
check('ب: كل الـ37 مدخل ../ اتنضفوا فعليًا (القديم اختفى، والحالة '
      'FAILED لغياب إنتاج جديد — مش رفض مسار)',
      len(man) == 37
      and all(v['status'] == 'FAILED' for v in man.values())
      and all('مرفوض' not in v['reason'] for v in man.values())
      and not _left,
      'left=%s' % _left)
# وثلاثة منهم بإنتاج حقيقي → SUCCESS (عينة ممثلة)
td, out, outside = sandbox()
driver = (
    "cd src\n"
    "run_tool semgrep 30 'printf \"{}\\n\" > ../semgrep.json' "
    "'../semgrep.json'\n"
    "run_tool trivy 30 'printf \"{}\\n\" > ../trivy.json' "
    "'../trivy.json'\n"
    "run_tool codeql 30 'printf \"{}\\n\" > ../codeql.sarif' "
    "'../codeql.sarif'\n")
r, man = run_harness(driver, out)
check('ب: عينة أدوات code بإنتاج حقيقي عبر ../ → SUCCESS',
      all(man.get(t, {}).get('status') == 'SUCCESS'
          for t in ('semgrep', 'trivy', 'codeql')),
      str({t: man.get(t) for t in ('semgrep', 'trivy', 'codeql')}))

# ==================== ج) رجوع v80.3.1 عبر المقدمة الحقيقية =======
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
    out = []
    for line in open(mp, encoding='utf-8'):
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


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
    td = tempfile.mkdtemp(prefix='v8032-tools-')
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
check('ج: المقدمة الحقيقية + درايفر v80.3.1 بيكملوا من غير أخطاء شل',
      r.returncode == 0, r.stderr[-200:] if r.returncode else '')
check('ج: رجوع v80.3.1 — خروج 0 من غير مخرَج ثم إنتاج → SUCCESS',
      man.get('noout', {}).get('status') == 'SUCCESS',
      str(man.get('noout')))
check('ج: رجوع v80.3.1 — غياب دائم للمخرَج → FAILED باسمه',
      man.get('neverout', {}).get('status') == 'FAILED'
      and 'sec-neverout.txt' in man['neverout'].get('reason', ''),
      str(man.get('neverout')))
check('ج: رجوع v80.3.1 — مجلد مكان المخرَج → FAILED باسمه',
      man.get('dirout', {}).get('status') == 'FAILED'
      and 'sec-dirout.txt' in man['dirout'].get('reason', ''),
      str(man.get('dirout')))
check('ج: رجوع v80.3.1 — مجلد مكان مخرَج (+) → FAILED باسمه',
      man.get('dirplus', {}).get('status') == 'FAILED',
      str(man.get('dirplus')))
check('ج: رجوع v80.3.1 — مطابق glob مجلد → FAILED',
      man.get('globdir', {}).get('status') == 'FAILED',
      str(man.get('globdir')))
check('ج: رجوع v80.3.1 — جزئي ثم كامل → SUCCESS بمحتوى التانية',
      man.get('flaky', {}).get('status') == 'SUCCESS'
      and read(os.path.join(outdir, 'sec-flaky.txt')) == 'FULL-RESULT\n',
      str(man.get('flaky')))
check('ج: رجوع v80.3.1 — فشل مزدوج → FAILED والجزئي اتمسح',
      man.get('alwaysfail', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(outdir,
                                          'sec-alwaysfail.txt')),
      str(man.get('alwaysfail')))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.2 عدّت')
