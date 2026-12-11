# -*- coding: utf-8 -*-
"""v80.5 (إغلاق P2) — نطاق cariddi: فرض قبل الطلب مش بعده.

العيب: CMD_CARIDDI القديم كان بيبذر cariddi بـ «https://$DOMAIN»
مباشرة وبيزحف بحرية؛ أي رابط خارجي كان بيبقى هدف زحف/فحص،
وتصنيف المحرك اللاحق هو خط الدفاع الوحيد. وكمان صيغ cariddi
كانت غايبة من _SUBJECT_URL_RES فموضوع أي نتيجة cariddi خارجية
ما كانش بيتحسب أصلًا وبتفضل «داخل النطاق».

الإصلاح (٣ طبقات + بقية موثقة بصراحة):
- L1 مدخلات مرشحة: البذور = جذر الدومين المعتمد + أول ٢٠ رابط
  من sec-subjs-inscope.txt (ناتج scope.py --filter-urls) بس.
  فشل المرشح (.err موجود) أو غياب الملف ⇒ fail-closed: سطر
  حالة موثق في sec-cariddi.txt وخروج 1 (FAILED في المانيفست)
  — مفيش أي بذرة غير مرشحة ومفيش fallback.
- L2 توسع الزحف: cariddi من غير -intensive بيحصر زيارات الزحف
  بنفس هوست كل بذرة (SameDomain في pkg/crawler/colly.go) —
  الروابط الخارجية بتتجمع كنصوص endpoints بس ومش بتتزحف.
  -intensive ممنوع (كان هيوسع لنطاقات فرعية من نفس الجذر).
- L3 التحويلات (بقية موثقة — ممنوع المبالغة): cariddi مش بيقدم
  أي خيار لتعطيل تتبع التحويلات، وعميل colly الافتراضي بيتبعها؛
  فلو بذرة داخلية حوّلت لبره، طلب التحويل الواحد بيوصل للهوست
  الخارجي وجسم الرد بيتفحص — لكن روابط الصفحة الخارجية مش
  بتتتبع (L2 بيقفل الزيارات على هوست البذرة).
  **تحديث إغلاق التحويلات (v80.5، بعد الإغلاق الأول)**: البقية دي
  اتقفلت — cariddi بيشتغل قسرًا من بوابة scanner/scope_proxy.py
  بعلم -proxy، والبوابة بترفض أي وجهة بره السياسة قبل الاتصال
  بيها (بذور/روابط/كل قفزة تحويل). الإثبات الحي بسجل طلبات
  الخادم الخارجي الوهمي في tests/test_v80_5_cariddi_redirect.py
  والتفاصيل في V80.5-CARIDDI-REDIRECT-CLOSURE.md. وصف L3 فوق
  بيوصف الحالة قبل الإغلاق ده.
- L4 تصنيف المحرك: صيغ CARIDDI وCARIDDI-SECRET اتضافت لـ
  _SUBJECT_URL_RES — أي نتيجة موضوعها رابط خارجي بتتصنف
  Out of Scope وبره كل العدّات (بتغطي بقية L3 كمان).

الاختبارات محلية/وهمية بالكامل (نطاقات .test و.example، وبيناري
cariddi وهمي بيسجل مدخلاته) — مفيش أي هدف خارجي حقيقي.

التشغيل:  python3 tests/test_v80_5_closure_cariddi.py
"""
import importlib.util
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


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = load('summarize_v805_cariddi', 'scanner/summarize.py')
SC = load('scope_v805_cariddi', 'scanner/scope.py')

wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('نسختا scan.yml متطابقتان', wf_text == prep_text)

m = re.search(r"CMD_CARIDDI='([^']*)'", wf_text)
cmd = m.group(1) if m else ''
check('CMD_CARIDDI قابل للاستخراج', bool(cmd))
check('الأمر بيستهلك ملف الروابط المرشحة sec-subjs-inscope.txt',
      'sec-subjs-inscope.txt' in cmd)
check('فرع fail-closed موجود (.err + خروج 1 + سطر حالة)',
      'sec-subjs-inscope.txt.err' in cmd and 'exit 1' in cmd
      and 'fail-closed' in cmd)
check('البذرة القديمة غير المشروطة اتشالت '
      '(مفيش echo للدومين بيتصب في cariddi مباشرة)',
      'echo "https://$DOMAIN" |' not in cmd)
check('مفيش -intensive (توسع النطاقات الفرعية ممنوع)',
      '-intensive' not in cmd)
check('وضعا الفحص -e و-s زي ما هما', ' -e -s ' in cmd)

# ---------- filter_urls: رفض الخداع والقبول المشروط ----------
DOM = 'example.test'
urls = [
    'https://example.test/assets/app.js',          # الجذر: يعدي
    'https://cdn.example.net/lib.js',              # خارجي: يترفض
    'https://example.test.evil.example/x.js',     # شبيه لاحق: يترفض
    'https://evil-example.test/x.js',              # دومين تاني: يترفض
    'https://exampletest.example/x.js',            # شبيه لاصق: يترفض
    'https://example.test@evil.example/x.js',     # userinfo: يترفض
    'https://sub.example.test/x.js',               # فرعي: مشروط
]
kept = SC.filter_urls(urls, DOM, set())
check('filter_urls: الجذر بس بيعدي من غير اعتماد فرعيات',
      kept == ['https://example.test/assets/app.js'], kept)
kept2 = SC.filter_urls(urls, DOM, {'sub.example.test'})
check('filter_urls: الفرعي بيعدي بس لما يكون معتمد صراحة',
      kept2 == ['https://example.test/assets/app.js',
                'https://sub.example.test/x.js'], kept2)

# ---------- سلوك الأمر فعليًا (run_tool + cariddi وهمي) ----------
import yaml  # noqa: E402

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

GO_STUB = '#!/bin/sh\nexit 0\n'
CARIDDI_STUB = ('#!/bin/sh\n'
                'cat > "$CARIDDI_CAPTURE"\n'
                'echo "https://example.test/stub-endpoint"\n'
                'exit 0\n')


def cariddi_sandbox(inscope_content, with_err=False, with_file=True):
    td = tempfile.mkdtemp(prefix='v805car-')
    out = os.path.join(td, 'out')
    os.makedirs(out)
    # تحديث v80.5 إغلاق التحويلات (إفصاح بنمط ج-4): CMD_CARIDDI بقى
    # بيطلب ../approved-hosts.txt كسياسة لبوابة النطاق (scope_proxy)
    # قبل ما cariddi يتنادى — غيابه fail-closed جديد مقصود. بيئة
    # الإنتاج بتضمن وجود الملف دايمًا (خطوة التحقق بتكتبه قبل أي
    # أداة)، فالـ sandbox بقى بيكتبه هو كمان عشان الحالات السعيدة
    # (أ/د) تفضل بتقيس سلوك البذور مش غياب السياسة. الادعاءات نفسها
    # ما اتغيرتش.
    with open(os.path.join(td, 'approved-hosts.txt'), 'w',
              encoding='utf-8') as f:
        f.write(DOM + '\n')
    os.symlink(os.path.join(ROOT, 'scanner'), os.path.join(td, 'scanner'))
    bin_dir = os.path.join(td, 'bin')
    os.makedirs(bin_dir)
    for name, body in (('go', GO_STUB), ('cariddi', CARIDDI_STUB)):
        p = os.path.join(bin_dir, name)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(body)
        os.chmod(p, 0o755)
    if with_file:
        with open(os.path.join(out, 'sec-subjs-inscope.txt'), 'w',
                  encoding='utf-8') as f:
            f.write(inscope_content)
    if with_err:
        with open(os.path.join(out, 'sec-subjs-inscope.txt.err'), 'w',
                  encoding='utf-8') as f:
            f.write('SCOPE-FILTER فشل (محاكاة)')
    return td, out, bin_dir


def run_cariddi(cwd, bin_dir, capture):
    driver = ("CMD_CARIDDI='%s'\n"
              "run_tool cariddi 60 \"$CMD_CARIDDI\" 'sec-cariddi.txt'\n"
              ) % cmd
    env = dict(os.environ)
    env['RT_MANIFEST'] = os.path.join(cwd, 'rt-manifest.tsv')
    env['DOMAIN'] = DOM
    env['CARIDDI_CAPTURE'] = capture
    env['PATH'] = bin_dir + ':' + env['PATH']
    subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail',
                    '-c', STUBS + RT_BLOCK + '\n' + driver],
                   cwd=cwd, env=env, capture_output=True, text=True,
                   timeout=300)
    man = {}
    mp = env['RT_MANIFEST']
    if os.path.exists(mp):
        for line in open(mp, encoding='utf-8'):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 2:
                man[parts[0]] = parts[1]
    sec = ''
    sp = os.path.join(cwd, 'sec-cariddi.txt')
    if os.path.exists(sp):
        sec = open(sp, encoding='utf-8').read()
    cap = ''
    if os.path.exists(capture):
        cap = open(capture, encoding='utf-8').read()
    return man, sec, cap


# (أ) ملف مرشح فيه روابط داخلية: البذور = الجذر + المرشح بس
td, out, bin_dir = cariddi_sandbox(
    'https://example.test/assets/app.js\n'
    'https://example.test/assets/lib.js\n')
man, sec, cap = run_cariddi(out, bin_dir, os.path.join(td, 'cap.txt'))
check('(أ) البذور اللي وصلت cariddi: الجذر + الرابطان المرشحان بس',
      sorted(cap.split()) == ['https://example.test',
                              'https://example.test/assets/app.js',
                              'https://example.test/assets/lib.js'],
      cap)
check('(أ) الحالة SUCCESS والمخرجات اتكتبت',
      man.get('cariddi') == 'SUCCESS' and 'stub-endpoint' in sec,
      (man, sec[:100]))

# (ب) فشل المرشح (.err): fail-closed — cariddi ما بيتناداش أصلًا
td, out, bin_dir = cariddi_sandbox('', with_err=True)
man, sec, cap = run_cariddi(out, bin_dir, os.path.join(td, 'cap.txt'))
check('(ب) مع .err: cariddi ما اشتغلش خالص (مفيش أي بذرة)',
      cap == '', repr(cap))
check('(ب) الحالة FAILED وسطر الحالة الموثق موجود في المخرجات',
      man.get('cariddi') == 'FAILED' and 'fail-closed' in sec,
      (man, sec[:120]))

# (ج) غياب ملف الأهداف: fail-closed برضه
td, out, bin_dir = cariddi_sandbox('', with_file=False)
man, sec, cap = run_cariddi(out, bin_dir, os.path.join(td, 'cap.txt'))
check('(ج) الملف غايب: cariddi ما اشتغلش والحالة FAILED',
      cap == '' and man.get('cariddi') == 'FAILED'
      and 'fail-closed' in sec, (man, sec[:120]))

# (د) ملف مرشح فاضي من غير خطأ: الجذر المعتمد بس
td, out, bin_dir = cariddi_sandbox('')
man, sec, cap = run_cariddi(out, bin_dir, os.path.join(td, 'cap.txt'))
check('(د) ملف فاضي سليم: البذرة هي الجذر المعتمد بس وSUCCESS',
      cap.split() == ['https://example.test']
      and man.get('cariddi') == 'SUCCESS', (cap, man))

# ---------- تصنيف المحرك: موضوع cariddi الخارجي = Out of Scope --
REP = """=== scope ===
SCOPE example.test | معتمد للفحص | الدومين المعتمد نفسه
=== cariddi ===
https://evil.example.net/secret-page
[ api_key ] SYNTHETIC-VALUE in https://cdn.example.net/app.js
https://example.test/inside-page
"""
fs = S.build_structured('full', DOM, REP)
ext = [f for f in fs if 'evil.example.net' in (f.get('asset_url') or '')
       or 'cdn.example.net' in (f.get('asset_url') or '')]
inside = [f for f in fs
          if (f.get('asset_url') or '') == 'https://example.test/inside-page']
check('نتائج cariddi الخارجية (رابط + سر): Out of Scope',
      len(ext) == 2
      and all(f['status'] == 'Out of Scope' for f in ext), ext)
check('نتيجة cariddi الداخلية بتفضل جوه النطاق',
      len(inside) == 1 and inside[0]['status'] != 'Out of Scope',
      inside)
check('المراجع الخارجية بره عدّات الخطورة (CVSS صفر)',
      all(f['cvss'] == 0.0 for f in ext), ext)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
