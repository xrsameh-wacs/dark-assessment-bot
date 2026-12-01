#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v7 — الشرح بالمصري في رسالة تيليجرام نفسها (مش في الملف بس).

طلب المالك (2026-11-29): النتائج المشروحة بالمصري توصل في الرسالة نفسها،
منظمة وبشكل احترافي — مش مدفونة في ملف report_ar.txt بس.

التصميم المُختبَر:
- summarize.py بيبني تيار شرح إضافي (explained.txt) جنب مخرجات v6 زي ما
  هي بالظبط (summary.txt / findings.txt / report_ar.txt مبيتغيروش):
  ترويسة احترافية + نتائج متجمعة حسب الخطورة (حرجة ← عالية ← متوسطة ←
  منخفضة ← معلوماتية)، كل كتلة شرح كاملة بأربع أسطرها (يعني إيه؟ / الهكر
  ممكن يستغلها إزاي؟ / يوصل لإيه منها؟ / تتصلح إزاي؟ — وسطر الإصلاح
  مبيتقصش أبدًا)، والنتائج اللي من غير شرح جاهز بتظهر مضغوطة (هدف/حالة/
  دليل) فمفيش نتيجة موحدة بتضيع من الرسائل.
- الصفحات جاهزة بحد 3500 حرف ومفصولة بـ <<<PAGEBREAK>>>، وكتلة الشرح
  مبتتقسمش بين صفحتين أبدًا.
- الـ workflow بيرفع out/ كله كـ artifact، فالملف الجديد بيترفع تلقائيًا
  من غير أي تعديل workflow. البوت بيقرأه في run_files وبيصفحه بزر
  «📖 الشرح بالمصري» (xp:) اللي بيظهر على رسائل تصفح النتائج، وزر
  «📋 النتائج» بيرجع لتصفح النتائج العادي.

التشغيل:  python3 tests/test_v7.py
"""
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.environ.get('REAL_SCAN', os.path.expanduser(
    '~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))

FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_main(S, td, tool, domain):
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = tool
    os.environ['DOMAIN'] = domain
    os.environ['GITHUB_ENV'] = os.path.join(td, 'gh_env.txt')
    os.environ.pop('BASELINE_LEN', None)
    try:
        return S.main()
    finally:
        os.chdir(old)


LABELS = ['يعني إيه؟ ', 'الهكر ممكن يستغلها إزاي؟ ', 'يوصل لإيه منها؟ ', 'تتصلح إزاي؟ ']
BANDS = ['حرجة', 'عالية', 'متوسطة', 'منخفضة', 'معلوماتية']


def main():
    S = load('summarize7', 'scanner/summarize.py')

    # ================= الجزء الأول: تيار الشرح على بيانات حقيقية ============
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(open(REAL, encoding='utf-8', errors='replace').read())
        run_main(S, td, 'full', 'tuttosport.ly')

        # التيار إضافي: مخرجات v6 كلها موجودة زي ما هي
        for fn in ('summary.txt', 'findings.txt', 'report_ar.txt', 'findings.json'):
            check('v7 إضافي: %s لسه بيتبني زي v6' % fn,
                  os.path.exists(os.path.join(td, fn)))
        exp_path = os.path.join(td, 'explained.txt')
        check('v7 شرح: explained.txt اتبنى في مجلد المخرجات (بيترفع مع out/)',
              os.path.exists(exp_path))
        exp = open(exp_path, encoding='utf-8').read()
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        fl = fj['findings']

        pages = [p for p in (x.strip() for x in exp.split(S.EXPLAINED_SEP)) if p]
        check('v7 شرح: أكتر من صفحة واحدة', len(pages) > 1, len(pages))
        check('v7 شرح: كل صفحة جوه حد الرسالة (≤ %d حرف)' % S.EXPLAINED_BUDGET,
              all(len(p) <= S.EXPLAINED_BUDGET for p in pages),
              max(len(p) for p in pages))
        foot_ok = all(pages[i].rstrip().endswith(
            '📄 صفحة %d من %d — الشرح بالمصري' % (i + 1, len(pages)))
            for i in range(len(pages)))
        check('v7 شرح: فوتر «صفحة X من Y» صح في كل صفحة', foot_ok)

        # ---- الترويسة الاحترافية في أول صفحة ----
        p1 = pages[0]
        for frag in ('📖 الشرح بالمصري', '🎯 الهدف: tuttosport.ly', '🛠️ الوضع: full',
                     '🕐 التاريخ:', 'إجمالي النتائج الموحدة: 130 (مؤكدة 16 ✅ | محتملة 112 ⚠️)',
                     '🔴 حرجة 0', '🟠 عالية 1', '🟡 متوسطة 11', '🔵 منخفضة 10', '⚪ معلوماتية 108'):  # v80.4: عدّ ما بعد مراجعة الدقة:
            check('v7 ترويسة: %s' % frag.split(':')[0], frag in p1)

        # ---- كمال الشرح: كل كتلة شرح في report_ar موجودة في التيار ----
        sec = rar.split('=== اللي لقيناه وشرحه ===')[1].split('=== نتائج مسجلة')[0]
        titles = re.findall(r'^• (.+?) \(', sec, re.M)
        # v74: 21 مجموعة — مجموعة cookie-samesite القديمة كانت
        # إيجابية كاذبة (سطر nuclei بيثبت SameSite=Lax أصلًا).
        # v80.4: 19 كتلة في قسم التقرير الرئيسي — كتلتا csp-missing
        # وclickjacking انتقلتا لقسم «إيجابيات كاذبة» (الحماية موثقة
        # فعليًا في أدلة نفس التشغيلة)؛ التيار بيحتفظ بالـ21 كلهم.
        check('v7 بيانات: 19 كتلة شرح في التقرير المرجعي', len(titles) == 19, len(titles))
        missing = [t for t in titles if t not in exp]
        check('v7 شرح: كل الـ 19 كتلة شرح موجودة في الرسائل', not missing, missing[:3])
        check('v7 شرح: كتل التيار 21 (شاملة المرفوضة) وكتل التقرير الرئيسية 19',
              exp.count('يعني إيه؟') == 21 and sec.count('يعني إيه؟') == 19,
              exp.count('يعني إيه؟'))  # v80.4: المرفوضة ليها قسمها في التقرير

        # ---- مفيش كتلة بتتقسم بين صفحتين ----
        intact = all(p.count('يعني إيه؟') == p.count('تتصلح إزاي؟') for p in pages)
        check('v7 صفحات: ولا كتلة شرح اتقسمت بين صفحتين', intact,
              [(p.count('يعني إيه؟'), p.count('تتصلح إزاي؟')) for p in pages])
        seq = [ln for p in pages for ln in p.splitlines()
               if any(ln.startswith(x) for x in LABELS)]
        check('v7 شرح: الأربع عناوين بترتيبها في كل كتلة',
              len(seq) == 84 and all(seq[i].startswith(LABELS[i % 4]) for i in range(len(seq))),
              len(seq))

        # ---- ترتيب الخطورة تنازلي في التيار كله ----
        joined = '\n'.join(pages)
        idx = [joined.find('نتائج %s' % b) for b in BANDS]
        present = [(b, i) for b, i in zip(BANDS, idx) if i >= 0]
        check('v7 ترتيب: أول مستوى ظاهر هو «عالية» (مفيش حرجة في العينة)',
              present and present[0][0] == 'عالية', present[:1])
        check('v7 ترتيب: المستويات مرتبة حرجة←…←معلوماتية',
              [i for _b, i in present] == sorted(i for _b, i in present), present)

        # ---- ولا نتيجة موحدة ضاعت من الرسائل ----
        lost = [f for f in fl if f['title'] not in joined]
        check('v7 بيانات: كل الـ 133 نتيجة موحدة ظاهرة في التيار', not lost,
              [f['title'] for f in lost][:3])
        # كل نتيجة حالتها ممثلة: في سطر هدفها المعروض (مع علامة تكرار ×k
        # لو نفس الهدف/الحالة/CVSS اتكرر)، أو في تفصيل سطر الاختصار.
        def represented(word, icon):
            tot = 0
            for m in re.finditer(r'— %s %s \| CVSS تقديري [\d.]+(?: \(×(\d+)\))?'
                                 % (word, icon), joined):
                tot += int(m.group(1)) if m.group(1) else 1
            tot += sum(int(x) for x in re.findall(r'%s ×(\d+) %s' % (word, icon), joined))
            return tot
        conf_rep, pot_rep = represented('مؤكدة', '✅'), represented('محتملة', '⚠️')
        check('v7 بيانات: حالات مؤكدة/محتملة ممثلة كلها (معروض + تكرار + مختصر)',
              conf_rep == 16 and pot_rep == 112, (conf_rep, pot_rep))  # v80.4: مؤكدة 16 بعد الدمج الجذري ورفض نتيجتين كاذبتين موثقتين

        # ---- سطر الإصلاح مبيتقصش أبدًا، وباقي الأسطر بتتقص بحد ----
        by_id = {e['id']: e for e in S.EXPLAINERS}
        gids = {f['explainer_id'] for f in fl if f.get('explainer_id')}
        bad_fix = [g for g in gids if by_id[g]['fix'] not in joined]
        check('v7 قصّ: سطر «تتصلح إزاي؟» كامل بالنص لكل كتلة (مبيتقصش)',
              not bad_fix, bad_fix[:3])
        long_lines = [ln for p in pages for ln in p.splitlines()
                      if (ln.startswith('يعني إيه؟ ') or ln.startswith('يوصل لإيه منها؟ '))
                      and len(ln) > 320]
        check('v7 قصّ: أسطر الشرح الطويلة متقصة بحد (≤ 320 حرف للسطر)',
              not long_lines, [len(x) for x in long_lines][:3])

    # ================= الجزء التاني: حالة فاضية ============================
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write('')
        run_main(S, td, 'full', 'example.com')
        exp = open(os.path.join(td, 'explained.txt'), encoding='utf-8').read()
        pages = [p for p in (x.strip() for x in exp.split(S.EXPLAINED_SEP)) if p]
        check('v7 فاضي: صفحة واحدة صريحة لما مفيش نتائج',
              len(pages) == 1 and 'مفيش نتائج مسجلة' in pages[0], len(pages))

    # ================= الجزء التالت: البوت — القراءة والتصفح ================
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod7', 'bot/bot.py')
        OWNER, CHAT = 123, 555
        sent, edited, answered = [], [], []
        B.send = lambda c, t, kb=None: sent.append((c, t, kb))
        B.edit = lambda c, m, t, kb=None: edited.append((c, m, t, kb))
        B.answer_cb = lambda cid, t='': answered.append((cid, t))

        def reset():
            sent.clear(); edited.clear(); answered.clear(); B.sessions.clear()
            B._artifact_cache.clear()

        def tap(data, user=OWNER):
            cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
                  'message': {'chat': {'id': CHAT}, 'message_id': 42}}
            B.handle_callback(cb)

        def kb_datas(markup):
            return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                    for b in row]

        EXP = ('📖 الشرح بالمصري — نتائج الفحص مشروحة واحدة واحدة\nنتيجة أولى مشروحة'
               '\n\n📄 صفحة 1 من 2 — الشرح بالمصري'
               '\n' + B.EXPLAINED_SEP + '\n'
               'تكملة الشرح\n\n📄 صفحة 2 من 2 — الشرح بالمصري')

        # run_files بيقرأ explained.txt من الـ artifact zip زي الملفات التانية
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            zf.writestr('findings.txt', 'سطر نتيجة')
            zf.writestr('report_ar.txt', 'تقرير')
            zf.writestr('explained.txt', EXP)
        blob = buf.getvalue()

        def fake_gh(method, path, params=None, raw=False):
            if path.endswith('/artifacts'):
                return {'artifacts': [{'id': 9}]}
            if raw:
                return blob
            return None
        B.gh = fake_gh
        files = B.run_files(4242)
        check('v7 بوت: run_files بيقرأ explained.txt من الـ artifact',
              files.get('explained') == EXP and files.get('findings') == 'سطر نتيجة')

        # زرار الشرح بيظهر على رسالة تصفح النتائج لما التيار موجود
        reset()
        tap('pg:4242:1')
        check('v7 بوت: صفحة النتائج فيها زرار «📖 الشرح بالمصري» (xp:)',
              bool(edited) and 'xp:4242:1' in kb_datas(edited[-1][3])
              and any(b['text'] == '📖 الشرح بالمصري'
                      for row in edited[-1][3]['inline_keyboard'] for b in row))

        # التصفح في الشرح: صفحة 1 ثم التالي لصفحة 2
        reset()
        tap('xp:4242:1')
        check('v7 بوت: xp بيفتح صفحة الشرح الأولى بالنص الجاهز',
              bool(edited) and edited[-1][2].startswith('📖 الشرح بالمصري')
              and 'xp:4242:2' in kb_datas(edited[-1][3])
              and 'pg:4242:1' in kb_datas(edited[-1][3]))  # زرار الرجوع للنتائج
        reset()
        tap('xp:4242:2')
        check('v7 بوت: آخر صفحة شرح فيها «📋 النتائج» وبتركّب لوحة الأقسام اللي تحت',
              bool(edited) and 'تكملة الشرح' in edited[-1][2]
              and 'pg:4242:1' in kb_datas(edited[-1][3])
              and any(s[2] == B.KB for s in sent))
        reset()
        tap('xp:4242:99')
        check('v7 بوت: رقم صفحة بره المدى بيتلقط لآخر صفحة',
              bool(edited) and 'تكملة الشرح' in edited[-1][2])

        # تشغيلة قديمة من غير explained.txt: الزرار مبيظهرش والضغط عليه بيرد بصراحة
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, 'w') as zf:
            zf.writestr('findings.txt', 'سطر نتيجة')
        blob2 = buf2.getvalue()

        def fake_gh2(method, path, params=None, raw=False):
            if path.endswith('/artifacts'):
                return {'artifacts': [{'id': 10}]}
            if raw:
                return blob2
            return None
        B.gh = fake_gh2
        reset()
        tap('pg:777:1')
        check('v7 بوت: تشغيلة قديمة من غير شرح — زرار الشرح مبيظهرش',
              bool(edited) and 'xp:777:1' not in kb_datas(edited[-1][3]))
        reset()
        tap('xp:777:1')
        check('v7 بوت: ضغط xp على تشغيلة من غير شرح بيرد بصراحة من غير ما يوقع',
              bool(answered) and 'مش متاح' in answered[-1][1] and not edited)

        reset()
        tap('xp:bad')
        check('v7 بوت: كولباك xp مش سليم بيترفض بصراحة',
              bool(answered) and 'مش سليم' in answered[-1][1])

    print()
    if FAIL:
        print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
        sys.exit(1)
    print('اختبارات v7: كلها عدّت ✅')


if __name__ == '__main__':
    main()
