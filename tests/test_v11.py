#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v11 — تصدير التقرير PDF عربي منسّق («📄 تقرير PDF»).

طلب المالك (2026-11-29): بعد كل فحص، التقرير العربي الكامل يبقى متاح
كملف PDF منسّق باحترافية (غلاف + ملخص + حكم + نتائج مجمعة حسب الخطورة
بشرحها الرباعي + فوتر مرقّم)، مش نص خام بس.

التصميم المُختبَر:
- summarize.py بيبني report.pdf في نفس مجلد المخرجات (out/) من نفس
  بيانات report_ar.txt بالظبط (باني الكتل build_pdf_blocks /
  build_numbers_pdf_blocks)، وبيتولّى الرسم scanner/pdfreport.py
  (fpdf2 + arabic-reshaper + python-bidi + خطوط Noto مدمجة في الريبو).
  الـ workflow بيرفع out/ كله فالملف بيترفع تلقائيًا — مفيش تعديل
  workflow. أي فشل في التوليد بيتخطّى بهدوء وباقي المخرجات سليمة.
- البوت: run_files بيقرأ report.pdf من الـ artifact، وزرار «📄 تقرير
  PDF» (pdf:) جنب «📖 الشرح بالمصري» في صفحات النتائج والشرح وفي
  تدفق /report. التشغيلات اللي قبل v11: رد صريح إن الـ PDF متاح في
  الفحوصات الجديدة. الفشل التقني بيتبعت سببه في رسالة (نمط v9).

التشغيل:  python3 tests/test_v11.py
(فحوصات توليد الـ PDF الفعلية بتشتغل لو حزمة fpdf2/arabic-reshaper/
python-bidi متاحة في المفسر — PDFREPORT_NO_BOOTSTRAP=1 بيمنع محاولة
التثبيت التلقائي جوه الاختبارات عشان تبقى حتمية؛ من غير الحزمة بتتخطى
فحوصات التوليد وبتفضل فحوصات الكتل والبوت والتحمّل شغالة.)
"""
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.environ.get('REAL_SCAN', os.path.expanduser(
    '~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

os.environ['PDFREPORT_NO_BOOTSTRAP'] = '1'   # حتمية: مفيش pip جوه الاختبارات
sys.path.insert(0, os.path.join(ROOT, 'scanner'))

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


try:
    import pdfreport as PR
    HAVE_STACK = PR.stack_available()
except Exception:
    PR = None
    HAVE_STACK = False
print('حزمة PDF متاحة في المفسر ده:', HAVE_STACK)


def run_main(S, td, tool, domain, report_name='report.txt'):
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


def main():
    S = load('summ11', 'scanner/summarize.py')

    # ============ الجزء الأول: باني الكتل على بيانات حقيقية ============
    rep = open(REAL, encoding='utf-8', errors='replace').read()
    structured = S.build_structured('full', 'tuttosport.ly', rep)
    counts = S.severity_counts(rep)
    rar = S.build_report_ar('full', 'tuttosport.ly', rep, [], counts, structured, [])
    blocks = S.build_pdf_blocks('full', 'tuttosport.ly', structured, counts, rar,
                                when='2026-11-29 07:51 UTC')
    kinds = [b['kind'] for b in blocks]
    check('v11 كتل: الغلاف أول حاجة (banner + 4 أسطر غلاف)',
          kinds[:5] == ['banner', 'cover', 'cover', 'cover', 'cover'], kinds[:5])
    check('v11 كتل: سطرا الغلاف فيهم الهدف والوضع',
          'tuttosport.ly' in blocks[2]['text'] and 'full' in blocks[3]['text'])
    box = [b for b in blocks if b['kind'].startswith('box')]
    check('v11 كتل: صندوق الملخص (عنوان + سطران + حكم بولد)',
          [b['kind'] for b in box] == ['box_title', 'box_line', 'box_line', 'box_bold'],
          [b['kind'] for b in box])
    check('v11 كتل: سطر الخطورة في الصندوق فيه الخمس مستويات بعدّاتها',
          all(x in box[2]['text'] for x in ('حرجة 0', 'عالية 1', 'متوسطة 11',
                                            'منخفضة 10', 'معلوماتية 108')),  # v80.4: عدّ ما بعد مراجعة الدقة
          box[2]['text'])
    check('v11 كتل: الحكم موجود (فيه نتائج خطيرة)',
          'نتائج خطيرة' in box[3]['text'])
    metas = [b for b in blocks if b['kind'] == 'meta']
    check('v11 كتل: سطر حالة/دليل لكل نتيجة موحدة بالظبط (130)',
          len(metas) == len(structured) == 130, len(metas))  # v80.4: 130 بعد الدمج الجذري
    labeled = [b for b in blocks if b['kind'] == 'labeled']
    from collections import Counter
    lab_counts = Counter(b['label'] for b in labeled)
    check('v11 كتل: الشرح الرباعي كامل لـ 21 مجموعة (من غير قصّ)',
          lab_counts.get('يعني إيه؟') == 21 and lab_counts.get('تتصلح إزاي؟') == 21
          and lab_counts.get('الهكر ممكن يستغلها إزاي؟') == 21
          and lab_counts.get('يوصل لإيه منها؟') == 21, dict(lab_counts))
    bands = [b['text'] for b in blocks if b['kind'] == 'band']
    check('v11 كتل: أشرطة الخطورة مرتبة تنازليًا وبعدد نتائجها',
          bands == ['نتائج عالية — 1 نتيجة', 'نتائج متوسطة — 11 نتيجة',
                    'نتائج منخفضة — 10 نتيجة', 'نتائج معلوماتية — 108 نتيجة'], bands)  # v80.4
    secs = [b['text'] for b in blocks if b['kind'] == 'section']
    check('v11 كتل: الأقسام الختامية من report_ar موجودة (بنية تحتية + أدوات)',
          'الاستطلاع والبنية التحتية' in secs and 'حالة الأدوات' in secs, secs)
    alltitles = [b['text'] for b in blocks if b['kind'] == 'title']
    check('v11 كتل: عناوين النتائج (مجموعات + مفردة) = 119 على العينة',
          len(alltitles) == 119, len(alltitles))

    # كتل وضع الأرقام
    nrecs = json.load(open(os.path.join(SAMPLES, 'numbers.json'), encoding='utf-8'))
    records = nrecs['numbers'] if isinstance(nrecs, dict) else nrecs
    nsummary = nrecs['summary'] if isinstance(nrecs, dict) else {}
    nrar = S.build_numbers_report_ar(records, {}, [])
    nblocks = S.build_numbers_pdf_blocks(records, nsummary, nrar,
                                         when='2026-11-29 07:51 UTC')
    check('v11 كتل أرقام: بانر خاص + قسم تفاصيل كل رقم',
          nblocks[0]['text'] == 'تقرير فحص أرقامك'
          and any(b['kind'] == 'section' and 'تفاصيل كل رقم' in b['text']
                  for b in nblocks))
    check('v11 كتل أرقام: صندوق الملخص فيه الإجمالي والحكم',
          any(b['kind'] == 'box_line' and 'إجمالي الأرقام' in b['text'] for b in nblocks)
          and any(b['kind'] == 'box_bold' for b in nblocks))

    # ============ الجزء الثاني: التوليد الفعلي + التحمّل ============
    check('v11 تحمّل: _write_pdf لمسار مستحيل بيرجع None من غير انهيار',
          S._write_pdf([{'kind': 'banner', 'text': 'x'}],
                       '/nonexistent-dir-xyz-11/x.pdf') is None)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(rep)
        run_main(S, td, 'full', 'tuttosport.ly')
        for fn in ('summary.txt', 'findings.txt', 'report_ar.txt', 'explained.txt'):
            check('v11 توليد: %s لسه بيتبني زي ما هو' % fn,
                  os.path.exists(os.path.join(td, fn)))
        pdf_path = os.path.join(td, 'report.pdf')
        if HAVE_STACK:
            check('v11 توليد: report.pdf اتبنى في مجلد المخرجات (بيترفع مع out/)',
                  os.path.exists(pdf_path))
            data = open(pdf_path, 'rb').read()
            check('v11 توليد: الملف PDF سليم الحجم والبداية',
                  data.startswith(b'%PDF') and len(data) > 20000, len(data))
            counts_ = [int(x) for x in re.findall(rb'/Count (\d+)', data)]
            check('v11 توليد: أكتر من صفحة واحدة (19 على العينة)',
                  counts_ and max(counts_) > 1, counts_)
            check('v11 توليد: خطوط Noto مدمجة في الملف',
                  b'NotoNaskhArabic' in data and b'NotoSans' in data)
        else:
            print('⏭️ فحوصات توليد PDF اتخطت — الحزمة مش متاحة في المفسر ده')
    with tempfile.TemporaryDirectory() as td:
        shutil_src = [('numbers.json', 'numbers.json'),
                      ('numbers-report.txt', 'report.txt')]
        import shutil
        for src, dst in shutil_src:
            shutil.copy(os.path.join(SAMPLES, src), os.path.join(td, dst))
        run_main(S, td, 'numbers', '+201012345678,+201112345678')
        if HAVE_STACK:
            check('v11 توليد أرقام: report.pdf اتبنى لوضع numbers كمان',
                  os.path.exists(os.path.join(td, 'report.pdf')))

    # تحمّل كامل في عملية منفصلة: غياب الحزمة/التثبيت مبيوقعش أي مخرجات
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(rep)
        env = dict(os.environ, TOOL='full', DOMAIN='tuttosport.ly',
                   GITHUB_ENV=os.path.join(td, 'gh.txt'),
                   PDFREPORT_NO_BOOTSTRAP='1')
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'scanner', 'summarize.py')],
                           cwd=td, env=env, capture_output=True, timeout=600)
        check('v11 تحمّل: تشغيلة كاملة بتنجح والمخرجات الأساسية سليمة في كل الأحوال',
              r.returncode == 0 and all(
                  os.path.exists(os.path.join(td, fn)) for fn in
                  ('summary.txt', 'findings.txt', 'report_ar.txt', 'explained.txt')),
              r.returncode)

    # ============ الجزء الثالث: البوت ============
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    PDF_BYTES = b'%PDF-1.7 fake-but-shaped bytes' + b'x' * 500

    def make_zip(files):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return buf.getvalue()

    FULL_ZIP = make_zip({'findings.txt': '\n'.join('نتيجة %d' % i for i in range(25)),
                         'report_ar.txt': 'التقرير العربي الكامل',
                         'explained.txt': 'صفحة شرح 1\n<<<PAGEBREAK>>>\nصفحة شرح 2',
                         'report.pdf': PDF_BYTES})
    OLD_ZIP = make_zip({'findings.txt': 'نتيجة قديمة', 'report_ar.txt': 'تقرير قديم'})
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod11', 'bot/bot.py')
        OWNER, CHAT = 123, 555
        sent, edited, answered, docs = [], [], [], []
        B.send = lambda c, t, m=None: sent.append((c, t, m))
        B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
        B.answer_cb = lambda i, t=None: answered.append((i, t))
        B.tg_document = lambda c, fn, content, caption='': docs.append((c, fn, content, caption))

        def fake_gh(method, path, params=None, raw=False):
            if path.endswith('/artifacts'):
                rid = path.split('/runs/')[1].split('/')[0]
                aid = {'777': 501, '888': 502, '999': 503}.get(rid)
                if aid is None:
                    return None
                return {'artifacts': [{'id': aid, 'name': 'audit-x', 'expired': False}]}
            if '/artifacts/' in path and path.endswith('/zip'):
                aid = path.split('/artifacts/')[1].split('/')[0]
                return {'501': FULL_ZIP, '502': OLD_ZIP, '503': OLD_ZIP}[aid]
            if '/actions/runs/' in path:
                return {'status': 'completed', 'conclusion': 'success'}
            return {}
        B.gh = fake_gh

        def reset():
            sent.clear(); edited.clear(); answered.clear(); docs.clear()
            B.sessions.clear()

        def tap(data, user=OWNER):
            cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
                  'message': {'chat': {'id': CHAT}, 'message_id': 42}}
            B.handle_callback(cb)

        def all_cbs(markup):
            return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                    for b in row if 'callback_data' in b]

        # run_files بيقرأ report.pdf من الـ artifact
        files = B.run_files(777)
        check('v11 بوت: run_files بيقرأ report.pdf من الـ artifact',
              files.get('pdf') == PDF_BYTES and files.get('error') is None)
        files_old = B.run_files(888)
        check('v11 بوت: تشغيلة قديمة من غير PDF — pdf None ومن غير error',
              files_old.get('pdf') is None and files_old.get('error') is None
              and files_old.get('findings') is not None)

        # سجل شغلانات للربط بأزرار إعادة الفحص واسم ملف الـ PDF
        jid = B.new_job(OWNER, CHAT, 'full', 'tuttosport.ly')
        B.set_job(jid, status='done', run_id=777)
        jid9 = B.new_job(OWNER, CHAT, 'full', 'oldsite.example')
        B.set_job(jid9, status='done', run_id=999)

        # زرار PDF على صفحات النتائج جنب زرار الشرح
        reset()
        cb = {'id': 'q', 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.show_page(cb, CHAT, 42, 777, 1)
        cbs = all_cbs(edited[-1][3]) if edited else []
        check('v11 بوت: صفحة النتائج فيها زرار الشرح وزرار PDF جنب بعض',
              'xp:777:1' in cbs and 'pdf:777' in cbs, cbs)
        check('v11 بوت: كل كولباكات صفحة النتائج ≤ 64 بايت',
              all(len(x.encode()) <= 64 for x in cbs))
        # وعلى صفحات الشرح كمان
        reset()
        B.show_explained_page(cb, CHAT, 42, 777, 1)
        cbs = all_cbs(edited[-1][3]) if edited else []
        check('v11 بوت: صفحة الشرح فيها زرار PDF كمان', 'pdf:777' in cbs, cbs)

        # ضغطة PDF على تشغيلة فيها PDF: مستند بيتبعت باسمه الصح
        reset()
        tap('pdf:777')
        check('v11 بوت: ضغطة PDF بتبعت report.pdf كمستند',
              len(docs) == 1 and docs[0][1] == 'report-tuttosport.ly.pdf'
              and docs[0][2] == PDF_BYTES and 'PDF' in docs[0][3], docs[:1])
        # ضغطة PDF على تشغيلة قديمة: رد صريح، مفيش مستند
        reset()
        tap('pdf:999')
        check('v11 بوت: تشغيلة قبل v11 — رد صريح إن الـ PDF للفحوصات الجديدة',
              not docs and any('مش متاح للتشغيلة دي' in t and 'فحص' in t
                               for _c, t, _m in sent),
              [t for _c, t, _m in sent])
        # ضغطة PDF وفشل تقني (قائمة artifacts وقعت): السبب في رسالة كاملة
        reset()
        tap('pdf:555')
        check('v11 بوت: فشل تقني بيتبعت سببه في رسالة (مش صمت)',
              not docs and any('السبب:' in t for _c, t, _m in sent),
              [t for _c, t, _m in sent])
        # كولباك مش سليم
        reset()
        tap('pdf:abc')
        check('v11 بوت: كولباك pdf مش سليم بيترفض بصراحة',
              any('مش سليم' in (t or '') for _i, t in answered))

        # تدفق /report: التقرير النصي + رسالة زرار PDF
        reset()
        B.handle_command(CHAT, OWNER, '/report')
        check('v11 بوت: /report بيبعت التقرير العربي النصي زي ما هو',
              len(docs) == 1 and docs[0][1].endswith('.txt'), docs[:1])
        pdf_btn = [m for _c, _t, m in sent if m and 'pdf:999' in all_cbs(m)]
        check('v11 بوت: /report بيضيف رسالة زرار «📄 تقرير PDF»',
              len(pdf_btn) == 1, len(pdf_btn))

    print()
    if FAIL:
        print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
        return 1
    print('✅ كل فحوصات v11 عدّت')
    return 0


if __name__ == '__main__':
    sys.exit(main())
