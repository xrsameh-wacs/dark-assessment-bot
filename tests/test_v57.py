#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v57 — فحص الكود SAST (/sast).

- الاستخراج متجرب على عينات حقيقية الشكل (قاعدة
  المشروع الدائمة): semgrep-sample.json (شكل مخرجات
  semgrep --json الموثق) وcodeql-sample.sarif (SARIF
  2.1.0 قياسي) — التحويل بمحوّلات summarize نفسها
  والدمج في النتائج الموحدة وبناء رسالة الحالة.
- حالات الصدق: CodeQL بلغة مش مدعومة (state=none) +
  ملفات مخرجات غايبة.
- البوت: /sast بإقرار الملكية زي /code (جلسة attest
  بأداة sast + معالج الإقرار بيوجّهها صح).
- الأوامر: 60 + 1 = 61.

التشغيل:  python3 tests/test_v57.py
"""
import importlib.util
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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


SR = load('sast57', 'scanner/sast_report.py')
SMP = os.path.join(ROOT, 'tests', 'samples')

with tempfile.TemporaryDirectory() as td:
    shutil.copy(os.path.join(SMP, 'semgrep-sample.json'), os.path.join(td, 'semgrep.json'))
    shutil.copy(os.path.join(SMP, 'codeql-sample.sarif'), os.path.join(td, 'codeql.sarif'))
    open(os.path.join(td, 'codeql-state.txt'), 'w').write('supported')
    text, n = SR.build('owner/repo', td)
    check('3 نتائج موحدة من العينتين (2 semgrep + 1 codeql)', n == 3, n)
    check('العدّادات صح في الرسالة', 'Semgrep: 2' in text and 'CodeQL: 1' in text)
    check('نتيجة SQLi ظاهرة بملفها', 'views.py' in text or 'db.py' in text)
    check('مفيش حالة «مش متاح» مع لغة مدعومة', 'مش متاح' not in text)

with tempfile.TemporaryDirectory() as td:
    open(os.path.join(td, 'codeql-state.txt'), 'w').write('none')
    text2, n2 = SR.build('owner/repo', td)
    check('من غير مخرجات: صفر نتائج', n2 == 0)
    check('CodeQL بلغة مش مدعومة: حالة صادقة', 'مش متاح' in text2 and 'Python' in text2)
    check('Semgrep الغايب بيتصرح بيه', 'Semgrep: مفيش ملف مخرجات' in text2)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod57', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []

    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None

    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.dispatch = _disp
    B.handle_command(CHAT, OWNER, '/sast owner/repo')
    sess = B.sessions.get(OWNER) or {}
    check('ريبو مش معتمد: جلسة إقرار بأداة sast', sess.get('tool') == 'sast' and sess.get('await') == 'attest', sess)
    check('ولسه مفيش إرسال قبل الإقرار', not disps)
    cb = {'id': 'cb1', 'from': {'id': OWNER}, 'message': {'chat': {'id': CHAT}}, 'data': 'attest:owner/repo'}
    B.handle_callback(cb)
    check('بعد الإقرار: إرسال sast حصل', disps == [('sast', 'owner/repo')], disps)
    B.handle_command(CHAT, OWNER, '/sast owner/repo')
    check('المعتمد: إرسال مباشر', len(disps) == 2)
    check('التوصيلات كاملة', 'sast' in B.TOOL_NAMES and 'sast' in B.MODE_CARD
          and B.MODE_SECTION.get('sast') == 'code' and B.TIMEOUTS.get('sast') == 4500
          and '/sast <owner/repo>' in B.HELP)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه شغلانة sast موقعة', "inputs.tool == 'sast'" in wf and 'sast_report.py' in wf and 'codeql' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v57 عدّت')
