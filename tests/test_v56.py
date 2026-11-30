#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v56 — صيّاد أسرار الجافاسكربت (/jssecrets).

الحارس الأساسي: قيم أسرار وهمية مزروعة بصيغ حقيقية
(AWS/Google/Stripe/تعيين عام) لازم تتكشف كنوع وملف
وسطر — وقيمتها ممنوع تظهر في أي مخرج (التقرير كله
بيتفحص سطر سطر). ملفات أصل تاني بتتخطى، والحدود
(ملفات/حجم) موثقة. البوت: توصيلات + بوابة اعتماد.
الأوامر: 59 + 1 = 60.

التشغيل:  python3 tests/test_v56.py
"""
import importlib.util
import os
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


J = load('js56', 'scanner/js_secrets.py')

AWS = 'AKIA' + 'X7K2P9QWERTYUIOP'[:16]
GOOG = 'AIza' + 'A' * 35
STRIPE = 'sk_live_' + 'Z' * 24
GENERIC = 'SuperSecretValue1234'

JS1 = ('var a = 1;\nvar aws = "%s";\nvar g = "%s";\n' % (AWS, GOOG))
JS2 = ('// config\nvar cfg = {api_key: "%s"};\nvar s = "%s";\n' % (GENERIC, STRIPE))
CLEAN = 'function ok() { return 42; }\n'

hits = J.scan_text(JS1)
check('نمطا AWS وGoogle اتكشفوا بسطورهم', len(hits) == 2 and hits[0][2] == 2 and hits[1][2] == 3, hits)
hits2 = J.scan_text(JS2)
check('التعيين العام وStripe اتكشفوا', len(hits2) == 2, hits2)
check('ملف نضيف: صفر أنماط', J.scan_text(CLEAN) == [])


def fake_fetch(url):
    if url == 'https://example.com/':
        return 200, ('<script src="/app.js"></script>'
                     '<script src="https://cdn.other.com/x.js"></script>'
                     '<script src="/clean.js"></script>')
    if url.endswith('/app.js'):
        return 200, JS1 + JS2
    if url.endswith('/clean.js'):
        return 200, CLEAN
    return 404, ''


findings, meta = J.run('example.com', fetcher=fake_fetch)
text = J.render('example.com', findings, meta)
check('ملفين اتفحصوا (الأصل التاني اتخطى)', meta['files'] == 2, meta)
check('4 أنماط في التقرير', len(findings) == 4, len(findings))
check('التقرير فيه الملف والسطر', '/app.js' in text and 'سطر 2' in text)
for secret in (AWS, GOOG, STRIPE, GENERIC):
    check('قيمة السر مش في التقرير (%s…)' % secret[:4], secret not in text)
check('التقرير بيصرّح بقاعدة عدم الطباعة', 'مش معروضة إطلاقًا' in text or 'مش بتتطبع' in text)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod56', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []

    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None

    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.dispatch = _disp
    B.handle_command(CHAT, OWNER, '/jssecrets other.com')
    check('مش معتمد: رفض من غير إرسال', any('مش معتمد' in t for _c, t, _m in sent) and not disps)
    B.save_approval('example.com', OWNER)
    B.handle_command(CHAT, OWNER, '/jssecrets example.com')
    check('معتمد: إرسال jssecrets', disps == [('jssecrets', 'example.com')], disps)
    check('التوصيلات كاملة', 'jssecrets' in B.TOOL_NAMES and 'jssecrets' in B.MODE_CARD
          and B.MODE_SECTION.get('jssecrets') == 'watch' and B.TIMEOUTS.get('jssecrets') == 2700
          and '/jssecrets <دومين>' in B.HELP)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه شغلانة jssecrets', "inputs.tool == 'jssecrets'" in wf and 'scanner/js_secrets.py' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v56 عدّت')
