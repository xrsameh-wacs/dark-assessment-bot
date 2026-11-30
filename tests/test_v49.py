#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v49 — «رادار عصابات الفدية» (/ransom).

التصميم (التفاصيل في TESTS-V49.md):
- scanner/ransom_track.py: تسجيل مصطلحات المالك وزرع خط
  أساس من فهرس ransomware.live العلني، وفحص أسبوعي بينبّه
  عن الظهور الجديد بس مع إرشادات تعامل (من غير دفع ولا
  تواصل). فشل المصدر = لا تنبيه ولا لمس للأساس.
- البوت: /ransom بجلسة مصطلحات وتأكيد cfmrw، والتشغيل من
  وظيفة ransom في scan.yml، والمتابعة من ransomwatch.yml.

التشغيل:  python3 tests/test_v49.py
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


R = load('ransom49', 'scanner/ransom_track.py')

V1 = {'victim': 'Example Corp', 'group_name': 'lockbit', 'published': '2026-01-05', 'website': 'example.com'}
V2 = {'victim': 'Example Corp', 'group_name': 'akira', 'published': '2026-02-01', 'website': 'example.com'}


def fake_fetch_factory(db):
    def f(url):
        term = url.rsplit('/', 1)[-1]
        import urllib.parse as up
        return db.get(up.unquote(term), [])
    return f


# --------------------------------------------------------------- الأساسيات --
check('parse_terms بيقرا الهدف القانوني', R.parse_terms('terms:Example Corp|example.com') == ['Example Corp', 'example.com'])
check('parse_terms بيرفض هدف غلط', R.parse_terms('names:x') == [])
check('victim_key ثابت ومميز', R.victim_key(V1) != R.victim_key(V2) and R.victim_key(V1) == R.victim_key(dict(V1)))
check('victim_line بالمصري وفيه العصابة', 'lockbit' in R.victim_line(V1))
check('الإرشادات فيها ممنوعات الدفع والتواصل', 'متدفعش' in R.GUIDANCE and 'متتواصلش' in R.GUIDANCE)

# ------------------------------------------------------------ تسجيل وفحص --
with tempfile.TemporaryDirectory() as td:
    watch = os.path.join(td, 'ransomwatch.json')
    status = os.path.join(td, 'status.txt')
    db = {'example.com': [V1]}
    n = R.register('terms:example.com', watch, status, fetcher=fake_fetch_factory(db))
    check('register: اتسجل مصطلح واتزرع أساس بظهور واحد', n == 1)
    w = R.load_watch(watch)
    check('register: الأساس فيه مفتاح الظهور', len(w['watched']['example.com']['seen']) == 1)
    txt = open(status, encoding='utf-8').read()
    check('register: رسالة الحالة بالمصري', 'اتسجل للمتابعة' in txt)
    out = os.path.join(td, 'out')
    n = R.check(watch, out, fetcher=fake_fetch_factory(db))
    check('check من غير جديد: صفر وصمت', n == 0 and open(os.path.join(out, 'alerts.txt'), encoding='utf-8').read() == '')
    db2 = {'example.com': [V1, V2]}
    out2 = os.path.join(td, 'out2')
    n = R.check(os.path.join(out, 'ransomwatch.json'), out2, fetcher=fake_fetch_factory(db2))
    alerts = open(os.path.join(out2, 'alerts.txt'), encoding='utf-8').read()
    check('check بظهور جديد: تنبيه واحد بالعصابة الجديدة', n == 1 and 'akira' in alerts)
    check('التنبيه شايل الإرشادات كاملة', 'متدفعش ومتتواصلش' in alerts)
    # مصدر واقع: لا تنبيه ولا لمس للأساس
    out3 = os.path.join(td, 'out3')
    n = R.check(os.path.join(out2, 'ransomwatch.json'), out3, fetcher=lambda u: None)
    w3 = R.load_watch(os.path.join(out3, 'ransomwatch.json'))
    check('مصدر واقع: صفر تنبيهات والأساس زي ما هو', n == 0 and len(w3['watched']['example.com']['seen']) == 2)
    # تسجيل والمصدر واقع: بيتسجل بأساس فاضي ورسالة صادقة
    watch2 = os.path.join(td, 'w2.json')
    R.register('terms:acme', watch2, status, fetcher=lambda u: None)
    txt = open(status, encoding='utf-8').read()
    check('تسجيل والمصدر واقع: رسالة صادقة عن الأساس الفاضي', 'مردش وقت التسجيل' in txt)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod49', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    dispatched = []
    B.dispatch = lambda tool, dom, c, u: (dispatched.append((tool, dom)), (99, None))[1]

    def texts():
        return [t for _c, t, _m in sent]

    B.handle_command(CHAT, OWNER, '/ransom')
    check('/ransom بيعرض المفهوم وبيفتح الجلسة', any('رادار عصابات الفدية' in t for t in texts()) and B.sessions.get(OWNER, {}).get('await') == 'ransom_terms')
    B.handle_message(CHAT, OWNER, 'Example Corp\nexample.com')
    check('المصطلحات بتتعرض للتأكيد', any('هتتسجل للمتابعة' in t for t in texts()))
    check('الهدف القانوني terms:', (B.sessions.get(OWNER) or {}).get('ransom_target') == 'terms:Example Corp|example.com')
    B.handle_callback({'id': 'x', 'data': 'cfmrw', 'from': {'id': OWNER},
                       'message': {'chat': {'id': CHAT}, 'message_id': 1}})
    check('cfmrw بيشغّل وظيفة ransom', dispatched == [('ransom', 'terms:Example Corp|example.com')], dispatched)
    check('clean_ransom_target بينضف وبيفلتر', B.clean_ransom_target('a\nشركة س\nشركة س')['terms'] == ['شركة س'])
    check('«ransom» مش في TOOL_NAMES', 'ransom' not in B.TOOL_NAMES)
    check('HELP فيه /ransom', '/ransom —' in B.HELP)

scan = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه وظيفة ransom بالتوقيع', "\n  ransom:\n" in scan and 'signed ransom request' in scan)
check('scan.yml بيستبعد ransom من الوظيفة العامة', "inputs.tool != 'ransom'" in scan)
weekly = open(os.path.join(ROOT, '.github/workflows/ransomwatch.yml'), encoding='utf-8').read()
check('ransomwatch أسبوعي الاتنين 07:23 UTC', 'cron: "23 7 * * 1"' in weekly)
src = open(os.path.join(ROOT, 'scanner/ransom_track.py'), encoding='utf-8').read()
check('الوحدة مفيهاش أي تنزيل بيانات مسربة', 'download' not in src.lower())

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v49 عدّت')
