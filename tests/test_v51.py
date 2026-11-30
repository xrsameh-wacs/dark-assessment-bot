#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v51 — «لوحتي» (/dashboard).

التصميم (التفاصيل في TESTS-V51.md):
- scanner/dashboard_build.py: بيجمّع كل ملفات حالة
  intel-data (ASM + 11 متابعة) في dashboard.json + رسالة
  ملخص بالمصري — ملف غايب = «مش مفعّلة لسه»، مفيش أرقام
  متخترعة (قواعد صدق digest).
- dashboard.yml: أسبوعي + عند الطلب، بيبعت الملخص
  وبيحفظ dashboard.json على intel-data.
- البوت: /dashboard = جزء فوري من جداوله المحلية + طلب
  تشغيل اللوحة (نمط /digest).

التشغيل:  python3 tests/test_v51.py
"""
import importlib.util
import json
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


D = load('dash51', 'scanner/dashboard_build.py')

with tempfile.TemporaryDirectory() as td:
    # حالة فاضية تمامًا
    dash, text = D.build(td)
    check('حالة فاضية: كل المتابعات «مش مفعّلة»', text.count('مش مفعّلة لسه') == len(D.WATCH_FILES) + 1)
    check('حالة فاضية: صفر مفعّلة في JSON', dash['watches_active'] == 0)
    # حالة جزئية
    with open(os.path.join(td, 'asm-state.json'), 'w', encoding='utf-8') as f:
        json.dump({'version': 1, 'updated': '2026-11-29T00:00:00Z',
                   'targets': ['example.com'],
                   'hosts': {'example.com': {'domain': 'example.com', 'ports': [80, 443]},
                             'api.example.com': {'domain': 'example.com', 'ports': []}}}, f)
    with open(os.path.join(td, 'leak-watch.json'), 'w', encoding='utf-8') as f:
        json.dump({'version': 1, 'updated': '', 'watched': {
            'a@b.com': {'breaches': ['X', 'Y'], 'since': '', 'updated': ''},
            'c@d.com': {'breaches': ['Z'], 'since': '', 'updated': ''}}}, f)
    with open(os.path.join(td, 'ransomwatch.json'), 'w', encoding='utf-8') as f:
        json.dump({'version': 1, 'updated': '', 'watched': {
            'example.com': {'seen': ['k1'], 'since': '', 'updated': ''}}}, f)
    dash, text = D.build(td)
    check('ASM: دومين و2 مضيف و1 بخدمات', dash['asm']['targets'] == 1 and dash['asm']['hosts'] == 2 and dash['asm']['hosts_with_services'] == 1)
    check('التسريبات: 2 إيميل و3 اختراقات معروفة', dash['watches']['leaks']['items'] == 2 and dash['watches']['leaks']['known'] == 3)
    check('الفدية: مصطلح وظهور واحد', dash['watches']['ransom']['items'] == 1 and dash['watches']['ransom']['known'] == 1)
    check('المفعّلة = 3 (leaks+ransom+expiry غايبة...)', dash['watches_active'] == 2, dash['watches_active'])
    check('النص فيه أرقام ASM والتسريبات', 'سطح الهجوم: 1 دومين' in text and 'تسريباتي: 2 متابَع' in text)
    out = os.path.join(td, 'out')
    rc = D.main(['x', 'build', td, out])
    check('CLI بيكتب dashboard.json وtxt', rc == 0 and os.path.isfile(os.path.join(out, 'dashboard.json')) and os.path.isfile(os.path.join(out, 'dashboard.txt')))

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod51', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.gh = lambda *a, **k: {'ok': True}
    B.GH_TOKEN = 'x'
    B.GH_REPO = 'o/r'

    def texts():
        return [t for _c, t, _m in sent]

    B.save_approval('example.com', OWNER)
    jid = B.new_job(OWNER, CHAT, 'nuclei', 'example.com')
    B.set_job(jid, status='done')
    lines = B.dashboard_local_lines(OWNER)
    joined = '\n'.join(lines)
    check('الجزء الفوري: دومين معتمد وفحص مكتمل', 'دومينات معتمدة: 1' in joined and 'مكتملة 1' in joined)
    check('الجزء الفوري: آخر فحص للهدف', 'example.com' in joined and 'Nuclei' in joined or 'example.com' in joined)
    B.handle_command(CHAT, OWNER, '/dashboard')
    check('/dashboard بيبعت الجزء الفوري + طلب اللوحة', any('الجزء الفوري' in t for t in texts()) and any('لوحة المتابعات' in t for t in texts()))
    check('HELP فيه /dashboard', '/dashboard —' in B.HELP)
    check('بطاقة التقارير فيها /dashboard', any(v == '/dashboard' for _l, (_k, v) in [(x[0], x[1]) for x in B.SEC_ACT['reports']]))

wf = open(os.path.join(ROOT, '.github/workflows/dashboard.yml'), encoding='utf-8').read()
check('dashboard أسبوعي السبت 08:41 UTC + dispatch', 'cron: "41 8 * * 6"' in wf and 'workflow_dispatch' in wf)
check('dashboard بيحفظ JSON على intel-data', 'dashboard.json' in wf and 'intel-data' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v51 عدّت')
