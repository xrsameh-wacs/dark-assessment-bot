#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v54 — فحص API وGraphQL (/apicheck).

- api_check بمجلّبات وهمية: اكتشاف مخطط OpenAPI، اختبار
  نقاط النهاية من غير مصادقة (200+JSON = نتيجة)، أجسام
  الردود مش بتظهر في أي مخرج (سياسة البيانات الوصفية بس)،
  وIntrospection مفعّل/مقفول.
- البوت: الوضع apicheck موصّل زي exposure + /apicheck
  ببوابة الاعتماد. الأوامر: 57 + 1 = 58.

التشغيل:  python3 tests/test_v54.py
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


A = load('api54', 'scanner/api_check.py')

SCHEMA = json.dumps({'openapi': '3.0.0', 'paths': {
    '/users': {'get': {}}, '/admin/secrets': {'get': {}},
    '/items/{id}': {'get': {}}, '/submit': {'post': {}}}}).encode()
SECRET_BODY = b'{"ssn": "TOP-SECRET-VALUE-123"}'


def fake_get(url):
    if url.endswith('/openapi.json'):
        return 200, 'application/json', len(SCHEMA), SCHEMA
    if url.endswith('/users'):
        return 200, 'application/json', len(SECRET_BODY), SECRET_BODY
    if url.endswith('/admin/secrets'):
        return 401, 'application/json', 12, b'{"error":"x"}'
    return 404, 'text/html', 9, b'not found'


def fake_post_on(url, payload):
    return 200, json.dumps({'data': {'__schema': {'types': [{'name': 'Query'}, {'name': 'User'}]}}}).encode()


def fake_post_off(url, payload):
    return 200, b'{"errors":[{"message":"introspection disabled"}]}'


findings, meta = A.run('example.com', fetch=fake_get, post=fake_post_on)
titles = [t for _s, t, _w in findings]
check('المخطط اتكشف', meta['schema'] and meta['schema'].endswith('/openapi.json'))
check('نقطتين عديمتي الباراميتر اتفحصوا بس', meta['tested'] == 2, meta['tested'])
check('نقطة بترجع بيانات من غير مصادقة اترفعت', any('بترجع بيانات من غير مصادقة' in t and '/users' in t for t in titles))
check('401 مش نتيجة بيانات', not any('/admin/secrets' in t and 'بترجع' in t for t in titles))
check('Introspection المفعّل اترفع بعدد الأنواع', any('Introspection مفعّل' in t and '2 نوع' in w for _s, t, w in findings))
text = A.render('example.com', findings, meta)
check('جسم الرد السري مش موجود في أي مخرج', 'TOP-SECRET-VALUE' not in text and 'ssn' not in text)
check('النص بيصرّح بسياسة البيانات الوصفية', 'مش بتتخزن' in text)

findings2, meta2 = A.run('example.com', fetch=fake_get, post=fake_post_off)
check('Introspection المقفول بيترفع كمعلومة سليمة', any('مقفول' in t for _s, t, _w in findings2))
findings3, _m3 = A.run('example.com', fetch=lambda u: (404, '', 0, b''), post=lambda u, p: (None, b''))
check('مفيش API خالص: صفر نتائج ونص صادق', findings3 == [] and 'مفيش وثائق' in A.render('example.com', findings3, _m3))

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod54', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None
    B.dispatch = _disp

    def texts():
        return [t for _c, t, _m in sent]

    B.handle_command(CHAT, OWNER, '/apicheck other.com')
    check('دومين مش معتمد: رفض من غير إرسال', any('مش معتمد' in t for t in texts()) and not disps)
    B.save_approval('example.com', OWNER)
    B.handle_command(CHAT, OWNER, '/apicheck example.com')
    check('دومين معتمد: إرسال apicheck', disps == [('apicheck', 'example.com')], disps)
    check('TOOL_NAMES/MODE_CARD/TIMEOUTS/SEC_ACT',
          'apicheck' in B.TOOL_NAMES and 'apicheck' in B.MODE_CARD
          and B.TIMEOUTS.get('apicheck') == 1800
          and B.MODE_SECTION.get('apicheck') == 'watch'
          and any(v == 'apicheck' for _l, (_k, v) in B.SEC_ACT['watch']))
    check('HELP فيه /apicheck', '/apicheck <دومين>' in B.HELP)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه شغلانة apicheck موقعة', "inputs.tool == 'apicheck'" in wf and 'scanner/api_check.py' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v54 عدّت')
