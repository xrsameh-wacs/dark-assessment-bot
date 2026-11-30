#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v55 — تحليل الجلسات وJWT (/sessioncheck).

- JWTs مصنوعة محليًا (ترميز base64url بس — مفيش أسرار):
  alg=none بيترفع عالي، exp الغايب متوسط، المنتهي معلومة
  سليمة، والعمر الطويل منخفض. قيمة التوكن نفسها ممنوع
  تظهر في أي مخرج (فحص حارس).
- الكوكيز: جلسة من غير HttpOnly = متوسطة، أعلام ناقصة
  لغير الجلسات = معلومات.
- البوت: توصيلات الوضع + بوابة الاعتماد. الأوامر: 59.

التشغيل:  python3 tests/test_v55.py
"""
import base64
import importlib.util
import json
import os
import sys
import tempfile
import time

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


SC = load('sess55', 'scanner/session_check.py')


def b64(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip('=')


NOW = int(time.time())
TOK_NONE = b64({'alg': 'none', 'typ': 'JWT'}) + '.' + b64({'sub': '7', 'role': 'admin'}) + '.'
TOK_OK = b64({'alg': 'HS256', 'typ': 'JWT'}) + '.' + b64({'sub': '7', 'exp': NOW + 3600, 'iat': NOW}) + '.fakesig'
TOK_OLD = b64({'alg': 'RS256'}) + '.' + b64({'sub': '7', 'exp': NOW - 100, 'iat': NOW - 200}) + '.sig'

f = SC.jwt_findings(TOK_NONE, 'اختبار', now=NOW)
check('alg=none بيترفع عالية', any(s == 'عالية' and 'none' in t for s, t, _w in f))
check('exp الغايب بيترفع متوسطة', any(s == 'متوسطة' and 'exp' in t for s, t, _w in f))
f2 = SC.jwt_findings(TOK_OK, 'اختبار', now=NOW)
check('توكن سليم: معلومة المطالبات بس من غير نتائج خطر', len(f2) == 1 and f2[0][0] == 'معلومات')
check('المطالبات بتتطبع بالأسماء (sub/exp/iat)', 'sub' in f2[0][1] and 'exp' in f2[0][1])
f3 = SC.jwt_findings(TOK_OLD, 'اختبار', now=NOW)
check('المنتهي معلومة سليمة', any('منتهي' in t for _s, t, _w in f3))
check('قيمة التوكن مش في أي شرح', all(TOK_NONE not in (t + w) and TOK_OK not in (t + w) for _s, t, w in f + f2))

name, sess, missing, val = SC.parse_cookie('session_id=abc; Path=/; SameSite=Lax')
check('كوكي جلسة من غير HttpOnly وSecure', sess and missing == ['HttpOnly', 'Secure'], missing)
name2, sess2, missing2, _v = SC.parse_cookie('prefs=dark; Path=/')
check('كوكي تفضيلات مش جلسة', not sess2 and len(missing2) == 3)


def fake_fetch(url):
    if url.endswith('/'):
        return 200, ['session_id=' + TOK_NONE + '; Path=/'], ('<html><a href="/p2">x</a></html>').encode()
    return 200, ['tracker=1; Path=/'], ('body ' + TOK_OK).encode()


findings, meta = SC.run('example.com', fetch=fake_fetch)
text = SC.render('example.com', findings, meta)
check('التشغيل بيجمع كوكيين وJWTين', meta['cookies'] == 2 and meta['jwts'] == 2, meta)
check('نتيجة alg=none من الكوكي موجودة', any('none' in t for _s, t, _w in findings))
check('قيم التوكنات مش في التقرير النهائي', TOK_NONE not in text and TOK_OK not in text and 'fakesig' not in text)
check('النص بيصرّح بحدود التحليل السلبي', 'تحليل سلبي' in text)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod55', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []

    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None

    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.dispatch = _disp
    B.handle_command(CHAT, OWNER, '/sessioncheck other.com')
    check('مش معتمد: رفض من غير إرسال', any('مش معتمد' in t for _c, t, _m in sent) and not disps)
    B.save_approval('example.com', OWNER)
    B.handle_command(CHAT, OWNER, '/sessioncheck example.com')
    check('معتمد: إرسال sessioncheck', disps == [('sessioncheck', 'example.com')], disps)
    check('التوصيلات كاملة', 'sessioncheck' in B.TOOL_NAMES and 'sessioncheck' in B.MODE_CARD
          and B.MODE_SECTION.get('sessioncheck') == 'watch' and B.TIMEOUTS.get('sessioncheck') == 1800
          and '/sessioncheck <دومين>' in B.HELP)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه شغلانة sessioncheck', "inputs.tool == 'sessioncheck'" in wf and 'scanner/session_check.py' in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v55 عدّت')
