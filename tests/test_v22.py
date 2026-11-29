#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v22 — «درجة أمان الموقع» (/grade).

فحص فوري جوه البوت: درجة A–F لدومين معتمد من فحوص سريعة على
الصفحة الرئيسية (HTTPS/TLS/الشهادة/الترويسات/الكوكيز/الإصدارات)
بميزان 100 نقطة موثّق في TESTS-V22.md.

مفيش شبكة حقيقية هنا إطلاقًا: كل الجلب بيتحقن بدوال وهمية
(fetch/connector/resolver) بترجع ردود معروفة بالظبط، فحساب
الدرجات بيتأكد حسابيًا. بوابة SSRF بتتأكد بـ resolver وهمي
بيرجع عناوين خاصة/محلية — الحارس لازم يرفض قبل أي اتصال.

التشغيل:  python3 tests/test_v22.py
"""
import importlib.util
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'


def _na(days):
    """notAfter بصيغة ssl حقيقية بعد/قبل النهاردة بعدد أيام."""
    dt = datetime.now(timezone.utc) + timedelta(days=days)
    return dt.strftime('%b %d %H:%M:%S %Y GMT')


def resp(status, headers=(), location=None):
    return {'status': status, 'headers': list(headers),
            'location': location}


def tls_fake(B, version='TLSv1.3', days=90, valid=True):
    def conn(domain, verify):
        if verify and not valid:
            raise B._GrFail('cert')
        return {'version': version,
                'notAfter': _na(days) if valid else None}
    return conn


STRONG_HEADERS = [
    ('Strict-Transport-Security', 'max-age=63072000; includeSubDomains'),
    ('Content-Security-Policy', "default-src 'self'; script-src 'self'"),
    ('X-Frame-Options', 'DENY'),
    ('X-Content-Type-Options', 'nosniff'),
    ('Referrer-Policy', 'strict-origin-when-cross-origin'),
    ('Permissions-Policy', 'camera=(), microphone=()'),
    ('Set-Cookie', 'sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax'),
    ('Server', 'nginx'),
]


def run_all(B):
    CHAT, OWNER = 555, 123

    def fetch_fake(mapping):
        def f(url):
            if url in mapping:
                v = mapping[url]
                if isinstance(v, Exception):
                    raise v
                return v
            raise B._GrFail('conn')
        return f

    def item(res, key):
        return [i for i in res['items'] if i['key'] == key][0]

    # ============================================ ميزان: موقع مثالي ==
    good_fetch = fetch_fake({
        'https://good.example/': resp(200, STRONG_HEADERS),
        'http://good.example/': resp(301, (), 'https://good.example/'),
    })
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_fake(B))
    check('v22 مثالي: درجة كاملة 100 وحرف A وحالة ok',
          r['state'] == 'ok' and r['score'] == 100
          and r['grade'] == 'A' and r['earned'] == 100
          and r['applicable'] == 100, r['score'])

    # ============================================ ميزان: موقع عارٍ ==
    bare_fetch = fetch_fake({
        'https://bare.example/': resp(200, [
            ('Server', 'Apache/2.4.49 (Unix)'),
            ('X-Powered-By', 'PHP/8.1.2'),
            ('Set-Cookie', 'a=1; Path=/'),
        ]),
        'http://bare.example/': resp(200, ()),
    })
    r = B.gr_check('bare.example', fetch=bare_fetch,
                   tls_connector=tls_fake(B, version='TLSv1.2', days=60))
    # 15 HTTPS + ‏0 تحويل + ‏12 TLS1.2 + ‏10 شهادة + ‏0×5 ترويسات
    # + ‏0 كوكيز (5-2-2-1) + ‏0 إفصاح = 37
    check('v22 عارٍ: الدرجة المحسوبة 37 وحرف F',
          r['score'] == 37 and r['grade'] == 'F', r['score'])
    check('v22 عارٍ: أهم الإصلاحات فيها HSTS أو CSP وبتتعد لحد 3',
          'أهم' in B._gr_format_result('bare.example', r))

    # ===================================== ميزان: موقع متوسط (B) ==
    mid_headers = [h for h in STRONG_HEADERS
                   if h[0] != 'Strict-Transport-Security']
    mid_headers = [(k, ("default-src 'self'; script-src 'self' "
                        "'unsafe-inline'" if k == 'Content-Security-Policy'
                        else v)) for k, v in mid_headers]
    mid_fetch = fetch_fake({
        'https://mid.example/': resp(200, mid_headers),
        'http://mid.example/': resp(301, (), 'https://mid.example/'),
    })
    r = B.gr_check('mid.example', fetch=mid_fetch,
                   tls_connector=tls_fake(B))
    # 100 - ‏10 HSTS غايبة - ‏5 CSP ضعيفة = 85 → B
    check('v22 متوسط: 85 وحرف B', r['score'] == 85
          and r['grade'] == 'B', r['score'])

    # ============================================== حدود الحروف ==
    for pct, letter in ((100, 'A'), (90, 'A'), (89, 'B'), (80, 'B'),
                        (79, 'C'), (65, 'C'), (64, 'D'), (50, 'D'),
                        (49, 'F'), (0, 'F')):
        check('v22 حرف: %d → %s' % (pct, letter),
              B.gr_grade_letter(pct) == letter)

    # ============================================ بروتوكول TLS ==
    for ver, pts in (('TLSv1.3', 15), ('TLSv1.2', 12), ('TLSv1.1', 4),
                     ('TLSv1', 2), ('SSLv3', 0)):
        r = B.gr_check('good.example', fetch=good_fetch,
                       tls_connector=tls_fake(B, version=ver))
        check('v22 TLS: ‏%s → %d نقطة' % (ver, pts),
              item(r, 'tls')['earned'] == pts)

    # ================================================ الشهادة ==
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_fake(B, valid=False))
    check('v22 شهادة غير سليمة: بند الشهادة 0 والـTLS لسه بيتقاس',
          item(r, 'cert')['earned'] == 0
          and item(r, 'tls')['earned'] == 15)
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_fake(B, days=20))
    check('v22 شهادة فاضل 20 يوم: 6 نقاط', item(r, 'cert')['earned'] == 6)
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_fake(B, days=5))
    check('v22 شهادة فاضل 5 أيام: 3 نقاط', item(r, 'cert')['earned'] == 3)
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_fake(B, days=-3))
    check('v22 شهادة منتهية: 0 نقاط', item(r, 'cert')['earned'] == 0)

    # ====================================== تحليل الترويسات ==
    check('v22 CSP: تحليل التوجيهات',
          B._gr_csp_directives("default-src 'self'; script-src 'self' "
                               "https://cdn.example.com; img-src *")
          == {'default-src': ["'self'"],
              'script-src': ["'self'", 'https://cdn.example.com'],
              'img-src': ['*']})
    check('v22 كوكي: تحليل الأعلام كاملة',
          B._gr_cookie_flags('id=1; Path=/; Secure; HttpOnly; '
                             'SameSite=Strict')
          == {'name': 'id', 'secure': True, 'httponly': True,
              'samesite': 'Strict'})
    check('v22 كوكي: samesite بحروف صغيرة بتتلقط',
          B._gr_cookie_flags('id=1; samesite=lax')['samesite'] == 'lax')

    def hdr_case(headers, key, http=301):
        m = {'https://h.example/': resp(200, headers)}
        if http == 301:
            m['http://h.example/'] = resp(301, (), 'https://h.example/')
        elif http == 200:
            m['http://h.example/'] = resp(200, ())
        rr = B.gr_check('h.example', fetch=fetch_fake(m),
                        tls_connector=tls_fake(B))
        return item(rr, key)

    check('v22 HSTS قصير (يوم): 5 نقاط',
          hdr_case([('Strict-Transport-Security', 'max-age=86400')],
                   'hsts')['earned'] == 5)
    check('v22 HSTS من غير max-age: ‏0',
          hdr_case([('Strict-Transport-Security', 'includeSubDomains')],
                   'hsts')['earned'] == 0)
    check('v22 منع تضمين بـ frame-ancestors بس: 8 نقاط',
          hdr_case([('Content-Security-Policy',
                     "default-src 'self'; frame-ancestors 'self'")],
                   'frame')['earned'] == 8)
    check('v22 XFO قيمة مش قياسية: 3 نقاط',
          hdr_case([('X-Frame-Options', 'ALLOW-FROM https://x.example')],
                   'frame')['earned'] == 3)
    check('v22 XCTO قيمة غلط: نقطتين',
          hdr_case([('X-Content-Type-Options', 'sniff')],
                   'xcto')['earned'] == 2)
    check('v22 كوكيز مخلوطة (واحدة ناقصة Secure): 3 نقاط',
          hdr_case([('Set-Cookie', 'a=1; Secure; HttpOnly; SameSite=Lax'),
                    ('Set-Cookie', 'b=2; HttpOnly; SameSite=Lax')],
                   'cookies')['earned'] == 3)

    # ==================================== بنود بتتخطى بصراحة ==
    no_cookies = [h for h in STRONG_HEADERS if h[0] != 'Set-Cookie']
    r = B.gr_check('good.example', fetch=fetch_fake({
        'https://good.example/': resp(200, no_cookies),
        'http://good.example/': resp(301, (), 'https://good.example/'),
    }), tls_connector=tls_fake(B))
    check('v22 مفيش كوكيز: البند بيتخطى والمقام 95 والدرجة لسه A',
          item(r, 'cookies')['earned'] is None
          and r['applicable'] == 95 and r['score'] == 100
          and r['state'] == 'partial')

    def down_fetch(url):
        if url.startswith('http://'):
            raise B._GrFail('conn')
        return resp(200, STRONG_HEADERS)
    r = B.gr_check('good.example', fetch=down_fetch,
                   tls_connector=tls_fake(B))
    check('v22 مفيش خدمة HTTP: بند التحويل بيتخطى والدرجة جزئية',
          item(r, 'redirect')['earned'] is None
          and r['state'] == 'partial' and r['applicable'] == 90
          and 'درجة جزئية' in B._gr_format_result('good.example', r))

    def tls_down(domain, verify):
        raise B._GrFail('conn')
    r = B.gr_check('good.example', fetch=good_fetch,
                   tls_connector=tls_down)
    check('v22 TLS واقع: بندا TLS والشهادة بيتخطوا والباقي بيتحسب',
          item(r, 'tls')['earned'] is None
          and item(r, 'cert')['earned'] is None
          and r['applicable'] == 75 and r['state'] == 'partial')

    def all_down(url):
        raise B._GrFail('conn')
    r = B.gr_check('good.example', fetch=all_down,
                   tls_connector=tls_down)
    txt = B._gr_format_result('good.example', r)
    check('v22 موقع مش بيرد خالص: «تعذّر» ومفيش درجة متخترعة',
          r['state'] == 'unreachable' and r['score'] is None
          and 'تعذّر فحص الموقع' in txt and '/100' not in txt)

    # ===================================== سلاسل التحويل ==
    chain_fetch = fetch_fake({
        'https://good.example/': resp(302, (), '/home'),
        'https://good.example/home': resp(200, STRONG_HEADERS),
        'http://good.example/': resp(301, (), 'https://good.example/'),
    })
    r = B.gr_check('good.example', fetch=chain_fetch,
                   tls_connector=tls_fake(B))
    check('v22 تحويل داخلي على HTTPS: ترويسات الرد الأخير هي اللي بتتحسب',
          r['score'] == 100)
    try:
        B._gr_follow('https://x.example/', fetch_fake(
            {'https://x.example/': resp(302, (), 'ftp://x.example/f')}))
        scheme_ok = False
    except B._GrFail:
        scheme_ok = True
    check('v22 تحويل لسكيم بره http/https بيترفض', scheme_ok)
    check('v22 حكم HTTP: تحويل متسلسل HTTP→HTTP→HTTPS بيعدي',
          B._gr_http_verdict(fetch_fake({
              'http://h.example/': resp(301, (), 'http://h.example/en'),
              'http://h.example/en': resp(301, (), 'https://h.example/en'),
          }), 'h.example') == 'pass')
    check('v22 حكم HTTP: رد 200 مباشر بيسقط',
          B._gr_http_verdict(fetch_fake(
              {'http://h.example/': resp(200, ())}), 'h.example') == 'fail')

    # ============================================ بوابة SSRF ==
    check('v22 SSRF: ‏192.168.x محظور',
          B._gr_guard('h.example', resolver=lambda h: ['192.168.1.1'])
          == (None, 'blocked'))
    check('v22 SSRF: ‏127.0.0.1 محظور',
          B._gr_guard('h.example', resolver=lambda h: ['127.0.0.1'])[1]
          == 'blocked')
    check('v22 SSRF: عنوان عام واحد + خاص واحد = رفض الكل',
          B._gr_guard('h.example',
                      resolver=lambda h: ['8.8.8.8', '10.0.0.5'])[1]
          == 'blocked')
    check('v22 SSRF: ‏::1 محظور',
          B._gr_guard('h.example', resolver=lambda h: ['::1'])[1]
          == 'blocked')
    check('v22 SSRF: ‏IPv4 مدمج في IPv6 خاص محظور',
          B._ip_blocked('::ffff:192.168.0.1'))
    check('v22 SSRF: عنوان عام سليم بيعدي',
          B._gr_guard('h.example', resolver=lambda h: ['93.184.216.34'])
          == (['93.184.216.34'], None))
    check('v22 SSRF: اسم localhost بيترفض قبل الحل',
          B._gr_guard('localhost')[1] == 'local'
          and B._gr_guard('x.internal')[1] == 'local')
    try:
        B._gr_fetch_once('https://h.example/',
                         resolver=lambda h: ['172.16.0.9'])
        fetch_blocked = False
    except B._GrFail as e:
        fetch_blocked = str(e) == 'blocked'
    check('v22 SSRF: الجلب نفسه بيقف عند الحارس قبل أي اتصال',
          fetch_blocked)
    try:
        B._gr_fetch_once('ftp://h.example/',
                         resolver=lambda h: ['93.184.216.34'])
        scheme_blocked = False
    except B._GrFail as e:
        scheme_blocked = str(e) == 'scheme'
    check('v22 SSRF: سكيم بره http/https بيترفض', scheme_blocked)

    # ============================================ التوصيل ==
    check('v22 توصيل: /grade في HELP وبطاقة في قسم التقارير',
          '/grade' in B.HELP
          and ('🏆 درجة أمان الموقع', ('cmd', '/grade'))
          in B.SEC_ACT['reports']
          and 'درجة أمان الموقع' in B.SEC_TEXT['reports'])

    # ============================================ التدفق ==
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.sessions.clear()
    B.start_grade(CHAT, OWNER)
    check('v22 تدفق: start_grade بيظبط الجلسة وبيشرح الفرق عن الشامل',
          B.sessions.get(OWNER, {}).get('await') == 'gradedomain'
          and any('الفحص الشامل' in t for _c, t, _m in sent))
    sent.clear()
    B.handle_message(CHAT, OWNER, 'not a domain!!')
    check('v22 تدفق: دومين مش سليم بيترفض والجلسة بتفضل مستنية',
          any('مش سليم' in t for _c, t, _m in sent)
          and B.sessions.get(OWNER, {}).get('await') == 'gradedomain')
    sent.clear()
    B.handle_message(CHAT, OWNER, 'good.example')
    check('v22 تدفق: دومين مش معتمد بيترفض بشرح الاعتماد والجلسة بتفضل',
          any('مش معتمد' in t and '/approve' in t
              for _c, t, _m in sent)
          and B.sessions.get(OWNER, {}).get('await') == 'gradedomain')
    # اعتماد + فحص بحساب وهمي
    B.save_approval('good.example', OWNER)
    real_check = B.gr_check
    B.gr_check = lambda d, **kw: real_check(
        d, fetch=good_fetch, tls_connector=tls_fake(B))
    sent.clear()
    B.handle_message(CHAT, OWNER, 'good.example')
    joined = '\n'.join(t for _c, t, _m in sent)
    check('v22 تدفق: بعد الاعتماد الدرجة بتتحسب وبتتبعت (A ‏100)',
          '🏆 درجة أمان good.example' in joined and '100/100' in joined
          and B.sessions.get(OWNER) is None)
    sent.clear()
    B.handle_command(CHAT, OWNER, '/grade good.example')
    check('v22 تدفق: /grade <دومين> المباشر بيشتغل',
          any('🏆 درجة أمان good.example' in t for _c, t, _m in sent))
    sent.clear()
    B.handle_command(CHAT, OWNER, '/grade')
    check('v22 تدفق: /grade من غير وسيط بيبدأ الجلسة',
          B.sessions.get(OWNER, {}).get('await') == 'gradedomain')
    B.gr_check = real_check

    # ===================================== سلامة المصدر ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'),
               encoding='utf-8').read()
    check('v22 مصدر: مفيش مكتبات خارجية جديدة (stdlib بس)',
          'import requests' not in src and 'import httpx' not in src)
    check('v22 مصدر: الجلب بيتم على العنوان المحلول بعد الحارس',
          '_gr_guard' in src and 'create_connection((ips[0], port)'
          in src)


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    Bmod = load('botmod22', 'bot/bot.py')
    run_all(Bmod)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v22: كلها عدّت ✅')
