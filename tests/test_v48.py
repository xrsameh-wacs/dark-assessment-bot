#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v48 — «النطاقات المتدلية والتعرّض السحابي» (/exposure).

التصميم (التفاصيل في TESTS-V48.md):
- scanner/exposure_check.py: كشف CNAME متدلّي على خدمات
  معروفة (جدول بصمات + حلّ الهدف عبر DoH) وكشف حاويات
  S3/Azure/GCS عامة القائمة بأسماء مشتقة من الدومين (كود
  حالة + علامة قائمة بس — مفيش تنزيل ملفات).
- كشف وتقرير بس: مفيش حجز/تسجيل/ادعاء أي خدمة في أي مكان.
- البوت: وضع exposure كامل في القوائم + أمر /exposure
  محكوم باعتماد /approve، والتشغيل من وظيفة exposure في
  scan.yml.

التشغيل:  python3 tests/test_v48.py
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


E = load('exposure48', 'scanner/exposure_check.py')

# ------------------------------------------------------------- البصمات --
check('بصمة GitHub Pages بتتلقط', E.fingerprint_service('user.github.io') == 'GitHub Pages')
check('بصمة Heroku بتتلقط', E.fingerprint_service('myapp.herokuapp.com') is not None or E.fingerprint_service('x.herokudns.com') == 'Heroku')
check('هدف عادي ملوش بصمة', E.fingerprint_service('server.realhost.com') is None)

# ------------------------------------------------------------ المتدلية --
def fake_doh_factory(mapping):
    def f(url):
        # url: ...?name=<n>&type=<t>
        import urllib.parse as up
        q = up.parse_qs(up.urlparse(url).query)
        name = q['name'][0].rstrip('.')
        rtype = q['type'][0]
        vals = mapping.get((name, rtype))
        if vals is None:
            return {'Status': 0, 'Answer': []}
        if vals == 'NX':
            return {'Status': 3}
        return {'Status': 0, 'Answer': [{'data': v + '.'} for v in vals]}
    return f


def fake_crt(url):
    return [{'name_value': 'old.example.com\nlive.example.com\nplain.example.com'}]


mapping = {
    ('example.com', 'CNAME'): [],
    ('old.example.com', 'CNAME'): ['deadapp.herokuapp.com'],
    ('deadapp.herokuapp.com', 'A'): 'NX',
    ('live.example.com', 'CNAME'): ['user.github.io'],
    ('user.github.io', 'A'): ['185.199.108.153'],
    ('plain.example.com', 'CNAME'): ['server.realhost.com'],
}
findings, notes = E.check_dangling('example.com', doh_fetcher=fake_doh_factory(mapping), crt_fetcher=fake_crt)
check('متدلّي واحد بس اتكشف (المهجور)', len(findings) == 1 and 'old.example.com' in findings[0]['title'])
check('نتيجة المتدلّي فيها الخطر والإصلاح وحد الكشف', 'الإصلاح' in findings[0]['body'] and 'محجزش' in findings[0]['body'])
check('الشغال بيتصاغ ملاحظة مش نتيجة', any('live.example.com' in n for n in notes))
check('CNAME عادي بره البصمات بيعدي بصمت', not any('plain' in f['title'] for f in findings))

# ------------------------------------------------------------- الحاويات --
check('أسماء الحاويات بتتشتق من الدومين', 'example-backup' in E.bucket_candidates('example.com') and 'example-com-assets' in E.bucket_candidates('example.com'))


def fake_http_factory(s3_public=False, gcs_public=False, azure_public=False):
    def f(url):
        if 's3.amazonaws.com' in url:
            if s3_public and '://example-backup.s3' in url:
                return 200, b'<?xml?><ListBucketResult><Key>a.txt</Key></ListBucketResult>'
            return 404, b'<Error>NoSuchBucket</Error>'
        if 'storage.googleapis.com' in url:
            if gcs_public and url.rstrip('/').endswith('example'):
                return 200, b'<ListBucketResult></ListBucketResult>'
            return 404, b'not found'
        if 'blob.core.windows.net' in url:
            if azure_public and '.blob.core.windows.net/public?' in url and '://example.' in url:
                return 200, b'<EnumerationResults></EnumerationResults>'
            return 404, b''
        return None, b''
    return f


findings, notes = E.check_buckets('example.com', fetcher=fake_http_factory())
check('من غير حاويات عامة: صفر نتائج', findings == [])
findings, notes = E.check_buckets('example.com', fetcher=fake_http_factory(s3_public=True))
check('S3 عامة القائمة: نتيجة خطرة واحدة', len(findings) == 1 and 'S3' in findings[0]['title'])
check('نتيجة S3 بتأكد إن مفيش ملف اتنزّل', 'منزّلش أي ملف' in findings[0]['body'])
findings, _n = E.check_buckets('example.com', fetcher=fake_http_factory(gcs_public=True))
check('GCS عامة القائمة: نتيجة خطرة', len(findings) == 1 and 'GCS' in findings[0]['title'])
findings, _n = E.check_buckets('example.com', fetcher=fake_http_factory(azure_public=True))
check('Azure عامة القائمة: نتيجة خطرة', len(findings) == 1 and 'Azure' in findings[0]['title'])


def fake_http_403(url):
    return 403, b'AccessDenied'


findings, notes = E.check_buckets('example.com', fetcher=fake_http_403)
check('403 = موجودة ومقفولة: ملاحظات بس', findings == [] and len(notes) > 0)

# --------------------------------------------------------- رسالة الحالة --
with tempfile.TemporaryDirectory() as td:
    st = os.path.join(td, 'status.txt')
    n = E.check('example.com', st, doh_fetcher=fake_doh_factory(mapping),
                crt_fetcher=fake_crt, http_fetcher=fake_http_factory(s3_public=True))
    txt = open(st, encoding='utf-8').read()
    check('check الكامل: نتيجتين (متدلّي + S3)', n == 2)
    check('الحالة بالمصري وفيها النتيجتين', 'متدلّي' in txt and 'S3' in txt)
    check('الحالة فيها حد النطاق الصادق', 'النطاق الصادق' in txt)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod48', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    dispatched = []
    B.dispatch = lambda tool, dom, c, u: (dispatched.append((tool, dom)), (88, None))[1]

    def texts():
        return [t for _c, t, _m in sent]

    B.handle_command(CHAT, OWNER, '/exposure example.com')
    check('/exposure لدومين مش معتمد بيترفض بـ /approve', any('مش معتمد' in t for t in texts()) and dispatched == [])
    B.save_approval('example.com', OWNER)
    sent.clear()
    B.handle_command(CHAT, OWNER, '/exposure example.com')
    check('/exposure لدومين معتمد بيشغّل الوظيفة', dispatched == [('exposure', 'example.com')], dispatched)
    B.handle_command(CHAT, OWNER, '/exposure')
    check('/exposure من غير دومين بيشرح الاستخدام', any('استخدمها كده' in t for t in texts()))
    check('exposure في TOOL_NAMES', 'exposure' in B.TOOL_NAMES)
    check('exposure في MODE_SECTION قسم المراقبة', B.MODE_SECTION.get('exposure') == 'watch')
    check('exposure ليها بطاقة وضع', 'exposure' in B.MODE_CARD)
    check('HELP فيه /exposure', '/exposure <دومين>' in B.HELP)
    check('بطاقة قسم المراقبة فيها الوضع', any(v == 'exposure' for _l, (_k, v) in [(x[0], x[1]) for x in B.SEC_ACT['watch']] if _k == 'tool'))

scan = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه وظيفة exposure', "\n  exposure:\n" in scan and "inputs.tool == 'exposure'" in scan)
check('scan.yml بيستبعد exposure من الوظيفة العامة', "inputs.tool != 'exposure'" in scan)
src = open(os.path.join(ROOT, 'scanner/exposure_check.py'), encoding='utf-8').read()
check('الوحدة مفيهاش أي حجز/تسجيل خدمة', not any(w in src.lower() for w in ('register_service', 'claim', 'signup', 'create_bucket')))

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v48 عدّت')
