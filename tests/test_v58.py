#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v58 — البحث الخارق (/xsearch).

- المصنّف: إيميل/رقم (بصيغ مصرية ودولية)/IP/دومين/اسم مستخدم/
  اسم (عربي ولاتيني) + رفض المدخلات الفاسدة، في وحدة
  scanner/xsearch.py وفي البوت (تطابق التصنيفات الأساسية).
- الاستخراج متجرب على عينات واقعية الشكل (قاعدة المشروع
  الدائمة): holehe (سطور [+]) وcrt.sh (name_value) وWayback
  CDX وMaigret (JSON simple) وPhoneInfoga.
- التفرّع: استخراج + إزالة تكرار + عمق ٢ + سقف عُقد + سقف زمن
  — كله بمغذّيات وهمية محلية (مفيش شبكة في الاختبارات).
- الخريطة: graph.json + PNG (matplotlib موجودة في الساندبوكس)
  + الخريطة النصية بديلًا صادقًا.
- الملف الموحّد عبر summarize.main_xsearch: أقسام مرتبة
  (بطاقة هوية أولًا) + summary/findings/report_ar/explained.
- حارس الصدق الصارم: قيمة «مسرّبة» مزروعة في سجل الفاحص
  الوهمي ممنوع تظهر في أي مخرج (xs.json/report.txt/الملف
  الموحّد/التقرير العربي).
- البوت: /xsearch → جلسة xseed → تأكيد cfmxs → بوابة إقرار
  attest:xsearch → إرسال xsearch؛ إعادة البحث rsxs؛
  التوصيلات (TOOL_NAMES/MODE_CARD/MODE_SECTION/SEC_ACT/HELP).
- الأوامر: 61 + 1 = 62 (إعادة المزامنة عند النشر).

التشغيل:  python3 tests/test_v58.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []
PLANTED = 'FAKE_LEAKED_P@SS_58'


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


XS = load('xsearch58', 'scanner/xsearch.py')
SZ = load('summarize58', 'scanner/summarize.py')
SMP = os.path.join(ROOT, 'tests', 'samples')

# ---------------------------------------------------------- المصنّف --
cases = [
    ('Owner@Example.com', 'email', 'owner@example.com', 'xs:e:owner@example.com'),
    ('01001234567', 'phone', '+201001234567', 'xs:p:+201001234567'),
    ('+20 100 123 4567', 'phone', '+201001234567', 'xs:p:+201001234567'),
    ('00201001234567', 'phone', '+201001234567', 'xs:p:+201001234567'),
    ('93.184.216.34', 'ip', '93.184.216.34', 'xs:i:93.184.216.34'),
    ('2001:db8::1', 'ip', '2001:db8::1', 'xs:i:2001:db8::1'),
    ('Example.COM', 'domain', 'example.com', 'xs:d:example.com'),
    ('sub.example.ly', 'domain', 'sub.example.ly', 'xs:d:sub.example.ly'),
    ('john.doe', 'username', 'john.doe', 'xs:u:john.doe'),
    ('@some_user', 'username', 'some_user', 'xs:u:some_user'),
    ('سامح مختار', 'name', 'سامح مختار', 'xs:n:سامح مختار'),
    ('John Doe Smith', 'name', 'John Doe Smith', 'xs:n:John Doe Smith'),
]
for raw, kind, value, target in cases:
    c = XS.classify_seed(raw)
    check('تصنيف %r → %s' % (raw, kind),
          c and c['kind'] == kind and c['value'] == value and c['target'] == target, c)
for bad in ['', '   ', 'a@b', 'not-an-email@', 'سطر\nتان', 'x' * 130]:
    check('رفض %r' % (bad[:14],), XS.classify_seed(bad) is None)
check('parse_target سليم', XS.parse_target('xs:e:a@b.co') == ('email', 'a@b.co'))
check('صيغة قانونية جاهزة بترجع زي ما هي (مصنّف + بوت)',
      XS.classify_seed('xs:d:example.com')['target'] == 'xs:d:example.com')
check('parse_target يرفض الغريب', XS.parse_target('seed:e:a@b.co') == (None, None)
      and XS.parse_target('xs:z:1') == (None, None))

# ------------------------------------------------- استخراج العينات --
holehe_txt = open(os.path.join(SMP, 'xsearch_holehe.txt'), encoding='utf-8').read()
check('holehe: المواقع المستخدمة بس', XS.parse_holehe(holehe_txt) == ['instagram.com', 'twitter.com'],
      XS.parse_holehe(holehe_txt))
check('holehe: مخرجات فاضية = صفر', XS.parse_holehe('') == [])

crt = json.load(open(os.path.join(SMP, 'xsearch_crtsh.json'), encoding='utf-8'))
subs, earliest = XS.parse_crtsh(crt)
check('crt.sh: الدومينات الفرعية', subs == ['api.example.com', 'example.com', 'www.example.com'], subs)
check('crt.sh: أقدم تاريخ', earliest == '2023-01-15', earliest)
check('crt.sh: شكل غريب = (None, )', XS.parse_crtsh({'x': 1}) == (None, ''))

wb = json.load(open(os.path.join(SMP, 'xsearch_wayback.json'), encoding='utf-8'))
check('Wayback CDX: عدد وتواريخ', XS.parse_wayback(wb) == (3, '2020-01-01', '2025-12-01'),
      XS.parse_wayback(wb))
check('Wayback CDX: شكل غريب = None', XS.parse_wayback('junk') is None)
check('Wayback CDX: ترويسة بس = صفر', XS.parse_wayback([['timestamp', 'original']]) == (0, '', ''))

pi = XS.parse_phoneinfoga(open(os.path.join(SMP, 'phoneinfoga.txt'), encoding='utf-8').read())
check('PhoneInfoga: سطور حقائق مستخرجة', len(pi) >= 1, pi[:2])

# Maigret عبر runner وهمي بيكتب ملف simple JSON واقعي الشكل
_real_which = XS.shutil.which
XS.shutil.which = lambda name: '/usr/bin/' + name
try:
    def fake_runner_maigret(argv, timeout, cwd=None):
        data = {'GitHub': {'url_user': 'https://github.com/johndoe', 'http_status': 200},
                'Twitter': {'url_user': 'https://twitter.com/johndoe', 'http_status': 404}}
        with open(os.path.join(cwd, 'report_johndoe_simple.json'), 'w', encoding='utf-8') as f:
            json.dump(data, f)
        return 0, '', ''
    r = XS.engine_maigret('johndoe', runner=fake_runner_maigret)
    check('Maigret: حساب واحد مؤكد بس (200)', r['status'] == 'ok'
          and len(r['accounts']) == 1 and r['accounts'][0]['site'] == 'GitHub', r)
    r2 = XS.engine_holehe('a@b.co', runner=lambda a, t, cwd=None: (0, holehe_txt, ''))
    check('holehe engine: موقعان', r2['status'] == 'ok'
          and sum('مسجل في' in f for f in r2['facts']) == 2, r2['facts'])
finally:
    XS.shutil.which = _real_which
r3 = XS.engine_maigret('johndoe', runner=lambda a, t, cwd=None: (0, '', ''))
check('Maigret غايبة = unavailable صادق', r3['status'] == 'unavailable')
r4 = XS.engine_holehe('a@b.co', runner=lambda a, t, cwd=None: (0, '', ''))
check('holehe غايبة = unavailable صادق', r4['status'] == 'unavailable')

# ------------------------------------------------- استخراج التفرّع --
ids = XS.extract_identifiers(
    ['تواصل: owner@example.com والسيرفر 93.184.216.34 شغال',
     'الموقع https://example.com/path?q=1'],
    [{'site': 'GitHub', 'url': 'https://github.com/johndoe'}])
idset = set(ids)
check('استخراج: إيميل', ('email', 'owner@example.com') in idset, idset)
check('استخراج: IP', ('ip', '93.184.216.34') in idset)
check('استخراج: دومين من رابط', ('domain', 'example.com') in idset)
check('استخراج: يوزرنيم من رابط حساب', ('username', 'johndoe') in idset)
check('username_from_url: ريديت', XS.username_from_url('https://www.reddit.com/user/johndoe') == 'johndoe')
check('username_from_url: موقع مش منصة = None',
      XS.username_from_url('https://example.com/johndoe') is None)

# ------------------------------------------------- تشغيل كامل وهمي --
RDAP = json.dumps({'entities': [{'roles': ['registrar'],
                                 'vcardArray': ['vcard', [['fn', {}, 'text', 'Test Registrar']]]}],
                   'events': [{'eventAction': 'registration', 'eventDate': '2020-05-01T00:00:00Z'},
                              {'eventAction': 'expiration', 'eventDate': '2030-05-01T00:00:00Z'}]})
DNS_A = json.dumps({'Answer': [{'data': '93.184.216.34'}]})
CRT_TXT = open(os.path.join(SMP, 'xsearch_crtsh.json'), encoding='utf-8').read()
WB_TXT = open(os.path.join(SMP, 'xsearch_wayback.json'), encoding='utf-8').read()


def fake_fetcher(url, timeout=20):
    if 'rdap.org' in url:
        return RDAP
    if 'dns.google' in url and 'type=A' in url:
        return DNS_A
    if 'crt.sh' in url:
        return CRT_TXT
    if 'web.archive.org' in url:
        return WB_TXT
    return None


def fake_checker(email):
    return {'status': 'found',
            'breaches': [{'name': 'TestBreach', 'date': '2024-03-01',
                          'data_types_ar': ['عناوين البريد الإلكتروني', 'كلمات المرور'],
                          'password': PLANTED}]}


with tempfile.TemporaryDirectory() as td:
    d = XS.run_search('xs:e:owner@example.com', td,
                      fetcher=fake_fetcher, leaks_checker=fake_checker,
                      runner=lambda a, t, cwd=None: (1, '', ''))
    node_ids = {n['id'] for n in d['nodes']}
    check('تفرّع عمق١: دومين الإيميل', 'domain:example.com' in node_ids, node_ids)
    check('تفرّع عمق١: يوزرنيم الإيميل', 'username:owner' in node_ids)
    check('تفرّع عمق٢: IP من سجل A', 'ip:93.184.216.34' in node_ids)
    check('تفرّع عمق٢: دومينات فرعية من crt.sh',
          'domain:api.example.com' in node_ids and 'domain:www.example.com' in node_ids)
    check('أقصى عمق = ٢', max(n['depth'] for n in d['nodes']) == 2)
    check('سجل التفرّع فيه أحداث pivot', any(e.get('event') == 'pivot' for e in d['pivot_log']))
    check('علاقات مبنية', len(d['edges']) >= 4, len(d['edges']))
    blob = ''
    for fn in ('xs.json', 'graph.json', 'report.txt', 'tools-manifest.jsonl'):
        p = os.path.join(td, fn)
        check('مخرج موجود: ' + fn, os.path.exists(p))
        blob += open(p, encoding='utf-8').read()
    check('حارس: القيمة المزروعة مش في أي مخرج', PLANTED not in blob)
    check('حارس: أنواع البيانات بس بتظهر', 'كلمات المرور' in blob)
    check('صورة الخريطة اتبنت (matplotlib متاحة)', d['graph_png'] is True
          and open(os.path.join(td, 'graph.png'), 'rb').read(4) == b'\x89PNG')
    tm = '\n'.join(XS.textual_map(d['nodes'], d['edges']))
    check('الخريطة النصية فيها البذرة والعلاقات', 'owner@example.com' in tm and 'example.com' in tm)

# سقف العُقد
with tempfile.TemporaryDirectory() as td:
    d2 = XS.run_search('xs:e:owner@example.com', td,
                       fetcher=fake_fetcher, leaks_checker=fake_checker,
                       runner=lambda a, t, cwd=None: (1, '', ''), max_nodes=2)
    check('سقف العُقد محترم (≤2)', len(d2['nodes']) <= 2, len(d2['nodes']))

# سقف الزمن: ساعة بتقفز بعد أول قراءة
_ticks = [0]


def jumpy_clock():
    _ticks[0] += 1
    return 0.0 if _ticks[0] <= 2 else 999999.0


with tempfile.TemporaryDirectory() as td:
    d3 = XS.run_search('xs:e:owner@example.com', td,
                       fetcher=fake_fetcher, leaks_checker=fake_checker,
                       runner=lambda a, t, cwd=None: (1, '', ''), clock=jumpy_clock)
    check('سقف الزمن: حدث time_budget متسجل',
          any(e.get('event') == 'time_budget' for e in d3['pivot_log']), d3['pivot_log'])

# هدف فاسد = ملف صادق من غير انهيار
with tempfile.TemporaryDirectory() as td:
    d4 = XS.run_search('nonsense', td)
    check('هدف فاسد: error صادق وملفات مكتوبة',
          d4.get('error') and os.path.exists(os.path.join(td, 'xs.json')))

# ------------------------------------------------- الملف الموحّد --
with tempfile.TemporaryDirectory() as td:
    outd = os.path.join(td, 'run')
    os.makedirs(outd)
    d5 = XS.run_search('xs:e:owner@example.com', outd,
                       fetcher=fake_fetcher, leaks_checker=fake_checker,
                       runner=lambda a, t, cwd=None: (1, '', ''))
    manifest = [json.loads(l) for l in
                open(os.path.join(outd, 'tools-manifest.jsonl'), encoding='utf-8') if l.strip()]
    cwd0 = os.getcwd()
    os.chdir(outd)
    try:
        SZ.main_xsearch('xs:e:owner@example.com', outd, manifest)
    finally:
        os.chdir(cwd0)
    summ = open(os.path.join(outd, 'summary.txt'), encoding='utf-8').read()
    find = open(os.path.join(outd, 'findings.txt'), encoding='utf-8').read()
    rep_ar = open(os.path.join(outd, 'report_ar.txt'), encoding='utf-8').read()
    expl = open(os.path.join(outd, 'explained.txt'), encoding='utf-8').read()
    check('الملخص: عنوان البحث الخارق وعدد العُقد', 'البحث الخارق' in summ and 'عُقدة' in summ)
    check('الأقسام مرتبة: بطاقة الهوية قبل الحسابات',
          find.index('بطاقة الهوية') < find.index('الحسابات العلنية'))
    check('قسم علامات الخطر موجود (اختراق)', 'علامات الخطر' in find and 'اختراق' in find)
    check('التقرير العربي فيه الخيط', 'owner@example.com' in rep_ar)
    check('الشرح بصفحات', 'بطاقة الهوية' in expl)
    check('حارس: المزروعة مش في الملف الموحّد',
          PLANTED not in summ + find + rep_ar + expl)
    check('findings.json فيه الخريطة', 'graph' in
          open(os.path.join(outd, 'findings.json'), encoding='utf-8').read())

# ملف مفقود = قسم خطأ صادق
with tempfile.TemporaryDirectory() as td:
    cwd0 = os.getcwd()
    os.chdir(td)
    try:
        SZ.main_xsearch('xs:e:x@y.co', td, [])
    finally:
        os.chdir(cwd0)
    s_err = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
    check('xs.json مفقود: تصريح صادق في الملخص', 'مش متاحة' in s_err)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod58', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []

    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None

    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.dispatch = _disp
    # تطابق المصنّفين على الحالات الأساسية
    for raw, kind in [('a@b.co', 'email'), ('example.com', 'domain'),
                      ('93.184.216.34', 'ip'), ('john.doe', 'username'),
                      ('سامح مختار', 'name')]:
        cb_ = B.classify_xsearch_seed(raw)
        check('مصنّف البوت: %r → %s' % (raw, kind), cb_ and cb_['kind'] == kind, cb_)
    check('parse البوت', B.parse_xsearch_target('xs:d:example.com') == ('domain', 'example.com'))
    check('التوصيلات كاملة', 'xsearch' in B.TOOL_NAMES and 'xsearch' in B.MODE_CARD
          and B.MODE_SECTION.get('xsearch') == 'identity' and B.TIMEOUTS.get('xsearch') == 3600
          and '/xsearch' in B.HELP)
    sec_btns = [x[0] for x in B.SEC_ACT['identity']]
    check('زرار القسم موجود', any('البحث الخارق' in x for x in sec_btns), sec_btns[-2:])
    check('وصف الهدف في السجل', 'بحث خارق' in B.target_label('xsearch', 'xs:e:a@b.co'))

    B.handle_command(CHAT, OWNER, '/xsearch')
    sess = B.sessions.get(OWNER) or {}
    check('/xsearch: جلسة مستنية الخيط', sess.get('await') == 'xseed', sess)
    ok = B._xsearch_seed_received(CHAT, OWNER, 'owner@example.com')
    sess = B.sessions.get(OWNER) or {}
    check('الخيط اتصنف واتخزن للتأكيد', ok and sess.get('xs_target') == 'xs:e:owner@example.com', sess)
    cb = {'id': 'cb1', 'from': {'id': OWNER}, 'message': {'chat': {'id': CHAT}}, 'data': 'cfmxs'}
    B.handle_callback(cb)
    sess = B.sessions.get(OWNER) or {}
    check('قبل الإقرار: جلسة إقرار xsearch', sess.get('tool') == 'xsearch' and sess.get('await') == 'attest', sess)
    check('ولسه مفيش إرسال', not disps)
    cb2 = {'id': 'cb2', 'from': {'id': OWNER}, 'message': {'chat': {'id': CHAT}}, 'data': 'attest:xsearch'}
    B.handle_callback(cb2)
    check('بعد الإقرار: إرسال xsearch حصل', disps == [('xsearch', 'xs:e:owner@example.com')], disps)
    B.handle_command(CHAT, OWNER, '/xsearch other@example.com')
    check('المعتمد + وسيط مباشر: تأكيد فوري', (B.sessions.get(OWNER) or {}).get('xs_target') == 'xs:e:other@example.com')

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
_xs_job = wf[wf.index('\n  xsearch:'):]
check('scan.yml: شغلانة xsearch موقعة', "inputs.tool == 'xsearch'" in wf and 'xsearch.py run' in wf
      and 'openssl dgst' in _xs_job and 'summarize.py' in _xs_job
      and 'sendPhoto' in _xs_job and 'graph.png' in _xs_job)
check('scan.yml: الشغلانة العامة مستبعدة من xsearch', "inputs.tool != 'xsearch'" in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v58 عدّت')
