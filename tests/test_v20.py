#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v20 — «مراقبة الدومينات الشبيهة» (/lookalike).

طلب المالك: يعرف لو حد سجّل دومين شبيه بدوميناته (انتحال علامة/
تصيّد) — توليد متغيرات بـ dnstwist وفحص اللي بيحل فعليًا في DNS،
مع تتبّع أسبوعي بينبّه بأي شبيه جديد يبدأ يحل.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V20.md —
الاختبارات هنا وحدات ببدائل محلية على ردود حقيقية ملتقطة حيًا):
- DoH: ردود Cloudflare dns-json حقيقية محفوظة: google.com ‏A
  (Status 0 + عناوين)، google.com ‏MX ‏(10 smtp.google.com)، واسم
  مخترع NXDOMAIN ‏(Status 3). الفك بيتركّب على الردود دي نفسها.
- dnstwist ‏20250130 (اتثبّت فعليًا وقت البناء): مخرجات CLI حقيقية
  ملتقطة بفازرات محددة محفوظة في dnstwist_gen_example_com.json
  (31 مدخل)، وعيّنة v3 القديمة dnstwist.json (قيم dns_a فيها
  ‏!ServFail). المفسّر بيقرا domain/fuzzer بس وبيتجاهل dns_* تمامًا
  — في بيئة البناء DNS المحلي مُعترَض (198.18.x) فأي dns_a من
  الـ CLI هنا ملوّث بالتعريف، والحلّ الموثوق هو DoH بتاعنا.
- المولّد المدمج الاحتياطي بيتركّب على أخطاء إملائية معروفة.

التشغيل:  python3 tests/test_v20.py
"""
import importlib.util
import json
import os
import re
import sys
import tempfile
import urllib.parse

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


def sample(name):
    with open(os.path.join(ROOT, 'tests', 'samples', name), 'rb') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

LC = load('lookalike_check', 'scanner/lookalike_check.py')
LT20 = load('lookalike_track', 'scanner/lookalike_track.py')
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import leak_track as LT  # noqa: E402

DOH_A = json.loads(sample('doh_a_google_com.json'))
DOH_MX = json.loads(sample('doh_mx_google_com.json'))
DOH_NX = json.loads(sample('doh_nxdomain.json'))
TWIST_V3 = json.loads(sample('dnstwist.json'))
TWIST_GEN = json.loads(sample('dnstwist_gen_example_com.json'))


def doh_body(status=0, answers=None):
    d = {'Status': status, 'TC': False, 'RD': True, 'RA': True,
         'Question': [{'name': 'x', 'type': 1}]}
    if answers is not None:
        d['Answer'] = answers
    return json.dumps(d).encode()


def table_fetch(table, default_status=3):
    """fetch بديل لـ DoH: جدول (name, type) → جسم رد؛ الغايب = NXDOMAIN."""
    def fetch(url, headers):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        key = (q['name'][0], q['type'][0])
        if key in table:
            return 200, table[key]
        return 200, doh_body(status=default_status)
    return fetch


# ==================================================== توليد: المدمج ==
bv = LC.variants_builtin('example.com')
bnames = {v['domain'] for v in bv}
check('مدمج: أخطاء معروفة كلها موجودة (قلب/حذف/تكرار/شبيه/نقطة/TLD/شرطة/تبديل/‏rn)',
      {'exampel.com', 'exampe.com', 'examplee.com', 'examp1e.com',
       'ex.ample.com', 'example.net', 'example.org', 'e-xample.com',
       'wxample.com', 'exarnple.com'} <= bnames)
check('مدمج: نوع التعديل بيتسجل صح لكل عائلة',
      {v['domain']: v['fuzzer'] for v in bv}['exampel.com'] == 'transposition'
      and {v['domain']: v['fuzzer'] for v in bv}['exampe.com'] == 'omission'
      and {v['domain']: v['fuzzer'] for v in bv}['example.net'] == 'tld-swap'
      and {v['domain']: v['fuzzer'] for v in bv}['ex.ample.com'] == 'subdomain')
check('مدمج: الأصلي مش في المتغيرات وكلها صالحة شكليًا ومفيش تكرار',
      'example.com' not in bnames and len(bv) == len(bnames)
      and all(LC._valid_variant(v['domain']) for v in bv))
check('مدمج: العائلات التمانية القياسية بس',
      {v['fuzzer'] for v in bv} <= {'omission', 'repetition', 'transposition',
                                    'replacement', 'hyphenation', 'homoglyph',
                                    'tld-swap', 'subdomain'})
check('مدمج: دومين بنطاق فرعي بيتحافظ على بادئته',
      any(v['domain'].startswith('www.') for v in LC.variants_builtin('www.example.com')))

# ============================================== توليد: dnstwist JSON ==
pv = LC.variants_from_dnstwist_json(TWIST_V3)
check('dnstwist v3: ‏5 متغيرات بعد استبعاد *original',
      len(pv) == 5 and all(v['fuzzer'] == 'addition' for v in pv), len(pv))
gv = LC.variants_from_dnstwist_json(TWIST_GEN)
check('dnstwist CLI حقيقي: ‏31 متغير من 31 مدخل (العيّنة من غير *original)',
      len(gv) == 31, len(gv))
check('dnstwist CLI حقيقي: الفازرات الملتقطة من العائلات المتوقعة',
      {v['fuzzer'] for v in gv} <= {'omission', 'transposition', 'repetition',
                                    'hyphenation', 'subdomain'}
      and 'exampl-e.com' in {v['domain'] for v in gv})
check('dnstwist: قيم dns_* بتتجاهل تمامًا (المفسّر domain/fuzzer بس)',
      all(set(v) == {'domain', 'fuzzer'} for v in gv)
      and LC.variants_from_dnstwist_json(
          [{'domain': 'x-test.com', 'fuzzer': 'omission',
            'dns_a': ['203.0.113.9']}]) == [{'domain': 'x-test.com',
                                             'fuzzer': 'omission'}])
check('dnstwist: مدخلات تالفة/مش قائمة = قائمة فاضية',
      LC.variants_from_dnstwist_json(None) == []
      and LC.variants_from_dnstwist_json({'a': 1}) == []
      and LC.variants_from_dnstwist_json([{'fuzzer': 'omission'}, 7]) == [])
gen_v, gen_name = LC.generate_variants('example.com', dnstwist_json=TWIST_GEN)
check('generate_variants: ملف dnstwist جاهز بياخد الأولوية وبيتصنّف dnstwist',
      gen_name == 'dnstwist' and len(gen_v) == 31)
check('شرح التعديلات بالمصري للعائلات المعروفة + بديل عام للغريب',
      LC.fuzzer_ar('homoglyph') == 'حرف شبيه شكليًا'
      and LC.fuzzer_ar('tld-swap') == 'نطاق علوي (TLD) مختلف'
      and LC.fuzzer_ar('حاجة-غريبة') == 'تعديل على الاسم')

# ==================================================== فك ردود DoH ==
a_vals = LC.parse_answers(DOH_A, 1)
check('DoH حي محفوظ: ‏A بتاعة google.com عناوين IPv4 حقيقية',
      len(a_vals) >= 1
      and all(re.match(r'^\d+\.\d+\.\d+\.\d+$', x) for x in a_vals), a_vals[:2])
check('DoH حي محفوظ: ‏MX بتاعة google.com = ‏10 smtp.google.com',
      LC.parse_mx(DOH_MX) == [{'priority': 10, 'host': 'smtp.google.com'}])
check('DoH حي محفوظ: ‏NXDOMAIN ‏Status 3',
      DOH_NX['Status'] == 3 and LC.parse_answers(DOH_NX, 1) == [])
check('فك MX: أولويات متعددة بتترتب والنقطة الأخيرة بتتشال',
      LC.parse_mx({'Answer': [{'type': 15, 'data': '20 b.mx.'},
                               {'type': 15, 'data': '10 a.mx.'},
                               {'type': 1, 'data': '192.0.2.1'}]})
      == [{'priority': 10, 'host': 'a.mx'}, {'priority': 20, 'host': 'b.mx'}])
check('punycode: اسم دولي بيتحول xn-- والأسيوي بيضل زي ما هو',
      LC.to_dns_name('exämple.com').startswith('xn--')
      and LC.to_dns_name('example.com') == 'example.com')

# ======================================================== الحلّ نفسه ==
gfetch = table_fetch({
    ('google.com', 'A'): doh_body(0, DOH_A['Answer']),
    ('google.com', 'AAAA'): doh_body(0, []),
    ('google.com', 'MX'): doh_body(0, DOH_MX['Answer']),
})
r = LC.resolve_name('google.com', fetch=gfetch)
check('حلّ: google.com بالردود الحقيقية = resolving + ‏A + ‏MX',
      r['state'] == 'resolving' and len(r['a']) >= 1
      and r['mx'] == [{'priority': 10, 'host': 'smtp.google.com'}])
r = LC.resolve_name('examp1e-typo-zzz-12345.com', fetch=table_fetch({}))
check('حلّ: ‏NXDOMAIN = ‏absent من غير سجلات',
      r['state'] == 'absent' and r['a'] == [] and r['mx'] == [])
r = LC.resolve_name('google.com', fetch=lambda u, h: None)
check('حلّ: فشل كل المزودين = error (مش absent — مفيش حسم كاذب)',
      r['state'] == 'error')
r = LC.resolve_name('google.com', fetch=lambda u, h: (200, doh_body(2)))
check('حلّ: ‏SERVFAIL = ‏error (حالة مش معروفة)',
      r['state'] == 'error')
nsfetch = table_fetch({
    ('delegated-only.com', 'A'): doh_body(0, []),
    ('delegated-only.com', 'AAAA'): doh_body(0, []),
    ('delegated-only.com', 'MX'): doh_body(0, []),
    ('delegated-only.com', 'NS'): doh_body(0, [
        {'name': 'delegated-only.com', 'type': 2, 'data': 'ns1.host.net.'},
        {'name': 'delegated-only.com', 'type': 2, 'data': 'ns2.host.net.'}]),
})
r = LC.resolve_name('delegated-only.com', fetch=nsfetch)
check('حلّ: مفوّض بـ NS بس (مسجل ومش مفعّل) = resolving بسجلات NS',
      r['state'] == 'resolving' and r['ns'] == ['ns1.host.net', 'ns2.host.net'])
cnfetch = table_fetch({
    ('alias.com', 'A'): doh_body(0, [{'name': 'alias.com', 'type': 5,
                                      'data': 'target.host.net.'}]),
    ('alias.com', 'AAAA'): doh_body(0, []),
    ('alias.com', 'MX'): doh_body(0, []),
})
r = LC.resolve_name('alias.com', fetch=cnfetch)
check('حلّ: ‏CNAME لوحده = resolving وبيتسجل هدفه',
      r['state'] == 'resolving' and r['cname'] == 'target.host.net')

# ============================================== فحص دومين + التقرير ==
SMALL_TWIST = [
    {'domain': 'example.com', 'fuzzer': '*original'},
    {'domain': 'examp1e.com', 'fuzzer': 'homoglyph'},
    {'domain': 'exampe.com', 'fuzzer': 'omission'},
    {'domain': 'example.net', 'fuzzer': 'tld-swap'},
]
ffetch = table_fetch({
    ('examp1e.com', 'A'): doh_body(0, [{'name': 'examp1e.com', 'type': 1,
                                        'data': '203.0.113.7'}]),
    ('examp1e.com', 'AAAA'): doh_body(0, []),
    ('examp1e.com', 'MX'): doh_body(0, [{'name': 'examp1e.com', 'type': 15,
                                         'data': '10 mail.examp1e.com.'}]),
    ('example.net', 'A'): doh_body(0, []),
    ('example.net', 'AAAA'): doh_body(0, []),
    ('example.net', 'MX'): doh_body(0, [{'name': 'example.net', 'type': 15,
                                         'data': '5 mx.example.net.'}]),
})
rec = LC.check_domain('example.com', fetch=ffetch, dnstwist_json=SMALL_TWIST)
check('فحص: اللي بيحل بس هو اللي بيرجع (2 من 3) ومرتب',
      [v['domain'] for v in rec['resolving']] == ['examp1e.com', 'example.net']
      and rec['variants_total'] == 3 and rec['errors'] == 0
      and rec['generator'] == 'dnstwist')
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, 'out')
    n = LC.run('example.com', out, fetch=ffetch)
    # run من غير dnstwist مثبّت هنا بيستخدم المولّد المدمج — ومتغيراته
    # فيها examp1e.com وexample.net اللي الجدول بيحلّهم، فالنتيجة 2.
    data = json.load(open(os.path.join(out, 'lookalike.json'), encoding='utf-8'))
    report = open(os.path.join(out, 'report.txt'), encoding='utf-8').read()
    check('run: ملفان اتكتبوا (lookalike.json + report.txt) والنتيجة 2 بيحلّوا',
      data['domains'][0]['domain'] == 'example.com' and 'checked_at' in data
      and n == 2
      and [v['domain'] for v in data['domains'][0]['resolving']]
      == ['examp1e.com', 'example.net'], n)
rep_data = {'checked_at': '2026-11-29T00:00:00Z', 'domains': [rec]}
report = LC.format_report(rep_data)
check('التقرير: الشبيه اللي بيحل بيظهر بنوع تعديله وسجلاته وشرح خطره',
      'examp1e.com' in report and 'حرف شبيه شكليًا' in report
      and '203.0.113.7' in report and 'mail.examp1e.com' in report
      and 'ليه خطر؟' in report and 'سجلات بريد' in report)
check('التقرير: اللي مش بيحل مش بيظهر باسمه وبيتعدّ «مش مسجل»',
      'exampe.com' not in report and '«مش مسجل»' in report
      and 'اللي بيحل فعليًا في DNS دلوقتي: 2' in report)
check('التقرير: حدود صادقة (DNS بس + مسجل مش بيحل مش بيبان)',
      'الفحص ده DNS بس' in report and 'مش هيبان هنا غير لما يبدأ يحل' in report)
check('التقرير: دومين من غير شبيهات بيتحل = رسالة طمأنة صريحة',
      'مفيش أي دومين شبيه بيحل' in LC.format_report(
          {'checked_at': 'x', 'domains': [
              {'domain': 'a.com', 'generator': 'builtin', 'variants_total': 50,
               'errors': 0, 'resolving': []}]}))

# =================================================== التتبّع: التسجيل ==
check('ملف المتابعة: load/save هما دوال leak_track نفسها (إعادة استخدام)',
      LT20.load_watch is LT.load_watch and LT20.save_watch is LT.save_watch)
with tempfile.TemporaryDirectory() as td:
    lj = os.path.join(td, 'lookalike.json')
    wp = os.path.join(td, 'lookalike-watch.json')
    with open(lj, 'w', encoding='utf-8') as f:
        json.dump(rep_data, f, ensure_ascii=False)
    added, total = LT20.register(lj, wp)
    w = LT20.load_watch(wp)
    check('register: دومين اتسجل وخط الأساس = اللي بيحل بس مرتب',
          added == 1 and total == 2
          and w['watched']['example.com']['resolving'] == ['examp1e.com',
                                                           'example.net'])
    since1 = w['watched']['example.com']['since']
    LT20.register(lj, wp)
    w2 = LT20.load_watch(wp)
    check('register: إعادة التسجيل بتحفظ since',
          w2['watched']['example.com']['since'] == since1)

# ====================================================== التتبّع: الفحص ==
def fake_checker(table):
    def run(domain):
        return table[domain]
    return run


def vrec(domain, fuzzer='omission', a=None, mx=None):
    return {'domain': domain, 'dns_name': domain, 'fuzzer': fuzzer,
            'a': a or [], 'aaaa': [], 'mx': mx or [], 'cname': None, 'ns': []}


with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'lookalike-watch.json')
    out = os.path.join(td, 'out')
    base = {'version': 1, 'updated': '',
            'watched': {'example.com': {'resolving': ['examp1e.com'],
                                        'since': '2026-01-01T00:00:00Z',
                                        'updated': ''}}}
    LT20.save_watch(wp, base)
    t1 = {'example.com': {'domain': 'example.com', 'generator': 'dnstwist',
                          'variants_total': 100, 'errors': 0,
                          'error_domains': [],
                          'resolving': [vrec('examp1e.com', 'homoglyph',
                                             a=['203.0.113.7']),
                                        vrec('exampel.com', 'transposition',
                                             a=['198.51.100.3'],
                                             mx=[{'priority': 10,
                                                  'host': 'mail.exampel.com'}])]}}
    n = LT20.check(wp, out, checker=fake_checker(t1))
    alerts = open(os.path.join(out, 'alerts.txt'), encoding='utf-8').read()
    check('check: شبيه جديد بدأ يحل = تنبيه واحد باسمه وسجلاته ونوع تعديله',
          n == 1 and 'exampel.com' in alerts and '198.51.100.3' in alerts
          and 'mail.exampel.com' in alerts and 'حرفين مكان بعض' in alerts)
    check('check: القديم اللي كان في الأساس مش بيتنبّه عنه تاني',
          'examp1e.com' not in alerts)
    w = LT20.load_watch(os.path.join(out, 'lookalike-watch.json'))
    check('check: خط الأساس اتحدّث بالاتنين',
          w['watched']['example.com']['resolving'] == ['examp1e.com',
                                                       'exampel.com'])
    # نفس الحالة تاني: صمت كامل (مفيش تكرار)
    wp2 = os.path.join(out, 'lookalike-watch.json')
    out2 = os.path.join(td, 'out2')
    n2 = LT20.check(wp2, out2, checker=fake_checker(t1))
    check('check: نفس الحالة تاني أسبوع = صفر تنبيهات (مفيش سبام)',
          n2 == 0 and open(os.path.join(out2, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    # فشل فحص الدومين (أخطاء كتيرة): الأساس زي ما هو
    wp3 = os.path.join(out2, 'lookalike-watch.json')
    t_err = {'example.com': {'domain': 'example.com', 'generator': 'dnstwist',
                             'variants_total': 100, 'errors': 60,
                             'error_domains': [], 'resolving': []}}
    n3 = LT20.check(wp3, out2, checker=fake_checker(t_err))
    w3 = LT20.load_watch(os.path.join(out2, 'lookalike-watch.json'))
    check('check: أخطاء DNS كتيرة = صفر تنبيهات والأساس محفوظ',
          n3 == 0 and w3['watched']['example.com']['resolving']
          == ['examp1e.com', 'exampel.com'])
    # متغير في الأساس حالته مش محسومة الدورة دي: بيفضل في الأساس
    t_unk = {'example.com': {'domain': 'example.com', 'generator': 'dnstwist',
                             'variants_total': 100, 'errors': 1,
                             'error_domains': ['exampel.com'],
                             'resolving': [vrec('examp1e.com', 'homoglyph',
                                                a=['203.0.113.7'])]}}
    n4 = LT20.check(wp3, out2, checker=fake_checker(t_unk))
    w4 = LT20.load_watch(os.path.join(out2, 'lookalike-watch.json'))
    check('check: خطأ مؤقت على بند في الأساس بيحفظه (مش اختفاء)',
          n4 == 0 and 'exampel.com' in w4['watched']['example.com']['resolving'])

# ============================================================== البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod20', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, dispatched = [], []

    def rec_send(chat_id, text, kb=None):
        sent.append((chat_id, text, kb))
    B.send = rec_send
    B.edit = lambda *a, **k: None
    B.answer_cb = lambda *a, **k: None
    B.dispatch = lambda tool, target, c, u: (dispatched.append((tool, target)) or (7, None))

    # ---- تحليل القائمة --
    p = B.clean_lookalike_target('example.com\nwww.test.org, https://foo.bar.io/x')
    check('قائمة الشبيهات: سطور وفواصل وتنضيف https والمسارات',
          p and p['domains'] == ['example.com', 'www.test.org', 'foo.bar.io']
          and p['target'] == 'example.com,www.test.org,foo.bar.io')
    p = B.clean_lookalike_target('example.com, example.com, مش دومين!!')
    check('قائمة الشبيهات: تكرار بيتلغي وغلط بيتحط في bad',
          p and p['domains'] == ['example.com'] and p['bad'] == ['مش دومين!!'])
    p = B.clean_lookalike_target('\n'.join('d%d.com' % i for i in range(11)))
    check('قائمة الشبيهات: 11 دومين = too_many (الحد 10)',
          p and p['too_many'] and len(p['domains']) == 11)
    p = B.clean_lookalike_target('\n'.join('d%d.com' % i for i in range(10)))
    check('قائمة الشبيهات: 10 دومينات بالظبط تعدي',
          p and not p['too_many'] and len(p['domains']) == 10)
    check('قائمة الشبيهات: فاضي/كله غلط = None',
          B.clean_lookalike_target('') is None
          and B.clean_lookalike_target('مش دومين!!') is None)
    check('قائمة الشبيهات: بادئة track في الهدف بس',
          B.clean_lookalike_target('a.com', track=True)['target'] == 'track:a.com')

    # ---- بوابة الاعتماد --
    sent.clear(); dispatched.clear()
    B.start_lookalike_scan(CHAT, OWNER, 'example.com')
    check('بوابة الاعتماد: دومين مش معتمد = مفيش dispatch وشرح /approve',
          not dispatched and sent and 'مش معتمدة' in sent[-1][1]
          and '/approve' in sent[-1][1])
    B.save_approval('example.com', OWNER)
    B.start_lookalike_scan(CHAT, OWNER, 'example.com')
    check('بوابة الاعتماد: بعد الاعتماد التشغيل بيتبعت (lookalike)',
          dispatched == [('lookalike', 'example.com')])
    dispatched.clear()
    B.start_lookalike_scan(CHAT, OWNER, 'track:example.com')
    check('بوابة الاعتماد: بادئة track بتفضل لاصقة في هدف التتبّع',
          dispatched == [('lookalike', 'track:example.com')])
    sent.clear(); dispatched.clear()
    B.start_lookalike_scan(CHAT, OWNER, 'example.com,other.com')
    check('بوابة الاعتماد: دومين واحد مش معتمد بيوقف القائمة كلها',
          not dispatched and 'other.com' in sent[-1][1])

    # ---- أمر /lookalike --
    sent.clear()
    B.handle_command(CHAT, OWNER, '/lookalike')
    check('أمر /lookalike من غير هدف: شرح الاستخدام + track',
          sent and '/lookalike track' in sent[-1][1])
    sent.clear()
    B.handle_command(CHAT, OWNER, '/lookalike مش-دومين!!')
    check('أمر /lookalike بهدف تالف: شرح الاستخدام مش نتيجة وهمية',
          sent and 'استخدمها كده' in sent[-1][1])
    sent.clear(); dispatched.clear()
    B.handle_command(CHAT, OWNER, '/lookalike example.com')
    check('أمر /lookalike: بيروح لبوابة الاعتماد والتشغيل',
          dispatched == [('lookalike', 'example.com')])
    sent.clear(); dispatched.clear()
    B.handle_command(CHAT, OWNER, '/lookalike track example.com')
    check('أمر /lookalike track: هدف التتبّع بيتبعت زي ما هو',
          dispatched == [('lookalike', 'track:example.com')])

    # ---- أزرار التأكيد والتتبّع --
    cbs = [b['callback_data'] for row in B.confirm_kb('lookalike')['inline_keyboard'] for b in row]
    check('لوحة تأكيد الشبيهات فيها cfm وcfml وcx',
          'cfm' in cbs and 'cfml' in cbs and 'cx' in cbs)
    started = []
    B.start_lookalike_scan = lambda c, u, tgt: started.append(tgt)
    B.sessions[OWNER] = {'await': 'confirm', 'mode': 'lookalike', 'target': 'example.com'}
    cb = {'id': 'q', 'data': 'cfml', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 1}}
    B.handle_callback(cb)
    check('cfml: بيضيف track: وبيشغّل وضع الشبيهات',
          started == ['track:example.com'] and OWNER not in B.sessions)
    B.sessions[OWNER] = {'await': 'confirm', 'mode': 'lookalike', 'target': 'example.com'}
    cb['data'] = 'cfm'
    B.handle_callback(cb)
    check('cfm: وضع الشبيهات بيتشغل من غير بادئة',
          started[-1] == 'example.com')

    # ---- الربط العام --
    check('الربط: البطاقة كاملة والوضع في قسم المراقبة',
          'lookalike' in B.MODE_CARD and B.MODE_SECTION.get('lookalike') == 'watch'
          and any(k == 'tool' and v == 'lookalike' for _l, (k, v) in B.SEC_ACT['watch']))
    check('الربط: /lookalike في نص المساعدة', '/lookalike' in B.HELP)

# ========================================================== الـ workflows ==
scan_yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
check('scan.yml: وظيفة lookalike مخصصة بشرط tool == lookalike',
      '  lookalike:' in scan_yml and "inputs.tool == 'lookalike'" in scan_yml)
check('scan.yml: الوظيفة العامة بتستبعد lookalike',
      "inputs.tool != 'lookalike'" in scan_yml)
# v24 adaptation (documented in TESTS-V24.md): 'stack' joined the
# tool description when its dedicated job was added the same way.
# v29 adaptation (documented in TESTS-V29.md): 'nightwatch' joined
# the tool description the same way.
# v32 adaptation (documented in TESTS-V32.md): 'impersonate' joined
# the tool description the same way.
# v35 adaptation (documented in TESTS-V35.md): 'pastewatch' joined
# the tool description the same way.
# v36 adaptation (documented in TESTS-V36.md): 'investigate' joined
# the tool description the same way.
# v37 adaptation (documented in TESTS-V37.md): 'docwatch' joined
# the tool description the same way.
# v74 adaptation (AUDIT-V74.md): زي v19 — الفحص على سطر الوصف.
check('scan.yml: وصف الأدوات بيذكر lookalike', 'lookalike' in next(l for l in scan_yml.splitlines() if 'description: recon' in l))
check('scan.yml: تشغيل الفحص + تسجيل الأساس على intel-data',
      'lookalike_check.py run' in scan_yml
      and 'lookalike_track.py register' in scan_yml
      and 'lookalike-watch.json' in scan_yml and 'HEAD:intel-data' in scan_yml)
check('scan.yml: تحقق القائمة بسقف 10 ({0,9}) + تثبيت dnstwist مثبّت',
      '{0,9}' in scan_yml and 'track:' in scan_yml
      and "dnstwist==20250130" in scan_yml)
lw = open(os.path.join(ROOT, '.github', 'workflows', 'lookalike-watch.yml'), encoding='utf-8').read()
check('lookalike-watch.yml: جدول أسبوعي أربعاء 41 7 * * 3', 'cron: "41 7 * * 3"' in lw)
check('lookalike-watch.yml: بيشغّل lookalike_track.py check وبيحفظ الأساس',
      'lookalike_track.py check' in lw and 'lookalike-watch.json' in lw
      and 'HEAD:intel-data' in lw)
check('lookalike-watch.yml: التنبيه لما alerts.txt فيه محتوى بس وللمالك',
      '-s out/alerts.txt' in lw and 'OWNER_CHAT_ID' in lw)
try:
    import yaml
    d1 = yaml.safe_load(scan_yml)
    d2 = yaml.safe_load(lw)
    # v24 adaptation (documented in TESTS-V24.md): the dedicated
    # 'stack' job joined scan.yml — the job count grew by that one.
    # v29 adaptation (documented in TESTS-V29.md): the dedicated
    # 'nightwatch' job joined scan.yml — the count grew by that one.
    # v31 adaptation (documented in TESTS-V31.md): the dedicated
    # 'namewatch' job joined scan.yml — the count grew by that one.
    # v32 adaptation (documented in TESTS-V32.md): the dedicated
    # 'impersonate' job joined scan.yml — the count grew by that one.
    # v35 adaptation (documented in TESTS-V35.md): the dedicated
    # 'pastewatch' job joined scan.yml — the count grew by that one.
    # v36 adaptation (documented in TESTS-V36.md): the dedicated
    # 'investigate' job joined scan.yml — the count grew by that one.
    # v37 adaptation (documented in TESTS-V37.md): the dedicated
    # 'docwatch' job joined scan.yml — the count grew by that one.
    check('الـ workflows YAML سليم والوظائف موجودة (35 في scan)',
          'lookalike' in d1['jobs'] and len(d1['jobs']) == 35
          and 'lookalike-watch' in d2['jobs'])
except ImportError:
    check('الـ workflows YAML سليم والوظائف موجودة (10 في scan)',
          'lookalike:' in scan_yml and 'lookalike-watch:' in lw)

print()
if FAIL:
    print('اختبارات v20: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v20: كلها عدّت ✅')
