#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v19 — «انتهاء الشهادات والدومينات» (/expiry).

طلب المالك: يعرف شهادة كل دومين من دوميناته وتسجيله فاضل عليهم
كام يوم قبل ما يقعوا، مع تنبيهات تلقائية عند 30/14/7 يوم وعند
الانتهاء — من غير إزعاج يومي.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V19.md —
الاختبارات هنا وحدات ببدائل محلية على ردود حقيقية ملتقطة حيًا):
- RDAP: ‏rdap.org بيحوّل لسجل الـ TLD الرسمي — عينات حقيقية
  محفوظة: google.com (Verisign: ‏expiration ‏2028-09-14)،
  ‏example.com ‏(2027-08-13)، وtuttosport.ly من nic.ly (فيه حدثا
  ‏expiration وregistrar expiration).
- الشهادة: سلسلة فك حقيقية اتثبتت حيًا على شهادة example.com
  الحالية من crt.sh ‏(Cloudflare TLS Issuing ECC CA 3، ‏notAfter
  ‏«Dec 25 22:56:35 2026 GMT») — ‏_test_decode_cert بيدي نفس قاموس
  ‏getpeercert وcert_time_to_seconds بيحوّله لتاريخ. خروج 443
  المباشر من بيئة الاختبار محجوب/مُعترض بسيرفر وهمي (موثّق)،
  فالـ handshake الحي الكامل خطوة ما بعد النشر على Actions/Render.

التشغيل:  python3 tests/test_v19.py
"""
import importlib.util
import json
import os
import ssl
import tempfile
import urllib.error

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

ET = load('expiry_track', 'scanner/expiry_track.py')
# leak_track بيتحمّل بنفس طريقة expiry_track نفسه (استيراد بالاسم من
# مجلد scanner) عشان فحص الهوية (is) يقارن نفس نسخة الوحدة فعلاً.
import sys
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import leak_track as LT  # noqa: E402

RDAP_GOOGLE = json.loads(sample('rdap_google_com.json'))
RDAP_EXAMPLE = json.loads(sample('rdap_example_com.json'))
RDAP_LY = json.loads(sample('rdap_tuttosport_ly.json'))


def fixed_fetcher(table):
    """fetcher بديل: قاموس دومين → {'cert': (تاريخ, حالة), 'domain': (...)}."""
    def fetch(domain):
        return table[domain]
    return fetch


def days_from(date_str, base=None):
    from datetime import datetime, timezone
    now = base or datetime.now(timezone.utc)
    exp = datetime.strptime(date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
    return (exp.date() - now.date()).days


def future(days):
    from datetime import datetime, timezone, timedelta
    return (datetime.now(timezone.utc).date() + timedelta(days=days)).strftime('%Y-%m-%d')


# ============================================================ RDAP ==
check('RDAP حي محفوظ: google.com انتهاؤه 2028-09-14',
      ET.parse_rdap_expiry(RDAP_GOOGLE) == '2028-09-14',
      ET.parse_rdap_expiry(RDAP_GOOGLE))
check('RDAP حي محفوظ: example.com انتهاؤه 2027-08-13',
      ET.parse_rdap_expiry(RDAP_EXAMPLE) == '2027-08-13')
check('RDAP حي محفوظ: tuttosport.ly انتهاؤه 2027-10-26',
      ET.parse_rdap_expiry(RDAP_LY) == '2027-10-26')
_diff = {'events': [{'eventAction': 'registrar expiration', 'eventDate': '2030-01-01T00:00:00Z'},
                    {'eventAction': 'expiration', 'eventDate': '2029-05-05T00:00:00Z'}]}
check('RDAP: حدث expiration بيسبق registrar expiration لما يختلفوا',
      ET.parse_rdap_expiry(_diff) == '2029-05-05')
_only_reg = {'events': [{'eventAction': 'registrar expiration', 'eventDate': '2030-01-01T00:00:00Z'}]}
check('RDAP: registrar expiration بديل أخير لو الأساسي غايب',
      ET.parse_rdap_expiry(_only_reg) == '2030-01-01')
check('RDAP: مفيش حدث انتهاء = None (مش تاريخ متخترع)',
      ET.parse_rdap_expiry({'events': [{'eventAction': 'registration',
                                        'eventDate': '2020-01-01T00:00:00Z'}]}) is None)
check('RDAP: رد فاضي/مش قاموس = None',
      ET.parse_rdap_expiry({}) is None and ET.parse_rdap_expiry(None) is None
      and ET.parse_rdap_expiry({'events': []}) is None)
check('RDAP: تاريخ تالف = None',
      ET.parse_rdap_expiry({'events': [{'eventAction': 'expiration',
                                        'eventDate': 'مش تاريخ'}]}) is None)


def _opener_raising(exc):
    def op(req, timeout=None):
        raise exc
    return op


def _opener_returning(payload):
    import io

    class R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()
    def op(req, timeout=None):
        return R(json.dumps(payload).encode())
    return op


check('RDAP fetch: ‏404 = no-data (السجل معندوش الدومين)',
      ET.fetch_domain_expiry('x.com', opener=_opener_raising(
          urllib.error.HTTPError('u', 404, 'nf', {}, None))) == (None, 'no-data'))
check('RDAP fetch: فشل نقل = error',
      ET.fetch_domain_expiry('x.com', opener=_opener_raising(
          OSError('down'))) == (None, 'error'))
check('RDAP fetch: رد حقيقي بيتفك لحد ok',
      ET.fetch_domain_expiry('google.com', opener=_opener_returning(RDAP_GOOGLE))
      == ('2028-09-14', 'ok'))
check('RDAP fetch: رد من غير انتهاء = no-data',
      ET.fetch_domain_expiry('x.com', opener=_opener_returning({'events': []}))
      == (None, 'no-data'))

# ========================================================== الشهادة ==
_pem_path = os.path.join(ROOT, 'tests', 'samples', 'cert_example_com.pem')
_decoded = ssl._ssl._test_decode_cert(_pem_path)
check('شهادة حقيقية (crt.sh): notAfter بصيغة getpeercert نفسها',
      _decoded['notAfter'] == 'Dec 25 22:56:35 2026 GMT', _decoded['notAfter'])
check('تحليل notAfter الحقيقي → 2026-12-25',
      ET.parse_cert_notafter(_decoded['notAfter']) == '2026-12-25')
check('تحليل notAfter بيوم مسبوق بمسافة (Jan  1) بيشتغل',
      ET.parse_cert_notafter('Jan  1 00:00:00 2030 GMT') == '2030-01-01')
check('تحليل notAfter تالف/فاضي = None',
      ET.parse_cert_notafter('garbage') is None
      and ET.parse_cert_notafter('') is None
      and ET.parse_cert_notafter(None) is None)

# ==================================================== العتبات والمنطق ==
check('band_for: الحدود 31/30/14/8/7/0/سالب',
      ET.band_for(31) is None and ET.band_for(30) == 30
      and ET.band_for(15) == 30 and ET.band_for(14) == 14
      and ET.band_for(8) == 14 and ET.band_for(7) == 7
      and ET.band_for(0) == 7 and ET.band_for(-1) == 'expired')
check('evaluate: أول عبور 30 بيتنبّه وبيتخزن',
      ET.evaluate(25, None) == (30, 30))
check('evaluate: نفس المرحلة = صمت (مفيش سبام يومي)',
      ET.evaluate(24, 30) == (None, 30))
check('evaluate: عبور 14 بعد 30 بيتنبّه',
      ET.evaluate(10, 30) == (14, 14))
check('evaluate: عبور 7 بعد 14 بيتنبّه',
      ET.evaluate(5, 14) == (7, 7))
check('evaluate: الانتهاء بعد 7 بيتنبّه expired',
      ET.evaluate(-2, 7) == ('expired', 'expired'))
check('evaluate: منتهي واتنبّه عنه قبل كده = صمت',
      ET.evaluate(-5, 'expired') == (None, 'expired'))
check('evaluate: تجديد كامل بيعيد التسليح (last بيرجع None)',
      ET.evaluate(60, 7) == (None, None))
check('evaluate: تجديد جزئي بيرجع لمرحلة أخف (إعادة تسليح)',
      ET.evaluate(20, 7) == (None, 30))
check('evaluate: بره المراحل من الأول = صمت وNone',
      ET.evaluate(90, None) == (None, None))
check('days_left: موجب وسالب وNone',
      ET.days_left(future(10)) == 10 and ET.days_left(future(-3)) == -3
      and ET.days_left(None) is None and ET.days_left('x') is None)
check('ملف المتابعة: load/save هما دوال leak_track نفسها (إعادة استخدام)',
      ET.load_watch is LT.load_watch and ET.save_watch is LT.save_watch)

# ============================================================ التسجيل ==
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'expiry-watch.json')
    sp = os.path.join(td, 'status.txt')
    table = {'a.com': {'cert': (future(25), 'ok'), 'domain': (future(200), 'ok')},
             'b.com': {'cert': (future(100), 'ok'), 'domain': (None, 'no-data')}}
    n = ET.register('a.com,b.com', wp, sp, fetcher=fixed_fetcher(table))
    w = ET.load_watch(wp)
    check('register: دومينان اتسجلوا والملف اتكتب', n == 2 and len(w['watched']) == 2)
    check('register: last_alert الابتدائي = مرحلة اللحظة (25 يوم → 30)',
          w['watched']['a.com']['cert']['last_alert'] == 30
          and w['watched']['a.com']['cert']['expires'] == future(25))
    check('register: دومين بعيد (200 يوم) last_alert بتاعه None',
          w['watched']['a.com']['domain']['last_alert'] is None)
    check('register: RDAP من غير بيانات = expires None بصراحة',
          w['watched']['b.com']['domain']['expires'] is None)
    status_txt = open(sp, encoding='utf-8').read()
    check('register: ملف الحالة فيه الدومينات والتواريخ بالمصري',
          'a.com' in status_txt and future(25) in status_txt
          and 'فاضل 25 يوم' in status_txt and 'مش متاح' in status_txt)
    # إعادة تسجيل: since بيتحفظ + دومين تالت بيضاف والقديم بيضل
    table['c.com'] = {'cert': (future(9), 'ok'), 'domain': (future(9), 'ok')}
    since_a = w['watched']['a.com']['since']
    ET.register('c.com', wp, sp, fetcher=fixed_fetcher(table))
    w2 = ET.load_watch(wp)
    check('register: إعادة التسجيل بتحفظ القديم وsince بتاعه',
          len(w2['watched']) == 3 and w2['watched']['a.com']['since'] == since_a)
    # جلب فاشل وقت إعادة التسجيل: آخر تاريخ معروف بيتحفظ مش بيتمسح
    table['a.com'] = {'cert': (None, 'error'), 'domain': (future(190), 'ok')}
    ET.register('a.com', wp, sp, fetcher=fixed_fetcher(table))
    w3 = ET.load_watch(wp)
    check('register: فشل جلب بيحفظ آخر تاريخ معروف (مش بيمسحه)',
          w3['watched']['a.com']['cert']['expires'] == future(25))

# ============================================================== الفحص ==
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'expiry-watch.json')
    out = os.path.join(td, 'out')
    base = {'version': 1, 'updated': '',
            'watched': {'a.com': {'since': '2026-01-01T00:00:00Z', 'updated': '',
                                  'cert': {'expires': future(40), 'last_alert': None},
                                  'domain': {'expires': future(40), 'last_alert': None}}}}
    ET.save_watch(wp, base)
    t1 = {'a.com': {'cert': (future(25), 'ok'), 'domain': (future(25), 'ok')}}
    n = ET.check(wp, out, fetcher=fixed_fetcher(t1))
    alerts = open(os.path.join(out, 'alerts.txt'), encoding='utf-8').read()
    check('check: عبور 30 للنوعين = تنبيهان', n == 2)
    check('check: نص التنبيه فيه الدومين والتاريخ والأيام',
          'a.com' in alerts and future(25) in alerts and '25 يوم' in alerts
          and 'الشهادة' in alerts and 'تسجيل الدومين' in alerts)
    w = ET.load_watch(os.path.join(out, 'expiry-watch.json'))
    check('check: last_alert اتحدّث لـ 30 في الملف الجديد',
          w['watched']['a.com']['cert']['last_alert'] == 30
          and w['watched']['a.com']['domain']['last_alert'] == 30)
    # نفس الحالة تاني: صمت كامل
    wp2 = os.path.join(out, 'expiry-watch.json')
    out2 = os.path.join(td, 'out2')
    n2 = ET.check(wp2, out2, fetcher=fixed_fetcher(t1))
    check('check: نفس المرحلة تاني يوم = صفر تنبيهات (مفيش سبام)',
          n2 == 0 and open(os.path.join(out2, 'alerts.txt'), encoding='utf-8').read() == '')
    # عبور 7 وبعدين الانتهاء
    t2 = {'a.com': {'cert': (future(5), 'ok'), 'domain': (future(12), 'ok')}}
    n3 = ET.check(wp2, out2, fetcher=fixed_fetcher(t2))
    check('check: عبور 7 للشهادة و14 للدومين = تنبيهان', n3 == 2)
    wp3 = os.path.join(out2, 'expiry-watch.json')
    t3 = {'a.com': {'cert': (future(-2), 'ok'), 'domain': (future(12), 'ok')}}
    n4 = ET.check(wp3, out2, fetcher=fixed_fetcher(t3))
    alerts4 = open(os.path.join(out2, 'alerts.txt'), encoding='utf-8').read()
    check('check: انتهاء الشهادة = تنبيه واحد بصياغة «انتهت»',
          n4 == 1 and 'انتهت' in alerts4)
    # فشل الجلب: الأساس زي ما هو ومفيش تنبيه
    wp4 = os.path.join(out2, 'expiry-watch.json')
    before = open(wp4, encoding='utf-8').read()
    t_err = {'a.com': {'cert': (None, 'error'), 'domain': (None, 'no-data')}}
    n5 = ET.check(wp4, out2, fetcher=fixed_fetcher(t_err))
    w5 = ET.load_watch(os.path.join(out2, 'expiry-watch.json'))
    check('check: فشل/غياب بيانات = صفر تنبيهات والأساس محفوظ',
          n5 == 0 and w5['watched']['a.com']['cert']['expires'] == future(-2))
    # تجديد بعد تنبيه 7: إعادة تسليح وبعدين عبور جديد بيتنبّه
    wp5 = os.path.join(out2, 'expiry-watch.json')
    t_renew = {'a.com': {'cert': (future(80), 'ok'), 'domain': (future(80), 'ok')}}
    n6 = ET.check(wp5, out2, fetcher=fixed_fetcher(t_renew))
    w6 = ET.load_watch(os.path.join(out2, 'expiry-watch.json'))
    check('check: تجديد بعد الانتهاء = صمت وإعادة تسليح (last ‏None)',
          n6 == 0 and w6['watched']['a.com']['cert']['last_alert'] is None)
    wp6 = os.path.join(out2, 'expiry-watch.json')
    n7 = ET.check(wp6, out2, fetcher=fixed_fetcher(t1))
    check('check: بعد إعادة التسليح عبور 30 بيتنبّه من جديد', n7 == 2)

# ============================================================== البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod19', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, dispatched = [], []

    def rec_send(chat_id, text, kb=None):
        sent.append((chat_id, text, kb))
    B.send = rec_send
    B.edit = lambda *a, **k: None
    B.answer_cb = lambda *a, **k: None
    B.dispatch = lambda tool, target, c, u: (dispatched.append((tool, target)) or (7, None))

    # ---- تحليل القائمة --
    p = B.clean_expiry_target('example.com\nwww.test.org, https://foo.bar.io/x')
    check('قائمة الانتهاء: سطور وفواصل وتنضيف https والمسارات',
          p and p['domains'] == ['example.com', 'www.test.org', 'foo.bar.io']
          and p['target'] == 'example.com,www.test.org,foo.bar.io')
    p = B.clean_expiry_target('example.com, example.com, مش دومين!!')
    check('قائمة الانتهاء: تكرار بيتلغي وغلط بيتحط في bad',
          p and p['domains'] == ['example.com'] and p['bad'] == ['مش دومين!!'])
    p = B.clean_expiry_target('\n'.join('d%d.com' % i for i in range(21)))
    check('قائمة الانتهاء: 21 دومين = too_many (الحد 20)',
          p and p['too_many'] and len(p['domains']) == 21)
    p = B.clean_expiry_target('\n'.join('d%d.com' % i for i in range(20)))
    check('قائمة الانتهاء: 20 دومين بالظبط تعدي',
          p and not p['too_many'] and len(p['domains']) == 20)
    check('قائمة الانتهاء: فاضي/كله غلط = None',
          B.clean_expiry_target('') is None
          and B.clean_expiry_target('مش دومين!!') is None)
    check('قائمة الانتهاء: بادئة track في الهدف بس',
          B.clean_expiry_target('a.com', track=True)['target'] == 'track:a.com')

    # ---- تحليل RDAP في البوت على العينات الحقيقية نفسها --
    check('بوت: RDAP google.com → 2028-09-14', B._expiry_rdap_parse(RDAP_GOOGLE) == '2028-09-14')
    check('بوت: RDAP tuttosport.ly → 2027-10-26', B._expiry_rdap_parse(RDAP_LY) == '2027-10-26')
    check('بوت: RDAP من غير انتهاء = None', B._expiry_rdap_parse({'events': []}) is None)

    # ---- الحالة الفورية بتركيب بدائل --
    st = B.expiry_status('x.com',
                         fetch_cert=lambda d: (future(15), 'ok'),
                         fetch_rdap=lambda d: (None, 'no-data'))
    txt = B._expiry_format_status(st)
    check('حالة فورية: شهادة بتاريخ + تسجيل «مش متاح» بصراحة',
          'فاضل 15 يوم' in txt and future(15) in txt and 'مش متاح' in txt)
    st = B.expiry_status('x.com',
                         fetch_cert=lambda d: (None, 'error'),
                         fetch_rdap=lambda d: (future(-1), 'ok'))
    txt = B._expiry_format_status(st)
    check('حالة فورية: شهادة «تعذّر» + تسجيل منتهي بيتصاغوا صح',
          'تعذّر جلبها' in txt and 'انتهت يوم' in txt)

    # ---- بوابة الاعتماد --
    sent.clear(); dispatched.clear()
    B.start_expiry_scan(CHAT, OWNER, 'example.com')
    check('بوابة الاعتماد: دومين مش معتمد = مفيش dispatch وشرح /approve',
          not dispatched and sent and 'مش معتمدة' in sent[-1][1]
          and '/approve' in sent[-1][1])
    B.save_approval('example.com', OWNER)
    B.start_expiry_scan(CHAT, OWNER, 'example.com')
    check('بوابة الاعتماد: بعد الاعتماد التشغيل بيتبعت (expiry)',
          dispatched == [('expiry', 'example.com')])
    dispatched.clear()
    B.start_expiry_scan(CHAT, OWNER, 'track:example.com')
    check('بوابة الاعتماد: بادئة track بتفضل لاصقة في هدف التتبّع',
          dispatched == [('expiry', 'track:example.com')])
    sent.clear(); dispatched.clear()
    B.start_expiry_scan(CHAT, OWNER, 'example.com,other.com')
    check('بوابة الاعتماد: دومين واحد مش معتمد بيوقف القائمة كلها',
          not dispatched and 'other.com' in sent[-1][1])

    # ---- أمر /expiry --
    B.expiry_cert_date = lambda d: (future(40), 'ok')
    B.expiry_rdap_date = lambda d: (future(300), 'ok')
    sent.clear()
    B.handle_command(CHAT, OWNER, '/expiry example.com')
    joined = '\n'.join(s[1] for s in sent)
    check('أمر /expiry: فحص فوري في الرسالة (شهادة + تسجيل + أيام)',
          'example.com' in joined and 'فاضل 40 يوم' in joined
          and 'فاضل 300 يوم' in joined and 'RDAP' in joined)
    sent.clear()
    B.handle_command(CHAT, OWNER, '/expiry')
    check('أمر /expiry من غير هدف: شرح الاستخدام + track',
          sent and '/expiry track' in sent[-1][1])
    sent.clear()
    B.handle_command(CHAT, OWNER, '/expiry مش-دومين!!')
    check('أمر /expiry بهدف تالف: شرح الاستخدام مش نتيجة وهمية',
          sent and 'استخدمها كده' in sent[-1][1])
    sent.clear(); dispatched.clear()
    B.handle_command(CHAT, OWNER, '/expiry track example.com')
    check('أمر /expiry track: بيروح لبوابة الاعتماد والتشغيل',
          dispatched == [('expiry', 'track:example.com')])

    # ---- أزرار التأكيد والتتبّع --
    cbs = [b['callback_data'] for row in B.confirm_kb('expiry')['inline_keyboard'] for b in row]
    check('لوحة تأكيد الانتهاء فيها cfm وcfmx وcx',
          'cfm' in cbs and 'cfmx' in cbs and 'cx' in cbs)
    started = []
    B.start_expiry_scan = lambda c, u, tgt: started.append(tgt)
    B.sessions[OWNER] = {'await': 'confirm', 'mode': 'expiry', 'target': 'example.com'}
    cb = {'id': 'q', 'data': 'cfmx', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 1}}
    B.handle_callback(cb)
    check('cfmx: بيضيف track: وبيشغّل وضع الانتهاء',
          started == ['track:example.com'] and OWNER not in B.sessions)
    B.sessions[OWNER] = {'await': 'confirm', 'mode': 'expiry', 'target': 'example.com'}
    cb['data'] = 'cfm'
    B.handle_callback(cb)
    check('cfm: وضع الانتهاء بيتشغل من غير بادئة',
          started[-1] == 'example.com')

    # ---- الربط العام --
    check('الربط: البطاقة كاملة والوضع في قسم المراقبة',
          'expiry' in B.MODE_CARD and B.MODE_SECTION.get('expiry') == 'watch'
          and any(k == 'tool' and v == 'expiry' for _l, (k, v) in B.SEC_ACT['watch']))
    check('الربط: /expiry في نص المساعدة', '/expiry' in B.HELP)

# ========================================================== الـ workflows ==
scan_yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
check('scan.yml: وظيفة expiry مخصصة بشرط tool == expiry',
      '  expiry:' in scan_yml and "inputs.tool == 'expiry'" in scan_yml)
check('scan.yml: الوظيفة العامة بتستبعد expiry',
      "inputs.tool != 'expiry'" in scan_yml)
# v20 adaptation (documented in TESTS-V20.md): 'lookalike' joined the
# tool description when its dedicated job was added the same way.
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
# v74 adaptation (AUDIT-V74.md): وصف الأدوات الحي بيعدّ كل
# الأدوات بس مش بنفس الترتيب المتجاور القديم (دخلت أدوات
# v46–v70 بين docwatch وwatch) — الفحص بقى على سطر الوصف نفسه.
check('scan.yml: وصف الأدوات بيذكر expiry', 'expiry' in next(l for l in scan_yml.splitlines() if 'description: recon' in l))
check('scan.yml: تسجيل الأساس expiry-watch.json على intel-data',
      'expiry_track.py register' in scan_yml and 'expiry-watch.json' in scan_yml
      and 'HEAD:intel-data' in scan_yml)
check('scan.yml: تحقق قائمة الانتهاء بسقف 20 ({0,19})',
      '{0,19}' in scan_yml and 'track:' in scan_yml)
ec = open(os.path.join(ROOT, '.github', 'workflows', 'expirycheck.yml'), encoding='utf-8').read()
check('expirycheck.yml: جدول يومي 17 6 * * *', 'cron: "17 6 * * *"' in ec)
check('expirycheck.yml: بيشغّل expiry_track.py check وبيحفظ الأساس',
      'expiry_track.py check' in ec and 'expiry-watch.json' in ec
      and 'HEAD:intel-data' in ec)
check('expirycheck.yml: التنبيه لما alerts.txt فيه محتوى بس وللمالك',
      '-s out/alerts.txt' in ec and 'OWNER_CHAT_ID' in ec)
try:
    import yaml
    d1 = yaml.safe_load(scan_yml)
    d2 = yaml.safe_load(ec)
    check('الـ workflows YAML سليم والوظائف موجودة',
          'expiry' in d1['jobs'] and 'expirycheck' in d2['jobs'])
except ImportError:
    check('الـ workflows YAML سليم والوظائف موجودة', 'expiry:' in scan_yml and 'expirycheck:' in ec)

print()
if FAIL:
    print('اختبارات v19: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v19: كلها عدّت ✅')
