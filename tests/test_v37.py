#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v37 — «رادار المستندات» (/docwatch + docwatch-weekly.yml).

طلب المالك: تنبيهات بمستندات علنية جديدة مفهرسة فيها اسمه
هو نفسه أو إيميلاته أو أرقامه — بيبعت معرّفاته بنفسه (لحد
5 صيغ اسم و10 إيميلات و10 أرقام)، التسجيل بيزرع خط الأساس
من المستندات الحالية بصمت، والمشغّل الأسبوعي بينبّه عن
الجديد بس — بالعنوان والمصدر والتاريخ والرابط فقط: محتوى
أي مستند مش بيتفتح أبدًا.

حالة المصادر الحية (موثقة في TESTS-V37.md): archive.org
advancedsearch متوثق حي من بيئة البناء (200 + JSON حقيقي
محفوظ في العينات — docwatch_archive_search.json رد فعلي
لاستعلام "john smith"، واتعمل استعلام بصيغة إيميل كمان
ورد 200). Google Books رد حي 429 حصة مستنفدة (محفوظ)،
وCommon Crawl CDX رد 504 على استعلام النطاق (محفوظ) وهو
فهرس روابط من غير بحث محتوى أصلًا، وBing صفحة هيكل JS
بصفر روابط قابلة للتحليل، وScribd حائط captcha، وSlideShare
تحويل 308. DuckDuckGo Lite بيرد صفحة التحدي الحقيقية من
v31 هنا، فعينة نتائج المستندات مبنية على مخططه الموثق
ومعلّمة كده.

التشغيل:  python3 tests/test_v37.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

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
    with open(os.path.join(SAMPLES, name), encoding='utf-8') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
os.environ['SCAN_KEY'] = 'test-scan-key-37'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
DT = load('doc_track', 'scanner/doc_track.py')

NAME = 'Sameh Mokhtar'
EMAIL = 'owner@example.com'
PHONE = '+201012345678'
TARGET = 'docs:n:%s|e:%s|p:%s' % (NAME, EMAIL, PHONE)
ARCH = sample('docwatch_archive_search.json')
DDG = sample('docwatch_ddg_results.html')
DDG_CHALLENGE = sample('namewatch_ddg_challenge.html')
GBOOKS_429 = sample('docwatch_gbooks_429.json')
CC_504 = sample('docwatch_cc_cdx_504.txt')

# ================================================= الهدف القانوني ==
ents = DT.parse_target(TARGET)
check('الهدف: docs: مختلط (اسم/إيميل/رقم) بيتفك بأنواعه والإيميل بيتطبّع حروف صغيرة',
      ents == [{'kind': 'name', 'value': NAME, 'key': 'n:%s' % NAME},
               {'kind': 'email', 'value': EMAIL, 'key': 'e:%s' % EMAIL},
               {'kind': 'phone', 'value': PHONE, 'key': 'p:%s' % PHONE}]
      and DT.parse_target('docs:e:Owner@Example.com')
      == [{'kind': 'email', 'value': EMAIL, 'key': 'e:%s' % EMAIL}])
check('الهدف: صيغ فاسدة بتترفض (من غير بادئة/فاضي/نوع مجهول/قيمة غلط/تكرار بعد التطبيع)',
      DT.parse_target('') is None
      and DT.parse_target(EMAIL) is None
      and DT.parse_target('docs:') is None
      and DT.parse_target('docs:x:abc') is None
      and DT.parse_target('docs:e:not-an-email') is None
      and DT.parse_target('docs:p:010123') is None
      and DT.parse_target('docs:n:a') is None
      and DT.parse_target('docs:e:%s|e:%s' % (EMAIL, EMAIL.upper())) is None
      and DT.parse_target('ids:%s' % EMAIL) is None)
many_names = 'docs:' + '|'.join('n:Name Number %d' % i for i in range(6))
many_emails = 'docs:' + '|'.join('e:u%d@ex.co' % i for i in range(11))
many_phones = 'docs:' + '|'.join('p:+2010000000%02d' % i for i in range(11))
check('الهدف: سقوف 5 أسماء و10 إيميلات و10 أرقام بتفرض نفسها',
      DT.parse_target(many_names) is None
      and DT.parse_target(many_emails) is None
      and DT.parse_target(many_phones) is None
      and len(DT.parse_target('docs:' + '|'.join(
          'n:Name %d' % i for i in range(5)))) == 5)

# ================================================= بارسر archive.org ====
docs = DT.parse_archive(json.loads(ARCH))
check('archive: العينة الحقيقية الملتقطة بتتحلل لـ 3 مستندات (numFound 2055 في الرد الأصلي)',
      len(docs) == 3, len(docs))
check('archive: الرابط القانوني /details/<id> والتاريخ بيتطبّع من publicdate والمصدر archive.org',
      docs[0]['id'] == 'gov.uscourts.mowb.346670'
      and docs[0]['url'] == 'https://archive.org/details/gov.uscourts.mowb.346670'
      and docs[0]['date'] == '2018-10-05'
      and docs[0]['source'] == 'archive.org'
      and docs[0]['title'] == 'John Smith McCallister')
check('archive: مخطط فاسد (مش قاموس/response ناقص/docs مش قائمة) = None صريح (فشل مصدر مش صفر)',
      DT.parse_archive(None) is None and DT.parse_archive([]) is None
      and DT.parse_archive({'response': {}}) is None
      and DT.parse_archive({'response': {'docs': 'x'}}) is None)
check('archive: رد سليم فاضي (docs فاضية) = قائمة فاضية مش فشل',
      DT.parse_archive({'response': {'numFound': 0, 'docs': []}}) == [])

# ============================================ جلب archive.org ======
got, st = DT.fetch_archive(EMAIL, opener=lambda u: (200, ARCH),
                           sleeper=lambda s: None, clock=lambda: 1000.0)
check('archive fetch: الرد الحقيقي بيتحلل ok بـ 3 مستندات',
      st == 'ok' and len(got) == 3)
got2, st2 = DT.fetch_archive(EMAIL, opener=lambda u: (500, 'err'),
                             sleeper=lambda s: None, clock=lambda: 1000.0)
check('archive fetch: خطأ خادم 500 = فشل مصدر صريح (مش قائمة فاضية كاذبة)',
      st2 == 'error' and got2 is None)
got3, st3 = DT.fetch_archive(EMAIL, opener=lambda u: (200, '<html>nope'),
                             sleeper=lambda s: None, clock=lambda: 1000.0)
check('archive fetch: رد 200 مش JSON = فشل مصدر (مش صفر مستندات)',
      st3 == 'error' and got3 is None)
seen_urls = []
DT._last_archive_ts[0] = 0.0
DT.fetch_archive(EMAIL, opener=lambda u: (seen_urls.append(u)
                                          or (200, '{"response":{"docs":[]}}')),
                 sleeper=lambda s: None, clock=lambda: 5.0)
check('archive fetch: الاستعلام بيتبني على advancedsearch بعبارة مقصورة على mediatype:texts',
      len(seen_urls) == 1 and 'archive.org/advancedsearch.php' in seen_urls[0]
      and 'mediatype' in seen_urls[0], seen_urls)
pace_sleeps = []
DT._last_archive_ts[0] = 0.0
DT.fetch_archive(EMAIL, opener=lambda u: (200, '{"response":{"docs":[]}}'),
                 sleeper=pace_sleeps.append, clock=lambda: 0.5)
check('archive fetch: الإيقاع بيفرض فجوة بين الطلبات',
      pace_sleeps and pace_sleeps[0] >= 0.5, pace_sleeps)

# ============================================ تطبيع الهوية/التكرار ====
check('canon_url: المضيف بيصغّر وwww. والمنفذ الافتراضي والشرطة الأخيرة والـ fragment والتتبع بيتلغوا',
      DT.canon_url('HTTPS://WWW.Example.ORG:443/docs/a.pdf/?utm_source=x#frag')
      == 'https://example.org/docs/a.pdf'
      and DT.canon_url('http://example.org:80/a.PDF') == 'http://example.org/a.PDF')
d1 = {'id': '1', 'title': 'Quarterly Report 2026', 'url': 'https://archive.org/details/abc',
      'source': 'archive.org', 'date': '2026-11-01'}
d2 = {'id': '2', 'title': 'Quarterly Report 2026!', 'url': 'https://files.example.org/report.pdf',
      'source': 'ddgdocs', 'date': '2026-11-01'}
d3 = {'id': '3', 'title': 'Something Else Entirely', 'url': 'https://www.files.example.org/report.pdf/',
      'source': 'ddgdocs', 'date': ''}
check('هوية المستند: نفس العنوان المطبّع + نفس التاريخ من مصدر تاني = نفس المستند (مفتاح عنوان مشترك)',
      bool(DT.item_keys(d1) & DT.item_keys(d2))
      and not (DT.item_keys(d1) & DT.item_keys(d3)))
check('هوية المستند: نفس الرابط بعد التطبيع (www/شرطة أخيرة) = نفس المستند',
      'url:https://files.example.org/report.pdf' in DT.item_keys(d3))

# ================================================= بارسر وجلب DDG ====
ddg = DT.parse_ddg_docs(DDG)
check('DDG: صفحة النتائج (مبنية على المخطط الموثق) بتتحلل لمستندين بس — الـ html اتفلتر والتكرار اتلغى',
      len(ddg) == 2
      and ddg[0]['url'] == 'https://files.example.org/reports/leaked-list.pdf'
      and ddg[0]['source'] == 'ddgdocs'
      and ddg[1]['url'] == 'https://docs.example.net/staff/contacts.docx')
got4, st4 = DT.fetch_ddg_docs(EMAIL, opener=lambda u: (202, DDG_CHALLENGE))
check('DDG fetch: صفحة التحدي الحقيقية الملتقطة (202) = فشل مصدر صريح',
      st4 == 'error' and got4 is None)
got5, st5 = DT.fetch_ddg_docs(EMAIL, opener=lambda u: (200, DDG))
check('DDG fetch: صفحة نتائج 200 سليمة = ok بمستندين',
      st5 == 'ok' and len(got5) == 2)

# ================================================= دمج المصادر ====
def opener_both(url):
    if 'archive.org' in url:
        return 200, ARCH
    return 200, DDG


E_EMAIL = {'kind': 'email', 'value': EMAIL, 'key': 'e:%s' % EMAIL}
res = DT.query_identifier(E_EMAIL, opener=opener_both)
check('الدمج: مستندات المصدرين بتتجمع (3 archive + 2 ddg) من غير تكرار هوية',
      res['status'] == 'ok'
      and res['sources'] == {'archive': 'ok', 'ddgdocs': 'ok'}
      and len(res['docs']) == 5
      and len({DT.canon_url(d['url']) for d in res['docs']}) == 5)
res_fail = DT.query_identifier(E_EMAIL, opener=lambda u: (503, 'down'))
check('الدمج: فشل كل المصادر = status error صريح (مش صفر مستندات)',
      res_fail['status'] == 'error' and res_fail['docs'] == [])
asked = []


def opener_phone(url):
    asked.append(url)
    if 'archive.org' in url:
        return 200, '{"response":{"numFound":0,"docs":[]}}'
    return 503, 'down'


E_PHONE = {'kind': 'phone', 'value': PHONE, 'key': 'p:%s' % PHONE}
res_ph = DT.query_identifier(E_PHONE, opener=opener_phone)
arch_urls = [u for u in asked if 'archive.org' in u]
check('الرقم: بيتسأل بصيغتين (بالـ + ومن غيرها) في archive.org',
      res_ph['status'] == 'ok' and len(arch_urls) == 2
      and any('%2B201012345678' in u for u in arch_urls)
      and any('201012345678' in u for u in arch_urls), arch_urls)

# ============================ ممنوع فتح المحتوى (قاعدة الخاصية) ====
fetched = []


def opener_rec(url):
    fetched.append(url)
    if 'archive.org' in url:
        return 200, ARCH
    return 200, DDG


DT.query_identifier(E_EMAIL, opener=opener_rec)
check('قاعدة المحتوى: كل الطلبات الصادرة لنقط بحث بس (advancedsearch / DDG lite) — مفيش ولا طلب لرابط مستند أو /details/',
      bool(fetched)
      and all(('archive.org/advancedsearch.php' in u)
              or ('lite.duckduckgo.com' in u) for u in fetched)
      and not any('/details/' in u or 'files.example.org' in u
                  or 'docs.example.net' in u for u in fetched),
      fetched)
src_dt = open(os.path.join(ROOT, 'scanner', 'doc_track.py'),
              encoding='utf-8').read()
check('قاعدة المحتوى في الكود: مفيش عميل لـ Google Books ولا Common Crawl ولا Scribd ولا SlideShare',
      'googleapis.com/books' not in src_dt
      and 'index.commoncrawl.org' not in src_dt
      and 'scribd.com/search' not in src_dt
      and 'slideshare.net/search' not in src_dt)
check('توثيق الرفض الحي: رد Google Books الحقيقي الملتقط بيقول Quota exceeded ورد Common Crawl صفحة 504',
      'Quota exceeded' in GBOOKS_429 and '504' in CC_504)

# ============================================ التسجيل وزرع الأساس ====
def doc(i, title=None, url=None, source='archive.org', date='2026-11-20'):
    return {'id': str(i), 'title': title if title is not None else 'Doc %s' % i,
            'url': url or ('https://archive.org/details/%s' % i),
            'source': source, 'date': date}


def fake_fetcher(mapping):
    def f(entry):
        r = mapping[entry['key']]
        if r == 'error':
            return {'status': 'error', 'docs': [],
                    'sources': {'archive': 'error', 'ddgdocs': 'error'}}
        return {'status': 'ok', 'docs': r,
                'sources': {'archive': 'ok', 'ddgdocs': 'error'}}
    return f


with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'doc-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    base = {'n:%s' % NAME: [doc('aa'), doc('bb')],
            'e:%s' % EMAIL: [],
            'p:%s' % PHONE: [doc('cc')]}
    n = DT.register(TARGET, wp, stp, fetcher=fake_fetcher(base))
    w = DT.load_watch(wp)
    status = open(stp, encoding='utf-8').read()
    check('تسجيل: 3 معرّفات اتسجلت والأساس اتزرع من المستندات الحالية (2 + صفر + 1)',
          n == 3 and len(w['watched']['n:%s' % NAME]['items']) == 2
          and w['watched']['e:%s' % EMAIL]['items'] == []
          and len(w['watched']['p:%s' % PHONE]['items']) == 1
          and w['watched']['n:%s' % NAME]['seeded'] is True)
    check('تسجيل: الأساس بيحفظ بيانات وصفية بس (id/title/url/source/date — مفيش أي محتوى)',
          all(set(i) == {'id', 'title', 'url', 'source', 'date'}
              for e in w['watched'].values() for i in e['items']))
    check('تسجيل: رسالة الحالة في الرسالة نفسها — العدد لكل معرّف وميعاد السبت ونطاق الصدق وقاعدة المحتوى وحالة Google Books',
          'اتسجل رادار المستندات' in status
          and '2 مستند علني حالي' in status
          and '09:07' in status and 'مش ضمان تغطية الويب كله' in status
          and 'عمره ما بيفتح محتوى' in status
          and 'مش مفعّلة' in status
          and 'مش إثبات إنك عملت' in status)
    since_nm = w['watched']['n:%s' % NAME]['since']
    DT.register('docs:n:%s' % NAME, wp, stp, fetcher=fake_fetcher(base))
    w2 = DT.load_watch(wp)
    check('إعادة تسجيل: استبدال كامل (الإيميل والرقم اتشالوا) وsince القديمة محفوظة',
          sorted(w2['watched']) == ['n:%s' % NAME]
          and w2['watched']['n:%s' % NAME]['since'] == since_nm)
    try:
        DT.register('docs:', wp, stp, fetcher=fake_fetcher(base))
        raised = False
    except ValueError:
        raised = True
    check('تسجيل بهدف فاسد: ValueError والملف القديم سليم',
          raised and sorted(DT.load_watch(wp)['watched']) == ['n:%s' % NAME])

    wp2 = os.path.join(td, 'dw2.json')
    DT.register('docs:p:%s' % PHONE, wp2, stp,
                fetcher=fake_fetcher({'p:%s' % PHONE: 'error'}))
    w3 = DT.load_watch(wp2)
    check('زرع فاشل: المعرّف بيتحفظ seeded=False من غير أي مستندات (حماية من سيل كاذب)',
          w3['watched']['p:%s' % PHONE]['seeded'] is False
          and w3['watched']['p:%s' % PHONE]['items'] == [])
    n_new = DT.check(wp2, outd, fetcher=fake_fetcher(
        {'p:%s' % PHONE: [doc('dd')]}))
    w4 = DT.load_watch(os.path.join(outd, 'doc-watch.json'))
    alerts_seed = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('أول check ناجح لمعرّف متزرعش: زرع صامت — صفر تنبيهات والأساس بقى المستند الحالي',
          n_new == 0 and alerts_seed == ''
          and w4['watched']['p:%s' % PHONE]['seeded'] is True
          and [i['id'] for i in w4['watched']['p:%s' % PHONE]['items']] == ['dd'])

# ================================================= فحص أسبوعي ======
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'doc-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    KEY = 'e:%s' % EMAIL
    DT.register('docs:e:%s' % EMAIL, wp, stp, fetcher=fake_fetcher(
        {KEY: [doc('aa', title='Quarterly Report 2026', date='2026-11-01')]}))
    n0 = DT.check(wp, outd, fetcher=fake_fetcher(
        {KEY: [doc('aa', title='Quarterly Report 2026', date='2026-11-01')]}))
    check('check هادي: مفيش جديد = صفر وملف تنبيهات فاضي (صمت)',
          n0 == 0 and open(os.path.join(outd, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    # نفس المستند برابط تاني وعنوان مطابق من مصدر تاني: مش جديد
    twin = {'id': 'x1', 'title': 'Quarterly Report 2026!',
            'url': 'https://files.example.org/report.pdf',
            'source': 'ddgdocs', 'date': '2026-11-01'}
    n_twin = DT.check(os.path.join(outd, 'doc-watch.json'), outd,
                      fetcher=fake_fetcher({KEY: [
                          doc('aa', title='Quarterly Report 2026',
                              date='2026-11-01'), twin]}))
    check('check: نفس المستند بعنوان مطبّع مطابق + نفس التاريخ من مصدر تاني مش بيتنبّه عنه (إلغاء تكرار بالعنوان)',
          n_twin == 0 and open(os.path.join(outd, 'alerts.txt'),
                               encoding='utf-8').read() == '')
    newdoc = doc('zz', title='Fresh Upload 2026', date='2026-11-28')
    n1 = DT.check(os.path.join(outd, 'doc-watch.json'), outd,
                  fetcher=fake_fetcher({KEY: [
                      doc('aa', title='Quarterly Report 2026',
                          date='2026-11-01'), newdoc]}))
    alerts = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('check بجديد: تنبيه واحد فيه المعرّف والعنوان والمصدر والتاريخ والرابط ونفي إثبات الغلط',
          n1 == 1 and 'مستند جديد مفهرس ظهر فيه' in alerts and EMAIL in alerts
          and 'Fresh Upload 2026' in alerts and 'archive.org' in alerts
          and '2026-11-28' in alerts
          and 'https://archive.org/details/zz' in alerts
          and 'مش إثبات غلط' in alerts
          and 'مبيفتحش محتوى المستندات' in alerts)
    w5 = DT.load_watch(os.path.join(outd, 'doc-watch.json'))
    check('check بجديد: الأساس بقى اتحاد القديم والجديد (مفيش تنبيه متكرر)',
          sorted(i['id'] for i in w5['watched'][KEY]['items']) == ['aa', 'zz'])
    before = json.dumps(w5['watched'][KEY], sort_keys=True)
    n2 = DT.check(os.path.join(outd, 'doc-watch.json'), outd,
                  fetcher=fake_fetcher({KEY: 'error'}))
    w6 = DT.load_watch(os.path.join(outd, 'doc-watch.json'))
    check('check بمصادر فاشلة: صفر تنبيهات وأساس المعرّف متغيرش بالحرف',
          n2 == 0
          and json.dumps(w6['watched'][KEY], sort_keys=True) == before)
    many = [doc('aa', title='Quarterly Report 2026', date='2026-11-01'),
            doc('zz', title='Fresh Upload 2026', date='2026-11-28')] + [
        doc('n%02d' % i, title='Bulk Doc %02d' % i) for i in range(12)]
    n3 = DT.check(os.path.join(outd, 'doc-watch.json'), outd,
                  fetcher=fake_fetcher({KEY: many}))
    alerts3 = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('سقف التنبيه: 12 جديدة — الإجمالي 12 والمعروض 10 روابط + سطر «وكمان 2»',
          n3 == 12 and alerts3.count('https://archive.org/details/n') == 10
          and 'وكمان 2 مستند جديد' in alerts3)
    rc = DT.main(['doc_track.py', 'status',
                  os.path.join(outd, 'doc-watch.json')])
    check('CLI status: بيعدّي وبيطبع JSON بالحالة', rc == 0)

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b37.db')
    B = load('botmod37', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, dispatched = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda *a, **k: None
    answered = []
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.dispatch = lambda tool, target, c, u: (dispatched.append((tool, target))
                                             or (7, None))

    def reset():
        sent.clear(); dispatched.clear(); answered.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    p = B.clean_docwatch_target('Sameh Mokhtar\nOwner@Example.com\n01012345678\nowner@example.com\n')
    check('تنضيف المعرّفات: اسم وإيميل (بيتطبّع) ورقم مصري (بيتحول دولي) والتكرار بيتلغي والهدف docs: بدخلات مصنفة',
          p is not None
          and p['target'] == TARGET
          and p['entries'] == [('اسم', NAME), ('إيميل', EMAIL), ('رقم', PHONE)]
          and p['too_many'] is False and p['bad'] == [], p)
    p2 = B.clean_docwatch_target('???\n%s' % EMAIL)
    check('تنضيف المعرّفات: مدخل رمزي من غير حروف بيتحط في bad ومبيتصنفش اسم، والباقي بيعدّي',
          p2 is not None and p2['entries'] == [('إيميل', EMAIL)]
          and p2['bad'] == ['???'])
    p3 = B.clean_docwatch_target('\n'.join('u%d@ex.co' % i for i in range(12)))
    check('تنضيف المعرّفات: 12 إيميل — بيتاخد 10 بس وعلم too_many بيترفع',
          p3 is not None and len(p3['entries']) == 10 and p3['too_many'] is True)
    p4 = B.clean_docwatch_target('\n'.join('Name %d' % i for i in range(7)))
    check('تنضيف المعرّفات: 7 أسماء — بيتاخد 5 بس وعلم too_many بيترفع',
          p4 is not None and len(p4['entries']) == 5 and p4['too_many'] is True)
    check('تنضيف المعرّفات: فاضي/كله فاسد = None',
          B.clean_docwatch_target('') is None
          and B.clean_docwatch_target('???') is None)
    check('target_label: رادار المستندات بيبعدّ المعرّفات بس (مش بيطبعها)',
          B.target_label('docwatch', TARGET) == 'رادار المستندات (3 معرّف)')

    reset()
    B.handle_command(CHAT, OWNER, '/docwatch')
    check('/docwatch: العرض بيشرح المفهوم والسقوف والمصادر وقاعدة المحتوى ونطاق الصدق وحالة Google Books، والجلسة مستنية المعرّفات',
          bool(sent) and 'رادار المستندات' in sent[-1][1]
          and 'archive.org' in sent[-1][1] and 'مش مفعّلة' in sent[-1][1]
          and 'عمره ما بيفتح محتوى المستندات' in sent[-1][1]
          and 'مش ضمان تغطية الويب كله' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'docids'
          and dispatched == [])
    B.handle_message(CHAT, OWNER, '???')
    check('إدخال فاسد وانت مستني المعرّفات: رد صادق والجلسة لسه مكانها (إعادة إرسال ممكنة)',
          bool(sent) and 'مش سليمة' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'docids')
    B.handle_message(CHAT, OWNER, 'Sameh Mokhtar\nowner@example.com\n+201012345678')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('المعرّفات السليمة: عرض تأكيد فيه المعرّفات بأنواعها وزرار cfmd والجلسة شايلة الهدف القانوني',
          NAME in msg and EMAIL in msg and PHONE in msg
          and 'اسم:' in msg and 'cfmd' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'docwatch'
          and B.sessions[OWNER].get('doc_target') == TARGET)
    tap('cfmd')
    check('cfmd: بيبعت الهدف القانوني لوظيفة docwatch وبيقفل الجلسة',
          dispatched == [('docwatch', TARGET)]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfmd')
    check('cfmd من غير جلسة: رد صادق بيوجّه لـ /docwatch الأول ومن غير dispatch',
          bool(answered) and 'مفيش معرّفات مستنية' in (answered[-1][1] or '')
          and dispatched == [])

# ================================================= الأسلاك الثابتة ====
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('أسلاك البوت: /docwatch في HELP وفي قسم الهوية وفي توجيه الأوامر',
      "'/docwatch — رادار المستندات" in src
      and "('📄 رادار المستندات', ('cmd', '/docwatch'))" in src
      and "cmd == '/docwatch'" in src and 'start_docwatch' in src)
check('أسلاك البوت: cfmd مش بيصطدم بأي بادئة تأكيد تانية (cfmn/cfmt/cfmx/cfml/cfms/cfmw/cfmnm/cfmim/cfmp/cfmi)',
      "data == 'cfmd'" in src
      and src.count("== 'cfmd'") == 1)
check('أسلاك البوت: docwatch خاصية متابعة مش وضع فحص (مش في TOOL_NAMES) وليها مهلة',
      'docwatch' not in B.TOOL_NAMES and B.TIMEOUTS.get('docwatch') == 2700)  # v74: مهلة الوظيفة 30د + هامش

scan = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
            encoding='utf-8').read()
check('scan.yml: وظيفة docwatch مخصصة والوظيفة العامة بتستبعدها والتوصيف بيذكرها وبتسجل الأساس',
      "inputs.tool == 'docwatch'" in scan
      and "inputs.tool != 'docwatch'" in scan
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'docwatch' in next(l for l in scan.splitlines() if 'description: recon' in l)
      and 'scanner/doc_track.py register' in scan)
try:
    import yaml
    jobs = yaml.safe_load(scan)['jobs']
    dw_jobs = yaml.safe_load(open(os.path.join(
        ROOT, '.github', 'workflows', 'docwatch-weekly.yml'),
        encoding='utf-8'))
    yerr = ''
except Exception as e:  # pragma: no cover
    jobs, dw_jobs, yerr = {}, {}, str(e)
check('YAML: scan.yml فيه 35 وظيفة ووظيفة docwatch بصلاحية contents: write بس',
      len(jobs) == 35
      and jobs.get('docwatch', {}).get('permissions') == {'contents': 'write'}
      and 'permissions' not in jobs.get('scan', {}), yerr)
sched = (dw_jobs.get(True) or dw_jobs.get('on') or {}) if dw_jobs else {}
check('docwatch-weekly.yml: جدولة السبت 09:07 UTC + dispatch يدوي وصلاحية كتابة للأساس',
      dw_jobs.get('permissions') == {'contents': 'write'}
      and (sched.get('schedule') or [{}])[0].get('cron') == '7 9 * * 6'
      and 'workflow_dispatch' in sched
      and 'doc_track.py check' in open(os.path.join(
          ROOT, '.github', 'workflows', 'docwatch-weekly.yml'),
          encoding='utf-8').read())

print()
if FAIL:
    print('❌ فشل %d فحص في v37:' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('اختبارات v37: كلها عدّت ✅')
