#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v35 — «رادار اللصقات» (/pastewatch + pastewatch-weekly.yml).

طلب المالك: تنبيهات بظهور إيميلاته/أرقامه هو نفسه في لصقات
علنية جديدة — بيبعت معرّفاته بنفسه (لحد 10 إيميلات و10
أرقام)، التسجيل بيزرع خط الأساس من اللصقات الحالية بصمت،
والمشغّل الأسبوعي بينبّه عن الجديد بس — بالرابط والمصدر
والتاريخ فقط: محتوى أي لصقة مش بيتفتح أبدًا.

حالة المصادر الحية (موثقة في TESTS-V35.md): psbdmp.ws غير
قابل للوصول من بيئة البناء هنا (وسيط الخروج بيقطع الاتصال —
HTTP 000)، فباسر psbdmp مختبر على عينة مبنية على المخطط
الموثق (count + data[].id/added) ومعلّمة كده، وأول تشغيلة
Actions هي إثبات المصدر. ردود Pastebin الحية ملتقطة حقيقية:
واجهة الكشط 403 (محفوظة في العينات) والبحث 302 لحائط دخول.
صفحة تحدي DuckDuckGo المعاد استخدامها من عينات v31 حقيقية
ملتقطة هناك.

التشغيل:  python3 tests/test_v35.py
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
os.environ['SCAN_KEY'] = 'test-scan-key-35'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
PT = load('paste_track', 'scanner/paste_track.py')

EMAIL = 'owner@example.com'
PHONE = '+201012345678'
PSB = sample('pastewatch_psbdmp_search.json')
DDG = sample('pastewatch_ddg_results.html')
DDG_CHALLENGE = sample('namewatch_ddg_challenge.html')
SCRAPE_403 = sample('pastewatch_scrape_403.txt')

# ================================================= الهدف القانوني ==
check('الهدف: ids: مختلط (إيميل + رقم) بيتفك صح والإيميل بيتطبّع حروف صغيرة',
      PT.parse_target('ids:Owner@Example.com|%s' % PHONE) == [EMAIL, PHONE]
      and PT.parse_target('ids:%s' % EMAIL) == [EMAIL])
check('الهدف: صيغ فاسدة بتترفض (من غير بادئة/فاضي/معرّف غلط/تكرار بعد التطبيع)',
      PT.parse_target('') is None
      and PT.parse_target(EMAIL) is None
      and PT.parse_target('ids:') is None
      and PT.parse_target('ids:not-an-email') is None
      and PT.parse_target('ids:%s|%s' % (EMAIL, EMAIL.upper())) is None
      and PT.parse_target('names:%s' % EMAIL) is None)
many_emails = 'ids:' + '|'.join('u%d@ex.co' % i for i in range(11))
many_phones = 'ids:' + '|'.join('+2010000000%02d' % i for i in range(11))
check('الهدف: سقف 10 إيميلات و10 أرقام بيفرض نفسه (11 من نوع واحد = رفض)',
      PT.parse_target(many_emails) is None
      and PT.parse_target(many_phones) is None
      and len(PT.parse_target('ids:' + '|'.join(
          'u%d@ex.co' % i for i in range(10)))) == 10)

# ================================================= بارسر psbdmp ====
pastes = PT.parse_psbdmp(json.loads(PSB))
check('psbdmp: العينة (مبنية على المخطط الموثق) بتتحلل لـ 3 لصقات — التكرار اتلغى واللي من غير id اتخطى',
      len(pastes) == 3, len(pastes))
check('psbdmp: الرابط بيتبني /dump/<id> والتاريخ بيتطبّع من added وغيابه = تاريخ فاضي',
      pastes[0]['url'] == 'https://psbdmp.ws/dump/a1b2c3d4e5f6'
      and pastes[0]['date'] == '2026-11-20'
      and pastes[0]['source'] == 'psbdmp'
      and pastes[2]['id'] == '0a9b8c7d6e5f' and pastes[2]['date'] == '')
check('psbdmp: مخطط فاسد (مش قاموس/data مش قائمة) = None صريح (فشل مصدر مش صفر)',
      PT.parse_psbdmp(None) is None and PT.parse_psbdmp([]) is None
      and PT.parse_psbdmp({'data': 'x'}) is None
      and PT.parse_psbdmp({'count': 0}) is None)
check('psbdmp: رد فاضي سليم (data فاضية) = قائمة فاضية مش فشل',
      PT.parse_psbdmp({'count': 0, 'data': []}) == [])

# ============================================ جلب psbdmp (404/إيقاع) ==
urls_seen = []


def opener_v3_404(url):
    urls_seen.append(url)
    if '/api/v3/' in url:
        return 404, 'not found'
    return 200, PSB


PT._last_psbdmp_ts[0] = 0.0
got, st = PT.fetch_psbdmp(EMAIL, opener=opener_v3_404,
                          sleeper=lambda s: None, clock=lambda: 1000.0)
check('psbdmp fetch: ‏404 على v3 بيعيد على المسار الأقدم /api/search/ وبينجح هناك',
      st == 'ok' and len(got) == 3 and len(urls_seen) == 2
      and '/api/v3/search/' in urls_seen[0]
      and '/api/search/' in urls_seen[1], urls_seen)
got2, st2 = PT.fetch_psbdmp(EMAIL, opener=lambda u: (500, 'err'),
                            sleeper=lambda s: None, clock=lambda: 1000.0)
check('psbdmp fetch: خطأ خادم 500 = فشل مصدر صريح (مش قائمة فاضية كاذبة)',
      st2 == 'error' and got2 is None)
got3, st3 = PT.fetch_psbdmp(EMAIL, opener=lambda u: (200, '<html>nope'),
                            sleeper=lambda s: None, clock=lambda: 1000.0)
check('psbdmp fetch: رد 200 مش JSON = فشل مصدر (مش صفر لصقات)',
      st3 == 'error' and got3 is None)
pace_sleeps = []
PT._last_psbdmp_ts[0] = 0.0
PT.fetch_psbdmp(EMAIL, opener=lambda u: (200, '{"count":0,"data":[]}'),
                sleeper=pace_sleeps.append, clock=lambda: 1.0)
check('psbdmp fetch: الإيقاع بيفرض فجوة ثانيتين على الأقل بين الطلبات',
      pace_sleeps and pace_sleeps[0] >= 1.0, pace_sleeps)

# ================================================= بارسر وجلب DDG ====
ddg = PT.parse_ddg_pastes(DDG)
check('DDG: صفحة النتائج (مبنية) بتتحلل للصقتين Pastebin بس — بره النطاق و/archive اتفلتروا',
      len(ddg) == 2
      and ddg[0]['url'] == 'https://pastebin.com/AbCdEf12'
      and ddg[0]['id'] == 'AbCdEf12' and ddg[0]['source'] == 'pastebin'
      and ddg[1]['url'] == 'https://pastebin.com/XyZ987ab')
got4, st4 = PT.fetch_ddg_pastes(EMAIL, opener=lambda u: (202, DDG_CHALLENGE))
check('DDG fetch: صفحة التحدي الحقيقية الملتقطة (202) = فشل مصدر صريح',
      st4 == 'error' and got4 is None)
got5, st5 = PT.fetch_ddg_pastes(EMAIL, opener=lambda u: (200, DDG))
check('DDG fetch: صفحة نتائج 200 سليمة = ok بلصقتين',
      st5 == 'ok' and len(got5) == 2)

# ================================================= دمج المصادر ====
def opener_both(url):
    if 'psbdmp' in url:
        return 200, PSB
    return 200, DDG


res = PT.query_identifier(EMAIL, opener=opener_both)
check('الدمج: لصقات المصدرين بتتجمع (3 psbdmp + 2 pastebin) من غير تكرار روابط',
      res['status'] == 'ok'
      and res['sources'] == {'psbdmp': 'ok', 'ddgpaste': 'ok'}
      and len(res['pastes']) == 5
      and len({p['url'] for p in res['pastes']}) == 5)
res_fail = PT.query_identifier(EMAIL, opener=lambda u: (503, 'down'))
check('الدمج: فشل كل المصادر = status error صريح (مش صفر لصقات)',
      res_fail['status'] == 'error' and res_fail['pastes'] == [])
asked = []


def opener_phone(url):
    asked.append(url)
    if 'psbdmp' in url:
        return 200, '{"count":0,"data":[]}'
    return 503, 'down'


res_ph = PT.query_identifier(PHONE, opener=opener_phone)
psb_urls = [u for u in asked if 'psbdmp' in u]
check('الرقم: بيتسأل بصيغتين (بالـ + ومن غيرها) في psbdmp',
      res_ph['status'] == 'ok' and len(psb_urls) == 2
      and any('%2B201012345678' in u for u in psb_urls)
      and any('search/201012345678' in u for u in psb_urls), psb_urls)

# ============================ ممنوع فتح المحتوى (قاعدة الخاصية) ====
fetched = []


def opener_rec(url):
    fetched.append(url)
    if 'psbdmp' in url:
        return 200, PSB
    return 200, DDG


PT.query_identifier(EMAIL, opener=opener_rec)
check('قاعدة المحتوى: كل الطلبات الصادرة لنقط بحث بس (psbdmp api / DDG lite) — مفيش ولا طلب لرابط لصقة أو /dump/',
      bool(fetched)
      and all(('psbdmp.ws/api/' in u) or ('lite.duckduckgo.com' in u)
              for u in fetched)
      and not any('/dump/' in u or 'pastebin.com/' in u for u in fetched),
      fetched)
src_pt = open(os.path.join(ROOT, 'scanner', 'paste_track.py'),
              encoding='utf-8').read()
check('قاعدة المحتوى في الكود: مفيش عميل لنقطة المحتوى /api/dump ولا لواجهة كشط Pastebin ولا HIBP',
      '/api/dump' not in src_pt and 'api_scraping' not in src_pt
      and 'haveibeenpwned' not in src_pt
      and 'raw.pastebin' not in src_pt)
check('توثيق الرفض الحي: رد 403 الحقيقي الملتقط من واجهة كشط Pastebin بيقول DOES NOT HAVE ACCESS',
      'DOES NOT HAVE ACCESS' in SCRAPE_403)

# ============================================ التسجيل وزرع الأساس ====
def paste(pid, url=None, source='psbdmp', date='2026-11-20'):
    return {'id': pid, 'url': url or ('https://psbdmp.ws/dump/%s' % pid),
            'source': source, 'date': date}


def fake_fetcher(mapping):
    def f(ident):
        r = mapping[ident]
        if r == 'error':
            return {'status': 'error', 'pastes': [],
                    'sources': {'psbdmp': 'error', 'ddgpaste': 'error'}}
        return {'status': 'ok', 'pastes': r,
                'sources': {'psbdmp': 'ok', 'ddgpaste': 'error'}}
    return f


with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'paste-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    base = {EMAIL: [paste('aa11'), paste('bb22')],
            PHONE: []}
    n = PT.register('ids:%s|%s' % (EMAIL, PHONE), wp, stp,
                    fetcher=fake_fetcher(base))
    w = PT.load_watch(wp)
    status = open(stp, encoding='utf-8').read()
    check('تسجيل: معرّفان اتسجلا والأساس اتزرع من اللصقات الحالية (2 + صفر)',
          n == 2 and [i['id'] for i in w['watched'][EMAIL]['items']]
          == ['aa11', 'bb22']
          and w['watched'][EMAIL]['seeded'] is True
          and w['watched'][PHONE]['items'] == [])
    check('تسجيل: الأساس بيحفظ بيانات وصفية بس (id/url/source/date — مفيش أي محتوى)',
          all(set(i) == {'id', 'url', 'source', 'date'}
              for e in w['watched'].values() for i in e['items']))
    check('تسجيل: رسالة الحالة في الرسالة نفسها — العدد لكل معرّف وميعاد الخميس ونطاق الصدق وقاعدة المحتوى',
          'اتسجل رادار اللصقات' in status and '2 لصقة علنية حالية' in status
          and '08:43' in status and 'مش ضمان تغطية الويب كله' in status
          and 'عمره ما بيفتح محتوى' in status
          and 'مش إثبات إنك عملت' in status)
    since_em = w['watched'][EMAIL]['since']
    PT.register('ids:%s' % EMAIL, wp, stp, fetcher=fake_fetcher(base))
    w2 = PT.load_watch(wp)
    check('إعادة تسجيل: استبدال كامل (الرقم اتشال) وsince القديمة محفوظة',
          sorted(w2['watched']) == [EMAIL]
          and w2['watched'][EMAIL]['since'] == since_em)
    try:
        PT.register('ids:', wp, stp, fetcher=fake_fetcher(base))
        raised = False
    except ValueError:
        raised = True
    check('تسجيل بهدف فاسد: ValueError والملف القديم سليم',
          raised and sorted(PT.load_watch(wp)['watched']) == [EMAIL])

    wp2 = os.path.join(td, 'pw2.json')
    PT.register('ids:%s' % PHONE, wp2, stp,
                fetcher=fake_fetcher({PHONE: 'error'}))
    w3 = PT.load_watch(wp2)
    check('زرع فاشل: المعرّف بيتحفظ seeded=False من غير أي لصقات (حماية من سيل كاذب)',
          w3['watched'][PHONE]['seeded'] is False
          and w3['watched'][PHONE]['items'] == [])
    n_new = PT.check(wp2, outd, fetcher=fake_fetcher(
        {PHONE: [paste('cc33')]}))
    w4 = PT.load_watch(os.path.join(outd, 'paste-watch.json'))
    alerts_seed = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('أول check ناجح لمعرّف متزرعش: زرع صامت — صفر تنبيهات والأساس بقى اللصقة الحالية',
          n_new == 0 and alerts_seed == ''
          and w4['watched'][PHONE]['seeded'] is True
          and [i['id'] for i in w4['watched'][PHONE]['items']] == ['cc33'])

# ================================================= فحص أسبوعي ======
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'paste-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    PT.register('ids:%s' % EMAIL, wp, stp, fetcher=fake_fetcher(
        {EMAIL: [paste('aa11')]}))
    n0 = PT.check(wp, outd, fetcher=fake_fetcher({EMAIL: [paste('aa11')]}))
    check('check هادي: مفيش جديد = صفر وملف تنبيهات فاضي (صمت)',
          n0 == 0 and open(os.path.join(outd, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    n1 = PT.check(os.path.join(outd, 'paste-watch.json'), outd,
                  fetcher=fake_fetcher({EMAIL: [
                      paste('aa11'),
                      paste('dd44', date='2026-11-28')]}))
    alerts = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('check بجديد: تنبيه واحد فيه المعرّف والمصدر والتاريخ والرابط ونفي إثبات الغلط',
          n1 == 1 and 'لصقة جديدة ظهر فيها' in alerts and EMAIL in alerts
          and 'psbdmp' in alerts and '2026-11-28' in alerts
          and 'https://psbdmp.ws/dump/dd44' in alerts
          and 'مش إثبات غلط' in alerts
          and 'مبيفتحش محتوى اللصقات' in alerts)
    w5 = PT.load_watch(os.path.join(outd, 'paste-watch.json'))
    check('check بجديد: الأساس بقى اتحاد القديم والجديد (مفيش تنبيه متكرر)',
          [i['id'] for i in w5['watched'][EMAIL]['items']]
          == ['aa11', 'dd44'])
    before = json.dumps(w5['watched'][EMAIL], sort_keys=True)
    n2 = PT.check(os.path.join(outd, 'paste-watch.json'), outd,
                  fetcher=fake_fetcher({EMAIL: 'error'}))
    w6 = PT.load_watch(os.path.join(outd, 'paste-watch.json'))
    check('check بمصادر فاشلة: صفر تنبيهات وأساس المعرّف متغيرش بالحرف',
          n2 == 0
          and json.dumps(w6['watched'][EMAIL], sort_keys=True) == before)
    many = [paste('aa11'), paste('dd44')] + [
        paste('n%02d' % i) for i in range(12)]
    n3 = PT.check(os.path.join(outd, 'paste-watch.json'), outd,
                  fetcher=fake_fetcher({EMAIL: many}))
    alerts3 = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('سقف التنبيه: 12 جديدة — الإجمالي 12 والمعروض 10 روابط + سطر «وكمان 2»',
          n3 == 12 and alerts3.count('https://psbdmp.ws/dump/n') == 10
          and 'وكمان 2 لصقة جديدة' in alerts3)
    rc = PT.main(['paste_track.py', 'status',
                  os.path.join(outd, 'paste-watch.json')])
    check('CLI status: بيعدّي وبيطبع JSON بالحالة', rc == 0)

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b35.db')
    B = load('botmod35', 'bot/bot.py')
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

    p = B.clean_pastewatch_target('Owner@Example.com\n01012345678\nowner@example.com\n')
    check('تنضيف المعرّفات: إيميل بيتطبّع ورقم مصري بيتحول دولي والتكرار بيتلغي والهدف ids: بـ |',
          p is not None and p['ids'] == [EMAIL, PHONE]
          and p['target'] == 'ids:%s|%s' % (EMAIL, PHONE)
          and p['too_many'] is False and p['bad'] == [])
    p2 = B.clean_pastewatch_target('مش-معرف\n%s' % EMAIL)
    check('تنضيف المعرّفات: مدخل فاسد بيتحط في bad والباقي بيعدّي',
          p2 is not None and p2['ids'] == [EMAIL]
          and p2['bad'] == ['مش-معرف'])
    p3 = B.clean_pastewatch_target('\n'.join('u%d@ex.co' % i for i in range(12)))
    check('تنضيف المعرّفات: 12 إيميل — بيتاخد 10 بس وعلم too_many بيترفع',
          p3 is not None and len(p3['ids']) == 10 and p3['too_many'] is True)
    check('تنضيف المعرّفات: فاضي/كله فاسد = None',
          B.clean_pastewatch_target('') is None
          and B.clean_pastewatch_target('???') is None)
    check('target_label: رادار اللصقات بيبعدّ المعرّفات بس (مش بيطبعها)',
          B.target_label('pastewatch', 'ids:%s|%s' % (EMAIL, PHONE))
          == 'رادار اللصقات (2 معرّف)')

    reset()
    B.handle_command(CHAT, OWNER, '/pastewatch')
    check('/pastewatch: العرض بيشرح المفهوم والسقوف والمصادر وقاعدة المحتوى ونطاق الصدق، والجلسة مستنية المعرّفات',
          bool(sent) and 'رادار اللصقات' in sent[-1][1]
          and 'psbdmp' in sent[-1][1] and 'مش مفعّلة' in sent[-1][1]
          and 'عمره ما بيفتح محتوى اللصقات' in sent[-1][1]
          and 'مش ضمان تغطية الويب كله' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'pasteids'
          and dispatched == [])
    B.handle_message(CHAT, OWNER, '???')
    check('إدخال فاسد وانت مستني المعرّفات: رد صادق والجلسة لسه مكانها (إعادة إرسال ممكنة)',
          bool(sent) and 'مش سليمة' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'pasteids')
    B.handle_message(CHAT, OWNER, 'owner@example.com\n+201012345678')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('المعرّفات السليمة: عرض تأكيد فيه المعرّفين وزرار cfmp والجلسة شايلة الهدف القانوني',
          EMAIL in msg and PHONE in msg and 'cfmp' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'pastewatch'
          and B.sessions[OWNER].get('paste_target')
          == 'ids:%s|%s' % (EMAIL, PHONE))
    tap('cfmp')
    check('cfmp: بيبعت الهدف القانوني لوظيفة pastewatch وبيقفل الجلسة',
          dispatched == [('pastewatch', 'ids:%s|%s' % (EMAIL, PHONE))]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfmp')
    check('cfmp من غير جلسة: رد صادق بيوجّه لـ /pastewatch الأول ومن غير dispatch',
          bool(answered) and 'مفيش معرّفات مستنية' in (answered[-1][1] or '')
          and dispatched == [])

# ================================================= الأسلاك الثابتة ====
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('أسلاك البوت: /pastewatch في HELP وفي قسم الهوية وفي توجيه الأوامر',
      "'/pastewatch — رادار اللصقات" in src
      and "('📡 رادار اللصقات', ('cmd', '/pastewatch'))" in src
      and "cmd == '/pastewatch'" in src and 'start_pastewatch' in src)
check('أسلاك البوت: cfmp مش بيصطدم بأي بادئة تأكيد تانية (cfmn/cfmt/cfmx/cfml/cfms/cfmw/cfmnm/cfmim)',
      "data == 'cfmp'" in src
      and src.count("== 'cfmp'") == 1)
check('أسلاك البوت: pastewatch خاصية متابعة مش وضع فحص (مش في TOOL_NAMES) وليها مهلة',
      'pastewatch' not in B.TOOL_NAMES and B.TIMEOUTS.get('pastewatch') == 2700)  # v74: مهلة الوظيفة 30د + هامش

scan = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
            encoding='utf-8').read()
check('scan.yml: وظيفة pastewatch مخصصة والوظيفة العامة بتستبعدها والتوصيف بيذكرها وبتسجل الأساس',
      "inputs.tool == 'pastewatch'" in scan
      and "inputs.tool != 'pastewatch'" in scan
      # v36 adaptation (documented in TESTS-V36.md): 'investigate'
      # joined the tool description between pastewatch and watch.
      # v37 adaptation (documented in TESTS-V37.md): 'docwatch'
      # joined the tool description between investigate and watch.
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'pastewatch' in next(l for l in scan.splitlines() if 'description: recon' in l)
      and 'scanner/paste_track.py register' in scan)
try:
    import yaml
    jobs = yaml.safe_load(scan)['jobs']
    pw_jobs = yaml.safe_load(open(os.path.join(
        ROOT, '.github', 'workflows', 'pastewatch-weekly.yml'),
        encoding='utf-8'))
    yerr = ''
except Exception as e:  # pragma: no cover
    jobs, pw_jobs, yerr = {}, {}, str(e)
check('YAML: scan.yml فيه 35 وظيفة ووظيفة pastewatch بصلاحية contents: write بس',
      # v36 adaptation (documented in TESTS-V36.md): the dedicated
      # 'investigate' job joined scan.yml — the count grew 14 → 15.
      # v37 adaptation (documented in TESTS-V37.md): the dedicated
      # 'docwatch' job joined scan.yml — the count grew 15 → 16.
      len(jobs) == 35
      and jobs.get('pastewatch', {}).get('permissions') == {'contents': 'write'}
      and 'permissions' not in jobs.get('scan', {}), yerr)
sched = (pw_jobs.get(True) or pw_jobs.get('on') or {}) if pw_jobs else {}
check('pastewatch-weekly.yml: جدولة الخميس 08:43 UTC + dispatch يدوي وصلاحية كتابة للأساس',
      pw_jobs.get('permissions') == {'contents': 'write'}
      and (sched.get('schedule') or [{}])[0].get('cron') == '43 8 * * 4'
      and 'workflow_dispatch' in sched
      and 'paste_track.py check' in open(os.path.join(
          ROOT, '.github', 'workflows', 'pastewatch-weekly.yml'),
          encoding='utf-8').read())

print()
if FAIL:
    print('❌ فشل %d فحص في v35:' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('اختبارات v35: كلها عدّت ✅')
