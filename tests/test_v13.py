#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v13 — «فاحص الروابط المشبوهة» (/linkcheck).

طلب المالك: يلزق رابط وصله ويعرف على طول هنا — من غير ما الرابط
يتفتح — هو آمن ولا تصيّد، بحكم مشروح بالمصري في الرسالة نفسها.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V13.md —
الاختبارات هنا وحدات ببدائل محلية، مفيش شبكة حقيقية غير سيرفر
محلي مؤقت لاختبار HEAD/الرفض):
- OpenPhish (خلاصة علنية على GitHub): 200 من غير مفتاح — بتشتغل.
- Phishing.Database (دومينات نشطة): 200 من غير مفتاح — بتشتغل
  (عضوية مضيف بس؛ ملف الروابط الكامل 65MB مش عملي للذاكرة).
- urlscan.io: البحث 200 من غير مفتاح بس من غير أحكام، وواجهة
  النتائج 403 — معلومة وصفية بس، صفر تأثير على الحكم.
- URLhaus: الواجهة 401 (Auth-Key بقى إلزامي) والتصدير القديم 410 —
  «مش مفعّلة». Google Safe Browsing: محتاج مفتاح — «مش مفعّلة».
  الاتنين مفيش أي كود بيناديهم (فحص سلبي على غياب عناوينهم).

التشغيل:  python3 tests/test_v13.py
"""
import importlib.util
import inspect
import json
import os
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

# ------------------------------------------------------- عينات القوائم --
# بنفس صيغ الملفات الحقيقية اللي اتحقّق منها حيًا (TESTS-V13.md)
OPENPHISH_SAMPLE = (
    'http://freeloginxfinity.weebly.com/\n'
    'https://evil-phish.example.net/login.php?u=1\n'
    'http://badhost123.xyz/verify\n'
    'https://bit.ly/phish1\n'
).encode('utf-8')
PHISHDB_SAMPLE = (
    'evil-phish.example.net\n'
    'phish-bank.top\n'
    'sub.tracker-bad.com\n'
    'deepdark.xyz\n'
    'bit.ly.\n'
).encode('utf-8')
URLSCAN_SAMPLE = json.dumps(
    {'total': 3, 'results': [{'task': {'time': '2026-11-20T08:15:00.000Z'}}]}
).encode('utf-8')

PUBLIC = ['93.184.216.34']


def make_fetch(urlscan=True, feeds=True, counter=None):
    def fetch(url, timeout=12):
        if counter is not None:
            counter.append(url)
        if 'urlscan.io' in url:
            return URLSCAN_SAMPLE if urlscan else None
        if not feeds:
            return None
        if 'openphish' in url:
            return OPENPHISH_SAMPLE
        if 'Phishing.Database' in url:
            return PHISHDB_SAMPLE
        return None
    return fetch


def make_resolve(mapping=None):
    mapping = mapping or {}
    return lambda host: mapping.get(host, list(PUBLIC))


def make_head(mapping=None, calls=None):
    mapping = mapping or {}

    def head(url, timeout=None):
        if calls is not None:
            calls.append(url)
        return mapping.get(url, (200, None))
    return head


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod13', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear(); B._lc_cache.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    F = make_fetch()
    R = make_resolve()
    H = make_head()

    # ================================================= عضوية القوائم ==
    reset()
    r = B.lc_check_link('https://evil-phish.example.net/login.php?u=1',
                        fetch=F, resolve=R, head=H)
    check('v13: رابط مدرج بالظبط في OpenPhish → خطر مؤكد وسبب القائمة باين',
          r['verdict'] == 'danger' and any('OpenPhish' in h for h in r['feed_hits'])
          and '🚫 خطر مؤكد' in B._lc_format_result(r))
    r = B.lc_check_link('https://phish-bank.top/secure',
                        fetch=F, resolve=R, head=H)
    check('v13: دومين phish-bank.top مدرج في Phishing.Database → خطر مؤكد بهوست بس',
          r['verdict'] == 'danger'
          and any('Phishing.Database' in h for h in r['feed_hits']))
    r = B.lc_check_link('https://deep.sub.tracker-bad.com/x',
                        fetch=F, resolve=R, head=H)
    check('v13: عضوية المضيف باللاحقات: نطاق فرعي عميق بيطابق دومين مدرج (sub.tracker-bad.com)',
          r['verdict'] == 'danger' and any('Phishing.Database' in h for h in r['feed_hits']))
    r = B.lc_check_link('https://innocent.weebly.com/',
                        fetch=F, resolve=R, head=H)
    check('v13: منصة مشتركة (weebly.com) مش بتتحاسب بذاتها — نطاق فرعي بريء مش خطر',
          r['verdict'] != 'danger' and not r['feed_hits'])
    r = B.lc_check_link('http://freeloginxfinity.weebly.com/',
                        fetch=F, resolve=R, head=H)
    check('v13: بس النطاق الفرعي المدرج بالاسم في OpenPhish بيتمسك بالرابط الكامل',
          r['verdict'] == 'danger')
    # انحدار من بيانات حقيقية: سطر «bit.ly.» بنقطة أخيرة في Phishing.Database
    # الحقيقية (اتلاقى حيًا) كان بيحوّل أي رابط bit.ly لـ«خطر مؤكد»
    r = B.lc_check_link('https://bit.ly/anything-else',
                        fetch=F, resolve=R, head=H)
    check('v13: انحدار bit.ly: قمة مختصر مش بتتحاسب من القوائم أبداً (لا بسطر النقطة ولا بظهور مضيف)',
          r['verdict'] != 'danger' and not r['feed_hits'], r['feed_hits'])
    r = B.lc_check_link('https://bit.ly/phish1',
                        fetch=F, resolve=R, head=H)
    check('v13: بس رابط bit.ly المدرج بالظبط في OpenPhish لسه خطر مؤكد بالعضوية الدقيقة',
          r['verdict'] == 'danger'
          and any('الرابط نفسه' in h for h in r['feed_hits']))
    # كاش TTL: تحميل واحد لكل خلاصة مهما تعددت الروابط
    reset()
    counter = []
    Fc = make_fetch(counter=counter)
    B.lc_check_link('https://example.com/a', fetch=Fc, resolve=R, head=H)
    B.lc_check_link('https://example.org/b', fetch=Fc, resolve=R, head=H)
    feed_calls = [u for u in counter if 'urlscan' not in u]
    check('v13: كاش القوائم: كل خلاصة بتتحمل مرة واحدة بس جوه الـ TTL',
          len(feed_calls) == 2, feed_calls)

    # ================================================= التحليل المحلي ==
    def pts(url):
        return B._lc_heuristics(url)

    def has(url, frag):
        return any(frag in t for _p, t in pts(url))

    check('v13: Punycode بيتمسك', has('https://xn--pypal-4ve.com/', 'Punycode'))
    check('v13: خلط الأبجديات (سيريلية في pаypal) بيتمسك',
          has('https://xn--pypal-4ve.com/', 'أكتر من أبجدية'))
    check('v13: IP رقمي بيتمسك', has('http://203.0.113.9/login', 'IP رقمي'))
    check('v13: يوزر وباسورد قبل @ بيتمسكوا بأعلى وزن',
          pts('https://admin:secret@evil.com/')[0][0] == 4
          and has('https://admin:secret@evil.com/', 'كلمة مرور'))
    check('v13: يوزر بس قبل @ (اسم موقع معروف) بيتمسك',
          has('https://paypal.com@evil.com/', 'بيتجاهل'))
    check('v13: مختصر روابط بيتمسك', has('https://bit.ly/3abc', 'رابط مختصر'))
    check('v13: تقليد بحرف واحد (paypa1) بيتمسك', has('https://paypa1.com/', 'اختلاف حرف'))
    check('v13: تقليد بتبديل حرفين (payapl) بيتمسك', has('https://payapl.com/', 'اختلاف حرف'))
    check('v13: اسم العلامة بالظبط على دومين غلط (paypal.xyz) بيتمسك',
          has('https://paypal.xyz/', 'مش دومينها الرسمي'))
    check('v13: اسم علامة محشور (bankofamerica-update) بيتمسك',
          has('https://secure-bankofamerica-update.com/', 'محشور'))
    check('v13: علامة كنطاق فرعي عند غريب (login.paypal.com.evil.com) بيتمسك',
          has('https://login.paypal.com.evil.com/', 'كنطاق فرعي'))
    check('v13: نهاية مريبة (.xyz) بتتمسك', has('https://something.xyz/', 'نهاية الدومين'))
    check('v13: أكتر من 3 نطاقات فرعية بتتمسك', has('https://a.b.c.d.example.com/', 'نطاقات فرعية'))
    check('v13: رابط أطول من 100 حرف بيتمسك', has('https://example.com/' + 'a' * 100, 'طويل جداً'))
    check('v13: بورت غير قياسي بيتمسك', has('https://example.com:8080/', 'بورت غير قياسي'))
    check('v13: بورت مش سليم بيتمسك', has('https://example.com:abc/', 'مش سليم'))
    check('v13: المواقع الرسمية نضيفة: paypal وgoogle وبنك nbe الحقيقي صفر إشارات',
          pts('https://www.paypal.com/signin') == []
          and pts('https://accounts.google.com/') == []
          and pts('https://www.nbe.com.eg/') == []
          and pts('https://www.cibeg.com/') == [])

    # ================================================= سلسلة التحويل ==
    reset()
    calls = []
    Hredir = make_head({'https://bit.ly/3abc': (302, 'https://evil-phish.example.net/login.php?u=1')}, calls)
    r = B.lc_check_link('https://bit.ly/3abc', fetch=F, resolve=R, head=Hredir)
    check('v13: مختصر بيحوّل لدومين مدرج → الوجهة النهائية بتتفحص وبتطلع خطر مؤكد',
          r['verdict'] == 'danger'
          and any('الوجهة النهائية' in h for h in r['feed_hits'])
          and r['final_url'] == 'https://evil-phish.example.net/login.php?u=1')
    reset()
    Hredir2 = make_head({'https://news.example.com/story': (302, 'https://cdn.other.org/story')})
    r = B.lc_check_link('https://news.example.com/story', fetch=F, resolve=R, head=Hredir2)
    check('v13: تحويل لدومين مختلف بيتلاحظ ويتشرح — والحكم لوحده مش بيقلب مريب',
          any('دومين مختلف' in t for _p, t in r['reasons'])
          and r['final_url'] == 'https://cdn.other.org/story'
          and r['verdict'] == 'ok')
    reset()
    Hdown = make_head({'https://a.example.com/': (302, 'http://a.example.com/landing')})
    r = B.lc_check_link('https://a.example.com/', fetch=F, resolve=R, head=Hdown)
    check('v13: نزول https→http في التحويل بيتمسك',
          any('غير المشفّر' in t for _p, t in r['reasons']))
    reset()
    calls = []
    Hloop = lambda url, timeout=None: (calls.append(url) or (302, 'https://loop.example.com/%d' % len(calls)))
    r = B.lc_check_link('https://loop.example.com/0', fetch=F, resolve=R, head=Hloop)
    check('v13: سلسلة تحويل ما بتخلصش → بتتوقف عند الحد وبيتقال إنها أطول منه',
          r.get('hops') and len(r['hops']) == B.LC_MAX_HOPS + 1
          and any('أطول من حد التتبع' in t for _p, t in r['reasons']))

    # ================================================= حماية SSRF ==
    reset()
    calls = []
    Hnever = make_head({}, calls)
    Rpriv = make_resolve({'intranet.example.com': ['192.168.1.10']})
    r = B.lc_check_link('https://intranet.example.com/admin',
                        fetch=F, resolve=Rpriv, head=Hnever)
    check('v13: رابط بيحل لعنوان خاص → رفض كامل وشرح SSRF، وصفر طلبات اتعملت',
          r['verdict'] == 'refused' and calls == []
          and 'SSRF' in B._lc_format_result(r))
    r = B.lc_check_link('http://127.0.0.1:8080/x', fetch=F, resolve=R, head=Hnever)
    check('v13: رابط IP محلي صريح → رفض من غير أي طلب',
          r['verdict'] == 'refused' and calls == [])
    reset()
    calls = []
    Htopriv = make_head({'https://ok.example.com/go': (302, 'http://192.168.1.5/panel')}, calls)
    r = B.lc_check_link('https://ok.example.com/go', fetch=F, resolve=R, head=Htopriv)
    check('v13: تحويل لعنوان داخلي في نص السلسلة → بيتمنع قبل الطلب وبيقلب الحكم مريب',
          r['verdict'] == 'suspicious'
          and 'http://192.168.1.5/panel' not in calls
          and any('وجهة داخلية' in t for _p, t in r['reasons']))
    Htoftp = make_head({'https://ok.example.com/f': (302, 'ftp://files.example.com/x')})
    r = B.lc_check_link('https://ok.example.com/f', fetch=F, resolve=R, head=Htoftp)
    check('v13: تحويل لبروتوكول غير http/https → بيتمنع وبيتشرح',
          any('بروتوكول مش مسموح' in t for _p, t in r['reasons']))
    check('v13: مدخل ftp أصلاً → مش رابط سليم للفحص',
          B.lc_check_link('ftp://example.com/x', fetch=F, resolve=R, head=H)['verdict'] == 'invalid')

    # ============================================ تدهور صادق للقوائم ==
    reset()
    Fdown = make_fetch(feeds=False, urlscan=False)
    r = B.lc_check_link('https://paypa1.com/login', fetch=Fdown, resolve=R, head=H)
    check('v13: القوائم واقعة خالص → الحكم من التحليل المحلي بس وحالتها down بصراحة',
          r['verdict'] == 'suspicious'
          and r['feeds'] == {'OpenPhish': 'down', 'Phishing.Database': 'down'})
    reset()
    B.run_linkcheck(CHAT, OWNER, 'https://example.com/')
    blob = '\n'.join(t for _c, t, _m in sent)
    # ملحوظة: run_linkcheck بيستخدم الفاحصات الحقيقية — في بيئة الاختبار
    # مفيش شبكة مضمونة، فالفحص ده بيتحقق من رسالة التدهور أو نجاح القوائم
    # حسب ما يحصل فعلاً، لكن لازم الحكم النهائي يوصل في رسالة واحدة.
    check('v13: run_linkcheck بيوصل نتيجة في رسالة (أياً كانت حالة الشبكة)',
          any('نتيجة فحص الروابط' in t for _c, t, _m in sent))
    # stale: كاش متعبّي وبعدين التحديث فشل → النسخة المحفوظة بتشتغل
    reset()
    B.lc_check_link('https://example.com/', fetch=F, resolve=R, head=H)
    B._lc_cache['openphish']['at'] = 0
    B._lc_cache['phishdb']['at'] = 0
    r = B.lc_check_link('https://evil-phish.example.net/login.php?u=1',
                        fetch=Fdown, resolve=R, head=H)
    check('v13: تحديث فاشل مع كاش قديم → stale والعضوية لسه بتتمسك من المحفوظ',
          r['feeds']['OpenPhish'] == 'stale' and r['verdict'] == 'danger')

    # ================================================= urlscan وصفية ==
    reset()
    r = B.lc_check_link('https://example.com/page', fetch=F, resolve=R, head=H)
    check('v13: urlscan معلومة وصفية: بتظهر في النتيجة وبتتصرح إنها مش حكم',
          r.get('urlscan') and r['urlscan']['total'] == 3
          and 'مش حكم أمان' in B._lc_format_result(r)
          and r['verdict'] == 'ok')
    reset()
    counter = []
    Fdanger = make_fetch(counter=counter)
    r = B.lc_check_link('https://evil-phish.example.net/login.php?u=1',
                        fetch=Fdanger, resolve=R, head=H)
    check('v13: الخطر المؤكد بيعدي urlscan (مفيش استعلام زيادة على حكم محسوم)',
          r['verdict'] == 'danger'
          and not any('urlscan' in u for u in counter))

    # ================================================= التوصيل =======
    check('v13: /linkcheck في HELP وفي قسم الهوية كزر أمر',
          '/linkcheck' in B.HELP
          and ('cmd', '/linkcheck') in [v for _l, v in B.SEC_ACT['identity']])
    reset()
    B.handle_command(CHAT, OWNER, '/linkcheck')
    check('v13: /linkcheck من غير روابط → شرح + الجلسة بتستنى الروابط',
          B.sessions.get(OWNER, {}).get('await') == 'links'
          and any('ابعت الرابط' in t for _c, t, _m in sent))
    # حقن فاحصات وهمية على مستوى الوحدة عشان تدفق الرسائل يبقى حتمي
    _orig_lc = B.lc_check_link
    B.lc_check_link = lambda raw, **kw: _orig_lc(
        raw, fetch=F, resolve=R, head=H)
    reset()
    B.handle_command(CHAT, OWNER, '/linkcheck')
    B.handle_message(CHAT, OWNER, 'https://paypa1.com/login')
    check('v13: التدفق الموجه: رسالة الروابط بعد الأمر → حكم مريب مشروح في رسالة',
          any('⚠️ مريب' in t and 'اختلاف حرف' in t for _c, t, _m in sent)
          and OWNER not in B.sessions)
    reset()
    B.handle_command(CHAT, OWNER, '/linkcheck https://example.com/ وده كلام مش رابط')
    check('v13: /linkcheck برابط مباشر بيشتغل على طول، والكلام الزيادة بيطلع «مش رابط سليم»',
          any('✅ آمن نسبياً' in t for _c, t, _m in sent)
          and any('مش رابط سليم' in t for _c, t, _m in sent))
    reset()
    idx = [i for i, (_l, v) in enumerate(B.SEC_ACT['identity'])
           if v == ('cmd', '/linkcheck')][0]
    tap('s:t:identity:%d' % idx)
    check('v13: زرار القسم بيفتح فاحص الروابط (cmd بيتنفذ من الكولباك)',
          B.sessions.get(OWNER, {}).get('await') == 'links'
          and any('ابعت الرابط' in t for _c, t, _m in sent))
    reset()
    many = '\n'.join('https://example%d.com/' % i for i in range(7))
    B.run_linkcheck(CHAT, OWNER, many)
    blob = '\n'.join(t for _c, t, _m in sent)
    check('v13: حد 5 روابط: 7 في الرسالة → تنبيه وفحص أول 5 بس',
          'فحصت أول 5 بس' in blob and blob.count('✅ آمن نسبياً') == 5, blob[:200])
    check('v13: ملحوظة «مش مفعّلين» لجل Google Safe Browsing وURLhaus موجودة في كل نتيجة',
          'مش مفعّلين' in blob and 'Google Safe Browsing' in blob and 'URLhaus' in blob)
    B.lc_check_link = _orig_lc

    # ==================================== مفيش جسم صفحة بيتنزّل أبداً ==
    src_head = inspect.getsource(B._lc_head)
    check('v13: _lc_head بيقرا 512 بايت بالكتير في الـ GET الاحتياطي ومفيش read() مفتوح',
          'read(512)' in src_head and 'read()' not in src_head)
    reqs = []

    class _H(BaseHTTPRequestHandler):
        def do_HEAD(self):
            reqs.append(('HEAD', self.path))
            if self.path == '/redir':
                self.send_response(302)
                self.send_header('Location', '/target')
                self.end_headers()
            elif self.path == '/nohead':
                self.send_response(405)
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()

        def do_GET(self):
            reqs.append(('GET', self.path))
            body = b'MARKER-BODY-' * 2000
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(('127.0.0.1', 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = 'http://127.0.0.1:%d' % srv.server_address[1]
        st, loc = B._lc_head(base + '/redir', timeout=5)
        check('v13: سيرفر محلي: التحويل بيتمسك بـ HEAD بس (مفيش GET)',
              (st, loc) == (302, '/target') and reqs == [('HEAD', '/redir')], reqs)
        st2, _l2 = B._lc_head(base + '/nohead', timeout=5)
        check('v13: HEAD مرفوض 405 → GET احتياطي واحد والحالة بترجع من غير الجسم',
              st2 == 200 and reqs[-2:] == [('HEAD', '/nohead'), ('GET', '/nohead')])
        n0 = len(reqs)
        chain = B._lc_follow(base + '/redir')
        check('v13: تتبع وجهة محلية → رفض قبل أي طلب (سجل السيرفر ثابت)',
              chain['refused'] is not None and len(reqs) == n0)
    finally:
        srv.shutdown()

    # ==================================== مصادر «مش مفعّلة» بلا كود ====
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v13: مفيش أي كود بينادي URLhaus API أو Google Safe Browsing (حالة عرض بس)',
          'urlhaus-api.abuse.ch' not in src and 'safebrowsing.googleapis' not in src
          and 'urlhaus.abuse.ch/downloads' not in src)
    check('v13: مفيش workflow جديد ولا تعديل scan.yml — الفحص جوه البوت بس',
          not os.path.exists(os.path.join(ROOT, '.github', 'workflows', 'linkcheck.yml')))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v13: كلها عدّت ✅')
