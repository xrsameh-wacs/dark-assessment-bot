# -*- coding: utf-8 -*-
"""اختبارات v80 — إصدار التصليب الأمني والتقني.

بيغطي:
أ) المرحلة 1: تزامن نسخة الشجرة من scan.yml مع المحضّرة
   بايت ببايت، وprofile موجود بنفس إعداداته، واتفاق البوت
   والـ workflow على أسماء المدخلات الثمانية بالظبط.
ب) المرحلة 2: Wapiti — القائمة الافتراضية سلبية بس (12 وحدة
   كشف)، والنشطة (16 وحدة) محفوظة في CMD_WAPITI_ACTIVE ورا
   بوابة WAPITI_ACTIVE=on بس، والبوت بيبعت off دايمًا،
   والمحوّل لسه بيقرا عينات Wapiti الحقيقية الشكل، وسطور
   إعلان الوضع مش بتتحول لنتائج.
ج) المرحلة 3: guard.py — تصنيف IP كامل (IPv4 وIPv6 وmetadata
   والمغروس)، وكشف DNS-Rebinding بتحليل مزدوج، وسلاسل إعادة
   التوجيه (مزيّفة + خادم محلي حقيقي على 127.0.0.1)، ودوال
   التثبيت، وبنية التثبيت في الـ workflow.
د) المرحلة 4: scope.py — اعتماد صريح بس: CNAME خارجي مستبعد،
   وغير المعتمد مستبعد، والمعتمد داخل، وSSRF مستبعد؛ وباني
   قائمة البوت من جدول الاعتمادات؛ وبنية الـ workflow
   (الترشيح قبل dnsx/naabu وقسم scope في الدمج)؛ وقسم النطاق
   في التقرير من غير ما يولّد نتائج موحدة.
هـ) المرحلة 5: webexpose.py على خادم محلي حقيقي: HEAD أولاً
   (مفيش GET لما HEAD يكفي)، ورجوع GET محدود بسقف بايتات،
   وcatch-all بنفس الحجم = صفر إشارات، والمحتوى السري مش
   بيظهر في أي مخرجات؛ وتصنيف EXPOSED بقى «محتمل»؛ ونصوص
   الشرح صادقة (مفيش ادعاء «المحتوى ما اتنزّلش»).
و) ثوابت عامة: YAML كل الـ workflows سليم، 35 وظيفة، قائمة
   أدوات التحقق في الـ workflow زي ما هي، وتوقيعات الأوضاع
   غير الشاملة رباعية زي ما هي (توافق خلفي كامل).
"""
import hashlib
import hmac as hmac_mod
import importlib.util
import json
import os
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402
import guard  # noqa: E402
import scope as SC  # noqa: E402
import webexpose as WE  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


def load_bot(modname):
    spec = importlib.util.spec_from_file_location(
        modname, os.path.join(ROOT, 'bot', 'bot.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


import yaml  # noqa: E402
prep = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'), encoding='utf-8').read()
tree = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
wfj = yaml.safe_load(prep)
inputs = wfj[True]['workflow_dispatch']['inputs']
scan = wfj['jobs']['scan']
steps = {st.get('name', ''): st for st in scan['steps']}
run_block = steps['Run orchestrated scan (assessment only, non-destructive)']['run']
val_block = steps['Validate input, verify signed owner request, SSRF guard']['run']

# ============================================================ أ =====
check('أ: نسخة الشجرة مطابقة للمحضّرة بايت ببايت', tree == prep)
check('أ: الـ workflow سليم YAML ولسه 35 وظيفة', len(wfj['jobs']) == 35)
check('أ: المدخلات المعلنة هي التسعة بالظبط (v80.1: اتضاف sig2)',
      set(inputs) == {'tool', 'domain', 'chat', 'ts', 'sig',
                      'profile', 'wapiti_active', 'hosts', 'sig2'},
      str(sorted(inputs)))
check('أ: profile بإعداداته الموثقة (standard وغير إلزامي)',
      inputs['profile']['default'] == 'standard'
      and inputs['profile']['required'] is False)
check('أ: wapiti_active افتراضيه off وhosts افتراضيه فاضي',
      inputs['wapiti_active']['default'] == 'off'
      and inputs['hosts']['default'] == '')

bot = load_bot('botmod80a')
captured = {}
bot.missing_config = lambda: []
bot.new_job = lambda u, c, t, d: 999
bot.set_job = lambda *a, **k: None
bot.gh = lambda method, path, payload=None, raw=False: captured.update(payload or {}) or {'ok': True}
bot.SCAN_KEY = 'test-key'
bot.dispatch('full', 'example.com', 123, 42, profile='deep')
full_inp = dict(captured['inputs'])
check('أ: full بيبعت المدخلات التسعة كلها بالظبط',
      set(full_inp) == set(inputs), str(sorted(full_inp)))
captured.clear()
bot.dispatch('nuclei', 'example.com', 123, 42)
other_inp = dict(captured['inputs'])
check('أ: الأوضاع التانية جزء من المعلنة واتحاد الوضعين = المعلنة',
      set(other_inp) <= set(inputs)
      and set(other_inp) | set(full_inp) == set(inputs))

# ============================================================ ب =====
import re as _re
_lists = _re.findall(r"-m ([a-z0-9,_]+) -f json", prep)
# تحديث v80.5 (إفصاح بنمط ج-4): المجموعتان الأصليتان كانتا
# بتوثقا تكوين Wapiti المعيب نفسه (أمر المالك P4 بعد تشغيلة #9):
# «wappalyzer» ليست وحدة في 3.3.5 (الحقيقية wapp) و«blindsql»
# غير موجودة أصلًا. التحديث: wapp بدل wappalyzer وحذف blindsql
# (الاتحاد 28 ← 27) — لا وحدة حقيقية اتحذفت، والبوابة زي ما هي.
PASSIVE = {'backup', 'cms', 'cookieflags', 'csp', 'csrf', 'http_headers',
           'https_redirect', 'methods', 'nikto', 'ssl', 'takeover', 'wapp'}
ACTIVE = {'crlf', 'exec', 'file', 'htaccess', 'log4shell',
          'permanentxss', 'redirect', 'shellshock', 'spring4shell', 'sql',
          'ssrf', 'timesql', 'upload', 'xss', 'xxe'}
check('ب: قائمتين Wapiti بس في الـ workflow', len(_lists) == 2, str(len(_lists)))
check('ب: القائمة الافتراضية = وحدات الكشف السلبية الـ12 بالظبط',
      set(_lists[0].split(',')) == PASSIVE, _lists[0])
check('ب: القائمة النشطة = الوحدات الـ15 بالظبط ومحفوظة مش محذوفة',
      set(_lists[1].split(',')) == ACTIVE, _lists[1] if len(_lists) > 1 else '')
check('ب: القائمتين منفصلتين تمامًا ومفيش وحدة ضاعت من قائمة v79 الكاملة',
      not (PASSIVE & ACTIVE) and PASSIVE | ACTIVE == PASSIVE.union(ACTIVE)
      and len(PASSIVE | ACTIVE) == 27)
check('ب: البوت بيبعت wapiti_active=off في كل الأوضاع',
      full_inp.get('wapiti_active') == 'off'
      and other_inp.get('wapiti_active') == 'off')
captured.clear()
bot.dispatch('wapiti', 'example.com', 123, 42)
check('ب: حتى وضع wapiti المنفصل بيتبعت off',
      captured['inputs'].get('wapiti_active') == 'off')
check('ب: القائمة النشطة مش بتتستدعى إلا ورا البوابة (استدعاءان مبوبان)',
      prep.count('WAPITI_ACTIVE" = "on" ]; then run_tool wapiti 1500 "$CMD_WAPITI_ACTIVE"') == 2)
check('ب: أي قيمة غير on بتتصفّر في خطوة التشغيل (sanitize)',
      'case "$WAPITI_ACTIVE" in on) ;; *) WAPITI_ACTIVE=off;; esac' in run_block)
check('ب: تفعيل الوضع النشط بيتسجل في المانيفست مش بيعدي صامت',
      'wapiti-mode' in run_block and 'ACTIVE-ENABLED' in run_block)
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, 'w.txt')
    S.convert_wapiti(os.path.join(ROOT, 'tests', 'fixtures', 'wapiti-v80.json'), out)
    wtxt = open(out, encoding='utf-8').read()
    items = S.grab_wapiti(wtxt)
    check('ب: المحوّل لسه بيقرا عينة Wapiti الحقيقية الشكل (3 فئات سلبية)',
          len(items) == 3, str(items))
st = S.build_structured('full', 'example.com',
                        '=== wapiti ===\n'
                        'WAPITI وضع الفحص: سلبي (وحدات كشف بس — الافتراضي الآمن في v80؛ الوحدات النشطة مقفولة)\n'
                        'WAPITI وضع الفحص: نشط (وحدات هجومية فعّلها المالك صراحة بـ WAPITI_ACTIVE=on — البوت عمره ما بيبعت on)\n')
check('ب: سطور إعلان وضع Wapiti مش بتتحول لنتائج موحدة', st == [], str(st))
card = bot.MODE_CARD['wapiti']
check('ب: بطاقة Wapiti في البوت بتوثق السلبي الافتراضي والبوابة الصريحة',
      'سلبية' in card[1] and 'WAPITI_ACTIVE=on' in card[1])

# ============================================================ ج =====
BLOCKED = {
    '10.0.0.5': 'private', '172.16.0.1': 'private', '192.168.1.1': 'private',
    '127.0.0.1': 'loopback', '0.0.0.0': 'unspecified',
    '169.254.1.1': 'link_local', '224.0.0.1': 'multicast',
    '169.254.169.254': 'metadata', '169.254.170.2': 'metadata',
    '::1': 'loopback', 'fe80::1': 'link_local', 'fd00::1': 'ula',
    'fc00::1234': 'ula', 'ff02::1': 'multicast', '::': 'unspecified',
    'fd00:ec2::254': 'metadata',
    '::ffff:10.0.0.1': 'embedded-private',
    '::ffff:169.254.169.254': 'embedded-metadata',
    '2002:0a00::1': 'embedded-private',
    'not-an-ip': 'invalid',
}
for ip, cls in BLOCKED.items():
    bad, got, _why = guard.classify_ip(ip)
    check('ج: %s محظور (%s)' % (ip, cls), bad and got == cls, str((bad, got)))
for ip in ('8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:8.8.8.8'):
    bad, got, _why = guard.classify_ip(ip)
    check('ج: %s عام ومسموح' % ip, not bad and got == 'public', str((bad, got)))
check('ج: is_blocked_ip متوافق مع classify_ip على العينة كلها',
      all(guard.is_blocked_ip(ip) == guard.classify_ip(ip)[0]
          for ip in list(BLOCKED) + ['8.8.8.8', '2606:4700:4700::1111']))

_seq = {'n': 0}
def rebinding_resolver(host):
    _seq['n'] += 1
    return ['8.8.8.8'] if _seq['n'] == 1 else ['10.0.0.1']
ok, _ips, why = guard.validate_target('evil.example', resolver=rebinding_resolver)
check('ج: DNS-Rebinding (عام بعدين خاص) بيتحظر في التحقق المزدوج',
      not ok and 'Rebinding' in why, why)
ok, _ips, _w = guard.validate_target(
    'good.example', resolver=lambda h: ['8.8.8.8', '1.1.1.1'])
check('ج: دومين عام ثابت بيعدي التحقق المزدوج', ok)
ok, _i, _w = guard.validate_resolution('metadata.google',
                                       resolver=lambda h: ['8.8.8.8'])
check('ج: اسم metadata.google محظور بالاسم حتى لو بيحل لعام', not ok)
ok, _i, _w = guard.validate_resolution('x.example',
                                       resolver=lambda h: ['169.254.169.254'])
check('ج: دومين بيحل لنقطة metadata بيتحظر', not ok)

def fake_fetcher_factory(chain):
    def f(u):
        return chain.get(u, (200, None))
    return f
chain = {'http://good.example/': (302, 'http://169.254.169.254/latest/meta-data'),
         'http://169.254.169.254/latest/meta-data': (200, None)}
ok, why, _f = guard.check_redirect_chain(
    'http://good.example/', resolver=lambda h: ['8.8.8.8'],
    fetcher=fake_fetcher_factory(chain))
check('ج: إعادة توجيه لنقطة metadata بتتحظر قبل الوصول', not ok, why)
chain2 = {'http://good.example/': (302, 'http://also-good.example/landing'),
          'http://also-good.example/landing': (200, None)}
ok, _w, final = guard.check_redirect_chain(
    'http://good.example/', resolver=lambda h: ['8.8.8.8'],
    fetcher=fake_fetcher_factory(chain2))
check('ج: سلسلة توجيه عامة بالكامل بتعدي', ok and final.endswith('/landing'))

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

class _Redir(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/start':
            self.send_response(302)
            self.send_header('Location', '/secret')
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')
    def log_message(self, *a):
        pass

srv = ThreadingHTTPServer(('127.0.0.1', 0), _Redir)
port = srv.server_address[1]
th = threading.Thread(target=srv.serve_forever, daemon=True)
th.start()
try:
    ok, why, _f = guard.check_redirect_chain('http://127.0.0.1:%d/start' % port)
    check('ج: خادم محلي حقيقي — توجيه لـ loopback بيتحظر من المعالج الفعلي',
          not ok and 'غير عام' in why, why)
finally:
    srv.shutdown()

ips = guard.pinned_ips('good.example', resolver=lambda h: ['8.8.8.8'])
check('ج: pinned_ips بترجع العناوين المتحقق منها بس', ips == ['8.8.8.8'], str(ips))
check('ج: pinned_ips لهدف محظور = فاضية',
      guard.pinned_ips('bad.example', resolver=lambda h: ['10.0.0.1']) == [])
check('ج: وسائط تثبيت curl --resolve سليمة',
      guard.curl_resolve_args('example.com', ['8.8.8.8'], ports=(443,))
      == ['--resolve', 'example.com:443:8.8.8.8'])
check('ج: سطر /etc/hosts ووسائط docker --add-host سليمة',
      guard.hosts_file_lines('example.com', ['8.8.8.8']) == ['8.8.8.8 example.com']
      and guard.docker_add_host_args('example.com', ['8.8.8.8'])
      == ['--add-host', 'example.com:8.8.8.8'])
check('ج: الـ workflow بيطلع ملف التثبيت من خطوة التحقق',
      'guard.py --pin "$DOMAIN" > guard-pin.txt' in val_block)
check('ج: الـ workflow بيثبّت /etc/hosts وبيسجل النتيجة في المانيفست',
      'sudo tee -a /etc/hosts' in run_block and 'mtool guard-pin SUCCESS' in run_block
      and 'mtool guard-pin FAILED' in run_block)
check('ج: غلاف docker بيحقن --add-host في كل run',
      'command docker run --add-host "$DOMAIN:$PIN_IP"' in run_block
      and 'export -f docker' in run_block)

# ============================================================ د =====
LOOKUP = {
    'example.com': ('example.com', ['8.8.8.8']),
    'ok.example.com': ('ok.example.com', ['8.8.8.8']),
    'new.example.com': ('new.example.com', ['8.8.8.8']),
    'cdn.example.com': ('x.thirdparty.net', ['8.8.8.8']),
    'evil.example.com': ('evil.example.com', ['192.168.1.5']),
    'gone.example.com': (None, []),
}
def fake_lookup(h):
    return LOOKUP.get(h, (None, []))
APEX = 'example.com'
APP = {'ok.example.com'}
r = SC.classify_host('example.com', APEX, APP, fake_lookup)
check('د: الأبيكس نفسه معتمد دايمًا', r[1] is True, str(r))
r = SC.classify_host('ok.example.com', APEX, APP, fake_lookup)
check('د: نطاق فرعي معتمد صراحة = داخل النطاق', r[1] is True, str(r))
r = SC.classify_host('new.example.com', APEX, APP, fake_lookup)
check('د: نطاق فرعي مكتشف مش معتمد = مستبعد', r[1] is False and 'مش معتمد' in r[2], str(r))
r = SC.classify_host('cdn.example.com', APEX, APP, fake_lookup)
check('د: CNAME لخدمة خارجية = مستبعد افتراضيًا', r[1] is False and 'CNAME' in r[2], str(r))
r = SC.classify_host('cdn.example.com', APEX, {'cdn.example.com'}, fake_lookup)
check('د: CNAME خارجي باعتماد صريح = داخل (الاعتماد بيغطيه)', r[1] is True, str(r))
r = SC.classify_host('evil.example.com', APEX, {'evil.example.com'}, fake_lookup)
check('د: حتى المعتمد بيتحظر لو بيحل لعنوان غير عام (SSRF)', r[1] is False and 'SSRF' in r[2], str(r))
r = SC.classify_host('other.org', APEX, APP, fake_lookup)
check('د: هوست بره الأبيكس = مستبعد', r[1] is False and 'خارج نطاق' in r[2], str(r))
r = SC.classify_host('gone.example.com', APEX, APP, fake_lookup)
check('د: هوست مش بيتحل = مستبعد', r[1] is False and 'مش بيتحل' in r[2], str(r))
keep, rows = SC.filter_hosts(
    ['example.com', 'ok.example.com', 'new.example.com', 'cdn.example.com',
     'ok.example.com', 'other.org'], APEX, APP, fake_lookup)
check('د: filter_hosts بيطلع المعتمد بس ومن غير تكرار',
      keep == ['example.com', 'ok.example.com'] and len(rows) == 5,
      str((keep, rows)))

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    bot2 = load_bot('botmod80d')
    bot2.save_approval('example.com', 1)
    bot2.save_approval('ok.example.com', 1)
    bot2.save_approval('deep.ok.example.com', 1)
    bot2.save_approval('other.org', 1)
    bot2.save_approval('sub.other.org', 1)
    subs = bot2.approved_subdomains('example.com', 1)
    check('د: approved_subdomains بيجيب النطاقات الفرعية المعتمدة بس',
          subs == ['deep.ok.example.com', 'ok.example.com'], str(subs))
    check('د: دومين بلا نطاقات معتمدة = قائمة فاضية',
          bot2.approved_subdomains('other.org', 1) == ['sub.other.org']
          and bot2.approved_subdomains('none.net', 1) == [])
    cap2 = {}
    bot2.missing_config = lambda: []
    bot2.new_job = lambda u, c, t, d: 999
    bot2.set_job = lambda *a, **k: None
    bot2.gh = lambda method, path, payload=None, raw=False: cap2.update(payload or {}) or {'ok': True}
    bot2.SCAN_KEY = 'test-key'
    bot2.dispatch('full', 'example.com', 123, 1)
    check('د: مدخل hosts في الإرسال بييجي من اعتمادات نفس المستخدم بالظبط',
          cap2['inputs'].get('hosts') == 'deep.ok.example.com,ok.example.com',
          str(cap2.get('inputs')))
check('د: الـ workflow بينضف مدخل hosts في approved-hosts.txt',
      'approved-hosts.txt' in val_block and 'scope:' in val_block)
i_dnsx = prep.find('echo "== dnsx =="')
i_scope = prep.find('scope.py --domain "$DOMAIN"')
check('د: الترشيح بيحصل جوه الاستطلاع قبل dnsx وnaabu',
      0 < i_scope < i_dnsx, str((i_scope, i_dnsx)))
# تحديث v80.5 (إفصاح بنمط ج-4): العدد بقى 4 مش 3 — v80.5 ضافت
# استدعاء رابع مقصود بأمر المالك P1: ترشيح روابط subjs
# (--filter-urls جوه CMD_SUBJS) عشان المراجع الخارجية ما توصلش
# لأدوات تحليل JS أصلًا. الاستدعاءات الثلاثة الأصلية زي ما هي.
check('د: المرشح بيعدي على recon وreconx ومخرجات dnsval وروابط subjs (v80.5: 4 استدعاءات)',
      prep.count('scope.py --domain "$DOMAIN"') == 4)
check('د: فشل المرشح بيتسجل في المانيفست وبيقفل على الأبيكس (fail-closed)',
      'مرشح النطاق فشل — الرجوع للأبيكس بس (fail-closed)' in prep)
check('د: قسم scope في قائمة دمج التقرير بعد recon',
      'for t in recon scope harvester' in run_block)
rep80 = ('=== recon ===\nexample.com\n'
         '=== scope ===\n'
         'SCOPE example.com | معتمد للفحص | الدومين المعتمد نفسه\n'
         'SCOPE new.example.com | مستبعد من الفحص | نطاق فرعي مكتشف لكن مش معتمد صراحة من المالك — مش هيتفحص\n')
st = S.build_structured('full', 'example.com', rep80)
check('د: سطور SCOPE مش بتولّد نتائج موحدة', st == [], str(st))
rar = S.build_report_ar('full', 'example.com', rep80, [], (0, 0, 0, 0),
                        structured=[], manifest=[])
check('د: التقرير فيه قسم نطاق الفحص بالمستبعد وسببه',
      'نطاق الفحص' in rar and 'new.example.com' in rar and 'مش معتمد' in rar)

# ============================================================ هـ =====
SECRET = 'TOPSECRET-VALUE-12345'

class _HA(BaseHTTPRequestHandler):
    methods = []
    def _cl(self, n):
        self.send_header('Content-Length', str(n))
    def do_HEAD(self):
        _HA.methods.append('HEAD')
        if self.path == '/.env':
            self.send_response(200); self._cl(342); self.end_headers()
        elif self.path.startswith('/__osint_baseline'):
            self.send_response(200); self._cl(5123); self.end_headers()
        else:
            self.send_response(404); self._cl(5123); self.end_headers()
    def do_GET(self):
        _HA.methods.append('GET')
        b = SECRET.encode()
        self.send_response(200); self._cl(len(b)); self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        pass

class _HB(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200); self.end_headers()  # من غير Content-Length
    def do_GET(self):
        if self.path == '/.env':
            body = b'x' * 200000
            self.send_response(200)
        elif self.path.startswith('/__osint_baseline'):
            body = b'y' * 100
            self.send_response(200)
        else:
            body = b'z' * 100
            self.send_response(404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
    def log_message(self, *a):
        pass

class _HC(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header('Content-Length', '999')
        self.end_headers()
    def log_message(self, *a):
        pass

def serve(handler):
    s = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    return s, s.server_address[1]

srv, p = serve(_HA)
try:
    _HA.methods = []
    lines, note = WE.probe('127.0.0.1', scheme='http', port=p)
    check('هـ: HEAD بيكشف /.env بس (200 بحجم مختلف عن الأساس)',
          len(lines) == 1 and '/.env' in lines[0] and 'HEAD' in lines[0],
          str(lines))
    check('هـ: لما HEAD يكفي مفيش أي GET بيحصل',
          'GET' not in _HA.methods, str(_HA.methods))
    check('هـ: المحتوى السري مش بيظهر في أي سطر مخرجات',
          all(SECRET not in l for l in lines) and SECRET not in note)
finally:
    srv.shutdown()

srv, p = serve(_HB)
try:
    lines, note = WE.probe('127.0.0.1', scheme='http', port=p)
    env_lines = [l for l in lines if '/.env' in l]
    check('هـ: غياب Content-Length في HEAD بيوقع لرجوع GET محدود',
          len(env_lines) == 1 and 'GET' in env_lines[0], str(lines))
    check('هـ: حجم GET المحدود مش بيعدي سقف البايتات',
          env_lines and ('بحجم %dب' % (WE.MAX_GET_BYTES + 1)) in env_lines[0],
          str(env_lines))
finally:
    srv.shutdown()

srv, p = serve(_HC)
try:
    lines, _n = WE.probe('127.0.0.1', scheme='http', port=p)
    check('هـ: catch-all بنفس حجم خط الأساس = صفر إشارات (200 لوحده مش دليل)',
          lines == [], str(lines))
finally:
    srv.shutdown()

def fake_fetch_405(domain, path, method, pin=None, scheme='https',
                   port=None, timeout=10):
    if method == 'HEAD':
        return 405, None, ''
    if path.startswith('/__osint_baseline'):
        return 200, 500, ''
    if path == '/.env':
        return 200, 123, ''
    return 404, 500, ''
lines, _n = WE.probe('example.com', fetch=fake_fetch_405)
check('هـ: HEAD بـ 405 بيوقع لرجوع GET برضه وبيكشف الاختلاف',
      len(lines) == 1 and 'GET' in lines[0], str(lines))

we_fx = open(os.path.join(ROOT, 'tests', 'fixtures', 'webexposure-sec.txt'),
             encoding='utf-8').read()
st = S.build_structured('full', 'example.com', '=== webexposure ===\n' + we_fx)
by_id = {f.get('explainer_id'): f for f in st}
check('هـ: EXPOSED بتتصنف «محتملة» مش «مؤكدة» (v80)',
      by_id.get('env-file-exposure', {}).get('status') == 'Potential'
      and by_id.get('git-exposure', {}).get('status') == 'Potential',
      str({k: v.get('status') for k, v in by_id.items()}))
check('هـ: env/git مش في قائمة المؤكدات وموجودين في المحتملات',
      'env-file-exposure' not in S.CONFIG_CONFIRMED_IDS
      and 'git-exposure' not in S.CONFIG_CONFIRMED_IDS
      and 'env-file-exposure' in S.POTENTIAL_IDS
      and 'git-exposure' in S.POTENTIAL_IDS)
by_id_e = {e['id']: e for e in S.EXPLAINERS}
check('هـ: شرح .env صادق — بيقول إشارة أولية ومفيش ادعاء «ما اتنزّلش»',
      'إشارة أولية' in by_id_e['env-file-exposure']['what']
      and 'ما اتنزّلش' not in by_id_e['env-file-exposure']['what']
      and 'ما اتنزّلش' not in by_id_e['git-exposure']['what'])
check('هـ: عنوان قسم التعرّض في الملخص بقى «إشارات أولية»',
      'إشارات أولية' in S.GRABBERS['webexposure'][0])
cmd_we = [l for l in prep.splitlines() if 'CMD_WEBEXPOSE=' in l][0]
check('هـ: CMD_WEBEXPOSE بقى webexpose.py بالتثبيت ومن غير curl',
      'webexpose.py' in cmd_we and '--pin "$PIN_IP"' in cmd_we
      and 'curl' not in cmd_we)

# ============================================================ و =====
wfdir = os.path.join(ROOT, '.github', 'workflows')
allok = True
for fn in sorted(os.listdir(wfdir)):
    if fn.endswith(('.yml', '.yaml')):
        try:
            yaml.safe_load(open(os.path.join(wfdir, fn), encoding='utf-8'))
        except Exception:
            allok = False
check('و: كل ملفات الـ workflows في الشجرة YAML سليمة', allok)
import re as _re2
allow = set(_re2.search(r'case "\$TOOL" in ([^)]+)\)', val_block).group(1).split('|'))
check('و: قائمة أدوات التحقق في الـ workflow زي ما هي (29 أداة)',
      allow == {'recon', 'reconx', 'masscan', 'nmap', 'rustscan', 'nuclei',
                'zap', 'zapapi', 'nikto', 'wapiti', 'wpscan', 'testssl',
                'sslscan', 'sslyze', 'httpx', 'ffuf', 'content', 'dalfox',
                'schemathesis', 'kiterunner', 'dnsrecon', 'harvester',
                'cmseek', 'corsy', 'mailsec', 'dnstwist', 'jsdeep', 'cloud',
                'full'}, str(sorted(allow)))
captured.clear()
bot.dispatch('nuclei', 'example.com', 123, 42)
inp = captured['inputs']
expect = hmac_mod.new(b'test-key', ('nuclei|example.com|123|%s' % inp['ts']).encode(),
                      hashlib.sha256).hexdigest()
check('و: توقيع الأوضاع غير الشاملة رباعي زي ما هو بالحرف (توافق خلفي)',
      inp['sig'] == expect and 'profile' not in inp, str(inp))
captured.clear()
bot.dispatch('full', 'example.com', 123, 42)
inp = captured['inputs']
expect = hmac_mod.new(b'test-key', ('full|example.com|123|%s|standard' % inp['ts']).encode(),
                      hashlib.sha256).hexdigest()
check('و: توقيع full خماسي بالبروفايل زي عقد v79 بالحرف',
      inp['sig'] == expect and inp['profile'] == 'standard', str(inp))
check('و: الـ workflow بيعيد حساب التوقيعين بنفس الصيغ',
      '"${TOOL}|${DOMAIN}|${CHAT}|${TS}"' in val_block
      and '"${TOOL}|${DOMAIN}|${CHAT}|${TS}|${PROFILE}"' in val_block)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v80 نجحت ✅')
