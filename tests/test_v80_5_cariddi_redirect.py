# -*- coding: utf-8 -*-
"""v80.5 (إغلاق تحويلات cariddi) — ممنوع أي طلب يوصل لوجهة بره
النطاق، والمنع بيحصل قبل الاتصال مش بعده.

السبب الجذري (من الكود الفعلي، مش افتراضات):
- cariddi ‏(main + v1.4.6، ‏go.mod بيعلّق colly v2.3.0):
  ‏CreateColly في pkg/crawler/colly.go عمره ما بيظبط
  AllowedDomains ولا SetRedirectHandler ولا URLFilters.
- colly v2.3.0 ‏(colly.go:833-840): ‏isDomainAllowed بترجّع true
  لأي دومين طول ما AllowedDomains فاضية — فبوابة التحويلات
  اللي في المكتبة مفتوحة على الآخر في إعداد cariddi، وعميل
  HTTP بيتبع لحد ١٠ تحويلات لأي هوست، وكل قفزة طلب حقيقي.
- cariddi ما بيقدّمش أي علم لتعطيل/تقييد التحويلات. لكنه
  بيدعم -proxy ‏(pkg/input/flags.go:128): بيتركّب
  http.Transport{Proxy: http.ProxyURL(...)} وكل الطلبات —
  بذور وروابط وقفزات تحويل — بتعدّي على البروكسي الأول
  ‏(من غير -proxy النقل مخصص وProxy بتاعه nil فمتغيرات
  البيئة HTTP_PROXY ما بتأثرش أصلًا — العلم هو الطريق الوحيد).

الإصلاح: بوابة scanner/scope_proxy.py — بروكسي تمرير محلي
بقائمة سماح تامة (سياستها ../approved-hosts.txt نفسها) بيقرر
على الهوست قبل أي اتصال: CONNECT المرفوض بياخد 403 والبوابة
ما بتتصلش بالوجهة أصلًا، وطلب HTTP المرفوض نفس الشيء.

الإثبات هنا بخادم خارجي وهمي بسجل طلبات: في كل حالات الرفض
السجل لازم يفضل فاضي تمامًا (صفر طلبات) — مش بنكتفي بفحص
مخرجات الأداة. وفيه حالة تحكم أولى بتثبت إن السجل شغال أصلًا
(طلب مباشر من غير بوابة بيتسجل)، عشان «صفر» يبقى له معنى.

كل الهوستات .test وبتتحل محليًا بس (--resolve بتاع البوابة +
127.0.0.1) — مفيش أي نطاق خارجي حقيقي في الاختبارات دي.

التشغيل:  python3 tests/test_v80_5_cariddi_redirect.py
"""
import http.server
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []
SKIPPED = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def skip(name, why):
    print('⚠️ SKIPPED ' + name + ' — ' + why)
    SKIPPED.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SP = load('scope_proxy_v805', 'scanner/scope_proxy.py')

# ================= الخوادم الوهمية =================
INSCOPE_LOG = []
EXTERNAL_LOG = []
LOG_LOCK = threading.Lock()
ROUTES = {}  # (host, path) -> (code, headers, body)


def _handler(log, is_external):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *a):
            pass

        def _go(self):
            host = (self.headers.get('Host') or '').split(':')[0].lower()
            with LOG_LOCK:
                log.append((host, self.command, self.path))
            if is_external:
                body = b'EXTERNAL-REACHED'
                self._send(200, {}, body)
                return
            key = (host, self.path)
            code, headers, body = ROUTES.get(
                key, (404, {}, b'not-found'))
            self._send(code, headers, body)

        def _send(self, code, headers, body):
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)

        do_GET = _go
        do_POST = _go
        do_HEAD = _go
    return H


def start_server(log, is_external):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0),
                                            _handler(log, is_external))
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


inscope_srv, PI = start_server(INSCOPE_LOG, False)
external_srv, PE = start_server(EXTERNAL_LOG, True)


def redir(location):
    return (302, {'Location': location}, b'')


ROUTES.update({
    ('target.test', '/'): (200, {'Content-Type': 'text/html'},
                           b'<html><body>'
                           b'<a href="/redir-external">ext</a>'
                           b'<a href="/redir-internal">int</a>'
                           b'</body></html>'),
    ('target.test', '/landing'): (200, {}, b'INSIDE-LANDING-OK'),
    ('target.test', '/redir-internal'):
        redir('http://target.test:%d/landing' % PI),
    ('target.test', '/redir-approved-sub'):
        redir('http://www.target.test:%d/subpage' % PI),
    ('www.target.test', '/subpage'): (200, {}, b'APPROVED-SUBPAGE-OK'),
    ('target.test', '/redir-external'):
        redir('http://evil.test:%d/' % PE),
    ('target.test', '/redir-chain'):
        redir('http://target.test:%d/hop2' % PI),
    ('target.test', '/hop2'):
        redir('http://evil.test:%d/' % PE),
    ('target.test', '/redir-lookalike-suffix'):
        redir('http://target.test.evil.test:%d/' % PE),
    ('target.test', '/redir-lookalike-concat'):
        redir('http://eviltarget.test:%d/' % PE),
    ('target.test', '/redir-unapproved-sub'):
        redir('http://unapproved.target.test:%d/' % PE),
    ('target.test', '/redir-userinfo'):
        redir('http://target.test@evil.test:%d/' % PE),
})

# ---------- حالة التحكم: سجل الخارجي حي وبيسجل فعلًا ----------
import http.client  # noqa: E402
c = http.client.HTTPConnection('127.0.0.1', PE, timeout=10)
c.request('GET', '/', headers={'Host': 'evil.test'})
resp = c.getresponse()
resp.read()
c.close()
check('تحكم: الخادم الخارجي بيسجل الطلبات فعلًا (طلب مباشر اتسجل)',
      len(EXTERNAL_LOG) == 1 and EXTERNAL_LOG[0][0] == 'evil.test',
      EXTERNAL_LOG)
with LOG_LOCK:
    EXTERNAL_LOG.clear()
    INSCOPE_LOG.clear()

# ================= تشغيل البوابة =================
TD = tempfile.mkdtemp(prefix='v805gate-')
POLICY = os.path.join(TD, 'policy.txt')
with open(POLICY, 'w', encoding='utf-8') as f:
    f.write('target.test\nwww.target.test\n')
GATE_LOG = os.path.join(TD, 'gate.log')

_probe = socket.socket()
_probe.bind(('127.0.0.1', 0))
PP = _probe.getsockname()[1]
_probe.close()

RESOLVES = ['target.test=127.0.0.1', 'www.target.test=127.0.0.1',
            'evil.test=127.0.0.1', 'target.test.evil.test=127.0.0.1',
            'eviltarget.test=127.0.0.1', 'unapproved.target.test=127.0.0.1']
gate_cmd = [sys.executable,
            os.path.join(ROOT, 'scanner', 'scope_proxy.py'),
            '--policy', POLICY, '--port', str(PP), '--log', GATE_LOG]
for r in RESOLVES:
    gate_cmd += ['--resolve', r]
gate = subprocess.Popen(gate_cmd, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, text=True)
up = False
for _ in range(100):
    try:
        with socket.create_connection(('127.0.0.1', PP), timeout=1):
            up = True
            break
    except OSError:
        if gate.poll() is not None:
            break
        time.sleep(0.1)
check('البوابة اشتغلت وبتسمع على 127.0.0.1', up and gate.poll() is None)


def gate_log_text():
    try:
        return open(GATE_LOG, encoding='utf-8').read()
    except OSError:
        return ''


def ext_count():
    with LOG_LOCK:
        return len(EXTERNAL_LOG)


def in_paths():
    with LOG_LOCK:
        return [p for _, _, p in INSCOPE_LOG]


opener = urllib.request.build_opener(urllib.request.ProxyHandler(
    {'http': 'http://127.0.0.1:%d' % PP,
     'https': 'http://127.0.0.1:%d' % PP}))


def fetch(url):
    """بيرجّع (status, body) — بيتتبع التحويلات زي عميل Go بالظبط:
    كل قفزة طلب جديد من البوابة."""
    try:
        with opener.open(url, timeout=15) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        e.read()
        return e.code, b''
    except urllib.error.URLError as e:
        return None, str(e).encode()


# ---------- (١) تحويل داخلي مسموح وبيشتغل ----------
st, body = fetch('http://target.test:%d/redir-internal' % PI)
check('(١) تحويل داخلي (داخل → داخل): بيعدّي وبيوصل للهدف',
      st == 200 and body == b'INSIDE-LANDING-OK', (st, body))
check('(١) الخادم الداخلي شاف الطلبين (التحويل + الوجهة)',
      '/redir-internal' in in_paths() and '/landing' in in_paths(),
      in_paths())
check('(١) الخارجي ما استقبلش حاجة', ext_count() == 0)

# ---------- (٢) تحويل لفرعي معتمد صراحة: مسموح ----------
st, body = fetch('http://target.test:%d/redir-approved-sub' % PI)
check('(٢) تحويل لفرعي مكتوب في السياسة (www): بيعدّي',
      st == 200 and body == b'APPROVED-SUBPAGE-OK', (st, body))
check('(٢) الخارجي ما استقبلش حاجة', ext_count() == 0)

# ---------- (٣) تحويل خارجي: مرفوض قبل الاتصال ----------
st, _ = fetch('http://target.test:%d/redir-external' % PI)
check('(٣) تحويل خارجي: الرد 403 من البوابة عند قفزة التحويل',
      st == 403, st)
check('(٣) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)
check('(٣) سجل البوابة فيه DENY باسم الهوست الخارجي',
      'DENY' in gate_log_text() and 'evil.test' in gate_log_text())

# ---------- (٤) سلسلة تحويلات بتنتهي بره: بتتوقف عند أول قفزة خارجية ----
st, _ = fetch('http://target.test:%d/redir-chain' % PI)
check('(٤) سلسلة (داخل → داخل → خارج): بتتوقف 403 عند أول قفزة خارجية',
      st == 403, st)
check('(٤) القفزة الداخلية الوسيطة حصلت فعلًا (/hop2 اتزار)',
      '/hop2' in in_paths(), in_paths())
check('(٤) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

# ---------- (٥) شبيه لاحق + شبيه لاصق: مرفوضان ----------
for path, label in (('/redir-lookalike-suffix', 'لاحق target.test.evil.test'),
                    ('/redir-lookalike-concat', 'لاصق eviltarget.test')):
    st, _ = fetch('http://target.test:%d%s' % (PI, path))
    check('(٥) تحويل لشبيه %s: مرفوض 403' % label, st == 403, st)
check('(٥) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

# ---------- (٦) فرعي غير معتمد: مرفوض ----------
st, _ = fetch('http://target.test:%d/redir-unapproved-sub' % PI)
check('(٦) تحويل لفرعي مش مكتوب في السياسة: مرفوض 403', st == 403, st)
check('(٦) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

# ---------- (٧) خدعة userinfo: مرفوضة ----------
st, _ = fetch('http://target.test:%d/redir-userinfo' % PI)
check('(٧) تحويل بصيغة target.test@evil.test: الهوست الحقيقي خارجي '
      '— مرفوض 403', st == 403, st)
check('(٧) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

# ---------- (٨) طلب مباشر خارجي (بذرة/رابط زحف): مرفوض ----------
st, _ = fetch('http://evil.test:%d/direct' % PE)
check('(٨) طلب مباشر لهوست خارجي من البوابة: مرفوض 403', st == 403, st)
check('(٨) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

# ---------- (٩) CONNECT: مرفوح بره / مسموح جوه ----------
def raw_connect(authority):
    s = socket.create_connection(('127.0.0.1', PP), timeout=10)
    s.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n'
               % (authority, authority)).encode())
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return s, buf


s, resp = raw_connect('evil.test:443')
check('(٩) CONNECT لهوست خارجي: مرفوض 403 قبل أي اتصال',
      b'403' in resp.split(b'\r\n')[0], resp.split(b'\r\n')[0])
s.close()
check('(٩) إثبات السجل: الخارجي استقبل صفر طلبات',
      ext_count() == 0, EXTERNAL_LOG)

s, resp = raw_connect('target.test:%d' % PI)
first = resp.split(b'\r\n')[0]
ok200 = b'200' in first
tunneled = b''
if ok200:
    s.sendall(b'GET /landing HTTP/1.1\r\nHost: target.test\r\n'
              b'Connection: close\r\n\r\n')
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        tunneled += chunk
s.close()
check('(٩) CONNECT لهوست داخلي: 200 والنفق بيوصّل للهدف فعلًا',
      ok200 and b'INSIDE-LANDING-OK' in tunneled, (first, tunneled[:80]))

# ---------- (١٠) فشل البوابة = مفيش بوابة (fail-closed) ----------
def gate_start(args):
    p = subprocess.run([sys.executable,
                        os.path.join(ROOT, 'scanner', 'scope_proxy.py')]
                       + args, capture_output=True, text=True, timeout=30)
    return p.returncode


rc = gate_start(['--policy', os.path.join(TD, 'missing.txt'),
                 '--port', '0'])
check('(١٠) سياسة ناقصة: البوابة بترفض تشتغل (خروج ≠ 0)', rc != 0, rc)
empty = os.path.join(TD, 'empty.txt')
open(empty, 'w').close()
rc = gate_start(['--policy', empty, '--port', '0'])
check('(١٠) سياسة فاضية: البوابة بترفض تشتغل (خروج ≠ 0)', rc != 0, rc)
bad = os.path.join(TD, 'bad.txt')
with open(bad, 'w') as f:
    f.write('not a host!!\n')
rc = gate_start(['--policy', bad, '--port', '0'])
check('(١٠) سياسة فيها سطر تالف: البوابة بترفض تشتغل (خروج ≠ 0)',
      rc != 0, rc)

# ---------- (١١) وحدة السياسة: مطابقة تامة بس ----------
pol = SP.Policy.load(POLICY)
check('(١١) السياسة: الجذر والفرعي المعتمد بيعدّوا',
      pol.allows('target.test') and pol.allows('www.target.test'))
check('(١١) السياسة: فرعي غير مكتوب بيترفض',
      not pol.allows('unapproved.target.test'))
check('(١١) السياسة: شبيه لاحق/لاصق بيترفض',
      not pol.allows('target.test.evil.test')
      and not pol.allows('eviltarget.test'))
check('(١١) السياسة: التطبيع (حالة/نقطة أخيرة) مش ثغرة',
      pol.allows('TARGET.TEST') and pol.allows('target.test.'))

# ---------- (١٢) cariddi الحقيقي من خلال البوابة (لو متاح) ----------
cariddi_bin = os.environ.get('CARIDDI_BIN') or \
    '/tmp/cariddi-research/cariddi' if os.path.exists(
        '/tmp/cariddi-research/cariddi') else shutil.which('cariddi')
if not cariddi_bin or not os.path.exists(cariddi_bin):
    skip('(١٢) cariddi الحقيقي من البوابة',
         'بيناري cariddi مش متاح في البيئة دي')
else:
    with LOG_LOCK:
        EXTERNAL_LOG.clear()
        INSCOPE_LOG.clear()
    run_dir = tempfile.mkdtemp(prefix='v805cariddi-real-')
    seeds = ('http://target.test:%d/redir-external\n'
             'http://target.test:%d/redir-internal\n'
             'http://target.test:%d/\n' % (PI, PI, PI))
    try:
        proc = subprocess.run(
            [cariddi_bin, '-e', '-s', '-c', '2',
             '-proxy', 'http://127.0.0.1:%d' % PP],
            input=seeds, capture_output=True, text=True,
            timeout=240, cwd=run_dir)
        out = proc.stdout + proc.stderr
        ran = True
    except (subprocess.TimeoutExpired, OSError) as exc:
        ran = False
        out = str(exc)
    check('(١٢) cariddi الحقيقي اشتغل من البوابة وخلّص', ran,
          out[-200:] if not ran else '')
    if ran:
        check('(١٢) cariddi وصل للتحويل الداخلي ونزل /landing',
              '/landing' in in_paths(), in_paths())
        check('(١٢) إثبات السجل: الخارجي استقبل صفر طلبات أثناء '
              'زحف cariddi الحقيقي (بذور + روابط + تحويلات)',
              ext_count() == 0, EXTERNAL_LOG)

# ---------- (١٣) أسلاك الـ workflow ثابتة ----------
wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('(١٣) نسختا scan.yml متطابقتان', wf_text == prep_text)
m = re.search(r"CMD_CARIDDI='([^']*)'", wf_text)
cmd = m.group(1) if m else ''
check('(١٣) CMD_CARIDDI بيمرّر cariddi من البوابة (-proxy)',
      '-proxy http://127.0.0.1:18089' in cmd)
check('(١٣) CMD_CARIDDI بيشغّل scope_proxy.py بسياسة approved-hosts',
      'scope_proxy.py' in cmd and '--policy ../approved-hosts.txt' in cmd)
_i_proxy_fail = cmd.find('بوابة النطاق (scope proxy) ما اشتغلتش')
_i_cariddi = cmd.find('cariddi -e -s')
check('(١٣) فرع فشل البوابة (fail-closed + exit 1) قبل استدعاء cariddi',
      _i_proxy_fail != -1 and _i_cariddi != -1
      and _i_proxy_fail < _i_cariddi
      and 'exit 1' in cmd[_i_proxy_fail:_i_cariddi + 1], cmd[:80])
check('(١٣) فرع غياب/فراغ السياسة fail-closed موجود',
      'ملف سياسة النطاق' in cmd and 'approved-hosts.txt' in cmd)

gate.terminate()
try:
    gate.wait(timeout=10)
except subprocess.TimeoutExpired:
    gate.kill()
inscope_srv.shutdown()
external_srv.shutdown()

print()
print('سجل البوابة: ALLOW=%s DENY-lines=%s' % (
    gate_log_text().count(' ALLOW '), gate_log_text().count(' DENY ')))
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS' + (' (SKIPPED: %d — %s)' % (len(SKIPPED), SKIPPED)
                    if SKIPPED else ''))
