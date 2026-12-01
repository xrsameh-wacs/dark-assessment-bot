# -*- coding: utf-8 -*-
"""اختبارات v80.3 — إصلاحات مراجعة المالك على v80.2 (سلوكية).

أ) تشديد DNS في scope.py: رد TCP لسه مقتطع (TC=1) بيترفض،
   RCODE غير NOERROR بيترفض (وNXDOMAIN نتيجة سلبية منفصلة
   مش إجابة عناوين)، OPCODE غير القياسي بيترفض، QDCOUNT
   لازم 1 بالظبط — والكنترول السليم لسه بيعدي.
ب) run_tool بعقد المخرجات المعلنة الصريح: مسح مخرجات
   المحاولة الفاشلة قبل الإعادة (جزئي ما بينقذش)، أداة
   متعددة المخرجات ناقصها واحد = FAILED باسمه، عقد عدم
   الفراغ (+)، أنماط glob للهواتف الحلقية، ورجوع حالات
   تسجيل v80.2 بنفس النتائج.
ج) بوابة Wapiti بدلالات v80.3: فشل ربط المالك على إرسال
   موقّع سليم = التفعيل بيترفض وبيتسجل والفحص بيكمل سلبي
   (قفل مفروض عبر GITHUB_ENV)، وفساد السلامة نفسه لسه
   إيقاف أمني كامل.
"""
import hashlib
import hmac as hmac_mod
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import scope as SC  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


def hmac_hex(key, msg):
    return hmac_mod.new(key.encode(), msg.encode(),
                        hashlib.sha256).hexdigest()


KEY = 'test-key-803'

import yaml  # noqa: E402
wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('النسختان متطابقتان بايت بايت', wf_text == prep_text)
wf = yaml.safe_load(wf_text)
check('الـ workflow صالح: 35 وظيفة و9 مدخلات',
      len(wf['jobs']) == 35
      and len(wf[True]['workflow_dispatch']['inputs']) == 9)
scan = wf['jobs']['scan']
steps = scan['steps']
val_step = [st for st in steps if (st.get('name') or '')
            .startswith('Validate input')][0]
val_block = val_step['run']
run_step = [st for st in steps if (st.get('name') or '')
            .startswith('Run orchestrated')][0]
run_block = run_step['run']
sig2_block = val_block.split('sig2-verify-begin', 1)[1] \
    .split('\n', 1)[1].split('sig2-verify-end')[0]


def run_block_sh(block, env_extra, workdir):
    bindir = os.path.join(workdir, 'bin')
    os.makedirs(bindir, exist_ok=True)
    for tool in ('curl', 'sudo'):
        p = os.path.join(bindir, tool)
        with open(p, 'w') as f:
            f.write('#!/bin/sh\nexit 0\n')
        os.chmod(p, 0o755)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    env.update(env_extra)
    return subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                           'pipefail', '-c', block],
                          cwd=workdir, env=env, capture_output=True,
                          text=True, timeout=120)


def read_manifest(workdir, sub='out'):
    mp = os.path.join(workdir, sub, 'tools-manifest.jsonl')
    if not os.path.exists(mp):
        return []
    out = []
    for line in open(mp, encoding='utf-8'):
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


# ============================================================ أ) DNS ====
def _dns_resp(query, flags=0x8180, answers=(), qd=1):
    rid, = struct.unpack('>H', query[:2])
    end = query.index(b'\x00', 12)
    qsec = query[12:end + 5]
    if qd == 0:
        qsec = b''
    elif qd == 2:
        qsec = qsec + qsec
    hdr = struct.pack('>HHHHHH', rid, flags, qd, len(answers), 0, 0)
    ans = b''
    for typ, rd in answers:
        ans += b'\xc0\x0c' + struct.pack('>HHIH', typ, 1, 60, len(rd)) + rd
    return hdr + qsec + ans


A_IP = '93.184.216.34'
A_RD = socket.inet_aton(A_IP)
QUERY = SC._build_query('example.com', 1, 4242)

recs, tc = SC._parse_response(
    _dns_resp(QUERY, answers=[(1, A_RD)]), 4242, 'example.com', 1)
check('أ: كنترول — رد NOERROR سليم بيعدي زي ما هو',
      recs == [('A', A_IP)] and tc is False, str(recs))


def _raises(pkt, exc=ValueError):
    try:
        SC._parse_response(pkt, 4242, 'example.com', 1)
        return False
    except exc:
        return True
    except Exception:
        return False


check('أ: RCODE=SERVFAIL بيترفض (مش إجابة)',
      _raises(_dns_resp(QUERY, flags=0x8182, answers=[(1, A_RD)])))
check('أ: RCODE=REFUSED بيترفض',
      _raises(_dns_resp(QUERY, flags=0x8185, answers=[(1, A_RD)])))
check('أ: RCODE=NXDOMAIN بيترفع كنتيجة سلبية منفصلة (NxDomainError)',
      _raises(_dns_resp(QUERY, flags=0x8183), exc=SC.NxDomainError))
check('أ: OPCODE غير قياسي (1) بيترفض',
      _raises(_dns_resp(QUERY, flags=0x8980, answers=[(1, A_RD)])))
check('أ: QDCOUNT=0 بيترفض',
      _raises(_dns_resp(QUERY, qd=0, answers=[(1, A_RD)])))
check('أ: QDCOUNT=2 بيترفض',
      _raises(_dns_resp(QUERY, qd=2, answers=[(1, A_RD)])))


# --- نقل وهمي (نفس نمط v80.2): NXDOMAIN بيرجع قائمة فاضية ---
class FakeUDP:
    def __init__(self, responder):
        self.responder = responder
        self.queue = []

    def settimeout(self, _t):
        pass

    def sendto(self, data, _addr):
        self.queue = list(self.responder(data))

    def recvfrom(self, _n):
        if self.queue:
            return self.queue.pop(0)
        raise socket.timeout('no more packets')

    def close(self):
        pass


class FakeTCP:
    flags = 0x8180

    def settimeout(self, _t):
        pass

    def connect(self, _addr):
        pass

    def sendall(self, data):
        q = data[2:]
        resp = _dns_resp(q, flags=FakeTCP.flags, answers=[(1, A_RD)])
        FakeTCP.payload = struct.pack('>H', len(resp)) + resp

    def recv(self, n):
        chunk, FakeTCP.payload = FakeTCP.payload[:n], \
            FakeTCP.payload[n:]
        return chunk

    def close(self):
        pass


class SocketShim:
    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_DGRAM = socket.SOCK_DGRAM
    SOCK_STREAM = socket.SOCK_STREAM
    timeout = socket.timeout

    def __init__(self, udp_responder):
        self.udp_responder = udp_responder

    def socket(self, _fam, typ):
        if typ == socket.SOCK_STREAM:
            return FakeTCP()
        return FakeUDP(self.udp_responder)

    def gethostbyname(self, name):
        return socket.gethostbyname(name)


def dns_via_shim(responder, name='example.com', **kw):
    logs = []
    real = SC.socket
    SC.socket = SocketShim(responder)
    try:
        kw.setdefault('server', '127.0.0.1')
        kw.setdefault('port', 5353)
        kw.setdefault('timeout', 1.0)
        kw.setdefault('log', logs.append)
        return SC.dns_query(name, 'A', **kw), logs
    finally:
        SC.socket = real


GOOD_ADDR = ('127.0.0.1', 5353)
recs, _logs = dns_via_shim(
    lambda q: [(_dns_resp(q, flags=0x8183), GOOD_ADDR)])
check('أ: NXDOMAIN عبر النقل بيرجع قائمة فاضية (مش إجابة عناوين '
      'ومش خطأ)', recs == [], str(recs))

_q = lambda n, qt: dns_via_shim(  # noqa: E731
    lambda q: [(_dns_resp(q, flags=0x8183), GOOD_ADDR)], name=n)[0]
chain = SC.resolve_chain('ghost.example.com', query=_q)
check('أ: سلسلة اسم NXDOMAIN بتخلص فاضية من غير خطأ نقل',
      chain['a'] == [] and chain['aaaa'] == []
      and chain['error'] is None, str(chain))
cls = SC.classify_host_dns('ghost.example.com', 'example.com', set(),
                           query=_q)
check('أ: هوست NXDOMAIN بيتصنف «مش بيتحل» بصراحة مش خطأ تحقق',
      cls is not None and cls[1] is False and 'مش بيتحل' in cls[2],
      str(cls))

try:
    dns_via_shim(lambda q: [(_dns_resp(q, flags=0x8182,
                                       answers=[(1, A_RD)]), GOOD_ADDR)],
                 attempts=1)
    _sf = False
except RuntimeError:
    _sf = True
check('أ: SERVFAIL على كل المحاولات → الاستعلام بيفشل بنضافة', _sf)

# اقتطاع على القناتين: UDP مقتطع وTCP لسه مقتطع → مفيش قبول جزئي
FakeTCP.flags = 0x8380
try:
    dns_via_shim(lambda q: [(_dns_resp(q, flags=0x8380, answers=()),
                             GOOD_ADDR)], attempts=1)
    _tc_both = False
except RuntimeError:
    _tc_both = True
finally:
    FakeTCP.flags = 0x8180
check('أ: TC على UDP ولسه TC على TCP → بيترفض (مفيش قبول جزئي)',
      _tc_both)


# --- قناة TCP حقيقية: رد لسه مقتطع بيترفض صراحة ---
def _tcp_server_once(flags):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    srv.settimeout(5)

    def serve():
        try:
            conn, _a = srv.accept()
            hdr = conn.recv(2)
            (mlen,) = struct.unpack('>H', hdr)
            data = b''
            while len(data) < mlen:
                chunk = conn.recv(mlen - len(data))
                if not chunk:
                    break
                data += chunk
            resp = _dns_resp(data, flags=flags, answers=[(1, A_RD)])
            conn.sendall(struct.pack('>H', len(resp)) + resp)
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


_port = _tcp_server_once(0x8380)
try:
    SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 2.0,
                      lambda m: None)
    _tcp_tc = False
    _tcp_tc_msg = ''
except ValueError as e:
    _tcp_tc = True
    _tcp_tc_msg = str(e)
check('أ: قناة TCP حقيقية: رد لسه مقتطع (TC=1) بيترفض صراحة',
      _tcp_tc and 'مقتطع' in _tcp_tc_msg, _tcp_tc_msg)
_port = _tcp_server_once(0x8183)
recs = SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 2.0,
                         lambda m: None)
check('أ: قناة TCP حقيقية: NXDOMAIN بيرجع قائمة فاضية', recs == [],
      str(recs))

# ==================================================== ب) run_tool ======
prelude = run_block.split('# ---------- أوامر الأدوات')[0]
check('ب: عقد v80.3 موجود (مخرجات معلنة صريحة عند الاستدعاء)',
      'v80.3.1: النجاح = خروج 0' in run_block
      and 'sec-$name.txt' not in run_block.split('run_tool() {')[1]
      .split('\n          }')[0])

import re as _re  # noqa: E402
_pat = _re.compile(
    r'''run_tool\s+[a-z0-9_]+\s+\d+\s+("(?:[^"\\]|\\.)*"|'[^']*')''')
_all = list(_pat.finditer(wf_text))
_with = sum(1 for m in _all
            if wf_text[m.end():m.end() + 2].startswith(" '"))
check('ب: كل مواقع الاستدعاء (158) شايلة وسيط المخرجات المعلنة',
      _with == len(_all) == 158,
      '%d/%d' % (_with, len(_all)))

DRIVER = r'''
run_tool flaky 30 'c=$(cat cnt-flaky 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-flaky; if [ $c -eq 1 ]; then printf "PARTIAL" > sec-flaky.txt; exit 1; fi; printf "FULL-RESULT\n" > sec-flaky.txt' 'sec-flaky.txt'
run_tool alwaysfail 30 'c=$(cat cnt-af 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-af; if [ $c -eq 1 ]; then printf "STALE-PARTIAL" > sec-alwaysfail.txt; fi; exit 1' 'sec-alwaysfail.txt'
run_tool multiout 30 'printf "A\n" > out-a.txt' 'out-a.txt,out-b.txt'
run_tool multifull 30 'printf "A\n" > out-a.txt; printf "B\n" > out-b.txt' 'out-a.txt,out-b.txt'
run_tool needcontent 30 ': > sec-needcontent.txt' 'sec-needcontent.txt+'
run_tool hascontent 30 'printf "data\n" > sec-hascontent.txt' 'sec-hascontent.txt+'
run_tool globtool 30 'printf "x\n" > sec-globtool-1.txt' 'sec-globtool-*.txt'
run_tool globmiss 30 'true' 'sec-globmiss-*.txt'
run_tool stubok 30 'printf "finding one\n" > sec-stubok.txt' 'sec-stubok.txt'
run_tool stubmissing 30 'cp /dev/null sec-stubmissing.txt && rm sec-stubmissing.txt' 'sec-stubmissing.txt'
run_tool stubfatal 30 'echo "stubfatal: command not found" >&2; : > sec-stubfatal.txt' 'sec-stubfatal.txt'
'''


def run_prelude(driver=DRIVER, extra_env=None):
    td = tempfile.mkdtemp(prefix='v803-tools-')
    work = os.path.join(td, 'work')
    os.makedirs(os.path.join(work, 'scanner'))
    with open(os.path.join(work, 'scanner', 'guard.py'), 'w') as f:
        f.write('# stub guard (recheck passes)\n')
    # v80.3.6: الـblob الخارجي scanner/rtclean.b64 بيتحط في
    # scanner/ بتاعة بيئة الشغل (نفس تخطيط الـcheckout الحقيقي)
    # عشان مسار الـfallback في الكتلة يلاقيه — قبل v80.3.6 كان
    # الـbase64 مضمّنًا في الكتلة نفسها فمكنش محتاج ملف خارجي.
    with open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
              'rb') as f:
        _b64data = f.read()
    with open(os.path.join(work, 'scanner', 'rtclean.b64'),
              'wb') as f:
        f.write(_b64data)
    with open(os.path.join(work, 'guard-pin.txt'), 'w') as f:
        f.write('93.184.216.34\n')
    with open(os.path.join(work, 'guard-pins.txt'), 'w') as f:
        f.write('93.184.216.34 example.com\n')
    env = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
           'TG': 'stub', 'WAPITI_ACTIVE': 'off', 'OWNER_CHAT_ID': '123'}
    if extra_env:
        env.update(extra_env)
    r = run_block_sh(prelude + driver, env, work)
    man = {e['tool']: e for e in read_manifest(work)}
    return r, man, os.path.join(work, 'out')


r, man, outdir = run_prelude()
check('ب: المقدمة + الدرايفر بيكملوا من غير أخطاء شل',
      r.returncode == 0, r.stderr[-200:] if r.returncode else '')
check('ب: محاولة أولى فاشلة بملف جزئي + إعادة ناجحة → SUCCESS',
      man.get('flaky', {}).get('status') == 'SUCCESS',
      str(man.get('flaky')))
_flaky = open(os.path.join(outdir, 'sec-flaky.txt'),
              encoding='utf-8').read() \
    if os.path.exists(os.path.join(outdir, 'sec-flaky.txt')) else ''
check('ب: المحتوى المسجل هو منتج المحاولة التانية مش الجزئي',
      _flaky == 'FULL-RESULT\n', repr(_flaky))
check('ب: فشل المحاولتين → FAILED رغم وجود جزئي في الأولى',
      man.get('alwaysfail', {}).get('status') == 'FAILED',
      str(man.get('alwaysfail')))
check('ب: الملف الجزئي القديم اتمسح قبل الإعادة (مش موجود بعد الفشل)',
      not os.path.exists(os.path.join(outdir, 'sec-alwaysfail.txt')))
check('ب: متعدد المخرجات ناقصه واحد → FAILED والمفقود متسمي في السبب',
      man.get('multiout', {}).get('status') == 'FAILED'
      and 'out-b.txt' in man['multiout'].get('reason', ''),
      str(man.get('multiout')))
check('ب: متعدد المخرجات كامل → SUCCESS',
      man.get('multifull', {}).get('status') == 'SUCCESS',
      str(man.get('multifull')))
check('ب: مخرَج معلن بعقد محتوى (+) وهو فاضي → FAILED باسمه',
      man.get('needcontent', {}).get('status') == 'FAILED'
      and 'sec-needcontent.txt' in man['needcontent'].get('reason', ''),
      str(man.get('needcontent')))
check('ب: مخرَج بعقد محتوى (+) وفيه محتوى → SUCCESS',
      man.get('hascontent', {}).get('status') == 'SUCCESS',
      str(man.get('hascontent')))
check('ب: مخرَج glob بمطابق من المحاولة → SUCCESS',
      man.get('globtool', {}).get('status') == 'SUCCESS',
      str(man.get('globtool')))
check('ب: مخرَج glob من غير أي مطابق وخروج 0 → FAILED',
      man.get('globmiss', {}).get('status') == 'FAILED',
      str(man.get('globmiss')))
check('ب: رجوع v80.2 — ناجحة بمخرَج حقيقي → SUCCESS',
      man.get('stubok', {}).get('status') == 'SUCCESS',
      str(man.get('stubok')))
check('ب: رجوع v80.2 — خروج 0 من غير المخرَج المعلن → FAILED',
      man.get('stubmissing', {}).get('status') == 'FAILED',
      str(man.get('stubmissing')))
check('ب: رجوع v80.2 — مخرَج فاضي + خطأ قاتل في اللوج → FAILED',
      man.get('stubfatal', {}).get('status') == 'FAILED',
      str(man.get('stubfatal')))

# ==================================================== ج) بوابة Wapiti ===
def run_sig2(env_extra):
    td = tempfile.mkdtemp(prefix='v803-sig2-')
    bindir = os.path.join(td, 'bin')
    os.makedirs(bindir)
    with open(os.path.join(bindir, 'curl'), 'w') as f:
        f.write('#!/bin/sh\nexit 0\n')
    os.chmod(os.path.join(bindir, 'curl'), 0o755)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    genv = os.path.join(td, 'github_env.txt')
    base = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
            'TS': '1700000000', 'PROFILE': 'standard', 'SCAN_KEY': KEY,
            'TG': 'stub', 'GITHUB_ENV': genv}
    base.update(env_extra)
    env.update(base)
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', sig2_block],
                       cwd=td, env=env, capture_output=True, text=True,
                       timeout=60)
    man = ''
    mp = os.path.join(td, 'out', 'tools-manifest.jsonl')
    if os.path.exists(mp):
        man = open(mp, encoding='utf-8').read()
    genv_txt = open(genv, encoding='utf-8').read() \
        if os.path.exists(genv) else ''
    return r.returncode, man, genv_txt


sig2_on = hmac_hex(KEY, 'sig2|nuclei|example.com|123|1700000000||on|123')
sig2_off = hmac_hex(KEY, 'sig2|nuclei|example.com|123|1700000000||off|')
rc, man, genv = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                          'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': ''})
check('ج: sig2 سليم + نشط + سر الربط غائب → التفعيل بيترفض وبيتسجل '
      'والخطوة بتعدي (الفحص بيكمل سلبي)',
      rc == 0 and 'ACTIVE-REJECTED' in man
      and 'SECURITY-ABORT' not in man, str((rc, man[:120])))
check('ج: القفل بيتفرض على خطوة التشغيل عبر GITHUB_ENV',
      'WAPITI_ACTIVE=off' in genv, repr(genv))
rc, man, genv = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                          'WAPITI_ACTIVE': 'on',
                          'OWNER_CHAT_ID': '999'})
check('ج: sig2 سليم + نشط + محادثة مش مطابقة للربط → نفس الرفض '
      'الهادي والكمال السلبي',
      rc == 0 and 'ACTIVE-REJECTED' in man
      and 'SECURITY-ABORT' not in man
      and 'WAPITI_ACTIVE=off' in genv, str((rc, man[:120])))
rc, man, genv = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                          'WAPITI_ACTIVE': 'on',
                          'OWNER_CHAT_ID': '123'})
check('ج: sig2 سليم + نشط + الربط مطابق → التفعيل بيعدي ومفيش قفل',
      rc == 0 and 'ACTIVE-REJECTED' not in man
      and 'WAPITI_ACTIVE=off' not in genv, str(rc))
rc, man, _g = run_sig2({'SIG2': '0' * 64, 'APPROVED_HOSTS': '',
                        'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '123'})
check('ج: sig2 مزيّف + نشط → إيقاف أمني كامل (فساد سلامة، زي ما هو)',
      rc == 1 and 'SECURITY-ABORT' in man, str(rc))
rc, man, _g = run_sig2({'SIG2': '', 'APPROVED_HOSTS': '',
                        'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '123'})
check('ج: نشط من غير sig2 أصلًا → إيقاف أمني (قاعدة الانتقال)',
      rc == 1 and 'SECURITY-ABORT' in man, str(rc))
rc, man, _g = run_sig2({'SIG2': sig2_off, 'APPROVED_HOSTS': '',
                        'WAPITI_ACTIVE': 'off', 'OWNER_CHAT_ID': ''})
check('ج: إرسال افتراضي سلبي → بيعدي من غير ضوضاء رفض',
      rc == 0 and 'ACTIVE-REJECTED' not in man, str(rc))
check('ج: مفيش sec_abort خاص بتفعيل Wapiti في البوابة (الرفض مش إيقاف)',
      'sec_abort "تفعيل Wapiti' not in wf_text
      and 'مش إثبات هوية مستقل' in sig2_block)

# نقطة الاستخدام (طبقة تانية): وضع نشط وصل خطوة التشغيل وربطه
# مش مطابق → بيتقفل off وبيتسجل والفحص بيكمل (مش إيقاف).
r2, man2, _o = run_prelude(
    'echo "WAPITI_FINAL=$WAPITI_ACTIVE"\n',
    extra_env={'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '999'})
check('ج: نقطة الاستخدام — نشط بربط مختلف → ACTIVE-REJECTED وبيتقفل '
      'off والفحص بيكمل',
      man2.get('wapiti-mode', {}).get('status') == 'ACTIVE-REJECTED'
      and 'WAPITI_FINAL=off' in r2.stdout,
      str((man2.get('wapiti-mode'), r2.stdout[-60:])))

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v80.3 عدّت')
