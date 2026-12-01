# -*- coding: utf-8 -*-
"""اختبارات v80.3.1 — إصلاحات المراجعة الحرجة على v80.3 (سلوكية).

أ) NXDOMAIN بعد التحقق الكامل بس: حكم RCODE اتنقل لما بعد
   QDCOUNT=1 ومطابقة QNAME/QTYPE/QCLASS وفحص الاقتطاع —
   «NXDOMAIN» بسؤال مخالف أو مقتطع بيترفض، وممنوع يتحول
   لقائمة فاضية. القائمة الفاضية من مسارين بس: NXDOMAIN
   متحقق منه بالكامل، أو NOERROR متحقق منه فاضي الإجابات.
ب) run_tool: فشل عقد المخرجات (خروج 0 من غير المخرَج المعلن)
   بيستدعي إعادة المحاولة زي فشل الخروج، والمخرَج لازم يبقى
   ملف فعلي — مجلد بنفس الاسم = مفقود = FAILED باسمه.
ج) تأطير TCP: ترويسة الطول (بايتين) وجسم الرسالة بيتقروا
   كاملين حتى لو وصلوا على دفعات، والرد الناقص اللي شايل
   NXDOMAIN بيترفض كناقص مش بيتحول لنتيجة سلبية.
"""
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


import json  # noqa: E402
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
run_step = [st for st in scan['steps'] if (st.get('name') or '')
            .startswith('Run orchestrated')][0]
run_block = run_step['run']

# نسخ run_tool السبع في الملف كله لازم تبقى متطابقة وبالعقد الجديد
_blocks = []
_idx = 0
while True:
    _i = wf_text.find('run_tool() {', _idx)
    if _i < 0:
        break
    _j = wf_text.find('\n          }', _i)
    _blocks.append(wf_text[_i:_j])
    _idx = _j
check('نسخ run_tool السبع متطابقة وبالعقد الجديد (تقييم جوّه الحلقة '
      'وفحص ملف فعلي)',
      len(_blocks) == 7 and len(set(_blocks)) == 1
      and '[ -z "$missing" ] && break' in _blocks[0]
      and '[ ! -f "$base" ]' in _blocks[0]
      and '[ $rc -eq 0 ] && break' not in _blocks[0],
      '%d نسخ' % len(_blocks))

# ============================================================ أ) DNS ====
A_IP = '93.184.216.34'
A_RD = socket.inet_aton(A_IP)
QUERY = SC._build_query('example.com', 1, 4242)


def _resp(query, flags=0x8180, answers=(), qname=None, qtype=None,
          qclass=None, qd=1):
    """بناء رد DNS من الاستعلام مع إمكانية تغيير قسم السؤال."""
    rid, = struct.unpack('>H', query[:2])
    if qname is None and qtype is None and qclass is None:
        end = query.index(b'\x00', 12)
        qsec = query[12:end + 5]
    else:
        name = qname if qname is not None else 'example.com'
        wire = b''
        for label in name.split('.'):
            b = label.encode()
            wire += struct.pack('B', len(b)) + b
        wire += b'\x00'
        qt = qtype if qtype is not None else 1
        qc = qclass if qclass is not None else 1
        qsec = wire + struct.pack('>HH', qt, qc)
    if qd == 0:
        qsec_out = b''
    elif qd == 2:
        qsec_out = qsec + qsec
    else:
        qsec_out = qsec
    hdr = struct.pack('>HHHHHH', rid, flags, qd, len(answers), 0, 0)
    ans = b''
    for typ, rd in answers:
        ans += b'\xc0\x0c' + struct.pack('>HHIH', typ, 1, 60, len(rd)) + rd
    return hdr + qsec_out + ans


def _outcome(pkt):
    """'nxdomain' | 'rejected' | ('ok', records, truncated)"""
    try:
        recs, tc = SC._parse_response(pkt, 4242, 'example.com', 1)
        return ('ok', recs, tc)
    except SC.NxDomainError:
        return 'nxdomain'
    except ValueError:
        return 'rejected'


NX = 0x8183
check('أ: NXDOMAIN مع QDCOUNT=0 → رفض (مش نتيجة سلبية ومش فاضي)',
      _outcome(_resp(QUERY, flags=NX, qd=0)) == 'rejected')
check('أ: NXDOMAIN مع QDCOUNT=2 → رفض',
      _outcome(_resp(QUERY, flags=NX, qd=2)) == 'rejected')
check('أ: NXDOMAIN بسؤال باسم مختلف → رفض',
      _outcome(_resp(QUERY, flags=NX, qname='evil.com')) == 'rejected')
check('أ: NXDOMAIN بسؤال بنوع مختلف (AAAA) → رفض',
      _outcome(_resp(QUERY, flags=NX, qtype=28)) == 'rejected')
check('أ: NXDOMAIN بسؤال بفئة مختلفة → رفض',
      _outcome(_resp(QUERY, flags=NX, qclass=3)) == 'rejected')
check('أ: NXDOMAIN سليم بالكامل (كنترول) → نتيجة سلبية منفصلة',
      _outcome(_resp(QUERY, flags=NX)) == 'nxdomain')
check('أ: NOERROR بإجابة (كنترول) → سجلات',
      _outcome(_resp(QUERY, answers=[(1, A_RD)]))
      == ('ok', [('A', A_IP)], False))
check('أ: NOERROR فاضي الإجابات (كنترول) → قائمة فاضية مشروعة',
      _outcome(_resp(QUERY)) == ('ok', [], False))
_o = _outcome(_resp(QUERY, flags=0x8383))
check('أ: NXDOMAIN شايل TC=1 على مستوى المحلّل → إشارة اقتطاع '
      'مش حكم NXDOMAIN',
      _o == ('ok', [], True), str(_o))

# --- نقل وهمي: الحكم النهائي بيتاخد من الرد الكامل على TCP ---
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
    responder = None
    queries = 0
    payload = b''

    def settimeout(self, _t):
        pass

    def connect(self, _addr):
        pass

    def sendall(self, data):
        FakeTCP.queries += 1
        resp = FakeTCP.responder(data[2:])
        FakeTCP.payload = struct.pack('>H', len(resp)) + resp

    def recv(self, n):
        k = max(1, min(n, 3))
        chunk = FakeTCP.payload[:k]
        FakeTCP.payload = FakeTCP.payload[k:]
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


def dns_via_shim(responder, tcp_responder=None, **kw):
    logs = []
    FakeTCP.queries = 0
    FakeTCP.responder = tcp_responder or (
        lambda q: _resp(q, answers=[(1, A_RD)]))
    real = SC.socket
    SC.socket = SocketShim(responder)
    try:
        kw.setdefault('server', '127.0.0.1')
        kw.setdefault('port', 5353)
        kw.setdefault('timeout', 1.0)
        kw.setdefault('log', logs.append)
        return SC.dns_query('example.com', 'A', **kw), logs
    finally:
        SC.socket = real


GOOD_ADDR = ('127.0.0.1', 5353)

recs, _logs = dns_via_shim(
    lambda q: [(_resp(q, flags=0x8383), GOOD_ADDR)],
    tcp_responder=lambda q: _resp(q, flags=NX))
check('أ: NXDOMAIN مقتطع على UDP → إعادة على TCP والحكم (فاضي) '
      'من رد TCP الكامل',
      recs == [] and FakeTCP.queries == 1,
      '%s tcp=%d' % (recs, FakeTCP.queries))

recs, _logs = dns_via_shim(
    lambda q: [(_resp(q, flags=0x8383), GOOD_ADDR)],
    tcp_responder=lambda q: _resp(q, answers=[(1, A_RD)]))
check('أ: NXDOMAIN المقتطع على UDP ما بيتاخدش — رد TCP بإجابة '
      'بيكسب',
      recs == [('A', A_IP)] and FakeTCP.queries == 1, str(recs))

try:
    dns_via_shim(
        lambda q: [(_resp(q, flags=NX, qname='evil.com'), GOOD_ADDR)],
        attempts=1)
    _mismatch = 'returned'
except RuntimeError:
    _mismatch = 'raised'
check('أ: NXDOMAIN بسؤال مخالف عبر النقل → الاستعلام بيفشل '
      '(الرد المرفوض ما بيتحولش لقائمة فاضية)',
      _mismatch == 'raised', _mismatch)

try:
    dns_via_shim(
        lambda q: [(_resp(q, flags=0x8380), GOOD_ADDR)],
        tcp_responder=lambda q: _resp(q, flags=0x8383),
        attempts=1)
    _tctcp = 'returned'
except RuntimeError:
    _tctcp = 'raised'
check('أ: TC على UDP ولسه TC+NXDOMAIN على TCP → رفض نهائي '
      '(مش نتيجة سلبية)',
      _tctcp == 'raised', _tctcp)

# ==================================================== ب) run_tool ======
prelude = run_block.split('# ---------- أوامر الأدوات')[0]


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


DRIVER = r'''
run_tool noout 30 'c=$(cat cnt-noout 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-noout; if [ $c -ge 2 ]; then printf "OK-SECOND\n" > sec-noout.txt; fi; exit 0' 'sec-noout.txt'
run_tool neverout 30 'exit 0' 'sec-neverout.txt'
run_tool dirout 30 'mkdir -p sec-dirout.txt; exit 0' 'sec-dirout.txt'
run_tool dirplus 30 'mkdir -p sec-dirplus.txt; exit 0' 'sec-dirplus.txt+'
run_tool globdir 30 'mkdir -p sec-globdir-1.txt; exit 0' 'sec-globdir-*.txt'
run_tool flaky 30 'c=$(cat cnt-flaky 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-flaky; if [ $c -eq 1 ]; then printf "PARTIAL" > sec-flaky.txt; exit 1; fi; printf "FULL-RESULT\n" > sec-flaky.txt' 'sec-flaky.txt'
run_tool alwaysfail 30 'c=$(cat cnt-af 2>/dev/null || echo 0); c=$((c+1)); echo $c > cnt-af; if [ $c -eq 1 ]; then printf "STALE-PARTIAL" > sec-alwaysfail.txt; fi; exit 1' 'sec-alwaysfail.txt'
'''


def run_prelude(driver=DRIVER):
    td = tempfile.mkdtemp(prefix='v8031-tools-')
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
    r = run_block_sh(prelude + driver, env, work)
    man = {e['tool']: e for e in read_manifest(work)}
    return r, man, os.path.join(work, 'out')


r, man, outdir = run_prelude()
check('ب: المقدمة + الدرايفر بيكملوا من غير أخطاء شل',
      r.returncode == 0, r.stderr[-200:] if r.returncode else '')
check('ب: محاولة أولى خروج 0 من غير المخرَج → إعادة بتنتج المخرَج '
      '→ SUCCESS',
      man.get('noout', {}).get('status') == 'SUCCESS',
      str(man.get('noout')))
_cnt = ''
_cp = os.path.join(outdir, 'cnt-noout')
if os.path.exists(_cp):
    _cnt = open(_cp).read().strip()
check('ب: المحاولة التانية اتنفذت فعلًا (عدّاد المحاولات = 2)',
      _cnt == '2', repr(_cnt))
_no = open(os.path.join(outdir, 'sec-noout.txt'),
           encoding='utf-8').read() \
    if os.path.exists(os.path.join(outdir, 'sec-noout.txt')) else ''
check('ب: المحتوى المسجل هو منتج المحاولة التانية',
      _no == 'OK-SECOND\n', repr(_no))
check('ب: خروج 0 من غير المخرَج في المحاولتين → FAILED والمفقود '
      'متسمي (مفيش نجاح صامت)',
      man.get('neverout', {}).get('status') == 'FAILED'
      and 'sec-neverout.txt' in man['neverout'].get('reason', ''),
      str(man.get('neverout')))
check('ب: مجلد مكان المخرَج المعلن → FAILED باسمه (مش ملف)',
      man.get('dirout', {}).get('status') == 'FAILED'
      and 'sec-dirout.txt' in man['dirout'].get('reason', ''),
      str(man.get('dirout')))
check('ب: مجلد مكان مخرَج بعقد محتوى (+) → FAILED باسمه',
      man.get('dirplus', {}).get('status') == 'FAILED'
      and 'sec-dirplus.txt' in man['dirplus'].get('reason', ''),
      str(man.get('dirplus')))
check('ب: مطابق glob وحيد وهو مجلد → FAILED (المطابق لازم ملف)',
      man.get('globdir', {}).get('status') == 'FAILED',
      str(man.get('globdir')))
check('ب: رجوع v80.3 — جزئي + خروج 1 ثم نجاح كامل → SUCCESS '
      'بمحتوى المحاولة التانية',
      man.get('flaky', {}).get('status') == 'SUCCESS'
      and open(os.path.join(outdir, 'sec-flaky.txt'),
               encoding='utf-8').read() == 'FULL-RESULT\n',
      str(man.get('flaky')))
check('ب: رجوع v80.3 — فشل المحاولتين → FAILED والجزئي القديم '
      'اتمسح',
      man.get('alwaysfail', {}).get('status') == 'FAILED'
      and not os.path.exists(os.path.join(outdir,
                                          'sec-alwaysfail.txt')),
      str(man.get('alwaysfail')))

# ==================================================== ج) تأطير TCP ====
def _frag_tcp_server(send_fn):
    """خادم TCP حقيقي: بيقرأ استعلام واحد وبيبعت الرد حسب send_fn."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    srv.settimeout(10)

    def serve():
        try:
            conn, _a = srv.accept()
            conn.settimeout(10)
            hdr = b''
            while len(hdr) < 2:
                chunk = conn.recv(2 - len(hdr))
                if not chunk:
                    break
                hdr += chunk
            (mlen,) = struct.unpack('>H', hdr)
            data = b''
            while len(data) < mlen:
                chunk = conn.recv(mlen - len(data))
                if not chunk:
                    break
                data += chunk
            send_fn(conn, data)
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def _send_fragmented(conn, payload, declared_extra=0, cut=None):
    """بيبعت الرد: بايت الطول الأول لوحده، وبعده التاني، وبعده
    الجسم على دفعات صغيرة — واختياريًا بيقطع قبل الاكتمال."""
    wire = struct.pack('>H', len(payload) + declared_extra) + payload
    if cut is not None:
        wire = wire[:cut]
    conn.sendall(wire[:1])
    time.sleep(0.05)
    if len(wire) > 1:
        conn.sendall(wire[1:2])
        time.sleep(0.05)
    body = wire[2:]
    for i in range(0, len(body), 3):
        conn.sendall(body[i:i + 3])
        time.sleep(0.01)


_port = _frag_tcp_server(
    lambda c, q: _send_fragmented(
        c, _resp(q, answers=[(1, A_RD)])))
recs = SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 5.0,
                         lambda m: None)
check('ج: رد سليم واصل مجزّأ (الطول بايت بايت والجسم دفعات) '
      'بيتقرأ كامل وبيتفسّر صح',
      recs == [('A', A_IP)], str(recs))

_nx_payload_len = len(_resp(QUERY, flags=NX))
_port = _frag_tcp_server(
    lambda c, q: _send_fragmented(
        c, _resp(q, flags=NX), declared_extra=10))
try:
    _out = SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port,
                             5.0, lambda m: None)
    _trunc = ('returned', _out)
except ValueError as e:
    _trunc = ('raised', str(e))
check('ج: رد NXDOMAIN ناقص على TCP (الطول المعلن أكبر من الواصل) '
      '→ رفض كناقص، مش نتيجة سلبية ومش قائمة فاضية',
      _trunc[0] == 'raised', str(_trunc))

_port = _frag_tcp_server(
    lambda c, q: _send_fragmented(
        c, _resp(q, flags=0x8380)))
try:
    SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 5.0,
                      lambda m: None)
    _ftc = False
    _ftc_msg = ''
except ValueError as e:
    _ftc = True
    _ftc_msg = str(e)
check('ج: رد مجزّأ ولسه مقتطع (TC=1) على TCP → رفض صريح',
      _ftc and 'مقتطع' in _ftc_msg, _ftc_msg)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v80.3.1 عدّت')
