#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scope.py — مرشح نطاق الفحص (v80): اكتشاف نطاق فرعي مش اعتماد.

القاعدة: الفحص النشط بيشتغل على الأبيكس المعتمد من المالك
(/approve) + النطاقات الفرعية اللي المالك اعتمدها صراحة بس
(برضه بـ /approve للنطاق الفرعي نفسه — البوت بيبعتها في مدخل
hosts والـ workflow بينضفها في approved-hosts.txt). أي هوست
مكتشف تاني بيتمس من قائمة الأهداف قبل ما أي أداة نشطة تشتغل،
وبيتسجل في قسم scope بسببه:

  - بره نطاق الدومين المعتمد أصلًا.
  - بيشاور بـ CNAME لخدمة خارجية (طرف تالت) — مستبعد افتراضيًا
    حتى لو تحت الأبيكس، إلا باعتماد صريح بيغطيه.
  - بيحل لعنوان غير عام (حماية SSRF — نفس تصنيف guard.py).
  - مش بيتحل في DNS وقت الترشيح.
  - نطاق فرعي مكتشف لكن مش معتمد صراحة.

الاستخدام من الـ workflow (جوه CMD_RECON بعد تجميع subs.txt):
    scope.py --domain example.com --approved ../approved-hosts.txt \
        --input subs-discovered.txt --out subs.txt \
        --section sec-scope.txt --manifest tools-manifest.jsonl
ومن v80.1 بيشتغل كمان جوه CMD_DNSVAL على dns-validated.txt
(مخرجات أدوات التوليد/التحقق alterx/shuffledns/puredns) قبل
ما أي أداة نشطة (subzy) تلمسها — التوليد مش اعتماد، ومخرجاته
بتتفلتر بنفس القواعد. وفحص الـ CNAME بقى بسلسلة DNS حقيقية
(resolve_chain) مش gethostbyname_ex.
المخرجات: ملف الأهداف المعتمدة (--out)، وقسم الجرد (--section:
سطور SCOPE لكل هوست مكتشف بحالته وسببه)، وسطر مانيفست واحد
بملخص العدّ — الاستبعادات نفسها موثقة في القسم مش في المانيفست
عشان المانيفست يفضل على مستوى الأدوات.
الدوال قابلة للاختبار بحقن lookup بديل (مفيش شبكة في الاختبار).
"""
import argparse
import ipaddress
import json
import os
import secrets
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402


def default_lookup(host):
    """(الاسم القانوني, [IPs]) — الاسم القانوني بيكشف الـ CNAME:
    لو الهوست بيشاور بسجل CNAME، gethostbyname_ex بترجع اسم
    الهدف القانوني بدل الهوست نفسه. (مسار قديم محفوظ للتوافق —
    المسار الافتراضي من v80.1 هو فحص سلسلة DNS الحقيقي تحت.)"""
    try:
        canon, _aliases, ips = socket.gethostbyname_ex(host)
        return (canon or host).lower().rstrip('.'), list(ips)
    except Exception:
        return None, []


# ------------------------------------------------------- DNS حقيقي --
# v80.1: فحص سلاسل CNAME بقى باستعلامات DNS فعلية (عميل DNS
# صغير بصيغة الواير، مكتبات قياسية بس) بدل الاعتماد على
# gethostbyname_ex اللي بيدي الاسم القانوني النهائي بس من غير
# ما يورّينا السلسلة ولا يفرّق A عن AAAA. العميل قابل للحقن
# (query بديلة) فالاختبارات بتشتغل أوفلاين على إجابات DNS
# مزيّفة بالكامل.
# v80.2: العميل بقى بيتحقق من كل رد قبل قبوله — المصدر
# (الخادم والبورت المقصودين)، معرّف معاملة عشوائي آمن
# ومتطابق، وتطابق قسم السؤال — والرد المقتطع (TC) بيتعاد
# على TCP، والمشوّه بيترفض بأمان وبيتسجل. تنبيه ثابت:
# تدقيق DNS بيخلي مدخل الفحص موثوق، لكنه مش بديل عن
# إنفاذ guard.py (تصنيف العناوين + التثبيت) ضد SSRF.
# v80.3: اتشدّد أكتر — OPCODE لازم 0، RCODE لازم NOERROR
# (NXDOMAIN نتيجة سلبية منفصلة مش إجابة عناوين)، QDCOUNT
# لازم 1 بالظبط، ورد TCP اللي لسه مقتطع (TC=1) بيترفض
# بدل ما يتقبل كأفضل متاح.
# v80.3.1: حكم RCODE اتنقل لما بعد التحقق الكامل من قسم
# السؤال (QDCOUNT=1 ومطابقة QNAME/QTYPE/QCLASS) وبعد فحص
# الاقتطاع — «NXDOMAIN» بسؤال مخالف أو على رد مقتطع بقى
# رفضًا صريحًا، مش نتيجة سلبية بتتحول لقائمة فاضية.

_QTYPES = {'A': 1, 'AAAA': 28, 'CNAME': 5}
_RTYPES = {1: 'A', 5: 'CNAME', 28: 'AAAA'}


def default_dns_servers():
    """خوادم DNS من /etc/resolv.conf (أول nameserver أولًا)."""
    servers = []
    try:
        for line in open('/etc/resolv.conf', encoding='utf-8'):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                servers.append(parts[1])
    except Exception:
        pass
    return servers or ['1.1.1.1']


def _build_query(name, qtype, rid):
    q = struct.pack('>HHHHHH', rid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip('.').split('.'):
        b = label.encode('idna') if label else b''
        q += struct.pack('B', len(b)) + b
    return q + b'\x00' + struct.pack('>HH', qtype, 1)


def _read_name(packet, off):
    labels, jumped, end, hops = [], False, None, 0
    while True:
        if off >= len(packet):
            raise ValueError('حزمة DNS مقصوصة')
        ln = packet[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(packet):
                raise ValueError('حزمة DNS مقصوصة')
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | packet[off + 1]
            jumped = True
            hops += 1
            if hops > 20:
                raise ValueError('حلقة ضغط أسماء في حزمة DNS')
            continue
        if ln & 0xC0:
            # 0x40/0x80 بتات محجوزة — مش طول تسمية سليم ولا مؤشر ضغط
            raise ValueError('بتات عليا غير صالحة في اسم DNS')
        off += 1
        if off + ln > len(packet):
            raise ValueError('حزمة DNS مقصوصة في تسمية')
        labels.append(packet[off:off + ln].decode('utf-8', 'replace'))
        off += ln
    return '.'.join(labels), (end if end is not None else off)


def _extract_records(packet, off, an):
    """استخراج سجلات الإجابة من الإزاحة المعطاة مع فحص حدود
    صارم — أي تجاوز لنهاية الحزمة خطأ صريح مش قصّ صامت."""
    recs = []
    for _ in range(an):
        _n, off = _read_name(packet, off)
        if off + 10 > len(packet):
            raise ValueError('حزمة DNS مقصوصة في ترويسة سجل')
        rtype, _rclass, _ttl, rdlen = struct.unpack(
            '>HHIH', packet[off:off + 10])
        off += 10
        if off + rdlen > len(packet):
            raise ValueError('حزمة DNS مقصوصة في بيانات سجل')
        rstart = off
        if rtype == 5:
            val, _e = _read_name(packet, off)
            recs.append(('CNAME', val.lower().rstrip('.')))
        elif rtype == 1 and rdlen == 4:
            recs.append(('A', '.'.join(str(b)
                                       for b in packet[off:off + 4])))
        elif rtype == 28 and rdlen == 16:
            recs.append(('AAAA', str(ipaddress.IPv6Address(
                packet[off:off + 16]))))
        off = rstart + rdlen
    return recs


def _parse_answers(packet, want_rid):
    """مسار التوافق القديم: فحص المعرّف + استخراج الإجابات.
    المسار الافتراضي من v80.2 هو _parse_response (تحقق كامل
    من السؤال والمصدر قبل القبول)."""
    if len(packet) < 12:
        raise ValueError('حزمة DNS أقصر من الترويسة')
    rid, _flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH',
                                                  packet[:12])
    if rid != want_rid:
        raise ValueError('رد DNS بمعرّف مختلف')
    off = 12
    for _ in range(qd):
        _n, off = _read_name(packet, off)
        if off + 4 > len(packet):
            raise ValueError('حزمة DNS مقصوصة في قسم السؤال')
        off += 4
    return _extract_records(packet, off, an)


class NxDomainError(ValueError):
    """الاسم مش موجود أصلًا (RCODE=3 NXDOMAIN): نتيجة سلبية
    نهائية من الخادم، مش إجابة عناوين ومش خطأ نقل — العميل
    بيحوّلها لقائمة سجلات فاضية، والتصنيف فوق بيقول بصراحة
    «مش بيتحل في DNS» بدل ما يخفيها في خطأ عام.
    v80.3.1: الاستثناء ده مش بيترفع إلا بعد ما الرد يعدي
    التحقق الكامل (مصدر/معرّف/QR/OPCODE/QDCOUNT=1/مطابقة
    السؤال بالاسم والنوع والفئة) ومن رد مش مقتطع — أي
    «NXDOMAIN» ناقص التحقق رفض عادي (ValueError)، مش
    نتيجة سلبية ومش قائمة فاضية."""


_RCODE_NAMES = {1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN',
                4: 'NOTIMP', 5: 'REFUSED'}


def _parse_response(packet, want_rid, want_name, want_qtype):
    """تحقق كامل من رد DNS قبل أي قبول (v80.2، واتشدّد في
    v80.3، وأعيد ترتيبه في v80.3.1): معرّف المعاملة، بت QR
    (دي رسالة رد فعلًا)، OPCODE لازم 0 (استعلام قياسي)،
    QDCOUNT لازم 1 بالظبط، وتطابق قسم السؤال كاملًا (QNAME
    وQTYPE وQCLASS) مع اللي اتبعت فعلًا — وبعد التحقق الكامل
    ده بس بييجي دور حكم RCODE: NOERROR بيتصدّر منه السجلات،
    وNXDOMAIN بيترفع كـ NxDomainError منفصل عشان يتصنف
    «مش بيتحل» بصراحة، وأي كود تاني خطأ رفض. رد بسؤال مختلف
    أو معرّف مختلف بيتعامل كتزييف وبيترفض — حتى لو كان شايل
    RCODE=3: «NXDOMAIN» بسؤال مش سؤالنا مش نتيجة سلبية، ده
    رد مرفوض، وممنوع يتحول لقائمة فاضية.
    وبت TC بتتفحص قبل حكم RCODE: الرد المقتطع اقتطاع مهما
    كان كوده — بيرجع ([], True) عشان المستدعي يعيد على TCP،
    والحكم النهائي (NXDOMAIN أو إجابة) بيتاخد من الرد
    الكامل على TCP بس.
    ثابت صريح: قائمة السجلات الفاضية بتتولد من مسارين بس —
    (أ) NXDOMAIN عدّى التحقق الكامل كله، أو (ب) NOERROR
    عدّى التحقق الكامل وقسم إجاباته فاضي فعلًا. أي مسار
    تاني رفض/خطأ، مش صمت بيتحول لفاضي."""
    if len(packet) < 12:
        raise ValueError('حزمة DNS أقصر من الترويسة')
    rid, flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH',
                                                 packet[:12])
    if rid != want_rid:
        raise ValueError('معرّف معاملة مختلف عن الاستعلام (تزييف محتمل)')
    if not flags & 0x8000:
        raise ValueError('الحزمة مش رسالة رد DNS (بت QR غايب)')
    opcode = (flags >> 11) & 0xF
    if opcode != 0:
        raise ValueError('OPCODE غير قياسي في الرد (%d) — مش رد '
                         'على استعلام عادي' % opcode)
    if qd != 1:
        raise ValueError('QDCOUNT في الرد مش 1 (%d) — قسم السؤال '
                         'لازم يطابق الاستعلام الواحد اللي اتبعت' % qd)
    off = 12
    qname, off = _read_name(packet, off)
    if off + 4 > len(packet):
        raise ValueError('حزمة DNS مقصوصة في قسم السؤال')
    qt, qc = struct.unpack('>HH', packet[off:off + 4])
    off += 4
    if qname.lower().rstrip('.') != want_name \
            or qt != want_qtype or qc != 1:
        raise ValueError('قسم السؤال لا يطابق الاستعلام '
                         '(الاسم أو النوع أو الفئة مختلفة)')
    # الاقتطاع قبل حكم RCODE: رد مقتطع مفيهوش حكم نهائي —
    # لا NXDOMAIN ولا إجابة؛ المستدعي بيعيد على TCP وبياخد
    # الحكم من الرد الكامل المتحقق منه هناك.
    if flags & 0x0200:
        return [], True
    rcode = flags & 0xF
    if rcode == 3:
        raise NxDomainError('الاسم مش موجود (NXDOMAIN)')
    if rcode != 0:
        raise ValueError('RCODE غير مقبول في الرد: %s (%d) — مش '
                         'إجابة NOERROR' % (_RCODE_NAMES.get(
                             rcode, 'غير معروف'), rcode))
    return _extract_records(packet, off, an), False


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ValueError('اتصال TCP اتقفل قبل اكتمال رسالة DNS')
        buf += chunk
    return buf


def _dns_query_tcp(name, qtype, srv_ip, port, timeout, log):
    """إعادة الاستعلام على TCP (لما الرد على UDP ييجي مقتطع
    TC=1) — بنفس التحققات الكاملة، والمصدر هنا هو الاتصال
    نفسه بالخادم والبورت المقصودين بالظبط. v80.3: رد TCP
    لسه شايل TC=1 بيترفض صراحة — الاقتطاع على القناة اللي
    مفيهاش حد لحجم الرد معناه بيانات جزئية، والجزئي مش
    إجابة كاملة أبدًا."""
    rid = secrets.randbelow(65536)
    packet = _build_query(name, _QTYPES[qtype], rid)
    fam = socket.AF_INET6 if ':' in srv_ip else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((srv_ip, port))
        sock.sendall(struct.pack('>H', len(packet)) + packet)
        hdr = _recv_exact(sock, 2)
        (mlen,) = struct.unpack('>H', hdr)
        if mlen < 12:
            raise ValueError('طول رسالة DNS على TCP غير سليم')
        data = _recv_exact(sock, mlen)
        try:
            recs, truncated = _parse_response(data, rid, name,
                                              _QTYPES[qtype])
        except NxDomainError:
            # v80.3.1: الوصول هنا معناه NXDOMAIN عدّى التحقق
            # الكامل وجاي من رد TCP مش مقتطع (المقتطع بيرجع
            # truncated تحت وبيترفض قبل أي تحويل لقائمة فاضية).
            return []
        if truncated:
            raise ValueError('الرد لسه مقتطع (TC=1) حتى على TCP — '
                             'بيانات جزئية مش مقبولة كإجابة كاملة')
        return recs
    finally:
        sock.close()


def _dns_query_once(name, qtype, srv_ip, port, timeout, log):
    """محاولة UDP واحدة قدام خادم واحد: بنبعت الاستعلام وبنفضل
    نسمع لحد المهلة — أي حزمة من مصدر غلط أو بمعرّف/سؤال
    مخالف أو مشوّهة بتترفض وبتتسجل وبيتكمل انتظار الرد
    السليم (الرفض مش فشل فوري، عشان رد مزيّف سابق ما يبقاش
    هجوم حجب خدمة على الاستعلام نفسه)."""
    rid = secrets.randbelow(65536)
    packet = _build_query(name, _QTYPES[qtype], rid)
    fam = socket.AF_INET6 if ':' in srv_ip else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        sock.sendto(packet, (srv_ip, port))
        deadline = time.monotonic() + timeout
        rejected = 0
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise TimeoutError('انتهت مهلة انتظار رد DNS من %s'
                                    % srv_ip)
            sock.settimeout(remain)
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                raise TimeoutError('انتهت مهلة انتظار رد DNS من %s'
                                   % srv_ip)
            if addr[0] != srv_ip or addr[1] != port:
                rejected += 1
                log('DNS: اترفض رد من مصدر غير متوقع %s:%s '
                    '(المتوقع %s:%s)' % (addr[0], addr[1], srv_ip, port))
            else:
                try:
                    recs, truncated = _parse_response(
                        data, rid, name, _QTYPES[qtype])
                except NxDomainError:
                    # نتيجة سلبية نهائية ومتحقق منها (مصدر ومعرّف
                    # وسؤال سليمين) — الاسم مش موجود، مش فشل نقل.
                    return []
                except ValueError as e:
                    rejected += 1
                    log('DNS: اترفض رد غير صالح من %s: %s' % (srv_ip, e))
                else:
                    if truncated:
                        log('DNS: الرد مقتطع (TC) — إعادة على TCP')
                        return _dns_query_tcp(name, qtype, srv_ip,
                                              port, timeout, log)
                    return recs
            if rejected > 8:
                raise RuntimeError('ردود DNS مرفوضة كتير من %s — '
                                   'وقف انتظار الاستعلام' % srv_ip)
    finally:
        sock.close()


def dns_query(name, qtype, server=None, timeout=3.0, port=53,
              log=None, attempts=2):
    """استعلام DNS موثّق (v80.2) — يرجع قائمة (type, value)
    من قسم الإجابات. qtype نص: 'A' أو 'AAAA' أو 'CNAME'.

    التحقق قبل القبول (لكل رد): مصدر الرد هو نفس (الخادم،
    البورت) اللي اتبعت له الاستعلام، معرّف المعاملة عشوائي
    آمن (secrets — مش hash قابل للتنبؤ) ومتطابق، OPCODE
    قياسي (0)، QDCOUNT لازم 1، وقسم السؤال بيطابق الاستعلام
    بالاسم والنوع والفئة — وبعدها بس حكم RCODE: NOERROR
    (أو NXDOMAIN كنتيجة سلبية منفصلة بترجع قائمة فاضية،
    وأي RCODE تاني رفض). قائمة فاضية مش بتتولد إلا من
    NXDOMAIN أو NOERROR فاضي الإجابات، وكلاهما بعد التحقق
    الكامل ومن رد مش مقتطع (v80.3.1). الردود المخالفة أو المشوّهة بتترفض وبتتسجل
    (log، افتراضيًا stderr) وبيتكمل الانتظار/المحاولة
    بحدود واضحة (attempts لكل خادم). الرد المقتطع (TC=1)
    بيتعاد على TCP — ولو رد TCP نفسه لسه مقتطع بيترفض:
    الاقتطاع مش إجابة كاملة أبدًا على أي قناة.

    قاعدة صريحة: تدقيق DNS ده بيخلي «مدخل» فحص السلسلة
    جدير بالثقة، وهو لوحده مش حماية SSRF — الإنفاذ الفعلي
    لسه طبقات guard.py (التصنيف + التثبيت على مستوى
    الاتصال)، والاتنين بيكملوا بعض مش بيبدّلوا بعض."""
    name = (name or '').strip().lower().rstrip('.')
    servers = [server] if server else default_dns_servers()
    if log is None:
        log = lambda msg: print(msg, file=sys.stderr)  # noqa: E731
    last_err = None
    for srv in servers:
        srv_ip = srv
        try:
            ipaddress.ip_address(srv_ip)
        except ValueError:
            try:
                srv_ip = socket.gethostbyname(srv)
            except Exception as e:
                last_err = e
                continue
        for _attempt in range(max(1, attempts)):
            try:
                return _dns_query_once(name, qtype, srv_ip, port,
                                       timeout, log)
            except Exception as e:  # خادم تاني / محاولة تانية
                last_err = e
    raise RuntimeError('تعذّر استعلام DNS عن %s: %s' % (name, last_err))


def resolve_chain(host, query=None, max_depth=8):
    """تتبّع سلسلة CNAME كاملة لحد الاسم النهائي وجمع A وAAAA
    بتوعه. query(name, qtype) -> [(type, value)] قابلة للحقن.
    يرجع {'chain': [أسماء وسيطة], 'final': الاسم النهائي,
    'a': [...], 'aaaa': [...], 'error': None أو سبب} — الحلقات
    والسلاسل الأطول من max_depth أخطاء صريحة مش تجاهل."""
    query = query or dns_query
    cur = (host or '').strip().lower().rstrip('.')
    chain, seen = [], {cur}
    for _hop in range(max_depth + 1):
        try:
            recs = query(cur, 'A')
        except Exception as e:
            return {'chain': chain, 'final': cur, 'a': [], 'aaaa': [],
                    'error': 'تعذّر استعلام DNS: %s' % e}
        cnames = [v for t, v in recs if t == 'CNAME']
        if cnames:
            nxt = cnames[0].strip().lower().rstrip('.')
            if nxt in seen:
                return {'chain': chain, 'final': cur, 'a': [],
                        'aaaa': [], 'error': 'حلقة CNAME عند %s' % nxt}
            if len(chain) >= max_depth:
                return {'chain': chain, 'final': cur, 'a': [],
                        'aaaa': [],
                        'error': 'سلسلة CNAME أطول من الحد (%d قفزات)'
                                 % max_depth}
            seen.add(nxt)
            chain.append(nxt)
            cur = nxt
            continue
        a = [v for t, v in recs if t == 'A']
        try:
            recs6 = query(cur, 'AAAA')
        except Exception as e:
            return {'chain': chain, 'final': cur, 'a': [], 'aaaa': [],
                    'error': 'تعذّر استعلام DNS: %s' % e}
        cnames6 = [v for t, v in recs6 if t == 'CNAME']
        if cnames6 and not a:
            nxt = cnames6[0].strip().lower().rstrip('.')
            if nxt in seen:
                return {'chain': chain, 'final': cur, 'a': [],
                        'aaaa': [], 'error': 'حلقة CNAME عند %s' % nxt}
            if len(chain) >= max_depth:
                return {'chain': chain, 'final': cur, 'a': [],
                        'aaaa': [],
                        'error': 'سلسلة CNAME أطول من الحد (%d قفزات)'
                                 % max_depth}
            seen.add(nxt)
            chain.append(nxt)
            cur = nxt
            continue
        aaaa = [v for t, v in recs6 if t == 'AAAA']
        return {'chain': chain, 'final': cur, 'a': a, 'aaaa': aaaa,
                'error': None}
    return {'chain': chain, 'final': cur, 'a': [], 'aaaa': [],
            'error': 'سلسلة CNAME أطول من الحد (%d قفزات)' % max_depth}


def classify_host_dns(host, apex, approved, query=None):
    """نفس عقد classify_host (host, معتمد؟, سبب) بس بسلسلة
    CNAME حقيقية: الحكم على «خارجي» بيبقى على الاسم النهائي
    بعد تتبع السلسلة كلها، وأي عنوان (A أو AAAA) محظور في
    النهاية بيرفض الهوست بالكامل، وفشل فحص السلسلة نفسه
    (حلقة/عمق/نقل) استبعاد موثق مش سماح."""
    h = (host or '').strip().lower().rstrip('.')
    apex = (apex or '').strip().lower().rstrip('.')
    if not h:
        return None
    if h != apex and not h.endswith('.' + apex):
        return h, False, 'خارج نطاق الدومين المعتمد'
    res = resolve_chain(h, query)
    if res['error']:
        return h, False, 'تعذّر التحقق من سلسلة DNS: %s' % res['error']
    ips = res['a'] + res['aaaa']
    if not ips:
        return h, False, 'مش بيتحل في DNS وقت الترشيح'
    bad = [ip for ip in ips if guard.is_blocked_ip(ip)]
    if bad:
        return h, False, 'بيحل لعنوان غير عام (%s) — حماية SSRF' % bad[0]
    final = res['final']
    external = bool(res['chain']) and final != apex \
        and not final.endswith('.' + apex)
    if h == apex:
        return h, True, 'الدومين المعتمد نفسه'
    if h in approved:
        if external:
            return h, True, 'معتمد صراحة من المالك (CNAME خارجي: %s — الاعتماد الصريح بيغطيه)' % final
        return h, True, 'معتمد صراحة من المالك'
    if external:
        return h, False, 'بيشاور بـ CNAME لخدمة خارجية (%s) — مستبعد افتراضيًا' % final
    return h, False, 'نطاق فرعي مكتشف لكن مش معتمد صراحة من المالك — مش هيتفحص'


def filter_hosts_dns(hosts, apex, approved, query=None):
    """نسخة filter_hosts بفحص سلسلة DNS الحقيقي."""
    keep, rows, seen = [], [], set()
    for raw in hosts or []:
        r = classify_host_dns(raw, apex, approved, query)
        if r is None:
            continue
        h, ok, why = r
        if h in seen:
            continue
        seen.add(h)
        rows.append((h, ok, why))
        if ok:
            keep.append(h)
    return keep, rows


def classify_host(host, apex, approved, lookup=None):
    """يرجع (host, معتمد؟, سبب بالمصري) أو None لسطر فاضي.
    ترتيب الفحوص: النطاق أولاً، وبعدين سلامة التحليل (SSRF)،
    وبعدين الـ CNAME الخارجي، وبعدين الاعتماد الصريح."""
    lookup = lookup or default_lookup
    h = (host or '').strip().lower().rstrip('.')
    apex = (apex or '').strip().lower().rstrip('.')
    if not h:
        return None
    if h != apex and not h.endswith('.' + apex):
        return h, False, 'خارج نطاق الدومين المعتمد'
    canon, ips = lookup(h)
    if canon is None or not ips:
        return h, False, 'مش بيتحل في DNS وقت الترشيح'
    bad = [ip for ip in ips if guard.is_blocked_ip(ip)]
    if bad:
        return h, False, 'بيحل لعنوان غير عام (%s) — حماية SSRF' % bad[0]
    external = bool(canon) and canon != h and canon != apex \
        and not canon.endswith('.' + apex)
    if h == apex:
        return h, True, 'الدومين المعتمد نفسه'
    if h in approved:
        if external:
            return h, True, 'معتمد صراحة من المالك (CNAME خارجي: %s — الاعتماد الصريح بيغطيه)' % canon
        return h, True, 'معتمد صراحة من المالك'
    if external:
        return h, False, 'بيشاور بـ CNAME لخدمة خارجية (%s) — مستبعد افتراضيًا' % canon
    return h, False, 'نطاق فرعي مكتشف لكن مش معتمد صراحة من المالك — مش هيتفحص'


def filter_hosts(hosts, apex, approved, lookup=None):
    """(قائمة المعتمد, [(host, معتمد؟, سبب)]) بترتيب الاكتشاف
    ومن غير تكرار."""
    keep, rows, seen = [], [], set()
    for raw in hosts or []:
        r = classify_host(raw, apex, approved, lookup)
        if r is None:
            continue
        h, ok, why = r
        if h in seen:
            continue
        seen.add(h)
        rows.append((h, ok, why))
        if ok:
            keep.append(h)
    return keep, rows


def filter_urls(lines, domain, approved):
    """v80.5: ترشيح أسطر روابط لملفات JS/CSS المكتشفة (subjs) —
    ترشيح نحوي بحت على الـ host من غير أي DNS ولا طلبات: الرابط
    بيعدي بس لو هوسته هو الدومين المعتمد نفسه أو هوست معتمد
    صراحة. المرجع الخارجي (CDN طرف تالت) ما بيبقاش هدف تحليل
    أبدًا — اكتشافه مش اعتماد، وتحليله طلبات على أصل مش بتاعنا."""
    from urllib.parse import urlsplit
    apex = (domain or '').strip().lower().rstrip('.')
    keep = []
    seen = set()
    for line in lines:
        u = (line or '').strip()
        if not u or u in seen:
            continue
        host = (urlsplit(u).hostname or '').lower().rstrip('.')
        if host and (host == apex or host in approved):
            seen.add(u)
            keep.append(u)
    return keep


def main(argv=None):
    ap = argparse.ArgumentParser(description='مرشح نطاق الفحص (v80)')
    ap.add_argument('--domain', required=True)
    ap.add_argument('--approved', default='')
    ap.add_argument('--input', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--filter-urls', action='store_true',
                    help='v80.5: وضع ترشيح روابط (subjs) — هوست '
                         'الدومين/المعتمد بس، من غير DNS')
    ap.add_argument('--section', default='')
    ap.add_argument('--section-append', action='store_true',
                    help='إلحاق سطور القسم بملف موجود بدل الكتابة فوقه '
                         '(لإعادة ترشيح مخرجات dnsval على نفس القسم)')
    ap.add_argument('--manifest', default='')
    ap.add_argument('--legacy-lookup', action='store_true',
                    help='المسار القديم (gethostbyname_ex) بدل فحص '
                         'سلسلة DNS الحقيقي الافتراضي من v80.1')
    a = ap.parse_args(argv)

    approved = set()
    if a.approved and os.path.exists(a.approved):
        for line in open(a.approved, encoding='utf-8'):
            h = line.strip().lower().rstrip('.')
            if h:
                approved.add(h)
    if a.filter_urls:
        lines = []
        if os.path.exists(a.input):
            lines = open(a.input, encoding='utf-8').read().splitlines()
        keep = filter_urls(lines, a.domain, approved)
        with open(a.out, 'w', encoding='utf-8') as f:
            for u in keep:
                f.write(u + '\n')
        return 0
    hosts = []
    if os.path.exists(a.input):
        hosts = [l.strip() for l in open(a.input, encoding='utf-8')]
    if a.legacy_lookup:
        keep, rows = filter_hosts(hosts, a.domain, approved)
    else:
        keep, rows = filter_hosts_dns(hosts, a.domain, approved)
    apex = a.domain.strip().lower().rstrip('.')
    if apex and apex not in keep:
        keep = [apex] + keep  # الأبيكس دايمًا جوه النطاق حتى لو الاكتشاف فشل
    with open(a.out, 'w', encoding='utf-8') as f:
        for h in keep:
            f.write(h + '\n')
    if a.section:
        with open(a.section, 'a' if a.section_append else 'w',
                  encoding='utf-8') as f:
            for h, ok, why in rows:
                f.write('SCOPE %s | %s | %s\n'
                        % (h, 'معتمد للفحص' if ok else 'مستبعد من الفحص', why))
    if a.manifest:
        exc = len([1 for _h, ok, _w in rows if not ok])
        with open(a.manifest, 'a', encoding='utf-8') as f:
            f.write(json.dumps(
                {'tool': 'scope', 'version': '', 'status': 'SUCCESS',
                 'reason': 'نطاق الفحص: %d هوست مكتشف — %d معتمد و%d مستبعد '
                           '(الأسباب في قسم scope)' % (len(rows), len(keep), exc),
                 'seconds': 0}, ensure_ascii=False) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
