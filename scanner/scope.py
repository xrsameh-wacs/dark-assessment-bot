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
import socket
import struct
import sys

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
        off += 1
        labels.append(packet[off:off + ln].decode('utf-8', 'replace'))
        off += ln
    return '.'.join(labels), (end if end is not None else off)


def _parse_answers(packet, want_rid):
    rid, _flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH',
                                                  packet[:12])
    if rid != want_rid:
        raise ValueError('رد DNS بمعرّف مختلف')
    off = 12
    for _ in range(qd):
        _n, off = _read_name(packet, off)
        off += 4
    recs = []
    for _ in range(an):
        _n, off = _read_name(packet, off)
        rtype, _rclass, _ttl, rdlen = struct.unpack(
            '>HHIH', packet[off:off + 10])
        off += 10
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


def dns_query(name, qtype, server=None, timeout=3.0):
    """استعلام DNS حقيقي واحد (UDP) — يرجع قائمة (type, value)
    من قسم الإجابات. qtype نص: 'A' أو 'AAAA' أو 'CNAME'."""
    name = (name or '').strip().lower().rstrip('.')
    servers = [server] if server else default_dns_servers()
    last_err = None
    for srv in servers:
        rid = (abs(hash((name, qtype, srv))) % 60000) + 1000
        packet = _build_query(name, _QTYPES[qtype], rid)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (srv, 53))
            data, _addr = sock.recvfrom(4096)
            return _parse_answers(data, rid)
        except Exception as e:  # خادم تاني / فشل نقل — بنجرب اللي بعده
            last_err = e
        finally:
            sock.close()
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


def main(argv=None):
    ap = argparse.ArgumentParser(description='مرشح نطاق الفحص (v80)')
    ap.add_argument('--domain', required=True)
    ap.add_argument('--approved', default='')
    ap.add_argument('--input', required=True)
    ap.add_argument('--out', required=True)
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
