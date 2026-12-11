#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scope_proxy.py — بوابة نطاق قسرية عند الاتصال (v80.5، إغلاق تحويلات
cariddi).

ليه البوابة دي موجودة:
cariddi (المبني على colly v2.3.0) ما بيقدّمش أي وسيلة لتقييد وجهات
التحويلات: CreateColly في pkg/crawler/colly.go عمره ما بيظبط
AllowedDomains ولا SetRedirectHandler، وisDomainAllowed في colly
بيرجّع true لأي دومين طول ما AllowedDomains فاضية — فعميل HTTP
بيتبع التحويلات لأي هوست لحد ١٠ قفزات، وكل قفزة طلب حقيقي بيتبعت
قبل ما أي تصنيف يحصل. لكن cariddi بيدعم -proxy: بيتركّب
http.Transport{Proxy: http.ProxyURL(...)} وكل طلبات الزاحف —
البذور والروابط المكتشفة وكل قفزة تحويل — بتعدّي على البروكسي
الأول (HTTP بنص مطلق، وHTTPS بـ CONNECT). البوابة دي هي البروكسي
ده: بتقرر قبل الاتصال بالوجهة، مش بعده.

القواعد (fail-closed في كل حتة):
- السياسة = ملف هوستات معتمدة (سطر لكل هوست) — في الـ workflow هو
  ../approved-hosts.txt نفسه اللي بيحكم باقي النطاق (الأبيكس +
  النطاقات الفرعية المعتمدة صراحة بس، بعد نجاحها في تثبيت guard).
- المطابقة بالهوست بالظبط (case-insensitive، من غير أي suffix أو
  wildcard): النطاق الفرعي بيعدّي بس لو مكتوب صراحة في السياسة،
  والشبيه اللاحق/اللاصق بيترفض بنيويًا.
- CONNECT: أي userinfo في الـ authority ⇒ رفض. الرفض = رد 403
  وإغلاق من غير أي اتصال بالوجهة — الوجهة ما بتشوفش أي بايت.
- HTTP العادي: الهدف لازم يكون absolute-form بـ http:// بس؛
  الهوست بيتاخد من urlsplit().hostname (بيشيل الـ userinfo
  بنيويًا). الرفض = 403 من غير اتصال.
- أي هدف origin-form أو scheme غير http من غير CONNECT ⇒ رفض
  (مفيش هوست مضمون للفحص).
- ملف السياسة ناقص/فاضي/فيه سطر تالف ⇒ البوابة ما بتشتغلش أصلًا
  (خروج 2 قبل الـ bind) — والـ workflow بيعتبر ده FAILED وcariddi
  ما بيتناداش. ولو البوابة ماتت أثناء التشغيل، cariddi مضبوط على
  البروكسي ده بس (مفيش مسار مباشر) فكل طلباته بتفشل — مفيش
  fallback غير مفروض أبدًا.
- قرار الاتصال على مستوى الهوست بس (المنفذ بره القرار) — زي باقي
  سياسة النطاق في المشروع (approved-hosts هوستات بس). التحليل
  (DNS) بيحصل بعد الاعتماد بس، وبيتعمل من البوابة نفسها.

الاستخدام:
  python3 scope_proxy.py --policy <hosts-file> --port <port> \
      [--log <decisions-file>] [--resolve host=ip ...]

--resolve تجاوز تحليل ثابت (اختبارات محلية بس — الـ workflow ما
بيمرّرهاش أبدًا). الخروج: 0 إيقاف نظيف، 2 خطأ سياسة/بدء.
"""
import argparse
import re
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import urlsplit

_HOST_OK = re.compile(r'^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')
_MAX_HEAD = 65536


def norm_host(host):
    """تطبيع هوست للمقارنة: صغير، من غير أقواس IPv6 ولا نقطة أخيرة."""
    if host is None:
        return ''
    return host.strip().strip('[]').lower().rstrip('.')


class Policy:
    """قائمة هوستات معتمدة — مطابقة تامة بس، مفيش wildcards."""

    def __init__(self, hosts):
        self.hosts = frozenset(hosts)

    @classmethod
    def load(cls, path):
        hosts = []
        with open(path, encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                h = norm_host(line)
                if not _HOST_OK.match(h) or '..' in h or h.startswith('.'):
                    raise ValueError('سطر سياسة غير صالح: %r' % line)
                hosts.append(h)
        if not hosts:
            raise ValueError('ملف السياسة فاضي — مفيش هوست معتمد واحد')
        return cls(hosts)

    def allows(self, host):
        return norm_host(host) in self.hosts


class Resolver:
    """تحليل اسم → عنوان. التجاوزات الثابتة للاختبارات المحلية بس."""

    def __init__(self, overrides=()):
        self.overrides = {norm_host(h): ip for h, ip in overrides}

    def resolve(self, host, port):
        ip = self.overrides.get(norm_host(host))
        if ip:
            return (ip, port)
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        return infos[0][4]


class GateLog:
    """سجل قرارات البوابة (ALLOW/DENY/ERROR/START) — خيط-آمن."""

    def __init__(self, path=None):
        self.path = path
        self.lock = threading.Lock()
        self.allow = 0
        self.deny = 0

    def write(self, decision, detail):
        line = '%s %s %s\n' % (
            time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            decision, detail)
        with self.lock:
            if decision == 'ALLOW':
                self.allow += 1
            elif decision == 'DENY':
                self.deny += 1
            if self.path:
                with open(self.path, 'a', encoding='utf-8') as f:
                    f.write(line)
            sys.stderr.write(line)
            sys.stderr.flush()


class GateHandler(socketserver.BaseRequestHandler):
    """معالج طلب بروكسي واحد: قرار قبل الاتصال، وبعده نفق/تمرير خام."""

    def handle(self):
        try:
            self.request.settimeout(120)
            self._handle()
        except (ConnectionError, socket.timeout, OSError):
            pass
        finally:
            try:
                self.request.close()
            except OSError:
                pass

    # ---------- أدوات ----------
    def _reply(self, code, reason):
        try:
            self.request.sendall(
                ('HTTP/1.1 %d %s\r\nContent-Length: 0\r\n'
                 'Proxy-Agent: scope-proxy\r\n\r\n'
                 % (code, reason)).encode('iso-8859-1'))
        except OSError:
            pass

    def _read_head(self):
        buf = b''
        while b'\r\n\r\n' not in buf and len(buf) <= _MAX_HEAD:
            chunk = self.request.recv(4096)
            if not chunk:
                return None, None
            buf += chunk
        head, _, rest = buf.partition(b'\r\n\r\n')
        return head, rest

    def _dial(self, host, port):
        ip, p = self.server.resolver.resolve(host, port)
        return socket.create_connection((ip, p), timeout=20)

    def _pump(self, remote, initial=b''):
        if initial:
            remote.sendall(initial)

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(self.request, remote),
                              daemon=True)
        t2 = threading.Thread(target=pump, args=(remote, self.request),
                              daemon=True)
        t1.start()
        t2.start()
        t1.join(300)
        t2.join(300)
        try:
            remote.close()
        except OSError:
            pass

    # ---------- القرار ----------
    def _handle(self):
        head, rest = self._read_head()
        if head is None:
            return  # مسبار صحة (اتصال TCP فاضي): إغلاق صامت
        lines = head.decode('iso-8859-1').split('\r\n')
        parts = lines[0].split(' ')
        if len(parts) != 3:
            self._reply(400, 'Bad Request')
            return
        method, target, version = parts
        if method.upper() == 'CONNECT':
            self._handle_connect(target, rest)
        else:
            self._handle_forward(method, target, version, lines[1:], rest)

    def _handle_connect(self, authority, rest):
        log = self.server.gatelog
        if '@' in authority:
            log.write('DENY', 'connect %s — userinfo-in-authority'
                      % authority)
            self._reply(403, 'Forbidden')
            return
        host, port = self._split_authority(authority)
        if not host:
            log.write('DENY', 'connect %s — bad-authority' % authority)
            self._reply(403, 'Forbidden')
            return
        if not self.server.policy.allows(host):
            # الرفض بيحصل هنا — قبل أي اتصال بالوجهة بأي شكل.
            log.write('DENY', 'connect %s:%d — not-in-scope'
                      % (host, port))
            self._reply(403, 'Forbidden')
            return
        try:
            remote = self._dial(host, port)
        except OSError as exc:
            log.write('ERROR', 'connect %s:%d — dial failed: %s'
                      % (host, port, exc))
            self._reply(502, 'Bad Gateway')
            return
        log.write('ALLOW', 'connect %s:%d' % (host, port))
        self._reply(200, 'Connection Established')
        self._pump(remote, rest)

    def _handle_forward(self, method, target, version, headers, rest):
        log = self.server.gatelog
        if not target.lower().startswith('http://'):
            # origin-form أو scheme تاني: مفيش هوست مضمون للفحص.
            log.write('DENY', '%s %s — not-absolute-http' % (method, target))
            self._reply(403, 'Forbidden')
            return
        try:
            parts = urlsplit(target)
            host = parts.hostname
            port = parts.port or 80
        except ValueError:
            log.write('DENY', '%s %s — unparseable' % (method, target))
            self._reply(403, 'Forbidden')
            return
        if not host:
            log.write('DENY', '%s %s — no-host' % (method, target))
            self._reply(403, 'Forbidden')
            return
        if not self.server.policy.allows(host):
            # الرفض بيحصل هنا — قبل أي اتصال بالوجهة بأي شكل.
            log.write('DENY', '%s %s — not-in-scope' % (method, target))
            self._reply(403, 'Forbidden')
            return
        try:
            remote = self._dial(host, port)
        except OSError as exc:
            log.write('ERROR', '%s %s — dial failed: %s'
                      % (method, target, exc))
            self._reply(502, 'Bad Gateway')
            return
        log.write('ALLOW', '%s %s' % (method, target))
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query
        out = ['%s %s %s' % (method, path, version)]
        has_host = False
        for h in headers:
            low = h.lower()
            if low.startswith('proxy-connection:') or \
                    low.startswith('proxy-authorization:'):
                continue
            if low.startswith('host:'):
                has_host = True
            out.append(h)
        if not has_host:
            out.append('Host: %s' % parts.netloc.rsplit('@', 1)[-1])
        remote.sendall(('\r\n'.join(out) + '\r\n\r\n')
                       .encode('iso-8859-1'))
        self._pump(remote, rest)

    @staticmethod
    def _split_authority(authority):
        a = authority.strip()
        if a.startswith('['):
            end = a.find(']')
            if end == -1:
                return '', 443
            host = a[1:end]
            tail = a[end + 1:]
            if tail.startswith(':') and tail[1:].isdigit():
                return host, int(tail[1:])
            return host, 443
        if ':' in a:
            host, _, p = a.rpartition(':')
            if p.isdigit():
                return host, int(p)
        return a, 443


class GateServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='بوابة نطاق قسرية عند الاتصال (scope proxy)')
    ap.add_argument('--policy', required=True,
                    help='ملف الهوستات المعتمدة (سطر لكل هوست)')
    ap.add_argument('--port', type=int, required=True)
    ap.add_argument('--log', default=None, help='ملف سجل القرارات')
    ap.add_argument('--resolve', action='append', default=[],
                    help='host=ip — تجاوز تحليل (اختبارات محلية بس)')
    args = ap.parse_args(argv)

    try:
        policy = Policy.load(args.policy)
    except (OSError, ValueError) as exc:
        print('scope_proxy: policy error: %s' % exc, file=sys.stderr)
        return 2

    overrides = []
    for item in args.resolve:
        if '=' not in item:
            print('scope_proxy: --resolve لازم تكون host=ip: %r' % item,
                  file=sys.stderr)
            return 2
        h, ip = item.split('=', 1)
        overrides.append((h, ip))

    log = GateLog(args.log)
    try:
        server = GateServer(('127.0.0.1', args.port), GateHandler)
    except OSError as exc:
        print('scope_proxy: bind failed: %s' % exc, file=sys.stderr)
        return 2
    server.policy = policy
    server.resolver = Resolver(overrides)
    server.gatelog = log
    # START بتتكتب بعد نجاح الـ bind بس — الـ workflow بيستناها كإشارة صحة.
    log.write('START', 'policy=%d hosts port=%d'
              % (len(policy.hosts), args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
