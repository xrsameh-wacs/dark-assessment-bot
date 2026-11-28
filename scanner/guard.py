#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
guard.py — حماية SSRF / DNS-Rebinding لمنصة تقييم الأمان.

القاعدة: الفحص بيشتغل على دومينات عامة معتمدة من المالك بس. أي دومين بيحلّ
(يراًجع) لعنوان IP خاص أو محلي أو محجوز — أو بيتحول بكده أثناء إعادة
التوجيه — بيترفض قبل ما أي أداة فحص تشتغل عليه.

الاستخدام من الـ workflow:
    python3 guard.py example.com        -> exit 0 لو آمن، 1 لو محظور
الدوال قابلة للاختبار بحقن resolver/fetcher بديلين (الاختبارات في
tests/test_v2.py بتستخدم مزيّفات — مفيش شبكة حقيقية في الاختبار).
"""
import ipaddress
import socket
import sys
import urllib.error
import urllib.request

LOCAL_NAMES = {'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'}


def is_blocked_ip(ip_text):
    """True لو الـ IP خاص/محلي/محجوز/رابط محلي/غير محدد/بث متعدد/توثيقي."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return True  # صيغة مش مفهومة = محظور احتياطياً
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified
                or getattr(ip, "is_site_local", False))


def default_resolver(host):
    """يرجع قائمة IPs النصية للدومين من DNS النظام."""
    infos = socket.getaddrinfo(host, None)
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


def resolve_all(host, resolver=None):
    resolver = resolver or default_resolver
    try:
        return list(resolver(host) or [])
    except Exception:
        return []


def validate_resolution(host, resolver=None):
    """تحقق واحد: (ok, ips, reason_ar)."""
    h = (host or '').strip().lower().rstrip('.')
    if not h:
        return False, [], 'دومين فاضي'
    if h in LOCAL_NAMES or h.endswith('.localhost') or h.endswith('.local') or h.endswith('.internal'):
        return False, [], 'اسم محلي (localhost/شبكة داخلية) ممنوع'
    try:
        ip = ipaddress.ip_address(h)
        if is_blocked_ip(str(ip)):
            return False, [h], 'الهدف عنوان IP غير عام (خاص/محلي/محجوز)'
        return True, [h], ''
    except ValueError:
        pass
    ips = resolve_all(h, resolver)
    if not ips:
        return False, [], 'الدومين مش بيتحل في DNS (مفيش عناوين راجعة)'
    bad = [ip for ip in ips if is_blocked_ip(ip)]
    if bad:
        return False, ips, 'الدومين بيحل لعنوان غير عام: %s' % ', '.join(bad)
    return True, ips, ''


def validate_target(host, resolver=None):
    """تحقق مزدوج ضد DNS-Rebinding: بنحل الدومين مرتين مستقلتين، ولو أي
    تحليل فيهم رجّع عنوان غير عام الدومين بيترفض — حتى لو التحليل الأول
    كان نضيف (ده سيناريو إعادة الربط الكلاسيكي: أول إجابة عامة والتانية
    داخلية)."""
    ok1, ips1, why1 = validate_resolution(host, resolver)
    if not ok1:
        return False, ips1, why1
    ok2, ips2, why2 = validate_resolution(host, resolver)
    if not ok2:
        return False, ips2, 'إعادة تحليل DNS رجّعت عنوان غير عام (اشتباه DNS-Rebinding): %s' % why2
    return True, sorted(set(ips1) | set(ips2)), ''


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, resolver=None, max_hops=5):
        super().__init__()
        self.resolver = resolver
        self.max_hops = max_hops
        self.hops = 0
        self.blocked_reason = ''

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops += 1
        if self.hops > self.max_hops:
            self.blocked_reason = 'سلسلة إعادة توجيه أطول من اللازم'
            return None
        host = urllib.request.urlparse(newurl).hostname or ''
        ok, _ips, why = validate_resolution(host, self.resolver)
        if not ok:
            self.blocked_reason = 'إعادة توجيه لهدف غير عام (%s): %s' % (host, why)
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_redirect_chain(url, resolver=None, fetcher=None):
    """بيتابع إعادة التوجيه خطوة خطوة وبيتحقق من كل قفزة.
    fetcher بديل (للاختبارات): دالة بتاخد URL وترجع (status, location_or_None).
    يرجع (ok, reason_ar, final_url)."""
    if fetcher is not None:
        current = url
        for _hop in range(6):
            host = urllib.request.urlparse(current).hostname or ''
            ok, _ips, why = validate_resolution(host, resolver)
            if not ok:
                return False, 'هدف في سلسلة التوجيه غير عام (%s): %s' % (host, why), current
            status, location = fetcher(current)
            if status in (301, 302, 303, 307, 308) and location:
                current = urllib.request.urljoin(current, location)
                continue
            return True, '', current
        return False, 'سلسلة إعادة توجيه أطول من اللازم', current
    handler = _GuardedRedirect(resolver)
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, method='GET',
                                 headers={'User-Agent': 'dark-assessment-guard/2'})
    try:
        with opener.open(req, timeout=15) as resp:
            final = resp.geturl()
    except urllib.error.HTTPError as e:
        final = e.geturl() or url  # رد HTTP (حتى 4xx) يعني وصلنا للهدف العام
    except Exception as e:
        if handler.blocked_reason:
            return False, handler.blocked_reason, url
        return False, 'تعذر فحص سلسلة التوجيه: %s' % e, url
    if handler.blocked_reason:
        return False, handler.blocked_reason, url
    return True, '', final


def main(argv):
    if len(argv) < 2:
        print('الاستخدام: guard.py <domain>')
        return 2
    host = argv[1].strip()
    ok, ips, why = validate_target(host)
    if not ok:
        print('محظور: %s' % why)
        return 1
    ok2, why2, _final = check_redirect_chain('https://%s/' % host)
    if not ok2:
        print('محظور: %s' % why2)
        return 1
    print('آمن: %s بيحل لـ %s وكل قفزات التوجيه عامة' % (host, ', '.join(ips)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
