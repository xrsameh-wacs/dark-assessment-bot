#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
guard.py — حماية SSRF / DNS-Rebinding لمنصة تقييم الأمان.

القاعدة: الفحص بيشتغل على دومينات عامة معتمدة من المالك بس. أي دومين بيحلّ
(يراًجع) لعنوان IP خاص أو محلي أو محجوز — أو بيتحول بكده أثناء إعادة
التوجيه — بيترفض قبل ما أي أداة فحص تشتغل عليه.

v80 — الحماية على مستوى الاتصال مش إعادة فحص بس: التحقق المزدوج
لوحده TOCTOU (الدومين ممكن يتحل لعنوان تاني وقت الاتصال الفعلي).
عشان كده الـ workflow بياخد العناوين المتحقق منها من هنا
(`guard.py --pin <domain>`) وبيثبّتها فعليًا:
  - /etc/hosts على عنوان الـ IP المتحقق منه → كل أدوات الهوست
    (curl/nikto/wapiti/nmap/ffuf...) بتتصل بالعنوان المثبّت.
  - غلاف docker بيحقن --add-host بنفس التثبيت في كل حاوية فحص.
  - webexpose.py بيتصل بالـ IP المثبّت مباشرة وبيحافظ على
    Host/SNI الأصليين (نفس فكرة curl --resolve).
اللي مش بيتغطى بالتثبيت وبيتقال بصراحة: الأدوات اللي بتحلّ DNS
بنفسها لاكتشاف النطاقات الفرعية (شغل جرد سلبي)، واتصالات
النطاقات الفرعية المكتشفة — دي بيحميها مرشح النطاق (scope.py:
تحقق من كل هوست وقت الترشيح) والتثبيت الكامل للأبيكس المعتمد.

الاستخدام من الـ workflow:
    python3 guard.py example.com        -> exit 0 لو آمن، 1 لو محظور
    python3 guard.py --pin example.com  -> العناوين المتحقق منها (سطر لكل عنوان)
    python3 guard.py --pin-all <file>   -> خطة تثبيت كل الهوستات في الملف
    python3 guard.py --classify <ip>    -> تصنيف عنوان واحد
الدوال قابلة للاختبار بحقن resolver/fetcher بديلين (الاختبارات في
tests/test_v2.py وtests/test_v80.py بتستخدم مزيّفات — مفيش شبكة
حقيقية في الاختبار غير خادم محلي على 127.0.0.1).

v80.2 — ملحوظة حدود: guard.py بيستخدم محلّل النظام
(getaddrinfo) ومش بيبني حزم DNS بنفسه؛ عميل DNS بصيغة
الواير عايش في scope.py واتقوّى في الإصدار ده (تحقق من
مصدر الرد ومعرّف المعاملة وقسم السؤال + إعادة TCP عند
الاقتطاع). القاعدة ثابتة في الإصدارين: DNS الموثّق مدخل
كويس، لكنه لوحده مش حماية SSRF — الإنفاذ هو التصنيف +
التثبيت على مستوى الاتصال اللي هنا.

v80.1 — التثبيت بقى لكل الهوستات المعتمدة مش الأبيكس بس
(--pin-all): كل هوست معتمد بيتحل (A وAAAA) وكل عنوان بيتصنف،
وأي هوست عنده أي عنوان محظور بيترفض بالكامل (مش بيتثبّت
جزئيًا)، والمقبول بيتبنى له سطور تثبيت (/etc/hosts + docker
--add-host) من العناوين المتحقق منها نفسها — الاتصال بيروح
للعنوان المثبّت مش لإعادة تحليل وقت الاتصال. حدود صادقة:
الأدوات اللي بتتكلم DNS خام لمحلّل من اختيارها (dnsx/
shuffledns — طبيعة شغلها الجردي) ممكن تحل بره التثبيت؛
تخفيفها هو ترشيح النطاق قبل ما توصلها + تثبيت الحاويات،
وضبط خروج الشبكة (egress) على مستوى الـ runner اتقيّم واترفض
في الإصدار ده لأنه بيكسر مصادر الجرد السلبية وتنزيلات الأدوات
— موثق كقيد غير مُتحقق منه في تقرير الإصدار.
"""
import ipaddress
import socket
import sys
import urllib.error
import urllib.request

LOCAL_NAMES = {'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'}

# نقاط البيانات السحابية (cloud metadata) — محظورة بالاسم والعنوان
# حتى لو شكلها «عام»: 169.254.169.254 (AWS/Azure/GCP)، و169.254.170.2
# (ECS task metadata)، وfd00:ec2::254 (AWS على IPv6).
METADATA_IPS = {'169.254.169.254', '169.254.170.2', 'fd00:ec2::254'}
METADATA_HOSTS = {'metadata.google.internal', 'metadata.google',
                  'instance-data', 'instance-data.local'}


def classify_ip(ip_text):
    """تصنيف عنوان IP واحد — يرجع (محظور؟, فئة, سبب بالمصري).

    الفئات المحظورة: invalid / metadata / loopback / private /
    link_local / reserved / multicast / unspecified / site_local /
    ula (fc00::/7) / embedded-* (عناوين IPv6 مغروس فيها IPv4 —
    ‏::ffff:a.b.c.d و6to4 ‏2002::/16 وTeredo — بتتصنف حسب الـ
    IPv4 المغروس، فالعنوان اللي شكله IPv6 عام ومغروسه خاص
    بيتحظر). العامة بس هي اللي ترجع (False, 'public', '')."""
    t = (ip_text or '').strip()
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        return True, 'invalid', 'صيغة عنوان غير مفهومة'
    if str(ip) in METADATA_IPS:
        return True, 'metadata', 'نقطة بيانات سحابية (metadata) محظورة دايمًا'
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            # ::ffff:a.b.c.d بيتصنف بحكم الـ IPv4 اللي جواه بالكامل
            # (نفس سلوك الإصدارات اللي فاتت: الفك أولاً وبعدين الحكم)
            bad, cls, why = classify_ip(str(ip.ipv4_mapped))
            if bad:
                return True, 'embedded-' + cls, \
                    'IPv6 مغروس فيه IPv4 غير عام (%s): %s' % (ip.ipv4_mapped, why)
            return False, 'public', ''
        inner = None
        if ip.sixtofour is not None:
            inner = ip.sixtofour
        elif ip.teredo is not None:
            inner = ip.teredo[1]
        if inner is not None:
            bad, cls, why = classify_ip(str(inner))
            if bad:
                return True, 'embedded-' + cls, \
                    'IPv6 مغروس فيه IPv4 غير عام (%s): %s' % (inner, why)
    if ip.is_loopback:
        return True, 'loopback', 'عنوان استرجاعي (loopback)'
    if ip.is_link_local:
        return True, 'link_local', 'عنوان رابط محلي (link-local)'
    if ip.is_multicast:
        return True, 'multicast', 'عنوان بث متعدد (multicast)'
    if ip.is_unspecified:
        return True, 'unspecified', 'عنوان غير محدد (unspecified)'
    if getattr(ip, 'is_site_local', False):
        return True, 'site_local', 'عنوان موقع محلي (site-local)'
    if isinstance(ip, ipaddress.IPv6Address) \
            and ip in ipaddress.ip_network('fc00::/7'):
        return True, 'ula', 'عنوان IPv6 محلي فريد (ULA fc00::/7)'
    if ip.is_private:
        return True, 'private', 'عنوان خاص (private)'
    if ip.is_reserved:
        return True, 'reserved', 'عنوان محجوز (reserved)'
    return False, 'public', ''


def is_blocked_ip(ip_text):
    """True لو الـ IP خاص/محلي/محجوز/رابط محلي/غير محدد/بث متعدد/توثيقي
    أو نقطة metadata أو IPv6 مغروس فيه IPv4 غير عام. (نفس عقد
    الإصدارات اللي فاتت، مبني على classify_ip من v80.)"""
    return classify_ip(ip_text)[0]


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
    if h in METADATA_HOSTS:
        return False, [], 'اسم نقطة بيانات سحابية (metadata) ممنوع'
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


def pinned_ips(host, resolver=None):
    """العناوين المثبّتة لهدف: تحقق مزدوج كامل (validate_target)
    وبيرجع قائمة الـ IPs العامة المتحقق منها بس (فاضية لو الهدف
    محظور). دي القائمة اللي الـ workflow بيثبّتها على مستوى
    الاتصال بدل ما كل أداة تعيد التحليل بنفسها وقت الاتصال."""
    ok, ips, _why = validate_target(host, resolver)
    return list(ips) if ok else []


def curl_resolve_args(host, ips, ports=(443, 80)):
    """وسائط curl --resolve لتثبيت الاتصال على العناوين المتحقق
    منها — الاتصال بيروح للـ IP المثبّت والاسم الأصلي بيتحافظ
    عليه في Host وSNI، فمفيش إعادة تحليل DNS وقت الاتصال."""
    args = []
    for p in ports:
        for ip in ips:
            args += ['--resolve', '%s:%d:%s' % (host, p, ip)]
    return args


def hosts_file_lines(host, ips):
    """سطر /etc/hosts لتثبيت الهوست على أول عنوان متحقق منه —
    بيغطي كل أدوات الهوست اللي بتستخدم محلل النظام."""
    return ['%s %s' % (ips[0], host)] if ips else []


def docker_add_host_args(host, ips):
    """وسائط docker --add-host لنفس التثبيت جوه حاويات الفحص."""
    return ['--add-host', '%s:%s' % (host, ips[0])] if ips else []


def validate_hosts(hosts, resolver=None):
    """تحقق مزدوج (validate_target) لكل هوست في القائمة —
    v80.1: التثبيت بقى لكل الهوستات المعتمدة مش الأبيكس بس.
    يرجع (accepted, rejected): accepted خريطة هوست -> قائمة
    عناوينه العامة المتحقق منها (A وAAAA معًا من محلل النظام)،
    وrejected خريطة هوست -> سبب الرفض بالمصري. أي هوست عنده
    أي عنوان محظور بيترفض بالكامل — مفيش تثبيت جزئي لهوست
    نصه نضيف ونصه خطر."""
    accepted, rejected = {}, {}
    for raw in hosts or []:
        h = (raw or '').strip().lower().rstrip('.')
        if not h or h in accepted or h in rejected:
            continue
        ok, ips, why = validate_target(h, resolver)
        if ok:
            accepted[h] = list(ips)
        else:
            rejected[h] = why
    return accepted, rejected


def pin_plan(hosts, resolver=None):
    """خطة التثبيت الكاملة لهوستات معتمدة: يرجع
    (accepted, rejected, hosts_lines, add_host_args) —
    hosts_lines سطر «ip host» لكل عنوان متحقق منه لكل هوست
    مقبول (تتزرع في /etc/hosts)، وadd_host_args وسائط
    --add-host لكل (هوست, عنوان) بنفس البيانات (لحاويات
    الفحص). الخطة بتتبنى من التحليل المتحقق منه نفسه، فأي
    اتصال بيستخدمها بيروح للعنوان المثبّت حتى لو DNS اتغير
    بعد التحقق (إعادة ربط لاحقة)."""
    accepted, rejected = validate_hosts(hosts, resolver)
    lines, args = [], []
    for h in sorted(accepted):
        for ip in accepted[h]:
            lines.append('%s %s' % (ip, h))
            args += ['--add-host', '%s:%s' % (h, ip)]
    return accepted, rejected, lines, args


def main(argv):
    if len(argv) >= 3 and argv[1] == '--pin':
        ips = pinned_ips(argv[2].strip())
        if not ips:
            print('محظور: مفيش عناوين عامة متحقق منها للهدف')
            return 1
        for ip in ips:
            print(ip)
        return 0
    if len(argv) >= 3 and argv[1] == '--pin-all':
        # v80.1: خطة تثبيت كل الهوستات المعتمدة في ملف (سطر لكل
        # هوست): سطور «ip host» للمقبول على stdout، و«REJECTED
        # host — reason» للمرفوض على stderr. الخروج 1 بس لو
        # مفيش ولا هوست اتقبل (القائمة كلها مرفوضة/فاضية).
        try:
            hosts = [l.strip() for l in open(argv[2], encoding='utf-8')]
        except Exception as e:
            print('تعذّر قراءة ملف الهوستات: %s' % e, file=sys.stderr)
            return 1
        _acc, rejected, lines, _args = pin_plan(hosts)
        for line in lines:
            print(line)
        for h in sorted(rejected):
            print('REJECTED %s — %s' % (h, rejected[h]), file=sys.stderr)
        return 0 if lines else 1
    if len(argv) >= 3 and argv[1] == '--classify':
        bad, cls, why = classify_ip(argv[2])
        print('%s %s %s' % ('BLOCKED' if bad else 'PUBLIC', cls, why))
        return 1 if bad else 0
    if len(argv) < 2:
        print('الاستخدام: guard.py <domain> | --pin <domain> | '
              '--pin-all <hosts-file> | --classify <ip>')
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
