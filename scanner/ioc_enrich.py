#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ioc_enrich.py — إثراء المؤشرات (v50).

الاستخدام: python3 ioc_enrich.py <IP|domain|hash|URL>

بيصنّف المؤشر بدقة وبيبني بطاقة استخبارات واحدة منظمة
بالمصري من مصادر مجانية من غير مفتاح، بالتوازي:
- IP: RDAP (المالك/الشبكة/الدولة) + ip-api (ASN/مزود/جغرافيا)
- دومين: RDAP + سجلات DNS عبر DoH
- هاش: CIRCL hashlookup (معروف/خبيث/مجهول)
- رابط: فحص OpenPhish (قائمة تصيّد علنية) + تحليل مكونات
  الرابط نفسه + إثراء دومينه
المصادر المحتاجة مفتاح (URLhaus بعد ما بقت بمفتاح،
GreyNoise، VirusTotal) بتتصاغ «مش مفعّلة — محتاجة مفتاح»
بصراحة، مش بتتخطى بصمت. أي مصدر واقع = سطر «مردش» —
البطاقة بتتبني باللي وصل بس.

النسخة اللي البوت بيستخدمها فعليًا جوه bot.py (نفس المنطق
مختصر) — دي النسخة المرجعية الكاملة + CLI.
"""
import concurrent.futures
import ipaddress
import json
import re
import sys
import urllib.parse
import urllib.request

UA = {'User-Agent': 'dark-assessment-bot ioc enrichment'}
HASH_RE = re.compile(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$')
DOMAIN_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
OPENPHISH_FEED = 'https://openphish.com/feed.txt'
CIRCL_URL = 'https://hashlookup.circl.lu/lookup/%s/%s'


def classify(value):
    """تصنيف المؤشر: url | ip | hash | domain | invalid."""
    v = (value or '').strip()
    if not v:
        return 'invalid'
    low = v.lower()
    if low.startswith(('http://', 'https://')) or ('/' in v and '.' in v.split('/')[0]):
        return 'url'
    if HASH_RE.match(v):
        return 'hash'
    try:
        ipaddress.ip_address(v)
        return 'ip'
    except Exception:
        pass
    if DOMAIN_RE.match(low):
        return 'domain'
    return 'invalid'


def fetch_text(url, timeout=20, fetcher=None):
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode('utf-8', 'replace')
    except Exception:
        return None


def fetch_json(url, timeout=20, fetcher=None):
    raw = fetch_text(url, timeout=timeout, fetcher=fetcher)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def rdap_domain_lines(domain, fetcher=None):
    j = fetch_json('https://rdap.org/domain/%s' % domain, fetcher=fetcher)
    if not isinstance(j, dict) or not j:
        return ['🏷️ RDAP: المصدر مردش — بيانات التسجيل مش متاحة دلوقتي.']
    registrar = ''
    for e in j.get('entities') or []:
        if 'registrar' in (e.get('roles') or []):
            try:
                registrar = [x[3] for x in (e.get('vcardArray') or [])[1]
                             if x and x[0] == 'fn'][0]
            except Exception:
                registrar = ''
            break
    events = {e.get('eventAction'): e.get('eventDate') for e in j.get('events') or []}
    return ['🏷️ التسجيل (RDAP): المسجّل %s | اتسجل %s | بينتهي %s'
            % (registrar or '؟', events.get('registration', '؟'),
               events.get('expiration', '؟'))]


def dns_lines(domain, fetcher=None):
    out = []
    for rtype in ('A', 'AAAA', 'MX', 'NS'):
        j = fetch_json('https://dns.google/resolve?name=%s&type=%s'
                       % (domain, rtype), fetcher=fetcher)
        if isinstance(j, dict):
            vals = [a.get('data', '').rstrip('.') for a in j.get('Answer') or []]
            if vals:
                out.append('🌐 DNS %s: %s' % (rtype, '، '.join(vals[:4])))
    return out or ['🌐 DNS: مفيش سجلات A/AAAA/MX/NS ظاهرة.']


def ip_lines(ip, fetcher=None):
    lines = []
    j = fetch_json('http://ip-api.com/json/%s?fields=status,country,regionName,city,isp,org,as,reverse,proxy,hosting'
                   % ip, fetcher=fetcher)
    if isinstance(j, dict) and j.get('status') == 'success':
        lines.append('📍 الجغرافيا: %s — %s (%s)'
                     % (j.get('country') or '؟', j.get('city') or '؟',
                        j.get('regionName') or ''))
        lines.append('🏢 المزود: %s | %s' % (j.get('isp') or '؟', j.get('as') or '؟'))
        flags = []
        if j.get('proxy'):
            flags.append('بروكسي/VPN معروف')
        if j.get('hosting'):
            flags.append('استضافة/داتا سنتر')
        if flags:
            lines.append('🚩 إشارات: %s' % '، '.join(flags))
        if j.get('reverse'):
            lines.append('🔁 الاسم العكسي: %s' % j['reverse'])
    else:
        lines.append('📍 ip-api: المصدر مردش — الجغرافيا مش متاحة دلوقتي.')
    r = fetch_json('https://rdap.org/ip/%s' % ip, fetcher=fetcher)
    if isinstance(r, dict) and r:
        lines.append('🏷️ الشبكة (RDAP): %s | %s | %s-%s'
                     % (r.get('name') or '؟', r.get('country') or '؟',
                        r.get('startAddress') or '؟', r.get('endAddress') or '؟'))
    return lines


def hash_lines(h, fetcher=None):
    algo = {32: 'md5', 40: 'sha1', 64: 'sha256'}[len(h)]
    j = fetch_json(CIRCL_URL % (algo, h.lower()), fetcher=fetcher)
    if not isinstance(j, dict):
        return ['🧬 CIRCL hashlookup: المصدر مردش — الحكم مش متاح دلوقتي.']
    if j.get('KnownMalicious'):
        return ['🚨 CIRCL: الهاش ده معروف كخبيث في قاعدة CIRCL.']
    if 'hash' in j or j.get('FileName'):
        name = j.get('FileName') or 'ملف معروف'
        return ['✅ CIRCL: الهاش معروف (%s) ومش موسوم كخبيث عند CIRCL.' % name]
    return ['❔ CIRCL: الهاش مش معروف عند CIRCL — الغياب مش ضمان سلامة.']


def url_lines(url, fetcher=None):
    lines = []
    p = urllib.parse.urlparse(url if '://' in url else 'http://' + url)
    host = p.hostname or ''
    lines.append('🔗 مكونات الرابط: المضيف %s | المسار %s'
                 % (host, p.path or '/'))
    feed = fetch_text(OPENPHISH_FEED, fetcher=fetcher)
    if feed is None:
        lines.append('🎣 OpenPhish: القائمة مرجعتش — فحص التصيّد مش متاح دلوقتي.')
    else:
        feed_lines = [l.strip() for l in feed.splitlines() if l.strip()]
        hosts = {urllib.parse.urlparse(l).hostname for l in feed_lines}
        if url.strip() in feed_lines:
            lines.append('🚨 OpenPhish: الرابط ده نفسه في قائمة التصيّد العلنية — خطر مؤكد، ميتفتحش.')
        elif host in hosts:
            lines.append('⚠️ OpenPhish: فيه روابط تصيّد مسجلة على نفس المضيف (%s) — اتعامل مع الرابط ده كخطر.' % host)
        else:
            lines.append('✅ OpenPhish: الرابط مش في قائمة التصيّد العلنية الحالية — الغياب مش ضمان سلامة.')
    lines.append('🎣 URLhaus: «مش مفعّلة» — بقت محتاجة مفتاح (auth.abuse.ch) ومفيش مفتاح مضبوط.')
    lines.append('🔊 GreyNoise وVirusTotal: «مش مفعّلة» — محتاجين مفاتيح ومفيش مفاتيح مضبوطة.')
    return lines, host


def build_card(value, fetcher=None):
    """بناء بطاقة المؤشر الكاملة (نص بالمصري) أو رسالة رفض."""
    kind = classify(value)
    v = (value or '').strip()
    if kind == 'invalid':
        return ('⚠️ المؤشر ده مش بيتصنف — ابعت واحد من: عنوان IP، '
                'دومين (example.com)، هاش ملف (MD5/SHA-1/SHA-256)، '
                'أو رابط كامل.')
    lines = ['🧬 بطاقة مؤشر — %s (%s)' % (v, {'ip': 'عنوان IP', 'domain': 'دومين',
                                            'hash': 'هاش ملف', 'url': 'رابط'}[kind]), '']
    jobs = []
    if kind == 'ip':
        jobs = [lambda: ip_lines(v, fetcher)]
    elif kind == 'domain':
        jobs = [lambda: rdap_domain_lines(v.lower(), fetcher),
                lambda: dns_lines(v.lower(), fetcher)]
    elif kind == 'hash':
        jobs = [lambda: hash_lines(v, fetcher)]
    elif kind == 'url':
        ulines, host = url_lines(v, fetcher)
        lines += ulines
        if host and classify(host) == 'domain':
            lines.append('')
            lines.append('— إثراء مضيف الرابط:')
            jobs = [lambda: rdap_domain_lines(host, fetcher),
                    lambda: dns_lines(host, fetcher)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for res in ex.map(lambda f: f(), jobs):
            lines += res
    lines.append('')
    lines.append('دي بيانات علنية من مصادر مجانية — غياب أي '
                 'إشارة مش ضمان سلامة، ووجودها إشارة تحقيق.')
    return '\n'.join(lines)


def main(argv):
    if len(argv) != 2:
        print('usage: ioc_enrich.py <ip|domain|hash|url>', file=sys.stderr)
        return 2
    print(build_card(argv[1]))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
