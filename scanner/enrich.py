#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
enrich.py — إثراء معلومات الدومين (مش أداة فحص مستقلة):
  - ملخص RDAP/WHOIS من rdap.org (مسجل الدومين كجهة، الحالة، انتهاء
    التسجيل، سيرفرات الأسماء) — أسماء الأشخاص مش بتتكتب (بيانات سجل
    علنية لكن ملهاش لازمة في التقرير).
  - ASN/مزود/دولة الـ IP الرئيسي من ip-api.com (مجاني من غير مفتاح).

الاستخدام: enrich.py <domain> [ip]
بيطبع سطور بتبدأ بـ RDAP / ASN على stdout، والـ workflow بيضيفها لقسم
الاستطلاع. أي فشل شبكة = سكوت تام (تدهور رشيق) — مفيش أي استثناء بيطلع.
الكود ده طلبات HTTP قراءة بس لمصادر علنية — مفيش تنفيذ أوامر نظام.
"""
import json
import sys
import urllib.request

UA = {'User-Agent': 'dark-assessment-bot enrichment (rdap/asn lookup)'}


def fetch_json(url, timeout=15, fetcher=None):
    """بيجيب JSON من رابط — أو None عند أي فشل. fetcher قابلة للحقن للاختبار."""
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def rdap_lines(domain, fetcher=None):
    """سطر RDAP واحد ملخص — أو قائمة فاضية لو المصدر مردش."""
    j = fetch_json('https://rdap.org/domain/%s' % domain, fetcher=fetcher)
    if not isinstance(j, dict) or not j:
        return []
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
    ns = [n.get('ldhName') for n in j.get('nameservers') or []]
    ns = [x for x in ns if x][:4]
    status = ','.join(j.get('status') or [])
    return ['RDAP registrar: %s | status: %s | expires: %s | NS: %s'
            % (registrar or '?', status or '?', events.get('expiration', '?'),
               ', '.join(ns) or '?')]


def asn_lines(ip, fetcher=None):
    """سطر ASN/geo واحد — أو قائمة فاضية لو مفيش IP أو المصدر مردش."""
    if not ip:
        return []
    j = fetch_json('http://ip-api.com/json/%s?fields=status,country,city,isp,org,as,query'
                   % ip, fetcher=fetcher)
    if not isinstance(j, dict) or j.get('status') != 'success':
        return []
    return ['ASN %s | %s | %s, %s | ISP %s'
            % (j.get('as') or '?', j.get('query') or ip, j.get('country') or '?',
               j.get('city') or '?', j.get('isp') or '?')]


def main(argv):
    if len(argv) < 2:
        return 0
    domain = argv[1]
    ip = argv[2] if len(argv) > 2 else ''
    for line in rdap_lines(domain) + asn_lines(ip):
        print(line)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
