# -*- coding: utf-8 -*-
"""إثراء Shodan InternetDB — من غير مفتاح (v78).

لكل IP اتكتشف في الفحص: منافذ مفتوحة وأسماء مضيفات ووسوم من
قاعدة InternetDB العامة (internetdb.shodan.io — مجانية من غير
حساب). ثغرات الـ IP المذكورة في القاعدة بتطلع سطور IDBVULN
منفصلة وبتتصنف «محتملة» — دي إشارة خارجية (Shodan بيستنتج من
البصمات)، مش فحص مباشر مننا، والسطر نفسه بيقول كده.

الاستخدام: internetdb.py <ips.txt> <out.txt>
سطور المخرجات:
  INTERNETDB <ip> — منافذ: ... — مضيفات: ... — وسوم: ...
  IDBVULN <ip> <CVE> — مذكورة في InternetDB عن الـ IP ده
  (استنتاج بصمات خارجي — محتاجة تأكيد)
أو سطر حالة INTERNETDB مفيش... بيتصفى من النتائج.
"""
import json
import sys
import urllib.request

BASE = 'https://internetdb.shodan.io/'
MAX_IPS = 5


def parse_idb(ip, data):
    """رد InternetDB بصيغته الموثقة -> سطور قانونية."""
    data = data or {}
    ports = ','.join(str(p) for p in (data.get('ports') or [])[:20])
    hosts = ','.join((data.get('hostnames') or [])[:5])
    tags = ','.join((data.get('tags') or [])[:8])
    lines = ['INTERNETDB %s — منافذ معروفة: %s — مضيفات: %s — وسوم: %s'
             % (ip, ports or '—', hosts or '—', tags or '—')]
    for v in (data.get('vulns') or [])[:15]:
        lines.append('IDBVULN %s %s — مذكورة في InternetDB عن الـ IP ده '
                     '(استنتاج بصمات خارجي — محتاجة تأكيد)' % (ip, v))
    return lines


def fetch(ip, opener=None):
    """بيانات InternetDB عن IP أو None (404 = مش في القاعدة)."""
    op = opener or urllib.request.urlopen
    req = urllib.request.Request(BASE + ip,
                                 headers={'User-Agent': 'dark-assessment-bot/internetdb'})
    try:
        with op(req, timeout=20) as r:
            return json.loads(r.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def build_lines(ips, fetcher=None):
    lines = []
    for ip in ips[:MAX_IPS]:
        data = fetcher(ip) if fetcher is not None else fetch(ip)
        if data:
            lines += parse_idb(ip, data)
    if not lines:
        lines.append('INTERNETDB مفيش بيانات InternetDB للعناوين المكتشفة')
    return lines


def main(argv):
    if len(argv) != 3:
        print('usage: internetdb.py <ips.txt> <out.txt>')
        return 2
    ips = []
    try:
        for l in open(argv[1], encoding='utf-8', errors='replace'):
            ip = l.strip()
            if ip and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    with open(argv[2], 'w', encoding='utf-8') as f:
        f.write('\n'.join(build_lines(ips)) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
