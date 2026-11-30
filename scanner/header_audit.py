#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
header_audit.py — تدقيق الترويسات والكوكيز المعمّق (v76).

الاستخدام:
    python3 header_audit.py <headers-dump.txt> <sec-headeraudit.txt>

المدخلات: ملف dump بيولّده الـ workflow من `curl -sI` — كتل مفصولة
بسطور «## URL <url>»، وكل كتلة فيها رد أو أكتر (سلاسل تحويل)،
وبنحلّل آخر رد في كل كتلة بس.

القواعد (كشف وتوثيق بس — مفيش أي تعديل أو استغلال):
- ترويسات غايبة: HSTS / CSP / X-Frame-Options / X-Content-Type-
  Options / Referrer-Policy / Permissions-Policy. سطور النتائج
  مكتوبة بصيغ شرح summarize المعروفة عشان تتطابق مع مداخل
  explainers.json المؤكدة (hsts-missing / csp-missing / ...).
- أعلام الكوكيز: لكل Set-Cookie بنفحص HttpOnly وSecure (على
  HTTPS) وSameSite — وبنكتب **اسم الكوكي بس**؛ القيمة ما بتتقراش
  ولا بتتكتب في أي حتة أبدًا.
- كشف الإصدارات: Server / X-Powered-By اللي فيها رقم إصدار.
- مفيش مشاكل = سطر «HEADER مفيش مشاكل...» (سطر حالة بيتصفى من
  النتائج بفلتر summarize الموحد، ومكانه حالة الأدوات).
"""
import re
import sys

SECURITY_HEADERS = [
    # (الاسم المعياري, صيغة سطر الغياب — مصممة تطابق شرحها)
    ('strict-transport-security',
     'HEADER no Strict-Transport-Security header on {url}'),
    ('content-security-policy',
     'HEADER (CSP) header not set on {url}'),
    ('referrer-policy',
     'HEADER Referrer-Policy header not set on {url}'),
    ('permissions-policy',
     'HEADER Permissions-Policy header not set on {url}'),
    ('x-content-type-options',
     'HEADER X-Content-Type-Options header not set on {url}'),
]


def parse_dump(text):
    """بيفك الـ dump لكتل (url, [(name_lower, value)]) — آخر رد بس."""
    blocks = []
    url = None
    headers = []
    in_block = False
    for raw in (text or '').splitlines():
        line = raw.rstrip('\n')
        if line.startswith('## URL '):
            if url is not None:
                blocks.append((url, headers))
            url = line[len('## URL '):].strip()
            headers = []
            in_block = False
            continue
        if url is None:
            continue
        if line.startswith('HTTP/'):
            headers = []          # رد جديد في سلسلة تحويل — القديم يتنسى
            in_block = True
            continue
        if in_block and ':' in line:
            name, _, val = line.partition(':')
            headers.append((name.strip().lower(), val.strip()))
    if url is not None:
        blocks.append((url, headers))
    return blocks


def audit_block(url, headers):
    """نتائج كتلة واحدة — سطور HEADER/COOKIE جاهزة لقسم التقرير."""
    out = []
    names = {n for n, _v in headers}
    is_https = url.lower().startswith('https://')
    for canon, fmt in SECURITY_HEADERS:
        if canon not in names:
            out.append(fmt.format(url=url))
    # منع التضمين: X-Frame-Options أو frame-ancestors جوه CSP
    csp = ' '.join(v for n, v in headers if n == 'content-security-policy')
    if 'x-frame-options' not in names and 'frame-ancestors' not in csp.lower():
        out.append('HEADER X-Frame-Options missing (clickjacking) on %s' % url)
    # كشف إصدارات من الترويسات
    for n, v in headers:
        if n == 'x-powered-by' and v:
            out.append('HEADER X-Powered-By version disclosure: %s on %s'
                       % (v[:40], url))
        elif n == 'server' and re.search(r'/\d', v or ''):
            out.append('HEADER Server version disclosure: %s on %s'
                       % (v[:40], url))
    # أعلام الكوكيز — الاسم بس، القيمة ممنوعة
    for n, v in headers:
        if n != 'set-cookie':
            continue
        cname = (v or '').split('=', 1)[0].strip()[:40] or '?'
        low = (v or '').lower()
        if 'httponly' not in low:
            out.append('COOKIE %s no HttpOnly flag on %s' % (cname, url))
        if is_https and 'secure' not in low:
            out.append('COOKIE %s cookie without Secure flag on %s'
                       % (cname, url))
        if 'samesite' not in low:
            out.append('COOKIE %s without SameSite on %s' % (cname, url))
    return out


def audit_dump(text):
    lines = []
    for url, headers in parse_dump(text):
        lines += audit_block(url, headers)
    if not lines:
        lines = ['HEADER مفيش مشاكل ترويسات أو كوكيز في الردود المفحوصة']
    return lines


def main(argv):
    if len(argv) != 3:
        print('usage: header_audit.py <dump.txt> <out.txt>', file=sys.stderr)
        return 2
    try:
        text = open(argv[1], encoding='utf-8', errors='replace').read()
    except Exception:
        text = ''
    with open(argv[2], 'w', encoding='utf-8') as f:
        f.write('\n'.join(audit_dump(text)) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
