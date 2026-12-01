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

قواعد v80.4 (دقة النتائج — دروس تشغيلة lilikids1.com #7):
- الرد الأخير لو كان صفحة حظر/تحديد معدل (401/403/429) فترويساته
  وكوكيزاته مش دليل موثوق على إعدادات الموقع الحقيقية (في التشغيلة
  #7 الردين كانوا 429 من Cloudflare): مفيش أي نتيجة غياب من الكتلة
  دي — سطر حالة واحد «تعذر تدقيق الترويسات» وخلاص.
- HSTS بيتحكم من ردود HTTPS بس (غيابه من رد HTTP مش نتيجة أصلًا)،
  وقيمة max-age الفعلية بتتقيم: غياب كامل ≠ مدة قصيرة. المدة
  القصيرة (أقل من سنة) سطر «max-age too short» بقيمتها الحقيقية.
- CSP الموجود بسياسة frame-ancestors بس = سياسة محدودة موجودة،
  مش «CSP مش موجود» — سطر csp-limited معلوماتي منفصل.
- كوكيز البنية التحتية (Cloudflare: __cf_bm / cf_clearance / ...)
  مش كوكيز جلسة تطبيق: سطر CFCOOKIE معلوماتي منفصل، وممنوع يولّد
  نتيجة SameSite/CSRF خاصة بجلسات المستخدمين.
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


# ردود الحظر/تحديد المعدل: ترويساتها مش دليل على إعدادات الموقع
BLOCKED_STATUSES = {401, 403, 429}
# كوكيز بنية تحتية/WAF معروفة — مش كوكيز جلسة أو مصادقة للتطبيق
INFRA_COOKIE_NAMES = {'__cf_bm', 'cf_clearance', '__cflb', '__cfruid',
                      '__cfwaitingroom', '_cfuvid', '__cfduid'}
HSTS_RECOMMENDED_MAX_AGE = 31536000   # سنة — أقل من كده «مدة قصيرة»


def parse_dump(text):
    """بيفك الـ dump لكتل (url, [(name_lower, value)], status) — آخر
    رد بس، مع حالة آخر رد HTTP في الكتلة (v80.4: الحكم على الترويسات
    من غير معرفة حالة الرد كان بيحوّل صفحات الحظر لنتائج)."""
    blocks = []
    url = None
    headers = []
    status = None
    in_block = False
    for raw in (text or '').splitlines():
        line = raw.rstrip('\n')
        if line.startswith('## URL '):
            if url is not None:
                blocks.append((url, headers, status))
            url = line[len('## URL '):].strip()
            headers = []
            status = None
            in_block = False
            continue
        if url is None:
            continue
        if line.startswith('HTTP/'):
            headers = []          # رد جديد في سلسلة تحويل — القديم يتنسى
            m = re.match(r'^HTTP/\S+\s+(\d{3})\b', line)
            status = int(m.group(1)) if m else None
            in_block = True
            continue
        if in_block and ':' in line:
            name, _, val = line.partition(':')
            headers.append((name.strip().lower(), val.strip()))
    if url is not None:
        blocks.append((url, headers, status))
    return blocks


def _hsts_line(url, headers):
    """تقييم HSTS من رد HTTPS واحد: غياب / مدة قصيرة بالقيمة / سليم.
    بيرجع None لو الهيدر موجود بمدة كافية."""
    vals = [v for n, v in headers if n == 'strict-transport-security']
    if not vals:
        return 'HEADER no Strict-Transport-Security header on %s' % url
    m = re.search(r'max-age\s*=\s*(\d+)', ' '.join(vals), re.I)
    if not m:
        return ('HEADER Strict-Transport-Security max-age too short '
                '(unparsable) on %s' % url)
    max_age = int(m.group(1))
    if max_age <= 0:
        return ('HEADER Strict-Transport-Security max-age too short '
                '(%d) on %s' % (max_age, url))
    if max_age < HSTS_RECOMMENDED_MAX_AGE:
        return ('HEADER Strict-Transport-Security max-age too short '
                '(%d) on %s' % (max_age, url))
    return None


def _csp_lines(url, headers):
    """CSP: غايب خالص / موجود بسياسة محدودة (frame-ancestors بس) /
    موجود بسياسة أوسع (مفيش سطر)."""
    vals = [v for n, v in headers if n == 'content-security-policy']
    if not vals:
        return ['HEADER (CSP) header not set on %s' % url]
    policy = ' '.join(vals).lower()
    directives = {d.strip().split(' ')[0] for d in policy.split(';')
                  if d.strip()}
    if directives <= {'frame-ancestors'}:
        return ['HEADER CSP present but limited policy '
                '(frame-ancestors only) on %s' % url]
    return []


def audit_block(url, headers, status=None):
    """نتائج كتلة واحدة — سطور HEADER/COOKIE جاهزة لقسم التقرير."""
    if status in BLOCKED_STATUSES:
        # صفحة حظر/تحديد معدل: ولا غياب ترويسات ولا أعلام كوكيز منها
        return ['HEADER تعذر تدقيق الترويسات على %s: الرد الأخير %d '
                '(صفحة حظر/تحديد معدل — ترويسات الرد ده مش دليل موثوق '
                'على إعدادات الموقع)' % (url, status)]
    out = []
    names = {n for n, _v in headers}
    is_https = url.lower().startswith('https://')
    for canon, fmt in SECURITY_HEADERS:
        if canon == 'strict-transport-security':
            # HSTS من HTTPS بس — رد HTTP مالوش حكم HSTS أصلًا (v80.4)
            if is_https:
                line = _hsts_line(url, headers)
                if line:
                    out.append(line)
            continue
        if canon == 'content-security-policy':
            out += _csp_lines(url, headers)
            continue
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
        if cname.lower() in INFRA_COOKIE_NAMES:
            # كوكي بنية تحتية (Cloudflare): ملاحظة معلوماتية بس —
            # ممنوع تولّد نتيجة جلسة/CSRF (v80.4)
            if 'samesite' not in low:
                out.append('CFCOOKIE %s SameSite attribute absent '
                           '(Cloudflare infrastructure cookie) on %s'
                           % (cname, url))
            continue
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
    for url, headers, status in parse_dump(text):
        lines += audit_block(url, headers, status)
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
