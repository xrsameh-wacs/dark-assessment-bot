#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
api_check.py — فحص API وGraphQL (v54).

الاستخدام:
    python3 api_check.py check <domain> <out-status.txt>

بيعمل على دومين المالك المعتمد بس (البوابة في scan.yml والبوت):
1. اكتشاف وثائق Swagger/OpenAPI في مسارات شائعة (GET بس).
2. اختبار نقاط النهاية المعلنة في المخطط المكتشف بطلبات GET من
   غير أي مصادقة — اللي يرجع بيانات (200 + JSON) من غير تسجيل
   دخول بيترفع كنتيجة. بيانات الرد نفسها مش بتتخزن ولا بتتطبع
   إطلاقًا — الدليل هو الحالة ونوع المحتوى والحجم بس.
3. كشف GraphQL Introspection باستعلام استكشافي واحد قياسي:
   مفعّل/مش مفعّل + عدد أنواع المخطط بس.

النتائج بتتكتب في ملف الحالة بالمصري مرتبة من الأهم، بنفس
أسلوب exposure_check (v48).
"""
import json
import sys
import urllib.error
import urllib.request

UA = {'User-Agent': 'dark-assessment-apicheck/1.0'}
TIMEOUT = 10
MAX_ENDPOINTS = 30

DOC_PATHS = ['/swagger.json', '/openapi.json', '/v3/api-docs',
             '/v2/api-docs', '/api-docs', '/swagger.yaml',
             '/openapi.yaml', '/api/openapi.json',
             '/.well-known/openapi', '/swagger-ui.html',
             '/docs', '/redoc']
GRAPHQL_PATHS = ['/graphql', '/api/graphql', '/v1/graphql']
INTROSPECTION = {'query': '{__schema{types{name}}}'}
SEV_ORDER = {'عالية': 0, 'متوسطة': 1, 'منخفضة': 2, 'معلومات': 3}


def http_get(url, fetch=None):
    """(الحالة, نوع المحتوى, الحجم, أول 4096 بايت) — الجسم الكامل
    مش بيتحفظ أبدًا؛ المقدمة لكشف «ده مخطط فعلًا» بس."""
    if fetch is not None:
        return fetch(url)
    req = urllib.request.Request(url, headers=UA, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            head = r.read(4096)
            size = r.headers.get('Content-Length')
            return (r.status, r.headers.get('Content-Type') or '',
                    int(size) if size and size.isdigit() else len(head), head)
    except urllib.error.HTTPError as e:
        try:
            head = e.read(4096)
        except Exception:
            head = b''
        ct = ''
        try:
            ct = e.headers.get('Content-Type') or ''
        except Exception:
            pass
        return e.code, ct, len(head), head
    except Exception:
        return None, '', 0, b''


def http_post_json(url, payload, fetch=None):
    """(الحالة, الجسم لحد 256KB) — بيُستخدم لاستعلام
    Introspection واحد بس، والجسم مش بيتحفظ في أي ملف."""
    if fetch is not None:
        return fetch(url, payload)
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers=dict(UA, **{'Content-Type': 'application/json'}),
        method='POST')
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(262144)
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(262144)
        except Exception:
            return e.code, b''
    except Exception:
        return None, b''


def looks_like_schema(head):
    t = head[:2048].decode('utf-8', 'replace').lower()
    return ('"openapi"' in t or '"swagger"' in t
            or t.startswith('openapi:') or '"paths"' in t)


def parse_schema_paths(head):
    """مسارات GET عديمة الباراميترات من مخطط JSON. بيرجع
    (المسارات, اكتملت القراءة؟) — JSON مقطوع = False."""
    try:
        j = json.loads(head.decode('utf-8', 'replace'))
    except Exception:
        return [], False
    paths = []
    for p, ops in sorted((j.get('paths') or {}).items()):
        if '{' in p or not isinstance(ops, dict):
            continue
        if 'get' in ops:
            paths.append(p)
    return paths, True


def run(domain, base='https://', fetch=None, post=None):
    """النتيجة: (قائمة (خطورة, عنوان, شرح), ميتا)."""
    findings = []
    root = base + domain
    schema_url, schema_head = None, b''
    for p in DOC_PATHS:
        st, ct, size, head = http_get(root + p, fetch)
        # إغلاق v80.4 النهائي: ادعاء «مخطط مكشوف» لازم جسم يتشكّل
        # كمخطط فعليًا (looks_like_schema) — اسم المسار لوحده مش
        # دليل: صفحة catch-all ‏(SPA/حظر) راجعة 200 على /swagger.json
        # كانت بتولّد ادعاء تعرّض كاذب من غير أي مخطط في الجسم.
        if st == 200 and looks_like_schema(head):
            schema_url, schema_head = root + p, head
            findings.append((
                'منخفضة', '📄 مخطط API مكشوف علنًا: %s' % p,
                'وثيقة Swagger/OpenAPI متاحة من غير مصادقة '
                '(%s، %d بايت) — بتدي المهاجم خريطة كاملة لنقاط '
                'النهاية. الإصلاح: اقفل الوصول العام للوثائق بره '
                'بيئة التطوير، أو احمها بمصادقة.'
                % (ct.split(';')[0] or 'نوع مش معلن', size)))
            break
        if st == 200 and p in ('/docs', '/redoc', '/swagger-ui.html'):
            findings.append((
                'معلومات', 'واجهة وثائق API ظاهرة: %s' % p,
                'صفحة واجهة وثائق (مش المخطط نفسه) رجعت 200 — '
                'راجع إنها مش بتكشف المخطط من وراها.'))
    tested, unauth = 0, 0
    if schema_url:
        paths, complete = parse_schema_paths(schema_head)
        for p in paths[:MAX_ENDPOINTS]:
            st, ct, size, _h = http_get(root + p, fetch)
            tested += 1
            if st == 200 and 'json' in ct.lower():
                unauth += 1
                findings.append((
                    'متوسطة',
                    '🔓 نقطة نهاية بترجع بيانات من غير مصادقة: GET %s' % p,
                    'الطلب من غير أي تسجيل دخول رجع 200 بمحتوى JSON '
                    '(%d بايت) — جسم الرد مش بيتخزن عندنا إطلاقًا، '
                    'الدليل هو الحالة والنوع والحجم بس. لو البيانات '
                    'دي مش عامة أصلًا، دي ثغرة تحكم في الوصول: افرض '
                    'المصادقة والصلاحيات على الخادم.' % size))
        if paths and not complete:
            findings.append((
                'معلومات', 'المخطط أكبر من حد القراءة الآمن',
                'اتقرا أول جزء من المخطط بس — اتفحصت %d نقطة نهاية '
                'من اللي ظهرت.' % tested))
    for p in GRAPHQL_PATHS:
        st, body = http_post_json(root + p, INTROSPECTION, post)
        if st is None:
            continue
        try:
            j = json.loads(body.decode('utf-8', 'replace'))
        except Exception:
            continue
        types = (((j.get('data') or {}).get('__schema') or {}).get('types')) or []
        if types:
            findings.append((
                'متوسطة', '🕸️ GraphQL Introspection مفعّل على %s' % p,
                'الخادم كشف مخططه الكامل (%d نوع) لأي حد من غير '
                'مصادقة — خريطة جاهزة للمهاجم. الإصلاح: اقفل '
                'Introspection في الإنتاج واسمح بيه في التطوير بس.'
                % len(types)))
        else:
            findings.append((
                'معلومات',
                'نقطة GraphQL موجودة على %s وIntrospection مقفول' % p,
                'الاستعلام الاستكشافي اترد من غير مخطط — ده الإعداد '
                'السليم للإنتاج.'))
        break
    return findings, {'schema': schema_url, 'tested': tested, 'unauth': unauth}


def render(domain, findings, meta):
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f[0], 9))
    L = ['🧩 فحص API وGraphQL على %s' % domain, '']
    if findings:
        L.append('النتيجة: %d بند (منها %d نقطة نهاية بترجع بيانات '
                 'من غير مصادقة من %d اتفحصت).'
                 % (len(findings), meta['unauth'], meta['tested']))
        L.append('')
        for sev, title, why in findings:
            L.append('【%s】 %s' % (sev, title))
            L.append(why)
            L.append('')
    else:
        L.append('النتيجة: مفيش وثائق API مكشوفة ولا نقاط GraphQL '
                 'ظاهرة في المسارات الشائعة اللي اتفحصت — ده عن '
                 'المسارات المعروفة بس، ومش ضمان إن مفيش API خالص.')
        L.append('')
    L.append('حدود الفحص: طلبات GET من غير مصادقة بس + استعلام '
             'Introspection واحد — أجسام الردود مش بتتخزن ولا '
             'بتتطبع إطلاقًا (الحالة والنوع والحجم بس)، ومفيش أي '
             'محاولة تجاوز مصادقة.')
    return '\n'.join(L) + '\n'


def main(argv):
    if len(argv) == 4 and argv[1] == 'check':
        findings, meta = run(argv[2])
        with open(argv[3], 'w', encoding='utf-8') as f:
            f.write(render(argv[2], findings, meta))
        print('apicheck done: %d findings, %d endpoints tested'
              % (len(findings), meta['tested']))
        return 0
    print('usage: api_check.py check <domain> <out>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
