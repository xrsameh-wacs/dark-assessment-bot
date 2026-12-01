#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v80.4 — دقة اكتشاف وتصنيف النتائج (Findings Accuracy).

المشاكل اللي اتشافت حية في تشغيلة GitHub Actions #7 على
lilikids1.com (2026-12-01، الإصدار v80.3.6): 200 نتيجة، منها
128 مبنية على ردود محجوبة 401/403 (40 «مسار حساس» بنفس بصمة صفحة
الحظر 470767 بايت، و«Swagger مكشوف علناً» من 403، و«Office Macro»
على /console من تطابق نمط 'ole [' مع كلمة console)، وHSTS «غايب»
مستنتج من رد HTTP رغم وجوده على HTTPS بـ max-age=15552000،
وCSP «مش موجود» رغم وجوده فعليًا (frame-ancestors — موثق في
testssl)، وClickjacking «مؤكد» من غياب X-Frame-Options لوحده،
وSameSite «مؤكد» على كوكي Cloudflare ‏(__cf_bm). وكمان recon
وdnsval فشلوا بخطأ صياغة bash من printf غير مقتبس جوه أوامر
الـ workflow، وwapiti ابتلع أخطاءه بـ >/dev/null، وtestssl كان
بيتسجل ناجح حتى لو صورة Docker ما اشتغلتش.

الاختبارات دي بفيكسشرات محلية/وهمية بس — مفيش أي فحص حي.
سطور الفيكسشر مأخوذة من أدلة التشغيلة #7 الحقيقية كلما أمكن.

التشغيل:  python3 tests/test_v80_4.py
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = load('summarize_v804', 'scanner/summarize.py')
HA = load('header_audit_v804', 'scanner/header_audit.py')
DOM = 'example.com'


def structured(rep, tool='full'):
    return S.build_structured(tool, DOM, rep)


def by_eid(fs, eid):
    return [f for f in fs if f.get('explainer_id') == eid]


# ============================================================ header_audit
# --- HSTS: موجود على HTTPS بمدة كافية + غايب من HTTP = مفيش نتيجة غياب
dump = (
    '## URL https://example.com/\n'
    'HTTP/2 200\n'
    'strict-transport-security: max-age=63072000; includeSubDomains\n'
    'content-security-policy: default-src \'self\'\n'
    'x-frame-options: SAMEORIGIN\n'
    '\n'
    '## URL http://example.com/\n'
    'HTTP/1.1 200\n'
    'content-security-policy: default-src \'self\'\n'
    'x-frame-options: SAMEORIGIN\n')
lines = HA.audit_dump(dump)
check('HSTS موجود على HTTPS وغايب من HTTP: مفيش سطر غياب HSTS',
      not any('Strict-Transport-Security' in l for l in lines), lines)

# --- HSTS بمدة قصيرة (قيمة run #7 الحقيقية 15552000): ضعف مدة مش غياب
dump = ('## URL https://example.com/\nHTTP/2 200\n'
        'strict-transport-security: max-age=15552000; preload\n'
        'content-security-policy: default-src \'self\'\n'
        'x-frame-options: SAMEORIGIN\n')
lines = HA.audit_dump(dump)
check('HSTS max-age=15552000: سطر مدة قصيرة بالقيمة، مش غياب',
      any('max-age too short (15552000)' in l for l in lines)
      and not any('no Strict-Transport-Security' in l for l in lines), lines)

# --- رد 429 (صفحة تحديد معدل زي run #7): مفيش نتائج غياب خالص
dump = ('## URL https://example.com/\nHTTP/2 429\n'
        'content-type: text/plain; charset=UTF-8\ncontent-length: 17\n'
        'server: cloudflare\n')
lines = HA.audit_dump(dump)
check('رد أخير 429: سطر تعذر تدقيق بس، ولا نتيجة غياب واحدة',
      len(lines) == 1 and 'تعذر تدقيق الترويسات' in lines[0], lines)

# --- CSP frame-ancestors بس = محدود مش غايب
dump = ('## URL https://example.com/\nHTTP/2 200\n'
        'strict-transport-security: max-age=63072000\n'
        'content-security-policy: frame-ancestors \'self\' '
        'https://s.salla.sa https://mahally.com/\n'
        'x-frame-options: SAMEORIGIN\n')
lines = HA.audit_dump(dump)
check('CSP frame-ancestors بس: سطر سياسة محدودة، مش «مش موجود»',
      any('CSP present but limited policy' in l for l in lines)
      and not any('(CSP) header not set' in l for l in lines), lines)

# --- CSP غايب فعلًا على رد 200 = سطر غياب
dump = ('## URL https://example.com/\nHTTP/2 200\n'
        'strict-transport-security: max-age=63072000\n'
        'x-frame-options: DENY\n')
lines = HA.audit_dump(dump)
check('CSP غايب فعلًا: سطر «(CSP) header not set»',
      any('(CSP) header not set' in l for l in lines), lines)

# --- كوكي Cloudflare من غير SameSite: CFCOOKIE معلوماتي، مش جلسة
dump = ('## URL https://example.com/\nHTTP/2 200\n'
        'strict-transport-security: max-age=63072000\n'
        'content-security-policy: default-src \'self\'\n'
        'x-frame-options: SAMEORIGIN\n'
        'set-cookie: __cf_bm=xxxx; path=/; HttpOnly\n')
lines = HA.audit_dump(dump)
check('__cf_bm من غير SameSite: سطر CFCOOKIE بس، ولا سطر COOKIE جلسة',
      any(l.startswith('CFCOOKIE __cf_bm') for l in lines)
      and not any(l.startswith('COOKIE __cf_bm') for l in lines), lines)

# --- كوكي جلسة تطبيق من غير SameSite: سطر COOKIE عادي
dump = ('## URL https://example.com/\nHTTP/2 200\n'
        'strict-transport-security: max-age=63072000\n'
        'content-security-policy: default-src \'self\'\n'
        'x-frame-options: SAMEORIGIN\n'
        'set-cookie: sessionid=yyyy; path=/; HttpOnly; Secure\n')
lines = HA.audit_dump(dump)
check('sessionid من غير SameSite: سطر COOKIE without SameSite',
      any(l == 'COOKIE sessionid without SameSite on https://example.com/'
          for l in lines), lines)

# ============================================================ build_structured
# --- 403 على مسارات حساسة بنفس البصمة (سطور run #7 الحقيقية): محجوب مدموج
rep = ('=== ffuf ===\n'
       '403 /.env [470767b]\n'
       '403 /.git/HEAD [470767b]\n'
       '403 /backup.zip [470767b]\n'
       '403 /phpinfo.php [470767b]\n'
       '403 /server-status [470767b]\n')
fs = structured(rep)
blocked = by_eid(fs, 'blocked-paths')
check('403 ×5 بنفس البصمة: نتيجة محجوبة واحدة مدموجة بكل المسارات',
      len(blocked) == 1 and blocked[0]['status'] == 'Blocked / Unverified'
      and set(blocked[0]['endpoints']) == {'/.env', '/.git/HEAD',
                                           '/backup.zip', '/phpinfo.php',
                                           '/server-status'}
      and blocked[0]['cvss'] == 0.0, fs)
check('403 حساس: مفيش أي نتيجة sensitive-paths',
      not by_eid(fs, 'sensitive-paths'), fs)

# --- 401 على مسار حساس: محجوب برضه (دليل غير كافٍ)
rep = '=== ffuf ===\n401 /db.sql [1234b]\n'
fs = structured(rep)
check('401 /db.sql: محجوب/غير موثق، مش تعرض ملف حساس',
      len(by_eid(fs, 'blocked-paths')) == 1
      and not by_eid(fs, 'sensitive-paths'), fs)

# --- صفحة Cloudflare كبيرة الحجم (نفس بصمة run #7): مش تعرض
rep = ('=== ferox ===\n'
       '403      GET      336l    11001w   470767c https://example.com/.env\n'
       '403      GET      336l    11001w   470767c https://example.com/dump.sql\n'
       '403      GET      336l    11001w   470767c https://example.com/.DS_Store\n')
fs = structured(rep)
check('ferox 403 بحجم موحد كبير: محجوب مدموج، مش sensitive-paths',
      len(by_eid(fs, 'blocked-paths')) == 1
      and not by_eid(fs, 'sensitive-paths'), fs)

# --- Swagger يرجع 403: مش Public API Exposure
rep = ('=== ffuf ===\n'
       '403 /swagger.json [472525b]\n'
       '403 /openapi.json [472525b]\n')
fs = structured(rep)
check('Swagger/OpenAPI بـ 403: محجوب، ومفيش api-schema-public',
      not by_eid(fs, 'api-schema-public')
      and len(by_eid(fs, 'blocked-paths')) == 1, fs)

# --- Swagger يرجع 200: محتمل بس بملحوظة إن الجسم ما اتقراش
rep = '=== ffuf ===\n200 /swagger.json [5432b]\n'
fs = structured(rep)
api = by_eid(fs, 'api-schema-public')
check('Swagger بـ 200: api-schema-public محتملة + قيد «الجسم لم يُقرأ»',
      len(api) == 1 and api[0]['status'] == 'Potential'
      and 'لم يُقرأ' in (api[0].get('limitations') or ''), fs)

# --- /console ما يطلعش Office Macro أبدًا (حارس مصدر الدليل + الحظر)
rep = '=== ffuf ===\n403 /console [472488b]\n'
fs = structured(rep)
check('/console (403): مفيش office-macro، والنتيجة محجوبة',
      not by_eid(fs, 'office-macro')
      and len(by_eid(fs, 'blocked-paths')) == 1, fs)
rep = '=== ffuf ===\n200 /console [472488b]\n'
fs = structured(rep)
check('/console (200): مفيش office-macro برضه (الربط اتفصل عن اسم المسار)',
      not by_eid(fs, 'office-macro'), fs)

# --- كنترول إيجابي: سطر oletools حقيقي يطلع office-macro
rep = '=== oletools ===\nOLE [medium] AutoExec: Document_Open\n'
fs = structured(rep)
check('OLE [medium] من oletools: office-macro موجودة (كنترول إيجابي)',
      len(by_eid(fs, 'office-macro')) == 1, fs)

# --- HSTS: سطر headeraudit القديم (من HTTP) + دليل testssl بوجوده = كاذبة
rep = ('=== headeraudit ===\n'
       'HEADER no Strict-Transport-Security header on http://example.com/\n'
       '=== testssl ===\n'
       ' Strict Transport Security    180 days=15552000 s, just this domain, preload\n')
fs = structured(rep)
h = by_eid(fs, 'hsts-missing')
check('HSTS مستنتج من HTTP: False Positive بعد المراجعة',
      len(h) == 1 and h[0]['status'] == 'False Positive'
      and h[0]['cvss'] == 0.0, fs)

# --- HSTS مدة قصيرة من header_audit الجديد: hsts-weak مش missing
rep = ('=== headeraudit ===\n'
       'HEADER Strict-Transport-Security max-age too short (86400) '
       'on https://example.com/\n')
fs = structured(rep)
check('HSTS max-age قصير: hsts-weak (واقعة ملاحظة) مش hsts-missing',
      len(by_eid(fs, 'hsts-weak')) == 1
      and not by_eid(fs, 'hsts-missing'), fs)

# --- CSP: تلات أدوات بتقول غايب + testssl موثق وجوده محدود = csp-limited
rep = ('=== headeraudit ===\n'
       'HEADER (CSP) header not set on https://example.com/\n'
       '=== nuclei ===\n'
       '[http-missing-security-headers:content-security-policy] [http] '
       '[info] https://example.com\n'
       '=== zap ===\n'
       '## Alerts\n'
       '| Content Security Policy (CSP) Header Not Set | Medium | 3 |\n'
       '=== testssl ===\n'
       ' Security headers             Content-Security-Policy: '
       'frame-ancestors \'self\' https://s.salla.sa\n')
fs = structured(rep)
check('CSP موجود فعليًا (frame-ancestors): csp-limited معلوماتية واحدة، '
      'ومفيش csp-missing',
      len(by_eid(fs, 'csp-limited')) == 1
      and by_eid(fs, 'csp-limited')[0]['status'] == 'Informational'
      and not by_eid(fs, 'csp-missing'), fs)

# --- CSP غايب بجد من تلات أدوات: نتيجة سبب جذري واحدة بأدوات مجمعة
rep = ('=== headeraudit ===\n'
       'HEADER (CSP) header not set on https://example.com/\n'
       '=== nuclei ===\n'
       '[http-missing-security-headers:content-security-policy] [http] '
       '[info] https://example.com\n'
       '=== zap ===\n'
       '## Alerts\n'
       '| Content Security Policy (CSP) Header Not Set | Medium | 3 |\n')
fs = structured(rep)
c = by_eid(fs, 'csp-missing')
check('CSP غايب من 3 أدوات: نتيجة واحدة مدموجة (منع تضخيم العدد)',
      len(c) == 1 and {'headeraudit', 'nuclei', 'zap'} <= set(c[0]['tools']),
      fs)

# --- Clickjacking: frame-ancestors موجود = كاذبة؛ غايب خالص = محتملة بس
rep = ('=== headeraudit ===\n'
       'HEADER X-Frame-Options missing (clickjacking) on https://example.com/\n'
       '=== testssl ===\n'
       ' Security headers             Content-Security-Policy: '
       'frame-ancestors \'self\' https://s.salla.sa\n')
fs = structured(rep)
cj = by_eid(fs, 'clickjacking')
check('Clickjacking مع frame-ancestors موثق: False Positive',
      len(cj) == 1 and cj[0]['status'] == 'False Positive', fs)
rep = ('=== headeraudit ===\n'
       'HEADER X-Frame-Options missing (clickjacking) on https://example.com/\n')
fs = structured(rep)
cj = by_eid(fs, 'clickjacking')
check('Clickjacking من غياب XFO لوحده: Potential بس، ممنوع Confirmed',
      len(cj) == 1 and cj[0]['status'] == 'Potential', fs)

# --- كوكيز: Cloudflare ≠ جلسة، والجلسة الحقيقية بتفضل نتيجة
rep = ('=== headeraudit ===\n'
       'COOKIE __cf_bm without SameSite on http://example.com/\n'
       'COOKIE sessionid without SameSite on https://example.com/\n')
fs = structured(rep)
ss = by_eid(fs, 'cookie-samesite')
cf = by_eid(fs, 'cf-cookie-note')
check('__cf_bm: cf-cookie-note معلوماتية — ومش نتيجة SameSite جلسة',
      len(cf) == 1 and cf[0]['status'] == 'Informational'
      and cf[0]['cvss'] == 0.0, fs)
check('sessionid: cookie-samesite مؤكدة زي ما هي',
      len(ss) == 1 and ss[0]['status'] == 'Confirmed'
      and 'sessionid' in ss[0]['evidence'], fs)

# --- نفس النتيجة من أكتر من Scanner: بتندمج بأدوات مجمعة
rep = ('=== ffuf ===\n200 /.env [999b]\n'
       '=== ferox ===\n200      GET       10l      20w      999c '
       'https://example.com/.env\n')
fs = structured(rep)
sp = by_eid(fs, 'sensitive-paths')
check('200 /.env من ffuf وferox: نتيجة واحدة بأداتين',
      len(sp) == 1 and {'ffuf', 'ferox'} <= set(sp[0]['tools']), fs)

# --- نموذج النتيجة الموسع: الحقول موجودة ومتعبية من الدليل
rep = '=== ffuf ===\n403 /.env [470767b]\n'
fs = structured(rep)
f0 = by_eid(fs, 'blocked-paths')[0]
need = ('finding_id', 'category', 'confidence', 'verification_status',
        'endpoint', 'http_status', 'response_size', 'response_fingerprint',
        'timestamp', 'scanner', 'raw_evidence', 'technical_explanation',
        'limitations')
check('النموذج الموسع: كل الحقول موجودة وقيم الدليل صحيحة',
      all(k in f0 for k in need)
      and f0['http_status'] == 403 and f0['response_size'] == 470767
      and f0['response_fingerprint'] == '403:470767'
      and f0['verification_status'] == 'Blocked / Unverified'
      and f0['category'] == 'sensitive-files', f0)

# --- فشل أداة أساسية ≠ نجاح كامل
st, failed = S.run_status([{'tool': 'recon', 'status': 'FAILED'},
                           {'tool': 'zap', 'status': 'SUCCESS'}])
check('run_status: فشل recon الأساسي = Partial Success',
      st == 'Partial Success' and failed == ['recon'], (st, failed))
st, failed = S.run_status([{'tool': 'zap', 'status': 'SUCCESS'},
                           {'tool': 'wpscan', 'status': 'FAILED'}])
check('run_status: فشل أداة غير أساسية بس = Success',
      st == 'Success' and failed == [], (st, failed))
rep_ar = S.build_report_ar('full', DOM, '=== zap ===\n', [], (0, 0, 0, 0),
                           [], [{'tool': 'wapiti', 'status': 'FAILED',
                                 'reason': 'x'}])
check('التقرير العربي بيعلن «نجاح جزئي» عند فشل أداة أساسية',
      'نجاح جزئي' in rep_ar and 'حالة التشغيل' in rep_ar, rep_ar[:400])
check('التقرير فيه أقسام حالات التحقق وتنبيه إن العدد ≠ ثغرات',
      'النتائج حسب حالة التحقق' in rep_ar
      and 'مش هو عدد الثغرات القابلة للاستغلال' in rep_ar, rep_ar[:600])

# --- testssl: سحب أول ناجح («Unable to find image locally» + اكتمال)
#     ما يرميش نتائج الفحص الحقيقية (درس run #7)
body = ('Unable to find image \'ghcr.io/testssl/testssl.sh:3.2\' locally\n'
        'Status: Downloaded newer image\n'
        ' Heartbleed (CVE-2014-0160)                not vulnerable\n'
        ' Done testing now all IP addresses\n')
got = S.grab_testssl(body)
check('grab_testssl: سحب أول + اكتمال = مفيش سطر فشل Docker كاذب',
      not any('مقدرش يشتغل' in l for l in got), got)
body2 = 'Error response from daemon: manifest unknown\n'
got2 = S.grab_testssl(body2)
check('grab_testssl: فشل سحب حقيقي من غير اكتمال = سطر فشل صريح',
      any('مقدرش يشتغل' in l for l in got2), got2)

# ============================================================ الـ workflow
WF = open(os.path.join(ROOT, '.github/workflows/scan.yml'),
          encoding='utf-8').read()
WF2 = open(os.path.join(ROOT, 'workflows-prepared/scan.yml'),
           encoding='utf-8').read()
check('نسختا scan.yml متطابقتان بالبايت', WF == WF2)
check('مفيش printf بJSON غير مقتبس جوه أوامر الـ workflow',
      "printf '%s\\n' '{\"tool\":" not in WF and 'printf %sn' not in WF)
check('CMD_WAPITI: مفيش ابتلاع مخرجات >/dev/null على تشغيل wapiti',
      '-o wapiti.json >/dev/null 2>&1' not in WF
      and 'pip install -q wapiti3 >/dev/null' not in WF)
check('CMD_TESTSSL: سحب مسبق + تحقق من علامة الاكتمال',
      'docker pull ghcr.io/testssl/testssl.sh:3.2' in WF
      and 'grep -q "Done testing" sec-testssl.txt' in WF)


def _cmd_assignment(name):
    """نص تعيين CMD_<name> من الـ workflow زي ما هو (بفواصله الأصلية)."""
    lines = WF.splitlines()
    start = next(i for i, l in enumerate(lines)
                 if l.strip().startswith(name + "='"))
    end = start
    while end == start or not lines[end].rstrip().endswith("'"):
        end += 1
    return '\n'.join(lines[start:end + 1])


def _run_scope_fallback(cmd_name, workdir, prep_files):
    """بينفذ شريحة مرشح النطاق من $CMD بعد تعيينه الحقيقي، مع
    scope.py وهمي بيفشل — لازم الشريحة تعدي من غير syntax error
    وتكتب سطر JSON صالح في المانيفست."""
    os.makedirs(os.path.join(workdir, 'scanner'), exist_ok=True)
    os.makedirs(os.path.join(workdir, 'out'), exist_ok=True)
    with open(os.path.join(workdir, 'scanner', 'scope.py'), 'w') as fh:
        fh.write('#!/bin/sh\nexit 1\n')
    with open(os.path.join(workdir, 'approved-hosts.txt'), 'w') as fh:
        fh.write('')
    for rel, content in prep_files.items():
        with open(os.path.join(workdir, rel), 'w') as fh:
            fh.write(content)
    assign = os.path.join(workdir, 'assign.sh')
    with open(assign, 'w', encoding='utf-8') as fh:
        fh.write(_cmd_assignment(cmd_name) + '\n')
        fh.write("printf '%s' \"$" + cmd_name + "\" > cmd.txt\n")
    subprocess.run(['bash', assign], cwd=workdir, check=True,
                   capture_output=True, text=True)
    cmd = open(os.path.join(workdir, 'cmd.txt'), encoding='utf-8').read()
    m = re.search(r'python3 \.\./scanner/scope\.py --domain .*?'
                  r'tools-manifest\.jsonl; \}', cmd)
    assert m, 'scope segment not found in $%s' % cmd_name
    seg = os.path.join(workdir, 'seg.sh')
    with open(seg, 'w', encoding='utf-8') as fh:
        fh.write(m.group(0) + '\n')
    r = subprocess.run(['bash', '-c',
                        'DOMAIN=example.com; export DOMAIN; bash "$1"',
                        'x', seg], cwd=os.path.join(workdir, 'out'),
                       capture_output=True, text=True)
    manifest = os.path.join(workdir, 'out', 'tools-manifest.jsonl')
    ok_json = False
    if os.path.exists(manifest):
        try:
            d = json.loads(open(manifest, encoding='utf-8').readline())
            ok_json = d.get('tool') == 'scope' \
                and d.get('status') == 'FAILED'
        except Exception:
            ok_json = False
    return r, ok_json


with tempfile.TemporaryDirectory() as td:
    r, ok_json = _run_scope_fallback('CMD_RECON', td, {})
    check('CMD_RECON: بديل مرشح النطاق بيتنفذ من غير syntax error '
          'وبيكتب JSON صالح', r.returncode == 0
          and 'syntax error' not in r.stderr and ok_json,
          r.stderr[:200])

with tempfile.TemporaryDirectory() as td:
    r, ok_json = _run_scope_fallback(
        'CMD_DNSVAL', td, {'out/dns-validated.txt': 'example.com\n'})
    check('CMD_DNSVAL: بديل مرشح النطاق بيتنفذ من غير syntax error '
          'وبيكتب JSON صالح', r.returncode == 0
          and 'syntax error' not in r.stderr and ok_json,
          r.stderr[:200])

# شريحة run_reconx: كود run block مباشر (مش جوه CMD) — بتتنفذ زي ما هي
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, 'scanner'))
    os.makedirs(os.path.join(td, 'out'))
    with open(os.path.join(td, 'scanner', 'scope.py'), 'w') as fh:
        fh.write('#!/bin/sh\nexit 1\n')
    with open(os.path.join(td, 'approved-hosts.txt'), 'w') as fh:
        fh.write('')
    m = re.findall(r'python3 \.\./scanner/scope\.py --domain .*?'
                   r'tools-manifest\.jsonl; \}', WF)
    seg = m[-1]     # شريحة run_reconx (آخر ظهور)
    with open(os.path.join(td, 'out', 'seg.sh'), 'w',
              encoding='utf-8') as fh:
        fh.write(seg + '\n')
    r = subprocess.run(['bash', 'seg.sh'], cwd=os.path.join(td, 'out'),
                       env={**os.environ, 'DOMAIN': 'example.com'},
                       capture_output=True, text=True)
    ok_json = False
    mp = os.path.join(td, 'out', 'tools-manifest.jsonl')
    if os.path.exists(mp):
        try:
            d = json.loads(open(mp, encoding='utf-8').readline())
            ok_json = d.get('status') == 'FAILED'
        except Exception:
            ok_json = False
    check('run_reconx: بديل مرشح النطاق سليم صياغة وبيكتب JSON صالح',
          r.returncode == 0 and 'syntax error' not in r.stderr and ok_json,
          r.stderr[:200])

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('ALL PASS — test_v80_4')
