#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v2 لمنصة dark-assessment-bot — معالجة نصوص واختبارات وحدات بس.
بتغطي: محللات الأدوات الجديدة على عينات بصيغ موثقة، المنسّق (مانيفست/
إزالة تكرار/CVSS/تصنيف مؤكد-محتمل)، حارس SSRF/Rebinding بمحاكاة DNS،
اكتمال التقرير ذي الـ 18 قسم على بيانات حقيقية واصطناعية، وغياب الأدوات
الممنوعة من أسطح التنفيذ.

التشغيل:  python3 tests/test_v2.py
"""
import ast
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')
REAL = os.environ.get('REAL_SCAN', os.path.expanduser('~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))

FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sample(name):
    return open(os.path.join(SAMPLES, name), encoding='utf-8', errors='replace').read()


def run_main(S, td, tool, domain, extra_files=None):
    env_file = os.path.join(td, 'gh_env.txt')
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = tool
    os.environ['DOMAIN'] = domain
    os.environ['GITHUB_ENV'] = env_file
    os.environ.pop('BASELINE_LEN', None)
    try:
        rc = S.main()
    finally:
        os.chdir(old)
    return rc


def main():
    S = load('summarize', 'scanner/summarize.py')
    G = load('guard', 'scanner/guard.py')

    # ---------------- محللات الأدوات الجديدة على العينات ----------------
    rs = S.grab_rustscan(sample('rustscan.txt'))
    check('RustScan: استخراج بورتات greppable', 'بورت 443 مفتوح (RustScan)' in rs and len(rs) == 5, rs)
    ss = S.grab_sslscan(sample('sslscan.txt'))
    check('sslscan: TLSv1.0 مقبول بيظهر', any('TLSv1.0' in x for x in ss), ss)
    check('sslscan: Heartbleed السليم بيتنفي (مش بيظهر)', not any('heartbleed' in x.lower() for x in ss))
    check('sslscan: بيانات الشهادة بتظهر', any('Subject' in x for x in ss))

    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, 'w.txt')
        S.convert_wapiti(os.path.join(SAMPLES, 'wapiti.json'), out)
        wtxt = open(out, encoding='utf-8').read()
        witems = S.grab_wapiti(wtxt)
        check('Wapiti: تحويل + استخراج 3 فئات', len(witems) == 3, witems)
        check('Wapiti: فئة SQL موجودة', any('SQL Injection' in x for x in witems))
        out2 = os.path.join(td, 's.txt')
        S.convert_schemathesis(os.path.join(SAMPLES, 'schem.xml'), out2)
        sitems = S.grab_schemathesis(open(out2, encoding='utf-8').read())
        check('Schemathesis: فشل واحد من JUnit XML', len(sitems) == 1 and 'Server error' in sitems[0], sitems)
        for kind, fn, want in (
            ('semgrep', S.convert_semgrep, 'eval-detected'),
            ('trivy', S.convert_trivy, 'CVE-2024-0001'),
            ('osv', S.convert_osv, 'GHSA-35jh-r3h4-6jhm'),
            ('retire', S.convert_retire, 'jquery 1.8.0'),
        ):
            o = os.path.join(td, kind + '.txt')
            fn(os.path.join(SAMPLES, kind + '.json'), o)
            txt = open(o, encoding='utf-8').read()
            check('تحويل %s' % kind, want in txt, txt[:90])
        o = os.path.join(td, 'g.txt')
        S.convert_gitleaks(os.path.join(SAMPLES, 'gitleaks.json'), o)
        gtxt = open(o, encoding='utf-8').read()
        check('Gitleaks: عدّ القواعد بس (total 3)', 'GITLEAKS total 3' in gtxt and 'generic-api-key x2' in gtxt, gtxt)
        check('Gitleaks: مفيش أي قيمة سر في التحويل', 'Secret' not in gtxt and 'AKIA' not in gtxt)

    kr = S.grab_kiterunner(sample('kiterunner.txt'))
    check('Kiterunner: مساران API', kr == ['200 /api/v1/users', '403 /api/v1/admin'], kr)
    df = S.grab_dalfox(sample('dalfox.txt'))
    check('Dalfox: 3 سطور نتائج', len(df) == 3, df)
    check('Dalfox: سطر [V] موجود', any(x.startswith('[V]') for x in df))

    # فلتر الـ baseline المشترك لأدوات المحتوى
    S.BASELINE = 3241
    fx = S.grab_ferox(sample('ferox.txt'))
    check('feroxbuster: سطر بنفس حجم الأساس بيترشح', not any('3241' in x for x in fx) and len(fx) == 2, fx)
    gb = S.grab_gobuster(sample('gobuster.txt'))
    check('Gobuster: سطر بنفس حجم الأساس بيترشح', len(gb) == 1 and 'backup' in gb[0], gb)
    S.BASELINE = 3072
    ds = S.grab_dirsearch(sample('dirsearch.txt'))
    check('dirsearch: 3KB == 3072 بتترشح', len(ds) == 1 and '.env' in ds[0], ds)
    S.BASELINE = None

    rec = S.grab_recon(sample('recon_v2.txt'), 'example.com')
    check('recon v2: نطاقات من assetfinder/findomain بتتعد', any('عدد النطاقات الفرعية اللي لقيناها: 4' in x for x in rec), rec[:2])
    check('recon v2: waybackurls روابط معدودة', any('waybackurls' in x and '2 رابط فريد' in x for x in rec))
    check('recon v2: WhatWeb تقنيات', any('WordPress 6.4.2' in x for x in rec), [x for x in rec if 'WhatWeb' in x])
    za = S.grab_zap(sample('zapapi.md'))
    check('ZAP API: تنبيهات من جدول Alerts', len(za) == 2, za)

    # ---------------- المنسّق: تكرار/CVSS/تصنيف/مانيفست ----------------
    rep_dup = ('=== ffuf ===\n200 /.env [1200b]\n'
               '=== gobuster ===\n/.env (Status: 200) [Size: 1200]\n')
    st = S.build_structured('full', 'example.com', rep_dup)
    envs = [f for f in st if f['target'] == '/.env']
    check('إزالة التكرار: نتيجة .env واحدة من أداتين', len(envs) == 1, st)
    check('إزالة التكرار: الأداتان متسجلتين', envs and sorted(envs[0]['tools']) == ['ffuf', 'gobuster'], envs)
    check('تصنيف: مسار محتوى = Potential', envs and envs[0]['status'] == 'Potential')

    rep_mix = ('=== zap ===\n## Alerts\n\n| Name | Risk Level | Number of Instances |\n| --- | --- | --- |\n'
               '| PII Disclosure | High | 1 |\n| Content Security Policy (CSP) Header Not Set | Medium | 1 |\n'
               '=== dalfox ===\n[V][GET] https://example.com/?q=1\n[POC][G][GET] https://example.com/?q=2\n'
               '=== nuclei ===\n[cve-test] [http] [critical] https://example.com/x\n')
    st = S.build_structured('full', 'example.com', rep_mix)
    by_type = {}
    for f in st:
        by_type.setdefault(f['type'], f)
    pii = by_type.get('pii-disclosure')
    check('CVSS من الشرح: PII = 7.5', pii and pii['cvss'] == 7.5, pii)
    check('تصنيف: PII = Potential', pii and pii['status'] == 'Potential')
    csp = by_type.get('csp-missing')
    check('تصنيف: غياب CSP (إعداد) = Confirmed', csp and csp['status'] == 'Confirmed', csp)
    dal = [f for f in st if f['tools'] == ['dalfox']]
    check('تصنيف Dalfox: [V] مؤكد و [POC] محتمل',
          len(dal) == 2 and dal[0]['status'] == 'Confirmed' and dal[1]['status'] == 'Potential', dal)
    crit = [f for f in st if f['cvss'] >= 9]
    check('CVSS احتياطي من خطورة Nuclei: critical = 9.0', len(crit) == 1, crit)

    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'tools-manifest.jsonl'), 'w', encoding='utf-8') as fh:
            fh.write('{"tool": "nuclei", "version": "v3", "status": "FAILED", "reason": "exit 1", "seconds": 5}\n')
            fh.write('{"tool": "openvas", "version": "", "status": "SKIPPED", "reason": "محتاج سيرفر المالك", "seconds": 0}\n')
            fh.write('{"tool": "zap", "version": "stable", "status": "SUCCESS", "reason": "", "seconds": 40}\n')
        old = os.getcwd()
        os.chdir(td)
        try:
            man = S.load_manifest()
        finally:
            os.chdir(old)
        check('مانيفست jsonl بيتحمل (3 أدوات)', len(man) == 3, man)
        enr = S.enrich_manifest(man, [{'tools': ['zap']}, {'tools': ['zap', 'nuclei']}])
        zap_e = [e for e in enr if e['tool'] == 'zap'][0]
        check('إغناء المانيفست بعدّ النتائج', zap_e.get('findings') == 2, zap_e)

    # ---------------- حارس SSRF / Rebinding ----------------
    pub = lambda host: ['93.184.216.34']
    priv = lambda host: ['10.0.0.5']
    ok, _i, _w = G.validate_target('example.com', resolver=pub)
    check('حارس: دومين عام = آمن', ok)
    ok, _i, why = G.validate_target('example.com', resolver=priv)
    check('حارس: IP خاص = محظور', not ok and 'غير عام' in why, why)
    ok, _i, _w = G.validate_target('localhost', resolver=pub)
    check('حارس: localhost = محظور', not ok)
    ok, _i, _w = G.validate_target('192.168.1.10', resolver=pub)
    check('حارس: IP خاص صريح = محظور', not ok)
    ok, _i, _w = G.validate_target('8.8.8.8', resolver=priv)
    check('حارس: IP عام صريح = آمن', ok)

    class Rebind:
        def __init__(self):
            self.n = 0

        def __call__(self, host):
            self.n += 1
            return ['93.184.216.34'] if self.n == 1 else ['172.16.0.9']

    ok, _i, why = G.validate_target('example.com', resolver=Rebind())
    check('حارس: Rebinding (عام بعدين خاص) = محظور', not ok and 'Rebinding' in why, why)

    def fetcher_redirect_internal(url):
        return (302, 'http://192.168.1.1/admin')

    ok, why, _f = G.check_redirect_chain('https://example.com/', resolver=pub, fetcher=fetcher_redirect_internal)
    check('حارس: إعادة توجيه لداخلي = محظور', not ok, why)

    def fetcher_ok(url):
        return (200, None)

    ok, _w, _f = G.check_redirect_chain('https://example.com/', resolver=pub, fetcher=fetcher_ok)
    check('حارس: سلسلة توجيه عامة = آمنة', ok)

    # حارس البوت المدمج (نفس المنطق) — بنخدع getaddrinfo
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ.setdefault('OWNER_ID', '123')
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod', 'bot/bot.py')
        real_gai = B.socket.getaddrinfo
        try:
            B.socket.getaddrinfo = lambda h, p, *a, **k: [(2, 1, 6, '', ('93.184.216.34', 0))]
            check('حارس البوت: دومين عام = آمن', B.guard_block_reason('example.com') is None)
            B.socket.getaddrinfo = lambda h, p, *a, **k: [(2, 1, 6, '', ('127.0.0.1', 0))]
            check('حارس البوت: loopback = محظور', B.guard_block_reason('example.com') is not None)
        finally:
            B.socket.getaddrinfo = real_gai
        src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
        for cmdname in ('/status', '/history', '/rescan', '/code'):
            check('البوت فيه أمر %s' % cmdname, ("cmd == '%s'" % cmdname) in src)

    print()
    if FAIL:
        print('النتيجة الوسيطة: %d فشل: %s' % (len(FAIL), FAIL))
    else:
        print('الجزء الأول من اختبارات v2: كله عدى ✅')
    return 0 if not FAIL else 1




SECTION_TITLES = ['الملخص التنفيذي', 'معلومات الدومين', 'النطاقات الفرعية', 'المنافذ والخدمات',
                  'التقنيات المستخدمة', 'SSL/TLS', 'HTTP Headers', 'الثغرات', 'CVSS',
                  'حالة التحقق', 'الدليل الفني', 'التأثير الأمني', 'الناحية النظرية',
                  'خطوات الإصلاح', 'إعادة الاختبار', 'ساهمت في اكتشاف', 'تغطية الفحص', 'فشلت أو لم تعمل']


def check_sections(name, report_ar):
    # v6: صيغة التقرير بقت قالب البوت القديم — الفحص اتكيّف من «الأقسام الـ 18
    # المرقمة» (عرض v2) لبنية القالب الجديد: ترويسة + عدّ خطورة + اللي لقيناه
    # وشرحه + الاستطلاع والبنية التحتية + حالة الأدوات + خاتمة البوت القديم.
    missing = []
    first = report_ar.splitlines()[0] if report_ar.splitlines() else ''
    if not first.startswith('تقرير فحص ') or '— بالعربي وبالمصري' not in first:
        missing.append('ترويسة')
    for marker in ('النتائج حسب الخطورة: حرجة', '=== اللي لقيناه وشرحه ===',
                   '=== الاستطلاع والبنية التحتية ===', '=== حالة الأدوات ===',
                   'ملحوظة: الشرح ده تعليمي ودفاعي'):
        if marker not in report_ar:
            missing.append(marker)
    check('%s: بنية تقرير v6 (قالب البوت القديم) كاملة' % name, not missing, 'الناقص: %s' % missing)


def part2():
    S = load('summarize2', 'scanner/summarize.py')

    # ---- اكتمال الـ 18 قسم على بيانات الفحص الحقيقي ----
    rep = open(REAL, encoding='utf-8', errors='replace').read()
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(rep)
        run_main(S, td, 'full', 'tuttosport.ly')
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        check_sections('البيانات الحقيقية', rar)
        fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        check('findings.json: نتائج موحدة موجودة', len(fj['findings']) >= 50, len(fj['findings']))
        check('findings.json: كل نتيجة فيها CVSS وحالة تحقق',
              all('cvss' in f and f['status'] in ('Confirmed', 'Potential', 'Informational',
                                          'Blocked / Unverified', 'False Positive')
              for f in fj['findings']))  # v80.4: تصنيف الحالات اتوسع لخمس حالات موثقة
        check('التقرير الحقيقي: الشرح تعليمي (من حيث المبدأ)', 'من حيث المبدأ' in rar)
        check('التقرير الحقيقي: كتل الشرح فيها طرق إعادة اختبار', 'curl' in rar or 'أعد تشغيل' in rar or 'أعد فحص' in rar)

    # ---- حالة ووردبريس اصطناعية ----
    wp_rep = ('=== recon ===\n== subfinder ==\nwww.example.com\n== dnsx ==\n'
              'www.example.com [A] [93.184.216.34]\n== naabu ==\nexample.com:443\n'
              '== katana ==\nhttps://example.com/?p=1\n== gau ==\n\n'
              '== whatweb ==\nhttps://example.com [200 OK] WordPress[6.4.2] PHP[8.1.2]\n'
              '=== httpx ===\nhttps://example.com [200] [Shop] [cloudflare] [WordPress,PHP]\n'
              '=== wpscan ===\nWP 6.4.2 (insecure)\n'
              'VULN النواة WordPress 6.4.2 | Core XSS | اتصلحت في 6.4.3 | CVE 2024-1234\n'
              'PLUGIN akismet 5.3\nTOKEN yes\n'
              '=== nuclei ===\n[wordpress-login] [http] [info] https://example.com/wp-login.php\n')
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(wp_rep)
        run_main(S, td, 'full', 'example.com')
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        findings = open(os.path.join(td, 'findings.txt'), encoding='utf-8').read()
        check_sections('حالة ووردبريس', rar)
        check('ووردبريس: ثغرة WPScan في النتائج', 'Core XSS' in findings)
        check('ووردبريس: تقنية WordPress في قسم التقنيات', 'WordPress' in rar)

    # ---- حالة API اصطناعية + مانيفست بأدوات فاشلة/متخطاة ----
    api_rep = ('=== zapapi ===\n' + sample('zapapi.md') +
               '\n=== schemathesis ===\nSCHEM total 3 failed 1\nSCHEM [GET] /items | Server error: 500 INTERNAL SERVER ERROR\n'
               '=== kiterunner ===\n' + sample('kiterunner.txt'))
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(api_rep)
        with open(os.path.join(td, 'tools-manifest.jsonl'), 'w', encoding='utf-8') as f:
            f.write('{"tool": "zapapi", "version": "stable", "status": "SUCCESS", "reason": "", "seconds": 60}\n')
            f.write('{"tool": "nuclei", "version": "v3", "status": "FAILED", "reason": "exit 1 بعد إعادة محاولة", "seconds": 5}\n')
            f.write('{"tool": "openvas", "version": "", "status": "SKIPPED", "reason": "محتاج سيرفر المالك", "seconds": 0}\n')
        run_main(S, td, 'full', 'example.com')
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        summary = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
        check_sections('حالة API', rar)
        check('API: قسم حالة الأدوات بيذكر الفاشلة والمتخطاة بصراحة',
              'openvas' in rar and 'FAILED' in rar and 'محتاج سيرفر المالك' in rar)
        check('API: الملخص فيه سطر حالة الأدوات', 'حالة الأدوات' in summary)
        check('API: نتائج Schemathesis وكشف مسارات ظاهرة',
              'Server error' in rar and '/api/v1/users' in rar)
        man = json.load(open(os.path.join(td, 'tools-manifest.json'), encoding='utf-8'))
        check('API: المانيفست اتغنى واتحفظ JSON', len(man) == 3 and 'findings' in man[0])

    # ---- حالة فحص كود اصطناعية ----
    code_rep = ''
    for kind, conv in (('semgrep', S.convert_semgrep), ('gitleaks', S.convert_gitleaks),
                       ('trivy', S.convert_trivy), ('osv', S.convert_osv), ('retire', S.convert_retire)):
        with tempfile.TemporaryDirectory() as td2:
            o = os.path.join(td2, 'x.txt')
            conv(os.path.join(SAMPLES, kind + '.json'), o)
            code_rep += '=== %s ===\n%s\n' % (kind, open(o, encoding='utf-8').read())
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(code_rep)
        run_main(S, td, 'code', 'myuser/myrepo')
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        check_sections('حالة الكود', rar)
        check('كود: أقسام لا ينطبق مذكورة صراحة', 'لا ينطبق' in rar)
        fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        check('كود: نتائج موحدة من الخمس أدوات', len(fj['findings']) >= 5, len(fj['findings']))
        check('كود: نتيجة Gitleaks متصنفة code-secret', any(f['type'] == 'code-secret' for f in fj['findings']))

    # ---- بنية الـ workflow وحدود الأمان ----
    import yaml
    wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
    wf = yaml.safe_load(wf_text)
    check('workflow v2: YAML سليم وشغلانتين (scan/code)', {'scan', 'code'} <= set(wf['jobs']))  # v4: اتضافت identity/watch
    inputs = wf[True]['workflow_dispatch']['inputs']
    check('workflow v2: الـ inputs اتطورت بعقود موثقة (v1 الخمسة + profile بتاع v79 + wapiti_active وhosts بتوع v80 + sig2 بتاع v80.1 — نسخة الشجرة متزامنة)', set(inputs) == {'tool', 'domain', 'chat', 'ts', 'sig', 'profile', 'wapiti_active', 'hosts', 'sig2'})
    for pat, label in [
        ('guard.py', 'استدعاء حارس SSRF'),
        ('المرحلة 1 من 5', 'تنبيه مرحلة الاستطلاع'),
        ('المرحلة 5 من 5', 'تنبيه مرحلة التقرير'),
        ('tools-manifest.jsonl', 'مانيفست الأدوات'),
        ('SCHEMA_URL', 'اكتشاف مخطط API'),
        ('routes-small', 'Kiterunner باكتشاف محدود'),
        ('skip_tool openvas', 'OpenVAS متخطي بسبب موثق'),
        ('--enumerate vp,vt,cb,dbe', 'WPScan الدفاعي محفوظ'),
        ('ghcr.io/testssl/testssl.sh:3.2', 'testssl محفوظ'),
        ('-etags dos,fuzz,intrusive,bruteforce,dast', 'استبعاد قوالب Nuclei الهجومية محفوظ'),
        ('--redact', 'Gitleaks بيخفي قيم الأسرار'),
        ('brute_login_form', 'استبعاد وحدة Wapiti للتخمين موثق'),
    ]:
        check('workflow v2 فيه: %s' % label, pat in wf_text)

    # ---- غياب الأدوات الممنوعة من أسطح التنفيذ ----
    forbidden = ('sqlmap', 'hydra', 'metasploit', 'hashcat', 'msfvenom')
    import re as _re_wb  # v74: مطابقة بحدود كلمة (تحت)
    for rel in ('.github/workflows/scan.yml', 'bot/bot.py', 'scanner/summarize.py', 'scanner/guard.py'):
        bad_lines = []
        in_doc = False
        for ln, line in enumerate(open(os.path.join(ROOT, rel), encoding='utf-8').read().splitlines(), 1):
            if '"""' in line:
                in_doc = not in_doc
                continue
            low = line.lower()
            for w in forbidden:
                # v74 adaptation (AUDIT-V74.md): حدود كلمة بدل احتواء
                # حرفي — 'hydra' جوه __UNIVERSAL_DATA_FOR_REHYDRATION__
                # مش أداة hydra، والاحتواء الحرفي كان بيعلّمها غلط.
                if _re_wb.search(r'\b' + w + r'\b', low) and not line.strip().startswith('#') and '-etags' not in line and not in_doc:
                    bad_lines.append((ln, w))
            if w == 'john':
                pass
        import re as _re
        check('%s: مفيش أدوات ممنوعة في كود تنفيذ' % rel, not bad_lines, bad_lines[:3])
    # كلمة john كاسم أداة (بحدود كلمة) في الـ workflow
    check('workflow: مفيش john the ripper', not __import__('re').search(r'\bjohn\b', wf_text.lower()))

    # ---- محرك الشرح: حقول v2 ----
    bad = [e['id'] for e in S.EXPLAINERS if not (0 <= e.get('cvss', -1) <= 10 and e.get('retest'))]
    check('كل الشروح فيها cvss و retest', not bad, bad)
    for nid in ('api-schema-public', 'xss-verified', 'code-vuln-dep', 'code-secret', 'code-sast'):
        check('شرح جديد موجود: %s' % nid, any(e['id'] == nid for e in S.EXPLAINERS))

    print()
    if FAIL:
        print('النتيجة النهائية v2: فيه %d فحص فاشل: %s' % (len(FAIL), FAIL))
        return 1
    print('النتيجة النهائية v2: كل الفحوصات عدّت ✅')
    return 0


if __name__ == '__main__':
    rc1 = main()
    rc2 = part2()
    sys.exit(1 if (rc1 or rc2 or FAIL) else 0)
