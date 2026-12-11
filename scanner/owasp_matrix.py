#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
owasp_matrix.py — مصفوفة تغطية OWASP Top 10 (2021) + CWE (v52).

بيبني لكل فحص مصفوفة صريحة: كل فئة من فئات OWASP Top 10
(2021) متوسمة «اتفحصت» أو «متفحصتش» في التشغيلة دي، وعدد
نتائج الفحص اللي بتقع تحتها، ونسبة تغطية إجمالية.

قواعد المحافظة (موثقة ومقصودة):
- فئة «اتفحصت» بس لو أداة بتفحصها فعلًا اشتغلت ونجحت في
  التشغيلة (من المانيفست)، أو ظهرت في النتائج لو المانيفست
  غايب. جدول TOOL_COVERAGE مبني على اللي الأدوات بتعمله
  حقيقي — أدوات الجرد (nmap/httpx/dnsrecon...) مش بتفتح
  أي فئة لوحدها.
- ربط النتائج بالفئات من جدول FINDING_MAP الصريح على
  معرّفات الشرح (explainer ids) + قواعد نوع بسيطة للنتائج
  من غير شرح. نتيجة مش بتتربط = بتتعدّ «بره الخريطة»
  بصراحة، مش بتتوزع تخمينًا.
- فئات مفيش أداة ويب هنا بتفحصها بجد (A09 التسجيل
  والمراقبة) هتفضل «متفحصتش» — ده صدق مش نقص.
"""
import re

# فئات OWASP Top 10 (2021) بعناوين مصرية
CATEGORIES = [
    ('A01', 'كسر التحكم في الوصول', 'Broken Access Control'),
    ('A02', 'فشل التشفير وحماية البيانات', 'Cryptographic Failures'),
    ('A03', 'الحقن (XSS وSQLi وغيره)', 'Injection'),
    ('A04', 'تصميم غير آمن', 'Insecure Design'),
    ('A05', 'إعدادات أمان غلط', 'Security Misconfiguration'),
    ('A06', 'مكونات قديمة أو معروفة الثغرات', 'Vulnerable and Outdated Components'),
    ('A07', 'فشل الهوية والمصادقة', 'Identification and Authentication Failures'),
    ('A08', 'فشل سلامة البرمجيات والبيانات', 'Software and Data Integrity Failures'),
    ('A09', 'فشل التسجيل والمراقبة', 'Security Logging and Monitoring Failures'),
    ('A10', 'تزوير الطلبات من السيرفر (SSRF)', 'Server-Side Request Forgery'),
]
CAT_IDS = [c[0] for c in CATEGORIES]

# اللي كل أداة بتفحصه فعلًا (محافظ) — أدوات الجرد بره الجدول
TOOL_COVERAGE = {
    'nuclei': {'A01', 'A02', 'A03', 'A05', 'A06', 'A07', 'A10'},
    'zap': {'A01', 'A02', 'A03', 'A05', 'A06', 'A07'},
    'zapapi': {'A01', 'A02', 'A03', 'A05', 'A06', 'A07'},
    'wapiti': {'A01', 'A03', 'A05', 'A07'},
    'dalfox': {'A03'},
    'nikto': {'A02', 'A05', 'A06'},
    'wpscan': {'A05', 'A06'},
    'testssl': {'A02'},
    'sslscan': {'A02'},
    'sslyze': {'A02'},
    'ffuf': {'A01', 'A05'},
    'content': {'A01', 'A05'},
    'kiterunner': {'A01', 'A05'},
    'corsy': {'A01', 'A05'},
    'mailsec': {'A02', 'A05'},
    'cmseek': {'A05', 'A06'},
    'jsdeep': {'A05', 'A08'},
    'cloud': {'A01', 'A05'},
    'schemathesis': {'A01', 'A03'},
    'exposure': {'A01', 'A05'},
    'exposurecheck': {'A01', 'A05'},
    'headeraudit': {'A05'},
    'webexposure': {'A05'},
    'versioncve': {'A06'},
    'semgrep': {'A01', 'A02', 'A03', 'A04', 'A07'},
    'codeql': {'A01', 'A02', 'A03', 'A07'},
    'bandit': {'A02', 'A03', 'A05'},
    'trivy': {'A06'},
    'osv': {'A06'},
    'grype': {'A06'},
    'gitleaks': {'A02', 'A07'},
    'trufflehog': {'A02', 'A07'},
    'checkov': {'A05'},
}

# ربط صريح: معرّف شرح → (فئة OWASP, CWE أساسي)
FINDING_MAP = {
    'xss-verified': ('A03', 'CWE-79'),
    'xss-suspect': ('A03', 'CWE-79'),
    'sql-injection-suspect': ('A03', 'CWE-89'),
    'crlf-injection': ('A03', 'CWE-113'),
    'reflected-param': ('A03', 'CWE-79'),
    'request-smuggling': ('A03', 'CWE-444'),
    'csrf-missing': ('A07', 'CWE-352'),
    'cookie-httponly': ('A07', 'CWE-1004'),
    'cookie-secure': ('A02', 'CWE-614'),
    'cookie-samesite': ('A07', 'CWE-1275'),
    'session-response': ('A07', 'CWE-384'),
    'tls-old': ('A02', 'CWE-327'),
    'sslyze-tls': ('A02', 'CWE-327'),
    'cert-expiry': ('A02', 'CWE-295'),
    'mixed-content': ('A02', 'CWE-319'),
    'starttls-missing': ('A02', 'CWE-319'),
    'code-secret': ('A02', 'CWE-798'),
    'code-secret-hist': ('A02', 'CWE-798'),
    'js-secret-pattern': ('A02', 'CWE-798'),
    'csp-missing': ('A05', 'CWE-693'),
    'csp-weak': ('A05', 'CWE-693'),
    'csp-unsafe-inline': ('A05', 'CWE-79'),
    'hsts-missing': ('A05', 'CWE-693'),
    'clickjacking': ('A05', 'CWE-1021'),
    'cross-origin-policies': ('A05', 'CWE-693'),
    'permissions-policy': ('A05', 'CWE-693'),
    'x-content-type': ('A05', 'CWE-693'),
    'directory-listing': ('A05', 'CWE-548'),
    'sensitive-paths': ('A05', 'CWE-200'),
    'info-disclosure': ('A05', 'CWE-200'),
    'service-fingerprint': ('A05', 'CWE-200'),
    'tech-fingerprint': ('A05', 'CWE-200'),
    'hosting-exposure': ('A05', 'CWE-200'),
    'caching-notes': ('A05', 'CWE-524'),
    'cms-detected': ('A05', 'CWE-200'),
    'dnssec-off': ('A05', 'CWE-350'),
    'spf-missing': ('A05', 'CWE-291'),
    'dmarc-missing': ('A05', 'CWE-291'),
    'dmarc-weak': ('A05', 'CWE-291'),
    'mtasts-missing': ('A05', 'CWE-291'),
    'mailsec-notes': ('A05', 'CWE-291'),
    'iac-misconfig': ('A05', 'CWE-16'),
    'k8s-posture': ('A05', 'CWE-16'),
    'dockerfile-lint': ('A05', 'CWE-16'),
    'cors-wildcard': ('A01', 'CWE-942'),
    'cors-reflection': ('A01', 'CWE-942'),
    's3-public': ('A01', 'CWE-284'),
    'cloud-open': ('A01', 'CWE-284'),
    'cloud-exists': ('A01', 'CWE-284'),
    'open-redirect': ('A01', 'CWE-601'),
    'dns-zone-transfer': ('A01', 'CWE-200'),
    'subdomain-takeover': ('A01', 'CWE-284'),
    'iam-policy': ('A01', 'CWE-269'),
    'open-ports': ('A05', 'CWE-16'),
    'ssh-audit': ('A05', 'CWE-16'),
    'wp-vuln': ('A06', 'CWE-1104'),
    'version-cve-match': ('A06', 'CWE-1104'),
    'env-file-exposure': ('A05', 'CWE-200'),
    'git-exposure': ('A05', 'CWE-200'),
    'referrer-policy-missing': ('A05', 'CWE-693'),
    'dangling-cname': ('A01', 'CWE-284'),
    'cloud-listing-public': ('A01', 'CWE-284'),
    'wp-outdated': ('A06', 'CWE-1104'),
    'cms-components': ('A06', 'CWE-1104'),
    'code-vuln-dep': ('A06', 'CWE-1104'),
    'pip-vuln-dep': ('A06', 'CWE-1104'),
    'sri-missing': ('A08', 'CWE-353'),
    'cross-domain-js': ('A08', 'CWE-829'),
    'gha-security': ('A08', 'CWE-829'),
    'repo-posture': ('A08', 'CWE-1395'),
    'code-sast': ('A04', 'CWE-20'),
    'bandit-sast': ('A04', 'CWE-20'),
    'graphql-exposure': ('A01', 'CWE-200'),
    'graphql-audit': ('A01', 'CWE-200'),
    'graphql-fingerprint': ('A01', 'CWE-200'),
    'api-schema-public': ('A05', 'CWE-200'),
    'openapi-lint': ('A04', 'CWE-20'),
    'hidden-params': ('A01', 'CWE-200'),
    'js-endpoints': ('A05', 'CWE-200'),
    'pii-disclosure': ('A01', 'CWE-200'),
    'file-metadata': ('A05', 'CWE-200'),
    'typosquat-registered': ('A07', 'CWE-1021'),
}

# قواعد نوع للنتائج من غير شرح جاهز (type بيبدأ بـ <أداة>:...)
TYPE_RULES = [
    (re.compile(r'xss|dalfox', re.I), ('A03', 'CWE-79')),
    (re.compile(r'sql', re.I), ('A03', 'CWE-89')),
    (re.compile(r'ssrf', re.I), ('A10', 'CWE-918')),
    (re.compile(r'cors', re.I), ('A01', 'CWE-942')),
    (re.compile(r'tls|ssl|cert', re.I), ('A02', 'CWE-327')),
    (re.compile(r'header|csp|hsts', re.I), ('A05', 'CWE-693')),
    (re.compile(r'outdated|vuln-dep|component', re.I), ('A06', 'CWE-1104')),
    (re.compile(r'secret|token|key', re.I), ('A02', 'CWE-798')),
]


def map_finding(f):
    """ربط نتيجة واحدة → (فئة, CWE) أو None (بره الخريطة)."""
    eid = f.get('explainer_id')
    if eid and eid in FINDING_MAP:
        return FINDING_MAP[eid]
    typ = f.get('type') or ''
    if typ in FINDING_MAP:
        return FINDING_MAP[typ]
    for pat, hit in TYPE_RULES:
        if pat.search(typ) or pat.search(f.get('title') or ''):
            return hit
    return None


def build_matrix(structured, manifest=None):
    """بناء المصفوفة: {tested: set, counts: {cat: n}, cwes: {cat: set},
    unmapped: n, coverage_pct: float}."""
    tested = set()
    for e in manifest or []:
        if str(e.get('status') or '').upper() == 'SUCCESS':
            tested |= TOOL_COVERAGE.get(str(e.get('tool') or ''), set())
    if not manifest:
        for f in structured:
            for t in f.get('tools') or []:
                tested |= TOOL_COVERAGE.get(t, set())
    counts = {c: 0 for c in CAT_IDS}
    cwes = {c: set() for c in CAT_IDS}
    unmapped = 0
    for f in structured:
        if f.get('status') == 'Out of Scope':
            # v80.5: مرجع خارج النطاق مش نتيجة — ما يدخلش عدّ
            # فئات المصفوفة ولا يوسّع التغطية
            continue
        hit = map_finding(f)
        if hit is None:
            unmapped += 1
            continue
        cat, cwe = hit
        counts[cat] += 1
        cwes[cat].add(cwe)
        tested.add(cat)  # نتيجة مربوطة = الفئة اتفحصت فعليًا
    return {'tested': tested, 'counts': counts, 'cwes': cwes,
            'unmapped': unmapped,
            'coverage_pct': round(len(tested) / len(CAT_IDS) * 100)}


def render_lines(matrix, header='🧭 مصفوفة تغطية OWASP Top 10 (2021)'):
    """أسطر المصفوفة بالمصري — للتقارير وصفحات الرسائل."""
    lines = [header,
             'التغطية: %d من %d فئات اتفحصت في التشغيلة دي (%d%%).'
             % (len(matrix['tested']), len(CAT_IDS), matrix['coverage_pct'])]
    for cid, ar, en in CATEGORIES:
        n = matrix['counts'].get(cid, 0)
        if cid in matrix['tested']:
            line = '✅ %s %s — اتفحصت | %d نتيجة' % (cid, ar, n)
        else:
            line = '⬜ %s %s — متفحصتش في التشغيلة دي' % (cid, ar)
        cwes = sorted(matrix['cwes'].get(cid) or [])
        if cwes:
            line += ' | ' + '، '.join(cwes)
        lines.append(line)
    if matrix['unmapped']:
        lines.append('ℹ️ %d نتيجة بره خريطة OWASP الصريحة (جرد/'
                     'معلوماتية أو نوع لسه متربطش) — موجودة في '
                     'التقرير نفسه.' % matrix['unmapped'])
    lines.append('المصفوفة محافظة: فئة بتتوسم «اتفحصت» بس لو '
                 'أداة بتفحصها فعلًا اشتغلت ونجحت — غياب نتيجة '
                 'في فئة متفحصة معناه الأداة ملقيتش حاجة، مش '
                 'إن الفئة مضمونة الأمان.')
    return lines
