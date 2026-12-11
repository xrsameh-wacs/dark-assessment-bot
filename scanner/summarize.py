#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
summarize.py — محرك الملخص والشرح والتقارير لمنصة تقييم الأمان (v2).

بيشتغل في أوضاع:
  1) تحويل مخرجات أدوات لصيغة نصية ثابتة:
       summarize.py --convert wpscan.json report.txt          (WPScan — صيغة v1)
       summarize.py --convert <kind> in.json out.txt
       kind: wapiti | schemathesis | semgrep | gitleaks | trivy | osv | retire
     (قيم الأسرار نفسها مش بتتقرا ولا بتتكتب أبداً — أسماء القواعد والعدّ بس.)
  2) الوضع العادي: بيقرأ report.txt (+ tools-manifest.json لو موجود) من مجلد
     الشغل الحالي وبيطلع:
       - findings.txt   : النتائج سطر سطر (للتصفح من البوت، 10 في الصفحة)
       - findings.json  : نتائج موحدة JSON بعد إزالة التكرار + CVSS + حالة تحقق
       - summary.txt    : رسالة تيليجرام الأولى
       - report_ar.txt  : التقرير العربي الكامل (صيغة v6: قالب البوت القديم —
         «اللي لقيناه وشرحه» + امتدادات بنفس الأسلوب لبيانات النتائج الموحدة)
       - explained.txt  : (v7) الشرح بالمصري كصفحات رسائل جاهزة — البوت
         بيصفحه بزر «📖 الشرح بالمصري» فالشرح يوصل في الرسالة نفسها مش
         في الملف بس. بيترفع مع الـ artifact تلقائيًا (out/) من غير ما
         الـ workflow يتغير.
       - report.pdf     : (v11) نسخة PDF عربية منسّقة من نفس التقرير
         (scanner/pdfreport.py) — البوت بيبعتها بزر «📄 تقرير PDF».
         ملف إضافي في out/ بيترفع مع الـ artifact تلقائيًا، وأي فشل في
         توليده بيتخطّى بهدوء من غير ما باقي المخرجات تتأثر.
     وبيكتب FIND_PAGES و ART_NAME في GITHUB_ENV لو موجود.

ملحوظة تصميم (بديل sqlmap): مفيش sqlmap في المنصة خالص. كشف حقن SQL بيتم
بقوالب Nuclei الكاشفة + فحص ZAP النشط على النقاط المكتشفة، والنتائج بتتصنف
«اشتباه/محتملة» لحد ما تتأكد يدوياً — المنصة كشف وتقييم وشرح، مش استغلال.

الكود ده معالجة نصوص بس — مفيش تنفيذ أوامر نظام هنا.
"""
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import owasp_matrix  # noqa: E402  (v52 — مصفوفة تغطية OWASP)
REPO_ROOT = os.path.dirname(HERE)
EXPLAINERS_PATH = os.path.join(REPO_ROOT, 'bot', 'explainers.json')

ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
BASELINE = None  # حجم صفحة الأساس (SPA fallback) — بيتحط من main/الاختبارات


def strip_ansi(text):
    """شيل أكواد ألوان ANSI من مخرجات الأدوات."""
    return ANSI_RE.sub('', text or '')


def load_explainers(path=EXPLAINERS_PATH):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        return data.get('entries', [])
    except Exception:
        return []


EXPLAINERS = load_explainers()


def _norm(text):
    return re.sub(r'\s+', ' ', (text or '').lower()).strip()


def match_explainer(text, entries=None):
    """يرجع أول شرح مطابق لنص النتيجة (الأخص الأول حسب ترتيب الملف)، أو None."""
    if entries is None:
        entries = EXPLAINERS
    n = _norm(text)
    if not n:
        return None
    for entry in entries:
        for phrase in entry.get('match', []):
            if phrase.lower() in n:
                return entry
    return None


def mask_evidence(text):
    """إخفاء جزئي للسلاسل الطويلة الشبيهة بالتوكنات/الهاشات في الأدلة المعروضة."""
    def repl(m):
        s = m.group(0)
        return s[:6] + '…' + s[-2:]
    return re.sub(r'[A-Za-z0-9_\-]{24,}', repl, text or '')


# ---------------------------------------------------------------- WPScan ----
def convert_wpscan(json_path, out_path):
    """تحويل مخرجات WPScan JSON لصيغة report.txt النصية الثابتة."""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write(
            'WPScan: مفيش مخرجات JSON (الموقع ممكن ميكونش ووردبريس أو الفحص فشل)\n')
        return False
    L = []
    v = j.get('version') or {}
    if v:
        L.append('WP %s (%s)' % (v.get('number') or '?', v.get('status') or ''))

    def vulns(comp, obj):
        for x in (obj or {}).get('vulnerabilities') or []:
            cves = ','.join(((x.get('references') or {}).get('cve') or []))
            parts = [comp, x.get('title') or '', 'اتصلحت في ' + (x.get('fixed_in') or '-')]
            if cves:
                parts.append('CVE ' + cves)
            L.append('VULN ' + ' | '.join(parts))

    vulns('النواة WordPress ' + (v.get('number') or ''), v)
    mt = j.get('main_theme') or {}
    if mt:
        L.append('THEME %s %s' % (mt.get('slug') or '', ((mt.get('version') or {}).get('number') or '')))
        vulns('قالب ' + (mt.get('slug') or ''), mt)
    for slug, p in sorted((j.get('plugins') or {}).items()):
        L.append('PLUGIN %s %s' % (slug, ((p.get('version') or {}).get('number') or '?')))
        vulns('إضافة ' + slug, p)
    for slug, t in sorted((j.get('themes') or {}).items()):
        vulns('قالب ' + slug, t)
    for f in j.get('interesting_findings') or []:
        L.append('FINDING %s' % ((f.get('to_s') or '')[:160]))
    for f in j.get('config_backups') or []:
        L.append('FINDING ملف إعدادات احتياطي مكشوف: %s' % ((f.get('url') if isinstance(f, dict) else f) or ''))
    if not v and not mt and not (j.get('plugins') or {}):
        L.insert(0, 'FINDING الموقع لا يبدو إنه ووردبريس (مفيش نواة ووردبريس ولا إضافات اتكشفت)')
    L.append('TOKEN %s' % ('yes' if j.get('vuln_api') else 'no'))
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


# ------------------------------------------------- محولات الأدوات الجديدة ----
def convert_wapiti(json_path, out_path):
    """Wapiti JSON (بنية موثقة): {"vulnerabilities": {فئة: [ {method,path,
    parameter,info,level} ]}, "infos": {...}} -> سطور WAPITI ثابتة."""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('WAPITI مفيش مخرجات JSON صالحة\n')
        return False
    L = []
    vulns = j.get('vulnerabilities') or {}
    for cat in sorted(vulns):
        items = vulns[cat] or []
        for it in items[:30]:
            info = (it.get('info') or '')[:110]
            L.append('WAPITI %s | %s %s | %s' % (
                cat, it.get('method') or 'GET', (it.get('path') or '')[:110], info))
    infos = j.get('infos') or {}
    if infos.get('target'):
        L.insert(0, 'WAPITI target %s' % infos['target'])
    if not L:
        L.append('WAPITI مفيش نتائج مسجلة في التقرير')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def convert_dalfox(json_path, out_path):
    """Dalfox JSON (v53 — مخرجات --format json الموثقة: قائمة
    {type, param, payload, evidence, data/url}) -> سطور DALFOX
    ثابتة. النوع V = انعكاس موثّق من الأداة، وغيره اشتباه.
    الدليل هنا رابط الإثبات (proof URL) والباراميتر بس —
    حمولات Dalfox الافتراضية حميدة (تنبيه/انعكاس) ومفيش
    أي تنفيذ استغلال من طرفنا."""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
        if isinstance(j, dict):
            j = j.get('result') or j.get('findings') or []
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('DALFOX مفيش مخرجات JSON صالحة\n')
        return False
    L, seen = [], set()
    for it in j if isinstance(j, list) else []:
        if not isinstance(it, dict):
            continue
        typ = str(it.get('type') or 'P').upper()[:3]
        param = str(it.get('param') or '')[:40]
        url = str(it.get('data') or it.get('url') or it.get('poc') or '')[:180]
        key = (url.split('?')[0], param, typ)
        if key in seen:
            continue
        seen.add(key)
        L.append('DALFOX [%s] param=%s %s' % (typ, param or '-', url))
        if len(L) >= 60:
            break
    if not L:
        L.append('DALFOX مفيش نتائج XSS مسجلة في التقرير')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True

def convert_schemathesis(xml_path, out_path):
    """Schemathesis بيطلع JUnit XML (--junit-xml): بنقرأ حالات الفشل بس.
    بنية JUnit موثقة: testsuites>testsuite>testcase>failure(message)."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(xml_path).getroot()
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('SCHEM مفيش مخرجات JUnit صالحة\n')
        return False
    L = []
    total = fails = 0
    for tc in root.iter('testcase'):
        total += 1
        f = tc.find('failure')
        if f is not None:
            fails += 1
            msg = ((f.get('message') or '') or (f.text or ''))[:130].replace('\n', ' ')
            L.append('SCHEM %s | %s' % ((tc.get('name') or '')[:110], msg))
    L.insert(0, 'SCHEM total %d failed %d' % (total, fails))
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def convert_semgrep(json_path, out_path):
    """Semgrep --json: {"results": [{check_id, path, start.line, extra:{message,severity}}]}"""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('SEMGREP مفيش مخرجات JSON صالحة\n')
        return False
    L = []
    for r in (j.get('results') or [])[:100]:
        extra = r.get('extra') or {}
        L.append('SEMGREP %s | %s:%s | %s | %s' % (
            r.get('check_id') or '', r.get('path') or '',
            (r.get('start') or {}).get('line') or '',
            extra.get('severity') or '', (extra.get('message') or '')[:100]))
    if not L:
        L.append('SEMGREP مفيش نتائج')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def convert_gitleaks(json_path, out_path):
    """Gitleaks JSON: قائمة [{RuleID, File, StartLine, ...}] — بنعدّ القواعد
    والملفات بس. حقل Secret مش بيتقري ولا بيعدي من هنا أبداً."""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        j = []
    counts = {}
    files = {}
    total = 0
    for item in (j if isinstance(j, list) else []):
        total += 1
        rule = item.get('RuleID') or 'unknown'
        counts[rule] = counts.get(rule, 0) + 1
        files.setdefault(rule, set()).add(item.get('File') or '')
    L = ['GITLEAKS total %d' % total]
    for rule in sorted(counts):
        L.append('GITLEAKS %s x%d في %d ملف' % (rule, counts[rule], len(files[rule])))
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return total > 0 or isinstance(j, list)


def convert_trivy(json_path, out_path):
    """Trivy fs --format json: {"Results": [{Target, Vulnerabilities: [
    {VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Title}]}]}"""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('TRIVY مفيش مخرجات JSON صالحة\n')
        return False
    L = []
    for res in (j.get('Results') or []):
        for v in (res.get('Vulnerabilities') or [])[:80]:
            L.append('TRIVY %s | %s %s -> fix %s | %s | %s' % (
                v.get('VulnerabilityID') or '', v.get('PkgName') or '',
                v.get('InstalledVersion') or '', v.get('FixedVersion') or '-',
                v.get('Severity') or '', (v.get('Title') or '')[:80]))
    if not L:
        L.append('TRIVY مفيش ثغرات اعتماديات معروفة')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def convert_osv(json_path, out_path):
    """OSV-Scanner --format json: {"results": [{packages: [{package:{name,
    version}, vulnerabilities: [{id, summary}]}]}]}"""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('OSV مفيش مخرجات JSON صالحة\n')
        return False
    L = []
    for res in (j.get('results') or []):
        for pkg in (res.get('packages') or []):
            p = pkg.get('package') or {}
            for v in (pkg.get('vulnerabilities') or [])[:40]:
                L.append('OSV %s | %s %s | %s' % (
                    v.get('id') or '', p.get('name') or '', p.get('version') or '',
                    (v.get('summary') or '')[:80]))
    if not L:
        L.append('OSV مفيش ثغرات معروفة في الاعتماديات')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def convert_retire(json_path, out_path):
    """Retire.js --outputformat json: {"data": [{file, results: [{component,
    version, vulnerabilities: [{severity, identifiers:{summary}}]}]}]}"""
    try:
        j = json.load(open(json_path, encoding='utf-8'))
    except Exception:
        open(out_path, 'w', encoding='utf-8').write('RETIRE مفيش مخرجات JSON صالحة\n')
        return False
    L = []
    for d in (j.get('data') or []):
        for r in (d.get('results') or []):
            for v in (r.get('vulnerabilities') or [])[:20]:
                L.append('RETIRE %s %s | %s | %s' % (
                    r.get('component') or '', r.get('version') or '',
                    v.get('severity') or '',
                    ((v.get('identifiers') or {}).get('summary') or '')[:80]))
    if not L:
        L.append('RETIRE مفيش مكتبات JS قديمة معروفة الثغرات')
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


# ------------------------------------------------------- محولات v3 ---------
def _wlines(out_path, L):
    open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return True


def _load_json(path):
    try:
        return json.load(open(path, encoding='utf-8'))
    except Exception:
        return None


def convert_sslyze(json_path, out_path):
    """sslyze --json_out: {server_scan_results: [{scan_result: {<plugin>:
    {result: {...}}}}]} — بنقرأ الحقول الموثقة بس (بروتوكولات مدعومة،
    Heartbleed، ROBOT، CCS، ضغط TLS، الشهادة)."""
    j = _load_json(json_path)
    if not j:
        _wlines(out_path, ['SSLYZE مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for srv in (j.get('server_scan_results') or []):
        sr = srv.get('scan_result') or {}

        def res(name):
            v = sr.get(name) or {}
            return v.get('result') if isinstance(v, dict) else None

        for key, label in (('ssl_2_0_cipher_suites', 'SSL 2.0'),
                           ('ssl_3_0_cipher_suites', 'SSL 3.0'),
                           ('tls_1_0_cipher_suites', 'TLS 1.0'),
                           ('tls_1_1_cipher_suites', 'TLS 1.1')):
            r = res(key)
            if r and r.get('is_tls_version_supported'):
                L.append('SSLYZE [MEDIUM] %s supported (%d cipher suites مقبولة)'
                         % (label, len(r.get('accepted_cipher_suites') or [])))
        modern = [lbl for key, lbl in (('tls_1_2_cipher_suites', 'TLS 1.2'),
                                       ('tls_1_3_cipher_suites', 'TLS 1.3'))
                  if (res(key) or {}).get('is_tls_version_supported')]
        if (res('heartbleed') or {}).get('is_vulnerable_to_heartbleed'):
            L.append('SSLYZE [HIGH] Heartbleed vulnerable')
        rb = (res('robot') or {}).get('robot_result') or ''
        # واعي بالنفي: NOT_VULNERABLE_* قيم سليمة — الخطر بس اللي بيبدأ بـ VULNERABLE_
        if rb.startswith('VULNERABLE'):
            L.append('SSLYZE [HIGH] ROBOT attack: %s' % rb)
        if (res('openssl_ccs_injection') or {}).get('is_vulnerable_to_ccs_injection'):
            L.append('SSLYZE [HIGH] OpenSSL CCS injection vulnerable')
        if (res('tls_compression') or {}).get('supports_compression'):
            L.append('SSLYZE [MEDIUM] TLS compression enabled (CRIME risk)')
        ci = res('certificate_info') or {}
        for dep in (ci.get('certificate_deployments') or [])[:1]:
            chain = dep.get('received_certificate_chain') or []
            if chain:
                leaf = chain[0]
                subj = ((leaf.get('subject') or {}).get('rfc4514_string') or '')[:80]
                L.append('SSLYZE cert %s | صالحة لحد %s' % (subj, leaf.get('not_valid_after') or '?'))
        if modern:
            L.append('SSLYZE بروتوكولات حديثة مدعومة: %s' % ', '.join(modern))
    if not L:
        L.append('SSLYZE مفيش ملاحظات TLS إضافية')
    return _wlines(out_path, L)


def convert_corsy(json_path, out_path):
    """Corsy -o JSON (موثق من مصدر الأداة): {url: {class, description,
    severity, exploitation, 'acao header', 'acac header'}}"""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['CORSY مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for url in sorted(j):
        info = j[url] or {}
        sev = (info.get('severity') or 'info').lower()
        L.append('CORSY [%s] %s on %s (ACAO: %s, credentials: %s)' % (
            sev, info.get('class') or '', url,
            info.get('acao header'), info.get('acac header')))
    if not L:
        L.append('CORSY مفيش إعدادات CORS غلط مكتشفة')
    return _wlines(out_path, L)


def convert_arjun(json_path, out_path):
    """Arjun -o JSON: {url: {method, params: [...]}}"""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['ARJUN مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for url in sorted(j):
        params = (j[url] or {}).get('params') or []
        if params:
            L.append('ARJUN %s params: %s' % (url, ', '.join(params[:20])))
    if not L:
        L.append('ARJUN مفيش باراميترات مخفية مكتشفة')
    return _wlines(out_path, L)


def convert_cmseek(json_path, out_path):
    """CMSeeK cms.json: {cms_id, cms_name, cms_url, detection_param, url,
    wp_version, ...}"""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['CMSEEK مفيش مخرجات JSON صالحة'])
        return False
    name = (j.get('cms_name') or '').strip()
    L = []
    if name and name.lower() not in ('unknown', 'none', ''):
        ver = j.get('wp_version') or j.get('cms_version') or j.get('version') or ''
        L.append('CMSEEK %s %s via %s' % (name, ver, j.get('detection_param') or 'fingerprint'))
        if j.get('url'):
            L.append('CMSEEK url %s' % j['url'])
    else:
        L.append('CMSEEK مفيش CMS معروف مكتشف')
    return _wlines(out_path, L)


def convert_graphqlcop(json_path, out_path):
    """graphql-cop -o json: قائمة فحوصات تدقيق [{result, title, description,
    impact, severity}] — result=true بس هي النتائج (اتأكد بتشغيل حقيقي)."""
    j = _load_json(json_path)
    if not isinstance(j, list):
        _wlines(out_path, ['GQLCOP مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for e in j:
        if isinstance(e, dict) and e.get('result') is True:
            L.append('GQLCOP [%s] %s — %s' % (
                (e.get('severity') or 'INFO'), e.get('title') or '',
                (e.get('description') or '')[:110]))
    if not L:
        L.append('GQLCOP مفيش ملاحظات تدقيق GraphQL (كل الفحوصات سلبية)')
    return _wlines(out_path, L)


def convert_dnsrecon(json_path, out_path):
    """dnsrecon -j: قائمة سجلات [{type, name, address/target/exchange/
    strings/mname}] + {type: info, zone_transfer: success/failed} —
    الصيغة موثقة من كود dnsrecon نفسه."""
    j = _load_json(json_path)
    if not isinstance(j, list):
        _wlines(out_path, ['DNSREC مفيش مخرجات JSON صالحة'])
        return False
    L = []
    counts = {}
    recs = []
    for r in j:
        if not isinstance(r, dict):
            continue
        t = r.get('type')
        if t == 'info':
            if r.get('zone_transfer') == 'success':
                L.append('DNSREC AXFR-SUCCESS zone transfer ناجح من %s' % (r.get('ns_server') or ''))
            continue
        if not t or t == 'ScanInfo':
            continue
        counts[t] = counts.get(t, 0) + 1
        detail = r.get('address') or r.get('target') or r.get('exchange') \
            or r.get('strings') or r.get('mname') or ''
        recs.append('DNSREC %s %s %s' % (t, r.get('name') or '', str(detail)[:80]))
    if counts:
        L.append('DNSREC counts ' + ' '.join('%s=%d' % (k, counts[k]) for k in sorted(counts)))
    L += recs[:60]
    if not L:
        L.append('DNSREC مفيش سجلات DNS إضافية')
    return _wlines(out_path, L)


def convert_harvester(json_path, out_path):
    """theHarvester -f JSON (موثق من كاتب JSON في المصدر): {hosts: [],
    emails: [], ips: [], asns: [], ...}"""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['HARVEST مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for h in (j.get('hosts') or [])[:80]:
        L.append('HARVEST host %s' % str(h).split(':')[0])
    for e in (j.get('emails') or [])[:30]:
        L.append('HARVEST email %s' % e)
    for a in (j.get('asns') or [])[:10]:
        L.append('HARVEST asn %s' % a)
    if not L:
        L.append('HARVEST مفيش نتائج من المصادر السلبية')
    return _wlines(out_path, L)


def convert_dnstwist(json_path, out_path):
    """dnstwist --format json: [{domain, fuzzer, dns_a: [...]}] — القيمة اللي
    بتبدأ بـ ! معناها فشل تحليل (مش مسجل فعلياً)."""
    j = _load_json(json_path)
    if not isinstance(j, list):
        _wlines(out_path, ['TWIST مفيش مخرجات JSON صالحة'])
        return False
    L = []
    registered = []
    for e in j:
        if not isinstance(e, dict) or e.get('fuzzer') == '*original':
            continue
        ips = [x for x in (e.get('dns_a') or []) if x and not str(x).startswith('!')]
        if ips:
            registered.append('TWIST registered %s (%s) resolves %s'
                              % (e.get('domain'), e.get('fuzzer'), ips[0]))
    L.append('TWIST total %d permutations | registered %d' % (len(j), len(registered)))
    L += registered[:40]
    return _wlines(out_path, L)


def convert_checkdmarc(json_path, out_path):
    """checkdmarc (JSON افتراضي في v5): {spf: {record, valid, error},
    dmarc: {record, valid, tags: {p: {value}}}, mta_sts, smtp_tls_reporting,
    dnssec, mx} — بنفرق بين «مفيش سجل» و«الفحص اتعذر» بصراحة."""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['MAILSEC مفيش مخرجات JSON صالحة'])
        return False
    L = []

    def sec(name):
        return j.get(name) or {}

    spf = sec('spf')
    if spf.get('error'):
        L.append('MAILSEC SPF check-error — الفحص اتعذر (DNS)')
    elif spf.get('record'):
        L.append('MAILSEC SPF valid: %s' % str(spf['record'])[:90])
    else:
        L.append('MAILSEC SPF missing')
    dm = sec('dmarc')
    if dm.get('error'):
        L.append('MAILSEC DMARC check-error — الفحص اتعذر (DNS)')
    elif dm.get('record'):
        pol = ((dm.get('tags') or {}).get('p') or {}).get('value') or ''
        if pol == 'none':
            L.append('MAILSEC DMARC policy none (مراقبة بس — مش بيمنع الانتحال)')
        else:
            L.append('MAILSEC DMARC policy %s' % (pol or 'موجود'))
    else:
        L.append('MAILSEC DMARC missing')
    mts = sec('mta_sts')
    if mts.get('error'):
        L.append('MAILSEC MTA-STS check-error — الفحص اتعذر (DNS)')
    elif mts.get('valid'):
        L.append('MAILSEC MTA-STS valid')
    else:
        L.append('MAILSEC MTA-STS missing')
    tr = sec('smtp_tls_reporting')
    if not tr.get('error') and not tr.get('valid'):
        L.append('MAILSEC TLS-RPT missing')
    L.append('MAILSEC DNSSEC %s' % ('on' if j.get('dnssec') else 'off'))
    mxn = len((sec('mx').get('hosts') or []))
    if mxn:
        L.append('MAILSEC MX hosts: %d' % mxn)
    return _wlines(out_path, L)


def convert_bandit(json_path, out_path):
    """Bandit -f json: {results: [{issue_severity, issue_confidence, test_id,
    test_name, filename, line_number, issue_text}]}"""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['BANDIT مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for r in (j.get('results') or [])[:80]:
        L.append('BANDIT %s %s %s | %s:%s | %s' % (
            r.get('issue_severity') or '', r.get('test_id') or '',
            r.get('test_name') or '', r.get('filename') or '',
            r.get('line_number') or '', (r.get('issue_text') or '')[:90]))
    if not L:
        L.append('BANDIT مفيش ملاحظات كود بايثون')
    return _wlines(out_path, L)


def convert_pipaudit(json_path, out_path):
    """pip-audit --format json: {dependencies: [{name, version, vulns:
    [{id, fix_versions, description}]}]} — بندمج التكرار (نفس الثغرة بأسماء
    بديلة بتتكرر في المخرجات)."""
    j = _load_json(json_path)
    if not isinstance(j, dict):
        _wlines(out_path, ['PIPAUDIT مفيش مخرجات JSON صالحة'])
        return False
    L = []
    seen = set()
    for d in (j.get('dependencies') or []):
        for v in (d.get('vulns') or []):
            key = (d.get('name'), v.get('id'))
            if key in seen:
                continue
            seen.add(key)
            L.append('PIPAUDIT %s %s | %s | fix %s' % (
                d.get('name') or '', d.get('version') or '', v.get('id') or '',
                ','.join(v.get('fix_versions') or []) or '-'))
    if not L:
        L.append('PIPAUDIT مفيش ثغرات معروفة في اعتماديات بايثون')
    return _wlines(out_path, L[:80])


def convert_trufflehog(jsonl_path, out_path):
    """TruffleHog --json: سطر JSON لكل نتيجة {DetectorName, Verified,
    SourceMetadata: {Data: {Git|Filesystem: {file}}}} — بنعد الأنواع والملفات
    بس. حقل Raw مش بيتقري ولا بيعدي من هنا أبداً."""
    counts = {}
    files = {}
    verified = {}
    total = 0
    try:
        fh = open(jsonl_path, encoding='utf-8', errors='replace')
    except Exception:
        _wlines(out_path, ['TRUFFLE مفيش مخرجات صالحة'])
        return False
    for line in fh:
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        det = j.get('DetectorName')
        if not det:
            continue
        total += 1
        counts[det] = counts.get(det, 0) + 1
        data = ((j.get('SourceMetadata') or {}).get('Data') or {})
        f = ''
        for kind in ('Git', 'Filesystem'):
            if isinstance(data.get(kind), dict):
                f = data[kind].get('file') or ''
        files.setdefault(det, set()).add(f)
        if j.get('Verified'):
            verified[det] = verified.get(det, 0) + 1
    L = ['TRUFFLE total %d' % total]
    for det in sorted(counts):
        L.append('TRUFFLE %s x%d في %d ملف (verified %d)'
                 % (det, counts[det], len(files[det]), verified.get(det, 0)))
    return _wlines(out_path, L)


def convert_hadolint(json_path, out_path):
    """Hadolint --format json: [{code, level, file, line, message}]"""
    j = _load_json(json_path)
    if not isinstance(j, list):
        _wlines(out_path, ['HADOLINT مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for r in j[:60]:
        L.append('HADOLINT %s %s | %s:%s | %s' % (
            r.get('code') or '', r.get('level') or '', r.get('file') or '',
            r.get('line') or '', (r.get('message') or '')[:90]))
    if not L:
        L.append('HADOLINT مفيش ملاحظات على ملفات Dockerfile')
    return _wlines(out_path, L)


def convert_checkov(json_path, out_path):
    """Checkov --output json: كتلة أو قائمة كتل [{check_type, results:
    {failed_checks: [{check_id, check_name, file_path, resource}]}}]"""
    j = _load_json(json_path)
    if j is None:
        _wlines(out_path, ['CHECKOV مفيش مخرجات JSON صالحة'])
        return False
    blocks = j if isinstance(j, list) else [j]
    L = []
    for b in blocks:
        if not isinstance(b, dict):
            continue
        for c in ((b.get('results') or {}).get('failed_checks') or [])[:60]:
            L.append('CHECKOV %s | %s | %s %s' % (
                c.get('check_id') or '', (c.get('check_name') or '')[:80],
                c.get('file_path') or '', c.get('resource') or ''))
    if not L:
        L.append('CHECKOV مفيش إعدادات بنية تحتية غلط مكتشفة')
    return _wlines(out_path, L[:80])


def convert_shellcheck(json_path, out_path):
    """ShellCheck --format json: [{level, code, message, file, line}]"""
    j = _load_json(json_path)
    if not isinstance(j, list):
        _wlines(out_path, ['SHELLCHECK مفيش مخرجات JSON صالحة'])
        return False
    L = []
    for r in j[:60]:
        L.append('SHELLCHECK %s SC%s | %s:%s | %s' % (
            r.get('level') or '', r.get('code') or '', r.get('file') or '',
            r.get('line') or '', (r.get('message') or '')[:90]))
    if not L:
        L.append('SHELLCHECK مفيش ملاحظات على سكربتات الشل')
    return _wlines(out_path, L)


def convert_secretfinder(txt_path, out_path):
    """SecretFinder -o cli (نص): سطور '<pattern>\\t->\\t<value>' تحت سطر
    '[ + ] URL: <file>' — التحويل بيستخرج نوع النمط والملف والعدد بس،
    والقيم نفسها بتتساب بره أي ملف نتائج (زي Gitleaks بالظبط)."""
    try:
        raw = open(txt_path, encoding='utf-8', errors='replace').read()
    except Exception:
        _wlines(out_path, ['SECFIND مفيش مخرجات صالحة'])
        return False
    counts = {}
    cur = ''
    for line in raw.splitlines():
        ls = line.strip()
        m = re.search(r'URL:\s*(\S+)', ls)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r'^([A-Za-z0-9_]{3,40})\s*->\s*\S', ls)
        if m:
            key = (m.group(1), cur)
            counts[key] = counts.get(key, 0) + 1
    L = []
    for (pat, f) in sorted(counts):
        L.append('SECFIND %s in %s x%d' % (pat, f, counts[(pat, f)]))
    if not L:
        L.append('SECFIND مفيش أنماط أسرار في ملفات JS المفحوصة')
    return _wlines(out_path, L)


# ------------------------------------------------------- محوّلات v4 -------
_SEV_WORD = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'info'}


def _sarif_converter(prefix):
    """محوّل SARIF عام (CodeQL/OpenGrep/gosec/Kingfisher/Titus/Zizmor بـ
    --format sarif): runs[].results[] → سطور '<PREFIX> [<sev>] rule file:line'.
    القيم الحساسة مش بتتقرأ أصلاً — ruleId والمكان بس."""
    def conv(json_path, out_path):
        j = _load_json(json_path)
        L = []
        if isinstance(j, dict):
            for run in (j.get('runs') or []):
                for r in (run.get('results') or []):
                    rule = r.get('ruleId') or 'unknown-rule'
                    sev = _SEV_WORD.get((r.get('level') or 'warning').lower(), 'medium')
                    locs = r.get('locations') or []
                    uri, line = '', 0
                    if locs:
                        phys = (locs[0].get('physicalLocation') or {})
                        uri = (phys.get('artifactLocation') or {}).get('uri', '')
                        line = (phys.get('region') or {}).get('startLine', 0)
                    L.append('%s [%s] %s %s:%s' % (prefix, sev, rule, uri, line))
        if not L:
            L.append('%s مفيش نتائج SARIF' % prefix)
        return _wlines(out_path, L[:120])
    return conv


def _aggregate_secrets(prefix):
    """تجميع أدوات الأسرار (Gitleaks-schema): أسماء قواعد وعدد وملفات بس —
    حقل Secret/Match مش بيعدي من هنا أبداً (زي convert_gitleaks بالظبط)."""
    def conv(json_path, out_path):
        j = _load_json(json_path)
        counts, files, total = {}, {}, 0
        for item in (j if isinstance(j, list) else []):
            total += 1
            rule = item.get('RuleID') or item.get('rule_id') or 'unknown'
            counts[rule] = counts.get(rule, 0) + 1
            files.setdefault(rule, set()).add(item.get('File') or item.get('file') or '')
        L = ['%s total %d' % (prefix, total)]
        for rule in sorted(counts):
            L.append('%s %s x%d في %d ملف' % (prefix, rule, counts[rule], len(files[rule])))
        open(out_path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
        return total > 0 or isinstance(j, list)
    return conv


def convert_kingfisher(json_path, out_path):
    """Kingfisher --format json (مع --no-validate دايماً): ملف فيه سطور INFO
    وبعده JSON {"findings":[...]} — بنجمع rule id والملف بس، والقيم المتخزنة
    في الـ finding مش بتتقرأ ولا بتتكتب."""
    try:
        raw = open(json_path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    j = None
    for line in raw.splitlines():
        ls = line.strip()
        if ls.startswith('{"findings"'):
            try:
                cand = json.loads(ls)
            except Exception:
                cand = None
            # Kingfisher بيطبع سطرين JSON: تفصيلي (findings قائمة) وملخص
            # (findings رقم) — بناخد اللي قايمته حقيقية بس
            if isinstance(cand, dict) and isinstance(cand.get('findings'), list):
                j = cand
    counts, files, total = {}, {}, 0
    if isinstance(j, dict):
        for f in (j.get('findings') or []):
            total += 1
            rule = ((f.get('rule') or {}).get('id') or (f.get('rule') or {}).get('name')
                    or f.get('rule_id') or 'unknown')
            counts[rule] = counts.get(rule, 0) + 1
            loc = f.get('location') or f.get('path') or ''
            if isinstance(loc, dict):
                loc = loc.get('path') or loc.get('file') or ''
            files.setdefault(rule, set()).add(str(loc))
    L = ['KINGFISH total %d' % total]
    for rule in sorted(counts):
        L.append('KINGFISH %s x%d في %d ملف' % (rule, counts[rule], len(files[rule])))
    return _wlines(out_path, L)


def convert_zizmor(json_path, out_path):
    """Zizmor --format json: قائمة findings فيها ident/severity/locations."""
    j = _load_json(json_path)
    L = []
    for f in (j if isinstance(j, list) else []):
        ident = f.get('ident') or 'unknown'
        sev = (f.get('severity') or 'medium').lower()
        locs = f.get('locations') or []
        path = ''
        if locs:
            sym = locs[0].get('symbolic') or {}
            path = (sym.get('annotation') or '') or str(locs[0].get('concrete', {}).get('location', ''))
        L.append('ZIZMOR [%s] %s %s' % (sev, ident, path)[:150])
    if not L:
        L.append('ZIZMOR مفيش ملاحظات على GitHub Actions')
    return _wlines(out_path, L[:80])


def convert_flawfinder(csv_path, out_path):
    """Flawfinder --csv: Level/File/Line/Category/Name — المستوى 0..5 بيتحول
    لكلمة خطورة عشان cvss_from_text يلقطها."""
    import csv as _csv
    L = []
    try:
        with open(csv_path, encoding='utf-8', errors='replace', newline='') as fh:
            for row in _csv.DictReader(fh):
                try:
                    lvl = int(row.get('Level') or 0)
                except Exception:
                    lvl = 0
                sev = 'high' if lvl >= 4 else 'medium' if lvl == 3 else 'low' if lvl >= 1 else 'info'
                L.append('FLAWF [%s] %s %s:%s' % (
                    sev, row.get('Name') or row.get('Category') or 'flaw',
                    row.get('File') or '', row.get('Line') or ''))
    except Exception:
        pass
    if not L:
        L.append('FLAWF مفيش ملاحظات')
    return _wlines(out_path, L[:80])


def convert_whispers(path, out_path):
    """Whispers: سطر JSON array فيه {key, file, line, rule_id} — حقل value
    مش بيعدي من هنا أبداً؛ تجميع بالأسماء والعدد بس زي Gitleaks."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    items = []
    for line in raw.splitlines():
        ls = line.strip()
        if ls.startswith('[{'):
            try:
                items = json.loads(ls)
            except Exception:
                items = []
    counts, total = {}, 0
    for it in (items if isinstance(items, list) else []):
        total += 1
        rule = it.get('rule_id') or it.get('key') or 'unknown'
        counts[rule] = counts.get(rule, 0) + 1
    L = ['WHISP total %d' % total]
    for rule in sorted(counts):
        L.append('WHISP %s x%d' % (rule, counts[rule]))
    return _wlines(out_path, L)


def convert_parliament(path, out_path):
    """Parliament (وضع --string لكل ملف سياسة): سطور
    '<SEV> - <title> - ... - [<actions>] - {...}' → PARL [sev] title (actions)."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    L = []
    for line in raw.splitlines():
        m = re.match(r'^(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s+-\s+(.+?)\s+-\s+', line.strip())
        if m:
            sev = m.group(1).lower()
            acts = ''
            ma = re.search(r"\[([^\]]{0,90})\]", line)
            if ma:
                acts = ' (%s)' % ma.group(1)
            L.append('PARL [%s] %s%s' % (sev, m.group(2).strip(), acts)[:170])
    if not L:
        L.append('PARL مفيش ملاحظات على سياسات IAM')
    return _wlines(out_path, L[:60])


def convert_cloudsplaining(json_path, out_path):
    """Cloudsplaining iam-findings: أقسام سياسات، وكل سياسة فيها مفاتيح مخاطر
    (PrivilegeEscalation و DataExfiltration و...) بقيم {severity,...}."""
    j = _load_json(json_path)
    risks = ('PrivilegeEscalation', 'DataExfiltration', 'ResourceExposure',
             'ServiceWildcard', 'CredentialsExposure', 'AssumeRole')
    L = []
    if isinstance(j, dict):
        for section in ('customer_managed_policies', 'inline_policies',
                        'aws_managed_policies', 'groups', 'users', 'roles'):
            entries = j.get(section) or {}
            if not isinstance(entries, dict):
                continue
            for pid, pol in entries.items():
                if not isinstance(pol, dict):
                    continue
                for rk in risks:
                    v = pol.get(rk)
                    if v:
                        sev = (v.get('severity') if isinstance(v, dict) else '') or 'high'
                        L.append('IAM %s [%s] policy %s' % (rk, str(sev).lower(), pid)[:150])
    if not L:
        L.append('IAM مفيش مخاطر صلاحيات مكتشفة')
    return _wlines(out_path, L[:60])


def convert_vacuum(json_path, out_path):
    """Vacuum lint --format json: قائمة violations {code, path, severity}
    (0=error 1=warn 2=info 3=hint) → VAC [sev] code path."""
    j = _load_json(json_path)
    sevmap = {0: 'medium', 1: 'low', 2: 'info', 3: 'info'}
    L = []
    for v in (j if isinstance(j, list) else []):
        sev = sevmap.get(v.get('severity'), 'low')
        pth = '/'.join(str(x) for x in (v.get('path') or [])[-3:])
        L.append('VAC [%s] %s %s' % (sev, v.get('code') or 'rule', pth)[:160])
    if not L:
        L.append('VAC مخطط OpenAPI نضيف من ملاحظات الـ lint')
    return _wlines(out_path, L[:60])


def convert_syft(json_path, out_path):
    """Syft SBOM (syft-json): جرد مكونات — معلومة مخزون بس، مش ثغرات."""
    j = _load_json(json_path)
    arts = (j.get('artifacts') if isinstance(j, dict) else None) or []
    eco = {}
    for a in arts:
        t = a.get('type') or 'unknown'
        eco[t] = eco.get(t, 0) + 1
    summ = ', '.join('%s:%d' % (k, eco[k]) for k in sorted(eco))
    L = ['SYFT packages %d (%s)' % (len(arts), summ)]
    return _wlines(out_path, L)


def convert_conftest(json_path, out_path):
    """Conftest test --output json: [{filename, failures: [{msg}]}]."""
    j = _load_json(json_path)
    L = []
    for item in (j if isinstance(j, list) else []):
        for f in (item.get('failures') or []):
            L.append('CONFTEST [medium] %s: %s' % (
                item.get('filename') or '', (f.get('msg') or '')[:110])[:170])
    if not L:
        L.append('CONFTEST السياسات عدت من غير مخالفات')
    return _wlines(out_path, L[:60])


def _json_after_noise(path):
    """يقرأ JSON بيبدأ بعد سطور لوج (terrascan/cfn-guard بيطبعوا قبل الـ JSON)."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        return None
    i = raw.find('{')
    if i < 0:
        return None
    try:
        return json.loads(raw[i:])
    except Exception:
        return None


def convert_terrascan(path, out_path):
    """Terrascan scan --output json: {results: {violations: [...]}}."""
    j = _json_after_noise(path)
    L = []
    viols = ((j or {}).get('results') or {}).get('violations') or []
    for v in viols:
        sev = (v.get('severity') or 'low').lower()
        L.append('TERRA [%s] %s %s:%s' % (
            sev, v.get('rule_name') or 'rule', v.get('file') or '',
            v.get('line') or '')[:170])
    if not L:
        L.append('TERRA مفيش مخالفات IaC')
    return _wlines(out_path, L[:80])


def convert_polaris(json_path, out_path):
    """Polaris audit --format json: Results[] فيها Results{checkId:{Success,
    Message}} — المخالفات بس (Success=false)."""
    j = _load_json(json_path)
    L = []
    for res in ((j or {}).get('Results') or []):
        checks = res.get('Results') or {}
        for cid, chk in checks.items():
            if isinstance(chk, dict) and chk.get('Success') is False:
                L.append('POLARIS [medium] %s %s/%s: %s' % (
                    cid, res.get('Kind') or '', res.get('Name') or '',
                    (chk.get('Message') or '')[:80])[:180])
    if not L:
        L.append('POLARIS إعدادات Kubernetes عدت الفحص')
    return _wlines(out_path, L[:60])


def convert_kubeaudit(path, out_path):
    """Kubeaudit (نص): كتل '-- [level] Name' وبعدها 'Message: ...' و
    'Container: x' → KUBEAUDIT [level] Name: msg."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    raw = strip_ansi(raw)
    L = []
    for block in re.split(r'\n--\s+', raw):
        m = re.match(r'\[(error|warn|info)\]\s+(\S+)\s+Message:\s*(.+)', block.strip(), re.S)
        if m:
            lvl = {'error': 'medium', 'warn': 'low', 'info': 'info'}[m.group(1)]
            msg = re.sub(r'\s+', ' ', m.group(3)).strip()
            msg = re.split(r'\s+Metadata:', msg)[0]
            L.append('KUBEAUDIT [%s] %s: %s' % (lvl, m.group(2), msg[:110])[:180])
    if not L:
        L.append('KUBEAUDIT مفيش ملاحظات')
    return _wlines(out_path, L[:60])


def convert_cfnguard(path, out_path):
    """cfn-guard validate --output-format JSON: {status, not_compliant:
    [{Rule: {name}}]} بعد سطرين نص."""
    j = _json_after_noise(path)
    L = []
    for item in ((j or {}).get('not_compliant') or []):
        rule = ((item.get('Rule') or {}).get('name')) or 'rule'
        L.append('CFNG [medium] %s FAIL' % rule)
    if not L:
        L.append('CFNG قوالب CloudFormation عدت القواعد')
    return _wlines(out_path, L[:40])


def convert_grype(json_path, out_path):
    """Grype --output json: {matches: [{vulnerability, artifact}]}."""
    j = _load_json(json_path)
    L = []
    for m in ((j or {}).get('matches') or []):
        v = m.get('vulnerability') or {}
        a = m.get('artifact') or {}
        sev = (v.get('severity') or 'low').lower()
        locs = a.get('locations') or []
        path = (locs[0].get('path') if locs else '') or ''
        L.append('GRYPE [%s] %s in %s@%s (%s)' % (
            sev, v.get('id') or 'CVE', a.get('name') or '?',
            a.get('version') or '?', path)[:180])
    if not L:
        L.append('GRYPE مفيش ثغرات معروفة في المكونات')
    return _wlines(out_path, L[:100])


def convert_scorecard(json_path, out_path):
    """OpenSSF Scorecard --format json: {score, checks: [{name, score,
    reason}]} — بنعرض الفحوصات الضعيفة (≤7) بس + الدرجة الكلية."""
    j = _load_json(json_path)
    L = []
    if isinstance(j, dict):
        L.append('SCORE aggregate %.1f/10' % float(j.get('score') or 0))
        for c in (j.get('checks') or []):
            try:
                sc = float(c.get('score'))
            except Exception:
                continue
            if sc <= 7:
                L.append('SCORE [low] %s %.0f/10: %s' % (
                    c.get('name') or '', sc, (c.get('reason') or '')[:90])[:180])
    if not L:
        L.append('SCORE مفيش بيانات Scorecard')
    return _wlines(out_path, L[:40])


def convert_trustymail(json_path, out_path):
    """Trustymail --json: قائمة دومينات فيها حقول SPF/DMARC/STARTTLS —
    بنطلع سطور MAILSEC بنفس صياغة v3 عشان الشروحات تلقطها."""
    j = _load_json(json_path)
    L = []
    for d in (j if isinstance(j, list) else []):
        dom = d.get('Domain') or ''
        if d.get('Valid SPF') is False or not d.get('SPF Record'):
            L.append('MAILSEC spf missing or invalid (%s, trustymail)' % dom)
        if not d.get('DMARC Record'):
            L.append('MAILSEC dmarc missing (%s, trustymail)' % dom)
        elif str(d.get('DMARC Policy') or '').lower() == 'none':
            L.append('MAILSEC dmarc policy none (%s, trustymail)' % dom)
        if d.get('Domain Supports SMTP') and d.get('Domain Supports STARTTLS') is False:
            L.append('MAILSEC starttls missing on mail servers (%s, trustymail)' % dom)
        if d.get('Live') is False:
            L.append('MAILSEC trustymail: %s مش بيرد على الويب (live=false)' % dom)
    if not L:
        L.append('MAILSEC trustymail: أساسيات البريد سليمة')
    return _wlines(out_path, L[:30])


def convert_exiftool(json_path, out_path):
    """ExifTool -j -G: قائمة ملفات بمفاتيح مجمعة — GPS أو مؤلف/برنامج بس
    اللي بيتحولوا لنتائج (بيانات وصفية ممكن تكشف مكان/هوية)."""
    j = _load_json(json_path)
    L = []
    for f in (j if isinstance(j, list) else []):
        src = f.get('SourceFile') or ''
        gps = [k for k in f if k.startswith('GPS:') and 'GPSVersion' not in k]
        if gps:
            L.append('EXIF [low] %s: بيانات GPS موجودة (%s)' % (src, gps[0].split(':')[-1]))
        ident = [k for k in f if k.split(':')[-1] in
                 ('Artist', 'Author', 'Creator', 'Software', 'Make', 'Model', 'HostComputer')]
        if ident:
            L.append('EXIF [info] %s: بيانات تعريفية (%s)' % (
                src, ', '.join(k.split(':')[-1] for k in ident[:4])))
    if not L:
        L.append('EXIF مفيش بيانات وصفية حساسة')
    return _wlines(out_path, L[:40])


def convert_capa(json_path, out_path):
    """capa -j: {rules: {name: {meta: {namespace}, matches: {...}}}} —
    القدرات اللي ليها تطابقات بس."""
    j = _load_json(json_path)
    L = []
    for name, r in (((j or {}).get('rules') or {}).items()):
        if r.get('matches'):
            ns = ((r.get('meta') or {}).get('namespace')) or ''
            L.append('CAPA %s (%s)' % (name, ns)[:160])
    if not L:
        L.append('CAPA مفيش قدرات ملفتة')
    return _wlines(out_path, L[:60])


def convert_oletools(path, out_path):
    """مخرجات oleid + msodde (نص): مؤشرات OLE/DDE — سطور فيها Risk عالي أو
    DDE/Macro مكتشفة بتتحول لنتائج من غير أي محتوى من الملف نفسه."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    L = []
    for line in raw.splitlines():
        ls = line.strip()
        m = re.match(r'^(.{3,60}?)\s*\|\s*(.+?)\s*\|\s*(HIGH|MEDIUM)\s*$', ls)
        if m and 'indicator' not in ls.lower():
            L.append('OLE [medium] %s: %s' % (m.group(1).strip(), m.group(2).strip())[:160])
        elif re.search(r'\bDDE\b', ls) and re.search(r'found|detect|link', ls, re.I):
            L.append('OLE [medium] DDE field detected: %s' % ls[:90])
    if not L:
        L.append('OLE مفيش مؤشرات ماكرو/DDE')
    return _wlines(out_path, L[:40])


def convert_zdns(path, out_path):
    """ZDNS (JSONL): {name, results: {TYPE: {status, data: {answers}}}} —
    سطور جرد DNS (CAA/TXT/DMARC) بتثري قسم الاستطلاع."""
    L = []
    try:
        lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
    except Exception:
        lines = []
    for line in lines:
        try:
            j = json.loads(line)
        except Exception:
            continue
        name = j.get('name') or ''
        for typ, res in (j.get('results') or {}).items():
            if (res or {}).get('status') != 'NOERROR':
                continue
            answers = ((res.get('data') or {}).get('answers')) or []
            vals = []
            for a in answers[:3]:
                v = a.get('answer') or a.get('value') or a.get('data') or ''
                if v:
                    vals.append(str(v)[:60])
            if vals:
                L.append('ZDNS %s %s: %s' % (name, typ, ' | '.join(vals))[:170])
    if not L:
        L.append('ZDNS مفيش سجلات إضافية')
    return _wlines(out_path, L[:30])


def convert_asnmap(path, out_path):
    """asnmap -json (JSONL موثقة الصيغة): {input, as_number, as_name,
    as_country, as_range} — جرد ASN/مزود الاستضافة."""
    L = []
    try:
        lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
    except Exception:
        lines = []
    for line in lines:
        try:
            j = json.loads(line)
        except Exception:
            continue
        if j.get('as_number'):
            L.append('ASNMAP %s %s %s (%s) ranges %d' % (
                j.get('input') or '', j.get('as_number'), j.get('as_name') or '',
                j.get('as_country') or '', len(j.get('as_range') or []))[:170])
    if not L:
        L.append('ASNMAP مفيش بيانات ASN')
    return _wlines(out_path, L[:20])


def convert_massdns(path, out_path):
    """massdns -o J (JSONL موثقة الصيغة): {name, status, data:{answers}} —
    بنطلع الأسماء اللي اتحللت فعلياً وعناوينها."""
    L = []
    try:
        lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
    except Exception:
        lines = []
    for line in lines:
        try:
            j = json.loads(line)
        except Exception:
            continue
        if j.get('status') != 'NOERROR':
            continue
        answers = ((j.get('data') or {}).get('answers')) or []
        ips = [str(a.get('data')) for a in answers if a.get('type') in ('A', 'AAAA') and a.get('data')]
        if ips:
            L.append('MASSDNS %s -> %s' % (j.get('name') or '', ', '.join(ips[:3]))[:160])
    return _wlines(out_path, L[:60])


def convert_exposurecheck(path, out_path):
    """مخرجات exposure_check.py (v48) بصيغتها الحقيقية: عناوين
    «🚨 نطاق فرعي متدلّي: <name>» و«🚨 حاوية <S3|GCS|Azure> عامة
    القائمة: <name>» جوه status.txt المشروح. المحوّل بيطلع سطور
    DANGLING/CLOUDLIST القانونية بس (العناوين الموثّقة من المحرك
    نفسه) — جسم الشرح العربي بيتحوّل لشرح summarize الموحد،
    والملاحظات الـ ℹ️ مش نتائج فبتتساب."""
    L = []
    try:
        lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
    except Exception:
        lines = []
    for l in lines:
        ls = l.strip()
        m = re.match(r'^🚨 نطاق فرعي متدلّي: (\S+)$', ls)
        if m:
            L.append('DANGLING %s — CNAME لخدمة خارجية مهجورة والهدف مش بيحل في DNS' % m.group(1))
            continue
        m = re.match(r'^🚨 حاوية (S3|GCS|Azure) عامة القائمة: (\S+)$', ls)
        if m:
            L.append('CLOUDLIST %s %s — قائمة الحاوية عامة لأي حد' % (m.group(1), m.group(2)))
    if not L:
        L.append('EXPOSURECHECK مفيش نطاقات متدلية ولا حاويات عامة')
    return _wlines(out_path, L[:30])


def convert_crtsh(path, out_path):
    """crt.sh JSON (صيغة موثقة): قائمة شهادات فيها name_value و
    common_name — بنستخرج الأسماء الفريدة بس (من غير wildcard) عشان
    تتدمج في subs.txt مع باقي مصادر الاستطلاع (v75). المخرجات أسماء
    خام سطر بسطر — أي فشل/فراغ = ملف فاضي، والـ workflow بيكمل
    بباقي المصادر عادي."""
    names = set()
    try:
        data = json.load(open(path, encoding='utf-8', errors='replace'))
    except Exception:
        data = None
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            for field in ('name_value', 'common_name'):
                for name in str(row.get(field) or '').split('\n'):
                    n = name.strip().lower().lstrip('*.')
                    if n and '.' in n and ' ' not in n:
                        names.add(n)
    return _wlines(out_path, sorted(names)[:2000])


def convert_sherlock(path, out_path):
    """Sherlock stdout: سطور '[+] <Site>: <url>' للحسابات الموجودة."""
    return _osint_lines(path, out_path, 'sherlock',
                        r'^\[\+\]\s+([^:]+):\s+(https?://\S+)')


def _osint_lines(path, out_path, tool, pattern):
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    L = []
    for line in strip_ansi(raw).splitlines():
        m = re.match(pattern, line.strip())
        if m:
            if m.lastindex and m.lastindex >= 2:
                L.append('OSINT %s %s: %s' % (tool, m.group(1).strip(), m.group(2))[:170])
            else:
                L.append('OSINT %s %s' % (tool, m.group(1).strip())[:170])
    if not L:
        L.append('OSINT %s: مفيش حسابات ظاهرة' % tool)
    return _wlines(out_path, L[:60])


def convert_maigret(json_path, out_path):
    """Maigret --json simple: قاموس {site: {status, url, ...}} — المواقع اللي
    حالتها Claimed بس بتتحول لسطور OSINT."""
    j = _load_json(json_path)
    L = []
    if isinstance(j, dict):
        for site, info in j.items():
            if not isinstance(info, dict):
                continue
            url = info.get('url_user') or info.get('url') or ''
            hs = str(info.get('http_status') or '')
            if url and (hs.startswith('2') or 'Claimed' in str(info.get('status') or '')):
                L.append('OSINT maigret %s: %s' % (site, url)[:170])
    if not L:
        L.append('OSINT maigret: مفيش حسابات ظاهرة')
    return _wlines(out_path, L[:60])


def convert_phoneinfoga(path, out_path):
    """PhoneInfoga scan (نص): سطور Country/Carrier/International format —
    جرد معلوماتي عن الرقم، من غير أي بيانات شخصية."""
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    L = []
    for line in strip_ansi(raw).splitlines():
        m = re.match(r'^(Country|Carrier|Line type|International format|Local format|Valid)\s*:\s*(.+)$',
                     line.strip(), re.I)
        if m:
            L.append('OSINT phone %s: %s' % (m.group(1).lower(), m.group(2).strip()[:60])[:150])
    if not L:
        L.append('OSINT phone: مفيش بيانات')
    return _wlines(out_path, L[:15])


def convert_govulncheck(path, out_path):
    """govulncheck -json: تدفق قيم JSON متتالية (مش JSONL سطر-لكل-قيمة؛
    الإصدارات الحديثة بتطبعه مهيأ على أسطر كتير) — بنفك التدفق بـ raw_decode
    وبنجمع رسائل {finding: {osv, trace[0].module}} حسب الثغرة والوحدة."""
    counts = {}
    try:
        raw = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        raw = ''
    dec = json.JSONDecoder()
    idx, n = 0, len(raw)
    while idx < n:
        while idx < n and raw[idx] not in '{[':
            idx += 1
        if idx >= n:
            break
        try:
            j, end = dec.raw_decode(raw, idx)
        except Exception:
            idx += 1
            continue
        idx = end
        if not isinstance(j, dict):
            continue
        f = j.get('finding')
        if not isinstance(f, dict):
            continue
        osv = f.get('osv') or 'GO-?'
        trace = f.get('trace') or []
        mod = ''
        if trace and isinstance(trace[0], dict):
            mod = trace[0].get('module') or ''
        key = (osv, mod)
        counts[key] = counts.get(key, 0) + 1
    # من غير قوس خطورة ثابت: مخرجات govulncheck النصية دي مفيهاش خطورة
    # OSV موثقة لكل نتيجة، وتلبيس الكل [high] كان بيضخم العدّ وبيسحب
    # السطر لشرح wp-vuln (فيه عبارة 'vuln ') قبل v74.
    L = ['GOVULN %s in %s' % (osv, mod) for (osv, mod) in sorted(counts)]
    if not L:
        L.append('GOVULN مفيش ثغرات Go معروفة')
    return _wlines(out_path, L[:60])


def convert_cargoaudit(json_path, out_path):
    """cargo audit --json: {vulnerabilities: {list: [{advisory, package}]}}."""
    j = _load_json(json_path)
    L = []
    for v in (((j or {}).get('vulnerabilities') or {}).get('list') or []):
        adv = v.get('advisory') or {}
        pkg = v.get('package') or {}
        # advisory.cvss في cargo-audit سلسلة متجه (CVSS:3.1/...) مش رقم
        sev = 'high' if adv.get('cvss') else 'medium'
        L.append('CARGO [%s] %s in %s@%s: %s' % (
            sev, adv.get('id') or 'RUSTSEC', pkg.get('name') or '?',
            pkg.get('version') or '?', (adv.get('title') or '')[:70])[:180])
    if not L:
        L.append('CARGO مفيش ثغرات Rust معروفة')
    return _wlines(out_path, L[:60])



def convert_kubescape(json_path, out_path):
    """Kubescape --format json: summaryDetails.controls {id: {name, status}}
    — الـ controls الفاشلة بس."""
    j = _load_json(json_path)
    L = []
    controls = (((j or {}).get('summaryDetails') or {}).get('controls')) or {}
    if isinstance(controls, dict):
        for cid, c in controls.items():
            if isinstance(c, dict) and c.get('status') == 'failed':
                L.append('KUBESCAPE [medium] %s %s' % (cid, c.get('name') or '')[:170])
    if not L:
        L.append('KUBESCAPE مفيش ضوابط فاشلة')
    return _wlines(out_path, L[:60])


def convert_socialanalyzer(json_path, out_path):
    """social-analyzer --output json: {detected: [{link, ...}]}."""
    j = _load_json(json_path)
    L = []
    for d in ((j or {}).get('detected') or []):
        link = d.get('link') or ''
        if link:
            L.append('OSINT social %s' % link[:150])
    if not L:
        L.append('OSINT social: مفيش حسابات ظاهرة')
    return _wlines(out_path, L[:60])


def convert_wpprobe(json_path, out_path):
    """WPProbe scan -o json: [{url, plugins: {name: {version, ...}},
    themes: {...}}] — مكونات ووردبريس بإصداراتها."""
    j = _load_json(json_path)
    L = []
    for site in (j if isinstance(j, list) else []):
        for kind in ('plugins', 'themes'):
            comps = site.get(kind) or {}
            if isinstance(comps, dict):
                for name, info in comps.items():
                    ver = (info.get('version') if isinstance(info, dict) else '') or ''
                    L.append('WPPROBE %s %s %s' % (kind[:-1], name, ver)[:160])
    if not L:
        L.append('WPPROBE مفيش مكونات ووردبريس مكتشفة')
    return _wlines(out_path, L[:60])


# ------------------------------------------------------- مستخرجات v4 -------

CONVERTERS = {
    'wapiti': convert_wapiti,
    'dalfox': convert_dalfox,
    'schemathesis': convert_schemathesis,
    'semgrep': convert_semgrep,
    'gitleaks': convert_gitleaks,
    'trivy': convert_trivy,
    'osv': convert_osv,
    'retire': convert_retire,
    'sslyze': convert_sslyze,
    'corsy': convert_corsy,
    'arjun': convert_arjun,
    'cmseek': convert_cmseek,
    'graphqlcop': convert_graphqlcop,
    'dnsrecon': convert_dnsrecon,
    'harvester': convert_harvester,
    'dnstwist': convert_dnstwist,
    'checkdmarc': convert_checkdmarc,
    'bandit': convert_bandit,
    'pipaudit': convert_pipaudit,
    'trufflehog': convert_trufflehog,
    'hadolint': convert_hadolint,
    'checkov': convert_checkov,
    'shellcheck': convert_shellcheck,
    'secretfinder': convert_secretfinder,
    # v4
    'codeql': _sarif_converter('CODEQL'),
    'opengrep': _sarif_converter('OPENGREP'),
    'gosec': _sarif_converter('GOSEC'),
    'titus': _sarif_converter('TITUS'),
    'betterleaks': _aggregate_secrets('BETTERLEAKS'),
    'kingfisher': convert_kingfisher,
    'zizmor': convert_zizmor,
    'flawfinder': convert_flawfinder,
    'whispers': convert_whispers,
    'parliament': convert_parliament,
    'cloudsplaining': convert_cloudsplaining,
    'vacuum': convert_vacuum,
    'syft': convert_syft,
    'conftest': convert_conftest,
    'terrascan': convert_terrascan,
    'polaris': convert_polaris,
    'kubeaudit': convert_kubeaudit,
    'cfnguard': convert_cfnguard,
    'grype': convert_grype,
    'scorecard': convert_scorecard,
    'trustymail': convert_trustymail,
    'exiftool': convert_exiftool,
    'capa': convert_capa,
    'oletools': convert_oletools,
    'zdns': convert_zdns,
    'asnmap': convert_asnmap,
    'massdns': convert_massdns,
    'crtsh': convert_crtsh,
    'exposurecheck': convert_exposurecheck,
    'sherlock': convert_sherlock,
    'maigret': convert_maigret,
    'phoneinfoga': convert_phoneinfoga,
    'govulncheck': convert_govulncheck,
    'cargoaudit': convert_cargoaudit,
    'kubescape': convert_kubescape,
    'socialanalyzer': convert_socialanalyzer,
    'wpprobe': convert_wpprobe,
}


# ------------------------------------------------------------- الاستخراج ----
def sec_split(text, tool):
    """تقسيم تقرير الـ full لأقسام === tool === ."""
    parts = re.split(r'^=== (\w+) ===\s*$', text, flags=re.M)
    if len(parts) == 1:
        return [(tool, text)]
    out = []
    it = iter(parts[1:])
    for nm, bd in zip(it, it):
        out.append((nm, bd))
    return out


def grab_nmap(body):
    return [l.strip()[:140] for l in body.splitlines() if re.match(r'^\d+/(tcp|udp)\s+open', l.strip())]


def grab_rustscan(body):
    """RustScan بصيغة greppable الموثقة: host -> [22,80,443] — أو سطور Open."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        m = re.match(r'^(\S+)\s*->\s*\[([0-9, ]+)\]', ls)
        if m:
            for p in m.group(2).split(','):
                p = p.strip()
                if p.isdigit():
                    res.append('بورت %s مفتوح (RustScan)' % p)
            continue
        m = re.match(r'^Open\s+\S+?:(\d{1,5})\b', ls)
        if m:
            res.append('بورت %s مفتوح (RustScan)' % m.group(1))
    return res[:100]


def grab_nuclei(body):
    res = []
    for l in body.splitlines():
        m = re.match(r'^\[([^\]]+)\]\s*\[[^\]]*\]\s*\[(critical|high|medium|low|info)\]\s*(\S+)?(\s+\[)?', l.strip(), re.I)
        if m:
            line = '[%s] %s %s' % (m.group(2), m.group(1), m.group(3) or '')
            if m.group(4):
                # v80.5 (إغلاق P1): سطر nuclei الخام شكله
                # [قالب] [بروتوكول] [شدة] هدف [بيانات مستخرجة] —
                # الحقل الأخير دليل إن القالب استخرج محتوى فعلي من
                # الاستجابة. بنحتفظ بوجوده كعلامة [extracted] بس —
                # القيم نفسها ممنوع تتسوّد في أي نتيجة (ممكن تكون
                # قيم كوكيز/توكنات، زي سطر __cf_bm في تشغيلة #9).
                line += ' [extracted]'
            res.append(line)
    return res


def zap_alerts(body):
    """تنبيهات ZAP من جدول قسم ## Alerts بس — (الاسم، الخطورة) بالترتيب.
    بنقيّد البحث بالقسم ده عشان جداول تانية (Insights) فيها صفوف شبهها."""
    res = []
    in_alerts = False
    for l in body.splitlines():
        ls = l.strip()
        if re.match(r'^##\s+', ls):
            in_alerts = bool(re.match(r'^##\s+Alerts\s*$', ls))
            continue
        if not in_alerts:
            continue
        m = re.match(r'^\|\s*([A-Z][^|]{3,90}?)\s*\|\s*(High|Medium|Low|Informational)\s*\|', ls)
        if m and m.group(1).strip().lower() not in ('name', 'risk level', 'high', 'medium', 'low', 'informational', 'info'):
            res.append((m.group(1).strip(), m.group(2)))
    return res


def grab_zap(body):
    return ['%s (%s)' % (name, risk) for name, risk in zap_alerts(body)]


def grab_nikto(body):
    res = []
    skip = ('+ Target', '+ Start', '+ End', 'requests:', 'host(s) tested')
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('+ ') and not any(k in ls for k in skip):
            res.append(ls[2:][:140])
    return res


def _baseline():
    if BASELINE is not None:
        return BASELINE
    try:
        return int(open('baseline.txt', encoding='utf-8').read().strip())
    except Exception:
        return -1


def grab_ffuf(body):
    return [l.strip()[:140] for l in body.splitlines() if re.match(r'^\d{3}\s+/', l.strip())]


def _content_line(status, path, size):
    if size is not None and _baseline() >= 0 and size == _baseline():
        return None  # نفس حجم صفحة الأساس = ضوضاء SPA fallback
    return '%s %s [%sb]' % (status, path, size if size is not None else '?')


def grab_ferox(body):
    """feroxbuster: 200 GET 42l 180w 3241c https://domain/path"""
    res = []
    for l in body.splitlines():
        m = re.match(r'^(\d{3})\s+\w+\s+\d+l\s+\d+w\s+(\d+)c\s+(https?://\S+)', l.strip())
        if m:
            url = m.group(3)
            path = re.sub(r'^https?://[^/]+', '', url) or '/'
            line = _content_line(m.group(1), path, int(m.group(2)))
            if line:
                res.append(line[:140])
    return res


def grab_gobuster(body):
    """Gobuster dir: /path (Status: 200) [Size: 1234]"""
    res = []
    for l in body.splitlines():
        m = re.match(r'^(\S+)\s+\(Status:\s*(\d{3})\)\s+\[Size:\s*(\d+)\]', l.strip())
        if m:
            line = _content_line(m.group(2), m.group(1), int(m.group(3)))
            if line:
                res.append(line[:140])
    return res


def grab_dirsearch(body):
    """dirsearch: [12:00:01] 200 -  1KB - /path"""
    res = []
    for l in body.splitlines():
        m = re.search(r'\b(\d{3}) - +(\d+(?:\.\d+)?)(KB|MB|B) - (\S+)', l.strip())
        if m:
            size = float(m.group(2))
            mult = {'B': 1, 'KB': 1024, 'MB': 1024 * 1024}[m.group(3)]
            line = _content_line(m.group(1), m.group(4), int(size * mult))
            if line:
                res.append(line[:140])
    return res


def grab_kiterunner(body):
    """Kiterunner (اكتشاف مسارات API بس): سطور فيها رابط وحالة HTTP."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        m = re.match(r'^(https?://\S+)\s+(\d{3})\b', ls) or re.match(r'^(\d{3})\s+(https?://\S+)', ls)
        if m:
            if m.group(1).startswith('http'):
                url, status = m.group(1), m.group(2)
            else:
                status, url = m.group(1), m.group(2)
            path = re.sub(r'^https?://[^/]+', '', url) or '/'
            res.append('%s %s' % (status, path[:120]))
    return res[:60]


def grab_dalfox(body):
    """Dalfox: [V] = انعكاس موثّق من الأداة نفسها، [P]/[G]/[POC] = اشتباه.
    بيدعم سطور النص الأصلية وسطور DALFOX المحوّلة من JSON (v53)
    مع إزالة تكرار (نفس الرابط + الباراميتر + النوع)."""
    res, seen = [], set()
    for l in body.splitlines():
        ls = l.strip()
        m = re.match(r'^DALFOX \[(\w+)\] param=(\S+) (\S+)', ls)
        if m:
            key = (m.group(3).split('?')[0], m.group(2), m.group(1))
            if key in seen:
                continue
            seen.add(key)
            label = 'موثّق' if m.group(1) == 'V' else 'اشتباه'
            res.append('[%s] dalfox XSS %s — باراميتر %s — %s'
                       % (m.group(1), label, m.group(2), m.group(3)[:150]))
            continue
        if re.match(r'^\[(V|P|G|POC)\]', ls):
            res.append(ls[:140])
    return res[:40]


def grab_wapiti(body):
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('WAPITI ') and ' | ' in ls:
            res.append(ls[7:][:140])
    return res[:60]


def grab_schemathesis(body):
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('SCHEM ') and ' | ' in ls:
            res.append(ls[6:][:140])
    return res[:40]


def grab_sslscan(body):
    """sslscan: بروتوكولات مقبولة + Heartbleed + بيانات الشهادة (نفي-واعي)."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        low = ls.lower()
        if 'heartbleed' in low:
            if 'not vulnerable' not in low and 'vulnerable' in low:
                res.append('sslscan: ' + ls[:130])
            continue
        if re.match(r'^(SSLv2|SSLv3|TLSv1\.[0-3])\s+', ls) and ('accepted' in low or 'enabled' in low):
            res.append('sslscan: بروتوكول مقبول ' + ls[:120])
        elif re.match(r'^(Subject:|Issuer:|Not valid after|Not valid before)', ls):
            res.append('sslscan: ' + ls[:130])
    return res[:30]


def grab_recon(body, domain):
    res = []
    subs = []
    for l in body.splitlines():
        ls = l.strip()
        cand = ls
        mm = re.match(r'^(\S+)\s+\[', ls)
        if mm:
            cand = mm.group(1)
        if re.fullmatch(r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+' + re.escape(domain), cand, re.I) and cand.lower() != domain.lower():
            if cand not in subs:
                subs.append(cand)
    if subs:
        res.append('عدد النطاقات الفرعية اللي لقيناها: %d' % len(subs))
        res += subs
    ports = [l.strip() for l in body.splitlines() if re.fullmatch(r'\S+:\d{1,5}', l.strip())]
    if ports:
        res.append('بورتات لقاها naabu:')
        res += ports

    def subsec(name):
        m = re.search(r'^== ' + name + r' ==\s*$(.*?)(?=^== |\Z)', body, re.M | re.S)
        return m.group(1) if m else ''

    for sname, label in (('katana', 'روابط اكتشفها katana (زحف على صفحات الموقع)'),
                         ('gau', 'روابط أرشيفية جمعها gau من الأرشيف'),
                         ('waybackurls', 'روابط أرشيفية من waybackurls')):
        urls = []
        for l in subsec(sname).splitlines():
            u = l.strip()
            if u.startswith('http') and u not in urls:
                urls.append(u)
        if urls:
            res.append('%s: %d رابط فريد — أول %d بس في الرسالة والباقي في الملف الكامل:' % (label, len(urls), min(10, len(urls))))
            res += [u[:140] for u in urls[:10]]
    # WhatWeb: بصمة تقنيات — سطور فيها أقواس تقنيات زي WordPress[6.4]
    for l in subsec('whatweb').splitlines():
        ls = l.strip()
        if ls.startswith('http'):
            toks = re.findall(r'([A-Za-z][\w .\-]{1,30})\[([^\]]{1,40})\]', ls)
            toks = [(a.strip(), b.strip()) for a, b in toks if a.strip().lower() not in ('country',)]
            if toks:
                res.append('تقنيات من WhatWeb: ' + ', '.join('%s %s' % t for t in toks[:10])[:140])
    return res


def grab_testssl(body):
    # v80.4: «Unable to find image ... locally» لوحدها مش فشل — دي
    # رسالة أول سحب طبيعية وبيتبعها تنزيل ناجح وتشغيل كامل (حصل في
    # تشغيلة #7: الفحص كمل بدرجة A+ ومع ذلك السطر ده كان بيخلي
    # الجرابر يرمي كل نتائج testssl). الفشل الحقيقي = علامة فشل سحب
    # **ومن غير** علامة اكتمال التشغيل «Done testing».
    if 'Done testing' not in body and re.search(
            r'Error response from daemon|manifest unknown|pull access denied|error pulling image|Unable to find image', body, re.I):
        return ['⚠️ testssl مقدرش يشتغل في التشغيلة دي (صورة Docker مكانتش متاحة) — فحص TLS/SSL متعملش المرة دي']
    res = []
    for l in body.splitlines():
        ls = l.strip()
        low = ls.lower()
        # الاستخراج الواعي بالنفي: «not vulnerable / not offered» دي نتائج سليمة مش ثغرات
        if 'not vulnerable' in low or 'not offered' in low:
            continue
        if re.search(r'vulnerable', ls, re.I) or re.match(r'(overall grade|final score)\b', ls, re.I) \
                or re.search(r'(SSLv2|SSLv3|TLS 1\.[01])\b.*\boffered\b', ls, re.I):
            res.append(ls[:140])
    return res


def grab_httpx(body):
    ls = [l.strip() for l in body.splitlines() if l.strip().startswith('http')]
    res = []
    if ls:
        res.append('عدد الخدمات الحية اللي ردت: %d' % len(ls))
        res += [x[:140] for x in ls]
    return res


def grab_gowitness(body):
    """gowitness: الـ workflow بيولّد سطور «SHOT <file>» من مجلد
    اللقطات اللي الأداة حفظتها فعليًا (الأداة نفسها بتكتب PNG وقاعدة
    SQLite بس — مفيش تقرير نصي). اللقطات دليل بصري في حزمة التقرير
    (مجلد screenshots/ جوه الـ artifact)، مش نتيجة ثغرة."""
    shots = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('SHOT ') and ls[5:].strip():
            shots.append(ls[5:].strip())
    if not shots:
        return []
    res = ['عدد اللقطات المحفوظة في حزمة التقرير (مجلد screenshots/): %d' % len(shots)]
    res += ['📸 لقطة شاشة محفوظة: %s' % s[:120] for s in shots[:30]]
    return res


def grab_exposurecheck(body):
    """سطور DANGLING/CLOUDLIST من محوّل فحص التعرّض المدمج."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('DANGLING ') or ls.startswith('CLOUDLIST '):
            res.append(ls[:170])
    return res


def grab_internetdb(body):
    """سطور INTERNETDB (جرد) وIDBVULN (إشارات ثغرات خارجية)."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('INTERNETDB ') or ls.startswith('IDBVULN '):
            res.append(ls[:170])
    return res


def grab_headeraudit(body):
    """تدقيق الترويسات/الكوكيز (header_audit.py): سطور HEADER و
    COOKIE و CFCOOKIE (كوكيز بنية تحتية، v80.4) — أسماء كوكيز بس،
    القيم ما بتتكتبش أصلًا في المصدر."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('HEADER ') or ls.startswith('COOKIE ') \
                or ls.startswith('CFCOOKIE '):
            res.append(ls[:170])
    return res


def grab_wpscan(body):
    res = []
    token_note = False
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('WP '):
            res.append('إصدار ووردبريس: ' + ls[3:].replace('(insecure)', '(قديم/غير آمن)').replace('(outdated)', '(قديم)').replace('(latest)', '(الأحدث)'))
        elif ls.startswith('VULN '):
            res.append('🔴 ' + ls[5:].replace(' | ', ' — '))
        elif ls.startswith('PLUGIN '):
            res.append('إضافة: ' + ls[7:])
        elif ls.startswith('THEME '):
            res.append('قالب رئيسي: ' + ls[6:])
        elif ls.startswith('FINDING '):
            res.append('ملحوظة: ' + ls[8:])
        elif ls == 'TOKEN no':
            token_note = True
    if token_note:
        res.append('ملحوظة: بيانات الثغرات محدودة — مفيش توكن WPScan مضاف في أسرار الريبو (WPSCAN_API_TOKEN)؛ ضيفه لنتائج ثغرات أكمل.')
    return res


def _grab_prefixed(prefix, drop_total=False):
    # بنخلي البادئة في نص النتيجة عشان محرك الشرح يقدر يطابق نوعها
    # (semgrep/gitleaks/trivy...) — وسطر الإجمالي في Gitleaks مش نتيجة.
    def fn(body):
        res = []
        for l in body.splitlines():
            ls = l.strip()
            if ls.startswith(prefix + ' '):
                if drop_total and ' total ' in ls.lower():
                    continue
                res.append(ls[:160])
        return res[:80]
    return fn


# ------------------------------------------------------- مستخرجات v3 -------
def grab_dnsrecon(body):
    """سطور DNSREC من المحول: بنعرض AXFR والعدّ وأول سجلات بس."""
    res = []
    recs = []
    for l in body.splitlines():
        ls = l.strip()
        if ls.startswith('DNSREC AXFR') or ls.startswith('DNSREC counts'):
            res.append(ls[:140])
        elif ls.startswith('DNSREC '):
            recs.append(ls[:140])
    return (res + recs[:15])[:20]


def grab_crlfuzz(body):
    """crlfuzz: سطور [VLN] <url> في stdout (والملف -o روابط عارية) —
    الصيغة موثقة من كود الأداة."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if '[VLN]' in ls or re.fullmatch(r'https?://\S+', ls):
            res.append(ls[:160])
    return res[:30]


def grab_subjs(body):
    return [l.strip()[:140] for l in body.splitlines()
            if re.match(r'^https?://\S+\.js\b', l.strip())][:40]


def grab_linkfinder(body):
    """LinkFinder -o cli: نقاط النهاية سطر سطر (مسارات أو روابط كاملة)."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
        if re.fullmatch(r'https?://\S+', ls) or re.fullmatch(r'/[\w\-./~%?=&]+', ls):
            res.append(ls[:140])
    return res[:40]


def grab_paramspider(body):
    """ParamSpider results/<domain>.txt: روابط بباراميترات سطر سطر
    (القيم مستبدلة بـ FUZZ من الأداة نفسها)."""
    return [l.strip()[:140] for l in body.splitlines()
            if re.match(r'^https?://\S+\?\S+', l.strip())][:40]


_CLOUD_KEYS = ('bucket', 'container', 'account', 'app', 'firebase', 'function',
               'dns name', 'cloud', 'blob', 'storage', 'website', 'database')


def grab_cloudenum(body):
    """cloud_enum stdout: سطور '<msg>: <url>' — التصنيف الكامل للرسائل
    موثق من كود الأداة، والسطور الحقيقية من تشغيل فعلي."""
    res = []
    for l in body.splitlines():
        m = re.match(r'^(.{3,70}?):\s+(https?://\S+)', l.strip())
        if m and any(k in m.group(1).lower() for k in _CLOUD_KEYS):
            res.append('CLOUDENUM %s: %s' % (m.group(1).strip(), m.group(2))[:150])
    return res[:40]


def grab_s3scanner(body):
    """S3Scanner scan (فحص صلاحية بس — list بـ MaxKeys=0، مفيش تنزيل):
    '<name> | bucket_exists | <perms>' أو bucket_not_exist."""
    res = []
    for l in body.splitlines():
        m = re.match(r'^(\S+) \| bucket_exists \| (.+)$', l.strip())
        if m:
            perms = m.group(2)
            pub = ('AllUsers' in perms and ('Read' in perms or 'FullControl' in perms))
            res.append(('S3SCAN PUBLIC %s | %s' if pub else 'S3SCAN exists %s | %s')
                       % (m.group(1), perms)[:150])
    return res[:20]



def grab_zgrab(body):
    """zgrab2 http JSONL: سطر JSON لكل هدف فيه data.http.result.response."""
    res = []
    for line in body.splitlines():
        ls = line.strip()
        if not ls.startswith('{"ip"'):
            continue
        try:
            j = json.loads(ls)
        except Exception:
            continue
        for proto, d in ((j.get('data') or {}).items()):
            resp = (((d or {}).get('result') or {}).get('response') or {})
            if resp:
                srv = ((resp.get('headers') or {}).get('server') or [''])[0]
                res.append('ZGRAB %s:%s %s %s server=%s' % (
                    j.get('ip'), d.get('port'), proto,
                    resp.get('status_line') or '', srv)[:160])
    return res[:30]


def grab_fingerprintx(body):
    """fingerprintx --json JSONL: {ip, port, protocol, version, metadata}."""
    res = []
    for line in body.splitlines():
        ls = line.strip()
        if not ls.startswith('{"ip"'):
            continue
        try:
            j = json.loads(ls)
        except Exception:
            continue
        techs = ((j.get('metadata') or {}).get('technologies')) or []
        res.append('FPX %s:%s %s %s %s' % (
            j.get('ip'), j.get('port'), j.get('protocol') or '',
            j.get('version') or '', (' '.join(techs))[:40])[:160])
    return res[:30]


def grab_ehole(body):
    """EHole finger -o JSON: [{url, cms, server, statuscode, title}] —
    الـ workflow بيحط محتوى ملف الـ JSON جوه القسم."""
    res = []
    txt = body.strip()
    i = txt.find('[')
    if i >= 0:
        try:
            j = json.loads(txt[i:])
        except Exception:
            j = None
        for it in (j if isinstance(j, list) else []):
            label = it.get('cms') or it.get('server') or ''
            res.append('EHOLE %s [%s] %s (%s)' % (
                it.get('url') or '', it.get('statuscode') or '',
                label, it.get('title') or '')[:160])
    return res[:30]


def grab_snally(body):
    """snallygaster: سطور '[<check>] <url>' لملفات/مسارات حساسة مكشوفة."""
    res = []
    for line in body.splitlines():
        m = re.match(r'^\[([a-z0-9_.-]+)\]\s+(https?://\S+)', line.strip(), re.I)
        if m:
            res.append('SNALLY %s %s' % (m.group(1), m.group(2))[:160])
    return res[:30]


def grab_dirhunt(body):
    """dirhunt: سطور '[<status>] <url> (<type>)' — اكتشاف محتوى بوعي
    بالـ catch-all (بيعلّم الـ FAKE 404)."""
    res = []
    for line in body.splitlines():
        m = re.match(r'^\[(\d{3})\]\s+(https?://\S+)', line.strip())
        if m and 'FAKE' not in line:
            res.append(_content_line(m.group(1), m.group(2), ''))
    return res[:50]


def grab_kxss(body):
    """kxss: 'URL: <u> Param: <p> Unfiltered: [<chars>]' — انعكاس باراميتر."""
    res = []
    for line in body.splitlines():
        m = re.match(r'^URL:\s+(\S+)\s+Param:\s+(\S+)\s+Unfiltered:', line.strip())
        if m:
            res.append('KXSS %s param %s unfiltered' % (m.group(1), m.group(2))[:160])
    return res[:30]


def grab_x8(body):
    """x8 (لازم --disable-progress-bar): سطور 'GET <url> % <param>' +
    'reflects: <params>'."""
    res = []
    for line in body.splitlines():
        ls = line.strip()
        m = re.match(r'^(GET|POST)\s+(\S+)\s+%\s+(\S+)$', ls)
        if m:
            res.append('X8 %s param %s' % (m.group(2), m.group(3))[:160])
    return res[:30]


def grab_cariddi(body):
    """cariddi -e -s: روابط مكتشفة + سطور أسرار '[ <type> ] <value> in <url>'
    — القيمة بتتساب بره النتائج تماماً، بنسجل النوع والمكان بس."""
    res, seen = [], set()
    for line in body.splitlines():
        ls = line.strip()
        m = re.match(r'^\[\s*(.+?)\s*\]\s+\S+\s+in\s+(https?://\S+)', ls)
        if m:
            key = ('CARIDDI-SECRET %s in %s' % (m.group(1), m.group(2)))[:160]
            if key not in seen:
                seen.add(key)
                res.append(key)
            continue
        if re.match(r'^https?://\S+$', ls) and ls not in seen:
            seen.add(ls)
            res.append('CARIDDI %s' % ls[:150])
    return res[:50]


def grab_mantra(body):
    """Mantra (وضع stdin): سطور '[+] <url> [<secret>]' — السر نفسه مش
    بيعدي، بنسجل وجود نمط سر في الرابط بس."""
    res, seen = [], set()
    for line in strip_ansi(body).splitlines():
        m = re.match(r'^\[\+\]\s+(https?://\S+)\s+\[', line.strip())
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            res.append('MANTRA-SECRET in %s' % m.group(1)[:130])
    return res[:30]


def grab_jsluice_urls(body):
    """jsluice urls (JSONL): {url, type, filename} — نقاط نهاية من JS."""
    res, seen = [], set()
    for line in body.splitlines():
        try:
            j = json.loads(line)
        except Exception:
            continue
        u = j.get('url') or ''
        if u and u not in seen:
            seen.add(u)
            res.append('JSLUICE %s' % u[:150])
    return res[:50]


def grab_jsluice_secrets(body):
    """jsluice secrets (JSONL): {kind, filename, severity} — حقل data.key
    مش بيعدي من هنا أبداً."""
    res = []
    counts = {}
    for line in body.splitlines():
        try:
            j = json.loads(line)
        except Exception:
            continue
        key = (j.get('kind') or 'secret', j.get('filename') or '')
        counts[key] = counts.get(key, 0) + 1
    for (kind, f) in sorted(counts):
        res.append('JSLUICE-SECRET %s in %s x%d' % (kind, f, counts[(kind, f)])[:160])
    return res[:30]


def grab_graphw00f(body):
    """graphw00f: 'Discovered GraphQL Engine: (<name>)' + Technologies."""
    res = []
    for line in strip_ansi(body).splitlines():
        m = re.search(r'Discovered GraphQL Engine:\s*\(([^)]+)\)', line)
        if m:
            res.append('GRAPHW00F GraphQL engine: %s' % m.group(1))
        m2 = re.search(r'Found GraphQL at\s+(\S+)', line)
        if m2:
            res.append('GRAPHW00F endpoint: %s' % m2.group(1)[:120])
    return res[:10]


def grab_goctopus(body):
    """goctopus (JSONL بـ -o): {url, schema_status, authenticated} —
    schema_status=OPEN يعني introspection مفتوح."""
    res = []
    for line in body.splitlines():
        try:
            j = json.loads(line)
        except Exception:
            continue
        st = j.get('schema_status') or ''
        if st:
            res.append('GOCTOPUS %s schema %s auth=%s' % (
                j.get('url') or j.get('source') or '', st,
                j.get('authenticated'))[:160])
    return res[:10]


def grab_smuggler(body):
    """smuggler.py: إشارة الإيجاب من سورس الأداة حرفياً:
    '[<mutation>]: Potential TECL/CLTE Issue Found - ...'."""
    res = []
    for line in strip_ansi(body).splitlines():
        m = re.search(r'Potential (TECL|CLTE) Issue Found\s*-+\s*(.+)$', line)
        if m:
            res.append('SMUGGLER request smuggling potential %s: %s' % (
                m.group(1), m.group(2).strip()[:90])[:170])
    return res[:10]


def grab_openredirex(body):
    """OpenRedireX: سطور '[INFO] <filled> redirects to <chain>' و '[FOUND] ...'
    — نتيجة بس لو سلسلة التحويل بتودي لهوست خارجي غير هوست الهدف."""
    res = []
    for line in strip_ansi(body).splitlines():
        m = re.match(r'^\[(?:INFO|FOUND)\]\s+(\S+)\s+redirects to\s+(.+)$', line.strip())
        if not m:
            continue
        filled, chain = m.group(1), m.group(2)
        hosts = set(re.findall(r'https?://([^/\s]+)', chain))
        src_host = re.findall(r'https?://([^/\s]+)', filled)
        if src_host:
            hosts.discard(src_host[0])
        # الـ payload نفسه جوه filled — الهوست الخارجي الحقيقي بيبان في آخر السلسلة
        ext = [h for h in hosts]
        if ext:
            res.append('OPENREDIREX open redirect %s -> %s' % (filled[:90], ext[-1])[:170])
    return res[:20]


def grab_xnlinkfinder(body):
    """xnLinkFinder: روابط/مسارات سطر سطر (زي LinkFinder)."""
    return grab_linkfinder(body)


def grab_subzy(body):
    """subzy (الصيغة من سورس الأداة runner/process.go):
    '[ VULNERABLE ] - <sub> [ <service> ]'."""
    res = []
    for line in strip_ansi(body).splitlines():
        m = re.match(r'\[\s*VULNERABLE\s*\]\s*-\s*(\S+)\s*\[\s*([^\]]+)\]', line.strip())
        if m:
            res.append('SUBZY [high] %s takeover via %s' % (m.group(1), m.group(2).strip())[:170])
    return res[:30]


def grab_yara(body):
    """YARA: سطور '<RuleName> <file>' للمطابقات."""
    res = []
    for line in body.splitlines():
        m = re.match(r'^(\w+)\s+(\S+)$', line.strip())
        if m and not line.startswith(('yara', 'warning')):
            res.append('YARA %s in %s' % (m.group(1), m.group(2))[:160])
    return res[:40]


def grab_urlwatch(body):
    """urlwatch: سطور 'NN. CHANGED: <url>' و 'NN. NEW: <url>' — بنعرض
    المتغيرة بس كنتيجة (الجديدة دي أول لقطة/خط أساس)."""
    res = []
    for line in body.splitlines():
        m = re.match(r'^\d+\.\s+CHANGED:\s+(\S+)', line.strip())
        if m:
            res.append('URLWATCH changed: %s' % m.group(1)[:130])
    return res[:20]


def grab_masscan(body):
    """masscan -oJ (صيغة موثقة): [{ip, ports: [{port, proto, status,
    service: {name, banner}}]}] → سطور '/tcp open' زي nmap."""
    res = []
    txt = body.strip()
    if txt.startswith('['):
        try:
            j = json.loads(txt)
        except Exception:
            j = None
        for host in (j if isinstance(j, list) else []):
            for p in (host.get('ports') or []):
                if p.get('status') == 'open':
                    svc = ((p.get('service') or {}).get('name')) or ''
                    res.append('MASSCAN %s: %s/%s open %s' % (
                        host.get('ip'), p.get('port'), p.get('proto') or 'tcp', svc)[:150])
    return res[:40]


def grab_sshaudit(body):
    """ssh-audit (نص): سطور خوارزميات عليها [fail] أو [warn] في آخرها،
    وسطر (gen) banner — بنطلع التحذيرات والفشل بس + البانر معلومة."""
    res = []
    for line in strip_ansi(body).splitlines():
        ls = line.strip()
        m = re.match(r'^\((\w+)\)\s+(\S+)\s+--\s+\[(fail|warn)\]\s*(.*)$', ls)
        if m:
            sev = 'high' if m.group(3) == 'fail' else 'medium'
            res.append('SSHAUDIT [%s] %s %s: %s' % (sev, m.group(1), m.group(2), m.group(4)[:70])[:170])
        elif ls.startswith('(gen) banner:'):
            res.append('SSHAUDIT %s' % ls[:130])
    return res[:40]


GRABBERS = {
    'nmap': ('🔌 البورتات والخدمات المفتوحة (nmap):', grab_nmap),
    'rustscan': ('⚡ بورتات سريعة (RustScan):', grab_rustscan),
    'nuclei': ('🎯 نتائج Nuclei:', grab_nuclei),
    'zap': ('🕷️ أهم تنبيهات ZAP:', grab_zap),
    'zapapi': ('🔌 تنبيهات ZAP API Scan:', grab_zap),
    'nikto': ('🔎 ملاحظات Nikto:', grab_nikto),
    'wapiti': ('🕸️ نتائج Wapiti:', grab_wapiti),
    'dalfox': ('💉 نتائج Dalfox (كشف XSS):', grab_dalfox),
    'schemathesis': ('🧪 نتائج Schemathesis (فحص API من المخطط):', grab_schemathesis),
    'kiterunner': ('🧭 مسارات API اكتشفها Kiterunner:', grab_kiterunner),
    'ffuf': ('🗂️ مسارات لقاها ffuf:', grab_ffuf),
    'ferox': ('🗂️ مسارات لقاها feroxbuster:', grab_ferox),
    'gobuster': ('🗂️ مسارات لقاها Gobuster:', grab_gobuster),
    'dirsearch': ('🗂️ مسارات لقاها dirsearch:', grab_dirsearch),
    'testssl': ('🔐 ملاحظات TLS/SSL (testssl):', grab_testssl),
    'sslscan': ('🔐 رأي تاني في TLS (sslscan):', grab_sslscan),
    'httpx': ('🌍 خدمات الويب الحية (httpx):', grab_httpx),
    'gowitness': ('📸 لقطات شاشة للخدمات الحية (gowitness):', grab_gowitness),
    'webexposure': ('🗝️ إشارات أولية لملفات/واجهات حساسة (حالة وحجم بس — محتاجة تحقق يدوي):', _grab_prefixed('EXPOSED')),
    'headeraudit': ('🧾 تدقيق الترويسات والكوكيز:', grab_headeraudit),
    'exposurecheck': ('🧭 نطاقات متدلية وتعرّض سحابي (فحص التعرّض مدمج):', grab_exposurecheck),
    'versioncve': ('🧬 مطابقة إصدارات مكتشفة بثغرات معروفة (NVD):', _grab_prefixed('VERSCVE')),
    'internetdb': ('🌐 إثراء InternetDB (منافذ وثغرات معروفة عن العناوين):', grab_internetdb),
    'wpscan': ('🛡️ نتائج WPScan (ووردبريس):', grab_wpscan),
    'semgrep': ('🧬 نتائج Semgrep (تحليل كود ثابت):', _grab_prefixed('SEMGREP')),
    'gitleaks': ('🔑 نتائج Gitleaks (أسرار في الكود — أسماء قواعد بس):', _grab_prefixed('GITLEAKS', drop_total=True)),
    'trivy': ('📦 ثغرات اعتماديات (Trivy):', _grab_prefixed('TRIVY')),
    'osv': ('📦 ثغرات اعتماديات (OSV-Scanner):', _grab_prefixed('OSV')),
    'retire': ('📦 مكتبات JS قديمة (Retire.js):', _grab_prefixed('RETIRE')),
    'dnsrecon': ('🧭 سجلات DNS عميقة (dnsrecon):', grab_dnsrecon),
    'harvester': ('🌾 نتائج theHarvester (مصادر سلبية):', _grab_prefixed('HARVEST')),
    'cmseek': ('🧩 كشف أنظمة إدارة المحتوى (CMSeeK):', _grab_prefixed('CMSEEK')),
    'sslyze': ('🔐 رأي تالت في TLS (sslyze):', _grab_prefixed('SSLYZE')),
    'corsy': ('🌐 فحص إعدادات CORS (Corsy):', _grab_prefixed('CORSY')),
    'crlfuzz': ('🧨 كشف حقن CRLF (crlfuzz):', grab_crlfuzz),
    'arjun': ('🎛️ باراميترات مخفية (Arjun):', _grab_prefixed('ARJUN')),
    'paramspider': ('🕷️ باراميترات أرشيفية (ParamSpider):', grab_paramspider),
    'subjs': ('📜 ملفات JavaScript مكتشفة (subjs):', grab_subjs),
    'linkfinder': ('🔗 نقاط نهاية من ملفات JS (LinkFinder):', grab_linkfinder),
    'secretfinder': ('🗝️ أنماط أسرار في JS (SecretFinder — الأنواع بس):', _grab_prefixed('SECFIND')),
    'graphqlcop': ('🔮 تدقيق GraphQL (graphql-cop):', _grab_prefixed('GQLCOP')),
    's3scanner': ('🪣 فحص صلاحيات S3 (S3Scanner):', grab_s3scanner),
    'cloudenum': ('☁️ أصول سحابية مكتشفة (cloud_enum):', grab_cloudenum),
    'dnstwist': ('🎭 دومينات شبيهة (dnstwist):', _grab_prefixed('TWIST', drop_total=True)),
    'mailsec': ('📧 أمان البريد والنطاقات (MailSec):', _grab_prefixed('MAILSEC')),
    'bandit': ('🐍 نتائج Bandit (تحليل كود بايثون):', _grab_prefixed('BANDIT')),
    'pipaudit': ('📦 ثغرات اعتماديات بايثون (pip-audit):', _grab_prefixed('PIPAUDIT')),
    'trufflehog': ('🔑 أسرار في تاريخ Git (TruffleHog — الأنواع بس):', _grab_prefixed('TRUFFLE', drop_total=True)),
    'hadolint': ('🐳 ملاحظات Dockerfile (Hadolint):', _grab_prefixed('HADOLINT')),
    'checkov': ('🏗️ إعدادات بنية تحتية (Checkov):', _grab_prefixed('CHECKOV')),
    'shellcheck': ('🐚 ملاحظات سكربتات الشل (ShellCheck):', _grab_prefixed('SHELLCHECK')),
    # v4
    'zgrab2': ('🛰️ بصمات خدمات (zgrab2):', grab_zgrab),
    'fingerprintx': ('🛰️ بصمات خدمات (fingerprintx):', grab_fingerprintx),
    'ehole': ('🧩 بصمات أنظمة (EHole):', grab_ehole),
    'snallygaster': ('🗃️ ملفات حساسة مكشوفة (snallygaster):', grab_snally),
    'dirhunt': ('🗂️ مسارات لقاها Dirhunt:', grab_dirhunt),
    'kxss': ('🪞 انعكاس باراميترات (kxss):', grab_kxss),
    'x8': ('🎛️ باراميترات مخفية/منعكسة (x8):', grab_x8),
    'cariddi': ('🕷️ زحف وروابط وأسرار (cariddi):', grab_cariddi),
    'mantra': ('🗝️ أنماط أسرار في JS (Mantra — الوجود بس):', grab_mantra),
    'jsluice': ('🔗 نقاط نهاية من JS (jsluice):', grab_jsluice_urls),
    'jsluicesec': ('🗝️ أسرار في JS (jsluice — الأنواع بس):', grab_jsluice_secrets),
    'graphw00f': ('🔮 بصمة محرك GraphQL (graphw00f):', grab_graphw00f),
    'goctopus': ('🔮 فحص GraphQL (goctopus):', grab_goctopus),
    'smuggler': ('🧨 كشف تهريب الطلبات (smuggler):', grab_smuggler),
    'openredirex': ('↪️ كشف التحويل المفتوح (OpenRedireX):', grab_openredirex),
    'xnlinkfinder': ('🔗 نقاط نهاية من JS (xnLinkFinder):', grab_xnlinkfinder),
    'subzy': ('🎯 نطاقات فرعية معرضة للاستيلاء (subzy):', grab_subzy),
    'yara': ('🦠 توقيعات YARA:', grab_yara),
    'urlwatch': ('👀 تغيّرات محتوى (urlwatch):', grab_urlwatch),
    'masscan': ('⚡ بورتات سريعة (masscan):', grab_masscan),
    'sshaudit': ('🔐 تدقيق SSH (ssh-audit):', grab_sshaudit),
    'codeql': ('🧬 نتائج CodeQL:', _grab_prefixed('CODEQL')),
    'opengrep': ('🧬 نتائج Opengrep:', _grab_prefixed('OPENGREP')),
    'gosec': ('🧬 نتائج Gosec (كود Go):', _grab_prefixed('GOSEC')),
    'titus': ('🔑 نتائج Titus (أسرار — أسماء قواعد بس):', _grab_prefixed('TITUS', drop_total=False)),
    'betterleaks': ('🔑 نتائج Betterleaks (أسرار — أسماء قواعد بس):', _grab_prefixed('BETTERLEAKS', drop_total=True)),
    'kingfisher': ('🔑 نتائج Kingfisher (أسرار من غير تحقق — أسماء بس):', _grab_prefixed('KINGFISH', drop_total=True)),
    'zizmor': ('⚙️ أمان GitHub Actions (Zizmor):', _grab_prefixed('ZIZMOR')),
    'flawfinder': ('🧬 نتائج Flawfinder (كود C/C++):', _grab_prefixed('FLAWF')),
    'whispers': ('🔑 نتائج Whispers (أسرار — أسماء بس):', _grab_prefixed('WHISP', drop_total=True)),
    'parliament': ('☁️ تدقيق سياسات IAM (Parliament):', _grab_prefixed('PARL')),
    'cloudsplaining': ('☁️ مخاطر صلاحيات IAM (Cloudsplaining):', _grab_prefixed('IAM')),
    'vacuum': ('📜 فحص مخطط OpenAPI (Vacuum):', _grab_prefixed('VAC')),
    'syft': ('📦 جرد مكونات SBOM (Syft):', _grab_prefixed('SYFT')),
    'conftest': ('🏗️ سياسات IaC (Conftest):', _grab_prefixed('CONFTEST')),
    'terrascan': ('🏗️ مخالفات IaC (Terrascan):', _grab_prefixed('TERRA')),
    'polaris': ('☸️ إعدادات Kubernetes (Polaris):', _grab_prefixed('POLARIS')),
    'kubeaudit': ('☸️ تدقيق Kubernetes (Kubeaudit):', _grab_prefixed('KUBEAUDIT')),
    'kubescape': ('☸️ أمان Kubernetes (Kubescape):', _grab_prefixed('KUBESCAPE')),
    'cfnguard': ('🏗️ قواعد CloudFormation (cfn-guard):', _grab_prefixed('CFNG')),
    'grype': ('📦 ثغرات مكونات (Grype):', _grab_prefixed('GRYPE')),
    'scorecard': ('🏅 وضع أمان المستودع (Scorecard):', _grab_prefixed('SCORE')),
    'exiftool': ('🖼️ بيانات وصفية (ExifTool):', _grab_prefixed('EXIF')),
    'capa': ('🧠 قدرات ملفات تنفيذية (capa):', _grab_prefixed('CAPA')),
    'oletools': ('📄 مؤشرات ماكرو/DDE (OLETools):', _grab_prefixed('OLE')),
    'zdns': ('🧭 سجلات DNS سريعة (zdns):', _grab_prefixed('ZDNS')),
    'asnmap': ('🌐 بيانات ASN والاستضافة (asnmap):', _grab_prefixed('ASNMAP')),
    'massdns': ('🧭 تحليل DNS جماعي (massdns):', _grab_prefixed('MASSDNS')),
    'sherlock': ('🕵️ حسابات بنفس الاسم (Sherlock):', _grab_prefixed('OSINT sherlock')),
    'maigret': ('🕵️ حسابات بنفس الاسم (Maigret):', _grab_prefixed('OSINT maigret')),
    'phoneinfoga': ('📱 معلومات رقم الهاتف (PhoneInfoga):', _grab_prefixed('OSINT phone')),
    'govulncheck': ('📦 ثغرات اعتماديات Go (govulncheck):', _grab_prefixed('GOVULN')),
    'cargoaudit': ('📦 ثغرات اعتماديات Rust (cargo-audit):', _grab_prefixed('CARGO')),
    'socialanalyzer': ('🕵️ حسابات (social-analyzer):', _grab_prefixed('OSINT social')),
    'wpprobe': ('🧩 مكونات ووردبريس (WPProbe):', _grab_prefixed('WPPROBE')),
}


def collect(tool, domain, rep):
    """بيجمع (أداة القسم، الترويسة، البنود) من غير تنسيق — أساس findings
    النصية والموحدة JSON مع بعض."""
    out = []

    def add(nm, body):
        if nm == 'recon':
            items = [i for i in grab_recon(body, domain)
                     if not _is_status_line(i)]
            if items:
                out.append(('recon', '🌐 نتائج الاستطلاع (recon):', items))
            return
        if nm not in GRABBERS:
            return
        header, fn = GRABBERS[nm]
        # فلتر سطور الحالة هنا — في نقطة التجميع نفسها — عشان المسار
        # النصي (findings.txt وملخص الرسالة) والموحد يستفيدوا مع بعض؛
        # قبل v74 كان الفلتر على build_structured بس.
        items = [i for i in fn(body) if not _is_status_line(i)]
        if items:
            out.append((nm, header, items))

    if tool in ('full', 'code', 'content', 'dalfox', 'jsdeep', 'cloud', 'reconx', 'identity', 'watch'):
        # أوضاع بتطلع تقرير مدمج بأقسام === tool ===
        for nm, body in sec_split(rep, tool):
            add(nm, body)
    else:
        add(tool, rep)
    return out


def build_findings(tool, domain, rep):
    """يبني قائمة النتائج النصية (ترويسات + بنود) — نفس صيغة v1 بالظبط."""
    findings = []
    for _nm, header, items in collect(tool, domain, rep):
        findings.append(header)
        findings.extend('- ' + i for i in items)  # extend مش += (الـ += جوه دالة بيوقع الملخص)
    return findings


def zap_count(rep, level):
    m = re.search(r'\|\s*' + level + r'\s*\|\s*(\d+)\s*\|', rep)
    return int(m.group(1)) if m else 0


def severity_counts(rep):
    crit = len(re.findall(r'\[critical\]', rep, re.I))
    high = len(re.findall(r'\[high\]', rep, re.I)) + zap_count(rep, 'High')
    med = len(re.findall(r'\[medium\]', rep, re.I)) + zap_count(rep, 'Medium')
    low = len(re.findall(r'\[low\]', rep, re.I)) + zap_count(rep, 'Low')
    med += len(re.findall(r'^VULN ', rep, re.M))  # ثغرات WPScan المعروفة بتتحسب متوسطة
    return crit, high, med, low


# ------------------------------------------- نتائج موحدة: تصنيف و CVSS ودمج --
# قواعد التصنيف (موثقة): Confirmed = الأداة وثّقت النتيجة بنفسها أو النتيجة
# واقعة قابلة للملاحظة المباشرة (هيدر غايب، بروتوكول قديم، إصدار معروف الثغرة).
# Potential = اشتباه مبني على نمط/انعكاس/وجود مسار — محتاج تحقق يدوي.
CONFIG_CONFIRMED_IDS = {
    'csp-missing', 'csp-weak', 'csp-unsafe-inline', 'hsts-missing',
    'cookie-httponly', 'cookie-secure', 'cookie-samesite', 'clickjacking',
    'cross-origin-policies', 'permissions-policy', 'x-content-type',
    'tls-old', 'cert-expiry', 'dnssec-off', 'mixed-content', 'sri-missing',
    'csrf-missing', 'cors-wildcard', 'directory-listing', 'wp-outdated',
    'cross-domain-js', 'info-disclosure',
    # v76: referrer-policy واقعة ملاحظة مباشرة من الترويسات
    'referrer-policy-missing',
    # v80.4: قيمة max-age مقروءة من الهيدر نفسه — واقعة ملاحظة
    'hsts-weak',
    # v77: وقائع DNS/حالة موثّقة من محرك فحص التعرّض نفسه
    'dangling-cname', 'cloud-listing-public',
    # v3: وقائع قابلة للملاحظة المباشرة أو موثقة برد الخادم نفسه
    'dns-zone-transfer', 'cors-reflection', 'crlf-injection', 'graphql-audit',
    's3-public', 'cloud-open', 'cloud-exists', 'cms-detected', 'dns-records',
    'harvest-osint', 'mailsec-notes', 'spf-missing', 'dmarc-missing',
    'dmarc-weak', 'mtasts-missing', 'sslyze-tls',
    # v4: وقائع ملاحظة مباشرة أو موثقة من الأداة نفسها
    'subdomain-takeover', 'ssh-audit', 'iam-policy', 'starttls-missing',
    'k8s-posture', 'malware-signature', 'office-macro', 'file-metadata',
    'open-redirect', 'gha-security', 'iac-misconfig',
}
POTENTIAL_IDS = {
    'pii-disclosure', 'xss-suspect', 'sql-injection-suspect',
    'sensitive-paths', 'graphql-exposure', 'api-schema-public',
    # v80: بنود تعرّض الملفات (EXPOSED) إشارات أولية بالحالة
    # والحجم بس — HTTP 200 بحجم مختلف مش إثبات وجود ملف مكشوف
    # (ممكن يكون catch-all بمتغيرات حجم)، فاتنقلت من «مؤكدة»
    # (قرار v76) لـ «محتملة» ومحتاجة تحقق يدوي دايمًا.
    'env-file-exposure', 'git-exposure',
    # v3: أنماط/تسجيلات محتاجة تحقق يدوي قبل اعتبارها خطر فعلي
    'js-secret-pattern', 'typosquat-registered',
    # v4: اشتباهات مبنية على نمط/انعكاس — محتاجة تحقق يدوي
    'request-smuggling', 'reflected-param', 'openapi-lint',
    # v78: مطابقات وصف NVD واستنتاج بصمات InternetDB — إشارات
    # أولوية محتاجة تحقق يدوي، مش إثبات تأثر فعلي أبدًا
    'version-cve-match', 'internetdb-vuln',
}
CONTENT_TOOLS = {'ffuf', 'ferox', 'gobuster', 'dirsearch', 'kiterunner', 'dirhunt'}
# أدوات أنماط/فحص ساكن/جرد داخل CODE_TOOLS: نتيجتها مطابقة نمط أو
# ملاحظة لينت أو بند جرد — مش إثبات استغلال ولا تحقق حي. «محتملة» في
# classify ما لم يقرر شرح مصنّف (CONFIG_CONFIRMED_IDS) غير كده.
PATTERN_CODE_TOOLS = {'semgrep', 'codeql', 'opengrep', 'gosec', 'bandit',
                      'flawfinder', 'hadolint', 'shellcheck', 'checkov',
                      'terrascan', 'conftest', 'cfnguard', 'kubeaudit',
                      'polaris', 'kubescape', 'zizmor', 'scorecard',
                      'syft', 'capa', 'yara', 'oletools', 'exiftool'}
CODE_TOOLS = {'semgrep', 'gitleaks', 'trivy', 'osv', 'retire',
              'bandit', 'pipaudit', 'trufflehog', 'hadolint', 'checkov',
              'shellcheck',
              # v4
              'codeql', 'opengrep', 'gosec', 'titus', 'betterleaks',
              'kingfisher', 'zizmor', 'flawfinder', 'whispers', 'grype',
              'scorecard', 'parliament', 'cloudsplaining', 'terrascan',
              'conftest', 'cfnguard', 'kubeaudit', 'polaris',
              'kubescape', 'exiftool', 'yara', 'oletools',
              'capa', 'govulncheck', 'cargoaudit', 'syft'}
SEV_CVSS = {'critical': 9.0, 'high': 7.5, 'medium': 5.0, 'low': 2.5,
            'informational': 0.0, 'info': 0.0}


def cvss_from_text(text):
    m = re.search(r'\[(critical|high|medium|low|info)\]', text or '', re.I)
    if m:
        return SEV_CVSS[m.group(1).lower()]
    m = re.search(r'\((High|Medium|Low|Informational)\)', text or '')
    if m:
        return SEV_CVSS[m.group(1).lower()]
    m = re.search(r'\|\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*\|', text or '')
    if m:
        return SEV_CVSS[m.group(1).lower()]
    m = re.match(r'BANDIT (CRITICAL|HIGH|MEDIUM|LOW)\b', text or '')
    if m:
        # صيغة محوّل Bandit: «BANDIT HIGH B106 ...» — خطورة الأداة نفسها
        # في أول السطر، وكانت بتضيع لصالح رقم الشرح الثابت.
        return SEV_CVSS[m.group(1).lower()]
    return 0.0


def cvss_band(cvss):
    if cvss >= 9:
        return 'حرجة'
    if cvss >= 7:
        return 'عالية'
    if cvss >= 4:
        return 'متوسطة'
    if cvss > 0:
        return 'منخفضة'
    return 'معلوماتية'


def classify(tool, text, entry):
    """حالة التحقق: Confirmed ولا Potential — حسب القواعد الموثقة فوق."""
    t = text or ''
    if tool == 'dalfox':
        # [V] الموثقة لازم تكون في أول السطر (موضع علامة Dalfox)؛
        # وجودها جوه رابط إثبات في سطر [P]/[G] لا يؤكد حاجة.
        return 'Confirmed' if '[V]' in t[:14] else 'Potential'
    if tool in CONTENT_TOOLS:
        return 'Potential'
    if tool == 'corsy':
        # تأكيد انعكاس CORS لازم: صيغة المحول الحقيقية + فئة انعكاس
        # موثقة في السطر نفسه + credentials: true. سطر «ACAO: *» مع
        # اعتماد مش انعكاس أصلًا (المتصفحات بتمنع قراءته) — اشتباه.
        if (re.match(r'CORSY \[\w+\] .*\(ACAO:', t)
                and 'reflect' in t.lower() and 'credentials: true' in t):
            return 'Confirmed'
        return 'Potential'
    if tool == 'kingfisher':
        # Kingfisher بيشتغل بـ --no-validate دايمًا (توثيق محوّله):
        # أسراره أنماط غير متحققة بالتصميم — «محتملة» لحد المراجعة.
        return 'Potential'
    if tool == 'trufflehog' and '(verified 0)' in t:
        # عدّاد «verified 0» مكتوب في السطر نفسه: ولا سر اتأكد حي.
        return 'Potential'
    if tool == 'nuclei':
        # v80.5 (إغلاق P1): قاعدة nuclei بتتقيّم قبل كتلة الـ
        # explainer العامة — قبل كده أي سطر nuclei بيلمس شرح من
        # CONFIG_CONFIRMED_IDS (open-redirect/subdomain-takeover…)
        # كان بياخد Confirmed من اسم الشرح، ومطابقة [critical|high]
        # العارية كانت Confirmed من الشدة بس. دلوقتي: التأكيد
        # لفئة verified-response بس (شدة عالية/حرجة + بيانات
        # مستخرجة من الاستجابة)، وقائمة الاشتباه POTENTIAL_IDS
        # بتفضل تتقدم زي ما هي موثقة فوق.
        if entry and entry['id'] in POTENTIAL_IDS:
            return 'Potential'
        return ('Confirmed'
                if _nuclei_evidence_class(t, entry)
                == 'verified-response'
                else 'Potential')
    if entry:
        eid = entry['id']
        if eid == 'xss-verified':
            return 'Confirmed'
        if eid in POTENTIAL_IDS:
            # قائمة الاشتباه تتقدم على ختم أدوات الكود العام: سطر
            # Semgrep بيطابق شرح «اشتباه حقن» يفضل اشتباه مهما كانت
            # الأداة — ده ترتيب القواعد الموثق في أول الملف.
            return 'Potential'
        if eid in CONFIG_CONFIRMED_IDS:
            return 'Confirmed'
    if tool in CODE_TOOLS:
        # أدوات الأنماط/اللينت/الجرد «محتملة»؛ «مؤكدة» محفوظة لمطابقات
        # ثغرات معروفة بقواعد CVE/GHSA وأسرار متحققة فعليًا.
        return 'Potential' if tool in PATTERN_CODE_TOOLS else 'Confirmed'
    # (فرع nuclei القديم اتشال: القاعدة اتنقلت قبل كتلة الـ
    # explainer في أول classify — v80.5 إغلاق P1.)
    if tool == 'wpscan':
        # علامة 🔴 بيحطها الجرابر نفسه على كل سطر VULN — مش تحقق
        # مستقل؛ مطابقة WPScan قاعدة إصدارات محتاجة مراجعة يدوية.
        return 'Potential'
    return 'Potential'


def extract_target(item, domain):
    m = re.search(r'https?://[^\s\]]+', item or '')
    if m:
        rest = re.sub(r'^https?://[^/]+', '', m.group(0))
        # سلسلة الاستعلام مش جزء من هوية الهدف — بتفرّق نفس النتيجة
        # لبصمات دمج مختلفة وبتشوّه عنوان الهدف في التقرير.
        rest = rest.split('?')[0]
        return rest or '/'
    m = re.search(r'(?<![\w/])(/[\w\-./~%]+)', item or '')
    if m:
        return m.group(1)
    return domain


_STATUS_MARKERS = (
    # صيغ «عدّى/نضيف/سليم» الصريحة (نجاح الفحص مش نتيجة)
    'عدت من غير مخالفات', 'عدت القواعد', 'عدت الفحص',
    'مخطط OpenAPI نضيف', 'أساسيات البريد سليمة',
    # فشل فحص البريد نفسه مش غياب السجل (checkdmarc بيفرّق بينهم)
    'check-error', 'الفحص اتعذر',
    # ملاحظات إيجابية موثقة من checkdmarc: حالة سليمة مش نتيجة
    'MAILSEC SPF valid', 'MAILSEC DMARC policy reject',
    'MAILSEC MTA-STS valid', 'MAILSEC DNSSEC on', 'MAILSEC MX hosts',
    # معلومات شهادة وبروتوكولات حديثة: مكانها أقسام التقرير الخام
    'SSLYZE cert ', 'SSLYZE بروتوكولات حديثة مدعومة',
    # سطر جرد InternetDB (v78): سياق إثراء بيانه في قسم التقرير
    # الخام — مش نتيجة؛ سطور IDBVULN بس هي اللي بتتحول نتائج
    'INTERNETDB ',
    # v80.4: تدقيق الترويسات اتعذر على رد محجوب/معدل — حالة أداة
    'تعذر تدقيق الترويسات',
    'sslscan: Subject', 'sslscan: Issuer',
    # سطر تجميع Scorecard مش فحصًا ضعيفًا بعينه
    'SCORE aggregate',
    # جرد SBOM فاضي (0 مكونات) = لا جرد أصلًا؛ الجرد غير الفاضي
    # بيفضل بند معلومات مقصود بصيغته «SYFT packages N»
    'SYFT packages 0',
)


def _is_status_line(text):
    """سطر حالة أداة مش نتيجة: المحولات بتكتب «<PREFIX> مفيش مخرجات
    ...» لما الأداة تفشل أو ترجع فاضية، و«مفيش إعدادات ... مكتشفة»
    لما الفحص يعدي نضيف. السطور دي كانت بتتحول لنتائج موحدة —
    وأخطرها CORSY: سطر «مفيش مخرجات» كان بيطابق شرح cors-reflection
    (فيه كلمة corsy) وبيتختم «مؤكدة» وهو إنذار كاذب بالكامل (اتشاف
    حي في فحص lilikids1.com 2026-11-30). حالة الأداة مكانها قسم
    حالة الأدوات من المانيفست، مش النتائج.
    v74: الفلتر اتعمم على كل صيغ «<PREFIX> مفيش ...» بتاعة المحولات
    (نتائج/ملاحظات/ثغرات/مخالفات/...) وعلى سطور النجاح والإيجابيات
    الموثقة — تدقيق شامل لقى ~35 صياغة كانت بتتسرب كـ«نتائج» بعضها
    «مؤكدة» (فحص نضيف تمامًا كان بيطلع ثغرات اعتماديات «مؤكدة»)."""
    t = text or ''
    if t.startswith('⚠️'):
        # سطر تحذير فشل أداة (testssl مثلًا) — مكانه حالة الأدوات
        return True
    if re.match(r'^[A-Z][A-Z0-9/]*\s+مفيش\b', t):
        return True
    return any(m in t for m in _STATUS_MARKERS)


_EXPLAINER_BY_ID = {e['id']: e for e in EXPLAINERS}


def _corsy_entry(item):
    """يختار شرح نتيجة Corsy من فئة النتيجة وقيمة ACAO في السطر نفسه:
    فئة فيها reflect ← cors-reflection؛ ACAO نجمي ← cors-wildcard؛
    غير كده None (يقع للمطابقة العامة). خلط الاتنين كان بيختم سطر
    wildcard كأنه انعكاس Origin موثق والعكس."""
    m = re.match(r'CORSY \[\w+\] (.*) \(ACAO: ([^,\)]+)', item or '')
    if not m:
        return None
    cls, acao = m.group(1).lower(), m.group(2).strip()
    if 'reflect' in cls:
        return _EXPLAINER_BY_ID.get('cors-reflection')
    if acao == '*':
        return _EXPLAINER_BY_ID.get('cors-wildcard')
    return None


def build_structured(tool, domain, rep):
    """نتائج موحدة بعد إزالة التكرار عبر الأدوات (النوع + الهدف + بصمة الدليل)."""
    merged = {}
    order = []
    for nm, _header, items in collect(tool, domain, rep):
        for item in items:
            if _is_status_line(item):
                continue
            entry = match_explainer(item)
            if entry and entry['id'] in EXPLAINER_TOOL_GUARDS \
                    and nm not in EXPLAINER_TOOL_GUARDS[entry['id']]:
                # حارس مصدر الدليل (v80.4): شرح فئته مربوطة بأدلة
                # أداة بعينها مايتلبسش لسطر من أداة تانية مهما تشابه
                # النص (حادثة /console ← office-macro في تشغيلة #7).
                entry = None
            if nm == 'corsy':
                centry = _corsy_entry(item)
                if centry:
                    entry = centry
            if entry:
                typ = entry['id']
            else:
                typ = '%s:%s' % (nm, re.sub(r'\W+', '-', _norm(item)[:40]).strip('-'))
            target = extract_target(item, domain)
            # بصمة الدمج على النص الكامل: تقصيرها لـ 80 حرف كان بيبلع
            # نتائج مختلفة بتتشارك بداية طويلة (مسار Wapiti طويل
            # بباراميتر مختلف بعد الحرف 80 مثلًا).
            key = hashlib.sha1(('%s|%s|%s' % (typ, target, _norm(item))).encode('utf-8')).hexdigest()[:16]
            parsed = cvss_from_text(item)
            if entry and entry.get('cvss') is not None:
                # خطورة الأداة الموثقة في السطر نفسه (قوس/أنبوب/صيغة
                # Bandit) تتقدم على رقم الشرح الثابت — سطر TRIVY
                # CRITICAL كان بيتداس لـ 6.5 ثابتة قبل v74.
                cvss = parsed if parsed > 0 else float(entry['cvss'])
            else:
                cvss = parsed
            status = classify(nm, item, entry)
            if key in merged:
                m0 = merged[key]
                if nm not in m0['tools']:
                    m0['tools'].append(nm)
                if cvss > m0['cvss']:
                    # الدمج بيحتفظ بالأقوى، مش بالأول وصولًا
                    m0['cvss'] = float(cvss)
                    m0['severity'] = cvss_band(float(cvss))
                    m0['evidence'] = item[:200]
                if status == 'Confirmed':
                    m0['status'] = 'Confirmed'
                continue
            merged[key] = {
                'id': key,
                'type': typ,
                'title': (entry['title'] if entry else item[:110]),
                'tools': [nm],
                'target': target,
                # v80.5: رابط الأصل الكامل من السطر الأصلي (قبل قصّ
                # الدليل) — تصنيف النطاق بيحتاج الـ host اللي
                # extract_target بيقتطعه من الهدف
                'asset_url': _first_url(item),
                'evidence': item[:200],
                'cvss': float(cvss),
                'severity': cvss_band(float(cvss)),
                'status': status,
                'explainer_id': entry['id'] if entry else None,
            }
            order.append(key)
    structured = [merged[k] for k in order]
    # v80.4: طبقة تحقق الأدلة + توسيع نموذج النتيجة (دقة النتائج)
    structured = verify_structured(structured, rep, domain)
    # v80.5: طبقة النطاق وتصنيف الأسرار وفصل الثقة عن الخطورة
    structured = apply_v805_classification(structured, rep, tool, domain)
    when = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    for f in structured:
        _extend_finding(f, _EXPLAINER_BY_ID.get(f.get('explainer_id') or ''), when)
    return structured


# ------------------------------------------------- v80.4: تحقق الأدلة --
# دروس تشغيلة lilikids1.com #7 (2026-12-01): المحرك القديم كان بيحوّل
# أي سطر «حالة + مسار + حجم» من أدوات اكتشاف المحتوى لنتيجة باسم
# الشرح اللي النص شبهه — فطلع: 40 «مسار حساس» من ردود 403 كلها بنفس
# حجم صفحة الحظر (470767 بايت = بصمة catch-all واحدة)، و«Swagger
# مكشوف علناً» من 403، و«Office Macro» على /console (نمط 'ole ['
# اتطابق مع كلمة console)، وHSTS «غايب» مستنتج من رد HTTP رغم إنه
# موجود على HTTPS، وCSP «مش موجود» رغم وجوده فعليًا (testssl وثّقه)،
# وClickjacking «مؤكد» من غياب XFO لوحده، وSameSite «مؤكد» على
# كوكي Cloudflare. الطبقة دي هي خط الدفاع الموحد: بتراجع كل نتيجة
# قدام دليلها الفعلي وأدلة باقي الأدوات قبل ما تخرج.
EXPLAINER_TOOL_GUARDS = {
    # مؤشرات ماكرو/DDE لازم تيجي من oletools على مستندات فعلية بس
    'office-macro': {'oletools'},
}
_CONTENT_LINE_RE = re.compile(r'^(\d{3}) (\S+) \[(\d+|\?)b\]')
_PATH_EVIDENCE_IDS = {'sensitive-paths', 'api-schema-public',
                      'office-macro', 'env-file-exposure',
                      'git-exposure', 'graphql-exposure'}
_INFRA_COOKIE_NAMES = {'__cf_bm', 'cf_clearance', '__cflb', '__cfruid',
                       '__cfwaitingroom', '_cfuvid', '__cfduid'}
# عيلة الترويسات/الكوكيز: نفس السبب الجذري من أدوات/مخططات مختلفة
# بيتدمج في نتيجة واحدة بأدوات مجمعة (منع تضخيم العدد — v80.4 §dedup)
_HEADER_FAMILY_IDS = {'csp-missing', 'hsts-missing', 'hsts-weak',
                      'permissions-policy', 'referrer-policy-missing',
                      'x-content-type', 'cookie-samesite',
                      'cookie-httponly', 'cookie-secure', 'clickjacking',
                      'cross-origin-policies'}
_STATUS_CONFIDENCE = {'Confirmed': 'high', 'Potential': 'medium',
                      'Informational': 'low', 'Blocked / Unverified': 'low',
                      'False Positive': 'high'}


def _header_ground_truth(rep):
    """حقائق الترويسات الموثقة فعليًا في أدلة التشغيلة نفسها (قيم
    هيدرز مقروءة من ردود حقيقية — قسم testssl أساسًا): CSP وقيمته،
    وHSTS وقيمة max-age، وX-Frame-Options. دي المرجع اللي أي نتيجة
    غياب بتتقاس عليه قبل ما تتختم."""
    gt = {'csp': None, 'hsts_max_age': None, 'xfo': None}
    m = re.search(r'content-security-policy:\s*([^\n\r]+)', rep or '', re.I)
    if m:
        gt['csp'] = m.group(1).strip()
    m = re.search(r'strict-transport-security:[^\n\r]*?max-age\s*=\s*(\d+)',
                  rep or '', re.I)
    if not m:
        # صيغة جدول testssl: «Strict Transport Security  180 days=15552000 s»
        m = re.search(r'strict transport security[^\n\r]*?=\s*(\d+)\s*s\b',
                      rep or '', re.I)
    if m:
        gt['hsts_max_age'] = int(m.group(1))
    m = re.search(r'x-frame-options:\s*([A-Za-z-]+)', rep or '', re.I)
    if m:
        gt['xfo'] = m.group(1)
    return gt


def verify_structured(structured, rep, domain):
    """مراجعة دقة v80.4: (1) سطور المحتوى المحجوبة/موحدة البصمة ←
    «Blocked / Unverified» مدموجة بالبصمة، مش نتائج تعرّض؛ (2) نتائج
    الترويسات بتتصحح قدام الحقائق الموثقة في نفس التشغيلة (HSTS من
    HTTP أو رغم وجوده = إيجابية كاذبة؛ CSP موجود = محدود مش غايب؛
    Clickjacking من غير تحليل frame-ancestors مش مؤكد؛ كوكي
    Cloudflare مش جلسة)؛ (3) دمج السبب الجذري الواحد عبر الأدوات."""
    import collections as _col
    gt = _header_ground_truth(rep)

    # ---- (1) سطور اكتشاف المحتوى: بصمات وردود محجوبة ----
    parsed = {}
    fp_paths = _col.defaultdict(set)
    for f in structured:
        m = _CONTENT_LINE_RE.match(f.get('evidence') or '')
        if m:
            st, path, size = int(m.group(1)), m.group(2), m.group(3)
            parsed[f['id']] = (st, path, size)
            if size != '?':
                fp_paths[(st, int(size))].add(path)
    catchall = {k for k, v in fp_paths.items() if len(v) >= 3}
    out = []
    blocked_pool = _col.defaultdict(list)
    for f in structured:
        p = parsed.get(f['id'])
        if p:
            st, path, size = p
            is_catchall = size != '?' and (st, int(size)) in catchall
            if st in (401, 403) or (is_catchall
                                    and f.get('explainer_id')
                                    in _PATH_EVIDENCE_IDS):
                # رد محجوب (أو صفحة catch-all موحدة) مش دليل تعرّض:
                # بيتحجز في مجموعة المحجوب لحد ما يندمج بالبصمة
                blocked_pool[(st, size)].append((f, path))
                continue
            if f.get('explainer_id') == 'api-schema-public' and st == 200:
                f['limitations'] = ('المسار رد 200 لكن جسم المخطط نفسه '
                                    'لم يُقرأ في التشغيلة دي — الوجود '
                                    'محتمل، والمحتوى مش موثق.')
        out.append(f)
    for (st, size), items in blocked_pool.items():
        paths = sorted({path for _f, path in items})
        tools = sorted({t for f, _p in items for t in f['tools']})
        entry = _EXPLAINER_BY_ID.get('blocked-paths')
        out.append({
            'id': hashlib.sha1(('blocked|%s|%s|%s'
                                % (domain, st, size)).encode('utf-8')
                               ).hexdigest()[:16],
            'type': 'blocked-paths',
            'title': entry['title'] if entry else 'مسارات محجوبة',
            'tools': tools,
            'target': domain,
            'evidence': ('%d ×%d مسار بنفس بصمة الرد [%sb]: %s%s'
                         % (st, len(paths), size, ', '.join(paths[:8]),
                            '…' if len(paths) > 8 else '')),
            'cvss': 0.0,
            'severity': 'معلوماتية',
            'status': 'Blocked / Unverified',
            'explainer_id': 'blocked-paths',
            'endpoints': paths,
            'http_status': st,
            'response_size': int(size) if str(size).isdigit() else None,
            'limitations': ('الردود محجوبة/موحدة البصمة — محتوى أي ملف '
                            'لم يُقرأ، ووجوده لا يمكن تأكيده من '
                            'التشغيلة دي.'),
        })

    # ---- (2) تصحيحات الترويسات/الكوكيز قدام الحقائق الموثقة ----
    result = []
    csp_missing = []
    for f in out:
        eid = f.get('explainer_id')
        if eid == 'hsts-missing':
            f = dict(f)
            ev = f.get('evidence') or ''
            if 'on http://' in ev:
                f['status'] = 'False Positive'
                f['cvss'] = 0.0
                f['severity'] = 'معلوماتية'
                f['limitations'] = ('اترفضت في مراجعة الدقة: الدليل من '
                                    'رد HTTP — HSTS بيتحكم من ردود '
                                    'HTTPS بس، وغيابه من HTTP مش نتيجة.')
            elif gt['hsts_max_age'] is not None:
                f['status'] = 'False Positive'
                f['cvss'] = 0.0
                f['severity'] = 'معلوماتية'
                f['limitations'] = ('اترفضت في مراجعة الدقة: هيدر HSTS '
                                    'موجود فعليًا على HTTPS في أدلة '
                                    'التشغيلة (max-age=%d).'
                                    % gt['hsts_max_age'])
            result.append(f)
            continue
        if eid == 'csp-missing':
            csp_missing.append(f)      # بتتحل بعد اللفة (دمج/تصحيح)
            continue
        if eid == 'clickjacking':
            f = dict(f)
            protected = bool(gt['xfo']) or bool(
                gt['csp'] and 'frame-ancestors' in gt['csp'].lower())
            if protected:
                f['status'] = 'False Positive'
                f['cvss'] = 0.0
                f['severity'] = 'معلوماتية'
                f['limitations'] = ('اترفضت في مراجعة الدقة: حماية '
                                    'التضمين موجودة فعليًا في أدلة '
                                    'التشغيلة (X-Frame-Options و/أو CSP '
                                    'frame-ancestors).')
            else:
                # غياب الهيدرين ملحوظ، لكن التضمين الفعلي لم يُختبر
                f['status'] = 'Potential'
                f['limitations'] = ('غياب X-Frame-Options و'
                                    'frame-ancestors ملحوظ، لكن التضمين '
                                    'الفعلي لم يُختبر — محتملة مش مؤكدة.')
            result.append(f)
            continue
        if eid == 'cookie-samesite':
            f = dict(f)
            m = re.search(r'COOKIE (\S+)', f.get('evidence') or '')
            cname = m.group(1) if m else None
            if cname and cname.lower() in _INFRA_COOKIE_NAMES:
                entry = _EXPLAINER_BY_ID.get('cf-cookie-note')
                f['explainer_id'] = 'cf-cookie-note'
                f['type'] = 'cf-cookie-note'
                if entry:
                    f['title'] = entry['title']
                f['status'] = 'Informational'
                f['cvss'] = 0.0
                f['severity'] = 'معلوماتية'
                f['limitations'] = ('الكوكي ده بنية تحتية (Cloudflare) '
                                    'مش كوكي جلسة تطبيق — أعيد تصنيفه '
                                    'في مراجعة الدقة.')
            elif not cname:
                f['status'] = 'Potential'
                f['limitations'] = ('الدليل مش مبيّن اسم الكوكي — مش '
                                    'منسوب لكوكي جلسة بعينه؛ محتملة '
                                    'لحد التحقق.')
            result.append(f)
            continue
        if eid in ('csp-limited', 'cf-cookie-note'):
            f = dict(f)
            f['status'] = 'Informational'
            result.append(f)
            continue
        result.append(f)

    # ---- (2ب) حل نتائج CSP: موجود فعليًا؟ محدود؟ ولا غايب بجد؟ ----
    if csp_missing:
        tools = sorted({t for f in csp_missing for t in f['tools']})
        if gt['csp']:
            directives = {d.strip().split(' ')[0]
                          for d in gt['csp'].lower().split(';') if d.strip()}
            if directives <= {'frame-ancestors'}:
                entry = _EXPLAINER_BY_ID.get('csp-limited')
                result.append({
                    'id': hashlib.sha1(('csp-limited|%s' % domain
                                        ).encode('utf-8')).hexdigest()[:16],
                    'type': 'csp-limited',
                    'title': entry['title'] if entry else 'CSP محدود',
                    'tools': tools,
                    'target': domain,
                    'evidence': ('CSP موجود فعليًا على HTTPS: %s'
                                 % gt['csp'][:140]),
                    'cvss': 0.0,
                    'severity': 'معلوماتية',
                    'status': 'Informational',
                    'explainer_id': 'csp-limited',
                    'limitations': ('أدوات تانية قالت «CSP مش موجود» '
                                    'بناءً على ردود مختلفة (منها رد '
                                    'تحديد معدل 429) — الدليل الأقوى '
                                    'بيثبت وجوده بسياسة محدودة.'),
                })
            else:
                f0 = dict(max(csp_missing, key=lambda x: x['cvss']))
                f0['tools'] = tools
                f0['status'] = 'False Positive'
                f0['cvss'] = 0.0
                f0['severity'] = 'معلوماتية'
                f0['limitations'] = ('اترفضت في مراجعة الدقة: CSP '
                                     'موجود فعليًا على HTTPS بسياسة '
                                     'أوسع في أدلة التشغيلة.')
                result.append(f0)
        else:
            # غايب بجد: كل الأدوات بتندمج في نتيجة سبب جذري واحدة
            merged = dict(max(csp_missing, key=lambda x: x['cvss']))
            merged['tools'] = tools
            merged['evidence_variants'] = len(csp_missing)
            if all('http://' in (f.get('evidence') or '')
                   for f in csp_missing):
                # كل الأدلة من ردود HTTP صراحة — غياب CSP هناك أضعف
                # بكتير من غيابه على HTTPS (اللي بيعدي منه التحويل)
                merged['status'] = 'Potential'
            result.append(merged)

    # ---- (3) دمج السبب الجذري لعيلة الترويسات/الكوكيز ----
    merged_out = []
    by_key = {}
    for f in result:
        eid = f.get('explainer_id')
        if eid in _HEADER_FAMILY_IDS and f['status'] not in (
                'False Positive', 'Informational'):
            m = re.search(r'COOKIE (\S+)', f.get('evidence') or '')
            disc = m.group(1).lower() if m else domain
            mp = re.search(r'(Opener|Resource|Embedder)-Policy',
                           f.get('evidence') or '')
            if mp:
                # COOP وCORP وCOEP سياسات مختلفة بأسباب جذرية مختلفة —
                # ممنوع يندمجوا لمجرد إنهم نفس الشرح (v80.4)
                disc = mp.group(1).lower()
            key = (eid, disc)
            if key in by_key:
                g = by_key[key]
                for t in f['tools']:
                    if t not in g['tools']:
                        g['tools'].append(t)
                g['evidence_variants'] = g.get('evidence_variants', 1) + 1
                if f['cvss'] > g['cvss']:
                    g['cvss'] = f['cvss']
                    g['severity'] = f['severity']
                    g['evidence'] = f['evidence']
                if f['status'] == 'Confirmed':
                    g['status'] = 'Confirmed'
                continue
            by_key[key] = f
            merged_out.append(f)
        else:
            merged_out.append(f)
    return merged_out


# ------------------------------------------------- v80.5: النطاق والأسرار --
# دروس تشغيلة lilikids1.com #9 (2026-12-01، الإصدار v80.4 حيًا):
# النتائج العشر «عالية» كلها كانت أنماط أسرار (js-secret-pattern)
# وكلها «محتملة»، وكلها على أصول بره النطاق المعتمد أصلًا: 8 على
# CDN منصة Salla (cdn.assets.salla.network)، وواحدة في jquery.min.js
# على cdnjs، وواحدة على ucp.dev. المحرك كان بيقتطع الـ host من
# الرابط في extract_target وبيحتفظ بالمسار بس، فالأصل الخارجي كان
# بيبان كأنه أصل الهدف نفسه. وكمان: نفس ملف ticketing اتسجل 5 مرات
# (5 أنماط مختلفة في نفس الأصل) وproduct-card مرتين (أداتين) —
# تضخيم عدد من غير سبب. و«الثقة» كانت بتتاخد ميكانيكيًا من الحالة
# (_STATUS_CONFIDENCE) فأي «محتملة» بقت ثقتها «متوسطة» حتى لو
# دليلها مجرد مطابقة Regex. الطبقة دي بتصلح التلاتة:
# (1) تصنيف نطاق لكل نتيجة (معتمد/فرعي معتمد/خارج النطاق) —
#     الخارجي بيبقى «مرجع خارج النطاق»: سياقي بس، بره كل عدّ
#     خطورة/حالة، وممنوع يتحول لهدف فحص أو اختبار.
# (2) تصنيف أسرار خماسي لكل نتيجة من عيلة الأسرار، وتجميع نتائج
#     العيلة حسب الأصل المُطبّع (نتيجة واحدة للأصل بقائمة وقائع).
# (3) ثقة مبنية على نوع الدليل مش على الخطورة ولا الحالة وحدها،
#     وأساس تأثير منفصل (مثبت/متوقع).

# مالكو أطراف تالتة معروفون من لاحقة الـ host — للتوسيم السياقي بس
_THIRD_PARTY_OWNERS = [
    ('salla.network', 'منصة Salla (CDN المنصة المستضيفة)'),
    ('salla.dev', 'منصة Salla (واجهات المنصة)'),
    ('salla.cloud', 'منصة Salla'),
    ('cloudflare.com', 'Cloudflare (CDN)'),
    ('cloudflareinsights.com', 'Cloudflare (تحليلات)'),
    ('ucp.dev', 'UCP (مواصفات التجارة الموحدة)'),
    ('jsdelivr.net', 'jsDelivr (CDN مكتبات)'),
    ('unpkg.com', 'unpkg (CDN مكتبات)'),
    ('googleapis.com', 'Google (خدمات/خطوط)'),
    ('gstatic.com', 'Google (أصول ثابتة)'),
    ('githubusercontent.com', 'GitHub (محتوى خام)'),
    ('github.com', 'GitHub'),
    ('w3.org', 'W3C (مواصفات)'),
    ('json-schema.org', 'JSON Schema (مواصفات)'),
    ('verisign.com', 'Verisign (سجل RDAP)'),
]

# ملفات مكتبات عامة معروفة: مطابقة نمط جواها مش سر مكشوف — دي
# أكواد مكتبات منشورة للعالم كله (قاعدة تصنيف «قيمة اختبار/نائبة»)
_PUBLIC_LIBRARY_RE = re.compile(
    r'(?:^|/)(?:jquery(?:[-.][\d.]+)?(?:\.min)?\.js|bootstrap(?:\.min)?\.(?:js|css)'
    r'|angular(?:\.min)?\.js|react(?:-dom)?(?:\.min)?\.js|vue(?:\.min)?\.js'
    r'|lodash(?:\.min)?\.js|moment(?:\.min)?\.js|popper(?:\.min)?\.js'
    r'|swiper(?:-bundle)?(?:\.min)?\.js|axios(?:\.min)?\.js'
    r'|chart(?:\.min)?\.js|select2(?:\.min)?\.js|slick(?:\.min)?\.js)$',
    re.I)

# أنماط معرّفات عامة بالتصميم (مش أسرار): معرّف حساب/تطبيق Twilio
# بيتنشر في الكود العام عمدًا — السر هو الـ Auth Token بس. أي نمط
# بينتهي بـ _sid أو اسمه client_id/public_key/app_id معرّف عام.
_PUBLIC_ID_EXACT = {'twilio_account_sid', 'twilio_app_sid',
                    'client_id', 'public_key', 'app_id', 'account_sid',
                    'app_sid'}


def _is_public_identifier_pattern(pat):
    p = (pat or '').lower()
    return p in _PUBLIC_ID_EXACT or p.endswith('_sid')


def _third_party_owner(host):
    h = (host or '').lower()
    for suffix, label in _THIRD_PARTY_OWNERS:
        if h == suffix or h.endswith('.' + suffix):
            return label
    return 'طرف تالت (%s)' % h


def _first_url(text):
    m = re.search(r'https?://[^\s\]\)"\']+', text or '')
    return m.group(0) if m else None


def _url_host(url):
    m = re.match(r'https?://([^/:?#]+)', url or '')
    return m.group(1).lower() if m else None


def _scope_context(rep, tool, domain):
    """(مجموعة المضيفين المعتمدين صراحة، وضع صارم؟) من قسم SCOPE في
    التقرير الخام: سطور «SCOPE <host> | معتمد للفحص» هي الاعتماد،
    و«مستبعد» استبعاد صريح. الوضع الصارم بيشتغل بس لما القسم موجود
    فعليًا (تشغيلات full الحالية) — غيابه (أوضاع/تقارير أقدم) بيخلي
    النطاق = الدومين ونطاقاته الفرعية زي ما المحرك كان دايمًا."""
    approved = set()
    strict = False
    for nm, body in sec_split(rep or '', tool):
        if nm != 'scope':
            continue
        for line in body.splitlines():
            m = re.match(r'\s*SCOPE\s+(\S+)\s*\|\s*(معتمد|مستبعد)', line)
            if m:
                strict = True
                if m.group(2) == 'معتمد':
                    approved.add(m.group(1).lower())
    return approved, strict


_SUBJECT_URL_RES = (
    re.compile(r'^SECFIND\s+\S+\s+in\s+(https?://\S+)'),
    re.compile(r'^MANTRA-SECRET\s+in\s+(https?://\S+)'),
    re.compile(r'^JSLUICE-SECRET\s+\S+\s+in\s+(https?://\S+)'),
    re.compile(r'^JSLUICE\s+(https?://\S+)'),
    re.compile(r'^X8\s+(https?://\S+)'),
    # v80.5 (إغلاق P2): صيغ cariddi كانت غايبة من هنا، فأي نتيجة
    # cariddi على رابط خارجي كانت بتتقرا كأن موضوعها هو الهدف
    # نفسه وبتفضل «داخل النطاق» مهما كان الرابط — دلوقتي موضوعها
    # بيتحسب من الرابط نفسه زي باقي الأدوات.
    re.compile(r'^CARIDDI-SECRET\s+\S+\s+in\s+(https?://\S+)'),
    re.compile(r'^CARIDDI\s+(https?://\S+)'),
)


def _asset_of(f):
    """(رابط أصل الموضوع، مضيفه) — «الأصل» هو موضوع النتيجة مش أي
    رابط يظهر في نصها:
    - سطر جرد (الرابط نفسه هو السطر) ⇒ الرابط هو الموضوع.
    - صيغ موضوعية معروفة (SECFIND/MANTRA/JSLUICE/X8: الرابط بعد
      البادئة هو الملف المفحوص نفسه) ⇒ الرابط هو الموضوع.
    - غير كده (رؤوس/كوكيز/CORS/أدلة مركّبة من طبقة التحقق):
      الموضوع هو هدف النتيجة نفسه — أي رابط جوه النص قيمة سياسة
      أو مصدر (زي https://s.salla.sa جوه قيمة frame-ancestors)
      مش أصل مفحوص، والهدف لو رابط كامل بناخد مضيفه."""
    ev = f.get('evidence') or ''
    url = ''
    if ev.startswith('http'):
        url = _first_url(ev)
    else:
        for rx in _SUBJECT_URL_RES:
            m = rx.match(ev)
            if m:
                url = m.group(1)
                break
    if not url:
        t = f.get('target') or ''
        if t.startswith('http'):
            url = t
    return url, _url_host(url) if url else None


def _scope_classify(f, domain, approved, strict):
    """(النطاق، المالك) لنتيجة واحدة:
    - مفيش أصل موضوع ⇒ موضوعها الدومين نفسه (داخل النطاق).
    - المضيف هو الدومين ⇒ داخل النطاق؛ مضيف معتمد صراحة ⇒ نطاق
      فرعي معتمد.
    - مضيف loopback (127.*/localhost) ⇒ بديل محلي للهدف في
      العينات الملتقطة، عمره ما كان أصل طرف تالت (ومدخلات JS
      الإنتاجية بتتفلتر في الـ workflow أصلًا) ⇒ داخل النطاق.
    - رابط خارجي طريقه بيحتوي الدومين كجزء مسار (استعلام RDAP عن
      الدومين نفسه مثلًا) ⇒ موضوعه الدومين، والرابط مصدر دليل بس.
    - غير كده ⇒ خارج النطاق، والمالك هو الطرف التالت صاحب الأصل."""
    url, host = _asset_of(f)
    if not url or not host:
        return 'in-scope', 'مالك الهدف (%s)' % domain
    dom_host = (domain or '').split(':')[0]
    if host == dom_host or host == domain:
        return 'in-scope', 'مالك الهدف (%s)' % domain
    if host in approved:
        return 'approved-subdomain', 'مالك الهدف (%s)' % domain
    if host == 'localhost' or host == '::1' or host.startswith('127.'):
        return 'in-scope', 'مالك الهدف (%s)' % domain
    if host.endswith('.' + dom_host):
        if strict:
            return 'out-of-scope', _third_party_owner(host)
        return 'in-scope', 'مالك الهدف (%s)' % domain
    # استعلام «عن» الدومين عند خدمة خارجية (RDAP/WHOIS): موضوع
    # النتيجة هو الدومين نفسه — الخدمة مصدر دليل مش أصل مفحوص
    path = re.sub(r'^https?://[^/]+', '', url)
    if dom_host in path.split('/'):
        return 'in-scope', 'مالك الهدف (%s)' % domain
    return 'out-of-scope', _third_party_owner(host)


def _normalize_asset(url):
    """(مضيف، مسار مُطبّع): توحيد صيغ نفس الأصل (../ و./ والاستعلام
    والهاش) عشان وقائع نفس الملف تتجمع بدل ما تتكرر — حادثة
    ucp.dev: نفس الـ bundle اتسجل بمسارين /../../ و/../../../."""
    if not url:
        return None, None
    host = _url_host(url)
    path = re.sub(r'^https?://[^/]+', '', url).split('?')[0].split('#')[0]
    import posixpath as _pp
    path = _pp.normpath('/' + path.lstrip('/'))
    return host, path


_SECRET_EVIDENCE_RE = re.compile(
    r'^(SECFIND|MANTRA-SECRET|JSLUICE-SECRET)\b')


# ============ v80.5 (إغلاق P1): فئات دليل nuclei ============
# مطابقة قالب nuclei لوحدها مش إثبات ثغرة: القالب ممكن يكون
# كشفي (بصمة/إصدار/RDAP) أو مطابقة نمط من غير ما يعرض أي محتوى
# من الاستجابة. التأكيد محفوظ لفئة verified-response بس:
# شدة عالية/حرجة + بيانات مستخرجة فعلية من الاستجابة (علامة
# [extracted] اللي grab_nuclei بيحتفظ بيها من غير القيم).
_NUCLEI_DETECT_ID_RE = re.compile(
    r'(detect|fingerprint|tech|waf|tls|ssl|rdap|whois|robots|'
    r'security-txt|favicon|enum|version|txt-|aaaa-|dns-names|'
    r'issuer|missing-security-headers)', re.I)

_NUCLEI_NOT_CONFIRMED_REASONS = {
    'template-match':
        'مطابقة قالب nuclei فقط — سطر النتيجة لا يحمل أي بيانات '
        'مستخرجة من الاستجابة، فالمطابقة مؤشر أولي مش إثبات ثغرة',
    'detection':
        'قالب nuclei كشفي/معلوماتي (بصمة أو إصدار أو سجل عام) — '
        'ملاحظة كشف، مش ثغرة مثبتة',
    'extracted-match':
        'القالب استخرج بيانات من الاستجابة، لكن شدة القالب أو '
        'طبيعته الكشفية لا تكفي لاعتبار الثغرة مثبتة',
}


def _nuclei_evidence_class(text, entry=None):
    """فئة دليل نتيجة nuclei من سطرها المُجمّع «[شدة] قالب هدف»:
    verified-response / extracted-match / detection /
    template-match (انظر التعليق فوق).

    verified-response ليها طريقان:
    ١) شدة عالية/حرجة + بيانات مستخرجة + القالب مش كشفي: القالب
       أثبت حالة قابلة للاستغلال بمحتوى فعلي من الاستجابة.
    ٢) بيانات مستخرجة + الشرح المطابق من CONFIG_CONFIRMED_IDS:
       وقائع الملاحظة المباشرة الموثقة (زي DNSSEC من سجل RDAP:
       قيمة secureDNS المستخرجة نفسها هي إثبات الواقعة — ده
       مسار التأكيد الأرضي بتاع v80.4 وفضل Confirmed في تشغيلة
       #9 ومراجعة الجولة الأولى، وكسره كان هيرجّع نتيجة موثقة
       لاشتباه من غير سبب).
    مطابقة عارية (من غير [extracted]) عمرها ما تأكد — حتى مع
    شرح من CONFIG_CONFIRMED_IDS (قالب axfr من غير سجلات
    مستخرجة = مطابقة قالب بس)."""
    t = text or ''
    m = re.match(r'\[(critical|high|medium|low|info)\]\s+(\S+)',
                 t, re.I)
    if not m:
        return 'template-match'
    sev, tid = m.group(1).lower(), m.group(2).lower()
    has_ext = '[extracted]' in t
    if has_ext and entry is not None \
            and entry.get('id') in CONFIG_CONFIRMED_IDS:
        return 'verified-response'
    if sev in ('critical', 'high') and has_ext \
            and not _NUCLEI_DETECT_ID_RE.search(tid):
        return 'verified-response'
    if sev == 'info' or _NUCLEI_DETECT_ID_RE.search(tid):
        return 'detection'
    if has_ext:
        return 'extracted-match'
    return 'template-match'


def _is_secret_finding(f):
    """عيلة الأسرار: شرح js-secret-pattern أو سطر دليل من محولات
    SecretFinder/Mantra/jsluice-secrets."""
    if f.get('explainer_id') == 'js-secret-pattern':
        return True
    if (f.get('type') or '').split(':')[0] in ('secretfinder', 'mantra',
                                               'jsluicesec'):
        return True
    return bool(_SECRET_EVIDENCE_RE.match(f.get('evidence') or ''))


def _secret_pattern_of(f):
    """اسم النمط من سطر الدليل (من غير أي قيمة — المحولات بتسقط
    القيم بالتصميم أصلًا)."""
    ev = f.get('evidence') or ''
    m = re.match(r'SECFIND\s+(\S+)\s+in\s+', ev)
    if m:
        return m.group(1)
    m = re.match(r'JSLUICE-SECRET\s+(\S+)\s+in\s+', ev)
    if m:
        return m.group(1)
    if ev.startswith('MANTRA-SECRET'):
        return 'mantra-generic-secret'
    return f.get('type') or 'secret-pattern'


def _secret_occurrence_count(f):
    m = re.search(r'\bx(\d+)\s*$', (f.get('evidence') or '').strip())
    return int(m.group(1)) if m else 1


def _verified_secret_gate(f):
    """بوابة «سر مكشوف موثق»: بتتفتح بس بدليل شكل قيمة (value_shape:
    طول + فئة حروف + فئة إنتروبيا) من غير القيمة نفسها — ومفيش محوّل
    حالي بيصدر الدليل ده أصلًا (المحولات بتسقط القيم بالتصميم)،
    فالبوابة مقفولة بنيويًا في خط الإنتاج الحالي: أقصى ما توصله
    نتيجة سر هو «نمط سر» لحد ما مراجعة بشرية توثق التعرض. التوثيق
    هنا بيعني توثيق التعرّض (القيمة موجودة في أصل عام) — صلاحية
    السر نفسه ممنوع اختبارها أو استعمالها بأي شكل."""
    shape = f.get('value_shape')
    if not isinstance(shape, dict):
        return False
    return (int(shape.get('length') or 0) >= 16
            and shape.get('charset') in ('base64', 'hex', 'alnum-mixed')
            and shape.get('entropy') in ('high', 'medium-high'))


def classify_secret(f, scope):
    """التصنيف الخماسي لنتيجة سر واحدة (بعد التجميع حسب الأصل):
    الترتيب مقصود — النطاق أولًا، فالمكتبات العامة، فالمعرّفات
    العامة، فبوابة التوثيق، و«نمط سر» هو السقف الافتراضي."""
    if scope == 'out-of-scope':
        return 'Out-of-Scope Reference'
    _host, path = _normalize_asset(_asset_of(f)[0])
    pats = [o.get('pattern', '') for o in f.get('occurrences') or []]
    if not pats:
        pats = [_secret_pattern_of(f)]
    if path and _PUBLIC_LIBRARY_RE.search(path):
        return 'Placeholder / Test Value'
    if any(re.search(r'(?i)(example|test|dummy|placeholder|sample)',
                     p) for p in pats):
        return 'Placeholder / Test Value'
    if pats and all(_is_public_identifier_pattern(p) for p in pats):
        return 'Public Identifier'
    if _verified_secret_gate(f):
        return 'Verified Exposed Secret'
    return 'Secret Pattern'


def apply_v805_classification(structured, rep, tool, domain):
    """طبقة v80.5: تجميع عيلة الأسرار حسب الأصل المُطبّع ← تصنيف
    الأسرار الخماسي ← تصنيف النطاق لكل نتيجة. الخارج عن النطاق
    بيتحول «Out of Scope»: خطورة معلوماتية وCVSS صفر، وبيفضل
    موثق في القائمة كمرجع سياقي (بره أي عدّ — العدّات بتستبعده
    بالحالة)."""
    approved, strict = _scope_context(rep, tool, domain)

    # ---- (1) تجميع الأسرار حسب الأصل المُطبّع ----
    out = []
    secret_groups = {}
    for f in structured:
        if _is_secret_finding(f):
            host, path = _normalize_asset(_asset_of(f)[0])
            gkey = (host, path)
            if gkey in secret_groups:
                g = secret_groups[gkey]
                g['occurrences'].append({
                    'pattern': _secret_pattern_of(f),
                    'tool': (f.get('tools') or ['?'])[0],
                    'count': _secret_occurrence_count(f)})
                for t in f.get('tools') or []:
                    if t not in g['tools']:
                        g['tools'].append(t)
                g['merged_ids'] = g.get('merged_ids', []) + [f['id']]
                continue
            f = dict(f)
            f['occurrences'] = [{
                'pattern': _secret_pattern_of(f),
                'tool': (f.get('tools') or ['?'])[0],
                'count': _secret_occurrence_count(f)}]
            secret_groups[gkey] = f
            out.append(f)
        else:
            out.append(f)
    for f in out:
        if _is_secret_finding(f):
            f['occurrence_count'] = sum(
                o['count'] for o in f.get('occurrences') or [])

    # ---- (2) النطاق + تصنيف الأسرار ----
    for f in out:
        scope, owner = _scope_classify(f, domain, approved, strict)
        f['scope'] = scope
        f['scope_owner'] = owner
        _url, host = _asset_of(f)
        f['asset_host'] = host or ''
        if _is_secret_finding(f):
            f['secret_class'] = classify_secret(f, scope)
            if f['secret_class'] in ('Public Identifier',
                                     'Placeholder / Test Value'):
                # معرّف عام أو قيمة نائبة: مش سر — الخطورة الاسمية
                # بتاعة شرح الأنماط ما تنطبقش عليها
                f['cvss'] = 0.0
                f['severity'] = 'معلوماتية'
                note = ('أعيد تصنيفها في مراجعة v80.5: %s — مش سر '
                        'مكشوف.' % f['secret_class'])
                f['limitations'] = ((f.get('limitations') or '')
                                    + (' ' if f.get('limitations')
                                       else '') + note).strip()
            elif f['secret_class'] == 'Secret Pattern':
                note = ('تصنيف v80.5: Secret Pattern — تطابق نمط '
                        '(regex) بس؛ مش إثبات إن القيمة سر حقيقي '
                        'ولا إنها مكشوفة لغير مصرح له.')
                f['limitations'] = ((f.get('limitations') or '')
                                    + (' ' if f.get('limitations')
                                       else '') + note).strip()
        if scope == 'out-of-scope':
            f['status'] = 'Out of Scope'
            f['cvss'] = 0.0
            f['severity'] = 'معلوماتية'
            note = ('مرجع خارج النطاق المعتمد (الأصل: %s — %s): '
                    'سياقي فقط — لم يُفحص ولم يُختبر ولا يدخل في '
                    'أي عدّ نتائج.' % (host or '؟', owner))
            f['limitations'] = ((f.get('limitations') or '')
                                + (' ' if f.get('limitations')
                                   else '') + note).strip()

    # ---- (3) أدلة nuclei: فئة الدليل + سبب عدم التأكيد ----
    # فئة الدليل بتتسجل على النتيجة نفسها، وسبب عدم التأكيد
    # بيتحط في حقل مستقل + قيد القيود. والخطوة بتفرض القاعدة
    # كثابت نهائي على نتائج nuclei الخالصة: مفيش نتيجة nuclei
    # «مؤكدة» من غير دليل verified-response (بمساريه الموثقين
    # في _nuclei_evidence_class) — وعيلة الرؤوس مستثناة لأن
    # تأكيدها بييجي من حقائق الرؤوس الموثقة في طبقة v80.4.
    for f in out:
        if 'nuclei' not in (f.get('tools') or []):
            continue
        if f.get('status') == 'Out of Scope':
            continue
        eclass = _nuclei_evidence_class(
            f.get('evidence') or '',
            {'id': f.get('explainer_id')} if f.get('explainer_id')
            else None)
        f['evidence_class'] = eclass
        if (f.get('status') == 'Confirmed'
                and eclass != 'verified-response'
                and set(f.get('tools') or []) == {'nuclei'}
                and f.get('explainer_id') not in _HEADER_FAMILY_IDS):
            # الثابت بينطبق على نتائج nuclei الخالصة بس: النتيجة
            # المدموجة مع أداة تانية تأكيدها ممكن يكون جاي من
            # الأداة التانية (انعكاس Dalfox موثق، ترويسة أرضية…)
            # وممنوع يتكسر من دليل nuclei لوحده.
            f['status'] = 'Potential'
        if (f.get('status') == 'Potential'
                and eclass != 'verified-response'):
            reason = _NUCLEI_NOT_CONFIRMED_REASONS[eclass]
            f['not_confirmed_reason'] = reason
            lim = f.get('limitations') or ''
            if 'قالب nuclei' not in lim and 'مطابقة قالب' not in lim:
                f['limitations'] = ((lim + ' ') if lim else '') + reason

    return out


# أنماط/أنواع دليلها مجرد مطابقة اسم/نمط — ثقتها منخفضة مهما كانت
# خطورتها الاسمية (فصل الثقة عن الخطورة، v80.5)
_LOW_CONFIDENCE_EIDS = {'js-secret-pattern', 'version-cve-match',
                        'internetdb-vuln'}


def _confidence_for(f):
    """ثقة مبنية على طبيعة الدليل: «مؤكدة» هنا تعريفها ملاحظة
    مباشرة موثقة من الأداة نفسها فثقتها عالية؛ «محتملة» ثقتها
    متوسطة بدليل انعكاس/نمط محدد، ومنخفضة لو الدليل مجرد مطابقة
    نمط/اسم (أسرار Regex، مطابقة إصدار بقاعدة CVE) — والخطورة
    (CVSS) ممنوع ترفع الثقة أو تخفضها بأي شكل."""
    st = f.get('status')
    if st in ('Confirmed', 'False Positive'):
        # المؤكدة ملاحظة مباشرة؛ والمرفوضة اترفضت قدام دليل فعلي
        return 'high'
    if st == 'Potential':
        if f.get('explainer_id') in _LOW_CONFIDENCE_EIDS \
                or f.get('type') == 'js-secret-pattern' \
                or f.get('secret_class') in (
                        'Secret Pattern', 'Public Identifier',
                        'Placeholder / Test Value') \
                or f.get('evidence_class') in (
                        'template-match', 'detection'):
            # v80.5 (إغلاق P1): مطابقة قالب nuclei العارية أو
            # الكشفية ثقتها منخفضة مهما كانت شدة القالب الاسمية —
            # الثقة من طبيعة الدليل مش من الخطورة.
            return 'low'
        return 'medium'
    # معلوماتية/محجوبة/خارج النطاق: المحتوى غير موثق أو سياقي
    return 'low'


def _finding_kind(f):
    """نوع النتيجة للعرض: ثغرة / ملاحظة تقوية / معلومات / مرجع.
    ملاحظات الترويسات والكوكيز تقوية (Hardening) — مش ثغرات
    مثبتة الاستغلال، والتقارير لازم تسميها كده."""
    if f.get('scope') == 'out-of-scope' or f.get('status') == 'Out of Scope':
        return 'reference'
    if f.get('status') == 'Informational':
        return 'informational'
    if f.get('evidence_class') == 'detection':
        # v80.5 (إغلاق P1): قوالب nuclei الكشفية ملاحظات معلومات
        # (بصمة/إصدار/سجل عام) — مش ثغرات ولو اتجمعت مع نتيجة تانية.
        return 'informational'
    cat = _category_for(f)
    if cat in ('headers', 'cookies'):
        return 'hardening'
    return 'vulnerability'


def counts_consistency_errors(structured, counts, status_counts):
    """فحص اتساق العدّات (v80.5): العدّات اللي في ترويسة التقرير
    والـ JSON لازم تتطابق مع قائمة النتائج نفسها بالحرف — أي
    اختلاف بيرجع كقائمة أخطاء بدل ما يعدي بصمت."""
    errs = []
    crit, high, med, low = counts
    exp = {
        'critical': len([f for f in structured if f['cvss'] >= 9]),
        'high': len([f for f in structured if 7 <= f['cvss'] < 9]),
        'medium': len([f for f in structured if 4 <= f['cvss'] < 7]),
        'low': len([f for f in structured if 0 < f['cvss'] < 4]),
    }
    got = {'critical': crit, 'high': high, 'medium': med, 'low': low}
    for k in exp:
        if exp[k] != got[k]:
            errs.append('counts.%s: محسوب %d والمعلن %d'
                        % (k, exp[k], got[k]))
    for st, n in (status_counts or {}).items():
        exp_n = len([f for f in structured if f['status'] == st])
        if exp_n != n:
            errs.append('status_counts[%s]: محسوب %d والمعلن %d'
                        % (st, exp_n, n))
    oos = [f for f in structured if f.get('status') == 'Out of Scope']
    if any(f['cvss'] > 0 for f in oos):
        errs.append('نتائج خارج النطاق بـ CVSS موجب — لازم صفر')
    return errs


def _category_for(f):
    """فئة النتيجة في النموذج الموسع (v80.4) — من الشرح أو الأدوات."""
    eid = f.get('explainer_id') or ''
    if eid in ('hsts-missing', 'hsts-weak', 'csp-missing', 'csp-limited',
               'csp-weak', 'csp-unsafe-inline', 'clickjacking',
               'permissions-policy', 'referrer-policy-missing',
               'x-content-type', 'cross-origin-policies', 'mixed-content',
               'sri-missing'):
        return 'headers'
    if eid.startswith('cookie-') or eid == 'cf-cookie-note':
        return 'cookies'
    if eid in ('sensitive-paths', 'blocked-paths', 'env-file-exposure',
               'git-exposure', 'directory-listing'):
        return 'sensitive-files'
    if eid in ('api-schema-public', 'graphql-exposure', 'openapi-lint'):
        return 'api'
    if 'tls' in eid or 'cert' in eid:
        return 'tls'
    if eid.startswith('dns') or eid in (
            'spf-missing', 'dmarc-missing', 'dmarc-weak', 'mtasts-missing',
            'mailsec-notes', 'dangling-cname'):
        return 'dns-email'
    if f.get('tools') and all(t in CODE_TOOLS for t in f['tools']):
        return 'code'
    return 'general'


def _extend_finding(f, entry, when):
    """حقول نموذج v80.4 الموسع — بتتعبى من الدليل الفعلي بس؛ أي حقل
    مالوش مصدر في الدليل بيبقى None/فاضي، ممنوع اختراع قيم."""
    ev = f.get('evidence') or ''
    f.setdefault('limitations', '')
    f['finding_id'] = f['id']
    f['category'] = _category_for(f)
    # v80.5: الثقة من طبيعة الدليل (مش من الحالة ولا الخطورة)،
    # وأساس التأثير منفصل: مثبت للمؤكدة بس، ومتوقع لغيرها
    f['confidence'] = _confidence_for(f)
    f['impact_basis'] = ('proven' if f['status'] == 'Confirmed'
                         else 'expected' if f['status'] == 'Potential'
                         else 'none')
    f['finding_kind'] = _finding_kind(f)
    f.setdefault('scope', 'in-scope')
    f.setdefault('scope_owner', 'مالك الهدف')
    f.setdefault('asset_host', _asset_of(f)[1] or '')
    f['verification_status'] = f['status']
    f['endpoint'] = f.get('target')
    m = _CONTENT_LINE_RE.match(ev)
    # نتائج مركبة (المحجوبة المدموجة) بتيجي بقيمها جاهزة من طبقة
    # التحقق — التحليل من الدليل هو الأساس، والقيمة الجاهزة بديله
    f['http_status'] = int(m.group(1)) if m else f.get('http_status')
    f['response_size'] = (int(m.group(3)) if m and m.group(3) != '?'
                          else f.get('response_size'))
    mm = re.match(r'^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)\b', ev)
    f['http_method'] = mm.group(1) if mm else None
    f['response_fingerprint'] = (
        '%s:%s' % (f['http_status'], f['response_size'])
        if f['http_status'] and f['response_size'] else None)
    mc = re.search(r'content-type[:= ]+([\w.+-]+/[\w.+-]+)', ev, re.I)
    f['response_content_type'] = mc.group(1) if mc else None
    mr = re.search(r'\[Redirecting to (https?://[^\]\s]+)', ev) \
        or re.search(r'->\s*(https?://\S+)', ev)
    f['redirect_destination'] = mr.group(1) if mr else None
    f['timestamp'] = when
    f['evidence_source'] = list(f.get('tools') or [])
    f['scanner'] = list(f.get('tools') or [])
    f['raw_evidence'] = ev
    f['technical_explanation'] = entry['what'] if entry else ''
    f['impact'] = entry['impact'] if entry else ''
    f['remediation'] = entry['fix'] if entry else ''
    return f


# أدوات أساسية: فشل أي واحدة فيهم بيخلي التشغيلة «نجاح جزئي» —
# نجاح الـ workflow العام مش معناه إن الفحص اكتمل (v80.4)
ESSENTIAL_TOOLS = {'recon', 'dnsval', 'nmap', 'rustscan', 'naabu',
                   'httpx', 'nuclei', 'zap', 'testssl', 'sslyze',
                   'sslscan', 'wapiti', 'ffuf', 'ferox', 'headeraudit',
                   'webexposure', 'exposurecheck', 'subfinder', 'katana',
                   'nikto', 'cmseek', 'gowitness', 'wafw00f'}

# الأساسي اللي المنسّق بيبعته كاستدعاء run_tool مستقل في وضع full
# وبيبقى له سطر مانيفست باسمه: دول بس اللي غيابهم من المانيفست
# معناه إنهم ما اشتغلوش أصلًا. الباقي من الأساسي (naabu/subfinder/
# katana/wafw00f) بيشتغل جوه أوامر أدوات تانية (recon/httpx) ومش
# بيبقى له سطر مستقل أبدًا — فغيابه مش نقص (متحقق من مانيفست
# تشغيلة حقيقية كاملة: run #7).
EXPECTED_MANIFEST_TOOLS = ESSENTIAL_TOOLS - {'naabu', 'subfinder',
                                             'katana', 'wafw00f'}

# صياغات أسباب تخطي عدم الانطباق في مانيفستات أقدم (قبل ما يبقى
# للحالة اسم صريح NOT-APPLICABLE في الـ workflow): المنسّق فحص
# حالة الهدف ولقى إن الأداة ملهاش حاجة تختبرها فعلًا.
_NA_REASON_MARKERS = ('المنسّق:', 'مش منطبق', 'مفيش نقطة GraphQL',
                      'مفيش مخطط', 'مفيش روابط بباراميترات',
                      'مفيش باراميترات', 'مفيش ملف', 'مفيش مانيفستات',
                      'مفيش قوالب', 'مفيش بيئة متاحة')


def is_not_applicable(entry):
    """هل سطر المانيفست ده تخطي عدم انطباق؟ (المنسّق قرر من حالة
    الهدف إن الأداة مش منطبقة: بورت مقفول، مش ووردبريس، مفيش
    نقطة GraphQL، مفيش ملفات من نوع الأداة...). بييجي بحالة
    NOT-APPLICABLE الصريحة من الـ workflow الحالي، أو بسبب
    بصياغة عدم انطباق في سطور SKIPPED أقدم. تخطي البروفايل
    («بروفايل سريع/قياسي...») مش عدم انطباق: الأداة منطبقة
    والوضع اختار ما يشغّلهاش — ده تخطي حقيقي."""
    st = entry.get('status')
    if st == 'NOT-APPLICABLE':
        return True
    if st != 'SKIPPED':
        return False
    reason = entry.get('reason') or ''
    return any(m in reason for m in _NA_REASON_MARKERS)


def run_status_detail(manifest, tool=None):
    """تفصيل حالة التشغيل من المانيفست (متابعة v80.4): فشل أداة
    أساسية، أو غيابها من المانيفست أصلًا، أو تخطيها وهي منطبقة —
    أي واحدة من التلاتة = Partial Success. تخطي عدم الانطباق
    (is_not_applicable) محايد: الأداة مكنش ليها حاجة تختبرها.
    بيرجع dict: status/failed/missing/skipped (قوائم مرتبة)."""
    last = {}
    for e in (manifest or []):
        t = e.get('tool')
        if t:
            last[t] = e
    failed = sorted(t for t, e in last.items()
                    if e.get('status') == 'FAILED'
                    and t in ESSENTIAL_TOOLS)
    skipped = sorted(t for t, e in last.items()
                     if e.get('status') == 'SKIPPED'
                     and t in ESSENTIAL_TOOLS
                     and not is_not_applicable(e))
    if tool == 'full':
        expected = EXPECTED_MANIFEST_TOOLS
    elif tool in EXPECTED_MANIFEST_TOOLS:
        expected = {tool}
    else:
        expected = set()
    # مانيفست فاضي أصلًا (الملف غايب/ما اتكتبش) = الحالة Unknown
    # مش نقص أدوات: مفيش أي سجل نحكم منه. النقص بيتحسب بس لما
    # فيه مانيفست فعلي ناقصه أدوات متوقعة.
    missing = sorted(t for t in expected if t not in last) \
        if manifest else []
    if failed or skipped or missing:
        status = 'Partial Success'
    elif manifest:
        status = 'Success'
    else:
        status = 'Unknown'
    return {'status': status, 'failed': failed,
            'missing': missing, 'skipped': skipped}


def status_problem_phrase(detail):
    """صياغة عربية دقيقة لأسباب النجاح الجزئي (من غير ما يتقال
    «فشلت» على أداة ما اتسجلتش أو اتخطت)."""
    parts = []
    if detail['failed']:
        parts.append('فشلت: ' + ', '.join(detail['failed']))
    if detail['missing']:
        parts.append('ما اتسجلتش في المانيفست أصلًا: '
                     + ', '.join(detail['missing']))
    if detail['skipped']:
        parts.append('اتخطت وهي منطبقة: '
                     + ', '.join(detail['skipped']))
    return '؛ '.join(parts)


def run_status(manifest, tool=None):
    """حالة التشغيل من المانيفست: (الحالة, [الأدوات الأساسية
    الفاشلة]). الحكم الكامل (فشل/غياب/تخطي منطبق) في
    run_status_detail — هنا بنرجع قائمة الفاشلة بس زي ما
    المستهلكين القدام متعودين، والحالة نفسها محسوبة بالحكم
    الكامل."""
    d = run_status_detail(manifest, tool)
    return (d['status'], d['failed'])


# ------------------------------------------------------------------ المانيفست --
def load_manifest():
    """بيقرأ tools-manifest.json أو .jsonl من مجلد الشغل (كتبه الـ workflow)."""
    for name in ('tools-manifest.json', 'tools-manifest.jsonl'):
        try:
            raw = open(name, encoding='utf-8').read().strip()
        except Exception:
            continue
        if not raw:
            continue
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return data
        except Exception:
            pass
        out = []
        for line in raw.splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
        if out:
            return out
    return []


def enrich_manifest(manifest, structured):
    counts = {}
    for f in structured:
        if f.get('status') == 'Out of Scope':
            # v80.5: مرجع خارج النطاق مش «نتيجة» للأداة في العدّ —
            # الأداة اكتشفته كمرجع، والفحص الفعلي ما لمسوش
            continue
        for t in f['tools']:
            counts[t] = counts.get(t, 0) + 1
    for e in manifest:
        e['findings'] = counts.get(e.get('tool'), 0)
    return manifest


# ------------------------------------------------------------------ التقرير --
def explainer_block(entry, indent=''):
    """كتلة الشرح الرباعية بصيغة البوت القديم بالحرف (v6):
    يعني إيه؟ / الهكر ممكن يستغلها إزاي؟ / يوصل لإيه منها؟ / تتصلح إزاي؟
    (نصوص الشرح نفسها مبدأية/تعليمية زي ما هي في explainers.json.)"""
    return [
        indent + 'يعني إيه؟ ' + entry['what'],
        indent + 'الهكر ممكن يستغلها إزاي؟ ' + entry['exploit'],
        indent + 'يوصل لإيه منها؟ ' + entry['impact'],
        indent + 'تتصلح إزاي؟ ' + entry['fix'],
    ]


def _section(rep, tool, name):
    for nm, body in sec_split(rep, tool):
        if nm == name:
            return body
    return ''


def build_report_ar(tool, domain, rep, findings, counts, structured=None, manifest=None):
    """التقرير العربي الكامل — صيغة v6: قالب البوت القديم (osint-scanner) بالحرف.

    الهيكل الأساسي زي ما البوت القديم بيبعته في كل فحص:
      تقرير فحص {tool} على {domain} — بالعربي وبالمصري
      النتائج حسب الخطورة: حرجة.. | عالية.. | متوسطة.. | منخفضة..
      === اللي لقيناه وشرحه ===  (كتلة لكل نوع شرح: • العنوان (الخطورة) +
      يعني إيه؟ / الهكر ممكن يستغلها إزاي؟ / يوصل لإيه منها؟ / تتصلح إزاي؟)
      ملحوظة: الشرح ده تعليمي ودفاعي... (خاتمة البوت القديم بالنص)

    البيانات الموحدة اللي قالب البوت القديم ملوش مكان جاهز ليها بتتحط في
    امتدادات بنفس أسلوب العناوين (=== ... ===) ومن غير ما أي بيانات محسوبة
    في v5 تضيع:
      - سطر «إجمالي النتائج الموحدة» + «الخلاصة بسرعة» بعد الترويسة
        (بيانات قسم الملخص التنفيذي القديم §1).
      - تحت كل كتلة شرح: سطر «إعادة الاختبار» (بيانات §15) وأسطر حالات
        النتيجة نفسها (الهدف/الحالة/CVSS/الأدوات/الدليل المقنّع — بيانات
        أقسام §8/§9/§10/§11/§16 في صيغة الـ 18 قسم).
      - قسم «=== نتائج مسجلة من غير شرح جاهز ===» للنتائج الموحدة اللي
        ملهاش شرح (البوت القديم كان بيعديها في report_ar أصلاً).
      - قسم «=== الاستطلاع والبنية التحتية ===» (بيانات §§2-6: DNS/RDAP/ASN
        والنطاقات الفرعية والمنافذ والتقنيات وTLS).
      - قسم «=== حالة الأدوات ===» (بيانات §17/§18: الناجحة والفاشلة
        والمتخطاة بأسبابها + سطور حدود التغطية).
    """
    if structured is None:
        structured = build_structured(tool, domain, rep)
    manifest = manifest or []
    crit, high, med, low = counts
    sections = dict(sec_split(rep, tool)) if tool in ('full', 'code', 'content', 'dalfox', 'jsdeep', 'cloud', 'reconx', 'identity', 'watch') else {tool: rep}
    by_id = {e['id']: e for e in EXPLAINERS}
    code_mode = (tool == 'code')
    r = []

    # ---- الترويسة: قالب البوت القديم بالحرف ----
    r.append('تقرير فحص %s على %s — بالعربي وبالمصري' % (tool, domain))
    r.append('النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d'
             % (crit, high, med, low))
    conf = len([f for f in structured if f['status'] == 'Confirmed'])
    pot = len([f for f in structured if f['status'] == 'Potential'])
    # v80.5: إجمالي «النتائج» بيستبعد المراجع خارج النطاق (موثقة
    # بسطرها الخاص تحت) — المرجع مش نتيجة فحص
    _n_findings_total = len([f for f in structured
                             if f.get('status') != 'Out of Scope'])
    r.append('إجمالي النتائج الموحدة بعد إزالة التكرار: %d (مؤكدة %d | محتملة %d).'
             % (_n_findings_total, conf, pot))
    # ---- v80.4: حالة التشغيل + إحصائيات حالة التحقق + تنبيه العد ----
    _rsd = run_status_detail(manifest, tool)
    _rs = _rsd['status']
    if _rs == 'Partial Success':
        r.append('حالة التشغيل: نجاح جزئي ⚠️ — أدوات أساسية ناقصة '
                 'التغطية (%s)؛ أجزاء من الفحص ما اكتملتش (التفاصيل '
                 'في قسم حالة الأدوات).' % status_problem_phrase(_rsd))
    elif _rs == 'Success':
        r.append('حالة التشغيل: مكتمل ✅ — كل الأدوات الأساسية اشتغلت.')
    _n_info = len([f for f in structured if f['status'] == 'Informational'])
    _n_blocked = len([f for f in structured
                      if f['status'] == 'Blocked / Unverified'])
    _n_fp = len([f for f in structured if f['status'] == 'False Positive'])
    r.append('النتائج حسب حالة التحقق: مؤكدة %d | محتملة %d | معلوماتية %d | '
             'محجوبة/غير موثقة %d | إيجابيات كاذبة رفضتها مراجعة الدقة %d.'
             % (conf, pot, _n_info, _n_blocked, _n_fp))
    r.append('تنبيه مهم: عدد النتائج مش هو عدد الثغرات القابلة للاستغلال — '
             'المؤكدة بس هي اللي دليلها كامل، والمحتملة اشتباه محتاج تحقق '
             'يدوي، والمحجوبة موثقة كحالة حظر مش كثغرة.')
    # ---- v80.5: الخطورة حسب الإثبات + المراجع خارج النطاق ----
    _sev_proof = {}
    for _st in ('Confirmed', 'Potential'):
        _sub = [f for f in structured if f['status'] == _st]
        _sev_proof[_st] = (
            len([f for f in _sub if f['cvss'] >= 9]),
            len([f for f in _sub if 7 <= f['cvss'] < 9]),
            len([f for f in _sub if 4 <= f['cvss'] < 7]),
            len([f for f in _sub if 0 < f['cvss'] < 4]))
    r.append('الخطورة حسب الإثبات: المؤكدة (تأثير مثبت) — حرجة %d | '
             'عالية %d | متوسطة %d | منخفضة %d؛ المحتملة (تأثير متوقع '
             'لو ثبتت، مش ثغرات مثبتة) — حرجة %d | عالية %d | متوسطة '
             '%d | منخفضة %d.'
             % (_sev_proof['Confirmed'] + _sev_proof['Potential']))
    _n_oos = len([f for f in structured
                  if f.get('status') == 'Out of Scope'])
    if _n_oos:
        r.append('مراجع خارج النطاق المعتمد: %d — أصول أطراف تالتة '
                 'ظهرت كمراجع في صفحات الهدف؛ سياقية فقط: لم تُفحص '
                 'ولم تُختبر ولا تدخل في أي عدّ فوق (قسمها الخاص '
                 'تحت).' % _n_oos)
    if crit or high:
        r.append('الخلاصة بسرعة: فيه نتائج خطيرة تستاهل تراجعها الأول — شرحها بالتفصيل تحت.')
    elif structured:
        r.append('الخلاصة بسرعة: مفيش أي ثغرة مؤكدة قابلة للاستغلال المباشر. اللي تحت ده مشاكل '
                 'إعدادات وحماية ناقصة ونتائج مسجلة، كل واحدة مشروحة: يعني إيه، وتتستغل إزاي، '
                 'وتوصل لإيه، وتتصلح إزاي.')
    else:
        r.append('الخلاصة بسرعة: الفحص ما سجلش أي نتائج بمستوى خطورة.')
    r.append('')

    # ---- اللي لقيناه وشرحه: كتلة شرح لكل نوع (زي البوت القديم) ----
    r.append('=== اللي لقيناه وشرحه ===')
    groups = {}
    group_order = []
    unexplained = []
    # v80.4: القسم الرئيسي للمؤكدة والمحتملة بس — المعلوماتية
    # والمحجوبة والمرفوضة ليها أقسامها الخاصة تحت
    # v80.5: خارج النطاق كمان قسم جانبي (مراجع سياقية مش نتائج)
    side_statuses = ('Informational', 'Blocked / Unverified',
                     'False Positive', 'Out of Scope')
    for f in structured:
        if f['status'] in side_statuses:
            continue
        eid = f.get('explainer_id')
        if eid and eid in by_id:
            if eid not in groups:
                groups[eid] = {'entry': by_id[eid], 'items': []}
                group_order.append(eid)
            groups[eid]['items'].append(f)
        else:
            unexplained.append(f)
    if groups:
        def group_key(eid):
            return (-max(i['cvss'] for i in groups[eid]['items']), group_order.index(eid))
        for eid in sorted(groups.keys(), key=group_key):
            g = groups[eid]
            e = g['entry']
            r.append('')
            _gtitle = '• %s (%s)' % (e['title'], cvss_band(max(i['cvss'] for i in g['items'])))
            if all(i.get('finding_kind') == 'hardening'
                   for i in g['items']):
                # v80.5: ملاحظات التقوية بتتسمى باسمها — إعدادات
                # حماية ناقصة، مش «ثغرات قابلة للاستغلال»
                _gtitle += (' — ملاحظات تقوية (Hardening): إعدادات '
                            'حماية ناقصة أو ضعيفة، مش ثغرات مثبتة '
                            'الاستغلال')
            r.append(_gtitle)
            r.extend(explainer_block(e))
            if e.get('retest'):
                r.append('إعادة الاختبار: ' + e['retest'].replace('{domain}', domain))
            for i in g['items']:
                _line = ('  - على %s — %s | CVSS تقديري %.1f | من: %s | النطاق: %s | الدليل: %s' % (
                    i['target'], _status_label(i),
                    i['cvss'], '/'.join(i['tools']),
                    {'in-scope': 'داخل النطاق المعتمد',
                     'approved-subdomain': 'نطاق فرعي معتمد'}.get(
                         i.get('scope'), 'داخل النطاق المعتمد'),
                    mask_evidence(i['evidence'])[:160]))
                if i.get('secret_class'):
                    # v80.5: تصنيف السر الخماسي ظاهر على سطر النتيجة
                    _line += ' | تصنيف السر: %s' % i['secret_class']
                r.append(_line)
    else:
        r.append('')
        r.append('مفيش أنماط ثغرات معروفة ظهرت في الفحص ده عشان نشرحها — راجع التقرير الفني الكامل لأي تفاصيل تانية.')

    # ---- v80.4: أقسام حالات التحقق الجانبية ----
    _side = {
        'Informational': ('=== نتائج معلوماتية ===',
                          'ملاحظات موثقة قيمتها سياقية — مش ثغرات:'),
        'Blocked / Unverified': ('=== نتائج محجوبة / تعذّر التحقق منها ===',
                                 'الردود دي كانت محجوبة أو موحدة البصمة — '
                                 'اتسجلت كحالة حظر، مش كتعرّض مؤكد ولا محتمل:'),
        'False Positive': ('=== نتائج رفضتها مراجعة الدقة (إيجابيات كاذبة) ===',
                           'اتقالت في مخرجات الأدوات الخام واترفضت قدام '
                           'أدلة التشغيلة نفسها — محفوظة هنا للمراجعة:'),
        'Out of Scope': ('=== مراجع خارج النطاق (سياقية — لم تُفحص) ===',
                         'أصول أطراف تالتة ظهرت كمراجع جوه صفحات/ملفات '
                         'الهدف. الاكتشاف مش اعتماد: الأصول دي ما '
                         'اتفحصتش وما اتختبرتش ومش محسوبة في أي عدّ '
                         'نتائج — توثيق سياقي بس لحد ما ييجي تصريح '
                         'مستقل لأي منها:'),
    }
    for _st in ('Informational', 'Blocked / Unverified', 'False Positive',
                'Out of Scope'):
        _items = [f for f in structured if f['status'] == _st]
        if not _items:
            continue
        _head, _intro = _side[_st]
        r.append('')
        r.append(_head)
        r.append(_intro)
        for f in sorted(_items, key=lambda x: x['title']):
            r.append('• %s — الهدف: %s — من: %s'
                     % (f['title'], f['target'], '/'.join(f['tools'])))
            r.append('  الدليل: ' + mask_evidence(f['evidence'])[:180])
            if f.get('endpoints'):
                r.append('  المسارات (%d): %s'
                         % (len(f['endpoints']),
                            ', '.join(f['endpoints'][:20])
                            + ('…' if len(f['endpoints']) > 20 else '')))
            if f.get('limitations'):
                r.append('  ملحوظة المراجعة: ' + f['limitations'])

    # ---- امتداد: نتائج موحدة من غير شرح جاهز (البوت القديم كان بيعديها) ----
    if unexplained:
        r.append('')
        r.append('=== نتائج مسجلة من غير شرح جاهز ===')
        for f in sorted(unexplained, key=lambda x: -x['cvss']):
            r.append('• %s (%s) — الهدف: %s — من: %s — %s | CVSS تقديري %.1f' % (
                f['title'], f['severity'], f['target'], '/'.join(f['tools']),
                _status_label(f),
                f['cvss']))
            r.append('  الدليل: ' + mask_evidence(f['evidence'])[:160])

    # ---- امتداد: الاستطلاع والبنية التحتية (بيانات §§2-6 من صيغة v5) ----
    r.append('')
    r.append('=== الاستطلاع والبنية التحتية ===')
    if code_mode:
        r.append('لا ينطبق — ده فحص كود مصدري لريبو، مش فحص دومين حي.')
    else:
        recon_body = sections.get('recon', '')
        infra = [l.strip() for l in recon_body.splitlines()
                 if re.search(r'\[(A|AAAA|CNAME)\]', l)]
        r += ['سجلات DNS: ' + x[:140] for x in infra[:12]] or ['مفيش سجلات DNS مستخرجة في التشغيلة دي.']
        for l in rep.splitlines():
            if re.search(r'rdap|whois|registrar', l, re.I):
                r.append('تسجيل: ' + l.strip()[:140])
        enr = [l.strip() for l in recon_body.splitlines()
               if l.strip().startswith('RDAP ') or l.strip().startswith('ASN ')]
        r += enr[:8]
        cdn = [l.strip() for l in recon_body.splitlines() if 'cloudflare' in l.lower() or 'cdn' in l.lower()]
        r += ['CDN/WAF: ' + x[:140] for x in cdn[:4]]
        subs = []
        for nm, _h, items in collect(tool, domain, rep):
            if nm == 'recon':
                subs = [i for i in items if re.fullmatch(
                    r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+' + re.escape(domain), i, re.I)]
        for l in sections.get('harvester', '').splitlines():
            m = re.match(r'^HARVEST host (\S+)$', l.strip())
            if m and m.group(1).lower().endswith(domain.lower()) \
                    and m.group(1).lower() != domain.lower() and m.group(1) not in subs:
                subs.append(m.group(1))
        r.append('النطاقات الفرعية (%d):' % len(subs))
        r += subs or ['مفيش نطاقات فرعية مسجلة.']
        ports = []
        ports += grab_nmap(sections.get('nmap', ''))
        ports += grab_rustscan(sections.get('rustscan', ''))
        ports += [l.strip() for l in sections.get('recon', '').splitlines()
                  if re.fullmatch(r'\S+:\d{1,5}', l.strip())]
        r.append('المنافذ والخدمات:')
        r += ports or ['مفيش بورتات مفتوحة مسجلة.']
        tech = []
        tech += grab_httpx(sections.get('httpx', ''))
        for nm, _h, items in collect(tool, domain, rep):
            if nm == 'recon':
                tech += [i for i in items if i.startswith('تقنيات من WhatWeb')]
            if nm == 'cmseek':
                tech += ['نظام إدارة محتوى (CMSeeK): ' + i for i in items if i.startswith('CMSEEK ')]
        r.append('التقنيات المستخدمة:')
        r += tech or ['لم يُفحص — مفيش بصمة تقنيات مسجلة.']
        tls = grab_testssl(sections.get('testssl', '')) + grab_sslscan(sections.get('sslscan', '')) \
            + _grab_prefixed('SSLYZE')(sections.get('sslyze', ''))
        r.append('حالة SSL/TLS:')
        r += tls or ['لم يُفحص — مفيش نتائج TLS مسجلة في التشغيلة دي.']

    # ---- امتداد v80: نطاق الفحص (المعتمد والمستبعد وأسباب الاستبعاد) ----
    scope_lines = [l.strip() for l in sections.get('scope', '').splitlines()
                   if l.strip().startswith('SCOPE ')]
    if scope_lines:
        r.append('')
        r.append('=== نطاق الفحص: إيه اللي اتفحص وإيه اللي اتستبعد وليه ===')
        r.append('الفحص النشط بيشتغل على الدومين المعتمد والنطاقات الفرعية المعتمدة '
                 'صراحة بس — الاكتشاف لوحده مش اعتماد.')
        for l in scope_lines[:60]:
            r.append('• ' + l[len('SCOPE '):][:180])

    # ---- امتداد: حالة الأدوات (بيانات §17/§18 من صيغة v5) ----
    r.append('')
    r.append('=== حالة الأدوات ===')
    ran = [e.get('tool') for e in manifest if e.get('status') == 'SUCCESS']
    if ran:
        r.append('أدوات اشتغلت بنجاح: ' + ', '.join(ran))
    elif sections:
        r.append('أقسام نتائج موجودة في التقرير: ' + ', '.join(sorted(sections.keys())))
    bad = [e for e in manifest
           if e.get('status') in ('FAILED', 'MISSING')
           or (e.get('status') == 'SKIPPED'
               and not is_not_applicable(e))]
    if bad:
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    else:
        r.append('مفيش أدوات فاشلة أو متخطاة مسجلة في مانيفست التشغيلة دي.')
    _na = [e for e in manifest if is_not_applicable(e)]
    if _na:
        for e in _na:
            r.append('• %s — غير منطبقة على الهدف ده (المنسّق فحص '
                     'الحالة ولقى إن مفيش حاجة تختبرها)%s'
                     % (e.get('tool'),
                        (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    if 'testssl' in sections and 'Done testing' not in sections.get('testssl', '') \
            and re.search(r'Unable to find image|manifest unknown|pull access denied|error pulling image',
                          sections.get('testssl', ''), re.I):
        # v80.4: «Unable to find image locally» مع اكتمال التشغيل
        # («Done testing») = سحب أول ناجح، مش فشل — ما يتقالش FAILED
        r.append('• testssl — FAILED — صورة Docker مكانتش متاحة في التشغيلة دي (اتكشف من مخرجاته).')
    r.append('الفحص كشف وتقييم غير مدمر: مفيش تنفيذ استغلال، مفيش استخراج بيانات، '
             'واكتشاف المحتوى بيقتصر على الحالة والحجم — جسم أي ملف حساس مش بيتخزّن '
             'ولا بييجي في التقرير، وبنود التعرّض إشارات أولية محتاجة تحقق يدوي.')
    r.append('روابط الزحف والأرشيف معروضة بحد أقصى في الرسائل، والقوائم الكاملة في التقرير الفني الخام.')

    # ---- v80.4: حدود الفحص والقيود ----
    r.append('')
    r.append('=== حدود الفحص والقيود ===')
    if _rs == 'Partial Success':
        r.append('• التشغيلة ناقصة: أدوات أساسية ناقصة التغطية '
                 '(%s) معناها إن أجزاء من السطح ممكن تكون ما '
                 'اتفحصتش — غياب نتيجة من أداة فاشلة أو غايبة أو '
                 'متخطاة مش دليل سلامة.' % status_problem_phrase(_rsd))
    if 'تعذر تدقيق الترويسات' in rep:
        r.append('• تدقيق الترويسات المباشر اتعذر على رد واحد أو أكتر '
                 '(صفحة حظر/تحديد معدل) — حقائق الترويسات في التقرير '
                 'مبنية على الأدلة اللي قدرت توصل لردود حقيقية.')
    r.append('• اكتشاف المحتوى بيقيس حالة HTTP وحجم الرد بس — جسم أي '
             'ملف حساس مش بيتقرأ ولا بيتخزن، فبنود المسارات إما مؤكدة '
             'بدليل محتوى من فحص التعرض المخصص، أو محتملة، أو محجوبة/'
             'غير موثقة.')
    r.append('• عدد النتائج الإجمالي مش عدد ثغرات قابلة للاستغلال: '
             'راجع أقسام حالات التحقق — المؤكدة بس دليلها كامل.')

    # ---- v80.4: التوصيات ذات الأولوية ----
    _recs = []
    _seen_rec = set()
    for f in sorted([x for x in structured
                     if x['status'] in ('Confirmed', 'Potential')],
                    key=lambda x: -x['cvss']):
        eid = f.get('explainer_id')
        if eid and eid in by_id and eid not in _seen_rec:
            _seen_rec.add(eid)
            _recs.append('• %s: %s' % (by_id[eid]['title'],
                                       by_id[eid]['fix']))
    if _recs:
        r.append('')
        r.append('=== التوصيات والإصلاحات (حسب الأولوية) ===')
        r += _recs[:12]

    # ---- الخاتمة: ملحوظة البوت القديم بالنص ----
    r.append('')
    # ---- امتداد v52: مصفوفة تغطية OWASP ----
    if structured is not None:
        r.append('')
        r.append('=== مصفوفة تغطية OWASP Top 10 (2021) ===')
        r += owasp_matrix.render_lines(owasp_matrix.build_matrix(structured, manifest), header='مصفوفة التغطية (التفاصيل في سطور كل فئة تحت):')[1:]
    r.append('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
    return '\n'.join(r)


# ------------------------------------------------- الشرح بالمصري في الرسالة --
# v7: تيار «الشرح بالمصري» — النتائج الموحدة مشروحة جوه رسائل تيليجرام نفسها
# (طلب المالك 2026-11-29: الشرح يبقى في رسالة بره الملف، منظمة واحترافية)،
# مش بس جوه ملف report_ar.txt. بيتبني كصفحات جاهزة بحد حروف رسالة تيليجرام
# وبيتكتب في explained.txt في نفس مجلد المخرجات (out/)، فالـ workflow
# بيرفعه مع الـ artifact تلقائيًا (path: out/) من غير أي تعديل في الـ
# workflow، والبوت بيصفحه بزر «📖 الشرح بالمصري» (كولباك xp:).
# التيار إضافي بالكامل: summary.txt وfindings.txt وreport_ar.txt زي ما هي.
EXPLAINED_SEP = '<<<PAGEBREAK>>>'
EXPLAINED_BUDGET = 3500        # حد حروف الصفحة الواحدة شامل الفوتر
_EXPLAINED_CONTENT = 3440      # ميزانية المحتوى — بنسيب مكان لفوتر الصفحة
SEV_ORDER = ['حرجة', 'عالية', 'متوسطة', 'منخفضة', 'معلوماتية']
SEV_ICON = {'حرجة': '🔴', 'عالية': '🟠', 'متوسطة': '🟡',
            'منخفضة': '🔵', 'معلوماتية': '⚪'}
_EXPLAIN_CAP = 280             # قصّ سطور الشرح الطويلة (الإصلاح مبيتقصش أبدًا)


def _cap_explain(text, limit=_EXPLAIN_CAP):
    """قصّ على حد كلمة مع علامة حذف — لأسطر «يعني إيه/إزاي/يوصل لإيه» بس."""
    t = (text or '').strip()
    if len(t) <= limit:
        return t
    return t[:limit].rsplit(' ', 1)[0].rstrip('،؛:') + '…'


_STATUS_LABELS_AR = {
    'Confirmed': 'مؤكدة ✅',
    'Potential': 'محتملة ⚠️ (محتاجة تحقق يدوي)',
    'Informational': 'معلوماتية ⚪',
    'Blocked / Unverified': 'محجوبة/غير موثقة 🚧',
    'False Positive': 'إيجابية كاذبة — اترفضت بمراجعة الدقة',
    'Out of Scope': 'خارج النطاق 🌐 (مرجع سياقي — لم يُفحص)',
}


def _status_label(f):
    """تسمية حالة التحقق في التقارير (v80.4: خمس حالات منفصلة)."""
    return _STATUS_LABELS_AR.get(f.get('status'), f.get('status') or '')


def _status_ar(f):
    # تسميات التيار المضغوط (الرسائل): «محتملة ⚠️» بتفضل بصيغتها
    # القصيرة المستقرة — الصيغة الطويلة مكانها التقرير العربي
    if f['status'] == 'Confirmed':
        return 'مؤكدة ✅'
    if f['status'] == 'Potential':
        return 'محتملة ⚠️'
    return {'Informational': 'معلوماتية ⚪',
            'Blocked / Unverified': 'محجوبة/غير موثقة 🚧',
            'False Positive': 'مرفوضة بالمراجعة',
            'Out of Scope': 'خارج النطاق 🌐'}.get(f['status'],
                                                  'محتملة ⚠️')


def _explained_block(entry, items, band):
    """كتلة شرح واحدة كاملة — مبتتقسمش بين صفحتين أبدًا."""
    lines = ['%s %s (%s)' % (SEV_ICON[band], entry['title'], band)]
    uniq = []
    seen = set()
    for i in items:
        k = (i['target'], i['status'], i['cvss'])
        if k not in seen:
            seen.add(k)
            uniq.append(i)
    disp = uniq[:3]
    disp_keys = {(i['target'], i['status'], i['cvss']) for i in disp}
    mult = {}
    for i in items:
        k = (i['target'], i['status'], i['cvss'])
        mult[k] = mult.get(k, 0) + 1
    for i in disp:
        k = (i['target'], i['status'], i['cvss'])
        lines.append('🎯 على %s — %s | CVSS تقديري %.1f%s'
                     % (i['target'], _status_ar(i), i['cvss'],
                        ' (×%d)' % mult[k] if mult[k] > 1 else ''))
    rest = [i for i in items
            if (i['target'], i['status'], i['cvss']) not in disp_keys]
    if rest:
        hc = len([i for i in rest if i['status'] == 'Confirmed'])
        hp = len(rest) - hc
        parts = []
        if hc:
            parts.append('مؤكدة ×%d ✅' % hc)
        if hp:
            parts.append('محتملة ×%d ⚠️' % hp)
        lines.append('🎯 وكمان %d نتيجة تانية بنفس النوع (%s) — تفاصيلها في التقرير العربي.'
                     % (len(rest), '، '.join(parts)))
    lines.append('يعني إيه؟ ' + _cap_explain(entry['what']))
    lines.append('الهكر ممكن يستغلها إزاي؟ ' + _cap_explain(entry['exploit']))
    lines.append('يوصل لإيه منها؟ ' + _cap_explain(entry['impact']))
    lines.append('تتصلح إزاي؟ ' + entry['fix'])  # سطر الإصلاح مبيتقصش أبدًا
    return '\n'.join(lines)


def _single_block(f, band):
    """نتيجة موحدة من غير شرح جاهز — عرض مضغوط (هدف/حالة/دليل) بنفس الأسلوب."""
    return '\n'.join([
        '%s %s (%s)' % (SEV_ICON[band], f['title'], band),
        '🎯 على %s — %s | CVSS تقديري %.1f | من: %s'
        % (f['target'], _status_ar(f), f['cvss'], '/'.join(f['tools'])),
        'الدليل: ' + mask_evidence(f['evidence'])[:140],
    ])


def _paginate_units(units):
    """تعبئة جشعة للوحدات في صفحات بحد EXPLAINED_BUDGET — الوحدة مبتتقسمش."""
    pages = []
    cur = ''
    for u in units:
        cand = u if not cur else cur + '\n\n' + u
        if len(cand) <= _EXPLAINED_CONTENT or not cur:
            cur = cand
        else:
            pages.append(cur)
            cur = u
    if cur or not pages:
        pages.append(cur)
    total = len(pages)
    return ['%s\n\n📄 صفحة %d من %d — الشرح بالمصري' % (p, i + 1, total)
            for i, p in enumerate(pages)]


def build_explained_pages(tool, domain, structured, when=None):
    """صفحات «الشرح بالمصري» الجاهزة للإرسال كرسائل تيليجرام.

    ترويسة احترافية (هدف/وضع/تاريخ/إجماليات حسب الخطورة) ← النتائج متجمعة
    حسب الخطورة (حرجة ← عالية ← متوسطة ← منخفضة ← معلوماتية)، جوه كل مستوى
    كتل الشرح الكاملة الأول (بأربع أسطر الشرح) وبعدين النتائج اللي من غير
    شرح جاهز في صورة مضغوطة — فمفيش نتيجة موحدة بتضيع من الرسائل.
    """
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    by_id = {e['id']: e for e in EXPLAINERS}
    # v80.5: المراجع خارج النطاق مش نتائج — مكانها قسم المراجع في
    # التقرير العربي والـ JSON، مش صفحات الشرح
    _n_oos = len([f for f in structured
                  if f.get('status') == 'Out of Scope'])
    if _n_oos:
        structured = [f for f in structured
                      if f.get('status') != 'Out of Scope']
    conf = len([f for f in structured if f['status'] == 'Confirmed'])
    pot = len([f for f in structured if f['status'] == 'Potential'])
    others = len(structured) - conf - pot
    band_counts = {b: 0 for b in SEV_ORDER}
    for f in structured:
        if f['severity'] in band_counts:
            band_counts[f['severity']] += 1
    # v80.4: الترويسة كانت بتحسب «محتملة = الكل − مؤكدة» وده بقى غلط
    # مع الحالات الجديدة (محجوبة/معلوماتية/مرفوضة) — العدّ بقى بالحالة
    _stat_line = 'مؤكدة %d ✅ | محتملة %d ⚠️' % (conf, pot)
    _total_line = '📊 إجمالي النتائج الموحدة: %d (%s)' % (len(structured),
                                                          _stat_line)
    if others:
        _total_line += ' — ومنهم %d بحالات تانية (محجوبة/معلوماتية/مرفوضة)' \
            % others
    if _n_oos:
        _total_line += (' — و%d مرجع خارج النطاق (سياقي، في التقرير '
                        'العربي)' % _n_oos)
    header = '\n'.join([
        '📖 الشرح بالمصري — نتائج الفحص مشروحة واحدة واحدة',
        '🎯 الهدف: %s' % domain,
        '🛠️ الوضع: %s' % tool,
        '🕐 التاريخ: %s' % when,
        _total_line,
        'الخطورة: ' + ' | '.join('%s %s %d' % (SEV_ICON[b], b, band_counts[b])
                                  for b in SEV_ORDER),
        'كل نتيجة تحت مشروحة: يعني إيه، وتتستغل إزاي، وتوصل لإيه، وتتصلح إزاي.',
    ])
    if not structured:
        return _paginate_units(
            [header + '\n\nتمام: مفيش نتائج مسجلة بمستوى خطورة في الفحص ده — مفيش حاجة تتشرح.'])
    groups = {}
    group_order = []
    unexplained = []
    for f in structured:
        eid = f.get('explainer_id')
        if eid and eid in by_id:
            if eid not in groups:
                groups[eid] = []
                group_order.append(eid)
            groups[eid].append(f)
        else:
            unexplained.append(f)

    def band_of(items):
        return cvss_band(max(i['cvss'] for i in items))

    units = [header]
    for band in SEV_ORDER:
        band_groups = [eid for eid in group_order if band_of(groups[eid]) == band]
        band_groups.sort(key=lambda eid: -max(i['cvss'] for i in groups[eid]))
        band_singles = sorted([f for f in unexplained if f['severity'] == band],
                              key=lambda x: -x['cvss'])
        if not band_groups and not band_singles:
            continue
        n = sum(len(groups[e]) for e in band_groups) + len(band_singles)
        band_head = '%s نتائج %s — %d نتيجة' % (SEV_ICON[band], band, n)
        first = True
        for eid in band_groups:
            block = _explained_block(by_id[eid], groups[eid], band)
            units.append((band_head + '\n\n' + block) if first else block)
            first = False
        for f in band_singles:
            block = _single_block(f, band)
            units.append((band_head + '\n\n' + block) if first else block)
            first = False
    # ---- امتداد v52: صفحة مصفوفة OWASP ----
    _mx = owasp_matrix.build_matrix(structured)
    units.append('\n'.join(owasp_matrix.render_lines(_mx)))
    return _paginate_units(units)


def build_explained_text(tool, domain, structured, when=None):
    """نص explained.txt كامل: الصفحات مفصولة بسطر EXPLAINED_SEP."""
    return ('\n' + EXPLAINED_SEP + '\n').join(
        build_explained_pages(tool, domain, structured, when))


# ------------------------------------------------------ تقرير PDF (v11) --
# v11: نسخة PDF عربية منسّقة من التقرير (طلب المالك 2026-11-29: «تصدير
# التقرير PDF منسق») — بتتبني هنا كقائمة كتل وصفية من نفس بيانات
# report_ar.txt بالظبط، وبيتولّى رسمها scanner/pdfreport.py (fpdf2 +
# خطوط Noto مدمجة + تشكيل وبيدي). ملف report.pdf بيتحط في نفس مجلد
# المخرجات (out/) فبيترفع مع الـ artifact تلقائيًا — من غير أي تعديل
# في الـ workflow — والبوت بيبعته بزر «📄 تقرير PDF». التيار إضافي
# بالكامل: أي فشل في توليد الـ PDF بيتخطّى بهدوء وباقي المخرجات سليمة.
SEV_COLORS = {'حرجة': (176, 0, 32), 'عالية': (230, 81, 0),
              'متوسطة': (176, 124, 0), 'منخفضة': (21, 101, 192),
              'معلوماتية': (97, 97, 97)}
PDF_BOT_LINE = 'البوت: Dark Assessment — تقييم أمان آلي لمواقعك'


def _pdf_labeled(line):
    """تفكيك سطر من كتلة الشرح الرباعية («يعني إيه؟ ...») لـ (لابل، نص)."""
    i = line.find('؟ ')
    if i < 0:
        return '', line
    return line[:i + 1], line[i + 2:]


def _pdf_blocks_from_ar_text(text):
    """تحويل نص عربي مقسّم بعناوين === ... === لكتل PDF (قسم + أسطر)."""
    blocks = []
    for raw in text.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        m = re.match(r'^=== (.+) ===$', ln)
        if m:
            blocks.append({'kind': 'section', 'text': m.group(1)})
        else:
            blocks.append({'kind': 'line', 'text': ln})
    return blocks


def _pdf_status(f):
    return {'Confirmed': 'مؤكدة',
            'Potential': 'محتملة (محتاجة تحقق يدوي)',
            'Informational': 'معلوماتية',
            'Blocked / Unverified': 'محجوبة/غير موثقة',
            'False Positive': 'إيجابية كاذبة (مرفوضة بالمراجعة)',
            'Out of Scope': 'خارج النطاق (مرجع سياقي — لم يُفحص)'}.get(
                f['status'], 'محتملة (محتاجة تحقق يدوي)')


def build_pdf_blocks(tool, domain, structured, counts, report_ar_text, when=None):
    """كتل PDF الفحص العادي: غلاف + ملخص + حكم + نتائج مجمعة حسب الخطورة
    (كتل الشرح الرباعية كاملة من غير قصّ + سطر حالة/دليل لكل نتيجة) +
    الأقسام الختامية من report_ar بالنص (بنية تحتية + حالة أدوات)."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    crit, high, med, low = counts
    # v80.5: المراجع خارج النطاق بره كتل الـ PDF (مكانها التقرير
    # العربي والـ JSON) — والعدّات فوق جاية من القائمة الكاملة
    _n_oos_pdf = len([f for f in structured
                      if f.get('status') == 'Out of Scope'])
    if _n_oos_pdf:
        structured = [f for f in structured
                      if f.get('status') != 'Out of Scope']
    conf = len([f for f in structured if f['status'] == 'Confirmed'])
    band_counts = {b: 0 for b in SEV_ORDER}
    for f in structured:
        if f['severity'] in band_counts:
            band_counts[f['severity']] += 1
    blocks = [
        {'kind': 'banner', 'text': 'تقرير فحص أمني'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الهدف: %s' % domain},
        {'kind': 'cover', 'text': 'وضع الفحص: %s' % tool},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص النتائج'},
        {'kind': 'box_line', 'text':
            'إجمالي النتائج الموحدة بعد إزالة التكرار: %d (مؤكدة %d | محتملة %d)'
            % (len(structured), conf, len(structured) - conf)},
        {'kind': 'box_line', 'text': 'الخطورة: ' + ' | '.join(
            '%s %d' % (b, band_counts[b]) for b in SEV_ORDER)},
    ]
    if _n_oos_pdf:
        blocks.append({'kind': 'box_line', 'text':
            'و%d مرجع خارج النطاق المعتمد (سياقي فقط — لم يُفحص؛ '
            'تفاصيله في التقرير العربي وقسم المراجع).' % _n_oos_pdf})
    if crit or high:
        verdict = ('الحكم: فيه نتائج خطيرة تستاهل تراجعها الأول — '
                   'شرحها بالتفصيل تحت.')
    elif structured:
        verdict = ('الحكم: مفيش أي ثغرة مؤكدة قابلة للاستغلال المباشر. '
                   'اللي تحت ده مشاكل إعدادات وحماية ناقصة ونتائج مسجلة، '
                   'كل واحدة مشروحة: يعني إيه، وتتستغل إزاي، وتوصل لإيه، '
                   'وتتصلح إزاي.')
    else:
        verdict = 'الحكم: الفحص ما سجلش أي نتائج بمستوى خطورة.'
    blocks.append({'kind': 'box_bold', 'text': verdict})
    blocks.append({'kind': 'space', 'h': 3})
    if not structured:
        blocks.append({'kind': 'para',
                       'text': 'تمام: مفيش نتائج مسجلة بمستوى خطورة في '
                               'الفحص ده — مفيش حاجة تتشرح.'})
    by_id = {e['id']: e for e in EXPLAINERS}
    groups = {}
    group_order = []
    unexplained = []
    for f in structured:
        eid = f.get('explainer_id')
        if eid and eid in by_id:
            if eid not in groups:
                groups[eid] = []
                group_order.append(eid)
            groups[eid].append(f)
        else:
            unexplained.append(f)

    def band_of(items):
        return cvss_band(max(i['cvss'] for i in items))

    for band in SEV_ORDER:
        band_groups = [eid for eid in group_order if band_of(groups[eid]) == band]
        band_groups.sort(key=lambda eid: -max(i['cvss'] for i in groups[eid]))
        band_singles = sorted([f for f in unexplained if f['severity'] == band],
                              key=lambda x: -x['cvss'])
        if not band_groups and not band_singles:
            continue
        n = sum(len(groups[e]) for e in band_groups) + len(band_singles)
        blocks.append({'kind': 'band', 'text': 'نتائج %s — %d نتيجة' % (band, n),
                       'color': SEV_COLORS[band]})
        for eid in band_groups:
            e = by_id[eid]
            items = groups[eid]
            blocks.append({'kind': 'title', 'text': e['title'],
                           'color': SEV_COLORS[band]})
            for lbl_line in explainer_block(e):
                lab, txt = _pdf_labeled(lbl_line)
                blocks.append({'kind': 'labeled', 'label': lab, 'text': txt})
            if e.get('retest'):
                blocks.append({'kind': 'labeled', 'label': 'إعادة الاختبار:',
                               'text': e['retest'].replace('{domain}', domain)})
            for i in items:
                blocks.append({'kind': 'meta', 'text':
                    'على %s — %s | CVSS تقديري %.1f | من: %s | الدليل: %s' % (
                        i['target'], _pdf_status(i), i['cvss'],
                        '/'.join(i['tools']), mask_evidence(i['evidence'])[:160])})
        for f in band_singles:
            blocks.append({'kind': 'title', 'text': f['title'],
                           'color': SEV_COLORS[band]})
            blocks.append({'kind': 'meta', 'text':
                'على %s — %s | CVSS تقديري %.1f | من: %s | الدليل: %s' % (
                    f['target'], _pdf_status(f), f['cvss'],
                    '/'.join(f['tools']), mask_evidence(f['evidence'])[:140])})
    # الأقسام الختامية من report_ar بالنص — مصدر واحد للحقيقة، مفيش فقد
    idx = report_ar_text.find('=== الاستطلاع والبنية التحتية ===')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    # ---- امتداد v52: كتل مصفوفة OWASP في الـ PDF ----
    _mx = owasp_matrix.build_matrix(structured)
    blocks.append({'kind': 'section', 'text': 'مصفوفة تغطية OWASP Top 10 (2021)'})
    for _ln in owasp_matrix.render_lines(_mx)[1:]:
        blocks.append({'kind': 'para', 'text': _ln})
    return blocks


def build_numbers_pdf_blocks(records, summary, report_ar_text, when=None):
    """كتل PDF وضع الأرقام: غلاف + ملخص + حكم، والجسم من report_ar نفسه
    (تفاصيل كل رقم + حدود الفحص) محوّل من أول عنوان قسم."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    total = summary.get('total', len(records))
    valid_n = summary.get('valid', len([r for r in records if r.get('valid')]))
    invalid_n = summary.get('invalid', total - valid_n)
    blocks = [
        {'kind': 'banner', 'text': 'تقرير فحص أرقامك'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الهدف: قائمة أرقامك (%d رقم)' % total},
        {'kind': 'cover', 'text': 'وضع الفحص: numbers'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص النتائج'},
        {'kind': 'box_line', 'text': 'إجمالي الأرقام: %d | صالحة %d | مش صالحة %d'
                                     % (total, valid_n, invalid_n)},
    ]
    if invalid_n:
        verdict = ('الحكم: أغلب الأرقام سليمة، وفيه %d رقم مش صالح محتاج '
                   'يتصحح أو يتشال من القائمة — تفاصيلهم تحت.' % invalid_n)
    elif records:
        verdict = ('الحكم: كل الأرقام اللي بعتها سليمة حسب خطة الترقيم '
                   'ومتوزعة على الشركات زي ما هو مكتوب تحت.')
    else:
        verdict = ('الحكم: مفيش بيانات أرقام وصلت في التشغيلة دي '
                   '(ملف الفحص الأوفلاين مش موجود).')
    blocks.append({'kind': 'box_bold', 'text': verdict})
    blocks.append({'kind': 'space', 'h': 3})
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def _write_pdf(blocks, out_path='report.pdf'):
    """كتابة report.pdf عبر pdfreport — أي فشل بيتخطّى بهدوء (None)."""
    try:
        try:
            import pdfreport
        except ImportError:
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import pdfreport
        if pdfreport.render_pdf(blocks, out_path):
            return out_path
    except Exception as e:
        print('pdf: %s' % e, file=sys.stderr)
    return None


# ------------------------------------------------- وضع «فحص أرقامي» (v10) --
# فحص جماعي لأرقام المالك نفسه (طلب المالك 2026-11-29): صلاحية وشركة ونوع
# خط من مكتبة phonenumbers أوفلاين (scanner/numbers_check.py بيكتب
# numbers.json)، وبصمة عامة من PhoneInfoga لكل رقم (أقسام === phoneinfoga ===
# في report.txt، كل قسم بادئ بسطر NUMBER +الدولي). الحالات اللي ملهاش مصدر
# رسمي مجاني بتتسجل بصراحة «مش متاح» — مفيش اختلاق:
#   - واتساب: Meta مفيش عندها API رسمي مجاني لفحص رقم اختياري؛ الـ contacts
#     endpoint بتاع On-Premises اتشال من 2022 (كان بيرجع valid لأي رقم) والـ
#     On-Premises نفسه انتهى نهائيًا 2025-10-23. الطرق غير الرسمية (جلسات
#     واتساب ويب/Baileys) ممنوعة هنا.
#   - «الناس مسجلاك إيه»: قواعد GetContact/Truecaller جماعية المصدر
#     (من دفاتر عناوين مستخدمين تانيين) وملهاش API رسمي مجاني — الوصول
#     لتطبيقاتهم/باقاتهم المدفوعة بس، وأي سكرابر غير رسمي ممنوع هنا.
WHATSAPP_STATE_LINE = ('💬 واتساب: مش متاح فحصها رسميًا — مفيش API رسمي '
                       'مجاني عند Meta لفحص «الرقم مسجل على واتساب ولا لأ»')
SAVEDAS_STATE_LINE = ('🏷️ الناس مسجلاك إيه (GetContact/Truecaller): مش متاح '
                      '— القواعد دي جماعية المصدر وملهاش API رسمي مجاني')
# v12: فحص تسريبات الرقم نفسه — مفيش مصدر مجاني موثّق بيدعم أرقام
# الهواتف (XposedOrNot للإيميلات بس، وHIBP اللي بيدعم الأرقام مدفوع).
BREACH_STATE_LINE = ('🕳️ تسريبات الرقم: مش متاح فحصها — مفيش مصدر مجاني '
                     'موثّق بيدعم فحص تسريبات أرقام الهواتف')


def load_numbers():
    """بيقرأ numbers.json اللي كتبه numbers_check.py في مجلد الشغل."""
    try:
        j = json.load(open('numbers.json', encoding='utf-8'))
        return j.get('numbers', []), j.get('summary', {})
    except Exception:
        return [], {}


def parse_phoneinfoga_sections(rep):
    """بيرجع {e164: {'fields': [...], 'dorks': [...]}} من أقسام phoneinfoga.

    الحقول بنفس صيغة convert_phoneinfoga (Country/Carrier/Line type/...)،
    وروابط بحث جوجل اللي PhoneInfoga بيقترحها بتتاخد كـ «روابط بحث عامة
    مقترحة للتحقق اليدوي» — دي روابط بحث مش نتائج، وبتتسمى كده في التقرير.
    """
    out = {}
    for nm, body in sec_split(rep, 'numbers'):
        if nm != 'phoneinfoga':
            continue
        cur = None
        for line in body.splitlines():
            s = line.strip()
            m = re.match(r'^NUMBER\s+(\+\d+)\s*$', s)
            if m:
                cur = m.group(1)
                out.setdefault(cur, {'fields': [], 'dorks': []})
                continue
            if cur is None:
                continue
            m = re.match(r'^(Country|Carrier|Line type|International format|Local format|Valid)'
                         r'\s*:\s*(.+)$', s, re.I)
            if m:
                out[cur]['fields'].append('%s: %s' % (m.group(1), m.group(2).strip()[:80]))
            elif 'http' in s and 'search' in s:
                out[cur]['dorks'].append(s[:160])
    return out


def _num_group_label(r):
    """مجموعة الرقم الصالح في findings: الشركة، أو الأرضي، أو «مش مسجلة»."""
    if r.get('carrier'):
        return '📶 ' + (r.get('carrier_ar') or r['carrier'])
    if r.get('type_ar') == 'خط أرضي':
        return '☎️ خطوط أرضية'
    return '📶 شركة مش مسجلة في بيانات المكتبة'


def build_numbers_findings(records):
    """أسطر findings.txt لوضع الأرقام: ترويسة + مجموعات شركات + المش صالحة."""
    valid = [r for r in records if r.get('valid')]
    invalid = [r for r in records if not r.get('valid')]
    L = ['📱 نتائج فحص أرقامك — %d رقم (✅ صالحة %d | ❌ مش صالحة %d)'
         % (len(records), len(valid), len(invalid))]
    groups = {}
    order = []
    for r in valid:
        g = _num_group_label(r)
        if g not in groups:
            groups[g] = []
            order.append(g)
        groups[g].append(r)
    order.sort(key=lambda g: -len(groups[g]))
    for g in order:
        L.append('%s — %d:' % (g, len(groups[g])))
        for r in groups[g]:
            extra = (' — ' + r['geo']) if r.get('geo') and r.get('type_ar') == 'خط أرضي' else ''
            L.append('- %s — %s%s ✅ صالح' % (r.get('e164') or r.get('input'),
                                              r.get('type_ar', ''), extra))
    if invalid:
        L.append('❌ أرقام مش صالحة — %d:' % len(invalid))
        for r in invalid:
            L.append('- %s — مش صالح: %s' % (r.get('input'), r.get('reason') or 'سبب مش معروف'))
    L.append(WHATSAPP_STATE_LINE)
    L.append(SAVEDAS_STATE_LINE)
    L.append(BREACH_STATE_LINE)
    return L


def _num_detail_block(r, fp):
    """كتلة تفاصيل رقم واحد (بتتشارك بين report_ar و explained)."""
    num = r.get('e164') or r.get('input')
    L = ['• ' + num]
    if r.get('valid'):
        L.append('  الحالة: ✅ صالح حسب خطة الترقيم | النوع: %s' % r.get('type_ar', ''))
        L.append('  الشركة: %s | البلد: %s%s' % (
            r.get('carrier_ar') or '—', r.get('region') or '—',
            (' | المنطقة المسجلة للبادئة: ' + r['geo']) if r.get('geo') else ''))
        L.append('  الصيغة الدولية: %s' % num)
    else:
        L.append('  الحالة: ❌ مش صالح — %s' % (r.get('reason') or 'سبب مش معروف'))
    fields = (fp or {}).get('fields') or []
    if fields:
        L.append('  الاسم/البصمة العامة (PhoneInfoga — بيانات علنية): ' + ' | '.join(fields))
    else:
        L.append('  الاسم/البصمة العامة (PhoneInfoga): مفيش بيانات عامة إضافية '
                 'ظهرت للرقم ده من المصادر المجانية')
    dorks = (fp or {}).get('dorks') or []
    if dorks:
        L.append('  روابط بحث عامة مقترحة للتحقق اليدوي (روابط بحث — مش نتائج):')
        L += ['    ' + d for d in dorks[:3]]
    L.append('  ' + WHATSAPP_STATE_LINE)
    L.append('  ' + SAVEDAS_STATE_LINE)
    L.append('  ' + BREACH_STATE_LINE)
    return L


def build_numbers_report_ar(records, footprints, manifest):
    """التقرير العربي الكامل لوضع الأرقام — تفاصيل كل رقم + حدود الفحص."""
    valid = [r for r in records if r.get('valid')]
    invalid = [r for r in records if not r.get('valid')]
    r = ['تقرير فحص numbers على قائمة أرقامك (%d رقم) — بالعربي وبالمصري' % len(records)]
    r.append('إجمالي الأرقام: %d | ✅ صالحة %d | ❌ مش صالحة %d'
             % (len(records), len(valid), len(invalid)))
    if invalid:
        r.append('الخلاصة بسرعة: أغلب الأرقام سليمة، وفيه %d رقم مش صالح محتاج يتصحح أو يتشال من القائمة — تفاصيلهم تحت.' % len(invalid))
    elif records:
        r.append('الخلاصة بسرعة: كل الأرقام اللي بعتها سليمة حسب خطة الترقيم ومتوزعة على الشركات زي ما هو مكتوب تحت.')
    else:
        r.append('الخلاصة بسرعة: مفيش بيانات أرقام وصلت في التشغيلة دي (ملف الفحص الأوفلاين مش موجود).')
    r.append('')
    r.append('=== تفاصيل كل رقم ===')
    for rec in records:
        r.append('')
        r += _num_detail_block(rec, footprints.get(rec.get('e164') or rec.get('input')))
    r.append('')
    r.append('=== حدود الفحص وملحوظات ===')
    r.append('• «صالح» معناها الرقم متوافق مع خطة الترقيم الرسمية (طول وبادئة) حسب بيانات مكتبة '
             'phonenumbers الأوفلاين — مش إثبات إن الخط شغال فعليًا دلوقتي أو لسه مخصص لنفس الشخص؛ '
             'تأكيد النشاط الفعلي على الشبكة (HLR lookup) خدمة مدفوعة ومش مستخدمة هنا.')
    r.append('• الشركة المعروضة هي الشركة المسجلة لبادئة الرقم في بيانات المكتبة — بعد نقل '
             'الرقم لشركة تانية (portability) ممكن تكون مختلفة عن الشركة الحالية فعليًا.')
    r.append('• ' + WHATSAPP_STATE_LINE + '. الطرق غير الرسمية (ربط جلسة واتساب ويب أو مكتبات '
             'كشط زي Baileys/whatsapp-web.js) مش مستخدمة: بتعرض حساب الواتساب نفسه للحظر وبتخالف شروط Meta.')
    r.append('• ' + SAVEDAS_STATE_LINE + '. البيانات دي متجمعة من دفاتر عناوين مستخدمين تانيين '
             'وبتتفتح من تطبيقاتهم أو باقاتهم المدفوعة بس — مفيش أي سكرابر غير رسمي مستخدم هنا، '
             'ومفيش اسم مختلق هيتعرض كأنه «الناس مسجلاك بيه».')
    r.append('• الاسم/البصمة العامة المعروضة لكل رقم جاية من PhoneInfoga (بيانات علنية) وروابط '
             'بحث مقترحة للتحقق اليدوي — دي مش أسماء من دفاتر عناوين حد.')
    r.append('• ' + BREACH_STATE_LINE + ' (فحص التسريبات المتاح في البوت للإيميلات بس '
             'من وضع «تسريباتي» — مصدر XposedOrNot المجاني ملوش فحص أرقام أصلًا، '
             'والمصدر اللي بيدعم الأرقام (Have I Been Pwned) واجهته مدفوعة فمش مفعّلة).')
    bad = [e for e in (manifest or []) if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        r.append('')
        r.append('=== حالة الأدوات ===')
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    r.append('')
    r.append('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
    return '\n'.join(r)


def build_numbers_explained(records, footprints, summary):
    """صفحات «التفاصيل في الرسالة» لوضع الأرقام — كتلة كل رقم وحدة مستقلة."""
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    total = summary.get('total', len(records))
    header = '\n'.join([
        '📱 تفاصيل فحص أرقامك — رقم رقم',
        '🎯 الهدف: قائمة أرقامك (%d رقم)' % total,
        '🛠️ الوضع: numbers',
        '🕐 التاريخ: %s' % when,
        '📊 الإجمالي: %d (✅ صالحة %d | ❌ مش صالحة %d)'
        % (total, summary.get('valid', 0), summary.get('invalid', 0)),
        'كل رقم تحت: حالته وشركته ونوع خطه وبصمته العامة — وحالتا واتساب و«مسجلاك إيه» '
        'مكتوبين بصراحة إنهم مش متاحين رسميًا مجانًا.',
    ])
    units = [header]
    for rec in records:
        units.append('\n'.join(
            _num_detail_block(rec, footprints.get(rec.get('e164') or rec.get('input')))))
    if not records:
        units.append('مفيش بيانات أرقام في التشغيلة دي — راجع ملف التقرير.')
    return _paginate_units(units)


def main_numbers(domain, rep, manifest):
    """الوضع العادي لوضع numbers: بيكتب نفس ملفات المخرجات المعتادة."""
    records, summary = load_numbers()
    footprints = parse_phoneinfoga_sections(rep)
    findings = build_numbers_findings(records) if records else [
        '📱 نتائج فحص أرقامك — بيانات الفحص الأوفلاين (numbers.json) مش متاحة في التشغيلة دي.']
    total = summary.get('total', len(records))
    valid_n = summary.get('valid', len([r for r in records if r.get('valid')]))
    invalid_n = summary.get('invalid', total - valid_n)

    s = ['خلص الفحص يا سامح ✅',
         'الأداة: numbers | الهدف: قائمة أرقامك (%d رقم)' % total,
         'إجمالي الأرقام: %d | ✅ صالحة %d | ❌ مش صالحة %d' % (total, valid_n, invalid_n)]
    carriers = summary.get('carriers') or {}
    if carriers:
        s.append('التوزيع حسب الشركة (للأرقام الصالحة): ' + ' | '.join(
            '%s %d' % (k, v) for k, v in sorted(carriers.items(), key=lambda kv: -kv[1])))
    types = summary.get('types') or {}
    if types:
        s.append('أنواع الخطوط: ' + ' | '.join(
            '%s %d' % (k, v) for k, v in sorted(types.items(), key=lambda kv: -kv[1])))
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)' % (ok_n, bad_n, skip_n))
        # v80.4: فشل أداة أساسية = نجاح جزئي — ممنوع يتقال «خلص
        # بنجاح» وكأن التغطية كاملة
        _rs, _failed_ess = run_status(manifest)
        if _rs == 'Partial Success':
            s.append('⚠️ حالة التشغيل: نجاح جزئي — فشلت أدوات أساسية (%s)؛ تغطية الفحص ناقصة في أجزائها.' % ', '.join(_failed_ess))
    s.append(WHATSAPP_STATE_LINE + ' — التفاصيل وحدود الفحص في التقرير العربي.')
    s.append(SAVEDAS_STATE_LINE + '.')
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — النتائج الكاملة %d نتيجة' % (pages, total))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'numbers',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'counts': {'total': total, 'valid': valid_n, 'invalid': invalid_n},
        'numbers': records, 'summary': summary,
    }, ensure_ascii=False, indent=1))
    numbers_ar_text = build_numbers_report_ar(records, footprints, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(numbers_ar_text)
    pages_txt = build_numbers_explained(records, footprints, summary)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    # v11: نسخة PDF منسّقة لتقرير الأرقام كمان — نفس مسار الفحص العادي.
    _write_pdf(build_numbers_pdf_blocks(records, summary, numbers_ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-numbers-%s-V%dI%d\n' % (ts12, valid_n, invalid_n))
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


# --------------------------------------------------- وضع «تسريباتي» (v12) --
# فحص ظهور إيميلات/أرقام المالك نفسه في التسريبات المعروفة — المصدر
# المجاني الموثّق XposedOrNot (scanner/leaks_check.py بيكتب leaks.json):
# أسماء الاختراقات وتواريخها وأنواع البيانات المكشوفة بس — مفيش أي قيم
# مسرّبة بتتجيب أو بتتكتب في أي ملف، هنا أو في أي وضع تاني.
#   - أرقام الهواتف: المصدر ملوش فحص أرقام أصلًا → حالة unsupported صادقة.
#   - Have I Been Pwned: واجهته مدفوعة المفتاح → «مش مفعّلة» بس.
HIBP_STATE_LINE = ('🕳️ Have I Been Pwned: مش مفعّلة — واجهتها مدفوعة '
                   'المفتاح، والمصدر المستخدم هنا XposedOrNot المجاني')
PHONE_BREACH_LINE = ('فحص تسريبات الأرقام مش متاح — مفيش مصدر مجاني '
                     'موثّق بيدعم فحص تسريبات أرقام الهواتف')
_PWRISK_AR = {'plaintext': 'كانت بنص صريح', 'easytocrack': 'كانت سهلة الكسر',
              'stronghash': 'كانت مشفّرة بقوة', 'unknown': 'مش معروف'}


def load_leaks():
    """بيقرأ leaks.json اللي كتبه leaks_check.py في مجلد الشغل."""
    try:
        j = json.load(open('leaks.json', encoding='utf-8'))
        return j.get('identifiers', []), j.get('summary', {})
    except Exception:
        return [], {}


def _leak_breach_line(b):
    """سطر اختراق واحد: الاسم + التاريخ + أنواع البيانات (مفيش قيم أبدًا)."""
    line = '- %s' % (b.get('name') or 'اختراق مش مسمّى')
    if b.get('date'):
        line += ' — اتكشف %s' % b['date']
    if b.get('records'):
        line += ' | سجلات متأثرة: %s' % format(b['records'], ',')
    types = b.get('data_types_ar') or []
    if types:
        line += ' | أنواع البيانات اللي اتسربت: %s' % '، '.join(types)
    risk = _PWRISK_AR.get((b.get('password_risk') or '').lower())
    if risk and 'Passwords' in (b.get('data_types') or []):
        line += ' | كلمات المرور فيه: %s' % risk
    return line


def _leak_guidance(r):
    """«تتصرف إزاي؟» لمعرّف ظاهر في اختراقات — مبنية على أنواع البيانات بس."""
    all_types = set()
    for b in r.get('breaches', []):
        all_types.update(b.get('data_types') or [])
    g = []
    if 'Passwords' in all_types:
        g.append('⚠️ كلمات مرور ظهرت في الاختراقات دي: غيّر كلمة مرور الإيميل '
                 'ده نفسه فوراً، وأي حساب تاني بيستخدم نفس الكلمة أو كلمة '
                 'شبهها — واستخدم «افحص باسوردي» (/passcheck) عشان تتأكد إن '
                 'كلمات مرورك التانية مش محروقة.')
    if 'Credit card details' in all_types or 'Bank account numbers' in all_types:
        g.append('💳 بيانات مالية ظهرت: راقب كشوف حساباتك وبطاقاتك، ولو '
                 'البطاقة لسه شغالة فكّر في استبدالها وكلم البنك لو لاحظت '
                 'أي عملية غريبة.')
    if 'Phone numbers' in all_types:
        g.append('📱 رقمك بقى متداول عند المتصيّدين: خد بالك من رسايل '
                 'ومكالمات التصيّد اللي هتزيد، ومفيش جهة رسمية بتطلب '
                 'كلمات مرور أو أكواد برسالة.')
    g.append('فعّل التحقق بخطوتين (2FA) على الإيميل ده وعلى حساباتك المهمة '
             '— ده أهم خطوة بتحميك حتى لو كلمة مرور قديمة اتسربت.')
    return g


def _leak_detail_block(r):
    """كتلة تفاصيل معرّف واحد (بتتشارك بين report_ar و explained)."""
    L = ['• ' + r.get('id', '')]
    st = r.get('status')
    if st == 'found':
        head = '  الحالة: 🚨 ظاهر في %d اختراق معروف' % len(r.get('breaches', []))
        if r.get('risk'):
            head += ' | تقييم الخطورة عند المصدر: %s' % r['risk']
        L.append(head)
        L.append('  الاختراقات:')
        for b in r.get('breaches', []):
            L.append('  ' + _leak_breach_line(b))
        L.append('  تتصرف إزاي؟')
        for g in _leak_guidance(r):
            L.append('  - ' + g)
    elif st == 'clean':
        L.append('  الحالة: ✅ مش ظاهر في أي اختراق معروف عند المصدر '
                 '(XposedOrNot) لحد النهاردة — ده مش ضمان مطلق، قواعد '
                 'التسريبات بتتحدث ولسه في اختراقات مش معلنة.')
    elif st == 'unsupported':
        L.append('  الحالة: 🕳️ ' + PHONE_BREACH_LINE + '.')
    else:
        L.append('  الحالة: ⚠️ الفحص فشل المرة دي — المصدر (XposedOrNot) '
                 'مردش، فمفيش نتيجة مؤكدة للمعرّف ده. حاول تاني بعد شوية.')
    return L


def build_leaks_findings(records, summary):
    """أسطر findings.txt لوضع تسريباتي: الظاهر في تسريبات الأول."""
    L = ['🕳️ نتائج تسريباتي — %d معرّف (🚨 اختراقات مكتشفة: %d)'
         % (summary.get('total', len(records)), summary.get('breaches_total', 0))]
    found = [r for r in records if r.get('status') == 'found']
    rest = [r for r in records if r.get('status') != 'found']
    for r in sorted(found, key=lambda x: -len(x.get('breaches', []))):
        L.append('📧 %s — 🚨 ظاهر في %d اختراق:' % (r['id'], len(r['breaches'])))
        for b in r['breaches']:
            L.append(_leak_breach_line(b))
    for r in rest:
        if r['status'] == 'clean':
            L.append('📧 %s — ✅ مش ظاهر في أي اختراق معروف' % r['id'])
        elif r['status'] == 'unsupported':
            L.append('📱 %s — 🕳️ %s' % (r['id'], PHONE_BREACH_LINE))
        else:
            L.append('📧 %s — ⚠️ الفحص فشل (المصدر مردش)' % r['id'])
    L.append(HIBP_STATE_LINE)
    return L


def build_leaks_report_ar(records, summary, manifest):
    """التقرير العربي الكامل لوضع تسريباتي — تفاصيل كل معرّف + حدود الفحص."""
    r = ['تقرير فحص leaks على قائمة معرّفاتك (%d معرّف) — بالعربي وبالمصري'
         % summary.get('total', len(records))]
    r.append('إجمالي المعرّفات: %d | 📧 إيميلات %d (🚨 ظاهرة في تسريبات %d | '
             '✅ نضيفة %d | ⚠️ فشل فحصها %d) | 📱 أرقام %d | إجمالي الاختراقات: %d'
             % (summary.get('total', len(records)), summary.get('emails', 0),
                summary.get('found', 0), summary.get('clean', 0),
                summary.get('errors', 0), summary.get('phones', 0),
                summary.get('breaches_total', 0)))
    if summary.get('found'):
        r.append('الخلاصة بسرعة: فيه %d إيميل من بتوعك ظاهر في اختراقات '
                 'معروفة — راجع كتل «تتصرف إزاي؟» تحت كل إيميل، وأهم خطوة '
                 'فورية: تغيير كلمات المرور وتفعيل التحقق بخطوتين.'
                 % summary['found'])
    elif summary.get('emails'):
        r.append('الخلاصة بسرعة: ولا إيميل من اللي فحصتهم ظاهر في أي اختراق '
                 'معروف عند المصدر لحد النهاردة — كمّل بنفس الحذر وفعّل '
                 'التحقق بخطوتين برضه.')
    else:
        r.append('الخلاصة بسرعة: مفيش بيانات تسريبات وصلت في التشغيلة دي '
                 '(ملف الفحص مش موجود أو القائمة مكانتش فيها إيميلات).')
    if summary.get('track'):
        r.append('📌 التتبّع: التشغيلة دي اتسجلت للمتابعة — أي اختراق جديد '
                 'يظهر فيه إيميل من المتابَعين هيوصلك تنبيه على طول '
                 '(الأرقام مش بتتتابع: فحص تسريباتها مش متاح أصلًا).')
    r.append('')
    r.append('=== تفاصيل كل معرّف ===')
    for rec in records:
        r.append('')
        r += _leak_detail_block(rec)
    r.append('')
    r.append('=== حدود الفحص وملحوظات ===')
    r.append('• المصدر: XposedOrNot — قاعدة تسريبات عامة ومجانية ومن غير '
             'مفتاح، والفحص بيتم بواجهتها الرسمية. النتائج بتعكس اللي '
             'القاعدة تعرفه لحد النهاردة بس؛ اختراقات لسه مش معلنة أو '
             'قواعد خاصة مش هتظهر هنا.')
    r.append('• ' + HIBP_STATE_LINE + ' — لو فعّلتها بمفتاحك في أي وقت '
             'هتتضاف كمصدر تاني للمقارنة.')
    r.append('• ' + PHONE_BREACH_LINE + ' — XposedOrNot للإيميلات بس '
             'ومفيهوش فحص أرقام أصلًا، والمصدر اللي بيدعم الأرقام مدفوع.')
    r.append('• البوت عمره ما بيجيب «البيانات اللي اتسربت نفسها» (قيم '
             'كلمات المرور أو محتوى السجلات): دي موجودة بس في قواعد '
             'مسروقة متداولة بره أي إطار رسمي، والخدمات المحترمة نفسها '
             'بترفض ترجعها. اللي هنا أسماء الاختراقات وتواريخها وأنواع '
             'البيانات بس — وده كفاية عشان تعرف تغيّر إيه بالظبط.')
    r.append('• «مش ظاهر» مش معناها «آمن تماماً»: معناها مش موجود في '
             'القواعد العامة المعروفة لحد النهاردة.')
    bad = [e for e in (manifest or []) if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        r.append('')
        r.append('=== حالة الأدوات ===')
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    r.append('')
    r.append('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
    return '\n'.join(r)


def build_leaks_explained(records, summary):
    """صفحات «التفاصيل في الرسالة» لوضع تسريباتي — كتلة كل معرّف وحدة."""
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    header = '\n'.join([
        '🕳️ تفاصيل تسريباتي — معرّف معرّف',
        '🎯 الهدف: قائمة معرّفاتك (%d معرّف)' % summary.get('total', len(records)),
        '🛠️ الوضع: leaks',
        '🕐 التاريخ: %s' % when,
        '📊 الإجمالي: %d معرّف | 🚨 اختراقات ظاهرة: %d | ✅ إيميلات نضيفة: %d'
        % (summary.get('total', len(records)),
           summary.get('breaches_total', 0), summary.get('clean', 0)),
        'كل معرّف تحت: الاختراقات اللي ظهر فيها بأنواع البيانات اللي '
        'اتسربت، و«تتصرف إزاي؟» — مفيش أي قيم مسرّبة هنا أبدًا.',
    ])
    units = [header]
    for rec in records:
        units.append('\n'.join(_leak_detail_block(rec)))
    if not records:
        units.append('مفيش بيانات تسريبات في التشغيلة دي — راجع ملف التقرير.')
    return _paginate_units(units)


def build_leaks_pdf_blocks(records, summary, report_ar_text, when=None):
    """كتل PDF وضع تسريباتي: غلاف + ملخص + حكم، والجسم من report_ar نفسه."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    total = summary.get('total', len(records))
    blocks = [
        {'kind': 'banner', 'text': 'تقرير تسريباتي'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الهدف: قائمة معرّفاتك (%d معرّف)' % total},
        {'kind': 'cover', 'text': 'وضع الفحص: leaks'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص النتائج'},
        {'kind': 'box_line', 'text': 'إجمالي المعرّفات: %d | إيميلات ظاهرة '
                                     'في تسريبات %d | إيميلات نضيفة %d | '
                                     'إجمالي الاختراقات %d'
                                     % (total, summary.get('found', 0),
                                        summary.get('clean', 0),
                                        summary.get('breaches_total', 0))},
    ]
    if summary.get('found'):
        verdict = ('الحكم: فيه %d إيميل ظاهر في اختراقات معروفة — غيّر '
                   'كلمات المرور وفعّل التحقق بخطوتين زي ما هو مشروح تحت.'
                   % summary['found'])
    elif records:
        verdict = ('الحكم: ولا معرّف من اللي فحصتهم ظاهر في أي اختراق '
                   'معروف عند المصدر لحد النهاردة.')
    else:
        verdict = ('الحكم: مفيش بيانات تسريبات وصلت في التشغيلة دي '
                   '(ملف الفحص مش موجود).')
    blocks.append({'kind': 'box_bold', 'text': verdict})
    blocks.append({'kind': 'space', 'h': 3})
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_leaks(domain, rep, manifest):
    """الوضع العادي لوضع leaks: بيكتب نفس ملفات المخرجات المعتادة."""
    records, summary = load_leaks()
    findings = build_leaks_findings(records, summary) if records else [
        '🕳️ نتائج تسريباتي — بيانات الفحص (leaks.json) مش متاحة في التشغيلة دي.']
    total = summary.get('total', len(records))

    s = ['خلص الفحص يا سامح ✅',
         'الأداة: leaks | الهدف: قائمة معرّفاتك (%d معرّف)' % total,
         'إجمالي المعرّفات: %d | 📧 إيميلات %d | 📱 أرقام %d'
         % (total, summary.get('emails', 0), summary.get('phones', 0)),
         'نتيجة الإيميلات: 🚨 ظاهرة في تسريبات %d | ✅ نضيفة %d | ⚠️ فشل فحصها %d'
         % (summary.get('found', 0), summary.get('clean', 0),
            summary.get('errors', 0)),
         'إجمالي الاختراقات اللي ظهرت فيها بياناتك: %d اختراق'
         % summary.get('breaches_total', 0)]
    if summary.get('found'):
        s.append('خد بالك: فيه إيميلات ظاهرة في اختراقات حقيقية — راجع '
                 '«تتصرف إزاي؟» في التقرير، وأهم خطوة فورية: تغيير كلمات '
                 'المرور وتفعيل التحقق بخطوتين.')
    if summary.get('track'):
        s.append('📌 التتبّع مفعّل: إيميلات التشغيلة دي اتسجلت للمتابعة '
                 'الأسبوعية — أي اختراق جديد يظهر فيه أي إيميل منها '
                 'هيوصلك تنبيه على طول.')
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)' % (ok_n, bad_n, skip_n))
    s.append(HIBP_STATE_LINE + '.')
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — النتائج الكاملة %d نتيجة' % (pages, total))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'leaks',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'counts': {'total': total, 'emails': summary.get('emails', 0),
                   'phones': summary.get('phones', 0),
                   'found': summary.get('found', 0),
                   'breaches': summary.get('breaches_total', 0)},
        'identifiers': records, 'summary': summary,
    }, ensure_ascii=False, indent=1))
    leaks_ar_text = build_leaks_report_ar(records, summary, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(leaks_ar_text)
    pages_txt = build_leaks_explained(records, summary)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    # v11: نسخة PDF منسّقة لتقرير التسريبات كمان — نفس مسار الأوضاع التانية.
    _write_pdf(build_leaks_pdf_blocks(records, summary, leaks_ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-leaks-%s-B%d\n'
                    % (ts12, summary.get('breaches_total', 0)))
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


# ------------------------------------------ وضع «بصمتي الرقمية» (v14) --
# تقرير موحّد واحد لمعرّفات المالك مخلوطة: أسماء مستخدمين (أقسام
# sherlock/maigret/socialanalyzer في report.txt، كل قسم بادئ بسطر
# USER <الاسم> — نفس نمط سطر NUMBER في أقسام phoneinfoga)، وإيميلات
# (leaks.json من leaks_check.py — بيتبعت له الإيميلات بس)، وأرقام
# (numbers.json من numbers_check.py + أقسام phoneinfoga). المخرجات
# بتتبني بنفس بناة الأوضاع الأصلية (كتل التسريبات والأرقام بتتشارك
# بالنص)، والجديد هنا هو قسم «النظرة العامة» الموحّد اللي بيتحط على
# رأس report_ar و explained وملخص الرسالة. أي نوع مش مدخل في الهدف
# القانوني قسمه بيتميّز «مش مدخلة» في النظرة العامة وبيتخطّى جسمه —
# مش غلطة. الحالات الصادقة بتاعة الأوضاع الأصلية زي ما هي: تسريبات
# الأرقام unsupported، وواتساب/«مسجلاك إيه» مش متاحين رسميًا، وHIBP
# «مش مفعّلة».


def parse_selfreport_domain(domain):
    """تفكيك الهدف القانوني (u:/e:/p:) → (أسماء, إيميلات, أرقام)."""
    users, emails, phones = [], [], []
    for tok in (domain or '').split(','):
        if tok.startswith('u:'):
            users.append(tok[2:])
        elif tok.startswith('e:'):
            emails.append(tok[2:])
        elif tok.startswith('p:'):
            phones.append(tok[2:])
    return users, emails, phones


def parse_identity_user_sections(rep):
    """بيرجع [{'user', 'lines', 'accounts', 'by_tool'}] من أقسام الهوية.

    سطور OSINT اللي آخرها «مفيش حسابات ظاهرة» دي علامة فراغ الأداة —
    مش حساب. «accounts» عدد الروابط الفريدة عبر الأدوات التلاتة بعد
    إلغاء التكرار (نفس الرابط من أداتين بيتحسب مرة واحدة)."""
    order, data = [], {}
    for nm, body in sec_split(rep, 'selfreport'):
        if nm not in ('sherlock', 'maigret', 'socialanalyzer'):
            continue
        cur = None
        for line in body.splitlines():
            s = line.strip()
            m = re.match(r'^USER\s+(\S+)\s*$', s)
            if m:
                cur = m.group(1)
                if cur not in data:
                    data[cur] = {'user': cur, 'lines': [], 'by_tool': {}}
                    order.append(cur)
                continue
            if cur is None or not s.startswith('OSINT '):
                continue
            if 'مفيش حسابات ظاهرة' in s:
                continue
            d = data[cur]
            if s not in d['lines']:
                d['lines'].append(s)
            d['by_tool'][nm] = d['by_tool'].get(nm, 0) + 1
    out = []
    for name in order:
        d = data[name]
        urls, extra = set(), 0
        for s in d['lines']:
            m = re.search(r'https?://\S+', s)
            if m:
                urls.add(m.group(0).rstrip(')'))
            else:
                extra += 1
        d['accounts'] = len(urls) + extra
        out.append(d)
    return out


def _self_footprint_stats(num_records, footprints):
    """(أرقام ليها بصمة عامة, إجمالي روابط البحث/المصادر) من PhoneInfoga."""
    with_fp, links = 0, 0
    for r in num_records:
        fp = footprints.get(r.get('e164') or r.get('input')) or {}
        if fp.get('fields') or fp.get('dorks'):
            with_fp += 1
        links += len(fp.get('dorks') or [])
    return with_fp, links


def build_selfreport_overview(users_data, leak_records, leak_summary,
                              num_records, num_summary, footprints, present):
    """قسم النظرة العامة الموحّد — بيتحط على رأس كل المخرجات.

    present: {'usernames': bool, 'emails': bool, 'phones': bool} من
    الهدف القانوني نفسه (مش من نجاح التحميل) — النوع الغايب بيتميّز
    «مش مدخلة» بصراحة."""
    L = ['🪪 بصمتك الرقمية — النظرة العامة على تعرّضك']
    total_accounts = sum(u['accounts'] for u in users_data)
    if present['usernames'] and users_data:
        L.append('• أسماء المستخدمين (%d): لقينا %d حساب علني بنفس '
                 'الاسم (روابط فريدة من Sherlock وMaigret '
                 'وSocial-Analyzer بعد إلغاء التكرار بين الأدوات). '
                 'وجود حساب بنفس الاسم مش إثبات إنه بتاعك — دي بصمة '
                 'الاسم العلنية زي ما أي حد يقدر يشوفها.'
                 % (len(users_data), total_accounts))
    elif present['usernames']:
        L.append('• أسماء المستخدمين: مدخلة في الإدخال بس بيانات فحصها '
                 'مش متاحة في التشغيلة دي.')
    else:
        L.append('• أسماء المستخدمين: مش مدخلة في التشغيلة دي — قسمها '
                 'اتخطّى (مش غلطة).')
    if present['emails']:
        found = leak_summary.get('found', 0)
        L.append('• الإيميلات (%d): %d ظاهر في تسريبات معروفة (إجمالي %d '
                 'اختراق) | %d نضيف%s. اللي بيظهر هنا أسماء الاختراقات '
                 'وأنواع البيانات بس — مفيش قيم مسرّبة أبدًا.'
                 % (leak_summary.get('emails', len(leak_records)), found,
                    leak_summary.get('breaches_total', 0),
                    leak_summary.get('clean', 0),
                    (' | %d فشل فحصه (المصدر مردش)'
                     % leak_summary['errors']) if leak_summary.get('errors') else ''))
    else:
        L.append('• الإيميلات: مش مدخلة في التشغيلة دي — قسمها اتخطّى '
                 '(مش غلطة).')
    if present['phones']:
        with_fp, links = _self_footprint_stats(num_records, footprints)
        L.append('• أرقام الهواتف (%d): %d صالح حسب خطة الترقيم | بصمة '
                 'عامة (PhoneInfoga) ظهرت لـ %d رقم، وإجمالي روابط '
                 'البحث/المصادر العامة المقترحة %d رابط.'
                 % (num_summary.get('total', len(num_records)),
                    num_summary.get('valid', 0), with_fp, links))
        L.append('• ' + BREACH_STATE_LINE + ' — فحص التسريبات المتاح في '
                 'البوت للإيميلات بس.')
    else:
        L.append('• أرقام الهواتف: مش مدخلة في التشغيلة دي — قسمها '
                 'اتخطّى (مش غلطة).')
    # الحكم العام على التعرّض
    found = leak_summary.get('found', 0) if present['emails'] else 0
    breaches = leak_summary.get('breaches_total', 0) if present['emails'] else 0
    if found:
        L.append('🔴 الحكم العام: أكبر تعرّض ظاهر عندك من التسريبات — '
                 'فيه %d إيميل ظاهر في %d اختراق معروف. ابدأ فورًا '
                 'بخطوات «تتصرف إزاي؟» تحت كل إيميل: تغيير كلمات المرور '
                 'وتفعيل التحقق بخطوتين.' % (found, breaches))
    elif total_accounts >= 10:
        L.append('🟠 الحكم العام: مفيش تسريبات ظاهرة، بس بصمتك العلنية '
                 'واسعة — %d حساب علني بنفس أسماءك. راجع الحسابات دي: '
                 'اللي مش بتاعك ممكن يكون انتحال، واللي بتاعك راجع '
                 'خصوصيته.' % total_accounts)
    elif total_accounts or present['phones']:
        L.append('🟡 الحكم العام: تعرّضك الظاهر محدود — مفيش تسريبات '
                 'معروفة، والبصمة العلنية في حدود اللي هو مكتوب فوق. '
                 'كمّل بنفس الحذر وفعّل التحقق بخطوتين على حساباتك المهمة.')
    else:
        L.append('🟢 الحكم العام: مفيش تعرّض ظاهر يستاهل قلق في '
                 'التشغيلة دي حسب المصادر المجانية المتاحة.')
    return L


def _self_user_block(u):
    """كتلة تفاصيل اسم مستخدم واحد (حساباته العلنية بعد إلغاء التكرار)."""
    L = ['• ' + u['user']]
    if u['accounts']:
        L.append('  حسابات علنية بنفس الاسم: %d (روابط فريدة)' % u['accounts'])
        for s in u['lines']:
            L.append('  - ' + s)
        L.append('  ملحوظة: الحسابات دي بنفس الاسم — ممكن يكون بعضها '
                 'بتاع ناس تانية أو انتحال؛ اتأكد بنفسك قبل ما تعتبر '
                 'أي حساب منها بتاعك.')
    else:
        L.append('  مفيش حسابات علنية ظاهرة بنفس الاسم في المصادر اللي '
                 'اتفحصت (Sherlock وMaigret وSocial-Analyzer).')
    return L


def build_selfreport_findings(users_data, leak_records, leak_summary,
                              num_records, num_summary, footprints, present,
                              n_ids):
    """أسطر findings.txt لتقرير البصمة: النظرة العامة وبعدين تفاصيل الأنواع."""
    L = ['🪪 بصمتك الرقمية — تقرير موحّد (%d معرّف)' % n_ids]
    L += build_selfreport_overview(users_data, leak_records, leak_summary,
                                   num_records, num_summary, footprints,
                                   present)
    if present['usernames']:
        L.append('👤 حسابات أسماء المستخدمين:')
        for u in users_data:
            L.append('- %s — %d حساب علني بنفس الاسم' % (u['user'], u['accounts']))
            for s in u['lines']:
                L.append('  ' + s)
        if not users_data:
            L.append('- بيانات فحص الأسماء مش متاحة في التشغيلة دي.')
    if present['emails']:
        sub = build_leaks_findings(leak_records, leak_summary)
        L += sub[1:] if len(sub) > 1 else []
    if present['phones']:
        sub = build_numbers_findings(num_records)
        L += sub[1:] if len(sub) > 1 else []
    return L


def build_selfreport_report_ar(users_data, leak_records, leak_summary,
                               num_records, num_summary, footprints,
                               present, n_ids, manifest):
    """التقرير العربي الكامل لتقرير البصمة — النظرة العامة على الرأس
    وبعدين أقسام كل نوع (الأقسام الغايبة بتتخطّى، وغيابها مميّز فوق)."""
    total_accounts = sum(u['accounts'] for u in users_data)
    r = ['تقرير بصمتك الرقمية الموحّد (%d معرّف) — بالعربي وبالمصري' % n_ids]
    bits = []
    if present['usernames']:
        bits.append('أسماء مستخدمين %d (%d حساب علني)'
                    % (len(users_data), total_accounts))
    if present['emails']:
        bits.append('إيميلات %d (%d ظاهر في تسريبات)'
                    % (leak_summary.get('emails', len(leak_records)),
                       leak_summary.get('found', 0)))
    if present['phones']:
        bits.append('أرقام %d (%d صالح)'
                    % (num_summary.get('total', len(num_records)),
                       num_summary.get('valid', 0)))
    r.append('إجمالي المعرّفات: %d | %s' % (n_ids, ' | '.join(bits)))
    r.append('')
    r.append('=== بصمتك الرقمية — النظرة العامة ===')
    r += build_selfreport_overview(users_data, leak_records, leak_summary,
                                   num_records, num_summary, footprints,
                                   present)
    if present['usernames']:
        r.append('')
        r.append('=== حسابات أسماء المستخدمين ===')
        if users_data:
            for u in users_data:
                r.append('')
                r += _self_user_block(u)
        else:
            r.append('بيانات فحص الأسماء مش متاحة في التشغيلة دي '
                     '(مفيش أقسام هوية في التقرير الخام).')
    if present['emails']:
        r.append('')
        r.append('=== تسريبات الإيميلات ===')
        if leak_records:
            for rec in leak_records:
                r.append('')
                r += _leak_detail_block(rec)
        else:
            r.append('بيانات فحص التسريبات مش متاحة في التشغيلة دي '
                     '(ملف الفحص مش موجود).')
    if present['phones']:
        r.append('')
        r.append('=== بصمة الأرقام ===')
        if num_records:
            for rec in num_records:
                r.append('')
                r += _num_detail_block(
                    rec, footprints.get(rec.get('e164') or rec.get('input')))
        else:
            r.append('بيانات فحص الأرقام مش متاحة في التشغيلة دي '
                     '(ملف الفحص الأوفلاين مش موجود).')
    r.append('')
    r.append('=== حدود الفحص وملحوظات ===')
    r.append('• فحص الأسماء بيدوّر في بيانات علنية منشورة بس (حسابات '
             'عامة بنفس الاسم) — مفيش اختراق حسابات ولا تجاوز خصوصية، '
             'وتشابه الأسماء وارد: مش كل حساب بنفس اسمك يبقى بتاعك.')
    r.append('• فحص تسريبات الإيميلات مصدره XposedOrNot المجاني — '
             'النتائج بتعكس اللي القاعدة تعرفه لحد النهاردة بس، '
             'و«مش ظاهر» مش معناها «آمن تمامًا».')
    r.append('• ' + HIBP_STATE_LINE + '.')
    r.append('• البوت عمره ما بيجيب «البيانات اللي اتسربت نفسها» '
             '(قيم كلمات المرور أو محتوى السجلات) — أسماء الاختراقات '
             'وتواريخها وأنواع البيانات بس.')
    r.append('• «صالح» للأرقام معناها متوافق مع خطة الترقيم الرسمية '
             'حسب مكتبة phonenumbers الأوفلاين — مش إثبات إن الخط شغال '
             'فعليًا دلوقتي، والشركة المعروضة هي شركة البادئة المسجلة '
             '(بعد نقل الرقم ممكن تختلف).')
    r.append('• ' + WHATSAPP_STATE_LINE + '.')
    r.append('• ' + SAVEDAS_STATE_LINE + '.')
    r.append('• ' + BREACH_STATE_LINE + '.')
    bad = [e for e in (manifest or []) if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        r.append('')
        r.append('=== حالة الأدوات ===')
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    r.append('')
    r.append('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
    return '\n'.join(r)


def build_selfreport_explained(users_data, leak_records, num_records,
                               footprints, present, n_ids,
                               leak_summary, num_summary):
    """صفحات «التفاصيل في الرسالة» لتقرير البصمة — أول وحدة هي النظرة
    العامة الموحّدة، وبعدها كتلة لكل معرّف."""
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    overview = build_selfreport_overview(users_data, leak_records,
                                         leak_summary, num_records,
                                         num_summary, footprints, present)
    header = '\n'.join([
        '🪪 بصمتك الرقمية — تقريرك الموحّد',
        '🎯 الهدف: بصمتك الرقمية (%d معرّف)' % n_ids,
        '🛠️ الوضع: selfreport',
        '🕐 التاريخ: %s' % when,
    ] + overview)
    units = [header]
    for u in users_data:
        units.append('\n'.join(_self_user_block(u)))
    for rec in leak_records:
        units.append('\n'.join(_leak_detail_block(rec)))
    for rec in num_records:
        units.append('\n'.join(_num_detail_block(
            rec, footprints.get(rec.get('e164') or rec.get('input')))))
    if not (users_data or leak_records or num_records):
        units.append('مفيش بيانات فحص في التشغيلة دي — راجع ملف التقرير.')
    return _paginate_units(units)


def build_selfreport_pdf_blocks(users_data, leak_records, leak_summary,
                                num_records, num_summary, present,
                                report_ar_text, when=None, n_ids=None):
    """كتل PDF تقرير البصمة: غلاف + نظرة عامة + حكم، والجسم من report_ar."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    total_accounts = sum(u['accounts'] for u in users_data)
    if n_ids is None:
        n_ids = ((len(users_data) if present['usernames'] else 0)
                 + (leak_summary.get('total', len(leak_records)) if present['emails'] else 0)
                 + (num_summary.get('total', len(num_records)) if present['phones'] else 0))
    blocks = [
        {'kind': 'banner', 'text': 'تقرير بصمتك الرقمية'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الهدف: بصمتك الرقمية (%d معرّف)' % n_ids},
        {'kind': 'cover', 'text': 'وضع الفحص: selfreport'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'النظرة العامة على التعرّض'},
    ]
    if present['usernames']:
        blocks.append({'kind': 'box_line', 'text':
                       'أسماء المستخدمين: %d | حسابات علنية بنفس الاسم: %d'
                       % (len(users_data), total_accounts)})
    else:
        blocks.append({'kind': 'box_line', 'text': 'أسماء المستخدمين: مش مدخلة'})
    if present['emails']:
        blocks.append({'kind': 'box_line', 'text':
                       'الإيميلات: %d | ظاهرة في تسريبات %d | إجمالي '
                       'الاختراقات %d'
                       % (leak_summary.get('emails', len(leak_records)),
                          leak_summary.get('found', 0),
                          leak_summary.get('breaches_total', 0))})
    else:
        blocks.append({'kind': 'box_line', 'text': 'الإيميلات: مش مدخلة'})
    if present['phones']:
        blocks.append({'kind': 'box_line', 'text':
                       'الأرقام: %d | صالحة %d'
                       % (num_summary.get('total', len(num_records)),
                          num_summary.get('valid', 0))})
    else:
        blocks.append({'kind': 'box_line', 'text': 'الأرقام: مش مدخلة'})
    found = leak_summary.get('found', 0) if present['emails'] else 0
    if found:
        verdict = ('الحكم: فيه %d إيميل ظاهر في اختراقات معروفة — غيّر '
                   'كلمات المرور وفعّل التحقق بخطوتين زي ما هو مشروح تحت.'
                   % found)
    elif total_accounts >= 10:
        verdict = ('الحكم: بصمتك العلنية واسعة (%d حساب بنفس الاسم) — '
                   'راجع الحسابات وخصوصيتها.' % total_accounts)
    elif n_ids:
        verdict = ('الحكم: تعرّضك الظاهر محدود حسب المصادر المجانية — '
                   'التفاصيل والنظرة العامة تحت.')
    else:
        verdict = ('الحكم: مفيش بيانات فحص وصلت في التشغيلة دي.')
    blocks.append({'kind': 'box_bold', 'text': verdict})
    blocks.append({'kind': 'space', 'h': 3})
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_selfreport(domain, rep, manifest):
    """الوضع العادي لوضع selfreport: بيكتب نفس ملفات المخرجات المعتادة،
    والنظرة العامة الموحّدة على رأس كل ملف."""
    in_users, in_emails, in_phones = parse_selfreport_domain(domain)
    present = {'usernames': bool(in_users), 'emails': bool(in_emails),
               'phones': bool(in_phones)}
    n_ids = len(in_users) + len(in_emails) + len(in_phones)
    users_data = parse_identity_user_sections(rep) if present['usernames'] else []
    leak_records, leak_summary = load_leaks() if present['emails'] else ([], {})
    num_records, num_summary = load_numbers() if present['phones'] else ([], {})
    footprints = parse_phoneinfoga_sections(rep) if present['phones'] else {}
    findings = build_selfreport_findings(users_data, leak_records,
                                         leak_summary, num_records,
                                         num_summary, footprints, present,
                                         n_ids)
    total_accounts = sum(u['accounts'] for u in users_data)

    s = ['خلص الفحص يا سامح ✅',
         'الأداة: selfreport | الهدف: بصمتك الرقمية (%d معرّف)' % n_ids]
    bits = []
    if present['usernames']:
        bits.append('%d اسم مستخدم' % len(in_users))
    if present['emails']:
        bits.append('%d إيميل' % len(in_emails))
    if present['phones']:
        bits.append('%d رقم' % len(in_phones))
    s.append('المعرّفات: ' + ' + '.join(bits))
    if present['usernames']:
        s.append('حسابات علنية بنفس الأسماء: %d حساب' % total_accounts)
    if present['emails']:
        s.append('تسريبات الإيميلات: 🚨 ظاهرة %d | ✅ نضيفة %d | '
                 'إجمالي الاختراقات %d'
                 % (leak_summary.get('found', 0), leak_summary.get('clean', 0),
                    leak_summary.get('breaches_total', 0)))
        if leak_summary.get('found'):
            s.append('خد بالك: فيه إيميلات ظاهرة في اختراقات حقيقية — '
                     'راجع «تتصرف إزاي؟» في التقرير، وأهم خطوة فورية: '
                     'تغيير كلمات المرور وتفعيل التحقق بخطوتين.')
    if present['phones']:
        s.append('الأرقام: ✅ صالحة %d من %d'
                 % (num_summary.get('valid', 0),
                    num_summary.get('total', len(num_records))))
    absent = [x for x, ok in (('أسماء المستخدمين', present['usernames']),
                              ('الإيميلات', present['emails']),
                              ('الأرقام', present['phones'])) if not ok]
    if absent:
        s.append('مش مدخلة في التشغيلة دي: %s (أقسامها اتخطّت).'
                 % ' و'.join(absent))
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)' % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — النتائج الكاملة %d سطر' % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'selfreport',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'counts': {'identifiers': n_ids, 'usernames': len(in_users),
                   'emails': len(in_emails), 'phones': len(in_phones),
                   'accounts': total_accounts,
                   'breaches': leak_summary.get('breaches_total', 0),
                   'breached_emails': leak_summary.get('found', 0)},
        'usernames': users_data, 'identifiers': leak_records,
        'numbers': num_records,
        'summaries': {'leaks': leak_summary, 'numbers': num_summary},
    }, ensure_ascii=False, indent=1))
    self_ar_text = build_selfreport_report_ar(
        users_data, leak_records, leak_summary, num_records, num_summary,
        footprints, present, n_ids, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(self_ar_text)
    pages_txt = build_selfreport_explained(
        users_data, leak_records, num_records, footprints, present, n_ids,
        leak_summary, num_summary)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    # v11: نسخة PDF منسّقة لتقرير البصمة كمان — نفس مسار الأوضاع التانية.
    _write_pdf(build_selfreport_pdf_blocks(
        users_data, leak_records, leak_summary, num_records, num_summary,
        present, self_ar_text, n_ids=n_ids))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-selfreport-%s-U%dE%dP%d\n'
                    % (ts12, len(in_users), len(in_emails), len(in_phones)))
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


def parse_investigate_domain(domain):
    """فك الهدف القانوني seed:<حرف>:<قيمة> → (نوع, قيمة) أو (None, None).

    نفس مدققات scanner/investigate.py والبوت (تحقق دفاعي متكرر
    بالنمط المعتاد — كل طبقة بتتحقق بنفسها)."""
    t = (domain or '').strip()
    if not t.startswith('seed:'):
        return None, None
    letter, sep, value = t[len('seed:'):].partition(':')
    kinds = {'e': 'email', 'p': 'phone', 'u': 'username', 'n': 'name'}
    if not sep or letter not in kinds:
        return None, None
    value = value.strip()
    if letter == 'e':
        if not re.match(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$', value):
            return None, None
        value = value.lower()
    elif letter == 'p':
        if not re.match(r'^\+[0-9]{7,15}$', value):
            return None, None
    elif letter == 'u':
        value = value.lstrip('@')
        if not re.match(r'^[A-Za-z0-9_.-]{2,40}$', value):
            return None, None
    elif letter == 'n':
        if not (2 <= len(value) <= 80
                and not any(ord(c) < 32 or ord(c) == 127 for c in value)
                and '|' not in value and ',' not in value):
            return None, None
    return kinds[letter], value


def load_pastes():
    """بيقرأ pastes.json اللي كتبه scanner/investigate.py (سؤال واحد)."""
    try:
        j = json.load(open('pastes.json', encoding='utf-8'))
        return j if isinstance(j, dict) else {}
    except Exception:
        return {}


def load_names():
    """بيقرأ names.json اللي كتبه scanner/investigate.py (سؤال واحد)."""
    try:
        j = json.load(open('names.json', encoding='utf-8'))
        return j if isinstance(j, dict) else {}
    except Exception:
        return {}


_AR_DIGITS = '٠١٢٣٤٥٦٧٨٩'


def _ar_num(n):
    """أرقام عربية مشرقية لعناوين الخطوات (١، ٢، ٣...)."""
    return ''.join(_AR_DIGITS[int(d)] for d in str(n))


def _inv_pastes_step(ctx):
    """خطوة اللصقات العلنية — مشتركة بين كل أنواع البذور."""
    pastes = ctx.get('pastes')
    title = 'هل البذرة دي اتداولت في لصقات علنية؟'
    if pastes is None:
        return {'title': title, 'state': 'error', 'lines': [
            'الخطوة دي متعرفش: ملف نتائج سؤال مصادر اللصقات مش '
            'موجود في التشغيلة دي — مش هنقدر نقول ظهرت ولا لأ.']}
    if pastes.get('status') != 'ok':
        return {'title': title, 'state': 'error', 'lines': [
            'مصادر اللصقات مردتش في التشغيلة دي (فهرس psbdmp + '
            'نتائج DuckDuckGo) — الخطوة دي نتيجتها «مش معروف»، '
            'مش «مفيش»: الغياب هنا غياب مصدر مش غياب ظهور.']}
    found = pastes.get('pastes') or []
    if not found:
        return {'title': title, 'state': 'empty', 'lines': [
            'المصادر ردت ومفيش لصقات علنية ظاهرة فيها البذرة دي '
            'لحد النهاردة — في المصادر دي بس (فهرس psbdmp + '
            'لصقات Pastebin المفهرسة في DuckDuckGo)، مش الويب كله.']}
    lines = ['⚠️ لقينا %d لصقة علنية البذرة ظاهرة فيها (بيانات '
             'وصفية بس — البوت مفتحش محتوى أي لصقة):' % len(found)]
    for p in found[:5]:
        meta = ' — '.join(x for x in (p.get('source'), p.get('date')) if x)
        lines.append('• %s%s' % (p.get('url') or '', (' (%s)' % meta) if meta else ''))
    if len(found) > 5:
        lines.append('• …و%d لصقة كمان (القائمة الكاملة في التقرير).'
                     % (len(found) - 5))
    lines.append('ظهور البذرة في لصقة مش إثبات غلط — غالبًا '
                 'بيانات قديمة متداولة من تسريبات معروفة، بس '
                 'معناها إنها بقت متداولة بره سيطرتك.')
    return {'title': title, 'state': 'found', 'lines': lines}


def _inv_accounts_lines(user, cap=10):
    """سطور الحسابات العلنية من بيانات أقسام الهوية (سطور OSINT)."""
    lines = []
    for s in (user.get('lines') or [])[:cap]:
        lines.append('• ' + s.replace('OSINT ', '', 1) if s.startswith('OSINT ')
                     else '• ' + s)
    extra = (user.get('accounts') or 0) - len(lines)
    if extra > 0:
        lines.append('• …و%d حساب/نتيجة كمان (القائمة الكاملة في التقرير).' % extra)
    return lines


def build_investigate_chain(ctx):
    """بناء سلسلة التحقيق خطوة بخطوة من البيانات المتجمعة فعليًا.

    ctx مفاتيحه: seed_kind/seed_value + مخرجات كل مجمّع (سجل
    التسريبات وسجل الرقم وبصمته وقسم هوية البذرة وقسم هوية
    الاسم المشتق ونتائج اللصقات ونتائج ذِكر الاسم). كل خطوة
    حالتها من بياناتها هي بس: found/empty (المصدر رد) أو
    error (المصدر مردش/الملف مفقود) أو nosource (مفيش مصدر
    متاح للخطوة دي أصلًا) أو blocked (محتاجة حقيقة من خطوة
    فاتت وملقيناهاش — بتتصاغ كده بدل ما تتخترع). الخطوة
    الأخيرة دايمًا «الصورة الكاملة» وبتتجمع من حقائق الخطوات
    اللي فاتت بس."""
    kind = ctx.get('seed_kind')
    value = ctx.get('seed_value') or ''
    steps = []
    facts = {'breached': 0, 'breach_names': [], 'accounts': 0,
             'pastes': 0, 'mentions': 0, 'phone_valid': False,
             'footprint_links': 0}

    if kind == 'email':
        rec = ctx.get('leak_record')
        if rec is None:
            steps.append({'title': 'نقطة البداية: الإيميل في التسريبات المعروفة',
                          'state': 'error', 'lines': [
                              'الخطوة دي متعرفش: بيانات فحص التسريبات '
                              'مش متاحة في التشغيلة دي (أداة الفحص '
                              'فشلت أو ملفها مفقود) — مش هنقدر نقول '
                              'الإيميل ظاهر في تسريبات ولا لأ.']})
        elif rec.get('status') == 'found':
            breaches = rec.get('breaches') or []
            facts['breached'] = len(breaches)
            facts['breach_names'] = [b.get('name') for b in breaches if b.get('name')]
            lines = ['بدأنا بالإيميل %s وسألنا قاعدة التسريبات '
                     'المعروفة (XposedOrNot): الإيميل ظاهر في %d '
                     'اختراق معروف:' % (value, len(breaches))]
            for b in breaches[:5]:
                lines.append(_leak_breach_line(b))
            if len(breaches) > 5:
                lines.append('- …و%d اختراق كمان (القائمة الكاملة في التقرير).'
                             % (len(breaches) - 5))
            types_en = set()
            for b in breaches:
                types_en.update(b.get('data_types') or [])
            if 'Usernames' in types_en:
                lines.append('ولاحظ: أنواع البيانات المسربة شملت '
                             '«أسماء مستخدمين» — قيمها مش بتظهر أبدًا، '
                             'بس وجود النوع نفسه بيقول للمحقق إن فيه '
                             'أسماء مرتبطة بالإيميل ده تستاهل يدور عليها.')
            lines.append('من هنا المحقق عرف إن الإيميل ده قديم '
                         'ومتداول، وإن أي حساب مربوط بيه بكلمة مرور '
                         'قديمة معرّض — ودي أول حلقة في السلسلة.')
            steps.append({'title': 'نقطة البداية: الإيميل في التسريبات المعروفة',
                          'state': 'found', 'lines': lines})
        elif rec.get('status') == 'error':
            steps.append({'title': 'نقطة البداية: الإيميل في التسريبات المعروفة',
                          'state': 'error', 'lines': [
                              'سألنا قاعدة التسريبات (XposedOrNot) '
                              'والمصدر رد بخطأ في التشغيلة دي — نتيجة '
                              'الخطوة دي «مش معروف»، مش «نضيف».']})
        else:
            steps.append({'title': 'نقطة البداية: الإيميل في التسريبات المعروفة',
                          'state': 'empty', 'lines': [
                              'بدأنا بالإيميل %s وسألنا قاعدة التسريبات '
                              'المعروفة (XposedOrNot): الإيميل مش ظاهر '
                              'في أي اختراق معروف عند المصدر لحد '
                              'النهاردة. ده بيضعّف أول حلقة — بس '
                              '«مش ظاهر» مش معناها «آمن تمامًا».' % value]})
        steps.append(_inv_pastes_step(ctx))
        if ctx.get('pastes') and ctx['pastes'].get('status') == 'ok':
            facts['pastes'] = len(ctx['pastes'].get('pastes') or [])
        du = ctx.get('derived_name')
        duser = ctx.get('derived_user')
        if not du:
            steps.append({'title': 'الاسم المشتق من الإيميل: أول مرشح للمحقق',
                          'state': 'blocked', 'lines': [
                              'المحقق عادة بيجرّب الجزء اللي قبل @ '
                              'كاسم مستخدم مرشح — بس الجزء ده في '
                              'الإيميل بتاعك مش صالح كاسم مستخدم '
                              '(حروف/طول بره قواعد الأسماء)، فمفيش '
                              'خطوة اشتقاق هنا: مفيش حاجة سليمة '
                              'تتبني عليها.']})
        elif duser is None:
            steps.append({'title': 'الاسم المشتق من الإيميل: «%s»' % du,
                          'state': 'error', 'lines': [
                              'اشتققنا الاسم المرشح «%s» من الإيميل '
                              'نفسه، بس بيانات فحص الحسابات للاسم ده '
                              'مش متاحة في التشغيلة دي — الخطوة دي '
                              'متعرفش.' % du]})
        elif not duser.get('accounts'):
            steps.append({'title': 'الاسم المشتق من الإيميل: «%s»' % du,
                          'state': 'empty', 'lines': [
                              'من الإيميل نفسه، المحقق بيجرّب الجزء '
                              'اللي قبل @ كاسم مستخدم مرشح: «%s». '
                              'دوّرنا بيه في الحسابات العلنية '
                              '(Sherlock وMaigret وSocial-Analyzer) '
                              'وملقيناش حسابات ظاهرة بالاسم ده — '
                              'الحلقة دي وقفت هنا.' % du]})
        else:
            facts['accounts'] = duser.get('accounts') or 0
            lines = ['من الإيميل نفسه، المحقق بيجرّب الجزء اللي '
                     'قبل @ كاسم مستخدم مرشح: «%s». بالاسم ده لقينا '
                     '%d حساب/نتيجة علنية بنفس الاسم:'
                     % (du, duser.get('accounts') or 0)]
            lines += _inv_accounts_lines(duser)
            lines.append('وجود حساب بنفس الاسم المشتق مش إثبات إنه '
                         'بتاع صاحب الإيميل — بس دي أول حتة أي محقق '
                         'هيفتحها، ولو حساب منهم بصورة أو اسم ظاهر '
                         'مشابه، الصورة بتكمل بسرعة.')
            lines.append('ملحوظة صدق: مجمّعات البوت بتجيب الموقع '
                         'والرابط بس — تفاصيل البروفايل نفسه (الاسم '
                         'الظاهر/الصورة) مفيش مجمّع ليها هنا، '
                         'فالخطوة دي بتقف عند الروابط.')
            steps.append({'title': 'الاسم المشتق من الإيميل: «%s»' % du,
                          'state': 'found', 'lines': lines})

    elif kind == 'phone':
        rec = ctx.get('num_record')
        if rec is None:
            steps.append({'title': 'نقطة البداية: الرقم نفسه',
                          'state': 'error', 'lines': [
                              'الخطوة دي متعرفش: بيانات فحص الرقم '
                              'الأوفلاين مش متاحة في التشغيلة دي.']})
        elif rec.get('valid'):
            facts['phone_valid'] = True
            steps.append({'title': 'نقطة البداية: الرقم نفسه',
                          'state': 'found', 'lines': [
                              'بدأنا بالرقم %s: صالح حسب خطة الترقيم '
                              'الرسمية (phonenumbers — فحص أوفلاين).'
                              % value,
                              '• البلد/المنطقة: %s (%s)'
                              % (rec.get('geo') or 'مش معروف', rec.get('region') or '—'),
                              '• الشركة المسجلة للبادئة: %s' % (rec.get('carrier_ar') or 'مش معروفة'),
                              '• نوع الخط: %s' % (rec.get('type_ar') or 'مش معروف'),
                              'من سطر واحد، المحقق عرف بلدك وشركتك '
                              'ونوع خطك — ودي حقائق بتضيّق البحث جدًا '
                              'بعد كده. «صالح» معناها متوافق مع خطة '
                              'الترقيم — مش إثبات إن الخط شغال فعليًا.']})
        else:
            steps.append({'title': 'نقطة البداية: الرقم نفسه',
                          'state': 'empty', 'lines': [
                              'بدأنا بالرقم %s: مش صالح حسب خطة '
                              'الترقيم الرسمية%s — السلسلة بتقف '
                              'بدري لما البذرة نفسها مش سليمة.'
                              % (value, (' — ' + rec['reason']) if rec.get('reason') else '')]})
        fp = ctx.get('footprint') or {}
        fields = fp.get('fields') or []
        dorks = fp.get('dorks') or []
        facts['footprint_links'] = len(dorks)
        if fields or dorks:
            lines = ['بعد ما عرفنا حقائق الرقم، المحقق بيدوّر على '
                     'بصمته العامة (PhoneInfoga — مصادر علنية):']
            for f in fields[:6]:
                lines.append('• ' + f)
            if dorks:
                lines.append('• روابط بحث عامة مقترحة للتحقق اليدوي: '
                             '%d رابط (دي روابط بحث مش نتائج مؤكدة).'
                             % len(dorks))
            steps.append({'title': 'البصمة العامة للرقم', 'state': 'found',
                          'lines': lines})
        else:
            steps.append({'title': 'البصمة العامة للرقم', 'state': 'empty',
                          'lines': [
                              'دوّرنا على بصمة عامة للرقم (PhoneInfoga) '
                              'ومفيش حقول علنية ظاهرة في التشغيلة دي — '
                              'أو الأداة فشلت، وحالتها في قسم حالة '
                              'الأدوات تحت.']})
        lrec = ctx.get('leak_record')
        if lrec is not None and lrec.get('status') == 'unsupported':
            steps.append({'title': 'الرقم في التسريبات؟', 'state': 'nosource',
                          'lines': [
                              'المحقق هيجرّب يدور على الرقم في '
                              'التسريبات — وهنا الصدق بيقول: المصدر '
                              'المجاني (XposedOrNot) ملوش فحص تسريبات '
                              'للأرقام أصلًا، وخدمة Have I Been Pwned '
                              'للأرقام مدفوعة. فالخطوة دي ملهاش مصدر '
                              'متاح هنا — مش «الرقم نضيف»، هي «مفيش '
                              'مصدر متاح للخطوة دي».']})
        elif lrec is None:
            steps.append({'title': 'الرقم في التسريبات؟', 'state': 'error',
                          'lines': [
                              'بيانات خطوة التسريبات مش متاحة في '
                              'التشغيلة دي — وعمومًا فحص تسريبات '
                              'الأرقام ملوش مصدر مجاني متاح هنا (شوف '
                              'حالة «مش متاح» الموثقة في وضع '
                              'التسريبات).']})
        steps.append(_inv_pastes_step(ctx))
        if ctx.get('pastes') and ctx['pastes'].get('status') == 'ok':
            facts['pastes'] = len(ctx['pastes'].get('pastes') or [])

    elif kind == 'username':
        user = ctx.get('seed_user')
        if user is None:
            steps.append({'title': 'نقطة البداية: اسم المستخدم في الحسابات العلنية',
                          'state': 'error', 'lines': [
                              'الخطوة دي متعرفش: بيانات فحص الحسابات '
                              'مش متاحة في التشغيلة دي (المجمّعات '
                              'فشلت أو ملفاتها مفقودة).']})
        elif not user.get('accounts'):
            steps.append({'title': 'نقطة البداية: اسم المستخدم في الحسابات العلنية',
                          'state': 'empty', 'lines': [
                              'بدأنا باسم المستخدم «%s» ودوّرنا في '
                              'الحسابات العلنية (Sherlock وMaigret '
                              'وSocial-Analyzer): مفيش حسابات ظاهرة '
                              'بنفس الاسم — السلسلة بتقف بدري هنا.'
                              % value]})
        else:
            facts['accounts'] = user.get('accounts') or 0
            lines = ['بدأنا باسم المستخدم «%s» ودوّرنا في الحسابات '
                     'العلنية (Sherlock وMaigret وSocial-Analyzer): '
                     'لقينا %d حساب/نتيجة علنية بنفس الاسم:'
                     % (value, user.get('accounts') or 0)]
            lines += _inv_accounts_lines(user)
            lines.append('وجود حساب بنفس الاسم مش إثبات إنه بتاع '
                         'شخص معين — بس المحقق بيبدأ من هنا: كل '
                         'حساب علني هو باب لبروفايل ممكن يكشف اسم '
                         'ظاهر أو صورة أو روابط تانية.')
            lines.append('ملحوظة صدق: مجمّعات البوت بتجيب الموقع '
                         'والرابط بس — تفاصيل البروفايل نفسه (الاسم '
                         'الظاهر/الصورة) مفيش مجمّع ليها هنا، '
                         'فالخطوة دي بتقف عند الروابط.')
            steps.append({'title': 'نقطة البداية: اسم المستخدم في الحسابات العلنية',
                          'state': 'found', 'lines': lines})
        steps.append(_inv_pastes_step(ctx))
        if ctx.get('pastes') and ctx['pastes'].get('status') == 'ok':
            facts['pastes'] = len(ctx['pastes'].get('pastes') or [])
        steps.append({'title': 'من اسم المستخدم لإيميل؟', 'state': 'blocked',
                      'lines': [
                          'فحص التسريبات محتاج إيميل، والخطوات اللي '
                          'فاتت مطلعتش أي إيميل مؤكد — الحسابات '
                          'العلنية مش بتكشف إيميلات أصحابها. فالخطوة '
                          'دي واقفة بصراحة: مفيش حاجة سليمة تتبني '
                          'عليها، ومش هنخترع إيميل من الاسم (أي '
                          'تخمين من نوع «الاسم + @gmail» هيبقى '
                          'اختراع مش حقيقة).']})

    elif kind == 'name':
        names = ctx.get('names')
        if names is None:
            steps.append({'title': 'نقطة البداية: ذِكر الاسم علنيًا',
                          'state': 'error', 'lines': [
                              'الخطوة دي متعرفش: ملف نتائج سؤال '
                              'مصادر الذِكر مش موجود في التشغيلة دي.']})
        elif names.get('status') != 'ok':
            steps.append({'title': 'نقطة البداية: ذِكر الاسم علنيًا',
                          'state': 'error', 'lines': [
                              'مصادر ذِكر الاسم مردتش في التشغيلة دي '
                              '(أخبار GDELT + نتائج DuckDuckGo) — '
                              'نتيجة الخطوة دي «مش معروف»، مش «مفيش '
                              'ذِكر».']})
        elif not (names.get('articles') or []):
            steps.append({'title': 'نقطة البداية: ذِكر الاسم علنيًا',
                          'state': 'empty', 'lines': [
                              'بدأنا بالاسم «%s» وسألنا مصادر الذِكر '
                              'العلني (أخبار GDELT + نتائج DuckDuckGo '
                              'العامة): مفيش ذِكر ظاهر في المصادر دي '
                              'خلال نافذتها (آخر 3 شهور للأخبار) — '
                              'في المصادر دي بس، مش الويب كله.' % value]})
        else:
            arts = names.get('articles') or []
            facts['mentions'] = len(arts)
            lines = ['بدأنا بالاسم «%s» وسألنا مصادر الذِكر العلني '
                     '(أخبار GDELT + نتائج DuckDuckGo العامة): '
                     'لقينا %d ذِكر علني:' % (value, len(arts))]
            for a in arts[:5]:
                meta = ' — '.join(x for x in (a.get('domain') or a.get('source'),
                                              a.get('date')) if x)
                lines.append('• %s%s' % (a.get('title') or '(من غير عنوان)',
                                         (' — ' + meta) if meta else ''))
                if a.get('url'):
                    lines.append('  ' + a['url'])
            if len(arts) > 5:
                lines.append('• …و%d ذِكر كمان (القائمة الكاملة في التقرير).'
                             % (len(arts) - 5))
            lines.append('كل ذِكر هو سياق: مين اتكلم عن الاسم ده '
                         'وامتى وفي أي موضوع — ومن تراكم السياقات '
                         'المحقق بيبني صورة عن الشخص.')
            steps.append({'title': 'نقطة البداية: ذِكر الاسم علنيًا',
                          'state': 'found', 'lines': lines})
        steps.append(_inv_pastes_step(ctx))
        if ctx.get('pastes') and ctx['pastes'].get('status') == 'ok':
            facts['pastes'] = len(ctx['pastes'].get('pastes') or [])
        steps.append({'title': 'من الاسم لاسم مستخدم؟', 'state': 'blocked',
                      'lines': [
                          'الاسم لوحده ميأكدش أي اسم مستخدم: ناس '
                          'كتير بنفس الاسم، وأي اسم مستخدم هنقترحه '
                          'من الاسم هيبقى تخمين مش حقيقة مبنية على '
                          'مصدر. فالخطوة دي واقفة بصراحة: مفيش '
                          'حاجة تبني عليها من غير معرّف تاني '
                          'مؤكد (إيميل/رقم/اسم مستخدم معروف).']})

    # ---------------- الخطوة الأخيرة: الصورة الكاملة + الدرس الدفاعي --
    summary_lines = []
    if facts['breached']:
        summary_lines.append('• إيميلك ظاهر في %d اختراق معروف (%s) — '
                             'دي أخطر حلقة في السلسلة.'
                             % (facts['breached'],
                                '، '.join(facts['breach_names'][:3])))
    if facts['accounts']:
        summary_lines.append('• %d حساب/نتيجة علنية بنفس الاسم '
                             '(المستخدم أو المشتق) — كل واحد باب '
                             'مفتوح على بروفايل.' % facts['accounts'])
    if facts['mentions']:
        summary_lines.append('• %d ذِكر علني للاسم في الأخبار '
                             'ونتائج البحث.' % facts['mentions'])
    if facts['pastes']:
        summary_lines.append('• البذرة ظاهرة في %d لصقة علنية '
                             'متداولة.' % facts['pastes'])
    if facts['phone_valid']:
        summary_lines.append('• حقائق الرقم الأساسية (البلد والشركة '
                             'ونوع الخط) متاحة لأي حد من الرقم نفسه.')
    if facts['footprint_links']:
        summary_lines.append('• للرقم %d رابط بحث عام مقترح في '
                             'بصمته العلنية.' % facts['footprint_links'])
    if not summary_lines:
        summary_lines.append('• السلسلة طلعت فاضية في المصادر '
                             'المجانية المتاحة هنا: مفيش حقيقة '
                             'واحدة اتجمعت عنك من البذرة دي في '
                             'التشغيلة دي. ده مش حكم أمان — مصادر '
                             'تانية أو وقت تاني ممكن يطلعوا حاجات '
                             'تانية.')
    summary_lines.append('')
    summary_lines.append('🔒 الدرس الدفاعي — تقفل إيه الأول؟')
    fixes = []
    if facts['breached']:
        fixes.append('غيّر كلمة مرور الإيميل ده فورًا (ولو مستخدمة '
                     'في حتت تانية غيّرها هناك كمان — متعيدش '
                     'استخدامها) وفعّل التحقق بخطوتين.')
    if facts['pastes']:
        fixes.append('اعتبر أي كلمة مرور استخدمتها مع البذرة دي '
                     'مكشوفة وغيّرها، وفعّل التحقق بخطوتين على '
                     'الحسابات المرتبطة بيها.')
    if facts['accounts']:
        fixes.append('راجع الحسابات العلنية بنفس الاسم: خصوصية '
                     'كل بروفايل، وإيه اللي ظاهر للي مش أصدقاء — '
                     'وقلّل اللي بيتربط ببعضه (نفس الصورة/الاسم '
                     'الظاهر في كل حتة).')
    if facts['mentions']:
        fixes.append('راجع الذِكر العلني لاسمك: اللي اتنشر بموافقتك '
                     'خليه، واللي تقدر تطلب إزالته من مصدره اطلبه.')
    if facts['phone_valid']:
        fixes.append('رقمك متداول كمعرّف أساسي — فعّل التحقق '
                     'بخطوتين بتطبيق مصادقة مش برسائل SMS على قد '
                     'ما تقدر، وخلي بالك من محاولات التصيّد اللي '
                     'هتستخدم بلدك وشركتك في الإقناع.')
    if not fixes:
        fixes.append('مفيش إجراء عاجل من التشغيلة دي — بس خليك '
                     'على نفس العادات: كلمات مرور فريدة + تحقق '
                     'بخطوتين + مراجعة دورية بفحص زي ده.')
    for i, fx in enumerate(fixes[:3], 1):
        summary_lines.append('%d. %s' % (i, fx))
    steps.append({'title': 'الصورة الكاملة اللي اتجمعت من نقطة بداية واحدة',
                  'state': 'info', 'lines': summary_lines})
    return steps


def build_investigate_findings(steps):
    """سطور findings.txt: كل خطوة عنوان + سطورها (التصفح بالبوت)."""
    out = []
    for i, st in enumerate(steps, 1):
        out.append('🕵️ الخطوة %s — %s' % (_ar_num(i), st['title']))
        out += st['lines']
        out.append('')
    while out and out[-1] == '':
        out.pop()
    return out


def build_investigate_report_ar(seed_kind, seed_value, steps, manifest):
    """التقرير العربي الكامل للمحاكاة: السلسلة كلها + الحدود + حالة الأدوات."""
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'name': 'اسم'}.get(seed_kind, seed_kind)
    r = ['تقرير محاكاة المحقق — من بذرة واحدة (%s: %s)' % (kind_ar, seed_value)]
    r.append('دي محاكاة دفاعية: نفس الخطوات اللي محقق OSINT هيعملها '
             'على معرّفك العلني، بمصادر البوت المجانية الجاهزة بس — '
             'عشان تشوف بعينه وتقفل اللي تقدر تقفله.')
    for i, st in enumerate(steps, 1):
        r.append('')
        r.append('=== الخطوة %s — %s ===' % (_ar_num(i), st['title']))
        r += st['lines']
    r.append('')
    r.append('=== حدود المحاكاة وملحوظات ===')
    r.append('• المصادر هي مصادر البوت الجاهزة بس: تسريبات XposedOrNot '
             'للإيميلات، وphonenumbers + PhoneInfoga للأرقام، ومجمّعات '
             'الحسابات العلنية (Sherlock/Maigret/Social-Analyzer)، '
             'ومصادر ذِكر الاسم (GDELT + DuckDuckGo)، وفهارس اللصقات '
             '(psbdmp + DuckDuckGo) — مفيش أي مصدر جديد اتفتح للمحاكاة دي.')
    r.append('• ' + HIBP_STATE_LINE + ' — وفحص تسريبات الأرقام ملوش '
             'مصدر مجاني أصلًا (خطوة «مفيش مصدر متاح» في السلسلة).')
    r.append('• البوت عمره ما بيجيب قيم مسرّبة ولا محتوى لصقات: أسماء '
             'اختراقات وأنواع بيانات وروابط وصفية بس.')
    r.append('• تشابه الأسماء وارد دايمًا: حساب بنفس الاسم مش إثبات '
             'إنه بتاع صاحب البذرة — السلسلة بتوري «اللي المحقق هيبص '
             'عليه» مش «حقائق مؤكدة عن شخص».')
    bad = [e for e in (manifest or []) if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        r.append('')
        r.append('=== حالة الأدوات ===')
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    r.append('')
    r.append('ملحوظة: المحاكاة دي تعليمية ودفاعية — الغرض إنك تشوف '
             'تعرّضك العلني بعين اللي بيدوّر، وتقفل الحلقات الأضعف الأول.')
    return '\n'.join(r)


def build_investigate_explained(seed_kind, seed_value, steps):
    """صفحات «الشرح بالمصري»: ترويسة + وحدة لكل خطوة (نفس السرد)."""
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'name': 'اسم'}.get(seed_kind, seed_kind)
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    n_found = len([s for s in steps if s['state'] == 'found'])
    header = '\n'.join([
        '🕵️ محاكاة المحقق — بدأنا من بذرة واحدة بس',
        '🎯 البذرة: %s (%s)' % (seed_value, kind_ar),
        '🛠️ الوضع: investigate',
        '🕐 التاريخ: %s' % when,
        'دي الخطوات اللي محقق OSINT هيعملها على المعرّف ده '
        'بالمصادر العلنية المجانية — %d خطوة، منها %d طلعت حقائق '
        'فعلية. كل خطوة بتتبني على اللي قبلها بس، واللي ملوش '
        'مصدر أو ملوش حاجة يتبني عليها مكتوب كده بصراحة.'
        % (len(steps), n_found),
    ])
    units = [header]
    for i, st in enumerate(steps, 1):
        units.append('\n'.join(
            ['🕵️ الخطوة %s — %s' % (_ar_num(i), st['title'])] + st['lines']))
    return _paginate_units(units)


def build_investigate_pdf_blocks(seed_kind, seed_value, steps,
                                 report_ar_text, when=None):
    """كتل PDF المحاكاة: غلاف + ملخص السلسلة، والجسم من report_ar."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'name': 'اسم'}.get(seed_kind, seed_kind)
    n_found = len([s for s in steps if s['state'] == 'found'])
    blocks = [
        {'kind': 'banner', 'text': 'تقرير محاكاة المحقق'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'البذرة: %s (%s)' % (seed_value, kind_ar)},
        {'kind': 'cover', 'text': 'وضع الفحص: investigate'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص السلسلة'},
        {'kind': 'box_line', 'text': 'خطوات السلسلة: %d | خطوات طلعت '
                                     'حقائق: %d' % (len(steps), n_found)},
        {'kind': 'box_bold', 'text':
         'الحكم: السلسلة دي بتوريك اللي غريب يقدر يجمّعه عنك من '
         'معرّف واحد علني — التفاصيل والدرس الدفاعي تحت.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_investigate(domain, rep, manifest):
    """وضع «محاكاة المحقق» (v36): بيكتب نفس ملفات المخرجات المعتادة،
    وجسمها هو سرد السلسلة خطوة بخطوة."""
    seed_kind, seed_value = parse_investigate_domain(domain)
    if seed_kind is None:
        seed_kind, seed_value = 'name', (domain or '')
    leak_records, _leak_summary = load_leaks()
    num_records, _num_summary = load_numbers()
    footprints = parse_phoneinfoga_sections(rep)
    users_data = parse_identity_user_sections(rep)
    pastes = load_pastes()
    names = load_names()

    def _record(records, rid, kind=None):
        for r in records:
            if r.get('id') == rid and (kind is None or r.get('kind') == kind):
                return r
        return None

    def _num_record(records, e164):
        for r in records:
            if r.get('e164') == e164 or r.get('input') == e164:
                return r
        return None

    def _user(uname):
        for u in users_data:
            if u.get('user') == uname:
                return u
        return None

    ctx = {'seed_kind': seed_kind, 'seed_value': seed_value,
           'leak_record': None, 'num_record': None, 'footprint': None,
           'seed_user': None, 'derived_name': None, 'derived_user': None,
           'pastes': pastes or None, 'names': names or None}
    if seed_kind == 'email':
        ctx['leak_record'] = _record(leak_records, seed_value, 'email')
        local = seed_value.split('@', 1)[0]
        if re.match(r'^[A-Za-z0-9_.-]{2,40}$', local):
            ctx['derived_name'] = local
            ctx['derived_user'] = _user(local)
    elif seed_kind == 'phone':
        ctx['num_record'] = _num_record(num_records, seed_value)
        ctx['footprint'] = footprints.get(seed_value)
        ctx['leak_record'] = _record(leak_records, seed_value, 'phone')
    elif seed_kind == 'username':
        ctx['seed_user'] = _user(seed_value)

    steps = build_investigate_chain(ctx)
    findings = build_investigate_findings(steps)
    n_found = len([s for s in steps if s['state'] == 'found'])
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'name': 'اسم'}.get(seed_kind, seed_kind)

    s = ['خلص الفحص يا سامح ✅',
         'الأداة: investigate | الهدف: بذرة %s: %s' % (kind_ar, seed_value),
         '🕵️ محاكاة المحقق: سلسلة من %d خطوة — %d منها طلعت حقائق فعلية، '
         'والباقي واقف بصراحة (فاضي/محجوب/ملهوش مصدر).'
         % (len(steps), n_found)]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)' % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — السلسلة الكاملة %d سطر' % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'investigate',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'seed': {'kind': seed_kind, 'value': seed_value},
        'counts': {'steps': len(steps), 'steps_found': n_found},
        'chain': [{'title': st['title'], 'state': st['state'],
                   'lines': st['lines']} for st in steps],
    }, ensure_ascii=False, indent=1))
    inv_ar_text = build_investigate_report_ar(seed_kind, seed_value, steps, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(inv_ar_text)
    pages_txt = build_investigate_explained(seed_kind, seed_value, steps)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_investigate_pdf_blocks(seed_kind, seed_value, steps,
                                            inv_ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-investigate-%s-S%d\n' % (ts12, len(steps)))
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


# ------------------------------------------------ «البحث الخارق» (v58) --
# وضع /xsearch: خيط واحد بيتصنّف وبيتفتح عليه محرّكات المصادر
# المناسبة + تفرّع لعمق 2 (scanner/xsearch.py بيجمع كل ده في
# xs.json). هنا بيتبني الملف الموحّد: أقسام (بطاقة هوية /
# حسابات / روابط وعلاقات / خط زمني / علامات خطر / حالة
# المصادر) في summary.txt متصفح + findings + report_ar +
# explained + PDF — والخريطة (graph.json + graph.png لو
# اترسمت) بتتبعت من خطوة الإرسال في الـ workflow.

def load_xsearch():
    """قراءة xs.json من مجلد التشغيلة — None لو غايب/فاسد."""
    try:
        with open('xs.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


_XS_ENGINE_AR = {'maigret': 'Maigret (حسابات بنفس الاسم)',
                 'holehe': 'holehe (تسجيل الإيميل في مواقع)',
                 'leaks': 'التسريبات (XposedOrNot)',
                 'numbers': 'حقائق الرقم (phonenumbers)',
                 'phoneinfoga': 'PhoneInfoga (بصمة الرقم)',
                 'domain': 'RDAP + DNS',
                 'crtsh': 'crt.sh (شهادات/دومينات فرعية)',
                 'wayback': 'أرشيف الإنترنت (Wayback)',
                 'ip': 'إثراء الـ IP',
                 'gdelt': 'GDELT (ذِكر في الأخبار)',
                 'github': 'بحث مستخدمي GitHub',
                 'ddg': 'DuckDuckGo (نتائج ويب)'}
_XS_STATUS_AR = {'ok': '✅ رد وفيه نتائج', 'empty': '✅ رد — فاضي',
                 'error': '❌ مردش', 'unavailable': '⏭️ مش متاح'}


def build_xsearch_sections(d):
    """أقسام الملف الموحّد من بيانات xs.json الفعلية بس.
    بيرجع قائمة {'title','lines'} بترتيب الأهمية المعتمد."""
    seed = d.get('seed') or {}
    skind = seed.get('kind') or ''
    svalue = seed.get('value') or ''
    nodes = d.get('nodes') or []
    edges = d.get('edges') or []
    results = d.get('results') or {}
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'domain': 'دومين',
               'ip': 'عنوان IP', 'name': 'اسم'}.get(skind, skind)
    accounts = []
    seen_url = set()
    timeline = []
    flags = []
    src_lines = []
    n_ok = 0
    n_all = 0
    for n in nodes:
        for r in results.get(n['id']) or []:
            n_all += 1
            if r.get('status') in ('ok', 'empty'):
                n_ok += 1
            for a in r.get('accounts') or []:
                if a.get('url') and a['url'] not in seen_url:
                    seen_url.add(a['url'])
                    accounts.append((a, n))
            timeline += r.get('timeline') or []
            flags += r.get('flags') or []
            src_lines.append('• %s على «%s»: %s'
                             % (_XS_ENGINE_AR.get(r.get('engine'),
                                                  r.get('engine')),
                                n['value'],
                                _XS_STATUS_AR.get(r.get('status'),
                                                  r.get('status'))))
    sections = []
    sections.append({'title': '🪪 بطاقة الهوية', 'lines': [
        'الخيط الأساسي: %s (%s)' % (svalue, kind_ar),
        'العُقد المكتشفة (بذرة + تفرّعات): %d | العلاقات: %d'
        % (len(nodes), len(edges)),
        'الحسابات العلنية الظاهرة: %d' % len(accounts),
        'المصادر اللي ردت: %d من %d تشغيلة محرّك' % (n_ok, n_all),
        'أعمق مستوى تفرّع وصلناله: %d من 2'
        % max([n['depth'] for n in nodes] or [0]),
    ]})
    acc_lines = []
    for a, n in accounts[:30]:
        acc_lines.append('• %s: %s (اتلاقى من خيط «%s»)'
                         % (a.get('site') or '؟', a.get('url') or '',
                            n['value']))
    if len(accounts) > 30:
        acc_lines.append('… وكمان %d حساب في التقرير الكامل.'
                         % (len(accounts) - 30))
    if not acc_lines:
        acc_lines.append('مفيش حسابات علنية ظاهرة في المصادر '
                         'اللي ردت — الغياب مش ضمان عدم الوجود.')
    sections.append({'title': '👤 الحسابات العلنية', 'lines': acc_lines})
    rel_lines = []
    by_id = {n['id']: n for n in nodes}
    for e in edges[:30]:
        a = by_id.get(e.get('from'), {})
        b = by_id.get(e.get('to'), {})
        rel_lines.append('• %s —[%s]→ %s'
                         % (a.get('value', e.get('from')),
                            e.get('via') or 'تفرّع',
                            b.get('value', e.get('to'))))
    if len(edges) > 30:
        rel_lines.append('… وكمان %d علاقة في ملف الخريطة.'
                         % (len(edges) - 30))
    if not d.get('graph_png'):
        rel_lines.append('ℹ️ صورة الخريطة مش متاحة في التشغيلة '
                         'دي (matplotlib مش موجودة) — دي خريطة '
                         'نصية منظمة بدلها، ومفيش صورة اتدّعت.')
    if not rel_lines:
        rel_lines.append('مفيش علاقات متفرّعة — الخيط واقف '
                         'لوحده في المصادر اللي ردت.')
    sections.append({'title': '🔗 الروابط والعلاقات', 'lines': rel_lines})
    tl = sorted(timeline, key=lambda x: x.get('date') or '')
    tl_lines = ['• %s — %s' % (t.get('date') or '؟', t.get('text') or '')
                for t in tl[:25]]
    if not tl_lines:
        tl_lines.append('مفيش أحداث مؤرخة طلعت من المصادر اللي ردت.')
    sections.append({'title': '🕐 الخط الزمني', 'lines': tl_lines})
    flag_lines = list(flags[:15])
    bad_src = [l for l in src_lines if '❌' in l or '⏭️' in l]
    if bad_src:
        flag_lines.append('⚠️ %d تشغيلة مصدر مردتش/مش متاحة — '
                          'الملف ده ناقص بصراحة في الحتت دي.'
                          % len(bad_src))
    if not flag_lines:
        flag_lines.append('مفيش علامات خطر صريحة طلعت من '
                          'المصادر اللي ردت — ده مش ضمان أمان.')
    sections.append({'title': '🚩 علامات الخطر', 'lines': flag_lines})
    sections.append({'title': '🛠️ حالة المصادر والتفرّع',
                     'lines': src_lines + [
                         'سجل التفرّع: %d حدث (التفاصيل في xs.json).'
                         % len(d.get('pivot_log') or [])]})
    return sections


def build_xsearch_findings(sections):
    """سطور findings.txt: كل قسم عنوان + سطوره (تصفح البوت)."""
    out = []
    for s in sections:
        out.append(s['title'])
        out += s['lines']
        out.append('')
    while out and out[-1] == '':
        out.pop()
    return out


def build_xsearch_report_ar(d, sections, manifest):
    """التقرير العربي الكامل للبحث الخارق."""
    seed = d.get('seed') or {}
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'domain': 'دومين',
               'ip': 'عنوان IP', 'name': 'اسم'}.get(
                   seed.get('kind'), seed.get('kind'))
    r = ['تقرير البحث الخارق — من خيط واحد (%s: %s)'
         % (kind_ar, seed.get('value') or '')]
    r.append('بحث علني موحّد: الخيط اتصنّف تلقائيًا، واتفتحت '
             'عليه محرّكات المصادر المجانية المناسبة لنوعه، '
             'واتفرّع على المعرّفات الجديدة لحد عمق 2 بسقوف '
             'صارمة — كل اللي تحت ده من مصادر ردت فعليًا بس.')
    for s in sections:
        r.append('')
        r.append('=== %s ===' % s['title'])
        r += s['lines']
    r.append('')
    r.append('=== سجل التفرّع ===')
    log = d.get('pivot_log') or []
    if log:
        for e in log[:60]:
            if e.get('event') == 'pivot':
                r.append('• %s —[%s]→ %s (عمق %s)'
                         % (e.get('from'), e.get('via'),
                            e.get('to'), e.get('depth')))
            else:
                r.append('• %s' % (e.get('note') or e.get('event')))
    else:
        r.append('مفيش تفرّعات — مفيش معرّفات جديدة سليمة '
                 'طلعت من نتائج البذرة.')
    r.append('')
    r.append('=== حدود البحث وملحوظات ===')
    r.append('• البيانات علنية ومصادر مجانية بس — مفيش قيم '
             'مسرّبة ولا محتوى خاص أبدًا: أسماء اختراقات '
             'وأنواع بيانات وروابط وحقائق علنية بس.')
    r.append('• تشابه الأسماء وارد دايمًا: حساب بنفس الاسم '
             'مش إثبات إنه بتاع صاحب الخيط — الملف بيوري '
             '«اللي باين علنًا» مش «حقائق مؤكدة عن شخص».')
    r.append('• غياب نتيجة من مصدر مش ضمان عدم الوجود — '
             'وكل مصدر مردش مكتوب كده في قسم حالة المصادر.')
    bad = [e for e in (manifest or [])
           if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        r.append('')
        r.append('=== حالة الأدوات ===')
        for e in bad:
            r.append('• %s — %s%s'
                     % (e.get('tool'), e.get('status'),
                        (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    r.append('')
    r.append('ملحوظة: البحث ده دفاعي — الغرض إنك تشوف اللي '
             'باين عنك/عن هدفك المشروع من خيط واحد، وتقفل '
             'الحلقات الأضعف الأول.')
    return '\n'.join(r)


def build_xsearch_explained(d, sections):
    """صفحات «الشرح بالمصري»: ترويسة + وحدة لكل قسم."""
    seed = d.get('seed') or {}
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'domain': 'دومين',
               'ip': 'عنوان IP', 'name': 'اسم'}.get(
                   seed.get('kind'), seed.get('kind'))
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    header = '\n'.join([
        '🔍 البحث الخارق — ملف موحّد من خيط واحد',
        '🎯 الخيط: %s (%s)' % (seed.get('value') or '', kind_ar),
        '🛠️ الوضع: xsearch',
        '🕐 التاريخ: %s' % when,
        'الخيط اتصنّف واتفتحت عليه المصادر المناسبة واتفرّع '
        'على اللي طلع منها — الأقسام دي هي الصورة الكاملة '
        'من المصادر اللي ردت بس.',
    ])
    units = [header]
    for s in sections:
        units.append('\n'.join([s['title']] + s['lines']))
    return _paginate_units(units)


def build_xsearch_pdf_blocks(d, sections, report_ar_text, when=None):
    """كتل PDF البحث الخارق: غلاف + ملخص، والجسم من report_ar."""
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    seed = d.get('seed') or {}
    kind_ar = {'email': 'إيميل', 'phone': 'رقم هاتف',
               'username': 'اسم مستخدم', 'domain': 'دومين',
               'ip': 'عنوان IP', 'name': 'اسم'}.get(
                   seed.get('kind'), seed.get('kind'))
    blocks = [
        {'kind': 'banner', 'text': 'تقرير البحث الخارق'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الخيط: %s (%s)'
                                  % (seed.get('value') or '', kind_ar)},
        {'kind': 'cover', 'text': 'وضع الفحص: xsearch'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص الملف'},
        {'kind': 'box_line', 'text': 'عُقد: %d | علاقات: %d | '
                                     'خريطة مصوّرة: %s'
         % (len(d.get('nodes') or []), len(d.get('edges') or []),
            'أيوه' if d.get('graph_png') else 'لأ (خريطة نصية)')},
        {'kind': 'box_bold', 'text':
         'الحكم: ده اللي باين علنًا من خيط واحد — التفاصيل '
         'والحدود تحت.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


# ------------------------------------------------------------ v59 --
# وضع «بحث اللصقات» (pastesearch): بحث فوري في فهارس اللصقات
# العامة عن مصطلح المالك — بيانات وصفية وروابط بس، محتوى
# اللصقات مش بيظهر في أي مخرج أبدًا.

_PS_SOURCE_AR = {'psbdmp': 'psbdmp (فهرس لصقات Pastebin)',
                 'pastebin': 'Pastebin (عبر DuckDuckGo)',
                 'gist': 'GitHub Gists (عبر DuckDuckGo)',
                 'github-code': 'GitHub Code Search'}
_PS_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش',
                 'unconfigured': '⏭️ مش مفعّل'}


def load_pastesearch():
    """قراءة pastes-search.json من مجلد التشغيلة — None لو غايب/فاسد."""
    try:
        with open('pastes-search.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_pastesearch_sections(d):
    """أقسام نتيجة بحث اللصقات من البيانات الفعلية بس."""
    results = d.get('results') or []
    variants = d.get('variants') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'المتغيرات اللي اتبحثت (%d): %s'
            % (len(variants),
               ' | '.join('%s: %s' % (v.get('label'), v.get('query'))
                          for v in variants)),
            'النتائج: %d نتيجة فريدة (من %d قبل السقف)'
            % (len(results), d.get('results_total', len(results)))]
    if d.get('watched_as'):
        card.append('حالة المراقبة: المصطلح ده متسجل أصلًا في '
                    'رادار اللصقات (v35) باسم «%s» — التنبيهات '
                    'الأسبوعية شغالة عليه.' % d['watched_as'])
    else:
        card.append('حالة المراقبة: المصطلح ده مش متسجل في '
                    'رادار اللصقات (v35) — لو عايز متابعة '
                    'أسبوعية فعّلها بـ /pastewatch.')
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s | %s | %s'
                         % (r.get('date') or 'من غير تاريخ',
                            _PS_SOURCE_AR.get(r.get('source'),
                                              r.get('source')),
                            r.get('title') or 'لصقة من غير عنوان في الفهرس'))
        res_lines.append('  %s (المتغير المطابق: %s)'
                         % (r.get('url') or '', r.get('variant') or '؟'))
    if not res_lines:
        res_lines.append('مفيش لصقات ظاهرة بالمصطلح ده في '
                         'المصادر اللي ردت — الغياب مش ضمان '
                         'عدم الوجود في حتة تانية.')
    sections.append({'title': '📋 اللصقات اللي لقيناها', 'lines': res_lines})
    src_lines = []
    for key in ('psbdmp', 'ddgpaste', 'ddggist', 'github'):
        info = sources.get(key) or {}
        label = {'psbdmp': 'psbdmp', 'ddgpaste': 'Pastebin عبر DuckDuckGo',
                 'ddggist': 'Gists عبر DuckDuckGo',
                 'github': 'GitHub Code Search'}.get(key, key)
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _PS_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ عن المحتوى', 'lines': [
        'البوت جاب البيانات الوصفية والروابط بس — محتوى أي '
        'لصقة مش بيتجاب ولا بيظهر هنا أبدًا.',
        'المحتوى اللي ورا الروابط دي ممكن يكون بيانات مسرّبة '
        'أو كلام فاضي — فتح أي رابط قرارك انت ومسؤوليتك، '
        'وظهور مصطلحك في لصقة مش إثبات غلط.']})
    return sections


def build_pastesearch_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_pastesearch_report_ar(d, sections, manifest):
    lines = ['تقرير بحث اللصقات — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''),
             '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_pastesearch_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_pastesearch_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير بحث اللصقات'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: pastesearch'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d | متغيرات اتبحثت: %d'
         % (len(d.get('results') or []), len(d.get('variants') or []))},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات وصفية وروابط بس — محتوى اللصقات مش '
         'بيظهر في أي مخرج.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_pastesearch(domain, rep, manifest):
    """وضع «بحث اللصقات» (v59): نفس ملفات المخرجات المعتادة
    من pastes-search.json اللي paste_search.py جمعه."""
    d = load_pastesearch()
    if d is None:
        d = {'term': (domain or '')[2:] if (domain or '').startswith('q:') else domain,
             'kind_ar': '؟', 'variants': [], 'results': [],
             'results_total': 0, 'sources': {}, 'watched_as': None,
             'error': 'بيانات البحث (pastes-search.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_pastesearch_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_pastesearch_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: pastesearch | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '📋 بحث اللصقات: %d نتيجة فريدة عن «%s» — البيانات '
         'الوصفية والروابط تحت، ومحتوى اللصقات مش بيظهر أبدًا.'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'pastesearch',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or []),
                   'variants': len(d.get('variants') or [])},
        'watched_as': d.get('watched_as'),
    }, ensure_ascii=False, indent=1))
    ar_text = build_pastesearch_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_pastesearch_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_pastesearch_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-pastesearch-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v61 --
# وضع «بحث الكود» (codesearch): صيّاد أسرار الكود العام —
# بيانات وصفية + نوع نمط + قيمة مقنّعة بس، القيم الفعلية
# مش بتتجاب أبدًا.

_CS_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش',
                 'unconfigured': '⏭️ مش مفعّل',
                 'ratelimit': '⏸️ حد المعدل وصل'}


def load_codesearch():
    try:
        with open('codesearch.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_codesearch_sections(d):
    results = d.get('results') or []
    variants = d.get('variants') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'المتغيرات اللي اتبحثت (%d): %s'
            % (len(variants),
               ' | '.join('%s: %s' % (v.get('label'), v.get('query'))
                          for v in variants)),
            'الأسئلة: %d (أنماط أسرار على المتغير الأول + ذِكر '
            'عام على المتغيرات) — مسقوفة عشان حد معدل GitHub.'
            % len(d.get('queries') or []),
            'النتائج: %d نتيجة فريدة (من %d قبل السقف)'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s — %s' % (r.get('title') or '؟',
                                        r.get('url') or ''))
        line = '  نوع النمط: %s' % (r.get('pattern_ar') or '؟')
        if r.get('masked'):
            line += ' | القيمة: %s (موجودة في الملف — مش بتتجاب ولا بتتطبع)' % r['masked']
        line += ' | المصدر: %s | المتغير: %s' % (
            {'github-code': 'GitHub Code Search',
             'gist': 'GitHub Gist (عبر DuckDuckGo)'}.get(r.get('source'),
                                                         r.get('source')),
            r.get('variant') or '؟')
        res_lines.append(line)
    if not res_lines:
        res_lines.append('مفيش نتائج ظاهرة بالمصطلح ده في '
                         'المصادر اللي ردت — الغياب مش ضمان '
                         'عدم الوجود.')
    sections.append({'title': '🚩 نتائج الكود العام', 'lines': res_lines})
    src_lines = []
    for key, label in (('github', 'GitHub Code Search'),
                       ('ddggist', 'Gists عبر DuckDuckGo')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _CS_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'النتائج دي من فهرس GitHub العام: وجود ملف فيه نمط '
        'مش معناه إن القيمة اللي فيه حقيقية أو شغالة — ممكن '
        'تكون مثال تعليمي أو قيمة وهمية. التحقق من ملفك '
        'قرارك ومسؤوليتك من صفحة الريبو نفسها.',
        'القيم الفعلية مش بتتجاب ولا بتظهر هنا أبدًا — '
        'المعروض هو نوع النمط وقناعه بس.']})
    return sections


def build_codesearch_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_codesearch_report_ar(d, sections, manifest):
    lines = ['تقرير بحث الكود العام — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_codesearch_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_codesearch_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير بحث الكود العام'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: codesearch'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d | بأنماط أسرار: %d'
         % (len(d.get('results') or []),
            len([r for r in d.get('results') or [] if r.get('pattern')]))},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات وصفية وأنواع أنماط بس — القيم الفعلية '
         'مش بتتجاب أبدًا.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_codesearch(domain, rep, manifest):
    """وضع «بحث الكود» (v61): نفس ملفات المخرجات المعتادة
    من codesearch.json اللي code_search.py جمعه."""
    d = load_codesearch()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('cs:') else domain,
             'kind_ar': '؟', 'variants': [], 'queries': [],
             'results': [], 'results_total': 0, 'sources': {},
             'error': 'بيانات البحث (codesearch.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_codesearch_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_codesearch_findings(sections)
    n_pat = len([r for r in d.get('results') or [] if r.get('pattern')])
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: codesearch | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '💻 بحث الكود العام: %d نتيجة فريدة عن «%s» (%d منها '
         'بأنماط أسرار محتملة) — القيم مقنّعة ومش بتتجاب أبدًا.'
         % (len(d.get('results') or []), d.get('term') or '', n_pat)]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'codesearch',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or []),
                   'pattern_hits': n_pat},
    }, ensure_ascii=False, indent=1))
    ar_text = build_codesearch_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_codesearch_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_codesearch_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-codesearch-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v62 --
# وضع «رادار تيليجرام» (tgradar): ذكر المصطلح في القنوات
# العامة من فهارس البحث العامة — قناة + رابط + مقتطف معاينة
# بس، والتواريخ فاضية بصراحة (المعاينة مفيهاش تاريخ موثوق).

_TG_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}


def load_tgradar():
    try:
        with open('tgradar.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_tgradar_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    chans = sorted({r.get('channel') for r in results if r.get('channel')})
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d نتيجة فريدة (من %d قبل السقف)'
            % (len(results), d.get('results_total', len(results))),
            'القنوات اللي ظهر فيها: %s'
            % (', '.join('@' + c for c in chans) if chans else '—')]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• @%s — %s' % (r.get('channel') or '؟',
                                         r.get('url') or ''))
        snip = r.get('snippet') or r.get('title') or ''
        if snip:
            res_lines.append('  مقتطف المعاينة العامة: %s' % snip)
        res_lines.append('  المصدر: %s | التاريخ: مش متاح في '
                         'المعاينة العامة (مش بنخترعه)'
                         % {'ddg': 'DuckDuckGo', 'bing': 'Bing'}.get(
                             r.get('source'), r.get('source')))
    if not res_lines:
        res_lines.append('مفيش ذكر ظاهر بالمصطلح ده في القنوات '
                         'العامة المفهرسة عند المصادر اللي ردت.')
    sections.append({'title': '💬 الذِكر في القنوات العامة',
                     'lines': res_lines})
    src_lines = []
    for key, label in (('ddg', 'DuckDuckGo Lite (site:t.me)'),
                       ('bing', 'Bing العام (site:t.me)')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _TG_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'النتائج دي من معاينات القنوات العامة المفهرسة في '
        'محركات البحث — القنوات الخاصة والمجموعات المغلقة مش '
        'بتظهر هنا، وغياب نتيجة مش معناه غياب الذكر.',
        'تاريخ الرسالة مش بيظهر في المعاينة العامة بشكل '
        'موثوق، فسيبناه فاضي بدل ما نخترع تاريخ.']})
    return sections


def build_tgradar_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_tgradar_report_ar(d, sections, manifest):
    lines = ['تقرير رادار تيليجرام العام — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_tgradar_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_tgradar_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير رادار تيليجرام العام'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: tgradar'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: ذكر عام مفهرس بس — قناة ورابط ومقتطف معاينة، '
         'ومفيش تواريخ مخترعة.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_tgradar(domain, rep, manifest):
    """وضع «رادار تيليجرام» (v62): نفس ملفات المخرجات
    المعتادة من tgradar.json اللي tg_radar.py جمعه."""
    d = load_tgradar()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('tg:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (tgradar.json) مش متاحة في '
                      'التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_tgradar_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_tgradar_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: tgradar | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '💬 رادار تيليجرام: %d نتيجة عن «%s» في القنوات العامة '
         'المفهرسة (قناة + رابط + مقتطف معاينة بس).'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'tgradar',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_tgradar_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_tgradar_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_tgradar_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-tgradar-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v63 --
# وضع «صيّاد المحذوفات» (deletedhunt): لقطات Wayback لهدف
# المالك مقابل حالته الحية — محذوف = لقطة حية سابقة + حالة
# 404/410 دلوقتي، وغير المؤكد بيتصنف «مش مؤكد» بصراحة.

_DH_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}


def load_deletedhunt():
    try:
        with open('deletedhunt.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _dh_check_line(c):
    return ('• %s\n  لقطات مؤرشفة: %d | أول لقطة: %s | آخر '
            'لقطة: %s | آخر ظهور حي: %s | الحالة الحية: %s'
            % (c.get('url') or '؟', c.get('snapshots') or 0,
               c.get('first_seen') or '—', c.get('last_seen') or '—',
               c.get('last_live') or '—',
               c.get('current_status') if c.get('current_status')
               is not None else 'مش مؤكدة'))


def build_deletedhunt_sections(d):
    deleted = d.get('deleted') or []
    alive = d.get('alive') or []
    unknown = d.get('unknown') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['الهدف: %s (%s)' % (d.get('target') or '',
                                d.get('kind_ar') or '؟'),
            'روابط مؤرشفة فريدة في الفهرس: %d'
            % (d.get('archived_urls_total') or 0),
            'اللي اتفحص حيًا: %d (محذوف %d / لسه حي %d / مش '
            'مؤكد %d)' % (len(deleted) + len(alive) + len(unknown),
                          len(deleted), len(alive), len(unknown)),
            'لقطات archive.today: %d رابط'
            % len(d.get('archive_today_links') or [])]
    sections.append({'title': '🎯 بطاقة الهدف', 'lines': card})
    dlines = [_dh_check_line(c) for c in deleted]
    if not dlines:
        dlines.append('مفيش محتوى مؤرشف اتأكد حذفه في الروابط '
                      'اللي اتفحصت حيًا.')
    sections.append({'title': '🗑️ مؤرشف ومش موجود دلوقتي',
                     'lines': dlines})
    alines = [_dh_check_line(c) for c in alive]
    if unknown:
        alines.append('— مش مؤكد (الحالة الحية مردتش بشكل '
                      'قاطع):')
        alines += [_dh_check_line(c) for c in unknown]
    if not alines:
        alines.append('—')
    sections.append({'title': '📸 مؤرشف ولسه حي / مش مؤكد',
                     'lines': alines})
    src_lines = []
    for key, label in (('wayback', 'فهرس Wayback CDX'),
                       ('live', 'الفحص الحي'),
                       ('archivetoday', 'archive.today')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _DH_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    for link in (d.get('archive_today_links') or [])[:10]:
        src_lines.append('  لقطة archive.today: %s' % link)
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        '«محذوف» هنا معناها: الرابط كان حي ومؤرشف بلقطة 200، '
        'وحالته الحية وقت الفحص 404/410. الحذف ممكن يكون '
        'مقصود منك أو نقل لمسار جديد — التقرير بيوصف الحالة '
        'مش النية.',
        'الفحص الحي مسقوف بعدد روابط (الأحدث لقطة الأول) — '
        'روابط مؤرشفة أقدم ممكن تكون محذوفة ومش ظاهرة هنا.',
        'مفيش أي محتوى مؤرشف بيتنزل — بيانات اللقطات '
        'الوصفية بس.']})
    return sections


def build_deletedhunt_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_deletedhunt_report_ar(d, sections, manifest):
    lines = ['تقرير صيّاد المحذوفات — %s' % (d.get('target') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_deletedhunt_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_deletedhunt_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير صيّاد المحذوفات'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الهدف: %s (%s)'
                                  % (d.get('target') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: deletedhunt'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص الصيد'},
        {'kind': 'box_line', 'text': 'مؤرشف ومحذوف: %d | مؤرشف '
         'ولسه حي: %d' % (len(d.get('deleted') or []),
                           len(d.get('alive') or []))},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات لقطات وصفية بس — مفيش محتوى مؤرشف '
         'بيتنزل.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_deletedhunt(domain, rep, manifest):
    """وضع «صيّاد المحذوفات» (v63): نفس ملفات المخرجات
    المعتادة من deletedhunt.json اللي deleted_hunt.py جمعه."""
    d = load_deletedhunt()
    if d is None:
        d = {'target': (domain or '')[3:] if (domain or '').startswith('dh:') else domain,
             'kind_ar': '؟', 'deleted': [], 'alive': [], 'unknown': [],
             'archived_urls_total': 0, 'archive_today_links': [],
             'sources': {},
             'error': 'بيانات الصيد (deletedhunt.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_deletedhunt_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_deletedhunt_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: deletedhunt | الهدف: %s' % (d.get('target') or ''),
         '🗑️ صيّاد المحذوفات: %d رابط مؤرشف ومش موجود دلوقتي '
         'عن «%s» (من %d رابط مؤرشف فريد).'
         % (len(d.get('deleted') or []), d.get('target') or '',
            d.get('archived_urls_total') or 0)]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'deletedhunt',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'target': d.get('target'), 'kind': d.get('kind'),
        'counts': {'deleted': len(d.get('deleted') or []),
                   'alive': len(d.get('alive') or []),
                   'unknown': len(d.get('unknown') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_deletedhunt_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_deletedhunt_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_deletedhunt_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-deletedhunt-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v64 --
# وضع «رادار الذكر الاجتماعي» (socialradar): ذكر المصطلح في
# Reddit وHacker News وبحث الويب العام — عنوان ومجتمع
# وتاريخ ورابط ومقتطف فهرس بس، مرتب بالتاريخ تنازليًا.

_SR_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}
_SR_SRC_AR = {'reddit': 'Reddit', 'hn': 'Hacker News',
              'ddg': 'بحث ويب (DuckDuckGo)'}


def load_socialradar():
    try:
        with open('socialradar.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_socialradar_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d نتيجة فريدة (من %d قبل السقف)، '
            'مرتبة بالتاريخ تنازليًا'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• [%s] %s — %s'
                         % (_SR_SRC_AR.get(r.get('source'),
                                            r.get('source')),
                            r.get('date') or 'من غير تاريخ',
                            r.get('title') or '؟'))
        res_lines.append('  المجتمع: %s | %s'
                         % (r.get('community') or '—', r.get('url') or ''))
        if r.get('snippet'):
            res_lines.append('  مقتطف: %s' % r['snippet'])
    if not res_lines:
        res_lines.append('مفيش ذكر ظاهر بالمصطلح ده في المصادر '
                         'اللي ردت.')
    sections.append({'title': '📣 الذِكر الاجتماعي', 'lines': res_lines})
    src_lines = []
    for key, label in (('reddit', 'Reddit (بحث JSON العام)'),
                       ('hn', 'Hacker News (Algolia)'),
                       ('ddg', 'DuckDuckGo (ويب/منتديات)')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _SR_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'دي نتائج فهارس البحث العامة للمنصات دي — الذكر في '
        'مجتمعات خاصة أو محذوف مش بيظهر، والمقتطفات من بيانات '
        'الفهرس العامة بس.',
        'نتائج بحث الويب العام ممكن تكون من غير تاريخ موثوق '
        'فبتظهر «من غير تاريخ» وبتيجي في الآخر بصراحة.']})
    return sections


def build_socialradar_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_socialradar_report_ar(d, sections, manifest):
    lines = ['تقرير رادار الذكر الاجتماعي — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_socialradar_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_socialradar_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير رادار الذكر الاجتماعي'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: socialradar'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: ذكر عام مفهرس بس — عناوين وروابط ومقتطفات '
         'فهرس، مرتبة بالتاريخ.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_socialradar(domain, rep, manifest):
    """وضع «رادار الذكر الاجتماعي» (v64): نفس ملفات
    المخرجات المعتادة من socialradar.json."""
    d = load_socialradar()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('sr:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (socialradar.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_socialradar_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_socialradar_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: socialradar | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '📣 رادار الذكر الاجتماعي: %d نتيجة عن «%s» في Reddit '
         'وHacker News وبحث الويب العام.'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'socialradar',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_socialradar_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_socialradar_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_socialradar_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-socialradar-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v65 --
# وضع «صيّاد الفهارس المفتوحة» (openhunt): ملفات وفهارس
# مفتوحة عامة مرتبطة بمصطلح المالك — اسم وحجم ورابط فهرس
# بس، ومفيش أي محتوى ملفات بيتنزل أبدًا.

_OH_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}
_OH_SRC_AR = {'filepursuit': 'FilePursuit',
              'ddg': 'فهارس مفتوحة (DuckDuckGo intitle)'}


def load_openhunt():
    try:
        with open('openhunt.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_openhunt_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d نتيجة فريدة (من %d قبل السقف)'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s' % (r.get('name') or '؟'))
        res_lines.append('  الحجم: %s | المصدر: %s'
                         % (r.get('size') or 'مش معروض في الفهرس',
                            _OH_SRC_AR.get(r.get('source'),
                                           r.get('source'))))
        res_lines.append('  صفحة الفهرس: %s' % (r.get('url') or ''))
        res_lines.append('  الفهرس الأب: %s' % (r.get('parent') or ''))
    if not res_lines:
        res_lines.append('مفيش ملفات/فهارس ظاهرة بالمصطلح ده '
                         'في المصادر اللي ردت.')
    sections.append({'title': '📂 ملفات وفهارس مفتوحة',
                     'lines': res_lines})
    src_lines = []
    for key, label in (('filepursuit', 'FilePursuit'),
                       ('ddg', 'DuckDuckGo (intitle:"index of")')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _OH_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'دي بيانات فهارس عامة وصفية بس — مفيش أي ملف '
        'بيتنزل ولا بيتحلل هنا. فتح أي فهرس/ملف قرارك '
        'ومسؤوليتك، وملفات من مصادر مجهولة ممكن تكون ضارة.',
        'الحجم بيظهر بس لو الفهرس عارضه — غير كده بيبقى '
        '«مش معروض» بصراحة بدل التخمين.']})
    return sections


def build_openhunt_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_openhunt_report_ar(d, sections, manifest):
    lines = ['تقرير صيّاد الفهارس المفتوحة — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_openhunt_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_openhunt_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير صيّاد الفهارس المفتوحة'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: openhunt'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات فهارس وصفية بس — مفيش أي محتوى ملفات '
         'بيتنزل.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_openhunt(domain, rep, manifest):
    """وضع «صيّاد الفهارس المفتوحة» (v65): نفس ملفات
    المخرجات المعتادة من openhunt.json."""
    d = load_openhunt()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('oh:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (openhunt.json) مش متاحة في '
                      'التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_openhunt_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_openhunt_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: openhunt | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '📂 صيّاد الفهارس المفتوحة: %d نتيجة عن «%s» (اسم '
         'وحجم ورابط فهرس بس — مفيش تنزيل محتوى).'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'openhunt',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_openhunt_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_openhunt_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_openhunt_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-openhunt-%s\n' % ts12)
    return 0



# ------------------------------------------------------------ v66 --
# وضع «البحث الذكي الشامل» (deepask): عرض خطة البوت
# المنفّذة + الإجابة المركّبة بالمصادر اللي deep_ask.py
# بناها من نتائج الأدوات الحقيقية.

_DA_STATUS_AR = {'ok': '✅ نجح', 'error': '❌ فشل',
                 'skipped': '⏭️ اتخطى (المهلة)'}
_DA_TOOL_AR = {'xsearch': 'البحث الخارق', 'pastesearch': 'بحث اللصقات',
               'codesearch': 'بحث الكود', 'tgradar': 'رادار تيليجرام',
               'deletedhunt': 'صيّاد المحذوفات',
               'socialradar': 'رادار الذكر الاجتماعي',
               'openhunt': 'صيّاد الفهارس المفتوحة'}


def load_deepask():
    try:
        with open('deepask.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_deepask_sections(d):
    calls = d.get('calls') or []
    sections = []
    card = ['الطلب: %s' % (d.get('request') or ''),
            'الاستدعاءات المنفّذة: %d (ناجحة %d)'
            % (len(calls),
               len([c for c in calls if c.get('status') == 'ok']))]
    for c in calls:
        card.append('• %s ← %s: %s (%d نتيجة)'
                    % (_DA_TOOL_AR.get(c.get('tool'), c.get('tool')),
                       c.get('target') or '',
                       _DA_STATUS_AR.get(c.get('status'),
                                         c.get('status')),
                       c.get('count') or 0))
    sections.append({'title': '🧠 الطلب والخطة المنفّذة',
                     'lines': card})
    ans = (d.get('answer_ar') or '').strip()
    sections.append({'title': '✅ الإجابة المركّبة بالمصادر',
                     'lines': ans.split('\n') if ans else
                     ['الإجابة المركّبة مش متاحة في التشغيلة دي.']})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'التركيب ده جمع مخرجات أدوات البحث الحقيقية بس '
        '(المخطط هو مرحلة Groq ناحية البوت) — مفيش معلومة '
        'من بره نتائج الأدوات، وكل ادعاء مربوط باستدعائه.',
        'تفاصيل كل أداة كاملة في تقريرها لو شغّلتها '
        'لوحدها بأمرها المباشر.']})
    return sections


def build_deepask_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_deepask_report_ar(d, sections, manifest):
    lines = ['تقرير البحث الذكي الشامل', 'اتعمل: %s'
             % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_deepask_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_deepask_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير البحث الذكي الشامل'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الطلب: %s'
                                  % (d.get('request') or '')[:80]},
        {'kind': 'cover', 'text': 'وضع الفحص: deepask'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص التنفيذ'},
        {'kind': 'box_line', 'text': 'استدعاءات: %d | ناجحة: %d'
         % (len(d.get('calls') or []),
            len([c for c in d.get('calls') or []
                 if c.get('status') == 'ok']))},
        {'kind': 'box_bold', 'text':
         'الحكم: إجابة مركّبة من نتائج الأدوات الحقيقية بس، '
         'وكل ادعاء مربوط بمصدره.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_deepask(domain, rep, manifest):
    """وضع «البحث الذكي الشامل» (v66): نفس ملفات المخرجات
    المعتادة من deepask.json اللي deep_ask.py بناه."""
    d = load_deepask()
    if d is None:
        d = {'request': '', 'calls': [], 'answer_ar': '',
             'error': 'بيانات البحث الشامل (deepask.json) مش '
                      'متاحة في التشغيلة دي — المنفّذ فشل أو '
                      'ملفه مفقود، فالنتيجة دي بتتصرح بده بدل '
                      'ما تخترع إجابة.'}
    sections = build_deepask_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_deepask_findings(sections)
    ok_n = len([c for c in d.get('calls') or []
                if c.get('status') == 'ok'])
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: deepask | الهدف: طلب بحث شامل',
         '🧠 البحث الذكي الشامل: اتنفذت الخطة (%d استدعاء، '
         '%d ناجح) والإجابة المركّبة بالمصادر جاهزة.'
         % (len(d.get('calls') or []), ok_n)]
    if manifest:
        mok = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (mok, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'deepask',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'request': d.get('request'),
        'counts': {'calls': len(d.get('calls') or []), 'ok': ok_n},
    }, ensure_ascii=False, indent=1))
    ar_text = build_deepask_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_deepask_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_deepask_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-deepask-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v67 --
# وضع «رادار الويب المظلم» (darkradar): ذكر مصطلح المالك
# في فهارس onion العامة — عنوان خدمة + رابط onion + وصف
# فهرس بس، ومفيش أي خدمة onion بتتفتح أبدًا.

_DR_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}


def load_darkradar():
    try:
        with open('darkradar.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_darkradar_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d خدمة فريدة (من %d قبل السقف)'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s' % (r.get('title') or '؟'))
        res_lines.append('  رابط onion (من الفهرس): %s'
                         % (r.get('onion') or ''))
        if r.get('description'):
            res_lines.append('  وصف الفهرس: %s' % r['description'])
        res_lines.append('  المصدر: %s'
                         % {'ahmia': 'Ahmia',
                            'onionland': 'OnionLand'}.get(
                                r.get('source'), r.get('source')))
    if not res_lines:
        res_lines.append('مفيش خدمات ظاهرة بالمصطلح ده في '
                         'الفهارس اللي ردت.')
    sections.append({'title': '🧅 خدمات onion ذاكرة المصطلح',
                     'lines': res_lines})
    src_lines = []
    for key, label in (('ahmia', 'Ahmia (ahmia.fi)'),
                       ('onionland', 'OnionLand Search')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _DR_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'دي بيانات فهارس عامة على الويب العادي بس — مفيش '
        'أي خدمة onion اتفتحت أو اتجاب محتواها، والروابط '
        'معروضة كنص من الفهرس.',
        'وجود خدمة ذاكرة مصطلحك في فهرس مش حكم عليها — '
        'ممكن تكون مراية أو منتدى أو محتوى ضار؛ التعامل '
        'مع أي رابط onion قرارك ومسؤوليتك وبعيد عن البوت.']})
    return sections


def build_darkradar_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_darkradar_report_ar(d, sections, manifest):
    lines = ['تقرير رادار الويب المظلم — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_darkradar_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_darkradar_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير رادار الويب المظلم'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: darkradar'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'خدمات فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات فهارس وصفية بس — مفيش أي خدمة onion '
         'اتفتحت.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_darkradar(domain, rep, manifest):
    """وضع «رادار الويب المظلم» (v67): نفس ملفات المخرجات
    المعتادة من darkradar.json."""
    d = load_darkradar()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('dr:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (darkradar.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_darkradar_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_darkradar_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: darkradar | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '🧅 رادار الويب المظلم: %d خدمة onion ذاكرة «%s» في '
         'الفهارس العامة (بيانات فهرس بس — مفيش خدمة اتفتحت).'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'darkradar',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_darkradar_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_darkradar_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_darkradar_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-darkradar-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v68 --
# وضع «صيّاد الأصول بالدوركس» (dorkhunt): حزم استعلامات
# متقدمة مقصورة بـ site: على دومين المالك المعتمد بـ
# /approve بس — النتائج مجمعة بالحزم.

_DK_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش/حجب'}


def load_dorkhunt():
    try:
        with open('dorkhunt.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_dorkhunt_sections(d):
    packs = d.get('packs') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['الدومين المعتمد: %s' % (d.get('domain') or ''),
            'إجمالي النتائج جوه النطاق: %d'
            % (d.get('total') or 0),
            'نتائج بره النطاق اتفلترت: %d (المحركات بترجع '
            'أحيانًا بره site: رغم القصر)'
            % (d.get('off_domain_filtered') or 0),
            'الاستعلامات المنفّذة: %d — كلها بـ site:%s حصرًا'
            % (len(d.get('queries') or []), d.get('domain') or '')]
    sections.append({'title': '🎯 بطاقة الصيد', 'lines': card})
    for p in packs:
        lines = []
        for r in p.get('results') or []:
            lines.append('• %s' % (r.get('title') or '؟'))
            lines.append('  %s' % (r.get('url') or ''))
            if r.get('snippet'):
                lines.append('  مقتطف المحرك: %s' % r['snippet'])
            lines.append('  المحرك: %s | الاستعلام: %s'
                         % (r.get('source'), r.get('query') or ''))
        if not lines:
            lines.append('مفيش نتائج في الحزمة دي من المحركات '
                         'اللي ردت.')
        sections.append({'title': '📦 %s' % p.get('pack_ar'),
                         'lines': lines})
    src_lines = []
    for key, label in (('ddg', 'DuckDuckGo Lite'),
                       ('bing', 'Bing العام')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _DK_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'الدوركس دي اتنفذت على دومينك المعتمد بـ/approve '
        'بس وبقصر site: — ممنوع تشغيلها على دومينات الغير '
        'والبوابة ناحية البوت.',
        'النتائج عناوين وروابط ومقتطفات محركات البحث بس — '
        'مفيش أي محتوى اتنزل، ووجود ملف في النتائج مش حكم '
        'على حساسيته: راجع أصولك وقرر.']})
    return sections


def build_dorkhunt_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_dorkhunt_report_ar(d, sections, manifest):
    lines = ['تقرير صيّاد الأصول بالدوركس — %s' % (d.get('domain') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_dorkhunt_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_dorkhunt_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير صيّاد الأصول بالدوركس'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'الدومين: %s' % (d.get('domain') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: dorkhunt'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص الصيد'},
        {'kind': 'box_line', 'text': 'نتائج جوه النطاق: %d'
         % (d.get('total') or 0)},
        {'kind': 'box_bold', 'text':
         'الحكم: عناوين وروابط ومقتطفات محركات بس — مفيش '
         'محتوى اتنزل.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_dorkhunt(domain, rep, manifest):
    """وضع «صيّاد الأصول بالدوركس» (v68): نفس ملفات
    المخرجات المعتادة من dorkhunt.json."""
    d = load_dorkhunt()
    if d is None:
        d = {'domain': (domain or '')[3:] if (domain or '').startswith('dk:') else domain,
             'packs': [], 'queries': [], 'total': 0,
             'off_domain_filtered': 0, 'sources': {},
             'error': 'بيانات الصيد (dorkhunt.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_dorkhunt_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_dorkhunt_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: dorkhunt | الهدف: دومين: %s' % (d.get('domain') or ''),
         '🎯 صيّاد الدوركس: %d نتيجة جوه نطاق «%s» من حزم '
         'الدوركس المعتمدة (عناوين وروابط ومقتطفات بس).'
         % (d.get('total') or 0, d.get('domain') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'dorkhunt',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'target_domain': d.get('domain'),
        'counts': {'total': d.get('total') or 0},
    }, ensure_ascii=False, indent=1))
    ar_text = build_dorkhunt_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_dorkhunt_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_dorkhunt_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-dorkhunt-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v69 --
# وضع «بحث الأرشيفات والمكتبات» (archivehunt): عناصر
# archive.org وOpen Library المرتبطة بالمصطلح — عنوان
# ونوع وتاريخ ورابط أرشيف بس، بيانات وصفية بلا تنزيل.

_AH_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}
_AH_SRC_AR = {'ia': 'archive.org', 'ia_texts': 'archive.org نصوص',
              'openlibrary': 'Open Library'}


def load_archivehunt():
    try:
        with open('archivehunt.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_archivehunt_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d عنصر فريد (من %d قبل السقف)، مرتبة '
            'بالتاريخ تنازليًا'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s' % (r.get('title') or '؟'))
        res_lines.append('  النوع: %s | التاريخ: %s | المصدر: %s'
                         % (r.get('type') or '—',
                            r.get('date') or 'مش مذكور',
                            _AH_SRC_AR.get(r.get('source'),
                                           r.get('source'))))
        res_lines.append('  رابط الأرشيف: %s' % (r.get('url') or ''))
    if not res_lines:
        res_lines.append('مفيش عناصر ظاهرة بالمصطلح ده في '
                         'المصادر اللي ردت.')
    sections.append({'title': '📚 عناصر الأرشيف والمكتبات',
                     'lines': res_lines})
    src_lines = []
    for key, label in (('ia', 'archive.org (كل الوسائط)'),
                       ('ia_texts', 'archive.org (نصوص وكتب)'),
                       ('openlibrary', 'Open Library')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _AH_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'دي بيانات فهارس وصفية بس — مفيش أي محتوى أرشيفي '
        'بيتنزل هنا، والروابط لصفحات العناصر في الأرشيف.',
        'تاريخ العنصر هو تاريخه المسجل في الفهرس (نشر/أرشفة) '
        'وهو اللي اترتبت بيه النتائج.']})
    return sections


def build_archivehunt_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_archivehunt_report_ar(d, sections, manifest):
    lines = ['تقرير بحث الأرشيفات والمكتبات — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_archivehunt_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_archivehunt_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير بحث الأرشيفات والمكتبات'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: archivehunt'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات فهارس وصفية بس — مفيش أي محتوى '
         'أرشيفي بيتنزل.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_archivehunt(domain, rep, manifest):
    """وضع «بحث الأرشيفات والمكتبات» (v69): نفس ملفات
    المخرجات المعتادة من archivehunt.json."""
    d = load_archivehunt()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('ah:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (archivehunt.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_archivehunt_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_archivehunt_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: archivehunt | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '📚 بحث الأرشيفات: %d عنصر عن «%s» في archive.org '
         'وOpen Library (بيانات وصفية بس).'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'archivehunt',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_archivehunt_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_archivehunt_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_archivehunt_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-archivehunt-%s\n' % ts12)
    return 0


# ------------------------------------------------------------ v70 --
# وضع «رادار التورنت وشبكات المشاركة» (torrentradar):
# عناصر فهارس التورنت العامة المرتبطة بالمصطلح — اسم
# وحجم ومشاركون وتاريخ ورابط صفحة فهرس بس. ممنوع magnet
# أو تنزيل منعًا باتًا.

_TR_STATUS_AR = {'ok': '✅ رد', 'error': '❌ مردش'}
_TR_SRC_AR = {'apibay': 'apibay (TPB)', 'yts': 'YTS',
              'ddg1337x': '1337x عبر DDG'}


def load_torrentradar():
    try:
        with open('torrentradar.json', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def build_torrentradar_sections(d):
    results = d.get('results') or []
    sources = d.get('sources') or {}
    sections = []
    card = ['المصطلح: %s (%s)' % (d.get('term') or '',
                                  d.get('kind_ar') or '؟'),
            'النتائج: %d عنصر فريد (من %d قبل السقف)، مرتبة '
            'بعدد المشاركين (seeders) تنازليًا'
            % (len(results), d.get('results_total', len(results)))]
    sections.append({'title': '🔎 بطاقة البحث', 'lines': card})
    res_lines = []
    for r in results:
        res_lines.append('• %s' % (r.get('name') or '؟'))
        seeds = r.get('seeders')
        res_lines.append('  الحجم: %s | المشاركون: %s | التاريخ: '
                         '%s | الفهرس: %s'
                         % (r.get('size') or 'مش مذكور',
                            seeds if seeds is not None else 'مش مذكور',
                            r.get('date') or 'مش مذكور',
                            _TR_SRC_AR.get(r.get('source'),
                                           r.get('source'))))
        res_lines.append('  صفحة الفهرس: %s' % (r.get('url') or ''))
    if not res_lines:
        res_lines.append('مفيش عناصر ظاهرة بالمصطلح ده في '
                         'الفهارس اللي ردت.')
    sections.append({'title': '🧲 عناصر فهارس التورنت والمشاركة',
                     'lines': res_lines})
    src_lines = []
    for key, label in (('apibay', 'apibay (فهرس TPB العام)'),
                       ('yts', 'YTS API (محتوى مرئي)'),
                       ('ddg1337x', '1337x عبر DuckDuckGo')):
        info = sources.get(key) or {}
        src_lines.append('• %s: %s — %s'
                         % (label,
                            _TR_STATUS_AR.get(info.get('status'),
                                              info.get('status')),
                            info.get('note') or ''))
    sections.append({'title': '🛠️ حالة المصادر', 'lines': src_lines})
    sections.append({'title': '⚠️ حدود صادقة', 'lines': [
        'دي بيانات فهارس وصفية بس: اسم وحجم وعدد مشاركين '
        'وتاريخ ورابط صفحة الفهرس — مفيش أي تنزيل، ومفيش '
        'روابط magnet أو ملفات torrent في أي مخرج، بالتصميم.',
        'ظهور محتواك في فهرس مشاركة معناه إنه بيتوزع بره '
        'سيطرتك — القرار في التعامل معاه (إبلاغ/شكوى '
        'حقوق) قرارك انت.']})
    return sections


def build_torrentradar_findings(sections):
    out = []
    for sec in sections:
        out.append('=== %s ===' % sec['title'])
        out += sec['lines']
        out.append('')
    return out


def build_torrentradar_report_ar(d, sections, manifest):
    lines = ['تقرير رادار التورنت والمشاركة — %s' % (d.get('term') or ''),
             'اتعمل: %s' % (d.get('generated_at') or ''), '']
    for sec in sections:
        lines.append('=== %s ===' % sec['title'])
        lines += sec['lines']
        lines.append('')
    return '\n'.join(lines)


def build_torrentradar_explained(d, sections):
    units = []
    for sec in sections:
        units.append('%s\n%s' % (sec['title'], '\n'.join(sec['lines'])))
    return _paginate_units(units)


def build_torrentradar_pdf_blocks(d, sections, report_ar_text, when=None):
    if when is None:
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())
    blocks = [
        {'kind': 'banner', 'text': 'تقرير رادار التورنت والمشاركة'},
        {'kind': 'cover', 'text': PDF_BOT_LINE},
        {'kind': 'cover', 'text': 'المصطلح: %s (%s)'
                                  % (d.get('term') or '',
                                     d.get('kind_ar') or '')},
        {'kind': 'cover', 'text': 'وضع الفحص: torrentradar'},
        {'kind': 'cover', 'text': 'التاريخ: %s' % when},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'ملخص البحث'},
        {'kind': 'box_line', 'text': 'نتائج فريدة: %d'
         % len(d.get('results') or [])},
        {'kind': 'box_bold', 'text':
         'الحكم: بيانات فهارس وصفية بس — مفيش تنزيل ولا '
         'روابط magnet في أي مخرج.'},
        {'kind': 'space', 'h': 3},
    ]
    idx = report_ar_text.find('=== ')
    if idx >= 0:
        blocks += _pdf_blocks_from_ar_text(report_ar_text[idx:])
    return blocks


def main_torrentradar(domain, rep, manifest):
    """وضع «رادار التورنت والمشاركة» (v70): نفس ملفات
    المخرجات المعتادة من torrentradar.json."""
    d = load_torrentradar()
    if d is None:
        d = {'term': (domain or '')[3:] if (domain or '').startswith('tr:') else domain,
             'kind_ar': '؟', 'results': [], 'results_total': 0,
             'sources': {},
             'error': 'بيانات البحث (torrentradar.json) مش متاحة '
                      'في التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالنتيجة دي بتتصرح بده بدل ما '
                      'تخترع نتائج.'}
    sections = build_torrentradar_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_torrentradar_findings(sections)
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: torrentradar | الهدف: مصطلح: %s' % (d.get('term') or ''),
         '🧲 رادار التورنت: %d عنصر عن «%s» في فهارس التورنت '
         'العامة (بيانات وصفية بس — مفيش تنزيل ولا magnet).'
         % (len(d.get('results') or []), d.get('term') or '')]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'torrentradar',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'term': d.get('term'), 'kind': d.get('kind'),
        'counts': {'results': len(d.get('results') or [])},
    }, ensure_ascii=False, indent=1))
    ar_text = build_torrentradar_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(ar_text)
    pages_txt = build_torrentradar_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_torrentradar_pdf_blocks(d, sections, ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-torrentradar-%s\n' % ts12)
    return 0


def main_xsearch(domain, rep, manifest):
    """وضع «البحث الخارق» (v58): بيكتب نفس ملفات المخرجات
    المعتادة من xs.json اللي xsearch.py جمعه."""
    d = load_xsearch()
    if d is None:
        d = {'seed': {}, 'nodes': [], 'edges': [], 'results': {},
             'pivot_log': [], 'graph_png': False,
             'error': 'بيانات البحث (xs.json) مش متاحة في '
                      'التشغيلة دي — محرّك الجمع فشل أو ملفه '
                      'مفقود، فالملف ده بيصرّح بده بدل ما '
                      'يخترع نتائج.'}
    seed = d.get('seed') or {}
    sections = build_xsearch_sections(d)
    if d.get('error'):
        sections.insert(0, {'title': '⚠️ حالة التشغيلة',
                            'lines': [d['error']]})
    findings = build_xsearch_findings(sections)
    nodes = d.get('nodes') or []
    accounts_n = len({a.get('url') for n in nodes
                      for r in (d.get('results') or {}).get(n['id']) or []
                      for a in (r.get('accounts') or []) if a.get('url')})
    s = ['خلص الفحص يا سامح ✅',
         'الأداة: xsearch | الهدف: خيط %s: %s'
         % ({'email': 'إيميل', 'phone': 'رقم هاتف',
             'username': 'اسم مستخدم', 'domain': 'دومين',
             'ip': 'عنوان IP', 'name': 'اسم'}.get(seed.get('kind'),
                                                  seed.get('kind')),
            seed.get('value') or domain),
         '🔍 البحث الخارق: %d عُقدة اتكشفت من الخيط ده '
         '(%d حساب علني ظاهر) — الملف الموحّد تحت، والخريطة '
         'والملفات جايين وراه.' % (len(nodes), accounts_n)]
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest
                      if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | '
                 '⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)'
                 % (ok_n, bad_n, skip_n))
    total_lines = len(findings)
    pages = max(1, (total_lines + 9) // 10)
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — الملف الكامل %d سطر'
                 % (pages, total_lines))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + '\n')
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': 'xsearch',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'seed': seed,
        'counts': {'nodes': len(nodes),
                   'edges': len(d.get('edges') or []),
                   'accounts': accounts_n},
        'graph': {'nodes': nodes, 'edges': d.get('edges') or [],
                  'png': bool(d.get('graph_png'))},
    }, ensure_ascii=False, indent=1))
    xs_ar_text = build_xsearch_report_ar(d, sections, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(xs_ar_text)
    pages_txt = build_xsearch_explained(d, sections)
    open('explained.txt', 'w', encoding='utf-8').write(
        ('\n' + EXPLAINED_SEP + '\n').join(pages_txt) + '\n')
    _write_pdf(build_xsearch_pdf_blocks(d, sections, xs_ar_text))
    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=audit-xsearch-%s-N%d\n' % (ts12, len(nodes)))
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


def main():
    global BASELINE
    tool = os.environ.get('TOOL', '')
    domain = os.environ.get('DOMAIN', '')
    try:
        BASELINE = int(os.environ.get('BASELINE_LEN', '') or open('baseline.txt', encoding='utf-8').read().strip())
    except Exception:
        BASELINE = None
    try:
        rep = open('report.txt', encoding='utf-8', errors='replace').read()
    except Exception:
        rep = ''
    if tool == 'wpscan':
        convert_wpscan('wpscan.json', 'report.txt')
        try:
            rep = open('report.txt', encoding='utf-8', errors='replace').read()
        except Exception:
            rep = ''
    rep = strip_ansi(rep)
    manifest = load_manifest()
    if tool == 'numbers':
        # v10: وضع «فحص أرقامي» ليه منشئ مخرجات خاص (بياناته من numbers.json
        # وأقسام phoneinfoga — مش نتائج ثغرات).
        return main_numbers(domain, rep, manifest)
    if tool == 'leaks':
        # v12: وضع «تسريباتي» ليه منشئ مخرجات خاص (بياناته من leaks.json —
        # أسماء اختراقات وأنواع بيانات بس، مفيش قيم مسرّبة أبدًا).
        return main_leaks(domain, rep, manifest)
    if tool == 'selfreport':
        # v14: وضع «بصمتي الرقمية» ليه منشئ مخرجات خاص — بيجمع مخرجات
        # الأوضاع التلاتة (هوية/تسريبات/أرقام) في تقرير موحّد واحد أوله
        # قسم النظرة العامة على التعرّض.
        return main_selfreport(domain, rep, manifest)
    if tool == 'investigate':
        # v36: وضع «محاكاة المحقق» ليه منشئ مخرجات خاص — بيبني سرد
        # السلسلة خطوة بخطوة من مخرجات نفس المجمّعات (تسريبات/أرقام/
        # هوية/ذِكر/لصقات) لبذرة واحدة.
        return main_investigate(domain, rep, manifest)
    if tool == 'xsearch':
        # v58: وضع «البحث الخارق» ليه منشئ مخرجات خاص — بيبني
        # الملف الموحّد (هوية/حسابات/علاقات/خط زمني/أعلام) من
        # xs.json اللي محرّك xsearch.py جمعه (محرّكات + تفرّع).
        return main_xsearch(domain, rep, manifest)
    if tool == 'pastesearch':
        # v59: وضع «بحث اللصقات» ليه منشئ مخرجات خاص — بيبني
        # النتيجة (بطاقة بحث/لصقات/حالة مصادر) من
        # pastes-search.json اللي paste_search.py جمعه.
        return main_pastesearch(domain, rep, manifest)
    if tool == 'torrentradar':
        # v70: وضع «رادار التورنت والمشاركة» ليه منشئ مخرجات خاص من torrentradar.json.
        return main_torrentradar(domain, rep, manifest)
    if tool == 'archivehunt':
        # v69: وضع «بحث الأرشيفات والمكتبات» ليه منشئ مخرجات خاص من archivehunt.json.
        return main_archivehunt(domain, rep, manifest)
    if tool == 'dorkhunt':
        # v68: وضع «صيّاد الأصول بالدوركس» ليه منشئ مخرجات خاص من dorkhunt.json.
        return main_dorkhunt(domain, rep, manifest)
    if tool == 'darkradar':
        # v67: وضع «رادار الويب المظلم» ليه منشئ مخرجات خاص من darkradar.json.
        return main_darkradar(domain, rep, manifest)
    if tool == 'deepask':
        # v66: وضع «البحث الذكي الشامل» ليه منشئ مخرجات خاص من deepask.json.
        return main_deepask(domain, rep, manifest)
    if tool == 'openhunt':
        # v65: وضع «صيّاد الفهارس المفتوحة» ليه منشئ مخرجات خاص من openhunt.json.
        return main_openhunt(domain, rep, manifest)
    if tool == 'socialradar':
        # v64: وضع «رادار الذكر الاجتماعي» ليه منشئ مخرجات خاص من socialradar.json.
        return main_socialradar(domain, rep, manifest)
    if tool == 'deletedhunt':
        # v63: وضع «صيّاد المحذوفات» ليه منشئ مخرجات خاص من deletedhunt.json.
        return main_deletedhunt(domain, rep, manifest)
    if tool == 'tgradar':
        # v62: وضع «رادار تيليجرام» ليه منشئ مخرجات خاص من tgradar.json.
        return main_tgradar(domain, rep, manifest)
    if tool == 'codesearch':
        # v61: وضع «بحث الكود» ليه منشئ مخرجات خاص من codesearch.json.
        return main_codesearch(domain, rep, manifest)
    findings = build_findings(tool, domain, rep)
    structured = build_structured(tool, domain, rep)
    # v47: ذكاء قابلية الاستغلال — إثراء KEV/EPSS للنتائج اللي
    # فيها CVE وترتيب المستغلة فعليًا أولًا. تدهور رشيق كامل:
    # أي فشل في الجلب/الكاش بيعدي من غير ما يلمس النتائج.
    kev_hits = 0
    try:
        import kev_epss as _kev47
        kev_hits = _kev47.enrich_structured(structured)
    except Exception:
        kev_hits = 0
    # عدّ الترويسة من النتائج الموحدة نفسها في كل الأوضاع (قبل v74
    # كانت الأوضاع غير الكود بتتعد بنظام regex على النص الخام: خطورات
    # الأنابيب «| CRITICAL |» مكانتش بتتشاف، وكل سطر WPScan VULN كان
    # بيتحسب متوسط — فكانت الترويسة بتكذب على اللي تحتها).
    crit = len([f for f in structured if f['cvss'] >= 9])
    high = len([f for f in structured if 7 <= f['cvss'] < 9])
    med = len([f for f in structured if 4 <= f['cvss'] < 7])
    low = len([f for f in structured if 0 < f['cvss'] < 4])
    counts = (crit, high, med, low)
    crit, high, med, low = counts
    lines = len([l for l in rep.splitlines() if l.strip()])

    # مغلف الرسالة بصيغة البوت القديم بالحرف وبنفس الترتيب (v6):
    # تحية بالاسم ← الأداة|الدومين ← الأسطر ← عدّ الخطورة ← الحكم ← الملاحظات.
    s = []
    s.append('خلص الفحص يا سامح ✅')
    target_label = 'الهدف' if tool in ('code', 'identity') else 'الدومين'
    s.append('الأداة: %s | %s: %s' % (tool, target_label, domain))
    s.append('إجمالي أسطر التقرير: %d' % lines)
    s.append('النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d' % (crit, high, med, low))
    if kev_hits:
        s.append('⚠️ منها %d نتيجة ثغرتها مستغلة فعليًا في البرية (CISA KEV) — دي أولوية الإصلاح الأولى، ومتوسمة في التقرير وصفحات الشرح.' % kev_hits)
    if crit or high:
        # v80.5: الخطورة العالية «المحتملة» مش ثغرات مثبتة — الصياغة
        # بتفرّق بين تأثير مثبت (مؤكدة) وتأثير متوقع (محتملة)
        _n_high_conf = len([f for f in structured
                            if f['cvss'] >= 7
                            and f['status'] == 'Confirmed'])
        if _n_high_conf:
            s.append('خد بالك: فيه نتائج خطيرة تستاهل تراجعها الأول في التقرير الكامل.')
        else:
            s.append('خد بالك: فيه نتائج محتملة بخطورة تقديرية عالية — دي اشتباهات مش ثغرات مثبتة، ومحتاجة تحقق يدوي قبل أي حكم (التفاصيل في التقرير الكامل).')
    elif med or low:
        s.append('مفيش حاجة حرجة، بس فيه ملاحظات متوسطة ومنخفضة الأهمية في التقرير.')
    else:
        s.append('تمام: مفيش نتائج مسجلة بمستوى خطورة في الفحص ده.')
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في التقرير العربي)' % (ok_n, bad_n, skip_n))
    if tool in ('ffuf', 'full'):
        s.append('ملحوظة ffuf: أي مسارات رجعت بنفس حجم صفحة الأساس (الـ fallback) اتعاملنا معاها كضوضاء واتشالت من النتائج.')
    elif tool == 'content':
        s.append('ملحوظة اكتشاف المحتوى: أي مسارات رجعت بنفس حجم صفحة الأساس (الـ fallback) اتعاملنا معاها كضوضاء واتشالت من النتائج.')

    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + ('\n' if findings else ''))
    _rsd_main = run_status_detail(manifest, tool)
    _rs_main = _rsd_main['status']
    _failed_main = _rsd_main['failed']
    _status_counts_main = {
        st: len([f for f in structured if f['status'] == st])
        for st in ('Confirmed', 'Potential', 'Informational',
                   'Blocked / Unverified', 'False Positive',
                   'Out of Scope')}
    # v80.5: فحص اتساق العدّات قبل ما أي ملف يخرج — التقرير العربي
    # والـ JSON بياكلوا من نفس القائمة، والفحص ده بيمنع أي انحراف
    # مستقبلي من إنه يعدي بصمت
    _consistency_errs = counts_consistency_errors(
        structured, counts, _status_counts_main)
    if _consistency_errs:
        for _e in _consistency_errs:
            print('⚠️ عدم اتساق عدّات: ' + _e, file=sys.stderr)
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': tool,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'counts': {'critical': crit, 'high': high, 'medium': med, 'low': low},
        'run_status': _rs_main,
        'failed_essential_tools': _failed_main,
        'missing_essential_tools': _rsd_main['missing'],
        'skipped_essential_tools': _rsd_main['skipped'],
        'status_counts': _status_counts_main,
        'counts_consistent': not _consistency_errs,
        'findings': structured,
    }, ensure_ascii=False, indent=1))
    if manifest:
        enrich_manifest(manifest, structured)
        open('tools-manifest.json', 'w', encoding='utf-8').write(
            json.dumps(manifest, ensure_ascii=False, indent=1))

    # أهم الشروح في الرسالة نفسها (عناوين بس — الشرح الكامل في report_ar.txt)
    shown = []
    seen = set()
    for line in findings:
        if not line.startswith('- '):
            continue
        entry = match_explainer(line[2:])
        if entry and entry['id'] not in seen:
            seen.add(entry['id'])
            shown.append(entry['title'])
    if shown:
        s.append('أهم اللي لقيته وشرحه بالمصري في ملف التقرير العربي اللي جاي مع دي:')
        for t in shown:
            s.append('- ' + t)

    total_lines = len(findings)
    total_items = len([l for l in findings if l.startswith('- ')])
    pages = (total_lines + 9) // 10
    page1 = list(findings[:10])
    s += page1
    while page1 and len('\n'.join(s)) > 3800:
        s.pop()
        page1.pop()
    if total_lines > 10:
        s.append('📄 صفحة 1 من %d — النتائج الكاملة %d نتيجة' % (pages, total_items))
    else:
        s.append('التقرير الكامل في الملف اللي جاي.')
    txt = '\n'.join(s)
    if len(txt) > 4000:
        txt = txt[:3950].rsplit('\n', 1)[0] + '\n…والباقي في الملف الكامل اللي جاي بعده.'
    open('summary.txt', 'w', encoding='utf-8').write(txt)

    report_ar_text = build_report_ar(tool, domain, rep, findings, counts,
                                     structured, manifest)
    open('report_ar.txt', 'w', encoding='utf-8').write(report_ar_text)

    # v7: تيار الشرح بالمصري للرسائل نفسها — ملف إضافي في نفس مجلد المخرجات،
    # بيترفع مع الـ artifact تلقائيًا والبوت بيصفحه بزر «📖 الشرح بالمصري».
    open('explained.txt', 'w', encoding='utf-8').write(
        build_explained_text(tool, domain, structured) + '\n')

    # v11: نسخة PDF عربية منسّقة من نفس التقرير — ملف إضافي في نفس مجلد
    # المخرجات، بيترفع مع الـ artifact تلقائيًا والبوت بيبعته بزر
    # «📄 تقرير PDF». أي فشل في توليده بيتخطّى بهدوء (باقي المخرجات سليمة).
    _write_pdf(build_pdf_blocks(tool, domain, structured, counts, report_ar_text))

    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        name = 'audit-%s-%s-C%dH%dM%dL%d' % (domain.replace('/', '-'), ts12, crit, high, med, low)
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=%s\n' % name)
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


if __name__ == '__main__':
    if len(sys.argv) >= 2 and sys.argv[1] == '--convert':
        if len(sys.argv) == 4:      # صيغة v1: --convert wpscan.json report.txt
            convert_wpscan(sys.argv[2], sys.argv[3])
            sys.exit(0)
        if len(sys.argv) == 5 and sys.argv[2] in CONVERTERS:
            _conv_ok = CONVERTERS[sys.argv[2]](sys.argv[3], sys.argv[4])
            # v80.5: محوّل Wapiti بيرجع False صراحة عند غياب/فساد
            # الـ JSON — الخروج غير الصفري هنا هو اللي بيخلي عقد
            # CMD_WAPITI (إصلاح ج-4) يسجل فشل التحويل FAILED بدل
            # نجاح شكلي. باقي المحوّلات ما بترجعش قيمة أصلًا
            # (None) وسلوك خروجها زي ما هو من غير أي تغيير.
            if sys.argv[2] == 'wapiti' and _conv_ok is False:
                print('WAPITI convert failed: no valid JSON input',
                      file=sys.stderr)
                sys.exit(3)
            sys.exit(0)
        print('صيغة تحويل غير معروفة', file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
