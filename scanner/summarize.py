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
       - report_ar.txt  : التقرير العربي الكامل (18 قسم)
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


CONVERTERS = {
    'wapiti': convert_wapiti,
    'schemathesis': convert_schemathesis,
    'semgrep': convert_semgrep,
    'gitleaks': convert_gitleaks,
    'trivy': convert_trivy,
    'osv': convert_osv,
    'retire': convert_retire,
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
        m = re.match(r'^\[([^\]]+)\]\s*\[[^\]]*\]\s*\[(critical|high|medium|low|info)\]\s*(\S+)?', l.strip(), re.I)
        if m:
            res.append('[%s] %s %s' % (m.group(2), m.group(1), m.group(3) or ''))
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
    """Dalfox: [V] = انعكاس موثّق من الأداة نفسها، [P]/[G]/[POC] = اشتباه."""
    res = []
    for l in body.splitlines():
        ls = l.strip()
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
    if re.search(r'Unable to find image|Error response from daemon|manifest unknown|pull access denied', body, re.I):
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
    'wpscan': ('🛡️ نتائج WPScan (ووردبريس):', grab_wpscan),
    'semgrep': ('🧬 نتائج Semgrep (تحليل كود ثابت):', _grab_prefixed('SEMGREP')),
    'gitleaks': ('🔑 نتائج Gitleaks (أسرار في الكود — أسماء قواعد بس):', _grab_prefixed('GITLEAKS', drop_total=True)),
    'trivy': ('📦 ثغرات اعتماديات (Trivy):', _grab_prefixed('TRIVY')),
    'osv': ('📦 ثغرات اعتماديات (OSV-Scanner):', _grab_prefixed('OSV')),
    'retire': ('📦 مكتبات JS قديمة (Retire.js):', _grab_prefixed('RETIRE')),
}


def collect(tool, domain, rep):
    """بيجمع (أداة القسم، الترويسة، البنود) من غير تنسيق — أساس findings
    النصية والموحدة JSON مع بعض."""
    out = []

    def add(nm, body):
        if nm == 'recon':
            items = grab_recon(body, domain)
            if items:
                out.append(('recon', '🌐 نتائج الاستطلاع (recon):', items))
            return
        if nm not in GRABBERS:
            return
        header, fn = GRABBERS[nm]
        items = fn(body)
        if items:
            out.append((nm, header, items))

    if tool in ('full', 'code', 'content', 'dalfox'):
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
}
POTENTIAL_IDS = {
    'pii-disclosure', 'xss-suspect', 'sql-injection-suspect',
    'sensitive-paths', 'graphql-exposure', 'api-schema-public',
}
CONTENT_TOOLS = {'ffuf', 'ferox', 'gobuster', 'dirsearch', 'kiterunner'}
CODE_TOOLS = {'semgrep', 'gitleaks', 'trivy', 'osv', 'retire'}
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
        return 'Confirmed' if re.match(r'\[V\]', t) else 'Potential'
    if tool in CONTENT_TOOLS:
        return 'Potential'
    if tool in CODE_TOOLS:
        return 'Confirmed'
    if entry:
        eid = entry['id']
        if eid in ('xss-verified', 'wp-vuln'):
            return 'Confirmed'
        if eid in CONFIG_CONFIRMED_IDS:
            return 'Confirmed'
        if eid in POTENTIAL_IDS:
            return 'Potential'
    if tool == 'nuclei':
        return 'Confirmed'
    if tool == 'wpscan':
        return 'Confirmed' if t.startswith('🔴') else 'Potential'
    return 'Potential'


def extract_target(item, domain):
    m = re.search(r'https?://[^\s\]]+', item or '')
    if m:
        rest = re.sub(r'^https?://[^/]+', '', m.group(0))
        return rest or '/'
    m = re.search(r'(?<![\w/])(/[\w\-./~%]+)', item or '')
    if m:
        return m.group(1)
    return domain


def build_structured(tool, domain, rep):
    """نتائج موحدة بعد إزالة التكرار عبر الأدوات (النوع + الهدف + بصمة الدليل)."""
    merged = {}
    order = []
    for nm, _header, items in collect(tool, domain, rep):
        for item in items:
            entry = match_explainer(item)
            if entry:
                typ = entry['id']
            else:
                typ = '%s:%s' % (nm, re.sub(r'\W+', '-', _norm(item)[:40]).strip('-'))
            target = extract_target(item, domain)
            key = hashlib.sha1(('%s|%s|%s' % (typ, target, _norm(item)[:80])).encode('utf-8')).hexdigest()[:16]
            if key in merged:
                if nm not in merged[key]['tools']:
                    merged[key]['tools'].append(nm)
                continue
            cvss = entry.get('cvss') if entry else None
            if cvss is None:
                cvss = cvss_from_text(item)
            merged[key] = {
                'id': key,
                'type': typ,
                'title': (entry['title'] if entry else item[:110]),
                'tools': [nm],
                'target': target,
                'evidence': item[:200],
                'cvss': float(cvss),
                'severity': cvss_band(float(cvss)),
                'status': classify(nm, item, entry),
                'explainer_id': entry['id'] if entry else None,
            }
            order.append(key)
    return [merged[k] for k in order]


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
        for t in f['tools']:
            counts[t] = counts.get(t, 0) + 1
    for e in manifest:
        e['findings'] = counts.get(e.get('tool'), 0)
    return manifest


# ------------------------------------------------------------------ التقرير --
def explainer_block(entry, indent=''):
    return [
        indent + 'يعني إيه؟ ' + entry['what'],
        indent + 'ممكن تتستغل إزاي (من حيث المبدأ)؟ ' + entry['exploit'],
        indent + 'الهاكر يوصل لإيه منها؟ ' + entry['impact'],
        indent + 'تتصلح إزاي؟ ' + entry['fix'],
    ]


def _section(rep, tool, name):
    for nm, body in sec_split(rep, tool):
        if nm == name:
            return body
    return ''


def build_report_ar(tool, domain, rep, findings, counts, structured=None, manifest=None):
    """التقرير العربي الكامل — 18 قسم ثابت، وكل قسم موجود حتى لو فاضي."""
    if structured is None:
        structured = build_structured(tool, domain, rep)
    manifest = manifest or []
    crit, high, med, low = counts
    sections = dict(sec_split(rep, tool)) if tool in ('full', 'code', 'content', 'dalfox') else {tool: rep}
    by_id = {e['id']: e for e in EXPLAINERS}
    code_mode = (tool == 'code')
    r = []
    r.append('تقرير تقييم أمان — %s' % domain)
    r.append('نوع الفحص: %s | النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d'
             % (tool, crit, high, med, low))
    r.append('')

    # 1) الملخص التنفيذي
    r.append('=== 1) الملخص التنفيذي ===')
    conf = len([f for f in structured if f['status'] == 'Confirmed'])
    pot = len([f for f in structured if f['status'] == 'Potential'])
    r.append('إجمالي النتائج الموحدة بعد إزالة التكرار: %d (مؤكدة %d | محتملة %d).'
             % (len(structured), conf, pot))
    if crit or high:
        r.append('فيه نتائج عالية الخطورة تستاهل الأولوية في الإصلاح — راجع قسم الثغرات.')
    elif structured:
        r.append('مفيش نتائج حرجة؛ النتائج الموجودة متوسطة فأقل ومعظمها إعدادات دفاعية.')
    else:
        r.append('الفحص ما سجلش أي نتائج بمستوى خطورة.')
    r.append('الشرح اللي في التقرير تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها.')
    r.append('')

    # 2) معلومات الدومين والبنية التحتية
    r.append('=== 2) معلومات الدومين والبنية التحتية ===')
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
        cdn = [l.strip() for l in recon_body.splitlines() if 'cloudflare' in l.lower() or 'cdn' in l.lower()]
        r += ['CDN/WAF: ' + x[:140] for x in cdn[:4]]
    r.append('')

    # 3) النطاقات الفرعية
    r.append('=== 3) النطاقات الفرعية المكتشفة ===')
    if code_mode:
        r.append('لا ينطبق — فحص كود.')
    else:
        subs = []
        for nm, _h, items in collect(tool, domain, rep):
            if nm == 'recon':
                subs = [i for i in items if re.fullmatch(
                    r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+' + re.escape(domain), i, re.I)]
        r += subs or ['مفيش نطاقات فرعية مسجلة.']
    r.append('')

    # 4) المنافذ والخدمات
    r.append('=== 4) المنافذ والخدمات ===')
    if code_mode:
        r.append('لا ينطبق — فحص كود.')
    else:
        ports = []
        ports += grab_nmap(sections.get('nmap', ''))
        ports += grab_rustscan(sections.get('rustscan', ''))
        ports += [l.strip() for l in sections.get('recon', '').splitlines()
                  if re.fullmatch(r'\S+:\d{1,5}', l.strip())]
        r += ports or ['مفيش بورتات مفتوحة مسجلة.']
    r.append('')

    # 5) التقنيات المستخدمة
    r.append('=== 5) التقنيات المستخدمة ===')
    tech = []
    tech += grab_httpx(sections.get('httpx', ''))
    for nm, _h, items in collect(tool, domain, rep):
        if nm == 'recon':
            tech += [i for i in items if i.startswith('تقنيات من WhatWeb')]
    r += tech or ['لم يُفحص — مفيش بصمة تقنيات مسجلة.']
    r.append('')

    # 6) حالة SSL/TLS
    r.append('=== 6) حالة SSL/TLS ===')
    if code_mode:
        r.append('لا ينطبق — فحص كود.')
    else:
        tls = grab_testssl(sections.get('testssl', '')) + grab_sslscan(sections.get('sslscan', ''))
        r += tls or ['لم يُفحص — مفيش نتائج TLS مسجلة في التشغيلة دي.']
    r.append('')

    # 7) الهيدرز والكوكيز
    r.append('=== 7) إعدادات HTTP Headers وCookies ===')
    hdr_ids = {'csp-missing', 'csp-weak', 'csp-unsafe-inline', 'hsts-missing',
               'cookie-httponly', 'cookie-secure', 'cookie-samesite', 'clickjacking',
               'cross-origin-policies', 'permissions-policy', 'x-content-type',
               'cors-wildcard', 'sri-missing', 'csrf-missing'}
    hdr = [f for f in structured if f.get('explainer_id') in hdr_ids]
    if hdr:
        for f in hdr:
            r.append('• %s — %s' % (f['title'], f['evidence'][:120]))
    else:
        r.append('مفيش ملاحظات هيدرز/كوكيز مسجلة — أو لم تُفحص في التشغيلة دي.')
    r.append('')

    # 8) الثغرات المكتشفة
    r.append('=== 8) الثغرات والنتائج المكتشفة ===')
    if structured:
        for f in structured:
            r.append('• [%s] %s — الهدف: %s — من: %s' % (
                f['severity'], f['title'], f['target'], '/'.join(f['tools'])))
    else:
        r.append('مفيش نتائج مسجلة.')
    r.append('')

    # 9) CVSS والخطورة
    r.append('=== 9) CVSS ومستوى الخطورة ===')
    if structured:
        for f in structured:
            r.append('• %s — CVSS تقديري %.1f (%s)' % (f['title'], f['cvss'], f['severity']))
        r.append('ملحوظة: قيم CVSS هنا تقديرات حسب نوع النتيجة (من محرك الشرح) مش قياسات رسمية لكل حالة.')
    else:
        r.append('مفيش نتائج لتقييمها.')
    r.append('')

    # 10) حالة التحقق
    r.append('=== 10) حالة التحقق من كل نتيجة ===')
    if structured:
        for f in structured:
            r.append('• %s — %s' % (f['title'], 'مؤكدة ✅' if f['status'] == 'Confirmed' else 'محتملة ⚠️ (محتاجة تحقق يدوي)'))
    else:
        r.append('مفيش نتائج.')
    r.append('')

    # 11) الدليل الفني الآمن
    r.append('=== 11) الدليل الفني الآمن (مخفي جزئياً) ===')
    if structured:
        for f in structured:
            r.append('• %s: %s' % (f['title'], mask_evidence(f['evidence'])[:160]))
        r.append('ملحوظة: الأدلة مخفية جزئياً وقيم الأسرار مش بتظهر أبداً في أي تقرير.')
    else:
        r.append('مفيش أدلة مسجلة.')
    r.append('')

    # الشروح الفريدة المستخدمة في أقسام 12-15
    used_entries = []
    seen_e = set()
    for f in structured:
        eid = f.get('explainer_id')
        if eid and eid in by_id and eid not in seen_e:
            seen_e.add(eid)
            used_entries.append(by_id[eid])

    # 12) التأثير المحتمل
    r.append('=== 12) التأثير الأمني المحتمل ===')
    if used_entries:
        for e in used_entries:
            r.append('• %s: %s' % (e['title'], e['impact']))
    else:
        r.append('مفيش تأثيرات موثقة لنتائج بشرح جاهز.')
    r.append('')

    # 13) شرح الاستغلال من حيث المبدأ (نظري/تعليمي — مش خطوات تنفيذ)
    r.append('=== 13) شرح طريقة الاستغلال من الناحية النظرية (من حيث المبدأ) ===')
    r.append('تنبيه: القسم ده شرح تعليمي على مستوى المبدأ عشان تفهم الخطر وتصلحه — مش دليل تنفيذ هجوم.')
    if used_entries:
        for e in used_entries:
            r.append('')
            r.append('• ' + e['title'])
            r.append('يعني إيه؟ ' + e['what'])
            r.append('ممكن تتستغل إزاي (من حيث المبدأ)؟ ' + e['exploit'])
    else:
        r.append('مفيش شروح مطابقة لنتائج الفحص ده.')
    r.append('')

    # 14) الإصلاح بالتفصيل
    r.append('=== 14) خطوات الإصلاح بالتفصيل ===')
    if used_entries:
        for e in used_entries:
            r.append('• %s: %s' % (e['title'], e['fix']))
    else:
        r.append('مفيش إصلاحات موثقة لنتائج بشرح جاهز.')
    r.append('')

    # 15) إعادة الاختبار
    r.append('=== 15) طريقة إعادة الاختبار ===')
    if used_entries:
        for e in used_entries:
            r.append('• %s: %s' % (e['title'], (e.get('retest') or '').replace('{domain}', domain)))
    else:
        r.append('أعد تشغيل نفس الفحص بعد الإصلاح وقارن النتائج.')
    r.append('')

    # 16) الأدوات المساهمة
    r.append('=== 16) الأدوات التي ساهمت في اكتشاف كل نتيجة ===')
    if structured:
        for f in structured:
            r.append('• %s — %s' % (f['title'], '/'.join(f['tools'])))
    else:
        r.append('مفيش نتائج.')
    r.append('')

    # 17) التغطية والحدود
    r.append('=== 17) تغطية الفحص وحدوده ===')
    ran = [e.get('tool') for e in manifest if e.get('status') == 'SUCCESS']
    if ran:
        r.append('أدوات اشتغلت بنجاح: ' + ', '.join(ran))
    elif sections:
        r.append('أقسام نتائج موجودة في التقرير: ' + ', '.join(sorted(sections.keys())))
    r.append('الفحص كشف وتقييم غير مدمر: مفيش تنفيذ استغلال، مفيش استخراج بيانات، '
             'اكتشاف المحتوى بيقتصر على الحالة والحجم من غير تنزيل محتوى ملفات حساسة.')
    r.append('روابط الزحف والأرشيف معروضة بحد أقصى في الرسائل، والقوائم الكاملة في التقرير الفني الخام.')
    r.append('أي أداة مش مذكورة في قسم 18 تعتبر اشتغلت أو مش منطبقة على نوع الهدف.')
    r.append('')

    # 18) الأدوات الفاشلة/المتخطاة
    r.append('=== 18) الأدوات التي فشلت أو لم تعمل ===')
    bad = [e for e in manifest if e.get('status') in ('FAILED', 'MISSING', 'SKIPPED')]
    if bad:
        for e in bad:
            r.append('• %s — %s%s' % (e.get('tool'), e.get('status'),
                                      (' — السبب: ' + e['reason']) if e.get('reason') else ''))
    else:
        r.append('مفيش أدوات فاشلة أو متخطاة مسجلة في مانيفست التشغيلة دي.')
    if 'testssl' in sections and re.search(r'Unable to find image|manifest unknown|pull access denied',
                                           sections.get('testssl', ''), re.I):
        r.append('• testssl — FAILED — صورة Docker مكانتش متاحة في التشغيلة دي (اتكشف من مخرجاته).')
    r.append('')
    return '\n'.join(r)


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
    findings = build_findings(tool, domain, rep)
    structured = build_structured(tool, domain, rep)
    if tool == 'code':
        crit = len([f for f in structured if f['cvss'] >= 9])
        high = len([f for f in structured if 7 <= f['cvss'] < 9])
        med = len([f for f in structured if 4 <= f['cvss'] < 7])
        low = len([f for f in structured if 0 < f['cvss'] < 4])
        counts = (crit, high, med, low)
    else:
        counts = severity_counts(rep)
    crit, high, med, low = counts
    lines = len([l for l in rep.splitlines() if l.strip()])

    s = []
    s.append('خلص الفحص ✅')
    s.append('الأداة: %s | الهدف: %s' % (tool, domain))
    s.append('إجمالي أسطر التقرير: %d' % lines)
    s.append('النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d' % (crit, high, med, low))
    if manifest:
        ok_n = len([e for e in manifest if e.get('status') == 'SUCCESS'])
        bad_n = len([e for e in manifest if e.get('status') == 'FAILED'])
        skip_n = len([e for e in manifest if e.get('status') in ('SKIPPED', 'MISSING')])
        s.append('حالة الأدوات: ✅ ناجحة %d | ❌ فاشلة %d | ⏭️ متخطاة/ناقصة %d (التفاصيل في قسم 18 من التقرير)' % (ok_n, bad_n, skip_n))
    if crit or high:
        s.append('خد بالك: فيه نتائج خطيرة تستاهل تراجعها الأول في التقرير الكامل.')
    elif med or low:
        s.append('مفيش حاجة حرجة، بس فيه ملاحظات متوسطة ومنخفضة الأهمية في التقرير.')
    else:
        s.append('تمام: مفيش نتائج مسجلة بمستوى خطورة في الفحص ده.')
    if tool in ('ffuf', 'content', 'full'):
        s.append('ملحوظة اكتشاف المحتوى: أي مسارات رجعت بنفس حجم صفحة الأساس (الـ fallback) اتعاملنا معاها كضوضاء واتشالت من النتائج.')

    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + ('\n' if findings else ''))
    open('findings.json', 'w', encoding='utf-8').write(json.dumps({
        'domain': domain, 'tool': tool,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'counts': {'critical': crit, 'high': high, 'medium': med, 'low': low},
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

    open('report_ar.txt', 'w', encoding='utf-8').write(
        build_report_ar(tool, domain, rep, findings, counts, structured, manifest))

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
            CONVERTERS[sys.argv[2]](sys.argv[3], sys.argv[4])
            sys.exit(0)
        print('صيغة تحويل غير معروفة', file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
