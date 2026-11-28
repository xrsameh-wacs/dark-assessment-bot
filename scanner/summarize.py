#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
summarize.py — محرك الملخص والشرح المصري لمنصة تقييم الأمان.

بيشتغل في خطوتين جوه الـ workflow:
  1) وضع التحويل:  summarize.py --convert wpscan.json report.txt
     بيحوّل مخرجات WPScan الـ JSON لصيغة نصية ثابتة (report.txt).
  2) الوضع العادي (الافتراضي): بيقرأ report.txt من مجلد الشغل الحالي (out/)
     وبيطلع:
       - findings.txt : كل النتائج سطر سطر (للتصفح من البوت، 10 في الصفحة)
       - summary.txt  : رسالة تيليجرام الأولى (الصفحة 1 + أهم الشروح)
       - report_ar.txt: التقرير العربي الكامل — كل نتيجة وتحتتها شرحها بالمصري
     وبيكتب FIND_PAGES و ART_NAME في GITHUB_ENV لو موجود.

الشروح بتتقرا من bot/explainers.json (مصدر واحد للحقيقة، والبوت بيستخدمه كمان).
الكود ده معالجة نصوص بس — مفيش أي تنفيذ لأدوات هجومية هنا.
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
EXPLAINERS_PATH = os.path.join(REPO_ROOT, 'bot', 'explainers.json')

ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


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


def grab_ffuf(body):
    return [l.strip()[:140] for l in body.splitlines() if re.match(r'^\d{3}\s+/', l.strip())]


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
                         ('gau', 'روابط أرشيفية جمعها gau من الأرشيف')):
        urls = []
        for l in subsec(sname).splitlines():
            u = l.strip()
            if u.startswith('http') and u not in urls:
                urls.append(u)
        if urls:
            res.append('%s: %d رابط فريد — أول %d بس في الرسالة والباقي في الملف الكامل:' % (label, len(urls), min(10, len(urls))))
            res += [u[:140] for u in urls[:10]]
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


GRABBERS = {
    'nmap': ('🔌 البورتات والخدمات المفتوحة (nmap):', grab_nmap),
    'nuclei': ('🎯 نتائج Nuclei:', grab_nuclei),
    'zap': ('🕷️ أهم تنبيهات ZAP:', grab_zap),
    'nikto': ('🔎 ملاحظات Nikto:', grab_nikto),
    'ffuf': ('🗂️ مسارات لقاها ffuf:', grab_ffuf),
    'testssl': ('🔐 ملاحظات TLS/SSL (testssl):', grab_testssl),
    'httpx': ('🌍 خدمات الويب الحية (httpx):', grab_httpx),
    'wpscan': ('🛡️ نتائج WPScan (ووردبريس):', grab_wpscan),
}


def build_findings(tool, domain, rep):
    """يبني قائمة النتائج (ترويسات + بنود) من التقرير الخام."""
    findings = []

    def add_findings(nm, body):
        if nm == 'recon':
            items = grab_recon(body, domain)
            if items:
                findings.append('🌐 نتائج الاستطلاع (recon):')
                findings.extend('- ' + i for i in items)
            return
        if nm not in GRABBERS:
            return
        header, fn = GRABBERS[nm]
        items = fn(body)
        if not items:
            return
        findings.append(header)
        findings.extend('- ' + i for i in items)  # extend مش += (الـ += جوه دالة بيوقع الملخص بـ UnboundLocalError)

    if tool == 'full':
        for nm, body in sec_split(rep, tool):
            add_findings(nm, body)
    else:
        add_findings(tool, rep)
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


def explainer_block(entry, indent=''):
    return [
        indent + 'يعني إيه؟ ' + entry['what'],
        indent + 'ممكن تتستغل إزاي (من حيث المبدأ)؟ ' + entry['exploit'],
        indent + 'الهاكر يوصل لإيه منها؟ ' + entry['impact'],
        indent + 'تتصلح إزاي؟ ' + entry['fix'],
    ]


def build_report_ar(tool, domain, rep, findings, counts):
    """التقرير العربي الكامل: كل نتيجة وتحتتها شرحها من محرك الشرح."""
    crit, high, med, low = counts
    r = []
    r.append('تقرير تقييم أمان %s على %s — بالعربي وبالمصري' % (tool, domain))
    r.append('النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d' % (crit, high, med, low))
    r.append('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
    r.append('')
    explained_ids = set()

    # (1) تنبيهات ZAP واحدة واحدة وشرح كل واحدة تحتها
    zap_body = ''
    if tool == 'zap':
        zap_body = rep
    elif tool == 'full':
        for nm, body in sec_split(rep, tool):
            if nm == 'zap':
                zap_body = body
    alerts = zap_alerts(zap_body) if zap_body else []
    if alerts:
        r.append('=== تنبيهات ZAP وشرح كل واحدة ===')
        for name, risk in alerts:
            r.append('')
            r.append('• %s (خطورة: %s)' % (name, risk))
            entry = match_explainer(name)
            if entry:
                explained_ids.add(entry['id'])
                r += explainer_block(entry)
            else:
                r.append('مفيش شرح جاهز للبند ده في محرك الشرح — راجع التقرير الفني الكامل.')
        r.append('')

    # (2) أي أنماط تانية معروفة ظهرت في التقرير كله ولسه متشرحتش
    others = []
    for entry in EXPLAINERS:
        if entry['id'] in explained_ids:
            continue
        for phrase in entry.get('match', []):
            if phrase.lower() in _norm(rep):
                others.append(entry)
                explained_ids.add(entry['id'])
                break
    if others:
        r.append('=== ملاحظات تانية ظهرت في الفحص وشرحها ===')
        for entry in others:
            r.append('')
            r.append('• ' + entry['title'])
            r += explainer_block(entry)
        r.append('')

    if not alerts and not others:
        r.append('مفيش أنماط معروفة ظهرت في الفحص ده عشان نشرحها — راجع التقرير الفني الكامل لأي تفاصيل تانية.')
        r.append('')

    # (3) ملخص النتائج نفسها زي ما هتظهر في الرسالة
    if findings:
        r.append('=== النتائج المستخرجة (نفس اللي في رسالة التيليجرام) ===')
        r += findings
    return '\n'.join(r) + '\n'


def main():
    tool = os.environ.get('TOOL', '')
    domain = os.environ.get('DOMAIN', '')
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
    counts = severity_counts(rep)
    crit, high, med, low = counts
    lines = len([l for l in rep.splitlines() if l.strip()])

    s = []
    s.append('خلص الفحص ✅')
    s.append('الأداة: %s | الدومين: %s' % (tool, domain))
    s.append('إجمالي أسطر التقرير: %d' % lines)
    s.append('النتائج حسب الخطورة: حرجة %d | عالية %d | متوسطة %d | منخفضة %d' % (crit, high, med, low))
    if crit or high:
        s.append('خد بالك: فيه نتائج خطيرة تستاهل تراجعها الأول في التقرير الكامل.')
    elif med or low:
        s.append('مفيش حاجة حرجة، بس فيه ملاحظات متوسطة ومنخفضة الأهمية في التقرير.')
    else:
        s.append('تمام: مفيش نتائج مسجلة بمستوى خطورة في الفحص ده.')
    if tool in ('ffuf', 'full'):
        s.append('ملحوظة ffuf: أي مسارات رجعت بنفس حجم صفحة الأساس (الـ fallback) اتعاملنا معاها كضوضاء واتشالت من النتائج.')

    findings = build_findings(tool, domain, rep)
    open('findings.txt', 'w', encoding='utf-8').write('\n'.join(findings) + ('\n' if findings else ''))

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

    open('report_ar.txt', 'w', encoding='utf-8').write(build_report_ar(tool, domain, rep, findings, counts))

    gh_env = os.environ.get('GITHUB_ENV')
    if gh_env:
        ts12 = time.strftime('%Y%m%d%H%M', time.gmtime())
        name = 'audit-%s-%s-C%dH%dM%dL%d' % (domain, ts12, crit, high, med, low)
        with open(gh_env, 'a', encoding='utf-8') as f:
            f.write('FIND_PAGES=%d\n' % pages)
            f.write('ART_NAME=%s\n' % name)
    if not os.path.exists('report.html'):
        import html as _h
        open('report.html', 'w', encoding='utf-8').write(
            '<html><body><pre>%s</pre></body></html>' % _h.escape(rep))
    return 0


if __name__ == '__main__':
    if len(sys.argv) >= 4 and sys.argv[1] == '--convert':
        convert_wpscan(sys.argv[2], sys.argv[3])
        sys.exit(0)
    sys.exit(main())
