# -*- coding: utf-8 -*-
"""مطابقة إصدار → CVE (v78 — ذكاء الأولويات جوه الفحص الشامل).

بيقرأ أقسام البصمات اللي الفحص الشامل جمعها أصلًا (httpx/recon/
cmseek/nmap)، بيستخرج منتجات بإصدارات معروفة (nginx 1.18.0،
Apache 2.4.49، PHP 7.4.3، OpenSSH 8.2، WordPress 6.4.2، IIS 10.0)،
وبيسأل NVD (نفس مسار v47/cve_track — parse_nvd_page وmatches_version
بيُعاد استخدامهم) عن ثغرات وصفها بيذكر الإصدار ده بالحرف.

الأمانة: المطابقة وصفية (وصف NVD بيذكر الإصدار) — مش إثبات إن
النسخة المركّبة متأثرة فعلًا (توزيعات لينكس بترقّع من غير ما
تغيّر رقم الإصدار)، فالنتائج بتتصنف «محتملة» دايمًا وبتتوسم
كده في السطر نفسه. أولوية KEV/EPSS بتتلحق تلقائيًا بعدين في
summarize.enrich_structured لأن معرّف الـ CVE موجود في سطر
الدليل نفسه.

الاستخدام: version_cve.py <fingerprints.txt> <out.txt>
سطور المخرجات: VERSCVE <product> <version> — <CVE> [<band>]
(CVSS <score> من NVD) — مطابقة وصف NVD، محتاجة تحقق يدوي
أو سطر حالة VERSCVE مفيش... بيتصفى من النتائج.
"""
import json
import re
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, '.')
try:
    import cve_track
except Exception:  # pragma: no cover
    cve_track = None

NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
_UA = {'User-Agent': 'dark-assessment-bot/version-cve'}
MAX_PRODUCTS = 6
MAX_PER_PRODUCT = 5

# (نمط البصمة, اسم المنتج المعروض, كلمة بحث NVD)
PRODUCTS = [
    (r'\bnginx[/ ](\d+\.\d+(?:\.\d+)?)', 'nginx', 'nginx'),
    (r'\bApache[/ ](\d+\.\d+(?:\.\d+)?)', 'Apache HTTP Server',
     'Apache HTTP Server'),
    (r'\bPHP[/ ](\d+\.\d+(?:\.\d+)?)', 'PHP', 'PHP'),
    (r'\bOpenSSH[_ ](\d+\.\d+)', 'OpenSSH', 'OpenSSH'),
    (r'\bWordPress (\d+\.\d+(?:\.\d+)?)', 'WordPress', 'WordPress'),
    (r'\bMicrosoft-IIS[/ ](\d+\.\d+)', 'Microsoft IIS',
     'Microsoft IIS'),
]


def extract_products(text):
    """منتجات × إصدارات من نص البصمات — أول ظهور لكل منتج."""
    out = []
    seen = set()
    for pat, label, kw in PRODUCTS:
        m = re.search(pat, text or '', re.I)
        if m and label not in seen:
            seen.add(label)
            out.append((label, m.group(1), kw))
    return out[:MAX_PRODUCTS]


def _band(score):
    if score is None:
        return 'info'
    if score >= 9.0:
        return 'critical'
    if score >= 7.0:
        return 'high'
    if score >= 4.0:
        return 'medium'
    if score > 0:
        return 'low'
    return 'info'


def query_product(keyword, version, fetcher=None):
    """ثغرات NVD اللي وصفها بيذكر الإصدار — مرتبة بالأخطر.
    fetcher(url) -> dict (قابل للحقن في الاختبارات)."""
    if cve_track is None:
        return []
    url = NVD_URL + '?' + urllib.parse.urlencode(
        {'keywordSearch': keyword, 'resultsPerPage': 50})
    try:
        if fetcher is not None:
            data = fetcher(url)
        else:
            req = urllib.request.Request(url, headers=_UA)
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.loads(r.read().decode('utf-8', 'replace'))
    except Exception:
        return []
    entries = [e for e in cve_track.parse_nvd_page(data)
               if cve_track.matches_version(e, version)]
    entries.sort(key=lambda e: -(e['score'] or 0))
    return entries[:MAX_PER_PRODUCT]


def build_lines(text, fetcher=None):
    lines = []
    for label, version, kw in extract_products(text):
        for e in query_product(kw, version, fetcher=fetcher):
            score = e['score']
            lines.append(
                'VERSCVE %s %s — %s [%s] (CVSS %s من NVD) — '
                'مطابقة وصف NVD للإصدار المكتشف، محتاجة تحقق يدوي'
                % (label, version, e['id'], _band(score),
                   ('%.1f' % score) if score is not None else '—'))
    if not lines:
        lines.append('VERSCVE مفيش مطابقات إصدار/ثغرات من NVD '
                     'للبصمات المكتشفة')
    return lines


def main(argv):
    if len(argv) != 3:
        print('usage: version_cve.py <fingerprints.txt> <out.txt>')
        return 2
    try:
        text = open(argv[1], encoding='utf-8', errors='replace').read()
    except Exception:
        text = ''
    with open(argv[2], 'w', encoding='utf-8') as f:
        f.write('\n'.join(build_lines(text)) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
