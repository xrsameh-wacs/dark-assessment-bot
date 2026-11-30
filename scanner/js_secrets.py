#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
js_secrets.py — صيّاد أسرار الجافاسكربت (v56).

الاستخدام:
    python3 js_secrets.py check <domain> <out-status.txt>

بيزحف ملفات JavaScript العامة لنفس أصل دومين المالك
المعتمد (من وسوم script في الصفحات — حد أقصى 25 ملف
و512KB للملف) وبيشغّل مجموعة أنماط أسرار المشروع
(regex detector set) على كل ملف.

قاعدة الأسرار الدائمة مطبقة بحذافيرها: التقرير فيه
العدد + اسم الملف + نوع النمط + رقم السطر بس — قيمة
السر نفسها مش بتتطبع ولا بتتخزن في أي مكان إطلاقًا
(ولا حتى مقصوصة). الأنماط محافظة (مفاتيح موفّرين
معروفين بصيغها الصارمة + تعيينات عامة عالية الثقة)
عشان الإيجابيات الكاذبة تفضل قليلة، وكل نتيجة
«محتملة» محتاجة تحقق يدوي.
"""
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

UA = {'User-Agent': 'dark-assessment-jssecrets/1.0'}
TIMEOUT = 10
MAX_PAGES = 6
MAX_FILES = 25
MAX_FILE_BYTES = 512 * 1024

# أنماط الأسرار: (اسم النمط بالمصري, regex, خطورة)
PATTERNS = [
    ('مفتاح AWS Access Key', re.compile(r'AKIA[0-9A-Z]{16}'), 'عالية'),
    ('مفتاح Google API', re.compile(r'AIza[0-9A-Za-z_\-]{35}'), 'متوسطة'),
    ('توكن Slack', re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}'), 'عالية'),
    ('مفتاح Stripe حي', re.compile(r'sk_live_[0-9A-Za-z]{16,}'), 'عالية'),
    ('مفتاح خاص (PEM)', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), 'عالية'),
    ('توكن GitHub', re.compile(r'gh[pousr]_[0-9A-Za-z]{36,}'), 'عالية'),
    ('JWT مدمج في الكود', re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'), 'متوسطة'),
    ('رابط اتصال بقاعدة بيانات', re.compile(r'(?:mongodb(?:\+srv)?|postgres|mysql|redis)://[^\s"\']+'), 'عالية'),
    ('تعيين سر عام (api_key/secret/token = قيمة طويلة)',
     re.compile(r'(?i)(?:api[_-]?key|secret|passwd|password|auth[_-]?token)\s*[:=]\s*["\'][A-Za-z0-9_\-/+]{16,}["\']'), 'متوسطة'),
]
SEV_ORDER = {'عالية': 0, 'متوسطة': 1, 'منخفضة': 2, 'معلومات': 3}


def fetch(url, fetcher=None):
    """(الحالة, النص لحد MAX_FILE_BYTES) — النص بيُحلّل في
    الذاكرة بس ومش بيتحفظ في أي ملف."""
    if fetcher is not None:
        return fetcher(url)
    req = urllib.request.Request(url, headers=UA, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(MAX_FILE_BYTES).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(MAX_FILE_BYTES).decode('utf-8', 'replace')
        except Exception:
            return e.code, ''
    except Exception:
        return None, ''


def scan_text(text):
    """نتائج ملف واحد: [(نمط, خطورة, سطر)] — القيم بره
    النتائج تمامًا بتصميم الدالة (بتعدّ وبتحدد بس)."""
    out = []
    for name, pat, sev in PATTERNS:
        for m in pat.finditer(text):
            line = text.count('\n', 0, m.start()) + 1
            out.append((name, sev, line))
    return out


def run(domain, base='https://', fetcher=None):
    """(نتائج [(خطورة, ملف, نمط, سطر)], ميتا)."""
    root = base + domain + '/'
    pages = [root]
    js_urls = []
    pi = 0
    while pi < len(pages) and pi < MAX_PAGES:
        url = pages[pi]
        pi += 1
        st, text = fetch(url, fetcher)
        if st != 200:
            continue
        for src in re.findall(r'<script[^>]+src="([^"]+)"', text):
            u = urljoin(url, src)
            if urlparse(u).netloc == domain and u not in js_urls:
                js_urls.append(u)
        if url == root:
            for href in re.findall(r'href="([^"#]+)"', text)[:30]:
                u = urljoin(root, href)
                if urlparse(u).netloc == domain and u not in pages:
                    pages.append(u)
    findings = []
    scanned = 0
    for u in js_urls[:MAX_FILES]:
        st, text = fetch(u, fetcher)
        if st != 200 or not text:
            continue
        scanned += 1
        path = urlparse(u).path
        for name, sev, line in scan_text(text):
            findings.append((sev, path, name, line))
    return findings, {'files': scanned, 'found': len(js_urls)}


def render(domain, findings, meta):
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f[0], 9))
    L = ['🕵️ صيد أسرار الجافاسكربت على %s' % domain, '']
    L.append('اتفحص %d ملف JavaScript عام من نفس الأصل '
             '(اتلقى %d مرشح).' % (meta['files'], meta['found']))
    L.append('')
    if findings:
        L.append('⚠️ %d نمط سر محتمل — القيم مش معروضة إطلاقًا '
                 'حسب قاعدة الأسرار: الملف والنمط والسطر بس، '
                 'وراجع القيم بنفسك في الكود:' % len(findings))
        L.append('')
        for sev, path, name, line in findings:
            L.append('【%s】 %s — ملف %s — سطر %d' % (sev, name, path, line))
        L.append('')
        L.append('أي نمط حقيقي هنا = السر اتسرّب خلاص لأي زائر: '
                 'اعتبره محروق — بدّله فورًا من عند الموفّر، '
                 'وانقل الأسرار لمتغيرات بيئة على الخادم، '
                 'ومفاتيح الواجهة العامة لازم تكون مقيدة '
                 'بالنطاق/الأصل عند الموفّر.')
    else:
        L.append('النتيجة: مفيش أنماط أسرار معروفة في الملفات '
                 'اللي اتفحصت — ده عن الأنماط المعروفة والملفات '
                 'العامة بس، ومش ضمان خلو الكود كله.')
    L.append('')
    L.append('حدود الفحص: ملفات عامة لنفس الأصل بس لحد 25 ملف '
             'و512KB للملف، وأنماط محافظة — ومفيش أي قيمة سر '
             'بتتطبع أو بتتخزن في أي مرحلة.')
    return '\n'.join(L) + '\n'


def main(argv):
    if len(argv) == 4 and argv[1] == 'check':
        findings, meta = run(argv[2])
        with open(argv[3], 'w', encoding='utf-8') as f:
            f.write(render(argv[2], findings, meta))
        print('jssecrets done: %d patterns in %d files'
              % (len(findings), meta['files']))
        return 0
    print('usage: js_secrets.py check <domain> <out>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
