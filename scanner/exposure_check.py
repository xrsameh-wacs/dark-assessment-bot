#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
exposure_check.py — النطاقات المتدلية والتعرض السحابي (v48).

الاستخدام:
    python3 exposure_check.py check <domain> <status.txt>

فحصين دفاعيين على دومين المالك المعتمد بس:
1. نطاقات فرعية متدلية (Dangling CNAME): بنجمع أسماء الدومين
   الفرعية من crt.sh، ولكل اسم بنقرا سجل CNAME العام من
   DNS-over-HTTPS. لو الـ CNAME بيشاور على خدمة خارجية
   معروفة قابلة للحجز (جدول بصمات خدمات مشهورة) والهدف
   نفسه مش بيحل في DNS (اتشال/انتهت خدمته) — ده نطاق
   متدلّي: أي حد يقدر يحجز الخدمة المهجورة ويستقبل ترافيك
   النطاق الفرعي ده باسم المالك. **كشف بس**: البوت عمره ما
   بيحجز ولا بيسجّل ولا بيدّعي أي خدمة — النتيجة تقرير
   بالخطر وطريقة الإصلاح.
2. تعرّض التخزين السحابي: بنشتق أسماء حاويات مرشحة من اسم
   الدومين وبنختبر وجودها/علانيتها عند AWS S3 وAzure Blob
   وGoogle Cloud Storage بطلبات HTTP عادية: بنقرا كود
   الحالة بس + أول بايتات قليلة للتأكد إن الرد قائمة عامة
   (listing) فعلًا. **مفيش تنزيل أي ملف من أي حاوية** —
   مجرد إن القائمة العامة شغالة هو النتيجة نفسها.

كل النتائج بتتكتب مشروحة بالمصري في status.txt مرتبة من
الأخطر، والوظيفة في scan.yml بتبعتها كرسالة.
"""
import json
import os
import re
import sys
import urllib.request

DOH_URL = 'https://dns.google/resolve?name=%s&type=%s'
UA = {'User-Agent': 'dark-assessment-bot exposure check (dangling CNAME + cloud storage)'}

# بصمات خدمات خارجية معروفة قابلة للحجز لو اتهجرت — الاسم
# اللي بيظهر في التقرير + لاحقة هدف الـ CNAME.
FINGERPRINTS = [
    ('github.io', 'GitHub Pages'),
    ('herokuapp.com', 'Heroku'),
    ('herokudns.com', 'Heroku'),
    ('s3.amazonaws.com', 'AWS S3'),
    ('s3-website', 'AWS S3 Website'),
    ('azurewebsites.net', 'Azure App Service'),
    ('cloudapp.net', 'Azure Cloud Services'),
    ('trafficmanager.net', 'Azure Traffic Manager'),
    ('blob.core.windows.net', 'Azure Blob Storage'),
    ('cloudfront.net', 'AWS CloudFront'),
    ('netlify.app', 'Netlify'),
    ('netlify.com', 'Netlify'),
    ('vercel.app', 'Vercel'),
    ('ghost.io', 'Ghost'),
    ('surge.sh', 'Surge'),
    ('bitbucket.io', 'Bitbucket Pages'),
    ('gitlab.io', 'GitLab Pages'),
    ('pantheonsite.io', 'Pantheon'),
    ('wpengine.com', 'WP Engine'),
    ('fastly.net', 'Fastly'),
    ('zendesk.com', 'Zendesk'),
    ('helpscoutdocs.com', 'Help Scout Docs'),
    ('statuspage.io', 'Statuspage'),
    ('uservoice.com', 'UserVoice'),
    ('freshdesk.com', 'Freshdesk'),
    ('myshopify.com', 'Shopify'),
    ('tumblr.com', 'Tumblr'),
    ('wordpress.com', 'WordPress.com'),
    ('unbouncepages.com', 'Unbounce'),
    ('hubspot.net', 'HubSpot'),
    ('squarespace.com', 'Squarespace'),
    ('readme.io', 'ReadMe'),
    ('webflow.io', 'Webflow'),
    ('framer.website', 'Framer'),
]

BUCKET_SUFFIXES = ['', '-backup', '-backups', '-assets', '-files',
                   '-media', '-static', '-data', '-uploads', '-public',
                   '-storage', '-images', '-docs', '-archive', '-dev']
AZURE_CONTAINERS = ['public', 'files', 'uploads', 'media', 'backup',
                    'data', 'assets', 'static', 'images', 'content']


def fetch_json(url, timeout=20, fetcher=None):
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=dict(UA, Accept='application/json'))
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def http_status(url, timeout=15, fetcher=None):
    """(كود الحالة, أول 2048 بايت من الجسم) — fetcher قابلة للحقن.

    بنقرا أول حتة صغيرة بس عشان نميّز «قائمة عامة» من غير ما
    ننزّل أي محتوى ملفات — القائمة نفسها هي الدليل."""
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(2048)
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(2048)
        except Exception:
            return e.code, b''
    except Exception:
        return None, b''


def doh(name, rtype, fetcher=None):
    """سجلات DNS عامة عبر DoH — بيرجع قائمة قيم أو None."""
    data = fetch_json(DOH_URL % (name, rtype), fetcher=fetcher)
    if not isinstance(data, dict):
        return None
    if data.get('Status') == 3:  # NXDOMAIN
        return []
    return [a.get('data', '').rstrip('.')
            for a in data.get('Answer') or [] if a.get('data')]


def crtsh_names(domain, fetcher=None):
    """أسماء فرعية من سجلات الشهادات العامة (نفس مصدر ASM)."""
    url = 'https://crt.sh/?q=%25.' + domain + '&output=json'
    try:
        if fetcher is not None:
            data = fetcher(url)
        else:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return set()
    names = set()
    for row in data or []:
        for name in str(row.get('name_value') or '').split('\n'):
            n = name.strip().lower().lstrip('*.')
            if n == domain or n.endswith('.' + domain):
                names.add(n)
    return names


def fingerprint_service(target):
    """اسم الخدمة لو هدف CNAME بيطابق بصمة معروفة — أو None."""
    t = (target or '').lower()
    for suffix, service in FINGERPRINTS:
        if t == suffix or t.endswith('.' + suffix) or suffix in t.split('.'):
            if t.endswith(suffix) or ('.' + suffix) in t:
                return service
    return None


def check_dangling(domain, doh_fetcher=None, crt_fetcher=None):
    """فحص النطاقات المتدلية. بيرجع (نتائج خطرة, ملاحظات)."""
    findings, notes = [], []
    names = {domain} | crtsh_names(domain, fetcher=crt_fetcher)
    for name in sorted(names):
        cnames = doh(name, 'CNAME', fetcher=doh_fetcher)
        if not cnames:
            continue
        for target in cnames:
            service = fingerprint_service(target)
            if not service:
                continue
            resolved = doh(target, 'A', fetcher=doh_fetcher)
            if resolved:
                notes.append('ℹ️ %s بيشاور على %s (%s) والخدمة شغالة '
                             'وبتحل عادي — مفيش تدلّي.' % (name, service, target))
            else:
                findings.append({
                    'severity': 3,
                    'title': '🚨 نطاق فرعي متدلّي: %s' % name,
                    'body': ('الـ CNAME بتاعه بيشاور على %s (%s) '
                             'والهدف ده مش بيحل في DNS — الخدمة '
                             'اتشالت أو انتهت واسمها لسه مربوط '
                             'بدومينك.\n'
                             'الخطر: أي حد يقدر يحجز نفس الخدمة '
                             'بنفس الاسم ويستقبل زوار %s ويتكلم '
                             'باسم دومينك (تصيّد/كوكيز/إيميلات '
                             'حسب الخدمة).\n'
                             'الإصلاح: يا إما احذف سجل CNAME بتاع '
                             '%s من DNS فورًا لو الخدمة مش شغالة، '
                             'يا إما ارجع فعّل الخدمة بنفس الاسم '
                             'عند %s. البوت كشف بس — محجزش ولا '
                             'سجّل أي حاجة.' % (service, target, name, name, service)),
                })
    return findings, notes


def bucket_candidates(domain):
    """أسماء حاويات مرشحة مشتقة من الدومين."""
    base = domain.split('.')[0]
    dotted = domain.replace('.', '-')
    names = []
    for stem in (base, dotted):
        for suf in BUCKET_SUFFIXES:
            n = (stem + suf).lower()
            if re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', n) and n not in names:
                names.append(n)
    return names


def is_listing(body, marker):
    return bool(body) and marker in body


def check_buckets(domain, fetcher=None):
    """فحص تعرّض التخزين السحابي. بيرجع (نتائج, ملاحظات).

    بنختبر: S3 (قائمة الحاوية)، GCS (قائمة الحاوية)، Azure
    (حاويات شائعة جوه حساب بنفس الاسم). 200 + علامة قائمة =
    تعرّض عام. 403 = الحاوية موجودة ومقفولة (ملاحظة بس).
    404/غيره = مش موجودة."""
    findings, notes = [], []
    for name in bucket_candidates(domain):
        code, body = http_status('https://%s.s3.amazonaws.com/' % name,
                                  fetcher=fetcher)
        if code == 200 and is_listing(body, b'ListBucketResult'):
            findings.append({
                'severity': 3,
                'title': '🚨 حاوية S3 عامة القائمة: %s' % name,
                'body': ('الحاوية دي على AWS S3 بترد بقائمة ملفات '
                         'عامة لأي حد من غير أي حساب — أي ملف '
                         'جواها يعتبر منشور للعالم.\n'
                         'الإصلاح: اقفل Public Access من إعدادات '
                         'الحاوية (Block Public Access) وراجع '
                         'سياسة الحاوية. البوت شاف القائمة بس — '
                         'منزّلش أي ملف.'),
            })
        elif code == 403:
            notes.append('ℹ️ حاوية S3 باسم %s موجودة بس مقفولة (403) '
                         '— مش تعرّض.' % name)
        code, body = http_status('https://storage.googleapis.com/%s' % name,
                                  fetcher=fetcher)
        if code == 200 and is_listing(body, b'ListBucketResult'):
            findings.append({
                'severity': 3,
                'title': '🚨 حاوية GCS عامة القائمة: %s' % name,
                'body': ('الحاوية دي على Google Cloud Storage '
                         'بترد بقائمة ملفات عامة لأي حد.\n'
                         'الإصلاح: شيل صلاحية allUsers من الحاوية '
                         'وفعّل Public Access Prevention. البوت '
                         'شاف القائمة بس — منزّلش أي ملف.'),
            })
        elif code == 403:
            notes.append('ℹ️ حاوية GCS باسم %s موجودة بس مقفولة '
                         '(403) — مش تعرّض.' % name)
        for cont in AZURE_CONTAINERS:
            code, body = http_status(
                'https://%s.blob.core.windows.net/%s?resttype=container&comp=list'
                % (name, cont), fetcher=fetcher)
            if code == 200 and is_listing(body, b'EnumerationResults'):
                findings.append({
                    'severity': 3,
                    'title': '🚨 حاوية Azure عامة القائمة: %s/%s' % (name, cont),
                    'body': ('حاوية %s في حساب Azure Blob باسم %s '
                             'بترد بقائمة ملفات عامة لأي حد.\n'
                             'الإصلاح: غيّر مستوى وصول الحاوية لـ '
                             'Private. البوت شاف القائمة بس — '
                             'منزّلش أي ملف.' % (cont, name)),
                })
                break
    return findings, notes


def build_status(domain, dangling, d_notes, buckets, b_notes):
    lines = ['🧭 فحص النطاقات المتدلية والتعرّض السحابي — %s' % domain, '']
    all_findings = sorted(dangling + buckets, key=lambda f: -f['severity'])
    if all_findings:
        lines.append('لقيت %d نتيجة خطرة:' % len(all_findings))
        for f in all_findings:
            lines.append('')
            lines.append(f['title'])
            lines.append(f['body'])
    else:
        lines.append('✅ مفيش نطاقات متدلية ولا حاويات سحابية عامة '
                     'اتلقت بالأسماء المرشحة اللي اتفحصت.')
    notes = d_notes + b_notes
    if notes:
        lines.append('')
        lines.append('ملاحظات (مش مخاطر):')
        lines += notes[:10]
    lines.append('')
    lines.append('النطاق الصادق: النطاقات الفرعية من سجلات الشهادات '
                 'العامة بس، وأسماء الحاويات مشتقة من اسم الدومين '
                 'بقائمة لاحقات شائعة — حاوية باسم مختلف تمامًا مش '
                 'هتظهر هنا.')
    return '\n'.join(lines) + '\n'


def check(domain, status_path, doh_fetcher=None, crt_fetcher=None,
          http_fetcher=None):
    dangling, d_notes = check_dangling(domain, doh_fetcher=doh_fetcher,
                                       crt_fetcher=crt_fetcher)
    buckets, b_notes = check_buckets(domain, fetcher=http_fetcher)
    with open(status_path, 'w', encoding='utf-8') as f:
        f.write(build_status(domain, dangling, d_notes, buckets, b_notes))
    return len(dangling) + len(buckets)


def main(argv):
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('exposure check: %d findings' % n)
        return 0
    print('usage: exposure_check.py check <domain> <status.txt>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
