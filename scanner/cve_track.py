#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cve_track.py — تنبيهات ثغرات تقنيات المالك (v24).

الاستخدام:
    python3 cve_track.py register-target <target> <stack-watch.json> <status.txt>
    python3 cve_track.py check           <stack-watch.json> <out-dir>

- register-target: بيستدعى من وظيفة stack في scan.yml لما المالك
  يدوس «📌 تأكيد + تتبّع الثغرات» في /stack: الهدف بصيغته القانونية
  track:slug@version,slug@version,... (المنتجات مستخرجة في البوت من
  نتائج آخر فحص موقع). بيسجّل المنتجات في ملف المتابعة
  stack-watch.json اللي عايش على برانش intel-data (نفس نمط
  leak-watch.json — قراءة/كتابة الملف بدوال leak_track نفسها)،
  وبيزرع خط الأساس: استطلاع NVD فوري لكل منتج بيحفظ معرّفات
  الثغرات المستحقة للتنبيه في نافذة آخر 8 أيام، فأول فحص مجدول
  مش هيغرق المالك بثغرات هو شافها ضمنيًا وقت التسجيل. منتج فشل
  زرع أساسه (NVD مردش) بيتسجل seeded=False وأول فحص ناجح ليه
  بيزرع بصمت من غير تنبيهات. وبيكتب status.txt بحالة التسجيل
  عشان الـ workflow يبعتها للمالك.
- check: بيستدعى من workflow مجدول يومي (cvewatch.yml): بيعيد
  استطلاع NVD لكل منتج متابَع، وبيكتب out/alerts.txt بالثغرات
  الجديدة المستحقة بس (معرّفات مكانتش في خط الأساس) و
  out/stack-watch.json بخط الأساس المحدّث — والـ workflow بيبعت
  التنبيه وبيحفظ الملف الجديد. مفيش جديد = ملف تنبيهات فاضي =
  صمت. فشل NVD لمنتج = المنتج بيتخطّى الدورة دي وأساسه بيفضل
  زي ما هو بالحرف (مفيش مسح = مفيش فيضان «جديد» كاذب الدورة
  اللي بعدها).

قاعدة الاستحقاق (موثقة وصارمة): الثغرة بتتنبّه لو درجة CVSS
بتاعتها ≥ 7 (عالية فأعلى) أو لو المنتج ليه إصدار متتبَّع ووصف
الثغرة في NVD بيذكر الإصدار ده بالحرف (مطابقة إصدار تقريبية —
best-effort). المطابقة بالكلمات المفتاحية heuristic بطبيعتها:
نتائج NVD لـ keywordSearch فيها إيجابيات كاذبة (إضافات وقوالب
ومنتجات تانية بتذكر اسم المنتج)، فكل تنبيه بيتصاغ «راجعها».

حدود NVD من غير مفتاح (اتحقّق منها حيًا 2026-11-29 — الأدلة في
TESTS-V24.md): السقف المنشور 5 طلبات كل 30 ثانية، فالاستطلاع
بينام 7 ثواني بين كل طلب والتاني، وعدد المنتجات المتتبَّعة
سقفه 12 — تشغيلة يومية كاملة ≤ 12 منتج × صفحات قليلة بتنام
بينهم بتخلص في دقايق وبتفضل جوه الحد المسموح.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — expiry_track.py / lookalike_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
WINDOW_DAYS = 8          # نافذة النشر/التعديل اللي بنبص فيها
MIN_SCORE = 7.0          # عتبة الاستحقاق بالدرجة (عالية فأعلى)
REQUEST_GAP = 7          # نوم بين طلبات NVD (الحد: 5 طلبات/30 ثانية)
MAX_PRODUCTS = 12        # سقف المنتجات المتتبَّعة (حد المعدل)
MAX_PAGES = 5            # سقف صفحات NVD لكل منتج في الاستطلاع
PAGE_SIZE = 200
MAX_KNOWN_IDS = 2000     # سقف معرّفات الأساس لكل منتج (الأحدث يفضل)
_UA = {'User-Agent': 'dark-assessment-bot cve-watch (owner asset monitoring)'}

# كتالوج المنتجات: slug → (الاسم المعروض, كلمة NVD المفتاحية).
# الـ slug هو نفس اللي البوت بيطلّعه في الهدف القانوني (bot.py
# STACK_CATALOG) — الجدول هنا مرجع الـ scanner الموازي، وأي تعديل
# لازم يتعمل في الاتنين مع بعض.
CATALOG = {
    'wordpress': ('WordPress', 'WordPress'),
    'woocommerce': ('WooCommerce', 'WooCommerce'),
    'joomla': ('Joomla', 'Joomla'),
    'drupal': ('Drupal', 'Drupal'),
    'magento': ('Magento', 'Magento'),
    'prestashop': ('PrestaShop', 'PrestaShop'),
    'opencart': ('OpenCart', 'OpenCart'),
    'ghost': ('Ghost', 'Ghost CMS'),
    'nginx': ('nginx', 'nginx'),
    'apache': ('Apache HTTP Server', 'Apache HTTP Server'),
    'tomcat': ('Apache Tomcat', 'Apache Tomcat'),
    'microsoft-iis': ('Microsoft IIS', 'Microsoft IIS'),
    'litespeed': ('LiteSpeed', 'LiteSpeed'),
    'caddy': ('Caddy', 'Caddy Server'),
    'php': ('PHP', 'PHP'),
    'nodejs': ('Node.js', 'Node.js'),
    'aspnet': ('ASP.NET', 'ASP.NET'),
    'laravel': ('Laravel', 'Laravel'),
    'django': ('Django', 'Django'),
    'ruby-on-rails': ('Ruby on Rails', 'Ruby on Rails'),
    'openssl': ('OpenSSL', 'OpenSSL'),
    'mysql': ('MySQL', 'MySQL'),
    'mariadb': ('MariaDB', 'MariaDB'),
    'postgresql': ('PostgreSQL', 'PostgreSQL'),
    'cpanel': ('cPanel', 'cPanel'),
    'plesk': ('Plesk', 'Plesk'),
    'jquery': ('jQuery', 'jQuery'),
    'bootstrap': ('Bootstrap', 'Bootstrap'),
}

_TARGET_RE = re.compile(
    r'^track:([a-z0-9][a-z0-9.+-]*(?:@[0-9][0-9a-z.+-]*)?'
    r'(?:,[a-z0-9][a-z0-9.+-]*(?:@[0-9][0-9a-z.+-]*)?){0,11})$')


def parse_target(target):
    """فك الهدف القانوني track:slug@version,... لقائمة منتجات.

    بيرجع [{'slug','name','keyword','version'}] أو None لو الصيغة
    مش سليمة أو فيه slug مش في الكتالوج (الرفض الكلي أأمن من
    تسجيل جزئي صامت)."""
    m = _TARGET_RE.match((target or '').strip())
    if not m:
        return None
    out, seen = [], set()
    for part in m.group(1).split(','):
        slug, _, ver = part.partition('@')
        if slug not in CATALOG or slug in seen:
            return None
        seen.add(slug)
        name, keyword = CATALOG[slug]
        out.append({'slug': slug, 'name': name, 'keyword': keyword,
                    'version': ver or None})
    return out or None


# ------------------------------------------------------------ NVD ------
def _nvd_params(keyword, start, end, start_index=0):
    fmt = '%Y-%m-%dT%H:%M:%S.000'
    return {'keywordSearch': keyword,
            'lastModStartDate': start.strftime(fmt),
            'lastModEndDate': end.strftime(fmt),
            'resultsPerPage': PAGE_SIZE, 'startIndex': start_index}


def _fetch_page(params, opener=None):
    url = NVD_URL + '?' + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=_UA)
    op = opener or urllib.request.urlopen
    with op(req, timeout=40) as r:
        return json.loads(r.read().decode('utf-8', 'replace'))


def cve_score(entry):
    """أحسن درجة CVSS متاحة لمدخل NVD (v3.1 ← v3.0 ← v4.0 ← v2)
    أو None لو NVD لسه محطّش درجة — مفيش درجة بتتخترع."""
    metrics = (entry or {}).get('metrics') or {}
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40',
                'cvssMetricV2'):
        lst = metrics.get(key) or []
        if lst:
            try:
                return float(lst[0]['cvssData']['baseScore'])
            except (KeyError, TypeError, ValueError):
                continue
    return None


def score_band(score):
    """شريط الخطورة بالمصري لدرجة CVSS."""
    if score is None:
        return 'من غير درجة لسه'
    if score >= 9.0:
        return 'حرجة'
    if score >= 7.0:
        return 'عالية'
    if score >= 4.0:
        return 'متوسطة'
    if score > 0:
        return 'منخفضة'
    return 'معلوماتية'


def parse_nvd_page(data):
    """تحويل صفحة رد NVD لقائمة ثغرات مبسطة:
    [{'id','published','modified','score','description'}]."""
    out = []
    for v in (data or {}).get('vulnerabilities') or []:
        c = v.get('cve') or {}
        desc = ''
        for d in c.get('descriptions') or []:
            if d.get('lang') == 'en' and d.get('value'):
                desc = d['value']
                break
        if not desc and c.get('descriptions'):
            desc = c['descriptions'][0].get('value') or ''
        out.append({'id': c.get('id') or '',
                    'published': (c.get('published') or '')[:10],
                    'modified': (c.get('lastModified') or '')[:10],
                    'score': cve_score(c),
                    'description': re.sub(r'\s+', ' ', desc).strip()})
    return [e for e in out if e['id']]


def _in_window(entry, start, end):
    """الثغرة جوه نافذة آخر WINDOW_DAYS يوم؟ (نشر أو تعديل — NVD
    بيبعت التواريخ ISO فنقارن أول 10 حروف)."""
    lo = start.strftime('%Y-%m-%d')
    hi = end.strftime('%Y-%m-%d')
    return (lo <= (entry.get('published') or '') <= hi
            or lo <= (entry.get('modified') or '') <= hi)


def matches_version(entry, version):
    """الوصف بيذكر إصدار المنتج المتتبَّع بالحرف؟ مطابقة حدود كلمة
    عشان 6.4 متطابقش 6.44 — تقريبية (best-effort) وموثقة كده."""
    if not version:
        return False
    desc = entry.get('description') or ''
    return re.search(r'(?<![0-9.])' + re.escape(version) + r'(?![0-9])',
                     desc) is not None


def alert_worthy(entry, version):
    """قاعدة الاستحقاق: درجة ≥ 7، أو ذكر الإصدار المتتبَّع في الوصف."""
    if entry.get('score') is not None and entry['score'] >= MIN_SCORE:
        return True
    return matches_version(entry, version)


def fetch_product(keyword, fetcher=None, sleeper=None, now=None):
    """استطلاع NVD لمنتج واحد في نافذة آخر 8 أيام (نشر/تعديل).

    fetcher بديل للاختبارات: دالة (params) → قاموس رد NVD.
    بيرجع (قائمة الثغرات المستحقة-الشكل الكامل قبل الاستحقاق, True)
    أو (None, False) عند فشل أي صفحة — الفشل الكلي للمنتج أأمن من
    نتيجة جزئية تتفسر كـ «مفيش جديد». النوم بين الصفحات بيحصل
    جوه، وبين المنتجات في المستدعي."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=WINDOW_DAYS)
    entries, index, total = [], 0, None
    pages = 0
    while pages < MAX_PAGES:
        params = _nvd_params(keyword, start, now, index)
        try:
            if fetcher is not None:
                data = fetcher(params)
            else:
                data = _fetch_page(params)
        except Exception:
            return None, False
        if not isinstance(data, dict):
            return None, False
        if total is None:
            total = data.get('totalResults') or 0
        page = parse_nvd_page(data)
        entries.extend(page)
        pages += 1
        index += PAGE_SIZE
        if index >= (total or 0) or not page:
            break
        if sleeper is not None:
            sleeper(REQUEST_GAP)
    entries = [e for e in entries if _in_window(e, start, now)]
    # إزالة تكرار عبر الصفحات (نفس المعرّف ممكن يظهر مرتين نظريًا)
    seen, out = set(), []
    for e in entries:
        if e['id'] not in seen:
            seen.add(e['id'])
            out.append(e)
    return out, True


# ---------------------------------------------------------- الصياغة ----
def _one_line(desc, n=160):
    """سطر واحد من الوصف: أول جملة مختصرة عند حد قريب."""
    t = (desc or '').strip()
    if len(t) <= n:
        return t
    cut = t.rfind('. ', 0, n)
    if cut < n // 2:
        cut = n
    return t[:cut].rstrip() + '…'


def alert_lines(product, new_entries):
    """أسطر تنبيه منتج واحد بصيغة شرح v18 المختصرة: المعرّف +
    الدرجة والشريط + سطر «دي إيه» + رابط NVD."""
    name = product.get('name') or product.get('slug') or ''
    ver = product.get('version')
    head = '• %s%s:' % (name, ' %s' % ver if ver else '')
    lines = [head]
    for e in new_entries:
        s = e.get('score')
        lines.append('🛡️ %s — الدرجة: %s (%s)'
                     % (e['id'],
                        ('%.1f/10' % s) if s is not None else 'مش متاحة',
                        score_band(s)))
        if matches_version(e, ver):
            lines.append('   ↳ الوصف بيذكر إصدارك %s بالحرف — دي '
                         'أقرب ما تكون لثغرة بتأثر عليك فعلًا.' % ver)
        lines.append('   %s' % _one_line(e.get('description')))
        lines.append('   🔗 https://nvd.nist.gov/vuln/detail/%s' % e['id'])
    return lines


# ------------------------------------------------------------- الأوضاع --
def register_target(target, watch_path, status_path, fetcher=None,
                      sleeper=None):
    """تسجيل منتجات الهدف + زرع خط الأساس باستطلاع فوري.

    بيرجع (عدد المنتجات المسجلة, عدد اللي اتزرع أساسها). منتج فشل
    زرعه بيتسجل seeded=False (أول check ناجح هيزرع بصمت). إعادة
    التسجيل لنفس الـ slug بتحدّث الاسم/الكلمة/الإصدار وبتحتفظ
    بالأساس القديم لو الزرع الجديد فشل."""
    products = parse_target(target)
    if products is None:
        raise ValueError('هدف stack مش سليم الصيغة')
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    lines = ['🛡️ اتسجل تتبّع ثغرات تقنياتك — تنبيه يومي بالجديد '
             'الخطير بس:']
    seeded = 0
    for i, p in enumerate(products):
        if i and sleeper is not None:
            sleeper(REQUEST_GAP)
        old = watch['watched'].get(p['slug']) or {}
        entries, ok = fetch_product(p['keyword'], fetcher=fetcher,
                                    sleeper=sleeper)
        entry = {'name': p['name'], 'keyword': p['keyword'],
                 'version': p['version'],
                 'since': old.get('since') or now, 'updated': now}
        if ok:
            worthy = [e for e in entries
                      if alert_worthy(e, p['version'])]
            entry['known_ids'] = sorted({e['id'] for e in worthy})
            entry['seeded'] = True
            seeded += 1
            lines.append('• %s%s — الأساس: %d ثغرة مستحقة في آخر '
                         '%d أيام (مش هيتنبّه عنها تاني)'
                         % (p['name'],
                            ' %s' % p['version'] if p['version'] else '',
                            len(entry['known_ids']), WINDOW_DAYS))
        else:
            entry['known_ids'] = old.get('known_ids') or []
            entry['seeded'] = bool(old.get('seeded'))
            lines.append('• %s%s — اتسجل، بس NVD مردش وقت الزرع: '
                         'الأساس هيتزرع بصمت في أول فحص ناجح'
                         % (p['name'],
                            ' %s' % p['version'] if p['version'] else ''))
        watch['watched'][p['slug']] = entry
    lines.append('')
    lines.append('المتابعة يومية: تنبيه بس لو ثغرة جديدة درجة '
                 'خطورتها 7 أو أعلى، أو وصفها بيذكر إصدارك بالحرف. '
                 'المطابقة بالكلمات المفتاحية تقريبية — التنبيه '
                 'بيقولك «راجعها» مش «إنت مصاب».')
    save_watch(watch_path, watch)
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(products), seeded


def check(watch_path, out_dir, fetcher=None, sleeper=None):
    """إعادة استطلاع المتابَعين وكتابة التنبيهات + الأساس المحدّث.

    بيرجع عدد الثغرات الجديدة اللي اتنبّه عنها. alerts.txt بيبقى
    فاضي لو مفيش جديد (الـ workflow بيبعت بس لو الملف فيه محتوى).
    فشل منتج = أساسه زي ما هو بالحرف ومفيش تنبيه عنه الدورة دي."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    slugs = sorted(watch['watched'])
    for i, slug in enumerate(slugs):
        if i and sleeper is not None:
            sleeper(REQUEST_GAP)
        entry = watch['watched'][slug]
        entries, ok = fetch_product(entry.get('keyword') or slug,
                                    fetcher=fetcher, sleeper=sleeper)
        if not ok:
            continue  # NVD مردش — الأساس زي ما هو، من غير تنبيه كاذب
        worthy = [e for e in entries
                  if alert_worthy(e, entry.get('version'))]
        cur_ids = {e['id'] for e in worthy}
        if not entry.get('seeded'):
            # أول استطلاع ناجح بعد تسجيل فشل زرعه: زرع صامت
            entry['known_ids'] = sorted(cur_ids)
            entry['seeded'] = True
            entry['updated'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                             time.gmtime())
            continue
        base = set(entry.get('known_ids') or [])
        new = [e for e in worthy if e['id'] not in base]
        if new:
            new_total += len(new)
            if not alerts:
                alerts.append('🚨 ثغرات جديدة في تقنياتك — راجعها:')
            alerts.extend(alert_lines(entry, new))
            alerts.append('')
        merged = sorted(base | cur_ids)
        entry['known_ids'] = merged[-MAX_KNOWN_IDS:]
        entry['updated'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                         time.gmtime())
    if alerts:
        alerts.append('تنبيه: المطابقة بالكلمات المفتاحية في NVD '
                      'تقريبية — ممكن ثغرة تكون بتاعة إضافة أو منتج '
                      'تاني بيذكر نفس الاسم. افتح رابط كل ثغرة '
                      'واتأكد إنها بتأثر على منتجك وإصدارك فعلًا '
                      'قبل أي تصرف.')
    with open(os.path.join(out_dir, 'alerts.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'stack-watch.json'), watch)
    return new_total


def main(argv):
    sleep = time.sleep
    if len(argv) == 5 and argv[1] == 'register-target':
        try:
            n, seeded = register_target(argv[2], argv[3], argv[4],
                                        sleeper=sleep)
        except ValueError as e:
            print('cve-track register-target: %s' % e, file=sys.stderr)
            return 2
        print('cve-track register: %d products watched, %d seeded'
              % (n, seeded))
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3], sleeper=sleep)
        print('cve-track check: %d new CVEs' % n)
        return 0
    print('usage: cve_track.py register-target <target> <watch.json> '
          '<status.txt> | check <watch.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
