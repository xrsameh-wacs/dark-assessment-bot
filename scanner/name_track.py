#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
name_track.py — «مراقبة اسمي» (v31): تنبيهات بذِكر جديد علني
لاسم المالك نفسه (صيغ الاسم اللي بيبعتها بنفسه بس).

الاستخدام:
    python3 name_track.py register <names-target> <name-watch.json> <status.txt>
    python3 name_track.py check    <name-watch.json> <out-dir>
    python3 name_track.py status   <name-watch.json>

- register: بيستدعى من وظيفة namewatch في scan.yml لما المالك
  يدوس «📌 تأكيد + تتبّع الاسم». الهدف القانوني
  names:<صيغة>|<صيغة>|... (لحد 5 صيغ — الفاصل | لأنه مش بيظهر
  في الأسماء، وبيعدّي من تحقق الهدف في الـ workflow). التسجيل
  بيزرع خط الأساس فورًا: بيشغّل الفاحص على كل اسم وبيحفظ روابط
  الذِكر الحالي — فأول تشغيلة صامتة بالكامل (مفيش سيل تنبيهات
  عن ذِكر قديم)، والتنبيه بعد كده عن الجديد بس. لو مصدر فشل
  وقت الزرع، الاسم بيتحفظ «لسه متزرعش» وأول فحص أسبوعي ناجح
  بيزرعه بصمت (نفس الحماية من السيل).
- check: بيستدعى من workflow مجدول أسبوعي
  (namewatch-weekly.yml، الاتنين 06:51 UTC): بيعيد سؤال المصادر
  عن كل اسم، وبيكتب out/alerts.txt بالذِكر الجديد بس + 
  out/name-watch.json بخط الأساس المحدّث (اتحاد القديم والجديد
  — مقال خرج من نافذة النتائج ورجع مبيتكررش تنبيهه). مفيش
  جديد = ملف تنبيهات فاضي = صمت. فشل كل المصادر لاسم معيّن =
  أساس الاسم ده بيفضل زي ما هو بالحرف (مفيش «كله جديد» كاذب
  المرة الجاية).

المصادر (طبقة قابلة للتبديل — SOURCES):
- GDELT DOC 2.0 (أساسي): مجاني من غير مفتاح، أخبار الويب
  العالمية، بيرد JSON فيه url/title/domain/seendate. حدّه
  الموثق: طلب كل 5 ثواني — الفاحص بيفرض إيقاع 6 ثواني بين
  طلباته وبيعاود المحاولة عند 429. النافذة: آخر 3 شهور.
- DuckDuckGo Lite (اختياري best-effort): نتائج ويب عامة من
  غير مفتاح، لكنه بيحجب بيئات كتير بصفحة تحدّي — أي رد مش
  صفحة نتائج (202/تحدّي/حجب) بيتعامل كفشل مصدر صامت ومش
  بيأثر على GDELT أبدًا، وغيابه مش بيوقف التنبيهات.

حالة التحقق الحي (2026-11-29، موثقة في TESTS-V31.md): خادم
GDELT بيرد من بيئة البناء هنا لكن حدّ المعدل على IP الخروج
المشترك مخليه يرد 429 باستمرار، وDuckDuckGo Lite بيرد صفحة
تحدّي anti-bot — فالتحقق الحي الكامل من المحتوى مؤجل لأول
تشغيلة Actions (IP خروج جديد) وهي إثبات المصدر الموثق في
PUBLISH-V31.md. البارسات مختبرة على ردود حقيقية ملتقطة
(الرد الفاضي {} ونص الـ 429 وصفحة التحدي) + عينة ArtList
مبنية على مخطط GDELT الموثق ومعلّمة كده في التوثيق.

الخصوصية: الأسماء بتتحفظ في name-watch.json على برانش
intel-data بس (نفس نمط باقي المتابعات)، والفحص عن ذِكر علني
منشور في المصادر المسماة بس — مش ضمان تغطية الويب كله.
"""
import html as html_mod
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — expiry_track.py/nightwatch_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_NAMES = 5        # سقف صيغ الاسم — مكتوب في بطاقة /namewatch
MAX_ALERTS_PER_NAME = 10  # سقف الذِكر المعروض في تنبيه أسبوعي واحد لكل اسم
GDELT_URL = ('https://api.gdeltproject.org/api/v2/doc/doc'
             '?query=%s&mode=ArtList&format=json&maxrecords=50'
             '&timespan=3months&sort=datedesc')
GDELT_TIMEOUT = 40
GDELT_MIN_GAP = 6.0     # ثواني بين طلبات GDELT (حدّهم الموثق 5)
GDELT_429_BACKOFF = (15, 30)  # معاودتان عند 429 قبل إعلان الفشل
DDG_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
DDG_TIMEOUT = 25
_UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) '
                     'dark-assessment-bot name-watch (owner name monitoring)'}


# ------------------------------------------------------------ HTTP --
def _http_get(url, timeout, opener=None):
    """GET بسيط بيرجع (كود الحالة, نص الرد). opener بديل للاختبارات:
    دالة (url) → (status, text). أي استثناء شبكي بيترمي زي ما هو —
    المستدعي بيحوّله لفشل مصدر."""
    if opener is not None:
        return opener(url)
    req = urllib.request.Request(url, headers=_UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode('utf-8', 'replace')
        except Exception:
            return e.code, ''


# ------------------------------------------------------- مصدر GDELT --
_last_gdelt_ts = [0.0]


def _gdelt_pace(sleeper, clock):
    """فرض فجوة GDELT_MIN_GAP بين طلبات GDELT في نفس العملية."""
    now = clock()
    wait = GDELT_MIN_GAP - (now - _last_gdelt_ts[0])
    if wait > 0:
        sleeper(wait)
    _last_gdelt_ts[0] = clock()


def parse_gdelt(data):
    """تحويل رد GDELT DOC ArtList (JSON) لقائمة ذِكر موحدة.

    الحقول من مخطط GDELT الموثق: articles[] فيها url (إلزامي —
    اللي من غيره بيُتخطى)، title، domain، seendate بصيغة
    YYYYMMDDTHHMMSSZ بتتطبّع YYYY-MM-DD. الرد الفاضي {} (كده
    GDELT بيرد لما مفيش نتائج — رد حقيقي ملتقط) = قائمة فاضية.
    التكرار بنفس الرابط بيتلغي."""
    arts = []
    seen = set()
    if not isinstance(data, dict):
        return arts
    for a in data.get('articles') or []:
        if not isinstance(a, dict):
            continue
        url = (a.get('url') or '').strip()
        if not url or url in seen:
            continue
        seen.add(url)
        date = ''
        sd = str(a.get('seendate') or '')
        m = re.match(r'^(\d{4})(\d{2})(\d{2})T', sd)
        if m:
            date = '%s-%s-%s' % (m.group(1), m.group(2), m.group(3))
        arts.append({'url': url,
                     'title': (a.get('title') or '').strip(),
                     'domain': (a.get('domain') or '').strip(),
                     'date': date,
                     'source': 'gdelt'})
    return arts


def fetch_gdelt(name, opener=None, sleeper=None, clock=None):
    """سؤال GDELT عن اسم واحد → (قائمة ذِكر, 'ok'/'error').

    البحث بعبارة كاملة بين علامات تنصيص. 429 (حد المعدل) بيتعاد
    لحد مرتين بمهلات متصاعدة قبل إعلان الفشل — فشل صريح مش
    قائمة فاضية، عشان الأساس ميتزرعش/يتمسح على فشل مؤقت."""
    sleeper = sleeper or time.sleep
    clock = clock or time.monotonic
    q = urllib.parse.quote('"%s"' % name)
    url = GDELT_URL % q
    attempts = len(GDELT_429_BACKOFF) + 1
    for i in range(attempts):
        _gdelt_pace(sleeper, clock)
        try:
            status, body = _http_get(url, GDELT_TIMEOUT, opener)
        except Exception:
            return None, 'error'
        if status == 429 and i < attempts - 1:
            sleeper(GDELT_429_BACKOFF[i])
            continue
        if status != 200:
            return None, 'error'
        try:
            data = json.loads(body)
        except Exception:
            return None, 'error'
        return parse_gdelt(data), 'ok'
    return None, 'error'


# -------------------------------------------------- مصدر DuckDuckGo --
_DDG_LINK_RE = re.compile(
    r"<a[^>]+href=\"([^\"]+)\"[^>]*class='result-link'[^>]*>(.*?)</a>",
    re.S)
_DDG_CHALLENGE_MARKERS = ('anomaly', 'captcha', 'challenge-form')


def parse_ddg_lite(page):
    """استخراج نتائج DuckDuckGo Lite من صفحة نتائج حقيقية.

    روابط النتائج مغلفة في //duckduckgo.com/l/?uddg=<المشفر> —
    بيتفك التغليف للرابط الأصلي. صفحة التحدي (اللي DDG بيرد
    بيها على بيئات محجوبة — عينة حقيقية ملتقطة في الاختبارات)
    مفيهاش أي result-link فبترجع قائمة فاضية، والتمييز بين
    «تحدي» و«مفيش نتائج» بيتم في fetch من العلامات."""
    arts = []
    seen = set()
    for href, title in _DDG_LINK_RE.findall(page or ''):
        url = href
        if url.startswith('//'):
            url = 'https:' + url
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        if qs.get('uddg'):
            url = qs['uddg'][0]
        if not url.startswith(('http://', 'https://')) or url in seen:
            continue
        seen.add(url)
        title = html_mod.unescape(re.sub(r'<[^>]+>', '', title)).strip()
        arts.append({'url': url,
                     'title': title,
                     'domain': urllib.parse.urlparse(url).netloc,
                     'date': '',
                     'source': 'ddglite'})
    return arts


def fetch_ddg_lite(name, opener=None):
    """سؤال DuckDuckGo Lite عن اسم واحد → (قائمة ذِكر, 'ok'/'error').

    best-effort بصراحة: أي حالة مش 200، أو صفحة فيها علامات
    تحدّي anti-bot، = فشل مصدر ('error') — المستدعي بيكمل
    بـ GDELT لوحده ومبيوقفش حاجة."""
    q = urllib.parse.quote_plus('"%s"' % name)
    try:
        status, body = _http_get(DDG_URL % q, DDG_TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in _DDG_CHALLENGE_MARKERS):
        return None, 'error'
    return parse_ddg_lite(body), 'ok'


# طبقة المصادر القابلة للتبديل: (مفتاح, دالة الجلب الموحدة التوقيع)
def _fetch_gdelt_unified(name, opener=None):
    return fetch_gdelt(name, opener=opener)


def _fetch_ddg_unified(name, opener=None):
    return fetch_ddg_lite(name, opener=opener)


SOURCES = [('gdelt', _fetch_gdelt_unified),
           ('ddglite', _fetch_ddg_unified)]


def query_name(name, opener=None):
    """سؤال كل المصادر عن اسم واحد ودمج النتائج.

    بيرجع {'status': 'ok' لو مصدر واحد على الأقل رد بنجاح
    (حتى لو صفر نتائج) و 'error' لو كل المصادر فشلت،
    'articles': الذِكر مدمج وملغي التكرار بالرابط (الأسبقية
    لترتيب SOURCES — GDELT الأول لأنه الوحيد اللي معاه تاريخ)،
    'sources': حالة كل مصدر على حدة للتوثيق في رسالة التسجيل}."""
    merged = {}
    per_source = {}
    any_ok = False
    for key, fn in SOURCES:
        arts, st = fn(name, opener=opener)
        per_source[key] = st
        if st == 'ok':
            any_ok = True
            for a in arts or []:
                merged.setdefault(a['url'], a)
    return {'status': 'ok' if any_ok else 'error',
            'articles': list(merged.values()),
            'sources': per_source}


# ------------------------------------------------------ الهدف القانوني --
def _valid_name(n):
    return (isinstance(n, str) and 2 <= len(n) <= 80
            and not any(ord(c) < 32 or ord(c) == 127 for c in n))


def parse_target(target):
    """فك الهدف القانوني بتاع وظيفة namewatch.

    names:<صيغة>|<صيغة>|... من 1 لـ MAX_NAMES صيغة سليمة من
    غير تكرار (بترتيب الإرسال). أي صيغة تانية = None (الوظيفة
    بترفضها قبل ما توصل هنا — ده تحقق دفاعي تاني)."""
    t = (target or '').strip()
    if not t.startswith('names:'):
        return None
    names = [n.strip() for n in t[len('names:'):].split('|')]
    names = [n for n in names if n]
    if not names or len(names) > MAX_NAMES:
        return None
    if len(set(names)) != len(names):
        return None
    if any(not _valid_name(n) for n in names):
        return None
    return names


# -------------------------------------------------------------- الأوضاع --
def register(target, watch_path, status_path, fetcher=None):
    """تسجيل صيغ الاسم + زرع خط الأساس فورًا + كتابة حالة اللحظة.

    الزرع بيحفظ روابط الذِكر الحالي لكل اسم (فحص التسجيل نفسه)
    فمفيش تنبيهات عن ذِكر قديم أبدًا. اسم فشل سؤاله وقت الزرع
    بيتحفظ seeded=False: أول فحص أسبوعي ناجح هيزرعه بصمت بدل
    ما ينبّه عن كل اللي فات. التسجيل بيستبدل القائمة كلها
    (تاريخ since بيتحفظ للأسماء اللي كانت مسجلة). fetcher
    بديل للاختبارات: دالة (name) → قاموس query_name.
    بيرجع عدد الأسماء المسجلة."""
    names = parse_target(target)
    if names is None:
        raise ValueError('هدف مراقبة اسم غير صالح: %r' % (target,))
    query = fetcher or query_name
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = watch.get('watched') or {}
    watched = {}
    lines = ['🔤 اتسجلت مراقبة اسمك — خط الأساس اتزرع دلوقتي:']
    for n in names:
        res = query(n)
        prev = old.get(n) or {}
        if res['status'] == 'ok':
            urls = sorted({a['url'] for a in res['articles']})
            watched[n] = {'urls': urls, 'seeded': True,
                          'since': prev.get('since') or now,
                          'updated': now}
            lines.append('• %s — %d ذِكر علني حالي اتسجل كأساس '
                         '(مش هييجي تنبيه عنه)' % (n, len(urls)))
        else:
            watched[n] = {'urls': [], 'seeded': False,
                          'since': prev.get('since') or now,
                          'updated': now}
            lines.append('• %s — المصادر مردتش وقت التسجيل، '
                         'فالاسم ده هيتزرع بصمت في أول فحص '
                         'أسبوعي ناجح (من غير سيل تنبيهات)' % n)
    watch['watched'] = watched
    save_watch(watch_path, watch)
    lines.append('')
    lines.append('المتابعة أسبوعية (كل اتنين حوالي 06:51 UTC): '
                 'تنبيه بس لو ذِكر جديد ظهر لاسم من دول — '
                 'والصمت هو الطبيعي.')
    lines.append('المصادر: أخبار GDELT العالمية (أساسي) + '
                 'نتائج DuckDuckGo العامة (احتياطي best-effort '
                 'ممكن يتحجب). ده ذِكر علني منشور في المصادر '
                 'دي بس — مش ضمان تغطية الويب كله، والذِكر '
                 'الأقدم من 3 شهور بره نافذة المتابعة.')
    lines.append('أسماءك محفوظة في ملف المتابعة على برانش '
                 'intel-data الخاص بالريبو بس.')
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(names)


def _alert_lines(name, new_arts):
    """أسطر تنبيه ذِكر جديد لاسم واحد (بسقف العرض + عدّ الباقي)."""
    lines = ['🔤 ذِكر جديد لاسمك «%s»:' % name]
    for a in new_arts[:MAX_ALERTS_PER_NAME]:
        head = '• %s' % (a.get('title') or '(من غير عنوان)')
        meta = ' — '.join(x for x in (a.get('domain'), a.get('date')) if x)
        if meta:
            head += ' — %s' % meta
        lines.append(head)
        lines.append('  %s' % a['url'])
    rest = len(new_arts) - MAX_ALERTS_PER_NAME
    if rest > 0:
        lines.append('…وكمان %d ذِكر جديد تاني الأسبوع ده '
                     '(اتسجلوا في الأساس ومش هيتكرر تنبيههم)' % rest)
    lines.append('')
    return lines


def check(watch_path, out_dir, fetcher=None):
    """إعادة سؤال المصادر عن كل اسم وكتابة التنبيهات + الأساس المحدّث.

    بيرجع إجمالي الذِكر الجديد. alerts.txt فاضي لو مفيش جديد.
    اسم كل مصادره فشلت: أساسه بيفضل زي ما هو بالحرف. اسم لسه
    متزرعش: أول نجاح بيزرعه بصمت. الأساس بعد كل فحص ناجح =
    اتحاد القديم والجديد (مفيش تنبيه متكرر لذِكر راح ورجع)."""
    query = fetcher or query_name
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for name in sorted(watch['watched']):
        entry = watch['watched'][name]
        res = query(name)
        if res['status'] != 'ok':
            continue  # المصادر مردتش — الأساس زي ما هو، من غير تنبيه كاذب
        current = {}
        for a in res['articles']:
            current.setdefault(a['url'], a)
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        if not entry.get('seeded'):
            entry['urls'] = sorted(current)
            entry['seeded'] = True
            entry['updated'] = now
            continue  # زرع صامت — مفيش تنبيه عن الماضي أبدًا
        base = set(entry.get('urls') or [])
        new_arts = [a for u, a in current.items() if u not in base]
        if new_arts:
            new_total += len(new_arts)
            alerts.extend(_alert_lines(name, new_arts))
        entry['urls'] = sorted(base | set(current))
        entry['updated'] = now
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'name-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('name-track register: %d names watched' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('name-track check: %d new mentions' % n)
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        watch = load_watch(argv[2])
        print(json.dumps(
            {n: {'seeded': bool(e.get('seeded')),
                 'baseline': len(e.get('urls') or [])}
             for n, e in sorted((watch.get('watched') or {}).items())},
            ensure_ascii=False))
        return 0
    print('usage: name_track.py register <target> <watch.json> '
          '<status.txt> | check <watch.json> <out-dir> | '
          'status <watch.json>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
