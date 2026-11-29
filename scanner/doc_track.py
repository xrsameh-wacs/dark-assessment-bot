#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
doc_track.py — «رادار المستندات» (v37): تنبيهات بمستندات
علنية جديدة مفهرسة فيها اسم المالك نفسه أو إيميلاته أو
أرقامه (مستندات PDF/مكتبية على الويب العام وفهارس المستندات).

الاستخدام:
    python3 doc_track.py register <docs-target> <doc-watch.json> <status.txt>
    python3 doc_track.py check    <doc-watch.json> <out-dir>
    python3 doc_track.py status   <doc-watch.json>

- register: بيستدعى من وظيفة docwatch في scan.yml لما المالك
  يدوس «📌 تأكيد + تتبّع المستندات». الهدف القانوني
  docs:<دخلة>|<دخلة>|... وكل دخلة مسبوقة بنوعها: n: لصيغة
  اسم (لحد 5)، e: لإيميل (لحد 10)، p: لرقم دولي (لحد 10) —
  الفاصل | زي باقي المتابعات. التسجيل بيزرع خط الأساس فورًا:
  بيسأل المصادر عن كل معرّف وبيحفظ البيانات الوصفية للمستندات
  الحالية — فأول تشغيلة صامتة بالكامل، والتنبيه بعد كده عن
  الجديد بس. معرّف فشل سؤاله وقت الزرع بيتحفظ «لسه متزرعش»
  وأول فحص أسبوعي ناجح بيزرعه بصمت.
- check: بيستدعى من workflow مجدول أسبوعي (docwatch-weekly.yml،
  السبت 09:07 UTC): بيعيد سؤال المصادر عن كل معرّف، وبيكتب
  out/alerts.txt بالمستندات الجديدة بس + out/doc-watch.json
  بخط الأساس المحدّث (اتحاد القديم والجديد — مستند خرج من
  نتائج البحث ورجع مبيتكررش تنبيهه). مفيش جديد = ملف تنبيهات
  فاضي = صمت. فشل كل المصادر لمعرّف معيّن = أساس المعرّف ده
  بيفضل زي ما هو بالحرف.

قاعدة صارمة (قلب الخاصية — نفس قاعدة v35): الملف ده عمره ما
بيفتح أو بينزّل محتوى أي مستند — الطلبات الصادرة لنقط بحث
الفهارس بس، واللي بيتحفظ وبيتبعت في التنبيهات هو بيانات
وصفية فقط: العنوان والمصدر والرابط والتاريخ وأنهي معرّف
طابق. التنبيه فيه الرابط بس — المالك يفتحه بنفسه لو عايز.

المصادر (طبقة قابلة للتبديل — SOURCES):
- archive.org ‏advancedsearch (أساسي — متوثق حي): واجهة
  بحث فهرس مكتبة الإنترنت الموثقة، مجانية من غير مفتاح،
  وبترد JSON فيه response.docs[] (identifier/title/publicdate)
  وresponse.numFound. البحث بصيغة الاسم/المعرّف بين علامات
  تنصيص ومقصور على mediatype:texts (مستندات نصية)، مرتب
  بالأحدث نشرًا. نطاق صادق: ده بحث في فهرس البيانات الوصفية
  بتاع archive.org (العناوين والأوصاف والبيانات الببليوغرافية
  اللي الفهرس مخزنها عن المستند) — مش بحث في نص كل مستندات
  الويب. الرابط القانوني للمستند: archive.org/details/<id>.
- DuckDuckGo Lite (اختياري best-effort): بحث
  filetype:pdf "<المعرّف>" — بيلاقي مستندات الويب المفهرسة
  في نتائج البحث العامة، وبتتفلتر على امتدادات المستندات
  بس (pdf/doc/docx/xls/xlsx/ppt/pptx/odt/rtf/txt). بيتحجب
  بصفحة تحدّي في بيئات كتير (فشل صامت مش بيأثر على
  archive.org). الرابط بيتحفظ زي ما هو — المستند نفسه مش
  بيتفتح أبدًا.
- أرقام الهواتف بتتسأل بصيغتين: الدولية الكاملة (+...) ومن
  غير + (أرقام بس) — لأن المستندات غالبًا بتكتب الرقم من
  غير +.

إلغاء التكرار (درس v32): هوية المستند = رابط قانوني مطبّع
(حروف صغيرة للمضيف، شيل www. والمنفذ الافتراضي والشرطة
المايلة الأخيرة والـ fragment) + مفتاح عنوان مطبّع (العنوان
بحروف صغيرة ومن غير علامات ترقيم + التاريخ) — فالمستند
الواحد اللي يظهر برابطين مختلفين أو من مصدرين مبيتنبّهش
عنه مرتين.

مصادر اتفحصت واترفضت بصراحة (موثقة في TESTS-V37.md، مفيش
ليها أي كود عميل هنا):
- Google Books API: رد حي 429 «Quota exceeded» — الحصة
  من غير مفتاح مشتركة ومستنفدة دائمًا عمليًا، فالوصول
  الفعلي محتاج مفتاح = «مش مفعّلة».
- Common Crawl ‏CDX: فهرس روابط بنمط URL بس — مفيش بحث
  في محتوى المستندات أصلًا (البحث النصي عندهم عبر Athena/
  S3 المدفوع)، واستعلام النطاق الواسع رد حي 504.
- بحث Bing على الويب: رد حي 200 لكن صفحة هيكل JS — صفر
  روابط نتائج قابلة للتحليل في الـ HTML.
- Scribd: رد حي 200 بحائط captcha/bot — صفر روابط مستندات.
- SlideShare: رد حي 308 تحويل (البحث اتنقل/محتاج دخول).

حالة التحقق الحي (2026-11-29، موثقة في TESTS-V37.md):
archive.org ‏advancedsearch متوثق حي من بيئة البناء هنا
(200 + JSON حقيقي محفوظ في tests/samples بما فيه استعلام
بصيغة إيميل) — فباسره مختبر على رد حقيقي ملتقط. DuckDuckGo
Lite بيرد صفحة تحدّي 202 هنا (عينة حقيقية من v31)، فباسر
نتائج المستندات مختبر على عينة مبنية على مخططه الموثق
ومعلّمة كده — ونفس وضع DDG في v31/v35: أول تشغيلة Actions
بتأكد سلوكه الحي.

الخصوصية: المعرّفات بتتحفظ في doc-watch.json على برانش
intel-data بس، والفحص عن ظهور علني في الفهارس المسماة بس —
مش ضمان تغطية الويب كله، وظهور معرّف في مستند مش إثبات إن
صاحبه عمل حاجة غلط (غالبًا مستندات قديمة أو قوائم متداولة).
"""
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)
import name_track  # noqa: E402  (إعادة استخدام HTTP وبارسر/جلب DuckDuckGo Lite ومدقق الاسم)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — name_track.py/paste_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_NAMES = 5        # سقوف المعرّفات — مكتوبة في بطاقة /docwatch
MAX_EMAILS = 10
MAX_PHONES = 10
MAX_ALERTS_PER_ID = 10  # سقف المستندات المعروضة في تنبيه أسبوعي لكل معرّف
EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')
PHONE_RE = re.compile(r'^\+[0-9]{7,15}$')
ARCHIVE_URL = ('https://archive.org/advancedsearch.php?q=%s'
               '&fl%%5B%%5D=identifier&fl%%5B%%5D=title'
               '&fl%%5B%%5D=publicdate'
               '&sort%%5B%%5D=publicdate+desc&rows=50&output=json')
ARCHIVE_ITEM_URL = 'https://archive.org/details/%s'
ARCHIVE_TIMEOUT = 40
ARCHIVE_MIN_GAP = 1.0   # ثواني بين طلبات archive.org (أدب الاستخدام)
DDG_DOC_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
DDG_TIMEOUT = 25
# امتدادات المستندات المقبولة من نتائج البحث العامة
DOC_EXTS = ('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt',
            '.pptx', '.odt', '.rtf', '.txt', '.epub')


# ------------------------------------------------------------ HTTP --
def _http_get(url, timeout, opener=None):
    """GET بسيط بيرجع (كود الحالة, نص الرد) — نفس عقد name_track.
    opener بديل للاختبارات: دالة (url) → (status, text)."""
    return name_track._http_get(url, timeout, opener)


# --------------------------------------------------- تطبيع الهوية --
def canon_url(url):
    """تطبيع رابط لهوية المستند (درس v32): مضيف بحروف صغيرة
    من غير www. ولا المنفذ الافتراضي، مسار من غير شرطة مايلة
    أخيرة، من غير fragment ولا معاملات تتبع معروفة."""
    try:
        p = urllib.parse.urlparse((url or '').strip())
    except Exception:
        return (url or '').strip().lower()
    scheme = (p.scheme or 'https').lower()
    host = (p.hostname or '').lower()
    if host.startswith('www.'):
        host = host[4:]
    port = p.port
    if port and not ((scheme == 'http' and port == 80)
                     or (scheme == 'https' and port == 443)):
        host = '%s:%d' % (host, port)
    path = p.path or ''
    if len(path) > 1 and path.endswith('/'):
        path = path.rstrip('/')
    qs = [(k, v) for k, v in urllib.parse.parse_qsl(p.query)
          if not k.lower().startswith('utm_')
          and k.lower() not in ('fbclid', 'gclid', 'ref')]
    return urllib.parse.urlunparse(
        (scheme, host, path, '', urllib.parse.urlencode(qs), ''))


def _norm_title(title):
    """تطبيع عنوان لمفتاح المقارنة: حروف صغيرة، كل ما ليس
    حرفًا/رقمًا (عربي ولاتيني) بيبقى مسافة، ومسافات مضغوطة."""
    t = re.sub(r'[^\w]+', ' ', (title or '').lower(), flags=re.UNICODE)
    return ' '.join(t.split())


def item_keys(item):
    """مفاتيح هوية مستند واحد: رابطه القانوني + مفتاح عنوانه
    المطبّع مع تاريخه (لو العنوان له معنى — 8 حروف على الأقل).
    المقارنة بأي مفتاح مشترك = نفس المستند."""
    keys = {'url:' + canon_url(item.get('url') or '')}
    nt = _norm_title(item.get('title'))
    if len(nt) >= 8:
        keys.add('title:%s|%s' % (nt, item.get('date') or ''))
    return keys


def _dedupe(items):
    """إلغاء تكرار قائمة مستندات بمفاتيح الهوية (أول ظهور بيكسب)."""
    out, seen = [], set()
    for it in items:
        ks = item_keys(it)
        if ks & seen:
            continue
        seen |= ks
        out.append(it)
    return out


# ------------------------------------------------- مصدر archive.org --
_last_archive_ts = [0.0]


def _archive_pace(sleeper, clock):
    """فرض فجوة ARCHIVE_MIN_GAP بين طلبات archive.org."""
    now = clock()
    wait = ARCHIVE_MIN_GAP - (now - _last_archive_ts[0])
    if wait > 0:
        sleeper(wait)
    _last_archive_ts[0] = clock()


def parse_archive(data):
    """تحويل رد archive.org ‏advancedsearch (JSON) لقائمة
    مستندات موحدة.

    المخطط الموثق (ومتثبت حي بعينة حقيقية محفوظة): كائن فيه
    response.docs[] وكل مستند فيه identifier (إلزامي — اللي
    من غيره بيُتخطى) وtitle وpublicdate بصيغة ISO
    ('2020-03-10T03:20:21Z') بيتطبّع 'YYYY-MM-DD'. الرابط
    القانوني بيتبني من الـ identifier على /details/ —
    بيتحفظ كرابط بس ومش بيتفتح أبدًا. رد مش قاموس أو
    response/docs مش بالشكل ده = None (فشل مصدر، مش قائمة
    فاضية)."""
    if not isinstance(data, dict):
        return None
    resp = data.get('response')
    if not isinstance(resp, dict) or not isinstance(resp.get('docs'), list):
        return None
    out = []
    seen = set()
    for d in resp['docs']:
        if not isinstance(d, dict):
            continue
        ident = str(d.get('identifier') or '').strip()
        if not ident or ident in seen:
            continue
        seen.add(ident)
        date = ''
        m = re.match(r'^(\d{4}-\d{2}-\d{2})', str(d.get('publicdate') or ''))
        if m:
            date = m.group(1)
        out.append({'id': ident,
                    'title': (str(d.get('title') or '')).strip(),
                    'url': ARCHIVE_ITEM_URL % ident,
                    'source': 'archive.org',
                    'date': date})
    return out


def fetch_archive(query, opener=None, sleeper=None, clock=None):
    """سؤال archive.org عن استعلام واحد → (قائمة مستندات,
    'ok'/'error').

    البحث بعبارة كاملة بين علامات تنصيص ومقصور على
    mediatype:texts. أي حالة مش 200، أو JSON فاسد، أو مخطط
    مش سليم = فشل صريح — فشل مش قائمة فاضية، عشان الأساس
    ميتزرعش/يتمسح على فشل مؤقت."""
    sleeper = sleeper or time.sleep
    clock = clock or time.monotonic
    q = urllib.parse.quote('"%s" AND mediatype:texts' % query)
    _archive_pace(sleeper, clock)
    try:
        status, body = _http_get(ARCHIVE_URL % q, ARCHIVE_TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    try:
        data = json.loads(body)
    except Exception:
        return None, 'error'
    docs = parse_archive(data)
    if docs is None:
        return None, 'error'
    return docs, 'ok'


# ------------------------------------------- مصدر DuckDuckGo (مستندات) --
def parse_ddg_docs(page):
    """استخراج مستندات الويب من صفحة نتائج DuckDuckGo Lite.

    بيستخدم بارسر name_track العام وبعدين بيفلتر: مسار الرابط
    لازم ينتهي بامتداد مستند معروف (pdf/doc/...). الرابط
    بيتحفظ زي ما هو — المستند نفسه مش بيتفتح أبدًا."""
    out = []
    for a in name_track.parse_ddg_lite(page):
        url = a['url']
        path = urllib.parse.urlparse(url).path.lower()
        if not path.endswith(DOC_EXTS):
            continue
        out.append({'id': canon_url(url),
                    'title': a.get('title') or '',
                    'url': url,
                    'source': 'ddgdocs',
                    'date': ''})
    return _dedupe(out)


def fetch_ddg_docs(query, opener=None):
    """سؤال DuckDuckGo Lite بـ filetype:pdf عن استعلام واحد
    → (قائمة مستندات, 'ok'/'error').

    best-effort بصراحة: أي حالة مش 200 أو صفحة تحدّي anti-bot
    (نفس علامات name_track) = فشل مصدر صامت — المستدعي بيكمل
    بـ archive.org لوحده."""
    q = urllib.parse.quote_plus('filetype:pdf "%s"' % query)
    try:
        status, body = _http_get(DDG_DOC_URL % q, DDG_TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in name_track._DDG_CHALLENGE_MARKERS):
        return None, 'error'
    return parse_ddg_docs(body), 'ok'


# طبقة المصادر القابلة للتبديل: (مفتاح, دالة جلب بتوقيع (query, opener))
SOURCES = [('archive', fetch_archive),
           ('ddgdocs', fetch_ddg_docs)]


def _query_variants(kind, value):
    """صيغ السؤال عن معرّف: الاسم/الإيميل زي ما هما؛ الرقم
    بصيغته الدولية وبأرقامه بس (المستندات غالبًا من غير +)."""
    if kind == 'phone':
        return [value, value[1:]]
    return [value]


def query_identifier(entry, opener=None):
    """سؤال كل المصادر عن معرّف واحد (بكل صيغ السؤال) ودمج النتائج.

    entry قاموس {'kind', 'value', 'key'} من parse_target.
    بيرجع {'status': 'ok' لو مصدر واحد على الأقل رد بنجاح
    (حتى لو صفر مستندات) و'error' لو كل المصادر فشلت لكل
    الصيغ، 'docs': المستندات مدمجة وملغي تكرارها بمفاتيح
    الهوية (الأسبقية لترتيب SOURCES)، 'sources': حالة كل
    مصدر على حدة}. مصدر بيتحسب 'ok' لو أي صيغة سؤال ردت
    بنجاح."""
    merged = []
    per_source = {}
    any_ok = False
    for key, fn in SOURCES:
        src_ok = False
        for q in _query_variants(entry['kind'], entry['value']):
            docs, st = fn(q, opener=opener)
            if st == 'ok':
                src_ok = True
                merged.extend(docs or [])
        per_source[key] = 'ok' if src_ok else 'error'
        any_ok = any_ok or src_ok
    return {'status': 'ok' if any_ok else 'error',
            'docs': _dedupe(merged),
            'sources': per_source}


# ------------------------------------------------------ الهدف القانوني --
def _valid_name(n):
    """نفس مدقق أسماء v31 بالحرف (إعادة استخدام حقيقي)."""
    return name_track._valid_name(n)


def parse_target(target):
    """فك الهدف القانوني بتاع وظيفة docwatch.

    docs:<دخلة>|<دخلة>|... وكل دخلة <حرف نوع>:<قيمة> —
    n: اسم (مدقق v31)، e: إيميل (بيتطبّع حروف صغيرة)،
    p: رقم دولي. من غير تكرار بعد التطبيع، لحد MAX_NAMES
    أسماء وMAX_EMAILS إيميلات وMAX_PHONES أرقام. بيرجع قائمة
    قواميس {'kind', 'value', 'key'} بترتيب الإرسال — أو None
    لأي صيغة تانية (الوظيفة بترفضها قبل ما توصل هنا — ده
    تحقق دفاعي تاني)."""
    t = (target or '').strip()
    if not t.startswith('docs:'):
        return None
    parts = [p.strip() for p in t[len('docs:'):].split('|')]
    parts = [p for p in parts if p]
    if not parts:
        return None
    entries = []
    seen = set()
    counts = {'name': 0, 'email': 0, 'phone': 0}
    for p in parts:
        if len(p) < 3 or p[1] != ':' or p[0] not in 'nep':
            return None
        kind = {'n': 'name', 'e': 'email', 'p': 'phone'}[p[0]]
        v = p[2:].strip()
        if kind == 'email':
            if not EMAIL_RE.match(v):
                return None
            v = v.lower()
        elif kind == 'phone':
            if not PHONE_RE.match(v):
                return None
        else:
            if not _valid_name(v):
                return None
        key = '%s:%s' % (p[0], v)
        if key in seen:
            return None  # تكرار (بعد التطبيع) — هدف مش نظيف
        seen.add(key)
        counts[kind] += 1
        entries.append({'kind': kind, 'value': v, 'key': key})
    if (counts['name'] > MAX_NAMES or counts['email'] > MAX_EMAILS
            or counts['phone'] > MAX_PHONES):
        return None
    return entries


# -------------------------------------------------------------- الأوضاع --
def _item_sort_key(item):
    return canon_url(item.get('url') or '')


def register(target, watch_path, status_path, fetcher=None):
    """تسجيل المعرّفات + زرع خط الأساس فورًا + كتابة حالة اللحظة.

    الزرع بيحفظ البيانات الوصفية لمستندات كل معرّف الحالية
    (فحص التسجيل نفسه) فمفيش تنبيهات عن مستندات قديمة أبدًا.
    معرّف فشل سؤاله وقت الزرع بيتحفظ seeded=False: أول فحص
    أسبوعي ناجح هيزرعه بصمت. التسجيل بيستبدل القائمة كلها
    (تاريخ since بيتحفظ للمعرّفات اللي كانت مسجلة). fetcher
    بديل للاختبارات: دالة (entry) → قاموس query_identifier.
    بيرجع عدد المعرّفات المسجلة."""
    entries = parse_target(target)
    if entries is None:
        raise ValueError('هدف رادار مستندات غير صالح: %r' % (target,))
    query = fetcher or query_identifier
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = watch.get('watched') or {}
    watched = {}
    lines = ['📄 اتسجل رادار المستندات — خط الأساس اتزرع دلوقتي:']
    for e in entries:
        res = query(e)
        prev = old.get(e['key']) or {}
        if res['status'] == 'ok':
            items = sorted(res['docs'], key=_item_sort_key)
            watched[e['key']] = {'items': items, 'seeded': True,
                                 'since': prev.get('since') or now,
                                 'updated': now}
            lines.append('• %s — %d مستند علني حالي اتسجل '
                         'كأساس (مش هييجي تنبيه عنه)'
                         % (e['value'], len(items)))
        else:
            watched[e['key']] = {'items': [], 'seeded': False,
                                 'since': prev.get('since') or now,
                                 'updated': now}
            lines.append('• %s — المصادر مردتش وقت التسجيل، '
                         'فالمعرّف ده هيتزرع بصمت في أول فحص '
                         'أسبوعي ناجح (من غير سيل تنبيهات)' % e['value'])
    watch['watched'] = watched
    save_watch(watch_path, watch)
    lines.append('')
    lines.append('المتابعة أسبوعية (كل سبت حوالي 09:07 UTC): '
                 'تنبيه بس لو مستند جديد مفهرس ظهر فيه معرّف '
                 'من دول — والصمت هو الطبيعي.')
    lines.append('المصادر: فهرس مستندات archive.org العلني '
                 '(أساسي — مجاني من غير مفتاح ومتوثق) + '
                 'مستندات الويب المفهرسة في نتائج DuckDuckGo '
                 'العامة (احتياطي best-effort ممكن يتحجب). '
                 'Google Books «مش مفعّلة» (حصتها من غير مفتاح '
                 'مستنفدة)، وCommon Crawl وBing وScribd ملهمش '
                 'بحث محتوى مجاني قابل للاستخدام. نطاق صادق: '
                 'ظهور في الفهارس دي بس — مش ضمان تغطية الويب '
                 'كله، وفهرس archive.org بيبحث في بيانات '
                 'المستندات الوصفية مش في نص كل مستند.')
    lines.append('⚠️ ظهور معرّفك في مستند مش إثبات إنك عملت '
                 'حاجة غلط — غالبًا مستندات قديمة أو قوائم '
                 'متداولة. والبوت عمره ما بيفتح محتوى '
                 'المستندات ولا بينزّله: التنبيه فيه العنوان '
                 'والمصدر والتاريخ والرابط بس، وانت تفتح '
                 'الرابط بنفسك لو عايز تراجع.')
    lines.append('معرّفاتك محفوظة في ملف المتابعة على برانش '
                 'intel-data الخاص بالريبو بس.')
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(entries)


def _alert_lines(entry, new_items):
    """أسطر تنبيه مستندات جديدة لمعرّف واحد (بسقف + عدّ الباقي)."""
    lines = ['📄 مستند جديد مفهرس ظهر فيه %s:' % entry['value']]
    for d in new_items[:MAX_ALERTS_PER_ID]:
        head = '• %s' % (d.get('title') or '(من غير عنوان)')
        meta = ' — '.join(x for x in (d.get('source'), d.get('date')) if x)
        if meta:
            head += ' — %s' % meta
        lines.append(head)
        lines.append('  %s' % d['url'])
    rest = len(new_items) - MAX_ALERTS_PER_ID
    if rest > 0:
        lines.append('…وكمان %d مستند جديد تاني الأسبوع ده '
                     '(اتسجلوا في الأساس ومش هيتكرر تنبيههم)' % rest)
    lines.append('الظهور في مستند مش إثبات غلط — راجع الرابط '
                 'بنفسك (البوت مبيفتحش محتوى المستندات أبدًا)، '
                 'ولو المستند فيه بياناتك الحساسة اطلب إزالته '
                 'من مصدره.')
    lines.append('')
    return lines


def _entry_of(key):
    """إعادة بناء قاموس الدخلة من مفتاح المتابعة القانوني."""
    kind = {'n': 'name', 'e': 'email', 'p': 'phone'}[key[0]]
    return {'kind': kind, 'value': key[2:], 'key': key}


def check(watch_path, out_dir, fetcher=None):
    """إعادة سؤال المصادر عن كل معرّف وكتابة التنبيهات + الأساس المحدّث.

    بيرجع إجمالي المستندات الجديدة. alerts.txt فاضي لو مفيش
    جديد. معرّف كل مصادره فشلت: أساسه بيفضل زي ما هو بالحرف.
    معرّف لسه متزرعش: أول نجاح بيزرعه بصمت. الأساس بعد كل
    فحص ناجح = اتحاد القديم والجديد بمفاتيح الهوية (مفيش
    تنبيه متكرر لمستند راح ورجع، ولا لنفس المستند برابط
    تاني أو بعنوان مطابق من مصدر تاني)."""
    query = fetcher or query_identifier
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for key in sorted(watch['watched']):
        entry = _entry_of(key)
        slot = watch['watched'][key]
        res = query(entry)
        if res['status'] != 'ok':
            continue  # المصادر مردتش — الأساس زي ما هو، من غير تنبيه كاذب
        current = _dedupe(res['docs'])
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        if not slot.get('seeded'):
            slot['items'] = sorted(current, key=_item_sort_key)
            slot['seeded'] = True
            slot['updated'] = now
            continue  # زرع صامت — مفيش تنبيه عن الماضي أبدًا
        base_items = slot.get('items') or []
        base_keys = set()
        for it in base_items:
            base_keys |= item_keys(it)
        new_items = [d for d in current
                     if not (item_keys(d) & base_keys)]
        if new_items:
            new_total += len(new_items)
            alerts.extend(_alert_lines(entry, new_items))
        slot['items'] = sorted(_dedupe(base_items + current),
                               key=_item_sort_key)
        slot['updated'] = now
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'doc-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('doc-track register: %d identifiers watched' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('doc-track check: %d new documents' % n)
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        watch = load_watch(argv[2])
        print(json.dumps(
            {k: {'seeded': bool(e.get('seeded')),
                 'baseline': len(e.get('items') or [])}
             for k, e in sorted((watch.get('watched') or {}).items())},
            ensure_ascii=False))
        return 0
    print('usage: doc_track.py register <target> <watch.json> '
          '<status.txt> | check <watch.json> <out-dir> | '
          'status <watch.json>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
