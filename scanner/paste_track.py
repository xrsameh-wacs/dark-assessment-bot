#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
paste_track.py — «رادار اللصقات» (v35): تنبيهات بظهور إيميلات/
أرقام المالك نفسه في لصقات علنية جديدة (Pastebin وأشباهها).

الاستخدام:
    python3 paste_track.py register <ids-target> <paste-watch.json> <status.txt>
    python3 paste_track.py check    <paste-watch.json> <out-dir>
    python3 paste_track.py status   <paste-watch.json>

- register: بيستدعى من وظيفة pastewatch في scan.yml لما المالك
  يدوس «📌 تأكيد + تتبّع اللصقات». الهدف القانوني
  ids:<معرّف>|<معرّف>|... (إيميلات و/أو أرقام دولية — لحد 10
  إيميلات و10 أرقام؛ الفاصل | زي باقي المتابعات). التسجيل بيزرع
  خط الأساس فورًا: بيسأل المصادر عن كل معرّف وبيحفظ بيانات
  اللصقات الحالية الوصفية — فأول تشغيلة صامتة بالكامل، والتنبيه
  بعد كده عن الجديد بس. معرّف فشل سؤاله وقت الزرع بيتحفظ
  «لسه متزرعش» وأول فحص أسبوعي ناجح بيزرعه بصمت.
- check: بيستدعى من workflow مجدول أسبوعي (pastewatch-weekly.yml،
  الخميس 08:43 UTC): بيعيد سؤال المصادر عن كل معرّف، وبيكتب
  out/alerts.txt باللصقات الجديدة بس + out/paste-watch.json
  بخط الأساس المحدّث (اتحاد القديم والجديد — لصقة خرجت من
  نتائج البحث ورجعت مبيتكررش تنبيهها). مفيش جديد = ملف
  تنبيهات فاضي = صمت. فشل كل المصادر لمعرّف معيّن = أساس
  المعرّف ده بيفضل زي ما هو بالحرف.

قاعدة صارمة (قلب الخاصية): الملف ده عمره ما بيفتح أو بينزّل
محتوى أي لصقة — مفيش أي طلب لروابط اللصقات نفسها ولا لنقطة
الـ dump بتاعة psbdmp. اللي بيتحفظ وبيتبعت في التنبيهات هو
بيانات وصفية بس: معرّف اللصقة ورابطها ومصدرها وتاريخها وأنهي
معرّف طابقها. التنبيه فيه الرابط بس — المالك يفتحه بنفسه لو
عايز يراجع.

المصادر (طبقة قابلة للتبديل — SOURCES):
- psbdmp (أساسي): فهرس لصقات Pastebin العلنية (Pastebin Dump
  Monitor) — مجاني من غير مفتاح. البحث الموثق:
  GET /api/v3/search/<استعلام> وبيرد JSON فيه count وقائمة
  data[] فيها id لكل لصقة (وadded تاريخ إضافتها للفهرس
  اختياريًا). عند 404 على مسار v3 بيتعاد مرة على المسار
  الموثق الأقدم /api/search/<استعلام> بنفس المخطط. أي رد مش
  200 أو JSON مش سليم = فشل مصدر صريح — مش «صفر لصقات».
- DuckDuckGo Lite (اختياري best-effort): بحث
  site:pastebin.com "<المعرّف>" — بيلاقي لصقات Pastebin
  المفهرسة في نتائج الويب العامة. بيتحجب بصفحة تحدّي في
  بيئات كتير (فشل صامت مش بيأثر على psbdmp). الروابط اللي
  بترجع بتتفلتر على pastebin.com بس وبتتحفظ كرابط — الصفحة
  نفسها مش بتتفتح أبدًا.
- أرقام الهواتف بتتسأل بصيغتين: الدولية الكاملة (+...) ومن
  غير + (أرقام بس) — لأن اللصقات غالبًا بتكتب الرقم من غير +.

مصادر اتفحصت واترفضت بصراحة (موثقة في TESTS-V35.md، مفيش
ليها أي كود عميل هنا):
- Pastebin Scraping API: رد حي 403 «IP DOES NOT HAVE ACCESS»
  — محتاج حساب PRO مدفوع + IP في القائمة البيضاء.
- بحث Pastebin نفسه على الويب: رد حي 302 لحائط تسجيل دخول —
  البحث محتاج حساب.
- أرشيف Pastebin العام: قائمة أحدث لصقات بس (مش بحث)،
  واستخدامه كان هيتطلب تنزيل محتوى لصقات الغير — مرفوض
  بتصميم الخاصية دي أصلًا.
- HIBP pasteaccount: مفتاح مدفوع (نفس حالة «مش مفعّلة»
  المعتمدة من v12).

حالة التحقق الحي (2026-11-29، موثقة في TESTS-V35.md):
psbdmp.ws غير قابل للوصول من بيئة البناء هنا أصلًا (وسيط
الخروج بيقطع الاتصال — HTTP 000 على الجذر ومساري الواجهة)،
فالباسر مبني على المخطط الموثق (مصادر توثيق مستقلة متفقة:
count + data[].id) والعينات مبنية على المخطط ومعلّمة كده،
وأول تشغيلة Actions هي إثبات المصدر الموثق في PUBLISH-V35.md
— نفس وضع GDELT في v31 بالظبط. ردود Pastebin الحية (403 و
302) ملتقطة حقيقية ومحفوظة في tests/samples.

الخصوصية: المعرّفات بتتحفظ في paste-watch.json على برانش
intel-data بس، والفحص عن ظهور علني في المصادر المسماة بس —
مش ضمان تغطية الويب كله، وظهور معرّف في لصقة مش إثبات إن
صاحبه عمل حاجة غلط (غالبًا بيانات قديمة متداولة).
"""
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)
import name_track  # noqa: E402  (إعادة استخدام بارسر/جلب DuckDuckGo Lite)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — name_track.py/expiry_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_EMAILS = 10      # سقف الإيميلات — مكتوب في بطاقة /pastewatch
MAX_PHONES = 10      # سقف الأرقام — مكتوب في بطاقة /pastewatch
MAX_ALERTS_PER_ID = 10  # سقف اللصقات المعروضة في تنبيه أسبوعي لكل معرّف
EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')
PHONE_RE = re.compile(r'^\+[0-9]{7,15}$')
PSBDMP_V3_URL = 'https://psbdmp.ws/api/v3/search/%s'
PSBDMP_V2_URL = 'https://psbdmp.ws/api/search/%s'
PSBDMP_DUMP_URL = 'https://psbdmp.ws/dump/%s'
PSBDMP_TIMEOUT = 40
PSBDMP_MIN_GAP = 2.0    # ثواني بين طلبات psbdmp (أدب الاستخدام)
DDG_PASTE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
DDG_TIMEOUT = 25


# ------------------------------------------------------------ HTTP --
def _http_get(url, timeout, opener=None):
    """GET بسيط بيرجع (كود الحالة, نص الرد) — نفس عقد name_track.
    opener بديل للاختبارات: دالة (url) → (status, text)."""
    return name_track._http_get(url, timeout, opener)


# ------------------------------------------------------- مصدر psbdmp --
_last_psbdmp_ts = [0.0]


def _psbdmp_pace(sleeper, clock):
    """فرض فجوة PSBDMP_MIN_GAP بين طلبات psbdmp في نفس العملية."""
    now = clock()
    wait = PSBDMP_MIN_GAP - (now - _last_psbdmp_ts[0])
    if wait > 0:
        sleeper(wait)
    _last_psbdmp_ts[0] = clock()


def parse_psbdmp(data):
    """تحويل رد بحث psbdmp (JSON) لقائمة لصقات موحدة.

    المخطط الموثق: كائن فيه data[] وكل عنصر فيه id (إلزامي —
    اللي من غيره بيُتخطى) وadded اختياري بصيغة
    'YYYY-MM-DD HH:MM:SS' بيتطبّع 'YYYY-MM-DD'. الرابط
    بيتبني من الـ id على مسار العرض الموثق /dump/<id> —
    بيتحفظ كرابط بس ومش بيتفتح أبدًا. التكرار بنفس الـ id
    بيتلغي. رد مش قاموس أو data مش قائمة = None (فشل مصدر،
    مش قائمة فاضية)."""
    if not isinstance(data, dict):
        return None
    rows = data.get('data')
    if not isinstance(rows, list):
        return None
    out = []
    seen = set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        pid = str(r.get('id') or '').strip()
        if not pid or pid in seen:
            continue
        seen.add(pid)
        date = ''
        m = re.match(r'^(\d{4}-\d{2}-\d{2})', str(r.get('added') or ''))
        if m:
            date = m.group(1)
        out.append({'id': pid,
                    'url': PSBDMP_DUMP_URL % pid,
                    'source': 'psbdmp',
                    'date': date})
    return out


def fetch_psbdmp(query, opener=None, sleeper=None, clock=None):
    """سؤال psbdmp عن استعلام واحد → (قائمة لصقات, 'ok'/'error').

    بيجرّب مسار v3 الموثق الأول؛ 404 بس بيعيد مرة على المسار
    الأقدم /api/search/ بنفس المخطط. أي حالة تانية مش 200،
    أو JSON فاسد، أو مخطط مش سليم = فشل صريح — فشل مش قائمة
    فاضية، عشان الأساس ميتزرعش/يتمسح على فشل مؤقت."""
    sleeper = sleeper or time.sleep
    clock = clock or time.monotonic
    q = urllib.parse.quote(query, safe='')
    for tmpl in (PSBDMP_V3_URL, PSBDMP_V2_URL):
        _psbdmp_pace(sleeper, clock)
        try:
            status, body = _http_get(tmpl % q, PSBDMP_TIMEOUT, opener)
        except Exception:
            return None, 'error'
        if status == 404 and tmpl is PSBDMP_V3_URL:
            continue  # المسار الأقدم ممكن يكون هو الشغال
        if status != 200:
            return None, 'error'
        try:
            data = json.loads(body)
        except Exception:
            return None, 'error'
        pastes = parse_psbdmp(data)
        if pastes is None:
            return None, 'error'
        return pastes, 'ok'
    return None, 'error'


# ------------------------------------------- مصدر DuckDuckGo (لصقات) --
# مسارات pastebin.com المحجوزة اللي شكلها زي مفاتيح اللصقات
# (archive = 7 حروف) — دي صفحات موقع مش لصقات.
_PB_RESERVED = {'archive', 'search', 'login', 'signup', 'settings',
                'pro', 'api', 'tools', 'download', 'contact'}


def parse_ddg_pastes(page):
    """استخراج لصقات Pastebin من صفحة نتائج DuckDuckGo Lite.

    بيستخدم بارسر name_track العام وبعدين بيفلتر: روابط
    pastebin.com بس، والمسار لازم يكون /<مفتاح لصقة> واحد
    (8 حروف/أرقام غالبًا — بنقبل 6 لـ 12) ومش من المسارات
    المحجوزة (archive/search/login بره). الرابط بيتحفظ زي
    ما هو — الصفحة نفسها مش بتتفتح أبدًا."""
    out = []
    seen = set()
    for a in name_track.parse_ddg_lite(page):
        url = a['url']
        host = urllib.parse.urlparse(url).netloc.lower()
        if host not in ('pastebin.com', 'www.pastebin.com'):
            continue
        path = urllib.parse.urlparse(url).path.strip('/')
        if not re.fullmatch(r'[A-Za-z0-9]{6,12}', path or ''):
            continue
        if path.lower() in _PB_RESERVED:
            continue
        if url in seen:
            continue
        seen.add(url)
        out.append({'id': path,
                    'url': url,
                    'source': 'pastebin',
                    'date': ''})
    return out


def fetch_ddg_pastes(identifier, opener=None):
    """سؤال DuckDuckGo Lite بـ site:pastebin.com عن معرّف واحد
    → (قائمة لصقات, 'ok'/'error').

    best-effort بصراحة: أي حالة مش 200 أو صفحة تحدّي anti-bot
    (نفس علامات name_track) = فشل مصدر صامت — المستدعي بيكمل
    بـ psbdmp لوحده."""
    q = urllib.parse.quote_plus('site:pastebin.com "%s"' % identifier)
    try:
        status, body = _http_get(DDG_PASTE_URL % q, DDG_TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in name_track._DDG_CHALLENGE_MARKERS):
        return None, 'error'
    return parse_ddg_pastes(body), 'ok'


# طبقة المصادر القابلة للتبديل: (مفتاح, دالة جلب بتوقيع (query, opener))
SOURCES = [('psbdmp', fetch_psbdmp),
           ('ddgpaste', fetch_ddg_pastes)]


def _query_variants(identifier):
    """صيغ السؤال عن معرّف: الإيميل زي ما هو؛ الرقم بصيغته
    الدولية وبأرقامه بس (اللصقات غالبًا من غير +)."""
    if PHONE_RE.match(identifier):
        return [identifier, identifier[1:]]
    return [identifier]


def query_identifier(identifier, opener=None):
    """سؤال كل المصادر عن معرّف واحد (بكل صيغ السؤال) ودمج النتائج.

    بيرجع {'status': 'ok' لو مصدر واحد على الأقل رد بنجاح
    (حتى لو صفر لصقات) و'error' لو كل المصادر فشلت لكل الصيغ،
    'pastes': اللصقات مدمجة وملغي تكرارها بالرابط (الأسبقية
    لترتيب SOURCES)، 'sources': حالة كل مصدر على حدة}.
    مصدر بيتحسب 'ok' لو أي صيغة سؤال ردت بنجاح."""
    merged = {}
    per_source = {}
    any_ok = False
    for key, fn in SOURCES:
        src_ok = False
        for q in _query_variants(identifier):
            pastes, st = fn(q, opener=opener)
            if st == 'ok':
                src_ok = True
                for p in pastes or []:
                    merged.setdefault(p['url'], p)
        per_source[key] = 'ok' if src_ok else 'error'
        any_ok = any_ok or src_ok
    return {'status': 'ok' if any_ok else 'error',
            'pastes': list(merged.values()),
            'sources': per_source}


# ------------------------------------------------------ الهدف القانوني --
def _kind_of(identifier):
    if EMAIL_RE.match(identifier or ''):
        return 'email'
    if PHONE_RE.match(identifier or ''):
        return 'phone'
    return None


def parse_target(target):
    """فك الهدف القانوني بتاع وظيفة pastewatch.

    ids:<معرّف>|<معرّف>|... — إيميلات (بتتطبّع حروف صغيرة)
    و/أو أرقام دولية، من غير تكرار، لحد MAX_EMAILS إيميلات
    وMAX_PHONES أرقام. أي صيغة تانية = None (الوظيفة بترفضها
    قبل ما توصل هنا — ده تحقق دفاعي تاني)."""
    t = (target or '').strip()
    if not t.startswith('ids:'):
        return None
    parts = [p.strip() for p in t[len('ids:'):].split('|')]
    parts = [p for p in parts if p]
    if not parts:
        return None
    ids = []
    emails = phones = 0
    for p in parts:
        if EMAIL_RE.match(p):
            v = p.lower()
            emails += 1
        elif PHONE_RE.match(p):
            v = p
            phones += 1
        else:
            return None
        if v not in ids:
            ids.append(v)
    if len(ids) != len(parts):
        return None  # تكرار (بعد التطبيع) — هدف مش نظيف
    if emails > MAX_EMAILS or phones > MAX_PHONES:
        return None
    return ids


# -------------------------------------------------------------- الأوضاع --
def _item_key(item):
    return item['url']


def register(target, watch_path, status_path, fetcher=None):
    """تسجيل المعرّفات + زرع خط الأساس فورًا + كتابة حالة اللحظة.

    الزرع بيحفظ البيانات الوصفية للصقات الحالية لكل معرّف
    (فحص التسجيل نفسه) فمفيش تنبيهات عن لصقات قديمة أبدًا.
    معرّف فشل سؤاله وقت الزرع بيتحفظ seeded=False: أول فحص
    أسبوعي ناجح هيزرعه بصمت. التسجيل بيستبدل القائمة كلها
    (تاريخ since بيتحفظ للمعرّفات اللي كانت مسجلة). fetcher
    بديل للاختبارات: دالة (identifier) → قاموس query_identifier.
    بيرجع عدد المعرّفات المسجلة."""
    ids = parse_target(target)
    if ids is None:
        raise ValueError('هدف رادار لصقات غير صالح: %r' % (target,))
    query = fetcher or query_identifier
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = watch.get('watched') or {}
    watched = {}
    lines = ['📡 اتسجل رادار اللصقات — خط الأساس اتزرع دلوقتي:']
    for ident in ids:
        res = query(ident)
        prev = old.get(ident) or {}
        if res['status'] == 'ok':
            items = sorted(res['pastes'], key=_item_key)
            watched[ident] = {'items': items, 'seeded': True,
                              'since': prev.get('since') or now,
                              'updated': now}
            lines.append('• %s — %d لصقة علنية حالية اتسجلت '
                         'كأساس (مش هييجي تنبيه عنها)'
                         % (ident, len(items)))
        else:
            watched[ident] = {'items': [], 'seeded': False,
                              'since': prev.get('since') or now,
                              'updated': now}
            lines.append('• %s — المصادر مردتش وقت التسجيل، '
                         'فالمعرّف ده هيتزرع بصمت في أول فحص '
                         'أسبوعي ناجح (من غير سيل تنبيهات)' % ident)
    watch['watched'] = watched
    save_watch(watch_path, watch)
    lines.append('')
    lines.append('المتابعة أسبوعية (كل خميس حوالي 08:43 UTC): '
                 'تنبيه بس لو لصقة جديدة ظهر فيها معرّف من '
                 'دول — والصمت هو الطبيعي.')
    lines.append('المصادر: فهرس psbdmp للصقات Pastebin العلنية '
                 '(أساسي، مجاني من غير مفتاح) + لصقات Pastebin '
                 'المفهرسة في نتائج DuckDuckGo العامة (احتياطي '
                 'best-effort ممكن يتحجب). بحث Pastebin نفسه '
                 'وواجهة الكشط بتاعته «مش مفعّلة» (محتاجين '
                 'حساب/اشتراك مدفوع). نطاق صادق: ظهور علني في '
                 'المصادر دي بس — مش ضمان تغطية الويب كله.')
    lines.append('⚠️ ظهور معرّفك في لصقة مش إثبات إنك عملت '
                 'حاجة غلط — غالبًا بيانات قديمة متداولة من '
                 'تسريبات معروفة. والبوت عمره ما بيفتح محتوى '
                 'اللصقات: التنبيه فيه الرابط والمصدر والتاريخ '
                 'بس، وانت تفتح الرابط بنفسك لو عايز تراجع.')
    lines.append('معرّفاتك محفوظة في ملف المتابعة على برانش '
                 'intel-data الخاص بالريبو بس.')
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(ids)


def _alert_lines(identifier, new_items):
    """أسطر تنبيه لصقات جديدة لمعرّف واحد (بسقف العرض + عدّ الباقي)."""
    lines = ['📡 لصقة جديدة ظهر فيها %s:' % identifier]
    for p in new_items[:MAX_ALERTS_PER_ID]:
        head = '• مصدر %s' % p.get('source', '')
        if p.get('date'):
            head += ' — %s' % p['date']
        lines.append(head)
        lines.append('  %s' % p['url'])
    rest = len(new_items) - MAX_ALERTS_PER_ID
    if rest > 0:
        lines.append('…وكمان %d لصقة جديدة تانية الأسبوع ده '
                     '(اتسجلت في الأساس ومش هيتكرر تنبيهها)' % rest)
    lines.append('الظهور في لصقة مش إثبات غلط — راجع الرابط '
                 'بنفسك (البوت مبيفتحش محتوى اللصقات أبدًا)، '
                 'ولو فيها بيانات دخولك غيّر كلمات المرور '
                 'المعنية وفعّل التحقق بخطوتين.')
    lines.append('')
    return lines


def check(watch_path, out_dir, fetcher=None):
    """إعادة سؤال المصادر عن كل معرّف وكتابة التنبيهات + الأساس المحدّث.

    بيرجع إجمالي اللصقات الجديدة. alerts.txt فاضي لو مفيش
    جديد. معرّف كل مصادره فشلت: أساسه بيفضل زي ما هو بالحرف.
    معرّف لسه متزرعش: أول نجاح بيزرعه بصمت. الأساس بعد كل
    فحص ناجح = اتحاد القديم والجديد (مفيش تنبيه متكرر
    للصقة راحت ورجعت في نتائج البحث)."""
    query = fetcher or query_identifier
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for ident in sorted(watch['watched']):
        entry = watch['watched'][ident]
        res = query(ident)
        if res['status'] != 'ok':
            continue  # المصادر مردتش — الأساس زي ما هو، من غير تنبيه كاذب
        current = {}
        for p in res['pastes']:
            current.setdefault(p['url'], p)
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        if not entry.get('seeded'):
            entry['items'] = [current[u] for u in sorted(current)]
            entry['seeded'] = True
            entry['updated'] = now
            continue  # زرع صامت — مفيش تنبيه عن الماضي أبدًا
        base = {it['url']: it for it in entry.get('items') or []}
        new_items = [p for u, p in current.items() if u not in base]
        if new_items:
            new_total += len(new_items)
            alerts.extend(_alert_lines(ident, new_items))
        merged = dict(base)
        merged.update(current)
        entry['items'] = [merged[u] for u in sorted(merged)]
        entry['updated'] = now
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'paste-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('paste-track register: %d identifiers watched' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('paste-track check: %d new pastes' % n)
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        watch = load_watch(argv[2])
        print(json.dumps(
            {i: {'seeded': bool(e.get('seeded')),
                 'baseline': len(e.get('items') or [])}
             for i, e in sorted((watch.get('watched') or {}).items())},
            ensure_ascii=False))
        return 0
    print('usage: paste_track.py register <target> <watch.json> '
          '<status.txt> | check <watch.json> <out-dir> | '
          'status <watch.json>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
