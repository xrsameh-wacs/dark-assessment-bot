#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xsearch.py — «البحث الخارق» (v58).

الاستخدام:
    python3 xsearch.py classify "<خيط واحد>"
    python3 xsearch.py run <xs:<حرف>:<قيمة>> <out-dir>

الفكرة: خيط واحد (إيميل / رقم / اسم مستخدم / دومين / IP / اسم)
بيتصنّف تلقائيًا، وبيتفتح عليه محرّكات المصادر المجانية
المناسبة لنوعه بالتوازي، وبعدين محرّك تفرّع (Pivot) بيستخرج
معرّفات جديدة من النتائج وبيعيد البحث عليها لحد عمق 2 —
بسقوف صارمة (عدد عُقد + زمن تشغيل) وسجل تفرّع كامل.

المحرّكات (بلا مفاتيح، مهلة لكل مصدر، وحالة صدق عند الفشل):
- اسم مستخدم → Maigret (نفس أداة وضع الهوية — JSON simple
  بيتحلّل بنفس منطق summarize.convert_maigret).
- إيميل → holehe (فحص تسجيل في مواقع — لو الأداة موجودة في
  بيئة التشغيل، وإلا حالة «مش متاح» صريحة) + تسريبات
  XposedOrNot عبر leaks_check بتاع v12 (أنواع/تواريخ بس —
  مفيش قيم مسرّبة أبدًا).
- رقم → numbers_check بتاع v10 (phonenumbers أوفلاين) +
  PhoneInfoga (نفس أداة وضع الهوية — بلد/شركة/نوع خط).
- دومين → RDAP + DNS (دوال ioc_enrich بتاعة v50) + crt.sh
  (دومينات فرعية من سجلات الشفافية) + Wayback CDX
  (أول/آخر لقطة أرشيفية).
- ‏IP → ioc_enrich بتاع v50 زي ما هو (ip-api + RDAP).
- اسم → GDELT + DuckDuckGo Lite (دوال name_track بتاعة
  v31) + بحث مستخدمي GitHub العام.

الصدق: أي مصدر يفشل أو أداته مش موجودة = حالة صريحة
(«مش متاح»/«مردش») في النتائج والسجل — مفيش نتيجة مختلقة
أبدًا، والملف الموحّد (summarize.main_xsearch) بيتبني من
اللي وصل فعليًا بس.

الخريطة: nodes/edges في graph.json + صورة PNG بـ
matplotlib لو متاحة في البيئة، وإلا خريطة نصية منظمة في
التقرير (من غير ادعاء صورة).

المخرجات في <out-dir>: xs.json (الملف الكامل) +
report.txt (أقسام نصية) + tools-manifest.jsonl (بنفس صيغة
سجل المشروع) + graph.json + graph.png (اختيارية).
"""
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

UA = {'User-Agent': 'dark-assessment-bot xsearch (owner OSINT)'}

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')
PHONE_RE = re.compile(r'^\+[0-9]{7,15}$')
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{2,40}$')
DOMAIN_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
# نهايات دومين شائعة — بتميّز الدومين الحقيقي من اسم مستخدم
# فيه نقطة (john.doe اسم مستخدم، example.com دومين).
COMMON_TLDS = {'com', 'net', 'org', 'io', 'co', 'eg', 'info', 'me',
               'tv', 'cc', 'xyz', 'online', 'site', 'app', 'dev',
               'ai', 'edu', 'gov', 'biz', 'pro', 'tech', 'blog',
               'ly', 'sa', 'ae', 'uk', 'de', 'fr', 'us', 'gg', 'to',
               'store', 'shop'}

KIND_AR = {'email': 'إيميل', 'phone': 'رقم هاتف',
           'username': 'اسم مستخدم', 'domain': 'دومين',
           'ip': 'عنوان IP', 'name': 'اسم'}
LETTER = {'email': 'e', 'phone': 'p', 'username': 'u',
          'domain': 'd', 'ip': 'i', 'name': 'n'}
FROM_LETTER = {v: k for k, v in LETTER.items()}

MAX_NODES = 40          # سقف العُقد الكلي (البذرة + كل التفرّعات)
MAX_DEPTH = 2           # أقصى عمق تفرّع
MAX_SECONDS = 1500      # سقف زمن التشغيل الكلي (ثواني)
MAX_IDS_PER_NODE = 12   # سقف المعرّفات المستخرجة من عُقدة واحدة

FETCH_TIMEOUT = 25
MAIGRET_TIMEOUT = 900
HOLEHE_TIMEOUT = 300
PHONEINFOGA_TIMEOUT = 300

CRTSH_URL = 'https://crt.sh/?q=%s&output=json'
WAYBACK_URL = ('https://web.archive.org/cdx/search/cdx?url=%s'
               '&output=json&fl=timestamp,original&collapse=timestamp:8')
GH_USERS_URL = 'https://api.github.com/search/users?q=%s&per_page=10'

# منصات بيستخرج منها اسم المستخدم من مسار رابط الحساب
_USER_PATH_HOSTS = {'github.com', 'gitlab.com', 'twitter.com',
                    'x.com', 'instagram.com', 'facebook.com',
                    'tiktok.com', 'youtube.com', 'medium.com',
                    'reddit.com', 'linkedin.com'}


# ------------------------------------------------------------ تصنيف --
def _normalize_phone(tok):
    """تطبيع رقم لصيغة دولية (+...) بنفس قواعد البوت
    (_normalize_eg_token) أو None."""
    t = re.sub(r'[\s\-()]+', '', tok or '')
    if not t:
        return None
    if t.startswith('0020'):
        t = '+' + t[2:]
    elif t.startswith('+'):
        pass
    elif t.startswith('20') and len(t) == 12:
        t = '+' + t
    elif t.startswith('0') and len(t) == 11:
        t = '+20' + t[1:]
    elif len(t) == 10 and t.startswith('1'):
        t = '+20' + t
    else:
        return None
    return t if PHONE_RE.match(t) else None


def classify_seed(text):
    """تصنيف خيط واحد → {'target','kind','kind_ar','value'} أو None.

    الترتيب: إيميل ← رقم ← IP ← دومين (بنهاية شائعة) ← اسم
    مستخدم ← اسم (قواعد أسماء v31/v36: حرفين لـ 80، فيه حرف،
    من غير @ ولا فواصل الأهداف القانونية). سطر واحد بس."""
    t = (text or '').strip()
    if not t or '\n' in t:
        return None
    if t.startswith('xs:'):
        k, v = parse_target(t)
        if k and v:
            return _mk(k, v)
        return None
    if EMAIL_RE.match(t):
        return _mk('email', t.lower())
    ph = _normalize_phone(t)
    if ph:
        return _mk('phone', ph)
    try:
        ipaddress.ip_address(t)
        return _mk('ip', t)
    except Exception:
        pass
    low = t.lower()
    if DOMAIN_RE.match(low) and low.rsplit('.', 1)[-1] in COMMON_TLDS:
        return _mk('domain', low)
    u = t.lstrip('@')
    if ' ' not in t and USERNAME_RE.match(u):
        return _mk('username', u)
    n = ' '.join(t.split())
    if (2 <= len(n) <= 80 and '@' not in n and '|' not in n
            and ',' not in n and any(c.isalpha() for c in n)
            and not any(ord(c) < 32 or ord(c) == 127 for c in n)):
        return _mk('name', n)
    return None


def _mk(kind, value):
    return {'target': 'xs:%s:%s' % (LETTER[kind], value),
            'kind': kind, 'kind_ar': KIND_AR[kind], 'value': value}


def parse_target(target):
    """فك الهدف القانوني xs:<حرف>:<قيمة> → (kind, value) أو (None, None)."""
    t = target or ''
    if not t.startswith('xs:'):
        return None, None
    letter, sep, value = t[3:].partition(':')
    if not sep or letter not in FROM_LETTER or not value.strip():
        return None, None
    return FROM_LETTER[letter], value.strip()


# ------------------------------------------------------------ جلب --
def default_fetcher(url, timeout=FETCH_TIMEOUT):
    """GET نصي — بيرجع النص أو None عند أي فشل."""
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode('utf-8', 'replace')
    except Exception:
        return None


def default_opener(url, timeout=FETCH_TIMEOUT):
    """GET بعقد name_track: (status, text) — الاستثناءات بتترمي."""
    req = urllib.request.Request(
        url, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) '
                                    'dark-assessment-bot xsearch'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode('utf-8', 'replace')
        except Exception:
            return e.code, ''


def default_runner(argv, timeout, cwd=None):
    """تشغيل أمر خارجي → (rc, stdout, stderr)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
        return p.returncode, p.stdout or '', p.stderr or ''
    except Exception as e:
        return -1, '', str(e)


def _empty(engine):
    return {'engine': engine, 'status': 'error', 'facts': [],
            'accounts': [], 'ids': [], 'timeline': [], 'flags': []}


# ------------------------------------------------- محرّكات المصادر --
def engine_maigret(username, runner=None):
    """Maigret: حسابات علنية بنفس اسم المستخدم (JSON simple —
    نفس منطق summarize.convert_maigret بس ببنية منظمة)."""
    res = _empty('maigret')
    runner = runner or default_runner
    if not shutil.which('maigret'):
        res['status'] = 'unavailable'
        res['facts'].append('أداة Maigret مش متاحة في بيئة التشغيل '
                            'دي — فحص الحسابات بالاسم ده متخطي.')
        return res
    with tempfile.TemporaryDirectory() as td:
        runner(['maigret', username, '--json', 'report', '--no-color',
                '--timeout', '20'], MAIGRET_TIMEOUT, cwd=td)
        found = None
        for fn in os.listdir(td):
            if fn.startswith('report_') and fn.endswith('_simple.json'):
                found = os.path.join(td, fn)
                break
        if not found:
            res['facts'].append('Maigret مشتغلش أو مفيش ملف نتائج — '
                                'فحص الحسابات للاسم ده مش معروف.')
            return res
        try:
            data = json.load(open(found, encoding='utf-8'))
        except Exception:
            res['facts'].append('ملف نتائج Maigret مش بيتحلّل — '
                                'الخطوة دي مش معروفة.')
            return res
    if isinstance(data, dict):
        for site, info in data.items():
            if not isinstance(info, dict):
                continue
            url = info.get('url_user') or info.get('url') or ''
            hs = str(info.get('http_status') or '')
            if url and (hs.startswith('2')
                        or 'Claimed' in str(info.get('status') or '')):
                res['accounts'].append({'site': site, 'url': url})
    res['status'] = 'ok' if res['accounts'] else 'empty'
    res['facts'].append('Maigret: %d حساب علني ظاهر بنفس الاسم.'
                        % len(res['accounts']))
    return res


_HOLEHE_USED_RE = re.compile(r'\[\+\]\s+([A-Za-z0-9.-]+\.[A-Za-z]{2,})')


def parse_holehe(output):
    """استخراج المواقع اللي الإيميل مسجل فيها من مخرجات holehe:
    سطور [+] <دومين الموقع> (صيغة holehe الموثقة)."""
    sites = []
    for line in (output or '').splitlines():
        m = _HOLEHE_USED_RE.search(line)
        if m and m.group(1).lower() not in sites:
            sites.append(m.group(1).lower())
    return sites


def engine_holehe(email, runner=None):
    """holehe: فحص تسجيل الإيميل في مواقع معروفة (أسماء مواقع
    بس — الأداة نفسها مش بترجع أي بيانات حساب)."""
    res = _empty('holehe')
    runner = runner or default_runner
    if not shutil.which('holehe'):
        res['status'] = 'unavailable'
        res['facts'].append('أداة holehe مش متاحة في بيئة التشغيل '
                            'دي — فحص تسجيل الإيميل في المواقع '
                            'متخطي (حالة «مش متاح» صريحة).')
        return res
    rc, out, _err = runner(['holehe', email, '--only-used'],
                           HOLEHE_TIMEOUT)
    sites = parse_holehe(out)
    if rc != 0 and not sites:
        res['facts'].append('holehe مشتغلش في التشغيلة دي — فحص '
                            'التسجيل مش معروف.')
        return res
    res['status'] = 'ok' if sites else 'empty'
    for s in sites:
        res['facts'].append('الإيميل مسجل في: %s' % s)
    if not sites:
        res['facts'].append('holehe: مفيش مواقع معروفة الإيميل '
                            'مسجل فيها من اللي الأداة بتفحصها.')
    return res


def engine_leaks(email, checker=None):
    """تسريبات الإيميل عبر leaks_check بتاع v12 (XposedOrNot —
    أسماء اختراقات وتواريخ وأنواع بيانات بس، مفيش قيم أبدًا)."""
    res = _empty('leaks')
    if checker is None:
        try:
            import leaks_check
            checker = leaks_check.check_email
        except Exception:
            res['status'] = 'unavailable'
            res['facts'].append('وحدة فحص التسريبات مش متاحة في '
                                'بيئة التشغيل دي.')
            return res
    try:
        rec = checker(email)
    except Exception:
        rec = None
    if not rec or rec.get('status') == 'error':
        res['facts'].append('مصدر التسريبات (XposedOrNot) مردش — '
                            'حالة الإيميل في التسريبات مش معروفة.')
        return res
    breaches = rec.get('breaches') or []
    if rec.get('status') == 'found' and breaches:
        res['status'] = 'ok'
        res['facts'].append('الإيميل ظاهر في %d اختراق معروف عند '
                            'XposedOrNot.' % len(breaches))
        types_all = []
        for b in breaches:
            res['facts'].append('اختراق %s (%s) — أنواع البيانات: %s'
                                % (b.get('name') or '؟',
                                   b.get('date') or '؟',
                                   '، '.join(b.get('data_types_ar') or []) or '؟'))
            if b.get('date'):
                res['timeline'].append(
                    {'date': b['date'],
                     'text': 'اختراق %s كشف الإيميل ده' % (b.get('name') or '')})
            types_all += b.get('data_types_ar') or []
        res['flags'].append('🚩 الإيميل ظاهر في %d اختراق معروف — '
                            'أنواع البيانات المكشوفة: %s. القيم '
                            'المسرّبة نفسها مش بتظهر أبدًا.'
                            % (len(breaches),
                               '، '.join(sorted(set(types_all))) or '؟'))
    else:
        res['status'] = 'empty'
        res['facts'].append('الإيميل مش ظاهر في أي اختراق معروف '
                            'عند XposedOrNot لحد دلوقتي — ده مش '
                            'ضمان أمان.')
    dom = email.split('@', 1)[-1]
    if DOMAIN_RE.match(dom):
        res['ids'].append(('domain', dom))
    local = email.split('@', 1)[0]
    if USERNAME_RE.match(local):
        res['ids'].append(('username', local))
    return res


def engine_numbers(phone):
    """حقائق الرقم عبر numbers_check بتاع v10 (أوفلاين)."""
    res = _empty('numbers')
    try:
        import numbers_check
        rec = numbers_check.check_one(phone)
    except BaseException:
        res['status'] = 'unavailable'
        res['facts'].append('وحدة فحص الأرقام (phonenumbers) مش '
                            'متاحة في بيئة التشغيل دي.')
        return res
    res['status'] = 'ok'
    res['facts'].append('الرقم %s: %s — البلد/المنطقة: %s — '
                        'الشركة: %s — نوع الخط: %s'
                        % (phone,
                           'صالح حسب خطة الترقيم' if rec.get('valid')
                           else 'مش صالح (%s)' % (rec.get('reason') or '؟'),
                           rec.get('geo') or rec.get('region') or '؟',
                           rec.get('carrier_ar') or '؟',
                           rec.get('type_ar') or '؟'))
    if not rec.get('valid'):
        res['flags'].append('🚩 الرقم مش صالح حسب خطة الترقيم — '
                            'ممكن يكون وهمي أو مكتوب غلط.')
    res['facts'].append('حالة واتساب و«الناس مسجلاك إيه»: مش '
                        'متاحة رسميًا بمصدر مجاني (نفس حالة v10 '
                        'الموثقة) — مش هنخمن.')
    return res


_PHONEINFO_RE = re.compile(
    r'^(Country|Carrier|Line type|International format|Local format'
    r'|Valid)\s*:\s*(.+)$', re.I)


def parse_phoneinfoga(text):
    """سطور حقائق PhoneInfoga (نفس نمط summarize.convert_phoneinfoga)."""
    out = []
    for line in re.sub(r'\x1b\[[0-9;]*m', '', text or '').splitlines():
        m = _PHONEINFO_RE.match(line.strip())
        if m:
            out.append('%s: %s' % (m.group(1).lower(),
                                   m.group(2).strip()[:80]))
    return out


def engine_phoneinfoga(phone, runner=None):
    """PhoneInfoga: بصمة الرقم العلنية (بلد/شركة/نوع خط)."""
    res = _empty('phoneinfoga')
    runner = runner or default_runner
    if not shutil.which('phoneinfoga'):
        res['status'] = 'unavailable'
        res['facts'].append('أداة PhoneInfoga مش متاحة في بيئة '
                            'التشغيل دي — البصمة العامة للرقم '
                            'متخطية.')
        return res
    _rc, out, _err = runner(['phoneinfoga', 'scan', '-n', phone],
                            PHONEINFOGA_TIMEOUT)
    lines = parse_phoneinfoga(out)
    if not lines:
        res['facts'].append('PhoneInfoga مفيش بيانات قابلة '
                            'للاستخراج في التشغيلة دي.')
        return res
    res['status'] = 'ok'
    res['facts'] += ['PhoneInfoga — %s' % l for l in lines[:10]]
    return res


def _fetch_json(fetcher, url):
    raw = fetcher(url) if fetcher else default_fetcher(url)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def engine_domain_core(domain, fetcher=None):
    """RDAP + DNS للدومين (مصادر v50 نفسها: rdap.org وDoH)."""
    res = _empty('domain')
    fetcher = fetcher or default_fetcher
    j = _fetch_json(fetcher, 'https://rdap.org/domain/%s' % domain)
    if isinstance(j, dict) and j:
        registrar = ''
        for e in j.get('entities') or []:
            if 'registrar' in (e.get('roles') or []):
                try:
                    registrar = [x[3] for x in (e.get('vcardArray') or [])[1]
                                 if x and x[0] == 'fn'][0]
                except Exception:
                    registrar = ''
                break
        events = {e.get('eventAction'): e.get('eventDate')
                  for e in j.get('events') or []}
        res['status'] = 'ok'
        res['facts'].append('التسجيل (RDAP): المسجّل %s | اتسجل %s '
                            '| بينتهي %s'
                            % (registrar or '؟',
                               events.get('registration', '؟'),
                               events.get('expiration', '؟')))
        if events.get('registration'):
            res['timeline'].append({'date': events['registration'][:10],
                                    'text': 'تسجيل الدومين %s' % domain})
        if events.get('expiration'):
            res['timeline'].append({'date': events['expiration'][:10],
                                    'text': 'انتهاء تسجيل الدومين %s' % domain})
    else:
        res['facts'].append('RDAP: المصدر مردش — بيانات التسجيل '
                            'مش متاحة دلوقتي.')
    for rtype in ('A', 'AAAA', 'MX', 'NS'):
        jj = _fetch_json(fetcher, 'https://dns.google/resolve?name=%s&type=%s'
                         % (domain, rtype))
        vals = []
        if isinstance(jj, dict):
            vals = [a.get('data', '').rstrip('.')
                    for a in jj.get('Answer') or []]
        if vals:
            res['status'] = 'ok'
            res['facts'].append('DNS %s: %s' % (rtype, '، '.join(vals[:4])))
            if rtype in ('A', 'AAAA'):
                for v in vals[:3]:
                    try:
                        ipaddress.ip_address(v)
                        res['ids'].append(('ip', v))
                    except Exception:
                        pass
    if res['status'] != 'ok':
        res['facts'].append('DNS: مفيش سجلات ظاهرة من DoH.')
    return res


def parse_crtsh(data):
    """رد crt.sh (JSON): قائمة شهادات فيها name_value (ممكن كذا
    اسم بسطور) وnot_before. بيرجع (دومينات فرعية, أقدم تاريخ)."""
    subs = set()
    earliest = ''
    if not isinstance(data, list):
        return None, ''
    for row in data:
        if not isinstance(row, dict):
            continue
        for name in str(row.get('name_value') or '').splitlines():
            n = name.strip().lstrip('*.').lower()
            if n and DOMAIN_RE.match(n):
                subs.add(n)
        nb = str(row.get('not_before') or '')[:10]
        if nb and (not earliest or nb < earliest):
            earliest = nb
    return sorted(subs), earliest


def engine_crtsh(domain, fetcher=None):
    """crt.sh: دومينات فرعية من سجلات شفافية الشهادات."""
    res = _empty('crtsh')
    fetcher = fetcher or default_fetcher
    data = _fetch_json(fetcher, CRTSH_URL % urllib.parse.quote('%.' + domain))
    subs, earliest = parse_crtsh(data)
    if subs is None:
        res['facts'].append('crt.sh: المصدر مردش أو رد بشكل مش '
                            'متوقع — الدومينات الفرعية مش معروفة.')
        return res
    res['status'] = 'ok' if subs else 'empty'
    res['facts'].append('crt.sh: %d دومين فرعي ظاهر في سجلات '
                        'الشهادات.' % len(subs))
    for s in subs[:MAX_IDS_PER_NODE]:
        res['ids'].append(('domain', s))
    if earliest:
        res['timeline'].append({'date': earliest,
                                'text': 'أقدم شهادة ظاهرة لـ %s في crt.sh' % domain})
    return res


def parse_wayback(data):
    """رد Wayback CDX (JSON): أول صف ترويسة وبعده صفوف
    [timestamp, original]. بيرجع (العدد, أول تاريخ, آخر تاريخ)."""
    if not isinstance(data, list) or len(data) < 1:
        return None
    rows = [r for r in data[1:] if isinstance(r, list) and r]
    if not rows:
        return (0, '', '')
    stamps = sorted(str(r[0]) for r in rows if r and str(r[0]).isdigit())
    if not stamps:
        return (0, '', '')

    def _fmt(ts):
        return '%s-%s-%s' % (ts[:4], ts[4:6], ts[6:8]) if len(ts) >= 8 else ts
    return (len(rows), _fmt(stamps[0]), _fmt(stamps[-1]))


def engine_wayback(domain, fetcher=None):
    """Wayback CDX: البصمة الأرشيفية للدومين."""
    res = _empty('wayback')
    fetcher = fetcher or default_fetcher
    data = _fetch_json(fetcher, WAYBACK_URL % urllib.parse.quote(domain))
    parsed = parse_wayback(data)
    if parsed is None:
        res['facts'].append('أرشيف الإنترنت (CDX): المصدر مردش — '
                            'البصمة الأرشيفية مش معروفة.')
        return res
    count, first, last = parsed
    if count == 0:
        res['status'] = 'empty'
        res['facts'].append('أرشيف الإنترنت: مفيش لقطات مؤرشفة '
                            'ظاهرة للدومين ده.')
        return res
    res['status'] = 'ok'
    res['facts'].append('أرشيف الإنترنت: %d لقطة مؤرشفة — أولها '
                        '%s وآخرها %s.' % (count, first, last))
    res['timeline'].append({'date': first,
                            'text': 'أول لقطة مؤرشفة لـ %s' % domain})
    res['timeline'].append({'date': last,
                            'text': 'آخر لقطة مؤرشفة لـ %s' % domain})
    return res


def engine_ip(ip, fetcher=None):
    """إثراء IP عبر ioc_enrich بتاع v50 (ip-api + RDAP)."""
    res = _empty('ip')
    fetcher = fetcher or default_fetcher
    try:
        import ioc_enrich
        lines = ioc_enrich.ip_lines(ip, fetcher)
    except Exception:
        res['facts'].append('وحدة إثراء المؤشرات مردتش — بطاقة '
                            'الـ IP مش متاحة.')
        return res
    res['status'] = 'ok'
    res['facts'] += lines
    for l in lines:
        m = re.search(r'الاسم العكسي:\s*(\S+)', l)
        if m and DOMAIN_RE.match(m.group(1).lower()):
            res['ids'].append(('domain', m.group(1).lower()))
        if 'بروكسي' in l or 'استضافة' in l:
            res['flags'].append('🚩 إشارات الـ IP: %s' % l)
    return res


def engine_gdelt(name, opener=None):
    """ذِكر الاسم في الأخبار عبر name_track.fetch_gdelt بتاع v31."""
    res = _empty('gdelt')
    try:
        import name_track
        arts, st = name_track.fetch_gdelt(name, opener=opener)
    except Exception:
        arts, st = None, 'error'
    if st != 'ok' or arts is None:
        res['facts'].append('GDELT: المصدر مردش (ممكن حد معدل) — '
                            'ذِكر الاسم في الأخبار مش معروف.')
        return res
    res['status'] = 'ok' if arts else 'empty'
    res['facts'].append('GDELT: %d ذِكر إخباري للاسم في آخر 3 '
                        'شهور.' % len(arts))
    for a in arts[:5]:
        res['facts'].append('• %s — %s (%s)'
                            % (a.get('date') or '؟',
                               (a.get('title') or '')[:100],
                               a.get('domain') or ''))
        if a.get('date'):
            res['timeline'].append({'date': a['date'],
                                    'text': 'ذِكر إخباري: %s'
                                            % (a.get('title') or '')[:80]})
        if a.get('domain') and DOMAIN_RE.match(a['domain']):
            res['ids'].append(('domain', a['domain']))
    return res


def parse_github_users(data):
    """رد بحث مستخدمي GitHub: items[] فيها login وhtml_url."""
    if not isinstance(data, dict):
        return None
    out = []
    for it in data.get('items') or []:
        if isinstance(it, dict) and it.get('login'):
            out.append({'site': 'GitHub',
                        'url': it.get('html_url')
                               or 'https://github.com/%s' % it['login'],
                        'login': it['login']})
    return out


def engine_github_users(name, fetcher=None):
    """بحث مستخدمي GitHub العام عن الاسم (من غير مفتاح — حد
    المعدل العام بيطبق وبيتصرح بيه عند الفشل)."""
    res = _empty('github')
    fetcher = fetcher or default_fetcher
    data = _fetch_json(fetcher, GH_USERS_URL % urllib.parse.quote(name))
    users = parse_github_users(data)
    if users is None:
        res['facts'].append('بحث GitHub: المصدر مردش أو وصل حد '
                            'المعدل — حسابات GitHub بالاسم مش '
                            'معروفة.')
        return res
    res['status'] = 'ok' if users else 'empty'
    res['facts'].append('GitHub: %d حساب عام ظاهر بنتيجة البحث '
                        'عن الاسم.' % len(users))
    for u in users[:8]:
        res['accounts'].append({'site': 'GitHub', 'url': u['url']})
        res['ids'].append(('username', u['login']))
    return res


def engine_ddg(name, opener=None):
    """نتائج ويب عامة عن الاسم عبر name_track.fetch_ddg_lite."""
    res = _empty('ddg')
    try:
        import name_track
        arts, st = name_track.fetch_ddg_lite(name, opener=opener)
    except Exception:
        arts, st = None, 'error'
    if st != 'ok' or arts is None:
        res['facts'].append('DuckDuckGo: المصدر مردش أو حاجب '
                            '(best-effort) — نتائج الويب العامة '
                            'مش معروفة.')
        return res
    res['status'] = 'ok' if arts else 'empty'
    res['facts'].append('DuckDuckGo: %d نتيجة ويب عامة عن الاسم.'
                        % len(arts))
    for a in arts[:5]:
        res['facts'].append('• %s — %s'
                            % ((a.get('title') or '')[:100], a.get('url') or ''))
        if a.get('domain') and DOMAIN_RE.match(a['domain']):
            res['ids'].append(('domain', a['domain']))
    return res


ENGINES = {
    'email': [('holehe', lambda v, c: engine_holehe(v, c.get('runner'))),
              ('leaks', lambda v, c: engine_leaks(v, c.get('leaks_checker')))],
    'phone': [('numbers', lambda v, c: engine_numbers(v)),
              ('phoneinfoga', lambda v, c: engine_phoneinfoga(v, c.get('runner')))],
    'username': [('maigret', lambda v, c: engine_maigret(v, c.get('runner')))],
    'domain': [('domain', lambda v, c: engine_domain_core(v, c.get('fetcher'))),
               ('crtsh', lambda v, c: engine_crtsh(v, c.get('fetcher'))),
               ('wayback', lambda v, c: engine_wayback(v, c.get('fetcher')))],
    'ip': [('ip', lambda v, c: engine_ip(v, c.get('fetcher')))],
    'name': [('gdelt', lambda v, c: engine_gdelt(v, c.get('opener'))),
             ('github', lambda v, c: engine_github_users(v, c.get('fetcher'))),
             ('ddg', lambda v, c: engine_ddg(v, c.get('opener')))],
}


# ------------------------------------------------------------ تفرّع --
_EMAIL_FIND = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
_URL_FIND = re.compile(r'https?://[^\s<>"\'\)]+')
_IP_FIND = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def username_from_url(url):
    """استخراج اسم مستخدم من رابط حساب على منصة معروفة."""
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return None
    host = (p.netloc or '').lower().lstrip('www.')
    if host not in _USER_PATH_HOSTS:
        return None
    segs = [s for s in (p.path or '').split('/') if s]
    if not segs:
        return None
    cand = None
    if host == 'reddit.com' and len(segs) >= 2 and segs[0] in ('user', 'u'):
        cand = segs[1]
    elif host == 'linkedin.com' and len(segs) >= 2 and segs[0] == 'in':
        cand = segs[1]
    elif host in ('tiktok.com', 'medium.com', 'youtube.com'):
        cand = segs[0].lstrip('@')
    else:
        cand = segs[0]
    cand = (cand or '').strip()
    return cand if USERNAME_RE.match(cand) else None


def extract_identifiers(texts, accounts):
    """استخراج معرّفات جديدة من نصوص الحقائق وروابط الحسابات:
    إيميلات، IPs، دومينات (من روابط)، وأسماء مستخدمين من
    روابط حسابات منصات معروفة. بيرجع قائمة (kind, value)
    من غير تكرار وبترتيب ثابت."""
    out = []
    seen = set()

    def add(kind, value):
        key = (kind, value)
        if value and key not in seen:
            seen.add(key)
            out.append(key)

    for a in accounts or []:
        u = username_from_url(a.get('url') or '')
        if u:
            add('username', u)
        host = urllib.parse.urlparse(a.get('url') or '').netloc.lower().lstrip('www.')
        if host and DOMAIN_RE.match(host):
            add('domain', host)
    for text in texts or []:
        for m in _EMAIL_FIND.findall(text or ''):
            if EMAIL_RE.match(m):
                add('email', m.lower())
        for m in _URL_FIND.findall(text or ''):
            host = urllib.parse.urlparse(m).netloc.lower().lstrip('www.')
            if host and DOMAIN_RE.match(host):
                add('domain', host)
            u = username_from_url(m)
            if u:
                add('username', u)
        for m in _IP_FIND.findall(text or ''):
            try:
                ipaddress.ip_address(m)
                add('ip', m)
            except Exception:
                pass
    return out


# ------------------------------------------------------------ خريطة --
def render_graph_png(nodes, edges, path):
    """رسم خريطة العلاقات بـ matplotlib (حلقات حسب العمق).
    بيرجع True لو الصورة اتكتبت، False لو matplotlib مش
    متاحة أو الرسم فشل — المستدعي بيستخدم الخريطة النصية."""
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except Exception:
        return False
    try:
        colors = {'email': '#d97706', 'phone': '#059669',
                  'username': '#2563eb', 'domain': '#7c3aed',
                  'ip': '#dc2626', 'name': '#0891b2'}
        pos = {}
        by_depth = {}
        for n in nodes:
            by_depth.setdefault(n['depth'], []).append(n)
        import math
        for depth, group in by_depth.items():
            if depth == 0:
                pos[group[0]['id']] = (0.0, 0.0)
                continue
            r = 2.2 * depth
            for i, n in enumerate(group):
                ang = 2 * math.pi * i / max(1, len(group)) + depth
                pos[n['id']] = (r * math.cos(ang), r * math.sin(ang))
        fig, ax = plt.subplots(figsize=(10, 10))
        for e in edges:
            if e['from'] in pos and e['to'] in pos:
                x1, y1 = pos[e['from']]
                x2, y2 = pos[e['to']]
                ax.plot([x1, x2], [y1, y2], color='#9ca3af',
                        lw=1, zorder=1)
        for n in nodes:
            x, y = pos[n['id']]
            ax.scatter([x], [y], s=900 if n['depth'] == 0 else 550,
                       color=colors.get(n['kind'], '#374151'), zorder=3)
            label = n['value']
            if len(label) > 26:
                label = label[:25] + '…'
            ax.annotate('%s\n(%s)' % (label, KIND_AR.get(n['kind'], '')),
                        (x, y), fontsize=8, ha='center', va='center',
                        color='white', weight='bold', zorder=4)
        ax.set_title('Relationship map — xsearch', fontsize=13)
        ax.axis('off')
        fig.tight_layout()
        fig.savefig(path, dpi=110)
        plt.close(fig)
        return os.path.isfile(path) and os.path.getsize(path) > 0
    except Exception:
        return False


def textual_map(nodes, edges):
    """خريطة نصية منظمة: البذرة، وبعدين كل علاقة سطر."""
    by_id = {n['id']: n for n in nodes}
    lines = []
    seed = next((n for n in nodes if n['depth'] == 0), None)
    if seed:
        lines.append('نقطة البداية: %s (%s)'
                     % (seed['value'], KIND_AR.get(seed['kind'], '')))
    for e in edges:
        a = by_id.get(e['from'], {})
        b = by_id.get(e['to'], {})
        lines.append('• %s (%s) —[%s]→ %s (%s)'
                     % (a.get('value', e['from']),
                        KIND_AR.get(a.get('kind'), ''),
                        e.get('via') or 'تفرّع',
                        b.get('value', e['to']),
                        KIND_AR.get(b.get('kind'), '')))
    if not edges:
        lines.append('مفيش علاقات متفرّعة — الخيط ده واقف لوحده '
                     'في المصادر اللي ردت.')
    return lines


# ------------------------------------------------------------ تشغيل --
def _node_id(kind, value):
    return '%s:%s' % (kind, value)


def run_search(target, outdir, fetcher=None, opener=None, runner=None,
               leaks_checker=None, clock=None, max_nodes=MAX_NODES,
               max_seconds=MAX_SECONDS):
    """تشغيل البحث الخارق كامل: تصنيف + محرّكات + تفرّع + خريطة.

    بيرجع قاموس الملف (dossier) وبيكتب ملفات المخرجات في
    outdir. أي فشل جزئي بيتسجل في النتائج والسجل — الدالة دي
    مش بترمي استثناءات تشغيلية."""
    clock = clock or time.monotonic
    t0 = clock()
    kind, value = parse_target(target)
    dossier = {'tool': 'xsearch', 'target': target,
               'seed': {'kind': kind, 'value': value},
               'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                             time.gmtime()),
               'nodes': [], 'edges': [], 'results': {},
               'pivot_log': [], 'graph_png': False}
    manifest = []
    if kind is None:
        dossier['error'] = 'هدف قانوني مش سليم'
        _write_outputs(dossier, manifest, outdir)
        return dossier
    ctx = {'fetcher': fetcher or default_fetcher,
           'opener': opener or default_opener,
           'runner': runner or default_runner,
           'leaks_checker': leaks_checker}
    nodes = {_node_id(kind, value): {'id': _node_id(kind, value),
                                      'kind': kind, 'value': value,
                                      'depth': 0}}
    edges = []
    queue = [(kind, value, 0)]
    while queue:
        if clock() - t0 > max_seconds:
            dossier['pivot_log'].append(
                {'event': 'time_budget', 'note': 'سقف زمن التشغيل '
                 'وصل — التفرّع وقف هنا والنتائج جزئية بصراحة.'})
            break
        nkind, nvalue, depth = queue.pop(0)
        nid = _node_id(nkind, nvalue)
        engines = ENGINES.get(nkind) or []
        results = []
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=max(1, len(engines))) as ex:
            futs = {ex.submit(fn, nvalue, ctx): key for key, fn in engines}
            for fut in concurrent.futures.as_completed(futs):
                key = futs[fut]
                st = clock()
                try:
                    r = fut.result()
                except Exception:
                    r = _empty(key)
                    r['facts'].append('المحرّك ده فشل داخليًا — '
                                       'نتيجته مش معروفة.')
                r['node'] = nid
                results.append(r)
                manifest.append({
                    'tool': 'xs-%s' % key, 'version': '',
                    'status': 'SUCCESS' if r['status'] in ('ok', 'empty')
                              else ('SKIPPED' if r['status'] == 'unavailable'
                                    else 'FAILED'),
                    'reason': '' if r['status'] in ('ok', 'empty')
                              else (r['facts'][0] if r['facts'] else ''),
                    'seconds': 0})
        dossier['results'][nid] = results
        if depth >= MAX_DEPTH:
            continue
        cand = []
        for r in results:
            for k2, v2 in (r.get('ids') or []):
                cand.append((k2, v2, r['engine']))
            for k2, v2 in extract_identifiers(r.get('facts') or [],
                                              r.get('accounts') or []):
                cand.append((k2, v2, r['engine']))
        added = 0
        seen_here = set()
        for k2, v2, via in cand:
            if added >= MAX_IDS_PER_NODE:
                break
            nid2 = _node_id(k2, v2)
            if nid2 in nodes or nid2 in seen_here:
                continue
            seen_here.add(nid2)
            if len(nodes) >= max_nodes:
                dossier['pivot_log'].append(
                    {'event': 'node_cap', 'note': 'سقف العُقد (%d) '
                     'وصل — معرّفات إضافية اتخطت.' % max_nodes})
                break
            nodes[nid2] = {'id': nid2, 'kind': k2, 'value': v2,
                           'depth': depth + 1}
            edges.append({'from': nid, 'to': nid2, 'via': via})
            queue.append((k2, v2, depth + 1))
            added += 1
            dossier['pivot_log'].append(
                {'event': 'pivot', 'from': nid, 'to': nid2,
                 'via': via, 'depth': depth + 1})
    dossier['nodes'] = sorted(nodes.values(),
                              key=lambda n: (n['depth'], n['id']))
    dossier['edges'] = edges
    png = os.path.join(outdir, 'graph.png')
    os.makedirs(outdir, exist_ok=True)
    dossier['graph_png'] = render_graph_png(dossier['nodes'], edges, png)
    if not dossier['graph_png'] and os.path.exists(png):
        try:
            os.remove(png)
        except Exception:
            pass
    _write_outputs(dossier, manifest, outdir)
    return dossier


def _write_outputs(dossier, manifest, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'xs.json'), 'w', encoding='utf-8') as f:
        json.dump(dossier, f, ensure_ascii=False, indent=1)
    with open(os.path.join(outdir, 'graph.json'), 'w', encoding='utf-8') as f:
        json.dump({'nodes': dossier.get('nodes') or [],
                   'edges': dossier.get('edges') or []},
                  f, ensure_ascii=False, indent=1)
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    L = []
    for nid, results in (dossier.get('results') or {}).items():
        for r in results:
            L.append('=== %s @ %s ===' % (r['engine'], nid))
            L += r.get('facts') or []
            for a in r.get('accounts') or []:
                L.append('حساب %s: %s' % (a.get('site'), a.get('url')))
            L.append('')
    with open(os.path.join(outdir, 'report.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(L))


def main(argv):
    if len(argv) == 3 and argv[1] == 'classify':
        c = classify_seed(argv[2])
        print(c['target'] if c else 'invalid')
        return 0 if c else 1
    if len(argv) == 4 and argv[1] == 'run':
        d = run_search(argv[2], argv[3])
        print('xsearch done: %d nodes, %d edges, graph_png=%s'
              % (len(d.get('nodes') or []), len(d.get('edges') or []),
                 d.get('graph_png')))
        return 0
    print('usage: xsearch.py classify "<seed>" | run <xs:k:v> <outdir>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
