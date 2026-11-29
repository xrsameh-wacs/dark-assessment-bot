#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
expiry_track.py — تتبّع انتهاء الشهادات والدومينات (v19).

الاستخدام:
    python3 expiry_track.py register <domains-csv> <expiry-watch.json> <status.txt>
    python3 expiry_track.py check    <expiry-watch.json> <out-dir>
    python3 expiry_track.py status   <domains-csv>

- register: بيستدعى من وظيفة expiry في scan.yml لما المالك يختار
  «تأكيد + تتبّع الانتهاء»: بيجيب تاريخ انتهاء شهادة كل دومين
  (TLS handshake على 443) وتاريخ انتهاء تسجيله (RDAP الرسمي)،
  وبيسجلهم في ملف المتابعة expiry-watch.json اللي عايش على برانش
  intel-data (نفس نمط leak-watch.json / footprint-watch.json —
  قراءة/كتابة الملف بدوال leak_track نفسها)، وبيكتب status.txt
  بحالة اللحظة دي عشان الـ workflow يبعتها للمالك.
- check: بيستدعى من workflow مجدول يومي (expirycheck.yml): بيعيد
  جلب التواريخ لكل دومين متابَع، وبيكتب out/alerts.txt بالتنبيهات
  المستحقة بس + out/expiry-watch.json المحدّث — والـ workflow
  بيبعت التنبيه وبيحفظ الملف الجديد. مفيش تنبيه مستحق = ملف
  تنبيهات فاضي = صمت.

منطق العتبات (30 / 14 / 7 يوم + منتهي): كل نوع (شهادة/دومين) ليه
آخر مرحلة اتنبّه عنها (last_alert) متخزنة في ملف المتابعة. التنبيه
بيطلع بس لما المرحلة الحالية تبقى أخطر من آخر مرحلة متنبّه عنها —
يعني تنبيه واحد لكل عتبة في دورة الانتهاء الواحدة، ومفيش سبام
يومي. ولو التاريخ اتقدّم لقدام تاني (تجديد) المرحلة بتتصفّر/ترجع
لمرحلتها فالتنبيهات بتتسلّح من جديد للدورة الجاية.

المصادر (اتحقّق منها حيًا يوم البناء — الأدلة في TESTS-V19.md):
- انتهاء الدومين: RDAP — https://rdap.org/domain/<d> بيحوّل لسجل
  الـ TLD الرسمي (bootstrap IANA)، وحدث «expiration» في events.
  تغطية RDAP بتختلف حسب السجل: دومينات من سجلات من غير RDAP أو
  من غير حدث انتهاء بترجع «مش متاح» بصراحة، مش تاريخ متخترع.
- انتهاء الشهادة: TLS handshake مباشر على المنفذ 443 وقراءة
  notAfter من شهادة الخادم (ssl القياسية) — بيحتاج خروج مباشر
  على 443 في بيئة التشغيل (GitHub Actions تمام؛ البوت على Render
  بيستخدم نفس المنطق لفحص /expiry الفوري).
"""
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — footprint_track.py عمل كده قبلي).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

THRESHOLDS = (30, 14, 7)
# خطورة كل مرحلة: الأكبر = أخطر. None = لسه بره أي مرحلة تنبيه.
URGENCY = {None: 0, 30: 1, 14: 2, 7: 3, 'expired': 4}
RDAP_URL = 'https://rdap.org/domain/%s'
RDAP_TIMEOUT = 25
CERT_TIMEOUT = 15
_UA = {'User-Agent': 'dark-assessment-bot expiry-check (owner asset monitoring)'}


# ------------------------------------------------------------ التواريخ --
def _iso_date(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d')


def days_left(date_str, now=None):
    """أيام باقية لحد تاريخ انتهاء (YYYY-MM-DD) — سالبة = عدى."""
    if not date_str:
        return None
    try:
        exp = datetime.strptime(date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    now = now or datetime.now(timezone.utc)
    return (exp.date() - now.date()).days


def band_for(days):
    """مرحلة التنبيه الحالية لعدد أيام باقية: None/30/14/7/'expired'."""
    if days is None:
        return None
    if days < 0:
        return 'expired'
    if days <= 7:
        return 7
    if days <= 14:
        return 14
    if days <= 30:
        return 30
    return None


def evaluate(days, last_alert):
    """قرار التنبيه لنوع واحد (شهادة أو دومين).

    بيرجع (مرحلة التنبيه أو None, قيمة last_alert الجديدة):
    - المرحلة الحالية أخطر من آخر تنبيه → تنبيه + تحديث last_alert.
    - التاريخ اتقدّم (تجديد) والمرحلة رجعت أخف → مفيش تنبيه، و
      last_alert بيرجع للمرحلة الحالية (إعادة تسليح للدورة الجاية).
    - نفس المرحلة → صمت، last_alert زي ما هو."""
    band = band_for(days)
    if band is None:
        return None, None
    if URGENCY[band] > URGENCY[last_alert]:
        return band, band
    if URGENCY[band] < URGENCY[last_alert]:
        return None, band
    return None, last_alert


# ------------------------------------------------------- انتهاء الدومين --
def parse_rdap_expiry(data):
    """استخراج تاريخ انتهاء التسجيل من رد RDAP (قاموس JSON).

    حدث «expiration» هو الأساسي؛ «registrar expiration» بديل أخير
    (سجلات زي nic.ly بتبعت الاتنين بنفس التاريخ عادة). مفيش حدث
    انتهاء = None (السجل مش بينشره — مش تاريخ متخترع)."""
    if not isinstance(data, dict):
        return None
    events = data.get('events') or []
    by_action = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        action = str(e.get('eventAction') or '').strip().lower()
        date = e.get('eventDate')
        if action and date and action not in by_action:
            by_action[action] = date
    raw = by_action.get('expiration') or by_action.get('registrar expiration')
    if not raw:
        return None
    try:
        txt = str(raw).replace('Z', '+00:00')
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%d')


def fetch_domain_expiry(domain, opener=None):
    """جلب تاريخ انتهاء الدومين من RDAP → (تاريخ أو None, الحالة).

    الحالة: 'ok' (لقي تاريخ) / 'no-data' (السجل رد بس من غير حدث
    انتهاء، أو الدومين مش موجود عنده) / 'error' (تعذّر الوصول)."""
    req = urllib.request.Request(RDAP_URL % domain, headers=_UA)
    try:
        op = opener or urllib.request.urlopen
        with op(req, timeout=RDAP_TIMEOUT) as r:
            data = json.loads(r.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as e:
        return None, 'no-data' if e.code == 404 else 'error'
    except Exception:
        return None, 'error'
    exp = parse_rdap_expiry(data)
    return (exp, 'ok') if exp else (None, 'no-data')


# ------------------------------------------------------- انتهاء الشهادة --
def parse_cert_notafter(notafter):
    """تحويل notAfter بتاع getpeercert ('Dec 25 22:56:35 2026 GMT')
    لتاريخ YYYY-MM-DD بـ ssl.cert_time_to_seconds القياسية."""
    if not notafter:
        return None
    try:
        return _iso_date(ssl.cert_time_to_seconds(notafter))
    except Exception:
        return None


def fetch_cert_expiry(domain):
    """تاريخ انتهاء شهادة الدومين بـ TLS handshake على 443.

    بيرجع (تاريخ أو None, الحالة): 'ok' / 'error' (تعذّر الاتصال أو
    مفيش شهادة — الدومين ممكن يكون من غير HTTPS أصلاً، وده بيتصاغ
    «تعذّر» مش تاريخ وهمي). عناوين IP الخاصة/المحلية بتترفض قبل
    الاتصال (حماية SSRF أساسية — الهدف دومينات المالك المعتمدة)."""
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return None, 'error'
    import ipaddress
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local \
                or addr.is_reserved or addr.is_multicast:
            return None, 'error'
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=CERT_TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as ss:
                cert = ss.getpeercert()
    except Exception:
        return None, 'error'
    exp = parse_cert_notafter((cert or {}).get('notAfter'))
    return (exp, 'ok') if exp else (None, 'error')


def fetch_status(domain, fetcher=None):
    """حالة دومين واحد: شهادة + تسجيل. fetcher بديل للاختبارات:
    دالة (domain) → {'cert': (تاريخ, حالة), 'domain': (تاريخ, حالة)}."""
    if fetcher is not None:
        got = fetcher(domain)
        cert, dom = got['cert'], got['domain']
    else:
        cert = fetch_cert_expiry(domain)
        dom = fetch_domain_expiry(domain)
    now = datetime.now(timezone.utc)
    return {'domain_name': domain,
            'cert': {'expires': cert[0], 'state': cert[1],
                     'days': days_left(cert[0], now)},
            'domain': {'expires': dom[0], 'state': dom[1],
                       'days': days_left(dom[0], now)}}


# ------------------------------------------------------------- الصياغة --
def _kind_line(emoji, label, info):
    if info['state'] == 'ok':
        d = info['days']
        if d < 0:
            return '%s %s: انتهت يوم %s (من %d يوم)' % (emoji, label, info['expires'], -d)
        if d == 0:
            return '%s %s: بتنتهي النهاردة (%s)' % (emoji, label, info['expires'])
        return '%s %s: بتنتهي يوم %s — فاضل %d يوم' % (emoji, label, info['expires'], d)
    if info['state'] == 'no-data':
        return '%s %s: السجل مش بينشر تاريخ انتهاء — مش متاح' % (emoji, label)
    return '%s %s: تعذّر جلبها دلوقتي' % (emoji, label)


def format_status_ar(st):
    """سطرا حالة دومين واحد بالمصري (شهادة + تسجيل)."""
    return '%s\n%s' % (_kind_line('🔐', 'شهادة %s' % st['domain_name'], st['cert']),
                       _kind_line('🌐', 'تسجيل %s' % st['domain_name'], st['domain']))


def _alert_lines(domain, kind, info, band):
    label = 'الشهادة' if kind == 'cert' else 'تسجيل الدومين'
    emoji = '🔐' if kind == 'cert' else '🌐'
    d = info['days']
    if band == 'expired':
        head = '🚨 %s %s انتهت خلاص يوم %s (من %d يوم)' % (emoji, label, info['expires'], -d)
    elif d == 0:
        head = '🚨 %s %s بتنتهي النهاردة (%s)' % (emoji, label, info['expires'])
    else:
        head = '⏰ %s %s بتاعة %s هتنتهي يوم %s — فاضل %d يوم بس' % (
            emoji, label, domain, info['expires'], d)
    fix = ('جدّدها من بدري: لو الشهادة خلّي التجديد التلقائي شغال '
           '(Let\'s Encrypt مثلاً)، ولو الدومين فعّل التجديد التلقائي '
           'عند المسجّل — موقع واقع عشان انتهاء بينسّى هو أرخص '
           'انقطاع ممكن يتلحق.' if kind == 'cert' else
           'جدّد تسجيل الدومين عند المسجّل وفعّل التجديد التلقائي — '
           'دومين انتهى وماتجددش ممكن يضيع منك نهائيًا.')
    return ['%s:' % domain, head, fix, '']


# -------------------------------------------------------------- الأوضاع --
def register(csv, watch_path, status_path, fetcher=None):
    """تسجيل/تحديث دومينات في ملف المتابعة + كتابة حالة اللحظة.

    مرحلة التنبيه الابتدائية لكل نوع = مرحلته الحالية، فأول فحص
    مجدول مش هيعيد التنبيه عن حاجة المالك شافها في رسالة الحالة
    بتاعة التسجيل — التنبيه الجاي عند عبور عتبة أخطر. بيرجع عدد
    الدومينات اللي اتسجلت."""
    domains = [d.strip() for d in (csv or '').split(',') if d.strip()]
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    lines = ['⏰ اتسجل تتبّع انتهاء الشهادات والدومينات — الحالة دلوقتي:']
    n = 0
    for d in domains:
        st = fetch_status(d, fetcher)
        old = watch['watched'].get(d) or {}
        entry = {'since': old.get('since') or now, 'updated': now}
        for kind in ('cert', 'domain'):
            info = st[kind]
            prev = old.get(kind) or {}
            if info['state'] == 'ok':
                entry[kind] = {'expires': info['expires'],
                               'last_alert': band_for(info['days'])}
            else:
                # جلب فاشل/مش منشور: الاحتفاظ بآخر تاريخ معروف بدل مسحه
                entry[kind] = {'expires': prev.get('expires'),
                               'last_alert': prev.get('last_alert')}
        watch['watched'][d] = entry
        lines.append('')
        lines.append(format_status_ar(st))
        n += 1
    lines.append('')
    lines.append('المتابعة يومية: تنبيه عند 30 و14 و7 يوم قبل الانتهاء '
                 'وعند الانتهاء نفسه — مرة واحدة لكل مرحلة، ومفيش '
                 'رسايل في الأيام العادية.')
    save_watch(watch_path, watch)
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return n


def check(watch_path, out_dir, fetcher=None):
    """إعادة فحص المتابَعين وكتابة التنبيهات المستحقة + الأساس المحدّث.

    بيرجع عدد التنبيهات. alerts.txt بيبقى فاضي لو مفيش حاجة مستحقة
    (الـ workflow بيبعت بس لو الملف فيه محتوى). فشل جلب نوع بيخلّي
    قيمه القديمة زي ما هي — مفيش تنبيه مبني على بيانات ناقصة."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    n_alerts = 0
    for d in sorted(watch['watched']):
        entry = watch['watched'][d]
        st = fetch_status(d, fetcher)
        for kind in ('cert', 'domain'):
            info = st[kind]
            cur = entry.get(kind) or {}
            if info['state'] != 'ok':
                continue  # مفيش بيانات جديدة موثوقة — القديم زي ما هو
            band, new_last = evaluate(info['days'], cur.get('last_alert'))
            if band is not None:
                alerts.extend(_alert_lines(d, kind, info, band))
                n_alerts += 1
            entry[kind] = {'expires': info['expires'], 'last_alert': new_last}
        entry['updated'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'expiry-watch.json'), watch)
    return n_alerts


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('expiry-track register: %d domains watched' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('expiry-track check: %d alerts' % n)
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        for d in [x.strip() for x in argv[2].split(',') if x.strip()]:
            print(format_status_ar(fetch_status(d)))
        return 0
    print('usage: expiry_track.py register <csv> <watch.json> <status.txt> | '
          'check <watch.json> <out-dir> | status <csv>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
