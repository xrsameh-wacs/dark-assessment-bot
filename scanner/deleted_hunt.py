#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«صيّاد المحذوفات» (v63) — لدومين/رابط/حساب المالك:
مقارنة فهرس Wayback CDX بالحالة الحية عشان يطلع المحتوى
المؤرشف اللي مش موجود دلوقتي (404/410/محذوف).

الهدف القانوني: dh:<قيمة> (دومين/رابط/اسم مستخدم بس).
المنطق:
- CDX بيجمع اللقطات المؤرشفة للهدف (لدومين: كل المسارات
  بـ collapse=urlkey وحد أقصى؛ لرابط/حساب: الرابط بعينه —
  الحساب بيتحول لروابط بروفايلات المنصات المعروفة).
- الفحوصات الحية مسقوفة (MAX_LIVE_CHECKS) وبتتعمل على
  الروابط اللي ليها أحدث لقطات الأول.
- «محذوف» = مؤرشف بلقطة 200 سابقة + الحالة الحية دلوقتي
  404/410. أي حالة حية غير مؤكدة (تايم أوت/حجب) بتتصنف
  «مش مؤكد» ومش بتتقال محذوفة.
- archive.today مصدر تانٍ best-effort بحالة صادقة (مفيش
  API رسمي — بنجرب صفحة البحث العامة وبنصرح بالفشل).
مفيش أي محتوى مؤرشف بيتنزل — بيانات اللقطات الوصفية بس.
"""
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paste_search  # noqa: E402
import paste_track  # noqa: E402

MAX_URLS = 400
MAX_LIVE_CHECKS = 25
MAX_RESULTS = 60
TIMEOUT = 25
CDX_URL = ('https://web.archive.org/cdx/search/cdx?url=%s'
           '&output=json&fl=timestamp,original,statuscode'
           '&collapse=urlkey&limit=%d')
ARCHIVE_TODAY_URL = 'https://archive.ph/%s'
PLATFORMS = ('https://twitter.com/%s', 'https://x.com/%s',
             'https://www.instagram.com/%s',
             'https://github.com/%s',
             'https://www.facebook.com/%s')
ALLOWED_KINDS = ('domain', 'url', 'username')
_AT_LINK_RE = re.compile(r'href="(https?://archive\.ph/[A-Za-z0-9]+)"')


def classify_term(text):
    """تصنيف هدف الصيّاد → قاموس أو None. الأنواع المقبولة:
    دومين/رابط/اسم مستخدم بس (قواعد مصنّف v59)."""
    t = (text or '').strip()
    if t.startswith('dh:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c or c['kind'] not in ALLOWED_KINDS:
        return None
    return {'target': 'dh:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('dh:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def target_urls(value, kind):
    """روابط الفحص من الهدف: دومين → هو نفسه (wildcard)،
    رابط → هو نفسه، يوزرنيم → روابط بروفايلات المنصات."""
    if kind == 'domain':
        return [value + '/*']
    if kind == 'url':
        return [value]
    return [p % value for p in PLATFORMS]


def parse_cdx(text):
    """تحويل رد CDX JSON (صفوف [timestamp, original,
    statuscode]) لتجميعات لكل رابط. شكل غير متوقع → None.
    الأنماط مختبرة على tests/samples/deletedhunt_cdx.json."""
    try:
        rows = json.loads(text)
    except Exception:
        return None
    if not isinstance(rows, list):
        return None
    agg = {}
    for row in rows:
        if not isinstance(row, list) or len(row) < 3:
            continue
        ts, url, status = str(row[0]), str(row[1]), str(row[2])
        if ts == 'timestamp' or not url.startswith('http'):
            continue
        a = agg.setdefault(url, {'url': url, 'snapshots': 0,
                                 'first_seen': ts, 'last_seen': ts,
                                 'last_live': ''})
        a['snapshots'] += 1
        a['first_seen'] = min(a['first_seen'], ts)
        a['last_seen'] = max(a['last_seen'], ts)
        if status.startswith('2'):
            a['last_live'] = max(a['last_live'], ts)
    return list(agg.values())


def _fmt_ts(ts):
    if len(ts) == 14 and ts.isdigit():
        return '%s-%s-%s' % (ts[:4], ts[4:6], ts[6:8])
    return ts


def default_live_checker(url):
    """فحص حي خفيف (HEAD وبعدين GET عند الحاجة) → كود حالة
    أو None لو مش مؤكد. بيتبدل في الاختبارات."""
    for method in ('HEAD', 'GET'):
        try:
            req = urllib.request.Request(
                url, method=method,
                headers={'User-Agent': 'dark-assessment-bot deletedhunt'})
            with urllib.request.urlopen(req, timeout=12) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            continue
    return None


def _fetch_cdx(query_url, opener=None):
    url = CDX_URL % (urllib.parse.quote(query_url, safe=''), MAX_URLS)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_cdx(body)
    if parsed is None:
        return None, 'error'
    return parsed, 'ok'


def _fetch_archive_today(value, opener=None):
    """best-effort: صفحة archive.ph للهدف — بنلقط روابط
    اللقطات بس. مفيش API رسمي فأي فشل = حالة صادقة."""
    url = ARCHIVE_TODAY_URL % urllib.parse.quote(value, safe='')
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200 or not body:
        return None, 'error'
    links = sorted(set(_AT_LINK_RE.findall(body)))
    return links, 'ok'


def search_once(value, kind, opener=None, live_checker=None):
    """صيد واحد كامل → قاموس النتيجة (deletedhunt.json)."""
    if live_checker is None:
        live_checker = default_live_checker
    queries = target_urls(value, kind)
    all_snaps, wb_status = [], 'ok'
    for q in queries:
        snaps, st = _fetch_cdx(q, opener=opener)
        if st != 'ok':
            wb_status = 'error'
            continue
        all_snaps += snaps
    by_url = {}
    for a in all_snaps:
        cur = by_url.get(a['url'])
        if cur is None or a['last_seen'] > cur['last_seen']:
            by_url[a['url']] = a
    cands = sorted(by_url.values(),
                   key=lambda a: a['last_seen'], reverse=True)
    checks = []
    for a in cands[:MAX_LIVE_CHECKS]:
        code = live_checker(a['url'])
        if code in (404, 410):
            state = 'deleted'
        elif code is None:
            state = 'unknown'
        elif 200 <= code < 400:
            state = 'alive'
        else:
            state = 'unknown'
        checks.append({'url': a['url'],
                       'snapshots': a['snapshots'],
                       'first_seen': _fmt_ts(a['first_seen']),
                       'last_seen': _fmt_ts(a['last_seen']),
                       'last_live': _fmt_ts(a['last_live']) if a['last_live'] else '',
                       'current_status': code,
                       'state': state})
    at_links, at_status = _fetch_archive_today(value, opener=opener)
    sources = {
        'wayback': {'status': wb_status,
                    'note': 'فهرس Wayback CDX رد بلقطات الهدف.'
                    if wb_status == 'ok' else
                    'فهرس Wayback مردش أو رجع شكل غير متوقع — '
                    'اتسجلت الحالة بصراحة.'},
        'live': {'status': 'ok',
                 'note': 'اتفحص حيًا %d رابط (السقف %d) من أصل '
                         '%d رابط مؤرشف فريد.'
                         % (len(checks), MAX_LIVE_CHECKS, len(cands))},
        'archivetoday': {'status': at_status,
                         'note': 'archive.today رد بـ%d رابط لقطة.'
                         % len(at_links or [])
                         if at_status == 'ok' else
                         'archive.today مردش/حجب (مفيش API رسمي) '
                         '— حالة صادقة، النتيجة معتمدة على '
                         'Wayback بس.'},
    }
    deleted = [c for c in checks if c['state'] == 'deleted']
    alive = [c for c in checks if c['state'] == 'alive']
    unknown = [c for c in checks if c['state'] == 'unknown']
    return {'target': value, 'kind': kind,
            'kind_ar': {'domain': 'دومين', 'url': 'رابط',
                        'username': 'اسم مستخدم'}.get(kind, kind),
            'deleted': deleted[:MAX_RESULTS], 'alive': alive,
            'unknown': unknown,
            'archived_urls_total': len(cands),
            'archive_today_links': (at_links or [])[:20],
            'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'deletedhunt.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key in ('wayback', 'live', 'archivetoday'):
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'dh-%s' % key, 'version': '',
            'status': 'SUCCESS' if st == 'ok' else 'FAILED',
            'reason': '' if st == 'ok' else
                      (res['sources'][key].get('note') or 'المصدر مردش'),
            'seconds': 0})
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    L = ['الهدف: %s (%s)' % (res.get('target'), res.get('kind_ar') or '؟'),
         'محذوف ومؤرشف: %d' % len(res.get('deleted') or []), '']
    for c in res.get('deleted') or []:
        L.append('%s | لقطات: %d | آخر ظهور حي: %s | الحالة: %s'
                 % (c['url'], c['snapshots'], c['last_live'] or '—',
                    c['current_status']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        c = classify_term(argv[2])
        if c is None:
            print('هدف صيّاد المحذوفات غير صالح')
            return 2
        res = search_once(c['value'], c['kind'])
        _write_outputs(res, argv[3])
        print('deletedhunt: %d محذوف' % len(res['deleted']))
        return 0
    print('الاستخدام: deleted_hunt.py search <dh:قيمة> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
