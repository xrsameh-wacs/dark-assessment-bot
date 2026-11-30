#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«رادار التورنت وشبكات المشاركة» (v70) — بحث مصطلحات
المالك في فهارس التورنت العامة المتاحة برمجيًا بلا مفتاح.

الهدف القانوني: tr:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر:
- apibay (واجهة JSON العامة لفهرس TPB).
- YTS API العام (أفلام/محتوى مرئي).
- DuckDuckGo Lite بأسئلة site:1337x.to (فهرس عام تالت).
النتيجة: اسم الملف + حجمه + عدد المشاركين (seeders) +
تاريخ الظهور + رابط صفحة الفهرس.

**ممنوع منعًا باتًا**: تنزيل أي محتوى، أو جلب/طباعة
روابط magnet أو ملفات torrent. المستخرجات بتقرا حقول
بيانات وصفية محددة بس (name/size/seeders/added/id) —
حقل magnet في ردود الواجهات **مش بيتقري أصلًا**، وفي
حارس اختبار مزروع بقيمة magnet وهمية بيتأكد إنها مش
بتظهر في أي مخرج.
"""
import json
import os
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import name_track  # noqa: E402
import paste_search  # noqa: E402
import paste_track  # noqa: E402

MAX_RESULTS = 50
TIMEOUT = 25
APIBAY_URL = 'https://apibay.org/q.php?q=%s&cat=0'
YTS_URL = 'https://yts.mx/api/v2/list_movies.json?query_term=%s&limit=20'
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'


def classify_term(text):
    """تصنيف مصطلح الرادار → قاموس أو None (قواعد v59 + tr:)."""
    t = (text or '').strip()
    if t.startswith('tr:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'tr:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('tr:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def _int_or_none(v):
    try:
        return int(v)
    except Exception:
        return None


def _iso(ts):
    try:
        return time.strftime('%Y-%m-%d', time.gmtime(float(ts)))
    except Exception:
        return ''


def _fmt_size(raw):
    try:
        n = float(raw)
    except Exception:
        return str(raw or '')
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return '%.1f %s' % (n, unit)
        n /= 1024.0
    return ''


def parse_apibay(text):
    """تحويل رد apibay JSON لعناصر موحدة — بيقرا الحقول
    الوصفية بس (name/size/seeders/added/id) وبيتجاهل أي
    حقل تاني تجاهلًا تامًا (بما فيه magnet). شكل غير
    متوقع → None. العينة: torrentradar_apibay.json."""
    try:
        data = json.loads(text)
    except Exception:
        return None
    if not isinstance(data, list):
        return None
    out = []
    for d in data:
        if not isinstance(d, dict) or not d.get('name'):
            continue
        if str(d.get('id')) == '0':
            continue  # صف «مفيش نتائج» بتاع الواجهة نفسها
        out.append({'source': 'apibay',
                    'name': str(d['name'])[:200],
                    'size': _fmt_size(d.get('size')),
                    'seeders': _int_or_none(d.get('seeders')),
                    'date': _iso(d.get('added')),
                    'url': 'https://thepiratebay.org/description.php?id=%s'
                           % d.get('id')})
    return out


def parse_yts(text):
    """تحويل رد YTS API لعناصر موحدة — بيانات الفيلم
    الوصفية + حجم/مشاركو أول تورنت كمؤشرات حجم بس (من
    غير أي رابط/هاش). شكل غير متوقع → None. العينة:
    torrentradar_yts.json."""
    try:
        data = json.loads(text)
        movies = data['data']['movies']
    except Exception:
        return None
    out = []
    for m in movies:
        if not m.get('title') or not m.get('url'):
            continue
        size, seeds = '', None
        torrents = m.get('torrents') or []
        if torrents:
            size = str(torrents[0].get('size') or '')
            seeds = _int_or_none(torrents[0].get('seeds'))
        out.append({'source': 'yts', 'name': str(m['title'])[:200],
                    'size': size, 'seeders': seeds,
                    'date': str(m.get('year') or ''),
                    'url': str(m['url'])})
    return out


def _fetch_apibay(term, opener=None):
    url = APIBAY_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_apibay(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_yts(term, opener=None):
    url = YTS_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_yts(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_ddg(term, opener=None):
    q = urllib.parse.quote_plus('site:1337x.to "%s"' % term)
    try:
        status, body = paste_track._http_get(DDG_LITE_URL % q,
                                             TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in
                             name_track._DDG_CHALLENGE_MARKERS):
        return None, 'error'
    out = []
    for a in name_track.parse_ddg_lite(body):
        host = urllib.parse.urlparse(a['url']).netloc.lower()
        if '1337x' not in host:
            continue
        out.append({'source': 'ddg1337x',
                    'name': (a.get('title') or '')[:200],
                    'size': '', 'seeders': None, 'date': '',
                    'url': a['url']})
    return out, 'ok'


SOURCES = [('apibay', 'apibay (فهرس TPB العام)', _fetch_apibay),
           ('yts', 'YTS API (محتوى مرئي)', _fetch_yts),
           ('ddg1337x', '1337x عبر DuckDuckGo', _fetch_ddg)]
SOURCE_NOTES = {
    'ok': 'الفهرس رد والنتائج من بياناته الوصفية العامة.',
    'error': 'الفهرس مردش أو رجع شكل غير متوقع/صفحة تحدي '
             '— اتسجلت الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (torrentradar.json)."""
    c = classify_term(term)
    sources, results = {}, []
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {key: ex.submit(fn, term, opener)
                for key, _label, fn in SOURCES}
        for key, _label, _fn in SOURCES:
            try:
                items, st = futs[key].result(timeout=TIMEOUT * 3)
            except Exception:
                items, st = None, 'error'
            sources[key] = {'status': st,
                            'note': SOURCE_NOTES.get(st, '')}
            if items:
                results += items
    seen, out = set(), []
    for r in results:
        if r['url'] in seen:
            continue
        seen.add(r['url'])
        out.append(r)
    out.sort(key=lambda r: (r.get('seeders') or 0), reverse=True)
    return {'term': term, 'kind': c['kind'] if c else None,
            'kind_ar': c['kind_ar'] if c else None,
            'results': out[:MAX_RESULTS],
            'results_total': len(out), 'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'torrentradar.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _fn in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'tr-%s' % key, 'version': '',
            'status': 'SUCCESS' if st == 'ok' else 'FAILED',
            'reason': '' if st == 'ok' else
                      (res['sources'][key].get('note') or 'المصدر مردش'),
            'seconds': 0})
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    L = ['المصطلح: %s (%s)' % (res.get('term'), res.get('kind_ar') or '؟'),
         '']
    for r in res.get('results') or []:
        L.append('%s | حجم: %s | مشاركون: %s | %s | %s'
                 % (r['name'], r['size'] or '—',
                    r['seeders'] if r['seeders'] is not None else '—',
                    r['date'] or '—', r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف رادار التورنت غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('torrentradar: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: torrent_radar.py search <tr:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
