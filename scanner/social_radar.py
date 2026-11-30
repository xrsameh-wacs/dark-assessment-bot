#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«رادار الذكر الاجتماعي» (v64) — بحث ذكر مصطلح واحد
بتاع المالك في المنصات الاجتماعية والمنتديات العامة.

الهدف القانوني: sr:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر (بلا مفاتيح، متوازية، حالة صدق لكل مصدر):
- Reddit: واجهة البحث JSON العامة (search.json).
- Hacker News: واجهة Algolia العامة المجانية.
- DuckDuckGo Lite: بحث ويب عام (منتديات ومواقع نقاش).
النتيجة موحدة: عنوان + مجتمع/مصدر + تاريخ + رابط +
مقتطف قصير من بيانات الفهرس العامة بس. الدمج بلا تكرار
والترتيب بالتاريخ تنازليًا (اللي من غير تاريخ في الآخر
بصراحة).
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
TIMEOUT = 20
REDDIT_URL = ('https://www.reddit.com/search.json?q=%s'
              '&sort=new&limit=25&restrict_sr=0')
HN_URL = 'https://hn.algolia.com/api/v1/search?query=%s&hitsPerPage=25'
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'


def classify_term(text):
    """تصنيف مصطلح الرادار → قاموس أو None (قواعد v59 + sr:)."""
    t = (text or '').strip()
    if t.startswith('sr:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'sr:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('sr:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def _iso(ts):
    try:
        return time.strftime('%Y-%m-%d', time.gmtime(float(ts)))
    except Exception:
        return ''


def parse_reddit(text):
    """تحويل رد Reddit search.json لعناصر موحدة. شكل غير
    متوقع → None. العينة: socialradar_reddit.json."""
    try:
        data = json.loads(text)
        children = data['data']['children']
    except Exception:
        return None
    out = []
    for ch in children:
        d = (ch or {}).get('data') or {}
        if not d.get('permalink'):
            continue
        out.append({'source': 'reddit',
                    'title': (d.get('title') or '')[:200],
                    'community': 'r/' + (d.get('subreddit') or ''),
                    'url': 'https://www.reddit.com' + d['permalink'],
                    'date': _iso(d.get('created_utc')),
                    'snippet': (d.get('selftext') or '')[:240]})
    return out


def parse_hn(text):
    """تحويل رد HN Algolia لعناصر موحدة. شكل غير متوقع →
    None. العينة: socialradar_hn.json."""
    try:
        data = json.loads(text)
        hits = data['hits']
    except Exception:
        return None
    out = []
    for h in hits:
        title = h.get('title') or h.get('story_title') or ''
        url = h.get('url') or h.get('story_url') or ''
        if not url and h.get('objectID'):
            url = 'https://news.ycombinator.com/item?id=%s' % h['objectID']
        if not url:
            continue
        date = (h.get('created_at') or '')[:10]
        out.append({'source': 'hn', 'title': title[:200],
                    'community': 'Hacker News', 'url': url,
                    'date': date,
                    'snippet': (h.get('comment_text') or
                                h.get('story_text') or '')[:240]})
    return out


def _fetch_reddit(term, opener=None):
    url = REDDIT_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_reddit(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_hn(term, opener=None):
    url = HN_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_hn(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_ddg(term, opener=None):
    q = urllib.parse.quote_plus('"%s"' % term)
    try:
        status, body = paste_track._http_get(DDG_LITE_URL % q,
                                             TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in
                             name_track._DDG_CHALLENGE_MARKERS):
        return None, 'error'
    return [{'source': 'ddg', 'title': a.get('title') or '',
             'community': a.get('domain') or '', 'url': a['url'],
             'date': '', 'snippet': ''}
            for a in name_track.parse_ddg_lite(body)], 'ok'


SOURCES = [('reddit', 'Reddit (بحث JSON العام)', _fetch_reddit),
           ('hn', 'Hacker News (Algolia)', _fetch_hn),
           ('ddg', 'DuckDuckGo (ويب/منتديات)', _fetch_ddg)]
SOURCE_NOTES = {
    'ok': 'المصدر رد والنتائج من فهرسه العام.',
    'error': 'المصدر مردش أو رجع شكل غير متوقع/صفحة تحدي — '
             'اتسجلت الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (socialradar.json)."""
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
    out.sort(key=lambda r: r.get('date') or '', reverse=True)
    return {'term': term, 'kind': c['kind'] if c else None,
            'kind_ar': c['kind_ar'] if c else None,
            'results': out[:MAX_RESULTS],
            'results_total': len(out), 'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'socialradar.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _fn in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'sr-%s' % key, 'version': '',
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
        L.append('%s | %s | %s | %s' % (r['source'], r['date'] or '—',
                                        r['title'], r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف رادار الذكر الاجتماعي غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('socialradar: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: social_radar.py search <sr:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
