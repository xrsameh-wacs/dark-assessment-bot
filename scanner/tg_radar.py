#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«رادار تيليجرام العام» (v62) — بحث ذكر مصطلح واحد بتاع
المالك في القنوات/المجموعات العامة عبر فهارس البحث العامة.

الهدف القانوني: tg:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر (بلا مفاتيح، متوازية، حالة صدق لكل مصدر):
- DuckDuckGo Lite بأسئلة site:t.me و site:t.me/s — معاينات
  القنوات العامة نفسها مفهرسة هناك.
- Bing العام (HTML) بنفس الأسئلة كمصدر تانٍ مستقل.
النتيجة: القناة + رابط الرسالة + مقتطف قصير من المعاينة
العامة المفهرسة بس (عنوان/مقتطف نتيجة البحث) — مفيش جلب
لمحتوى قنوات خاصة ولا أي تفاعل مع تيليجرام نفسه.
التواريخ: محركات البحث العامة مش بترجع تاريخ رسالة موثوق
في المعاينة، فحقل التاريخ فاضي بصراحة بدل اختراعه.
"""
import html as html_mod
import json
import os
import re
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import name_track  # noqa: E402
import paste_search  # noqa: E402
import paste_track  # noqa: E402

MAX_RESULTS = 40
TIMEOUT = 20
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
BING_URL = 'https://www.bing.com/search?q=%s&count=30'

_LINK_RE = re.compile(
    r"<a[^>]+href=['\"]([^'\"]+)['\"][^>]*class=['\"]result-link['\"]|"
    r"<a[^>]+class=['\"]result-link['\"][^>]+href=['\"]([^'\"]+)['\"]",
    re.I)
_SNIP_RE = re.compile(r"class=['\"]result-snippet['\"][^>]*>(.*?)</td>", re.S | re.I)
_BING_BLOCK_RE = re.compile(r'<li class="b_algo".*?</li>', re.S)
_BING_A_RE = re.compile(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_BING_P_RE = re.compile(r'<p[^>]*>(.*?)</p>', re.S)


def _clean(text):
    return html_mod.unescape(re.sub(r'<[^>]+>', '', text or '')).strip()


def classify_term(text):
    """تصنيف مصطلح الرادار → قاموس أو None (قواعد v59 + tg:)."""
    t = (text or '').strip()
    if t.startswith('tg:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'tg:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('tg:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def _unwrap_ddg(href):
    url = href
    if url.startswith('//'):
        url = 'https:' + url
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    if qs.get('uddg'):
        url = qs['uddg'][0]
    return url


def _channel_of(url):
    """اسم القناة من رابط t.me (بيتعامل مع صيغة /s/ كمان)."""
    parts = [p for p in urllib.parse.urlparse(url).path.split('/') if p]
    if not parts:
        return ''
    if parts[0] == 's' and len(parts) > 1:
        return parts[1]
    return parts[0]


def _mk(source, url, title, snippet, variant_label):
    return {'source': source, 'channel': _channel_of(url),
            'title': _clean(title)[:200], 'url': url,
            'date': '', 'snippet': _clean(snippet)[:240],
            'variant': variant_label}


def parse_ddg_tme(page):
    """استخراج نتائج t.me من صفحة DDG Lite: رابط النتيجة +
    خلية المقتطف اللي بعده. أنماط مختبرة على عينة واقعية
    الشكل (tests/samples/tgradar_ddg.html)."""
    if not page:
        return None
    out, seen = [], set()
    links = []
    for m in _LINK_RE.finditer(page):
        href = m.group(1) or m.group(2)
        links.append((m.end(), _unwrap_ddg(href)))
    snippets = [(m.start(), _clean(m.group(1)))
                for m in _SNIP_RE.finditer(page)]
    for i, (end, url) in enumerate(links):
        host = urllib.parse.urlparse(url).netloc.lower()
        if host != 't.me' or url in seen:
            continue
        seen.add(url)
        snip = ''
        nxt = links[i + 1][0] if i + 1 < len(links) else len(page) + 1
        for spos, stext in snippets:
            if end <= spos < nxt:
                snip = stext
                break
        out.append({'url': url, 'snippet': snip})
    return out


def parse_bing_tme(page):
    """استخراج نتائج t.me من صفحة Bing HTML العامة
    (li.b_algo → h2/a + p). عينة: tgradar_bing.html."""
    if not page:
        return None
    out, seen = [], set()
    for block in _BING_BLOCK_RE.findall(page):
        m = _BING_A_RE.search(block)
        if not m:
            continue
        url = html_mod.unescape(m.group(1))
        host = urllib.parse.urlparse(url).netloc.lower()
        if host != 't.me' or url in seen:
            continue
        seen.add(url)
        pm = _BING_P_RE.search(block)
        out.append({'url': url, 'title': _clean(m.group(2)),
                    'snippet': _clean(pm.group(1)) if pm else ''})
    return out


def _fetch_ddg(term, opener=None):
    items = []
    for q_tmpl, label in (('site:t.me/s "%s"', 'معاينة قناة (t.me/s)'),
                          ('site:t.me "%s"', 'رابط تيليجرام (t.me)')):
        q = urllib.parse.quote_plus(q_tmpl % term)
        try:
            status, body = paste_track._http_get(
                DDG_LITE_URL % q, TIMEOUT, opener)
        except Exception:
            return None, 'error'
        low = (body or '').lower()
        if status != 200 or any(m in low for m in
                                 name_track._DDG_CHALLENGE_MARKERS):
            return None, 'error'
        parsed = parse_ddg_tme(body)
        if parsed is None:
            return None, 'error'
        items += [_mk('ddg', p['url'], '', p['snippet'], label)
                  for p in parsed]
    return items, 'ok'


def _fetch_bing(term, opener=None):
    q = urllib.parse.quote_plus('site:t.me "%s"' % term)
    try:
        status, body = paste_track._http_get(BING_URL % q, TIMEOUT,
                                             opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_bing_tme(body)
    if parsed is None:
        return None, 'error'
    return [_mk('bing', p['url'], p['title'], p['snippet'],
                'رابط تيليجرام (t.me)') for p in parsed], 'ok'


SOURCES = [('ddg', 'DuckDuckGo Lite (site:t.me)', _fetch_ddg),
           ('bing', 'Bing العام (site:t.me)', _fetch_bing)]
SOURCE_NOTES = {
    'ok': 'المصدر رد والنتائج من معايناته العامة المفهرسة.',
    'error': 'المصدر مردش أو رجع صفحة تحدي/شكل غير متوقع — '
             'اتسجلت الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (بيتكتب tgradar.json)."""
    c = classify_term(term)
    sources, results = {}, []
    with ThreadPoolExecutor(max_workers=2) as ex:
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
    return {'term': term, 'kind': c['kind'] if c else None,
            'kind_ar': c['kind_ar'] if c else None,
            'results': out[:MAX_RESULTS],
            'results_total': len(out), 'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'tgradar.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _fn in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'tg-%s' % key, 'version': '',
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
        L.append('@%s | %s | %s' % (r['channel'], r['snippet'][:80],
                                    r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف رادار تيليجرام غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('tgradar: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: tg_radar.py search <tg:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
