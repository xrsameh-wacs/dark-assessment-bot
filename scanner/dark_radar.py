#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«رادار الويب المظلم» (v67) — بحث مصطلحات المالك في
فهارس onion العامة على الويب العادي (Ahmia وغيرها).

الهدف القانوني: dr:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر (بلا مفاتيح، على الويب العادي بس):
- Ahmia (ahmia.fi): محرك بحث onion عام شغال على الويب
  العادي ونتائجه صفحات HTML عامة.
- OnionLand Search: فهرس onion عام تانٍ (best-effort).
النتيجة: عنوان الخدمة + رابط onion (زي ما الفهرس عارضه)
+ وصف الفهرس — بيانات الفهرس الوصفية بس.

**قاعدة صارمة: ممنوع فتح/جلب أي خدمة onion نفسها** —
الكود ده بيطلب صفحات الفهارس العامة على الويب العادي
بس، وروابط الـonion بتتعرض كنص من الفهرس ومش بتتفتح
أبدًا (في حارس اختبار بيأكد إن مفيش طلب راح لنطاق
.onion).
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
import paste_search  # noqa: E402
import paste_track  # noqa: E402

MAX_RESULTS = 40
TIMEOUT = 25
AHMIA_URL = 'https://ahmia.fi/search/?q=%s'
ONIONLAND_URL = 'https://onionlandsearchengine.com/search?q=%s'
_ONION_A_RE = re.compile(
    r'<a[^>]+href="(https?://[A-Za-z0-9.]+\.onion[^"]*)"[^>]*>(.*?)</a>',
    re.S | re.I)
_DESC_RE = re.compile(r'<p[^>]*>(.*?)</p>', re.S | re.I)


def _clean(text):
    return html_mod.unescape(re.sub(r'<[^>]+>', '', text or '')).strip()


def classify_term(text):
    """تصنيف مصطلح الرادار → قاموس أو None (قواعد v59 + dr:)."""
    t = (text or '').strip()
    if t.startswith('dr:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'dr:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('dr:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def parse_onion_index(page, source):
    """استخراج خدمات onion من صفحة فهرس عامة: رابط onion +
    عنوان الرابط + أول فقرة وصف بعده. الصفحة نفسها لازم
    تكون من نطاق الفهرس (بتتأكد في fetch) — الروابط
    المستخرجة مش بتتفتح أبدًا. العينات:
    darkradar_ahmia.html / darkradar_onionland.html."""
    if not page:
        return None
    out, seen = [], set()
    for m in _ONION_A_RE.finditer(page):
        url = html_mod.unescape(m.group(1))
        if url in seen:
            continue
        seen.add(url)
        desc = ''
        pm = _DESC_RE.search(page, m.end())
        if pm:
            desc = _clean(pm.group(1))[:300]
        out.append({'source': source,
                    'title': _clean(m.group(2))[:200] or url,
                    'onion': url, 'description': desc})
    return out


def _fetch_index(url_tmpl, source, term, opener=None):
    url = url_tmpl % urllib.parse.quote_plus(term)
    host = urllib.parse.urlparse(url).netloc.lower()
    assert '.onion' not in host  # حارس برمجي: الفهرس على الويب العادي بس
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_onion_index(body, source)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


SOURCES = [('ahmia', 'Ahmia (ahmia.fi)', AHMIA_URL),
           ('onionland', 'OnionLand Search', ONIONLAND_URL)]
SOURCE_NOTES = {
    'ok': 'الفهرس رد والنتائج من بياناته الوصفية العامة.',
    'error': 'الفهرس مردش أو رجع شكل غير متوقع — اتسجلت '
             'الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (darkradar.json)."""
    c = classify_term(term)
    sources, results = {}, []
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {key: ex.submit(_fetch_index, tmpl, key, term, opener)
                for key, _label, tmpl in SOURCES}
        for key, _label, _tmpl in SOURCES:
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
        if r['onion'] in seen:
            continue
        seen.add(r['onion'])
        out.append(r)
    return {'term': term, 'kind': c['kind'] if c else None,
            'kind_ar': c['kind_ar'] if c else None,
            'results': out[:MAX_RESULTS],
            'results_total': len(out), 'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'darkradar.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _tmpl in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'dr-%s' % key, 'version': '',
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
        L.append('%s | %s | %s' % (r['title'], r['onion'],
                                   r['description'][:80]))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف رادار الويب المظلم غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('darkradar: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: dark_radar.py search <dr:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
