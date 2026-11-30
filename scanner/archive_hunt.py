#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«بحث الأرشيفات والمكتبات» (v69) — بحث مصطلحات المالك
في archive.org وOpen Library.

الهدف القانوني: ah:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر (بلا مفاتيح، متوازية، حالة صدق لكل مصدر):
- archive.org advancedsearch: كل الوسائط.
- archive.org نصوص/كتب (mediatype:texts — بحث فهرس
  النصوص الكاملة المتاح برمجيًا عبر نفس الواجهة).
- Open Library search.json: كتب ومؤلفون.
النتيجة: العنصر + نوعه + تاريخه + رابط الأرشيف —
بيانات وصفية بس، مفيش أي محتوى بيتنزل.
"""
import json
import os
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paste_search  # noqa: E402
import paste_track  # noqa: E402

MAX_RESULTS = 50
TIMEOUT = 25
IA_URL = ('https://archive.org/advancedsearch.php?q=%s'
          '&fl[]=identifier&fl[]=title&fl[]=date&fl[]=mediatype'
          '&rows=25&page=1&output=json')
IA_TEXTS_Q = '%s AND mediatype:texts'
OL_URL = 'https://openlibrary.org/search.json?q=%s&limit=25'
TYPE_AR = {'texts': 'نص/كتاب', 'movies': 'فيديو',
           'audio': 'صوت', 'software': 'برمجيات',
           'image': 'صور', 'data': 'بيانات', 'web': 'ويب',
           'collection': 'مجموعة', 'etree': 'صوت حي'}


def classify_term(text):
    """تصنيف مصطلح البحث → قاموس أو None (قواعد v59 + ah:)."""
    t = (text or '').strip()
    if t.startswith('ah:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'ah:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('ah:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def parse_ia(text, source):
    """تحويل رد archive.org advancedsearch لعناصر موحدة.
    شكل غير متوقع → None. العينة: archivehunt_ia.json."""
    try:
        data = json.loads(text)
        docs = data['response']['docs']
    except Exception:
        return None
    out = []
    for d in docs:
        ident = d.get('identifier')
        if not ident:
            continue
        out.append({'source': source,
                    'title': (d.get('title') or ident)[:200],
                    'type': TYPE_AR.get(d.get('mediatype'),
                                        d.get('mediatype') or ''),
                    'date': (d.get('date') or '')[:10],
                    'url': 'https://archive.org/details/%s' % ident})
    return out


def parse_ol(text):
    """تحويل رد Open Library search.json لعناصر موحدة.
    شكل غير متوقع → None. العينة: archivehunt_ol.json."""
    try:
        data = json.loads(text)
        docs = data['docs']
    except Exception:
        return None
    out = []
    for d in docs:
        key = d.get('key')
        if not key:
            continue
        authors = ', '.join(d.get('author_name') or [])
        title = d.get('title') or ''
        if authors:
            title = '%s — %s' % (title, authors)
        year = d.get('first_publish_year')
        out.append({'source': 'openlibrary', 'title': title[:200],
                    'type': 'كتاب (Open Library)',
                    'date': str(year) if year else '',
                    'url': 'https://openlibrary.org%s' % key})
    return out


def _fetch_ia(term, source, opener=None):
    q = term if source == 'ia' else IA_TEXTS_Q % term
    url = IA_URL % urllib.parse.quote(q)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_ia(body, source)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_ol(term, opener=None):
    url = OL_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_ol(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


SOURCES = [('ia', 'archive.org (كل الوسائط)'),
           ('ia_texts', 'archive.org (نصوص وكتب)'),
           ('openlibrary', 'Open Library')]
SOURCE_NOTES = {
    'ok': 'المصدر رد والنتائج من فهرسه العام.',
    'error': 'المصدر مردش أو رجع شكل غير متوقع — اتسجلت '
             'الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (archivehunt.json)."""
    c = classify_term(term)
    sources, results = {}, []
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {'ia': ex.submit(_fetch_ia, term, 'ia', opener),
                'ia_texts': ex.submit(_fetch_ia, term, 'ia_texts', opener),
                'openlibrary': ex.submit(_fetch_ol, term, opener)}
        for key, _label in SOURCES:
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
    with open(os.path.join(outdir, 'archivehunt.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'ah-%s' % key, 'version': '',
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
        L.append('%s | %s | %s | %s' % (r['source'], r['type'],
                                        r['date'] or '—', r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف بحث الأرشيفات غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('archivehunt: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: archive_hunt.py search <ah:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
