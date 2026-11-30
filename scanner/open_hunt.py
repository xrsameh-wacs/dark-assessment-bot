#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«صيّاد الفهارس المفتوحة» (v65) — بحث في فهارس الملفات
المفتوحة العامة عن ملفات/مستندات مرتبطة بمصطلحات المالك.

الهدف القانوني: oh:<مصطلح> (أي نوع — نفس مصنّف v58/v59).
المصادر (بلا مفاتيح، متوازية، حالة صدق لكل مصدر):
- FilePursuit: صفحة البحث العامة (فهرس ملفات مفتوح).
- DuckDuckGo Lite بأسئلة intitle:"index of" — صفحات
  فهارس مفتوحة (Apache/nginx directory listings).
النتيجة: اسم الملف + حجمه (لو الفهرس عارضه — غير كده فاضي
بصراحة) + رابط صفحة الفهرس/الأب. **ممنوع تنزيل محتوى أي
ملف** — بيانات الفهرس الوصفية بس، والروابط المعروضة هي
صفحات الفهرس مش روابط تنزيل مباشرة أصلًا في حالة DDG.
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

MAX_RESULTS = 50
TIMEOUT = 20
FILEPURSUIT_URL = 'https://filepursuit.com/search/%s/type/all'
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
FILE_EXTS = ('.zip', '.rar', '.7z', '.pdf', '.doc', '.docx',
             '.xls', '.xlsx', '.csv', '.txt', '.mp4', '.mp3',
             '.tar', '.gz', '.sql', '.bak')
_FP_A_RE = re.compile(r'<a[^>]+href="([^"]+)"[^>]*>([^<]{3,200})</a>')
_SIZE_RE = re.compile(r'(\d+(?:[.,]\d+)?\s*(?:KB|MB|GB|Bytes?|B))\b', re.I)


def _clean(text):
    return html_mod.unescape(re.sub(r'<[^>]+>', '', text or '')).strip()


def classify_term(text):
    """تصنيف مصطلح الصيّاد → قاموس أو None (قواعد v59 + oh:)."""
    t = (text or '').strip()
    if t.startswith('oh:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'oh:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('oh:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def parse_filepursuit(page):
    """استخراج ملفات من صفحة بحث FilePursuit العامة:
    روابط ملفات (filepursuit /file/ أو امتدادات معروفة) +
    الحجم من نفس كتلة النتيجة لو معروض. شكل غير صالح →
    قائمة فاضية (التمييز في fetch). العينة:
    openhunt_filepursuit.html."""
    if not page:
        return None
    out, seen = [], set()
    for m in _FP_A_RE.finditer(page):
        url = html_mod.unescape(m.group(1))
        name = _clean(m.group(2))
        low = url.lower()
        is_file = ('filepursuit.com/file/' in low
                   or low.split('?')[0].endswith(FILE_EXTS))
        if not is_file or not name or url in seen:
            continue
        seen.add(url)
        window = page[m.start():m.start() + 900]
        sm = _SIZE_RE.search(window)
        out.append({'source': 'filepursuit', 'name': name[:200],
                    'size': sm.group(1) if sm else '',
                    'date': '', 'url': url,
                    'parent': 'https://filepursuit.com/'})
    return out


def _parent_of(url):
    p = urllib.parse.urlparse(url)
    path = p.path
    if '/' in path:
        path = path.rsplit('/', 1)[0] + '/'
    return '%s://%s%s' % (p.scheme, p.netloc, path)


def _fetch_filepursuit(term, opener=None):
    url = FILEPURSUIT_URL % urllib.parse.quote_plus(term)
    try:
        status, body = paste_track._http_get(url, TIMEOUT, opener)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    parsed = parse_filepursuit(body)
    return (parsed, 'ok') if parsed is not None else (None, 'error')


def _fetch_ddg(term, opener=None):
    items = []
    for q in ('intitle:"index of" "%s"' % term,
              'intitle:"index of" %s' % term):
        qq = urllib.parse.quote_plus(q)
        try:
            status, body = paste_track._http_get(DDG_LITE_URL % qq,
                                                 TIMEOUT, opener)
        except Exception:
            return None, 'error'
        low = (body or '').lower()
        if status != 200 or any(m in low for m in
                                 name_track._DDG_CHALLENGE_MARKERS):
            return None, 'error'
        for a in name_track.parse_ddg_lite(body):
            items.append({'source': 'ddg',
                          'name': (a.get('title') or '')[:200],
                          'size': '', 'date': '', 'url': a['url'],
                          'parent': _parent_of(a['url'])})
    return items, 'ok'


SOURCES = [('filepursuit', 'FilePursuit (فهرس ملفات عام)',
            _fetch_filepursuit),
           ('ddg', 'DuckDuckGo (intitle:"index of")', _fetch_ddg)]
SOURCE_NOTES = {
    'ok': 'المصدر رد والنتائج من فهرسه العام.',
    'error': 'المصدر مردش أو رجع شكل غير متوقع/صفحة تحدي — '
             'اتسجلت الحالة بصراحة من غير اختراع نتائج.',
}


def search_once(term, opener=None):
    """بحث واحد كامل → قاموس النتيجة (openhunt.json)."""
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
    with open(os.path.join(outdir, 'openhunt.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _fn in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'oh-%s' % key, 'version': '',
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
        L.append('%s | %s | حجم: %s | %s' % (r['source'], r['name'],
                                             r['size'] or '—', r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('هدف صيّاد الفهارس المفتوحة غير صالح')
            return 2
        res = search_once(term)
        _write_outputs(res, argv[3])
        print('openhunt: %d نتيجة' % len(res['results']))
        return 0
    print('الاستخدام: open_hunt.py search <oh:مصطلح> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
