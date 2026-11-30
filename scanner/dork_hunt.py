#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«صيّاد الأصول بالدوركس» (v68) — حزم استعلامات متقدمة
جاهزة مقصورة بنطاق site: على دومين واحد.

الهدف القانوني: dk:<دومين>. **بوابة النطاق بتتفرض ناحية
البوت**: start_dorkhunt_scan مش بيدispatch غير لدومين
معتمد بـ/approve عند المالك (is_approved) — الوحدة دي
نفسها كمان بترفض أي هدف مش دومين نضيف، وكل استعلاماتها
بتتبني بـ site:<الدومين> حصرًا.

الحزم: مستندات (filetype) / نسخ احتياطية / صفحات دخول
(inurl) / فهارس مفتوحة (intitle) / ملفات إعدادات.
التنفيذ عبر واجهات HTML العامة لمحركات البحث (DDG Lite
وBing) بحالة صادقة لكل مصدر لو اتحجب. النتيجة: عنوان/
رابط/مقتطف المحرك بس — مفيش أي محتوى بيتنزل.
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

TIMEOUT = 20
MAX_PER_PACK = 15
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'
BING_URL = 'https://www.bing.com/search?q=%s&count=20'
DOMAIN_RE = re.compile(r'^(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$')
PACKS = [
    ('docs', 'مستندات مكشوفة',
     ['filetype:pdf', 'filetype:docx', 'filetype:xlsx']),
    ('backups', 'نسخ احتياطية وملفات مضغوطة',
     ['filetype:zip backup', 'filetype:sql', 'filetype:bak']),
    ('login', 'صفحات دخول وإدارة',
     ['inurl:login', 'inurl:admin']),
    ('index', 'فهارس مفتوحة',
     ['intitle:"index of"']),
    ('config', 'ملفات إعدادات',
     ['filetype:env', 'filetype:ini', 'filetype:conf']),
]
_BING_BLOCK_RE = re.compile(r'<li class="b_algo".*?</li>', re.S)
_BING_A_RE = re.compile(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_BING_P_RE = re.compile(r'<p[^>]*>(.*?)</p>', re.S)


def _clean(text):
    return html_mod.unescape(re.sub(r'<[^>]+>', '', text or '')).strip()


def classify_term(text):
    """تصنيف هدف الدوركس → قاموس أو None. دومين بس."""
    t = (text or '').strip().lower()
    if t.startswith('dk:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c or c['kind'] != 'domain' or not DOMAIN_RE.match(t):
        return None
    return {'target': 'dk:' + t, 'kind': 'domain',
            'kind_ar': 'دومين', 'value': t}


def parse_target(target):
    t = (target or '')
    if not t.startswith('dk:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def build_queries(domain):
    """بناء كل الاستعلامات — كلها مقصورة بـ site:<domain>
    حصرًا (حارس نطاق الوحدة)."""
    out = []
    for key, ar, templates in PACKS:
        for tpl in templates:
            out.append({'pack': key, 'pack_ar': ar,
                        'q': 'site:%s %s' % (domain, tpl)})
    return out


def parse_bing_generic(page):
    """استخراج نتائج Bing العامة (li.b_algo → h2/a + p)
    من غير ترشيح نطاق. العينة: dorkhunt_bing.html."""
    if not page:
        return None
    out, seen = [], set()
    for block in _BING_BLOCK_RE.findall(page):
        m = _BING_A_RE.search(block)
        if not m:
            continue
        url = html_mod.unescape(m.group(1))
        if not url.startswith('http') or url in seen:
            continue
        seen.add(url)
        pm = _BING_P_RE.search(block)
        out.append({'title': _clean(m.group(2)), 'url': url,
                    'snippet': _clean(pm.group(1)) if pm else ''})
    return out


def _run_engine(engine, queries, opener=None):
    """تشغيل كل الاستعلامات على محرك واحد تسلسليًا →
    (عناصر, حالة). فشل استعلام واحد مش بيوقع المحرك كله
    إلا لو الكل فشل."""
    items, ok_any = [], False
    for q in queries:
        qq = urllib.parse.quote_plus(q['q'])
        if engine == 'ddg':
            url = DDG_LITE_URL % qq
        else:
            url = BING_URL % qq
        try:
            status, body = paste_track._http_get(url, TIMEOUT, opener)
        except Exception:
            continue
        if engine == 'ddg':
            low = (body or '').lower()
            if status != 200 or any(
                    m in low for m in name_track._DDG_CHALLENGE_MARKERS):
                continue
            parsed = [{'title': a.get('title') or '', 'url': a['url'],
                       'snippet': ''}
                      for a in name_track.parse_ddg_lite(body)]
        else:
            if status != 200:
                continue
            parsed = parse_bing_generic(body)
            if parsed is None:
                continue
        ok_any = True
        for p in parsed:
            items.append({'pack': q['pack'], 'pack_ar': q['pack_ar'],
                          'source': engine, 'title': p['title'][:200],
                          'url': p['url'], 'snippet': p['snippet'][:240],
                          'query': q['q']})
    return items, ('ok' if ok_any else 'error')


def search_once(domain, opener=None):
    """صيد واحد كامل → قاموس النتيجة (dorkhunt.json)."""
    queries = build_queries(domain)
    sources, results = {}, []
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {e: ex.submit(_run_engine, e, queries, opener)
                for e in ('ddg', 'bing')}
        for e in ('ddg', 'bing'):
            try:
                items, st = futs[e].result(timeout=TIMEOUT * 20)
            except Exception:
                items, st = [], 'error'
            sources[e] = {'status': st,
                          'note': 'المحرك رد على الاستعلامات.'
                          if st == 'ok' else
                          'المحرك مردش/حجب كل الاستعلامات — '
                          'حالة صادقة من غير اختراع نتائج.'}
            results += items
    seen, by_pack = set(), {}
    off_domain = 0
    for key, ar, _t in PACKS:
        by_pack[key] = {'pack': key, 'pack_ar': ar, 'results': []}
    for r in results:
        if r['url'] in seen:
            continue
        seen.add(r['url'])
        host = urllib.parse.urlparse(r['url']).netloc.lower()
        if host != domain and not host.endswith('.' + domain):
            # محركات البحث بترجع أحيانًا نتائج بره النطاق رغم
            # site: — بتتفلتر وبتتعد بصراحة (الصيد لأصول
            # الدومين المعتمد بس).
            off_domain += 1
            continue
        lst = by_pack[r['pack']]['results']
        if len(lst) < MAX_PER_PACK:
            lst.append(r)
    packs = [by_pack[k] for k, _a, _t in PACKS]
    return {'domain': domain, 'packs': packs,
            'off_domain_filtered': off_domain,
            'queries': [q['q'] for q in queries],
            'total': sum(len(p['results']) for p in packs),
            'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'dorkhunt.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key in ('ddg', 'bing'):
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'dk-%s' % key, 'version': '',
            'status': 'SUCCESS' if st == 'ok' else 'FAILED',
            'reason': '' if st == 'ok' else
                      (res['sources'][key].get('note') or 'المصدر مردش'),
            'seconds': 0})
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    L = ['الدومين: %s' % res.get('domain'), '']
    for p in res.get('packs') or []:
        L.append('== %s: %d ==' % (p['pack_ar'], len(p['results'])))
        for r in p['results']:
            L.append('%s | %s' % (r['title'], r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        domain = parse_target(argv[2])
        if domain is None:
            print('هدف صيّاد الدوركس غير صالح')
            return 2
        res = search_once(domain)
        _write_outputs(res, argv[3])
        print('dorkhunt: %d نتيجة' % res['total'])
        return 0
    print('الاستخدام: dork_hunt.py search <dk:دومين> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
