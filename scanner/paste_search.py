#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
بحث اللصقات الفوري «بحث اللصقات» (v59 — /pastesearch).

المصطلح الواحد اللي المالك بيبعته (أي نوع: اسم عربي/لاتيني،
إيميل، دومين، يوزرنيم، رقم، رابط، أو كلمة/عبارة مفتاحية —
التصنيف بمصنّف v58 نفسه) بيتبحث عنه فورًا في فهارس لصقات
عامة مجانية، والنتائج روابط بس:

- psbdmp — نفس مصدر v35 (paste_track.fetch_psbdmp).
- لصقات Pastebin المفهرسة في DuckDuckGo
  (paste_track.fetch_ddg_pastes).
- ‏GitHub Gists العامة المفهرسة في DuckDuckGo
  (site:gist.github.com — بارسر name_track).
- ‏GitHub Code Search API (بتوكن بيئة Actions القياسي
  github.token لو موجود؛ من غير توكن = حالة «مش متاح»
  صريحة) — بيانات وصفية بس: الريبو والمسار والرابط.
  حقول text_matches بتتتجاهل بالكامل ولا بتتقرا أصلًا.

توسيع الاستعلامات (تطوير المالك المعتمد): المطابقة الحرفية +
متغيرات تلقائية (الدومين من غير نطاقات فرعية، اسم المستخدم
من الإيميل، الرقم من غير +، ومتغيرات الاسم: من غير مسافات /
بشرطة / نقل صوتي بسيط عربي→لاتيني) — وكل نتيجة بتسجّل
أنهي متغير جابها.

قاعدة صارمة: محتوى اللصقات نفسه مش بيتجاب ولا بيظهر في أي
مخرج أبدًا — بيانات وصفية وروابط فقط. أي مصدر يفشل أو يرد
بشكل مش متوقع = حالة «مش متاح» صريحة، ومفيش نتيجة بتتخترع.

الاستخدام:
    paste_search.py search <q:term> <outdir> [watchfile]

المخرجات في outdir: pastes-search.json + report.txt +
tools-manifest.jsonl (نفس عقد باقي الوحدات).
"""

import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import name_track          # noqa: E402
import paste_track         # noqa: E402
import xsearch             # noqa: E402  (مصنّف v58)

MAX_VARIANTS = 8
MAX_RESULTS = 60
SOURCE_TIMEOUT_HINT = 'لكل مصدر مهلته الداخلية (psbdmp ‏40s وDDG ‏25s)'
GH_CODE_URL = 'https://api.github.com/search/code?q=%s&per_page=30'
DDG_LITE_URL = 'https://lite.duckduckgo.com/lite/?q=%s'

KIND_AR = {'email': 'إيميل', 'phone': 'رقم', 'username': 'اسم مستخدم',
           'domain': 'دومين', 'ip': 'عنوان IP', 'name': 'اسم',
           'url': 'رابط', 'keyword': 'كلمة/عبارة مفتاحية'}

# ------------------------------------------------------------ الهدف --
_TERM_BAD = re.compile(r'[|\x00-\x1f\x7f]')


def classify_term(text):
    """تصنيف مصطلح البحث → {'target','kind','kind_ar','value'} أو None.

    بيقبل أي نوع: بيجرّب مصنّف v58 الأول (إيميل/رقم/IP/دومين/
    يوزرنيم/اسم)، وبعده الرابط (http)، والباقي السليم بيبقى
    كلمة/عبارة مفتاحية. سطر واحد، ٢ لـ ٨٠ حرف، من غير | ولا
    حروف تحكم. الصيغة القانونية q:<مصطلح> بترجع زي ما هي."""
    t = (text or '').strip()
    if t.startswith('q:'):
        inner = t[2:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    if not t or '\n' in t or not (2 <= len(t) <= 80) or _TERM_BAD.search(t):
        return None
    if t.lower().startswith(('http://', 'https://')):
        return {'target': 'q:' + t, 'kind': 'url',
                'kind_ar': KIND_AR['url'], 'value': t}
    c = xsearch.classify_seed(t)
    if c:
        kind = c['kind']
        if kind == 'name' and len(t.split()) >= 3:
            # عبارة من ٣ كلمات أو أكتر = عبارة مفتاحية مش اسم
            # شخص (الاسم بيبقى غالبًا كلمتين) — المتغيرات
            # بتتولد للاتنين بنفس الطريقة على أي حال.
            kind = 'keyword'
        return {'target': 'q:' + t, 'kind': kind,
                'kind_ar': KIND_AR[kind], 'value': t}
    return {'target': 'q:' + t, 'kind': 'keyword',
            'kind_ar': KIND_AR['keyword'], 'value': t}


def parse_target(target):
    """فك الهدف القانوني q:<مصطلح> → المصطلح أو None."""
    t = target or ''
    if not t.startswith('q:'):
        return None
    term = t[2:].strip()
    return term if classify_term(term) else None


# --------------------------------------------------------- المتغيرات --
_AR2LAT = {
    'ا': 'a', 'أ': 'a', 'إ': 'a', 'آ': 'a', 'ب': 'b', 'ت': 't',
    'ث': 'th', 'ج': 'j', 'ح': 'h', 'خ': 'kh', 'د': 'd', 'ذ': 'z',
    'ر': 'r', 'ز': 'z', 'س': 's', 'ش': 'sh', 'ص': 's', 'ض': 'd',
    'ط': 't', 'ظ': 'z', 'ع': 'a', 'غ': 'gh', 'ف': 'f', 'ق': 'q',
    'ك': 'k', 'ل': 'l', 'م': 'm', 'ن': 'n', 'ه': 'h', 'و': 'w',
    'ي': 'y', 'ة': 'a', 'ى': 'a', 'ؤ': 'w', 'ئ': 'y', 'ء': '',
    'ـ': '', 'ً': '', 'ٌ': '', 'ٍ': '', 'َ': '', 'ُ': '', 'ِ': '',
    'ّ': '', 'ْ': '',
}


def _transliterate(text):
    """نقل صوتي بسيط عربي → لاتيني (حرف بحرف، للمتغيرات بس)."""
    out = []
    for ch in text:
        if ch in _AR2LAT:
            out.append(_AR2LAT[ch])
        elif ch == ' ':
            out.append(' ')
        elif ch.isascii():
            out.append(ch)
    return ' '.join(''.join(out).split())


def _registrable(domain):
    """الدومين الجذري: آخر جزأين (example.com من sub.example.com)."""
    parts = [p for p in (domain or '').lower().split('.') if p]
    if len(parts) <= 2:
        return domain
    return '.'.join(parts[-2:])


def build_variants(term, kind):
    """متغيرات الاستعلام التلقائية: قائمة {'label','query'}
    بترتيب الأولوية، بسقف MAX_VARIANTS، من غير تكرار."""
    out = []
    seen = set()

    def add(label, q):
        q = (q or '').strip()
        if q and q.lower() not in seen and len(out) < MAX_VARIANTS:
            seen.add(q.lower())
            out.append({'label': label, 'query': q})

    add('المطابقة الحرفية', term)
    if kind == 'email':
        local = term.split('@', 1)[0]
        add('اسم المستخدم من الإيميل', local)
        add('دومين الإيميل', term.split('@', 1)[-1])
    elif kind == 'domain':
        root = _registrable(term)
        if root != term.lower():
            add('الدومين من غير نطاقات فرعية', root)
    elif kind == 'phone':
        add('الرقم من غير +', term.lstrip('+'))
        add('الرقم بأرقامه بس', re.sub(r'\D', '', term))
    elif kind == 'url':
        host = urllib.parse.urlparse(term).netloc.lower().lstrip('www.')
        if host:
            add('دومين الرابط', host)
            add('الدومين من غير نطاقات فرعية', _registrable(host))
    elif kind == 'username':
        add('الاسم بحروف صغيرة', term.lower())
    if kind in ('name', 'keyword', 'username'):
        base = term.replace('@', '')
        if ' ' in base:
            add('الاسم من غير مسافات', base.replace(' ', ''))
            add('الاسم بشرطة', base.replace(' ', '-'))
            add('الاسم بنقطة', base.replace(' ', '.'))
        if any('\u0600' <= ch <= '\u06FF' for ch in base):
            lat = _transliterate(base)
            if lat and lat.lower() != base.lower():
                add('الاسم باللاتيني (نقل صوتي)', lat)
                if ' ' in lat:
                    add('اللاتيني من غير مسافات', lat.replace(' ', ''))
                    add('اللاتيني بشرطة', lat.replace(' ', '-'))
        elif ' ' not in base and base.isascii():
            add('الاسم كاسم مستخدم (حروف صغيرة)', base.lower())
    return out


# ------------------------------------------------------------ المصادر --
def _mk(source, title, url, date, variant_label, query):
    return {'source': source, 'title': title or '', 'url': url,
            'date': date or '', 'variant': variant_label, 'query': query}


def src_psbdmp(variant, opener=None):
    pastes, st = paste_track.fetch_psbdmp(variant['query'], opener=opener)
    if st != 'ok':
        return None, 'error'
    return [_mk('psbdmp', '', p['url'], p.get('date'),
                 variant['label'], variant['query']) for p in pastes], 'ok'


def src_ddg_pastebin(variant, opener=None):
    pastes, st = paste_track.fetch_ddg_pastes(variant['query'], opener=opener)
    if st != 'ok':
        return None, 'error'
    return [_mk('pastebin', '', p['url'], p.get('date'),
                 variant['label'], variant['query']) for p in pastes], 'ok'


def fetch_ddg_gist(query, opener=None):
    """سؤال DuckDuckGo Lite بـ site:gist.github.com → (عناصر, حالة).

    نفس عقد paste_track.fetch_ddg_pastes: أي حالة مش 200 أو
    صفحة تحدّي = فشل مصدر صريح."""
    q = urllib.parse.quote_plus('site:gist.github.com "%s"' % query)
    try:
        status, body = paste_track._http_get(DDG_LITE_URL % q,
                                             paste_track.DDG_TIMEOUT, opener)
    except Exception:
        return None, 'error'
    low = (body or '').lower()
    if status != 200 or any(m in low for m in name_track._DDG_CHALLENGE_MARKERS):
        return None, 'error'
    out = []
    for a in name_track.parse_ddg_lite(body):
        host = urllib.parse.urlparse(a['url']).netloc.lower()
        if host != 'gist.github.com':
            continue
        out.append({'url': a['url'], 'title': a.get('title') or '',
                    'date': ''})
    return out, 'ok'


def src_ddg_gist(variant, opener=None):
    items, st = fetch_ddg_gist(variant['query'], opener=opener)
    if st != 'ok':
        return None, 'error'
    return [_mk('gist', it['title'], it['url'], it['date'],
                 variant['label'], variant['query']) for it in items], 'ok'


def parse_github_code(data):
    """تحويل رد GitHub Code Search لبيانات وصفية بس.

    المخطط الموثق: items[] فيها name وpath وhtml_url و
    repository.full_name. حقول text_matches (اللي فيها مقتطفات
    من محتوى الملفات) بتتتجاهل بالكامل — مش بتتقرا ولا
    بتتحفظ. رد مش قاموس أو items مش قائمة = None."""
    if not isinstance(data, dict):
        return None
    items = data.get('items')
    if not isinstance(items, list):
        return None
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        url = str(it.get('html_url') or '').strip()
        if not url.startswith('https://github.com/'):
            continue
        repo = str((it.get('repository') or {}).get('full_name') or '').strip()
        path = str(it.get('path') or it.get('name') or '').strip()
        title = ('%s — %s' % (repo, path)) if repo else path
        out.append({'url': url, 'title': title, 'date': ''})
    return out


def default_gh_fetcher(url, token):
    """GET لواجهة GitHub بتوكن → (status, text) أو (None, None)."""
    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'dark-assessment-bot pastesearch',
            'Accept': 'application/vnd.github+json',
            'Authorization': 'Bearer ' + token})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode('utf-8', 'replace')
        except Exception:
            return e.code, ''
    except Exception:
        return None, None


def src_github_code(variant, token=None, gh_fetcher=None):
    """GitHub Code Search لمتغير واحد. من غير توكن = حالة
    'unconfigured' صريحة. حدود المعدل (10 طلبات/دقيقة للبحث
    بالكود) بتتذكر في حالة المصدر."""
    if not token:
        return None, 'unconfigured'
    gh_fetcher = gh_fetcher or default_gh_fetcher
    url = GH_CODE_URL % urllib.parse.quote_plus('"%s"' % variant['query'])
    try:
        status, body = gh_fetcher(url, token)
    except Exception:
        return None, 'error'
    if status != 200:
        return None, 'error'
    try:
        data = json.loads(body)
    except Exception:
        return None, 'error'
    items = parse_github_code(data)
    if items is None:
        return None, 'error'
    return [_mk('github-code', it['title'], it['url'], it['date'],
                 variant['label'], variant['query']) for it in items], 'ok'


SOURCES = [('psbdmp', 'فهرس psbdmp', src_psbdmp),
           ('ddgpaste', 'لصقات Pastebin في DuckDuckGo', src_ddg_pastebin),
           ('ddggist', 'GitHub Gists في DuckDuckGo', src_ddg_gist),
           ('github', 'GitHub Code Search', src_github_code)]

_SOURCE_NOTES = {
    'psbdmp': 'فهرس لصقات Pastebin العلنية — أساسي ومجاني من غير مفتاح.',
    'ddgpaste': 'نتائج DuckDuckGo العامة عن لصقات Pastebin — best-effort وممكن تتحجب.',
    'ddggist': 'نتائج DuckDuckGo العامة عن Gists — best-effort وممكن تتحجب.',
    'github': 'واجهة GitHub الرسمية بتوكن بيئة Actions — حدود معدل البحث بالكود صارمة (حوالي 10 طلبات/دقيقة)، والنتائج بيانات وصفية بس.',
}


def _run_source(key, fn, variants, opener, token, gh_fetcher):
    """تشغيل مصدر واحد على كل المتغيرات (تسلسلي جوّه المصدر —
    psbdmp ليها إيقاع طلبات) → (عناصر, حالة, عدد المتغيرات اللي ردت)."""
    if key == 'github' and not token:
        return [], 'unconfigured', 0
    items = []
    ok_variants = 0
    for v in variants:
        try:
            if key == 'github':
                got, st = fn(v, token=token, gh_fetcher=gh_fetcher)
            else:
                got, st = fn(v, opener=opener)
        except Exception:
            got, st = None, 'error'
        if st == 'ok':
            ok_variants += 1
            items += got or []
    return items, ('ok' if ok_variants else 'error'), ok_variants


def is_watched(term, variants, watch):
    """هل المصطلح (أو أي متغير من متغيراته) مسجّل في رادار
    اللصقات v35؟ watch = محتوى paste-watch.json أو None."""
    if not isinstance(watch, dict):
        return None
    watched = watch.get('watched') or {}
    cands = [term] + [v['query'] for v in variants]
    for c in cands:
        if c in watched:
            return c
    return None


def search_once(term, opener=None, token=None, gh_fetcher=None, watch=None):
    """البحث الكامل عن مصطلح واحد → قاموس النتيجة الموحّد.

    المصادر بتشتغل بالتوازي (مصدر = خيط)، والمتغيرات تسلسلية
    جوّه كل مصدر. الدمج بالرابط (أول متغير جاب الرابط هو
    المسجّل)، والترتيب بالتاريخ تنازليًا (اللي من غير تاريخ
    آخر حاجة)، والسقف MAX_RESULTS."""
    c = classify_term(term)
    if not c:
        return {'tool': 'pastesearch', 'term': term, 'kind': None,
                'error': 'المصطلح مش سليم', 'variants': [],
                'results': [], 'sources': {}, 'watched_as': None}
    variants = build_variants(term, c['kind'])
    per_source = {}
    all_items = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, len(SOURCES))) as ex:
        futs = {ex.submit(_run_source, key, fn, variants, opener,
                          token, gh_fetcher): key
                for key, _label, fn in SOURCES}
        for fut in concurrent.futures.as_completed(futs):
            key = futs[fut]
            try:
                items, st, okv = fut.result()
            except Exception:
                items, st, okv = [], 'error', 0
            per_source[key] = {'status': st, 'ok_variants': okv,
                               'note': _SOURCE_NOTES.get(key, '')}
            all_items += items
    merged = {}
    for it in all_items:
        if it['url'] and it['url'] not in merged:
            merged[it['url']] = it
    results = sorted(merged.values(),
                     key=lambda r: (r['date'] or '', r['url']),
                     reverse=True)
    return {'tool': 'pastesearch', 'term': term, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'variants': variants,
            'results': results[:MAX_RESULTS],
            'results_total': len(results),
            'sources': per_source,
            'watched_as': is_watched(term, variants, watch),
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'pastes-search.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key, _label, _fn in SOURCES:
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'ps-%s' % key, 'version': '',
            'status': 'SUCCESS' if st == 'ok' else
                      ('SKIPPED' if st == 'unconfigured' else 'FAILED'),
            'reason': '' if st == 'ok' else
                      ('مش مفعّل: مفيش توكن GitHub في البيئة'
                       if st == 'unconfigured' else 'المصدر مردش'),
            'seconds': 0})
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    L = ['المصطلح: %s (%s)' % (res.get('term'), res.get('kind_ar') or '؟'),
         'المتغيرات اللي اتبحثت: %s'
         % ' | '.join(v['query'] for v in res.get('variants') or []),
         '']
    for r in res.get('results') or []:
        L.append('%s | %s | %s | %s | متغير: %s'
                 % (r['date'] or 'من غير تاريخ', r['source'],
                    r['title'] or 'لصقة من غير عنوان في الفهرس',
                    r['url'], r['variant']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) in (4, 5) and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            raw = argv[2]
            term = raw[2:] if raw.startswith('q:') else raw
            if not classify_term(term):
                print('invalid term', file=sys.stderr)
                return 1
        watch = None
        if len(argv) == 5:
            try:
                with open(argv[4], encoding='utf-8') as f:
                    watch = json.load(f)
            except Exception:
                watch = None
        token = os.environ.get('GH_TOKEN') or None
        res = search_once(term, token=token, watch=watch)
        _write_outputs(res, argv[3])
        print('pastesearch done: %d results, watched=%s'
              % (len(res.get('results') or []), res.get('watched_as')))
        return 0
    print('usage: paste_search.py search <q:term> <outdir> [watchfile]',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
