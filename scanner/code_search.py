#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
صيّاد الأسرار في الكود العام «بحث الكود» (v61 — /codesearch).

بحث في GitHub Code Search API (بتوكن بيئة Actions القياسي)
عن مصطلحات المالك (دومين/إيميل/اسم/يوزرنيم/كلمة) ومتغيراتها
(نفس توسيع v59)، بأسئلة ذِكر عام وأسئلة أنماط أسرار
(password/api_key/secret/token/private_key) على المتغير
الأول — وكل نتيجة مسجّل جنبها نوع النمط اللي جابها.

قواعد صارمة:
- النتيجة بيانات وصفية بس: الريبو + مسار الملف + الرابط +
  نوع النمط. القيم الفعلية مش بتتجاب أبدًا — حقول
  text_matches في رد الواجهة بتتتجاهل بالكامل ولا بتتقرا،
  وأي «قيمة» في النتيجة بتتعرض مقنّعة (••••••••) كتمثيل
  إن فيه قيمة محتملة في الملف ده مش أكتر.
- من غير توكن = حالة «مش مفعّل» صريحة للمصدر.
- حدود معدل Code Search صارمة (حوالي 10 طلبات/دقيقة
  و30/دقيقة بالتوكن) — عدد الأسئلة مسقوف، وأي رد 403/429
  بيتصاغ «حد المعدل» بصراحة مش فشل غامض.
- مصدر تاني: Gists العامة عبر DuckDuckGo (نفس مصدر v59) —
  ذِكر عام بس (مفيش أنماط من فهرس عام).

الاستخدام:
    code_search.py search <cs:term> <outdir>

المخرجات: codesearch.json + report.txt + tools-manifest.jsonl.
"""

import concurrent.futures
import json
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import paste_search        # noqa: E402  (متغيرات + بارسر GitHub + Gist)
import xsearch             # noqa: E402  (المصنّف)

MAX_PLAIN_VARIANTS = 4
MAX_RESULTS = 60
PATTERNS = [('password', 'كلمة مرور (password)'),
            ('api_key', 'مفتاح API (api_key)'),
            ('secret', 'سر (secret)'),
            ('token', 'توكن (token)'),
            ('private_key', 'مفتاح خاص (private_key)')]
KIND_AR = paste_search.KIND_AR


def classify_term(text):
    """تصنيف مصطلح بحث الكود → {'target','kind','kind_ar','value'}
    أو None. نفس قواعد v59 بالحرف بس بالبادئة cs:، والصيغة
    القانونية cs:<مصطلح> بترجع زي ما هي."""
    t = (text or '').strip()
    if t.startswith('cs:'):
        inner = t[3:].strip()
        c = classify_term(inner) if inner else None
        return c if (c and c['target'] == t) else None
    c = paste_search.classify_term(t)
    if not c:
        return None
    return {'target': 'cs:' + t, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'value': t}


def parse_target(target):
    """فك الهدف القانوني cs:<مصطلح> → المصطلح أو None."""
    t = target or ''
    if not t.startswith('cs:'):
        return None
    term = t[3:].strip()
    return term if classify_term(term) else None


def build_queries(term, kind):
    """أسئلة البحث: أنماط الأسرار على المتغير الأول أولًا
    (عشان تصنيف النمط ياخد الأسبقية في الدمج)، وبعدها أسئلة
    الذِكر العام على المتغيرات الأولى. كل سؤال:
    {'q', 'pattern', 'pattern_ar', 'variant'}."""
    variants = paste_search.build_variants(term, kind)
    queries = []
    if variants:
        first = variants[0]
        for word, ar in PATTERNS:
            queries.append({'q': '"%s" %s' % (first['query'], word),
                            'pattern': word, 'pattern_ar': ar,
                            'variant': first['label']})
    for v in variants[:MAX_PLAIN_VARIANTS]:
        queries.append({'q': '"%s"' % v['query'], 'pattern': '',
                        'pattern_ar': 'ذِكر عام (من غير نمط)',
                        'variant': v['label']})
    return queries, variants


def _gh_search(query, token, gh_fetcher):
    """سؤال واحد للواجهة → (عناصر وصفية, حالة, ملحوظة معدل)."""
    url = paste_search.GH_CODE_URL % urllib.parse.quote_plus(query)
    try:
        status, body = gh_fetcher(url, token)
    except Exception:
        return None, 'error', ''
    if status in (403, 429):
        return None, 'ratelimit', 'حد معدل GitHub وصل (403/429)'
    if status != 200:
        return None, 'error', ''
    try:
        data = json.loads(body)
    except Exception:
        return None, 'error', ''
    items = paste_search.parse_github_code(data)
    if items is None:
        return None, 'error', ''
    return items, 'ok', ''


def search_once(term, token=None, gh_fetcher=None, opener=None):
    """البحث الكامل → قاموس النتيجة الموحّد.

    GitHub: الأسئلة تسلسلية (حد المعدل)؛ Gists بالتوازي.
    الدمج بالرابط (أول سؤال جابه هو المسجّل — الأنماط أولًا)،
    والترتيب: نتائج الأنماط قبل الذِكر العام، وبعده بالأحدث
    (مفيش تواريخ في الواجهة فالترتيب بثبات الرابط)."""
    c = classify_term(term)
    if not c:
        return {'tool': 'codesearch', 'term': term, 'kind': None,
                'error': 'المصطلح مش سليم', 'variants': [],
                'queries': [], 'results': [], 'sources': {}}
    queries, variants = build_queries(term, c['kind'])
    gh_fetcher = gh_fetcher or paste_search.default_gh_fetcher
    sources = {}
    results = []
    # --- GitHub Code Search (تسلسلي) ---
    if not token:
        sources['github'] = {'status': 'unconfigured',
                             'note': 'محتاج توكن GitHub في بيئة التشغيل '
                                     '(في Actions بييجي من github.token).'}
    else:
        ok_q = 0
        rl_note = ''
        for q in queries:
            items, st, note = _gh_search(q['q'], token, gh_fetcher)
            if st == 'ok':
                ok_q += 1
                for it in items:
                    results.append({'source': 'github-code',
                                    'title': it['title'],
                                    'url': it['url'], 'date': '',
                                    'pattern': q['pattern'],
                                    'pattern_ar': q['pattern_ar'],
                                    'variant': q['variant'],
                                    'masked': '••••••••' if q['pattern'] else ''})
            elif st == 'ratelimit':
                rl_note = note
                break
        if rl_note:
            sources['github'] = {'status': 'ratelimit', 'note': rl_note +
                                 ' — الأسئلة اللي اتسألت قبل الحد '
                                 'نتائجها محفوظة، والباقي متخطي.'}
        else:
            sources['github'] = {
                'status': 'ok' if ok_q else 'error',
                'note': 'واجهة GitHub الرسمية — حدود المعدل حوالي '
                        '10 طلبات/دقيقة للبحث بالكود، والأسئلة '
                        'مسقوفة (%d سؤال).' % len(queries)}
    # --- Gists عبر DuckDuckGo (ذِكر عام) ---
    gist_items = []
    gist_ok = 0
    for v in variants[:3]:
        items, st = paste_search.fetch_ddg_gist(v['query'], opener=opener)
        if st == 'ok':
            gist_ok += 1
            for it in items:
                gist_items.append({'source': 'gist',
                                   'title': it['title'], 'url': it['url'],
                                   'date': '', 'pattern': '',
                                   'pattern_ar': 'ذِكر عام (Gist)',
                                   'variant': v['label'], 'masked': ''})
    sources['ddggist'] = {
        'status': 'ok' if gist_ok else 'error',
        'note': 'نتائج DuckDuckGo العامة عن Gists — best-effort '
                'وممكن تتحجب.'}
    results += gist_items
    merged = {}
    for r in results:
        if r['url'] and r['url'] not in merged:
            merged[r['url']] = r
    out = sorted(merged.values(),
                 key=lambda r: (0 if r['pattern'] else 1, r['url']))
    return {'tool': 'codesearch', 'term': term, 'kind': c['kind'],
            'kind_ar': c['kind_ar'], 'variants': variants,
            'queries': [{'q': q['q'], 'pattern_ar': q['pattern_ar']}
                        for q in queries],
            'results': out[:MAX_RESULTS],
            'results_total': len(out), 'sources': sources,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'codesearch.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for key in ('github', 'ddggist'):
        st = (res.get('sources') or {}).get(key, {}).get('status', 'error')
        manifest.append({
            'tool': 'cs-%s' % key, 'version': '',
            'status': 'SUCCESS' if st == 'ok' else
                      ('SKIPPED' if st in ('unconfigured', 'ratelimit')
                       else 'FAILED'),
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
        L.append('%s | %s | نمط: %s | %s'
                 % (r['source'], r['title'], r['pattern_ar'], r['url']))
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        term = parse_target(argv[2])
        if term is None:
            print('invalid term', file=sys.stderr)
            return 1
        token = os.environ.get('GH_TOKEN') or None
        res = search_once(term, token=token)
        _write_outputs(res, argv[3])
        print('codesearch done: %d results' % len(res.get('results') or []))
        return 0
    print('usage: code_search.py search <cs:term> <outdir>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
