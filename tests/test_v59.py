#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v59 — بحث اللصقات (/pastesearch) مع توسيع الاستعلامات.

- المصنّف: أي نوع (اسم عربي/لاتيني، إيميل، دومين، يوزرنيم،
  رقم، رابط، كلمة مفتاحية) بمصنّف v58 + رفض الفاسد.
- المتغيرات التلقائية: حرفي + دومين من غير نطاقات فرعية +
  اسم مستخدم من إيميل + رقم من غير + + متغيرات الاسم
  (من غير مسافات/بشرطة/نقل صوتي عربي→لاتيني).
- الاستخراج على عينات واقعية الشكل (قاعدة المشروع):
  psbdmp (عينة v35 نفسها) + DDG Pastebin (عينة v35) +
  DDG Gist + GitHub Code Search — وكل نتيجة مسجّل جنبها
  المتغير اللي جابها.
- حارس صارم: مقتطف text_matches مزروع فيه سر وهمي في عينة
  GitHub ممنوع يظهر في أي مخرج، ومحتوى اللصقات مش بيتجاب
  أصلًا (المغذّيات الوهمية مفيهاش أي مسار لمحتوى لصقة).
- حالات الصدق: مصدر فاشل = error، غياب التوكن = unconfigured،
  والكل فاشل = صفر نتائج من غير اختراع.
- ربط v35: المصطلح المتسجل في paste-watch.json بيبان
  «متسجل»، واللي مش متسجل بياخد اقتراح /pastewatch.
- البوت: /pastesearch → pseed → cfmps → attest:pastesearch
  → dispatch؛ إعادة البحث rsp؛ التوصيلات.
- الأوامر: 62 + 1 = 63 (إعادة المزامنة عند النشر).

التشغيل:  python3 tests/test_v59.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []
PLANTED = 'FAKE_GH_SECRET_59'


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PS = load('pastesearch59', 'scanner/paste_search.py')
SZ = load('summarize59', 'scanner/summarize.py')
SMP = os.path.join(ROOT, 'tests', 'samples')

# ---------------------------------------------------------- المصنّف --
cases = [('owner@example.com', 'email'), ('sub.example.com', 'domain'),
         ('+201001234567', 'phone'), ('some_user', 'username'),
         ('https://example.com/x?y=1', 'url'), ('سامح مختار', 'name'),
         ('my secret project', 'keyword'), ('كلمة سر الشركة', 'keyword')]
for raw, kind in cases:
    c = PS.classify_term(raw)
    check('تصنيف %r → %s' % (raw, kind), c and c['kind'] == kind
          and c['target'] == 'q:' + raw, c)
for bad in ['', 'x', 'a|b', 'سطر\nتان', 'y' * 90]:
    check('رفض %r' % (bad[:10],), PS.classify_term(bad) is None)
check('صيغة قانونية بترجع زي ما هي',
      PS.classify_term('q:example.com')['target'] == 'q:example.com')
check('parse_target', PS.parse_target('q:example.com') == 'example.com'
      and PS.parse_target('xs:e:a@b.co') is None)

# --------------------------------------------------------- المتغيرات --
v = PS.build_variants('owner@example.com', 'email')
labels = [x['label'] for x in v]
check('متغيرات الإيميل: يوزرنيم + دومين',
      'اسم المستخدم من الإيميل' in labels and 'دومين الإيميل' in labels, labels)
check('أول متغير هو الحرفي', v[0]['query'] == 'owner@example.com')
v2 = PS.build_variants('sub.example.com', 'domain')
check('متغير الدومين الجذري', any(x['query'] == 'example.com' for x in v2), v2)
v3 = PS.build_variants('سامح مختار', 'name')
lat = [x for x in v3 if 'لاتيني' in x['label']]
check('متغيرات الاسم العربي: نقل صوتي موجود وASCII',
      bool(lat) and all(x['query'].isascii() for x in lat), v3)
check('متغيرات الاسم: من غير مسافات وبشرطة',
      any(x['query'] == 'سامحمختار' for x in v3)
      and any(x['query'] == 'سامح-مختار' for x in v3), v3)
v4 = PS.build_variants('+201001234567', 'phone')
check('متغيرات الرقم: من غير +', any(x['query'] == '201001234567' for x in v4), v4)
check('سقف المتغيرات محترم', all(len(PS.build_variants(t, k)) <= PS.MAX_VARIANTS
                                 for t, k in [('سامح مختار', 'name'),
                                              ('owner@example.com', 'email')]))

# ------------------------------------------------- استخراج العينات --
gh = json.load(open(os.path.join(SMP, 'pastesearch_github_code.json'), encoding='utf-8'))
items = PS.parse_github_code(gh)
check('GitHub code: عنصران ببيانات وصفية', len(items) == 2
      and items[0]['title'] == 'someuser/somerepo — app/config.py', items)
check('GitHub code: السر المزروع مش في المستخرج', PLANTED not in json.dumps(items, ensure_ascii=False))
check('GitHub code: شكل غريب = None', PS.parse_github_code([1]) is None
      and PS.parse_github_code({'items': 'x'}) is None)

PSBDMP_TXT = open(os.path.join(SMP, 'pastewatch_psbdmp_search.json'), encoding='utf-8').read()
DDG_PB = open(os.path.join(SMP, 'pastewatch_ddg_results.html'), encoding='utf-8').read()
DDG_GIST = open(os.path.join(SMP, 'pastesearch_ddg_gist.html'), encoding='utf-8').read()


def fake_opener(url):
    if 'psbdmp.ws' in url:
        return 200, PSBDMP_TXT
    if 'lite.duckduckgo.com' in url:
        if 'gist' in url:
            return 200, DDG_GIST
        return 200, DDG_PB
    return 404, ''


def fake_gh(url, token):
    return 200, json.dumps(gh)


gist_items, gist_st = PS.fetch_ddg_gist('example.com', opener=fake_opener)
check('DDG Gist: رابطان بس واتفلترت النتيجة الغريبة',
      gist_st == 'ok' and len(gist_items) == 2
      and all('gist.github.com' in it['url'] for it in gist_items), gist_items)

# ------------------------------------------------- بحث كامل وهمي --
res = PS.search_once('owner@example.com', opener=fake_opener,
                     token='TESTTOKEN', gh_fetcher=fake_gh)
urls = [r['url'] for r in res['results']]
check('النتائج فيها لصقات psbdmp', any('psbdmp.ws/dump/' in u for u in urls), urls[:3])
check('النتائج فيها GitHub code', any(r['source'] == 'github-code' for r in res['results']))
check('مفيش تكرار روابط', len(urls) == len(set(urls)))
dates = [r['date'] for r in res['results'] if r['date']]
check('الترتيب بالتاريخ تنازلي', dates == sorted(dates, reverse=True), dates)
check('كل نتيجة مسجّل متغيرها', all(r['variant'] for r in res['results']))
check('حالة المصادر: github ok مع التوكن', res['sources']['github']['status'] == 'ok')
check('حارس: السر المزروع مش في نتيجة البحث',
      PLANTED not in json.dumps(res, ensure_ascii=False))
check('المصطلح مش متسجل مراقبة (watch=None)', res['watched_as'] is None)

res2 = PS.search_once('owner@example.com', opener=fake_opener)
check('من غير توكن: github = unconfigured صادق',
      res2['sources']['github']['status'] == 'unconfigured')
check('من غير توكن: مفيش نتائج GitHub',
      not any(r['source'] == 'github-code' for r in res2['results']))


def boom_opener(url):
    raise RuntimeError('network down')


res3 = PS.search_once('example.com', opener=boom_opener,
                      token='TESTTOKEN', gh_fetcher=lambda u, t: (500, ''))
check('كل المصادر فاشلة: صفر نتائج وحالات error',
      res3['results'] == [] and all(v['status'] == 'error'
                                     for v in res3['sources'].values()),
      res3['sources'])

watch = {'watched': {'owner@example.com': {'items': [], 'seeded': True}}}
res4 = PS.search_once('owner@example.com', opener=fake_opener, watch=watch)
check('ربط v35: المصطلح المتسجل بيبان', res4['watched_as'] == 'owner@example.com')

# ------------------------------------------------- الملف الموحّد --
with tempfile.TemporaryDirectory() as td:
    PS._write_outputs(res, td)
    manifest = [json.loads(l) for l in
                open(os.path.join(td, 'tools-manifest.jsonl'), encoding='utf-8') if l.strip()]
    cwd0 = os.getcwd()
    os.chdir(td)
    try:
        SZ.main_pastesearch('q:owner@example.com', td, manifest)
    finally:
        os.chdir(cwd0)
    summ = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
    find = open(os.path.join(td, 'findings.txt'), encoding='utf-8').read()
    rep_ar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
    check('الملخص: بحث اللصقات والمصطلح', 'بحث اللصقات' in summ and 'owner@example.com' in summ)
    check('النتيجة فيها رابط لصقة والمتغير المطابق',
          'psbdmp.ws/dump/' in find and 'المتغير المطابق' in find)
    check('اقتراح المراقبة للي مش متسجل', '/pastewatch' in find)
    check('سطر المحتوى الصادق موجود', 'مش بيتجاب ولا بيظهر' in find or 'مش بيتجاب' in rep_ar)
    check('حارس: السر المزروع مش في الملف الموحّد',
          PLANTED not in summ + find + rep_ar)
    blob = open(os.path.join(td, 'report.txt'), encoding='utf-8').read()
    check('حارس: السر مش في report.txt بتاع الوحدة', PLANTED not in blob)

with tempfile.TemporaryDirectory() as td:
    cwd0 = os.getcwd()
    os.chdir(td)
    try:
        SZ.main_pastesearch('q:example.com', td, [])
    finally:
        os.chdir(cwd0)
    s_err = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
    check('pastes-search.json مفقود: تصريح صادق', 'مش متاحة' in s_err)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod59', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, disps = [], []

    def _disp(tool, dom, c, u):
        disps.append((tool, dom))
        return 7, None

    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.dispatch = _disp
    for raw, kind in [('owner@example.com', 'email'), ('example.com', 'domain'),
                      ('https://example.com/a', 'url'), ('كلمة سر الشركة', 'keyword')]:
        cb_ = B.classify_pastesearch_term(raw)
        check('مصنّف البوت: %r → %s' % (raw, kind), cb_ and cb_['kind'] == kind, cb_)
    check('التوصيلات كاملة', 'pastesearch' in B.TOOL_NAMES and 'pastesearch' in B.MODE_CARD
          and B.MODE_SECTION.get('pastesearch') == 'identity'
          and B.TIMEOUTS.get('pastesearch') == 2700 and '/pastesearch' in B.HELP)
    check('وصف الهدف في السجل', 'بحث لصقات' in B.target_label('pastesearch', 'q:example.com'))

    B.handle_command(CHAT, OWNER, '/pastesearch')
    sess = B.sessions.get(OWNER) or {}
    check('/pastesearch: جلسة مستنية المصطلح', sess.get('await') == 'pseed', sess)
    ok = B._pastesearch_seed_received(CHAT, OWNER, 'example.com')
    sess = B.sessions.get(OWNER) or {}
    check('المصطلح اتصنف واتخزن للتأكيد', ok and sess.get('ps_target') == 'q:example.com', sess)
    cb = {'id': 'cb1', 'from': {'id': OWNER}, 'message': {'chat': {'id': CHAT}}, 'data': 'cfmps'}
    B.handle_callback(cb)
    sess = B.sessions.get(OWNER) or {}
    check('قبل الإقرار: جلسة إقرار pastesearch',
          sess.get('tool') == 'pastesearch' and sess.get('await') == 'attest', sess)
    check('ولسه مفيش إرسال', not disps)
    cb2 = {'id': 'cb2', 'from': {'id': OWNER}, 'message': {'chat': {'id': CHAT}}, 'data': 'attest:pastesearch'}
    B.handle_callback(cb2)
    check('بعد الإقرار: إرسال pastesearch حصل',
          disps == [('pastesearch', 'q:example.com')], disps)

wf = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
_ps_job = wf[wf.index('\n  pastesearch:'):]
check('scan.yml: شغلانة pastesearch موقعة', "inputs.tool == 'pastesearch'" in wf
      and 'paste_search.py search' in _ps_job and 'openssl dgst' in _ps_job
      and 'github.token' in _ps_job and 'paste-watch.json' in _ps_job)
check('scan.yml: الشغلانة العامة مستبعدة من pastesearch', "inputs.tool != 'pastesearch'" in wf)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v59 عدّت')
