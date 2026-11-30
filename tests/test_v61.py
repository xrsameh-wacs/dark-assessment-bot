#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v61 tests — «بحث الكود» /codesearch (صيّاد أسرار الكود العام):
المصنّف (cs: + كل الأنواع)، ترتيب الأسئلة (الأنماط الأول على
المتغير الأول)، الاستخراج من عينة GitHub Code Search الواقعية
الشكل (v59) — وحارس صارم إن القيمة المزروعة في text_matches
مش بتظهر في أي مخرج أبدًا، حالات المعدل/غياب التوكن الصادقة،
إزالة التكرار بأولوية النمط، تجميع summarize، وربط البوت
(بحث الكود → تأكيد cfmcs → إقرار attest:codesearch → dispatch)
وبيت الأداة في خريطة v60 (قسم البحث واللصقات) + job في scan.yml.
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []


def check(name, cond):
    print(('PASS' if cond else 'FAIL'), name)
    if not cond:
        fails.append(name)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CS = load('code_search_v61', os.path.join(ROOT, 'scanner', 'code_search.py'))
S = load('summarize_v61', os.path.join(ROOT, 'scanner', 'summarize.py'))

# ------------------------------------------------------- classifier --
cases = {
    'example.com': 'domain', 'Sameh Mokhtar': 'name',
    'sameh@example.com': 'email', 'dark_hunter99': 'username',
    '+201012345678': 'phone', 'https://example.com/x': 'url',
    'leaked database dump': 'keyword',
}
for text, kind in cases.items():
    c = CS.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'cs:' + text and c['kind'] == kind)
check('cs: idempotent',
      CS.classify_term('cs:example.com')['target'] == 'cs:example.com')
for bad in ('', 'x', 'a|b', 'cs:', 'cs:a|b'):
    check('reject %r' % bad, CS.classify_term(bad) is None)
check('parse_target', CS.parse_target('cs:example.com') == 'example.com'
      and CS.parse_target('example.com') is None)

# --------------------------------------------------- query building --
qs, _variants = CS.build_queries('example.com', 'domain')
check('queries built', len(qs) >= 6)
check('pattern queries first on variant[0]',
      all(q['pattern'] for q in qs[:len(CS.PATTERNS)])
      and qs[0]['q'] == '"example.com" password')
check('plain mention queries after patterns',
      all(not q['pattern'] for q in qs[len(CS.PATTERNS):]))
check('pattern labels Arabic',
      qs[0]['pattern_ar'] == 'كلمة مرور (password)')

# ------------------------------------------- github sample + guard --
sample = json.load(open(os.path.join(ROOT, 'tests', 'samples',
                                     'pastesearch_github_code.json'),
                        encoding='utf-8'))
FAKE = 'FAKE_GH_SECRET_59'


def gh_ok(url, token):
    return 200, json.dumps(sample)


def gh_rl(url, token):
    return 403, '{"message": "API rate limit exceeded"}'


def no_opener(url, timeout=20):
    raise RuntimeError('ddg down in test')


out = tempfile.mkdtemp()
res = CS.search_once('example.com', token='tok', gh_fetcher=gh_ok,
                     opener=no_opener)
CS._write_outputs(res, out)
check('search sources github ok', res['sources']['github']['status'] == 'ok')
check('search sources ddg honest error',
      res['sources']['ddggist']['status'] == 'error')
check('results parsed from sample', len(res['results']) >= 1)
check('pattern classification on first file',
      any(r['pattern'] == 'password' and r['masked'] == '••••••••'
          for r in res['results']))
check('dedup: same URL once',
      len({r['url'] for r in res['results']}) == len(res['results']))
allout = ''
for fn in os.listdir(out):
    allout += open(os.path.join(out, fn), encoding='utf-8').read()
check('GUARD: planted secret value never in outputs', FAKE not in allout)
check('report masks values', '••••••••' in allout)

# rate limit + no token honest states
res2 = CS.search_once('example.com', token='tok', gh_fetcher=gh_rl,
                      opener=no_opener)
check('rate limit honest state',
      res2['sources']['github']['status'] == 'ratelimit')
res3 = CS.search_once('example.com', token=None, opener=no_opener)
check('no token unconfigured', res3['sources']['github']['status'] == 'unconfigured')
check('no invented results on failures', res3['results'] == [])

# -------------------------------------------------------- summarize --
d = CS.search_once('example.com', token='tok', gh_fetcher=gh_ok,
                   opener=no_opener)
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(d, open('codesearch.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_codesearch('cs:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report has sections', 'بطاقة البحث' in txt and 'حالة المصادر' in txt)
check('report honest-limits section', 'حدود صادقة' in txt)
check('GUARD: no planted value in report', FAKE not in txt)
check('summary mentions masked', 'مقنّعة' in open('summary.txt',
                                                  encoding='utf-8').read())

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v61', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'codesearch' in B.TOOL_NAMES)
check('mode card', 'codesearch' in B.MODE_CARD)
check('nav home is search category',
      any(k == 'codesearch' for k, _l, _a in dict(
          (c[0], c[2]) for c in B.NAV_CATS)['search']))
sent = []
B.send = lambda chat, text, kb=None: sent.append((chat, text, kb))
dispatched = []
B.dispatch = lambda tool, target, chat, uid: (dispatched.append(
    (tool, target)), (55, None))[1]
OWNER, CHAT = 123, 999


def cb(data):
    return {'id': 'cb1', 'from': {'id': OWNER},
            'message': {'chat': {'id': CHAT}, 'message_id': 42},
            'data': data}


B.handle_command(CHAT, OWNER, '/codesearch')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'csseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'codesearch'
      and sess.get('cs_target') == 'cs:example.com')
B.handle_callback(cb('cfmcs'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'codesearch')
B.handle_callback(cb('attest:codesearch'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('codesearch', 'cs:example.com'))
check('inline arg flow', B.classify_codesearch_term('example.com')['target']
      == 'cs:example.com')

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has codesearch job', '\n  codesearch:' in yml)
check('job runs code_search.py', 'scanner/code_search.py search' in yml)
check('job uses GH token', 'GH_TOKEN: ${{ github.token }}' in yml)
check('scan job excludes codesearch',
      "inputs.tool != 'codesearch'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V61 TESTS PASSED')
