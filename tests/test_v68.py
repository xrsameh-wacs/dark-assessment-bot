#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v68 tests — «صيّاد الأصول بالدوركس» /dorkhunt:
المصنّف (dk: + دومين بس)، حارس النطاق في الاستعلامات
(كلها site:<domain> حصرًا)، استخراج Bing العام من عينة
واقعية الشكل، فلترة نتائج بره النطاق مع عدّها بصراحة،
**بوابة /approve**: دومين غير معتمد = رفض صريح من غير
dispatch، ومعتمد = dispatch — وحالات فشل المحركات
الصادقة + تجميع summarize + الـjob.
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


DK = load('dork_hunt_v68', os.path.join(ROOT, 'scanner', 'dork_hunt.py'))
S = load('summarize_v68', os.path.join(ROOT, 'scanner', 'summarize.py'))
BING = open(os.path.join(ROOT, 'tests', 'samples', 'dorkhunt_bing.html'),
            encoding='utf-8').read()
DDG = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_ddg.html'),
           encoding='utf-8').read()

# ------------------------------------------------------- classifier --
c = DK.classify_term('example.com')
check('classify domain', c and c['target'] == 'dk:example.com')
check('dk: idempotent',
      DK.classify_term('dk:example.com')['target'] == 'dk:example.com')
for bad in ('', 'x', 'a|b', 'dk:', 'sameh@example.com', 'Sameh Mokhtar',
            'https://example.com/x', 'dark_hunter99'):
    check('reject %r (domain only)' % bad, DK.classify_term(bad) is None)

# --------------------------------------------------------- queries ---
qs = DK.build_queries('example.com')
check('queries built for 5 packs', len(qs) == 12
      and len({q['pack'] for q in qs}) == 5)
check('GUARD: every query site-scoped',
      all(q['q'].startswith('site:example.com ') for q in qs))
check('packs cover backups/login/config/index/docs',
      {'docs', 'backups', 'login', 'index', 'config'}
      == {q['pack'] for q in qs})

# ------------------------------------------------------- extraction --
b = DK.parse_bing_generic(BING)
check('bing generic parse 3', b is not None and len(b) == 3)
check('bing title+snippet', 'Annual Report' in b[0]['title']
      and 'financial summary' in b[0]['snippet'])
check('bing parse None on empty', DK.parse_bing_generic('') is None)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'bing.com' in url:
        return 200, BING
    return 200, DDG


res = DK.search_once('example.com', opener=fake_opener)
check('both engines ok', all(v['status'] == 'ok'
                              for v in res['sources'].values()))
check('in-domain results kept', res['total'] >= 2)
check('off-domain filtered + counted honestly',
      res['off_domain_filtered'] >= 1)
allurls = [r['url'] for p in res['packs'] for r in p['results']]
check('GUARD: every kept result is in-domain',
      all(('example.com' in u.split('/')[2]) for u in allurls))


def dead_opener(url):
    raise RuntimeError('blocked')


res2 = DK.search_once('example.com', opener=dead_opener)
check('engines blocked -> honest error + zero results',
      res2['total'] == 0
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('dorkhunt.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_dorkhunt('dk:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report grouped by packs', 'مستندات مكشوفة' in txt
      and 'بطاقة الصيد' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v68', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'dorkhunt' in B.TOOL_NAMES)
check('nav home is search category',
      'dorkhunt' in [k for k, _l, _a in dict(
          (c[0], c[2]) for c in B.NAV_CATS)['search']])
check('bot classifier domain only',
      B.classify_dorkhunt_term('sameh@example.com') is None)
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


# gate: NOT approved -> refusal, no dispatch
B.handle_command(CHAT, OWNER, '/dorkhunt')
check('cmd asks for domain', B.sessions[OWNER].get('await') == 'dkseed')
B.handle_message(CHAT, OWNER, 'example.com')
check('domain pending confirm',
      B.sessions[OWNER].get('dk_target') == 'dk:example.com')
B.handle_callback(cb('cfmdk'))
check('GATE: unapproved domain refused, no dispatch',
      not dispatched
      and any('مش معتمد' in t for _c, t, _k in sent))
# approve -> dispatch
B.save_approval('example.com', OWNER)
B.handle_command(CHAT, OWNER, '/dorkhunt example.com')
B.handle_callback(cb('cfmdk'))
check('GATE: approved domain dispatches', dispatched and
      dispatched[-1] == ('dorkhunt', 'dk:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has dorkhunt job', '\n  dorkhunt:' in yml)
check('job runs dork_hunt.py', 'scanner/dork_hunt.py search' in yml)
check('scan job excludes dorkhunt', "inputs.tool != 'dorkhunt'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V68 TESTS PASSED')
