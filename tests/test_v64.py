#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v64 tests — «رادار الذكر الاجتماعي» /socialradar:
المصنّف (sr: + كل الأنواع)، استخراج Reddit وHN من عينات
واقعية الشكل، الدمج والترتيب بالتاريخ تنازليًا وإزالة
التكرار، حالات فشل صادقة، تجميع summarize، وربط البوت
(srseed → cfmsr → attest:socialradar → dispatch) وبيت
الأداة في قسم البحث واللصقات + job في scan.yml.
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


SR = load('social_radar_v64', os.path.join(ROOT, 'scanner', 'social_radar.py'))
S = load('summarize_v64', os.path.join(ROOT, 'scanner', 'summarize.py'))
REDDIT = open(os.path.join(ROOT, 'tests', 'samples',
                           'socialradar_reddit.json'), encoding='utf-8').read()
HN = open(os.path.join(ROOT, 'tests', 'samples', 'socialradar_hn.json'),
          encoding='utf-8').read()
DDG = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_ddg.html'),
           encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = SR.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'sr:' + text and c['kind'] == kind)
check('sr: idempotent',
      SR.classify_term('sr:example.com')['target'] == 'sr:example.com')
for bad in ('', 'x', 'a|b', 'sr:'):
    check('reject %r' % bad, SR.classify_term(bad) is None)

# ------------------------------------------------------- extraction --
r = SR.parse_reddit(REDDIT)
check('reddit parse 2', r is not None and len(r) == 2)
check('reddit fields', r[0]['community'] == 'r/webhosting'
      and r[0]['date'] == '2024-11-19'
      and r[0]['url'].endswith('/examplecom_review/'))
check('reddit bad shape -> None', SR.parse_reddit('{"x":1}') is None)
h = SR.parse_hn(HN)
check('hn parse 2', h is not None and len(h) == 2)
check('hn story fields', h[0]['title'].startswith('Show HN')
      and h[0]['date'] == '2024-12-01')
check('hn comment falls back to item url',
      h[1]['url'] == 'https://news.ycombinator.com/item?id=42002')
check('hn bad shape -> None', SR.parse_hn('[1]') is None)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'reddit.com' in url:
        return 200, REDDIT
    if 'algolia' in url:
        return 200, HN
    return 200, DDG


res = SR.search_once('example.com', opener=fake_opener)
check('all sources ok', all(v['status'] == 'ok'
                             for v in res['sources'].values()))
check('merged >= 4 results', len(res['results']) >= 4)
dates = [x['date'] for x in res['results']]
check('sorted by date desc, dateless last',
      dates == sorted(dates, reverse=True))
check('dedup by url', len({x['url'] for x in res['results']})
      == len(res['results']))


def dead_opener(url):
    raise RuntimeError('down')


res2 = SR.search_once('example.com', opener=dead_opener)
check('all fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('socialradar.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_socialradar('sr:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt and 'الذِكر الاجتماعي' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v64', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'socialradar' in B.TOOL_NAMES)
check('nav home is search category',
      'socialradar' in [k for k, _l, _a in dict(
          (c[0], c[2]) for c in B.NAV_CATS)['search']])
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


B.handle_command(CHAT, OWNER, '/socialradar')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'srseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'socialradar'
      and sess.get('sr_target') == 'sr:example.com')
B.handle_callback(cb('cfmsr'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'socialradar')
B.handle_callback(cb('attest:socialradar'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('socialradar', 'sr:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has socialradar job', '\n  socialradar:' in yml)
check('job runs social_radar.py', 'scanner/social_radar.py search' in yml)
check('scan job excludes socialradar',
      "inputs.tool != 'socialradar'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V64 TESTS PASSED')
