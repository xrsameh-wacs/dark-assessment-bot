#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v70 tests — «رادار التورنت وشبكات المشاركة» /torrentradar:
المصنّف (tr: + كل الأنواع)، استخراج apibay وYTS من
عينات واقعية الشكل، الترتيب بالمشاركين، حالات فشل
صادقة، تجميع summarize، وربط البوت (trseed → cfmtr →
attest:torrentradar → dispatch) وبيت الأداة في قسم
البحث واللصقات + job في scan.yml — و**الحارس الصارم**:
العينات مزروع فيها قيم magnet وهاشات وهمية، ولازم
مفيش أي واحدة منهم تظهر في أي مخرج (نتائج/تقارير).
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []
FORBIDDEN = ['magnet:', 'FAKEHASHNOTAREALONE', 'ANOTHERFAKEHASH',
             'FAKEHASHYTS', 'torrent/download']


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


TR = load('torrent_radar_v70', os.path.join(ROOT, 'scanner', 'torrent_radar.py'))
S = load('summarize_v70', os.path.join(ROOT, 'scanner', 'summarize.py'))
APIBAY = open(os.path.join(ROOT, 'tests', 'samples',
                           'torrentradar_apibay.json'),
              encoding='utf-8').read()
YTS = open(os.path.join(ROOT, 'tests', 'samples',
                        'torrentradar_yts.json'),
           encoding='utf-8').read()
DDG = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_ddg.html'),
           encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = TR.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'tr:' + text and c['kind'] == kind)
check('tr: idempotent',
      TR.classify_term('tr:example.com')['target'] == 'tr:example.com')
for bad in ('', 'x', 'a|b', 'tr:'):
    check('reject %r' % bad, TR.classify_term(bad) is None)

# ------------------------------------------------------- extraction --
ab = TR.parse_apibay(APIBAY)
check('apibay parse 2', ab is not None and len(ab) == 2)
check('apibay fields (size fmt + date + seeders)',
      ab[0]['size'] == '2.0 GB' and ab[0]['date'] == '2024-11-19'
      and str(ab[0]['seeders']) == '48'
      and ab[0]['url'].endswith('id=785001'))
check('apibay bad shape -> None', TR.parse_apibay('{"x":1}') is None)
yt = TR.parse_yts(YTS)
check('yts parse 1 (size/seeds from torrent meta, page url)',
      yt is not None and len(yt) == 1 and yt[0]['size'] == '1.40 GB'
      and yt[0]['seeders'] == 87 and yt[0]['date'] == '2024'
      and yt[0]['url'].endswith('/movies/example-the-film-2024'))
check('yts bad shape -> None', TR.parse_yts('[1]') is None)
blob = json.dumps(ab) + json.dumps(yt)
for bad in FORBIDDEN:
    check('GUARD: parser output free of %r' % bad, bad not in blob)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'apibay' in url:
        return 200, APIBAY
    if 'yts' in url:
        return 200, YTS
    return 200, DDG


res = TR.search_once('example.com', opener=fake_opener)
check('all sources answered', all(
    v['status'] == 'ok' for v in res['sources'].values()))
check('merged results', len(res['results']) == 3)
seeds = [r['seeders'] or 0 for r in res['results']]
check('sorted by seeders desc', seeds == sorted(seeds, reverse=True))
blob = json.dumps(res, ensure_ascii=False)
for bad in FORBIDDEN:
    check('GUARD: search result free of %r' % bad, bad not in blob)


def dead_opener(url):
    raise RuntimeError('down')


res2 = TR.search_once('example.com', opener=dead_opener)
check('all fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('torrentradar.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_torrentradar('tr:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt
      and 'عناصر فهارس التورنت والمشاركة' in txt)
for bad in FORBIDDEN:
    check('GUARD: report free of %r' % bad, bad not in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v70', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'torrentradar' in B.TOOL_NAMES)
check('nav home is search category',
      'torrentradar' in [k for k, _l, _a in dict(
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


B.handle_command(CHAT, OWNER, '/torrentradar')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'trseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'torrentradar'
      and sess.get('tr_target') == 'tr:example.com')
B.handle_callback(cb('cfmtr'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'torrentradar')
B.handle_callback(cb('attest:torrentradar'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('torrentradar', 'tr:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has torrentradar job', '\n  torrentradar:' in yml)
check('job runs torrent_radar.py',
      'scanner/torrent_radar.py search' in yml)
check('scan job excludes torrentradar',
      "inputs.tool != 'torrentradar'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V70 TESTS PASSED')
