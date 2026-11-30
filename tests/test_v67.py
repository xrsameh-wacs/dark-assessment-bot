#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v67 tests — «رادار الويب المظلم» /darkradar: المصنّف
(dr: + كل الأنواع)، استخراج فهارس onion من عينات واقعية
الشكل (عنوان + رابط + وصف + ترشيح غير onion)، الدمج
وإزالة التكرار، **حارس صارم: مفيش أي طلب شبكي بيروح
لنطاق .onion أبدًا** (الـopener بيسجل كل العناوين)،
حالات فشل صادقة، تجميع summarize، وربط البوت (drseed →
cfmdr → attest:darkradar → dispatch) وبيت الأداة في قسم
البحث واللصقات + job في scan.yml.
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


DR = load('dark_radar_v67', os.path.join(ROOT, 'scanner', 'dark_radar.py'))
S = load('summarize_v67', os.path.join(ROOT, 'scanner', 'summarize.py'))
AHMIA = open(os.path.join(ROOT, 'tests', 'samples', 'darkradar_ahmia.html'),
             encoding='utf-8').read()
ONIONLAND = open(os.path.join(ROOT, 'tests', 'samples',
                               'darkradar_onionland.html'),
                 encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = DR.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'dr:' + text and c['kind'] == kind)
check('dr: idempotent',
      DR.classify_term('dr:example.com')['target'] == 'dr:example.com')
for bad in ('', 'x', 'a|b', 'dr:'):
    check('reject %r' % bad, DR.classify_term(bad) is None)

# ------------------------------------------------------- extraction --
a = DR.parse_onion_index(AHMIA, 'ahmia')
check('ahmia parse 2 onion services', a is not None and len(a) == 2)
check('title + onion + description',
      a[0]['title'] == 'Example Onion Service'
      and a[0]['onion'].endswith('.onion/')
      and 'mirror mentioning example.com' in a[0]['description'])
check('non-onion link filtered',
      all('.onion' in x['onion'] for x in a))
o = DR.parse_onion_index(ONIONLAND, 'onionland')
check('onionland parse 1', o is not None and len(o) == 1)
check('parse None on empty', DR.parse_onion_index('', 'ahmia') is None)

# ------------------------------------------------------ full search ---
REQUESTED = []


def fake_opener(url):
    REQUESTED.append(url)
    if 'onionland' in url:
        return 200, ONIONLAND
    return 200, AHMIA


res = DR.search_once('example.com', opener=fake_opener)
check('both sources ok', all(v['status'] == 'ok'
                             for v in res['sources'].values()))
check('merged 3 services', len(res['results']) == 3)
check('dedup by onion url', len({r['onion'] for r in res['results']})
      == len(res['results']))
check('GUARD: no request ever went to a .onion host',
      all('.onion' not in u.split('/')[2] for u in REQUESTED))
check('GUARD: requested hosts are the clearnet indexes',
      {u.split('/')[2] for u in REQUESTED}
      == {'ahmia.fi', 'onionlandsearchengine.com'})


def dead_opener(url):
    raise RuntimeError('down')


res2 = DR.search_once('example.com', opener=dead_opener)
check('all fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('darkradar.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_darkradar('dr:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt and 'خدمات onion' in txt)
check('report no-fetch note', 'مفيش' in txt and 'اتفتحت' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v67', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'darkradar' in B.TOOL_NAMES)
check('nav home is search category',
      'darkradar' in [k for k, _l, _a in dict(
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


B.handle_command(CHAT, OWNER, '/darkradar')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'drseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'darkradar'
      and sess.get('dr_target') == 'dr:example.com')
B.handle_callback(cb('cfmdr'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'darkradar')
B.handle_callback(cb('attest:darkradar'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('darkradar', 'dr:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has darkradar job', '\n  darkradar:' in yml)
check('job runs dark_radar.py', 'scanner/dark_radar.py search' in yml)
check('scan job excludes darkradar', "inputs.tool != 'darkradar'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V67 TESTS PASSED')
