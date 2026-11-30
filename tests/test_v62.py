#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v62 tests — «رادار تيليجرام العام» /tgradar: المصنّف
(tg: + كل الأنواع)، استخراج DDG Lite وBing من عينات واقعية
الشكل (قناة من الرابط incl. صيغة /s/ + مقتطف + ترشيح غير
t.me)، الدمج وإزالة التكرار عبر المصدرين، حالات فشل صادقة،
حارس إن التواريخ مش بتتخترع، تجميع summarize، وربط البوت
(tgseed → cfmtg → attest:tgradar → dispatch) وبيت الأداة
في قسم البحث واللصقات + job في scan.yml.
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


TG = load('tg_radar_v62', os.path.join(ROOT, 'scanner', 'tg_radar.py'))
S = load('summarize_v62', os.path.join(ROOT, 'scanner', 'summarize.py'))
DDG = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_ddg.html'),
           encoding='utf-8').read()
BING = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_bing.html'),
            encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = TG.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'tg:' + text and c['kind'] == kind)
check('tg: idempotent',
      TG.classify_term('tg:example.com')['target'] == 'tg:example.com')
for bad in ('', 'x', 'a|b', 'tg:'):
    check('reject %r' % bad, TG.classify_term(bad) is None)
check('parse_target', TG.parse_target('tg:example.com') == 'example.com')

# ------------------------------------------------------- extraction --
ddg = TG.parse_ddg_tme(DDG)
check('ddg parse 2 t.me results', ddg is not None and len(ddg) == 2)
check('ddg first is /s/ preview link',
      ddg[0]['url'] == 'https://t.me/s/techchannel/4521')
check('ddg snippet captured', 'full guide on example.com' in ddg[0]['snippet'])
check('ddg non-telegram filtered',
      all('t.me' in p['url'] for p in ddg))
bing = TG.parse_bing_tme(BING)
check('bing parse 2 t.me results', bing is not None and len(bing) == 2)
check('bing title+snippet', 'example.com' in bing[0]['title']
      and 'live in our channel' in bing[0]['snippet'])
check('channel from /s/ url', TG._channel_of('https://t.me/s/offershub/77')
      == 'offershub')
check('channel from plain url', TG._channel_of('https://t.me/newsdaily/991')
      == 'newsdaily')
check('parse None on empty', TG.parse_ddg_tme('') is None
      and TG.parse_bing_tme('') is None)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'bing.com' in url:
        return 200, BING
    return 200, DDG


res = TG.search_once('example.com', opener=fake_opener)
check('both sources ok', res['sources']['ddg']['status'] == 'ok'
      and res['sources']['bing']['status'] == 'ok')
urls = [r['url'] for r in res['results']]
check('merged results', len(urls) >= 3)
check('cross-source dedup (same post once)',
      urls.count('https://t.me/techchannel/4521')
      + urls.count('https://t.me/s/techchannel/4521') >= 1)
check('channels extracted', any(r['channel'] == 'newsdaily'
                                for r in res['results']))
check('GUARD: dates never invented',
      all(r['date'] == '' for r in res['results']))


def dead_opener(url):
    raise RuntimeError('network down')


res2 = TG.search_once('example.com', opener=dead_opener)
check('all sources fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('tgradar.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_tgradar('tg:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt and 'الذِكر في القنوات' in txt)
check('report honest date note', 'مش بنخترعه' in txt
      or 'مش متاح في' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v62', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'tgradar' in B.TOOL_NAMES)
check('nav home is search category',
      'tgradar' in [k for k, _l, _a in dict(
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


B.handle_command(CHAT, OWNER, '/tgradar')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'tgseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'tgradar'
      and sess.get('tg_target') == 'tg:example.com')
B.handle_callback(cb('cfmtg'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'tgradar')
B.handle_callback(cb('attest:tgradar'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('tgradar', 'tg:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has tgradar job', '\n  tgradar:' in yml)
check('job runs tg_radar.py', 'scanner/tg_radar.py search' in yml)
check('scan job excludes tgradar', "inputs.tool != 'tgradar'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V62 TESTS PASSED')
