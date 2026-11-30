#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v63 tests — «صيّاد المحذوفات» /deletedhunt: المصنّف
(dh: + دومين/رابط/يوزرنيم بس ورفض الباقي)، استخراج CDX من
عينة واقعية الشكل (تجميع لقطات + آخر ظهور حي)، مقارنة
الحالة الحية (محذوف 404/410 / حي / مش مؤكد)، سقف الفحص
الحي، حالة archive.today الصادقة، تجميع summarize، وربط
البوت (dhseed → cfmdh → attest:deletedhunt → dispatch)
وبيت الأداة في قسم البحث واللصقات + job في scan.yml.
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


DH = load('deleted_hunt_v63', os.path.join(ROOT, 'scanner', 'deleted_hunt.py'))
S = load('summarize_v63', os.path.join(ROOT, 'scanner', 'summarize.py'))
CDX = open(os.path.join(ROOT, 'tests', 'samples', 'deletedhunt_cdx.json'),
           encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain',
                   'https://example.com/x': 'url',
                   'dark_hunter99': 'username'}.items():
    c = DH.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'dh:' + text and c['kind'] == kind)
check('dh: idempotent',
      DH.classify_term('dh:example.com')['target'] == 'dh:example.com')
for bad in ('', 'x', 'a|b', 'dh:', 'sameh@example.com',
            'Sameh Mokhtar', '+201012345678'):
    check('reject %r (kind not allowed)' % bad,
          DH.classify_term(bad) is None)
check('username -> platform urls',
      len(DH.target_urls('dark_hunter99', 'username')) == 5)
check('domain -> wildcard', DH.target_urls('example.com', 'domain')
      == ['example.com/*'])

# --------------------------------------------------------- CDX parse --
agg = DH.parse_cdx(CDX)
check('cdx parsed 4 urls', agg is not None and len(agg) == 4)
old = [a for a in agg if a['url'].endswith('/old-page')][0]
check('snapshots counted', old['snapshots'] == 2)
check('last_live is last 200 snapshot', old['last_live'] == '20220615120000')
gone = [a for a in agg if a['url'].endswith('/gone.pdf')][0]
check('gone.pdf last_live before its 404', gone['last_live'] == '20200707070707')
check('cdx bad shape -> None', DH.parse_cdx('{"x": 1}') is None
      and DH.parse_cdx('not json') is None)
check('ts fmt', DH._fmt_ts('20220615120000') == '2022-06-15')

# ------------------------------------------------------ full search ---
LIVE = {'https://example.com/old-page': 404,
        'https://example.com/gone.pdf': 410,
        'https://example.com/still-here': 200,
        'https://example.com/': None}


def fake_opener(url):
    if 'web.archive.org' in url:
        return 200, CDX
    return 403, ''


def fake_live(url):
    return LIVE.get(url)


res = DH.search_once('example.com', 'domain', opener=fake_opener,
                     live_checker=fake_live)
check('wayback ok', res['sources']['wayback']['status'] == 'ok')
check('archivetoday honest error',
      res['sources']['archivetoday']['status'] == 'error')
durls = {c['url'] for c in res['deleted']}
check('deleted = 404+410 archived', durls == {
    'https://example.com/old-page', 'https://example.com/gone.pdf'})
check('alive classified', [c['url'] for c in res['alive']]
      == ['https://example.com/still-here'])
check('unknown classified (None live)',
      [c['url'] for c in res['unknown']] == ['https://example.com/'])
check('deleted carries last_live date',
      all(c['last_live'] for c in res['deleted']))


def dead_opener(url):
    raise RuntimeError('down')


res2 = DH.search_once('example.com', 'domain', opener=dead_opener,
                      live_checker=fake_live)
check('wayback fail honest + no invented deleted',
      res2['sources']['wayback']['status'] == 'error'
      and res2['deleted'] == [])

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('deletedhunt.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_deletedhunt('dh:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة الهدف' in txt and 'مش موجود دلوقتي' in txt)
check('report lists deleted url', 'old-page' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v63', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'deletedhunt' in B.TOOL_NAMES)
check('nav home is search category',
      'deletedhunt' in [k for k, _l, _a in dict(
          (c[0], c[2]) for c in B.NAV_CATS)['search']])
check('bot classifier rejects email',
      B.classify_deletedhunt_term('sameh@example.com') is None)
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


B.handle_command(CHAT, OWNER, '/deletedhunt')
check('cmd asks for target', B.sessions[OWNER].get('await') == 'dhseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('target confirmed pending', sess.get('await') == 'deletedhunt'
      and sess.get('dh_target') == 'dh:example.com')
B.handle_callback(cb('cfmdh'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'deletedhunt')
B.handle_callback(cb('attest:deletedhunt'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('deletedhunt', 'dh:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has deletedhunt job', '\n  deletedhunt:' in yml)
check('job runs deleted_hunt.py', 'scanner/deleted_hunt.py search' in yml)
check('scan job excludes deletedhunt',
      "inputs.tool != 'deletedhunt'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V63 TESTS PASSED')
