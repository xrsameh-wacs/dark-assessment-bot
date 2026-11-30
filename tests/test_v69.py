#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v69 tests — «بحث الأرشيفات والمكتبات» /archivehunt:
المصنّف (ah: + كل الأنواع)، استخراج archive.org وOpen
Library من عينات واقعية الشكل، الدمج وإزالة التكرار
(نفس العنصر من مصدري archive.org بيظهر مرة)، الترتيب
بالتاريخ، حالات فشل صادقة، تجميع summarize، وربط البوت
(ahseed → cfmah → attest:archivehunt → dispatch) وبيت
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


AH = load('archive_hunt_v69', os.path.join(ROOT, 'scanner', 'archive_hunt.py'))
S = load('summarize_v69', os.path.join(ROOT, 'scanner', 'summarize.py'))
IA = open(os.path.join(ROOT, 'tests', 'samples', 'archivehunt_ia.json'),
          encoding='utf-8').read()
OL = open(os.path.join(ROOT, 'tests', 'samples', 'archivehunt_ol.json'),
          encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = AH.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'ah:' + text and c['kind'] == kind)
check('ah: idempotent',
      AH.classify_term('ah:example.com')['target'] == 'ah:example.com')
for bad in ('', 'x', 'a|b', 'ah:'):
    check('reject %r' % bad, AH.classify_term(bad) is None)

# ------------------------------------------------------- extraction --
ia = AH.parse_ia(IA, 'ia')
check('ia parse 2', ia is not None and len(ia) == 2)
check('ia fields', ia[0]['type'] == 'نص/كتاب'
      and ia[0]['date'] == '2023-05-01'
      and ia[0]['url'].endswith('/example.com-annual-report-2023'))
check('ia bad shape -> None', AH.parse_ia('{"x":1}', 'ia') is None)
ol = AH.parse_ol(OL)
check('ol parse 1 with author+year', ol is not None and len(ol) == 1
      and 'Jane Doe' in ol[0]['title'] and ol[0]['date'] == '2021')
check('ol bad shape -> None', AH.parse_ol('[1]') is None)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'openlibrary' in url:
        return 200, OL
    return 200, IA


res = AH.search_once('example.com', opener=fake_opener)
check('all sources ok', all(v['status'] == 'ok'
                             for v in res['sources'].values()))
check('merged + cross-source dedup (ia vs ia_texts)',
      len(res['results']) == 3)
dates = [r['date'] for r in res['results']]
check('sorted by date desc', dates == sorted(dates, reverse=True))


def dead_opener(url):
    raise RuntimeError('down')


res2 = AH.search_once('example.com', opener=dead_opener)
check('all fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('archivehunt.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_archivehunt('ah:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt
      and 'عناصر الأرشيف والمكتبات' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v69', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'archivehunt' in B.TOOL_NAMES)
check('nav home is search category',
      'archivehunt' in [k for k, _l, _a in dict(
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


B.handle_command(CHAT, OWNER, '/archivehunt')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'ahseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'archivehunt'
      and sess.get('ah_target') == 'ah:example.com')
B.handle_callback(cb('cfmah'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'archivehunt')
B.handle_callback(cb('attest:archivehunt'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('archivehunt', 'ah:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has archivehunt job', '\n  archivehunt:' in yml)
check('job runs archive_hunt.py', 'scanner/archive_hunt.py search' in yml)
check('scan job excludes archivehunt',
      "inputs.tool != 'archivehunt'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V69 TESTS PASSED')
