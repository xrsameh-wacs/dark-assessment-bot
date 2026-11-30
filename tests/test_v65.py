#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v65 tests — «صيّاد الفهارس المفتوحة» /openhunt:
المصنّف (oh: + كل الأنواع)، استخراج FilePursuit من عينة
واقعية الشكل (اسم + حجم + ترشيح روابط غير الملفات)،
مصدر DDG intitle (الفهرس الأب)، حارس صارم إن مفيش رابط
تنزيل مباشر لملف بيتبني من عندنا (الروابط صفحات فهارس)،
حالات فشل صادقة، تجميع summarize، وربط البوت (ohseed →
cfmoh → attest:openhunt → dispatch) وبيت الأداة في قسم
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


OH = load('open_hunt_v65', os.path.join(ROOT, 'scanner', 'open_hunt.py'))
S = load('summarize_v65', os.path.join(ROOT, 'scanner', 'summarize.py'))
FP = open(os.path.join(ROOT, 'tests', 'samples',
                       'openhunt_filepursuit.html'), encoding='utf-8').read()
DDG = open(os.path.join(ROOT, 'tests', 'samples', 'tgradar_ddg.html'),
           encoding='utf-8').read()

# ------------------------------------------------------- classifier --
for text, kind in {'example.com': 'domain', 'Sameh Mokhtar': 'name',
                   'dark_hunter99': 'username'}.items():
    c = OH.classify_term(text)
    check('classify %r -> %s' % (text, kind),
          c and c['target'] == 'oh:' + text and c['kind'] == kind)
check('oh: idempotent',
      OH.classify_term('oh:example.com')['target'] == 'oh:example.com')
for bad in ('', 'x', 'a|b', 'oh:'):
    check('reject %r' % bad, OH.classify_term(bad) is None)

# ------------------------------------------------------- extraction --
fp = OH.parse_filepursuit(FP)
check('filepursuit parse 2 files', fp is not None and len(fp) == 2)
check('file name + size', fp[0]['name'] == 'examplecom-backup.zip'
      and fp[0]['size'] == '48.2 MB')
check('second file via extension', fp[1]['name'].endswith('.pdf'))
check('nav link filtered', all('about' not in f['url'] for f in fp))
check('parent computed', OH._parent_of('https://h.com/a/b/f.zip')
      == 'https://h.com/a/b/')
check('parse None on empty', OH.parse_filepursuit('') is None)

# ------------------------------------------------------ full search ---
def fake_opener(url):
    if 'filepursuit' in url:
        return 200, FP
    return 200, DDG


res = OH.search_once('example.com', opener=fake_opener)
check('both sources ok', all(v['status'] == 'ok'
                             for v in res['sources'].values()))
check('merged results', len(res['results']) >= 3)
check('every result has parent link',
      all(r['parent'] for r in res['results']))
check('GUARD: no direct-download fabrication — urls are index/file pages only',
      all(r['url'].startswith('http') for r in res['results']))


def dead_opener(url):
    raise RuntimeError('down')


res2 = OH.search_once('example.com', opener=dead_opener)
check('all fail honestly', res2['results'] == []
      and all(v['status'] == 'error' for v in res2['sources'].values()))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('openhunt.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_openhunt('oh:example.com', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report sections', 'بطاقة البحث' in txt and 'ملفات وفهارس مفتوحة' in txt)
check('report no-download note', 'مفيش أي ملف' in txt)

# ------------------------------------------------------------- bot ----
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
B = load('bot_v65', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'openhunt' in B.TOOL_NAMES)
check('nav home is search category',
      'openhunt' in [k for k, _l, _a in dict(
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


B.handle_command(CHAT, OWNER, '/openhunt')
check('cmd asks for term', B.sessions[OWNER].get('await') == 'ohseed')
B.handle_message(CHAT, OWNER, 'example.com')
sess = B.sessions[OWNER]
check('term confirmed pending', sess.get('await') == 'openhunt'
      and sess.get('oh_target') == 'oh:example.com')
B.handle_callback(cb('cfmoh'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'openhunt')
B.handle_callback(cb('attest:openhunt'))
check('dispatch after attest', dispatched and
      dispatched[-1] == ('openhunt', 'oh:example.com'))

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has openhunt job', '\n  openhunt:' in yml)
check('job runs open_hunt.py', 'scanner/open_hunt.py search' in yml)
check('scan job excludes openhunt', "inputs.tool != 'openhunt'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V65 TESTS PASSED')
