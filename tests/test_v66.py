#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v66 tests — «البحث الذكي الشامل» /deepask:
- منفّذ الخطة (deep_ask): فك/تحقق صارم للخطة المشفّرة
  (قائمة بيضاء + بادئات + سقف استدعاءات)، تنفيذ بهضم موحد
  بمنفّذ وهمي، سقف الزمن (تخطي صريح)، وتركيب إجابة كل
  ادعاء فيها مربوط بمصدره.
- مخطط البوت: parse/validate للخطط (رفض صريح للأداة غير
  الموجودة/المصطلح الفاسد/تجاوز السقف + مسار refuse)،
  وتدفق كامل بمخطط وهمي: /deepask → طلب → خطة معروضة →
  cfmda → إقرار → dispatch بهدف da: سليم.
- حارس: طلب مرفوض من المخطط مش بيتنفذ أبدًا، وحالة
  «مش مفعّلة» من غير مفتاح Groq صادقة.
- summarize + بيت الأداة في قسم البحث واللصقات + الـjob.
"""
import base64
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


DA = load('deep_ask_v66', os.path.join(ROOT, 'scanner', 'deep_ask.py'))
S = load('summarize_v66', os.path.join(ROOT, 'scanner', 'summarize.py'))


def enc(plan):
    raw = json.dumps(plan, ensure_ascii=False).encode('utf-8')
    return 'da:' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


GOOD = {'req': 'دور على example.com', 'calls': [
    {'tool': 'pastesearch', 'target': 'q:example.com'},
    {'tool': 'socialradar', 'target': 'sr:example.com'}]}

# ------------------------------------------------- plan decoding -----
check('decode good plan', DA.decode_plan(enc(GOOD)) is not None)
check('unknown tool rejected', DA.decode_plan(enc(
    {'calls': [{'tool': 'nmap', 'target': 'example.com'}]})) is None)
check('wrong prefix rejected', DA.decode_plan(enc(
    {'calls': [{'tool': 'pastesearch', 'target': 'xx:example.com'}]})) is None)
check('>4 calls rejected', DA.decode_plan(enc(
    {'calls': [{'tool': 'pastesearch', 'target': 'q:a.com'}] * 5})) is None)
check('garbage rejected', DA.decode_plan('da:!!!') is None
      and DA.decode_plan('q:example.com') is None)

# ---------------------------------------------------- execution ------
def fake_exec(call):
    return {'status': 'ok', 'count': 3,
            'top': [{'label': 'نتيجة تجريبية', 'url': 'https://x.test/1',
                     'date': '2024-01-01'}], 'note': ''}


res = DA.execute_plan(GOOD, executor=fake_exec)
check('executed 2 calls', len(res['calls']) == 2
      and all(c['status'] == 'ok' for c in res['calls']))
check('synthesis mentions tools + sources',
      'بحث اللصقات' in res['answer_ar']
      and 'https://x.test/1' in res['answer_ar'])
check('synthesis states grounding', 'مخرجات الأدوات' in res['answer_ar'])

ticks = [0.0]


def fast_clock():
    ticks[0] += 10000.0
    return ticks[0]


res2 = DA.execute_plan(GOOD, executor=fake_exec, clock=fast_clock)
check('time cap -> skipped honestly',
      any(c['status'] == 'skipped' for c in res2['calls']))


def boom_exec(call):
    raise RuntimeError('tool exploded')


res3 = DA.execute_plan(GOOD, executor=boom_exec)
check('executor exception -> error digest, no crash',
      all(c['status'] == 'error' for c in res3['calls']))

# -------------------------------------------------------- bot side ---
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['OWNER_ID'] = '123'
os.environ.setdefault('TELEGRAM_TOKEN', 'x')
os.environ['GROQ_API_KEY'] = 'test-key-not-real'
B = load('bot_v66', os.path.join(ROOT, 'bot', 'bot.py'))
check('tool name', 'deepask' in B.TOOL_NAMES)
check('nav home is search category',
      'deepask' in [k for k, _l, _a in dict(
          (c[0], c[2]) for c in B.NAV_CATS)['search']])

# plan parsing/validation units
plan = B.deepask_parse_plan('```json\n{"calls": [{"tool": "pastesearch",'
                            ' "term": "example.com"}]}\n```')
calls, err = B.deepask_validate_plan(plan)
check('planner JSON parsed + validated',
      calls == [{'tool': 'pastesearch', 'target': 'q:example.com'}])
calls, err = B.deepask_validate_plan(
    {'calls': [{'tool': 'hacktool', 'term': 'x'}]})
check('unknown tool -> explicit rejection', calls is None and 'غير موجودة' in err)
calls, err = B.deepask_validate_plan({'refuse': 'ده طلب بره النطاق'})
check('refuse path', calls is None and err.startswith('REFUSE:'))
calls, err = B.deepask_validate_plan(
    {'calls': [{'tool': 'pastesearch', 'term': 'example.com'}] * 5})
check('>4 calls rejected bot-side', calls is None and 'السقف' in err)
tgt = B.deepask_encode_target('دور على example.com', calls or
                              [{'tool': 'pastesearch',
                                'target': 'q:example.com'}])
check('target roundtrip', B.parse_deepask_target(tgt) is not None
      and DA.decode_plan(tgt) is not None)

# full flow with a fake planner
sent = []
B.send = lambda chat, text, kb=None: sent.append((chat, text, kb))
dispatched = []
B.dispatch = lambda tool, target, chat, uid: (dispatched.append(
    (tool, target)), (55, None))[1]
OWNER, CHAT = 123, 999
PLAN_JSON = json.dumps({'calls': [
    {'tool': 'pastesearch', 'term': 'example.com'},
    {'tool': 'codesearch', 'term': 'example.com'}]})
B.deepask_groq_plan = lambda req, opener=None: ('ok', PLAN_JSON)


def cb(data):
    return {'id': 'cb1', 'from': {'id': OWNER},
            'message': {'chat': {'id': CHAT}, 'message_id': 42},
            'data': data}


B.handle_command(CHAT, OWNER, '/deepask')
check('cmd asks for request', B.sessions[OWNER].get('await') == 'daseed')
B.handle_message(CHAT, OWNER, 'دور على ذكر example.com في اللصقات والكود')
sess = B.sessions[OWNER]
check('plan pending confirm', sess.get('await') == 'deepask'
      and (sess.get('da_target') or '').startswith('da:'))
check('plan shown to owner',
      any('الخطة المقترحة' in t for _c, t, _k in sent))
B.handle_callback(cb('cfmda'))
check('attest gate first', B.sessions[OWNER].get('await') == 'attest'
      and B.sessions[OWNER].get('tool') == 'deepask')
B.handle_callback(cb('attest:deepask'))
check('dispatch with da: target', dispatched and
      dispatched[-1][0] == 'deepask'
      and DA.decode_plan(dispatched[-1][1]) is not None)

# refused plan never dispatches
dispatched.clear()
B.deepask_groq_plan = lambda req, opener=None: (
    'ok', json.dumps({'refuse': 'ده بره بياناتك'}))
B.handle_command(CHAT, OWNER, '/deepask')
B.handle_message(CHAT, OWNER, 'هات لي كلمات سر ناس تانية')
check('refused plan -> no session plan, no dispatch',
      B.sessions.get(OWNER, {}).get('await') != 'deepask'
      and not dispatched)
check('refusal message sent', any('رفض الطلب' in t for _c, t, _k in sent))

# -------------------------------------------------------- summarize --
work = tempfile.mkdtemp()
os.chdir(work)
json.dump(res, open('deepask.json', 'w', encoding='utf-8'),
          ensure_ascii=False)
S.main_deepask('da:x', None, [])
for fn in ('summary.txt', 'findings.txt', 'report_ar.txt',
           'explained.txt', 'findings.json'):
    check('summarize wrote %s' % fn, os.path.exists(fn))
txt = open('report_ar.txt', encoding='utf-8').read()
check('report has composed answer', 'الإجابة المركّبة بالمصادر' in txt)

# --------------------------------------------------------- scan.yml --
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
check('scan.yml has deepask job', '\n  deepask:' in yml)
check('job runs deep_ask.py', 'scanner/deep_ask.py search' in yml)
check('scan job excludes deepask', "inputs.tool != 'deepask'" in yml)

print()
if fails:
    print('FAILURES:', len(fails))
    for f in fails:
        print(' -', f)
    sys.exit(1)
print('ALL V66 TESTS PASSED')
