#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v46 — «مراقبة سطح الهجوم» (ASM, /asm).

التصميم (التفاصيل في TESTS-V46.md):
- scanner/asm_track.py: إدارة قائمة الدومينات (apply) واكتشاف
  النطاقات الفرعية (crt.sh + تخمين DNS + أسماء إضافية) ولقطات
  بورتات/شهادات وفرق خط الأساس (run) — كشف وملاحظة خارجية بس.
- البوت: /asm بقائمة أزرار asw:* وتأكيد cfmasm، والإضافة
  محكومة باعتماد /approve. التشغيل الفعلي من وظيفة asm في
  scan.yml، والمتابعة اليومية من asmwatch.yml.

التشغيل:  python3 tests/test_v46.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = load('asm_track46', 'scanner/asm_track.py')

# ---------------------------------------------------------- إدارة القائمة --
with tempfile.TemporaryDirectory() as td:
    st = os.path.join(td, 'asm-state.json')
    status = os.path.join(td, 'status.txt')
    changed, n = A.apply_command('add:example.com,blog.example.org', st, status)
    check('apply add: اتغيرت الحالة واتضاف دومينان', changed and n == 2)
    state = A.load_state(st)
    check('apply add: القائمة فيها الدومينين', state['targets'] == ['example.com', 'blog.example.org'])
    changed, n = A.apply_command('add:example.com', st, status)
    check('apply add مكرر: مفيش تغيير ولا إضافة', not changed and n == 0)
    txt = open(status, encoding='utf-8').read()
    check('apply add مكرر: رسالة «كان متابَع أصلًا»', 'كان متابَع أصلًا' in txt)
    changed, n = A.apply_command('list:', st, status)
    txt = open(status, encoding='utf-8').read()
    check('apply list: بيعرض الدومينين', 'example.com' in txt and 'blog.example.org' in txt)
    changed, n = A.apply_command('del:example.com', st, status)
    state = A.load_state(st)
    check('apply del: اتشال الدومين وبس', changed and state['targets'] == ['blog.example.org'])
    changed, n = A.apply_command('add:not a domain!!', st, status)
    check('apply add فاسد: مفيش تغيير', not changed and n == 0)
    changed, n = A.apply_command('bogus:x', st, status)
    txt = open(status, encoding='utf-8').read()
    check('apply أمر مش مفهوم: رسالة صادقة', 'مش مفهوم' in txt)

check('valid_domain بيقبل دومين سليم', A.valid_domain('sub.example.com'))
check('valid_domain بيرفض كلام فاسد', not A.valid_domain('not a domain'))
check('parse_domains بينضف www وبيفلتر', A.parse_domains('www.Example.com, bad!!, api.example.com') == ['example.com', 'api.example.com'])

# ------------------------------------------------------------- الاكتشاف --
def fake_resolver(name):
    live = {'example.com': ['1.2.3.4'], 'www.example.com': ['1.2.3.4'],
            'api.example.com': ['5.6.7.8']}
    return live.get(name, [])


def fake_crt(url):
    assert 'crt.sh' in url
    return [{'name_value': 'api.example.com\n*.dev.example.com'},
            {'name_value': 'other.org'}]


live = A.discover('example.com', resolver=fake_resolver, fetcher=fake_crt)
check('discover: لقى المضيفين الحيين من crt.sh والتخمين', set(live) == {'example.com', 'www.example.com', 'api.example.com'}, sorted(live))
live2 = A.discover('example.com', resolver=fake_resolver, fetcher=fake_crt,
                   extra_names=['extra.example.com', 'nope.org'])
check('discover: أسماء subfinder الإضافية بره الدومين بتتفلتر', 'extra.example.com' not in live2 and 'nope.org' not in live2)

# ------------------------------------------------------- اللقطات والفرق --
with tempfile.TemporaryDirectory() as td:
    st = os.path.join(td, 'asm-state.json')
    A.save_state(st, {'version': 1, 'updated': '', 'targets': ['example.com'], 'hosts': {}})
    out = os.path.join(td, 'out')
    n = A.run(st, out, resolver=fake_resolver, fetcher=fake_crt,
              connector=lambda h, p: p in (80, 443),
              cert_fetcher=lambda h: {'issuer': 'CA1', 'not_after': 'Jan 1 2030'})
    alerts = open(os.path.join(out, 'alerts.txt'), encoding='utf-8').read()
    check('run أول مرة: تنبيهات بمضيفين جداد', n == 3 and 'مضيف جديد' in alerts, n)
    state = A.load_state(os.path.join(out, 'asm-state.json'))
    check('run أول مرة: اللقطة اتحفظت بـ 3 مضيفين', len(state['hosts']) == 3)
    check('run أول مرة: بورتات 80/443 في اللقطة', state['hosts']['example.com']['ports'] == [80, 443])
    # تشغيلة تانية بنفس البيانات = صمت
    st2 = os.path.join(out, 'asm-state.json')
    out2 = os.path.join(td, 'out2')
    n = A.run(st2, out2, resolver=fake_resolver, fetcher=fake_crt,
              connector=lambda h, p: p in (80, 443),
              cert_fetcher=lambda h: {'issuer': 'CA1', 'not_after': 'Jan 1 2030'})
    check('run من غير تغيير: صفر تنبيهات وalerts فاضي', n == 0 and open(os.path.join(out2, 'alerts.txt'), encoding='utf-8').read() == '')
    # خدمة جديدة + شهادة متغيرة
    out3 = os.path.join(td, 'out3')
    n = A.run(st2, out3, resolver=fake_resolver, fetcher=fake_crt,
              connector=lambda h, p: p in (80, 443, 22),
              cert_fetcher=lambda h: {'issuer': 'CA2', 'not_after': 'Feb 2 2031'})
    alerts = open(os.path.join(out3, 'alerts.txt'), encoding='utf-8').read()
    check('run تغيير: تنبيه خدمة جديدة 22', 'خدمة جديدة' in alerts and '22' in alerts)
    check('run تغيير: تنبيه شهادة اتغيرت', 'شهادة' in alerts and 'CA2' in alerts)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod46', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    dispatched = []
    B.dispatch = lambda tool, dom, c, u: (dispatched.append((tool, dom)), (77, None))[1]

    def texts():
        return [t for _c, t, _m in sent]

    B.handle_command(CHAT, OWNER, '/asm')
    check('/asm بيعرض قائمة الإدارة', any('مراقبة سطح الهجوم' in t for t in texts()))
    sent.clear()
    B.handle_callback({'id': 'x', 'data': 'asw:list', 'from': {'id': OWNER},
                       'message': {'chat': {'id': CHAT}, 'message_id': 1}})
    check('asw:list بيشغّل وظيفة asm بهدف list:', dispatched == [('asm', 'list:')], dispatched)
    dispatched.clear()
    B.handle_callback({'id': 'x', 'data': 'asw:add', 'from': {'id': OWNER},
                       'message': {'chat': {'id': CHAT}, 'message_id': 1}})
    check('asw:add بيفتح جلسة انتظار دومينات', B.sessions.get(OWNER, {}).get('await') == 'asm_add')
    # دومين مش معتمد → رفض واضح ومفيش تأكيد
    B.handle_message(CHAT, OWNER, 'example.com')
    check('إضافة دومين مش معتمد بتترفض برسالة /approve', any('مش معتمدة' in t for t in texts()))
    check('الرفض مخلّاش هدف تأكيد', 'asm_target' not in (B.sessions.get(OWNER) or {}))
    # بعد الاعتماد → عرض تأكيد
    B.save_approval('example.com', OWNER)
    B.sessions[OWNER] = {'await': 'asm_add'}
    sent.clear()
    B.handle_message(CHAT, OWNER, 'example.com')
    check('إضافة دومين معتمد بتعرض التأكيد', any('هتتضاف' in t for t in texts()))
    check('هدف التأكيد القانوني add:example.com', (B.sessions.get(OWNER) or {}).get('asm_target') == 'add:example.com')
    B.handle_callback({'id': 'x', 'data': 'cfmasm', 'from': {'id': OWNER},
                       'message': {'chat': {'id': CHAT}, 'message_id': 1}})
    check('cfmasm بيشغّل الوظيفة بالهدف المؤكد', dispatched == [('asm', 'add:example.com')], dispatched)
    check('clean_asm_domains بينضف وبيفلتر', B.clean_asm_domains('www.Example.com\nbad!!') == {'domains': ['example.com'], 'too_many': False})
    check('«asm» مش في TOOL_NAMES (فلسفة المتابعات)', 'asm' not in B.TOOL_NAMES)
    check('TIMEOUTS فيه asm', B.TIMEOUTS.get('asm') == 4500)
    check('HELP فيه /asm', '/asm —' in B.HELP)
    check('بطاقة قسم المراقبة فيها ASM', any(v == '/asm' for _l, (_k, v) in [(x[0], x[1]) for x in B.SEC_ACT['watch']]))

# ------------------------------------------------------------ الـ workflows --
scan = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
check('scan.yml فيه وظيفة asm', "\n  asm:\n" in scan and "inputs.tool == 'asm'" in scan)
check('scan.yml بيستبعد asm من وظيفة scan العامة', "inputs.tool != 'asm'" in scan)
check('scan.yml بيتأكد من توقيع asm', 'signed asm request' in scan)
daily = open(os.path.join(ROOT, '.github/workflows/asmwatch.yml'), encoding='utf-8').read()
check('asmwatch يومي 05:11 UTC', 'cron: "11 5 * * *"' in daily)
check('asmwatch بيستخدم asm-state.json من intel-data', 'intel-data:asm-state.json' in daily)
check('asmwatch صامت من غير تغيير', 'staying silent' in daily)
src = open(os.path.join(ROOT, 'scanner/asm_track.py'), encoding='utf-8').read()
check('asm_track ملوش أي كلمات تنفيذ هجومي', not any(w in src for w in ('exploit', 'brute', 'password', 'credential')))

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v46 عدّت')
