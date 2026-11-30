#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v29 — «الحارس الليلي» (/nightwatch + nightwatch.yml).

طلب المالك: فحص شامل أسبوعي تلقائي لمواقعي المعتمدة — التسجيل
من البوت (دومينات معتمدة بس، لحد 5)، والمشغّل الأسبوعي بيبعت
طلبات scan.yml بنفس توقيع البوت.

نقطة الخطر الحرجة — تطابق التوقيع: المشغّل
(scanner/nightwatch_run.py) لازم يوقّع زي bot.dispatch بالحرف،
وإلا scan.yml هيرفض كل طلب أسبوعي. الاختبار هنا بيستدعي
dispatch الحقيقي بتاع البوت (بـ gh ملتقط وساعة مثبّتة) وبيقارن
حمولته بحمولة build_dispatch بتاعة المشغّل على نفس المدخلات —
تطابق كامل في كل الحقول بما فيها sig.

التشغيل:  python3 tests/test_v29.py
"""
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import tempfile
import time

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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
os.environ['SCAN_KEY'] = 'test-scan-key-29'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
NT = load('nightwatch_track', 'scanner/nightwatch_track.py')
NR = load('nightwatch_run', 'scanner/nightwatch_run.py')

# ================================================= الهدف القانوني ==
check('الهدف: track: بدومين واحد ودومينات لحد السقف 5 بيتفك صح',
      NT.parse_target('track:example.com') == ('register', ['example.com'])
      and NT.parse_target('track:a.com,b.com,c.com,d.com,e.com')
      == ('register', ['a.com', 'b.com', 'c.com', 'd.com', 'e.com']))
check('الهدف: off: = إيقاف، وأي صيغة تانية بتترفض (فاضي/من غير بادئة/6 دومينات/مكرر/دومين فاسد)',
      NT.parse_target('off:') == ('disable', [])
      and NT.parse_target('') is None
      and NT.parse_target('example.com') is None
      and NT.parse_target('track:') is None
      and NT.parse_target('track:a.com,b.com,c.com,d.com,e.com,f.com') is None
      and NT.parse_target('track:a.com,a.com') is None
      and NT.parse_target('track:not a domain') is None
      and NT.parse_target('track:UPPER.com') is None)

# ================================================= التسجيل والإيقاف ==
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'nightwatch.json')
    st = os.path.join(td, 'status.txt')
    check('حالة: ملف غايب = موقوف وقائمة فاضية (صمت)',
          NT.registered(NT.load_watch(wp)) == (False, []))
    n = NT.register('track:b.com,a.com', wp, st)
    en, doms = NT.registered(NT.load_watch(wp))
    status = open(st, encoding='utf-8').read()
    check('تسجيل: دومينان اتسجلوا ومفعّلين ومرتبين، والحالة في الرسالة نفسها',
          n == 2 and en and doms == ['a.com', 'b.com']
          and 'الحارس الليلي اتفعّل' in status and 'a.com' in status
          and 'b.com' in status and 'إيقاف الحارس' in status)
    w1 = NT.load_watch(wp)
    since_a = w1['watched']['a.com']['since']
    # إعادة تسجيل بقائمة أضيق: استبدال كامل (b.com بتتشال) وsince محفوظة
    NT.register('track:a.com,c.com', wp, st)
    w2 = NT.load_watch(wp)
    en2, doms2 = NT.registered(w2)
    check('إعادة تسجيل: استبدال كامل مش دمج (b.com اتشالت) وsince القديمة محفوظة',
          en2 and doms2 == ['a.com', 'c.com']
          and w2['watched']['a.com']['since'] == since_a)
    # تسجيل بهدف فاسد: استثناء والملف زي ما هو
    try:
        NT.register('track:', wp, st)
        raised = False
    except ValueError:
        raised = True
    check('تسجيل بهدف فاسد: ValueError والملف القديم سليم',
          raised and NT.registered(NT.load_watch(wp))[1] == ['a.com', 'c.com'])
    NT.disable(wp, st)
    en3, doms3 = NT.registered(NT.load_watch(wp))
    status3 = open(st, encoding='utf-8').read()
    check('إيقاف: enabled=False والقائمة فاضية والحالة مكتوبة بالمصري',
          en3 is False and doms3 == [] and 'اتوقّف' in status3)
    # ملف تالف: بيتعامل كموقوف
    with open(wp, 'w', encoding='utf-8') as f:
        f.write('{broken json')
    check('ملف تالف: registered بتقول موقوف (مفيش انهيار)',
          NT.registered(NT.load_watch(wp)) == (False, []))
    rc = NT.main(['nightwatch_track.py', 'status', wp])
    check('CLI status: بيعدّي وبيطبع JSON بالموقوف', rc == 0)

# ================================================= خطة المشغّل ==
check('خطة: موقوف/فاضي = قائمة فاضية (مفيش إرسال)',
      NR.plan({'version': 1, 'watched': {}}) == []
      and NR.plan({'enabled': False, 'watched': {'a.com': {}}}) == [])
check('خطة: مفعّل بيرجع المسجل مرتب، والسقف 5 حتى لو الملف فيه أكتر',
      NR.plan({'enabled': True, 'watched': {d: {} for d in
               ['g.com', 'a.com', 'f.com', 'b.com', 'e.com', 'd.com',
                'c.com']}}) == ['a.com', 'b.com', 'c.com', 'd.com', 'e.com'])

# ================================================= توقيع المشغّل ==
EXP = hmac.new(b'k', b'full|example.com|555|1700000000|standard',
               hashlib.sha256).hexdigest()
check('التوقيع: sign بيطابق HMAC-SHA256 اليدوي على "tool|domain|chat|ts|profile" (عقد v79 الخماسي لوضع full)',
      NR.sign('k', 'full', 'example.com', 555, '1700000000') == EXP)
path, payload = NR.build_dispatch('owner/repo', 'example.com', 555, 'k',
                                  1700000000)
check('حمولة الإرسال: مسار scan.yml dispatches وref=main والمدخلات كاملة',
      path == '/repos/owner/repo/actions/workflows/scan.yml/dispatches'
      and payload['ref'] == 'main'
      and payload['inputs'] == {'tool': 'full', 'domain': 'example.com',
                                'chat': '555', 'ts': '1700000000',
                                'sig': EXP, 'profile': 'standard',
                                # v80: بوابة Wapiti النشطة — off دايمًا
                                'wapiti_active': 'off',
                                # v80: نطاقات فرعية معتمدة — المشغّل أبيكس بس
                                'hosts': '',
                                # v80.1: توقيع سلامة المدخلات الحساسة
                                # بنفس عقد البوت (hosts فاضية + off)
                                'sig2': NR.sign2('k', 'full', 'example.com',
                                                 555, '1700000000')})

# ============================================ تطابق التوقيع مع البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod29', 'bot/bot.py')
    captured = {}

    def fake_gh(method, pth, payload=None, raw=False):
        captured['method'] = method
        captured['path'] = pth
        captured['payload'] = payload
        return {'ok': True}
    B.gh = fake_gh
    FIXED = 1700000000
    orig_time = time.time
    time.time = lambda: FIXED  # noqa: E731 — ساعة مثبّتة للمقارنة
    try:
        jid, err = B.dispatch('full', 'example.com', 555, 123)
    finally:
        time.time = orig_time
    bot_inputs = (captured.get('payload') or {}).get('inputs') or {}
    _p, run_payload = NR.build_dispatch('owner/repo', 'example.com', 555,
                                        'test-scan-key-29', FIXED)
    check('تطابق التوقيع: حمولة المشغّل == حمولة bot.dispatch بالحرف (sig وts وكل المدخلات)',
          err is None and jid is not None
          and captured.get('path')
          == '/repos/owner/repo/actions/workflows/scan.yml/dispatches'
          and run_payload['inputs'] == bot_inputs
          and run_payload['ref'] == captured['payload']['ref'],
          bot_inputs)
    check('تطابق التوقيع: sig بتساوي HMAC اليدوي بمفتاح SCAN_KEY بتاع الاختبار',
          bot_inputs.get('sig') == hmac.new(
              b'test-scan-key-29', b'full|example.com|555|1700000000|standard',
              hashlib.sha256).hexdigest())

# ================================================= جولة المشغّل ==
ENV = {'SCAN_KEY': 'k', 'GITHUB_TOKEN': 'tok',
       'GITHUB_REPOSITORY': 'owner/repo',
       'TELEGRAM_TOKEN': 'tgtok', 'OWNER_CHAT_ID': '555'}


def fake_post_factory(calls, fail_first_gh=False):
    state = {'gh': 0}

    def post(url, payload, headers=None):
        calls.append((url, payload, headers))
        if 'api.github.com' in url:
            state['gh'] += 1
            if fail_first_gh and state['gh'] == 1:
                return 500
            return 204
        return 200
    return post


with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'nightwatch.json')
    st = os.path.join(td, 'status.txt')
    calls, sleeps = [], []
    n0 = NR.run(wp, env=ENV, post=fake_post_factory(calls),
                sleeper=sleeps.append, now=lambda: 1700000000)
    check('جولة: ملف غايب/مفيش تسجيل = صفر إرسال وصفر رسايل (صمت كامل)',
          n0 == 0 and calls == [] and sleeps == [])
    NT.register('track:b.com,a.com', wp, st)
    calls.clear(); sleeps.clear()
    n1 = NR.run(wp, env=ENV, post=fake_post_factory(calls),
                sleeper=sleeps.append, now=lambda: 1700000000)
    gh_calls = [c for c in calls if 'api.github.com' in c[0]]
    tg_calls = [c for c in calls if 'api.telegram.org' in c[0]]
    check('جولة: دومينان مسجلان = رسالة بداية واحدة + إرسالان، ونوم 60ث بينهم بس',
          n1 == 2 and len(gh_calls) == 2 and len(tg_calls) == 1
          and sleeps == [60], (n1, len(calls), sleeps))
    check('جولة: رسالة البداية فيها «بدأ فحصه الأسبوعي لـ 2 دومين» وللمالك',
          tg_calls and 'الحارس الليلي بدأ فحصه الأسبوعي لـ 2 دومين'
          in tg_calls[0][1]['text']
          and str(tg_calls[0][1]['chat_id']) == '555')
    doms_sent = [c[1]['inputs']['domain'] for c in gh_calls]
    sigs_ok = all(
        c[1]['inputs']['sig'] == NR.sign('k', 'full',
                                         c[1]['inputs']['domain'], '555',
                                         '1700000000')
        and c[1]['inputs']['tool'] == 'full'
        and c[1]['inputs']['chat'] == '555'
        and (c[2] or {}).get('Authorization') == 'Bearer tok'
        for c in gh_calls)
    check('جولة: الإرسالان مرتبان أبجديًا وكل واحد موقّع صح وبتوكن التشغيلة',
          doms_sent == ['a.com', 'b.com'] and sigs_ok, doms_sent)
    calls.clear(); sleeps.clear()
    n2 = NR.run(wp, env=ENV, post=fake_post_factory(calls, fail_first_gh=True),
                sleeper=sleeps.append, now=lambda: 1700000000)
    check('جولة: فشل إرسال دومين (HTTP 500) مش بيوقف التاني — الناتج 1 من 2',
          n2 == 1 and len([c for c in calls if 'api.github.com' in c[0]]) == 2)
    calls.clear()
    n3 = NR.run(wp, env={k: v for k, v in ENV.items() if k != 'SCAN_KEY'},
                post=fake_post_factory(calls),
                sleeper=sleeps.append, now=lambda: 1700000000)
    check('جولة: SCAN_KEY غايب = صفر إرسال وصفر رسايل (مفيش إرسال أعمى)',
          n3 == 0 and calls == [])
    NT.disable(wp, st)
    calls.clear()
    n4 = NR.run(wp, env=ENV, post=fake_post_factory(calls),
                sleeper=sleeps.append, now=lambda: 1700000000)
    check('جولة: بعد الإيقاف = صمت كامل من جديد', n4 == 0 and calls == [])

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b2.db')
    B = load('botmod29b', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, dispatched = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda *a, **k: None
    answered = []
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.dispatch = lambda tool, target, c, u: (dispatched.append((tool, target))
                                             or (7, None))

    def reset():
        sent.clear(); dispatched.clear(); answered.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    reset()
    B.handle_command(CHAT, OWNER, '/nightwatch')
    check('/nightwatch: مفيش دومينات معتمدة = شرح صادق بيوجّه لـ /approve ومن غير dispatch',
          bool(sent) and '/approve' in sent[-1][1] and dispatched == []
          and OWNER not in B.sessions)
    for d in ('b.com', 'a.com', 'c.com'):
        B.save_approval(d, OWNER)
    reset()
    B.handle_command(CHAT, OWNER, '/nightwatch')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('/nightwatch: العرض في الرسالة نفسها — المفهوم والدومينات التلاتة وميعاد الأحد',
          'الحارس الليلي' in msg and 'a.com' in msg and 'b.com' in msg
          and 'c.com' in msg and '02:17' in msg, msg[:120])
    check('/nightwatch: زرارا التفعيل (cfmw) والإيقاف (cfmwoff) والجلسة مستنية التفعيل',
          'cfmw' in all_cbs(kbm) and 'cfmwoff' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'nightwatch')
    tap('cfmw')
    check('cfmw: بيبعت الهدف القانوني track: بالدومينات المعتمدة مرتبة وبيقفل الجلسة',
          dispatched == [('nightwatch', 'track:a.com,b.com,c.com')]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfmw')
    check('cfmw من غير جلسة: رد صادق بيوجّه لـ /nightwatch الأول ومن غير dispatch',
          bool(answered) and 'مفيش تفعيل مستني' in (answered[-1][1] or '')
          and dispatched == [])
    reset()
    tap('cfmwoff')
    check('cfmwoff من غير أي جلسة: الإيقاف بيشتغل دايمًا — dispatch بالهدف off:',
          dispatched == [('nightwatch', 'off:')], dispatched)
    for d in ('d.com', 'e.com', 'f.com', 'g.com'):
        B.save_approval(d, OWNER)
    reset()
    B.handle_command(CHAT, OWNER, '/nightwatch')
    msg7 = sent[-1][1]
    tap('cfmw')
    tgt = dispatched[-1][1] if dispatched else ''
    check('السقف: 7 دومينات معتمدة = العرض بيفصح «7 دومين معتمد» والتسجيل أول 5 بس',
          '7 دومين معتمد' in msg7
          and tgt == 'track:a.com,b.com,c.com,d.com,e.com', tgt)
    check('الربط: /nightwatch في HELP وبطاقة cmd في قسم المراقبة وتصنيف الشغلانة',
          '/nightwatch' in B.HELP
          and ('🌙 الحارس الليلي', ('cmd', '/nightwatch')) in B.SEC_ACT['watch']
          and B.target_label('nightwatch', 'track:a.com,b.com') == 'الحارس الليلي (2 دومين)'
          and B.target_label('nightwatch', 'off:') == 'إيقاف الحارس الليلي')
    check('التصميم الموثق: nightwatch مش وضع فحص في TOOL_NAMES ومهلة الشغلانة 2700',
          'nightwatch' not in B.TOOL_NAMES
          and B.TIMEOUTS.get('nightwatch') == 2700)  # v74: مهلة الوظيفة 30د + هامش
    jid = B.new_job(OWNER, CHAT, 'nightwatch', 'track:a.com')
    B.set_job(jid, status='done')
    _rows, elig = B._diff_eligible(OWNER)
    check('شغلانات nightwatch نفسها مش بتتحسب فحوصات مواقع في الفرق/الخريطة',
          all(j[3] != 'nightwatch' for j in elig))

# ==================================================== الـ workflows ==
scan_yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
                encoding='utf-8').read()
check('scan.yml: وظيفة nightwatch مخصصة بشرط tool == nightwatch',
      '  nightwatch:' in scan_yml
      and "inputs.tool == 'nightwatch'" in scan_yml)
check('scan.yml: الوظيفة العامة بتستبعد nightwatch ووصف الأدوات بيذكره',
      "inputs.tool != 'nightwatch'" in scan_yml
      # v31 adaptation (documented in TESTS-V31.md): 'namewatch'
      # joined the tool description between nightwatch and watch.
      # v32 adaptation (documented in TESTS-V32.md): 'impersonate'
      # joined the tool description between namewatch and watch.
      # v35 adaptation (documented in TESTS-V35.md): 'pastewatch'
      # joined the tool description between impersonate and watch.
      # v36 adaptation (documented in TESTS-V36.md): 'investigate'
      # joined the tool description between pastewatch and watch.
      # v37 adaptation (documented in TESTS-V37.md): 'docwatch'
      # joined the tool description between investigate and watch.
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'nightwatch' in next(l for l in scan_yml.splitlines() if 'description: recon' in l))
check('scan.yml: تسجيل/إيقاف nightwatch.json على intel-data بـ nightwatch_track.py',
      'nightwatch_track.py register' in scan_yml
      and 'nightwatch_track.py disable' in scan_yml
      and 'nightwatch.json' in scan_yml and 'HEAD:intel-data' in scan_yml)
check('scan.yml: تحقق الهدف بسقف 5 دومينات ({0,4}) وبادئة track: وحالة off:',
      '{0,4}' in scan_yml and 'track:' in scan_yml and '"off:"' in scan_yml)
nw = open(os.path.join(ROOT, '.github', 'workflows', 'nightwatch.yml'),
          encoding='utf-8').read()
check('nightwatch.yml: جدول أسبوعي الأحد 17 2 * * 0 + dispatch يدوي',
      'cron: "17 2 * * 0"' in nw and 'workflow_dispatch:' in nw)
check('nightwatch.yml: صلاحيات contents: read + actions: write بس',
      'contents: read' in nw and 'actions: write' in nw
      and 'contents: write' not in nw)
check('nightwatch.yml: بيشغّل nightwatch_run.py وبيقرا القائمة من intel-data',
      'nightwatch_run.py nightwatch.json' in nw
      and 'origin/intel-data:nightwatch.json' in nw)
check('nightwatch.yml: الأسرار اللازمة متوصلة (SCAN_KEY/TELEGRAM_TOKEN/OWNER_CHAT_ID)',
      'secrets.SCAN_KEY' in nw and 'secrets.TELEGRAM_TOKEN' in nw
      and 'secrets.OWNER_CHAT_ID' in nw and 'github.token' in nw)
try:
    import yaml
    d1 = yaml.safe_load(scan_yml)
    d2 = yaml.safe_load(nw)
    check('الـ workflows YAML سليم: nightwatch في scan (35 وظيفة) وفي nightwatch.yml بصلاحياته',
          # v31 adaptation (documented in TESTS-V31.md): the
          # dedicated 'namewatch' job joined scan.yml — 12 jobs.
          # v32 adaptation (documented in TESTS-V32.md): the
          # dedicated 'impersonate' job joined scan.yml — 13 jobs.
          # v35 adaptation (documented in TESTS-V35.md): the
          # dedicated 'pastewatch' job joined scan.yml — 14 jobs.
          # v36 adaptation (documented in TESTS-V36.md): the
          # dedicated 'investigate' job joined scan.yml — 15 jobs.
          # v37 adaptation (documented in TESTS-V37.md): the
          # dedicated 'docwatch' job joined scan.yml — 16 jobs.
          'nightwatch' in d1['jobs'] and len(d1['jobs']) == 35
          and d1['jobs']['nightwatch'].get('permissions', {}).get('contents') == 'write'
          and d1['jobs']['scan'].get('permissions', {}).get('contents') != 'write'
          and 'nightwatch' in d2['jobs']
          and d2['permissions'] == {'contents': 'read', 'actions': 'write'})
except ImportError:
    check('الـ workflows YAML سليم: nightwatch في scan وفي nightwatch.yml بصلاحياته',
          'nightwatch:' in scan_yml and 'nightwatch:' in nw)

print()
if FAIL:
    print('اختبارات v29: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v29: كلها عدّت ✅')
