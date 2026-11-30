#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v12 — وضع «تسريباتي» + «افحص باسوردي» + تتبّع التسريبات
+ سطر تسريبات الرقم في وضع الأرقام.

طلب المالك (2026-11-29): يعرف إيه اللي اتسرب عنه — أنهي اختراقات ظهر
فيها وإيه أنواع البيانات اللي اتسربت (مش القيم نفسها — اترفضت صراحة
واتفق على البديل ده)، وفحص كلمة مرور آمن، وتتبّع تلقائي بينبهه بأي
اختراق جديد.

المصادر (اتحقّق منها حيًا والأدلة في TESTS-V12.md — الاختبارات هنا
وحدات ببدائل محلية، مفيش شبكة):
- XposedOrNot المجاني (api.xposedornot.com): breach-analytics
  (تفاصيل: اسم/تاريخ/أنواع بيانات) + check-email (أسماء بس، احتياطي).
- Pwned Passwords range API: k-anonymity — أول 5 حروف من بصمة SHA-1
  بس اللي بتسافر.
- Have I Been Pwned (واجهة الاختراقات): مدفوعة — مش متكاملة، حالة
  «مش مفعّلة» بس.
- أرقام الهواتف: مفيش مصدر مجاني موثّق (XposedOrNot ملوش endpoint
  أرقام أصلًا — اتأكد حيًا بـ 404) — حالة unsupported صادقة.

التشغيل:  python3 tests/test_v12.py
"""
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

os.environ['PDFREPORT_NO_BOOTSTRAP'] = '1'   # حتمية: مفيش pip جوه الاختبارات
sys.path.insert(0, os.path.join(ROOT, 'scanner'))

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

TEST_PW = 'Xq7!vR9z-TestPw-987'   # باسورد اختبار مميز — ممنوع يظهر في أي مخرجات

# ============================================== وحدات الفحص والتتبّع ==
LC = load('leaks_check', 'scanner/leaks_check.py')
sys.modules['leaks_check'] = LC
LT = load('leak_track', 'scanner/leak_track.py')

ANALYTICS_FOUND = {
    'BreachMetrics': {'risk': [{'risk_label': 'Critical', 'risk_score': 100}]},
    'ExposedBreaches': {'breaches_details': [
        {'breach': 'Adobe', 'domain': 'adobe.com', 'xposed_date': '2013',
         'xposed_records': 152445165, 'password_risk': 'easytocrack',
         'xposed_data': 'Email addresses;Passwords;Usernames'},
        {'breach': 'Neogen', 'domain': 'neogen.com', 'xposed_date': '2026',
         'xposed_records': 445899, 'password_risk': 'unknown',
         'xposed_data': 'Email addresses;Names;Phone numbers'}]},
}
ANALYTICS_CLEAN = {'BreachMetrics': None, 'BreachesSummary': {'site': ''},
                   'ExposedBreaches': None}


def fake_fetch_factory(mapping):
    import urllib.parse

    def fake(url, timeout=30):
        plain = urllib.parse.unquote(url)
        for key, val in mapping.items():
            if key in plain:
                return val
        return None
    return fake


_orig_fetch = LC.fetch_json
LC.fetch_json = fake_fetch_factory({'breach-analytics?email=owner@example.com': ANALYTICS_FOUND,
                                    'breach-analytics?email=clean@example.org': ANALYTICS_CLEAN})
rec = LC.check_email('owner@example.com')
check('v12: check_email بيقرأ breach-analytics: حالته found وباختراقين',
      rec['status'] == 'found' and len(rec['breaches']) == 2
      and rec['risk'] == 'Critical', rec['status'])
check('v12: سجل الاختراق فيه أنواع البيانات مترجمة — ومفيش أي حقول قيم',
      rec['breaches'][0]['data_types_ar'] == ['عناوين بريد إلكتروني', 'كلمات مرور', 'أسماء مستخدمين']
      and set(rec['breaches'][0].keys()) == {'name', 'date', 'domain', 'records',
                                             'password_risk', 'data_types', 'data_types_ar'},
      rec['breaches'][0])
rec_clean = LC.check_email('clean@example.org')
check('v12: إيميل مش ظاهر → clean (من صيغة الـ analytics الفاضية الحقيقية)',
      rec_clean['status'] == 'clean' and rec_clean['breaches'] == [])
LC.fetch_json = fake_fetch_factory({'breach-analytics': None,
                                    'check-email/fb@example.com': {'status': 'success',
                                                                   'breaches': [['LinkedIn']]},
                                    'check-email/gone@example.com': {'Error': 'Not found'}})
rec_fb = LC.check_email('fb@example.com')
check('v12: فشل analytics → احتياطي check-email بيرجع الأسماء بس',
      rec_fb['status'] == 'found' and rec_fb['breaches'][0]['name'] == 'LinkedIn'
      and rec_fb['breaches'][0]['data_types'] == [])
rec_gone = LC.check_email('gone@example.com')
check('v12: check-email بـ Error: Not found → clean', rec_gone['status'] == 'clean')
LC.fetch_json = lambda url, timeout=30: None
check('v12: المصدر مردش خالص → error (مفيش تخمين)', LC.check_email('x@y.com')['status'] == 'error')
LC.fetch_json = _orig_fetch
ph = LC.check_phone('+201012345678')
check('v12: فحص تسريبات الرقم → unsupported صادقة (مفيش مصدر مجاني موثّق)',
      ph['status'] == 'unsupported' and ph['breaches'] == [])
trk, ids = LC.parse_target('track:a@b.com,+201012345678')
check('v12: parse_target بيفهم بادئة track وبيصنف إيميل/رقم',
      trk and ids == [('email', 'a@b.com'), ('phone', '+201012345678')])

# ------------------------------------------------ التتبّع (خط الأساس) --
with tempfile.TemporaryDirectory() as td:
    leaks_json = os.path.join(td, 'leaks.json')
    watch_json = os.path.join(td, 'leak-watch.json')
    LC.fetch_json = fake_fetch_factory(
        {'breach-analytics?email=owner@example.com': ANALYTICS_FOUND,
         'breach-analytics?email=clean@example.org': ANALYTICS_CLEAN})
    recs, summ, _t = LC.check_list('owner@example.com,clean@example.org,+201012345678')
    json.dump({'identifiers': recs, 'summary': summ}, open(leaks_json, 'w', encoding='utf-8'),
              ensure_ascii=False)
    added, skipped = LT.register(leaks_json, watch_json)
    watch = json.load(open(watch_json, encoding='utf-8'))
    check('v12: register بيحفظ خط أساس الإيميلات وبيتخطى الأرقام',
          added == 2 and skipped == 1
          and watch['watched']['owner@example.com']['breaches'] == ['Adobe', 'Neogen']
          and watch['watched']['clean@example.org']['breaches'] == []
          and '+201012345678' not in watch['watched'], (added, skipped))
    n0 = LT.check(watch_json, td)
    alerts0 = open(os.path.join(td, 'alerts.txt'), encoding='utf-8').read()
    check('v12: check من غير جديد → صفر تنبيهات وملف فاضي (صمت)',
          n0 == 0 and alerts0 == '')
    analytics_new = json.loads(json.dumps(ANALYTICS_FOUND))
    analytics_new['ExposedBreaches']['breaches_details'].append(
        {'breach': 'NewLeak', 'domain': 'newleak.example', 'xposed_date': '2026',
         'xposed_records': 1000, 'password_risk': 'plaintext',
         'xposed_data': 'Email addresses;Passwords'})
    LC.fetch_json = fake_fetch_factory(
        {'breach-analytics?email=owner@example.com': analytics_new,
         'breach-analytics?email=clean@example.org': ANALYTICS_CLEAN})
    n1 = LT.check(watch_json, td)
    alerts1 = open(os.path.join(td, 'alerts.txt'), encoding='utf-8').read()
    watch2 = json.load(open(os.path.join(td, 'leak-watch.json'), encoding='utf-8'))
    check('v12: اختراق جديد → تنبيه بيه لوحده (اسمه وتاريخه وأنواع بياناته) والأساس اتحدّث',
          n1 == 1 and 'NewLeak' in alerts1 and 'كلمات مرور' in alerts1
          and 'Adobe' not in alerts1
          and watch2['watched']['owner@example.com']['breaches'] == ['Adobe', 'Neogen', 'NewLeak'],
          alerts1[:120])
    n2 = LT.check(os.path.join(td, 'leak-watch.json'), td)
    check('v12: إعادة الفحص بعد التحديث → مفيش تنبيه مكرر', n2 == 0)
LC.fetch_json = _orig_fetch

# ============================================================ البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod12', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))

    def reset():
        sent.clear(); edited.clear(); answered.clear(); B.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    # ------------------------------------------------- تحليل القائمة --
    p = B.clean_leaks_target('Owner@Example.COM\n+201012345678, clean@example.org\nxyz')
    check('v12: تحليل قائمة مختلطة: إيميلات بتتخفض وأرقام بتتطبع والزبالة بتتجمع',
          p and p['target'] == 'owner@example.com,+201012345678,clean@example.org'
          and p['bad'] == ['xyz'] and not p['too_many'], p)
    check('v12: الرقم المحلي المصري بيتحول دولي جوه قائمة التسريبات كمان',
          (B.clean_leaks_target('01012345678') or {}).get('target') == '+201012345678')
    check('v12: بادئة track: بتتفهم وبتفضل في الهدف القانوني',
          (B.clean_leaks_target('track:a@b.com') or {}).get('target') == 'track:a@b.com'
          and (B.clean_leaks_target('a@b.com', track=True) or {}).get('target') == 'track:a@b.com')
    check('v12: فاضي/زبالة بس → None',
          B.clean_leaks_target('') is None and B.clean_leaks_target('مش-معرف') is None)
    many = '\n'.join('user%d@example.com' % i for i in range(11))
    pm = B.clean_leaks_target(many)
    check('v12: الحد الأقصى 10 معرّفات — 11 بيترفض too_many و10 مقبولين',
          pm and pm['too_many'] and B.MAX_LEAK_IDS == 10
          and not (B.clean_leaks_target('\n'.join('user%d@example.com' % i for i in range(10))) or {})['too_many'])

    # ------------------------------------------------------ التوصيل --
    check('v12: الوضع leaks موجود ومربوط بقسم الهوية ومهلته 4500',
          'leaks' in B.TOOL_NAMES and B.MODE_SECTION.get('leaks') == 'identity'
          and B.TIMEOUTS.get('leaks') == 4500)
    card = B.tool_card_text('leaks')
    check('v12: البطاقة صادقة: الحد 10 + XposedOrNot + HIBP «مش مفعّلة» + مفيش قيم',
          '10 معرّفات' in card and 'XposedOrNot' in card and 'مش مفعّلة' in card
          and 'مش بتتجيب أبدًا' in card)
    check('v12: قسم الهوية فيه تسريباتي وافحص باسوردي، و«كل الأوضاع» بيغطي leaks',
          ('tool', 'leaks') in [v for _l, v in B.SEC_ACT['identity']]
          and ('cmd', '/passcheck') in [v for _l, v in B.SEC_ACT['identity']]
          and 'leaks' in [v for _l, (k, v) in B.SEC_ACT['all'] if k == 'tool'])
    ck = B.confirm_kb('leaks')
    check('v12: تأكيد التسريبات فيه زرار التتبّع cfmt وكل الكولباكات ≤ 64 بايت',
          'cfm' in all_cbs(ck) and 'cfmt' in all_cbs(ck)
          and all(len(c.encode()) <= 64 for c in all_cbs(ck)), all_cbs(ck))
    check('v12: أزرار نتيجة التسريبات: rsl + تقرير + قسم + رئيسية',
          all_cbs(B.leaks_result_kb()) == ['rsl', 'm:report', 's:identity', 's:home'])
    check('v12: target_label بيختصر قائمة المعرّفات (وبيتجاهل بادئة track)',
          B.target_label('leaks', 'track:a@b.com,+201012345678') == 'قائمة معرّفات (2 معرّف)')

    # ------------------------------------------- الإقرار ثم التشغيل --
    dispatched = []
    _orig_dispatch = B.dispatch
    B.dispatch = lambda tool, target, chat, user: (dispatched.append((tool, target)) or (99, None))
    reset()
    B.start_leaks_scan(CHAT, OWNER, 'owner@example.com')
    check('v12: أول تشغيل من غير إقرار → بيطلب attest:leaks ومبيشغّلش',
          not dispatched
          and any('attest:leaks' in all_cbs(m) for _c, _t, m in sent if m)
          and B.sessions.get(OWNER, {}).get('await') == 'attest')
    tap('attest:leaks')
    check('v12: ضغطة الإقرار بتحفظه (مفتاح leaks) وبتشغّل نفس القائمة',
          dispatched == [('leaks', 'owner@example.com')] and B.is_approved('leaks'),
          dispatched)
    dispatched.clear(); reset()
    B.start_leaks_scan(CHAT, OWNER, 'track:owner@example.com')
    check('v12: بعد الإقرار التشغيل مباشر وبادئة التتبّع بتفضل في الهدف',
          dispatched == [('leaks', 'track:owner@example.com')], dispatched)
    B.dispatch = _orig_dispatch

    # --------------------------------- التدفق الموجه + تأكيد التتبّع --
    started = []
    _orig_sls = B.start_leaks_scan
    B.start_leaks_scan = lambda c, u, t: started.append(t)
    reset()
    tap('run:leaks')
    B.handle_message(CHAT, OWNER, 'owner@example.com')
    ok_conf = B.sessions.get(OWNER, {}).get('await') == 'confirm' \
        and B.sessions[OWNER].get('target') == 'owner@example.com'
    tap('cfmt')
    check('v12: تدفق موجه + «تأكيد + تتبّع» → البدء بهدف track:',
          ok_conf and started == ['track:owner@example.com']
          and OWNER not in B.sessions, started)
    started.clear(); reset()
    tap('run:leaks')
    B.handle_message(CHAT, OWNER, 'owner@example.com')
    tap('cfm')
    check('v12: التأكيد العادي → البدء من غير تتبّع', started == ['owner@example.com'])
    B.start_leaks_scan = _orig_sls

    # ------------------------------------------------------ الأوامر --
    started = []
    B.start_leaks_scan = lambda c, u, t: started.append(t)
    B.handle_command(CHAT, OWNER, '/leaks owner@example.com, +201012345678')
    check('v12: /leaks بياخد القائمة من نص الرسالة', started == ['owner@example.com,+201012345678'], started)
    started.clear()
    B.handle_command(CHAT, OWNER, '/leaks track owner@example.com')
    check('v12: /leaks track بيضيف بادئة التتبّع', started == ['track:owner@example.com'], started)
    started.clear()
    B.handle_command(CHAT, OWNER, '/leaks')
    check('v12: /leaks من غير قائمة بيرد بشرح الاستخدام',
          not started and any('/leaks' in t for _c, t, _m in sent))
    B.new_job(OWNER, CHAT, 'leaks', 'track:owner@example.com')
    started.clear()
    B.handle_command(CHAT, OWNER, '/rescan')
    check('v12: /rescan بياخد آخر شغلانة تسريبات بهدفها الكامل', started == ['track:owner@example.com'], started)
    started.clear()
    tap('rsl')
    check('v12: rsl بيعيد فحص آخر قائمة تسريبات من سجل الشغلانات', started == ['track:owner@example.com'], started)
    B.start_leaks_scan = _orig_sls

    # ------------------------------------------------ افحص باسوردي --
    digest = hashlib.sha1(TEST_PW.encode('utf-8')).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    range_body = ('003CD215739D7C1B2218670D26F81408237:2\n'
                  + suffix + ':42\n'
                  + '0110AF224E2C1B5FE6C40297C465FFC7:15\n')
    seen_urls = []

    class _FakeResp:
        def __enter__(self):
            return io.BytesIO(range_body.encode('utf-8'))

        def __exit__(self, *a):
            return False

    _orig_urlopen = urllib.request.urlopen

    def fake_urlopen(req, timeout=None):
        seen_urls.append(req.full_url if hasattr(req, 'full_url') else str(req))
        return _FakeResp()

    urllib.request.urlopen = fake_urlopen
    try:
        cnt = B.pwned_password_count(TEST_PW)
        check('v12: فحص الباسورد بيلاقي اللاحقة ويرجع العدد الحقيقي', cnt == 42, cnt)
        check('v12: اللي سافر على الشبكة هو بادئة 5 حروف بس — لا الباسورد ولا باقي البصمة',
              seen_urls == ['https://api.pwnedpasswords.com/range/' + prefix]
              and suffix not in seen_urls[0] and TEST_PW not in seen_urls[0], seen_urls)
        reset()
        B.handle_command(CHAT, OWNER, '/passcheck')
        ok_prompt = B.sessions.get(OWNER, {}).get('await') == 'password' \
            and any('k-anonymity' in t and '5 حروف' in t for _c, t, _m in sent)
        B.handle_message(CHAT, OWNER, TEST_PW)
        verdicts = [t for _c, t, _m in sent]
        check('v12: /passcheck بيشرح الأمان وبعدين الحكم «محروق 42 مرة»',
              ok_prompt and any('محروق' in t and '42' in t for t in verdicts), verdicts[-2:])
        blob = '\n'.join(verdicts)
        check('v12: الباسورد وبصمته الكاملة مش موجودين في أي رسالة اتبعتت',
              TEST_PW not in blob and digest not in blob and digest.lower() not in blob)
        check('v12: الباسورد مش في الجلسات بعد الفحص', TEST_PW not in repr(B.sessions))
        db_bytes = open(os.path.join(td, 'b.db'), 'rb').read()
        check('v12: الباسورد مش متخزن في قاعدة بيانات البوت', TEST_PW.encode() not in db_bytes)
        # مش ظاهر أصلًا: رد من غير اللاحقة
        range_body = '003CD215739D7C1B2218670D26F81408237:2\n'
        reset()
        B.start_passcheck(CHAT, OWNER)
        B.handle_message(CHAT, OWNER, TEST_PW)
        check('v12: باسورد مش ظاهر → حكم «مش ظاهر» مع تحذير إن ده مش معناه قوي',
              any('مش ظاهر في قواعد التسريبات' in t for _c, t, _m in sent))
        # فشل الاتصال
        def boom(req, timeout=None):
            raise OSError('no network')
        urllib.request.urlopen = boom
        reset()
        B.start_passcheck(CHAT, OWNER)
        B.handle_message(CHAT, OWNER, TEST_PW)
        check('v12: فشل الاتصال → رسالة خطأ صادقة والباسورد برضه مش في أي مخرجات',
              any('مش قادر أوصل لخدمة فحص كلمات المرور' in t for _c, t, _m in sent)
              and all(TEST_PW not in t for _c, t, _m in sent))
    finally:
        urllib.request.urlopen = _orig_urlopen

# ================================================== مخرجات التلخيص ==
S = load('summarize12', 'scanner/summarize.py')


def run_sum(td, tool, domain, files):
    for name, src in files.items():
        shutil.copy(os.path.join(SAMPLES, src), os.path.join(td, name))
    open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write('')
    env_file = os.path.join(td, 'gh_env.txt')
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = tool
    os.environ['DOMAIN'] = domain
    os.environ['GITHUB_ENV'] = env_file
    os.environ.pop('BASELINE_LEN', None)
    try:
        rc = S.main()
    finally:
        os.chdir(old)

    def rd(n):
        p = os.path.join(td, n)
        return open(p, encoding='utf-8').read() if os.path.exists(p) else ''
    return rc, rd, (rd('gh_env.txt') if os.path.exists(env_file) else '')


with tempfile.TemporaryDirectory() as td2:
    rc, rd, envtxt = run_sum(td2, 'leaks', 'track:owner@example.com,clean@example.org,+201012345678',
                             {'leaks.json': 'leaks.json'})
    summ, finds, rep_ar, expl = rd('summary.txt'), rd('findings.txt'), rd('report_ar.txt'), rd('explained.txt')
    fj = json.loads(rd('findings.json') or '{}')
    check('v12: تلخيص التسريبات بيخلص من غير أخطاء', rc == 0)
    check('v12: ملخص الرسالة: التحية + الأداة + العدّات + إجمالي الاختراقات',
          'خلص الفحص يا سامح ✅' in summ and 'الأداة: leaks' in summ
          and 'قائمة معرّفاتك (3 معرّف)' in summ
          and 'إجمالي الاختراقات اللي ظهرت فيها بياناتك: 2 اختراق' in summ
          and len(summ) <= 4000, summ[:220])
    check('v12: ملخص الرسالة فيه سطر التتبّع وحالة HIBP الصادقة',
          'التتبّع مفعّل' in summ and 'Have I Been Pwned: مش مفعّلة' in summ)
    check('v12: findings: الظاهر في تسريبات الأول بأنواع بياناته، وبعده النضيف والرقم',
          finds.index('Adobe') < finds.index('clean@example.org') < finds.index('+201012345678')
          and 'كلمات مرور' in finds and 'اتكشف 2013' in finds
          and 'فحص تسريبات الأرقام مش متاح' in finds, finds[:200])
    check('v12: findings.json: النوع leaks والعدّات صح',
          fj.get('tool') == 'leaks' and fj.get('counts', {}).get('breaches') == 2
          and fj.get('counts', {}).get('found') == 1)
    check('v12: التقرير العربي: كتل لكل معرّف + «تتصرف إزاي؟» + حدود الفحص',
          'تفاصيل كل معرّف' in rep_ar and 'تتصرف إزاي؟' in rep_ar
          and 'غيّر كلمة مرور الإيميل' in rep_ar
          and 'حدود الفحص وملحوظات' in rep_ar and 'XposedOrNot' in rep_ar
          and 'عمره ما بيجيب' in rep_ar, rep_ar[:200])
    check('v12: الشرح في الرسالة: كل المعرّفات موجودة والصفحات في الحدود',
          all(x in expl for x in ('owner@example.com', 'clean@example.org', '+201012345678'))
          and all(len(pg) <= 4096 for pg in expl.split(S.EXPLAINED_SEP)))
    check('v12: GITHUB_ENV: اسم artifact التسريبات بعدد الاختراقات',
          'ART_NAME=audit-leaks-' in envtxt and 'B2' in envtxt
          and 'FIND_PAGES=' in envtxt, envtxt)
    produced = summ + finds + rep_ar + expl
    check('v12: مفيش باسورد الاختبار ولا أي «قيمة مسرّبة» في أي ملف مخرجات',
          TEST_PW not in produced and 'hunter2' not in produced)

with tempfile.TemporaryDirectory() as td3:
    rc3, rd3, _e = run_sum(td3, 'leaks', 'a@b.com', {})
    check('v12: غياب leaks.json → مخرجات صادقة من غير انهيار',
          rc3 == 0 and 'مش متاحة' in rd3('summary.txt'))

# ------------------------------------- سطر تسريبات الرقم في الأرقام --
with tempfile.TemporaryDirectory() as td4:
    rc4, rd4, _e4 = run_sum(td4, 'numbers', '+201012345678',
                            {'numbers.json': 'numbers.json', 'report.txt': 'numbers-report.txt'})
    finds4, rep4, expl4 = rd4('findings.txt'), rd4('report_ar.txt'), rd4('explained.txt')
    check('v12: وضع الأرقام: سطر تسريبات الرقم الصادق في النتائج والتقرير والشرح',
          rc4 == 0 and 'تسريبات الرقم: مش متاح فحصها' in finds4
          and rep4.count('تسريبات الرقم: مش متاح فحصها') >= 7
          and expl4.count('تسريبات الرقم: مش متاح فحصها') >= 7,
          rep4.count('تسريبات الرقم: مش متاح فحصها'))
try:
    import phonenumbers  # noqa: F401
    NC = load('numbers_check12', 'scanner/numbers_check.py')
    one = NC.check_one('+201012345678')
    check('v12: numbers_check الحي: كل سجل رقم فيه breach=unsupported',
          one.get('breach') == 'unsupported')
except ImportError:
    print('⚠️ phonenumbers مش متاحة في المفسر ده — فحص numbers_check الحي اتخطى '
          '(سطر التسريبات في التلخيص اتأكد فوق على العينة المحفوظة)')

# ==================================================== الـ workflows ==
wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
check('v12: الـ workflow: وظيفة leaks مخصصة + استبعادها من وظيفة scan العامة',
      "inputs.tool == 'leaks'" in wf and "inputs.tool != 'leaks'" in wf
      and 'leaks_check.py' in wf)
import yaml
wfj = yaml.safe_load(wf)
check('v12: وظيفة leaks وحدها بصلاحية contents: write (لدفع خط أساس التتبّع)',
      wfj['jobs']['leaks'].get('permissions', {}).get('contents') == 'write'
      and 'leak_track.py register' in wf)
lw_path = os.path.join(ROOT, '.github', 'workflows', 'leakwatch.yml')
lw = open(lw_path, encoding='utf-8').read() if os.path.exists(lw_path) else ''
lwj = yaml.safe_load(lw) if lw else {}
check('v12: leakwatch.yml موجود: جدول أسبوعي + بيقرأ leak-watch.json + تنبيه عند الجديد بس',
      bool(lw) and 'cron:' in lw and 'leak-watch.json' in lw
      and 'leak_track.py check' in lw and 'OWNER_CHAT_ID' in lw
      and 'schedule' in (lwj.get(True) or lwj.get('on') or {}), lw[:80])

# ==================================================== مفيش تكامل ممنوع ==
srcs = {}
for rel in ('bot/bot.py', 'scanner/summarize.py', 'scanner/leaks_check.py',
            'scanner/leak_track.py', '.github/workflows/scan.yml',
            '.github/workflows/leakwatch.yml'):
    srcs[rel] = open(os.path.join(ROOT, rel), encoding='utf-8').read()
BANNED = ['hibp-api-key', 'haveibeenpwned.com/v3', '/v3/breachedaccount',
          'api.dehashed.com', 'snusbase', 'leakcheck.net/api']
for rel, txt in srcs.items():
    low = txt.lower()
    check('v12: مفيش تكامل HIBP مدفوع ولا قواعد مسرّبة متداولة في %s' % rel,
          not any(b in low for b in BANNED))
check('v12: فحص الباسورد بيستخدم واجهة النطاق (k-anonymity) بس',
      'api.pwnedpasswords.com/range/' in srcs['bot/bot.py'])

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v12: كلها عدّت ✅')
