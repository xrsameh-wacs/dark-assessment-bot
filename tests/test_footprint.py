#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات إضافة ما بعد v12 — تتبّع تغيّرات البصمة العامة للأرقام.

طلب المالك (2026-11-29، إضافة معتمدة لوضع «أرقامي»): البوت بيحفظ
لقطة بصمة (مصادر/روابط PhoneInfoga العامة) للأرقام اللي بيفحصها لما
يختار «تأكيد + تتبّع البصمة»، وبيعاد فحصها أسبوعيًا — تنبيه بس لو رقم
ظهر في مصدر عام جديد، ومن غير جديد صمت. نفس نمط تتبّع التسريبات v12
(leak_track/leakwatch) بالحرف: خط أساس على برانش intel-data، وملف
متابعة، وتنبيه عند الجديد بس.

الاختبارات وحدات ببدائل محلية (مفيش شبكة ولا PhoneInfoga حقيقي):
الجمع في check بيتحقن بدالة مزيفة، والتسجيل بيشتغل على عينات
numbers.json/report.txt المحفوظة الحقيقية.

التشغيل:  python3 tests/test_footprint.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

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

LT = load('leak_track_fp', 'scanner/leak_track.py')
sys.modules['leak_track'] = LT
FT = load('footprint_track', 'scanner/footprint_track.py')

NUM = '+201012345678'
SRC_A = 'https://www.google.com/search?q=%2B201012345678'
SRC_B = 'https://www.google.com/search?q=site%3Afacebook.com+%2B201012345678'
SRC_NEW = 'https://www.google.com/search?q=site%3Apastebin.com+%2B201012345678'

# ================================================== استخراج المصادر ==
raw_sample = open(os.path.join(SAMPLES, 'phoneinfoga.txt'), encoding='utf-8').read()
srcs = FT.extract_sources(raw_sample)
check('footprint: استخراج المصادر من عينة PhoneInfoga الحقيقية: روابط مرتبة من غير تكرار وحتمية',
      len(srcs) == 45 and srcs == sorted(set(srcs)) and FT.extract_sources(raw_sample) == srcs,
      len(srcs))
check('footprint: الاستخراج بيطير أكواد ANSI وبيتعامل مع نص فاضي',
      FT.extract_sources('\x1b[1mURL: https://a.example/x\x1b[0m') == ['https://a.example/x']
      and FT.extract_sources('') == [] and FT.extract_sources(None) == [])
rep_sample = open(os.path.join(SAMPLES, 'numbers-report.txt'), encoding='utf-8').read()
by_num = FT.parse_report_sources(rep_sample)
check('footprint: تحليل أقسام report.txt الحقيقية: مصادر كل رقم لوحده',
      by_num.get(NUM) == [SRC_A] and by_num.get('+201112345678') == [], by_num)
check('footprint: أقسام غير phoneinfoga بتتجاهل (روابطها مش بصمة أرقام)',
      FT.parse_report_sources('=== urlwatch ===\nNUMBER +201012345678\nURL: https://evil.example/\n') == {})

# ==================================================== التسجيل (أساس) ==
with tempfile.TemporaryDirectory() as td:
    watch_json = os.path.join(td, 'footprint-watch.json')
    added, skipped = FT.register(os.path.join(SAMPLES, 'numbers.json'),
                                 os.path.join(SAMPLES, 'numbers-report.txt'),
                                 watch_json)
    watch = json.load(open(watch_json, encoding='utf-8'))
    w = watch['watched']
    check('footprint: register بيسجل الأرقام الصالحة بس وبيتخطى المش صالحة',
          added == 5 and skipped == 2 and len(w) == 5, (added, skipped))
    check('footprint: سجل الرقم بصيغة الأساس المتفق عليها: sources + checked_at',
          w[NUM]['sources'] == [SRC_A] and bool(w[NUM]['checked_at'])
          and set(w[NUM]) >= {'sources', 'checked_at'}, w[NUM])
    check('footprint: رقم صالح من غير قسم PhoneInfoga بيتسجل بمصادر فاضية (بصمة فاضية صادقة)',
          w['+201212345678']['sources'] == [])
    since1 = w[NUM]['since']
    added2, _ = FT.register(os.path.join(SAMPLES, 'numbers.json'),
                            os.path.join(SAMPLES, 'numbers-report.txt'),
                            watch_json)
    watch2 = json.load(open(watch_json, encoding='utf-8'))
    check('footprint: إعادة التسجيل idempotent وبتحافظ على since الأصلي',
          added2 == 5 and watch2['watched'][NUM]['since'] == since1
          and watch2['watched'][NUM]['sources'] == [SRC_A])
    check('footprint: غياب/تلف ملف المتابعة بيتعامل كقائمة فاضية (نفس سلوك leak_track)',
          FT.load_watch(os.path.join(td, 'nope.json'))['watched'] == {})
    check('footprint: قراءة/كتابة ملف المتابعة هي دوال leak_track نفسها (إعادة استخدام مش نسخ)',
          FT.load_watch is LT.load_watch and FT.save_watch is LT.save_watch)

# ==================================================== الفحص والمقارنة ==
with tempfile.TemporaryDirectory() as td:
    watch_json = os.path.join(td, 'footprint-watch.json')
    # خط أساس مكتوب مباشرة (تحكم كامل في السيناريوهات — التسجيل نفسه
    # اتأكد فوق على العينات الحقيقية)
    _entry = {'checked_at': '2026-01-01T00:00:00Z', 'since': '2026-01-01T00:00:00Z'}
    FT.save_watch(watch_json, {'version': 1, 'updated': '', 'watched': {
        NUM: dict(_entry, sources=[SRC_A]),
        '+201112345678': dict(_entry, sources=[SRC_B, SRC_A])}})
    base = {NUM: [SRC_A], '+201112345678': [SRC_B, SRC_A]}

    def collector_factory(mapping):
        return lambda num: mapping.get(num)

    # مفيش تغيير خالص → صمت
    cur = {n: list(s) for n, s in base.items()}
    n0 = FT.check(watch_json, td, collector=collector_factory(cur))
    alerts0 = open(os.path.join(td, 'alerts.txt'), encoding='utf-8').read()
    check('footprint: check من غير تغيير → صفر وملف تنبيهات فاضي (صمت)',
          n0 == 0 and alerts0 == '')
    # مصدر جديد لرقم واحد → تنبيه بيه لوحده
    cur2 = dict(cur)
    cur2[NUM] = [SRC_A, SRC_NEW]
    n1 = FT.check(watch_json, td, collector=collector_factory(cur2))
    alerts1 = open(os.path.join(td, 'alerts.txt'), encoding='utf-8').read()
    watch_upd = json.load(open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8'))
    check('footprint: ظهور جديد → تنبيه بالرقم والمصدر الجديد بس (القديم مش في التنبيه)',
          n1 == 1 and NUM in alerts1 and SRC_NEW in alerts1 and SRC_A not in alerts1
          and 'بصمة' in alerts1, alerts1[:160])
    check('footprint: الأساس اتحدّث بالمصدر الجديد فإعادة الفحص مش هتكرر التنبيه',
          watch_upd['watched'][NUM]['sources'] == sorted([SRC_A, SRC_NEW])
          and FT.check(os.path.join(td, 'footprint-watch.json'), td,
                       collector=collector_factory(cur2)) == 0)
    # مصدر اختفى جزئيًا بس → مش تنبيه (الفرق على الجديد بس)، والأساس بيتصغّر
    cur3 = dict(cur2)
    cur3['+201112345678'] = [SRC_B]
    n2 = FT.check(os.path.join(td, 'footprint-watch.json'), td,
                  collector=collector_factory(cur3))
    watch3 = json.load(open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8'))
    check('footprint: اختفاء مصدر من غير جديد → مفيش تنبيه، والأساس بيعكس الواقع',
          n2 == 0 and watch3['watched']['+201112345678']['sources'] == [SRC_B])
    # اختفاء كلي (نتيجة فاضية) → بيُعامل كفشل جمع محتمل: الأساس مبيتمسحش
    cur3b = dict(cur3)
    cur3b['+201112345678'] = []
    n2b = FT.check(os.path.join(td, 'footprint-watch.json'), td,
                   collector=collector_factory(cur3b))
    watch3b = json.load(open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8'))
    check('footprint: نتيجة فاضية لرقم أساسه مش فاضي → الأساس بيضل (مش بيتعامل كاختفاء حقيقي)',
          n2b == 0 and watch3b['watched']['+201112345678']['sources'] == [SRC_B])
    # فشل الجمع (None) → الأساس زي ما هو ومفيش تنبيه كاذب
    before = open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8').read()
    n3 = FT.check(os.path.join(td, 'footprint-watch.json'), td,
                  collector=lambda num: None)
    after = json.load(open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8'))
    check('footprint: فشل الجمع → صفر تنبيهات والأساس محفوظ زي ما هو',
          n3 == 0 and after['watched'] == json.loads(before)['watched'])
    # جمع رجع فاضي لرقم أساسه مليان → شكل فشل، الأساس مبيتمسحش
    n4 = FT.check(os.path.join(td, 'footprint-watch.json'), td,
                  collector=lambda num: [] if num == NUM else cur3.get(num))
    after4 = json.load(open(os.path.join(td, 'footprint-watch.json'), encoding='utf-8'))
    check('footprint: نتيجة فاضية مريبة لرقم ليه بصمة → الأساس مبيتحدثش (حماية من تنبيه كاذب لاحق)',
          n4 == 0 and after4['watched'][NUM]['sources'] == sorted([SRC_A, SRC_NEW]))
    # collect_sources الحقيقي بيتعامل مع runner بيبوظ/بيرجع فاضي
    check('footprint: collect_sources: فشل الـ runner → None، ونص خام → مصادره',
          FT.collect_sources(NUM, runner=lambda n: None) is None
          and FT.collect_sources(NUM, runner=lambda n: '') is None
          and FT.collect_sources(NUM, runner=lambda n: 'URL: ' + SRC_B) == [SRC_B])

# ============================================================ البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmodfp', 'bot/bot.py')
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

    ck = B.confirm_kb('numbers')
    check('footprint: تأكيد الأرقام فيه زرار «تتبّع البصمة» cfmn جنب التأكيد العادي، وكل الكولباكات ≤ 64 بايت',
          'cfm' in all_cbs(ck) and 'cfmn' in all_cbs(ck)
          and all(len(c.encode()) <= 64 for c in all_cbs(ck)), all_cbs(ck))
    check('footprint: تأكيد التسريبات زي ما هو (cfmt موجود) — مفيش تغيير رجعي',
          'cfmt' in all_cbs(B.confirm_kb('leaks')))
    card = B.tool_card_text('numbers')
    check('footprint: بطاقة الأرقام بتذكر تتبّع البصمة الأسبوعي والتنبيه عند الجديد بس',
          'تتبّع بصمة أسبوعي' in card and 'مصدر/رابط عام جديد' in card
          and 'هيوصلك تنبيه' in card)
    check('footprint: البطاقة لسه صادقة: الحد 20 + واتساب «مش متاح» زي ما هما',
          '20 رقم' in card and 'واتساب' in card and 'مش متاح' in card)
    check('footprint: target_label بيعد أرقام هدف track: صح',
          B.target_label('numbers', 'track:+201012345678,+201112345678') == 'قائمة أرقام (2 رقم)')

    # التدفق الموجه: تشغيل → إدخال → تأكيد + تتبّع البصمة
    started = []
    _orig_sns = B.start_numbers_scan
    B.start_numbers_scan = lambda c, u, t: started.append(t)
    reset()
    tap('run:numbers')
    B.handle_message(CHAT, OWNER, '01012345678')
    ok_conf = B.sessions.get(OWNER, {}).get('await') == 'confirm' \
        and B.sessions[OWNER].get('target') == '+201012345678'
    conf_note = any('تتبّع البصمة' in t for _c, t, _m in sent)
    tap('cfmn')
    check('footprint: تدفق موجه + «تأكيد + تتبّع البصمة» → البدء بهدف track:',
          ok_conf and conf_note and started == ['track:+201012345678']
          and OWNER not in B.sessions, started)
    started.clear(); reset()
    tap('run:numbers')
    B.handle_message(CHAT, OWNER, '01012345678')
    tap('cfm')
    check('footprint: التأكيد العادي → البدء من غير تتبّع', started == ['+201012345678'])
    started.clear(); reset()
    tap('cfmn')
    check('footprint: cfmn من غير جلسة تأكيد أرقام → رفض مهذب ومفيش تشغيل',
          not started and any('مفيش فحص أرقام مستني تأكيد' in (t or '') for _i, t in answered),
          answered)
    B.start_numbers_scan = _orig_sns

    # الإرسال الفعلي: بادئة التتبّع بتفضل في الهدف والرسالة بتقول إن التتبّع مفعّل
    dispatched = []
    _orig_dispatch = B.dispatch
    B.dispatch = lambda tool, target, chat, user: (dispatched.append((tool, target)) or (99, None))
    B.new_job(OWNER, CHAT, 'numbers', '+201012345678')  # بذرة: يخلي الإقرار مطلوب أول مرة بس
    reset()
    B.start_numbers_scan(CHAT, OWNER, 'track:+201012345678')
    if not dispatched:
        tap('attest:numbers')  # أول مرة: إقرار الملكية بيسبق أي تشغيل
    check('footprint: التشغيل بهدف track: بيتبعت للـ workflow زي ما هو (التوقيع على الهدف الكامل)',
          dispatched == [('numbers', 'track:+201012345678')], dispatched)
    check('footprint: رسالة بدء التشغيل بتعلن إن تتبّع البصمة مفعّل',
          any('تتبّع البصمة مفعّل' in t for _c, t, _m in sent))
    dispatched.clear(); reset()
    B.start_numbers_scan(CHAT, OWNER, '+201012345678')
    check('footprint: التشغيل العادي من غير أي أثر للتتبّع في الرسالة',
          dispatched == [('numbers', '+201012345678')]
          and not any('تتبّع البصمة مفعّل' in t for _c, t, _m in sent))
    B.dispatch = _orig_dispatch

    # الأوامر: /numbers track
    started = []
    B.start_numbers_scan = lambda c, u, t: started.append(t)
    B.handle_command(CHAT, OWNER, '/numbers track 01012345678')
    check('footprint: /numbers track بيضيف بادئة التتبّع', started == ['track:+201012345678'], started)
    started.clear()
    B.handle_command(CHAT, OWNER, '/numbers 01012345678')
    check('footprint: /numbers العادي من غير تتبّع', started == ['+201012345678'], started)
    B.start_numbers_scan = _orig_sns

# ==================================================== الـ workflows ==
wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
import yaml
wfj = yaml.safe_load(wf)
nj = wfj['jobs']['numbers']
check('footprint: وظيفة numbers شرطها زي ما هو inputs.tool == numbers',
      nj.get('if') == "${{ inputs.tool == 'numbers' }}", nj.get('if'))
check('footprint: وظيفة numbers بصلاحية contents: write (لدفع خط أساس البصمة) — ووظيفة scan العامة لأ',
      nj.get('permissions', {}).get('contents') == 'write'
      and wfj['jobs']['scan'].get('permissions', {}).get('contents') != 'write')
check('footprint: تحقق الأرقام بيشرّط بادئة track: قبل مطابقة الصيغة، والفحص بياخد القائمة المشرّطة',
      'NUMS="${DOMAIN#track:}"' in wf and 'numbers_check.py "$NUMS"' in wf)
check('footprint: خطوة تسجيل الأساس موجودة ومشروطة بـ track: وبتدفع footprint-watch.json لـ intel-data',
      'footprint_track.py register' in wf and 'footprint-watch.json' in wf
      and '"$DOMAIN" != track:*' in wf and 'HEAD:intel-data' in wf)
fw_path = os.path.join(ROOT, '.github', 'workflows', 'footprintwatch.yml')
fw = open(fw_path, encoding='utf-8').read() if os.path.exists(fw_path) else ''
fwj = yaml.safe_load(fw) if fw else {}
fw_on = (fwj.get(True) or fwj.get('on') or {}) if fwj else {}
check('footprint: footprintwatch.yml: جدول أسبوعي الاتنين 05:37 UTC + تشغيل يدوي',
      bool(fw) and fw_on.get('schedule') == [{'cron': '37 5 * * 1'}]
      and 'workflow_dispatch' in fw_on, fw[:80])
check('footprint: footprintwatch بيعيد الفحص بـ footprint_track.py check وبيبعت لـ OWNER_CHAT_ID عند الجديد بس',
      'footprint_track.py check' in fw and 'footprint-watch.json' in fw
      and 'OWNER_CHAT_ID' in fw and 'phoneinfoga' in fw)

# ============================================== مفيش تكامل ممنوع/كاذب ==
srcs_txt = {}
for rel in ('bot/bot.py', 'scanner/footprint_track.py',
            '.github/workflows/scan.yml', '.github/workflows/footprintwatch.yml'):
    srcs_txt[rel] = open(os.path.join(ROOT, rel), encoding='utf-8').read()
nc_txt = open(os.path.join(ROOT, 'scanner', 'numbers_check.py'), encoding='utf-8').read()
check('footprint: الحالات الصادقة زي ما هي: واتساب/«مسجلاك إيه» unavailable_official في numbers_check',
      "UNAVAILABLE = 'unavailable_official'" in nc_txt
      and "'whatsapp': UNAVAILABLE, 'saved_as': UNAVAILABLE" in nc_txt)
check('footprint: footprint_track نفسه مفيهوش أي تكامل واتساب/GetContact/Truecaller',
      not any(b in srcs_txt['scanner/footprint_track.py'].lower()
              for b in ('whatsapp', 'getcontact', 'truecaller')))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات footprint: كلها عدّت ✅')
