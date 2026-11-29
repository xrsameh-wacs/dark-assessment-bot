#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v10 — وضع «فحص أرقامي» (قائمة أرقام المالك المصرية).

طلب المالك (2026-11-29): فحص قائمة أرقامه هو (لحد 20 رقم) من البوت:
صلاحية وبيانات خط أوفلاين (phonenumbers) + بصمة عامة (PhoneInfoga) +
حالة واتساب/«الناس مسجلاك إيه» — من غير أي مراسلة.

النتيجة البحثية الموثّقة في TESTS-V10.md والمختبَرة هنا:
- واتساب: مفيش API رسمي مجاني عند Meta لفحص تسجيل رقم (الـ contacts
  بتاع On-Premises اتقفل نهائيًا في أكتوبر 2025) — الحالة الصادقة
  «unavailable_official» بتتعرض «مش متاح فحصها رسميًا».
- «الناس مسجلاك إيه» (GetContact/Truecaller): قواعد جماعية المصدر من
  دفاتر عناوين ناس تانية، وملهاش API رسمي مجاني — الحالة الصادقة
  «unavailable_official» ومفيش أي سكرابر أو اسم مختلق.

التشغيل:  python3 tests/test_v10.py
(فحص numbers_check الحي بيشتغل لو مكتبة phonenumbers متاحة في المفسر؛
من غيرها بيتخطى بأمان وبيتأكد على العينة المحفوظة tests/samples/numbers.json
اللي اتولدت بالمكتبة الحقيقية.)
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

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

FIXTURE_MSG = ('01012345678\n'
               '+201112345678, 00201212345678\n'
               '01512345678\n'
               '+20223456789\n'
               '+2010555\n'
               '+201312345678\n'
               '01012345678\n'
               'abc')
FIXTURE_CSV = ('+201012345678,+201112345678,+201212345678,+201512345678,'
               '+20223456789,+2010555,+201312345678')

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod10', 'bot/bot.py')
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
    p = B.clean_numbers_target(FIXTURE_MSG)
    check('v10: تحليل الرسالة المختلطة → CSV قانوني بالترتيب ومن غير تكرار',
          p and p['csv'] == FIXTURE_CSV, p and p['csv'])
    check('v10: المدخلات اللي مش أرقام بتتجمع في bad ومبتختفيش بصمت',
          p and p['bad'] == ['abc'], p and p['bad'])
    check('v10: 7 أرقام بعد إلغاء التكرار', p and len(p['nums']) == 7 and not p['too_many'])
    check('v10: صيغ مصرية: محلي 0… و0020 و+20 و20 و1… كلها بتتطبع صح',
          B._normalize_eg_token('01012345678') == '+201012345678'
          and B._normalize_eg_token('00201112345678') == '+201112345678'
          and B._normalize_eg_token('+201212345678') == '+201212345678'
          and B._normalize_eg_token('201512345678') == '+201512345678'
          and B._normalize_eg_token('1012345678') == '+201012345678')
    check('v10: فواصل عربية ومسافات في سطر واحد بتتفهم',
          (B.clean_numbers_target('01012345678، 01112345678') or {}).get('csv')
          == '+201012345678,+201112345678'
          and (B.clean_numbers_target('01012345678 01112345678') or {}).get('csv')
          == '+201012345678,+201112345678')
    check('v10: كلام فاضي/زبالة بس → None (مفيش ولا رقم)',
          B.clean_numbers_target('abc') is None and B.clean_numbers_target('') is None
          and B.clean_numbers_target('   ') is None)
    many = '\n'.join('+2010100000%02d' % i for i in range(1, 22))
    pm = B.clean_numbers_target(many)
    check('v10: الحد الأقصى 20 رقم — 21 رقم بيتعلم too_many',
          pm and pm['too_many'] and len(pm['nums']) == 21 and B.MAX_NUMBERS == 20)
    p20 = B.clean_numbers_target('\n'.join('+2010100000%02d' % i for i in range(1, 21)))
    check('v10: 20 رقم بالظبط مقبولين', p20 and not p20['too_many'])

    # ------------------------------------------------------ التوصيل --
    check('v10: الوضع numbers موجود ومربوط بقسم الهوية',
          'numbers' in B.TOOL_NAMES and B.MODE_SECTION.get('numbers') == 'identity')
    card = B.tool_card_text('numbers')
    check('v10: البطاقة بتقول الحد (20 رقم) بصراحة', '20 رقم' in card)
    check('v10: البطاقة بتقول حالة واتساب الصادقة (مش متاح + مفيش مصدر رسمي)',
          'واتساب' in card and 'مش متاح' in card)
    check('v10: قسم الهوية فيه زر فحص أرقامي، و«كل الأوضاع» بيغطي numbers',
          ('tool', 'numbers') in [v for _l, v in B.SEC_ACT['identity']]
          and 'numbers' in [v for _l, (k, v) in B.SEC_ACT['all'] if k == 'tool'])
    rk = B.numbers_result_kb()
    check('v10: أزرار نتيجة الأرقام: rsn + تقرير + رجوع للقسم + رئيسية، وكلها ≤64 بايت',
          all_cbs(rk) == ['rsn', 'm:report', 's:identity', 's:home']
          and all(len(c.encode()) <= 64 for c in all_cbs(rk)), all_cbs(rk))
    check('v10: target_label بيختصر القائمة بعددها وبسيب الباقي زي ما هو',
          B.target_label('numbers', FIXTURE_CSV) == 'قائمة أرقام (7 رقم)'
          and B.target_label('zap', 'example.com') == 'example.com')
    check('v10: مهلة وضع الأرقام ساعة (قايمة + PhoneInfoga بالتوازي)',
          B.TIMEOUTS.get('numbers') == 3600)

    # ------------------------------------------- الإقرار ثم التشغيل --
    dispatched = []
    _orig_dispatch = B.dispatch
    B.dispatch = lambda tool, target, chat, user: (dispatched.append((tool, target)) or (99, None))
    reset()
    B.start_numbers_scan(CHAT, OWNER, FIXTURE_CSV)
    attest_kbs = [m for _c, _t, m in sent if m]
    check('v10: أول تشغيل من غير إقرار → بيطلب الإقرار ومبيشغّلش حاجة',
          not dispatched and any('attest:numbers' in all_cbs(m) for m in attest_kbs)
          and B.sessions.get(OWNER, {}).get('await') == 'attest')
    tap('attest:numbers')
    check('v10: ضغطة الإقرار بتحفظه وبتشغّل نفس القائمة اللي كانت في الجلسة',
          dispatched == [('numbers', FIXTURE_CSV)], dispatched)
    check('v10: الإقرار اتحفظ تحت مفتاح numbers', B.is_approved('numbers'))
    dispatched.clear(); reset()
    B.start_numbers_scan(CHAT, OWNER, FIXTURE_CSV)
    check('v10: بعد الإقرار، التشغيل بيحصل على طول من غير ما يطلب تاني',
          dispatched == [('numbers', FIXTURE_CSV)])
    # start_scan كنقطة دخول موحدة
    started = []
    _orig_sns = B.start_numbers_scan
    B.start_numbers_scan = lambda c, u, t: started.append(t)
    B.start_scan(CHAT, OWNER, 'numbers', '01012345678, abc')
    check('v10: start_scan(numbers) بيطبع القائمة وبيشغلها',
          started == ['+201012345678'], started)
    started.clear(); reset()
    B.start_scan(CHAT, OWNER, 'numbers', many)
    check('v10: start_scan(numbers) بيرفض أكتر من 20 رقم برسالة واضحة',
          not started and any('الحد الأقصى' in t for _c, t, _m in sent))
    B.start_numbers_scan = _orig_sns

    # ------------------------------------------------------ الأوامر --
    started = []
    B.start_numbers_scan = lambda c, u, t: started.append(t)
    B.handle_command(CHAT, OWNER, '/numbers 01012345678\n01112345678')
    check('v10: /numbers بياخد القائمة من نص الرسالة نفسه (سطور)',
          started == ['+201012345678,+201112345678'], started)
    started.clear()
    B.handle_command(CHAT, OWNER, '/numbers')
    check('v10: /numbers من غير قائمة بيرد بشرح الاستخدام',
          not started and any('/numbers' in t for _c, t, _m in sent))
    B.new_job(OWNER, CHAT, 'numbers', FIXTURE_CSV)
    started.clear()
    B.handle_command(CHAT, OWNER, '/rescan')
    check('v10: /rescan بياخد آخر شغلانة أرقام وبيعيدها',
          started == [FIXTURE_CSV], started)
    B.start_numbers_scan = _orig_sns

    # ------------------------------------------------- rsn والتصفح --
    started = []
    B.start_numbers_scan = lambda c, u, t: started.append(t)
    tap('rsn')
    check('v10: rsn بيعيد فحص آخر قائمة أرقام من سجل الشغلانات',
          started == [FIXTURE_CSV], started)
    B.start_numbers_scan = _orig_sns

    jid = B.new_job(OWNER, CHAT, 'numbers', FIXTURE_CSV)
    with B._db_lock:
        conn = B.db()
        conn.execute('UPDATE jobs SET run_id=777 WHERE id=?', (jid,))
        conn.commit(); conn.close()
    fake_findings = '\n'.join('سطر نتيجة %d' % i for i in range(1, 16))
    _orig_rf = B.run_files
    B.run_files = lambda rid: {'findings': fake_findings}
    reset()
    tap('pg:777:1')
    page_cbs = all_cbs(edited[-1][3]) if edited else []
    check('v10: صفحة نتائج الأرقام: إعادة الفحص بـ rsn (مش rs: الطويلة)',
          'rsn' in page_cbs and not any(c.startswith('rs:numbers') for c in page_cbs)
          and all(len(c.encode()) <= 64 for c in page_cbs), page_cbs)
    B.run_files = _orig_rf

# ================================================== مخرجات التلخيص ==
S = load('summarize10', 'scanner/summarize.py')


def run_sum(td, with_data=True):
    if with_data:
        shutil.copy(os.path.join(SAMPLES, 'numbers.json'), os.path.join(td, 'numbers.json'))
        shutil.copy(os.path.join(SAMPLES, 'numbers-report.txt'), os.path.join(td, 'report.txt'))
    env_file = os.path.join(td, 'gh_env.txt')
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = 'numbers'
    os.environ['DOMAIN'] = FIXTURE_CSV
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
    rc, rd, envtxt = run_sum(td2)
    summ, finds, rep_ar, expl = rd('summary.txt'), rd('findings.txt'), rd('report_ar.txt'), rd('explained.txt')
    fj = json.loads(rd('findings.json') or '{}')
    check('v10: التلخيص بيخلص من غير أخطاء', rc == 0)
    check('v10: ملخص الرسالة: التحية + الأداة + الإجمالي/صالح/مش صالح',
          'خلص الفحص يا سامح ✅' in summ and 'الأداة: numbers' in summ
          and 'قائمة أرقامك (7 رقم)' in summ
          and 'إجمالي الأرقام: 7 | ✅ صالحة 5 | ❌ مش صالحة 2' in summ, summ[:200])
    check('v10: ملخص الرسالة: التوزيع حسب الشركة وأنواع الخطوط',
          'التوزيع حسب الشركة' in summ and 'فودافون (Vodafone) 1' in summ
          and 'أنواع الخطوط' in summ and 'موبايل 4' in summ)
    check('v10: ملخص الرسالة فيه الحالتين الصادقتين (واتساب + مسجلاك إيه)',
          'واتساب: مش متاح فحصها رسميًا' in summ
          and 'الناس مسجلاك إيه (GetContact/Truecaller): مش متاح' in summ)
    check('v10: ملخص الرسالة في حدود تيليجرام ومرقم الصفحات',
          len(summ) <= 4000 and 'صفحة 1 من 2' in summ, len(summ))
    check('v10: findings: ترويسة + مجموعات شركات + مجموعة المش صالحة آخر حاجة',
          finds.startswith('📱 نتائج فحص أرقامك — 7 رقم')
          and 'فودافون (Vodafone)' in finds and 'خطوط أرضية' in finds
          and finds.index('❌ أرقام مش صالحة') > finds.index('فودافون')
          and all(n in finds for n in FIXTURE_CSV.split(',')), finds[:160])
    check('v10: findings.json: النوع numbers والعدّات صح',
          fj.get('tool') == 'numbers' and fj.get('counts') == {'total': 7, 'valid': 5, 'invalid': 2})
    check('v10: التقرير العربي: كتلة لكل رقم + بصمة PhoneInfoga + حدود الفحص',
          all(n in rep_ar for n in FIXTURE_CSV.split(','))
          and 'Carrier: Vodafone' in rep_ar and 'google.com/search' in rep_ar
          and 'حدود الفحص وملحوظات' in rep_ar and 'HLR' in rep_ar
          and 'الشرح ده تعليمي ودفاعي' in rep_ar)
    pages = expl.split(S.EXPLAINED_SEP)
    check('v10: الشرح في الرسالة: صفحات في الحدود وكل رقم موجود وبحالتيه الصادقتين',
          len(pages) >= 2 and all(len(pg) <= 4096 for pg in pages)
          and all(n in expl for n in FIXTURE_CSV.split(','))
          and expl.count('مش متاح فحصها رسميًا') >= 7, len(pages))
    check('v10: GITHUB_ENV: صفحات النتائج واسم الـ artifact',
          'FIND_PAGES=2' in envtxt and 'ART_NAME=audit-numbers-' in envtxt
          and 'V5I2' in envtxt, envtxt)

with tempfile.TemporaryDirectory() as td3:
    rc3, rd3, _e = run_sum(td3, with_data=False)
    check('v10: غياب numbers.json → مخرجات صادقة من غير انهيار',
          rc3 == 0 and 'مش متاحة' in rd3('summary.txt'))

# ============================================ الفحص الأوفلاين والعينة ==
fx = json.load(open(os.path.join(SAMPLES, 'numbers.json'), encoding='utf-8'))
recs = {r['e164']: r for r in fx['numbers']}
check('v10: العينة: 7 أرقام (5 صالحة/2 مش صالحة) والحالتان unavailable_official في الكل',
      fx['summary']['total'] == 7 and fx['summary']['valid'] == 5
      and fx['summary']['invalid'] == 2
      and all(r['whatsapp'] == 'unavailable_official' and r['saved_as'] == 'unavailable_official'
              for r in fx['numbers']))
check('v10: العينة: الشركات الأربع + خط أرضي القاهرة + سببا الرفض',
      recs['+201012345678']['carrier'] == 'Vodafone'
      and recs['+201112345678']['carrier'] == 'Etisalat'
      and recs['+201212345678']['carrier'] == 'Orange'
      and recs['+201512345678']['carrier'] == 'TE'
      and recs['+20223456789']['type_ar'] == 'خط أرضي'
      and 'Cairo' in recs['+20223456789']['geo']
      and 'الطول' in recs['+2010555']['reason']
      and 'البادئة' in recs['+201312345678']['reason'])
try:
    import phonenumbers  # noqa: F401
    NC = load('numbers_check10', 'scanner/numbers_check.py')
    live_recs, live_sum = NC.check_list(FIXTURE_CSV)
    same = all((r['valid'], r['carrier'], r['type_ar'])
               == (recs[r['e164']]['valid'], recs[r['e164']]['carrier'], recs[r['e164']]['type_ar'])
               for r in live_recs)
    check('v10: تشغيل حي بـ phonenumbers الحقيقية بيطابق العينة المحفوظة', same)
    lo = NC.check_list('01012345678')[0][0]
    check('v10: الرقم المحلي بيتحول لنفس الـ E.164 الدولي',
          lo['e164'] == '+201012345678' and lo['valid'])
except ImportError:
    print('⚠️ phonenumbers مش متاحة في المفسر ده — الفحص الحي اتخطى '
          '(العينة المحفوظة اتولدت بالمكتبة الحقيقية واتأكدت فوق)')

# ==================================================== مفيش تكامل ممنوع ==
srcs = {}
for rel in ('bot/bot.py', 'scanner/summarize.py', 'scanner/numbers_check.py',
            '.github/workflows/scan.yml'):
    srcs[rel] = open(os.path.join(ROOT, rel), encoding='utf-8').read()
BANNED = ['api.truecaller', 'trunofficial', 'onWhatsApp', 'getNumberId',
          '@whiskeysockets', 'getcontact.com/api', 'search.truecaller']
for rel, txt in srcs.items():
    low = txt.lower()
    check('v10: مفيش أي تكامل GetContact/Truecaller/واتساب غير رسمي في %s' % rel,
          not any(b.lower() in low for b in BANNED))
check('v10: الـ workflow مفيهوش أي مكتبة جلسات واتساب',
      'baileys' not in srcs['.github/workflows/scan.yml'].lower()
      and 'whatsapp-web' not in srcs['.github/workflows/scan.yml'].lower())
check('v10: الـ workflow: وظيفة numbers مخصصة + استبعادها من وظيفة scan العامة',
      "inputs.tool == 'numbers'" in srcs['.github/workflows/scan.yml']
      and "inputs.tool != 'numbers'" in srcs['.github/workflows/scan.yml']
      and 'مش متاح رسميًا' in srcs['.github/workflows/scan.yml'])

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v10: كلها عدّت ✅')
