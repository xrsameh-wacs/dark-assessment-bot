#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v38 — «فحص الظهور في أدلة الهواتف» (/dircheck).

طلب المالك: هل أرقامه ظاهرة في أدلة هواتف علنية يقدر أي غريب يدور
فيها؟ الفحص فوري جوه البوت (زي /filecheck): حقائق بادئة أوفلاين +
دليل علني واحد شغال، وباقي الأدلة المشهورة حالات «مش مفعّلة» صادقة.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V38.md —
الاختبارات هنا وحدات ببدائل محلية + عينات حقيقية ملتقطة):
- SpamCalls.net: شغال من غير مفتاح — رقم ظاهر بيرد 200 وعنوانه
  «(N User Reports)» (عينة حقيقية: +18553308653 بـ 1,037 بلاغ)،
  ورقم مش ظاهر بيرد 410 (عينة حقيقية لرقم مصري صوري).
- Truecaller/GetContact: مفيش بحث علني من غير حساب/تطبيق، وبيانات
  «مسجلاك إيه» حد ثابت من v10 — مفيش أي كود بيناديهم (فحوص سلبية
  على غياب endpoints بتاعتهم من مصدر البوت).
- Sync.me (الاسم مقفول بتسجيل الدخول) وtellows (403 + واجهة بمفتاح)
  وnumverify وAbstract (مفتاح API — ردود خطأ حقيقية ملتقطة في
  العينات): «مش مفعّلين» + روابط يدوية بس.

التشغيل:  python3 tests/test_v38.py
"""
import importlib.util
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


def sample(name):
    with open(os.path.join(ROOT, 'tests', 'samples', name), 'rb') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

FOUND_HTML = sample('dircheck_spamcalls_found.html')   # رد حي حقيقي (مقصوص بعد العنوان)
NONE_HTML = sample('dircheck_spamcalls_none.html')     # جسم رد 410 الحقيقي
LISTED_US = '18553308653'        # الرقم الظاهر في العينة الحقيقية
UNLISTED_EG = '201012345678'     # الرقم الصوري في عينة الـ 410
DOWN_NUM = '201155500001'
ERR_NUM = '201155500002'
WEIRD_NUM = '201155500003'


def make_fetch(calls=None):
    def fetch(url, timeout=15):
        if calls is not None:
            calls.append(url)
        digits = url.rsplit('/', 1)[-1]
        if digits == DOWN_NUM:
            raise ConnectionError('network down (test)')
        if digits == ERR_NUM:
            return 500, b'server error'
        if digits == WEIRD_NUM:
            return 200, b'<html><head><title>some other page</title></head></html>'
        if digits == LISTED_US:
            return 200, FOUND_HTML
        if digits == UNLISTED_EG:
            return 410, NONE_HTML
        return 410, NONE_HTML
    return fetch


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod38', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    F = make_fetch()
    real_default_fetch = B._dc_http_get

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()
        B._dc_http_get = real_default_fetch

    def texts():
        return [t for _c, t, _m in sent]

    # ====================================== تحليل صفحة SpamCalls ==
    check('v38: العينة الحقيقية للرقم الظاهر → 1,037 بلاغ وتصنيف Serious Call',
          B._dc_parse_spamcalls(FOUND_HTML) == (1037, 'Serious Call'),
          B._dc_parse_spamcalls(FOUND_HTML))
    check('v38: جسم رد الـ 410 ملوش عدد بلاغات (مش نتيجة وهمية)',
          B._dc_parse_spamcalls(NONE_HTML) is None)
    check('v38: صفحة 200 من غير صيغة العنوان → None (تعذّر مش حكم)',
          B._dc_parse_spamcalls(b'<title>hello</title>') is None)

    # ============================================ حالات المصدر ==
    r = B.dc_spamcalls_lookup('+18553308653', fetch=F)
    check('v38: رقم ظاهر → listed بعدد البلاغات والتصنيف من العينة الحقيقية',
          r == {'state': 'listed', 'reports': 1037, 'label': 'Serious Call'}, r)
    r = B.dc_spamcalls_lookup('+201012345678', fetch=F)
    check('v38: 410 → not_listed', r == {'state': 'not_listed'}, r)
    r = B.dc_spamcalls_lookup('+' + DOWN_NUM, fetch=F)
    check('v38: فشل شبكة → down', r == {'state': 'down'}, r)
    r = B.dc_spamcalls_lookup('+' + ERR_NUM, fetch=F)
    check('v38: خطأ سيرفر 500 → down', r == {'state': 'down'}, r)
    r = B.dc_spamcalls_lookup('+' + WEIRD_NUM, fetch=F)
    check('v38: 200 بصيغة مش مفهومة → down (مفيش حكم مخترع)', r == {'state': 'down'}, r)
    calls = []
    B.dc_spamcalls_lookup('+201012345678', fetch=make_fetch(calls))
    check('v38: عنوان الاستعلام بيتبني على الرقم من غير + بالظبط',
          calls == ['https://spamcalls.net/en/num/201012345678'], calls)

    # ========================================= حقائق البادئة ==
    for num, carrier in (('+201012345678', 'فودافون'), ('+201112345678', 'اتصالات'),
                         ('+201212345678', 'أورانج'), ('+201512345678', 'WE')):
        f = B.dc_offline_facts(num)
        check('v38: بادئة %s → %s وموبايل' % (num[3:5], carrier),
              carrier in f['carrier_ar'] and f['type_ar'] == 'موبايل', f)
    f = B.dc_offline_facts('+202234567890')
    check('v38: رقم أرضي قاهري → TE وخط أرضي',
          'TE' in f['carrier_ar'] and f['type_ar'] == 'خط أرضي', f)
    check('v38: بادئة مصرية مش معروفة (16) → فاضي بصراحة',
          B.dc_offline_facts('+201612345678') == {'carrier_ar': '', 'type_ar': ''})
    check('v38: رقم دولي → فاضي (مفيش تخمين)',
          B.dc_offline_facts('+18553308653') == {'carrier_ar': '', 'type_ar': ''})

    # ============================ تطابق التحليل مع v10 بالحرف ==
    p = B.clean_numbers_target('01012345678\n01112345678')
    check('v38: صيغ محلية مختلفة → E.164 موحّد زي /numbers بالحرف',
          p['nums'] == ['+201012345678', '+201112345678'], p)
    p = B.clean_numbers_target('01012345678 01012345678')
    check('v38: التكرار بيتلغي (أول ظهور بيكسب) زي /numbers',
          p['nums'] == ['+201012345678'], p)
    p = B.clean_numbers_target('00201112345678')
    check('v38: صيغة 0020 الدولية بتتطبّع زي /numbers',
          p['nums'] == ['+201112345678'], p)
    check('v38: كلام فاضي → None زي /numbers',
          B.clean_numbers_target('ده مش رقم') is None)
    many = '\n'.join('01012345%03d' % i for i in range(25))
    p = B.clean_numbers_target(many)
    check('v38: أكتر من %d رقم → too_many زي /numbers' % B.MAX_NUMBERS,
          p['too_many'] and len(p['nums']) == 25, len(p['nums']))

    # ================================================ التنفيذ ==
    reset()
    B._dc_http_get = F
    B.run_dircheck(CHAT, OWNER, '01012345678')
    all_text = '\n'.join(texts())
    check('v38: تنفيذ لرقم مش ظاهر: الشركة من البادئة + ✅ مش ظاهر + تذييل التغطية',
          'فودافون' in all_text and 'مش ظاهر' in all_text
          and 'truecaller.com/unlisting' in all_text and 'مش مفعّلة' in all_text)
    check('v38: التذييل فيه خطوات الشطب اليدوية والملحوظة الصادقة',
          'تشيل رقمك من الظهور إزاي' in all_text
          and 'مفيش فحص بيقدر يضمن' in all_text)

    reset()
    B._dc_http_get = F
    B.run_dircheck(CHAT, OWNER, '+18553308653')
    all_text = '\n'.join(texts())
    check('v38: تنفيذ لرقم ظاهر: ⚠️ + 1,037 بلاغ + التصنيف + تنبيه «مش سجل هوية»',
          '⚠️ الرقم ظاهر هناك' in all_text and '1,037' in all_text
          and 'Serious Call' in all_text and 'مش سجل هوية' in all_text)

    reset()
    B._dc_http_get = F
    B.run_dircheck(CHAT, OWNER, '+' + DOWN_NUM)
    all_text = '\n'.join(texts())
    check('v38: مصدر واقع → ⚠️ تعذّر ومفيش حكم ظهور/عدم ظهور',
          'تعذّر الوصول للدليل' in all_text
          and '✅ الرقم مش ظاهر هناك وقت الفحص' not in all_text
          and '⚠️ الرقم ظاهر هناك' not in all_text)

    reset()
    B.sessions[OWNER] = {'await': 'dirnums'}
    B.run_dircheck(CHAT, OWNER, 'كلام فاضي')
    check('v38: إدخال غلط → شرح بالصيغ والجلسة لسه مستنية',
          any('مفيش أرقام بتتقرا' in t and '010xxxxxxxx' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'dirnums')

    reset()
    B.sessions[OWNER] = {'await': 'dirnums'}
    B.run_dircheck(CHAT, OWNER, many)
    check('v38: قائمة أطول من الحد → رسالة الحد والجلسة لسه مستنية',
          any('الحد الأقصى' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'dirnums')

    reset()
    B._dc_http_get = F
    B.run_dircheck(CHAT, OWNER, '01012345678 وده كلام')
    all_text = '\n'.join(texts())
    check('v38: مدخل فاسد وسط السليم → تحذير بالتجاهل والفحص بيكمل',
          'اتجاهلت' in all_text and 'مش ظاهر' in all_text)

    # ============================== الخصوصية: الرقم بيروح فين؟ ==
    reset()
    calls = []
    B.run_dircheck(CHAT, OWNER, '01012345678', fetch=make_fetch(calls))
    check('v38: الرقم مش بيتبعت غير لـ SpamCalls.net وبالرقم المطلوب بس',
          calls == ['https://spamcalls.net/en/num/201012345678']
          and all(u.startswith(B.DC_SPAMCALLS_BASE) for u in calls), calls)

    # ================================================= التوصيلات ==
    check('v38: /dircheck موجود في نص المساعدة', '/dircheck' in B.HELP)
    id_items = B.SEC_ACT['identity']
    check('v38: بطاقة «📞 فحص الظهور في الأدلة» في قسم الهوية وبتشاور على /dircheck',
          any(lbl == '📞 فحص الظهور في الأدلة' and kind == 'cmd' and val == '/dircheck'
              for lbl, (kind, val) in id_items))
    idx_nums = [i for i, (_l, v) in enumerate(id_items) if v == ('tool', 'numbers')][0]
    idx_dc = [i for i, (_l, v) in enumerate(id_items) if v == ('cmd', '/dircheck')][0]
    check('v38: بطاقة الأدلة جنب «فحص أرقامي» في القسم (بعدها مباشرة)',
          idx_dc == idx_nums + 1, (idx_nums, idx_dc))
    check('v38: نص قسم الهوية بيشرح فحص الظهور في الأدلة',
          'فحص الظهور في الأدلة' in B.SEC_TEXT['identity'])

    reset()
    B.handle_command(CHAT, OWNER, '/dircheck')
    check('v38: /dircheck من غير وسيط → جلسة انتظار ورسالة بالمصادر والحالات',
          B.sessions.get(OWNER, {}).get('await') == 'dirnums'
          and any('SpamCalls' in t and 'مفعّلين' in t for t in texts()))

    reset()
    B._dc_http_get = F
    B.handle_command(CHAT, OWNER, '/dircheck 01012345678')
    check('v38: /dircheck <رقم> → فحص فوري ونتيجة في الرسالة',
          any('نتيجة فحص الظهور' in t and 'فودافون' in t for t in texts()))

    reset()
    B._dc_http_get = F
    B.sessions[OWNER] = {'await': 'dirnums'}
    B.handle_message(CHAT, OWNER, '01012345678')
    check('v38: رقم أثناء الانتظار → نتيجة فورية والجلسة اتقفلت',
          any('نتيجة فحص الظهور' in t for t in texts()) and OWNER not in B.sessions)

    reset()
    cb = {'id': 'cbq', 'data': 's:t:identity:%d' % idx_dc, 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    check('v38: زرار البطاقة في القسم بيبدأ الفحص (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'dirnums')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v38: مفيش أي endpoint بحث/واجهة Truecaller في المصدر (الرابط الوحيد هو صفحة الشطب اليدوية)',
          'api.truecaller.com' not in src and 'truecaller.com/search' not in src
          and src.count('truecaller.com') == 1 and 'truecaller.com/unlisting' in src)
    check('v38: مفيش أي endpoint لـ GetContact في المصدر',
          'getcontact.com' not in src and 'api.getcontact' not in src)
    check('v38: مفيش أي endpoint واجهة Sync.me في المصدر (الرابط الوحيد هو البحث اليدوي المعلن)',
          'sync.me/api' not in src and src.count('sync.me/search') == 1)
    check('v38: مفيش أي كود بينادي tellows (لا صفحات أرقام ولا واجهة)',
          'tellows.com' not in src and 'tellows.co.uk' not in src)
    check('v38: مفيش أي كود بينادي numverify ولا Abstract (واجهات بمفتاح)',
          'apilayer.net' not in src and 'abstractapi.com' not in src
          and 'numverify.com' not in src)
    check('v38: مفيش كود دخول بحساب/جلسة لخدمات الأدلة في مسار الفحص',
          'dircheck_login' not in src and 'DC_COOKIE' not in src)

    # ====================== عينات «مش مفعّلة» الموثقة حقيقيًا ==
    nv = sample('dircheck_numverify_key.json').decode('utf-8', 'replace')
    check('v38: عينة numverify الحقيقية بتوثق «missing_access_key» (سبب حالة مش مفعّلة)',
          'missing_access_key' in nv)
    ab = sample('dircheck_abstract_key.json').decode('utf-8', 'replace')
    check('v38: عينة Abstract الحقيقية بتوثق «api_key required» (سبب حالة مش مفعّلة)',
          'api_key' in ab and 'required argument' in ab)
    t403 = sample('dircheck_tellows_403.txt').decode('utf-8', 'replace')
    check('v38: عينة tellows الملتقطة (403) موجودة وموثقة في الملفات', len(t403) > 100)

    reset()
    B._dc_http_get = real_default_fetch

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v38: كلها عدّت ✅')
