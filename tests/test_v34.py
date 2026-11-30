#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v34 — «الغريب شايف إيه؟» (/stranger).

طلب المالك: تقرير واحد بيوريه اللي غريب يقدر يوصّله عنه لو بدأ
من معرّف واحد — منظّم حسب المدخل: 📱 رقم / ✉️ إيميل / 🔤 اسم /
👤 اسم مستخدم / 🌐 دومين — ومركّب من بيانات البوت الموجودة
أصلًا بس (findings.json بتاعة آخر تشغيلات عبر run_files +
شغلانات قاعدة البيانات + ماكينة خريطة v27 للدومينات).

العينات هنا بنفس أشكال summarize.py الحرفية:
- سجلات الأرقام = شكل numbers_check.check_one (e164/carrier_ar/
  type_ar/region/valid...).
- سجلات التسريبات = شكل leaks_check.check_email/check_phone
  (id/kind/status/breaches بأنواع البيانات العربية).
- أسماء selfreport = شكل parse_identity_user_sections
  (user/lines/accounts) وسطور OSINT بصيغ المحوّلات الحرفية.
- نتائج identity = الشكل الموحد العام (title/evidence فيهم
  سطور OSINT).
- فحص الموقع = شكل النتائج الموحدة (tools/title/evidence).

قاعدة الربط المختبرة هنا: كل مدخل بيتغذى من تشغيلات نوعه بس،
وتشغيلة selfreport بتغذي مداخلها التلاتة من معرّفاتها هي بس —
وسجل هاتف جوه تشغيلة تسريبات عمره ما بيظهر في قسم الإيميل.

التشغيل:  python3 tests/test_v34.py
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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'


# ------------------------------------------------------- بناة العينات --
def num_rec(e164, carrier_ar, type_ar='موبايل', valid=True, region='EG',
            geo='Egypt', inp=None):
    return {'input': inp or e164, 'e164': e164, 'valid': valid,
            'possible': True, 'country_code': 20, 'region': region,
            'geo': geo, 'carrier': '', 'carrier_ar': carrier_ar,
            'type': 1, 'type_ar': type_ar,
            'reason': '' if valid else 'البادئة/النمط مش موجود',
            'whatsapp': 'مش متاح', 'saved_as': 'مش متاح',
            'breach': 'مش متاح'}


def breach(name, date, types, types_ar):
    return {'name': name, 'date': date, 'domain': '', 'records': 1000,
            'password_risk': 'plaintext' if 'Passwords' in types else '',
            'data_types': types, 'data_types_ar': types_ar}


def leak_email(eid, status, breaches):
    return {'id': eid, 'kind': 'email', 'status': status,
            'breaches': breaches, 'risk': '', 'source': 'XposedOrNot'}


NUM_FJ = {'domain': '+201001234567,+201112345678', 'tool': 'numbers',
          'counts': {'total': 2, 'valid': 2, 'invalid': 0},
          'numbers': [num_rec('+201001234567', 'فودافون (Vodafone)',
                              inp='01001234567'),
                      num_rec('+201112345678', 'أورانج (Orange)',
                              inp='01112345678')],
          'summary': {'total': 2, 'valid': 2, 'invalid': 0}}

LEAK_FJ = {'domain': 'me@example.com,clean@example.com', 'tool': 'leaks',
           'counts': {'total': 3, 'emails': 2, 'phones': 1, 'found': 1,
                      'breaches': 2},
           'identifiers': [
               leak_email('me@example.com', 'found', [
                   breach('Collection1', '2019-01-07',
                          ['Email addresses', 'Passwords'],
                          ['عناوين بريد إلكتروني', 'كلمات مرور']),
                   breach('SomeSite', '2021-05-01', ['Email addresses'],
                          ['عناوين بريد إلكتروني'])]),
               leak_email('clean@example.com', 'clean', []),
               {'id': '+201001234567', 'kind': 'phone',
                'status': 'unsupported', 'breaches': [], 'risk': '',
                'source': ''}],
           'summary': {'total': 3, 'found': 1, 'breaches_total': 2}}

SELF_FJ = {'domain': 'u:myname,e:self@example.com,p:+201555000111',
           'tool': 'selfreport',
           'counts': {'identifiers': 3, 'accounts': 3, 'breaches': 1},
           'usernames': [
               {'user': 'myname',
                'lines': ['OSINT sherlock GitHub: https://github.com/myname',
                          'OSINT maigret GitHub: https://www.github.com/myname/',
                          'OSINT social https://twitter.com/myname',
                          'OSINT sherlock Reddit: https://www.reddit.com/user/myname'],
                'accounts': 3,
                'by_tool': {'sherlock': 2, 'maigret': 1,
                            'socialanalyzer': 1}}],
           'identifiers': [
               leak_email('self@example.com', 'found', [
                   breach('SelfBreach', '2020-03-03', ['Usernames'],
                          ['أسماء مستخدمين'])]),
               {'id': '+201555000111', 'kind': 'phone',
                'status': 'unsupported', 'breaches': [], 'risk': '',
                'source': ''}],
           'numbers': [num_rec('+201555000111', 'اتصالات (Etisalat)')],
           'summaries': {}}


def id_finding(text):
    return {'id': 'x', 'type': 'sherlock:x', 'title': text,
            'tools': ['sherlock'], 'target': 'othername',
            'evidence': text, 'cvss': 0.0, 'severity': 'معلوماتية',
            'status': 'معلومة', 'explainer_id': None}


ID_FJ = {'domain': 'othername', 'tool': 'identity',
         'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
         'findings': [
             id_finding('OSINT sherlock GitHub: https://github.com/othername'),
             id_finding('OSINT maigret GitLab: https://gitlab.com/othername'),
             id_finding('OSINT social https://instagram.com/othername')]}

ID_PHONE_FJ = {'domain': '+201001234567', 'tool': 'identity',
               'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
               'findings': [
                   id_finding('OSINT phone country: Egypt'),
                   id_finding('OSINT phone carrier: Vodafone'),
                   id_finding('OSINT phone line type: Mobile')]}

SF = lambda tools, title, sev='معلوماتية', ev='', target='example.com': {  # noqa: E731
    'tools': tools, 'title': title, 'evidence': ev, 'target': target,
    'severity': sev}
SCAN_FJ = {'domain': 'example.com', 'tool': 'full',
           'counts': {'critical': 0, 'high': 1, 'medium': 0, 'low': 0},
           'findings': [
               SF(['recon'], 'api.example.com'),
               SF(['recon'], 'mail.example.com'),
               SF(['nmap'], '443/tcp open https nginx'),
               SF(['cmseek'], 'CMSEEK WordPress 6.4.2 via generator',
                  sev='عالية')]}


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod34', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, answered = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda *a, **k: None
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.gh = lambda *a, **k: None  # resolve_run بيستخدم run_id المحفوظ

    FILES = {}

    def fake_files(rid):
        return FILES.get(rid, {'findings': None, 'report_ar': None,
                               'explained': None, 'pdf': None,
                               'findings_json': None, 'error': 'stub'})

    def fdict(fj):
        return {'findings': 'x', 'report_ar': b'r', 'explained': None,
                'pdf': None, 'findings_json': fj, 'error': None}

    B.run_files = fake_files

    def reset():
        sent.clear(); answered.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    def mkjob(kind, target, rid, fj=None):
        j = B.new_job(OWNER, CHAT, kind, target)
        B.set_job(j, status='done', run_id=rid)
        if fj is not None:
            FILES[rid] = fdict(fj)
        return j

    # ==================================================== البارسات ==
    p = B._stg_parse_osint_line('OSINT sherlock GitHub: https://github.com/foo')
    check('v34: سطر sherlock بيتفك (موقع + رابط)', p == ('GitHub', 'https://github.com/foo'), p)
    p = B._stg_parse_osint_line('OSINT maigret GitLab: https://gitlab.com/foo')
    check('v34: سطر maigret بيتفك', p == ('GitLab', 'https://gitlab.com/foo'), p)
    p = B._stg_parse_osint_line('OSINT social https://twitter.com/foo')
    check('v34: سطر social: الموقع من مضيف الرابط', p == ('twitter.com', 'https://twitter.com/foo'), p)
    check('v34: سطور مش حسابات بتترفض (phone / مفيش حسابات / فاضي)',
          B._stg_parse_osint_line('OSINT phone country: Egypt') is None
          and B._stg_parse_osint_line('OSINT sherlock: مفيش حسابات ظاهرة') is None
          and B._stg_parse_osint_line('') is None
          and B._stg_parse_osint_line(None) is None)
    check('v34: تطبيع الروابط بيلغي تكرار www والشرطة الأخيرة وحالة المضيف',
          B._stg_norm_url('https://www.GitHub.com/foo/')
          == B._stg_norm_url('https://github.com/foo'))
    users = B._stg_accounts_from_selfreport(SELF_FJ['usernames'])
    check('v34: حسابات selfreport: GitHub المكرر من أداتين بيتحسب مرة '
          '(3 فريدة) والإجمالي المحفوظ بيعدي',
          len(users) == 1 and len(users[0]['accounts']) == 3
          and users[0]['total'] == 3,
          users and users[0]['accounts'])
    check('v34: سجلات الإيميل بتستبعد سجل الهاتف اللي في نفس القائمة',
          [r['id'] for r in B._stg_email_records(LEAK_FJ)]
          == ['me@example.com', 'clean@example.com'])
    check('v34: سجلات الهاتف من شكل numbers ومن شكل selfreport',
          len(B._stg_phone_records(NUM_FJ)) == 2
          and len(B._stg_phone_records(SELF_FJ)) == 1
          and B._stg_phone_records({}) == []
          and B._stg_phone_records({'numbers': 'x'}) == [])
    accs = B._stg_accounts_from_identity_fj(ID_FJ, 'othername')
    check('v34: حسابات identity من الشكل الموحد: 3 حسابات باسم الهدف',
          len(accs) == 1 and accs[0]['user'] == 'othername'
          and len(accs[0]['accounts']) == 3, accs)
    check('v34: حقول هاتف identity بتتجمع وسطور الحسابات مش بتدخلها',
          B._stg_phone_fields_from_identity_fj(ID_PHONE_FJ)
          == ['country: Egypt', 'carrier: Vodafone', 'line type: Mobile']
          and B._stg_phone_fields_from_identity_fj(ID_FJ) == [])

    # ====================================== سيناريو أ: كل نوع بيكسب ==
    # ترتيب الإنشاء: selfreport (الأقدم) ثم identity ثم leaks ثم
    # numbers ثم namewatch — كل مدخل لازم يكسب من أحدث تشغيلة نوعه.
    mkjob('selfreport', SELF_FJ['domain'], 9101, SELF_FJ)
    mkjob('identity', 'othername', 9102, ID_FJ)
    mkjob('leaks', LEAK_FJ['domain'], 9103, LEAK_FJ)
    mkjob('numbers', NUM_FJ['domain'], 9104, NUM_FJ)
    mkjob('namewatch', 'names:سامح مختار|Sameh Mokhtar', 9105)
    B.save_approval('example.com', OWNER)
    B.save_approval('never-scanned.com', OWNER)
    mkjob('full', 'example.com', 9106, SCAN_FJ)

    data = B.stg_collect(OWNER)
    check('v34: الهاتف بيكسب من أحدث تشغيلة numbers (مش selfreport الأقدم)',
          data['phone'] and data['phone']['source'] == 'numbers'
          and len(data['phone']['records']) == 2)
    check('v34: الإيميل بيكسب من أحدث تشغيلة leaks',
          data['email'] and data['email']['source'] == 'leaks'
          and len(data['email']['records']) == 2)
    check('v34: اسم المستخدم بيكسب من identity الأحدث من selfreport',
          data['username'] and data['username']['source'] == 'identity'
          and data['username']['users'][0]['user'] == 'othername')
    check('v34: الاسم من أحدث شغلانة namewatch — الصيغتين بالعربي واللاتيني',
          data['name'] and data['name']['names'] == ['سامح مختار', 'Sameh Mokhtar'])
    check('v34: الدومين: example.com المتفحص داخل وnever-scanned بره '
          'بس الدومينات المعتمدة متسجلة',
          data['domain'] and len(data['domain']['entries']) == 1
          and data['domain']['entries'][0]['domain'] == 'example.com'
          and data['domain']['approved'] == ['example.com', 'never-scanned.com'])

    st = B.stg_stats(data)
    check('v34: الإحصائيات: إيميل مخترق واحد واختراقان وكلمات مرور مخترقة '
          'و3 حسابات ورقمان صالحان وأخطر دومين عالية',
          st['breached_emails'] == 1 and st['breaches_total'] == 2
          and st['pw_breached'] is True and st['accounts'] == 3
          and st['phones_valid'] == 2 and st['domain_top_sev'] == 'عالية', st)
    check('v34: الحكم مع إيميل مخترق = 🔴 التسريبات',
          B.stg_verdict_line(data).startswith('🔴'))
    fixes = B.stg_top_fixes(data)
    check('v34: الإصلاحات: أولها تغيير كلمات المرور (فيه Passwords) '
          'وسقفها 3 ومدخل الاسم المفعل مش بيقترح تفعيله',
          len(fixes) == 3 and 'كلمات مرور' in fixes[0]
          and all('/namewatch' not in f for f in fixes), fixes)

    # ==================================================== التدفق ==
    reset()
    B.handle_command(CHAT, OWNER, '/stranger')
    ov = next(t for _c, t, _m in sent if 'الغريب شايف إيه؟' in t and 'الحكم العام' in t)
    ov_kb = next(m for _c, t, m in sent if 'الحكم العام' in t)
    check('v34: النظرة العامة فيها الحكم 🔴 وسطور المداخل الخمسة',
          '🔴' in ov and '📱 رقم الهاتف' in ov and '✉️ الإيميل' in ov
          and '👤 اسم المستخدم' in ov and '🔤 الاسم' in ov
          and '🌐 الدومين' in ov, ov[:200])
    check('v34: النظرة العامة فيها أهم 3 حاجات تقفلها',
          '🔒 أهم 3 حاجات تقفلها' in ov and '1. ' in ov)
    cbs = all_cbs(ov_kb)
    check('v34: أزرار الأقسام للمداخل الخمسة اللي ليها بيانات',
          all('stg:%s' % k in cbs for k in
              ('phone', 'email', 'username', 'name', 'domain')), cbs)

    reset()
    tap('stg:email')
    sec = next(t for _c, t, _m in sent if 'مدخل الإيميل' in t)
    check('v34: قسم الإيميل: الاختراقان بأسمائهم وتواريخهم وأنواع البيانات',
          'Collection1' in sec and '2019-01-07' in sec
          and 'كلمات مرور' in sec and 'SomeSite' in sec
          and 'clean@example.com' in sec and 'مش ظاهر' in sec, sec[:300])
    check('v34: مفيش تلوث متبادل: رقم الهاتف اللي في تشغيلة التسريبات '
          'مش في قسم الإيميل، واسم الاختراق مش في قسم الهاتف',
          '+201001234567' not in sec)
    reset()
    tap('stg:phone')
    secp = next(t for _c, t, _m in sent if 'مدخل رقم الهاتف' in t)
    check('v34: قسم الهاتف: الرقمان بشركاتهم وأنواع خطوطهم والحالات الصادقة',
          '+201001234567' in secp and 'فودافون' in secp
          and 'أورانج' in secp and 'فحص تسريبات الأرقام: مش متاح' in secp
          and 'Collection1' not in secp, secp[:300])
    reset()
    tap('stg:username')
    secu = next(t for _c, t, _m in sent if 'مدخل اسم المستخدم' in t)
    check('v34: قسم اسم المستخدم: حسابات othername من identity بس '
          '(مش myname بتاع selfreport الأقدم) مع تحذير الانتحال',
          'othername' in secu and 'github.com/othername' in secu
          and 'myname' not in secu and 'مش إثبات إنه بتاعك' in secu,
          secu[:300])
    reset()
    tap('stg:name')
    secn = next(t for _c, t, _m in sent if 'مدخل الاسم' in t)
    check('v34: قسم الاسم: الصيغ المسجلة + حد intel-data الصادق '
          '(مفيش أعداد ذكر مختلقة)',
          'سامح مختار' in secn and 'intel-data' in secn
          and 'مش بيقرأ البرانش' in secn, secn[:300])
    reset()
    tap('stg:domain')
    secd = next(t for _c, t, _m in sent if 'مدخل الدومين' in t)
    check('v34: قسم الدومين: نطاقات فرعية وبورت وتقنية من آخر فحص',
          'api.example.com' in secd and '443' in secd
          and 'WordPress' in secd and 'never-scanned.com' not in secd,
          secd[:300])
    reset()
    tap('stg:bogus')
    check('v34: زر stg: فاسد بيترفض برسالة', any('مش سليم' in (t or '') for _i, t in answered))
    reset()
    tap('stg:home')
    check('v34: stg:home بيرجع النظرة العامة',
          any('الحكم العام' in t for _c, t, _m in sent))

    # ============================== سيناريو ب: selfreport بيربط بتوعه ==
    OTHER = 999  # مستخدم من غير أي شغلانات — عزل كامل بين المستخدمين
    d_other = B.stg_collect(OTHER)
    check('v34: مستخدم من غير شغلانات: كل المداخل فاضية (مفيش تسريب '
          'بين المستخدمين)',
          all(d_other.get(k) is None for k in
              ('phone', 'email', 'username', 'name', 'domain')))

    # مستخدم تالت عنده selfreport بس: التلات مداخل من نفس التشغيلة
    THIRD = 777
    FILES[9201] = fdict(SELF_FJ)
    j3 = B.new_job(THIRD, CHAT, 'selfreport', SELF_FJ['domain'])
    B.set_job(j3, status='done', run_id=9201)
    d3 = B.stg_collect(THIRD)
    check('v34: selfreport لوحدها بتغذي التلات مداخل من معرّفاتها هي',
          d3['phone'] and d3['phone']['source'] == 'selfreport'
          and d3['phone']['records'][0]['e164'] == '+201555000111'
          and d3['email'] and d3['email']['records'][0]['id'] == 'self@example.com'
          and d3['username'] and d3['username']['users'][0]['user'] == 'myname')
    check('v34: ربط selfreport: إيميلها مش في قسم الهاتف ورقمها مش '
          'في قسم اسم المستخدم',
          '+201555000111' not in '\n'.join(B._stg_section_username(d3['username']))
          and 'self@example.com' not in '\n'.join(B._stg_section_phone(d3['phone']))
          and 'SelfBreach' in '\n'.join(B._stg_section_email(d3['email'])))

    # ============================ سيناريو ج: الفجوات الصادقة ==
    reset()
    B.handle_command(CHAT, OTHER, '/stranger')
    ov0 = next(t for _c, t, _m in sent if 'الحكم العام' in t)
    ov0_kb = next(m for _c, t, m in sent if 'الحكم العام' in t)
    check('v34: من غير أي بيانات: الحكم ⚪ صريح إنه مش حكم أمان',
          '⚪' in ov0 and 'مش معناه إن مفيش تعرّض' in ov0)
    check('v34: الفجوات الخمسة بأوامرها بالحرف',
          'شغّل /numbers الأول' in ov0 and 'شغّل /leaks الأول' in ov0
          and 'شغّل /identity الأول' in ov0
          and 'شغّل /namewatch الأول' in ov0
          and '/approve <دومين>' in ov0, ov0[:400])
    check('v34: من غير بيانات مفيش أزرار أقسام (غير الرئيسية)',
          not any(c.startswith('stg:') for c in all_cbs(ov0_kb)),
          all_cbs(ov0_kb))
    check('v34: إصلاحات الفراغ: اقتراح تفعيل مراقبة الاسم بس',
          B.stg_top_fixes(d_other) != []
          and any('/namewatch' in f for f in B.stg_top_fixes(d_other)))

    # ===================== سيناريو د: identity على رقم + ملف منتهي ==
    FOURTH = 444
    j4 = B.new_job(FOURTH, CHAT, 'identity', '+201001234567')
    B.set_job(j4, status='done', run_id=9202)
    FILES[9202] = fdict(ID_PHONE_FJ)
    j5 = B.new_job(FOURTH, CHAT, 'numbers', NUM_FJ['domain'])
    B.set_job(j5, status='done', run_id=9203)  # ملفاته مش متاحة (error)
    d4 = B.stg_collect(FOURTH)
    check('v34: تشغيلة numbers ملفاتها منتهية بتتخطى، والهاتف بييجي '
          'من حقول identity على الرقم',
          d4['phone'] and d4['phone']['source'] == 'identity'
          and 'carrier: Vodafone' in d4['phone']['fields'], d4['phone'])
    check('v34: identity على رقم مش بتغذي مدخل اسم المستخدم',
          d4['username'] is None)

    # ============================================ أحكام وإصلاحات ==
    wide = {'phone': None, 'email': None, 'name': None, 'domain': None,
            'username': {'job': None, 'source': 'identity',
                         'users': [{'user': 'x', 'accounts': [],
                                    'total': 12}]}}
    check('v34: الحكم مع 12 حساب وبلا تسريبات = 🟠 بصمة واسعة',
          B.stg_verdict_line(wide).startswith('🟠'))
    some = {'phone': {'job': None, 'source': 'numbers',
                      'records': [num_rec('+201001234567', 'فودافون (Vodafone)')]},
            'email': None, 'username': None, 'name': None, 'domain': None}
    check('v34: الحكم مع بيانات محدودة بس = 🟡',
          B.stg_verdict_line(some).startswith('🟡'))
    check('v34: إصلاحات البيانات المحدودة: حماية الشريحة + تفعيل '
          'مراقبة الاسم (بندين بس — مفيش بنود مختلقة)',
          len(B.stg_top_fixes(some)) == 2, B.stg_top_fixes(some))

    # ==================================================== السقف ==
    many = {'user': 'busy', 'accounts': 20,
            'lines': ['OSINT sherlock Site%d: https://site%d.example.com/busy' % (i, i)
                      for i in range(20)],
            'by_tool': {}}
    users = B._stg_accounts_from_selfreport([many])
    sec = '\n'.join(B._stg_section_username(
        {'job': None, 'source': 'selfreport', 'users': users}))
    check('v34: سقف الحسابات 15 في القسم والباقي بيتحسب في سطر',
          sec.count('https://site') == 15 and 'وكمان 5 حساب' in sec, sec[:200])

    # ==================================================== الأسلاك ==
    check('v34: الأمر في HELP وفي قائمة قسم الهوية',
          '/stranger' in B.HELP
          and any('/stranger' in str(it) for it in B.SEC_ACT['identity']))
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    # تكييف v42: قسم v42 اتحط قبل قسم v17 فبقى جوه النطاق القديم — أعدنا حدّ الشريحة لعنوان v42 (نفس تأكيد السلوك بالظبط: قسم v34 نفسه بس)
    v34_sec = src.split('«الغريب شايف إيه؟» (v34)')[1].split('«اسألني أمنياً» (v42)')[0]
    check('v34: قسم v34 مفيهوش أي وصول لشبكة أو قراءة ملفات '
          '(تركيب من بيانات موجودة بس)',
          'urlopen' not in v34_sec and 'open(' not in v34_sec
          # v74: الحظر بقى على قسم v34 نفسه — قراءة /contents/
          # دخلت bot.py شرعيًا في استرجاع اعتمادات المتابعات
          # من intel-data (B-08)، وقسم v34 نفسه لسه من غيرها.
          and '/contents/' not in v34_sec)

print()
if FAIL:
    print('FAILED: %d' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('ALL V34 TESTS PASSED')
