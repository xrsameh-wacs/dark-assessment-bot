#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v41 — «خطة تقليل بصمتي» (/plan).

طلب المالك: خطة إجراءات واحدة مرتبة بالأولوية لتقليل بصمته
العلنية، متولّدة من بياناته الفعلية اللي البوت عنده أصلًا
بس — مفيش إجراءات عامة جاهزة:
- قواعد موثّقة (FP_RULES في TESTS-V41.md) بتشتغل بس لو
  بيانات زنادها موجودة فعلًا — مختبرة في الاتجاهين (تشتغل/
  تنطفي) لكل نوع نتيجة.
- إجراءات نفس القاعدة لنفس المعرّف بتندمج (3 اختراقات كلمات
  مرور لإيميل = إجراء واحد بيذكر التلاتة).
- الترتيب: أولوية ثم ترتيب تعريف القاعدة — والسقف 10
  إجراءات والباقي بيتعدّ.
- الترويسة: عدد الإجراءات + عدد مصادر البيانات + الأهم.
- حالة الفراغ بأوامر توليد المدخلات بالحرف، وحالة «بيانات
  من غير إجراءات» بصياغة صادقة.
- عزل بين المستخدمين + حارس مصدر: قسم v41 ملوش أي اتصال
  شبكي من عنده.

العينات بنفس أشكال summarize.py/leaks_check/numbers_check
الحرفية (نفس بناة test_v34/test_v39.py).

التشغيل:  python3 tests/test_v41.py
"""
import calendar
import importlib.util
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


def ep(y, m, d):
    return calendar.timegm((y, m, d, 12, 0, 0, 0, 0, 0))


# ------------------------------------------------------- بناة العينات --
def num_rec(e164, carrier_ar, type_ar='موبايل', valid=True):
    return {'input': e164, 'e164': e164, 'valid': valid,
            'possible': True, 'country_code': 20, 'region': 'EG',
            'geo': 'Egypt', 'carrier': '', 'carrier_ar': carrier_ar,
            'type': 1, 'type_ar': type_ar, 'reason': '',
            'whatsapp': 'مش متاح', 'saved_as': 'مش متاح',
            'breach': 'مش متاح'}


def breach(name, types, types_ar, date='2020-01-01'):
    return {'name': name, 'date': date, 'domain': '', 'records': 1000,
            'password_risk': 'plaintext' if 'Passwords' in types else '',
            'data_types': types, 'data_types_ar': types_ar}


def leak_email(eid, status, breaches):
    return {'id': eid, 'kind': 'email', 'status': status,
            'breaches': breaches, 'risk': '', 'source': 'XposedOrNot'}


def finding(title, severity='متوسطة', evidence='', target='example.com',
            tools=('nuclei',), eid=None):
    return {'id': 'x', 'type': 't', 'title': title, 'tools': list(tools),
            'target': target, 'evidence': evidence, 'cvss': 0.0,
            'severity': severity, 'status': 'محتملة',
            'explainer_id': eid}


def empty_inp():
    return {'emails': [], 'users': [], 'phones': [], 'name_on': True,
            'domains': {}, 'grades': {}, 'sources': 0}


def dom_inp_b(findings, buckets):
    inp = empty_inp()
    inp['domains'] = {'example.com': {'findings': findings,
                                      'buckets': buckets,
                                      'profile': {}}}
    return inp


def rules_of(acts):
    return [a['rule'] for a in acts]


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod41', 'bot/bot.py')
    OWNER, OTHER, CHAT = 123, 999, 555
    sent, answered, edited = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.gh = lambda *a, **k: None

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
        sent.clear(); answered.clear(); edited.clear()
        B.sessions.clear()
        B._GRADE_MEMO.clear()

    def mkjob(kind, target, rid, fj=None, created=None, user=OWNER):
        j = B.new_job(user, CHAT, kind, target)
        B.set_job(j, status='done', run_id=rid)
        if created is not None:
            conn = B.db()
            conn.execute('UPDATE jobs SET created=? WHERE id=?',
                         (created, j))
            conn.commit()
            conn.close()
        if fj is not None:
            FILES[rid] = fdict(fj)
        return j

    # ------------------------------------------- قواعد التسريبات --
    inp = empty_inp()
    inp['emails'] = [leak_email('a@x.com', 'found', [
        breach('BreachOne', ['Email addresses', 'Passwords'],
               ['عناوين بريد إلكتروني', 'كلمات مرور']),
        breach('BreachTwo', ['Passwords'], ['كلمات مرور']),
        breach('BreachThree', ['Passwords', 'Usernames'],
               ['كلمات مرور', 'أسماء مستخدمين']),
        breach('PlainBreach', ['Email addresses'],
               ['عناوين بريد إلكتروني'])])]
    acts = B.fp_build_plan(inp)
    pw = [a for a in acts if a['rule'] == 'pw-breach']
    check('v41: قاعدة كلمات المرور بتشتغل وبتندمج: إجراء واحد للإيميل بيذكر اختراقاته التلاتة',
          len(pw) == 1 and pw[0]['prio'] == 1
          and all(n in pw[0]['why'] for n in ('BreachOne', 'BreachTwo', 'BreachThree'))
          and 'PlainBreach' not in pw[0]['why'])
    check('v41: إيميل اتغطى بقاعدة كلمات المرور مش بياخد إجراء مراجعة عامة',
          'breach-review' not in rules_of(acts)
          and 'breach-sensitive' not in rules_of(acts))

    inp = empty_inp()
    inp['emails'] = [leak_email('b@x.com', 'found', [
        breach('PlainBreach', ['Email addresses', 'Names'],
               ['عناوين بريد إلكتروني', 'أسماء'])])]
    acts = B.fp_build_plan(inp)
    check('v41: اختراق من غير كلمات مرور ولا أنواع حساسة → مراجعة عامة بس',
          rules_of(acts) == ['breach-review'] and acts[0]['prio'] == 2)

    inp = empty_inp()
    inp['emails'] = [leak_email('c@x.com', 'found', [
        breach('PhoneLeak', ['Email addresses', 'Phone numbers'],
               ['عناوين بريد إلكتروني', 'أرقام هواتف']),
        breach('AddrLeak', ['Physical addresses'], ['عناوين سكنية'])])]
    acts = B.fp_build_plan(inp)
    sens = [a for a in acts if a['rule'] == 'breach-sensitive']
    check('v41: قاعدة البيانات الحساسة بتشتغل وبتندمج وبتذكر الاختراقين',
          len(sens) == 1 and sens[0]['prio'] == 2
          and 'PhoneLeak' in sens[0]['why'] and 'AddrLeak' in sens[0]['why']
          and 'breach-review' not in rules_of(acts))

    inp = empty_inp()
    inp['emails'] = [leak_email('d@x.com', 'clean', []),
                     leak_email('e@x.com', 'error', [])]
    check('v41: إيميل نضيف/فحصه فشل → مفيش أي إجراء تسريبات',
          B.fp_build_plan(inp) == [])

    # --------------------------------------------- قواعد الحسابات --
    inp = empty_inp()
    inp['users'] = [{'user': 'u1', 'accounts': [], 'total': 12}]
    acts = B.fp_build_plan(inp)
    check('v41: 10+ حساب علني → إجراء البصمة الواسعة (أولوية 2) ومفيش إجراء الخفيفة',
          rules_of(acts) == ['accounts-many'] and acts[0]['prio'] == 2
          and '12' in acts[0]['title'])
    inp = empty_inp()
    inp['users'] = [{'user': 'u1', 'accounts': [], 'total': 3}]
    acts = B.fp_build_plan(inp)
    check('v41: 1–9 حسابات → إجراء المراجعة الخفيفة (أولوية 3)',
          rules_of(acts) == ['accounts-few'] and acts[0]['prio'] == 3)
    check('v41: صفر حسابات → مفيش إجراء حسابات',
          B.fp_build_plan(empty_inp()) == [])

    # ------------------------------------------------ قواعد الموقع --
    sec_f = finding('ملف .env مكشوف للعامة', 'حرجة',
                    evidence='GET /.env → 200')
    acts = B.fp_build_plan(dom_inp_b([sec_f], {'secrets': [sec_f]}))
    check('v41: فئة الأسرار → إجراء أسرار (أولوية 1) ومفيش إجراء حرجة منفصل لنفس النتيجة',
          rules_of(acts) == ['site-secrets'] and acts[0]['prio'] == 1)
    crit_f = finding('ثغرة تنفيذ أوامر عن بُعد', 'حرجة')
    acts = B.fp_build_plan(dom_inp_b([crit_f], {}))
    check('v41: نتيجة حرجة بره الأسرار → إجراء النتائج الحرجة (أولوية 1)',
          rules_of(acts) == ['site-critical']
          and 'ثغرة تنفيذ أوامر' in acts[0]['why'])
    both = B.fp_build_plan(dom_inp_b([sec_f, crit_f], {'secrets': [sec_f]}))
    check('v41: أسرار + حرجة مستقلة → الإجراءين، الأسرار قبل الحرجة',
          rules_of(both) == ['site-secrets', 'site-critical'])
    low_f = finding('ملاحظة بسيطة', 'منخفضة')
    check('v41: نتائج منخفضة بس → مفيش إجراءات موقع',
          B.fp_build_plan(dom_inp_b([low_f], {})) == [])
    tls_f = finding('بروتوكول TLS 1.0 مفعّل', 'متوسطة')
    mail_f = finding('سجل SPF مش موجود', 'متوسطة')
    out_f = finding('مكوّن فيه CVE-2021-44228', 'عالية')
    hdr_f = finding('ترويسة Content-Security-Policy ناقصة', 'منخفضة')
    acts = B.fp_build_plan(dom_inp_b(
        [tls_f, mail_f, out_f, hdr_f],
        {'tls': [tls_f], 'mail': [mail_f], 'outdated': [out_f],
         'headers': [hdr_f]}))
    check('v41: فئات الموقع الأربع بتشتغل بترتيب القواعد (قديم ثم تشفير ثم بريد ثم ترويسات)',
          rules_of(acts) == ['site-outdated', 'site-tls', 'site-mail',
                             'site-headers'],
          rules_of(acts))
    check('v41: أولويات فئات الموقع: قديم/تشفير/بريد = 2 والترويسات = 3',
          [a['prio'] for a in acts] == [2, 2, 2, 3])
    check('v41: فئات فاضية → إجراءات موقعها منطفية',
          B.fp_build_plan(dom_inp_b([low_f], {'tls': [], 'mail': []})) == [])

    # ------------------------------------- الدرجة والأرقام والاسم --
    inp = empty_inp()
    inp['grades'] = {'example.com': {'grade': 'F', 'score': 22,
                                     'partial': False, 'ts': 0}}
    acts = B.fp_build_plan(inp)
    check('v41: درجة F طازة → إجراء رفع الدرجة بيذكر الدرجة والنقاط',
          rules_of(acts) == ['grade-low'] and 'F' in acts[0]['title']
          and '22' in acts[0]['title'])
    inp = empty_inp()
    inp['grades'] = {'example.com': {'grade': 'B', 'score': 84,
                                     'partial': False, 'ts': 0}}
    check('v41: درجة B → مفيش إجراء درجة', B.fp_build_plan(inp) == [])
    inp = empty_inp()
    inp['phones'] = [num_rec('+201001234567', 'فودافون (Vodafone)')]
    acts = B.fp_build_plan(inp)
    check('v41: رقم صالح → إجراء حماية الشريحة (أولوية 3)',
          rules_of(acts) == ['phone-hygiene'] and acts[0]['prio'] == 3)
    inp = empty_inp()
    inp['name_on'] = False
    acts = B.fp_build_plan(inp)
    check('v41: متابعة الاسم مش مفعّلة → إجراء تفعيلها',
          rules_of(acts) == ['namewatch-off'])
    inp = empty_inp()  # name_on=True في empty_inp
    check('v41: متابعة الاسم مفعّلة + مفيش بيانات تانية → خطة فاضية',
          B.fp_build_plan(inp) == [])

    # ---------------------------------------------------- الترتيب --
    inp = empty_inp()
    inp['name_on'] = False
    inp['phones'] = [num_rec('+201001234567', 'فودافون (Vodafone)')]
    inp['users'] = [{'user': 'u1', 'accounts': [], 'total': 15}]
    inp['emails'] = [leak_email('z@x.com', 'found', [
        breach('PwLeak', ['Passwords'], ['كلمات مرور'])])]
    inp['domains'] = {'example.com': {
        'findings': [sec_f], 'buckets': {'secrets': [sec_f]},
        'profile': {}}}
    acts = B.fp_build_plan(inp)
    check('v41: الترتيب العام: أولوية 1 (كلمات مرور ثم أسرار موقع) قبل 2 قبل 3',
          rules_of(acts) == ['pw-breach', 'site-secrets', 'accounts-many',
                             'phone-hygiene', 'namewatch-off'],
          rules_of(acts))
    check('v41: كل إجراء شايل عنوانًا وليه وجهدًا من القيم الموثّقة',
          all(a['title'] and a['why']
              and a['effort'] in (B.FP_EFFORT_QUICK, B.FP_EFFORT_SIT)
              for a in acts))

    # ------------------------------------------------ حالة الفراغ --
    reset()
    B.start_plan(CHAT, OWNER)
    empty_txt = '\n'.join(t for _c, t, _m in sent)
    check('v41: مفيش بيانات → رسالة فراغ فيها أوامر توليد المدخلات الخمسة',
          all(x in empty_txt for x in ('/leaks', '/selfreport', '/identity',
                                       '/numbers', '/fullscan'))
          and 'لسه معنديش بيانات أبني منها خطة' in empty_txt)

    # --------------------------------------- بيانات من غير إجراءات --
    reset()
    mkjob('namewatch', 'names:Sameh|سامح', 7001, created=ep(2024, 1, 1))
    B.start_plan(CHAT, OWNER)
    nodata_txt = '\n'.join(t for _c, t, _m in sent)
    check('v41: متابعة اسم مفعّلة بس → «مفيش إجراءات بتتفرض» مش رسالة الفراغ',
          'مفيش إجراءات بتتفرض' in nodata_txt
          and 'لسه معنديش بيانات' not in nodata_txt)

    # ------------------------------------------------ سيناريو كامل --
    LEAK_FJ = {'domain': 'me@example.com', 'tool': 'leaks',
               'identifiers': [
                   leak_email('me@example.com', 'found', [
                       breach('Collection1', ['Email addresses', 'Passwords'],
                              ['عناوين بريد إلكتروني', 'كلمات مرور'],
                              '2019-01-07'),
                       breach('SomeSite', ['Email addresses'],
                              ['عناوين بريد إلكتروني'], '2021-05-01')]),
                   {'id': '+201001234567', 'kind': 'phone',
                    'status': 'unsupported', 'breaches': [], 'risk': '',
                    'source': ''}],
               'summary': {'total': 1, 'found': 1, 'breaches_total': 2}}
    SELF_FJ = {'domain': 'u:myname,e:self@example.com,p:+201555000111',
               'tool': 'selfreport',
               'usernames': [
                   {'user': 'myname',
                    'lines': ['OSINT sherlock GitHub: https://github.com/myname',
                              'OSINT social https://twitter.com/myname'],
                    'accounts': 2,
                    'by_tool': {'sherlock': 1, 'socialanalyzer': 1}}],
               'identifiers': [
                   leak_email('self@example.com', 'found', [
                       breach('SelfBreach', ['Usernames'],
                              ['أسماء مستخدمين'], '2020-03-03')])],
               'numbers': [num_rec('+201555000111', 'اتصالات (Etisalat)')],
               'summaries': {}}
    SCAN_FJ = {'domain': 'example.com', 'tool': 'full',
               'findings': [
                   finding('ملف .env مكشوف للعامة', 'حرجة',
                           evidence='GET /.env → 200'),
                   finding('بروتوكول TLS 1.0 مفعّل', 'متوسطة'),
                   finding('سجل SPF مش موجود', 'متوسطة'),
                   finding('ترويسة Content-Security-Policy ناقصة',
                           'منخفضة')]}
    reset()
    # ترتيب الإنشاء مقصود: تشغيلة التسريبات أحدث من البصمة —
    # مدخل الإيميل في stg_collect بيكسبه أحدث تشغيلة فيها
    # سجلات إيميل (قاعدة v34)، فإجراءات الإيميل هتيجي من
    # me@example.com، والحسابات والأرقام من البصمة.
    mkjob('selfreport', 'u:myname,e:self@example.com,p:+201555000111',
          7101, fj=SELF_FJ, created=ep(2024, 2, 1))
    mkjob('leaks', 'me@example.com', 7102, fj=LEAK_FJ,
          created=ep(2024, 3, 1))
    B.save_approval('example.com', OWNER)
    mkjob('full', 'example.com', 7103, fj=SCAN_FJ,
          created=ep(2024, 4, 1))

    inp = B.fp_collect(OWNER)
    # ملحوظة: شغلانة namewatch من سيناريو «بيانات من غير
    # إجراءات» لسه في نفس قاعدة الاختبار — فالاسم مفعّل
    # فعلًا هنا وبيتحسب مصدر بيانات خامس.
    check('v41: التجميع: مصادر البيانات 5 (إيميل/حسابات/أرقام/دومين/اسم مفعّل)',
          inp['sources'] == 5 and inp['name_on']
          and 'example.com' in inp['domains'], inp['sources'])
    acts = B.fp_build_plan(inp)
    check('v41: سيناريو كامل: القواعد المتوقعة بالترتيب',
          rules_of(acts) == ['pw-breach', 'site-secrets',
                             'site-tls', 'site-mail', 'accounts-few',
                             'site-headers', 'phone-hygiene'],
          rules_of(acts))
    check('v41: سجل الهاتف جوه تشغيلة التسريبات مش بيولّد إجراء إيميل وهمي',
          all('201001234567' not in a['title'] for a in acts
              if a['rule'].startswith('breach')))

    reset()
    B.start_plan(CHAT, OWNER)
    plan_txt = '\n'.join(t for _c, t, _m in sent)
    first = B.fp_build_plan(B.fp_collect(OWNER))[0]
    check('v41: الترويسة: عدد الإجراءات ومصادر البيانات والأهم = أول إجراء',
          ('الإجراءات: %d' % len(acts)) in plan_txt
          and 'من 5 مصدر بيانات' in plan_txt
          and ('🚨 الأهم دلوقتي: %s' % first['title']) in plan_txt)
    check('v41: العرض: عناوين الأولويات التلاتة وعلامات ☐ والأسباب والجهد',
          all(x in plan_txt for x in ('🔴 أولوية أولى', '🟠 أولوية تانية',
                                      '🟡 أولوية تالتة', '☐ 1.',
                                      'ليه؟', 'الجهد:')))
    check('v41: أسماء المصادر الحقيقية في الإجراءات (اختراق ودومين وإيميل)',
          all(x in plan_txt for x in ('Collection1', 'example.com',
                                      'me@example.com')))
    check('v41: تذييل التجديد: الخطة بتتولّد من أحدث بيانات كل مرة',
          'بتتولّد من أحدث بيانات عندي كل مرة تفتحها' in plan_txt)

    # ------------------------------------------------------- السقف --
    many = [leak_email('u%02d@x.com' % i, 'found', [
        breach('Leak%d' % i, ['Passwords'], ['كلمات مرور'])])
        for i in range(12)]
    MANY_FJ = {'domain': 'x', 'tool': 'leaks', 'identifiers': many,
               'summary': {}}
    reset()
    mkjob('leaks', 'many', 7201, fj=MANY_FJ, created=ep(2024, 5, 1))
    B.start_plan(CHAT, OWNER)
    cap_txt = '\n'.join(t for _c, t, _m in sent)
    check('v41: السقف: 18 إجراء إجمالًا (12 كلمات مرور + بصمة/أرقام/موقع) = بيعرض 10 والباقي 8 بيتعدّ',
          'الإجراءات: 18' in cap_txt and 'بيعرض أول 10 بس والباقي 8' in cap_txt
          and '☐ 10.' in cap_txt and '☐ 11.' not in cap_txt,
          [l for l in cap_txt.splitlines() if 'الإجراءات' in l])

    # ------------------------------------------- الدرجة الطازة/القديمة --
    reset()
    B._GRADE_MEMO['example.com'] = {'grade': 'F', 'score': 22,
                                    'partial': False,
                                    'ts': int(time.time())}
    inp = B.fp_collect(OWNER)
    check('v41: درجة طازة في الذاكرة بتدخل التجميع وبتولّد إجراءها',
          inp['grades'].get('example.com', {}).get('grade') == 'F'
          and 'grade-low' in rules_of(B.fp_build_plan(inp)))
    B._GRADE_MEMO['example.com'] = {'grade': 'F', 'score': 22,
                                    'partial': False,
                                    'ts': int(time.time()) - 90000}
    inp = B.fp_collect(OWNER)
    check('v41: درجة قديمة (بره حداثة v27) بتتخطى بصمت',
          'example.com' not in inp['grades']
          and 'grade-low' not in rules_of(B.fp_build_plan(inp)))

    # ------------------------------------------------- عزل المستخدم --
    reset()
    other_inp = B.fp_collect(OTHER)
    check('v41: عزل: مستخدم تاني خطته فاضية رغم بيانات المالك',
          other_inp['sources'] == 0
          and not [a for a in B.fp_build_plan(other_inp)
                   if a['rule'] != 'namewatch-off'])
    B.start_plan(CHAT, OTHER)
    other_txt = '\n'.join(t for _c, t, _m in sent)
    check('v41: عزل: رسالة مستخدم تاني مفيهاش أي بيانات مالك',
          'Collection1' not in other_txt and 'me@example.com' not in other_txt)

    # ----------------------------------------------------- التوصيل --
    check('v41: التوصيل: /plan في HELP وفي بطاقات قسم التقارير وفي نص القسم',
          '/plan — خطة تقليل بصمتي' in B.HELP
          and ('🎯 خطة تقليل بصمتي', ('cmd', '/plan')) in B.SEC_ACT['reports']
          and '«خطة تقليل بصمتي» هنا' in B.SEC_TEXT['reports'])
    reset()
    B.handle_command(CHAT, OWNER, '/plan')
    cmd_txt = '\n'.join(t for _c, t, _m in sent)
    check('v41: التوصيل: أمر /plan من الرسائل بيولّد الخطة',
          'خطة تقليل بصمتي' in cmd_txt)

    # ------------------------------------------------ حارس المصدر --
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    # تكييف v42: قسم v42 اتحط قبل قسم v17 فبقى جوه النطاق القديم — أعدنا حدّ الشريحة لعنوان v42 (نفس تأكيد السلوك بالظبط: قسم v41 نفسه بس)
    v41 = src.split('«خطة تقليل بصمتي» (v41)')[1].split('«اسألني أمنياً» (v42)')[0]
    check('v41: حارس مصدر: قسم v41 ملوش أي اتصال شبكي من عنده',
          'urlopen' not in v41 and 'urllib' not in v41
          and 'socket' not in v41 and 'requests.' not in v41)

print()
if FAIL:
    print('نتيجة v41: ❌ %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('نتيجة v41: ✅ كل الاختبارات عدّت')
