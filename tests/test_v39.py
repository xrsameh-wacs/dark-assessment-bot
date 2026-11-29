#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v39 — «أرشيف ظهوري» (/timeline).

طلب المالك: خط زمني واحد من الأقدم للأحدث لتعرّضه العلني،
بيتركّب من بيانات البوت الموجودة أصلًا بس — مفيش جمع جديد
ومفيش فحص جديد:
- أحداث اختراق 🚨 من سجلات leaks/selfreport — بتاريخ كشف
  الاختراق الحقيقي اللي السجل شايله (xposed_date).
- أحداث حسابات 👤 وأرقام 📱 من artifacts identity/
  selfreport/numbers — بتاريخ أول تشغيلة شافتهم (من جدول
  الشغلانات)، وبتتصاغ «البوت شافه/فحصه أول مرة» بالحرف.
- أحداث فحص موقع 🌐 من جدول الشغلانات — أول فحص لكل دومين.

قواعد الصدق المختبرة هنا:
- اختراق من غير تاريخ كشف موثّق بيُستبعد وبيتعدّ في
  التذييل — ومش بيظهر في الأرشيف أبدًا.
- ممنوع أي صياغة «أول ظهور حقيقي/تاريخ إنشاء» لأحداث
  تاريخ التشغيلة (فحص حراس صياغة صريح تحت).
- مفيش تلوث متبادل بين المعرّفات (قاعدة ربط v34).

العينات بنفس أشكال summarize.py/leaks_check/numbers_check
الحرفية (نفس بناة test_v34.py).

التشغيل:  python3 tests/test_v39.py
"""
import calendar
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


def ep(y, m, d):
    """طابع زمني لمنتصف نهار UTC — تاريخ localtime ثابت."""
    return calendar.timegm((y, m, d, 12, 0, 0, 0, 0, 0))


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


# تشغيلة تسريبات: اختراقان مؤرخان + اختراق من غير تاريخ كشف
# (شكل سجلات مسار XposedOrNot الاحتياطي — التاريخ فاضي).
LEAK_FJ = {'domain': 'me@example.com', 'tool': 'leaks',
           'counts': {'total': 1, 'emails': 1, 'phones': 0, 'found': 1,
                      'breaches': 3},
           'identifiers': [
               leak_email('me@example.com', 'found', [
                   breach('Collection1', '2019-01-07',
                          ['Email addresses', 'Passwords'],
                          ['عناوين بريد إلكتروني', 'كلمات مرور']),
                   breach('SomeSite', '2021-05-01', ['Email addresses'],
                          ['عناوين بريد إلكتروني']),
                   breach('NoDateBreach', '', ['Email addresses'],
                          ['عناوين بريد إلكتروني'])]),
               {'id': '+201001234567', 'kind': 'phone',
                'status': 'unsupported', 'breaches': [], 'risk': '',
                'source': ''}],
           'summary': {'total': 1, 'found': 1, 'breaches_total': 3}}

# تشغيلة تسريبات تانية أحدث: نفس Collection1 (إلغاء تكرار) +
# نفس الاختراق غير المؤرخ (بيتعدّ مرة واحدة في التذييل).
LEAK2_FJ = {'domain': 'me@example.com', 'tool': 'leaks',
            'counts': {'total': 1, 'emails': 1, 'phones': 0, 'found': 1,
                       'breaches': 2},
            'identifiers': [
                leak_email('me@example.com', 'found', [
                    breach('Collection1', '2019-01-07',
                           ['Email addresses', 'Passwords'],
                           ['عناوين بريد إلكتروني', 'كلمات مرور']),
                    breach('NoDateBreach', '', ['Email addresses'],
                           ['عناوين بريد إلكتروني'])])],
            'summary': {'total': 1, 'found': 1, 'breaches_total': 2}}

SELF_FJ = {'domain': 'u:myname,e:self@example.com,p:+201555000111',
           'tool': 'selfreport',
           'counts': {'identifiers': 2, 'accounts': 3, 'breaches': 1},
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
            'tools': ['sherlock'], 'target': 'myname',
            'evidence': text, 'cvss': 0.0, 'severity': 'معلوماتية',
            'status': 'معلومة', 'explainer_id': None}


# تشغيلة هوية أحدث من البصمة: GitHub (تكرار — الأقدم يكسب) + GitLab.
ID_FJ = {'domain': 'myname', 'tool': 'identity',
         'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
         'findings': [
             id_finding('OSINT sherlock GitHub: https://github.com/myname'),
             id_finding('OSINT maigret GitLab: https://gitlab.com/myname')]}

NUM_FJ = {'domain': '+201001234567,+201112345678,+209999999999',
          'tool': 'numbers',
          'counts': {'total': 3, 'valid': 2, 'invalid': 1},
          'numbers': [num_rec('+201001234567', 'فودافون (Vodafone)',
                              inp='01001234567'),
                      num_rec('+201112345678', 'أورانج (Orange)',
                              inp='01112345678'),
                      num_rec('+209999999999', '', valid=False,
                              inp='09999999999')],
          'summary': {'total': 3, 'valid': 2, 'invalid': 1}}


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod39', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, answered, edited = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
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
        sent.clear(); answered.clear(); edited.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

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

    # ------------------------------------------------ تحليل التواريخ --
    check('v39: تاريخ كامل بيتحلل', B._tl_parse_date('2019-01-07') == (2019, 1, 7))
    check('v39: تاريخ بصيغة datetime بيتاخد جزء التاريخ',
          B._tl_parse_date('2021-05-01T10:20:30Z') == (2021, 5, 1))
    check('v39: دقة شهر (يوم 0)', B._tl_parse_date('2020-03') == (2020, 3, 0))
    check('v39: دقة سنة (شهر ويوم 0)', B._tl_parse_date('2018') == (2018, 0, 0))
    check('v39: فاضي/كلام/شهر 13/يوم 32 = من غير تاريخ',
          B._tl_parse_date('') is None and B._tl_parse_date(None) is None
          and B._tl_parse_date('مش تاريخ') is None
          and B._tl_parse_date('2021-13-01') is None
          and B._tl_parse_date('2021-05-32') is None
          and B._tl_parse_date('07-01-2019') is None)
    check('v39: تنسيق التاريخ حسب الدقة',
          B._tl_fmt_date((2019, 1, 7)) == '2019-01-07'
          and B._tl_fmt_date((2020, 3, 0)) == '2020-03'
          and B._tl_fmt_date((2018, 0, 0)) == '2018')

    # ------------------------------------------------ حالة الفراغ --
    reset()
    B.start_timeline(CHAT, OWNER)
    empty_txt = '\n'.join(t for _c, t, _m in sent)
    check('v39: أرشيف فاضي → رسالة صدق فيها الأوامر الخمسة المولّدة للبيانات',
          all(x in empty_txt for x in ('/leaks', '/identity', '/selfreport',
                                       '/numbers', '/namewatch'))
          and 'لسه معنديش أي حدث مؤرخ' in empty_txt)
    check('v39: أرشيف فاضي → مفيش أزرار صفحات',
          all('tl:' not in cb for _c, _t, m in sent for cb in all_cbs(m)))

    # ------------------------------------------------ بناء السيناريو --
    mkjob('full', 'example.com', 9001, created=ep(2024, 5, 5))       # فحص أحدث
    mkjob('full', 'example.com', 9002, created=ep(2023, 1, 20))      # أول فحص
    mkjob('lookalike', 'example.com', 9003, created=ep(2022, 1, 1))  # متابعة — مش فحص موقع
    mkjob('code', 'owner/repo', 9004, created=ep(2022, 6, 1))        # مش فحص موقع
    mkjob('leaks', 'me@example.com', 9005, fj=LEAK_FJ, created=ep(2024, 3, 1))
    mkjob('leaks', 'me@example.com', 9006, fj=LEAK2_FJ, created=ep(2024, 4, 1))
    mkjob('selfreport', 'u:myname,e:self@example.com,p:+201555000111',
          9007, fj=SELF_FJ, created=ep(2023, 6, 15))
    mkjob('identity', 'myname', 9008, fj=ID_FJ, created=ep(2024, 1, 10))
    mkjob('numbers', '+201001234567', 9009, fj=NUM_FJ, created=ep(2024, 2, 1))

    events, undated = B.tl_collect(OWNER)
    by_kind = {}
    for e in events:
        by_kind.setdefault(e['kind'], []).append(e)

    check('v39: إجمالي الأحداث 11 (3 اختراق + 4 حساب + 3 رقم + 1 فحص موقع)',
          len(events) == 11, len(events))
    check('v39: أحداث الاختراق بتاريخ كشفها الحقيقي ومرتّبة',
          [B._tl_fmt_date(e['date']) for e in by_kind.get('breach', [])]
          == ['2019-01-07', '2020-03-03', '2021-05-01'])
    check('v39: الاختراق غير المؤرخ مستبعد ومتعدّ مرة واحدة رغم تكراره',
          undated == 1
          and all('NoDateBreach' not in e['text'] for e in events))
    check('v39: نفس الاختراق في تشغيلتين = حدث واحد (إلغاء تكرار)',
          len([e for e in events if 'Collection1' in e['text']]) == 1)
    check('v39: حدث فحص الموقع واحد لكل دومين وبأول تاريخ فحص',
          len(by_kind.get('scan', [])) == 1
          and B._tl_fmt_date(by_kind['scan'][0]['date']) == '2023-01-20')
    check('v39: شغلانات lookalike/code مش بتولّد أحداث فحص موقع',
          all('owner/repo' not in e['text'] for e in events)
          and len(by_kind.get('scan', [])) == 1)
    gh = [e for e in events if 'github.com/myname' in e['text']]
    check('v39: حساب ظهر في تشغيلتين بياخد أقدم تاريخ (أول مرة البوت شافه)',
          len(gh) == 1 and B._tl_fmt_date(gh[0]['date']) == '2023-06-15')
    check('v39: حسابات البصمة والهوية كلها موجودة (GitHub/Twitter/Reddit/GitLab)',
          len(by_kind.get('account', [])) == 4
          and any('gitlab.com/myname' in e['text']
                  and B._tl_fmt_date(e['date']) == '2024-01-10'
                  for e in by_kind['account']))
    check('v39: الرقم غير الصالح مش حدث، والأرقام الصالحة بتاريخ أول فحص',
          len(by_kind.get('number', [])) == 3
          and all('+209999999999' not in e['text'] for e in events)
          and any('+201555000111' in e['text']
                  and B._tl_fmt_date(e['date']) == '2023-06-15'
                  for e in by_kind['number']))
    check('v39: الترتيب العام من الأقدم للأحدث وأول حدث هو أقدم اختراق',
          [e['date'] for e in events] == sorted(e['date'] for e in events)
          and 'Collection1' in events[0]['text']
          and B._tl_fmt_date(events[0]['date']) == '2019-01-07')

    # --------------------------------------------- التلوث المتبادل --
    check('v39: سجل الهاتف جوه تشغيلة التسريبات مش بيولّد حدث إيميل/اختراق',
          all('+201001234567' not in e['text'] or e['kind'] == 'number'
              for e in events)
          and all('unsupported' not in e['text'] for e in events))
    check('v39: كل اختراق منسوب لإيميله هو بس (مفيش نسب متبادل)',
          all(('me@example.com' in e['text']) == ('Collection1' in e['text']
              or 'SomeSite' in e['text'])
              for e in by_kind.get('breach', []))
          and all('self@example.com' in e['text']
                  for e in by_kind['breach'] if 'SelfBreach' in e['text']))

    # ------------------------------------------------ حراس الصياغة --
    FORBIDDEN = ('ظهر لأول مرة', 'أول ظهور', 'اتفتح الحساب', 'أُنشئ',
                 'اتعمل الحساب', 'تاريخ إنشاء الحساب هو')
    check('v39: أحداث الحسابات بصياغة «البوت شافه أول مرة» + نفي تاريخ الإنشاء',
          all('البوت شافه أول مرة' in e['text']
              and 'مش تاريخ إنشاء الحساب' in e['text']
              for e in by_kind.get('account', [])))
    check('v39: أحداث الأرقام وفحوص المواقع بصياغة «البوت فحصه أول مرة»',
          all('البوت فحصه أول مرة' in e['text']
              for e in by_kind.get('number', []) + by_kind.get('scan', [])))
    check('v39: ممنوع أي صياغة أول ظهور حقيقي في أي حدث',
          all(not any(f in e['text'] for f in FORBIDDEN) for e in events))
    check('v39: أحداث الاختراق مصاغة بتاريخ الكشف عند المصدر وأنواع البيانات بس',
          all('تاريخ كشف الاختراق عند المصدر' in e['text']
              for e in by_kind.get('breach', []))
          and any('كلمات مرور' in e['text'] for e in by_kind['breach']))

    # ------------------------------------------------ الترويسة --
    summ = '\n'.join(B._tl_summary_lines(events, undated))
    check('v39: الترويسة فيها الإجمالي وأقدم حدث وأقدم اختراق',
          'إجمالي الأحداث المؤرخة: 11' in summ
          and 'أقدم حدث في الأرشيف: 2019-01-07' in summ
          and 'أقدم اختراق معروف' in summ and 'Collection1' in summ)
    check('v39: الترويسة فيها تذييل غير المؤرخ وحد intel-data/الذِكر',
          'نتيجة من غير تاريخ موثّق' in summ
          and 'intel-data' in summ and '/namewatch' in summ)
    summ0 = '\n'.join(B._tl_summary_lines(events, 0))
    check('v39: مفيش تذييل غير مؤرخ لما العدد صفر',
          'من غير تاريخ موثّق فمظهرتش' not in summ0)

    # ------------------------------------------------ التجميع بالسنة --
    plines = B._tl_page_lines(events, 1)
    check('v39: ترويسات السنين بتظهر وبتتغير مع الأحداث',
          plines[0] == '📅 2019' and '📅 2020' in plines
          and '📅 2021' in plines and '📅 2023' in plines
          and '📅 2024' in plines)
    check('v39: سطر الحدث بيبدأ بتاريخه المنسّق',
          all(l.startswith('• ') for l in plines if not l.startswith('📅'))
          and any(l.startswith('• 2019-01-07 🚨') for l in plines))

    # ------------------------------------------------ التصفح --
    many = [{'date': (2018 + i // 12, i % 12 + 1, 15), 'kind': 'breach',
             'text': '🚨 حدث تجريبي %d' % i} for i in range(30)]
    t1, kb1 = B._tl_render(many, 0, 1)
    t2, kb2 = B._tl_render(many, 0, 2)
    t3, kb3 = B._tl_render(many, 0, 3)
    cbs1, cbs2, cbs3 = all_cbs({'inline_keyboard': kb1}), \
        all_cbs({'inline_keyboard': kb2}), all_cbs({'inline_keyboard': kb3})
    check('v39: 30 حدث = 3 صفحات (12/12/6) والتنقّل رايح جاي',
          'صفحة 1 من 3' in t1 and 'tl:2' in cbs1 and 'tl:1' not in cbs1
          and 'صفحة 2 من 3' in t2 and 'tl:1' in cbs2 and 'tl:3' in cbs2
          and 'صفحة 3 من 3' in t3 and 'tl:2' in cbs3 and 'tl:4' not in cbs3)
    check('v39: الترويسة في الصفحة الأولى بس والتذييل في الأخيرة بس',
          'إجمالي الأحداث المؤرخة: 30' in t1
          and 'إجمالي الأحداث المؤرخة' not in t2
          and 'نهاية الأرشيف' in t3 and 'نهاية الأرشيف' not in t1)
    check('v39: صفحة بره المدى بتتثبت على آخر صفحة',
          'صفحة 3 من 3' in B._tl_render(many, 0, 99)[0])

    # --------------------------------------------- التدفق الكامل --
    reset()
    B.start_timeline(CHAT, OWNER)
    full = '\n'.join(t for _c, t, _m in sent)
    check('v39: /timeline بيبعت الأرشيف بالترويسة وأول الأحداث',
          'أرشيف ظهوري' in full and 'إجمالي الأحداث المؤرخة: 11' in full
          and 'Collection1' in full and '📅 2019' in full)
    check('v39: 11 حدث = صفحة واحدة من غير أزرار tl:',
          all('tl:' not in cb for _c, _t, m in sent for cb in all_cbs(m)))
    reset()
    tap('tl:1')
    check('v39: دوسة tl:1 بتعيد تركيب الصفحة وبتعدّل الرسالة',
          len(edited) == 1 and 'أرشيف ظهوري' in edited[0][2])
    reset()
    tap('tl:x')
    check('v39: زرار tl: فاسد بيترفض برسالة',
          any('مش سليم' in (t or '') for _i, t in answered)
          and not edited and not sent)

    # ------------------------------------------------ عزل المستخدمين --
    ev2, un2 = B.tl_collect(999)
    check('v39: عزل المستخدمين — مستخدم تاني أرشيفه فاضي',
          ev2 == [] and un2 == 0)

    # ------------------------------------------------ الأسلاك --
    check('v39: /timeline موجود في نص المساعدة', '/timeline' in B.HELP)
    rep_items = B.SEC_ACT['reports']
    check('v39: بطاقة «🗓️ أرشيف ظهوري» في قسم التقارير وبتشاور على /timeline',
          any(lbl == '🗓️ أرشيف ظهوري' and kind == 'cmd' and val == '/timeline'
              for lbl, (kind, val) in rep_items))
    check('v39: نص قسم التقارير بيذكر «أرشيف ظهوري»',
          'أرشيف ظهوري' in B.SEC_TEXT['reports'])
    reset()
    B.handle_command(CHAT, OWNER, '/timeline')
    check('v39: الأمر /timeline من المعالج بيبعت الأرشيف',
          any('أرشيف ظهوري' in t for _c, t, _m in sent))

    # --------------------------------------------- فحص مصدر سلبي --
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    # تكييف v42: قسم v42 اتحط قبل قسم v17 فبقى جوه النطاق القديم — أعدنا حدّ الشريحة لعنوان v42 (نفس تأكيد السلوك بالظبط: قسم v39 نفسه بس)
    v39_slice = src.split('«أرشيف ظهوري» (v39)')[1].split('«اسألني أمنياً» (v42)')[0]
    check('v39: قسم v39 مفيهوش أي وصول شبكة/Contents API مباشر (تركيب محلي بس)',
          'gh(' not in v39_slice and 'urlopen' not in v39_slice
          and '/contents' not in v39_slice)

    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1 if FAIL else 0)
