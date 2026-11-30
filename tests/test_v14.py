#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v14 — وضع «بصمتي الرقمية» (selfreport): تقرير موحّد واحد
لمعرّفات المالك مخلوطة (أسماء مستخدمين + إيميلات + أرقام).

طلب المالك (2026-11-29): تشغيلة واحدة يدخل فيها معرّفاته كلها مع
بعض ويرجع له تقرير تعرّض موحّد واحد — بدل 3 أوضاع منفصلة.

التصميم المُختبَر هنا:
- البوت بيصنّف كل سطر بنفس مدققات الأوضاع الأصلية (EMAIL_RE /
  _normalize_eg_token / PHONE_RE / USERNAME_RE — إعادة استخدام مش
  تكرار)، وبيبني هدفًا قانونيًا بأنواع مسبوقة u:/e:/p: — والصيغة
  القانونية نفسها إدخال مقبول (إعادة فحص).
- الحدود: أسماء ≤5، إيميلات ≤10، أرقام ≤10 — تجاوز أي نوع بيرفض
  التشغيلة كلها برسالة واضحة.
- إقرار ملكية واحد للوضع كله (مفتاح 'selfreport') قبل أول تشغيل.
- الـ workflow: وظيفة selfreport مخصصة بتشغّل نفس المجمّعات
  (sherlock/maigret/socialanalyzer + leaks_check + numbers_check +
  phoneinfoga) في out/ واحد، ووظيفة scan العامة بتستبعدها.
- التلخيص: main_selfreport بيبني قسم «النظرة العامة» الموحّد على
  رأس report_ar/explained/الملخص، وأقسام الأنواع الغايبة بتتميّز
  «مش مدخلة» وبتتخطّى — والحالات الصادقة زي ما هي (تسريبات الرقم
  unsupported، واتساب/«مسجلاك إيه» مش متاحين، HIBP «مش مفعّلة»).

التشغيل:  python3 tests/test_v14.py
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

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

# ============================================================ البوت ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod14', 'bot/bot.py')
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

    # ------------------------------------------------- تصنيف المدخلات --
    p = B.clean_selfreport_target(
        'myuser\nOwner@Example.COM\n01012345678\n+201112345678\n@other.user\nmyuser')
    check('v14: تصنيف مخلوط: أسماء/إيميلات/أرقام + إلغاء تكرار + شيل @ + خفض الإيميل + تطبيع المحلي',
          p and p['usernames'] == ['myuser', 'other.user']
          and p['emails'] == ['owner@example.com']
          and p['phones'] == ['+201012345678', '+201112345678']
          and p['target'] == 'u:myuser,u:other.user,e:owner@example.com,p:+201012345678,p:+201112345678'
          and p['bad'] == [] and not p['too_many'], p)
    check('v14: الصيغة القانونية نفسها إدخال مقبول وبتطلع زي ما هي (إعادة فحص)',
          (B.clean_selfreport_target(p['target']) or {}).get('target') == p['target'])
    p2 = B.clean_selfreport_target('a@b.com, !!!, u:ok_user, e:not-an-email, p:123')
    check('v14: الزبالة والأنواع المعلنة الغلط بتتجمع في bad ومش بتعدي',
          p2 and p2['emails'] == ['a@b.com'] and p2['usernames'] == ['ok_user']
          and p2['phones'] == [] and len(p2['bad']) == 3, p2)
    check('v14: فاضي/زبالة بس → None',
          B.clean_selfreport_target('') is None
          and B.clean_selfreport_target('!!! ???') is None)
    over_u = B.clean_selfreport_target('\n'.join('user%d' % i for i in range(6)))
    over_e = B.clean_selfreport_target('\n'.join('u%d@x.com' % i for i in range(11)))
    over_p = B.clean_selfreport_target('\n'.join('+2010000000%02d' % i for i in range(11)))
    at_cap = B.clean_selfreport_target(
        '\n'.join(['user%d' % i for i in range(5)]
                  + ['u%d@x.com' % i for i in range(10)]
                  + ['+2010000000%02d' % i for i in range(10)]))
    check('v14: الحدود: 6 أسماء/11 إيميل/11 رقم → too_many بنوع التجاوز، وعند الحد بالظبط مقبول',
          over_u['too_many'] and over_u['over'][0][0] == 'أسماء المستخدمين'
          and over_e['too_many'] and over_e['over'][0][0] == 'الإيميلات'
          and over_p['too_many'] and over_p['over'][0][0] == 'الأرقام'
          and not at_cap['too_many']
          and (B.MAX_SELF_USERNAMES, B.MAX_SELF_EMAILS, B.MAX_SELF_PHONES) == (5, 10, 10))
    check('v14: parse_selfreport_target بيفك الهدف القانوني لأنواعه',
          B.parse_selfreport_target(p['target']) == (['myuser', 'other.user'],
                                                     ['owner@example.com'],
                                                     ['+201012345678', '+201112345678']))

    # ------------------------------------------------------ التوصيل --
    # v74 adaptation (AUDIT-V74.md): مهلة البوت بقت مهلة وظيفة
    # الـ workflow (120 دقيقة) + 900ث هامش — المهلات الأقصر كانت
    # بتوسم فحوص شرعية شغالة «timeout» وهي بتكمل عند GitHub.
    check('v14: الوضع selfreport موجود ومربوط بقسم الهوية ومهلته 8100',
          'selfreport' in B.TOOL_NAMES
          and B.MODE_SECTION.get('selfreport') == 'identity'
          and B.TIMEOUTS.get('selfreport') == 8100)
    card = B.tool_card_text('selfreport')
    check('v14: البطاقة صادقة: الحدود 5/10/10 + تقرير موحّد + الحالات الغير متاحة مذكورة',
          'لحد 5' in card and 'لحد 10' in card and 'تقرير موحّد' in card
          and 'مش متاح' in card and 'نظرة عامة' in card)
    check('v14: قسم الهوية فيه بصمتي الرقمية و«كل الأوضاع» بيغطيها',
          ('tool', 'selfreport') in [v for _l, v in B.SEC_ACT['identity']]
          and 'selfreport' in [v for _l, (k, v) in B.SEC_ACT['all'] if k == 'tool'])
    check('v14: أزرار نتيجة البصمة: rss + تقرير + قسم + رئيسية، وكل الكولباكات ≤ 64 بايت',
          all_cbs(B.selfreport_result_kb()) == ['rss', 'm:report', 's:identity', 's:home']
          and all(len(c.encode()) <= 64 for c in all_cbs(B.confirm_kb('selfreport'))))
    check('v14: target_label بيلخص البصمة بعدّات أنواعها',
          B.target_label('selfreport', p['target']) == 'بصمتك الرقمية (2 اسم مستخدم + 1 إيميل + 2 رقم)')

    # ------------------------------------------- الإقرار ثم التشغيل --
    dispatched = []
    _orig_dispatch = B.dispatch
    B.dispatch = lambda tool, target, chat, user: (dispatched.append((tool, target)) or (99, None))
    reset()
    B.start_selfreport_scan(CHAT, OWNER, p['target'])
    check('v14: أول تشغيل من غير إقرار → بيطلب attest:selfreport ومبيشغّلش',
          not dispatched
          and any('attest:selfreport' in all_cbs(m) for _c, _t, m in sent if m)
          and B.sessions.get(OWNER, {}).get('await') == 'attest')
    tap('attest:selfreport')
    check('v14: ضغطة الإقرار بتحفظه (مفتاح selfreport) وبتشغّل نفس الهدف القانوني',
          dispatched == [('selfreport', p['target'])] and B.is_approved('selfreport'),
          dispatched)
    dispatched.clear(); reset()
    B.start_selfreport_scan(CHAT, OWNER, p['target'])
    check('v14: بعد الإقرار التشغيل مباشر ورسالة البدء فيها عدّات الأنواع',
          dispatched == [('selfreport', p['target'])]
          and any('2 اسم مستخدم' in t and '1 إيميل' in t and '2 رقم' in t
                  for _c, t, _m in sent), dispatched)
    B.dispatch = _orig_dispatch

    # ------------------------------------------------ التدفق الموجه --
    started = []
    _orig_sss = B.start_selfreport_scan
    B.start_selfreport_scan = lambda c, u, t: started.append(t)
    reset()
    tap('run:selfreport')
    B.handle_message(CHAT, OWNER, 'myuser\nme@mail.com')
    sess = B.sessions.get(OWNER, {})
    check('v14: تدفق موجه: الإدخال المخلوط بيتصنف وبيستنى تأكيد بالهدف القانوني + ملحوظة النوع الغايب',
          sess.get('await') == 'confirm'
          and sess.get('target') == 'u:myuser,e:me@mail.com'
          and any('مش مدخلة' in t and 'الأرقام' in t for _c, t, _m in sent),
          sess)
    tap('cfm')
    check('v14: التأكيد بيبدأ بالهدف القانوني', started == ['u:myuser,e:me@mail.com']
          and OWNER not in B.sessions, started)
    started.clear(); reset()
    tap('run:selfreport')
    B.handle_message(CHAT, OWNER, '\n'.join('user%d' % i for i in range(6)))
    check('v14: تجاوز الحد في التدفق الموجه → رفض واضح والجلسة لسه مستنية إدخال',
          not started and B.sessions.get(OWNER, {}).get('await') == 'input'
          and any('أسماء المستخدمين: 6' in t for _c, t, _m in sent))

    # ------------------------------------------------------ الأوامر --
    started.clear(); reset()
    B.handle_command(CHAT, OWNER, '/selfreport myuser, me@mail.com, 01012345678')
    check('v14: /selfreport بياخد القائمة المخلوطة من نص الرسالة وبيصنفها',
          started == ['u:myuser,e:me@mail.com,p:+201012345678'], started)
    started.clear(); reset()
    B.handle_command(CHAT, OWNER, '/selfreport')
    check('v14: /selfreport من غير قائمة بيرد بشرح الاستخدام والحدود',
          not started and any('لحد 5' in t for _c, t, _m in sent))
    started.clear(); reset()
    B.handle_command(CHAT, OWNER, '/scan selfreport myuser me@mail.com')
    check('v14: /scan selfreport بيشتغل بنفس التصنيف',
          started == ['u:myuser,e:me@mail.com'], started)
    B.new_job(OWNER, CHAT, 'selfreport', 'u:myuser,e:me@mail.com')
    started.clear(); reset()
    B.handle_command(CHAT, OWNER, '/rescan')
    check('v14: /rescan بياخد آخر شغلانة بصمة بهدفها القانوني الكامل',
          started == ['u:myuser,e:me@mail.com'], started)
    started.clear(); reset()
    tap('rss')
    check('v14: rss بيعيد آخر تقرير بصمة من سجل الشغلانات',
          started == ['u:myuser,e:me@mail.com'], started)
    B.start_selfreport_scan = _orig_sss

# ================================================== مخرجات التلخيص ==
S = load('summarize14', 'scanner/summarize.py')


def build_combined_fixture(td):
    """بيانات تشغيلة بصمة كاملة من عينات الأوضاع التلاتة الحقيقية:
    leaks.json (إيميلات بس — زي ما الـ workflow بيكتبه)، numbers.json،
    وreport.txt فيه أقسام هوية (USER + مخرجات المحوّلات الحقيقية)
    وأقسام phoneinfoga من عينة الأرقام."""
    lj = json.load(open(os.path.join(SAMPLES, 'leaks.json'), encoding='utf-8'))
    recs = [r for r in lj['identifiers'] if r['kind'] == 'email']
    summ = dict(lj['summary'])
    summ.update({'total': len(recs), 'emails': len(recs), 'phones': 0,
                 'unsupported': 0, 'track': False})
    json.dump({'identifiers': recs, 'summary': summ},
              open(os.path.join(td, 'leaks.json'), 'w', encoding='utf-8'),
              ensure_ascii=False)
    shutil.copy(os.path.join(SAMPLES, 'numbers.json'),
                os.path.join(td, 'numbers.json'))
    parts = []
    for tool, src, conv in (('sherlock', 'sherlock.txt', S.convert_sherlock),
                            ('maigret', 'maigret.json', S.convert_maigret),
                            ('socialanalyzer', 'social.json', S.convert_socialanalyzer)):
        outp = os.path.join(td, 'sec-%s.txt' % tool)
        conv(os.path.join(SAMPLES, src), outp)
        parts.append('=== %s ===\nUSER xrsameh-wacs\n%s'
                     % (tool, open(outp, encoding='utf-8').read()))
    parts.append(open(os.path.join(SAMPLES, 'numbers-report.txt'),
                      encoding='utf-8').read())
    open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write('\n'.join(parts))


FULL_DOMAIN = ('u:xrsameh-wacs,e:owner@example.com,e:clean@example.org,'
               'p:+201012345678,p:+201112345678,p:+201212345678,'
               'p:+201512345678,p:+20223456789,p:+2010555,p:+201312345678')


def run_sum(td, domain, fixture=True):
    if fixture:
        build_combined_fixture(td)
    elif not os.path.exists(os.path.join(td, 'report.txt')):
        open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write('')
    env_file = os.path.join(td, 'gh_env.txt')
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = 'selfreport'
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
    rc, rd, envtxt = run_sum(td2, FULL_DOMAIN)
    summ, finds, rep_ar, expl = rd('summary.txt'), rd('findings.txt'), rd('report_ar.txt'), rd('explained.txt')
    fj = json.loads(rd('findings.json') or '{}')
    check('v14: تلخيص البصمة بيخلص من غير أخطاء', rc == 0)
    check('v14: ملخص الرسالة: التحية + الأداة + عدّات الأنواع + الحسابات + الاختراقات',
          'خلص الفحص يا سامح ✅' in summ and 'الأداة: selfreport' in summ
          and 'بصمتك الرقمية (10 معرّف)' in summ
          and 'حسابات علنية بنفس الأسماء: 3 حساب' in summ
          and 'إجمالي الاختراقات 2' in summ and len(summ) <= 4000, summ[:200])
    check('v14: النظرة العامة على رأس التقرير العربي وقبل كل أقسام الأنواع',
          rep_ar.index('=== بصمتك الرقمية — النظرة العامة ===')
          < rep_ar.index('=== حسابات أسماء المستخدمين ===')
          < rep_ar.index('=== تسريبات الإيميلات ===')
          < rep_ar.index('=== بصمة الأرقام ===')
          and 'لقينا 3 حساب علني' in rep_ar and 'إجمالي 2 اختراق' in rep_ar)
    check('v14: التقرير العربي فيه تفاصيل الأنواع التلاتة وكتل «تتصرف إزاي؟»',
          'xrsameh-wacs' in rep_ar and 'Adobe' in rep_ar
          and 'تتصرف إزاي؟' in rep_ar and '+201012345678' in rep_ar
          and 'حدود الفحص وملحوظات' in rep_ar, rep_ar[:150])
    check('v14: الحالات الصادقة محفوظة: تسريبات الرقم unsupported + واتساب + HIBP',
          'تسريبات الرقم: مش متاح فحصها' in rep_ar
          and 'واتساب: مش متاح فحصها رسميًا' in rep_ar
          and 'Have I Been Pwned: مش مفعّلة' in rep_ar
          and 'تسريبات الرقم: مش متاح فحصها' in finds)
    check('v14: findings: النظرة العامة + حسابات الاسم + اختراقات الإيميل + الأرقام',
          'النظرة العامة على تعرّضك' in finds and 'github.com/xrsameh-wacs' in finds
          and 'Adobe' in finds and 'فودافون' in finds, finds[:200])
    check('v14: الشرح في الرسالة بيبدأ بالنظرة العامة وكل الصفحات في الحدود',
          expl.startswith('🪪 بصمتك الرقمية — تقريرك الموحّد')
          and 'النظرة العامة على تعرّضك' in expl.split(S.EXPLAINED_SEP)[0]
          and all(len(pg) <= 4096 for pg in expl.split(S.EXPLAINED_SEP)))
    check('v14: findings.json: النوع selfreport والعدّات الموحدة صح',
          fj.get('tool') == 'selfreport'
          and fj.get('counts') == {'identifiers': 10, 'usernames': 1,
                                   'emails': 2, 'phones': 7, 'accounts': 3,
                                   'breaches': 2, 'breached_emails': 1},
          fj.get('counts'))
    check('v14: GITHUB_ENV: اسم artifact البصمة بعدّات الأنواع',
          'ART_NAME=audit-selfreport-' in envtxt and 'U1E2P7' in envtxt
          and 'FIND_PAGES=' in envtxt, envtxt)
with tempfile.TemporaryDirectory() as td5:
    # فحص كتل الـ PDF مباشرة من نفس بيانات العينة
    old = os.getcwd(); os.chdir(td5)
    try:
        build_combined_fixture(td5)
        rep = open('report.txt', encoding='utf-8').read()
        users_data = S.parse_identity_user_sections(rep)
        leak_records, leak_summary = S.load_leaks()
        num_records, num_summary = S.load_numbers()
        footprints = S.parse_phoneinfoga_sections(rep)
        present = {'usernames': True, 'emails': True, 'phones': True}
        ar = S.build_selfreport_report_ar(users_data, leak_records, leak_summary,
                                          num_records, num_summary, footprints,
                                          present, 10, [])
        blocks = S.build_selfreport_pdf_blocks(users_data, leak_records,
                                               leak_summary, num_records,
                                               num_summary, present, ar,
                                               n_ids=10)
        kinds = [b['kind'] for b in blocks]
        texts = '\n'.join(b.get('text', '') for b in blocks)
        check('v14: كتل PDF البصمة: بانر + نظرة عامة بعدّات الأنواع + حكم + جسم من التقرير',
              kinds[0] == 'banner' and 'تقرير بصمتك الرقمية' in texts
              and 'حسابات علنية بنفس الاسم: 3' in texts
              and 'إجمالي الاختراقات 2' in texts
              and any('الحكم:' in b.get('text', '') for b in blocks)
              and 'النظرة العامة' in texts, kinds[:8])
        check('v14: إلغاء تكرار الحسابات عبر الأدوات: 3 روابط فريدة من 4 سطور OSINT',
              users_data[0]['accounts'] == 3
              and sum(users_data[0]['by_tool'].values()) == 4,
              users_data[0])
    finally:
        os.chdir(old)

# ------------------------------------------------ حذف قسم نوع غايب --
with tempfile.TemporaryDirectory() as td3:
    # إيميلات بس: leaks.json جاهز من الباني، ومن غير numbers.json ولا أقسام هوية
    lj = json.load(open(os.path.join(SAMPLES, 'leaks.json'), encoding='utf-8'))
    recs = [r for r in lj['identifiers'] if r['kind'] == 'email']
    summ3 = dict(lj['summary'])
    summ3.update({'total': len(recs), 'emails': len(recs), 'phones': 0,
                  'unsupported': 0, 'track': False})
    json.dump({'identifiers': recs, 'summary': summ3},
              open(os.path.join(td3, 'leaks.json'), 'w', encoding='utf-8'),
              ensure_ascii=False)
    rc3, rd3, _e3 = run_sum(td3, 'e:owner@example.com,e:clean@example.org', fixture=False)
    rep3, summ3t = rd3('report_ar.txt'), rd3('summary.txt')
    check('v14: نوع غايب بيتميّز «مش مدخلة» في النظرة العامة وقسمه بيتخطّى',
          rc3 == 0
          and 'أسماء المستخدمين: مش مدخلة في التشغيلة دي' in rep3
          and 'أرقام الهواتف: مش مدخلة في التشغيلة دي' in rep3
          and '=== تسريبات الإيميلات ===' in rep3
          and '=== حسابات أسماء المستخدمين ===' not in rep3
          and '=== بصمة الأرقام ===' not in rep3
          and 'مش مدخلة في التشغيلة دي' in summ3t, rep3[:200])

with tempfile.TemporaryDirectory() as td4:
    rc4, rd4, _e4 = run_sum(td4, FULL_DOMAIN, fixture=False)
    check('v14: غياب كل ملفات البيانات → مخرجات صادقة من غير انهيار',
          rc4 == 0 and 'مش متاحة في التشغيلة دي' in rd4('report_ar.txt'))

# ==================================================== الـ workflow ==
wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
import yaml
wfj = yaml.safe_load(wf)
check('v14: الـ workflow: وظيفة selfreport مخصصة + استبعادها من وظيفة scan العامة',
      "inputs.tool == 'selfreport'" in wf and "inputs.tool != 'selfreport'" in wf
      # v19 adaptation (documented in TESTS-V19.md): a dedicated 'expiry'
      # job joined the workflow — the job set grew by exactly that one.
      # v20 adaptation (documented in TESTS-V20.md): a dedicated
      # 'lookalike' job joined the same way — the set grew by that one.
      # v24 adaptation (documented in TESTS-V24.md): a dedicated
      # 'stack' job joined the same way — the set grew by that one.
      # v29 adaptation (documented in TESTS-V29.md): a dedicated
      # 'nightwatch' job joined the same way — the set grew by that one.
      # v31 adaptation (documented in TESTS-V31.md): a dedicated
      # 'namewatch' job joined the same way — the set grew by that one.
      # v32 adaptation (documented in TESTS-V32.md): a dedicated
      # 'impersonate' job joined the same way — the set grew by that one.
      # v35 adaptation (documented in TESTS-V35.md): a dedicated
      # 'pastewatch' job joined the same way — the set grew by that one.
      # v36 adaptation (documented in TESTS-V36.md): a dedicated
      # 'investigate' job joined the same way — the set grew by that one.
      # v37 adaptation (documented in TESTS-V37.md): a dedicated
      # 'docwatch' job joined scan.yml — the set grew by that one.
      # v74 adaptation (AUDIT-V74.md): المجموعة بقت الـ35 وظايف
      # الحية كاملة بعد مزامنة scan.yml من GitHub.
      and set(wfj['jobs']) == {'scan', 'code', 'identity', 'numbers', 'leaks', 'selfreport',
                               'watch', 'expiry', 'lookalike', 'stack',
                               'nightwatch', 'namewatch', 'impersonate',
                               'pastewatch', 'docwatch', 'investigate', 'asm',
                               'exposure', 'apicheck', 'sessioncheck', 'jssecrets',
                               'sast', 'ransom', 'xsearch', 'pastesearch', 'codesearch',
                               'tgradar', 'deletedhunt', 'socialradar', 'openhunt',
                               'deepask', 'darkradar', 'dorkhunt', 'archivehunt',
                               'torrentradar'})
job = wfj['jobs']['selfreport']
run_blob = '\n'.join(s.get('run', '') for s in job['steps'])
check('v14: وظيفة selfreport بتشغّل نفس المجمّعات التلاتة في out/ واحد',
      all(x in run_blob for x in ('sherlock', 'maigret', 'socialanalyzer',
                                  'leaks_check.py', 'numbers_check.py',
                                  'phoneinfoga', 'USER $u', 'summarize.py')),
      [x for x in ('sherlock', 'leaks_check.py') if x not in run_blob])
check('v14: تحقق الوظيفة بيفرض صيغة u:/e:/p: وحدود 5/10/10 + توقيع HMAC',
      'أسماء ≤5' in run_blob and 'إيميلات ≤10' in run_blob
      and 'openssl dgst -sha256 -hmac' in run_blob
      and job.get('timeout-minutes') == 120)
check('v14: الوظيفة بتبعت نفس ملفات المخرجات القياسية',
      all(x in wf for x in ('selfreport-list.txt', 'report-ar-selfreport.txt',
                            'findings-selfreport.json')))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v14: كلها عدّت ✅')
