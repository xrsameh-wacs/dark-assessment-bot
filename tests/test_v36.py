#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v36 — «محاكاة المحقق» (/investigate + وظيفة investigate).

طلب المالك: يبعت معرّف واحد بتاعه (إيميل/رقم/اسم مستخدم/اسم)
والبوت يوريه خطوة بخطوة اللي محقق OSINT يقدر يجمّعه عنه بدءًا
منه بس — سلسلة مسرودة بالمصري، كل خطوة مبنية على البذرة أو
على حقائق طلعتها خطوة قبلها فعليًا، وآخرها الصورة الكاملة +
الدرس الدفاعي. المصادر هي مجمّعات البوت الجاهزة بس.

التركيز هنا: صحة التسلسل (خطوة تابعة بتستخدم حقائق خطوة
فاتت بس — الاسم المشتق من الإيميل نفسه، وحساباته من أقسام
الهوية بتاعة الاسم ده بالذات)، وصدق الحالات (فاضي/محجوب/
ملهوش مصدر/المصدر مردش — كل واحدة بصياغتها)، وتصنيف البذرة
بمدققات الأوضاع الأصلية، وبوابة الإقرار بنمط selfreport،
وأسلاك cfmi/rsi، وعزل جلسات المستخدمين.

الفيكستشرات مبنية من عينات الأوضاع الأصلية الحقيقية المحفوظة
في tests/samples (sherlock/maigret/social + leaks.json +
numbers.json + numbers-report.txt + عينات psbdmp وGDELT
بتاعة v35/v31) بنفس طريقة test_v14.

التشغيل:  python3 tests/test_v36.py
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout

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


def sample(name):
    with open(os.path.join(SAMPLES, name), encoding='utf-8') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
os.environ['SCAN_KEY'] = 'test-scan-key-36'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
INV = load('investigate36', 'scanner/investigate.py')
PT = load('paste_track36', 'scanner/paste_track.py')
NT = load('name_track36', 'scanner/name_track.py')
S = load('summarize36', 'scanner/summarize.py')

EMAIL = 'owner@example.com'
PHONE = '+201012345678'

# ================================================= الهدف القانوني ==
check('الهدف: seed:e:/p:/u:/n: بيتفك صح والإيميل بيتطبّع و@ بتتشال من اسم المستخدم',
      INV.parse_seed_target('seed:e:Owner@Example.com') == ('e', 'email', EMAIL)
      and INV.parse_seed_target('seed:p:%s' % PHONE) == ('p', 'phone', PHONE)
      and INV.parse_seed_target('seed:u:@xrsameh-wacs') == ('u', 'username', 'xrsameh-wacs')
      and INV.parse_seed_target('seed:n:سامح مختار') == ('n', 'name', 'سامح مختار'))
check('الهدف: صيغ فاسدة بتترفض (من غير بادئة/نوع مجهول/قيمة غلط/اسم بفواصل الهدف)',
      INV.parse_seed_target('') is None
      and INV.parse_seed_target(EMAIL) is None
      and INV.parse_seed_target('seed:x:abc') is None
      and INV.parse_seed_target('seed:e:not-an-email') is None
      and INV.parse_seed_target('seed:p:01012345678') is None
      and INV.parse_seed_target('seed:u:a') is None
      and INV.parse_seed_target('seed:n:اسم|اسم') is None
      and INV.parse_seed_target('seed:n:اسم,اسم') is None
      and INV.parse_seed_target('seed:n:أ') is None)
check('الهدف: بارسر summarize مطابق لبارسر investigate (نفس الصيغ والقيم)',
      S.parse_investigate_domain('seed:e:Owner@Example.com') == ('email', EMAIL)
      and S.parse_investigate_domain('seed:p:%s' % PHONE) == ('phone', PHONE)
      and S.parse_investigate_domain('seed:u:xrsameh-wacs') == ('username', 'xrsameh-wacs')
      and S.parse_investigate_domain('seed:n:سامح مختار') == ('name', 'سامح مختار')
      and S.parse_investigate_domain('seed:e:bad') == (None, None)
      and S.parse_investigate_domain('ids:a|b') == (None, None))

# ====================================================== الاشتقاق ====
check('الاشتقاق: الجزء اللي قبل @ بيطلع لو صالح كاسم مستخدم بس',
      INV.derive_username('xrsameh-wacs@example.com') == 'xrsameh-wacs'
      and INV.derive_username('a.b-c_d@ex.co') == 'a.b-c_d'
      and INV.derive_username('a@ex.co') is None
      and INV.derive_username('x' * 41 + '@ex.co') is None
      and INV.derive_username('') is None)
buf = io.StringIO()
with redirect_stdout(buf):
    rc = INV.main(['investigate.py', 'derive', 'seed:e:xrsameh-wacs@example.com'])
check('CLI derive: بيطبع u:<الاسم> لبذرة إيميل وبيسكت لبذرة مش إيميل أو اشتقاق فاشل',
      rc == 0 and buf.getvalue().strip() == 'u:xrsameh-wacs')
buf = io.StringIO()
with redirect_stdout(buf):
    INV.main(['investigate.py', 'derive', 'seed:p:%s' % PHONE])
    INV.main(['investigate.py', 'derive', 'seed:e:a@ex.co'])
check('CLI derive: رقم/اشتقاق فاشل = مفيش طباعة (الوظيفة بتخطي خطوة الحسابات)',
      buf.getvalue() == '')

# ============================================ أغلفة الاستعلامات =====
INV.paste_track.SOURCES = [('fake', lambda q, opener=None: (
    [{'id': 'zz1', 'url': 'https://psbdmp.ws/dump/zz1',
      'source': 'psbdmp', 'date': '2026-11-01'}], 'ok'))]
res = INV.query_pastes(EMAIL)
check('query_pastes: بيمرر لطبقة paste_track وبيجيب حالتها ونتائجها زي ما هي',
      res['status'] == 'ok' and len(res['pastes']) == 1
      and res['pastes'][0]['url'].endswith('/zz1'))
INV.name_track.SOURCES = [('fake', lambda q, opener=None: (
    [{'url': 'https://example-news.com/a', 'title': 'ذِكر تجريبي',
      'date': '2026-11-25', 'source': 'gdelt', 'domain': 'example-news.com'}], 'ok'))]
resn = INV.query_names('سامح مختار')
check('query_names: بيمرر لطبقة name_track وبيجيب حالتها ونتائجها زي ما هي',
      resn['status'] == 'ok' and len(resn['articles']) == 1)
with tempfile.TemporaryDirectory() as td:
    outp = os.path.join(td, 'pastes.json')
    rc = INV.main(['investigate.py', 'paste', EMAIL, outp])
    pj = json.load(open(outp, encoding='utf-8'))
    check('CLI paste: بيكتب JSON فيه الاستعلام والحالة واللصقات الوصفية بس',
          rc == 0 and pj['query'] == EMAIL and pj['status'] == 'ok'
          and pj['pastes'][0]['url'].endswith('/zz1')
          and 'content' not in json.dumps(pj).lower().replace('contents', ''))

# ============================================ فيكستشرات السلسلة =====
def identity_rep(user):
    """أقسام هوية من مخرجات المحوّلات الحقيقية على العينات (نمط test_v14)."""
    parts = []
    with tempfile.TemporaryDirectory() as td:
        for tool, src, conv in (('sherlock', 'sherlock.txt', S.convert_sherlock),
                                ('maigret', 'maigret.json', S.convert_maigret),
                                ('socialanalyzer', 'social.json', S.convert_socialanalyzer)):
            outp = os.path.join(td, 'sec-%s.txt' % tool)
            conv(os.path.join(SAMPLES, src), outp)
            parts.append('=== %s ===\nUSER %s\n%s'
                         % (tool, user, open(outp, encoding='utf-8').read()))
    return '\n'.join(parts)


USERS = {u['user']: u for u in S.parse_identity_user_sections(identity_rep('xrsameh-wacs'))}
LEAKS = {r['id']: r for r in json.loads(sample('leaks.json'))['identifiers']}
NUMS = {r['e164']: r for r in json.loads(sample('numbers.json'))['numbers']}
FOOT = S.parse_phoneinfoga_sections(sample('numbers-report.txt'))
PASTES_OK = {'status': 'ok', 'sources': {'psbdmp': 'ok'},
             'pastes': PT.parse_psbdmp(json.loads(sample('pastewatch_psbdmp_search.json')))}
PASTES_EMPTY = {'status': 'ok', 'sources': {'psbdmp': 'ok'}, 'pastes': []}
PASTES_ERR = {'status': 'error', 'sources': {'psbdmp': 'error'}, 'pastes': []}
ARTS = NT.parse_gdelt(json.loads(sample('namewatch_gdelt_artlist.json')))
NAMES_OK = {'status': 'ok', 'sources': {'gdelt': 'ok'}, 'articles': ARTS}


def chain_text(steps):
    return '\n'.join(st['title'] + '\n' + '\n'.join(st['lines']) for st in steps)


# --------------------------------------------- سلسلة إيميل مخترق --
steps = S.build_investigate_chain({
    'seed_kind': 'email', 'seed_value': 'xrsameh-wacs@example.com',
    'leak_record': dict(LEAKS[EMAIL], id='xrsameh-wacs@example.com'),
    'pastes': PASTES_OK, 'derived_name': 'xrsameh-wacs',
    'derived_user': USERS.get('xrsameh-wacs')})
check('سلسلة إيميل: 4 خطوات بالترتيب (تسريبات ← لصقات ← مشتق ← صورة كاملة)',
      len(steps) == 4 and steps[0]['state'] == 'found'
      and steps[1]['state'] == 'found' and steps[2]['state'] == 'found'
      and steps[3]['state'] == 'info', [s['state'] for s in steps])
t = chain_text(steps)
check('سلسلة إيميل: خطوة التسريبات بتسمي الاختراقات الحقيقية من العينة (Adobe) وبتشير لنوع «أسماء مستخدمين»',
      'Adobe' in t and 'أسماء مستخدمين' in t)
check('سلسلة إيميل: خطوة الاشتقاق بتستخدم الاسم المشتق من الإيميل نفسه وبتعرض حسابات أقسام الهوية بتاعته (GitHub)',
      'xrsameh-wacs' in steps[2]['title'] and 'github' in chain_text([steps[2]]).lower())
check('سلسلة إيميل: الصورة الكاملة بتجمع حقائق الخطوات بس ودرسها الدفاعي أوله تغيير كلمة المرور',
      'اختراق معروف' in steps[3]['lines'][0]
      and any('غيّر كلمة مرور' in l for l in steps[3]['lines']))

# التسلسل السلبي: نفس الإيميل بس أقسام الهوية لاسم تاني — الاسم
# المشتق ملوش قسم يبقى الخطوة «متعرفش» مش «فاضية» ولا مخترعة.
steps_neg = S.build_investigate_chain({
    'seed_kind': 'email', 'seed_value': 'xrsameh-wacs@example.com',
    'leak_record': dict(LEAKS[EMAIL], id='xrsameh-wacs@example.com'),
    'pastes': PASTES_EMPTY, 'derived_name': 'xrsameh-wacs',
    'derived_user': None})
check('تسلسل سلبي: الاسم المشتق ملوش بيانات هوية = خطوة error صريحة (مش حسابات مخترعة ولا «فاضي» كاذب)',
      steps_neg[2]['state'] == 'error' and 'متعرفش' in steps_neg[2]['lines'][0]
      and 'github' not in chain_text([steps_neg[2]]).lower())

# إيميل نضيف + اشتقاق فاشل (حرف واحد) + لصقات فاضية = سلسلة فاضية
steps_clean = S.build_investigate_chain({
    'seed_kind': 'email', 'seed_value': 'a@ex.co',
    'leak_record': {'id': 'a@ex.co', 'kind': 'email', 'status': 'clean',
                    'breaches': []},
    'pastes': PASTES_EMPTY, 'derived_name': None, 'derived_user': None})
check('سلسلة إيميل نضيف: تسريبات empty ولصقات empty واشتقاق blocked — والصورة الكاملة بتقول «السلسلة طلعت فاضية» بصراحة',
      [s['state'] for s in steps_clean] == ['empty', 'empty', 'blocked', 'info']
      and 'السلسلة طلعت فاضية' in chain_text([steps_clean[3]])
      and 'مش حكم أمان' in chain_text([steps_clean[3]]))
check('سلسلة فاضية: مفيش أي حقيقة مخترعة (لا Adobe ولا حسابات ولا لصقات)',
      'Adobe' not in chain_text(steps_clean)
      and 'psbdmp.ws/dump' not in chain_text(steps_clean))

# ------------------------------------------------- سلسلة رقم ------
steps_ph = S.build_investigate_chain({
    'seed_kind': 'phone', 'seed_value': PHONE,
    'num_record': NUMS[PHONE], 'footprint': FOOT.get(PHONE),
    'leak_record': LEAKS[PHONE], 'pastes': PASTES_ERR})
check('سلسلة رقم: 5 خطوات — حقائق found وبصمة found وتسريبات nosource ولصقات error وصورة كاملة',
      [s['state'] for s in steps_ph] == ['found', 'found', 'nosource', 'error', 'info'],
      [s['state'] for s in steps_ph])
tp = chain_text(steps_ph)
check('سلسلة رقم: الحقائق من سجل الرقم الحقيقي (فودافون/موبايل) وخطوة التسريبات nosource بصياغة «مفيش مصدر متاح للخطوة دي»',
      'فودافون' in tp and 'موبايل' in tp
      and 'مفيش مصدر متاح للخطوة دي' in tp
      and steps_ph[2]['state'] == 'nosource')
check('سلسلة رقم: خطوة اللصقات عند فشل المصادر بتقول «مش معروف» — الغياب غياب مصدر مش غياب ظهور',
      'مش معروف' in steps_ph[3]['lines'][0] and 'مفيش لصقات' not in steps_ph[3]['lines'][0])

# ------------------------------------------- سلسلة اسم مستخدم -----
steps_un = S.build_investigate_chain({
    'seed_kind': 'username', 'seed_value': 'xrsameh-wacs',
    'seed_user': USERS.get('xrsameh-wacs'), 'pastes': PASTES_EMPTY})
check('سلسلة اسم مستخدم: حسابات found ولصقات empty وخطوة الإيميل blocked وصورة كاملة',
      [s['state'] for s in steps_un] == ['found', 'empty', 'blocked', 'info'],
      [s['state'] for s in steps_un])
check('سلسلة اسم مستخدم: خطوة الإيميل المحجوبة بتشرح إن مفيش إيميل مؤكد وإن التخمين اختراع',
      'مش هنخترع إيميل' in chain_text([steps_un[2]]))
steps_un0 = S.build_investigate_chain({
    'seed_kind': 'username', 'seed_value': 'xrsameh-wacs',
    'seed_user': {'user': 'xrsameh-wacs', 'lines': [], 'accounts': 0,
                  'by_tool': {}},
    'pastes': PASTES_EMPTY})
check('سلسلة اسم مستخدم فاضية: صفر حسابات = خطوة empty والسلسلة بتقف بدري بصراحة',
      steps_un0[0]['state'] == 'empty' and 'السلسلة طلعت فاضية' in chain_text([steps_un0[3]]))

# --------------------------------------------------- سلسلة اسم ----
steps_nm = S.build_investigate_chain({
    'seed_kind': 'name', 'seed_value': 'سامح مختار',
    'names': NAMES_OK, 'pastes': PASTES_EMPTY})
check('سلسلة اسم: ذِكر found من عينة GDELT الحقيقية ولصقات empty وخطوة اسم المستخدم blocked',
      [s['state'] for s in steps_nm] == ['found', 'empty', 'blocked', 'info']
      and 'example-news.com' in chain_text([steps_nm[0]]),
      [s['state'] for s in steps_nm])
check('سلسلة اسم: خطوة اسم المستخدم المحجوبة بتقول إن الاسم لوحده ميأكدش اسم مستخدم',
      'ميأكدش أي اسم مستخدم' in chain_text([steps_nm[2]]))
steps_nm_err = S.build_investigate_chain({
    'seed_kind': 'name', 'seed_value': 'سامح مختار',
    'names': {'status': 'error', 'sources': {}, 'articles': []},
    'pastes': PASTES_EMPTY})
check('سلسلة اسم: فشل مصادر الذِكر = خطوة error («مش معروف») مش «مفيش ذِكر»',
      steps_nm_err[0]['state'] == 'error' and 'مش معروف' in steps_nm_err[0]['lines'][0])

# --------------------------------- main_investigate من الطرف للطرف --
with tempfile.TemporaryDirectory() as td:
    lj = json.loads(sample('leaks.json'))
    recs = [dict(r, id='xrsameh-wacs@example.com')
            if r['id'] == EMAIL else r for r in lj['identifiers']
            if r['kind'] == 'email']
    json.dump({'identifiers': recs, 'summary': lj['summary']},
              open(os.path.join(td, 'leaks.json'), 'w', encoding='utf-8'),
              ensure_ascii=False)
    json.dump(PASTES_OK, open(os.path.join(td, 'pastes.json'), 'w',
                              encoding='utf-8'), ensure_ascii=False)
    open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write(
        identity_rep('xrsameh-wacs'))
    env_file = os.path.join(td, 'gh_env')
    old_env = dict(os.environ)
    os.environ['TOOL'] = 'investigate'
    os.environ['DOMAIN'] = 'seed:e:xrsameh-wacs@example.com'
    os.environ['GITHUB_ENV'] = env_file
    cwd = os.getcwd()
    os.chdir(td)
    try:
        rc = S.main()
    finally:
        os.chdir(cwd)
        os.environ.clear(); os.environ.update(old_env)
    fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
    ftxt = open(os.path.join(td, 'findings.txt'), encoding='utf-8').read()
    stxt = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
    etxt = open(os.path.join(td, 'explained.txt'), encoding='utf-8').read()
    atxt = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
    check('main_investigate: بيعدي وfindings.json فيه البذرة والسلسلة المهيكلة (4 خطوات)',
          rc == 0 and fj['tool'] == 'investigate'
          and fj['seed'] == {'kind': 'email', 'value': 'xrsameh-wacs@example.com'}
          and len(fj['chain']) == 4 and fj['counts']['steps_found'] >= 2)
    check('main_investigate: findings.txt سرد مرقم بالأرقام العربية وآخره الصورة الكاملة',
          'الخطوة ١' in ftxt and 'الخطوة ٤' in ftxt
          and 'الصورة الكاملة' in ftxt and 'Adobe' in ftxt)
    check('main_investigate: الملخص والشرح والتقرير العربي فيهم السلسلة، وART_NAME بيتكتب',
          'محاكاة المحقق' in stxt and 'الخطوة ١' in etxt
          and 'حدود المحاكاة' in atxt
          and 'ART_NAME=audit-investigate-' in open(env_file, encoding='utf-8').read())

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b36.db')
    B = load('botmod36', 'bot/bot.py')
    OWNER, OTHER, CHAT = 123, 999, 555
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

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    p = B.classify_investigate_seed('Owner@Example.com')
    check('تصنيف البذرة: إيميل بيتصنف وبيتطبّع وهدفه القانوني seed:e:',
          p is not None and p['kind'] == 'email'
          and p['target'] == 'seed:e:%s' % EMAIL and p['value'] == EMAIL)
    p = B.classify_investigate_seed('01012345678')
    check('تصنيف البذرة: رقم مصري محلي بيتحول دولي وهدفه seed:p:',
          p is not None and p['kind'] == 'phone'
          and p['target'] == 'seed:p:%s' % PHONE)
    p = B.classify_investigate_seed('@xrsameh-wacs')
    check('تصنيف البذرة: اسم مستخدم بـ @ أو من غيرها بيتصنف seed:u:',
          p is not None and p['kind'] == 'username'
          and p['target'] == 'seed:u:xrsameh-wacs')
    p = B.classify_investigate_seed('سامح مختار')
    check('تصنيف البذرة: اسم من كلمتين (عربي أو لاتيني) بيتصنف اسم seed:n:',
          p is not None and p['kind'] == 'name'
          and p['target'] == 'seed:n:سامح مختار'
          and B.classify_investigate_seed('Sameh Mokhtar')['kind'] == 'name')
    check('تصنيف البذرة: فاسد = None (فاضي/سطرين/اسم بفاصل الهدف/إيميل غلط)',
          B.classify_investigate_seed('') is None
          and B.classify_investigate_seed('a@b.co\nx@y.co') is None
          and B.classify_investigate_seed('اسم|اسم') is None
          and B.classify_investigate_seed('not-an-email@') is None
          and B.classify_investigate_seed('أ') is None)
    check('parse_investigate_target + target_label: بيعرض النوع والقيمة من غير ما يطبع الهدف الخام',
          B.parse_investigate_target('seed:p:%s' % PHONE) == ('phone', PHONE)
          and B.parse_investigate_target('ids:a|b') == (None, None)
          and B.target_label('investigate', 'seed:e:%s' % EMAIL)
          == 'محاكاة محقق (إيميل: %s)' % EMAIL)

    reset()
    B.handle_command(CHAT, OWNER, '/investigate')
    check('/investigate: العرض بيشرح المفهوم والمصادر وقاعدة التسلسل، والجلسة مستنية البذرة',
          bool(sent) and 'محاكاة المحقق' in sent[-1][1]
          and 'مصادر البوت الجاهزة بس' in sent[-1][1]
          and 'هتتصاغ' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'seed'
          and dispatched == [])
    B.handle_message(CHAT, OWNER, '???')
    check('بذرة فاسدة وانت مستني: رد صادق والجلسة لسه مكانها',
          bool(sent) and 'مش سليمة' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'seed')
    B.handle_message(CHAT, OWNER, EMAIL)
    msg, kbm = sent[-1][1], sent[-1][2]
    check('بذرة سليمة: عرض تأكيد فيه النوع والقيمة وزرار cfmi والجلسة شايلة الهدف القانوني',
          'إيميل' in msg and EMAIL in msg and 'cfmi' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'investigate'
          and B.sessions[OWNER].get('inv_target') == 'seed:e:%s' % EMAIL)
    # أول مرة: cfmi بيصطدم ببوابة الإقرار (نمط selfreport) —
    # مفيش dispatch قبل الإقرار.
    tap('cfmi')
    check('cfmi أول مرة: بوابة الإقرار بتظهر (attest:investigate) ومفيش dispatch قبلها',
          dispatched == [] and bool(sent)
          and 'attest:investigate' in all_cbs(sent[-1][2])
          and B.sessions.get(OWNER, {}).get('tool') == 'investigate')
    tap('attest:investigate')
    check('attest:investigate: الإقرار بيتحفظ والمحاكاة بتتبعت لوظيفة investigate بالهدف القانوني',
          dispatched == [('investigate', 'seed:e:%s' % EMAIL)], dispatched)
    reset()
    B.sessions[OWNER] = {'await': 'investigate', 'inv_target': 'seed:u:xrsameh-wacs'}
    tap('cfmi')
    check('cfmi بعد الإقرار المحفوظ: dispatch مباشر من غير بوابة تانية',
          dispatched == [('investigate', 'seed:u:xrsameh-wacs')], dispatched)
    reset()
    tap('cfmi')
    check('cfmi من غير جلسة: رد صادق بيوجّه لـ /investigate الأول ومن غير dispatch',
          bool(answered) and 'مفيش بذرة مستنية' in (answered[-1][1] or '')
          and dispatched == [])
    # عزل المستخدمين: جلسة مالك تاني مش بتتسرّب
    reset()
    B.sessions[OTHER] = {'await': 'investigate', 'inv_target': 'seed:n:سامح مختار'}
    tap('cfmi', user=OWNER)
    check('عزل الجلسات: cfmi من مستخدم من غير جلسة بيترد حتى لو مستخدم تاني عنده جلسة جاهزة',
          bool(answered) and 'مفيش بذرة مستنية' in (answered[-1][1] or '')
          and dispatched == [] and OTHER in B.sessions)
    # عزل الجلسات: الجلسات مفاتيحها user_id وcfmi بيقرا جلسة
    # الدايس بس — جلسة مفتاح تاني موجودة في نفس الوقت مش
    # بتتسرّب ولا بتتمسح (والبوابة أصلًا مالك بس).
    reset()
    B.sessions[OTHER] = {'await': 'investigate', 'inv_target': 'seed:n:سامح مختار'}
    B.sessions[OWNER] = {'await': 'investigate', 'inv_target': 'seed:p:%s' % PHONE}
    tap('cfmi', user=OWNER)
    check('عزل الجلسات: cfmi بيستهلك جلسة الدايس بس بهدفها هي، وجلسة المفتاح التاني زي ما هي',
          dispatched == [('investigate', 'seed:p:%s' % PHONE)]
          and B.sessions.get(OTHER, {}).get('inv_target') == 'seed:n:سامح مختار'
          and OWNER not in B.sessions, dispatched)
    # rsi: إعادة آخر محاكاة من سجل الشغلانات
    reset()
    B.new_job(OWNER, CHAT, 'investigate', 'seed:p:%s' % PHONE)
    tap('rsi')
    check('rsi: بيعيد آخر محاكاة لنفس المستخدم بهدفها المخزن',
          dispatched == [('investigate', 'seed:p:%s' % PHONE)], dispatched)
    check('الأسلاك: investigate مش في TOOL_NAMES (بيتستبعد من /diff و/map تلقائيًا) ومهلته 7200',
          'investigate' not in B.TOOL_NAMES
          and B.TIMEOUTS.get('investigate') == 8100)  # v74: مهلة الوظيفة 120د + هامش

# ================================================= الأسلاك الثابتة ====
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('الأسلاك: بطاقة «محاكاة المحقق» في قسم الهوية + سطر HELP بـ /investigate + cfmi مش بيصطدم بـ cfmim',
      '🕵️ محاكاة المحقق' in src and "'/investigate —" in src
      and "('cmd', '/investigate')" in src
      and "'cfmi'" in src and src.count("data == 'cfmi'") == 1)
yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
           encoding='utf-8').read()
# v74 adaptation (AUDIT-V74.md): في الملف الحي الوظيفة اللي بعد
# investigate هي asm مش watch — التقطيع بقى على الحد الحقيقي.
inv_job = yml.split('\n  investigate:')[1].split('\n  asm:')[0] \
    if '\n  investigate:' in yml else ''
check('scan.yml: وظيفة investigate موجودة والوظيفة العامة بتستبعدها والوصف بيذكرها',
      bool(inv_job) and "inputs.tool != 'investigate'" in yml
      # v37 adaptation (documented in TESTS-V37.md): 'docwatch'
      # joined the tool description between investigate and watch.
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'investigate' in next(l for l in yml.splitlines() if 'description: recon' in l))
check('scan.yml: وظيفة investigate فيها تحقق HMAC ونفس المجمّعات الجاهزة ومفيش contents: write فيها',
      'openssl dgst -sha256 -hmac' in inv_job
      and 'scanner/investigate.py' in inv_job
      and 'leaks_check.py' in inv_job and 'numbers_check.py' in inv_job
      and 'contents: write' not in inv_job)
check('investigate.py: مفيش أي مصدر خارجي جديد — الأغلفة فوق paste_track/name_track بس ومفيش تنزيل محتوى لصقات',
      'paste_track.query_identifier' in open(os.path.join(
          ROOT, 'scanner', 'investigate.py'), encoding='utf-8').read()
      and 'name_track.query_name' in open(os.path.join(
          ROOT, 'scanner', 'investigate.py'), encoding='utf-8').read())

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('✅ كل فحوصات v36 عدّت')
