#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v60 — الجرد وإعادة التنظيم الشاملة (التنقّل الهرمي).

- الخريطة: ٨ أقسام بالخريطة المعتمدة من المالك (مع تعديلاته:
  اللصقات قسم لوحده، وبعدين اتسمى «🔍 البحث واللصقات» وانضم
  ليه xsearch، وبعدين القاعدة العامة: identity وrevimage
  انضموا لقسم البحث كمان).
- كل الـ63 أمر المنشورة ليها بيت أساسي واحد بالظبط في
  الخريطة (لا يتيم ولا تكرار)، وكل أوضاع TOOL_NAMES بتتوصل
  (مباشرة أو من مدخل «كل الأوضاع»).
- التنقّل: رئيسية (أقسام بس) ← قسم (أدواته) ← أداة (بطاقتها)
  مع رجوع ورئيسية في كل مستوى وBreadcrumb في كل عنوان.
- الحفظ: قائمة الأوامر قبل/بعد متطابقة (الـ63 بتاعة v59)،
  والأقسام الـ12 القديمة وSEC_ACT زي ما هي، ولوحة الأزرار
  السفلية صفوفها هي الأقسام الثمانية وسلوكها بتاع v8.
- الأوامر: تفضل 63 — مفيش أمر جديد في v60.

التشغيل:  python3 tests/test_v60.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []

# قائمة الأوامر المنشورة قبل v60 (61 بتاعة v57 + xsearch +
# pastesearch) — دي مرجع «قبل» لاختبار عدم الحذف.
# تكييف v62 موثّق: القائمة كبرت بالأوامر المعتمدة الجديدة
# (codesearch بتاعة v61 + tgradar بتاعة v62) فبقت 65 —
# اختبار عدم الحذف بيقارن استخراج الشجرة الحالية بنفس
# القائمة الكاملة دي، وفحص تغطية الجرد بيتم على الـ63
# الأصلية بتاعة v60 بس (COMMANDS_V60).
COMMANDS_BEFORE = ['apicheck', 'approve', 'ask', 'asm', 'buttons',
                   'cancel', 'code', 'credcheck', 'cve', 'dashboard',
                   'diff', 'digest', 'dircheck', 'docwatch',
                   'execreport', 'exif', 'expiry', 'exposure',
                   'filecheck', 'fullscan', 'grade', 'help', 'history',
                   'identity', 'impersonate', 'investigate', 'ioc',
                   'jobs', 'jssecrets', 'leaks', 'linkcheck',
                   'locaudit', 'lookalike', 'mailcheck', 'map',
                   'masscan', 'namewatch', 'nightwatch', 'numbers',
                   'passcheck', 'pastesearch', 'pastewatch', 'plan',
                   'quiz', 'ransom', 'reconx', 'report', 'rescan',
                   'revimage', 'sast', 'scan', 'selfreport',
                   'sessioncheck', 'stack', 'start', 'menu', 'status',
                   'stranger', 'timeline', 'verify', 'watch', 'whatif',
                   'xsearch', 'codesearch', 'tgradar', 'deletedhunt', 'socialradar', 'openhunt', 'deepask', 'darkradar', 'dorkhunt', 'archivehunt', 'torrentradar',
                   'bugbounty']  # v81: أمر Bug Bounty بأمر المالك
assert len(COMMANDS_BEFORE) == 74  # v81: 73 + bugbounty
COMMANDS_V60 = [c for c in COMMANDS_BEFORE
                if c not in ('codesearch', 'tgradar', 'deletedhunt', 'socialradar', 'openhunt', 'deepask', 'darkradar', 'dorkhunt', 'archivehunt', 'torrentradar', 'bugbounty')]
assert len(COMMANDS_V60) == 63


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def all_cbs(kb):
    out = []
    for row in kb.get('inline_keyboard') or []:
        for b in row:
            out.append(b['callback_data'])
    return out


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod60', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
    B.answer_cb = lambda cid, t=None: answered.append((cid, t))

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    # ---------------------------------------------------- الخريطة --
    check('٩ أقسام تنقّل (v81: Bug Bounty تاسع قسم بأمر المالك)', len(B.NAV_CATS) == 9)
    titles = [t for _k, t, _i in B.NAV_CATS]
    check('أسماء الأقسام المعتمدة', titles == [
        '🔍 فحوصات المواقع', '🐛 Bug Bounty', '💻 الكود والملفات', '🕵️ الهوية والبصمة',
        '🔍 البحث واللصقات', '👁️ المراقبة والتنبيهات',
        '🌐 الاستطلاع والشبكات', '🤖 مساعد ومعرفة', '⚙️ إدارة'], titles)
    counts = {k: len([i for i in items if i[0] != 'allmodes'])
              for k, _t, items in B.NAV_CATS}
    check('الأعداد: مواقع 13', counts['web'] == 13, counts)
    check('الأعداد: Bug Bounty 5 (v81)', counts['bugbounty'] == 5)
    check('الأعداد: كود 4', counts['code'] == 4)
    check('الأعداد: هوية 15 (بينها linkcheck ببيته الأصلي)', counts['identity'] == 15)
    check('الأعداد: بحث ولصقات 15 (تكييف v70 موثّق)', counts['search'] == 15)
    check('الأعداد: مراقبة 12', counts['watch'] == 12)
    check('الأعداد: استطلاع 5', counts['recon'] == 5)
    check('الأعداد: مساعد 3', counts['assistant'] == 3)
    check('الأعداد: إدارة 6', counts['admin'] == 6)

    homes = {}
    dup = []
    for key, _t, items in B.NAV_CATS:
        for name, _label, _action in items:
            if name in homes:
                dup.append(name)
            homes[name] = key
    check('مفيش أداة ليها بيتين', not dup, dup)
    missing = [c for c in COMMANDS_BEFORE if c not in homes]
    check('كل الـ74 أمر ليهم بيت (لا يتيم)', not missing, missing)
    # v81: عناصر قسم Bug Bounty الفرعية (bb*) مداخل أوامر فرعية مش أوامر منشورة
    extra = [n for n in homes if n not in COMMANDS_BEFORE
             and n != 'allmodes' and not n.startswith('bb')]
    check('مفيش عناصر غريبة في الخريطة', not extra, extra)
    # بيوت محددة بقرارات المالك
    check('بيت xsearch = البحث واللصقات', homes.get('xsearch') == 'search')
    check('بيت identity = البحث واللصقات', homes.get('identity') == 'search')
    check('بيت revimage = البحث واللصقات', homes.get('revimage') == 'search')
    check('بيت pastesearch/pastewatch = البحث واللصقات',
          homes.get('pastesearch') == 'search' and homes.get('pastewatch') == 'search')
    check('بيت investigate = الهوية (مش أداة بحث صريح)',
          homes.get('investigate') == 'identity')
    check('بيت ioc = الاستطلاع', homes.get('ioc') == 'recon')

    # كل حركة سليمة وكل وضع بيتوصل
    bad_actions = []
    reachable_modes = set()
    for key, _t, items in B.NAV_CATS:
        for name, _label, (kind, val) in items:
            if kind == 'tool':
                if val not in B.MODE_CARD:
                    bad_actions.append((name, val))
                reachable_modes.add(val)
            elif kind == 'cmd':
                if not val.startswith('/'):
                    bad_actions.append((name, val))
            elif kind == 'sec':
                if val not in B.SEC_ACT:
                    bad_actions.append((name, val))
                if val == 'all':
                    reachable_modes |= set(B.TOOL_NAMES)
            else:
                bad_actions.append((name, kind))
    check('كل الحركات سليمة', not bad_actions, bad_actions)
    check('كل أوضاع TOOL_NAMES بتتوصل من الخريطة',
          reachable_modes >= set(B.TOOL_NAMES),
          set(B.TOOL_NAMES) - reachable_modes)

    # ---------------------------------------------------- التنقّل --
    mk = B.menu_kb()
    check('الرئيسية: أقسام بس (٨ أزرار nv:c:)',
          [r[0]['callback_data'] for r in mk['inline_keyboard']]
          == ['nv:c:' + k for k, _t, _i in B.NAV_CATS])
    check('main_menu_kb هي نفسها قائمة التنقّل', B.main_menu_kb() == mk)
    for key, title, items in B.NAV_CATS:
        reset()
        tap('nv:c:' + key)
        check('فتح قسم %s بيعدّل الرسالة' % key,
              bool(edited) and edited[-1][2] == B.nav_cat_text(key))
        txt = edited[-1][2]
        check('Breadcrumb قسم %s' % key,
              txt.startswith('🏠 الرئيسية ← ' + title))
        cbs = all_cbs(edited[-1][3])
        expect = ['nv:t:%s:%d' % (key, i) for i in range(len(items))]
        check('أزرار أدوات %s + رجوع + رئيسية' % key,
              cbs[:len(expect)] == expect and cbs[-2:] == ['nv:home', 'nv:home'], cbs)
        check('طول كولباكات %s ≤ 64' % key,
              all(len(c.encode('utf-8')) <= 64 for c in cbs))
    # بطاقة أداة من جوّه القسم
    reset()
    tap('nv:c:search')
    tap('nv:t:search:0')
    check('بطاقة xsearch من التنقّل: Breadcrumb + بطاقة الوضع',
          bool(edited) and edited[-1][2].startswith('🏠 الرئيسية ← 🔍 البحث واللصقات ← ')
          and '📌 بتعمل إيه؟' in edited[-1][2])
    check('أزرار البطاقة: تشغيل + رجوع للقسم + رئيسية',
          all_cbs(edited[-1][3]) == ['run:xsearch', 'nv:c:search', 'nv:home'])
    # الرجوع والرئيسية
    reset()
    tap('nv:home')
    check('nv:home بترجع الترحيب + قائمة الأقسام',
          bool(edited) and edited[-1][2] == B.WELCOME and edited[-1][3] == B.menu_kb())
    # زر اللوحة اللي تحت بيفتح القسم
    reset()
    B.handle_message(CHAT, OWNER, '👁️ المراقبة والتنبيهات')
    check('زر KB اللي تحت بيفتح قسم التنقّل',
          bool(sent) and sent[-1][1] == B.nav_cat_text('watch'))
    check('صفوف KB هي الأقسام التسعة (v81: آخر صف زر واحد)',
          B.KBROWS == [[B.NAV_CATS[j][1] for j in range(i, min(i + 2, 9))]
                       for i in range(0, 9, 2)]
          and len(B.KB_LABELS) == 9)
    check('سلوك KB بتاع v8 محفوظ (مش دائمة)',
          B.KB.get('is_persistent') is False and B.KB.get('resize_keyboard') is True)
    # أمر نصي من التنقّل بيتنفذ
    reset()
    tap('nv:t:admin:2')  # help
    check('ضغطة أداة-أمر بتنفذ الأمر (help اتبعت)',
          any('أوامر' in (s[1] or '') or 'help' in (s[1] or '').lower()
              or len(s[1] or '') > 50 for s in sent), [s[1][:40] for s in sent][:2])

    # ------------------------------------------------------ الحفظ --
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    import re as _re
    now_cmds = set(_re.findall(r"cmd == '(/[a-z]+)'", src)) | {'/start', '/menu'}
    # بنفس طريقة الاستخراج دي، قائمة «قبل» هي الـ63 المنشورة
    # ناقص /masscan و/reconx — دول منشورين في قائمة تيليجرام
    # وأوضاع بطاقات لكن معندهمش فرع cmd أصلًا من قبل v60
    # (ملحوظة الجرد الموثقة)؛ تغطيتهم في الخريطة اتأكدت فوق.
    before = {'/' + c for c in COMMANDS_BEFORE} - {'/masscan', '/reconx'}
    check('الأوامر قبل/بعد متطابقة (نفس الاستخراج، مفيش حذف ولا إضافة)',
          now_cmds == before, (sorted(before - now_cmds), sorted(now_cmds - before)))
    check('الأقسام الـ12 القديمة محفوظة', len(B.SECTIONS) == 12
          and all(sid in B.SEC_ACT and sid in B.SEC_TEXT for sid, _ in B.SECTIONS))
    check('قسم «كل الأوضاع» لسه بيغطي كل الأوضاع',
          set(v for _l, (k, v) in B.SEC_ACT['all'] if k == 'tool') == set(B.TOOL_NAMES))
    inv = os.path.join(ROOT, 'INVENTORY-V60.md')
    check('ملف الجرد موجود وبيغطي الـ63 أمر بتاعة v60',
          os.path.exists(inv)
          and sum(1 for c in COMMANDS_V60
                  if ('| /%s |' % c) in open(inv, encoding='utf-8').read()) == 63)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v60 عدّت')
