#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v5 لبوت dark-assessment-bot — نظام التشغيل بالقوائم (مرآة البوت التاني).

التغطية:
- القائمة الرئيسية: 12 قسم بنفس صيغة البوت التاني (زر لكل قسم، s:قسم).
- تغطية البطاقات: كل وضع في TOOL_NAMES ليه بطاقة كاملة بكل عناصر صيغة §4.
- سلامة SEC_ACT: كل عنصر نوعه سليم وهدفه موجود (وضع/قسم/منصة).
- مفيش أزرار ميتة: كل callback_data في كل لوحات المفاتيح المولّدة ليه معالج
  فعلي (محاكاة ضغط على كل زر) وطوله ≤ 64 بايت (حد تيليجرام).
- التدفق الموجه الكامل لكل وضع (30 من v10 — كان 29): قسم ← بطاقة ← تشغيل ← إدخال ← تأكيد ←
  استدعاء دالة البدء الصحيحة بالهدف الصحيح.
- إدخال غلط بيترفض وبيفضل مستني، والإلغاء بينضّف الجلسة.
- التنقل: رجوع للقسم / الرئيسية / أزرار لوحة المفاتيح اللي تحت.
- التدفقات القديمة لسه شغالة (m: و tool: و rs: و pg:) والأزرار الموحدة في
  result_kb وصفحة التصفح.
- عزل الجلسات: حالة كل مستخدم منفصلة في قاموس الجلسات.

التشغيل:  python3 tests/test_v5.py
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

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod5', 'bot/bot.py')
    OWNER = 123
    CHAT = 555

    # ---------------------------------------------------------- مسجّلات --
    sent, edited, answered, started = [], [], [], []

    def rec_send(chat_id, text, kb=None):
        sent.append((chat_id, text, kb))

    def rec_edit(chat_id, msg_id, text, kb=None):
        edited.append((chat_id, msg_id, text, kb))

    def rec_answer(cb_id, text=''):
        answered.append((cb_id, text))

    B.send, B.edit, B.answer_cb = rec_send, rec_edit, rec_answer
    B.start_scan = lambda c, u, tool, target: started.append(('scan', tool, target))
    B.start_code_scan = lambda c, u, slug: started.append(('code', 'code', slug))
    B.start_identity_scan = lambda c, u, tgt: started.append(('identity', 'identity', tgt))
    # v10: مسجّل لوضع الأرقام الجديد (تكييف موثّق في TESTS-V10.md)
    B.start_numbers_scan = lambda c, u, tgt: started.append(('numbers', 'numbers', tgt))
    # v12: مسجّل لوضع التسريبات الجديد (تكييف موثّق في TESTS-V12.md)
    B.start_leaks_scan = lambda c, u, tgt: started.append(('leaks', 'leaks', tgt))
    # v14: مسجّل لوضع البصمة الموحّد الجديد (تكييف موثّق في TESTS-V14.md)
    B.start_selfreport_scan = lambda c, u, tgt: started.append(('selfreport', 'selfreport', tgt))
    # v19: مسجّل لوضع انتهاء الشهادات والدومينات (تكييف موثّق في TESTS-V19.md)
    B.start_expiry_scan = lambda c, u, tgt: started.append(('expiry', 'expiry', tgt))
    # v20: مسجّل لوضع مراقبة الدومينات الشبيهة (تكييف موثّق في TESTS-V20.md)
    B.start_lookalike_scan = lambda c, u, tgt: started.append(('lookalike', 'lookalike', tgt))
    # v58: مسجّل لوضع البحث الخارق (تكييف موثّق في TESTS-V58.md)
    B.start_xsearch_scan = lambda c, u, tgt: started.append(('xsearch', 'xsearch', tgt))
    # v59: مسجّل لوضع بحث اللصقات (تكييف موثّق في TESTS-V59.md)
    B.start_pastesearch_scan = lambda c, u, tgt: started.append(('pastesearch', 'pastesearch', tgt))
    # v61: مسجّل لوضع بحث الكود (تكييف موثّق في TESTS-V61.md)
    B.start_codesearch_scan = lambda c, u, tgt: started.append(('codesearch', 'codesearch', tgt))
    # v62: مسجّل لوضع رادار تيليجرام (تكييف موثّق في TESTS-V62.md)
    B.start_tgradar_scan = lambda c, u, tgt: started.append(('tgradar', 'tgradar', tgt))
    # v63: مسجّل لوضع صيّاد المحذوفات (تكييف موثّق في TESTS-V63.md)
    B.start_deletedhunt_scan = lambda c, u, tgt: started.append(('deletedhunt', 'deletedhunt', tgt))
    # v64: مسجّل لوضع رادار الذكر الاجتماعي (تكييف موثّق في TESTS-V64.md)
    B.start_socialradar_scan = lambda c, u, tgt: started.append(('socialradar', 'socialradar', tgt))
    # v65: مسجّل لوضع صيّاد الفهارس المفتوحة (تكييف موثّق في TESTS-V65.md)
    B.start_openhunt_scan = lambda c, u, tgt: started.append(('openhunt', 'openhunt', tgt))
    # v66: مسجّل لوضع البحث الذكي الشامل (تكييف موثّق في TESTS-V66.md)
    B.start_deepask_scan = lambda c, u, tgt: started.append(('deepask', 'deepask', tgt))
    # v67: مسجّل لوضع رادار الويب المظلم (تكييف موثّق في TESTS-V67.md)
    B.start_darkradar_scan = lambda c, u, tgt: started.append(('darkradar', 'darkradar', tgt))
    # v68: مسجّل لوضع صيّاد الأصول بالدوركس (تكييف موثّق في TESTS-V68.md)
    B.start_dorkhunt_scan = lambda c, u, tgt: started.append(('dorkhunt', 'dorkhunt', tgt))
    # v69: مسجّل لوضع بحث الأرشيفات والمكتبات (تكييف موثّق في TESTS-V69.md)
    B.start_archivehunt_scan = lambda c, u, tgt: started.append(('archivehunt', 'archivehunt', tgt))
    # v70: مسجّل لوضع رادار التورنت والمشاركة (تكييف موثّق في TESTS-V70.md)
    B.start_torrentradar_scan = lambda c, u, tgt: started.append(('torrentradar', 'torrentradar', tgt))

    def reset():
        sent.clear(); edited.clear(); answered.clear(); started.clear()
        B.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_callbacks(kbmarkup):
        out = []
        for row in (kbmarkup or {}).get('inline_keyboard', []):
            for b in row:
                if 'callback_data' in b:
                    out.append(b['callback_data'])
        return out

    # ------------------------------------------------- القائمة والأقسام --
    check('عدد الأقسام 12 زي البوت التاني', len(B.SECTIONS) == 12, len(B.SECTIONS))
    mk = B.menu_kb()
    rows = mk['inline_keyboard']
    # v60: القائمة الرئيسية بقت أقسام التنقّل الهرمي الثمانية
    # (nv:c:) بقرار إعادة التنظيم — الأقسام الـ12 القديمة لسه
    # موجودة وبتتوصل من روابط البطاقات (توثيق TESTS-V60.md)
    check('القائمة الرئيسية: صف لكل قسم تنقّل وزر واحد في الصف',
          len(rows) == 9 and all(len(r) == 1 for r in rows))  # v81: الأقسام بقت ٩ بقسم Bug Bounty بأمر المالك
    check('كولباكات القائمة بصيغة nv:c:قسم-تنقل',
          [r[0]['callback_data'] for r in rows] == ['nv:c:' + k for k, _t, _i in B.NAV_CATS])
    check('main_menu_kb بترجع نفس القائمة الجديدة', B.main_menu_kb() == mk)
    for sid, _label in B.SECTIONS:
        check('القسم %s ليه نص وعناصر' % sid, sid in B.SEC_TEXT and sid in B.SEC_ACT)
        sk = B.sec_kb(sid)
        cbs = all_callbacks(sk)
        expect = ['s:t:%s:%d' % (sid, i) for i in range(len(B.SEC_ACT[sid]))] + ['s:home']
        check('شبكة قسم %s: كولباكات s:t + رئيسية' % sid, cbs == expect)
    check('نص الترحيب بنفس روح البوت التاني', 'DARK ASSESSMENT' in B.WELCOME and 'اختار القسم' in B.WELCOME)

    # ------------------------------------------------------- البطاقات --
    markers = ['📌 بتعمل إيه؟', '📥 البيانات المطلوبة:', '📤 النتيجة المتوقعة:',
               '📍 التشغيل:', '🔑 API Key:', '🛡 تصريح:', '▶️']
    for mode in sorted(B.TOOL_NAMES):
        txt = B.tool_card_text(mode)
        check('بطاقة %s كاملة بصيغة §4' % mode,
              mode in B.MODE_CARD and all(m in txt for m in markers))
        check('الوضع %s مربوط بقسم سليم' % mode,
              B.MODE_SECTION.get(mode) in dict(B.SECTIONS))
    for sid, items in B.SEC_ACT.items():
        for label, (kind, val) in items:
            ok = ((kind == 'tool' and val in B.TOOL_NAMES) or
                  (kind == 'cmd' and val.startswith('/')) or
                  (kind == 'hint' and len(val) > 5) or
                  (kind == 'sec' and val in B.SEC_TEXT) or
                  (kind == 'info' and val in B.PLATFORM_INFO))
            check('عنصر قسم %s «%s» سليم' % (sid, label[:18]), ok)
    allsec_modes = [v for _l, (k, v) in B.SEC_ACT['all'] if k == 'tool']
    check('قسم «كل الأوضاع» بيغطي كل الأوضاع', set(allsec_modes) == set(B.TOOL_NAMES),
          '%d/%d' % (len(allsec_modes), len(B.TOOL_NAMES)))

    # ------------------------------------------- مفيش أزرار ميتة + الطول --
    keyboards = {'menu': B.menu_kb(), 'tools': B.tools_kb(), 'input': B.input_kb()}
    for sid, _ in B.SECTIONS:
        keyboards['sec:' + sid] = B.sec_kb(sid)
        keyboards['backhome:' + sid] = B.back_home_kb(sid)
    for mode in B.TOOL_NAMES:
        keyboards['card:' + mode] = B.card_kb(mode)
        keyboards['confirm:' + mode] = B.confirm_kb(mode)
        keyboards['result:' + mode] = B.result_kb(mode, 'example.com')
    all_cbs = set()
    for name, k in keyboards.items():
        for cbdata in all_callbacks(k):
            all_cbs.add(cbdata)
            check('طول كولباك %s (%s) ≤ 64 بايت' % (cbdata, name),
                  len(cbdata.encode('utf-8')) <= 64)
    reset()
    dead = []
    for cbdata in sorted(all_cbs):
        reset()
        try:
            tap(cbdata)
            if not (sent or edited or answered):
                dead.append(cbdata + ' (no effect)')
        except Exception as e:
            dead.append('%s (%s)' % (cbdata, type(e).__name__))
    check('مفيش أزرار ميتة — كل كولباك اتعالج من غير استثناء', not dead, dead[:5])

    # --------------------------------------------- التدفق الموجه الكامل --
    all_idx = {v: i for i, (_l, (k, v)) in enumerate(B.SEC_ACT['all']) if k == 'tool'}
    inputs = {}
    for m in B.TOOL_NAMES:
        inputs[m] = ('myuser/myrepo' if m == 'code' else
                     'someuser' if m == 'identity' else
                     '+201012345678' if m == 'numbers' else
                     'owner@example.com' if m == 'leaks' else
                     # v14: إدخال البصمة بصيغته القانونية نفسها — التصنيف
                     # بيرجّعها زي ما هي (تكييف موثّق في TESTS-V14.md)
                     'u:selfuser,e:owner@example.com,p:+201012345678' if m == 'selfreport'
                     # v58: إدخال البحث الخارق بصيغته القانونية نفسها —
                     # المصنّف بيرجّعها زي ما هي (تكييف موثّق في TESTS-V58.md)
                     else 'xs:d:example.com' if m == 'xsearch'
                     # v59: إدخال بحث اللصقات بصيغته القانونية نفسها —
                     # المصنّف بيرجّعها زي ما هي (تكييف موثّق في TESTS-V59.md)
                     else 'q:example.com' if m == 'pastesearch'
                     else 'cs:example.com' if m == 'codesearch'
                     else 'tg:example.com' if m == 'tgradar'
                     else 'dh:example.com' if m == 'deletedhunt'
                     else 'sr:example.com' if m == 'socialradar'
                     else 'oh:example.com' if m == 'openhunt'
                     else 'da:eyJyZXEiOiAidGVzdCIsICJjYWxscyI6IFt7InRvb2wiOiAicGFzdGVzZWFyY2giLCAidGFyZ2V0IjogInE6ZXhhbXBsZS5jb20ifV19' if m == 'deepask'
                     else 'dr:example.com' if m == 'darkradar'
                     else 'dk:example.com' if m == 'dorkhunt'
                     else 'ah:example.com' if m == 'archivehunt'
                     else 'tr:example.com' if m == 'torrentradar'
                     else 'example.com')
    for mode in sorted(B.TOOL_NAMES):
        reset()
        tap('s:t:all:%d' % all_idx[mode])
        ok_card = bool(edited) and edited[-1][2] == B.tool_card_text(mode) \
            and ('run:' + mode) in all_callbacks(edited[-1][3])
        tap('run:' + mode)
        ok_prompt = B.sessions.get(OWNER, {}).get('await') == 'input' \
            and B.sessions[OWNER].get('mode') == mode
        B.handle_message(CHAT, OWNER, inputs[mode])
        ok_conf = B.sessions.get(OWNER, {}).get('await') == 'confirm' \
            and B.sessions[OWNER].get('target') == inputs[mode] \
            and any('تأكيد التشغيل' in s[1] for s in sent)
        tap('cfm')
        want = ('code' if mode == 'code' else 'identity' if mode == 'identity'
                else 'numbers' if mode == 'numbers' else
                'leaks' if mode == 'leaks' else
                'selfreport' if mode == 'selfreport' else
                'expiry' if mode == 'expiry' else
                'lookalike' if mode == 'lookalike' else
                'xsearch' if mode == 'xsearch' else
                'pastesearch' if mode == 'pastesearch' else
                'codesearch' if mode == 'codesearch' else
                'tgradar' if mode == 'tgradar' else
                'deletedhunt' if mode == 'deletedhunt' else
                'socialradar' if mode == 'socialradar' else
                'openhunt' if mode == 'openhunt' else
                'deepask' if mode == 'deepask' else
                'darkradar' if mode == 'darkradar' else
                'dorkhunt' if mode == 'dorkhunt' else
                'archivehunt' if mode == 'archivehunt' else
                'torrentradar' if mode == 'torrentradar' else 'scan')
        ok_go = started == [(want, mode, inputs[mode])] and OWNER not in B.sessions
        check('تدفق كامل: %s (بطاقة←تشغيل←إدخال←تأكيد←بدء)' % mode,
              ok_card and ok_prompt and ok_conf and ok_go,
              'card=%s prompt=%s conf=%s go=%s' % (ok_card, ok_prompt, ok_conf, ok_go))

    # ------------------------------------------------ إدخال غلط وإلغاء --
    reset()
    tap('run:zap')
    B.handle_message(CHAT, OWNER, 'ده مش دومين!!')
    check('إدخال غلط بيترفض والجلسة لسه مستنية إدخال',
          B.sessions.get(OWNER, {}).get('await') == 'input' and bool(sent))
    tap('cx')
    check('الإلغاء بينضّف الجلسة وبيعرض القائمة',
          OWNER not in B.sessions and bool(edited) and 'اتلغى' in edited[-1][2]
          and edited[-1][3] == B.menu_kb())
    # حالة التأكيد: كلام عشوائي مبيشغّلش حاجة وبيفكّر المستخدم
    reset()
    tap('run:nmap')
    B.handle_message(CHAT, OWNER, 'example.com')
    B.handle_message(CHAT, OWNER, 'كلام عشوائي')
    check('أثناء انتظار التأكيد: مفيش تشغيل وبييجي تذكير بالأزرار',
          not started and B.sessions.get(OWNER, {}).get('await') == 'confirm')

    # -------------------------------------------------------- التنقل --
    reset()
    tap('s:web')
    check('ضغطة قسم بتفتح نصه وشبكته',
          edited and edited[-1][2] == B.SEC_TEXT['web']
          and 's:t:web:0' in all_callbacks(edited[-1][3]))
    tap('s:t:web:0')
    tap('s:web')
    check('زر رجوع من البطاقة بيرجع لنفس القسم', edited[-1][2] == B.SEC_TEXT['web'])
    tap('s:home')
    check('زر الرئيسية بيرجع للترحيب والقائمة وينضّف الجلسة',
          edited[-1][2] == B.WELCOME and edited[-1][3] == B.menu_kb() and OWNER not in B.sessions)
    reset()
    # v60: أزرار اللوحة اللي تحت بقت أقسام التنقّل الثمانية —
    # الضغطة بتفتح القائمة الهرمية للقسم (توثيق TESTS-V60.md)
    B.handle_message(CHAT, OWNER, '🔍 فحوصات المواقع')
    check('زر لوحة المفاتيح اللي تحت بيفتح قسم التنقّل بتاعه',
          bool(sent) and sent[-1][1] == B.nav_cat_text('web'))
    check('لوحة المفاتيح فيها الـ 9 أقسام تنقّل (v81: Bug Bounty)', len(B.KB_LABELS) == 9
          and sum(len(r) for r in B.KB['keyboard']) == 9)

    # ------------------------------------------- تدفقات قديمة وأزرار نتائج --
    reset()
    tap('m:tools')
    check('التدفق القديم m:tools لسه شغال', bool(edited) and 'tool:zap' in all_callbacks(edited[-1][3]))
    reset()
    tap('tool:zap')
    check('التدفق القديم tool: بيطلب الدومين',
          B.sessions.get(OWNER, {}).get('await') == 'domain')
    B.handle_message(CHAT, OWNER, 'example.com')
    check('التدفق القديم tool: بيشغّل بعد إدخال الدومين', started == [('scan', 'zap', 'example.com')])
    reset()
    tap('rs:zap:example.com')
    check('زر rs: القديم لسه بيعيد الفحص', started == [('scan', 'zap', 'example.com')])
    reset()
    tap('pgn:')
    check('زر pgn: بيرد بتنبيه الصفحة', bool(answered))
    rk = B.result_kb('zap', 'example.com')
    rcbs = all_callbacks(rk)
    check('أزرار النتيجة الموحدة: إعادة فحص + تقرير + رجوع للقسم + رئيسية',
          'rs:zap:example.com' in rcbs and 'm:report' in rcbs
          and 's:web' in rcbs and 's:home' in rcbs, rcbs)
    reset()
    B.handle_command(CHAT, OWNER, '/start')
    # v6: /start بقى بيبعت الترحيب + القائمة inline وبعده رسالة بتركّب لوحة
    # الأقسام اللي تحت الكيبورد (KB) — زي البوت التاني. التأكيد اتظبط على كده.
    check('/start بيعرض الترحيب + قائمة أقسام التنقّل (v60) وبيركّب لوحة الأقسام اللي تحت',
          any(s[1] == B.WELCOME and s[2] == B.menu_kb() for s in sent)
          and bool(sent) and sent[-1][2] == B.KB)
    reset()
    B.handle_command(CHAT, OWNER, '/buttons')
    check('/buttons بيرجع لوحة المفاتيح اللي تحت', bool(sent) and sent[-1][2] == B.KB)

    # --------------------------------------------------- عزل الجلسات --
    reset()
    tap('run:zap')
    B.handle_message(CHAT, 999, 'example.com')
    check('جلسة مستخدم تاني مستقلة ومبتأثرش على جلسة المالك',
          B.sessions.get(OWNER, {}).get('await') == 'input'
          and B.sessions.get(999, {}).get('await') != 'confirm')

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v5: كلها عدّت ✅')
