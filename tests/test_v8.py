#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v8 — إصلاح إخفاء لوحة الأزرار اللي تحت الكيبورد.

المشكلة (بلاغ المالك 2026-11-29 10:04): لوحة الأقسام اللي تحت في
@DarkAssessBot مش بتتخفى — في البوت التاني لما اللوحة مفتوحة ويضغط في
الشات اللوحة بتتقفل/بتتخفى، إنما هنا ثابتة على طول.

السبب: v6 حطّت في ReplyKeyboardMarkup قيمة is_persistent: True، ودي
بتخلي عملاء تيليجرام يعرضوا الكيبورد بشكل دائم من غير أي طريقة لإخفائها.
البوت التاني (والمرآة الأصلية في v5) بيبنوا اللوحة بـ is_persistent: False.

الإصلاح: سطر واحد في bot/bot.py — is_persistent بقت False. كل حاجة تانية
زي ما هي بالظبط: نفس صفوف KBROWS، resize_keyboard، الـ placeholder،
والتركيب من /start و/menu، وإعادة التركيب بعد تشغيل الفحص والرجوع
للرئيسية وآخر صفحة نتائج (إعادة التركيب في رسايل البوت سلوك سليم —
المقصود إن المستخدم يقدر يخفي اللوحة من عنده بين الرسايل).

التشغيل:  python3 tests/test_v8.py
"""
import importlib.util
import json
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


def main():
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod8', 'bot/bot.py')
        OWNER, CHAT = 123, 555
        sent, edited, answered = [], [], []
        B.send = lambda c, t, kb=None: sent.append((c, t, kb))
        B.edit = lambda c, m, t, kb=None: edited.append((c, m, t, kb))
        B.answer_cb = lambda cid, t='': answered.append((cid, t))

        def reset():
            sent.clear(); edited.clear(); answered.clear(); B.sessions.clear()

        def tap(data, user=OWNER):
            cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
                  'message': {'chat': {'id': CHAT}, 'message_id': 42}}
            B.handle_callback(cb)

        # ============ الإصلاح نفسه: اللوحة مش دائمة ============
        check('v8 كيبورد: is_persistent بقت False (اللوحة بتتخفى زي البوت التاني)',
              B.KB.get('is_persistent') is False, repr(B.KB.get('is_persistent')))

        expected_kb = {
            'keyboard': [[{'text': t} for t in r] for r in B.KBROWS],
            'resize_keyboard': True,
            'is_persistent': False,
            'one_time_keyboard': False,
            'input_field_placeholder': 'اختار قسم أو اكتب الهدف',
        }
        check('v8 كيبورد: الـ markup كله مطابق للمتوقع — مفيش أي تغيير غير is_persistent',
              B.KB == expected_kb)

        kb_rows_texts = [[b['text'] for b in row] for row in B.KB['keyboard']]
        # v74 adaptation (AUDIT-V74.md): v60 استبدل أقسام الـ12
        # القديمة بأقسام التنقّل الهرمي الثمانية — KBROWS بقت
        # 4 صفوف × زرين من NAV_CATS. ثوابت v8 نفسها (الأعلام
        # والـ placeholder وسلوك الإخفاء) من غير أي تغيير.
        check('v8 كيبورد: الصفوف هي KBROWS بالظبط (8 أزرار أقسام تنقّل)',
              kb_rows_texts == B.KBROWS
              and sum(len(r) for r in kb_rows_texts) == 8
              and kb_rows_texts == [[B.NAV_CATS[i][1], B.NAV_CATS[i + 1][1]]
                                    for i in range(0, len(B.NAV_CATS), 2)])

        check('v8 كيبورد: الـ markup قابلة للتسلسل JSON زي ما بتتبعت لتيليجرام',
              json.loads(json.dumps(B.KB, ensure_ascii=False)) == B.KB)

        # ============ نقاط التركيب زي ما هي (v6) ============
        reset()
        B.handle_command(CHAT, OWNER, '/start')
        check('v8 كيبورد: /start لسه بيركّب اللوحة اللي تحت من أول تفاعل',
              bool(sent) and sent[-1][2] == B.KB and sent[-1][1] == B.KB_HINT)

        reset()
        B.handle_command(CHAT, OWNER, '/menu')
        check('v8 كيبورد: /menu لسه بيركّب اللوحة اللي تحت',
              any(s[1] == B.WELCOME for s in sent) and bool(sent) and sent[-1][2] == B.KB)

        reset()
        # v74 adaptation: أسماء أزرار اللوحة بقت عناوين NAV_CATS
        # والضغطة بتفتح عرض القسم الهرمي (nav_cat_text/nav_cat_kb).
        B.handle_message(CHAT, OWNER, B.NAV_CATS[0][1])
        check('v8 كيبورد: ضغطة اسم قسم من اللوحة اللي تحت لسه بتفتح القسم',
              bool(sent) and sent[-1][1] == B.nav_cat_text('web')
              and sent[-1][2] == B.nav_cat_kb('web'))

        reset()
        B.save_approval('example.com', OWNER)
        B.guard_block_reason = lambda d: None  # الحارس ليه اختباراته في v2
        B.dispatch = lambda tool, domain, c, u: (77, None)
        B.start_scan(CHAT, OWNER, 'zap', 'example.com')
        check('v8 كيبورد: اللوحة لسه بتتركّب تاني بعد تشغيل الفحص',
              bool(sent) and sent[-1][2] == B.KB)

        reset()
        tap('s:home')
        check('v8 كيبورد: الرجوع للرئيسية لسه بيرجّع الترحيب ويركّب اللوحة',
              bool(edited) and edited[-1][2] == B.WELCOME
              and any(s[2] == B.KB for s in sent))

        reset()
        B.run_files = lambda rid: {'findings': 'سطر ١\nسطر ٢\nسطر ٣'}
        tap('pg:7:1')
        check('v8 كيبورد: آخر صفحة نتائج لسه بتركّب اللوحة اللي تحت بعد التسليم',
              bool(edited) and any(s[2] == B.KB for s in sent))

        mk = B.menu_kb()['inline_keyboard']
        # v74 adaptation: القائمة الرئيسية بقت أقسام التنقّل
        # الثمانية بكولباك nv:c: (v60) — الأقسام الـ12 القديمة
        # لسه واصلة من بطاقات الأوضاع زي ما هي.
        check('v8 كيبورد: القائمة الـ inline الرئيسية (8 أقسام تنقّل v60)',
              len(mk) == 8 and [r[0]['callback_data'] for r in mk] == ['nv:c:' + k for k, _t, _i in B.NAV_CATS])

    print()
    if FAIL:
        print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
        sys.exit(1)
    print('اختبارات v8: كلها عدّت ✅')


if __name__ == '__main__':
    main()
