#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v45 — «اختبار الوعي الأمني» (/quiz).

طلب المالك: اختبار وعي أمني قصير ومسلّي جوه البوت بيعلّم
وهو بيختبر — جولة 5 أسئلة اختيارات من بنك أسئلة بالمصري،
تغذية فورية بشرح «ليه»، وحكم أخير مربوط بالنتيجة.

التصميم (التفاصيل في TESTS-V45.md):
- البنك QUIZ_BANK في bot.py: 32 سؤال أصلي بالمصري، كل سؤال
  (موضوع، نص، 4 اختيارات، فهرس الصح، شرح ليه) — دفاعي بس.
- الجولة في الجلسة (await == 'quiz') والإجابات بأزرار
  qz:a:<رقم> والتغذية بتعدّل رسالة السؤال، والمتابعة qz:next
  وجولة جديدة qz:new.
- أحسن نتيجة بس بتتخزن (جدول quiz_scores — نمط جدول
  verifications بتاع v26) وبتظهر في بدء الجولات الجاية.
- تذكير أسبوعي quiz-nudge.yml: دعوة سطر واحد بس — مفيهوش
  أي محتوى أسئلة (البنك في bot.py بس).

التشغيل:  python3 tests/test_v45.py
"""
import importlib.util
import os
import sqlite3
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
    DBF = os.path.join(td, 'b.db')
    os.environ['DB_PATH'] = DBF
    B = load('botmod45', 'bot/bot.py')
    OWNER, OTHER, CHAT = 123, 999, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()

    def texts():
        return [t for _c, t, _m in sent]

    def cb(data, user=OWNER, mid=42):
        return {'id': 'cbq', 'data': data, 'from': {'id': user},
                'message': {'chat': {'id': CHAT}, 'message_id': mid}}

    def cur_q(user=OWNER):
        s = B.sessions[user]
        return B.QUIZ_BANK[s['qz_round'][s['qz_pos']]]

    def answer(user, correct=True, mid=42):
        """دوسة إجابة على السؤال الحالي عبر handle_callback."""
        q = cur_q(user)
        opt = q['c'] if correct else (q['c'] + 1) % len(q['o'])
        B.handle_callback(cb('qz:a:%d' % opt, user=user, mid=mid))

    def play_round(user, n_correct, seed=None):
        """جولة كاملة: أول n_correct إجابات صح والباقي غلط."""
        reset()
        B.start_quiz(CHAT, user, seed=seed)
        for i in range(B.QUIZ_PER_ROUND):
            answer(user, correct=(i < n_correct))
            B.handle_callback(cb('qz:next', user=user))
        return edited[-1][2] if edited else ''

    # =================================================== البنك ==
    bank = B.QUIZ_BANK
    check('v45: البنك فيه 30 سؤال على الأقل (المبني: 32)',
          len(bank) >= 30, len(bank))
    check('v45: كل سؤال سليم البنية (نص + 3-4 اختيارات مختلفة + فهرس صح صالح + شرح ليه + موضوع)',
          all(isinstance(q.get('q'), str) and q['q'].strip()
              and 3 <= len(q.get('o', [])) <= 4
              and len(set(q['o'])) == len(q['o'])
              and isinstance(q.get('c'), int) and 0 <= q['c'] < len(q['o'])
              and isinstance(q.get('w'), str) and len(q['w']) >= 40
              and isinstance(q.get('t'), str) and q['t'].strip()
              for q in bank))
    qs = [' '.join(q['q'].split()) for q in bank]
    check('v45: مفيش سؤال مكرر في البنك', len(set(qs)) == len(qs))
    topics = {q['t'] for q in bank}
    check('v45: البنك بيغطي مواضيع عالم البوت (تصيّد/مرور/2FA/صور وواي فاي وتحديثات ونسخ وهندسة وكروت وخصوصية)',
          topics == {'تصيّد وروابط', 'كلمات المرور والتسريبات', 'التحقق بخطوتين',
                     'بيانات الصور والموقع', 'واي فاي عام', 'التحديثات',
                     'النسخ الاحتياطي', 'الهندسة الاجتماعية', 'أمان الكروت',
                     'إعدادات الخصوصية'}, topics)
    from collections import Counter
    dist = Counter(q['c'] for q in bank)
    check('v45: توزيع فهرس الإجابة الصح مش منحاز (≥3 فهارس مستخدمة وأكبر حصة ≤50%)',
          len(dist) >= 3 and max(dist.values()) <= len(bank) // 2, dict(dist))
    bad_tokens = ('sqlmap', 'metasploit', 'payload', 'حمولة هجومية',
                  'خطوات الاستغلال', 'ثغّرة بنفسك')
    blob = ' '.join(q['q'] + ' ' + ' '.join(q['o']) + ' ' + q['w'] for q in bank)
    check('v45: البنك دفاعي بس — مفيش أي محتوى هجومي/خطوات تنفيذ',
          not any(tok in blob for tok in bad_tokens))

    # =================================================== السحب ==
    d1, d2 = B.quiz_draw(7), B.quiz_draw(7)
    check('v45: السحب بنفس البذرة حتمي (نفس الجولة)', d1 == d2, d1)
    check('v45: جولة = 5 أسئلة مختلفة من غير تكرار، فهارسها جوه البنك',
          len(d1) == B.QUIZ_PER_ROUND == 5 and len(set(d1)) == 5
          and all(0 <= i < len(bank) for i in d1))
    seen = set()
    for s in range(60):
        seen.update(B.quiz_draw(s))
    check('v45: عبر بذور كتير، كل أسئلة البنك قابلة للظهور',
          seen == set(range(len(bank))), len(seen))

    # =================================================== الحكم ==
    bands = [B.quiz_verdict(s, 5)[0] for s in range(6)]
    check('v45: أحكام الجولة 5 نطاقات متدرجة (5=🏆، 4=💪، 3=👍، 2=⚠️، 0-1=🚨)',
          bands[5].startswith('🏆') and bands[4].startswith('💪')
          and bands[3].startswith('👍') and bands[2].startswith('⚠️')
          and bands[1].startswith('🚨') and bands[0].startswith('🚨'), bands)
    check('v45: كل حكم وراه سطر نصيحة غير فاضي',
          all(B.quiz_verdict(s, 5)[1].strip() for s in range(6)))

    # ================================================ قاعدة البيانات ==
    B.db().close()  # أول نداء db() بيخلق كل الجداول (بتتخلق كسولًا)
    conn = sqlite3.connect(DBF)
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    check('v45: جدول quiz_scores بيتخلق مع باقي الجداول (نمط v26)',
          'quiz_scores' in tables, tables)
    check('v45: مستخدم ملعبش قبل كده → أحسن نتيجة None',
          B.quiz_best(4242) is None)
    B.quiz_record_score(4242, 3)
    B.quiz_record_score(4242, 2)
    check('v45: نتيجة أضعف مبتوطّيش أحسن نتيجة', B.quiz_best(4242) == 3)
    B.quiz_record_score(4242, 5)
    check('v45: نتيجة أعلى بترفع أحسن نتيجة', B.quiz_best(4242) == 5)
    conn = sqlite3.connect(DBF)
    row = conn.execute('SELECT best, rounds FROM quiz_scores WHERE user_id=4242').fetchone()
    conn.close()
    check('v45: عدّاد الجولات بيزيد مع كل تسجيل (3 جولات)', row == (5, 3), row)
    check('v45: نتائج مستخدم تاني منفصلة تمامًا', B.quiz_best(777) is None)

    # ================================================= بدء الجولة ==
    reset()
    B.handle_command(CHAT, OWNER, '/quiz')
    sess = B.sessions.get(OWNER, {})
    check('v45: /quiz بيسلّح جلسة اختبار بجولة مسحوبة ونتيجة صفر',
          sess.get('await') == 'quiz' and len(sess.get('qz_round', [])) == 5
          and sess.get('qz_pos') == 0 and sess.get('qz_score') == 0
          and sess.get('qz_answered') is False, sess)
    check('v45: رسالة البدء بتشرح الجولة (5 أسئلة من البنك + الشرح هو الدرس)',
          any('اختبار الوعي الأمني' in t and 'بنك' in t for t in texts()))
    qtexts = [t for t in texts() if 'سؤال 1 من 5' in t]
    check('v45: أول سؤال بيتبعت كنص فيه رقمه وموضوعه ونتيجتك',
          len(qtexts) == 1 and cur_q()['q'] in qtexts[0]
          and cur_q()['t'] in qtexts[0], qtexts)
    qkb = [m for _c, t, m in sent if 'سؤال 1 من 5' in t][0]
    datas = [b['callback_data'] for row in qkb['inline_keyboard'] for b in row]
    check('v45: أزرار السؤال: اختيار لكل صف بصيغة qz:a:<رقم> + زرار إنهاء cx أخير',
          datas == ['qz:a:%d' % i for i in range(len(cur_q()['o']))] + ['cx'], datas)

    # أحسن نتيجة بتظهر في بدء الجولة اللي بعد تسجيلها
    B.quiz_record_score(OWNER, 4)
    reset()
    B.start_quiz(CHAT, OWNER, seed=3)
    check('v45: رسالة البدء بتعرض أحسن نتيجة مسجلة',
          any('أحسن نتيجة ليك لحد دلوقتي: 4 من 5' in t for t in texts()))

    # ================================================= التغذية ==
    reset()
    B.start_quiz(CHAT, OWNER, seed=7)
    q = cur_q()
    answer(OWNER, correct=True)
    fb = edited[-1][2]
    check('v45: إجابة صح → تغذية ✅ فيها الشرح والنتيجة 1',
          '✅ إجابة صحيحة' in fb and q['w'] in fb and 'نتيجتك: 1 من 1' in fb, fb)
    check('v45: بعد التغذية فيه زرار متابعة qz:next',
          any(b['callback_data'] == 'qz:next'
              for row in edited[-1][3]['inline_keyboard'] for b in row))
    answered.clear()
    B.handle_callback(cb('qz:a:%d' % q['c']))
    check('v45: دوسة تانية على نفس السؤال بتترد بتنبيه والنتيجة مبتتغيرش',
          any('اتجاوب خلاص' in (t or '') for _i, t in answered)
          and B.sessions[OWNER]['qz_score'] == 1)
    B.handle_callback(cb('qz:next'))
    check('v45: qz:next بعد الإجابة بيعدّل الرسالة للسؤال اللي بعده',
          'سؤال 2 من 5' in edited[-1][2]
          and B.sessions[OWNER]['qz_pos'] == 1
          and B.sessions[OWNER]['qz_answered'] is False)
    q2 = cur_q()
    answer(OWNER, correct=False)
    fb = edited[-1][2]
    check('v45: إجابة غلط → تغذية ❌ بتسمّي الإجابة الصحيحة والشرح، والنتيجة ثابتة',
          '❌ مش صح' in fb and q2['o'][q2['c']] in fb and q2['w'] in fb
          and 'نتيجتك: 1 من 2' in fb, fb)

    # متابعة قبل الإجابة → تنبيه ومفيش تقدّم
    reset()
    B.start_quiz(CHAT, OWNER, seed=11)
    B.handle_callback(cb('qz:next'))
    check('v45: qz:next قبل ما تجاوب → تنبيه «جاوب الأول» ومفيش تقدّم',
          any('جاوب السؤال الحالي الأول' in (t or '') for _i, t in answered)
          and B.sessions[OWNER]['qz_pos'] == 0)
    # اختيار بره النطاق → تنبيه والسؤال لسه مفتوح
    answered.clear()
    B.handle_callback(cb('qz:a:9'))
    check('v45: اختيار بره نطاق الاختيارات → تنبيه والسؤال مبيتحسبش متجاوب',
          any('مش سليم' in (t or '') for _i, t in answered)
          and B.sessions[OWNER]['qz_answered'] is False)

    # ================================================= جولة كاملة ==
    final = play_round(OWNER, 3, seed=5)
    check('v45: جولة كاملة (3 صح من 5) → رسالة نهائية بالنتيجة والحكم 👍',
          '🏁 خلصت الجولة' in final and 'نتيجتك: 3 من 5' in final
          and '👍' in final, final)
    check('v45: الجلسة بتتمسح بعد نهاية الجولة', OWNER not in B.sessions)
    check('v45: النتيجة اتسجلت (أحسن نتيجة = الأعلى بين المسجل والجديد)',
          B.quiz_best(OWNER) == 4, B.quiz_best(OWNER))
    final5 = play_round(OWNER, 5, seed=6)
    check('v45: جولة كاملة صح → حكم 🏆 وأحسن نتيجة بقت 5',
          'نتيجتك: 5 من 5' in final5 and '🏆' in final5
          and B.quiz_best(OWNER) == 5)
    reset()
    B.start_quiz(CHAT, OWNER, seed=6)
    check('v45: بدء جولة بعد تسجيل 5 بيعرض «أحسن نتيجة: 5»',
          any('أحسن نتيجة ليك لحد دلوقتي: 5 من 5' in t for t in texts()))

    # جولة جديدة من زرار النتيجة
    reset()
    B.handle_callback(cb('qz:new'))
    check('v45: زرار «🔁 جولة جديدة» (qz:new) بيبدأ جولة نضيفة فورًا',
          B.sessions.get(OWNER, {}).get('await') == 'quiz'
          and B.sessions[OWNER]['qz_score'] == 0
          and any('سؤال 1 من 5' in t for t in texts()))

    # ============================================ إعادة بدء وهجران ==
    reset()
    B.start_quiz(CHAT, OWNER, seed=7)
    answer(OWNER, correct=True)
    B.handle_command(CHAT, OWNER, '/quiz')
    sess = B.sessions[OWNER]
    check('v45: /quiz في نص الجولة بيرسّت الجولة بأمان (موضع ونتيجة صفر)',
          sess['qz_pos'] == 0 and sess['qz_score'] == 0
          and sess['qz_answered'] is False)
    B.handle_callback(cb('cx'))
    check('v45: إنهاء الجولة بـ cx بيمسح الجلسة', OWNER not in B.sessions)
    answered.clear()
    B.handle_callback(cb('qz:a:0'))
    check('v45: دوسة qz:a بعد الهجران → تنبيه «مش شغالة» من غير أي انهيار',
          any('مش شغالة' in (t or '') for _i, t in answered))
    answered.clear()
    B.handle_callback(cb('qz:next'))
    check('v45: دوسة qz:next من غير جلسة → نفس التنبيه الصادق',
          any('مش شغالة' in (t or '') for _i, t in answered))

    # نص عادي في نص الجولة → تذكير والجولة سليمة
    reset()
    B.start_quiz(CHAT, OWNER, seed=7)
    B.handle_message(CHAT, OWNER, 'أي كلام')
    check('v45: نص عادي في نص الجولة → تذكير إن الإجابات من الأزرار والجولة سليمة',
          any('الاختبار شغال' in t for t in texts())
          and B.sessions[OWNER]['await'] == 'quiz'
          and B.sessions[OWNER]['qz_pos'] == 0)

    # ================================================= العزل ==
    reset()
    B.start_quiz(CHAT, OWNER, seed=7)
    B.start_quiz(CHAT, OTHER, seed=7)
    answer(OWNER, correct=True)
    check('v45: عزل الجلسات — إجابة المالك مبتأثرش على جلسة مستخدم تاني',
          B.sessions[OWNER]['qz_score'] == 1
          and B.sessions[OTHER]['qz_score'] == 0
          and B.sessions[OTHER]['qz_answered'] is False)
    def play_round_direct(user, n_correct, seed=None):
        """جولة كاملة بدوال v45 مباشرة (من غير بوابة handle_callback
        المحفوظة للمالك) — لاختبار عزل مستخدم تاني."""
        reset()
        B.start_quiz(CHAT, user, seed=seed)
        for i in range(B.QUIZ_PER_ROUND):
            q = cur_q(user)
            opt = q['c'] if i < n_correct else (q['c'] + 1) % len(q['o'])
            B.quiz_answer({'id': 'cbq'}, CHAT, user, 42, opt)
            B.quiz_next({'id': 'cbq'}, CHAT, user, 42)
        return edited[-1][2] if edited else ''

    final_other = play_round_direct(OTHER, 0, seed=8)
    check('v45: جولة مستخدم تاني (0 صح) → حكم 🚨 ونتيجته لوحده في القاعدة',
          '🚨' in final_other and B.quiz_best(OTHER) == 0
          and B.quiz_best(OWNER) == 5)

    # ================================================= التوصيلات ==
    check('v45: /quiz موجود في نص المساعدة', '/quiz' in B.HELP)
    check('v45: بطاقة «🧠 اختبار الوعي الأمني» في قسم المساعدة وبتشاور على /quiz',
          ('🧠 اختبار الوعي الأمني', ('cmd', '/quiz')) in B.SEC_ACT['help'])
    check('v45: نص قسم المساعدة بيشرح الاختبار',
          'اختبار الوعي الأمني' in B.SEC_TEXT['help'] and '/quiz' in B.SEC_TEXT['help'])
    check('v45: الأقسام لسه 12 (البطاقة جوه قسم المساعدة مش قسم جديد)',
          len(B.SECTIONS) == 12)
    reset()
    idx_qz = [i for i, (_l, v) in enumerate(B.SEC_ACT['help'])
              if v == ('cmd', '/quiz')][0]
    B.handle_callback(cb('s:t:help:%d' % idx_qz))
    check('v45: زرار البطاقة في قسم المساعدة بيبدأ جولة (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'quiz')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v45 حارس: معالجات qz واحدة بس لكل نوع (مفيش تصادم بادئة)',
          src.count("data.startswith('qz:a:')") == 1
          and src.count("data == 'qz:next'") == 1
          and src.count("data == 'qz:new'") == 1)
    known_prefixes = ('s:', 'run:', 'pg:', 'pgn:', 'xp:', 'pdf:', 'vx:', 'shr:',
                      'dfp:', 'df:', 'wf:', 'stg:', 'tl:', 'asm:', 'vfl:', 'vfn:',
                      'vf:', 'vfc:', 'm:', 'tool:', 'attest:', 'rs:', 'locx:')
    check('v45 حارس: البادئة qz مش بتتصادم مع أي بادئة قديمة (ولا هي بادئة لواحدة منها)',
          not any('qz'.startswith(p) or p.startswith('qz')
                  for p in known_prefixes))
    v45_sec = src.split('«اختبار الوعي الأمني» (v45)')[1].split('«اشرح CVE» (v18)')[0]
    check('v45 حارس: قسم v45 محلي بالكامل — مفيش أي عميل شبكة',
          'urlopen' not in v45_sec and 'urllib' not in v45_sec
          and 'api.telegram' not in v45_sec and 'gh(' not in v45_sec)
    check('v45 حارس: قسم v45 مفيهوش عبارات محظورة من شرائح النسخ اللي قبله',
          'صاحب الحساب هو' not in v45_sec and 'بيثبت إنه' not in v45_sec
          and '_ip_blocked' not in v45_sec)

    # ================================================ الـ workflow ==
    wf_path = os.path.join(ROOT, '.github', 'workflows', 'quiz-nudge.yml')
    wf = open(wf_path, encoding='utf-8').read() if os.path.exists(wf_path) else ''
    check('v45: ملف التذكير الأسبوعي quiz-nudge.yml موجود', bool(wf))
    check('v45: التذكير مجدول أسبوعيًا (خميس 10:23 UTC) + تشغيل يدوي',
          'cron: "23 10 * * 4"' in wf and 'workflow_dispatch' in wf)
    check('v45: التذكير بيبعت دعوة سطر واحد لتيليجرام بالأسرار الموجودة أصلًا',
          'sendMessage' in wf and '/quiz' in wf
          and 'secrets.TELEGRAM_TOKEN' in wf and 'secrets.OWNER_CHAT_ID' in wf)
    check('v45: الـ workflow مفيهوش أي محتوى أسئلة (البنك في bot.py بس)',
          'QUIZ_BANK' not in wf
          and not any(q['q'][:25] in wf for q in bank))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v45: كلها عدّت ✅')
