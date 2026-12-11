#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v6 — مرآة صيغة تقرير البوت القديم (Dark OSINT Hub) + لوحة الأقسام
اللي تحت الكيبورد.

الجزء الأول (المُلخّص): بنشغّل summarize.py على بيانات tuttosport.ly الحقيقية
وبنقارن المخرجات بنيويًا بصيغة البوت القديم سطر بسطر وقسم بقسم:
- summary.txt: نفس مغلف رسالة البوت القديم (التحية/الأداة والدومين/إجمالي
  الأسطر/العدّ بالأربع مستويات/سطر الحكم/ملحوظة ffuf/عناوين الشرح/سطر الصفحات).
- findings.txt: نفس عناوين الأدوات بالرموز ونفس صيغة البنود (- بند).
- report_ar.txt: نفس هيكل ملف البوت القديم (ترويسة/عدّ/الخلاصة بسرعة/
  === اللي لقيناه وشرحه === بكتل الشرح الأربع + فوتر تعليمي حرفي)،
  مع إثبات إن بيانات v5 الموحدة (إزالة تكرار/CVSS/مؤكدة-محتملة/الدليل)
  محفوظة كلها جوه الصيغة الجديدة — دي إعادة عرض مش تغيير بيانات.

الجزء التاني (البوت): لوحة المفاتيح اللي تحت (KB) لازم تكون موجودة من أول
تفاعل: /start و/menu بيركّبوها، ضغطة اسم قسم منها بتفتح القسم، وبتتركّب
تاني بعد تشغيل فحص وبعد الرجوع للرئيسية وبعد آخر صفحة نتائج — والقائمة
الـ inline الـ 12 قسم لسه شغالة زي ما هي.

التشغيل:  python3 tests/test_v6.py
"""
import importlib.util
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')
REAL = os.environ.get('REAL_SCAN', os.path.expanduser(
    '~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))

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
    return open(os.path.join(SAMPLES, name), encoding='utf-8', errors='replace').read()


def run_main(S, td, tool, domain):
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = tool
    os.environ['DOMAIN'] = domain
    os.environ['GITHUB_ENV'] = os.path.join(td, 'gh_env.txt')
    os.environ.pop('BASELINE_LEN', None)
    try:
        return S.main()
    finally:
        os.chdir(old)


FOOTER = ('ملحوظة: الشرح ده تعليمي ودفاعي مبني على نتائج أدوات الفحص نفسها، '
          'وأي بند مكتوب إنه اشتباه يبقى محتاج تحقق يدوي قبل ما يتحسب ثغرة مؤكدة.')
FFUF_NOTE = ('ملحوظة ffuf: أي مسارات رجعت بنفس حجم صفحة الأساس (الـ fallback) '
             'اتعاملنا معاها كضوضاء واتشالت من النتائج.')
LABELS = ['يعني إيه؟ ', 'الهكر ممكن يستغلها إزاي؟ ', 'يوصل لإيه منها؟ ', 'تتصلح إزاي؟ ']
SECTIONS_V6 = ['=== اللي لقيناه وشرحه ===', '=== نتائج مسجلة من غير شرح جاهز ===',
               '=== الاستطلاع والبنية التحتية ===', '=== حالة الأدوات ===']


def label_cycle_ok(text):
    """كل كتلة شرح فيها الأربع عناوين بترتيب البوت القديم، من غير زيادة ولا نقص."""
    seq = [ln for ln in text.splitlines() if any(ln.startswith(x) for x in LABELS)]
    if not seq or len(seq) % 4:
        return False
    return all(seq[i].startswith(LABELS[i % 4]) for i in range(len(seq)))


def main():
    S = load('summarize6', 'scanner/summarize.py')

    # ================= الجزء الأول (أ): بيانات حقيقية — tuttosport.ly =========
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(open(REAL, encoding='utf-8', errors='replace').read())
        run_main(S, td, 'full', 'tuttosport.ly')
        summary = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
        findings = open(os.path.join(td, 'findings.txt'), encoding='utf-8').read()
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))

        # ---- مغلف رسالة الملخص: نفس ترتيب وأسلوب البوت القديم ----
        sl = summary.splitlines()
        check('v6 ملخص: سطر التحية بتاع البوت القديم', sl[0] == 'خلص الفحص يا سامح ✅', sl[0])
        check('v6 ملخص: سطر الأداة والدومين', sl[1] == 'الأداة: full | الدومين: tuttosport.ly', sl[1])
        check('v6 ملخص: إجمالي أسطر التقرير', sl[2].startswith('إجمالي أسطر التقرير: '), sl[2])
        check('v6 ملخص: العدّ بالأربع مستويات',
              sl[3] == 'النتائج حسب الخطورة: حرجة 0 | عالية 1 | متوسطة 11 | منخفضة 10', sl[3])  # v80.4: عدّ ما بعد مراجعة الدقة (دمج جذري + رفض كاذب موثق في REVIEW-V80.4)
        # تحديث v80.5 (إفصاح بنمط ج-4): سطر الحكم القديم كان
        # بيقدّم أي خطورة عالية كخطر قائم حتى لو كلها «محتملة»
        # غير مثبتة — ده العيب نفسه في أمر المالك P3 (الخطورة ≠
        # الإثبات). العينة دي عاليتها الوحيدة محتملة، فالصياغة
        # الصحيحة دلوقتي هي صياغة الاشتباه. (لو فيه عالية مؤكدة
        # بترجع الصياغة الأصلية — المسار ده متغطي في
        # test_v80_5_confidence.)
        check('v6 ملخص: سطر الحكم للنتائج الخطيرة',
              sl[4] == 'خد بالك: فيه نتائج محتملة بخطورة تقديرية عالية — دي اشتباهات مش ثغرات مثبتة، ومحتاجة تحقق يدوي قبل أي حكم (التفاصيل في التقرير الكامل).', sl[4])
        # ملحوظة: سطر «حالة الأدوات» بيظهر بس لما فيه مانيفست أدوات جنب التقرير
        # (حالته متغطية في test_v2 حالة API) — العينة الحقيقية دي من غير مانيفست،
        # فملحوظة ffuf بتيجي بعد الحكم على طول زي البوت القديم.
        check('v6 ملخص: ملحوظة ffuf بنص البوت القديم الحرفي بعد الحكم', sl[5] == FFUF_NOTE, sl[5])
        check('v6 ملخص: عناوين الشرح مذكورة قبل الصفحة الأولى',
              'أهم اللي لقيته وشرحه بالمصري في ملف التقرير العربي اللي جاي مع دي:' in summary)
        check('v6 ملخص: سطر الصفحات الختامي بصيغة البوت القديم',
              bool(re.match(r'📄 صفحة 1 من \d+ — النتائج الكاملة \d+ نتيجة$', sl[-1])), sl[-1])
        check('v6 ملخص: جوه حد تيليجرام (≤ 4000)', len(summary) <= 4000, len(summary))

        # ---- findings.txt: عناوين الأدوات وبنودها زي البوت القديم ----
        for hdr in ('🌐 نتائج الاستطلاع (recon):', '🔌 البورتات والخدمات المفتوحة (nmap):',
                    '🎯 نتائج Nuclei:', '🕷️ أهم تنبيهات ZAP:', '🗂️ مسارات لقاها ffuf:',
                    '🌍 خدمات الويب الحية (httpx):'):
            check('v6 نتائج: عنوان %s' % hdr.split(':')[0], hdr in findings)
        # v74: عنوان testssl اختفى من العينة دي بالذات لأن بند
        # القسم الوحيد فيها كان سطر فشل الأداة «⚠️ testssl مقدرش
        # يشتغل» — وسطور الحالة مبقتش نتائج (A-04).
        check('v6 نتائج: عنوان testssl غايب (بنده الوحيد كان سطر فشل أداة)',
              '🔐 ملاحظات TLS/SSL (testssl):' not in findings)
        bad = [ln for ln in findings.splitlines()
               if ln.strip() and not ln.startswith('- ') and not ln.rstrip().endswith(':')]
        check('v6 نتائج: كل سطر إما عنوان أداة أو بند بصيغة «- »', not bad, bad[:3])

        # ---- report_ar.txt: هيكل ملف البوت القديم ----
        rl = rar.splitlines()
        check('v6 تقرير: الترويسة بصيغة البوت القديم',
              rl[0] == 'تقرير فحص full على tuttosport.ly — بالعربي وبالمصري', rl[0])
        check('v6 تقرير: سطر العدّ بعد الترويسة على طول',
              rl[1] == 'النتائج حسب الخطورة: حرجة 0 | عالية 1 | متوسطة 11 | منخفضة 10', rl[1])  # v80.4: نفس عدّ v80.4 الموثق
        check('v6 تقرير: سطر الإجمالي الموحد (بيانات v5 محفوظة)',
              'إجمالي النتائج الموحدة بعد إزالة التكرار: 130 (مؤكدة 16 | محتملة 112).' in rar)  # v80.4: −2 دمج جذري (CSP/HSTS عبر الأدوات) و4 حالات اتغيرت بمراجعة الدقة (2 رفض كاذب + دمج مؤكدتين)
        check('v6 تقرير: سطر «الخلاصة بسرعة» زي عينة brand1me',
              any(ln.startswith('الخلاصة بسرعة:') for ln in rl))
        idx = [rar.index(s) for s in SECTIONS_V6]
        check('v6 تقرير: الأقسام الأربعة بترتيبها (شرح ← بلا شرح ← بنية ← حالة أدوات)',
              idx == sorted(idx), idx)
        check('v6 تقرير: الفوتر التعليمي الحرفي آخر سطر',
              [ln for ln in rl if ln.strip()][-1] == FOOTER)
        check('v6 تقرير: كتل الشرح بالأربع عناوين وبترتيب البوت القديم',
              label_cycle_ok(rar) and rar.count('يعني إيه؟') >= 19, rar.count('يعني إيه؟'))
        # v80.4: 19 كتلة رئيسية (كانت 21) — كتلتا csp-missing وclickjacking
        # انتقلتا لقسم الإيجابيات الكاذبة لأن الحماية موثقة في نفس التشغيلة
        check('v6 تقرير: الشرح من حيث المبدأ (تعليمي مش خطوات استغلال)',
              'من حيث المبدأ' in rar)
        check('v6 تقرير: طرق إعادة الاختبار الدفاعية موجودة', 'إعادة الاختبار:' in rar and 'curl' in rar)

        # ---- حفظ البيانات: كل نتيجة موحدة من v5 ظاهرة في الصيغة الجديدة ----
        fl = fj['findings']
        check('v6 بيانات: 130 نتيجة موحدة (16 مؤكدة / 112 محتملة)',
              len(fl) == 130 and sum(1 for f in fl if f['status'] == 'Confirmed') == 16
              and sum(1 for f in fl if f['status'] == 'Potential') == 112,
              len(fl))
        missing = [f for f in fl
                   if f['title'] not in rar and (f.get('evidence') or '')[:30] not in rar]
        check('v6 بيانات: ولا نتيجة ضاعت في إعادة العرض', not missing,
              [f['title'] for f in missing][:3])
        check('v6 بيانات: سطور الحالات بعدد النتائج (مؤكدة ✅ / محتملة ⚠️)',
              rar.count('مؤكدة ✅') == 16 and rar.count('محتملة ⚠️') == 112,  # v80.4: مؤكدة 16 بعد الدمج والرفض الموثق
              (rar.count('مؤكدة ✅'), rar.count('محتملة ⚠️')))
        check('v6 بيانات: CVSS ظاهر لكل نتيجة', rar.count('CVSS تقديري') == 128,
              rar.count('CVSS تقديري'))
        # v80.4: 128 = مؤكدة+محتملة فقط؛ النتيجتان المرفوضتان (إيجابية
        # كاذبة) بتتعرض من غير CVSS تقديري بقصد (مفيش خطورة تُنسب لمرفوضة)

    # ================= الجزء الأول (ب): حالة ZAP اصطناعية =====================
    zap_rep = '=== zapapi ===\n' + sample('zapapi.md')
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(zap_rep)
        run_main(S, td, 'full', 'example.com')
        summary = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        sl = summary.splitlines()
        check('v6 ZAP: الملخص بيستخدم «الدومين» لأوضاع الفحص', sl[1] == 'الأداة: full | الدومين: example.com', sl[1])
        check('v6 ZAP: ترويسة التقرير بصيغة البوت القديم',
              rar.splitlines()[0] == 'تقرير فحص full على example.com — بالعربي وبالمصري')
        check('v6 ZAP: كتلة شرح كاملة بالأربع عناوين أو سطر «مفيش أنماط» الصريح',
              label_cycle_ok(rar) or 'مفيش أنماط ثغرات معروفة ظهرت في الفحص ده' in rar)

    # ================= الجزء الأول (ج): وضع فحص الكود ========================
    code_rep = ''
    for kind, conv in (('semgrep', S.convert_semgrep), ('gitleaks', S.convert_gitleaks),
                       ('trivy', S.convert_trivy), ('osv', S.convert_osv), ('retire', S.convert_retire)):
        with tempfile.TemporaryDirectory() as td2:
            o = os.path.join(td2, 'x.txt')
            conv(os.path.join(SAMPLES, kind + '.json'), o)
            code_rep += '=== %s ===\n%s\n' % (kind, open(o, encoding='utf-8').read())
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(code_rep)
        run_main(S, td, 'code', 'myuser/myrepo')
        summary = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        check('v6 كود: الملخص بيستخدم «الهدف» مش «الدومين»',
              summary.splitlines()[1] == 'الأداة: code | الهدف: myuser/myrepo', summary.splitlines()[1])
        check('v6 كود: ترويسة التقرير بصيغة البوت القديم',
              rar.splitlines()[0] == 'تقرير فحص code على myuser/myrepo — بالعربي وبالمصري')
        check('v6 كود: قسم البنية بيقول «لا ينطبق» صراحة (امتداد بنفس الأسلوب)',
              'لا ينطبق — ده فحص كود مصدري لريبو، مش فحص دومين حي.' in rar)

    # ================= الجزء التاني: لوحة الأقسام اللي تحت الكيبورد ==========
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod6', 'bot/bot.py')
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

        kb_rows_texts = [[b['text'] for b in row] for row in B.KB['keyboard']]
        check('v6 كيبورد: KB مش دائمة (is_persistent False — v8) وصفوفها هي KBROWS بالظبط',
              B.KB.get('is_persistent') is False and kb_rows_texts == B.KBROWS
              and sum(len(r) for r in kb_rows_texts) == 9)  # v81: ٩ أقسام تنقّل (Bug Bounty بأمر المالك)

        reset()
        B.handle_command(CHAT, OWNER, '/start')
        check('v6 كيبورد: /start بيعرض الترحيب + القائمة الـ inline',
              any(s[1] == B.WELCOME and s[2] == B.menu_kb() for s in sent))
        check('v6 كيبورد: /start بيركّب لوحة الأقسام اللي تحت من أول تفاعل',
              bool(sent) and sent[-1][2] == B.KB and sent[-1][1] == B.KB_HINT)

        reset()
        B.handle_command(CHAT, OWNER, '/menu')
        check('v6 كيبورد: /menu بيركّب لوحة الأقسام اللي تحت برضه',
              any(s[1] == B.WELCOME for s in sent) and bool(sent) and sent[-1][2] == B.KB)

        reset()
        # v60: ضغطة اسم قسم تنقّل من اللوحة اللي تحت بتفتح قائمته الهرمية
        B.handle_message(CHAT, OWNER, '🔍 فحوصات المواقع')
        check('v6 كيبورد: ضغطة اسم قسم من اللوحة اللي تحت بتفتح القسم',
              bool(sent) and sent[-1][1] == B.nav_cat_text('web'))

        # تشغيل فحص كامل التدفق (اعتماد + dispatch مُحاكى) — اللوحة لازم ترجع
        reset()
        B.save_approval('example.com', OWNER)
        B.guard_block_reason = lambda d: None  # الحارس ليه اختباراته في v2
        B.dispatch = lambda tool, domain, c, u, **kw: (77, None)
        B.start_scan(CHAT, OWNER, 'zap', 'example.com')
        check('v6 كيبورد: رسالة التشغيل 🚀 وصلت',
              any('🚀 اتشغل الفحص رقم 77' in s[1] for s in sent))
        check('v6 كيبورد: اللوحة اللي تحت اتركّبت تاني بعد تشغيل الفحص',
              bool(sent) and sent[-1][2] == B.KB)

        reset()
        tap('s:home')
        check('v6 كيبورد: الرجوع للرئيسية بيرجّع الترحيب ويركّب اللوحة اللي تحت',
              bool(edited) and edited[-1][2] == B.WELCOME
              and any(s[2] == B.KB for s in sent))

        reset()
        B.run_files = lambda rid: {'findings': 'سطر ١\nسطر ٢\nسطر ٣'}
        tap('pg:7:1')
        check('v6 كيبورد: آخر صفحة نتائج بتركّب اللوحة اللي تحت بعد التسليم',
              bool(edited) and any(s[2] == B.KB for s in sent))

        mk = B.menu_kb()['inline_keyboard']
        # v60: القائمة الـ inline بقت أقسام التنقّل الثمانية (nv:c:)
        check('v6 كيبورد: القائمة الـ inline الـ 8 أقسام تنقّل',
              len(mk) == 9 and [r[0]['callback_data'] for r in mk] == ['nv:c:' + k for k, _t, _i in B.NAV_CATS])

    print()
    if FAIL:
        print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
        sys.exit(1)
    print('اختبارات v6: كلها عدّت ✅')


if __name__ == '__main__':
    main()
