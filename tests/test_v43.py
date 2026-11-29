#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v43 — «نسخة التقرير القابلة للمشاركة» (shr:).

طلب المالك: من أي فحص مكتمل يقدر يولّد نسخة منقّحة من التقرير
يقدر يبعتها لغيره (مطوّر/شركة استضافة/صديق): نفس النتائج
والشروحات والخطورة والترتيب، والمعرّفات الحساسة متخفية بقواعد
حتمية موثّقة:

- دومين الموقع ومضيفاته → target.example (البنية محفوظة).
- IPv4 → قناع كامل مرقّم x.x.x.<n> (ترقيم ثابت بالظهور)،
  وIPv6 المضغوطة → x::x.
- الإيميلات → جزء محلي مخفي (أول حرف + ***)، والأرقام →
  ***** + آخر رقمين، وأسماء المستخدمين/الأسماء من سجلات
  التشغيلة نفسها → «مستخدم مخفي»/«اسم مخفي».
- الأسرار إخفاء كامل دايمًا: مفتاح=قيمة وJWT وUUID وسلاسل
  توكن طويلة وبقايا الأقنعة الجزئية بتاعة التقرير الأصلي.
- الروابط: مضيف بالقاعدة، مسار محفوظ إلا حتت التوكن،
  وبارامترات الاستعلام بتتشال.
- المنافذ والـ CVE والخطورة والعناوين والشروحات زي ما هي.

الثوابت المُختبَرة سلوكيًا: أي معرّف من العينات (الدومين،
أي IP، الجزء المحلي لأي إيميل، أي قيمة سر، أي رقم، اسم
المستخدم) مش بيظهر في أي حتة في المخرجات (من غير حساسية
حروف) — وعدد الأسطر وتسلسل الخطورة وترتيب النتائج زي الأصل،
والسطر العربي النقي بيعدي زي ما هو بالحرف.

التوليد بوت جانبي من artifacts التشغيلة (report_ar.txt +
findings.json) من غير أي تغيير workflow و من غير أي اتصال
شبكي في قسم v43 نفسه (التنزيل هو run_files الجاهز).

التشغيل:  python3 tests/test_v43.py
"""
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import zipfile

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

# ---------------------------------------------------------- العينات --
DOM = 'tuttosport.ly'
IP1, IP2 = '102.213.180.6', '185.10.20.30'
SECRET = 'ZXCVBNM1234567890qwertyuiopASDFGHJKLzxcvbnm1234567890'
JWT = ('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
       'eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAA')
MD5 = '5d41402abc4b2a76b9719d911017c592'
SHA256 = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
EMAIL_OWNER = 'sameh.mokhtar@gmail.com'
PHONE_E164, PHONE_RAW = '+201095488456', '01095488456'
PURE_AR = 'سطر عربي نقي تمامًا من غير أي معرّفات حساسة خالص'

F1 = {'id': 'a1', 'type': 't', 'title': 'تسريب أسرار في ملف إعدادات',
      'tools': ['nuclei'], 'target': 'https://tuttosport.ly/.env',
      'evidence': 'api_key = ' + SECRET, 'cvss': 9.8,
      'severity': 'حرجة', 'status': 'Confirmed', 'explainer_id': None}
F2 = {'id': 'a2', 'type': 't', 'title': 'إصدار قديم فيه ثغرة معروفة',
      'tools': ['nuclei'], 'target': 'http://102.213.180.6:8080/wp-login.php',
      'evidence': 'WordPress 5.8 — CVE-2021-44228', 'cvss': 7.5,
      'severity': 'عالية', 'status': 'Potential', 'explainer_id': None}
F3 = {'id': 'a3', 'type': 't', 'title': 'غياب ترويسات حماية',
      'tools': ['nikto'], 'target': 'https://api.tuttosport.ly/',
      'evidence': 'مفيش HSTS', 'cvss': 5.3,
      'severity': 'متوسطة', 'status': 'Potential', 'explainer_id': None}
SCAN_FJ = {'domain': DOM, 'tool': 'full',
           'generated_at': '2026-11-29T00:00:00Z',
           'counts': {'critical': 1, 'high': 1, 'medium': 1, 'low': 0},
           'findings': [F1, F2, F3]}

REPORT_AR = '\n'.join([
    'تقرير فحص full على tuttosport.ly — بالعربي وبالمصري',
    'النتائج حسب الخطورة: حرجة 1 | عالية 1 | متوسطة 1 | منخفضة 0',
    'إجمالي النتائج الموحدة بعد إزالة التكرار: 3 (مؤكدة 1 | محتملة 2).',
    '=== اللي لقيناه وشرحه ===',
    '• تسريب أسرار في ملف إعدادات (حرجة)',
    '  الهدف: https://tuttosport.ly/.env',
    '  الدليل: api_key = ' + SECRET,
    '• إصدار قديم فيه ثغرة معروفة (عالية)',
    '  الهدف: http://102.213.180.6:8080/wp-login.php — السيرفر 102.213.180.6 والاحتياطي 185.10.20.30',
    '  الدليل: WordPress 5.8 — CVE-2021-44228 على المنفذ 8080',
    '• غياب ترويسات حماية (متوسطة)',
    '  الهدف: https://api.tuttosport.ly/',
    'رابط خارجي: https://tuttosport.ly/reset?token=' + MD5 + '&lang=ar',
    'توكن جلسة: ' + JWT,
    'بقايا قناع جزئي: gsk_ab12…zz و abcdef…42',
    'هاشات: ' + MD5 + ' و ' + SHA256,
    'إيميل الأدمن admin@tuttosport.ly وإيميل المالك ' + EMAIL_OWNER,
    'التواصل: ' + PHONE_E164 + ' أو ' + PHONE_RAW,
    'معرّف جلسة: 123e4567-e89b-12d3-a456-426614174000',
    'إصدار مش IP: 999.1.1.1 وتاريخ 2026-11-29',
    PURE_AR,
]) + '\n'

SELF_FJ = {'domain': 'u:samehx99,e:%s,p:%s' % (EMAIL_OWNER, PHONE_E164),
           'tool': 'selfreport',
           'counts': {'identifiers': 2, 'usernames': 1},
           'identifiers': [
               {'id': EMAIL_OWNER, 'kind': 'email', 'status': 'found',
                'breaches': [{'name': 'LinkedIn'}]},
               {'id': PHONE_E164, 'kind': 'phone',
                'status': 'unsupported', 'breaches': []}],
           'numbers': [{'input': PHONE_RAW, 'e164': PHONE_E164,
                        'valid': True}],
           'usernames': [{'user': 'samehx99', 'accounts': 2}]}
SELF_REPORT = '\n'.join([
    'بصمتك الرقمية — samehx99',
    'حساب: https://github.com/samehx99 وحساب تاني https://www.twitter.com/samehx99/',
    'الإيميل ' + EMAIL_OWNER + ' ظهر في اختراق LinkedIn',
    'الرقم ' + PHONE_E164 + ' (' + PHONE_RAW + ') سليم',
]) + '\n'

OLD_REPORT = 'تقرير قديم على oldsite.example والسيرفر 91.198.174.10\n'


def sev_seq(text):
    return re.findall(r'حرجة|عالية|متوسطة|منخفضة', text)


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


FULL_ZIP = make_zip({'findings.txt': 'نتائج',
                     'report_ar.txt': REPORT_AR,
                     'explained.txt': 'شرح 1\n<<<PAGEBREAK>>>\nشرح 2',
                     'findings.json': json.dumps(SCAN_FJ, ensure_ascii=False)})
SELF_ZIP = make_zip({'findings.txt': 'نتائج', 'report_ar.txt': SELF_REPORT,
                     'findings.json': json.dumps(SELF_FJ, ensure_ascii=False)})
OLD_ZIP = make_zip({'findings.txt': 'نتائج قديمة', 'report_ar.txt': OLD_REPORT})
PDFONLY_ZIP = make_zip({'report.pdf': b'%PDF-fake'})

B = load('botmod43', 'bot/bot.py')
OWNER, OTHER, CHAT = 123, 999, 555

# ------------------------------------------------- وحدات الإخفاء --
check('v43 قناع إيميل: جزء محلي طويل → أول حرف + ***',
      B.shr_mask_email(EMAIL_OWNER) == 's***@gmail.com')
check('v43 قناع إيميل: جزء محلي قصير → *** بس',
      B.shr_mask_email('ab@x.com') == '***@x.com')
check('v43 قناع رقم: آخر رقمين بس بيبانوا',
      B.shr_mask_phone(PHONE_E164) == '*****56'
      and B.shr_mask_phone(PHONE_RAW) == '*****56')

# ------------------------------------------------- تجميع السياق --
ctx = B.shr_collect_ctx('full', DOM, SCAN_FJ)
check('v43 سياق فحص موقع: الدومين من findings.json',
      ctx['domains'] == [DOM], ctx)
ctx_self = B.shr_collect_ctx('selfreport',
                             'u:samehx99,e:%s,p:%s' % (EMAIL_OWNER, PHONE_E164),
                             SELF_FJ)
check('v43 سياق بصمة: إيميل ورقم واسم مستخدم من السجلات والهدف',
      EMAIL_OWNER in ctx_self['emails'] and PHONE_E164 in ctx_self['phones']
      and PHONE_RAW in ctx_self['phones']
      and 'samehx99' in ctx_self['usernames'], ctx_self)
check('v43 سياق بصمة: هدف مركّب مش بيتلقط كدومين',
      ctx_self['domains'] == [], ctx_self['domains'])
ctx_bad = B.shr_collect_ctx('full', 'x', {'domain': 'not/a/domain'})
check('v43 سياق: قيمة فيها / بتترفض كدومين',
      ctx_bad['domains'] == [], ctx_bad)
ctx_id = B.shr_collect_ctx('identity', 'samehx99', {'tool': 'identity'})
check('v43 سياق هوية: هدف الهوية بيتصنف اسم مستخدم',
      'samehx99' in ctx_id['usernames'], ctx_id)
ctx_inv = B.shr_collect_ctx('investigate', '',
                            {'tool': 'investigate',
                             'seed': {'kind': 'email', 'value': EMAIL_OWNER}})
check('v43 سياق محاكاة: بذرة الإيميل من findings.json',
      EMAIL_OWNER in ctx_inv['emails'], ctx_inv)

# ------------------------------------------- تنقيح فحص موقع كامل --
out, stats = B.shr_redact_text(REPORT_AR, ctx)
low = out.lower()
FORBIDDEN = (DOM, 'tuttosport', IP1, IP2, '102.213', '185.10',
             'sameh.mokhtar', 'admin@', SECRET, 'eyJhbGci', MD5,
             SHA256, '1095488456', '01095488456', '123e4567',
             'gsk_ab12', 'abcdef…42')
check('v43 حظر: ولا معرّف من العينة بيظهر في النسخة (حالة حروف لا تهم)',
      all(f.lower() not in low for f in FORBIDDEN),
      [f for f in FORBIDDEN if f.lower() in low])
check('v43 بدائل: الدومين والمضيف الفرعي بقوا target.example',
      'على target.example' in out and 'api.target.example' in out)
check('v43 بدائل: الـ IP بقى قناع مرقّم ثابت (نفس العنوان = نفس القناع)',
      out.count('x.x.x.1') == 2 and 'x.x.x.2' in out)
check('v43 بدائل: الإيميلات اتقنعت (نطاق الموقع بقى target.example)',
      's***@gmail.com' in out and 'a***@target.example' in out)
check('v43 بدائل: الرقمين بقوا *****56',
      out.count('*****56') == 2)
check('v43 محفوظ: CVE والمنفذ والإصدار اللي مش IP والتاريخ زي ما هي',
      'CVE-2021-44228' in out and '8080' in out
      and '999.1.1.1' in out and '2026-11-29' in out)
check('v43 محفوظ: تسلسل الخطورة في النسخة = الأصل بالحرف',
      sev_seq(out) == sev_seq(REPORT_AR),
      (sev_seq(REPORT_AR), sev_seq(out)))
check('v43 محفوظ: عدد الأسطر = الأصل (استبدال نصي بس)',
      len(out.splitlines()) == len(REPORT_AR.splitlines()))
check('v43 محفوظ: ترتيب عناوين النتائج التلاتة زي الأصل',
      out.index('تسريب أسرار') < out.index('إصدار قديم')
      < out.index('غياب ترويسات'))
check('v43 محفوظ: السطر العربي النقي بيعدي زي ما هو بالحرف',
      PURE_AR in out)
check('v43 إحصاءات: كل الفئات اتعدّت (دومين/IP/إيميل/رقم/سر/روابط)',
      all(stats[k] > 0 for k in ('domains', 'ips', 'emails', 'phones',
                                 'secrets', 'urls')), stats)
out2, _ = B.shr_redact_text(out, B.shr_collect_ctx('full', '', {}))
check('v43 ثبات: إعادة تنقيح النسخة مش بتغيّر البدائل نفسها',
      'target.example' in out2 and 'x.x.x.1' in out2
      and 's***@gmail.com' in out2)

# --------------------------------------------- تنقيح بصمة/تسريبات --
out_s, stats_s = B.shr_redact_text(SELF_REPORT, ctx_self)
low_s = out_s.lower()
check('v43 بصمة حظر: اسم المستخدم والإيميل والرقم مش في أي حتة (ولا جوه الروابط)',
      all(f not in low_s for f in ('samehx99', 'sameh.mokhtar',
                                   '1095488456', '01095488456')))
check('v43 بصمة: اسم منصة الحساب واسم الاختراق العلنيين بيضلوا (مش معرّفات المالك)',
      'github.com' in out_s and 'LinkedIn' in out_s
      and '«مستخدم مخفي»' in out_s)

# ------------------------------------------------------ الترويسة --
hdr = B.shr_header('full', stats, 3)
check('v43 ترويسة: فيها النوع وعدد النتائج والفئات بالأعداد والتحذير',
      'فحص full' in hdr and 'عدد النتائج في النسخة دي: 3' in hdr
      and 'دومين الموقع ومضيفاته: %d' % stats['domains'] in hdr
      and 'راجع النسخة دي بعينك' in hdr)
hdr0 = B.shr_header('full', {k: 0 for k in stats}, None)
check('v43 ترويسة: صفر استبدالات → سطر صادق إن مفيش معرّفات اتلقت',
      'ملقاش معرّفات حساسة' in hdr0 and 'عدد النتائج' not in hdr0)

# --------------------------------------------------------- البناء --
txt_b, st_b = B.shr_build_shareable('full', DOM,
                                    {'report_ar': REPORT_AR.encode('utf-8'),
                                     'explained': None, 'findings': None,
                                     'findings_json': SCAN_FJ})
check('v43 بناء: من report_ar (بايتات) + ترويسة + جسم منقّح',
      txt_b is not None and txt_b.startswith('🤝 نسخة منقّحة للمشاركة')
      and DOM not in txt_b and 'target.example' in txt_b)
txt_e, _ = B.shr_build_shareable(
    'full', DOM, {'report_ar': None,
                  'explained': 'شرح عن tuttosport.ly\n<<<PAGEBREAK>>>\nصفحة تانية',
                  'findings': None, 'findings_json': SCAN_FJ})
check('v43 بناء: غياب report_ar → explained وفواصل الصفحات بتتشال',
      txt_e is not None and '<<<PAGEBREAK>>>' not in txt_e
      and DOM not in txt_e and 'صفحة تانية' in txt_e)
txt_j, _ = B.shr_build_shareable('full', DOM,
                                 {'report_ar': None, 'explained': None,
                                  'findings': None, 'findings_json': SCAN_FJ})
check('v43 بناء: مفيش نصوص → قائمة من findings.json منقّحة ومرتبة',
      txt_j is not None and SECRET not in txt_j and IP1 not in txt_j
      and txt_j.index('تسريب أسرار') < txt_j.index('غياب ترويسات')
      and 'عدد النتائج في النسخة دي: 3' in txt_j)
none_t, reason = B.shr_build_shareable('full', DOM, {})
check('v43 بناء: مفيش أي ملفات → (None, سبب صادق)',
      none_t is None and 'مش متاحة' in reason, reason)

# ------------------------------------------------- التدفق الكامل --
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B2 = load('botmod43b', 'bot/bot.py')
    sent, edited, answered, docs = [], [], [], []
    B2.send = lambda c, t, m=None: sent.append((c, t, m))
    B2.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B2.answer_cb = lambda i, t=None: answered.append((i, t))
    B2.tg_document = lambda c, fn, content, caption='': docs.append(
        (c, fn, content, caption))

    def fake_gh(method, path, params=None, raw=False):
        if path.endswith('/artifacts'):
            rid = path.split('/runs/')[1].split('/')[0]
            aid = {'777': 501, '888': 502, '999': 503, '444': 504}.get(rid)
            if aid is None:
                return None
            return {'artifacts': [{'id': aid, 'name': 'audit-x',
                                   'expired': False}]}
        if '/artifacts/' in path and path.endswith('/zip'):
            aid = path.split('/artifacts/')[1].split('/')[0]
            return {'501': FULL_ZIP, '502': SELF_ZIP,
                    '503': OLD_ZIP, '504': PDFONLY_ZIP}[aid]
        return {}
    B2.gh = fake_gh

    def reset():
        sent.clear(); edited.clear(); answered.clear(); docs.clear()
        B2.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B2.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data']
                for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    jid_other = B2.new_job(OTHER, CHAT, 'selfreport', 'u:samehx99')
    B2.set_job(jid_other, status='done', run_id=888)
    jid_old = B2.new_job(OWNER, CHAT, 'full', 'oldsite.example')
    B2.set_job(jid_old, status='done', run_id=999)
    jid = B2.new_job(OWNER, CHAT, 'full', DOM)
    B2.set_job(jid, status='done', run_id=777)

    # الأزرار على صفحات النتائج والشرح
    reset()
    cb = {'id': 'q', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B2.show_page(cb, CHAT, 42, 777, 1)
    cbs = all_cbs(edited[-1][3]) if edited else []
    check('v43 توصيل: صفحة النتائج فيها زرار «نسخة للمشاركة»',
          'shr:777' in cbs, cbs)
    check('v43 توصيل: كل كولباكات صفحة النتائج ≤ 64 بايت',
          all(len(x.encode()) <= 64 for x in cbs))
    reset()
    B2.show_explained_page(cb, CHAT, 42, 777, 1)
    cbs = all_cbs(edited[-1][3]) if edited else []
    check('v43 توصيل: صفحة الشرح فيها زرار «نسخة للمشاركة» كمان',
          'shr:777' in cbs, cbs)

    # ضغطة ناجحة: مستند منقّح، اسم وكابشن من غير معرّفات
    reset()
    tap('shr:777')
    ok_doc = (len(docs) == 1 and docs[0][1] == 'shareable-full-777.txt')
    body = docs[0][2].decode('utf-8') if ok_doc else ''
    check('v43 تدفق: ضغطة shr:777 بتبعت مستند TXT بالاسم الآمن',
          ok_doc, docs[:1])
    check('v43 تدفق: اسم الملف والكابشن والمحتوى من غير أي معرّف',
          ok_doc and DOM not in docs[0][1] and DOM not in docs[0][3]
          and all(f.lower() not in body.lower() for f in FORBIDDEN)
          and '🤝 نسخة منقّحة للمشاركة' in body)
    check('v43 تدفق: محتوى المستند حافظ عدد النتائج وترتيبها وخطورتها',
          ok_doc and 'عدد النتائج في النسخة دي: 3' in body
          and sev_seq(body.split('=' * 60, 1)[-1]) == sev_seq(REPORT_AR))

    # تشغيلة قديمة من غير findings.json: الدومين من هدف الشغلانة
    reset()
    tap('shr:999')
    body9 = docs[0][2].decode('utf-8') if docs else ''
    check('v43 تدفق: تشغيلة قديمة (report_ar بس) بتتولد ودومينها من الشغلانة',
          len(docs) == 1 and 'oldsite' not in body9
          and '91.198' not in body9 and 'target.example' in body9)

    # عزل: شغلانة مستخدم تاني بتترفض
    reset()
    tap('shr:888')
    check('v43 عزل: تشغيلة مستخدم تاني → رفض صريح ومفيش مستند',
          not docs and any('مش من فحوصاتك' in (t or '')
                           for _i, t in answered)
          and any('مش مربوطة بحسابك' in t for _c, t, _m in sent),
          (answered, [t for _c, t, _m in sent]))

    # فشل تقني: السبب في رسالة كاملة (نمط v9)
    reset()
    tap('shr:555')
    check('v43 تدفق: فشل تقني → السبب في رسالة كاملة ومفيش مستند',
          not docs and any('السبب:' in t for _c, t, _m in sent),
          [t for _c, t, _m in sent])

    # ملفات ناقصة (PDF بس): حالة صادقة
    reset()
    tap('shr:444')
    check('v43 تدفق: تشغيلة من غير ملفات نصية → رد صادق ومفيش مستند',
          not docs and any('مش متاحة' in t or 'السبب:' in t
                           for _c, t, _m in sent),
          [t for _c, t, _m in sent])

    # كولباك مش سليم
    reset()
    tap('shr:abc')
    check('v43 تدفق: كولباك مش سليم → توست رفض',
          not docs and any('مش سليم' in (t or '') for _i, t in answered))

    # تدفق /report: الزرار جنب أزرار التقرير
    reset()
    B2.handle_command(CHAT, OWNER, '/report')
    rep_cbs = []
    for _c, _t, m in sent:
        rep_cbs += all_cbs(m)
    check('v43 توصيل: تدفق /report فيه زرار «نسخة للمشاركة» لآخر فحص',
          'shr:777' in rep_cbs, rep_cbs)

# --------------------------------------------------------- الحراس --
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('v43 حارس: معالج shr: واحد بس في handle_callback (مفيش تصادم بادئة)',
      src.count("data.startswith('shr:')") == 1)
check('v43 حارس: البادئة shr مش مستخدمة في أي نسخة فاتت',
      src.count('shr:') == src.count("'shr:%d'") + src.count("startswith('shr:')"),
      src.count('shr:'))
v43_sec = src.split('«نسخة التقرير القابلة للمشاركة» (v43)')[1].split(
    '«حماية إيميل الدومين» (v17)')[0]
check('v43 حارس: قسم v43 مفيهوش أي عميل شبكة (تنقيح نصي محلي بس)',
      'urlopen' not in v43_sec and 'urllib.request' not in v43_sec
      and 'api.telegram' not in v43_sec and 'gh(' not in v43_sec)
check('v43 حارس: مفيش أوامر/بطاقات جديدة (زرار بس — زي v25)',
      '/share' not in B.HELP and 'نسخة للمشاركة' not in str(B.SEC_ACT))

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('✅ كل فحوصات v43 عدّت')
