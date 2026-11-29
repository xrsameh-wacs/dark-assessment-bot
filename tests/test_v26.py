#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v26 — «إعادة التحقق من نتيجة» (per-finding fix re-verification):
بعد إصلاح نتيجة، زرار «🔁 اتأكد إنها اتصلحت» بيشغّل أداة النتيجة
لوحدها على نفس الدومين، والنتيجة بتتقارن بمفتاح هوية v15.

التصميم المُختبَر هنا:
- قائمة اختيار (vfl:) من صفحات نتائج أي فحص موقع: كل نتيجة بزرار —
  vf: للي أداتها الأولى وضع منفرد قابل لإعادة التشغيل (VF_RERUNNABLE
  = أوضاع TOOLS ما عدا full/watch)، وvfn: للي ملهاش إعادة منفصلة
  (أدوات فرعية جوه أوضاع مركّبة) وبيشرح ليه بصراحة.
- vf: بيشغّل dispatch بنفس البوابات (حارس + اعتماد) وبيسجّل تحقق
  معلّق بمفتاح diff_finding_key نفسه بتاع v15 (باريتي مُختبَرة).
- /verify + vfc:: المقارنة على findings.json بتاع شغلانة إعادة
  الفحص: موجودة بالمفتاح ← ❌ لسه موجودة / غايبة ← ✅ اتصلحت /
  لسه شغالة ← ⏳ / تنزيل فشل ← مش «اتصلحت» أبدًا والتحقق يفضل
  معلّق / مفيش findings.json أو الشغلانة فشلت ← «مش قادر أحدد»
  وبتتسجل في السجل. السجل بيحتفظ بآخر 10 مكتملة بس.

التشغيل:  python3 tests/test_v26.py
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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'


def F(tool, title, target, sev, tools=None):
    """نتيجة موحدة بنفس شكل build_structured في summarize.py."""
    return {'id': 'x', 'type': 't', 'title': title,
            'tools': tools if tools is not None else [tool],
            'target': target, 'evidence': 'ev', 'cvss': 5.0,
            'severity': sev, 'status': 'Potential', 'explainer_id': None}


def scan_json(tool, findings):
    return {'domain': 'example.com', 'tool': tool,
            'generated_at': '2026-11-29T00:00:00Z',
            'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            'findings': findings}


def files_with(fj, error=None):
    return {'findings': 'نتائج نصية', 'report_ar': None, 'explained': None,
            'pdf': None, 'findings_json': fj, 'voice': None,
            'voice_name': None, 'error': error}


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod26', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.tg_document = lambda c, fn, b, cap='': None
    B.gh = lambda *a, **k: None            # resolve_run بيرجع None من غير run_id
    B.guard_block_reason = lambda d: None  # الحارس الحقيقي بيعمل DNS — بنعزله

    dispatched = []

    def fake_dispatch(tool, domain, chat_id, user_id):
        jid = B.new_job(user_id, chat_id, tool, domain)
        dispatched.append((tool, domain, jid))
        return jid, None

    B.dispatch = fake_dispatch

    FILES = {}  # run_id -> run_files result
    B.run_files = lambda rid: FILES.get(rid, files_with(None))

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    def sent_text():
        return '\n'.join(t for _c, t, _m in sent)

    # ================================================== المجموعة ==
    check('VF_RERUNNABLE = أوضاع الأداة الواحدة بس (من غير full/watch)',
          B.VF_RERUNNABLE == frozenset(
              k for k, _v in B.TOOLS if k not in ('full', 'watch')),
          sorted(B.VF_RERUNNABLE)[:5])
    check('قابلية الإعادة: nuclei/zap/nmap أوضاع منفردة',
          B.vf_rerunnable(F('nuclei', 't', '/a', 'عالية'))
          and B.vf_rerunnable(F('zap', 't', '/a', 'عالية'))
          and B.vf_rerunnable(F('nmap', 't', '/a', 'عالية')))
    check('قابلية الإعادة: أدوات فرعية جوه أوضاع مركّبة ملهاش إعادة منفصلة',
          not B.vf_rerunnable(F('ferox', 't', '/a', 'عالية'))
          and not B.vf_rerunnable(F('subjs', 't', '/a', 'عالية'))
          and not B.vf_rerunnable(F('urlwatch', 't', '/a', 'عالية'))
          and not B.vf_rerunnable(F('x', 't', '/a', 'عالية', tools=[])))

    # ============================================ الفحص الأصلي ==
    SRC_FINDINGS = [
        F('zap', 'ثغرة ب', '/b', 'متوسطة'),                    # idx 0
        F('nuclei', 'حقن SQL في تسجيل الدخول', '/login', 'عالية'),  # idx 1
        F('ferox', 'مسار مكشوف', '/admin', 'منخفضة'),          # idx 2 — ملهاش إعادة
    ]
    src_jid = B.new_job(OWNER, CHAT, 'full', 'example.com')
    B.set_job(src_jid, status='done', run_id=9001)
    FILES[9001] = files_with(scan_json('full', SRC_FINDINGS))

    # ================================================== القائمة ==
    reset()
    tap('vfl:9001:1')
    check('القائمة: اتعرضت بفحص/دومين صح',
          edited and 'إعادة التحقق من نتيجة' in edited[-1][2]
          and 'example.com' in edited[-1][2], edited[-1][2][:80] if edited else '')
    cbs = all_cbs(edited[-1][3]) if edited else []
    check('القائمة: نتيجة nuclei القابلة بزرار vf: بفهرسها الأصلي (1)',
          ('vf:%d:1' % src_jid) in cbs, cbs)
    check('القائمة: نتيجة zap القابلة بزرار vf: بفهرسها الأصلي (0)',
          ('vf:%d:0' % src_jid) in cbs, cbs)
    check('القائمة: نتيجة ferox اللي ملهاش إعادة بزرار شرح vfn: مش vf:',
          ('vfn:%d:2' % src_jid) in cbs and ('vf:%d:2' % src_jid) not in cbs, cbs)

    # ترقيم الصفحات: 10 نتائج = صفحتين بحد 8
    many = [F('nuclei', 'نتيجة %d' % i, '/p%d' % i, 'منخفضة') for i in range(10)]
    jid_many = B.new_job(OWNER, CHAT, 'nuclei', 'example.com')
    B.set_job(jid_many, status='done', run_id=9002)
    FILES[9002] = files_with(scan_json('nuclei', many))
    reset()
    tap('vfl:9002:1')
    cbs1 = all_cbs(edited[-1][3])
    check('القائمة: الصفحة الأولى 8 نتائج وفيها زرار التالي',
          len([c for c in cbs1 if c.startswith('vf:')]) == 8
          and 'vfl:9002:2' in cbs1, cbs1)
    reset()
    tap('vfl:9002:2')
    cbs2 = all_cbs(edited[-1][3])
    check('القائمة: الصفحة التانية نتيجتين وبفهارسهم الأصلية (8 و9)',
          ('vf:%d:8' % jid_many) in cbs2 and ('vf:%d:9' % jid_many) in cbs2
          and len([c for c in cbs2 if c.startswith('vf:')]) == 2, cbs2)

    # تشغيلة من غير نتائج موحدة: رد صادق
    jid_nofj = B.new_job(OWNER, CHAT, 'numbers', 'x')
    B.set_job(jid_nofj, status='done', run_id=9003)
    FILES[9003] = files_with(None)
    reset()
    tap('vfl:9003:1')
    check('القائمة: تشغيلة من غير findings.json بتاخد رد صادق مش قائمة فاضية',
          'نتائج موحدة' in sent_text(), sent_text()[:100])

    # ============================================== زرار vfn: ==
    reset()
    tap('vfn:%d:2' % src_jid)
    check('vfn:: شرح صادق — مفيش إعادة منفصلة والبديل فحص شامل + /diff',
          'ملهاش إعادة تحقق منفصلة' in sent_text()
          and 'الفحص الشامل' in sent_text() and not dispatched,
          sent_text()[:100])

    # ==================================== التشغيل: بوابة الاعتماد ==
    reset()
    tap('vf:%d:1' % src_jid)
    check('التشغيل: دومين مش معتمد بيترفض ومفيش dispatch',
          not dispatched and 'مش معتمد' in sent_text(), sent_text()[:100])

    B.save_approval('example.com', OWNER)

    # ==================================== التشغيل: الحارس ==
    B.guard_block_reason = lambda d: 'سبب حارس تجريبي'
    reset()
    tap('vf:%d:1' % src_jid)
    check('التشغيل: رفض الحارس بيوقف قبل الـ dispatch',
          not dispatched and 'سبب حارس تجريبي' in sent_text())
    B.guard_block_reason = lambda d: None

    # ==================================== التشغيل الصح ==
    reset()
    tap('vf:%d:1' % src_jid)
    check('التشغيل: dispatch بالأداة المنتِجة والدومين نفسه بس',
          dispatched == [('nuclei', 'example.com', dispatched[0][2])],
          dispatched)
    new_jid = dispatched[0][2]
    vrows = B.list_verifications(OWNER)
    check('التشغيل: اتسجل تحقق معلّق مربوط بالأصلي والجديد',
          len(vrows) == 1 and vrows[0][10] == 'pending'
          and vrows[0][3] == src_jid and vrows[0][4] == new_jid
          and vrows[0][5] == 'nuclei' and vrows[0][6] == 'example.com',
          vrows)
    vid = vrows[0][0]
    check('التشغيل: مفتاح التحقق هو مفتاح v15 نفسه بالحرف (باريتي)',
          vrows[0][7] == B.vf_key_json(B.diff_finding_key(SRC_FINDINGS[1]))
          and B.vf_key_from_json(vrows[0][7])
              == B.diff_finding_key(SRC_FINDINGS[1]),
          vrows[0][7])
    check('التشغيل: رسالة التأكيد فيها الأداة والدومين وإرشاد /verify',
          'اتشغلت إعادة التحقق' in sent_text() and '/verify' in sent_text())

    # تكرار: نفس النتيجة وشغلانة إعادة الفحص لسه شغالة = رفض مهذّب
    reset()
    tap('vf:%d:1' % src_jid)
    check('التكرار: إعادة تحقق شغالة لنفس النتيجة بتمنع تشغيل تاني',
          len(dispatched) == 1 and 'شغالة أصلًا' in sent_text(),
          sent_text()[:100])

    # زرار قديم لنتيجة ملهاش إعادة (vfn متنكّر في vf) = شرح من غير dispatch
    reset()
    tap('vf:%d:2' % src_jid)
    check('التشغيل: vf: على نتيجة ملهاش إعادة منفصلة بيشرح ومبيشغّلش',
          len(dispatched) == 1 and 'ملهاش إعادة تحقق منفصلة' in sent_text())

    # ============================================ /verify فاضي ==
    reset()
    B.handle_command(CHAT, 999999, '/verify')
    check('/verify: مستخدم من غير تحققات بياخد إرشاد البداية',
          'مفيش عمليات إعادة تحقق لسه' in sent_text())

    # ============================================ /verify قائمة ==
    reset()
    B.handle_command(CHAT, OWNER, '/verify')
    check('/verify: القائمة فيها التحقق المعلّق وزرار فحص نتيجته',
          'إعادة التحقق من النتائج' in sent_text()
          and ('vfc:%d' % vid) in all_cbs(sent[-1][2]), sent_text()[:120])

    # ==================================== الفحص: لسه شغالة ==
    reset()
    tap('vfc:%d' % vid)
    check('الفحص: شغلانة لسه شغالة = ⏳ والتحقق يفضل معلّق',
          'لسه شغالة' in sent_text()
          and B.get_verification(vid)[10] == 'pending')

    # ==================================== الفحص: لسه موجودة ==
    # نفس المفتاح رغم اختلاف حالة العنوان وانضمام أداة تانية (باريتي v15)
    B.set_job(new_jid, status='done', run_id=9101)
    FILES[9101] = files_with(scan_json('nuclei', [
        F('nuclei', '  حقن   SQL في تسجيل الدخول ',
          '/login/', 'حرجة',
          tools=['Nuclei', 'wpscan'])]))
    reset()
    tap('vfc:%d' % vid)
    v = B.get_verification(vid)
    check('الفحص: نفس المفتاح في إعادة الفحص = ❌ لسه موجودة بخطورتها الجديدة',
          v[10] == 'done' and v[11] == 'present' and v[12] == 'حرجة'
          and 'لسه موجودة' in sent_text(), v[11:13])

    # ==================================== الفحص: اتصلحت ==
    src2 = B.new_job(OWNER, CHAT, 'zap', 'example.com')
    B.set_job(src2, status='done', run_id=9001)  # نفس artifact الأصلي
    reset()
    tap('vf:%d:0' % src2)
    vid2 = B.list_verifications(OWNER)[0][0]
    nj2 = B.list_verifications(OWNER)[0][4]
    B.set_job(nj2, status='done', run_id=9102)
    FILES[9102] = files_with(scan_json('zap', [
        F('nuclei', 'نتيجة تانية خالص', '/other', 'منخفضة')]))
    reset()
    tap('vfc:%d' % vid2)
    v2 = B.get_verification(vid2)
    check('الفحص: غياب المفتاح من إعادة الفحص = ✅ اتصلحت',
          v2[10] == 'done' and v2[11] == 'fixed'
          and 'اتصلحت' in sent_text(), v2[11:13])
    check('الفحص: رسالة «اتصلحت» فيها التحفظ الصادق (مش ضمان)',
          'ملحوظة صادقة' in sent_text())

    # ============================ الفحص: فشل التنزيل ≠ اتصلحت ==
    src3 = B.new_job(OWNER, CHAT, 'nuclei', 'example.com')
    B.set_job(src3, status='done', run_id=9001)
    reset()
    tap('vf:%d:1' % src3)
    vid3 = B.list_verifications(OWNER)[0][0]
    nj3 = B.list_verifications(OWNER)[0][4]
    B.set_job(nj3, status='done', run_id=9103)
    FILES[9103] = files_with(None, error='تنزيل ملف نتائج التشغيلة فشل (HTTP 403)')
    reset()
    tap('vfc:%d' % vid3)
    v3 = B.get_verification(vid3)
    check('الفحص: فشل تنزيل النتائج مش «اتصلحت» — التحقق يفضل معلّق للمعاودة',
          v3[10] == 'pending' and 'مش قادر أحدد' in sent_text()
          and 'مش معناه إن النتيجة اتصلحت' in sent_text(), v3[10])

    # ============================ الفحص: مفيش findings.json ==
    FILES[9103] = files_with(None)  # الملفات نزلت بس من غير نتائج موحدة
    reset()
    tap('vfc:%d' % vid3)
    v3 = B.get_verification(vid3)
    check('الفحص: إعادة فحص من غير findings.json = «مش قادر أحدد» وبتتسجل',
          v3[10] == 'done' and v3[11] == 'unknown'
          and 'مش قادر أحدد' in sent_text(), v3[11:13])

    # ============================ الفحص: الشغلانة فشلت ==
    src4 = B.new_job(OWNER, CHAT, 'nuclei', 'example.com')
    B.set_job(src4, status='done', run_id=9001)
    reset()
    tap('vf:%d:1' % src4)
    vid4 = B.list_verifications(OWNER)[0][0]
    nj4 = B.list_verifications(OWNER)[0][4]
    B.set_job(nj4, status='failed')
    reset()
    tap('vfc:%d' % vid4)
    v4 = B.get_verification(vid4)
    check('الفحص: شغلانة إعادة فحص فاشلة = «مش قادر أحدد» بسبب صريح',
          v4[10] == 'done' and v4[11] == 'unknown'
          and 'مكملتش' in (v4[12] or ''), v4[11:13])

    # ============================================ قصّ السجل ==
    base_done = len([r for r in B.list_verifications(OWNER, 50)
                     if r[10] == 'done'])
    for i in range(12):
        x = B.new_verification(OWNER, CHAT, src_jid, 5000 + i, 'nuclei',
                               'example.com',
                               B.diff_finding_key(SRC_FINDINGS[1]),
                               'نتيجة سجل %d' % i, 'عالية')
        B.set_verification_done(x, 'fixed')
    done_rows = [r for r in B.list_verifications(OWNER, 100)
                 if r[10] == 'done']
    check('السجل: المكتمل بيتحفظ آخر %d بس والباقي بيتقص' % B.VF_HISTORY_KEEP,
          len(done_rows) == B.VF_HISTORY_KEEP, (base_done, len(done_rows)))

    # ============================================ الربط ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('الربط: /verify في المساعدة وفي قسم التقارير كأمر',
          '/verify' in B.HELP
          and any(k == 'cmd' and val == '/verify'
                  for _l, (k, val) in B.SEC_ACT['reports']))
    check('الربط: أزرار vfl/vf/vfn/vfc موجودة في كود المعالجة',
          all(s in src for s in ("'vfl:'", "'vfn:'", "'vf:'", "'vfc:'")))
    check('الربط: زرار إعادة التحقق بيظهر في صفحات النتائج والشرح و/report',
          src.count("'vfl:%d:1'") >= 3, src.count("'vfl:%d:1'"))
    check('الربط: مفيش تغيير workflow — v26 بوت بس (مفيش dispatch جديد)',
          src.count('def dispatch(') == 1
          and 'scan.yml/dispatches' in src)

print()
if FAIL:
    print('اختبارات v26: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v26: كلها عدّت ✅')
