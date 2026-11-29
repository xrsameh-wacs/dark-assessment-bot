#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v15 — «فرق الفحوصات» (scan diff): مقارنة آخر فحصين مكتملين
لنفس الموقع من findings.json الموحد، بالعربي في الرسالة نفسها.

طلب المالك (2026-11-29): يعرف إيه اللي اتغير بين آخر فحصين لموقعه —
إيه ظهر جديد، إيه اتصلح/اختفى، وإيه اتغيرت خطورته.

التصميم المُختبَر هنا:
- البوت بيقارن findings.json الموحد (اللي summarize.py بيكتبه في
  artifact كل تشغيلة) بتاع أحدث فحصين موقع مكتملين لنفس الدومين —
  من غير workflow جديد (run_files اتمدد يقرأ findings.json بنفس
  طريق v9 الآمن).
- هوية النتيجة: (أول أداة مبلغة + عنوان مطبّع + هدف مطبّع) من حقول
  tools/title/target — القائمة الكاملة للأدوات بره المفتاح عشان
  انضمام أداة لنفس النتيجة ميعملش فرق وهمي.
- الفئات: 🆕 جديد / ✅ اتصلح أو اختفى / ⬆️⬇️ اتغيرت خطورته (نفس
  المفتاح، نطاق خطورة مختلف) / الثابت بيتعرض كعدد بس. الحكم من
  موازنة نقاط (الجديد والمتصلح بوزن خطورتهم، والتغيّر بوزن فرقه).
- الملخص في رسالة، والتفاصيل بصفحات dfp: بنفس أسلوب pg: (10 أسطر،
  من غير حالة محفوظة — الفرق بيتحسب من الملفين كل مرة).
- فحوصات المواقع بس: أوضاع numbers/leaks/selfreport/identity/code
  مستبعدة بالاسم وبالشكل (ملفاتها الموحدة مفيهاش قائمة findings
  بنفس البنية) — والرد الصادق بيقول كده لما مفيش غيرها.
- أقل من فحصين → «محتاج فحصين على الأقل لنفس الموقع عشان أقارن».

التشغيل:  python3 tests/test_v15.py
"""
import importlib.util
import io
import json
import os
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


def F(tool, title, target, sev):
    """نتيجة موحدة بنفس شكل build_structured في summarize.py."""
    return {'id': 'x', 'type': 't', 'title': title, 'tools': [tool],
            'target': target, 'evidence': 'ev', 'cvss': 5.0,
            'severity': sev, 'status': 'Potential', 'explainer_id': None}


def scan_json(tool, domain, findings):
    return {'domain': domain, 'tool': tool,
            'generated_at': '2026-11-29T00:00:00Z',
            'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            'findings': findings}


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod15', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered, docs = [], [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.tg_document = lambda c, fn, b, cap='': docs.append((c, fn, b, cap))

    def reset():
        sent.clear(); edited.clear(); answered.clear(); docs.clear()
        B.sessions.clear()

    def tap(data, user=OWNER):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    # ==================================================== المفتاح ==
    k1 = B.diff_finding_key({'tools': ['Nuclei', 'zap'], 'title': '  SQL   Injection ',
                             'target': 'https://Example.com/login/'})
    k2 = B.diff_finding_key({'tools': ['nuclei'], 'title': 'sql injection',
                             'target': 'example.com/login'})
    check('v15 مفتاح: التطبيع (حالة/مسافات/نظام/شرطة أخيرة) بيخلي نفس النتيجة من فحصين تتطابق',
          k1 == k2 == ('nuclei', 'sql injection', 'example.com/login'), k1)
    k3 = B.diff_finding_key({'tools': ['nuclei', 'wpscan'], 'title': 'sql injection',
                             'target': 'example.com/login'})
    check('v15 مفتاح: انضمام أداة تانية لنفس النتيجة مش بيغيّر المفتاح (أول أداة بس)',
          k3 == k1)
    k4 = B.diff_finding_key({'tools': ['zap'], 'title': 'sql injection',
                             'target': 'example.com/login'})
    check('v15 مفتاح: أداة أولى مختلفة أو هدف مختلف = نتيجة مختلفة',
          k4 != k1 and B.diff_finding_key(
              {'tools': ['nuclei'], 'title': 'sql injection',
               'target': 'example.com/other'}) != k1)

    # ==================================================== الفرق ==
    old = [F('nuclei', 'ثغرة أ', '/a', 'عالية'),
           F('zap', 'ثغرة ب', '/b', 'متوسطة'),
           F('zap', 'ثغرة ج', '/c', 'منخفضة'),
           F('nikto', 'ثغرة د', '/d', 'معلوماتية')]
    new = [F('nuclei', 'ثغرة أ', '/a', 'حرجة'),          # اتغيرت: عالية ← حرجة
           F('zap', 'ثغرة ب', '/b', 'متوسطة'),           # ثابتة
           F('wpscan', 'ثغرة هـ', '/e', 'عالية'),        # جديدة
           F('nikto', 'ثغرة د', '/d', 'منخفضة')]         # اتغيرت: معلوماتية ← منخفضة
    d = B.compute_scan_diff(old, new)
    check('v15 فرق: جديد/متصلح/متغير/ثابت بالأعداد الصح',
          [f['title'] for f in d['new']] == ['ثغرة هـ']
          and [f['title'] for f in d['resolved']] == ['ثغرة ج']
          and [(o['title'], o['severity'], n['severity']) for o, n in d['changed']]
              == [('ثغرة أ', 'عالية', 'حرجة'), ('ثغرة د', 'معلوماتية', 'منخفضة')]
          and d['unchanged'] == 1, d['unchanged'])
    d_down = B.compute_scan_diff([F('zap', 'س', '/s', 'حرجة')],
                                 [F('zap', 'س', '/s', 'منخفضة')])
    check('v15 فرق: نزول الخطورة بيتكشف كمان وبيتعرض بسهم ⬇️',
          len(d_down['changed']) == 1 and not d_down['new'] and not d_down['resolved']
          and '⬇️' in '\n'.join(B.build_diff_lines(d_down))
          and 'كانت حرجة وبقت منخفضة' in '\n'.join(B.build_diff_lines(d_down)))
    d_same = B.compute_scan_diff(old, list(old))
    check('v15 فرق: فحصان متطابقين = صفر فروق والكل ثابت',
          not d_same['new'] and not d_same['resolved'] and not d_same['changed']
          and d_same['unchanged'] == 4 and B.build_diff_lines(d_same) == [])
    dup = B.compute_scan_diff([], [F('zap', 'مكررة', '/x', 'منخفضة'),
                                   F('zap', 'مكررة', '/x', 'حرجة')])
    check('v15 فرق: مفتاح مكرر جوه نفس الفحص بيتحسب مرة واحدة بالأخطر',
          len(dup['new']) == 1 and dup['new'][0]['severity'] == 'حرجة')
    many_new = [F('zap', 'ن%d' % i, '/n%d' % i, sev) for i, sev in
                enumerate(['منخفضة', 'حرجة', 'معلوماتية', 'عالية'])]
    d_sort = B.compute_scan_diff([], many_new)
    check('v15 فرق: الجديد بيترتب من الأخطر للأخف',
          [f['severity'] for f in d_sort['new']] == ['حرجة', 'عالية', 'منخفضة', 'معلوماتية'])

    # ==================================================== الحكم ==
    check('v15 حكم: فحصان زي بعض = «مفيش أي فرق»',
          'مفيش أي فرق' in B.diff_verdict_line(d_same))
    worse = B.compute_scan_diff([F('zap', 'أ', '/a', 'منخفضة')],
                                [F('zap', 'أ', '/a', 'منخفضة'),
                                 F('nuclei', 'ب', '/b', 'حرجة')])
    better = B.compute_scan_diff([F('nuclei', 'ب', '/b', 'حرجة'),
                                  F('zap', 'أ', '/a', 'منخفضة')],
                                 [F('zap', 'أ', '/a', 'منخفضة')])
    check('v15 حكم: ظهور حرجة جديدة = اتدهور، واختفاؤها = اتحسّن',
          'اتدهور' in B.diff_verdict_line(worse)
          and 'اتحسّن' in B.diff_verdict_line(better))
    lines = B.build_diff_lines(d)
    joined = '\n'.join(lines)
    check('v15 أسطر: التجميع بالترتيب جديد ← متغير ← متصلح، وسطر المتغير فيه القديم والجديد',
          joined.index('🆕 ظهر جديد') < joined.index('🔀 اتغيرت خطورته')
          < joined.index('✅ اتصلح/اختفى')
          and 'كانت عالية وبقت حرجة ⬆️' in joined
          and '🆕 [عالية] ثغرة هـ — (wpscan) — الهدف: /e' in joined, joined[:80])

    # ============================================== شكل الملفات ==
    check('v15 شكل: findings.json فحص موقع سليم بيرجع قائمته، والفاضية قائمة فاضية صالحة',
          B._diff_scan_findings({'findings_json': scan_json('full', 'example.com', old)}) == old
          and B._diff_scan_findings({'findings_json': scan_json('full', 'example.com', [])}) == [])
    check('v15 شكل: ملفات الأرقام (مفيهاش findings) والتسريبات (بأداتها) والمفقود = None',
          B._diff_scan_findings({'findings_json': {'tool': 'numbers', 'numbers': []}}) is None
          and B._diff_scan_findings({'findings_json': scan_json('leaks', 'x', old)}) is None
          and B._diff_scan_findings({'findings_json': None}) is None
          and B._diff_scan_findings({}) is None)

    # ============================== run_files بيقرأ findings.json ==
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w') as zf:
        zf.writestr('findings.txt', 'سطر نتيجة')
        zf.writestr('findings.json', json.dumps(scan_json('full', 'example.com', old),
                                                ensure_ascii=False))
    zbuf_bad = io.BytesIO()
    with zipfile.ZipFile(zbuf_bad, 'w') as zf:
        zf.writestr('findings.txt', 'سطر نتيجة')
        zf.writestr('findings.json', '{json تالف')
    zips = {601: zbuf.getvalue(), 602: zbuf_bad.getvalue()}
    _orig_gh = B.gh

    def fake_gh(method, path, params=None, raw=False):
        if path.endswith('/artifacts'):
            rid = int(path.split('/runs/')[1].split('/')[0])
            return {'artifacts': [{'id': 900 + rid, 'name': 'audit-example.com-x',
                                   'expired': False}]}
        if '/artifacts/' in path and path.endswith('/zip'):
            aid = int(path.split('/artifacts/')[1].split('/')[0])
            return zips[aid - 900]
        return None
    B.gh = fake_gh
    files = B.run_files(601)
    check('v15 تنزيل: run_files بيقرأ findings.json من الـ artifact وبيفكّه',
          isinstance(files.get('findings_json'), dict)
          and files['findings_json']['findings'][0]['title'] == 'ثغرة أ'
          and files.get('findings') == 'سطر نتيجة')
    files_bad = B.run_files(602)
    check('v15 تنزيل: findings.json تالف بيتخطّى بهدوء وباقي الملفات سليمة',
          files_bad.get('findings_json') is None
          and files_bad.get('findings') == 'سطر نتيجة'
          and files_bad.get('error') is None)
    B.gh = _orig_gh

    # ================================================= التوصيل ==
    check('v15 توصيل: /diff في HELP، وزر «الفرق عن آخر فحص» في قسم التقارير',
          '/diff' in B.HELP
          and ('🔀 الفرق عن آخر فحص', ('cmd', '/diff')) in B.SEC_ACT['reports'])
    rep_idx = [i for i, (_l, (k, v)) in enumerate(B.SEC_ACT['reports'])
               if (k, v) == ('cmd', '/diff')][0]

    # ============================================ تدفق المقارنة ==
    FILES = {}

    def fake_files(rid):
        return FILES.get(rid, {'findings': None, 'report_ar': None,
                               'explained': None, 'pdf': None,
                               'findings_json': None, 'error': 'stub: مفيش ملفات'})
    _orig_rf = B.run_files
    B.run_files = fake_files

    def mkjob(kind, target, rid, status='done'):
        jid = B.new_job(OWNER, CHAT, kind, target)
        B.set_job(jid, status=status, run_id=rid)
        return jid

    def fdict(tool, domain, findings):
        return {'findings': 'x', 'report_ar': b'r', 'explained': None,
                'pdf': None, 'findings_json': scan_json(tool, domain, findings),
                'error': None}

    # --- مفيش أي شغلانات ---
    reset()
    B.handle_command(CHAT, OWNER, '/diff')
    check('v15 تدفق: مفيش فحوصات أصلًا = رد صادق بيوجّه لفحص الأول',
          bool(sent) and 'مفيش فحوصات لسه' in sent[-1][1], sent[-1][1] if sent else '')

    # --- فحص واحد بس ---
    j1 = mkjob('full', 'example.com', 7001)
    FILES[7001] = fdict('full', 'example.com', old)
    reset()
    B.handle_command(CHAT, OWNER, '/diff example.com')
    check('v15 تدفق: فحص واحد بس = «محتاج فحصين على الأقل لنفس الموقع»',
          bool(sent) and 'محتاج فحصين على الأقل لنفس الموقع عشان أقارن' in sent[-1][1]
          and 'لقيت 1 بس' in sent[-1][1], sent[-1][1] if sent else '')

    # --- فحص تسريبات لنفس الدومين مش بيكمل الزوج ---
    mkjob('leaks', 'example.com', 7002)
    FILES[7002] = fdict('leaks', 'example.com', old)
    reset()
    B.handle_command(CHAT, OWNER, '/diff example.com')
    check('v15 تدفق: فحص موقع + فحص تسريبات لنفس الدومين = لسه محتاج فحصين (المستبعد مش بيتحسب)',
          bool(sent) and 'محتاج فحصين على الأقل' in sent[-1][1], sent[-1][1] if sent else '')

    # --- فحصان: المقارنة الكاملة ---
    j2 = mkjob('full', 'example.com', 7003)
    FILES[7003] = fdict('full', 'example.com', new)
    reset()
    B.handle_command(CHAT, OWNER, '/diff example.com')
    summ = sent[-1][1] if sent else ''
    check('v15 تدفق: ملخص الفرق في الرسالة نفسها بالأعداد والحكم وأرقام الفحصين',
          '🔀 فرق الفحوصات — example.com' in summ
          and 'الفحص الأقدم: #%d' % j1 in summ and 'الفحص الأحدث: #%d' % j2 in summ
          and '🆕 ظهر جديد: 1' in summ and '✅ اتصلح/اختفى: 1' in summ
          and '🔀 اتغيرت خطورته: 2' in summ and '➖ من غير تغيير: 1' in summ
          and 'الحكم:' in summ, summ[:120])
    check('v15 تدفق: زرار تفاصيل الفرق بكولباك dfp: بالأقدم:الأحدث:1',
          'dfp:7001:7003:1' in all_cbs(sent[-1][2]), all_cbs(sent[-1][2]))

    # --- صفحات التفاصيل ---
    reset()
    tap('dfp:7001:7003:1')
    check('v15 صفحات: ضغط تفاصيل الفرق بيعدّل الرسالة بأسطر الفرق مجمعة',
          bool(edited) and 'تفاصيل الفرق' in edited[-1][2]
          and '🆕 [عالية] ثغرة هـ' in edited[-1][2]
          and '✅ [منخفضة] ثغرة ج' in edited[-1][2], edited[-1][2][:100] if edited else '')

    # --- فحص تالت أحدث: الزوج بيبقى الأحدثين ---
    j3 = mkjob('nmap', 'example.com', 7004)
    FILES[7004] = fdict('nmap', 'example.com', new)
    reset()
    B.handle_command(CHAT, OWNER, '/diff')
    summ = sent[-1][1] if sent else ''
    check('v15 تدفق: /diff من غير دومين بيختار آخر موقع، والزوج هو أحدث فحصين (#%d و#%d)' % (j2, j3),
          'الفحص الأقدم: #%d' % j2 in summ and 'الفحص الأحدث: #%d' % j3 in summ
          and 'مفيش أي فرق' in summ, summ[:120])

    # --- دومين تاني عليه فحوصات مستبعدة بس ---
    mkjob('numbers', 'other.com', 7005)
    reset()
    B.handle_command(CHAT, OWNER, '/diff other.com')
    check('v15 تدفق: دومين عليه أرقام بس = رد صريح إن دول مش فحوصات مواقع',
          bool(sent) and 'مش فحوصات مواقع' in sent[-1][1], sent[-1][1] if sent else '')
    reset()
    B.handle_command(CHAT, OWNER, '/diff never.com')
    check('v15 تدفق: دومين من غير أي فحوصات = «مفيش فحص موقع مكتمل لسه»',
          bool(sent) and 'مفيش فحص موقع مكتمل' in sent[-1][1], sent[-1][1] if sent else '')
    reset()
    B.handle_command(CHAT, OWNER, '/diff مش دومين!!')
    check('v15 تدفق: دومين مش سليم = رسالة استخدام',
          bool(sent) and 'استخدمها كده: /diff' in sent[-1][1], sent[-1][1] if sent else '')

    # --- زرار القسم وزرار df: ---
    reset()
    tap('s:t:reports:%d' % rep_idx)
    check('v15 توصيل: زرار «الفرق عن آخر فحص» من قسم التقارير بيشغّل المقارنة',
          bool(sent) and 'فرق الفحوصات' in sent[-1][1], sent[-1][1][:60] if sent else '')
    reset()
    tap('df:example.com')
    check('v15 توصيل: كولباك df: بيشغّل مقارنة الدومين',
          bool(sent) and '🔀 فرق الفحوصات — example.com' in sent[-1][1])
    reset()
    tap('df:مش دومين')
    check('v15 توصيل: df: بدومين بايظ بيترفض بتنبيه',
          bool(answered) and 'مش سليم' in (answered[-1][1] or ''), answered)
    reset()
    tap('dfp:7001:7003')
    check('v15 توصيل: dfp: ناقص أجزاء بيترفض بتنبيه',
          bool(answered) and 'مش سليم' in (answered[-1][1] or ''), answered)

    # --- خطأ تنزيل في صفحة التفاصيل: رسالة كاملة بالسبب (مش صمت) ---
    FILES[7001] = {'findings': None, 'report_ar': None, 'explained': None,
                   'pdf': None, 'findings_json': None,
                   'error': 'مش قادر أوصل لقائمة ملفات التشغيلة (HTTP 403)'}
    reset()
    tap('dfp:7001:7003:1')
    check('v15 صفحات: فشل تنزيل ملفات تشغيلة بيتبعت سببه في رسالة كاملة زي v9',
          bool(sent) and 'HTTP 403' in sent[-1][1] and '⚠️' in sent[-1][1],
          sent[-1][1][:80] if sent else '')
    FILES[7001] = fdict('full', 'example.com', old)

    # --- فرق كبير: تصفح متعدد الصفحات ---
    big_old = []
    big_new = [F('zap', 'نتيجة %02d' % i, '/p%02d' % i, 'متوسطة') for i in range(25)]
    FILES[7001] = fdict('full', 'example.com', big_old)
    FILES[7003] = fdict('full', 'example.com', big_new)
    reset()
    tap('dfp:7001:7003:1')
    body1 = edited[-1][2] if edited else ''
    cbs1 = all_cbs(edited[-1][3]) if edited else []
    reset()
    tap('dfp:7001:7003:3')
    body3 = edited[-1][2] if edited else ''
    cbs3 = all_cbs(edited[-1][3]) if edited else []
    check('v15 صفحات: فرق كبير (26 سطر) = 3 صفحات، الأولى فيها «التالي» بس والأخيرة «رجوع» بس',
          'صفحة 1 من 3' in body1 and 'dfp:7001:7003:2' in cbs1
          and not any(c.endswith(':0') for c in cbs1)
          and 'صفحة 3 من 3' in body3 and 'نتيجة 24' in body3
          and 'dfp:7001:7003:2' in cbs3, body1[:60])

    # --- زرار الفرق في تدفق /report: آخر شغلانة دلوقتي أرقام (مستبعدة) ---
    FILES[7005] = {'findings': 'x', 'report_ar': 'تقرير'.encode('utf-8'),
                   'explained': None, 'pdf': b'%PDF',
                   'findings_json': {'tool': 'numbers', 'numbers': []},
                   'error': None}
    reset()
    B.handle_command(CHAT, OWNER, '/report')
    rep_cbs = [c for _cc, _t, m in sent for c in all_cbs(m)]
    check('v15 توصيل: /report لفحص أرقام فيه PDF بس — مفيش زرار فرق (مش فحص موقع)',
          bool(docs) and 'pdf:7005' in rep_cbs
          and not any(c.startswith('df:') for c in rep_cbs), rep_cbs)
    # --- وآخر شغلانة فحص موقع: الزرار بيظهر ---
    mkjob('full', 'example.com', 7006)
    FILES[7006] = {'findings': 'x', 'report_ar': 'تقرير'.encode('utf-8'),
                   'explained': None, 'pdf': b'%PDF',
                   'findings_json': scan_json('full', 'example.com', new),
                   'error': None}
    reset()
    B.handle_command(CHAT, OWNER, '/report')
    rep_cbs = [c for _cc, _t, m in sent for c in all_cbs(m)]
    check('v15 توصيل: /report لفحص موقع فيه زرار «الفرق عن آخر فحص» df: جنب PDF',
          bool(docs) and 'pdf:7006' in rep_cbs and 'df:example.com' in rep_cbs, rep_cbs)
    B.run_files = _orig_rf

    print()
    if FAIL:
        print('فشل %d فحص:' % len(FAIL))
        for f in FAIL:
            print('  ❌ ' + f)
        sys.exit(1)
    print('اختبارات v15: كلها عدّت ✅')
