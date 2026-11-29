#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v28 — «ماذا لو؟» (/whatif + wf:).

طلب المالك: سيناريوهات سلاسل هجوم نظرية دفاعية من نتائج فحص
موقع حقيقية — النتائج بتتصنّف لفئات، وقواعد سلاسل بتتركّب بس
لو كل فئاتها موجودة فعلًا في نتائج الفحص نفسه، وكل خطوة مربوطة
بعناوين نتائج حقيقية، وآخر كل سلسلة «تكسر السلسلة فين؟» بأولوية
أول حلقة.

النطاق الصارم (موثّق في TESTS-V28.md): نظرية/مبدأ + تأثير +
إصلاح بس — الاختبارات دي فيها حارس محتوى بيأكد إن المخرجات
المتركّبة مفيهاش أي رموز أوامر/حمولات (curl / sqlmap /
SELECT / payload)، وإن قسم v28 في bot.py مفيهوش أي اتصال
شبكي ولا تشغيل فحص — بيقرأ نتائج موجودة بس بنفس ماكينة
/diff و/map ‏(_asm_latest_findings + run_files +
_diff_scan_findings).

التشغيل:  python3 tests/test_v28.py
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
    B = load('botmod28', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, answered, edited = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.gh = lambda *a, **k: None  # resolve_run بيستخدم run_id المحفوظ

    def reset():
        sent.clear(); answered.clear(); edited.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    F = lambda tools, title, sev='معلوماتية', ev='', target='example.com', eid=None: {  # noqa: E731
        'tools': tools, 'title': title, 'evidence': ev, 'target': target,
        'severity': sev, 'explainer_id': eid, 'type': eid or (tools[0] + ':x')}

    # ------------------------------------------- عيّنات بأشكال حقيقية --
    # نتيجة لكل فئة على الأقل (بمعرّف شرح حقيقي من explainers.json
    # أو بإشارة نصية)، + نتيجة بره أي فئة.
    FULL = [
        F(['ffuf'], 'مسار حساس ظاهر: ملف .env', 'حرجة',
          '200 على مسار إعدادات', 'https://example.com/.env', 'sensitive-paths'),
        F(['httpx'], 'صفحة الدخول ظاهرة للعامة', 'متوسطة',
          '200 login page', 'https://example.com/wp-login.php'),
        F(['mailsec'], 'سجل DMARC مش موجود', 'متوسطة',
          'no dmarc record', 'example.com', 'dmarc-missing'),
        F(['zap'], 'ترويسة CSP مش موجودة', 'منخفضة',
          '', 'https://example.com/', 'csp-missing'),
        F(['wpscan'], 'ثغرة معروفة وموثقة في مكوّن ووردبريس', 'عالية',
          'CVE-2024-0001', 'https://example.com/', 'wp-vuln'),
        F(['testssl'], 'بروتوكولات TLS قديمة لسه شغالة', 'متوسطة',
          'TLS 1.0 enabled', 'example.com', 'tls-old'),
        F(['corsy'], 'إعداد CORS مفتوح على البحري (*)', 'متوسطة',
          'acao header *', 'https://example.com/api', 'cors-wildcard'),
        F(['ffuf'], 'قائمة ملفات المجلدات ظاهرة (Directory Listing)', 'متوسطة',
          'index of /backup', 'https://example.com/backup/', 'directory-listing'),
        F(['cloud'], 'باكت S3 عام القراءة (Public Read)', 'عالية',
          'bucket listing ok', 'example-backup.s3.amazonaws.com', 's3-public'),
        F(['subzy'], 'نطاق فرعي معرض للاستيلاء (Subdomain Takeover)', 'عالية',
          'dangling cname', 'old.example.com', 'subdomain-takeover'),
        F(['nuclei'], 'ملاحظة معلوماتية عامة', 'معلوماتية',
          'server banner', 'example.com', 'info-disclosure'),
    ]

    # ================================================= التصنيف ==
    cls = B.wf_classify(FULL)
    check('التصنيف: كل فئة من العشرة اتملت من العيّنة الكاملة',
          set(cls) == {'secrets', 'login', 'mail', 'headers', 'outdated',
                       'tls', 'cors', 'content', 'cloud', 'takeover'},
          sorted(cls))
    check('التصنيف: بمعرّف الشرح — sensitive-paths أسرار، وdmarc بريد، '
          'وs3 سحابة، وtakeover استيلاء',
          cls['secrets'][0]['explainer_id'] == 'sensitive-paths'
          and cls['mail'][0]['explainer_id'] == 'dmarc-missing'
          and cls['cloud'][0]['explainer_id'] == 's3-public'
          and cls['takeover'][0]['explainer_id'] == 'subdomain-takeover')
    check('التصنيف: بالإشارة النصية — هدف wp-login.php من غير معرّف '
          'شرح بيتصنّف سطح دخول',
          [f['title'] for f in cls['login']] == ['صفحة الدخول ظاهرة للعامة'])
    check('التصنيف: نتيجة بره أي فئة (info-disclosure عامة) مش بتتصنّف',
          all('ملاحظة معلوماتية عامة' not in [f['title'] for f in fs]
              for fs in cls.values()))
    multi = F(['ffuf'], 'قائمة ملفات فيها ملف إعدادات', 'عالية',
              'directory listing of /config', 'https://example.com/config/',
              'sensitive-paths')
    mc = B.wf_classify([multi])
    check('التصنيف: نتيجة واحدة ممكن تنتمي لفئتين (أسرار + محتوى)',
          'secrets' in mc and 'content' in mc, sorted(mc))
    two = [F(['zap'], 'بند أخطر', 'حرجة', '', 'example.com', 'csp-missing'),
           F(['zap'], 'بند أخف', 'منخفضة', '', 'example.com', 'hsts-missing')]
    check('التصنيف: نتائج الفئة مرتبة بالأخطر أولًا',
          [f['title'] for f in B.wf_classify(two)['headers']]
          == ['بند أخطر', 'بند أخف'])
    check('التصنيف: مدخلات فاسدة/فاضية بتتجاهل بأمان',
          B.wf_classify([]) == {} and B.wf_classify(None) == {}
          and B.wf_classify(['نص', 5, None]) == {})

    # ================================================= السلاسل ==
    chains = B.wf_chains(FULL)
    ids = [c['rule']['id'] for c in chains]
    check('السلاسل: العيّنة الكاملة بتولّد القواعد التمانية كلها',
          ids and set(ids) == {r['id'] for r in B.WF_CHAIN_RULES}, ids)
    check('السلاسل: مرتبة بأخطر سلسلة أولًا (أعلى خطورة في نتائجها)',
          chains[0]['top'] == 5
          and all(chains[i]['top'] >= chains[i + 1]['top']
                  for i in range(len(chains) - 1)))
    by_id = {c['rule']['id']: c for c in chains}
    ca = by_id['config-to-admin']
    check('السلاسل: خطوات config-to-admin شايلة نتائج العيّنة نفسها '
          'بالهوية (مش نسخ ولا ملخصات)',
          ca['steps'][0][1][0] is FULL[0] and ca['steps'][1][1][0] is FULL[1])
    partial = [f for f in FULL if f['explainer_id'] != 'dmarc-missing'
               and f['explainer_id'] != 'spf-missing']
    pids = {c['rule']['id'] for c in B.wf_chains(partial)}
    check('السلاسل: فئة ناقصة = قاعدتها مش بتشتغل (من غير بريد: '
          'spoof-to-login وtakeover-trust بره، والباقي شغال)',
          'spoof-to-login' not in pids and 'takeover-trust' not in pids
          and 'config-to-admin' in pids, sorted(pids))
    check('السلاسل: فئة واحدة لوحدها (ترويسات بس) = مفيش أي سلسلة',
          B.wf_chains([FULL[3]]) == [] and B.wf_chains([]) == []
          and B.wf_chains(None) == [])

    # ============================================ التتبّع والإصلاح ==
    lines = B.wf_chain_lines(ca, 'example.com', 1, len(chains))
    body = '\n'.join(lines)
    check('التتبّع: صفحة السلسلة بتسمّي عناوين النتائج الحقيقية '
          'اللي بتغذي كل خطوة',
          'ملف .env' in body and 'صفحة الدخول ظاهرة للعامة' in body)
    check('التتبّع: كل خطوة فيها مبدأ وتأثير مرقّمين ومرتبطين بفئتهم',
          'الخطوة 1 — بيانات/أسرار مكشوفة:' in body
          and 'الخطوة 2 — سطح دخول/إدارة مكشوف:' in body
          and sum(1 for ln in lines if ln.startswith('من حيث المبدأ:')) == 2
          and sum(1 for ln in lines if ln.startswith('التأثير:')) == 2)
    check('الإصلاح: قسم «تكسر السلسلة فين؟» موجود وبأولوية الحلقة '
          'الأولى صراحة',
          '🔗 تكسر السلسلة فين؟' in body
          and '⭐ ابدأ من الحلقة الأولى' in body
          and body.index('⭐ ابدأ من الحلقة الأولى')
          < body.index('وبعدها (حلقة 2)'))
    check('الإصلاح: نص إصلاح الفئة + إصلاح النتيجة المحددة من شرحها '
          '(sensitive-paths: اتحقق يدوياً بفتح المسار)',
          B.WF_BUCKETS['secrets']['fix'][:30] in body
          and 'اتحقق يدوياً بفتح المسار' in body)
    check('التأطير: كل صفحة سلسلة شايلة التأطير الدفاعي بالنص',
          B.WF_FRAME in body
          and all(B.WF_FRAME in '\n'.join(B.wf_chain_lines(c, 'example.com', 1, 1))
                  for c in chains))

    # ============================================ حارس المحتوى ==
    BANNED = ('curl', 'sqlmap', 'select ', 'payload')
    composed = [body] + ['\n'.join(B.wf_chain_lines(c, 'example.com', 1, 1))
                         for c in chains]
    composed += [r['title'] + ' ' + r['outcome'] + ' '
                 + ' '.join(p + ' ' + i for p, i in r['steps'])
                 for r in B.WF_CHAIN_RULES]
    composed += [b['fix'] + ' ' + b['label'] for b in B.WF_BUCKETS.values()]
    composed += [B.WF_FRAME] + B.wf_standalone_lines(FULL)
    bad = [(tok, t[:40]) for t in composed for tok in BANNED
           if tok in t.lower()]
    check('حارس المحتوى: مفيش أي رمز أمر/حمولة (curl/sqlmap/'
          'SELECT/payload) في أي مخرج متركّب ولا في نصوص القواعد '
          'والفئات نفسها', not bad, bad)
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    sec = src[src.index('«ماذا لو؟» (v28)'):src.index('def handle_command')]
    check('حارس المصدر: قسم v28 مفيهوش اتصال شبكي ولا تشغيل فحص '
          '(بيقرأ نتائج موجودة بس)',
          'urllib' not in sec and 'socket' not in sec
          and 'start_scan' not in sec and 'requests' not in sec)

    # ============================================ المخاطر المنفردة ==
    solo = B.wf_standalone_lines(FULL)
    check('المنفردة: أقوى 5 بس وبالخطورة تنازلي (حرجة الأول)',
          len(solo) == 5 and 'ملف .env' in solo[0]
          and all('ملاحظة معلوماتية عامة' not in s for s in solo))
    check('المنفردة: فاضية لو مفيش نتائج',
          B.wf_standalone_lines([]) == []
          and B.wf_standalone_lines(None) == [])

    # ==================================================== التدفق ==
    FILES = {}

    def fake_files(rid):
        return FILES.get(rid, {'findings': None, 'report_ar': None,
                               'explained': None, 'pdf': None,
                               'findings_json': None, 'error': 'stub'})

    def fdict(tool, domain, findings):
        return {'findings': 'x', 'report_ar': b'r', 'explained': None,
                'pdf': None,
                'findings_json': {'domain': domain, 'tool': tool,
                                  'findings': findings},
                'error': None}

    B.run_files = fake_files
    B.save_approval('example.com', OWNER)

    reset()
    B.handle_command(CHAT, OWNER, '/whatif')
    check('التدفق: مفيش أي فحص خالص = رسالة صدق بتوجّه لفحص الأول',
          any('مفيش فحص موقع مكتمل لسه' in t for _c, t, _m in sent))

    j1 = B.new_job(OWNER, CHAT, 'full', 'example.com')
    B.set_job(j1, status='done', run_id=9101)
    FILES[9101] = fdict('full', 'example.com', FULL)
    reset()
    B.handle_command(CHAT, OWNER, '/whatif')
    summ = next(t for _c, t, _m in sent if 'اتكوّنت' in t)
    summ_kb = next(m for _c, t, m in sent if 'اتكوّنت' in t)
    check('التدفق: الملخص بيقول عدد السلاسل الصح وبيسمّي عناوينها',
          ('اتكوّنت %d سلسلة' % len(chains)) in summ
          and 'من ملف مكشوف لباب الإدارة' in summ)
    check('التدفق: أزرار wf: بعدد السلاسل ومرقّمة من 1',
          [c for c in all_cbs(summ_kb) if c.startswith('wf:')]
          == ['wf:9101:%d' % i for i in range(1, len(chains) + 1)],
          all_cbs(summ_kb))

    reset()
    tap('wf:9101:1')
    page1 = edited[-1][2] if edited else ''
    check('التدفق: دوسة wf: بتفتح صفحة السلسلة الأولى كاملة '
          '(خطوات + تكسر السلسلة فين)',
          'سلسلة 1 من' in page1 and 'تكسر السلسلة فين؟' in page1
          and 'ملف .env' in page1)
    nav = all_cbs(edited[-1][3])
    check('التدفق: تنقّل الصفحة فيه سلسلة بعدها ورجوع للنتائج',
          'wf:9101:2' in nav and 'pg:9101:1' in nav, nav)
    reset()
    tap('wf:9101:%d' % len(chains))
    check('التدفق: آخر صفحة مفيهاش «سلسلة بعدها» وفيها اللي قبلها',
          edited and ('سلسلة %d من %d' % (len(chains), len(chains)))
          in edited[-1][2]
          and ('wf:9101:%d' % (len(chains) - 1)) in all_cbs(edited[-1][3])
          and ('wf:9101:%d' % (len(chains) + 1))
          not in all_cbs(edited[-1][3]))
    reset()
    tap('wf:xyz')
    check('التدفق: زرار wf: فاسد بيترفض برسالة',
          any('مش سليم' in (t or '') for _i, t in answered))

    # فحص بنتائج من غير سلسلة كاملة
    j2 = B.new_job(OWNER, CHAT, 'full', 'example.com')
    B.set_job(j2, status='done', run_id=9102)
    FILES[9102] = fdict('full', 'example.com', [FULL[3]])
    reset()
    B.handle_command(CHAT, OWNER, '/whatif')
    nc = next(t for _c, t, _m in sent if 'مفيش سلسلة' in t)
    check('التدفق: مفيش سلسلة كاملة = صدق صريح + أقوى المخاطر '
          'المنفردة معروضة (CSP)',
          'مفيش سلسلة هجوم كاملة بتتكوّن' in nc
          and 'ترويسة CSP مش موجودة' in nc
          and B.WF_FRAME in nc)
    reset()
    tap('wf:9102:1')
    check('التدفق: wf: على فحص من غير سلاسل بيترد بصدق',
          any('مفيهوش سلسلة هجوم كاملة' in (t or '')
              for _i, t in answered))

    # فحص فاضي + دومين من غير فحص
    j3 = B.new_job(OWNER, CHAT, 'full', 'example.com')
    B.set_job(j3, status='done', run_id=9103)
    FILES[9103] = fdict('full', 'example.com', [])
    reset()
    B.handle_command(CHAT, OWNER, '/whatif example.com')
    check('التدفق: فحص من غير نتائج = حالة فاضية صادقة',
          any('من غير أي نتائج مسجلة' in t for _c, t, _m in sent))
    reset()
    B.handle_command(CHAT, OWNER, '/whatif never-scanned.com')
    check('التدفق: دومين من غير فحص مكتمل = رسالة صدق باسمه',
          any('مفيش فحص موقع مكتمل لـ never-scanned.com' in t
              for _c, t, _m in sent))

    # زرار صفحات النتائج (pg:)
    reset()
    cb = {'id': 'cbq', 'data': 'pg:9101:1', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    pgcbs = [c for _c, _m, _t, mk in edited for c in all_cbs(mk)]
    check('التدفق: صفحات النتائج (pg:) فيها زرار «🤔 ماذا لو؟» '
          'wf: لنفس التشغيلة', 'wf:9101:1' in pgcbs, pgcbs)

    # ==================================================== الربط ==
    check('الربط: /whatif في نص المساعدة وفي قسم التقارير',
          '/whatif' in B.HELP
          and any(k == 'cmd' and v == '/whatif'
                  for _l, (k, v) in B.SEC_ACT['reports']))
    reset()
    B.handle_command(CHAT, OWNER, '/whatif دومين غلط!!')
    check('الربط: دومين غلط في /whatif بيترفض بإرشاد الاستخدام',
          any('استخدمها كده: /whatif' in t for _c, t, _m in sent))

print()
if FAIL:
    print('اختبارات v28: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v28: كلها عدّت ✅')
