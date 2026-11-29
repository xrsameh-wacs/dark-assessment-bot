#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v27 — «خريطة سطح الهجوم» (/map + asm:).

طلب المالك: صورة موحّدة لسطح هجوم كل دومين معتمد من آخر فحص
موقع مكتمل ليه — نطاقات فرعية وبورتات وتقنيات ونتائج — من غير
أي فحص جديد.

التصميم (موثّق في TESTS-V27.md):
- الاستخراج من النتائج الموحدة (findings.json) بنفس ماكينة
  /diff و/stack ‏(_diff_eligible + run_files +
  _diff_scan_findings). أشكال النتائج في العيّنات هنا مبنية على
  أشكال summarize.py الحقيقية: بنود recon (أسماء نطاقات فرعية
  عارية وسطور naabu ‏host:port وسطر العدّ)، وبنود nmap
  ‏(port/proto open service)، وبنود RustScan العربية («بورت N
  مفتوح»)، وبنود masscan ‏(MASSCAN ip: p/proto open svc)،
  وبنود HARVEST host بتاعة theHarvester.
- النطاقات الفرعية بتتقبل بس من أدوات الاكتشاف ومن قيم شكلها
  نطاق فرعي فعلي للدومين — الدومين نفسه والدومينات الشبيهة
  والغريبة والـ IPs بره، وذكر نطاق في نتيجة nuclei مش اكتشاف.
- الدرجة (v22) بتتعرض بس لو اتحسبت في نفس جلسة تشغيل البوت
  (_GRADE_MEMO) — الخريطة مش بتعمل أي فحص حي.

التشغيل:  python3 tests/test_v27.py
"""
import importlib.util
import os
import sys
import tempfile
import time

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
    B = load('botmod27', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, answered = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda *a, **k: None
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.gh = lambda *a, **k: None  # resolve_run بيستخدم run_id المحفوظ

    def reset():
        sent.clear(); answered.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    F = lambda tools, title, sev='معلوماتية', ev='', target='example.com': {  # noqa: E731
        'tools': tools, 'title': title, 'evidence': ev, 'target': target,
        'severity': sev}

    # ------------------------------------------- عيّنة بأشكال حقيقية --
    FIX = [
        # recon: سطر العدّ + أسماء عارية + اسم مع IP + رابط + مرفوضات
        F(['recon'], 'عدد النطاقات الفرعية اللي لقيناها: 3'),
        F(['recon'], 'api.example.com'),
        F(['recon'], 'www.example.com [93.184.216.34]'),
        F(['recon'], 'mail.example.com'),
        F(['recon'], 'https://dev.example.com/login'),
        F(['recon'], 'example.com'),                    # الدومين نفسه — بره
        F(['recon'], 'evil-example.com'),               # شبيه — بره
        F(['recon'], 'example.com.evil.com'),           # غريب — بره
        F(['recon'], 'sub.example.org'),                # دومين تاني — بره
        F(['recon'], '93.184.216.34'),                  # IP — بره
        F(['recon'], 'api.example.com:8443'),           # naabu: بورت 8443
        F(['recon'], 'example.com:22'),                 # naabu: بورت 22
        # harvester / subzy: أدوات اكتشاف تانية
        F(['harvester'], 'HARVEST host vpn.example.com'),
        F(['subzy'], 'blog.example.com [GitHub Pages]'),
        # nuclei بيذكر نطاق فرعي لكنه مش أداة اكتشاف — بره
        F(['nuclei'], '[dns-takeover] api2.example.com', sev='متوسطة'),
        # بورتات: nmap وrustscan وmasscan + فخ zap
        F(['nmap'], '22/tcp open ssh OpenSSH 8.9', sev='منخفضة'),
        F(['nmap'], '443/tcp open https nginx', sev='معلوماتية'),
        F(['nmap'], '53/udp open domain', sev='معلوماتية'),
        F(['rustscan'], 'بورت 8080 مفتوح (RustScan)'),
        F(['rustscan'], 'بورت 443 مفتوح (RustScan)'),
        F(['masscan'], 'MASSCAN 93.184.216.34: 443/tcp open https'),
        F(['zap'], '80/tcp open http', sev='عالية'),    # أداة غلط — بره
        # تقنيات (بصمات v24)
        F(['cmseek'], 'CMSEEK WordPress 6.4.2 via generator', sev='عالية'),
        F(['httpx'], 'https://example.com [200] [WordPress:6.4.2,PHP:8.1.2]'),
        # خطورات متنوعة للعدّ
        F(['zap'], 'ثغرة حرجة تجريبية', sev='حرجة'),
        F(['nuclei'], 'ملاحظة متوسطة', sev='متوسطة'),
        F(['nuclei'], 'ملاحظة متوسطة تانية', sev='متوسطة'),
    ]

    # ================================================= الاستخراج ==
    subs = B.asm_extract_subdomains(FIX, 'example.com')
    check('النطاقات الفرعية: 6 فعلية بس (api/blog/dev/mail/vpn/www) — '
          'الدومين نفسه والشبيه والغريب والـ IP وذكر nuclei بره',
          subs == ['api.example.com', 'blog.example.com',
                   'dev.example.com', 'mail.example.com',
                   'vpn.example.com', 'www.example.com'], subs)
    check('النطاقات الفرعية: دومين فاضي أو نتائج فاضية = قائمة فاضية',
          B.asm_extract_subdomains(FIX, '') == []
          and B.asm_extract_subdomains([], 'example.com') == []
          and B.asm_extract_subdomains(None, 'example.com') == [])
    ports = B.asm_extract_ports(FIX)
    check('البورتات: مدمجة على (بورت/بروتوكول) ومرتبة رقميًا والخدمة '
          'من اللي سمّاها — وبورت zap ‏(80) بره',
          ports == [(22, 'tcp', 'ssh'), (53, 'udp', 'domain'),
                    (443, 'tcp', 'https'), (8080, 'tcp', ''),
                    (8443, 'tcp', '')], ports)
    check('البورتات: بورت بره المدى (99999) بيترفض',
          B.asm_extract_ports([F(['nmap'], '99999/tcp open bogus')]) == [])
    prof = B.asm_build_profile('example.com', FIX)
    check('البروفايل: التقنيات من extract_stack بتاع v24 (WordPress '
          'وPHP وnginx من سطر nmap)',
          {t['slug'] for t in prof['techs']} == {'wordpress', 'php', 'nginx'}
          and prof['techs'][0]['version'] == '6.4.2')
    check('البروفايل: عدّ الخطورة والأخطر والإجمالي صح',
          prof['sev_counts'].get('حرجة') == 1
          and prof['sev_counts'].get('عالية') == 2
          and prof['sev_counts'].get('متوسطة') == 3
          and prof['top_sev'] == 'حرجة'
          and prof['total'] == len(FIX), prof['sev_counts'])
    check('البروفايل: نتائج فاضية = أصفار صادقة وأخطرها None',
          B.asm_build_profile('example.com', [])['total'] == 0
          and B.asm_build_profile('example.com', [])['top_sev'] is None)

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
    for d in ('example.com', 'never.com', 'stale.com'):
        B.save_approval(d, OWNER)
    check('الدومينات المعتمدة: بتتقرا مرتبة أبجديًا لصاحبها بس',
          B.list_approved_domains(OWNER)
          == ['example.com', 'never.com', 'stale.com']
          and B.list_approved_domains(999) == [])

    j1 = B.new_job(OWNER, CHAT, 'full', 'example.com')
    B.set_job(j1, status='done', run_id=9001)
    FILES[9001] = fdict('full', 'example.com', FIX)
    j2 = B.new_job(OWNER, CHAT, 'full', 'stale.com')
    B.set_job(j2, status='done', run_id=9002)
    FILES[9002] = {'findings': None, 'report_ar': None, 'explained': None,
                   'pdf': None, 'findings_json': None,
                   'error': 'التشغيلة دي مفيهاش ملفات محفوظة عند GitHub (90 يوم)'}

    reset()
    B.handle_command(CHAT, OWNER, '/map')
    ov = next(t for _c, t, _m in sent if 'نظرة عامة' in t)
    ov_kb = next(m for _c, t, m in sent if 'نظرة عامة' in t)
    check('النظرة العامة: سطر example.com بالأعداد الصح (6 فرعي/5 بورت/'
          '3 تقنية/%d نتيجة وأخطرها حرجة)' % len(FIX),
          'example.com' in ov and '🌐 6 نطاق فرعي' in ov
          and '🔌 5 بورت مفتوح' in ov and '🧩 3 تقنية' in ov
          and ('📊 %d نتيجة (أخطرها: حرجة)' % len(FIX)) in ov, ov[:300])
    check('النظرة العامة: دومين ماتفحصش ظاهر «لسه ماتفحصش» — مش محذوف',
          'never.com' in ov and 'لسه ماتفحصش' in ov)
    check('النظرة العامة: دومين ملفاته انتهت ظاهر «بيانات الفحص القديم '
          'مش متاحة» مع السبب',
          'stale.com' in ov and 'بيانات الفحص القديم مش متاحة' in ov
          and '90 يوم' in ov)
    check('النظرة العامة: زرار asm: للدومين المتفحص بس — مفيش أزرار '
          'للي ماتفحصش أو بياناته انتهت',
          all_cbs(ov_kb) == ['asm:example.com', 's:home'],
          all_cbs(ov_kb))
    check('النظرة العامة: ملخص «اتلخّص 1 من 3» صادق',
          'اتلخّص 1 من 3 دومين معتمد' in ov)

    # ---- تفاصيل الدومين ----
    reset()
    tap('asm:example.com')
    det = sent[-1][1]
    check('التفاصيل: الأقسام الأربعة في الرسالة نفسها بالنطاقات '
          'والبورتات والتقنيات والخطورة',
          'خريطة سطح هجوم example.com' in det
          and '🌐 النطاقات الفرعية (6):' in det
          and '• api.example.com' in det and '• www.example.com' in det
          and '🔌 البورتات والخدمات المفتوحة (5):' in det
          and '• 443/tcp — https' in det and '• 53/udp — domain' in det
          and '🧩 التقنيات (3):' in det and 'WordPress 6.4.2' in det
          and '📊 النتائج (%d):' % len(FIX) in det
          and 'حرجة: 1' in det and 'أعلى خطورة موجودة: حرجة' in det, det[:300])
    check('التفاصيل: من غير درجة محسوبة في الجلسة مفيش سطر درجة '
          '(مش بتتخترع ولا بتتعاد فحصها حي)',
          '🏆 الدرجة' not in det)
    check('التفاصيل: إشارة صادقة إن الانتهاء مكانه /expiry',
          '/expiry' in det)

    # ---- درجة v22 من ذاكرة الجلسة ----
    B._GRADE_MEMO['example.com'] = {'grade': 'A', 'score': 95,
                                    'partial': False,
                                    'ts': int(time.time())}
    reset()
    tap('asm:example.com')
    check('التفاصيل: درجة محسوبة في نفس الجلسة وطازة بتتعرض بمصدرها',
          '🏆 الدرجة: A (95/100)' in sent[-1][1]
          and 'جلسة تشغيل البوت الحالية' in sent[-1][1])
    B._GRADE_MEMO['example.com']['ts'] = int(time.time()) - B.ASM_MEMO_TTL - 60
    reset()
    tap('asm:example.com')
    check('التفاصيل: درجة قديمة (عدّت حداثة 24 ساعة) بتتمسح',
          '🏆 الدرجة' not in sent[-1][1])
    B._GRADE_MEMO.clear()
    B.gr_check = lambda d: {'state': 'ok', 'grade': 'B', 'score': 85,
                            'items': [], 'earned': 85, 'applicable': 100,
                            'skipped': []}
    reset()
    B.run_grade(CHAT, OWNER, 'example.com')
    check('run_grade (v22): الدرجة بتتحفظ في _GRADE_MEMO من v27',
          B._GRADE_MEMO.get('example.com', {}).get('grade') == 'B'
          and B._GRADE_MEMO['example.com']['score'] == 85)
    B._GRADE_MEMO.clear()

    # ---- حالات التفاصيل الصادقة ----
    reset()
    tap('asm:stale.com')
    check('تفاصيل دومين منتهي: «بيانات الفحص القديم مش متاحة» + السبب',
          'بيانات الفحص القديم مش متاحة' in sent[-1][1]
          and '90 يوم' in sent[-1][1])
    reset()
    B.show_map_domain(CHAT, OWNER, 'never.com')
    check('تفاصيل دومين ماتفحصش: «لسه ماتفحصش» مع توجيه لفحص شامل',
          'لسه ماتفحصش' in sent[-1][1] and '/fullscan never.com' in sent[-1][1])
    reset()
    tap('asm:evil.com')
    check('asm: لدومين مش معتمد بيترفض «مش سليم» من غير تفاصيل',
          bool(answered) and 'مش سليم' in (answered[-1][1] or '')
          and not sent)

    # ---- سقف عرض النطاقات الفرعية ----
    many = [F(['recon'], 's%02d.example.com' % i) for i in range(1, 36)]
    jm = B.new_job(OWNER, CHAT, 'recon', 'example.com')
    B.set_job(jm, status='done', run_id=9003)
    FILES[9003] = fdict('recon', 'example.com', many)
    reset()
    tap('asm:example.com')
    det = sent[-1][1]
    check('سقف العرض: 35 نطاق — بيتعرض 30 بس و«والباقي 5» في التقرير',
          '🌐 النطاقات الفرعية (35):' in det
          and '• s30.example.com' in det
          and 's31.example.com' not in det
          and 'والباقي 5 نطاق في التقرير الكامل' in det, det[:200])

    # ---- مفيش دومينات معتمدة ----
    reset()
    B.handle_command(CHAT, 999, '/map')
    check('/map: مستخدم من غير دومينات معتمدة = شرح بيوجّه لـ /approve',
          bool(sent) and 'مفيش دومينات معتمدة لسه' in sent[-1][1]
          and '/approve' in sent[-1][1])

    # ==================================================== الربط ==
    check('الربط: /map في نص المساعدة', '/map' in B.HELP)
    check('الربط: البطاقة في قسم التقارير كـ cmd',
          any(k == 'cmd' and v == '/map' for _l, (k, v) in B.SEC_ACT['reports'])
          and 'خريطة سطح الهجوم' in B.SEC_TEXT['reports'])
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    sec = src[src.index('«خريطة سطح الهجوم» (v27)'):src.index('def handle_command')]
    check('الربط: قسم v27 مفيهوش أي فحص حي (لا urllib ولا socket ولا '
          'gr_check) — تجميع من artifacts بس',
          'urllib' not in sec and 'socket' not in sec
          and 'gr_check(' not in sec)
    import subprocess
    r = subprocess.run([sys.executable, '-m', 'py_compile',
                        os.path.join(ROOT, 'bot', 'bot.py')],
                       capture_output=True)
    check('البوت بيتصرف (py_compile)', r.returncode == 0)

print()
if FAIL:
    print('اختبارات v27: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v27: كلها عدّت ✅')
