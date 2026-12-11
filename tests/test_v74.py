# -*- coding: utf-8 -*-
"""اختبارات v74 — التدقيق الشامل وإصلاح فئات الأخطاء الثلاثة.

بيغطي:
أ) خط النتائج/التصنيف (summarize.py + explainers.json): سطور حالة
   المحولات في المسارين النصي والموحد، حراس classify (kingfisher /
   trufflehog / nuclei / wpscan / corsy / POTENTIAL قبل CODE)،
   عبارات الشرح المضيّقة (dnssec/mta-sts/sslscan/sslyze/govuln)،
   أولوية خطورة الأداة، بصمة الدمج الكاملة، extract_target،
   كتل PDF، وعدّ الترويسة من الموحد.
ب) حالة إعادة التشغيل (bot.py): resolve_run بالأقرب + حجز ذري،
   recover_history (أحدث ٦٠ / conclusion / خريطة الاعتمادات /
   خنق بيتلغي مع الفشل)، استبعادات diff، عدّ تحققات اللوحة،
   مهلات v74، و/report الصادق للأنواع من غير artifact.
ج) scan.yml: استبعاد الوظيفة العامة للأنواع الأربعة الجديدة +
   الـ35 وظيفة.

العينات الحقيقية: سطر CORSY بتاع lilikids1.com (حادثة v73)،
وملف tests/samples/corsy.json الحقيقي، وصيغ مخرجات المحولات
الموثقة في الكود نفسه.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


def load_bot(mod_name):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, 'bot', 'bot.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


D = 'example.com'

# ============================================================ أ-١ =====
# سطور حالة/نظافة المحولات لا تبقى نتائج — في المسارين معًا
CLEAN_CODE = """=== semgrep ===
SEMGREP مفيش نتائج
=== codeql ===
CODEQL مفيش نتائج SARIF
=== trivy ===
TRIVY مفيش ثغرات اعتماديات معروفة
=== osv ===
OSV مفيش ثغرات معروفة في الاعتماديات
=== grype ===
GRYPE مفيش ثغرات معروفة في المكونات
=== bandit ===
BANDIT مفيش ملاحظات كود بايثون
=== pipaudit ===
PIPAUDIT مفيش ثغرات معروفة في اعتماديات بايثون
=== terrascan ===
TERRA مفيش مخالفات IaC
=== conftest ===
CONFTEST السياسات عدت من غير مخالفات
=== cfnguard ===
CFNG قوالب CloudFormation عدت القواعد
=== kubeaudit ===
KUBEAUDIT مفيش ملاحظات
=== polaris ===
POLARIS إعدادات Kubernetes عدت الفحص
=== zizmor ===
ZIZMOR مفيش ملاحظات على GitHub Actions
=== hadolint ===
HADOLINT مفيش ملاحظات على ملفات Dockerfile
=== shellcheck ===
SHELLCHECK مفيش ملاحظات على سكربتات الشل
=== scorecard ===
SCORE aggregate 10.0/10
SCORE مفيش بيانات Scorecard
=== syft ===
SYFT packages 0 ()
"""
check('أ: فحص كود نضيف تمامًا = صفر نتائج موحدة',
      S.build_structured('code', 'owner/repo', CLEAN_CODE) == [])
check('أ: فحص كود نضيف تمامًا = صفر أسطر نتائج نصية',
      S.build_findings('code', 'owner/repo', CLEAN_CODE) == [])

CLEAN_FULL = """=== cmseek ===
CMSEEK مفيش CMS معروف مكتشف
=== arjun ===
ARJUN مفيش باراميترات مخفية مكتشفة
=== harvester ===
HARVEST مفيش نتائج من المصادر السلبية
=== sslyze ===
SSLYZE مفيش ملاحظات TLS إضافية
SSLYZE بروتوكولات حديثة مدعومة: TLS 1.2, TLS 1.3
SSLYZE cert CN=example.com | صالحة لحد 2027-01-01
=== sslscan ===
sslscan: Subject: CN=example.com
sslscan: Issuer: CN=Some CA
=== gqlcop ===
GQLCOP مفيش ملاحظات تدقيق GraphQL (كل الفحوصات سلبية)
=== vacuum ===
VAC مخطط OpenAPI نضيف من ملاحظات الـ lint
=== capa ===
CAPA مفيش قدرات ملفتة
=== testssl ===
⚠️ testssl مقدرش يشتغل على الهدف ده
"""
check('أ: سطور نظافة/معلومات فحص موقع = صفر نتائج موحدة',
      S.build_structured('full', D, CLEAN_FULL) == [],
      str(S.build_structured('full', D, CLEAN_FULL)))
check('أ: سطور نظافة/معلومات فحص موقع = صفر أسطر نصية',
      S.build_findings('full', D, CLEAN_FULL) == [])

# ============================================================ أ-٢ =====
# سطور البريد السليمة/المتعذرة مش نتائج — والناقص الحقيقي نتيجة
MAIL_OK = """=== mailsec ===
MAILSEC SPF valid: v=spf1 -all
MAILSEC DMARC policy reject
MAILSEC MTA-STS valid
MAILSEC DNSSEC on
MAILSEC MX hosts: 3
MAILSEC SPF check-error — الفحص اتعذر (DNS)
MAILSEC MTA-STS check-error — الفحص اتعذر (DNS)
"""
check('أ: ملاحظات بريد سليمة/متعذرة = صفر نتائج',
      S.build_structured('full', D, MAIL_OK) == [],
      str(S.build_structured('full', D, MAIL_OK)))
MAIL_BAD = """=== mailsec ===
MAILSEC SPF missing
MAILSEC DMARC missing
MAILSEC MTA-STS missing
MAILSEC DNSSEC off
"""
_bad = S.build_structured('full', D, MAIL_BAD)
check('أ: غياب سجلات البريد الحقيقي = نتائج بأنواعها الصحيحة',
      {f['type'] for f in _bad} == {'spf-missing', 'dmarc-missing',
                                   'mtasts-missing', 'dnssec-off'},
      str([(f['type'], f['status']) for f in _bad]))

# ============================================================ أ-٣ =====
# حادثة lilikids1.com (v73) + صيغ Corsy الحقيقية من العينة
check('أ: سطر CORSY بتاع lilikids (مفيش مخرجات) مش نتيجة',
      S.build_structured('full', 'lilikids1.com',
                         '=== corsy ===\nCORSY مفيش مخرجات JSON صالحة\n') == [])
_corsy_out = os.path.join(tempfile.mkdtemp(), 'corsy.txt')
S.convert_corsy(os.path.join(ROOT, 'tests', 'samples', 'corsy.json'),
                _corsy_out)
_corsy_rep = open(_corsy_out, encoding='utf-8').read()
_cf = S.build_structured('full', D, '=== corsy ===\n' + _corsy_rep)
check('أ: عينة Corsy الحقيقية (origin reflected + اعتماد) = انعكاس مؤكد',
      len(_cf) == 1 and _cf[0]['type'] == 'cors-reflection'
      and _cf[0]['status'] == 'Confirmed', str(_cf))
_w = S.build_structured('full', D, '=== corsy ===\nCORSY [medium] wildcard '
                        'on https://example.com (ACAO: *, credentials: true)\n')
check('أ: ACAO نجمي = cors-wildcard محتمل (مش انعكاس مؤكد)',
      len(_w) == 1 and _w[0]['type'] == 'cors-wildcard'
      and _w[0]['status'] == 'Potential', str(_w))
_nc = S.build_structured('full', D, '=== corsy ===\nCORSY [high] origin '
                         'reflected on https://example.com '
                         '(ACAO: https://evil.com, credentials: false)\n')
check('أ: انعكاس من غير credentials = محتمل مش مؤكد',
      len(_nc) == 1 and _nc[0]['status'] == 'Potential', str(_nc))

# ============================================================ أ-٤ =====
# حراس classify
check('أ: kingfisher (من غير تحقق بالتصميم) = محتمل',
      S.classify('kingfisher', 'KINGFISH aws-access-key x1',
                 S.match_explainer('KINGFISH aws-access-key x1')) == 'Potential')
check('أ: trufflehog بعدّاد verified 0 = محتمل',
      S.classify('trufflehog', 'TRUFFLE AWS x2 في 1 ملف (verified 0)',
                 S.match_explainer('TRUFFLE AWS x2')) == 'Potential')
check('أ: trufflehog متحققة (verified 2) = مؤكدة',
      S.classify('trufflehog', 'TRUFFLE AWS x2 في 1 ملف (verified 2)',
                 S.match_explainer('TRUFFLE AWS x2')) == 'Confirmed')
_nuc = '=== nuclei ===\n[wordpress-detect] [http] [info] https://example.com\n[cve-2024-9999] [http] [critical] https://example.com/x\n'
_nf = {f['type']: f for f in S.build_structured('full', D, _nuc)}
check('أ: nuclei قالب بصمة info = محتمل بلا خطورة',
      any(f['status'] == 'Potential' and f['cvss'] == 0.0
          for f in _nf.values()), str(_nf))
# إفصاح بنمط ج-4 (إغلاق v80.5 — P1): التأكيد اللي كان هنا
# («قالب CVE حرج = مؤكد») كان بيقنّن قاعدة nuclei المعيبة نفسها
# اللي الإغلاق جاي يصلحها: تأكيد من الشدة الاسمية بس، من غير أي
# بيانات مستخرجة من الاستجابة. التأكيد اتعدّل — ده التأكيد
# الوحيد المعدّل في الملف — عشان يختبر السلوك المقصود الجديد:
# مطابقة حرجة عارية = محتملة بخطورتها الاسمية كاملة وسبب عدم
# تأكيد مسجل (التغطية الكاملة في test_v80_5_closure_nuclei.py).
check('أ: nuclei قالب CVE حرج عارٍ = محتمل بخطورته (إغلاق v80.5)',
      any(f['status'] == 'Potential' and f['cvss'] >= 9
          and f.get('not_confirmed_reason')
          for f in _nf.values()), str(_nf))
_wp = S.build_structured('full', D, '=== wpscan ===\nVULN إضافة foo — '
                         'ثغرة معروفة في الإضافة\n')
check('أ: WPScan VULN = نوع wp-vuln وحالة محتملة (علامة الجرابر مش تحقق)',
      len(_wp) == 1 and _wp[0]['type'] == 'wp-vuln'
      and _wp[0]['status'] == 'Potential', str(_wp))
_sg = S.build_structured('code', 'owner/repo',
                         '=== semgrep ===\nSEMGREP python.sql-injection '
                         '| app.py:3 | ERROR | user input\n')
check('أ: سطر Semgrep بيطابق شرح اشتباه = محتمل (POTENTIAL قبل CODE)',
      len(_sg) == 1 and _sg[0]['status'] == 'Potential', str(_sg))
check('أ: dalfox [P] ورابط إثباته فيه [V] = محتمل',
      S.classify('dalfox', '[P] dalfox XSS اشتباه — https://e.com/?q=[V]',
                 None) == 'Potential')
check('أ: dalfox [V] في أول السطر = مؤكد',
      S.classify('dalfox', '[V][GET] https://e.com/?q=1', None) == 'Confirmed')
check('أ: govulncheck بيتشرح code-vuln-dep مش wp-vuln',
      (S.match_explainer('GOVULN GO-2024-1234 in golang.org/x/net')
       or {}).get('id') == 'code-vuln-dep')

# ============================================================ أ-٥ =====
# خطورة الأداة الموثقة تتقدم على رقم الشرح الثابت + الدمج + الهدف
_tv = S.build_structured('code', 'owner/repo',
                         '=== trivy ===\nTRIVY CVE-2024-0001 | libfoo '
                         '1.0 -> 1.1 | CRITICAL |\n')
check('أ: TRIVY CRITICAL بياخد 9.0 من السطر مش 6.5 الثابتة',
      len(_tv) == 1 and _tv[0]['cvss'] == 9.0, str(_tv))
check('أ: cvss_from_text بيقرا صيغة BANDIT HIGH',
      S.cvss_from_text('BANDIT HIGH B106 hard_coded_password | a.py:1') == 7.5)
check('أ: cvss_from_text بيقرا صيغة BANDIT LOW',
      S.cvss_from_text('BANDIT LOW B101 assert_used | a.py:2') == 2.5)
_long = 'https://example.com/' + 'a' * 70
_wap = ('=== wapiti ===\nWAPITI SQL Injection | %s/x.php?id=1 | evil\n'
        'WAPITI SQL Injection | %s/x.php?id=2 | evil\n' % (_long, _long))
check('أ: نتيجتان مختلفتان بعد الحرف 80 مبقوش بيتدمجوا',
      len(S.build_structured('full', D, _wap)) == 2)
check('أ: extract_target بيشيل سلسلة الاستعلام',
      S.extract_target('x https://a.com/p?q=1&y=2 z', D) == '/p')
_tw = S.build_structured('full', D, '=== dnstwist ===\nTWIST total 120 '
                         'permutations | registered 0\nTWIST registered '
                         'examp1e.com\n')
check('أ: سطر TWIST الإجمالي مش نتيجة والدومين المسجل نتيجة',
      len(_tw) == 1 and 'registered' in _tw[0]['evidence'], str(_tw))
_blocks = S.build_pdf_blocks('full', D, [], (0, 0, 0, 0), 'نص التقرير')
check('أ: كتل PDF مفيهاش kind h1 اليتيم وقسم OWASP موجود كـ section',
      all(b.get('kind') != 'h1' for b in _blocks)
      and any(b.get('kind') == 'section' and 'OWASP' in b.get('text', '')
              for b in _blocks))

# عدّ الترويسة من الموحد في main() نفسه
with tempfile.TemporaryDirectory() as td:
    rep = ('=== trivy ===\nTRIVY CVE-2024-0001 | libfoo 1.0 -> 1.1 '
           '| CRITICAL |\n=== wpscan ===\nVULN إضافة foo — ثغرة معروفة\n')
    with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
        f.write(rep)
    old_cwd = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = 'full'
    os.environ['DOMAIN'] = D
    os.environ['GITHUB_ENV'] = os.path.join(td, 'gh_env.txt')
    try:
        rc = S.main()
    finally:
        os.chdir(old_cwd)
    fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
    check('أ: main بيعد الترويسة من الموحد (حرجة 1 عالية 1 صفر متوسط)',
          rc == 0 and fj['counts'] == {'critical': 1, 'high': 1,
                                       'medium': 0, 'low': 0},
          str(fj.get('counts')))

# ============================================================ ب ======
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load_bot('botmod74')
    OWNER, CHAT = 123, 555

    # ---- حجز ذري ----
    j1 = B.new_job(OWNER, CHAT, 'nuclei', 'a.com')
    j2 = B.new_job(OWNER, CHAT, 'zap', 'b.com')
    check('ب: _claim_run بيحجز مرة واحدة بس لنفس التشغيلة',
          B._claim_run(j1, 999) is True and B._claim_run(j2, 999) is False
          and B._claim_run(j1, 1000) is False)

    # ---- resolve_run: الأقرب زمنيًا مش الأقدم في النافذة ----
    base = int(time.time()) - 10000
    j3 = B.new_job(OWNER, CHAT, 'nuclei', 'c.com')
    with B._db_lock:
        conn = B.db()
        conn.execute('UPDATE jobs SET created=? WHERE id=?', (base, j3))
        conn.commit()
        conn.close()

    def ts(epoch):
        return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))

    runs_list = [
        {'id': 201, 'created_at': ts(base - 60)},   # أقدم في النافذة
        {'id': 202, 'created_at': ts(base + 30)},   # الأقرب فعلًا
    ]
    B.gh = lambda m, p: {'workflow_runs': runs_list}
    job3 = B.get_job(j3)
    check('ب: resolve_run بيختار أقرب تشغيلة لوقت الشغلانة',
          B.resolve_run(job3) == 202)

    # ---- recover_history: أحدث ٦٠ + conclusion + خريطة الاعتمادات ----
    B._history_recovered_at = 0
    runs = []
    files_by_run = {}
    for i in range(65):
        rid = 1000 + i
        runs.append({'id': rid, 'status': 'completed',
                     'conclusion': 'success',
                     'created_at': ts(base + 1000 + i * 60)})
        files_by_run[rid] = {'findings_json': {
            'domain': 'd%02d.com' % i, 'tool': 'full', 'findings': []},
            'error': None}
    runs.append({'id': 2001, 'status': 'completed', 'conclusion': 'failure',
                 'created_at': ts(base + 9000)})
    files_by_run[2001] = {'findings_json': {
        'domain': 'failed.com', 'tool': 'full', 'findings': []}, 'error': None}
    runs.append({'id': 2002, 'status': 'completed', 'conclusion': 'success',
                 'created_at': ts(base + 9100)})
    files_by_run[2002] = {'findings_json': {
        'domain': '+2010', 'tool': 'numbers', 'findings': []}, 'error': None}
    runs.append({'id': 2003, 'status': 'completed', 'conclusion': 'success',
                 'created_at': ts(base + 9200)})
    files_by_run[2003] = {'findings_json': {
        'domain': 'track:a.com,b.com', 'tool': 'expiry', 'findings': []},
        'error': None}
    B.gh = lambda m, p: ({'workflow_runs': list(reversed(runs))}
                         if 'contents/' not in p else None)
    B.run_files = lambda rid: files_by_run.get(
        rid, {'findings_json': None, 'error': 'x'})
    n = B.recover_history(OWNER)
    jobs = B.list_jobs(OWNER, 200)
    domains = {j[4] for j in jobs if j[3] == 'full'}
    # ٦٨ تشغيلة مكتملة في القائمة (٦٥ فحص + فاشلة + أرقام + expiry)
    # — أحدث ٦٠ بيفضلوا، فأقدم فحص باقي هو d08 مش d00.
    check('ب: الاستعادة بتاخد أحدث ٦٠ تشغيلة وبتسيب الأقدم',
          'd64.com' in domains and 'd08.com' in domains
          and 'd07.com' not in domains, str(sorted(domains)[:3]))
    check('ب: تشغيلة فاشلة بتتسجل failed مش done',
          any(j[4] == 'failed.com' and j[5] == 'failed' for j in jobs))
    appr = set(B.list_approved_domains(OWNER))
    check('ب: اعتماد فحص موقع مسترجع بيرجع',
          'd64.com' in appr)
    check('ب: مفتاح وضع الأرقام بيرجع كمفتاح مش كدومين',
          'numbers' in appr and '+2010' not in appr)
    check('ب: expiry بصيغة track:csv بيتفك لدومينات نضيفة',
          'a.com' in appr and 'b.com' in appr
          and not any('track:' in a for a in appr), str(sorted(appr)[:5]))

    # خنق الاستعادة: فشل جلب مش بيقفلها طول العملية
    B._history_recovered_at = 0
    B.gh = lambda m, p: None
    r1 = B.recover_history(OWNER)
    B.gh = lambda m, p: ({'workflow_runs': [
        {'id': 3001, 'status': 'completed', 'conclusion': 'success',
         'created_at': ts(base + 9500)}]} if 'contents/' not in p else None)
    files_by_run[3001] = {'findings_json': {
        'domain': 'late.com', 'tool': 'full', 'findings': []}, 'error': None}
    B.run_files = lambda rid: files_by_run.get(
        rid, {'findings_json': None, 'error': 'x'})
    r2 = B.recover_history(OWNER)
    check('ب: فشل جلب عابر مش بيقفل الاستعادة (بتتعاد بعدها)',
          r1 == 0 and r2 >= 1)

    # ---- استبعادات diff: watch وexpiry مش فحوص مواقع ----
    B._history_recovered_at = 0
    B.gh = lambda m, p: {'workflow_runs': []}
    for kind in ('watch', 'expiry'):
        jid = B.new_job(OWNER, CHAT, kind, 'w.com')
        B.set_job(jid, status='done')
    _rows, elig = B._diff_eligible(OWNER)
    check('ب: watch وexpiry بره أهلية المقارنة/ماذا-لو',
          all(j[3] not in ('watch', 'expiry') for j in elig)
          and any(j[3] == 'full' for j in elig))

    # ---- عدّ تحققات اللوحة: pending بس ----
    with B._db_lock:
        conn = B.db()
        conn.execute('INSERT INTO verifications(user_id,chat_id,src_job,'
                     'new_job,tool,domain,fkey,title,severity,status,'
                     'verdict,detail,created,checked) VALUES'
                     '(123,555,1,2,?,?,?,?,?,?,?,?,?,?)',
                     ('nuclei', 'w.com', 'k1', 't', 'عالية', 'pending',
                      None, None, 1, None))
        conn.execute('INSERT INTO verifications(user_id,chat_id,src_job,'
                     'new_job,tool,domain,fkey,title,severity,status,'
                     'verdict,detail,created,checked) VALUES'
                     '(123,555,1,3,?,?,?,?,?,?,?,?,?,?)',
                     ('nuclei', 'w.com', 'k2', 't', 'عالية', 'done',
                      'fixed', 'x', 1, 2))
        conn.commit()
        conn.close()
    lines = B.dashboard_local_lines(OWNER)
    check('ب: اللوحة بتعد المعلّق بس (done مش بيتحسب معلّق)',
          any('معلقة: 1' in l for l in lines), str(lines))

    # ---- /report صادق للأنواع من غير artifact ----
    sent = []
    B.send = lambda c, t, kb=None: sent.append(t)
    jid = B.new_job(OWNER, CHAT, 'expiry', 'w.com')
    B.set_job(jid, status='done')
    B.handle_command(CHAT, OWNER, '/report')
    check('ب: /report لآخر شغلانة expiry بيقول مفيش ملف أصلًا',
          any('مبيطلعش ملف' in t for t in sent), str(sent))

    # ---- المهلات = مهلات الوظائف + هامش ----
    check('ب: مهلات البوت مش أقل من مهلات الـ workflow',
          B.TIMEOUTS['full'] >= 9000 and B.TIMEOUTS['code'] >= 10800
          and B.TIMEOUTS['selfreport'] >= 7200
          and B.TIMEOUTS['impersonate'] >= 7200
          and B.TIMEOUTS['leaks'] >= 3600 and B.DEFAULT_TIMEOUT >= 9000)

# ============================================================ ج ======
import yaml  # noqa: E402
wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
          encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('ج: scan.yml فيه 35 وظيفة', len(wfj['jobs']) == 35,
      str(len(wfj['jobs'])))
scan_if = wfj['jobs']['scan']['if']
check('ج: الوظيفة العامة بتستبعد الأنواع الأربعة اللي ليها وظائف مخصصة',
      all(("inputs.tool != '%s'" % k) in scan_if
          for k in ('apicheck', 'sessioncheck', 'jssecrets', 'sast')))
check('ج: كل وظيفة مخصصة مستبعدة من الوظيفة العامة (مفيش تشغيل مزدوج)',
      all(("inputs.tool != '%s'" % k) in scan_if
          for k in wfj['jobs'] if k != 'scan'))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v74 نجحت ✅')
