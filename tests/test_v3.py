#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v3 لمنصة dark-assessment-bot — توسعة الأدوات القصوى.
بتغطي: محولات الأدوات الـ 16 الجديدة على عينات حقيقية/موثقة المصدر،
الجمعات (grabbers) الجديدة، إخفاء قيم الأسرار (SecretFinder/TruffleHog)،
وعي النفي (SSlyze ROBOT + dnstwist)، تمييز خطأ الفحص عن غياب السجل
(checkdmarc)، إزالة التكرار عبر الأدوات القديمة والجديدة، حالات
المانيفست للأدوات الجديدة، اكتمال التقرير ذي الـ 18 قسم مع كل الأقسام
الجديدة، إثراء RDAP/ASN بمصدر محقون، غياب الأدوات الممنوعة، وقاعدة
المجانية الكاملة (مصادر theHarvester من غير مفاتيح مدفوعة).

التشغيل:  python3 tests/test_v3.py
"""
import importlib.util
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')
REAL = os.environ.get('REAL_SCAN', os.path.expanduser('~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))

FAIL = []
SECTION_TITLES = ['الملخص التنفيذي', 'معلومات الدومين', 'النطاقات الفرعية', 'المنافذ والخدمات',
                  'التقنيات المستخدمة', 'SSL/TLS', 'HTTP Headers', 'الثغرات', 'CVSS',
                  'حالة التحقق', 'الدليل الفني', 'التأثير الأمني', 'الناحية النظرية',
                  'خطوات الإصلاح', 'إعادة الاختبار', 'ساهمت في اكتشاف', 'تغطية الفحص', 'فشلت أو لم تعمل']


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


def convert(S, fn, sample_name):
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, 'o.txt')
        fn(os.path.join(SAMPLES, sample_name), out)
        return open(out, encoding='utf-8').read() if os.path.exists(out) else ''


def run_main(S, td, tool, domain):
    env_file = os.path.join(td, 'gh_env.txt')
    old = os.getcwd()
    os.chdir(td)
    os.environ['TOOL'] = tool
    os.environ['DOMAIN'] = domain
    os.environ['GITHUB_ENV'] = env_file
    os.environ.pop('BASELINE_LEN', None)
    try:
        return S.main()
    finally:
        os.chdir(old)


def check_sections(name, report_ar):
    # v6: صيغة التقرير بقت قالب البوت القديم — الفحص اتكيّف من «الأقسام الـ 18
    # المرقمة» (عرض v2) لبنية القالب الجديد: ترويسة + عدّ خطورة + اللي لقيناه
    # وشرحه + الاستطلاع والبنية التحتية + حالة الأدوات + خاتمة البوت القديم.
    missing = []
    first = report_ar.splitlines()[0] if report_ar.splitlines() else ''
    if not first.startswith('تقرير فحص ') or '— بالعربي وبالمصري' not in first:
        missing.append('ترويسة')
    for marker in ('النتائج حسب الخطورة: حرجة', '=== اللي لقيناه وشرحه ===',
                   '=== الاستطلاع والبنية التحتية ===', '=== حالة الأدوات ===',
                   'ملحوظة: الشرح ده تعليمي ودفاعي'):
        if marker not in report_ar:
            missing.append(marker)
    check('%s: بنية تقرير v6 (قالب البوت القديم) كاملة' % name, not missing, 'الناقص: %s' % missing)


def main():
    S = load('summarize3', 'scanner/summarize.py')
    E = load('enrich3', 'scanner/enrich.py')

    # ---------- المحولات الجديدة على العينات ----------
    t = convert(S, S.convert_sslyze, 'sslyze.json')
    check('sslyze: بروتوكولات حديثة سليمة', 'SSLYZE بروتوكولات حديثة' in t)
    check('sslyze: ROBOT — واعي بالنفي (NOT_VULNERABLE مش ثغرة)', 'ROBOT attack' not in t)
    t = convert(S, S.convert_corsy, 'corsy.json')
    check('corsy: انعكاس Origin مكتشف', 'origin reflected' in t and 'CORSY' in t)
    t = convert(S, S.convert_arjun, 'arjun.json')
    check('arjun: باراميتر خفي q', 'params: q' in t)
    t = convert(S, S.convert_cmseek, 'cmseek.json')
    check('cmseek: WordPress 6.4.2', 'WordPress 6.4.2' in t)
    t = convert(S, S.convert_graphqlcop, 'graphqlcop.json')
    check('graphql-cop: فحوص موجبة بس (result=true)', 'Introspection' in t and 'GQLCOP' in t)
    t = convert(S, S.convert_dnsrecon, 'dnsrecon.json')
    check('dnsrecon: AXFR ناجح + سجلات', 'AXFR-SUCCESS' in t and 'DNSREC' in t)
    t = convert(S, S.convert_harvester, 'harvester.json')
    check('theHarvester: hosts/emails/asns', 'HARVEST host' in t)
    t = convert(S, S.convert_dnstwist, 'dnstwist.json')
    check('dnstwist: قيم !ServFail مش مسجلة', 'registered 0' in t and 'TWIST registered' not in t)
    t = convert(S, S.convert_checkdmarc, 'checkdmarc.json')
    check('checkdmarc (حالة خطأ DNS): check-error مش غياب', 'check-error' in t)
    t = convert(S, S.convert_checkdmarc, 'checkdmarc-ok.json')
    check('checkdmarc (سليم): DMARC ضعيف p=none بيتسمى', 'MAILSEC' in t and ('none' in t or 'ضعيف' in t))
    t = convert(S, S.convert_bandit, 'bandit.json')
    check('bandit: B602 shell=True', 'B602' in t)
    t = convert(S, S.convert_pipaudit, 'pipaudit.json')
    check('pip-audit: ثغرة requests مكررة بالـ alias بتتخصم', 'PYSEC-2018-28' in t and t.count('PYSEC-2018-28') == 1)
    t = convert(S, S.convert_trufflehog, 'trufflehog.json')
    check('trufflehog: عدّ كاشف/ملف بس', 'TRUFFLE total 1' in t and 'Github' in t)
    t = convert(S, S.convert_hadolint, 'hadolint.json')
    check('hadolint: DL3007', 'DL3007' in t)
    t = convert(S, S.convert_checkov, 'checkov.json')
    check('checkov: CKV موجود', 'CKV_' in t)
    t = convert(S, S.convert_shellcheck, 'shellcheck.json')
    check('shellcheck: SC موجود', 'SC2' in t)
    t = convert(S, S.convert_secretfinder, 'secretfinder.txt')
    check('secretfinder: نمط + ملف + عدد', 'SECFIND' in t and 'amazon_aws_access_key_id' in t)

    # ---------- إخفاء قيم الأسرار (مدخلات اصطناعية بقيم وهمية) ----------
    fake_aws = 'AKIAFAKEKEY1234567'
    fake_ghp = 'ghp_FakeTokenValue1234567890abcdef'
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'sf.txt')
        with open(p, 'w', encoding='utf-8') as f:
            f.write('[ + ] URL: https://example.com/app.js\namazon_aws_access_key_id\t->\t%s\n' % fake_aws)
        out = os.path.join(td, 'o.txt')
        S.convert_secretfinder(p, out)
        txt = open(out, encoding='utf-8').read()
        check('secretfinder: قيمة السر الوهمية مش في المخرجات', fake_aws not in txt and 'AKIA' not in txt)
        p2 = os.path.join(td, 'th.jsonl')
        with open(p2, 'w', encoding='utf-8') as f:
            f.write(json.dumps({'DetectorName': 'Github', 'Verified': False,
                                'SourceMetadata': {'Data': {'Filesystem': {'file': 'a.txt', 'line': 3}}},
                                'Raw': fake_ghp}) + '\n')
        out2 = os.path.join(td, 'o2.txt')
        S.convert_trufflehog(p2, out2)
        txt2 = open(out2, encoding='utf-8').read()
        check('trufflehog: قيمة Raw مش في المخرجات أبداً', fake_ghp not in txt2 and 'ghp_' not in txt2)
        check('trufflehog الاصطناعي: عدّ صح', 'TRUFFLE total 1' in txt2)

    # ---------- dnstwist اصطناعي بدومين مسجل فعلياً ----------
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'tw.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump([{'domain': 'example.com', 'fuzzer': '*original', 'dns_a': ['93.184.216.34']},
                       {'domain': 'examp1e.com', 'fuzzer': 'homoglyph', 'dns_a': ['203.0.113.9']},
                       {'domain': 'examplle.com', 'fuzzer': 'insertion', 'dns_a': ['!ServFail']}], f)
        out = os.path.join(td, 'o.txt')
        S.convert_dnstwist(p, out)
        txt = open(out, encoding='utf-8').read()
        check('dnstwist اصطناعي: المسجل الحقيقي بس بيظهر', 'TWIST registered examp1e.com' in txt
              and 'examplle' not in txt.split('TWIST registered')[-1])

    # ---------- الجمعات الجديدة ----------
    body = sample('crlfuzz.txt')
    check('grab_crlfuzz: سطر [VLN]', any('CRLF' in x or 'crlf' in x.lower() or 'VLN' in x for x in S.grab_crlfuzz(body)))
    body = sample('subjs.txt')
    check('grab_subjs: ملفات JS', len(S.grab_subjs(body)) >= 1)
    body = sample('linkfinder.txt')
    check('grab_linkfinder: روابط من JS', len(S.grab_linkfinder(body)) >= 1)
    body = sample('paramspider.txt')
    check('grab_paramspider: روابط مؤرشفة بـ FUZZ', any('FUZZ' in x for x in S.grab_paramspider(body)))
    body = sample('cloudenum.txt')
    check('grab_cloudenum: بيرشح سطور الأصول بس', all('CLOUDENUM' in x for x in S.grab_cloudenum(body)))
    body = sample('s3scanner.txt')
    items = S.grab_s3scanner(body)
    check('grab_s3scanner: العام بيتسمى PUBLIC والخاص exists', any('PUBLIC' in x for x in items)
          and any('exists' in x for x in items) and not any('gone-example' in x for x in items))

    # ---------- إثراء RDAP/ASN (مصدر محقون — مفيش شبكة في الاختبار) ----------
    def fake_fetcher(url):
        if 'rdap.org' in url:
            return {'entities': [{'roles': ['registrar'],
                                  'vcardArray': ['vcard', [['fn', {}, 'text', 'Test Registrar LLC']]]}],
                    'status': ['active'], 'events': [{'eventAction': 'expiration', 'eventDate': '2030-01-01'}],
                    'nameservers': [{'ldhName': 'ns1.example.com'}]}
        return {'status': 'success', 'country': 'Egypt', 'city': 'Cairo', 'isp': 'Test ISP',
                'as': 'AS12345 Test', 'query': '203.0.113.10'}
    lines = E.rdap_lines('example.com', fetcher=fake_fetcher)
    check('enrich RDAP: مسجل وحالة وانتهاء', lines and 'Test Registrar' in lines[0] and '2030' in lines[0])
    lines = E.asn_lines('203.0.113.10', fetcher=fake_fetcher)
    check('enrich ASN: AS وبلد ومزود', lines and 'AS12345' in lines[0] and 'Egypt' in lines[0])
    check('enrich: فشل المصدر = سكوت رشيق', E.rdap_lines('example.com', fetcher=lambda u: None) == []
          and E.asn_lines('203.0.113.10', fetcher=lambda u: {'status': 'fail'}) == [])

    # ---------- تقرير كامل اصطناعي بكل الأقسام الجديدة + مانيفست v3 ----------
    rep = ('=== recon ===\n== subfinder ==\nwww.example.com\n== dnsx ==\n'
           'www.example.com [A] [93.184.216.34]\n== naabu ==\nexample.com:443\n'
           'RDAP registrar: Test Registrar LLC | status: active | expires: 2030-01-01 | NS: ns1.example.com\n'
           'ASN AS12345 Test | 93.184.216.34 | Egypt, Cairo | ISP Test ISP\n'
           '=== dnsrecon ===\n' + convert(S, S.convert_dnsrecon, 'dnsrecon.json') +
           '=== harvester ===\n' + convert(S, S.convert_harvester, 'harvester.json') +
           '=== mailsec ===\n' + convert(S, S.convert_checkdmarc, 'checkdmarc-ok.json') +
           '=== dnstwist ===\n' + convert(S, S.convert_dnstwist, 'dnstwist.json') +
           '=== cmseek ===\n' + convert(S, S.convert_cmseek, 'cmseek.json') +
           '=== sslyze ===\n' + convert(S, S.convert_sslyze, 'sslyze.json') +
           '=== corsy ===\n' + convert(S, S.convert_corsy, 'corsy.json') +
           '=== crlfuzz ===\n' + sample('crlfuzz.txt') +
           '=== arjun ===\n' + convert(S, S.convert_arjun, 'arjun.json') +
           '=== paramspider ===\n' + sample('paramspider.txt') +
           '=== subjs ===\n' + sample('subjs.txt') +
           '=== linkfinder ===\n' + sample('linkfinder.txt') +
           '=== secretfinder ===\n' + convert(S, S.convert_secretfinder, 'secretfinder.txt') +
           '=== graphqlcop ===\n' + convert(S, S.convert_graphqlcop, 'graphqlcop.json') +
           '=== s3scanner ===\n' + sample('s3scanner.txt') +
           '=== cloudenum ===\n' + sample('cloudenum.txt'))
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(rep)
        with open(os.path.join(td, 'tools-manifest.jsonl'), 'w', encoding='utf-8') as f:
            for tname, st, rs in (('dnsrecon', 'SUCCESS', ''), ('sslyze', 'SUCCESS', ''),
                                  ('graphqlcop', 'SUCCESS', ''), ('crlfuzz', 'FAILED', 'exit 124 بعد إعادة محاولة'),
                                  ('cloudenum', 'SUCCESS', ''), ('openvas', 'SKIPPED', 'محتاج سيرفر المالك')):
                f.write(json.dumps({'tool': tname, 'version': 'v', 'status': st, 'reason': rs, 'seconds': 3}) + '\n')
        run_main(S, td, 'full', 'example.com')
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        check_sections('تقرير v3 الاصطناعي الكامل', rar)
        check('تقرير v3: RDAP/ASN في قسم البنية التحتية', 'Test Registrar' in rar and 'AS12345' in rar)
        check('تقرير v3: قسم 18 بيذكر فشل crlfuzz وسبب تخطي openvas',
              'crlfuzz' in rar and 'FAILED' in rar and 'محتاج سيرفر المالك' in rar)
        fj = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        ids = {f.get('type') for f in fj['findings']}
        check('findings موحدة: أنواع v3 موجودة (AXFR/CORS/CRLF/GraphQL/S3)',
              {'dns-zone-transfer', 'cors-reflection', 'crlf-injection', 'graphql-audit', 's3-public'} <= ids,
              sorted(x for x in ids if x))
        check('findings موحدة: AXFR مؤكد و S3 العام مؤكد',
              any(f['type'] == 'dns-zone-transfer' and f['status'] == 'Confirmed' for f in fj['findings'])
              and any(f['type'] == 's3-public' and f['status'] == 'Confirmed' for f in fj['findings']))
        check('findings موحدة: نمط سر JS محتمل مش مؤكد',
              any(f['type'] == 'js-secret-pattern' and f['status'] == 'Potential' for f in fj['findings']))

    # ---------- إزالة تكرار عبر قديم + جديد ----------
    dup_rep = ('=== corsy ===\n' + convert(S, S.convert_corsy, 'corsy.json') +
               '=== corsy ===\n' + convert(S, S.convert_corsy, 'corsy.json'))
    structured = S.build_structured('full', 'example.com', dup_rep)
    cors = [f for f in structured if f.get('type') == 'cors-reflection']
    check('إزالة التكرار: نفس نتيجة CORS المكررة = نتيجة واحدة', len(cors) == 1, len(cors))

    # ---------- البيانات الحقيقية لسه شغالة ----------
    if os.path.exists(REAL):
        rep = open(REAL, encoding='utf-8', errors='replace').read()
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
                f.write(rep)
            run_main(S, td, 'full', 'tuttosport.ly')
            rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
            check_sections('البيانات الحقيقية (v3)', rar)

    # ---------- الشروح: اكتمال حقول v3 ----------
    bad = [e['id'] for e in S.EXPLAINERS
           if not (0 <= e.get('cvss', -1) <= 10 and e.get('retest')
                   and all(e.get(k) for k in ('what', 'exploit', 'impact', 'fix')))]
    check('كل الشروح (63) فيها cvss و retest والأربع حقول', not bad, bad)
    for nid in ('dns-zone-transfer', 'cors-reflection', 'crlf-injection', 'graphql-audit',
                's3-public', 'cloud-open', 'js-secret-pattern', 'typosquat-registered',
                'spf-missing', 'dmarc-missing', 'dmarc-weak', 'sslyze-tls', 'bandit-sast',
                'pip-vuln-dep', 'code-secret-hist', 'iac-misconfig'):
        check('شرح v3 موجود: %s' % nid, any(e['id'] == nid for e in S.EXPLAINERS))

    # ---------- الـ workflow والبوت: الأسلاك الجديدة + المجانية ----------
    wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
    for pat, label in [
        ('dnsrecon|harvester|cmseek|corsy|mailsec|dnstwist|jsdeep|cloud', 'قائمة السماح فيها أوضاع v3'),
        ('CMD_SSLYZE', 'أمر sslyze موجود'), ('CMD_GQLCOP', 'أمر graphql-cop موجود'),
        ('scanner/enrich.py', 'خطوة الإثراء مربوطة'),
        ('--bucket', 'S3Scanner بفحص bucket بس'),
        ('AWS_EC2_METADATA_DISABLED=true', 'S3Scanner من غير بحث بيانات اعتماد IMDS'),
        ('rm -f trufflehog.json', 'خام TruffleHog بيتمسح بعد التحويل'),
        ('rm -f secfind-raw.txt', 'خام SecretFinder بيتمسح بعد التحويل'),
    ]:
        check('workflow v3: %s' % label, pat in wf)
    check('workflow v3: مفيش dump ولا علم خطير لـ S3Scanner',
          's3scanner dump' not in wf and '--dangerous' not in wf)
    # ---------- الأداء: كاش + توقيت مراحل + ضبط سرعات ----------
    check('workflow أداء: خطوتا actions/cache (فحص + كود)', wf.count('actions/cache@v4') >= 2)  # v4: كاش إضافي لـ identity/watch
    check('workflow أداء: كاش قوالب Nuclei مربوط في تشغيل Docker', 'nuclei-templates":/root/nuclei-templates' in wf)
    check('workflow أداء: توقيت مراحل بينزل في المانيفست (STAGE)', 'stage_mark' in wf and '"STAGE"' in wf)
    check('workflow أداء: Nuclei مضبوط سريع-آمن (-rl 150 -c 25)', '-rl 150 -c 25' in wf)
    check('workflow أداء: ffuf مضبوط (-t 40 -rate 100)', '-rate 100 -t 40' in wf)
    check('workflow أداء: RustScan دفعات 4500', '-b 4500' in wf)
    check('workflow أداء: تنزيلات محروسة بالكاش (command -v)', wf.count('command -v') >= 6)
    check('workflow أداء: Trivy بيستخدم كاش قاعدة البيانات', '.cache/trivy":/root/.cache/trivy' in wf)

    srcs = re.search(r'theHarvester -d "\$DOMAIN" -b ([a-z0-9,]+)', wf)
    paid_sources = {'shodan', 'censys', 'securitytrails', 'hunter', 'virustotal', 'fullhunt',
                    'binaryedge', 'riskiq', 'pentesttools', 'netlas', 'onyphe', 'fofa', 'zoomeye'}
    used = set(srcs.group(1).split(',')) if srcs else set()
    check('قاعدة المجانية: مصادر theHarvester كلها من غير مفتاح مدفوع',
          bool(used) and not (used & paid_sources), sorted(used & paid_sources))
    bot = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    for mode in ('dnsrecon', 'harvester', 'cmseek', 'sslyze', 'corsy', 'mailsec', 'dnstwist', 'jsdeep', 'cloud'):
        check('bot: وضع %s في القائمة' % mode, "('%s'," % mode in bot)

    # ---------- غياب الأدوات الممنوعة (بما فيه ملفات v3 الجديدة) ----------
    forbidden = ('sqlmap', 'hydra', 'metasploit', 'hashcat', 'msfvenom')
    for rel in ('.github/workflows/scan.yml', 'bot/bot.py', 'scanner/summarize.py',
                'scanner/guard.py', 'scanner/enrich.py'):
        bad_lines = []
        in_doc = False
        for ln, line in enumerate(open(os.path.join(ROOT, rel), encoding='utf-8').read().splitlines(), 1):
            if '"""' in line:
                in_doc = not in_doc
                continue
            low = line.lower()
            for w in forbidden:
                # v74 adaptation (AUDIT-V74.md): حدود كلمة بدل احتواء
                # حرفي — 'hydra' جوه __UNIVERSAL_DATA_FOR_REHYDRATION__
                # مش أداة hydra، والاحتواء الحرفي كان بيعلّمها غلط.
                if re.search(r'\b' + w + r'\b', low) and not line.strip().startswith('#') and '-etags' not in line and not in_doc:
                    bad_lines.append((ln, w))
        check('%s: مفيش أدوات ممنوعة في كود تنفيذ' % rel, not bad_lines, bad_lines[:3])
    check('workflow: مفيش john the ripper', not re.search(r'\bjohn\b', wf.lower()))

    print()
    if FAIL:
        print('النتيجة النهائية v3: فيه %d فحص فاشل: %s' % (len(FAIL), FAIL))
        return 1
    print('النتيجة النهائية v3: كل الفحوصات نجحت ✅')
    return 0


if __name__ == '__main__':
    sys.exit(main())
