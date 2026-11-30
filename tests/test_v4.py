#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v4 لمنصة dark-assessment-bot — توصيل أدوات كتالوج ADD.

التغطية:
- كل محوّل (converter) جديد على عيّنته: عيّنات حقيقية من تشغيل فعلي في
  المعمل (ملفات من غير لاحقة مميزة) وعيّنات موثّقة الصيغة من التوثيق
  الرسمي/السورس (massdns/asnmap/masscan/subzy/smuggler-pos/cargoaudit/
  scorecard/codeql-doc) — الأخيرة موسومة في أسماء الفحوصات بـ (موثّقة).
- كل جامع (grabber) جديد على عيّنته الحقيقية.
- إخفاء قيم الأسرار: مخرجات whispers/cariddi/mantra/kingfisher/betterleaks/
  jsluice-secrets لا تحتوي أي قيمة سر من العيّنات أبداً.
- تجميع الأنابيب (pipeline) للأوضاع الجديدة reconx/identity/watch
  واستمرارية full/code، واكتمال أقسام التقرير الـ 18، وحالات المانيفست.
- ربط الشارحات: كل بادئة نتيجة جديدة بتقع على شارحها المخصص مش العام.
- iamprep: بناء auth-details سليم من سياسة IAM.
- غياب الأدوات الممنوعة + قاعدة المجانية (kingfisher بـ --no-validate).

التشغيل:  python3 tests/test_v4.py
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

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


def convert_text(S, fn, text):
    with tempfile.TemporaryDirectory() as td:
        inp = os.path.join(td, 'in.txt')
        out = os.path.join(td, 'o.txt')
        open(inp, 'w', encoding='utf-8').write(text)
        fn(inp, out)
        return open(out, encoding='utf-8').read() if os.path.exists(out) else ''


def grab(S, section, text):
    return S.GRABBERS[section][1](text)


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


def write_manifest(td, rows):
    with open(os.path.join(td, 'tools-manifest.jsonl'), 'w', encoding='utf-8') as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + '\n')


def main():
    S = load('summarize4', 'scanner/summarize.py')

    # ================= المحوّلات — SARIF وأدوات الكود =================
    t = convert(S, S.CONVERTERS['codeql'], 'codeql.sarif')
    check('codeql (حقيقية): py/sql-injection من تحليل فعلي', 'CODEQL' in t and 'py/sql-injection' in t)
    t = convert(S, S.CONVERTERS['codeql'], 'codeql-doc.sarif')
    check('codeql (موثّقة SARIF): نفس الصيغة', 'CODEQL' in t and 'py/sql-injection' in t)
    t = convert(S, S.CONVERTERS['opengrep'], 'opengrep.sarif')
    check('opengrep (حقيقية): قاعدة eval', 'OPENGREP' in t and 'eval' in t)
    t = convert(S, S.CONVERTERS['gosec'], 'codeql.sarif')
    check('gosec: نفس مصنع SARIF بيشتغل', 'GOSEC' in t)
    t = convert(S, S.CONVERTERS['titus'], 'titus.sarif')
    check('titus (حقيقية): نتائج SARIF', 'TITUS' in t)
    t = convert(S, S.CONVERTERS['kingfisher'], 'kingfisher.out')
    check('kingfisher (حقيقية): تجميع نوع/ملف بس', 'KINGFISH' in t)
    t = convert(S, S.CONVERTERS['zizmor'], 'zizmor.json')
    check('zizmor (حقيقية): نتائج أمان GitHub Actions', 'ZIZMOR' in t)
    t = convert(S, S.CONVERTERS['betterleaks'], 'betterleaks.json')
    check('betterleaks (حقيقية): تجميع أسرار', 'BETTERLEAKS' in t)
    w = convert(S, S.CONVERTERS['whispers'], 'whispers.out')
    check('whispers (حقيقية): مفاتيح وقواعد بس', 'WHISP' in w)
    t = convert(S, S.CONVERTERS['flawfinder'], 'flawfinder.csv')
    check('flawfinder (حقيقية): strcpy بمستوى خطورة', 'FLAWF' in t)
    t = convert(S, S.CONVERTERS['parliament'], 'parliament.txt')
    check('parliament (حقيقية): سطور سياسات IAM', 'PARL' in t)
    t = convert(S, S.CONVERTERS['cloudsplaining'], 'cloudsplaining.json')
    check('cloudsplaining (حقيقية): مخاطر IAM', 'IAM' in t and ('PrivilegeEscalation' in t or 'ServiceWildcard' in t))
    t = convert(S, S.CONVERTERS['syft'], 'syft.json')
    check('syft (حقيقية): عدّ حزم SBOM', 'SYFT packages' in t)
    t = convert(S, S.CONVERTERS['grype'], 'grype.json')
    check('grype (حقيقية): ثغرات اعتماديات', 'GRYPE' in t)
    t = convert(S, S.CONVERTERS['scorecard'], 'scorecard.json')
    check('scorecard (موثّقة): درجة إجمالية + فحوص ضعيفة', 'SCORE' in t and '6.4' in t)
    t = convert(S, S.CONVERTERS['govulncheck'], 'govulncheck.jsonl')
    check('govulncheck (حقيقية): GO-2021 في x/net', 'GOVULN' in t and 'GO-2021' in t)
    t = convert(S, S.CONVERTERS['cargoaudit'], 'cargoaudit.json')
    check('cargoaudit (موثّقة): RUSTSEC-2020-0071', 'CARGO' in t and 'RUSTSEC-2020-0071' in t)

    # ================= المحوّلات — IaC وKubernetes =================
    t = convert(S, S.CONVERTERS['conftest'], 'conftest.json')
    check('conftest (حقيقية): فشل سياسات', 'CONFTEST' in t)
    t = convert(S, S.CONVERTERS['terrascan'], 'terrascan.out')
    check('terrascan (حقيقية رغم سطر DEBUG): انتهاكات', 'TERRA' in t)
    t = convert(S, S.CONVERTERS['polaris'], 'polaris.json')
    check('polaris (حقيقية): فحوص فاشلة بس', 'POLARIS' in t)
    t = convert(S, S.CONVERTERS['kubeaudit'], 'kubeaudit.txt')
    check('kubeaudit (حقيقية): كتل خطأ/تحذير', 'KUBEAUDIT' in t)
    t = convert(S, S.CONVERTERS['cfnguard'], 'cfnguard.out')
    check('cfn-guard (حقيقية): قاعدة FAIL', 'CFNG' in t)
    t = convert(S, S.CONVERTERS['kubescape'], 'kubescape.json')
    check('kubescape (حقيقية): ضوابط فاشلة', 'KUBESCAPE' in t)

    # ================= المحوّلات — ملفات وبريد وDNS =================
    t = convert(S, S.CONVERTERS['exiftool'], 'exiftool.json')
    check('exiftool (حقيقية): GPS ومؤلف', 'EXIF' in t)
    t = convert(S, S.CONVERTERS['capa'], 'capa.json')
    check('capa (حقيقية JSON): قدرات لها تطابقات', 'CAPA' in t)
    t = convert_text(S, S.CONVERTERS['oletools'], sample('oleid.txt') + '\n' + sample('msodde.txt'))
    check('oletools (حقيقية): مؤشرات OLE/DDE', 'OLE' in t)
    t = convert(S, S.CONVERTERS['trustymail'], 'trustymail.json')
    check('trustymail (حقيقية): سطور MAILSEC', 'MAILSEC' in t)
    t = convert(S, S.CONVERTERS['zdns'], 'zdns.jsonl')
    check('zdns (حقيقية — حالة خطأ DNS): مفيش انهيار', 'ZDNS' in t)
    t = convert(S, S.CONVERTERS['asnmap'], 'asnmap.jsonl')
    check('asnmap (موثّقة): AS13335 Cloudflare', 'ASNMAP' in t and 'AS13335' in t)
    t = convert(S, S.CONVERTERS['massdns'], 'massdns.jsonl')
    check('massdns (موثّقة): إجابات A', 'MASSDNS' in t and '93.184.216.34' in t)
    t = convert(S, S.CONVERTERS['vacuum'], 'vacuum.json')
    check('vacuum (حقيقية): قواعد OpenAPI', 'VAC' in t)

    # ================= المحوّلات — الهوية =================
    t = convert(S, S.CONVERTERS['sherlock'], 'sherlock.txt')
    check('sherlock (حقيقية موجبة): حساب GitHub', 'OSINT sherlock' in t and 'github.com/xrsameh-wacs' in t)
    t = convert(S, S.CONVERTERS['maigret'], 'maigret.json')
    check('maigret (حقيقية موجبة): مواقع مؤكدة بس', 'OSINT maigret' in t)
    t = convert(S, S.CONVERTERS['socialanalyzer'], 'social.json')
    check('social-analyzer (حقيقية موجبة): روابط مكتشفة', 'OSINT social' in t)
    t = convert(S, S.CONVERTERS['phoneinfoga'], 'phoneinfoga.txt')
    check('phoneinfoga (حقيقية): بلد/شركة/نوع خط', 'OSINT phone' in t)
    t = convert(S, S.CONVERTERS['wpprobe'], 'wpprobe.json')
    check('wpprobe (حقيقية stealthy): مفيش انهيار على JSON فاضي الإضافات', 'WPPROBE' in t)

    # ================= الجامعات (grabbers) =================
    g = grab(S, 'zgrab2', sample('zgrab2.jsonl'))
    check('zgrab2 (حقيقية): لافتات HTTP', any('ZG' in x or 'zgrab' in x.lower() or 'HTTP' in x for x in g), g[:1])
    g = grab(S, 'fingerprintx', sample('fingerprintx.jsonl'))
    check('fingerprintx (حقيقية): بروتوكولات مكتشفة', len(g) >= 1, g[:1])
    g = grab(S, 'ehole', sample('ehole.json'))
    check('ehole (حقيقية): بصمة تقنية', len(g) >= 1, g[:1])
    g = grab(S, 'snallygaster', sample('snallygaster.txt'))
    check('snallygaster (حقيقية): كشف .env', any('SNALLY' in x for x in g), g[:1])
    g = grab(S, 'dirhunt', sample('dirhunt.txt'))
    check('dirhunt (حقيقية): صفحات حقيقية من غير FAKE', len(g) >= 1 and not any('FAKE' in x for x in g), g[:1])
    g = grab(S, 'kxss', sample('kxss.txt'))
    check('kxss (حقيقية): باراميتر منعكس', any('KXSS' in x or 'Unfiltered' in x for x in g), g[:1])
    g = grab(S, 'x8', sample('x8.txt'))
    check('x8 (حقيقية): باراميترات مخفية', len(g) >= 1, g[:1])
    car = grab(S, 'cariddi', sample('cariddi.txt'))
    check('cariddi (حقيقية): روابط مجمّعة', len(car) >= 1, car[:1])
    man = grab(S, 'mantra', sample('mantra.txt'))
    check('mantra (حقيقية): وجود سر من غير قيمة', len(man) >= 1 and all('AKIA' not in x for x in man), man[:1])
    g = grab(S, 'jsluice', sample('jsluice-urls.jsonl'))
    check('jsluice urls (حقيقية): نقاط نهاية', len(g) >= 1, g[:1])
    gsec = grab(S, 'jsluicesec', sample('jsluice-secrets.jsonl'))
    check('jsluice secrets (حقيقية): أنواع وملفات بس', len(gsec) >= 1, gsec[:1])
    g = grab(S, 'graphw00f', sample('graphw00f.txt'))
    check('graphw00f (حقيقية): محرك GraphQL', any('graphql' in x.lower() for x in g), g[:1])
    g = grab(S, 'goctopus', sample('goctopus.jsonl'))
    check('goctopus (حقيقية): مخطط مفتوح', len(g) >= 1, g[:1])
    g = grab(S, 'smuggler', sample('smuggler-pos.txt'))
    check('smuggler (موثّقة موجبة من السورس): إشارة CLTE', len(g) >= 1, g[:1])
    g = grab(S, 'smuggler', sample('smuggler.txt'))
    check('smuggler (حقيقية سالبة): مفيش نتائج وهمية', len(g) == 0, g[:1])
    g = grab(S, 'openredirex', sample('openredirex.txt'))
    check('openredirex (حقيقية — هدف محلي): مفيش نتيجة خارجية وهمية', len(g) == 0, g[:1])
    g = grab(S, 'xnlinkfinder', sample('linkfinder.txt'))
    check('xnlinkfinder: نفس صيغة روابط JS', len(g) >= 1, g[:1])
    g = grab(S, 'subzy', sample('subzy.txt'))
    check('subzy (موثّقة من السورس): VULNERABLE S3', any('takeover' in x.lower() or 'VULNERABLE' in x for x in g), g[:1])
    g = grab(S, 'yara', sample('yara.txt'))
    check('yara (حقيقية): تطابق قاعدة', len(g) >= 1, g[:1])
    g = grab(S, 'urlwatch', sample('urlwatch.txt'))
    check('urlwatch (حقيقية): تغيير مكتشف', len(g) >= 1, g[:1])
    g = grab(S, 'masscan', sample('masscan.json'))
    check('masscan (موثّقة): بورت 443 مفتوح', any('443' in x for x in g), g[:1])
    g = grab(S, 'sshaudit', sample('sshaudit.txt'))
    check('ssh-audit (حقيقية): خوارزميات ضعيفة/محذّرة', len(g) >= 1, g[:1])

    # ================= إخفاء قيم الأسرار =================
    secret_values = set()
    for line in sample('cariddi.txt').splitlines():
        m = re.search(r'\]\s+(\S{12,})\s+in\s+', line)
        if m:
            secret_values.add(m.group(1))
    for line in sample('whispers.out').splitlines():
        m = re.search(r'=\s*(\S{8,})\s*$', line)
        if m:
            secret_values.add(m.group(1))
    joined = '\n'.join(car + man + gsec + [w] +
                       [convert(S, S.CONVERTERS['kingfisher'], 'kingfisher.out'),
                        convert(S, S.CONVERTERS['betterleaks'], 'betterleaks.json')])
    leaked = [v for v in secret_values if v and v in joined]
    check('الأسرار: ولا قيمة سر واحدة من العيّنات بتظهر في أي مخرجات', not leaked,
          'تسرب: %s' % leaked[:2])
    check('الأسرار: مفتاح AWS التجريبي المشهور مش بيظهر', 'AKIAIOSFODNN7EXAMPLE' not in joined)

    # ================= ربط الشارحات =================
    E = json.load(open(os.path.join(ROOT, 'bot', 'explainers.json'), encoding='utf-8'))['entries']

    def exp_id(line):
        e = S.match_explainer(line, E)
        return e.get('id') if e else None

    check('شارح: استيلاء نطاقات فرعية', exp_id('[ VULNERABLE] - dev.example.com [ S3] takeover via subzy') == 'subdomain-takeover')
    # v74 adaptation (AUDIT-V74.md): العينة بقت بصيغة مخرجات
    # grab_sshaudit الفعلية («SSHAUDIT [high] ...») — دي الصيغة اللي
    # بتوصل match_explainer في خط الإنتاج؛ الصيغة الخام بتاعة أداة
    # ssh-audit نفسها الجرابر بيحوّلها قبل المطابقة، وعبارة الشرح
    # اتقيدت بيها عشان سطر البانر المعلوماتي ميبقاش «إعداد SSH ضعيف».
    check('شارح: تدقيق SSH', exp_id('SSHAUDIT [high] kex diffie-hellman-group1-sha1: removed from key exchange') == 'ssh-audit')
    check('شارح: سياسات IAM', exp_id('IAM PrivilegeEscalation [high] policy admin') == 'iam-policy')
    check('شارح: وضع Kubernetes', exp_id('KUBESCAPE [medium] C-0016 Allow privilege escalation') == 'k8s-posture')
    check('شارح: أمان GitHub Actions', exp_id('ZIZMOR [medium] template-injection in ci.yml') == 'gha-security')
    check('شارح: بيانات ملفات وصفية', exp_id('EXIF [low] GPS في صورة') == 'file-metadata')
    check('شارح: توقيع YARA', exp_id('YARA hardcoded_private_key_marker ./keys.pem') == 'malware-signature')
    check('شارح: ماكرو أوفيس', exp_id('OLE [medium] DDE field detected') == 'office-macro')
    check('شارح: تهريب طلبات', exp_id('Potential CLTE Issue Found') == 'request-smuggling')
    check('شارح: إعادة توجيه مفتوحة', exp_id('open redirect via openredirex chain') == 'open-redirect')
    check('شارح: فحص OpenAPI', exp_id('VAC [low] oas3-schema المكون مكسور') == 'openapi-lint')
    check('شارح: مكونات CMS', exp_id('WPPROBE plugin akismet 5.3') == 'cms-components')
    check('شارح: هوية OSINT', exp_id('OSINT sherlock https://www.github.com/xrsameh-wacs') == 'osint-identity')
    check('شارح: ثغرة اعتماديات (grype)', exp_id('GRYPE [high] CVE-2021-44228 in log4j') == 'code-vuln-dep')
    check('شارح: تحليل ثابت (flawfinder)', exp_id('FLAWF [high] strcpy في main.c') == 'code-sast')
    check('شارح: سر في كود (kingfisher)', exp_id('KINGFISH rule mongodb في config') == 'code-secret')
    check('شارح: خطأ IaC (terrascan)', exp_id('TERRA [high] aws_s3_bucket في main.tf') == 'iac-misconfig')

    # ================= iamprep =================
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, 'repo')
        os.makedirs(repo)
        with open(os.path.join(repo, 'policy.json'), 'w') as fh:
            json.dump({'Version': '2012-10-17', 'Statement': [
                {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}]}, fh)
        out_dir = os.path.join(td, 'iam')
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'scanner', 'iamprep.py'), repo, out_dir],
                           capture_output=True, text=True)
        auth = json.load(open(os.path.join(out_dir, 'authdetails.json')))
        pol = auth['Policies'][0]
        check('iamprep: auth-details سليم (Path + PolicyVersionList)',
              r.returncode == 0 and pol.get('Path') == '/' and
              pol['PolicyVersionList'][0]['Document']['Statement'][0]['Action'] == 's3:*')
        check('iamprep: policies.txt فيه الملف', 'policy.json' in open(os.path.join(out_dir, 'policies.txt')).read())

    # ================= تجميع الأنابيب =================
    def build_report(pairs):
        parts = []
        for sec, txt in pairs:
            parts.append('=== %s ===\n%s\n' % (sec, txt))
        return ''.join(parts)

    man_rows = [
        {'tool': 'subzy', 'version': 'v', 'status': 'SUCCESS', 'reason': '', 'seconds': 5},
        {'tool': 'massdns', 'version': 'v', 'status': 'SUCCESS', 'reason': '', 'seconds': 3},
        {'tool': 'stage-1-reconx', 'version': '', 'status': 'STAGE', 'reason': '', 'seconds': 9},
    ]
    with tempfile.TemporaryDirectory() as td:
        rep = build_report([
            ('subzy', sample('subzy.txt')),
            ('massdns', convert(S, S.CONVERTERS['massdns'], 'massdns.jsonl')),
            ('asnmap', convert(S, S.CONVERTERS['asnmap'], 'asnmap.jsonl')),
        ])
        open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write(rep)
        write_manifest(td, man_rows)
        run_main(S, td, 'reconx', 'example.com')
        st = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        types = {f.get('type') for f in st.get('findings', [])}
        check('pipeline reconx: نتائج موحدة فيها استيلاء', 'subdomain-takeover' in types, types)
        check_sections('pipeline reconx', open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read())

    with tempfile.TemporaryDirectory() as td:
        rep = build_report([
            ('sherlock', convert(S, S.CONVERTERS['sherlock'], 'sherlock.txt')),
            ('maigret', convert(S, S.CONVERTERS['maigret'], 'maigret.json')),
            ('socialanalyzer', convert(S, S.CONVERTERS['socialanalyzer'], 'social.json')),
        ])
        open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write(rep)
        write_manifest(td, [{'tool': 'sherlock', 'version': 'v', 'status': 'SUCCESS', 'reason': '', 'seconds': 7},
                             {'tool': 'holehe', 'version': '', 'status': 'SKIPPED', 'reason': 'بيكراش مع httpx', 'seconds': 0}])
        run_main(S, td, 'identity', 'xrsameh-wacs')
        st = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        check('pipeline identity: حسابات موحدة', len(st.get('findings', [])) >= 1, len(st.get('findings', [])))
        rar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        check_sections('pipeline identity', rar)
        check('pipeline identity: holehe ظاهر كمتخطى بسبب موثق', 'holehe' in rar)

    with tempfile.TemporaryDirectory() as td:
        rep = build_report([('urlwatch', sample('urlwatch.txt'))])
        open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write(rep)
        write_manifest(td, [{'tool': 'urlwatch', 'version': 'v', 'status': 'SUCCESS', 'reason': '', 'seconds': 2}])
        run_main(S, td, 'watch', 'example.com')
        st = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        check('pipeline watch: تغيير موحّد', len(st.get('findings', [])) >= 1, len(st.get('findings', [])))

    with tempfile.TemporaryDirectory() as td:
        rep = build_report([
            ('codeql', convert(S, S.CONVERTERS['codeql'], 'codeql.sarif')),
            ('grype', convert(S, S.CONVERTERS['grype'], 'grype.json')),
            ('terrascan', convert(S, S.CONVERTERS['terrascan'], 'terrascan.out')),
            ('yara', sample('yara.txt')),
        ])
        open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8').write(rep)
        write_manifest(td, [{'tool': 'codeql', 'version': 'v', 'status': 'SUCCESS', 'reason': '', 'seconds': 40}])
        run_main(S, td, 'code', 'owner/repo')
        st = json.load(open(os.path.join(td, 'findings.json'), encoding='utf-8'))
        check('pipeline code: نتائج v4 موحدة ومؤكدة', len(st.get('findings', [])) >= 2, len(st.get('findings', [])))
        check_sections('pipeline code', open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read())

    # ================= البوت والـ workflow =================
    bot = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    for name in ('reconx', 'masscan', 'identity', 'watch'):
        check('bot: الأداة %s معرفة' % name, ("'%s'" % name) in bot)
    check('bot: /identity و /watch أوامر موجودة', "cmd == '/identity'" in bot and "cmd == '/watch'" in bot)
    check('bot: start_identity_scan موجودة', 'def start_identity_scan' in bot)
    m = re.search(r"PHONE_RE = re\.compile\(r'(.*?)'\)", bot)
    check('bot: PHONE_RE بيقبل الدولي ويرفض المحلي', bool(m) and
          bool(re.match(m.group(1).replace('\\\\', '\\'), '+201012345678')) and
          not re.match(m.group(1).replace('\\\\', '\\'), '01012345678'))
    wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
    import yaml
    wfj = yaml.safe_load(wf)
    # v10 adaptation (documented in TESTS-V10.md): a dedicated 'numbers' job
    # was added to the workflow by design — the set is now 5 jobs.
    # v12 adaptation (documented in TESTS-V12.md): a dedicated 'leaks' job
    # was added the same way — the set is now 6 jobs.
    # v14 adaptation (documented in TESTS-V14.md): a dedicated 'selfreport'
    # job was added the same way — the set is now 7 jobs.
    # v19 adaptation (documented in TESTS-V19.md): a dedicated 'expiry'
    # job was added the same way — the set is now 8 jobs.
    # v20 adaptation (documented in TESTS-V20.md): a dedicated 'lookalike'
    # job was added the same way — the set is now 9 jobs.
    # v24 adaptation (documented in TESTS-V24.md): a dedicated 'stack'
    # job was added the same way — the set is now 10 jobs.
    # v29 adaptation (documented in TESTS-V29.md): a dedicated
    # 'nightwatch' job was added the same way — the set is now 11 jobs.
    # v31 adaptation (documented in TESTS-V31.md): a dedicated
    # 'namewatch' job was added the same way — the set is now 12 jobs.
    # v32 adaptation (documented in TESTS-V32.md): a dedicated
    # 'impersonate' job was added the same way — the set is now 13 jobs.
    # v35 adaptation (documented in TESTS-V35.md): a dedicated
    # 'pastewatch' job was added the same way — the set is now 14 jobs.
    # v36 adaptation (documented in TESTS-V36.md): a dedicated
    # 'investigate' job was added the same way — the set is now 15 jobs.
    # v37 adaptation (documented in TESTS-V37.md): a dedicated
    # 'docwatch' job was added the same way — the set is now 16 jobs.
    # v74 adaptation (documented in AUDIT-V74.md): the local scan.yml
    # was synced to the LIVE workflow (installed via browser at
    # v58–v70) — the set is the full current 35 jobs.
    check('workflow: 35 وظايف (المجموعة الحية الكاملة)', set(wfj['jobs']) == {'scan', 'code', 'identity', 'numbers', 'leaks', 'selfreport',
                               'watch', 'expiry', 'lookalike', 'stack',
                               'nightwatch', 'namewatch', 'impersonate',
                               'pastewatch', 'docwatch', 'investigate', 'asm',
                               'exposure', 'apicheck', 'sessioncheck', 'jssecrets',
                               'sast', 'ransom', 'xsearch', 'pastesearch', 'codesearch',
                               'tgradar', 'deletedhunt', 'socialradar', 'openhunt',
                               'deepask', 'darkradar', 'dorkhunt', 'archivehunt',
                               'torrentradar'})
    check('workflow: kingfisher بـ --no-validate (مفيش تحقق خارجي)', '--no-validate' in wf)
    check('workflow: مفاتيح كاش v4', 'scan-tools-v4' in wf and 'code-tools-v4' in wf)
    for banned in ('sqlmap', 'hydra', 'metasploit', 'hashcat'):
        check('workflow: مفيش %s' % banned, banned not in wf.lower())
    blob = bot + wf + open(os.path.join(ROOT, 'scanner', 'summarize.py'), encoding='utf-8').read()
    bad_lines = [ln for ln in blob.splitlines()
                 if re.search(r'\b(sqlmap|hydra|metasploit|hashcat|john the ripper)\b', ln, re.I)
                 and 'مفيش' not in ln and 'لا يوجد' not in ln and 'غياب' not in ln]
    check('الكل: غياب أدوات الاستغلال وكسر كلمات المرور (إلا في سطور نفي تصميمية)', not bad_lines, bad_lines[:2])

    print()
    if FAIL:
        print('النتيجة النهائية v4: فيه %d فحص فاشل: %s' % (len(FAIL), FAIL))
        return 1
    print('النتيجة النهائية v4: كل الفحوصات عدّت ✅')
    return 0


if __name__ == '__main__':
    sys.exit(main())
