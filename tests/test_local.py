#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات محلية لمنصة dark-assessment-bot — معالجة نصوص بس.
بتتحقق من: سلامة بناء ملفات البايثون، سلامة YAML الـ workflow، غياب أي
أدوات هجومية من سطح التنفيذ، تغطية محرك الشرح على تنبيهات ZAP حقيقية
(ملف فحص tuttosport.ly الفعلي)، ومحاكاة كاملة للملخص والتصفح.

التشغيل:  python3 tests/test_local.py
متغير اختياري: REAL_SCAN = مسار ملف فحص full حقيقي.
"""
import ast
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.environ.get('REAL_SCAN', os.path.expanduser('~/workspace/user/files/full-tuttosport.ly-08fb8532.txt'))

FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load_summarize():
    spec = importlib.util.spec_from_file_location('summarize', os.path.join(ROOT, 'scanner', 'summarize.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    # 1) بناء ملفات البايثون سليم
    for rel in ('bot/bot.py', 'scanner/summarize.py'):
        src = open(os.path.join(ROOT, rel), encoding='utf-8').read()
        try:
            ast.parse(src)
            check('ast.parse %s' % rel, True)
        except SyntaxError as e:
            check('ast.parse %s' % rel, False, e)
        # البوت والمحرك معالجة نصوص/شبكة بس — مفيش تنفيذ أوامر نظام خالص
        check('%s: مفيش subprocess/os.system' % rel,
              'subprocess' not in src and 'os.system' not in src and 'popen' not in src.lower())

    # 2) الـ workflow سليم كـ YAML وفيه الأنماط المثبتة وحدود الأمان
    import yaml
    wf_path = os.path.join(ROOT, '.github', 'workflows', 'scan.yml')
    wf_text = open(wf_path, encoding='utf-8').read()
    wf = yaml.safe_load(wf_text)
    check('YAML parse للـ workflow', isinstance(wf, dict))
    inputs = wf[True]['workflow_dispatch']['inputs'] if True in wf else wf['on']['workflow_dispatch']['inputs']
    check('inputs الـ workflow: tool/domain/chat/ts/sig/profile/wapiti_active/hosts/sig2 (عقود v79+v80+v80.1 — نسخة الشجرة متزامنة مع المحضّرة)', set(inputs) == {'tool', 'domain', 'chat', 'ts', 'sig', 'profile', 'wapiti_active', 'hosts', 'sig2'}, sorted(inputs))
    for pat, label in [
        ('ghcr.io/testssl/testssl.sh:3.2', 'صورة testssl الحالية'),
        ('--enumerate vp,vt,cb,dbe', 'WPScan enumerate الدفاعي بس'),
        ('openssl dgst -sha256 -hmac', 'تحقق HMAC من التوقيع'),
        ('actions/upload-artifact@v4', 'رفع artifact النتائج'),
        ('pg:', 'زرار تصفح النتائج'),
        ('rs:', 'زرار إعادة الفحص'),
    ]:
        check('workflow فيه: %s' % label, pat in wf_text)
    low = wf_text.lower()
    for bad in ('sqlmap', 'hydra', 'metasploit', 'hashcat', 'john', 'msfvenom'):
        check('workflow خالي من: %s' % bad, bad not in low)
    # كلمة bruteforce الوحيدة المسموحة هي داخل قائمة استبعاد قوالب Nuclei الهجومية
    check('Nuclei بيستبعد القوالب الهجومية صراحة (-etags)',
          '-etags dos,fuzz,intrusive,bruteforce,dast' in wf_text)

    S = load_summarize()
    check('محرك الشرح اتحمّل', len(S.EXPLAINERS) >= 24, '%d شرح' % len(S.EXPLAINERS))

    # 3) تغطية الشرح على تنبيهات ZAP الحقيقية من ملف الفحص الفعلي
    rep = open(REAL, encoding='utf-8', errors='replace').read()
    sections = dict(S.sec_split(rep, 'full'))
    alerts = S.zap_alerts(sections.get('zap', ''))
    check('استخراج تنبيهات ZAP من الملف الحقيقي', len(alerts) == 21, '%d تنبيه' % len(alerts))
    covered, missing = [], []
    for name, risk in alerts:
        e = S.match_explainer(name)
        (covered if e else missing).append('%s (%s)%s' % (name, risk, ' -> ' + e['id'] if e else ''))
    print('--- تغطية محرك الشرح على تنبيهات ZAP الحقيقية (%d/%d) ---' % (len(covered), len(alerts)))
    for c in covered:
        print('  ✅ ' + c)
    for m in missing:
        print('  ❌ ' + m)
    check('تغطية الشرح على ZAP', not missing, 'الناقص: %s' % missing)

    # 4) مطابقات اصطناعية للشروح اللي مش في ZAP
    synthetic = [
        ('CORS: Access-Control-Allow-Origin: * on /api', 'cors-wildcard'),
        ('[dnssec] secureDNS false for example.com', 'dnssec-off'),
        ('[graphql-detect] https://example.com/api/graphql', 'graphql-exposure'),
        ('200 /.env [1200b]', 'sensitive-paths'),
        # v74: العينة بصيغة مخرجات grab_wpscan الفعلية (بيحط 🔴)
        # — دي الصيغة اللي بتوصل match_explainer في الإنتاج،
        # وعبارة wp-vuln بقت 🔴 بعد شيل عبارة 'vuln ' الواسعة.
        ('🔴 VULN إضافة yoast | CVE-2024-1234 | اتصلحت في 1.2.3', 'wp-vuln'),
        ('TLS 1.0 offered', 'tls-old'),
        ('The certificate has expired on 2026-01-01', 'cert-expiry'),
        ('Directory listing enabled on /uploads/', 'directory-listing'),
        ('Mixed content: http:// asset on https page', 'mixed-content'),
        ('443/tcp open https nginx', 'open-ports'),
        ('WP 6.4 (insecure)', 'wp-outdated'),
        ('Cross-Origin-Opener-Policy Header Missing or Invalid', 'cross-origin-policies'),
        ('Timestamp Disclosure - Unix', 'info-disclosure'),
    ]
    for text, want in synthetic:
        e = S.match_explainer(text)
        check('مطابقة: %s' % want, e is not None and e['id'] == want,
              'طلع %s' % (e['id'] if e else None))

    # 5) تنضيف ANSI + استخراج recon (dnsx بصيغة host [ip])
    ansi_body = ('== subfinder ==\nwww.example.com\ncpanel.example.com\n'
                 '== dnsx ==\n\x1b[35mcpanel.example.com\x1b[0m [A] [\x1b[32m102.0.0.1\x1b[0m]\n'
                 '== naabu ==\nexample.com:443\n'
                 '== katana ==\nhttps://example.com/a\nhttps://example.com/a\nhttps://example.com/b\n')
    got = S.grab_recon(S.strip_ansi(ansi_body), 'example.com')
    check('recon: عدّ نطاقين فرعيين رغم ANSI', any('عدد النطاقات الفرعية اللي لقيناها: 2' in g for g in got), got[:1])
    check('recon: katana روابط فريدة بس', any('2 رابط فريد' in g for g in got))

    # 6) محاكاة كاملة: الملخص + findings + التصفح على الملف الحقيقي
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'report.txt'), 'w', encoding='utf-8') as f:
            f.write(rep)
        env_file = os.path.join(td, 'gh_env.txt')
        old_cwd = os.getcwd()
        os.chdir(td)
        os.environ['TOOL'] = 'full'
        os.environ['DOMAIN'] = 'tuttosport.ly'
        os.environ['GITHUB_ENV'] = env_file
        try:
            rc = S.main()
        finally:
            os.chdir(old_cwd)
        check('summarize.main على الفحص الحقيقي', rc == 0)
        findings = open(os.path.join(td, 'findings.txt'), encoding='utf-8').read().splitlines()
        summary = open(os.path.join(td, 'summary.txt'), encoding='utf-8').read()
        report_ar = open(os.path.join(td, 'report_ar.txt'), encoding='utf-8').read()
        env_txt = open(env_file, encoding='utf-8').read()
        pages = (len(findings) + 9) // 10
        items = len([l for l in findings if l.startswith('- ')])
        print('--- محاكاة الملخص على الملف الحقيقي ---')
        print('أسطر findings: %d | بنود: %d | صفحات (10/صفحة): %d' % (len(findings), items, pages))
        print('FIND_PAGES في GITHUB_ENV: %s' % [l for l in env_txt.splitlines() if l.startswith('FIND_PAGES')])
        print('--- summary.txt (الصفحة 1 زي ما هتوصل تيليجرام) ---')
        print(summary)
        check('findings فيها بنود حقيقية', items >= 100, items)
        check('التصفح: صفحات متعددة', pages >= 10, pages)
        # v74: عدّ الترويسة بقى من النتائج الموحدة نفسها مش من
        # جدول ZAP بالنص (A-14) — الأرقام دي مخرجات الموحد على
        # نفس العينة الحقيقية.
        check('الملخص فيه عدّ الخطورة الصح من النتائج الموحدة (1 عالية/11 متوسطة/10 منخفضة)',
              'عالية 1' in summary and 'متوسطة 11' in summary and 'منخفضة 10' in summary)  # v80.4: عدّ ما بعد مراجعة الدقة
        check('الملخص ≤ 4000 حرف (حد تيليجرام)', len(summary) <= 4000, len(summary))
        check('report_ar فيه شروح كاملة (يعني إيه/تتصلح إزاي)', report_ar.count('يعني إيه؟') >= 19,  # v80.4: 19 كتلة رئيسية (كتلتان انتقلتا لقسم الإيجابيات الكاذبة)
              report_ar.count('يعني إيه؟'))
        check('report_ar بيذكر تحفظ الإنذار الكاذب للـ PII', 'إنذارات كاذبة' in report_ar or 'الإنذارات الكاذبة' in report_ar)
        # محاكاة تصفح البوت: الصفحة 2 = الأسطر 11..20
        page2 = findings[10:20]
        check('محاكاة صفحة 2 من التصفح', len(page2) == 10)

    # 7) تحويل WPScan الاصطناعي
    sample = {'version': {'number': '6.4.2', 'status': 'insecure',
                          'vulnerabilities': [{'title': 'Core XSS', 'fixed_in': '6.4.3',
                                               'references': {'cve': ['2024-1234']}}]},
              'main_theme': {'slug': 'flavor', 'version': {'number': '1.0'}},
              'plugins': {'akismet': {'version': {'number': '5.3'}}},
              'vuln_api': False}
    with tempfile.TemporaryDirectory() as td:
        jp = os.path.join(td, 'w.json')
        op = os.path.join(td, 'r.txt')
        json.dump(sample, open(jp, 'w'))
        S.convert_wpscan(jp, op)
        txt = open(op, encoding='utf-8').read()
        got = S.grab_wpscan(txt)
        check('تحويل WPScan + استخراج الثغرة', any('Core XSS' in g for g in got), got[:3])
        check('WPScan: ملحوظة غياب التوكن بتظهر', any('WPSCAN_API_TOKEN' in g for g in got))

    print()
    if FAIL:
        print('النتيجة: فيه %d فحص فاشل: %s' % (len(FAIL), FAIL))
        return 1
    print('النتيجة: كل الفحوصات عدّت ✅')
    return 0


if __name__ == '__main__':
    sys.exit(main())
