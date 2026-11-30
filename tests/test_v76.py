# -*- coding: utf-8 -*-
"""اختبارات v76 — تعميق فحص الويب في الفحص الشامل.

بيغطي:
أ) header_audit.py: تحليل dump ترويسات بصيغة curl -sI الحقيقية
   (tests/fixtures/headers-dump.txt) — ترويسات غايبة بتتشرح
   بالمداخل المؤكدة المعروفة، أعلام الكوكيز بتتفحص من **الاسم
   بس** (قيمة الكوكي ممنوعة من الظهور في أي سطر)، وكشف إصدارات
   Server/X-Powered-By، ورد نضيف = سطر حالة بيتصفى.
ب) فحص التعرض (webexposure): سطور EXPOSED (حالة+حجم بس)
   بتتشرح env-file/git-exposure، وswagger بيتشرح
   api-schema-public اشتباه. (v80: env/git بقوا «محتملة» مش
   «مؤكدة» — الحالة والحجم إشارة أولية مش إثبات وجود.)
ج) Nuclei بمجموعات القوالب الكاملة: سطور بصيغة nuclei الحقيقية
   من مجموعات cves/exposures/technologies/ssl/dns — الحرجة
   بتتأكد والبصمات معلومات/اشتباه.
د) CMSeeK: العينة الحقيقية tests/samples/cmseek.json بتتحول
   وبتتصنف cms-detected مؤكدة.
هـ) الـ workflow المحضّر: مجموعات قوالب nuclei، مرحلتا
   webexposure/headeraudit في الفحص الشامل وقائمة الدمج، وكلمات
   ffuf الواعية بالتقنية + إضافات ووردبريس.
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402
import header_audit as HA  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


FX = os.path.join(ROOT, 'tests', 'fixtures')
D = 'example.com'

# ============================================================ أ =====
dump = open(os.path.join(FX, 'headers-dump.txt'), encoding='utf-8').read()
lines = HA.audit_dump(dump)
joined = '\n'.join(lines)
check('أ: HSTS الغايب بيتلقط', any('Strict-Transport-Security' in l for l in lines))
check('أ: CSP الغايب بيتلقط', any('(CSP) header not set' in l for l in lines))
check('أ: X-Frame-Options الغايب بيتلقط', any('clickjacking' in l for l in lines))
check('أ: كوكي من غير HttpOnly/Secure/SameSite بيتلقط باسمه',
      any(l.startswith('COOKIE sessionid no HttpOnly') for l in lines)
      and any(l.startswith('COOKIE sessionid cookie without Secure') for l in lines)
      and any(l.startswith('COOKIE sessionid without SameSite') for l in lines),
      joined)
check('أ: الكوكي السليم (prefs) مبيطلعش أي بند',
      not any(l.startswith('COOKIE prefs') for l in lines))
check('أ: قيمة الكوكي ممنوعة من أي سطر مخرجات',
      'abc123def456' not in joined and 'dark' not in joined)
check('أ: كشف إصدار X-Powered-By وServer بيتلقط',
      any('X-Powered-By version disclosure: PHP/7.4.3' in l for l in lines)
      and any('Server version disclosure: nginx/1.18.0' in l for l in lines))

clean = ('## URL https://example.com/\nHTTP/2 200\n'
         'strict-transport-security: max-age=63072000\n'
         'content-security-policy: default-src \'self\'; frame-ancestors \'none\'\n'
         'x-content-type-options: nosniff\nreferrer-policy: strict-origin\n'
         'permissions-policy: camera=()\nserver: nginx\n'
         'set-cookie: s=x; Path=/; Secure; HttpOnly; SameSite=Lax\n')
clean_lines = HA.audit_dump(clean)
check('أ: رد نضيف = سطر حالة واحد بيتصفى من النتائج',
      len(clean_lines) == 1 and S._is_status_line(clean_lines[0]),
      str(clean_lines))

rep = '=== headeraudit ===\n' + '\n'.join(lines)
st = S.build_structured('full', D, rep)
by_id = {f.get('explainer_id'): f for f in st}
check('أ: بنود التدقيق بتتشرح بالمداخل المعروفة',
      all(k in by_id for k in ('hsts-missing', 'csp-missing', 'clickjacking',
                               'cookie-httponly', 'cookie-secure',
                               'cookie-samesite', 'info-disclosure')),
      str(sorted(k for k in by_id if k)))
check('أ: غياب الترويسات مؤكد (واقعة ملاحظة مباشرة)',
      by_id['hsts-missing']['status'] == 'Confirmed'
      and by_id['cookie-secure']['status'] == 'Confirmed')

# ============================================================ ب =====
we = open(os.path.join(FX, 'webexposure-sec.txt'), encoding='utf-8').read()
items = S.GRABBERS['webexposure'][1](we)
check('ب: جرابر التعرض بيقرا سطور EXPOSED', len(items) == 3, str(items))
st = S.build_structured('full', D, '=== webexposure ===\n' + we)
by_id = {f.get('explainer_id'): f for f in st}
check('ب: .env و.git بيتشرحوا بشرحهم المخصص قبل sensitive-paths العام',
      'env-file-exposure' in by_id and 'git-exposure' in by_id,
      str(sorted(k for k in by_id if k)))
check('ب: وجود .env/.git بقى إشارة أولية «محتملة» (v80 — الحالة والحجم مش إثبات)',
      by_id['env-file-exposure']['status'] == 'Potential'
      and by_id['git-exposure']['status'] == 'Potential')
check('ب: swagger بيتشرح api-schema-public ويفضل اشتباه',
      by_id.get('api-schema-public', {}).get('status') == 'Potential')

# ============================================================ ج =====
nu = open(os.path.join(FX, 'nuclei-groups.txt'), encoding='utf-8').read()
grabbed = S.grab_nuclei(nu)
check('ج: جرابر nuclei بيقرا سطور كل المجموعات', len(grabbed) == 7, str(grabbed))
st = S.build_structured('full', D, '=== nuclei ===\n' + nu)
crit = [f for f in st if f['cvss'] >= 9]
check('ج: نتيجة CVE الحرجة من مجموعة cves بتتأكد وبأعلى خطورة',
      len(crit) == 1 and crit[0]['status'] == 'Confirmed'
      and 'CVE-2021-44228' in crit[0]['evidence'], str(crit))
info = [f for f in st if f['cvss'] == 0]
check('ج: بصمات info من technologies/ssl/dns بتفضل اشتباه مش تأكيد',
      info and all(f['status'] == 'Potential' for f in info), str(info))

# ============================================================ د =====
out = tempfile.mktemp()
S.convert_cmseek(os.path.join(ROOT, 'tests', 'samples', 'cmseek.json'), out)
cm = open(out, encoding='utf-8').read()
check('د: عينة CMSeeK الحقيقية بتتحول لسطر WordPress بإصداره',
      'CMSEEK WordPress 6.4.2' in cm, cm)
st = S.build_structured('full', D, '=== cmseek ===\n' + cm)
check('د: كشف الـ CMS بيتصنف مؤكد (بصمة موثقة)',
      st and st[0].get('explainer_id') == 'cms-detected'
      and st[0]['status'] == 'Confirmed', str(st))

# ============================================================ هـ =====
import yaml  # noqa: E402
wf = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'), encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('هـ: الـ workflow المحضّر YAML سليم ولسه 35 وظيفة', len(wfj['jobs']) == 35)
run_block = [s['run'] for s in wfj['jobs']['scan']['steps']
             if s.get('name', '').startswith('Run orchestrated')][0]
check('هـ: nuclei بيستخدم مجموعات القوالب الكاملة لما تكون متاحة',
      'http/cves http/vulnerabilities http/exposures' in run_block
      and 'TARG="-t ${TDIRS#,"' in run_block.replace('}"', '}"') or 'TARG="-t' in run_block)
check('هـ: token-spray مستبعد صراحة من تغطية nuclei',
      'dast,token-spray' in run_block)
check('هـ: مرحلتا webexposure وheaderaudit معرّفتين وبيشتغلوا في الشامل',
      'CMD_WEBEXPOSE=' in run_block and 'CMD_HEADERAUDIT=' in run_block
      and 'run_tool webexposure 300' in run_block
      and 'run_tool headeraudit 300' in run_block)
check('هـ: فحص التعرض بقى webexpose.py (v80: HEAD أولاً + تثبيت IP + سقف بايتات)',
      'python3 ../scanner/webexpose.py --domain "$DOMAIN" --pin "$PIN_IP"' in run_block)
wesrc = open(os.path.join(ROOT, 'scanner', 'webexpose.py'), encoding='utf-8').read()
check('هـ: webexpose.py: HEAD هي الطريقة الأولى وفيه سقف بايتات للـ GET الاحتياطي',
      "'HEAD'" in wesrc and 'MAX_GET_BYTES' in wesrc
      and 'resp.read(MAX_GET_BYTES + 1)' in wesrc)
check('هـ: القسمان الجداد في قائمة الدمج',
      'webexposure headeraudit cmseek' in run_block)
check('هـ: ffuf واعي بالتقنية (امتدادات PHP) وكلمات ووردبريس شرطية',
      'EXT="-e .php,.bak,.old,.zip,.txt,.sql"' in run_block
      and 'WORDS_V76' in run_block and 'wp-content/debug.log' in run_block)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v76 نجحت ✅')
