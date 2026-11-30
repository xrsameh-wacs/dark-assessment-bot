# -*- coding: utf-8 -*-
"""اختبارات v78 — ذكاء الأولويات جوه الفحص الشامل.

بيغطي:
أ) version_cve: استخراج منتجات/إصدارات من بصمات حقيقية الصيغة،
   ومطابقة NVD الوصفية (فيكستشر بصيغة NVD 2.0 الحقيقية فيها
   ثغرة بتذكر الإصدار وواحدة لأ — اللي لأ بتتستبعد)، والنتائج
   بتتصنف «محتملة» دايمًا بخطورة شريط NVD، وأولوية KEV
   بتتلحق من enrich_structured بتاع v47 لأن المعرّف في الدليل.
ب) internetdb: رد InternetDB بصيغته الموثقة → سطور INTERNETDB
   (جرد) وIDBVULN (إشارة خارجية «محتملة») — والجرد بيظهر في
   صفحات الرسالة.
ج) مصفوفة OWASP: الأدوات/النتائج الجديدة متوصلة (versioncve→A06،
   headeraudit/webexposure→A05، exposurecheck→A01/A05،
   ونتائج v75–v77 بفئاتها).
د) الفرق التلقائي (bot.py): build_auto_diff_message النقية —
   مفيش فرق = مفيش رسالة؛ فرق حقيقي = رسالة فيها الحكم والجديد
   والمتصلح.
هـ) الـ workflow المحضّر: مرحلتا internetdb وversioncve في
   أماكنهم الصح من التدفق وقائمة الدمج.
"""
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402
import version_cve as VC  # noqa: E402
import internetdb as IDB  # noqa: E402
import kev_epss  # noqa: E402
import owasp_matrix as OM  # noqa: E402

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
fp = open(os.path.join(FX, 'fingerprints.txt'), encoding='utf-8').read()
prods = VC.extract_products(fp)
check('أ: استخراج المنتجات من البصمات (nginx/PHP/WordPress/OpenSSH)',
      ('nginx', '1.20.0', 'nginx') in prods
      and any(p[0] == 'PHP' and p[1] == '7.4.3' for p in prods)
      and any(p[0] == 'WordPress' and p[1] == '6.4.2' for p in prods)
      and any(p[0] == 'OpenSSH' and p[1] == '8.2' for p in prods),
      str(prods))

nvd = json.load(open(os.path.join(FX, 'nvd-nginx.json'), encoding='utf-8'))
empty_page = {'vulnerabilities': []}


def fake_fetch(url):
    return nvd if 'nginx' in url else empty_page


lines = VC.build_lines(fp, fetcher=fake_fetch)
vers = [l for l in lines if l.startswith('VERSCVE')]
check('أ: مطابقة واحدة بس — الثغرة اللي وصفها بيذكر 1.20.0',
      len(vers) == 1 and 'CVE-2021-23017' in vers[0], str(lines))
check('أ: الثغرة اللي وصفها لإصدارات تانية (1.3.9/1.4.0) اتاستبعدت',
      not any('CVE-2013-2028' in l for l in lines))
check('أ: السطر شايل شريط الخطورة ودرجة NVD ووسم التحقق اليدوي',
      '[high]' in vers[0] and 'CVSS 7.7' in vers[0]
      and 'محتاجة تحقق يدوي' in vers[0], vers[0])

st = S.build_structured('full', D, '=== versioncve ===\n' + '\n'.join(lines))
check('أ: نتيجة المطابقة بتتشرح version-cve-match وبتفضل محتملة',
      len(st) == 1 and st[0].get('explainer_id') == 'version-cve-match'
      and st[0]['status'] == 'Potential', str(st))
check('أ: خطورة النتيجة من شريط NVD في السطر (high = 7.5)',
      st[0]['cvss'] == 7.5, str(st[0]['cvss']))
import tempfile, time  # noqa: E402
_cache = {'fetched_at': int(time.time()),
          'kev': {'CVE-2021-23017': {'date_added': '2021-11-03',
                                     'ransomware': 'Unknown',
                                     'product': 'nginx'}},
          'epss': {'CVE-2021-23017': 0.42}}
_cpath = tempfile.mktemp(suffix='.json')
json.dump(_cache, open(_cpath, 'w', encoding='utf-8'))
kev_epss.enrich_structured(st, cache_path=_cpath, ts=int(time.time()))
check('أ: أولوية KEV بتتلحق تلقائيًا من معرّف الـ CVE في الدليل',
      st[0].get('kev') is True and 'KEV' in st[0]['evidence'],
      str(st[0].get('evidence')))
no_match = VC.build_lines('no fingerprints here', fetcher=fake_fetch)
check('أ: من غير بصمات = سطر حالة بيتصفى',
      len(no_match) == 1 and S._is_status_line(no_match[0]))

# ============================================================ ب =====
idb = json.load(open(os.path.join(FX, 'internetdb.json'), encoding='utf-8'))
ilines = IDB.parse_idb('93.184.216.34', idb)
check('ب: سطر الجرد شايل المنافذ والمضيفات',
      ilines[0].startswith('INTERNETDB 93.184.216.34')
      and '80,443' in ilines[0] and 'example.com' in ilines[0], str(ilines))
check('ب: ثغرة القاعدة سطر IDBVULN موسوم إنه استنتاج خارجي',
      any(l.startswith('IDBVULN 93.184.216.34 CVE-2021-23017')
          and 'محتاجة تأكيد' in l for l in ilines), str(ilines))
rep = '=== internetdb ===\n' + '\n'.join(ilines)
st = S.build_structured('full', D, rep)
check('ب: IDBVULN بتتشرح internetdb-vuln وبتفضل محتملة',
      len(st) == 1 and st[0].get('explainer_id') == 'internetdb-vuln'
      and st[0]['status'] == 'Potential', str(st))
check('ب: سطر جرد INTERNETDB نفسه مبيتحولش نتيجة (سياق خام بس)',
      S._is_status_line(ilines[0])
      and not any((f.get('evidence') or '').startswith('INTERNETDB ')
                  for f in st), str(st))
pages = S.collect('full', D, rep)
flat = [i for _n, _h, items in pages for i in items]
check('ب: صفحات الرسالة شايلة IDBVULN من غير سطر الجرد',
      any(i.startswith('IDBVULN ') for i in flat)
      and not any(i.startswith('INTERNETDB ') for i in flat), str(flat))
none_lines = IDB.build_lines(['1.2.3.4'], fetcher=lambda ip: None)
check('ب: IP مش في القاعدة = سطر حالة بيتصفى',
      len(none_lines) == 1 and S._is_status_line(none_lines[0]))

# ============================================================ ج =====
check('ج: تغطية الأدوات الجديدة في المصفوفة',
      OM.TOOL_COVERAGE.get('versioncve') == {'A06'}
      and OM.TOOL_COVERAGE.get('headeraudit') == {'A05'}
      and OM.TOOL_COVERAGE.get('webexposure') == {'A05'}
      and OM.TOOL_COVERAGE.get('exposurecheck') == {'A01', 'A05'})
check('ج: ربط نتائج v75–v78 بفئات OWASP',
      OM.FINDING_MAP.get('version-cve-match') == ('A06', 'CWE-1104')
      and OM.FINDING_MAP.get('dangling-cname') == ('A01', 'CWE-284')
      and OM.FINDING_MAP.get('cloud-listing-public') == ('A01', 'CWE-284')
      and OM.FINDING_MAP.get('env-file-exposure', ('',))[0] == 'A05'
      and OM.FINDING_MAP.get('referrer-policy-missing', ('',))[0] == 'A05')
fake_struct = [
    {'explainer_id': 'version-cve-match', 'cvss': 7.5, 'status': 'Potential'},
    {'explainer_id': 'dangling-cname', 'cvss': 7.5, 'status': 'Confirmed'},
]
mx = OM.build_matrix(fake_struct, [])
check('ج: المصفوفة بتعلم A06 وA01 من نتائج v78/v77',
      mx['counts'].get('A06') == 1 and mx['counts'].get('A01') == 1,
      str(mx))

# ============================================================ د =====
spec = importlib.util.spec_from_file_location(
    'botmod', os.path.join(ROOT, 'bot', 'bot.py'))
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)


def F(eid, sev, target='/'):
    return {'explainer_id': eid, 'severity': sev, 'title': eid,
            'target': target, 'tools': ['nuclei'], 'cvss': 5.0,
            'status': 'Potential', 'evidence': eid}


old = [F('csp-missing', 'متوسطة'), F('hsts-missing', 'متوسطة')]
same = bot.compute_scan_diff(old, list(old))
check('د: نفس النتائج = مفيش رسالة فرق تلقائي',
      bot.build_auto_diff_message(D, same) is None)
new = [F('csp-missing', 'متوسطة'), F('cors-reflection', 'عالية')]
d = bot.compute_scan_diff(old, new)
msg = bot.build_auto_diff_message(D, d)
check('د: فرق حقيقي = رسالة فيها الحكم والجديد والمتصلح',
      msg is not None and 'cors-reflection' in msg and 'hsts-missing' in msg
      and 'الحكم' in msg and D in msg, str(msg))

# ============================================================ هـ =====
import yaml  # noqa: E402
wf = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'), encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('هـ: الـ workflow المحضّر YAML سليم ولسه 35 وظيفة', len(wfj['jobs']) == 35)
run_block = [s['run'] for s in wfj['jobs']['scan']['steps']
             if s.get('name', '').startswith('Run orchestrated')][0]
check('هـ: مرحلة internetdb في مجموعة المرحلة التانية',
      'run_tool internetdb 300 "$CMD_INTERNETDB"' in run_block
      and 'internetdb.py ips.txt sec-internetdb.txt' in run_block)
check('هـ: مرحلة versioncve قبل الدمج وبتقرا أقسام البصمات',
      'run_tool versioncve 300 "$CMD_VERSIONCVE"' in run_block
      and 'version_cve.py fp-input.txt sec-versioncve.txt' in run_block)
check('هـ: القسمان في قائمة الدمج بترتيبهم',
      'zdns internetdb massdns' in run_block
      and 'exposurecheck versioncve ffuf' in run_block)
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('هـ: خطاف الفرق التلقائي مربوط في sweep_job للفحص الشامل بس',
      'maybe_auto_diff(job, rid)' in src and "kind != 'full'" in src)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v78 نجحت ✅')
