# -*- coding: utf-8 -*-
"""اختبارات v77 — أمان الدومين والبنية جوه الفحص الشامل نفسه.

بيغطي:
أ) طيّ فحص التعرّض (v48) في الفحص الشامل: محوّل exposurecheck
   بيقرا status.txt بصيغة exposure_check.build_status الحقيقية
   (الفيكستشرات متولّدة من المحرك نفسه) وبيطلع سطور DANGLING/
   CLOUDLIST بس — الملاحظات الـ ℹ️ مش نتائج — وبتتصنف مؤكدة
   بشرحيها المخصصين. الحالة النضيفة = سطر حالة بيتصفى.
ب) أمان البريد/DNS اللي بقى جزء من الشامل فعليًا (mailsec/
   checkdmarc): عينات tests/samples الحقيقية — DNSSEC off
   بيتصنف مؤكد، وسطور check-error/الحالات السليمة بتتصفى،
   وDMARC الضعيف وMTA-STS الغايب بيتلقطوا من العينة السليمة.
ج) الـ workflow المحضّر: مرحلة exposurecheck بتشتغل بمحرك v48
   نفسه (مش نسخة)، في المرحلة 4 بالتوازي مع اكتشاف المحتوى،
   وفي قائمة الدمج — ووظيفة /exposure المستقلة زي ما هي.
"""
import os
import sys
import tempfile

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


FX = os.path.join(ROOT, 'tests', 'fixtures')
D = 'example.com'


def conv(fixture):
    out = tempfile.mktemp()
    S.convert_exposurecheck(os.path.join(FX, fixture), out)
    return open(out, encoding='utf-8').read()


# ============================================================ أ =====
sec = conv('exposure-status.txt')
lines = [l for l in sec.splitlines() if l.strip()]
check('أ: المحوّل بيطلع 3 سطور قانونية (متدلّي + S3 + Azure)',
      len(lines) == 3, sec)
check('أ: صيغ السطور القانونية سليمة',
      any(l.startswith('DANGLING old.example.com') for l in lines)
      and any(l.startswith('CLOUDLIST S3 example-backup') for l in lines)
      and any(l.startswith('CLOUDLIST Azure exampleaccount/public') for l in lines),
      sec)
check('أ: الملاحظات الـ ℹ️ مبتتحولش لنتائج',
      'www.example.com' not in sec and 'ℹ️' not in sec)
check('أ: المحوّل مسجل في CONVERTERS',
      S.CONVERTERS.get('exposurecheck') is S.convert_exposurecheck)

st = S.build_structured('full', D, '=== exposurecheck ===\n' + sec)
by_id = {f.get('explainer_id'): f for f in st}
check('أ: النتائج بتتشرح dangling-cname وcloud-listing-public',
      'dangling-cname' in by_id and 'cloud-listing-public' in by_id,
      str(sorted(k for k in by_id if k)))
check('أ: وقائع DNS/القائمة العامة بتتصنف مؤكدة',
      by_id['dangling-cname']['status'] == 'Confirmed'
      and by_id['cloud-listing-public']['status'] == 'Confirmed')
check('أ: خطورة النطاق المتدلّي والحاوية العامة عالية (7.5)',
      by_id['dangling-cname']['cvss'] == 7.5
      and by_id['cloud-listing-public']['cvss'] == 7.5)

clean_sec = conv('exposure-status-clean.txt')
check('أ: الحالة النضيفة = سطر حالة بيتصفى من النتائج',
      S._is_status_line(clean_sec.strip()))
st_clean = S.build_structured('full', D, '=== exposurecheck ===\n' + clean_sec)
check('أ: الحالة النضيفة = صفر نتائج موحدة', st_clean == [], str(st_clean))

# ============================================================ ب =====
def conv_dmarc(sample):
    out = tempfile.mktemp()
    S.convert_checkdmarc(os.path.join(ROOT, 'tests', 'samples', sample), out)
    return open(out, encoding='utf-8').read()


bad = conv_dmarc('checkdmarc.json')
st = S.build_structured('full', D, '=== mailsec ===\n' + bad)
check('ب: DNSSEC off من عينة checkdmarc الحقيقية بيتصنف مؤكد',
      any(f.get('explainer_id') == 'dnssec-off' and f['status'] == 'Confirmed'
          for f in st), str(st))
check('ب: سطور check-error بتتصفى (فشل الفحص مش غياب سجل)',
      not any('check-error' in (f.get('evidence') or '') for f in st), str(st))

ok = conv_dmarc('checkdmarc-ok.json')
st = S.build_structured('full', D, '=== mailsec ===\n' + ok)
ids = {f.get('explainer_id') for f in st}
check('ب: DMARC بسياسة none بيتلقط من العينة السليمة',
      'dmarc-weak' in ids, str(ids))
check('ب: MTA-STS الغايب بيتلقط', 'mtasts-missing' in ids, str(ids))
check('ب: الحالات السليمة (SPF valid/DNSSEC on/MX) مبتتحولش نتائج',
      not any((f.get('evidence') or '').startswith(
          ('MAILSEC SPF valid', 'MAILSEC DNSSEC on', 'MAILSEC MX hosts'))
          for f in st), str(st))

# ============================================================ ج =====
import yaml  # noqa: E402
wf = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'), encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('ج: الـ workflow المحضّر YAML سليم ولسه 35 وظيفة', len(wfj['jobs']) == 35)
run_block = [s['run'] for s in wfj['jobs']['scan']['steps']
             if s.get('name', '').startswith('Run orchestrated')][0]
check('ج: مرحلة exposurecheck بتستخدم محرك v48 نفسه + المحوّل',
      'scanner/exposure_check.py check "$DOMAIN" exposure-status.txt' in run_block
      and '--convert exposurecheck exposure-status.txt sec-exposurecheck.txt' in run_block)
check('ج: المرحلة بتشتغل في الفحص الشامل وفي قائمة الدمج',
      'run_tool exposurecheck 700 "$CMD_EXPOSURECHECK"' in run_block
      and ' exposurecheck ' in run_block)
exp_job = wfj['jobs']['exposure']
check('ج: وظيفة /exposure المستقلة زي ما هي (نفس خطواتها)',
      any('exposure_check.py' in (s.get('run') or '') for s in exp_job['steps']))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v77 نجحت ✅')
