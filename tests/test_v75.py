# -*- coding: utf-8 -*-
"""اختبارات v75 — توسيع السطح والاستطلاع في الفحص الشامل.

بيغطي:
أ) محوّل crt.sh (summarize.py --convert crtsh): استخراج الأسماء من
   JSON بصيغة crt.sh الحقيقية (tests/fixtures/crtsh.json)، شيل الـ
   wildcard والتكرار، وفراغ/تلف المدخلات = ملف فاضي من غير انهيار.
ب) جرابر gowitness: سطور SHOT من قائمة مجلد اللقطات (صيغة الـ
   workflow) بتتحول لبنود توثيق بصرية، والفراغ = لا بنود، وبنود
   اللقطات بتتصنف معلومات (CVSS 0) بشرح live-host-screenshot.
ج) httpx على هوستات متعددة (فيكستشر بصيغة httpx النصية الحقيقية)
   وجرابر recon بيجمع بورتات naabu لكل الهوستات مش الأبيكس بس.
د) الـ workflow المحضّر (workflows-prepared/scan.yml): crtsh جوه
   حزمة الاستطلاع، naabu بيقرا قائمة النطاقات الفرعية، httpx بيبني
   أهدافه من subs.txt، gowitness مرحلة في الفحص الشامل وموجود في
   قائمة الدمج، وnmap بياخد اتحاد بورتات rustscan+naabu.
"""
import json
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


def tmp_out():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    return path


# ============================================================ أ =====
out = tmp_out()
S.convert_crtsh(os.path.join(FX, 'crtsh.json'), out)
names = [l.strip() for l in open(out, encoding='utf-8') if l.strip()]
check('أ: crtsh بيستخرج كل الأسماء الفريدة',
      names == ['api.dev.example.com', 'dev.example.com',
                'example.com', 'mail.example.com', 'www.example.com'],
      str(names))
check('أ: crtsh بيشيل بادئة الـ wildcard',
      all(not n.startswith('*') for n in names))

bad = tmp_out()
with open(bad, 'w', encoding='utf-8') as f:
    f.write('<html>502 Bad Gateway</html>')
out2 = tmp_out()
S.convert_crtsh(bad, out2)
check('أ: crtsh مع مدخل تالف = ملف فاضي من غير انهيار',
      open(out2, encoding='utf-8').read().strip() == '')
check('أ: crtsh مسجل في CONVERTERS', S.CONVERTERS.get('crtsh') is S.convert_crtsh)

# ============================================================ ب =====
gw_body = open(os.path.join(FX, 'gowitness-sec.txt'), encoding='utf-8').read()
items = S.grab_gowitness(gw_body)
check('ب: gowitness بيطلع عدّ + بند لكل لقطة',
      len(items) == 4 and items[0].startswith('عدد اللقطات'), str(items))
check('ب: gowitness فاضي = لا بنود', S.grab_gowitness('') == [])
check('ب: gowitness من غير SHOT = لا بنود',
      S.grab_gowitness('gowitness failed to run\n') == [])

rep = '=== httpx ===\n%s\n=== gowitness ===\n%s' % (
    open(os.path.join(FX, 'httpx-multi.txt'), encoding='utf-8').read(), gw_body)
structured = S.build_structured('full', D, rep)
shots = [f for f in structured if f.get('explainer_id') == 'live-host-screenshot']
check('ب: بنود اللقطات بتتشرح live-host-screenshot',
      len(shots) == 3, str([f['type'] for f in structured]))
check('ب: بنود اللقطات معلومات صرفة (CVSS 0)',
      all(f['cvss'] == 0.0 for f in shots))

# ============================================================ ج =====
hx = S.grab_httpx(open(os.path.join(FX, 'httpx-multi.txt'), encoding='utf-8').read())
check('ج: httpx بيعد كل الهوستات الحية', hx and hx[0].endswith(': 4'), str(hx[:1]))
rec = S.grab_recon(open(os.path.join(FX, 'naabu-recon.txt'), encoding='utf-8').read(), D)
check('ج: recon بيجمع النطاقات الفرعية من كل المصادر (بما فيها crtsh)',
      'عدد النطاقات الفرعية اللي لقيناها: 4' in rec, str(rec))
ports = [i for i in rec if ':' in i and i.split(':')[-1].isdigit()]
check('ج: recon بيجمع بورتات naabu لكل الهوستات مش الأبيكس بس',
      set(ports) == {'example.com:443', 'example.com:80', 'www.example.com:443',
                     'api.example.com:8443', 'dev.example.com:22'}, str(ports))

# ============================================================ د =====
import yaml  # noqa: E402
wf_path = os.path.join(ROOT, 'workflows-prepared', 'scan.yml')
wf = open(wf_path, encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('د: الـ workflow المحضّر YAML سليم ولسه 35 وظيفة',
      len(wfj['jobs']) == 35, str(len(wfj['jobs'])))
run_block = [s['run'] for s in wfj['jobs']['scan']['steps']
             if s.get('name', '').startswith('Run orchestrated')][0]
check('د: crtsh مصدر جوه حزمة الاستطلاع وبيتدمج في subs.txt',
      '--convert crtsh crtsh.json subs-crtsh.txt' in run_block
      and 'cat subs-crtsh.txt >> subs.txt' in run_block)
check('د: naabu بيقرا قائمة النطاقات الفرعية (stdin) مش الأبيكس بس',
      'cat subs.txt' in run_block and 'naabu:latest -top-ports 100' in run_block
      and '-host "$DOMAIN" -top-ports' not in run_block)
check('د: httpx بيبني أهدافه من subs.txt مع رجوع للأبيكس',
      'if [ -s subs.txt ]; then head -300 subs.txt' in run_block)
check('د: gowitness مرحلة معرّفة وبتشتغل في الفحص الشامل',
      'CMD_GOWITNESS=' in run_block
      and 'run_tool gowitness 600 "$CMD_GOWITNESS"' in run_block)
check('د: gowitness موجود في قائمة دمج الأقسام',
      'httpx gowitness ehole' in run_block)
check('د: الاستطلاع بيخلص قبل httpx في الفحص الشامل (الأهداف من نتائجه)',
      run_block.index('run_tool recon 1200') < run_block.index('run_tool httpx 300'))
check('د: nmap بياخد اتحاد بورتات rustscan وnaabu',
      'sec-recon.txt' in run_block.split('CMD_NMAP=')[1].split('\n')[0]
      and 'paste -sd,' in run_block)
check('د: اللقطات بتروح مجلد screenshots/ جوه حزمة الـ artifact (out/)',
      '--screenshot-path /data/screenshots' in run_block
      and 'path: out/' in wf)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v75 نجحت ✅')
