# -*- coding: utf-8 -*-
"""اختبارات v80.2 — مرحلة إصلاحات أمنية وموثوقية (سلوكية).

أ) HMAC/sig2: صيغ التوقيع من البوت والمشغّل الليلي والـ workflow
   متطابقة، والتلاعب بيكسرها، والمسارات القديمة لسه شغالة.
ب) ترتيب التحقق: بنيويًا (YAML) وسلوكيًا — خطوة التحقق
   الحقيقية من الـ workflow بتتشغّل محليًا بمحلّل python3
   وهمي بيسجل الاستدعاءات: sig2 متلاعب فيه = صفر استدعاءات
   guard/DNS وإيقاف أمني متسجل؛ sig2 سليم = الشغل بيكمل
   لاستدعاءات guard بس بعد التحقق.
ج) تسجيل نتائج الأدوات: مقدمة خطوة التشغيل الحقيقية
   (run_tool بعقده الجديد) بتتشغّل بأدوات وهمية — نجاح
   حقيقي/فشل خروج/خروج 0 من غير مخرَج/مخرَج فاضي بخطأ
   قاتل/مخرَج فاضي نظيف/تسريب سر في اللوج/تخطي — وحالة
   المانيفست بتتأكد لكل حالة، وجانب الملخّص: أداة FAILED
   ما بتظهرش ضمن الناجحين أبدًا.
د) DNS: خادم DNS مزيّف محلي (UDP+TCP) — تزييف المعرّف،
   سؤال غلط، مصدر غلط، اقتطاع TC وإعادة TCP، حلقة ضغط،
   حزم مشوّهة — ورجوع تصنيف guard كفحص إضافي.
هـ) بوابة Wapiti: مقطع sig2 الحقيقي — تفعيل نشط بهوية
   مالك مطابقة/مختلفة/غائبة على مستوى الـ workflow.
و) عزل الاعتمادات: hosts بتاعة مستخدم ما بتتسربش لإرسال
   مستخدم تاني عبر مسار dispatch نفسه.
"""
import functools
import hashlib
import hmac as hmac_mod
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402
import guard  # noqa: E402
import scope as SC  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


def load_bot(modname):
    spec = importlib.util.spec_from_file_location(
        modname, os.path.join(ROOT, 'bot', 'bot.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def load_mod(modname, rel):
    spec = importlib.util.spec_from_file_location(
        modname, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def hmac_hex(key, msg):
    return hmac_mod.new(key.encode(), msg.encode(),
                        hashlib.sha256).hexdigest()


KEY = 'test-key-802'

import yaml  # noqa: E402
wf_text = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
               encoding='utf-8').read()
prep_text = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
                 encoding='utf-8').read()
check('النسختان متطابقتان بايت بايت', wf_text == prep_text)
wf = yaml.safe_load(wf_text)
check('الـ workflow صالح: 35 وظيفة', len(wf['jobs']) == 35,
      str(len(wf['jobs'])))
scan = wf['jobs']['scan']
steps = scan['steps']
step_names = [st.get('name', '') for st in steps]
val_step = [st for st in steps if (st.get('name') or '')
            .startswith('Validate input')][0]
val_block = val_step['run']
run_step = [st for st in steps if (st.get('name') or '')
            .startswith('Run orchestrated')][0]
run_block = run_step['run']
sig2_block = val_block.split('sig2-verify-begin', 1)[1] \
    .split('\n', 1)[1].split('sig2-verify-end')[0]


def run_block_sh(block, env_extra, workdir, stubbin=True):
    """تشغيل كتلة شل حقيقية من الـ workflow محليًا (bash زي
    GitHub: -eo pipefail) مع curl وsudo وهميين في المقدمة."""
    bindir = os.path.join(workdir, 'bin')
    os.makedirs(bindir, exist_ok=True)
    for tool in ('curl', 'sudo'):
        p = os.path.join(bindir, tool)
        with open(p, 'w') as f:
            f.write('#!/bin/sh\nexit 0\n')
        os.chmod(p, 0o755)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    env.update(env_extra)
    return subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                           'pipefail', '-c', block],
                          cwd=workdir, env=env, capture_output=True,
                          text=True, timeout=120)


def read_manifest(workdir, sub='out'):
    mp = os.path.join(workdir, sub, 'tools-manifest.jsonl')
    if not os.path.exists(mp):
        return []
    out = []
    for line in open(mp, encoding='utf-8'):
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


# ============================================================ أ) HMAC ==
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    bot = load_bot('botmod802')
    bot.missing_config = lambda: []
    bot.new_job = lambda u, c, t, d: 999
    bot.set_job = lambda *a, **k: None
    cap = {}
    bot.gh = lambda method, path, payload=None, raw=False: \
        cap.update(payload or {}) or {'ok': True}
    bot.SCAN_KEY = KEY
    bot.save_approval('example.com', 42)
    bot.save_approval('ok.example.com', 42)
    bot.dispatch('full', 'example.com', 123, 42, profile='deep')
    inp = dict(cap['inputs'])
    ts = inp['ts']
    check('أ: التوقيع الأساسي بيطابق صيغة الـ workflow (5 خانات لـ full)',
          inp['sig'] == hmac_hex(KEY, 'full|example.com|123|%s|deep' % ts))
    check('أ: sig2 بيطابق الصيغة القانونية الكاملة',
          inp['sig2'] == bot.sensitive_sig(
              'full', 'example.com', 123, ts, inp['hosts'], 'off',
              profile='deep'))
    check('أ: تلاعب hosts بيكسر sig2 (الصيغة المعاد حسابها مختلفة)',
          bot.sensitive_sig('full', 'example.com', 123, ts,
                            'ok.example.com,evil.example.com', 'off',
                            profile='deep') != inp['sig2'])
    check('أ: تلاعب البروفايل بيكسر sig2',
          bot.sensitive_sig('full', 'example.com', 123, ts,
                            inp['hosts'], 'off',
                            profile='fast') != inp['sig2'])
    check('أ: قلب wapiti لـ on بيكسر sig2 بتاع off',
          bot.sensitive_sig('full', 'example.com', 123, ts,
                            inp['hosts'], 'on',
                            profile='deep') != inp['sig2'])
    check('أ: توقيع مزيّف (مفتاح غلط) مختلف تمامًا',
          hmac_hex('wrong-key', 'sig2|full|example.com|123|%s|deep|%s|off|'
                   % (ts, inp['hosts'])) != inp['sig2'])
    # المسارات القديمة: توقيع 4 خانات لغير full و5 خانات لـ full
    # بيتحققوا بنفس صيغ خطوة التحقق الأساسية في الـ workflow.
    check('أ: صيغة التوقيع الأساسي موجودة في خطوة التحقق (4 و5 خانات)',
          '"${TOOL}|${DOMAIN}|${CHAT}|${TS}"' in val_block
          and '"${TOOL}|${DOMAIN}|${CHAT}|${TS}|${PROFILE}"' in val_block)
    bot.dispatch('nuclei', 'example.com', 123, 42)
    inp2 = dict(cap['inputs'])
    check('أ: إرسال قديم الطراز (أداة عادية) توقيعه 4 خانات وسليم',
          inp2['sig'] == hmac_hex(KEY, 'nuclei|example.com|123|%s'
                                  % inp2['ts']))
    nw = load_mod('nw802', os.path.join('scanner', 'nightwatch_run.py'))
    check('أ: المشغّل الليلي بيوقّع sig2 بنفس عقد البوت بالحرف',
          nw.sign2(KEY, 'full', 'example.com', 123, ts, profile='deep',
                   hosts_csv=inp['hosts'], wapiti_active='off',
                   wapiti_auth='')
          == bot.sensitive_sig('full', 'example.com', 123, ts,
                               inp['hosts'], 'off', profile='deep'))
    check('أ: المشغّل الليلي بيوقّع الأساسي بنفس عقد البوت',
          nw.sign(KEY, 'full', 'example.com', 123, ts, profile='deep')
          == hmac_hex(KEY, 'full|example.com|123|%s|deep' % ts))

# ===================================================== ب) ترتيب التحقق ==
check('ب: مفيش خطوة تحقق sig2 مستقلة قديمة (اتدمجت قبل DNS)',
      'Verify sensitive inputs integrity (sig2, v80.1)' not in step_names)
check('ب: كل وظيفة في الـ workflow بتتحقق من التوقيع الأساسي',
      all('openssl dgst' in (st.get('run') or '')
          for j in wf['jobs'].values() for st in j['steps']
          if 'run' in st and 'SCAN_KEY' in (st.get('run') or '')) or
      all(any('openssl dgst' in (st.get('run') or '')
              for st in j['steps']) for j in wf['jobs'].values()))
check('ب: ترتيب صارم جوّه خطوة scan: أساسي ← sig2 ← أول guard.py',
      0 <= val_block.find('openssl dgst')
      < val_block.find('sig2-verify-begin')
      < val_block.find('guard.py'))
check('ب: خطوة التحقق كلها قبل خطوة التشغيل',
      step_names.index(val_step['name'])
      < step_names.index(run_step['name']))
check('ب: مدخلات الـ workflow لسه 9 بالظبط (مفيش تغيير واجهة)',
      len(wf[True]['workflow_dispatch']['inputs']) == 9)

# سلوكي: خطوة التحقق الكاملة بمحلّل python3 وهمي بيسجل —
# sig2 متلاعب فيه لازم يوقف قبل أي استدعاء guard (صفر DNS).
with tempfile.TemporaryDirectory() as td:
    shimdir = os.path.join(td, 'shim')
    os.makedirs(shimdir)
    calllog = os.path.join(td, 'calls.log')
    with open(os.path.join(shimdir, 'python3'), 'w') as f:
        f.write('#!/bin/sh\necho "$@" >> "%s"\nexit 0\n' % calllog)
    with open(os.path.join(shimdir, 'curl'), 'w') as f:
        f.write('#!/bin/sh\nexit 0\n')
    for fn in ('python3', 'curl'):
        os.chmod(os.path.join(shimdir, fn), 0o755)
    now = str(int(time.time()))
    sig = hmac_hex(KEY, 'nuclei|example.com|123|%s' % now)
    sig2_good = hmac_hex(KEY, 'sig2|nuclei|example.com|123|%s||off|' % now)
    base = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
            'TS': now, 'SIG': sig, 'PROFILE': 'standard',
            'SCAN_KEY': KEY, 'TG': 'stub', 'OWNER_CHAT_ID': '123',
            'PATH': shimdir + ':' + os.environ['PATH']}

    wd = os.path.join(td, 'tampered')
    os.makedirs(wd)
    env = dict(base, SIG2=sig2_good, APPROVED_HOSTS='evil.example.com',
               WAPITI_ACTIVE='off')
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', val_block],
                       cwd=wd, env=env, capture_output=True,
                       text=True, timeout=60)
    calls = open(calllog).read() if os.path.exists(calllog) else ''
    man = read_manifest(wd)
    check('ب: sig2 متلاعب فيه → الخطوة بتفشل (rc=1)', r.returncode == 1,
          str(r.returncode))
    check('ب: sig2 متلاعب فيه → صفر استدعاءات DNS/guard قبل الإيقاف',
          'guard.py' not in calls and calls.strip() == '', repr(calls[:80]))
    check('ب: sig2 متلاعب فيه → SECURITY-ABORT متسجل في المانيفست',
          any(e.get('status') == 'SECURITY-ABORT' for e in man), str(man))

    if os.path.exists(calllog):
        os.unlink(calllog)
    wd2 = os.path.join(td, 'valid')
    os.makedirs(wd2)
    env = dict(base, SIG2=sig2_good, APPROVED_HOSTS='',
               WAPITI_ACTIVE='off')
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', val_block],
                       cwd=wd2, env=env, capture_output=True,
                       text=True, timeout=60)
    calls = open(calllog).read() if os.path.exists(calllog) else ''
    check('ب: sig2 سليم → التحقق بيعدي وبيوصل لاستدعاءات guard/DNS بعده',
          'guard.py' in calls, repr(calls[:120]))

# ==================================================== ج) تسجيل الأدوات ==
prelude = run_block.split('# ---------- أوامر الأدوات')[0]
check('ج: عقد run_tool الجديد موجود في خطوة التشغيل',
      'v80.3.1: النجاح = خروج 0' in run_block
      and '_tool_err_tail' in run_block)

# v80.3: استدعاءات الدرايفر بقت بعقد المخرجات المعلنة الصريح
# (وسيط رابع عند كل استدعاء) — نفس الحالات السلوكية بتاعة v80.2.
DRIVER = r'''
run_tool stubok 30 'printf "finding one\n" > sec-stubok.txt' 'sec-stubok.txt'
run_tool stubfail 30 'echo boom-error-here >&2; exit 1' 'sec-stubfail.txt'
run_tool stubmissing 30 'cp /dev/null sec-stubmissing.txt && rm sec-stubmissing.txt' 'sec-stubmissing.txt'
run_tool stubfatal 30 'echo "stubfatal: command not found" >&2; : > sec-stubfatal.txt' 'sec-stubfatal.txt'
run_tool stubempty 30 ': > sec-stubempty.txt' 'sec-stubempty.txt'
run_tool stubtok 30 'echo "token is 123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" >&2; exit 1' 'sec-stubtok.txt'
skip_tool stubskip 'بره نطاق الفحص المعتمد'
echo "WAPITI_FINAL=$WAPITI_ACTIVE"
'''


def run_prelude(extra_env, driver=DRIVER):
    td = tempfile.mkdtemp(prefix='v802-tools-')
    work = os.path.join(td, 'work')
    os.makedirs(os.path.join(work, 'scanner'))
    with open(os.path.join(work, 'scanner', 'guard.py'), 'w') as f:
        f.write('# stub guard (recheck passes)\n')
    # v80.3.6: الـblob الخارجي scanner/rtclean.b64 بيتحط في
    # scanner/ بتاعة بيئة الشغل (نفس تخطيط الـcheckout الحقيقي)
    # عشان مسار الـfallback في الكتلة يلاقيه — قبل v80.3.6 كان
    # الـbase64 مضمّنًا في الكتلة نفسها فمكنش محتاج ملف خارجي.
    with open(os.path.join(ROOT, 'scanner', 'rtclean.b64'),
              'rb') as f:
        _b64data = f.read()
    with open(os.path.join(work, 'scanner', 'rtclean.b64'),
              'wb') as f:
        f.write(_b64data)
    with open(os.path.join(work, 'guard-pin.txt'), 'w') as f:
        f.write('93.184.216.34\n')
    with open(os.path.join(work, 'guard-pins.txt'), 'w') as f:
        f.write('93.184.216.34 example.com\n')
    env = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
           'TG': 'stub', 'WAPITI_ACTIVE': 'off', 'OWNER_CHAT_ID': '123'}
    env.update(extra_env)
    r = run_block_sh(prelude + driver, env, work)
    man = {e['tool']: e for e in read_manifest(work)}
    return r, man


r, man = run_prelude({})
check('ج: المقدمة + الدرايفر بيكملوا من غير أخطاء شل', r.returncode == 0,
      r.stderr[-200:] if r.returncode else '')
check('ج: أداة ناجحة بمخرَج حقيقي → SUCCESS',
      man.get('stubok', {}).get('status') == 'SUCCESS', str(man.get('stubok')))
check('ج: أداة فاشلة بخروج 1 → FAILED وذيل الخطأ متسجل',
      man.get('stubfail', {}).get('status') == 'FAILED'
      and 'boom-error-here' in man['stubfail'].get('reason', ''),
      str(man.get('stubfail')))
check('ج: خروج 0 من غير ملف الإخراج المتوقع → FAILED (مش نجاح وهمي)',
      man.get('stubmissing', {}).get('status') == 'FAILED',
      str(man.get('stubmissing')))
check('ج: مخرَج فاضي + خطأ قاتل في اللوج → FAILED',
      man.get('stubfatal', {}).get('status') == 'FAILED',
      str(man.get('stubfatal')))
check('ج: مخرَج فاضي + لوج نضيف → SUCCESS (صفر نتائج مشروع)',
      man.get('stubempty', {}).get('status') == 'SUCCESS',
      str(man.get('stubempty')))
check('ج: سر في لوج الفشل بيتحجب من سبب المانيفست',
      man.get('stubtok', {}).get('status') == 'FAILED'
      and 'AAAAAAAAAAAAAAAAAAAA' not in man['stubtok'].get('reason', '')
      and 'محجوب' in man['stubtok'].get('reason', ''),
      str(man.get('stubtok')))
check('ج: التخطي بيتسجل SKIPPED بسبب واضح',
      man.get('stubskip', {}).get('status') == 'SKIPPED'
      and 'نطاق' in man['stubskip'].get('reason', ''),
      str(man.get('stubskip')))

r2, man2 = run_prelude({'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '999'})
check('ج: وضع نشط بهوية مالك مختلفة عند نقطة الاستخدام → '
      'ACTIVE-REJECTED وبيتقفل off',
      man2.get('wapiti-mode', {}).get('status') == 'ACTIVE-REJECTED'
      and 'WAPITI_FINAL=off' in r2.stdout,
      str((man2.get('wapiti-mode'), r2.stdout[-60:])))

# جانب الملخّص: FAILED ما بيظهرش ضمن الناجحين
MAN = [{'tool': 'httpx', 'version': '', 'status': 'SUCCESS',
        'reason': '', 'seconds': 1},
       {'tool': 'nuclei', 'version': '', 'status': 'FAILED',
        'reason': 'exit 1 بعد إعادة محاولة | ذيل الخطأ: boom',
        'seconds': 2}]
rep = S.build_report_ar('full', 'example.com', '', [], (0, 0, 0, 0),
                        structured=[], manifest=MAN)
_ok_line = [l for l in rep.splitlines()
            if l.startswith('أدوات اشتغلت بنجاح')]
_ok_line = _ok_line[0] if _ok_line else ''
_tools_sec = rep.split('=== حالة الأدوات ===')[1] \
    if '=== حالة الأدوات ===' in rep else ''
check('ج: الملخّص بيحط httpx الناجحة في سطر الناجحين',
      'httpx' in _ok_line, _ok_line[:120])
check('ج: الملخّص مش بيحط nuclei الفاشلة ضمن الناجحين أبدًا '
      'وبيعرضها FAILED بسببها في قسم حالة الأدوات',
      'nuclei' not in _ok_line
      and 'nuclei' in _tools_sec and 'FAILED' in _tools_sec
      and 'boom' in _tools_sec, _tools_sec[:200])


# ============================================================ د) DNS ====
# ملحوظة بيئة (موثقة في PUBLISH-V80.2): UDP على 127.0.0.1 محظور
# في صندوق الاختبار ده (PermissionError عند sendto) فاختبارات
# النقل بتتقسم: (1) محلّل الحزم نفسه بمدخلات مصنوعة — أوفلاين
# تمامًا؛ (2) منطق الانتظار/الرفض في العميل عبر مقبس UDP وهمي
# بيحقن حزم مصنوعة (الكود اللي بيتنفذ هو كود الإنتاج نفسه)؛
# (3) قناة TCP الحقيقية ضد خادم محلي فعلي. تشغيل DNS حي على
# شبكة حقيقية بيتصنف UNVERIFIED محليًا زي بقايا v80.1.
def _qname_wire(name):
    out = b''
    for part in name.rstrip('.').split('.'):
        out += bytes([len(part)]) + part.encode()
    return out + b'\x00'


def _dns_resp(query, flags=0x8180, answers=(), qname=None, rid_xor=0):
    rid, = struct.unpack('>H', query[:2])
    rid ^= rid_xor
    qt, = struct.unpack('>H', query[-4:-2])
    if qname is None:
        end = query.index(b'\x00', 12)
        qsec = query[12:end + 5]
    else:
        qsec = _qname_wire(qname) + struct.pack('>HH', qt, 1)
    hdr = struct.pack('>HHHHHH', rid, flags, 1, len(answers), 0, 0)
    ans = b''
    for typ, rd in answers:
        ans += b'\xc0\x0c' + struct.pack('>HHIH', typ, 1, 60, len(rd)) + rd
    return hdr + qsec + ans


A_IP = '93.184.216.34'
A_RD = socket.inet_aton(A_IP)
QUERY = SC._build_query('example.com', 1, 4242)

recs, tc = SC._parse_response(
    _dns_resp(QUERY, answers=[(1, A_RD)]), 4242, 'example.com', 1)
check('د: محلّل الردود بيقبل الرد السليم (كنترول)',
      recs == [('A', A_IP)] and tc is False, str(recs))


def _rejected(pkt, why):
    try:
        SC._parse_response(pkt, 4242, 'example.com', 1)
        return False
    except ValueError:
        return True


check('د: معرّف معاملة مزيّف بيترفض',
      _rejected(_dns_resp(QUERY, answers=[(1, A_RD)], rid_xor=0xFFFF),
                'txid'))
check('د: رد بسؤال (اسم) مختلف بيترفض',
      _rejected(_dns_resp(QUERY, answers=[(1, A_RD)],
                          qname='evil.example'), 'qname'))
check('د: رد من غير بت QR (مش رسالة رد) بيترفض',
      _rejected(_dns_resp(QUERY, flags=0x0100, answers=[(1, A_RD)]),
                'qr'))
check('د: حزمة أقصر من الترويسة بتترفض بأمان',
      _rejected(b'\x01\x02\x03', 'short'))
_recs2, _tc2 = SC._parse_response(
    _dns_resp(QUERY, flags=0x8380, answers=()), 4242, 'example.com', 1)
check('د: بت الاقتطاع TC بيتميّز وبيتقرأ (مش إجابة كاملة)',
      _tc2 is True and _recs2 == [])


def _loop_packet(q):
    end = q.index(b'\x00', 12)
    qsec = q[12:end + 5]
    ans_off = 12 + len(qsec)
    hdr = struct.pack('>HHHHHH', struct.unpack('>H', q[:2])[0],
                      0x8180, 1, 1, 0, 0)
    ans = struct.pack('>H', 0xC000 | ans_off) \
        + struct.pack('>HHIH', 1, 1, 60, 4) + A_RD
    return hdr + qsec + ans


_t0 = time.time()
check('د: حلقة ضغط أسماء بتترفض من غير تعليق ولا كراش',
      _rejected(_loop_packet(QUERY), 'loop') and time.time() - _t0 < 5)


# --- نقل UDP وهمي: نفس كود العميل، مقبس بيحقن حزم مصنوعة ---
class FakeUDP:
    def __init__(self, responder):
        self.responder = responder  # query -> [(packet, addr)]
        self.queue = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def sendto(self, data, _addr):
        self.queue = list(self.responder(data))

    def recvfrom(self, _n):
        if self.queue:
            return self.queue.pop(0)
        raise socket.timeout('no more packets')

    def close(self):
        self.closed = True


class FakeTCP:
    payload = b''

    def settimeout(self, _t):
        pass

    def connect(self, _addr):
        pass

    def sendall(self, data):
        q = data[2:]
        resp = _dns_resp(q, answers=[(1, A_RD)])
        FakeTCP.payload = struct.pack('>H', len(resp)) + resp

    def recv(self, n):
        chunk, FakeTCP.payload = FakeTCP.payload[:n], FakeTCP.payload[n:]
        return chunk

    def close(self):
        pass


class SocketShim:
    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_DGRAM = socket.SOCK_DGRAM
    SOCK_STREAM = socket.SOCK_STREAM
    timeout = socket.timeout

    def __init__(self, udp_responder):
        self.udp_responder = udp_responder

    def socket(self, _fam, typ):
        if typ == socket.SOCK_STREAM:
            return FakeTCP()
        return FakeUDP(self.udp_responder)

    def gethostbyname(self, name):
        return socket.gethostbyname(name)


def dns_via_shim(responder, **kw):
    logs = []
    real = SC.socket
    SC.socket = SocketShim(responder)
    try:
        kw.setdefault('server', '127.0.0.1')
        kw.setdefault('port', 5353)
        kw.setdefault('timeout', 1.0)
        kw.setdefault('log', logs.append)
        return SC.dns_query('example.com', 'A', **kw), logs
    finally:
        SC.socket = real


GOOD_ADDR = ('127.0.0.1', 5353)
recs, logs = dns_via_shim(
    lambda q: [(_dns_resp(q, answers=[(1, A_RD)]), GOOD_ADDR)])
check('د: العميل بيقبل الرد السليم عبر النقل', recs == [('A', A_IP)],
      str(recs))
recs, logs = dns_via_shim(lambda q: [
    (_dns_resp(q, answers=[(1, A_RD)], rid_xor=0xFFFF), GOOD_ADDR),
    (_dns_resp(q, answers=[(1, A_RD)]), GOOD_ADDR)])
check('د: رد مزيّف المعرّف بيترفض وبيتسجل وبعده السليم بيعدي',
      recs == [('A', A_IP)] and any('معرّف' in l for l in logs),
      str((recs, logs)))
recs, logs = dns_via_shim(lambda q: [
    (_dns_resp(q, answers=[(1, A_RD)], qname='evil.example'), GOOD_ADDR),
    (_dns_resp(q, answers=[(1, A_RD)]), GOOD_ADDR)])
check('د: رد بسؤال غلط بيترفض وبيتسجل وبعده السليم بيعدي',
      recs == [('A', A_IP)] and any('السؤال' in l for l in logs),
      str((recs, logs)))
recs, logs = dns_via_shim(lambda q: [
    (_dns_resp(q, answers=[(1, A_RD)]), ('127.0.0.1', 9999)),
    (_dns_resp(q, answers=[(1, A_RD)]), GOOD_ADDR)])
check('د: رد من مصدر غلط بيترفض وبيتسجل وبعده السليم بيعدي',
      recs == [('A', A_IP)] and any('مصدر' in l for l in logs),
      str((recs, logs)))
recs, logs = dns_via_shim(
    lambda q: [(_dns_resp(q, flags=0x8380, answers=()), GOOD_ADDR)])
check('د: اقتطاع TC على UDP → إعادة TCP بترجع الإجابة الكاملة',
      recs == [('A', A_IP)] and any('TCP' in l for l in logs),
      str((recs, logs)))
try:
    dns_via_shim(lambda q: [(b'\x01\x02\x03', GOOD_ADDR)], attempts=1)
    _garb = False
except RuntimeError:
    _garb = True
check('د: حزم مشوّهة بس → الاستعلام بيفشل بنضافة (RuntimeError)', _garb)

# --- قناة TCP الحقيقية ضد خادم محلي فعلي ---
def _tcp_server_once(spoof):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    srv.settimeout(5)

    def serve():
        try:
            conn, _a = srv.accept()
            hdr = conn.recv(2)
            (mlen,) = struct.unpack('>H', hdr)
            data = b''
            while len(data) < mlen:
                chunk = conn.recv(mlen - len(data))
                if not chunk:
                    break
                data += chunk
            resp = _dns_resp(data, answers=[(1, A_RD)],
                             rid_xor=0xFFFF if spoof else 0)
            conn.sendall(struct.pack('>H', len(resp)) + resp)
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


_port = _tcp_server_once(spoof=False)
recs = SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 2.0,
                         lambda m: None)
check('د: قناة TCP الحقيقية بترجع الإجابة السليمة', recs == [('A', A_IP)],
      str(recs))
_port = _tcp_server_once(spoof=True)
try:
    SC._dns_query_tcp('example.com', 'A', '127.0.0.1', _port, 2.0,
                      lambda m: None)
    _spoof_tcp = False
except ValueError:
    _spoof_tcp = True
check('د: قناة TCP بترفض ردًا بمعرّف مزيّف', _spoof_tcp)

# سلسلة CNAME بمنطق resolve_chain مع استعلام محقون (نمط v80.1)
def _fake_chain_query(name, qtype):
    # resolve_chain بيستعلم A وبيتبع سجلات CNAME اللي جوّه الإجابة
    if qtype == 'A' and name == 'www.example.com':
        return [('CNAME', 'example.com')]
    if qtype == 'A' and name == 'example.com':
        return [('A', A_IP)]
    return []


chain = SC.resolve_chain('www.example.com', query=_fake_chain_query)
check('د: سلسلة CNAME بتوصل للعناوين النهائية',
      chain['a'] == [A_IP] and chain['chain'] == ['example.com']
      and chain['final'] == 'example.com', str(chain))
check('د: رجوع تصنيف guard (خاص/ميتاداتا/مربوط IPv4)',
      guard.classify_ip('10.0.0.1')[0] is True
      and guard.classify_ip('169.254.169.254')[0] is True
      and guard.classify_ip('::ffff:127.0.0.1')[0] is True
      and guard.classify_ip('8.8.8.8')[0] is False)

# ===================================================== هـ) بوابة Wapiti ==
def run_sig2(env_extra):
    td = tempfile.mkdtemp(prefix='v802-sig2-')
    bindir = os.path.join(td, 'bin')
    os.makedirs(bindir)
    with open(os.path.join(bindir, 'curl'), 'w') as f:
        f.write('#!/bin/sh\nexit 0\n')
    os.chmod(os.path.join(bindir, 'curl'), 0o755)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    base = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
            'TS': '1700000000', 'PROFILE': 'standard', 'SCAN_KEY': KEY,
            'TG': 'stub'}
    base.update(env_extra)
    env.update(base)
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', sig2_block],
                       cwd=td, env=env, capture_output=True, text=True,
                       timeout=60)
    man = ''
    mp = os.path.join(td, 'out', 'tools-manifest.jsonl')
    if os.path.exists(mp):
        man = open(mp, encoding='utf-8').read()
    return r.returncode, man


sig2_on = hmac_hex(KEY, 'sig2|nuclei|example.com|123|1700000000||on|123')
sig2_off = hmac_hex(KEY, 'sig2|nuclei|example.com|123|1700000000||off|')
rc, _m = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                   'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '123'})
check('هـ: نشط + sig2 سليم بعلامة مالك + هوية workflow مطابقة → بيعدي',
      rc == 0, str(rc))
rc, man = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                    'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': '999'})
# v80.3: دلالات البوابة اتغيرت بموافقة المالك — فشل ربط المالك على
# إرسال موقّع سليم مش فشل سلامة: التفعيل بيترفض وبيتسجل والخطوة
# بتعدي (الفحص بيكمل سلبي)، والإيقاف الأمني محفوظ لفساد sig2 نفسه.
check('هـ: نشط + sig2 سليم لكن ربط workflow مختلف → التفعيل بيترفض '
      'وبيتسجل والفحص بيكمل (مفيش إيقاف أمني)',
      rc == 0 and 'ACTIVE-REJECTED' in man
      and 'SECURITY-ABORT' not in man, str((rc, man[:120])))
rc, man = run_sig2({'SIG2': sig2_on, 'APPROVED_HOSTS': '',
                    'WAPITI_ACTIVE': 'on', 'OWNER_CHAT_ID': ''})
check('هـ: نشط + سر OWNER_CHAT_ID غائب → التفعيل بيترفض (fail-closed '
      'للتفعيل بس) والفحص بيكمل بالوضع السلبي',
      rc == 0 and 'ACTIVE-REJECTED' in man
      and 'SECURITY-ABORT' not in man, str(rc))
rc, _m = run_sig2({'SIG2': sig2_off, 'APPROVED_HOSTS': '',
                   'WAPITI_ACTIVE': 'off', 'OWNER_CHAT_ID': ''})
check('هـ: الوضع السلبي الافتراضي مش بيحتاج هوية workflow وبيعدي',
      rc == 0, str(rc))

_wap_lines = [l for l in wf_text.splitlines()
              if l.startswith("          CMD_WAPITI")]
# تحديث v80.5 (إفصاح بنمط ج-4): نفس إصلاح P4 — wappalyzer ليست
# وحدة في Wapiti 3.3.5 (الحقيقية wapp) وblindsql غير موجودة في
# الحزمة أصلًا؛ القائمتان الأصليتان كانتا بتوثقا التكوين المعيب
# اللي فشّل تشغيلة لايف #9. مفيش وحدة حقيقية اتحذفت.
PASSIVE = {'backup', 'cms', 'cookieflags', 'csp', 'csrf', 'http_headers',
           'https_redirect', 'methods', 'nikto', 'ssl', 'takeover',
           'wapp'}
ACTIVE = {'crlf', 'exec', 'file', 'htaccess', 'log4shell',
          'permanentxss', 'redirect', 'shellshock', 'spring4shell', 'sql',
          'ssrf', 'timesql', 'upload', 'xss', 'xxe'}


def _mods(line):
    import re
    return set(re.search(r'-m ([a-z0-9_,]+)', line).group(1).split(','))


check('هـ: قوائم وحدات Wapiti زي ما هي (سلبي 12/نشط 15 بعد إصلاح v80.5، مفيش تسرّب)',
      len(_wap_lines) == 2
      and _mods(_wap_lines[0]) == PASSIVE
      and _mods(_wap_lines[1]) == ACTIVE
      and not (_mods(_wap_lines[0]) & ACTIVE), str(_wap_lines)[:160])
check('هـ: بيئة scan بتوصل OWNER_CHAT_ID من الأسرار (الاسم بس)',
      scan['env'].get('OWNER_CHAT_ID') == '${{ secrets.OWNER_CHAT_ID }}')

# ================================================ و) عزل الاعتمادات =======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b2.db')
    bot2 = load_bot('botmod802b')
    bot2.missing_config = lambda: []
    bot2.new_job = lambda u, c, t, d: 999
    bot2.set_job = lambda *a, **k: None
    cap2 = {}
    bot2.gh = lambda method, path, payload=None, raw=False: \
        cap2.update(payload or {}) or {'ok': True}
    bot2.SCAN_KEY = KEY
    bot2.save_approval('example.com', 111)
    bot2.save_approval('a.example.com', 111)
    bot2.save_approval('b.example.com', 222)
    bot2.dispatch('full', 'example.com', 555, 222, profile='standard')
    hosts_b = dict(cap2['inputs'])['hosts']
    check('و: إرسال مستخدم بيحمل هوستاته هو بس',
          'b.example.com' in hosts_b, hosts_b)
    check('و: هوستات مستخدم تاني ما بتتسربش لإرسال غيره',
          'a.example.com' not in hosts_b, hosts_b)
    check('و: approved_subdomains معزولة بالمستخدم على مستوى الدالة',
          bot2.approved_subdomains('example.com', 111) == ['a.example.com']
          and bot2.approved_subdomains('example.com', 222)
          == ['b.example.com'])

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v80.2 عدّت')
