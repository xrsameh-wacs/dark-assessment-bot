# -*- coding: utf-8 -*-
"""اختبارات v80.1 — إصلاحات البقايا الأمنية الموثقة من v80.

اختبارات سلوكية حقيقية (مش فحوص وجود نصوص): بنشغّل خطوة
تحقق sig2 الفعلية من الـ workflow كشل محلي، وبنختبر عزل
الاعتمادات بين مستخدمين، وترحيل الجدول القديم، وتثبيت كل
الهوستات بمحللات مزيّفة (منها محلل إعادة ربط بيبدّل إجابته
بعد التحقق)، وسلاسل CNAME باستعلامات DNS مزيّفة كاملة
(داخلي/خارجي/متعدد القفزات/حلقة)، ومنطق HEAD/GET لكل مسار
على خادم HTTP محلي حقيقي.

بيغطي حالات المالك العشر:
1) تعديل hosts بعد التوقيع يفشل. 2) تعديل wapiti_active من
غير تصريح يفشل. 3) مستخدم مش بيستخدم اعتمادات غيره.
4) نطاق فرعي غير معتمد مش بيوصل لأي أداة نشطة. 5) هوست
معتمد بيحل لعنوان خاص بيترفض. 6) DNS بيبدّل إجابته بعد
التحقق — مفيش اتصال غير آمن (تثبيت أو رفض). 7) CNAME
داخلي/خارجي/متعدد. 8) HEAD ناجح للأساس وفاشل لمسار فرعي.
9) رجوع GET وسقف البايتات. 10) فشل أي مرحلة أمنية بيوقف
الفحص المتأثر (إيقاف sig2 + إقفال مرشح النطاق).
وزيادة: ترحيل الاعتمادات القديمة، وتوافق التوقيعات القديمة.
"""
import hashlib
import hmac as hmac_mod
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402
import guard  # noqa: E402
import scope as SC  # noqa: E402
import webexpose as WE  # noqa: E402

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


import yaml  # noqa: E402
prep = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'),
            encoding='utf-8').read()
wfj = yaml.safe_load(prep)
inputs = wfj[True]['workflow_dispatch']['inputs']
scan = wfj['jobs']['scan']
steps = scan['steps']
step_names = [st.get('name', '') for st in steps]
# v80.2: التحقق من sig2 اتنقل لقلب خطوة التحقق الأساسية (قبل أي
# guard/DNS) — الاستخراج بقى من المقطع المعلّم جوّه خطوة الـ
# Validate بدل خطوة مستقلة. (تعديل موثق في PUBLISH-V80.2.)
val_step = [st for st in steps
            if st.get('name') ==
            'Validate input, verify signed owner request, SSRF guard'][0]
val_block = val_step['run']
verify_block = val_block.split('sig2-verify-begin', 1)[1] \
    .split('\n', 1)[1].split('sig2-verify-end')[0]

# ============================================================ 1+2+10أ =====
# خطوة تحقق sig2 الفعلية من الـ workflow، بتتشغّل كشل محلي
# بنفس طريقة GitHub (bash -eo pipefail) مع curl مزيّف.
check('1: مدخل sig2 معلن اختياري وفارغ افتراضيًا (مسار قديم ممكن)',
      inputs['sig2']['required'] is False
      and inputs['sig2']['default'] == '')
check('1: مقطع تحقق sig2 جوّه خطوة التحقق الأساسية وقبل خطوة التشغيل',
      step_names.index('Validate input, verify signed owner request, SSRF guard')
      < step_names.index('Run orchestrated scan (assessment only, non-destructive)'))
check('1: ترتيب صارم جوّه الخطوة: توقيع أساسي ← sig2 ← أول guard/DNS '
      '(أقوى من فحص ترتيب الخطوات في v80.1)',
      0 <= val_block.find('openssl dgst')
      < val_block.find('sig2-verify-begin')
      < val_block.find('guard.py'))
check('1: بيئة وظيفة scan بتوصل SIG2 من المدخل',
      scan['env'].get('SIG2') == '${{ inputs.sig2 }}')


def run_verify(env_extra, td):
    """تشغيل كتلة تحقق sig2 الحقيقية في دليل مؤقت."""
    bindir = os.path.join(td, 'bin')
    os.makedirs(bindir, exist_ok=True)
    with open(os.path.join(bindir, 'curl'), 'w') as f:
        f.write('#!/bin/sh\nexit 0\n')
    os.chmod(os.path.join(bindir, 'curl'), 0o755)
    workdir = os.path.join(td, 'work')
    os.makedirs(workdir, exist_ok=True)
    env = dict(os.environ)
    env['PATH'] = bindir + ':' + env['PATH']
    env.update(env_extra)
    r = subprocess.run(['bash', '--noprofile', '--norc', '-eo',
                        'pipefail', '-c', verify_block],
                       cwd=workdir, env=env, capture_output=True,
                       text=True, timeout=60)
    man = ''
    mp = os.path.join(workdir, 'out', 'tools-manifest.jsonl')
    if os.path.exists(mp):
        man = open(mp, encoding='utf-8').read()
    return r.returncode, man


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    bot = load_bot('botmod801')
    bot.missing_config = lambda: []
    bot.new_job = lambda u, c, t, d: 999
    bot.set_job = lambda *a, **k: None
    cap = {}
    bot.gh = lambda method, path, payload=None, raw=False: \
        cap.update(payload or {}) or {'ok': True}
    bot.SCAN_KEY = 'test-key-801'
    bot.save_approval('example.com', 42)
    bot.save_approval('ok.example.com', 42)
    bot.dispatch('full', 'example.com', 123, 42, profile='deep')
    inp = dict(cap['inputs'])
    base_env = {'TOOL': 'full', 'DOMAIN': 'example.com', 'CHAT': '123',
                'TS': inp['ts'], 'SIG': inp['sig'], 'PROFILE': 'deep',
                'WAPITI_ACTIVE': inp['wapiti_active'],
                'APPROVED_HOSTS': inp['hosts'], 'SIG2': inp['sig2'],
                'SCAN_KEY': 'test-key-801', 'TG': 'stub',
                # v80.2: بوابة Wapiti بقت بتربط التفعيل بهوية المالك
                # على مستوى الـ workflow — CHAT هنا 123 فالمعرّف
                # المطابق 123 (حالات الرفض الجديدة في test_v80_2).
                'OWNER_CHAT_ID': '123'}

    rc, _m = run_verify(base_env, os.path.join(td, 'ok'))
    check('1: إرسال البوت السليم بيعدي تحقق sig2', rc == 0, str(rc))

    env = dict(base_env, APPROVED_HOSTS='ok.example.com,evil.example.com')
    rc, man = run_verify(env, os.path.join(td, 'tamper-hosts'))
    check('1: تعديل hosts بعد التوقيع (إضافة هوست) بيفشل وبيوقف الفحص',
          rc == 1 and 'SECURITY-ABORT' in man, str((rc, man[:120])))
    env = dict(base_env, APPROVED_HOSTS='')
    rc, man = run_verify(env, os.path.join(td, 'tamper-hosts2'))
    check('1: تعديل hosts بعد التوقيع (حذف هوست) بيفشل برضه',
          rc == 1 and 'SECURITY-ABORT' in man, str(rc))

    env = dict(base_env, WAPITI_ACTIVE='on')
    rc, man = run_verify(env, os.path.join(td, 'tamper-wapiti'))
    check('2: قلب wapiti_active لـ on من غير تصريح مالك بيفشل وبيتسجل ACTIVE-REJECTED',
          rc == 1 and 'ACTIVE-REJECTED' in man
          and 'SECURITY-ABORT' in man, str((rc, man[:160])))

    sig2_on = bot.sensitive_sig('full', 'example.com', 123, inp['ts'],
                                inp['hosts'], 'on', profile='deep',
                                wapiti_auth='123')
    env = dict(base_env, WAPITI_ACTIVE='on', SIG2=sig2_on)
    rc, _m = run_verify(env, os.path.join(td, 'wapiti-auth'))
    check('2: تفعيل نشط بتصريح مالك سليم جوه sig2 بيعدي (والبوت نفسه مش بيبعته)',
          rc == 0 and inp['wapiti_active'] == 'off', str(rc))
    sig2_wrongauth = bot.sensitive_sig(
        'full', 'example.com', 123, inp['ts'], inp['hosts'], 'on',
        profile='deep', wapiti_auth='999')
    env = dict(base_env, WAPITI_ACTIVE='on', SIG2=sig2_wrongauth)
    rc, man = run_verify(env, os.path.join(td, 'wapiti-wrongauth'))
    check('2: علامة تصريح برقم محادثة غلط بتترفض',
          rc == 1 and 'ACTIVE-REJECTED' in man, str(rc))

    env = dict(base_env, SIG2='0' * 64)
    rc, man = run_verify(env, os.path.join(td, 'forged'))
    check('1: sig2 مزيّف بيفشل', rc == 1 and 'SECURITY-ABORT' in man,
          str(rc))
    env = dict(base_env, SIG2='', APPROVED_HOSTS='ok.example.com')
    rc, man = run_verify(env, os.path.join(td, 'legacy-hosts'))
    check('10: مدخلات حساسة من غير sig2 خالص بتتوقف (قاعدة الانتقال)',
          rc == 1 and 'SECURITY-ABORT' in man, str(rc))
    env = dict(base_env, SIG2='', APPROVED_HOSTS='', WAPITI_ACTIVE='on')
    rc, man = run_verify(env, os.path.join(td, 'legacy-wapiti'))
    check('10: wapiti on من غير sig2 بيتوقف برضه',
          rc == 1 and 'SECURITY-ABORT' in man, str(rc))
    env = dict(base_env, SIG2='', APPROVED_HOSTS='', WAPITI_ACTIVE='off')
    rc, _m = run_verify(env, os.path.join(td, 'legacy-ok'))
    check('10: إرسال قديم من غير sig2 ومن غير مدخلات حساسة بيعدي (أبيكس بس)',
          rc == 0, str(rc))

    cap.clear()
    bot.dispatch('nuclei', 'example.com', 123, 42)
    inp2 = dict(cap['inputs'])
    env = {'TOOL': 'nuclei', 'DOMAIN': 'example.com', 'CHAT': '123',
           'TS': inp2['ts'], 'SIG': inp2['sig'], 'PROFILE': 'standard',
           'WAPITI_ACTIVE': 'off', 'APPROVED_HOSTS': inp2['hosts'],
           'SIG2': inp2['sig2'], 'SCAN_KEY': 'test-key-801', 'TG': 'stub'}
    rc, _m = run_verify(env, os.path.join(td, 'nf-ok'))
    check('1: sig2 بيتحقق في الأوضاع غير الشاملة برضه', rc == 0, str(rc))
    env = dict(env, APPROVED_HOSTS='tampered.example.com')
    rc, man = run_verify(env, os.path.join(td, 'nf-tamper'))
    check('1: تعديل hosts في وضع غير شامل بيفشل',
          rc == 1 and 'SECURITY-ABORT' in man, str(rc))

# توافق التوقيعات القديمة + تطابق المشغّل الليلي على sig2
NR = load_mod('nightwatch_run801', 'scanner/nightwatch_run.py')
manual = hmac_mod.new(b'k', b'sig2|full|example.com|555|1700000000|standard||off|',
                      hashlib.sha256).hexdigest()
check('توافق: sign2 بتاعة المشغّل = HMAC اليدوي على الصيغة القانونية الموثقة',
      NR.sign2('k', 'full', 'example.com', 555, '1700000000') == manual)
_p, _pl = NR.build_dispatch('owner/repo', 'example.com', 555, 'k',
                            1700000000)
check('توافق: حمولة المشغّل الليلي فيها sig2 بنفس العقد (مسار قديم آمن)',
      _pl['inputs'].get('sig2') == manual
      and _pl['inputs'].get('hosts') == ''
      and _pl['inputs'].get('wapiti_active') == 'off')

# ============================================================ 3 =====
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'iso.db')
    bot3 = load_bot('botmod801iso')
    bot3.save_approval('a.com', 111)
    bot3.save_approval('sub.a.com', 111)
    bot3.save_approval('b.com', 222)
    bot3.save_approval('sub.b.com', 222)
    check('3: كل مستخدم بيشوف نطاقاته الفرعية المعتمدة بس',
          bot3.approved_subdomains('a.com', 111) == ['sub.a.com']
          and bot3.approved_subdomains('b.com', 222) == ['sub.b.com'])
    check('3: مستخدم مش بيستخدم اعتمادات مستخدم تاني',
          bot3.approved_subdomains('a.com', 222) == []
          and bot3.approved_subdomains('b.com', 111) == []
          and bot3.is_approved('a.com', 222) is False
          and bot3.is_approved('sub.b.com', 111) is False
          and bot3.is_approved('a.com', 111) is True)
    check('3: اعتماد نطاق فرعي تحت أبيكس مش بيأذن أبيكس تاني ولا نطاقاته',
          bot3.is_approved('b.com', 111) is False
          and bot3.approved_subdomains('b.com', 111) == [])
    bot3.missing_config = lambda: []
    bot3.new_job = lambda u, c, t, d: 999
    bot3.set_job = lambda *a, **k: None
    cap3 = {}
    bot3.gh = lambda method, path, payload=None, raw=False: \
        cap3.update(payload or {}) or {'ok': True}
    bot3.SCAN_KEY = 'k3'
    bot3.dispatch('nuclei', 'a.com', 555, 222)
    h_other = cap3['inputs'].get('hosts')
    bot3.dispatch('nuclei', 'a.com', 555, 111)
    h_owner = cap3['inputs'].get('hosts')
    check('3: hosts في إرسال مستخدم تاني فاضية رغم وجود اعتمادات على نفس الأبيكس',
          h_other == '' and h_owner == 'sub.a.com',
          str((h_other, h_owner)))

# ============================================================ ترحيل =====
with tempfile.TemporaryDirectory() as td:
    dbp = os.path.join(td, 'legacy.db')
    conn = sqlite3.connect(dbp)
    conn.execute('CREATE TABLE approvals(domain TEXT PRIMARY KEY, '
                 'method TEXT, created INTEGER)')
    conn.execute("INSERT INTO approvals VALUES('old.com','attestation',1)")
    conn.execute("INSERT INTO approvals VALUES('sub.old.com','attestation',1)")
    conn.commit()
    conn.close()
    os.environ['DB_PATH'] = dbp
    bot4 = load_bot('botmod801mig')
    ok1 = bot4.is_approved('old.com', bot4.OWNER_ID)
    conn = sqlite3.connect(dbp)
    rows = conn.execute('SELECT domain, user_id FROM approvals '
                        'ORDER BY domain').fetchall()
    conn.close()
    check('ترحيل: جدول قديم من غير عمود user_id بيترحّل والصفوف محفوظة',
          ok1 and rows == [('old.com', bot4.OWNER_ID),
                           ('sub.old.com', bot4.OWNER_ID)], str(rows))
    check('ترحيل: الاعتمادات المرحّلة بقت بتاعة المالك وبتتبني منها hosts',
          bot4.approved_subdomains('old.com', bot4.OWNER_ID)
          == ['sub.old.com'])
    ok2 = bot4.is_approved('old.com', bot4.OWNER_ID)
    check('ترحيل: التشغيل التاني آمن (idempotent) والبيانات زي ما هي',
          ok2 and bot4.approved_subdomains('old.com', bot4.OWNER_ID)
          == ['sub.old.com'])
    dbp2 = os.path.join(td, 'null.db')
    conn = sqlite3.connect(dbp2)
    conn.execute('CREATE TABLE approvals(domain TEXT PRIMARY KEY, '
                 'user_id INTEGER, method TEXT, created INTEGER)')
    conn.execute("INSERT INTO approvals VALUES('nullrow.com',NULL,"
                 "'attestation',1)")
    conn.commit()
    conn.close()
    os.environ['DB_PATH'] = dbp2
    bot5 = load_bot('botmod801mig2')
    check('ترحيل: صف user_id بتاعه NULL بيتنسب للمالك مش بيتمسح',
          bot5.is_approved('nullrow.com', bot5.OWNER_ID) is True
          and bot5.is_approved('nullrow.com', 777) is False)

# ============================================================ 5+6 =====
RES = {
    'ok.example': ['8.8.8.8', '2606:4700:4700::1111'],
    'two.example': ['1.1.1.1'],
    'priv.example': ['8.8.8.8', '10.0.0.1'],
    'v6bad.example': ['fd00::1'],
    'meta.example': ['169.254.169.254'],
}
acc, rej = guard.validate_hosts(list(RES),
                                resolver=lambda h: RES.get(h, []))
check('5: هوست معتمد بيحل لعنوان خاص بيترفض بالكامل (حتى لو عنده عام)',
      'priv.example' in rej and 'priv.example' not in acc, str(rej))
check('5: هوست بيحل لـ metadata أو ULA بيترفض',
      'meta.example' in rej and 'v6bad.example' in rej)
check('5: الهوستات العامة (IPv4 وIPv6 عام) بتتقبل بكل عناوينها',
      acc.get('ok.example') == ['2606:4700:4700::1111', '8.8.8.8']
      and acc.get('two.example') == ['1.1.1.1'], str(acc))
_acc, _rej, lines, args = guard.pin_plan(
    ['ok.example', 'two.example', 'priv.example'],
    resolver=lambda h: RES.get(h, []))
check('6: خطة التثبيت بتغطي كل هوست معتمد وكل عنوان متحقق منه',
      sorted(lines) == ['1.1.1.1 two.example', '2606:4700:4700::1111 ok.example',
                        '8.8.8.8 ok.example']
      and args == ['--add-host', 'ok.example:2606:4700:4700::1111',
                   '--add-host', 'ok.example:8.8.8.8',
                   '--add-host', 'two.example:1.1.1.1'], str((lines, args)))
check('6: الهوست المرفوض مش بيظهر في أي سطر تثبيت أو وسيط حاوية',
      all('priv.example' not in l for l in lines)
      and all('priv.example' not in a for a in args))

# إعادة ربط بعد التحقق: المحلل بيبدّل إجابته لخاص بعد أول تحققين
_state = {'n': 0}
def rebind_resolver(host):
    _state['n'] += 1
    return ['8.8.8.8'] if _state['n'] <= 2 else ['10.0.0.1']
acc2, _rej2, lines2, _a2 = guard.pin_plan(['reb.example'],
                                          resolver=rebind_resolver)
check('6: التثبيت اتبنى من العناوين المتحقق منها وقت التحقق',
      acc2 == {'reb.example': ['8.8.8.8']} and lines2 == ['8.8.8.8 reb.example'],
      str(acc2))
pin_map = {}
for ln in lines2:
    ip, h = ln.split(' ', 1)
    pin_map[h] = ip
def connect_via_pin(host):
    """محاكاة اتصال بيستخدم خطة التثبيت بس — ممنوع يعيد التحليل."""
    if host not in pin_map:
        return None
    return pin_map[host]
later = rebind_resolver('reb.example')
check('6: بعد ما DNS اتبدّل لخاص، الاتصال لسه بيروح للعنوان المثبّت العام',
      later == ['10.0.0.1']
      and connect_via_pin('reb.example') == '8.8.8.8',
      str((later, _state['n'])))
check('6: هوست بره خطة التثبيت بيترفض اتصاله (مش بيتحل من جديد)',
      connect_via_pin('unknown.example') is None)

with tempfile.TemporaryDirectory() as td:
    hf = os.path.join(td, 'hosts.txt')
    with open(hf, 'w') as f:
        f.write('8.8.8.8\n10.0.0.1\nlocalhost\n')
    r = subprocess.run([sys.executable,
                        os.path.join(ROOT, 'scanner', 'guard.py'),
                        '--pin-all', hf], capture_output=True, text=True,
                       timeout=60)
    check('6: CLI --pin-all بيطبع تثبيت العام بس ويرفض الخاص وlocalhost',
          r.returncode == 0 and r.stdout.strip() == '8.8.8.8 8.8.8.8'
          and 'REJECTED 10.0.0.1' in r.stderr
          and 'REJECTED localhost' in r.stderr,
          str((r.returncode, r.stdout, r.stderr[:200])))

# ============================================================ 7+4+10ب =====
DNS = {
    ('example.com', 'A'): [('A', '8.8.8.8')],
    ('example.com', 'AAAA'): [],
    ('www.example.com', 'A'): [('CNAME', 'example.com')],
    ('cdn.example.com', 'A'): [('CNAME', 'x.thirdparty.net')],
    ('x.thirdparty.net', 'A'): [('A', '8.8.8.8')],
    ('x.thirdparty.net', 'AAAA'): [],
    ('deep.example.com', 'A'): [('CNAME', 'mid.example.com')],
    ('mid.example.com', 'A'): [('CNAME', 'end.thirdparty.net')],
    ('end.thirdparty.net', 'A'): [('A', '1.1.1.1')],
    ('end.thirdparty.net', 'AAAA'): [],
    ('hop.example.com', 'A'): [('CNAME', 'hop2.example.com')],
    ('hop2.example.com', 'A'): [('CNAME', 'example.com')],
    ('loop1.example.com', 'A'): [('CNAME', 'loop2.example.com')],
    ('loop2.example.com', 'A'): [('CNAME', 'loop1.example.com')],
    ('priv.example.com', 'A'): [('A', '192.168.0.9')],
    ('priv.example.com', 'AAAA'): [],
    ('dual.example.com', 'A'): [('A', '8.8.8.8')],
    ('dual.example.com', 'AAAA'): [('AAAA', 'fd00::5')],
    ('ok.example.com', 'A'): [('A', '8.8.8.8')],
    ('ok.example.com', 'AAAA'): [],
    ('new.example.com', 'A'): [('A', '8.8.8.8')],
    ('new.example.com', 'AAAA'): [],
}
def fake_query(name, qtype):
    return DNS.get((name, qtype), [])
APEX = 'example.com'
r = SC.classify_host_dns('www.example.com', APEX, {'www.example.com'},
                         fake_query)
check('7: CNAME داخلي (لاسم تحت نفس الأبيكس) + اعتماد = داخل',
      r[1] is True, str(r))
r = SC.classify_host_dns('cdn.example.com', APEX, set(), fake_query)
check('7: CNAME خارجي من غير اعتماد = مستبعد', r[1] is False
      and 'CNAME' in r[2], str(r))
r = SC.classify_host_dns('cdn.example.com', APEX, {'cdn.example.com'},
                         fake_query)
check('7: CNAME خارجي باعتماد صريح = داخل', r[1] is True, str(r))
r = SC.classify_host_dns('deep.example.com', APEX, set(), fake_query)
check('7: سلسلة متعددة القفزات بتنتهي بره = خارجية ومستبعدة',
      r[1] is False and 'end.thirdparty.net' in r[2], str(r))
r = SC.classify_host_dns('hop.example.com', APEX, {'hop.example.com'},
                         fake_query)
check('7: سلسلة متعددة القفزات بتنتهي جوه + اعتماد = داخل',
      r[1] is True, str(r))
r = SC.classify_host_dns('loop1.example.com', APEX,
                         {'loop1.example.com'}, fake_query)
check('7: حلقة CNAME بتتكشف وبتترفض بسبب موثق',
      r[1] is False and 'حلقة' in r[2], str(r))
r = SC.classify_host_dns('priv.example.com', APEX,
                         {'priv.example.com'}, fake_query)
check('7: هوست بيحل لخاص عبر DNS الحقيقي بيترفض (SSRF)',
      r[1] is False and 'SSRF' in r[2], str(r))
r = SC.classify_host_dns('dual.example.com', APEX,
                         {'dual.example.com'}, fake_query)
check('7: A عام + AAAA محظور = رفض كامل (أي عنوان محظور بيكفي)',
      r[1] is False and 'SSRF' in r[2], str(r))
keep, rows = SC.filter_hosts_dns(
    ['example.com', 'ok.example.com', 'new.example.com',
     'cdn.example.com'], APEX, {'ok.example.com'}, fake_query)
check('4: الترشيح بيطلع الأبيكس + المعتمد بس، والباقي مستبعد بأسباب',
      keep == ['example.com', 'ok.example.com']
      and len(rows) == 4, str((keep, rows)))

# محاكاة ملف أهداف أداة نشطة: مخرجات scope.py main بفحص DNS محقون
with tempfile.TemporaryDirectory() as td:
    inp = os.path.join(td, 'discovered.txt')
    outp = os.path.join(td, 'subs.txt')
    sec = os.path.join(td, 'sec-scope.txt')
    app = os.path.join(td, 'approved.txt')
    with open(inp, 'w') as f:
        f.write('example.com\nok.example.com\nnew.example.com\n'
                'cdn.example.com\ndev1.example.com\n')
    with open(app, 'w') as f:
        f.write('ok.example.com\n')
    DNS[('dev1.example.com', 'A')] = [('A', '8.8.8.8')]
    DNS[('dev1.example.com', 'AAAA')] = []
    orig_q = SC.dns_query
    SC.dns_query = fake_query
    try:
        rc = SC.main(['--domain', 'example.com', '--approved', app,
                      '--input', inp, '--out', outp, '--section', sec])
    finally:
        SC.dns_query = orig_q
    got = open(outp, encoding='utf-8').read().split()
    sec_txt = open(sec, encoding='utf-8').read()
    check('4: ملف أهداف الأدوات النشطة فيه المعتمد بس (توليد alterx بره)',
          rc == 0 and got == ['example.com', 'ok.example.com'],
          str(got))
    check('4: كل مستبعد متسجل في القسم بسبب (غير معتمد + CNAME خارجي)',
          'new.example.com' in sec_txt and 'مش معتمد' in sec_txt
          and 'cdn.example.com' in sec_txt and 'CNAME' in sec_txt)
    # إعادة ترشيح مخرجات dnsval على نفس القسم (مسار الـ workflow)
    dv = os.path.join(td, 'dns-validated.txt')
    with open(dv, 'w') as f:
        f.write('example.com\ndev1.example.com\nok.example.com\n')
    SC.dns_query = fake_query
    try:
        rc = SC.main(['--domain', 'example.com', '--approved', app,
                      '--input', dv, '--out', dv + '.tmp',
                      '--section', sec, '--section-append'])
    finally:
        SC.dns_query = orig_q
    got2 = open(dv + '.tmp', encoding='utf-8').read().split()
    check('4: إعادة ترشيح dnsval بتشيل التوليدات غير المعتمدة قبل subzy',
          rc == 0 and got2 == ['example.com', 'ok.example.com'],
          str(got2))

def boom_query(name, qtype):
    raise RuntimeError('DNS down')
keep, rows = SC.filter_hosts_dns(['example.com', 'ok.example.com'],
                                 APEX, {'ok.example.com'}, boom_query)
check('10: فشل فحص DNS نفسه بيقفل النطاق (fail-closed) وبيوثق السبب',
      keep == [] and all(not ok for _h, ok, _w in rows)
      and all('تعذّر' in w for _h, _o, w in rows), str(rows))
check('10: بنية الـ workflow: فشل مرشح dnsval بيتسجل وبيقفل على الأبيكس',
      'مرشح النطاق فشل على مخرجات dnsval' in prep
      and '--section-append' in prep)

# ============================================================ 8+9 =====
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

class _HP(BaseHTTPRequestHandler):
    seen = []
    def do_HEAD(self):
        _HP.seen.append(('HEAD', self.path))
        if self.path == '/.env':
            self.send_response(405); self.end_headers(); return
        if self.path.startswith('/__osint_baseline'):
            self.send_response(200)
            self.send_header('Content-Length', '500')
            self.end_headers(); return
        if self.path == '/.git/HEAD':
            self.send_response(200)
            self.send_header('Content-Length', '123')
            self.end_headers(); return
        self.send_response(404)
        self.send_header('Content-Length', '500')
        self.end_headers()
    def do_GET(self):
        _HP.seen.append(('GET', self.path))
        if self.path == '/.env':
            body = b'x' * 123
            self.send_response(200)
        elif self.path.startswith('/__osint_baseline'):
            body = b'y' * 500
            self.send_response(200)
        else:
            body = b'z' * 500
            self.send_response(404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
    def log_message(self, *a):
        pass

class _HQ(BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == '/.env':
            self.send_response(501); self.end_headers(); return
        self.send_response(200)
        self.send_header('Content-Length', '100')
        self.end_headers()
    def do_GET(self):
        if self.path == '/.env':
            body = b's' * 200000
            self.send_response(200)
        elif self.path.startswith('/__osint_baseline'):
            body = b'y' * 100
            self.send_response(200)
        else:
            body = b'z' * 100
            self.send_response(404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
    def log_message(self, *a):
        pass

def serve(handler):
    s = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    return s, s.server_address[1]

srv, p = serve(_HP)
try:
    _HP.seen = []
    lines, _note = WE.probe('127.0.0.1', scheme='http', port=p,
                            paths=['/.env', '/.git/HEAD'])
    env_l = [l for l in lines if '/.env' in l]
    git_l = [l for l in lines if '/.git/HEAD' in l]
    check('8: HEAD ناجح للأساس وفاشل (405) لمسار فرعي — المسار بيرجع GET لوحده',
          len(env_l) == 1 and 'GET' in env_l[0], str(lines))
    check('8: المسار اللي HEAD ناجح عليه مش بيستخدم GET أصلًا',
          len(git_l) == 1 and 'HEAD' in git_l[0]
          and ('GET', '/.git/HEAD') not in _HP.seen, str(_HP.seen))
finally:
    srv.shutdown()

srv, p = serve(_HQ)
try:
    lines, _note = WE.probe('127.0.0.1', scheme='http', port=p,
                             paths=['/.env'])
    env_l = [l for l in lines if '/.env' in l]
    check('9: رجوع GET بيحترم سقف البايتات وبيصرّح بالفرق عن Content-Length',
          len(env_l) == 1 and ('بحجم %dب' % (WE.MAX_GET_BYTES + 1))
          in env_l[0] and 'Content-Length' in env_l[0]
          and '200000' in env_l[0], str(env_l))
finally:
    srv.shutdown()

# اتصال مثبّت فعلي: اسم وهمي بيتحل بره التثبيت لعنوان خطر —
# الاتصال بيروح للمثبّت (خادم محلي) بفضل الـ pin مش الاسم
srv, p = serve(_HP)
try:
    _HP.seen = []
    lines, note = WE.probe('rebind.example', pin='127.0.0.1',
                            scheme='http', port=p, paths=['/.git/HEAD'])
    check('6: الاتصال المثبّت بيروح للـ IP المتحقق منه رغم اسم ملوش تحليل آمن',
          any('/.git/HEAD' in l for l in lines) and not note,
          str((lines, note)))
finally:
    srv.shutdown()

def flaky_fetch(domain, path, method, pin=None, scheme='https',
                port=None, timeout=10):
    if path == '/.env':
        return None, None, 'timeout', None
    if method == 'HEAD':
        if path.startswith('/__osint_baseline'):
            return 200, 500, '', 500
        return 404, 500, '', 500
    return 404, 0, '', 0
lines, _n = WE.probe('example.com', fetch=flaky_fetch,
                      paths=['/.env', '/.git/HEAD'])
err_lines = [l for l in lines if 'تعذّر فحص المسار' in l]
check('8: خطأ اتصال لمسار = حالة صريحة للمسار مش اختفاء صامت',
      len(err_lines) == 1 and '/.env' in err_lines[0], str(lines))
st = S.build_structured('full', 'example.com',
                        '=== webexposure ===\n' + '\n'.join(lines))
check('8: سطر حالة المسار مش بيتحول لنتيجة موحدة',
      all(f.get('explainer_id') != 'env-file-exposure' for f in st),
      str(st))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v80.1 نجحت ✅')
