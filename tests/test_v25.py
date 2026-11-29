#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v25 — «الملخص الصوتي للتقارير» (🔊).

طلب المالك (الوحيد اللي اختاره من موجة 4): ملخص صوتي قصير بالمصري
لأي فحص موقع — يسمع أهم النتائج وأهم إصلاح في أقل من دقيقة بدل
قراءة التقرير كله.

التصميم المُختبَر:
- scanner/voice_summary.py بيقرأ findings.json (اللي summarize.py
  كتبه) وبيبني نصًّا منطوقًا مكتوبًا للأذن: تحية بالهدف والتاريخ +
  عدّات الخطورة + أخطر 3 نتائج (عنوان الشرح العربي أو العنوان
  الخام منظّفًا من الروابط والمسارات) + أهم إصلاح واحد — بسقف
  صارم 450 حرف. التوليف بـ edge-tts (الصوت المصري
  ar-EG-SalmaNeural) إلى summary.mp3 (‏MP3 هي صيغة edge-tts
  الوحيدة — القرار موثّق في TESTS-V25.md).
- scan.yml: خطوة صوت واحدة في وظيفة scan بس (فحوصات المواقع)،
  بعد خطوة الملخص وقبل رفع الـ artifact، بـ continue-on-error
  وتثبيت مثبّت edge-tts==7.4.1 و || true — فشل الصوت عمره ما
  يفشّل الفحص. باقي الوظائف (code/identity/numbers/leaks/
  selfreport/watch) من غير صوت في v25.
- البوت: run_files بيقرأ summary.mp3 من الـ artifact (مع حارس
  حجم — ملف تالف/فاضي بيتجاهل)، وزرار «🔊 الملخص الصوتي» (vx:)
  جنب زرار الـ PDF في صفحات النتائج والشرح وفي تدفق /report،
  وبيتبعت بـ tg_audio (sendAudio للـ MP3 و sendVoice للـ OGG).
  الغياب = الرد الصريح «الملخص الصوتي مش متاح للفحص ده».

التحقق الحي من TTS (اتعمل قبل البناء — الأدلة في TESTS-V25.md):
edge-tts 7.4.1 اتثبت بـ pip وقائمة الأصوات الحية أكدت الصوتين
المصريين، لكن التوليف الفعلي من بيئة البناء محجوب باعتراض TLS —
فالاختبارات هنا بتختبِر التوليف ببديل edge_tts محلي (ناجح وفاشل)
وأول تشغيل Actions هو إثبات الصوت الحي (خطوة smoke بعد النشر).

التشغيل:  python3 tests/test_v25.py
"""
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))

os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VS = load('voice_summary25', 'scanner/voice_summary.py')
SCAN_YML = open(os.path.join(ROOT, '.github/workflows/scan.yml'), encoding='utf-8').read()
BOT_SRC = open(os.path.join(ROOT, 'bot/bot.py'), encoding='utf-8').read()


def F(title, cvss, sev, explainer_id=None):
    return {'id': 'x', 'type': 't', 'title': title, 'tools': ['zap'],
            'target': 'example.com', 'evidence': 'ev', 'cvss': cvss,
            'severity': sev, 'status': 'Potential',
            'explainer_id': explainer_id}


FIXTURE = {
    'domain': 'tuttosport.ly', 'tool': 'full',
    'generated_at': '2026-11-29T10:15:00Z',
    'counts': {'critical': 0, 'high': 2, 'medium': 3, 'low': 5},
    'findings': [
        F('اشتباه تسريب بيانات شخصية (PII) في الصفحة', 7.5, 'high', 'pii-disclosure'),
        F('مؤشر اشتباه حقن SQL', 8.6, 'high', 'sql-injection-suspect'),
        F('Missing header https://tuttosport.ly/path/x.php?id=3 [X-Frame-Options] not set',
          5.0, 'medium'),
        F('معلومة بسيطة', 0.0, 'info'),
    ],
}

# ============================================================ النص المنطوق ==
s = VS.build_script(FIXTURE)
check('v25 نص: التحية فيها الهدف والتاريخ بالمصري',
      s.startswith('أهلاً يا سامح. ده الملخص الصوتي لفحص tuttosport.ly بتاريخ 29 نوفمبر 2026.'))
check('v25 نص: عدّات الخطورة بالأبواب اللي فيها بس (مفيش حرجة)',
      'الفحص لقى 10 نتيجة: 2 عالية، و3 متوسطة، و5 منخفضة.' in s and 'حرجة' not in s.split('نتيجة:')[1].split('.')[0])
check('v25 نص: الترتيب بالخطورة — حقن SQL (8.6) قبل تسريب البيانات (7.5)',
      s.index('حقن SQL') < s.index('تسريب بيانات'))
check('v25 نص: 3 نتائج بس في الملخص (الأخطر) والمعلومة بره',
      'معلومة بسيطة' not in s and 'التالتة' in s)
check('v25 نص: مفيش روابط ولا مسارات ولا رموز تقنية في المنطوق',
      'http' not in s and '/path' not in s and '[' not in s and 'x.php' not in s)
check('v25 نص: عنوان الشرح العربي بيُستخدم للنتيجة المعروفة',
      'مؤشر اشتباه حقن SQL' in s)
check('v25 نص: أهم إصلاح من شرح أخطر نتيجة (Prepared Statements)',
      'أهم حاجة تتصلح الأول:' in s and 'Prepared Statements' in s)
check('v25 نص: الطول تحت السقف', len(s) <= VS.SCRIPT_CAP, '%d حرف' % len(s))

s_empty = VS.build_script(dict(FIXTURE, counts={'critical': 0, 'high': 0,
                                                 'medium': 0, 'low': 0},
                               findings=[]))
check('v25 نص: مفيش نتائج = نص «مفيش نتائج» صريح',
      'مفيش نتائج مسجلة' in s_empty and 'شكله نضيف' in s_empty
      and len(s_empty) <= VS.SCRIPT_CAP)

s_nofix = VS.build_script(dict(FIXTURE, findings=[F('نتيجة خام من غير شرح', 6.0, 'medium')]))
check('v25 نص: نتيجة من غير شرح معروف = إصلاح عام صادق',
      'راجع أخطر نتيجة في التقرير الكامل' in s_nofix)

heavy = dict(FIXTURE,
             findings=[F('عنوان طويل جدًا ' * 12 + ' https://x.example.com/a/b?c=1', 9.5, 'critical', 'sql-injection-suspect'),
                       F('عنوان تاني طويل ' * 12, 9.0, 'critical'),
                       F('عنوان تالت طويل ' * 12, 8.0, 'high'),
                       F('عنوان رابع ' * 12, 7.0, 'high')],
             counts={'critical': 2, 'high': 2, 'medium': 0, 'low': 0})
s_heavy = VS.build_script(heavy)
check('v25 نص: فيكس تقيل — السقف الصارم 450 بيتحترم دايمًا',
      len(s_heavy) <= VS.SCRIPT_CAP, '%d حرف' % len(s_heavy))
check('v25 نص: التقصير بيحافظ على التحية والعدّات',
      s_heavy.startswith('أهلاً يا سامح') and 'الفحص لقى 4 نتيجة' in s_heavy)

check('v25 عنوان منطوق: تنضيف الروابط والمسارات والرموز',
      VS.spoken_title(F('a https://d.com/x/y.php [B] *c*', 5, 'medium'), {})
      == 'a B c')
check('v25 تاريخ: صيغة عربية وفشل الفك = فاضي',
      VS._date_ar('2026-01-05T00:00:00Z') == '5 يناير 2026'
      and VS._date_ar('مش تاريخ') == '' and VS._date_ar(None) == '')
check('v25 ثوابت: الصوت المصري والسقف والصيغة',
      VS.VOICE == 'ar-EG-SalmaNeural' and VS.VOICE_MALE == 'ar-EG-ShakirNeural'
      and VS.SCRIPT_CAP == 450 and VS.OUT_MP3 == 'summary.mp3')

# ============================================================ التوليف ======
with tempfile.TemporaryDirectory() as td:
    mp3 = os.path.join(td, 'out.mp3')
    check('v25 توليف: edge-tts مش متثبت = False ومفيش ملف',
          VS.synthesize('نص اختبار', mp3) is False
          and not os.path.exists(mp3))

    # بديل edge_tts محلي: __main__ بيحاكي الـ CLI (نجاح/فشل)
    stub = os.path.join(td, 'stub')
    os.makedirs(os.path.join(stub, 'edge_tts'))
    open(os.path.join(stub, 'edge_tts', '__init__.py'), 'w').close()
    ok_main = ("import sys\n"
               "a = sys.argv[sys.argv.index('--write-media') + 1]\n"
               "open(a, 'wb').write(b'\\xff\\xfb' + b'x' * 3000)\n")
    bad_main = ("import sys\n"
                "a = sys.argv[sys.argv.index('--write-media') + 1]\n"
                "open(a, 'wb').write(b'')\n"
                "sys.exit(1)\n")
    env = dict(os.environ)
    env['PYTHONPATH'] = stub + os.pathsep + env.get('PYTHONPATH', '')
    sys.path.insert(0, stub)   # فحص الاستيراد جوه synthesize بيتم في العملية دي
    _orig_run = VS.subprocess.run

    def run_stub(main_src):
        open(os.path.join(stub, 'edge_tts', '__main__.py'), 'w').write(main_src)
        return lambda *a, **k: _orig_run(*a, env=env, **k)

    VS.subprocess.run = run_stub(ok_main)
    mp3_ok = os.path.join(td, 'ok.mp3')
    check('v25 توليف: بديل ناجح = True وملف حقيقي موجود',
          VS.synthesize('نص اختبار', mp3_ok) is True
          and os.path.getsize(mp3_ok) > 1000)
    VS.subprocess.run = run_stub(bad_main)
    mp3_bad = os.path.join(td, 'bad.mp3')
    check('v25 توليف: بديل فاشل = False والملف الفاضي بيتمسح (غياب صادق)',
          VS.synthesize('نص اختبار', mp3_bad) is False
          and not os.path.exists(mp3_bad))
    VS.subprocess.run = _orig_run
    sys.path.remove(stub)
    sys.modules.pop('edge_tts', None)

    # main(): findings حقيقي + من غير edge-tts → سكربت بس وخروج صفر
    work = os.path.join(td, 'work')
    os.makedirs(work)
    with open(os.path.join(work, 'findings.json'), 'w', encoding='utf-8') as f:
        json.dump(FIXTURE, f, ensure_ascii=False)
    cwd = os.getcwd()
    os.chdir(work)
    try:
        rc = VS.main([])
        script_file = open('summary-voice.txt', encoding='utf-8').read().strip()
    finally:
        os.chdir(cwd)
    check('v25 main: بيكتب summary-voice.txt وبيخرج بصفر من غير صوت',
          rc == 0 and script_file == s
          and not os.path.exists(os.path.join(work, 'summary.mp3')))
    os.chdir(td)
    try:
        rc2 = VS.main([])
    finally:
        os.chdir(cwd)
    check('v25 main: findings.json ناقص = خروج صفر ومفيش أي ملفات',
          rc2 == 0 and not os.path.exists(os.path.join(td, 'summary-voice.txt')))

# ============================================================ الـ workflow ====
check('v25 workflow: خطوة الصوت موجودة مرة واحدة بس',
      SCAN_YML.count('voice_summary.py') == 1
      and 'Voice summary (edge-tts Egyptian, v25)' in SCAN_YML)
_voice_at = SCAN_YML.index('voice_summary.py')
check('v25 workflow: الخطوة جوه وظيفة scan (قبل وظيفة code)',
      _voice_at < SCAN_YML.index('\n  code:'))
_step = SCAN_YML[SCAN_YML.index('Voice summary (edge-tts Egyptian, v25)'):][:600]
check('v25 workflow: continue-on-error + تثبيت مثبّت + || true',
      'continue-on-error: true' in _step
      and 'edge-tts==7.4.1' in _step
      and 'python3 ../scanner/voice_summary.py || true' in _step
      and 'if: always()' in _step)
check('v25 workflow: الخطوة قبل رفع الـ artifact بتاع scan',
      _voice_at < SCAN_YML.index('Upload audit artifact'))

# ============================================================ البوت ========
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod25', 'bot/bot.py')
    sent_audio, sent_msgs, answered = [], [], []
    B.tg_audio = lambda c, fn, b, cap='', voice=False: sent_audio.append((c, fn, b, cap, voice))
    B.send = lambda c, t, m=None: sent_msgs.append((c, t))
    B.answer_cb = lambda i, t=None: answered.append(t)

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w') as zf:
        zf.writestr('findings.txt', 'سطر نتيجة')
        zf.writestr('summary.mp3', b'\xff\xfb' + b'x' * 3000)
    zbuf_tiny = io.BytesIO()
    with zipfile.ZipFile(zbuf_tiny, 'w') as zf:
        zf.writestr('findings.txt', 'سطر نتيجة')
        zf.writestr('summary.mp3', b'')
    zbuf_none = io.BytesIO()
    with zipfile.ZipFile(zbuf_none, 'w') as zf:
        zf.writestr('findings.txt', 'سطر نتيجة')
    zips = {701: zbuf.getvalue(), 702: zbuf_tiny.getvalue(), 703: zbuf_none.getvalue()}
    _orig_gh = B.gh

    def fake_gh(method, path, params=None, raw=False):
        if path.endswith('/artifacts'):
            rid = int(path.split('/runs/')[1].split('/')[0])
            return {'artifacts': [{'id': 900 + rid, 'name': 'audit-example.com-x',
                                   'expired': False}]}
        if '/artifacts/' in path and path.endswith('/zip'):
            return zips[int(path.split('/artifacts/')[1].split('/')[0]) - 900]
        return None
    B.gh = fake_gh

    files = B.run_files(701)
    check('v25 تنزيل: run_files بيقرأ summary.mp3 من الـ artifact',
          files.get('voice') is not None and len(files['voice']) > 1000
          and files.get('voice_name') == 'summary.mp3')
    check('v25 تنزيل: ملف صوت فاضي/تالف بيتجاهل (غياب صادق)',
          B.run_files(702).get('voice') is None)
    check('v25 تنزيل: تشغيلة من غير صوت = voice None من غير خطأ',
          B.run_files(703).get('voice') is None
          and B.run_files(703).get('error') is None)

    B.send_voice_summary({'id': 'cb1'}, 555, 701)
    check('v25 إرسال: MP3 بيتبعت بـ tg_audio كـ audio (مش voice) مع عنوان مصري',
          len(sent_audio) == 1 and sent_audio[0][4] is False
          and sent_audio[0][1] == 'summary.mp3'
          and 'الملخص الصوتي' in sent_audio[0][3])
    B.send_voice_summary({'id': 'cb2'}, 555, 703)
    check('v25 إرسال: الغياب = رسالة «مش متاح للفحص ده» الصريحة',
          any('الملخص الصوتي مش متاح للفحص ده' in t for _, t in sent_msgs)
          and len(sent_audio) == 1)
    B.gh = _orig_gh

check('v25 بوت: زرار «🔊 الملخص الصوتي» (vx:) في النتائج والشرح و/report',
      BOT_SRC.count("btn('🔊 الملخص الصوتي', 'vx:%d'") == 3)
check('v25 بوت: موجّه vx: ودالة الإرسال موجودين',
      "data.startswith('vx:')" in BOT_SRC
      and 'def send_voice_summary' in BOT_SRC
      and 'def tg_audio' in BOT_SRC)
check('v25 بوت: اختيار sendAudio/sendVoice حسب الصيغة',
      "'sendVoice' if voice else 'sendAudio'" in BOT_SRC
      and ".endswith('.ogg')" in BOT_SRC)
check('v25 بوت: مفيش أوامر جديدة (الزرار بس — مفيش /voice في الأوامر)',
      "'/voice'" not in BOT_SRC and 'vx:' in BOT_SRC)

print()
if FAIL:
    print('❌ فشل %d فحص: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('✅ كل فحوصات v25 عدّت')
