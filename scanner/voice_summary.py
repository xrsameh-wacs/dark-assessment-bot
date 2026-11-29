#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
voice_summary.py — الملخص الصوتي للتقارير (v25).

الاستخدام (من جوه مجلد out/ بعد summarize.py):
    python3 ../scanner/voice_summary.py

بيقرأ findings.json اللي summarize.py كتبه في نفس المجلد، وبيبني
نصًّا منطوقًا بالمصري مكتوب للأذن (summary-voice.txt) وبعدين بيولّفه
صوت بـ edge-tts (مايكروسوفت، مجاني) بالصوت المصري
ar-EG-SalmaNeural إلى summary.mp3 في نفس المجلد — فالـ workflow
بيرفعه مع الـ artifact تلقائيًا (path: out/) والبوت بيبعته بزر
«🔊 الملخص الصوتي» (vx:).

قرار الصيغة (موثّق): edge-tts بيطلّع MP3 بس (مفيش OGG/Opus)،
فالملف summary.mp3 وتيليجرام بيستقبله بـ sendAudio — مش sendVoice
(الـ voice notes لازم OGG/Opus). الصوت رسالة صوتية عادية بعنوان.

النص المنطوق (مكتوب للأذن، مش للنقل من التقرير):
- تحية بالهدف والتاريخ، إجمالي النتائج وعدّات الخطورة (الأبواب
  اللي فيها حاجة بس).
- أخطر 3 نتائج مرتبة بالدرجة: عنوان الشرح العربي لو النتيجة
  معروفة للشارح، وإلا عنوانها الخام منظّف (من غير روابط ولا
  مسارات ولا رموز) ومقصوص.
- أهم إصلاح واحد: أول جملة من «تتصلح إزاي؟» بتاعة أخطر نتيجة
  معروفة الشرح، وإلا توجيه عام لمراجعة التقرير.
- سقف صارم ~450 حرف (أقل من دقيقة كلام): التقصير بيحصل بإسقاط
  النتيجة التالتة ثم التانية ثم تقصير الإصلاح ثم قصّ آخر جملة —
  التحية والعدّات مبيتقصّوش أبدًا.

أي فشل (findings.json ناقص/تالف، edge-tts مش متثبت، خدمة التوليف
مش واصلة) = مفيش ملف صوت وخلاص، والسكربت بيخرج بصفر دايمًا: فشل
الصوت عمره ما يفشّل الفحص (خطوة الـ workflow كمان continue-on-error
وبتنادي بـ || true). غياب الملف هو الحالة الصادقة اللي البوت
بيعلنها: «الملخص الصوتي مش متاح للفحص ده».

التحقق الحي (2026-11-29 — الأدلة في TESTS-V25.md): edge-tts 7.4.1
اتثبت بـ pip، وقائمة الأصوات الحية (318 صوت) أكدت ar-EG-SalmaNeural
(أنثى) وar-EG-ShakirNeural (ذكر). التوليف الفعلي من بيئة البناء
محجوب (اعتراض TLS على speech.platform.bing.com) — أول تشغيل
Actions هو إثبات الصوت، ومتسجل كخطوة smoke بعد النشر.
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
EXPLAINERS_PATH = os.path.join(REPO_ROOT, 'bot', 'explainers.json')

VOICE = 'ar-EG-SalmaNeural'          # الصوت المصري الافتراضي (أنثى)
VOICE_MALE = 'ar-EG-ShakirNeural'    # البديل الذكر الموثّق في TESTS-V25
SCRIPT_CAP = 450                     # سقف الحروف ≈ أقل من دقيقة كلام
OUT_MP3 = 'summary.mp3'
OUT_TXT = 'summary-voice.txt'

BAND_AR = {'critical': 'حرجة', 'high': 'عالية', 'medium': 'متوسطة',
           'low': 'منخفضة', 'info': 'معلوماتية', 'none': 'معلوماتية'}
MONTHS_AR = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو',
             'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر']
URL_RE = re.compile(r'https?://\S+|www\.\S+')
PATH_RE = re.compile(r'(?<!\w)/[\w./~%-]+')
NOISE_RE = re.compile(r'[`*_#>\[\]{}()<>|\\]')


def load_explainers(path=EXPLAINERS_PATH):
    """مداخل الشارح (نفس ملف summarize.py) — غيابه مش خطأ."""
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        return {e.get('id'): e for e in data.get('entries', [])
                if isinstance(e, dict) and e.get('id')}
    except Exception:
        return {}


def load_findings(path='findings.json'):
    """قراءة findings.json → dict أو None (ناقص/تالف = None بصراحة)."""
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _date_ar(iso):
    """'2026-11-29T...' → '29 نوفمبر 2026' — فشل الفك = '' (من غير تاريخ)."""
    try:
        dt = datetime.strptime((iso or '')[:10], '%Y-%m-%d')
        return '%d %s %d' % (dt.day, MONTHS_AR[dt.month - 1], dt.year)
    except Exception:
        return ''


def spoken_title(finding, explainers):
    """عنوان منطوق لنتيجة واحدة: عنوان الشرح العربي لو معروف، وإلا
    العنوان الخام منظّفًا (من غير روابط/مسارات/رموز) ومقصوصًا."""
    entry = explainers.get(finding.get('explainer_id') or '')
    raw = (entry or {}).get('title') or finding.get('title') or ''
    txt = URL_RE.sub('', str(raw))
    txt = PATH_RE.sub('', txt)
    txt = NOISE_RE.sub(' ', txt)
    txt = re.sub(r'\s+', ' ', txt).strip(' .,-:;')
    if len(txt) > 70:
        txt = txt[:70].rsplit(' ', 1)[0].strip(' .,-:;')
    return txt


def _first_sentence(text):
    """أول جملة من نص (لأهم إصلاح) — مقصوصة لسقف منطوق."""
    txt = re.sub(r'\s+', ' ', (text or '')).strip()
    m = re.split(r'(?<=[.!؟?])\s+', txt, maxsplit=1)
    first = m[0] if m else txt
    if len(first) > 120:
        first = first[:120].rsplit(' ', 1)[0].strip(' .,-:;')
    return first


def _top_fix(findings, explainers):
    """أهم إصلاح واحد: شرح أخطر نتيجة معروفة الشرح، وإلا توجيه عام."""
    for f in findings:
        entry = explainers.get(f.get('explainer_id') or '')
        if entry and entry.get('fix'):
            s = _first_sentence(entry['fix'])
            if s:
                return 'أهم حاجة تتصلح الأول: %s.' % s.rstrip('.،, ')
    return ('أهم حاجة: راجع أخطر نتيجة في التقرير الكامل وطبّق '
            'إصلاحها الأول.')


def build_script(data, explainers=None):
    """بناء النص المنطوق من بيانات findings.json — دايمًا ≤ SCRIPT_CAP.

    data: {'domain','tool','generated_at','counts','findings'}.
    مفيش نتائج = نص «مفيش نتائج» صريح (الفحص نضيف)، مش صمت."""
    if explainers is None:
        explainers = load_explainers()
    domain = str(data.get('domain') or 'الموقع').strip()
    date_txt = _date_ar(data.get('generated_at'))
    head = 'أهلاً يا سامح. ده الملخص الصوتي لفحص %s' % domain
    head += (' بتاريخ %s.' % date_txt) if date_txt else '.'
    counts = data.get('counts') or {}
    findings = [f for f in (data.get('findings') or [])
                if isinstance(f, dict)]
    total = sum(int(counts.get(k) or 0)
                for k in ('critical', 'high', 'medium', 'low'))
    if not findings:
        return (head + ' الفحص خلص ومفيش نتائج مسجلة بمستوى خطورة. '
                'الموقع شكله نضيف في الفحص ده، وكمّل المتابعة الدورية.')
    parts = []
    band_bits = []
    for key, word in (('critical', 'حرجة'), ('high', 'عالية'),
                      ('medium', 'متوسطة'), ('low', 'منخفضة')):
        n = int(counts.get(key) or 0)
        if n:
            band_bits.append('%d %s' % (n, word))
    if band_bits:
        parts.append('الفحص لقى %d نتيجة: %s.'
                     % (total or len(findings), '، و'.join(band_bits)))
    else:
        parts.append('الفحص لقى %d نتيجة.' % (total or len(findings)))
    ranked = sorted(findings,
                    key=lambda f: float(f.get('cvss') or 0),
                    reverse=True)
    top = []
    for f in ranked[:3]:
        t = spoken_title(f, explainers)
        if t:
            top.append((f, t))
    fix = _top_fix(ranked, explainers)

    def compose(top_list, fix_txt):
        lines = [head, parts[0]]
        if top_list:
            intro = ('أخطر النتائج:' if len(top_list) > 1
                     else 'أخطر نتيجة:')
            ords = ['الأولى', 'التانية', 'التالتة']
            spoken = []
            for i, (f, t) in enumerate(top_list):
                band = BAND_AR.get(str(f.get('severity') or ''), '')
                spoken.append('%s: %s%s' % (
                    ords[i], t, (' — خطورة %s' % band) if band else ''))
            lines.append(intro + ' ' + '. '.join(spoken) + '.')
        if fix_txt:
            lines.append(fix_txt)
        return ' '.join(lines)

    script = compose(top, fix)
    # تقصير متدرج لحد السقف: إسقاط التالتة ثم التانية ثم تقصير
    # الإصلاح — التحية والعدّات ثابتين.
    while len(script) > SCRIPT_CAP and len(top) > 1:
        top = top[:-1]
        script = compose(top, fix)
    if len(script) > SCRIPT_CAP:
        fix = fix[:max(0, len(fix) - (len(script) - SCRIPT_CAP) - 1)]
        fix = fix.rsplit(' ', 1)[0].rstrip(' .,-:;') + '.'
        script = compose(top, fix)
    if len(script) > SCRIPT_CAP:
        cut = script[:SCRIPT_CAP].rsplit('. ', 1)[0]
        script = (cut if cut.endswith('.') else cut + '.')
    return script


def synthesize(script, out_path=OUT_MP3, voice=VOICE):
    """توليف النص بـ edge-tts (CLI) → True لو اتولّد ملف صوت حقيقي.

    أي فشل (الحزمة مش متثبتة، الخدمة مش واصلة، ملف فاضي) = False
    ومفيش ملف — الغياب الصادق، ومفيش استثناء بيعدّي لبره."""
    try:
        import edge_tts  # noqa: F401  (فحص توفر بس — التوليف بالـ CLI)
    except Exception:
        print('voice_summary: edge-tts not installed — script only',
              file=sys.stderr)
        return False
    try:
        r = subprocess.run(
            [sys.executable, '-m', 'edge_tts', '--voice', voice,
             '--text', script, '--write-media', out_path],
            capture_output=True, timeout=240)
        ok = r.returncode == 0 and os.path.getsize(out_path) > 1000
        if not ok:
            # edge-tts بيخلق ملف فاضي/ناقص عند الفشل — بيمسح عشان غياب
            # الصوت يفضل غيابًا صادقًا ومفيش ملف تالف يترفع مع النتائج.
            try:
                os.remove(out_path)
            except Exception:
                pass
            print('voice_summary: edge-tts failed rc=%d' % r.returncode,
                  file=sys.stderr)
        return ok
    except Exception as e:
        print('voice_summary: synthesis error: %s' % e, file=sys.stderr)
        return False


def main(argv=None):
    """نقطة دخول الـ workflow: بيشتغل في مجلد out/ الحالي.

    بيخرج بصفر دايمًا — فشل الصوت مش فشل فحص."""
    data = load_findings()
    if data is None:
        print('voice_summary: findings.json missing/invalid — no audio')
        return 0
    script = build_script(data)
    try:
        with open(OUT_TXT, 'w', encoding='utf-8') as f:
            f.write(script + '\n')
    except Exception as e:
        print('voice_summary: script write failed: %s' % e, file=sys.stderr)
    ok = synthesize(script)
    print('voice_summary: %s (%d chars)'
          % ('audio written to ' + OUT_MP3 if ok else 'no audio', len(script)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
