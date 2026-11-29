#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
footprint_track.py — تتبّع تغيّرات البصمة العامة للأرقام (إضافة «أرقامي»
بعد v12، بنفس نمط تتبّع التسريبات في leak_track.py).

الاستخدام:
    python3 footprint_track.py register <numbers.json> <report.txt> <footprint-watch.json>
    python3 footprint_track.py check    <footprint-watch.json> <out-dir>

- register: بيستدعى من وظيفة numbers في scan.yml لما المالك يختار
  «تأكيد + تتبّع البصمة»: بيحفظ لقطة الأساس (مصادر/روابط البصمة العامة
  اللي PhoneInfoga أظهرها لكل رقم صالح في التشغيلة دي) في ملف
  footprint-watch.json اللي عايش على برانش intel-data (حالة دائمة بره
  التشغيلات المؤقتة — نفس نمط leak-watch.json).
- check: بيستدعى من workflow مجدول أسبوعي (footprintwatch.yml): بيعيد
  تشغيل PhoneInfoga على كل رقم متابَع، وبيقارن المصادر الحالية بخط
  الأساس — لو الرقم ظهر في مصدر/رابط عام جديد (مكانش في الأساس)
  بيكتب تنبيه في out/alerts.txt، وبيكتب out/footprint-watch.json بخط
  الأساس المحدّث — والـ workflow بيبعت التنبيه وبيحفظ الملف الجديد.
  مفيش جديد = ملف تنبيهات فاضي = صمت (مفيش إزعاج).

«المصادر» هنا هي روابط البصمة العامة اللي PhoneInfoga بيطلعها للرقم
(روابط بحث/مصادر عامة — بتتسمى كده بصراحة في تقارير وضع الأرقام: دي
روابط بحث مقترحة، مش إثبات إن الرقم منشور هناك بنفسه). أي رابط جديد
بيظهر في مخرجات الفحص عن خط الأساس معناه إن سطح البصمة العامة للرقم
اتغيّر ويستاهل نظرة من المالك.

قراءة/كتابة ملف المتابعة بتستخدم دوال leak_track نفسها
(load_watch/save_watch) — مفيش منطق مكرر.
"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
URL_RE = re.compile(r'https?://[^\s"\'<>]+')
SCAN_TIMEOUT = 180  # نفس مهلة فحص الرقم الواحد في وظيفة numbers


def extract_sources(text):
    """مصادر البصمة العامة من مخرجات PhoneInfoga لرقم واحد.

    المصدر = أي رابط URL ظاهر في المخرجات (عمليًا روابط البحث/المصادر
    العامة اللي PhoneInfoga بيقترحها للرقم). بيرجع قائمة مرتبة من غير
    تكرار — الترتيب الثابت بيخلي المقارنة بين تشغيلتين مستقرة."""
    if not text:
        return []
    text = ANSI_RE.sub('', text)
    found = set()
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip('.,);')
        if url:
            found.add(url)
    return sorted(found)


def parse_report_sources(report_text):
    """{e164: [sources]} من أقسام phoneinfoga في report.txt.

    صيغة القسم هي اللي وظيفة numbers بتكتبها:
        === phoneinfoga ===
        NUMBER +2010...
        <مخرجات الفحص الخام>
    ونفس الصيغة اللي summarize.parse_phoneinfoga_sections بيقراها —
    هنا بنطلع منها الروابط بس (البصمة القابلة للمقارنة عبر الزمن)."""
    out = {}
    if not report_text:
        return out
    cur = None
    buf = []

    def flush():
        if cur is not None:
            out[cur] = extract_sources('\n'.join(buf))

    in_pi = False
    for line in report_text.splitlines():
        s = line.strip()
        if s.startswith('===') and s.endswith('==='):
            flush()
            cur, buf = None, []
            in_pi = (s.strip('= ').strip() == 'phoneinfoga')
            continue
        if not in_pi:
            continue
        m = re.match(r'^NUMBER\s+(\+\d+)\s*$', s)
        if m:
            flush()
            cur, buf = m.group(1), []
            continue
        if cur is not None:
            buf.append(line)
    flush()
    return out


# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة استخدام
# مباشرة — footprint-watch.json ليه نفس هيكل leak-watch.json).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch


def register(numbers_json_path, report_path, watch_path):
    """دمج بصمة تشغيلة أرقام في خط أساس المتابعة. بيرجع (مسجل, متخطى).

    بيتسجل بس الرقم الصالح اللي ليه E.164 (اللي PhoneInfoga اشتغل
    عليه أصلًا)؛ الرقم المش صالح بيتحسب متخطى — مفيش بصمة تتقاس له."""
    with open(numbers_json_path, encoding='utf-8') as f:
        data = json.load(f)
    try:
        with open(report_path, encoding='utf-8') as f:
            report_text = f.read()
    except Exception:
        report_text = ''
    sources_by_num = parse_report_sources(report_text)
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    added, skipped = 0, 0
    for rec in data.get('numbers', []):
        num = rec.get('e164')
        if not rec.get('valid') or not num:
            skipped += 1  # رقم مش صالح — مفيش بصمة عامة تتسجل له
            continue
        old = watch['watched'].get(num) or {}
        watch['watched'][num] = {
            'sources': sources_by_num.get(num, []),
            'checked_at': now,
            'since': old.get('since') or now,
        }
        added += 1
    save_watch(watch_path, watch)
    return added, skipped


def _phoneinfoga_scan(number):
    """التشغيل الحقيقي: phoneinfoga scan على الرقم — نص خام أو None.

    None معناها الجمع فشل (الأداة مش موجودة/علّقت/رجعت فاضي) — الرقم
    بيتحفظ بأساسه القديم ومفيش تنبيه كاذب، زي معالجة leak_track
    لخطأ المصدر بالظبط."""
    try:
        r = subprocess.run(['phoneinfoga', 'scan', '-n', number],
                           capture_output=True, text=True,
                           timeout=SCAN_TIMEOUT)
    except Exception:
        return None
    out = ANSI_RE.sub('', r.stdout or '')
    return out if out.strip() else None


def collect_sources(number, runner=None):
    """مصادر البصمة الحالية لرقم واحد — قائمة، أو None لو الجمع فشل.

    الـ runner قابل للحقن في الاختبارات (نفس نص PhoneInfoga الخام).
    مخرجات فاضية/بيضا بتتعامل كفشل جمع (None) — زي _phoneinfoga_scan."""
    raw = (runner or _phoneinfoga_scan)(number)
    if not raw or not raw.strip():
        return None
    return extract_sources(raw)


def check(watch_path, out_dir, collector=None):
    """إعادة فحص بصمة المتابَعين وكتابة التنبيهات + خط الأساس المحدّث.

    بيرجع إجمالي المصادر الجديدة. ملف alerts.txt بيبقى فاضي لو مفيش
    جديد (الـ workflow بيبعت بس لو الملف فيه محتوى).
    حماية من التنبيهات الكاذبة: لو الجمع فشل، أو رجع صفر مصادر لرقم
    أساسه فيه مصادر (ده شكل فشل جمع مش بصمة فاضية)، الأساس بيضل زي
    ما هو والرقم بيعدي من غير تحديث ولا تنبيه."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for num in sorted(watch['watched']):
        base = set(watch['watched'][num].get('sources') or [])
        current = (collector or collect_sources)(num)
        if current is None:
            continue  # الجمع فشل المرة دي — الأساس زي ما هو
        if not current and base:
            continue  # نتيجة فاضية مريبة لرقم ليه بصمة — منحدّثش الأساس
        current_set = set(current)
        new_sources = sorted(current_set - base)
        if new_sources:
            new_total += len(new_sources)
            alerts.append('👣 بصمة رقمك %s اتغيّرت:' % num)
            alerts.append('الرقم ظهر في مصادر عامة جديدة مكانتش موجودة '
                          'في آخر فحص:')
            for s in new_sources:
                alerts.append('• ' + s)
            alerts.append('دي روابط/مصادر عامة بيقترحها PhoneInfoga '
                          'للبحث عن الرقم — افتحها وشوف إيه اللي ظهر '
                          'جديد، ولو فيه ظهور مش بتاعك أو مش عايزه، '
                          'راجع خصوصية الرقم واطلب الإزالة من المصدر.')
            alerts.append('')
        watch['watched'][num]['sources'] = sorted(current_set)
        watch['watched'][num]['checked_at'] = time.strftime(
            '%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'footprint-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        added, skipped = register(argv[2], argv[3], argv[4])
        print('footprint-track register: %d watched, %d skipped'
              % (added, skipped))
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('footprint-track check: %d new sources' % n)
        return 0
    print('usage: footprint_track.py register <numbers.json> <report.txt> '
          '<watch.json> | check <watch.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
