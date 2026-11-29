#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lookalike_track.py — تتبّع الدومينات الشبيهة (v20، الجزء المجدول).

الاستخدام:
    python3 lookalike_track.py register <lookalike.json> <lookalike-watch.json>
    python3 lookalike_track.py check    <lookalike-watch.json> <out-dir>

- register: بيستدعى من وظيفة lookalike في scan.yml لما المالك يختار
  «تأكيد + تتبّع الشبيهات»: بيحفظ خط الأساس (أسماء الدومينات
  الشبيهة اللي بتحل فعليًا لكل دومين متابَع) في ملف المتابعة
  lookalike-watch.json اللي عايش على برانش intel-data (نفس نمط
  leak-watch.json / expiry-watch.json — قراءة/كتابة الملف بدوال
  leak_track نفسها).
- check: بيستدعى من workflow مجدول أسبوعي (lookalike-watch.yml):
  بيعيد توليد وحلّ متغيرات كل دومين متابَع، وبيكتب out/alerts.txt
  بالدومينات الشبيهة اللي بدأت تحل جديد بس (مكانتش في خط الأساس)
  و out/lookalike-watch.json بخط الأساس المحدّث — والـ workflow
  بيبعت التنبيه وبيحفظ الملف الجديد. مفيش جديد = ملف تنبيهات
  فاضي = صمت (مفيش إزعاج).

حراس ضد التنبيهات الكاذبة (نفس فلسفة footprint_track):
- دومين فحصه فشل أو أخطاء DNS فيه كتيرة (>10% من متغيراته): خط
  أساسه بيفضل زي ما هو ومفيش تنبيه عنه الدورة دي.
- متغير حالته مش محسومة (خطأ DNS) وكان في خط الأساس: بيفضل في
  الأساس — الخطأ المؤقت مش «اختفاء»، ولما يتحسم بيتحسب عادي.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)
import lookalike_check  # noqa: E402

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — expiry_track.py / footprint_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_ERROR_RATIO = 0.10  # أخطاء DNS فوق النسبة دي = فحص الدومين مش موثوق


def register(lookalike_json_path, watch_path):
    """دمج نتائج lookalike.json في خط أساس المتابعة.

    بيرجع (عدد الدومينات المسجلة, إجمالي الشبيهات اللي بتحل)."""
    with open(lookalike_json_path, encoding='utf-8') as f:
        data = json.load(f)
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    added, total_resolving = 0, 0
    for rec in data.get('domains', []):
        d = rec.get('domain')
        if not d:
            continue
        names = sorted({v['domain'] for v in rec.get('resolving', [])
                        if v.get('domain')})
        old = watch['watched'].get(d) or {}
        watch['watched'][d] = {'resolving': names,
                               'since': old.get('since') or now,
                               'updated': now}
        added += 1
        total_resolving += len(names)
    save_watch(watch_path, watch)
    return added, total_resolving


def check(watch_path, out_dir, checker=None):
    """إعادة فحص المتابَعين وكتابة التنبيهات + خط الأساس المحدّث.

    checker بديل للاختبارات: دالة (domain) → سجل check_domain.
    بيرجع عدد الدومينات الشبيهة الجديدة اللي بدأت تحل. ملف
    alerts.txt بيبقى فاضي لو مفيش جديد (الـ workflow بيبعت بس لو
    الملف فيه محتوى)."""
    checker = checker or lookalike_check.check_domain
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for d in sorted(watch['watched']):
        entry = watch['watched'][d]
        rec = checker(d)
        total = rec.get('variants_total', 0) if rec else 0
        errors = rec.get('errors', 0) if rec else 0
        if not rec or total == 0 or errors > max(5, total * MAX_ERROR_RATIO):
            continue  # الفحص فشل/مش موثوق — الأساس زي ما هو، من غير تنبيه
        base = set(entry.get('resolving') or [])
        unknown = set(rec.get('error_domains') or [])
        cur = {v['domain']: v for v in rec.get('resolving', [])
               if v.get('domain')}
        new_names = sorted(set(cur) - base)
        if new_names:
            new_total += len(new_names)
            alerts.append('🚨 دومينات شبيهة جديدة بدأت تحل — شبيهة بـ %s:' % d)
            for name in new_names:
                v = cur[name]
                line = '• %s (%s)' % (
                    lookalike_check._display(v),
                    lookalike_check.fuzzer_ar(v.get('fuzzer')))
                if v.get('a'):
                    line += ' — A: %s' % v['a'][0]
                if v.get('mx'):
                    line += ' — MX: %s' % v['mx'][0]['host']
                alerts.append(line)
            alerts.append('تصرّف: افتح الدومين من متصفح آمن (من غير ما '
                          'تدخل أي بيانات) وشوف بيقلّد موقعك ولا لأ — '
                          'ولو بيقلّده فعلاً، بلّغ مسجّل الدومين ومزوّد '
                          'الاستضافة عنه كتصيّد/انتحال علامة، وفكّر في '
                          'تسجيل النسخ الأخطر منه بنفسك قبل ما تتاخد.')
            alerts.append('')
        # الأساس الجديد: الحالي المؤكد + اللي كان في الأساس وحالته
        # الدورة دي مش محسومة (خطأ DNS) — الخطأ المؤقت مش اختفاء.
        entry['resolving'] = sorted(set(cur) | (base & unknown))
        entry['updated'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'lookalike-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 4 and argv[1] == 'register':
        added, total = register(argv[2], argv[3])
        print('lookalike-track register: %d domains watched, '
              '%d resolving baselined' % (added, total))
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('lookalike-track check: %d new resolving lookalikes' % n)
        return 0
    print('usage: lookalike_track.py register <lookalike.json> <watch.json> | '
          'check <watch.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
