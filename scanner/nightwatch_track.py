#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nightwatch_track.py — تسجيل «الحارس الليلي» (v29): فحص شامل
أسبوعي تلقائي لدومينات المالك المعتمدة.

الاستخدام:
    python3 nightwatch_track.py register <target> <nightwatch.json> <status.txt>
    python3 nightwatch_track.py disable  <nightwatch.json> <status.txt>
    python3 nightwatch_track.py status   <nightwatch.json>

- register: بيستدعى من وظيفة nightwatch في scan.yml لما المالك
  يدوس «📌 تأكيد + تفعيل الحارس» في /nightwatch. الهدف القانوني
  track:<csv> بيحمل دومينات المالك المعتمدة وقت التأكيد (لحد 5 —
  البوت بيقطع عند السقف وبيفصح عن الزيادة). التسجيل بيستبدل
  القائمة المسجلة بالقائمة الجديدة بالكامل (مش دمج): الاعتماد
  وقت التسجيل هو المرجع، فأي إعادة تأكيد بتخلي القائمة مطابقة
  لدومينات المالك المعتمدة الحالية. الحالة بتتحفظ في
  nightwatch.json على برانش intel-data (نفس نمط
  expiry-watch.json — قراءة/كتابة الملف بدوال leak_track نفسها).
- disable: بيستدعى من نفس الوظيفة لما المالك يدوس «⏸️ إيقاف
  الحارس» (الهدف القانوني off:): بيعلّم enabled=False وبيفضّي
  القائمة — المشغّل الأسبوعي بيخرج بصمت بعدها.
- status: بيطبع حالة الملف JSON (تشخيص/اختبارات).

التشغيل الأسبوعي نفسه (الـ check بتاع النمط ده) عايش في
nightwatch_run.py: بيقرا الملف ده وبيبعت طلبات فحص شامل موقّعة
لـ scan.yml بنفس توقيع البوت. الاعتماد بيتفحص هنا وقت التسجيل
بس — حالة الاعتماد نفسها عايشة في قاعدة بيانات البوت على
Render ومش متاحة للمشغّل، فالتحكم العملي هو: قائمة التسجيل
(بتتحدث مع كل تأكيد) + زرار الإيقاف (بيفضّيها فورًا عند تشغيل
الوظيفة).
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — expiry_track.py/footprint_track.py عملوا كده).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_DOMAINS = 5  # سقف الدومينات المسجلة — مكتوب في بطاقة /nightwatch
DOMAIN_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')


def parse_target(target):
    """فك الهدف القانوني بتاع وظيفة nightwatch.

    بيرجع ('register', [دومينات]) لـ track:<csv> من 1 لـ 5
    دومينات سليمة من غير تكرار، أو ('disable', []) لـ off:،
    أو None لأي صيغة تانية (الوظيفة بترفضها قبل ما توصل هنا —
    ده تحقق دفاعي تاني في طبقة الـ scanner)."""
    t = (target or '').strip()
    if t == 'off:':
        return ('disable', [])
    if not t.startswith('track:'):
        return None
    domains = [d.strip() for d in t[len('track:'):].split(',') if d.strip()]
    if not domains or len(domains) > MAX_DOMAINS:
        return None
    if len(set(domains)) != len(domains):
        return None
    if any(not DOMAIN_RE.match(d) for d in domains):
        return None
    return ('register', domains)


def registered(watch):
    """(الحارس مفعّل؟, الدومينات المسجلة مرتبة أبجديًا) من قاموس
    ملف المتابعة. ملف غايب/تالف/من غير مفتاح enabled = موقوف."""
    if not isinstance(watch, dict) or not watch.get('enabled'):
        return False, []
    watched = watch.get('watched')
    if not isinstance(watched, dict):
        return True, []
    return True, sorted(watched.keys())


def register(target, watch_path, status_path):
    """تسجيل/استبدال قائمة الحارس + تفعيله + كتابة حالة اللحظة.

    الاستبدال كامل (مش دمج): القائمة الجديدة هي دومينات المالك
    المعتمدة وقت التأكيد بالحرف. تاريخ since لكل دومين بيتحفظ
    لو كان مسجل قبل كده. بيرجع عدد الدومينات المسجلة."""
    parsed = parse_target(target)
    if not parsed or parsed[0] != 'register':
        raise ValueError('هدف تسجيل غير صالح: %r' % (target,))
    domains = parsed[1]
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = watch.get('watched') or {}
    watch['watched'] = {
        d: {'since': (old.get(d) or {}).get('since') or now, 'updated': now}
        for d in domains}
    watch['enabled'] = True
    save_watch(watch_path, watch)
    lines = ['🌙 الحارس الليلي اتفعّل — فحص شامل تلقائي كل أسبوع '
             '(الأحد حوالي 02:17 UTC) للدومينات دي:']
    lines += ['• %s' % d for d in domains]
    lines.append('')
    lines.append('نتيجة كل فحص أسبوعي هتوصل هنا بنفس تقارير الفحص '
                 'الشامل العادية (رسايل النتائج + التقرير الكامل).')
    lines.append('القائمة دي هي دوميناتك المعتمدة وقت التفعيل — '
                 'اعتماد دومين جديد مش بيضيفه تلقائيًا: فعّل الحارس '
                 'تاني من /nightwatch عشان القائمة تتحدث.')
    lines.append('لإيقاف الحارس: /nightwatch وبعدين «⏸️ إيقاف الحارس».')
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(domains)


def disable(watch_path, status_path):
    """إيقاف الحارس: enabled=False + تفريغ القائمة + حالة مكتوبة.

    التفريغ مقصود: مفيش «قائمة نايمة» ممكن ترجع تشتغل بغلطة —
    إعادة التفعيل بتسجل من جديد من /nightwatch."""
    watch = load_watch(watch_path)
    watch['watched'] = {}
    watch['enabled'] = False
    save_watch(watch_path, watch)
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('🌙 الحارس الليلي اتوقّف — مفيش فحوصات شاملة '
                    'أسبوعية تلقائية هتتشغل.\n'
                    'تقدر تفعّله تاني أي وقت من /nightwatch.')
    return 0


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('nightwatch-track register: %d domains watched' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'disable':
        disable(argv[2], argv[3])
        print('nightwatch-track disable: watch disabled, list cleared')
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        enabled, domains = registered(load_watch(argv[2]))
        print(json.dumps({'enabled': enabled, 'domains': domains},
                         ensure_ascii=False))
        return 0
    print('usage: nightwatch_track.py register <target> <watch.json> '
          '<status.txt> | disable <watch.json> <status.txt> | '
          'status <watch.json>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
