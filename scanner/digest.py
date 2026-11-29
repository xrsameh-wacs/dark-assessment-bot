#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
digest.py — الملخص الأسبوعي (v23).

الاستخدام:
    python3 digest.py compose <watch-dir> <out.txt>

بيقرا ملفات المتابعة الأربعة من <watch-dir> (الـ workflow بيجيبهم
من برانش intel-data) وبيكتب ملف نصي واحد = رسالة ملخص أسبوعي
واحدة بالمصري، والـ workflow (digest.yml) بيبعتها للمالك على
تيليجرام. الملخص انعكاس لآخر حالة معروفة في ملفات المتابعة —
مش فحص جديد: مفيش أي جلب شبكي هنا إطلاقًا.

الملفات (أي واحد ممكن يكون غايب = ميزته «مش مفعّلة لسه»):
- leak-watch.json       (تتبّع التسريبات v12 — إيميلات واختراقاتها)
- footprint-watch.json  (تتبّع بصمة الأرقام — أرقام ومصادرها)
- expiry-watch.json     (تتبّع الانتهاء v19 — شهادات/تسجيلات وتواريخ)
- lookalike-watch.json  (تتبّع الشبيهات v20 — دومينات واللي بيحل منها)

قواعد الصدق:
- ملف غايب = القسم بيقول «مش مفعّلة لسه» — مفيش أرقام بتتخترع.
- أيام الانتهاء بتتعاد حسابها من التواريخ المخزنة نفسها، والقسم
  بيتوسم «حسب آخر فحص» لأن التاريخ المخزن ممكن يكون من آخر دورة
  متابعة فاتت.
- مفيش قسم «نشاط فحوصات الأسبوع»: سجل الشغلانات عايش في حالة
  البوت المحلية على Render ومش متاح لتشغيلة Actions — مش هنخترعه.
- لو مفيش أي متابعة مفعّلة أصلًا: نسخة هادية قصيرة بتقول إن كل
  حاجة هادية وبتدلّ المالك على تفعيل المتابعات — والملخص بيتبعت
  برضه (نبضة أسبوعية إن البوت والمتابعات شغالين).
"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import expiry_track  # noqa: E402  (إعادة استخدام days_left)
import leak_track  # noqa: E402  (إعادة استخدام load_watch)

# قراءة ملفات المتابعة: دالة leak_track نفسها بالحرف (نفس إعادة
# الاستخدام اللي في expiry_track / footprint_track / lookalike_track).
load_watch = leak_track.load_watch
days_left = expiry_track.days_left

NEAR_DAYS = 45  # نافذة «الأقرب للانتهاء» في الملخص

WATCH_FILES = {'leaks': 'leak-watch.json',
               'footprint': 'footprint-watch.json',
               'expiry': 'expiry-watch.json',
               'lookalike': 'lookalike-watch.json'}


def read_watch(base_dir, key):
    """قراءة ملف متابعة: غياب الملف = None («مش مفعّلة لسه»).

    ملف موجود بس تالف/فاضي: load_watch بترجع أساس فاضي — بيتحسب
    «مفعّلة بس مفيش حاجة متابَعة» من غير أرقام متخترعة."""
    path = os.path.join(base_dir, WATCH_FILES[key])
    if not os.path.isfile(path):
        return None
    return load_watch(path)


def expiry_items(watch, now):
    """بنود الانتهاء القريبة من أساس expiry-watch.

    بيرجع (بنود مرتبة بالأقرب, عدد الدومينات المتابَعة, عدد البنود
    اللي تاريخها مش معروف). البند: (أيام, دومين, نوع, تاريخ) —
    الأيام بتتعاد حسابها من التاريخ المخزن (ممكن تكون سالبة =
    انتهى خلاص)."""
    if watch is None:
        return [], 0, 0
    watched = watch.get('watched') or {}
    items, unknown = [], 0
    for d in sorted(watched):
        entry = watched[d] or {}
        for kind, label in (('cert', 'شهادة'), ('domain', 'تسجيل')):
            info = entry.get(kind) or {}
            dl = days_left(info.get('expires'), now)
            if dl is None:
                unknown += 1
            elif dl <= NEAR_DAYS:
                items.append((dl, d, label, info.get('expires')))
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    return items, len(watched), unknown


def _expiry_lines(watch, now):
    if watch is None:
        return ['⏰ الانتهاءات: مش مفعّلة لسه — فعّلها بـ /expiry track '
                'على دوميناتك المعتمدة.']
    items, n_dom, unknown = expiry_items(watch, now)
    lines = ['⏰ الأقرب للانتهاء (حسب آخر فحص — الملخص بيجمّع آخر '
             'حالة معروفة، مش فحص جديد):']
    if items:
        for dl, d, label, exp in items:
            if dl < 0:
                lines.append('• %s %s: انتهت يوم %s (من %d يوم)'
                             % (label, d, exp, -dl))
            elif dl == 0:
                lines.append('• %s %s: بتنتهي النهاردة (%s)'
                             % (label, d, exp))
            else:
                lines.append('• %s %s: بتنتهي يوم %s — فاضل %d يوم'
                             % (label, d, exp, dl))
    else:
        lines.append('• مفيش شهادات أو تسجيلات بتنتهي في الـ%d يوم '
                     'الجايين (من %d دومين متابَع).'
                     % (NEAR_DAYS, n_dom))
    if unknown:
        lines.append('• تنبيه: في %d بند متابَع تاريخ انتهائه مش '
                     'معروف من آخر فحص.' % unknown)
    return lines


def _leaks_lines(watch):
    if watch is None:
        return ['🕳️ التسريبات: مش مفعّلة لسه — فعّلها من «تسريباتي» '
                'بزرار «تأكيد + تتبّع».']
    watched = watch.get('watched') or {}
    total = sum(len((e or {}).get('breaches') or [])
                for e in watched.values())
    return ['🕳️ التسريبات: بتتابع %d إيميل — معروف عنهم %d اختراق '
            'لحد آخر فحص.' % (len(watched), total)]


def _footprint_lines(watch):
    if watch is None:
        return ['📱 بصمة الأرقام: مش مفعّلة لسه — فعّلها من «فحص '
                'أرقامي» بزرار «تأكيد + تتبّع البصمة».']
    watched = watch.get('watched') or {}
    return ['📱 بصمة الأرقام: بتتابع %d رقم.' % len(watched)]


def _lookalike_lines(watch):
    if watch is None:
        return ['👀 الدومينات الشبيهة: مش مفعّلة لسه — فعّلها بـ '
                '/lookalike track على دوميناتك المعتمدة.']
    watched = watch.get('watched') or {}
    total = sum(len((e or {}).get('resolving') or [])
                for e in watched.values())
    return ['👀 الدومينات الشبيهة: بتتابع %d دومين — في %d دومين '
            'شبيه بيحل فعليًا في خط الأساس الحالي.'
            % (len(watched), total)]


def compose_digest(base_dir, now=None):
    """تكوين رسالة الملخص. بيرجع (النص, هادي؟).

    «هادي» = مفيش أي متابعة مفعّلة بأي عنصر — النسخة القصيرة
    بتتبعت برضه (نبضة أسبوعية) بس من غير أقسام فاضية مضللة."""
    now = now or datetime.now(timezone.utc)
    watches = {k: read_watch(base_dir, k) for k in WATCH_FILES}
    tracked = sum(len((w or {}).get('watched') or {})
                  for w in watches.values())
    date_s = now.strftime('%Y-%m-%d')
    if tracked == 0:
        return ('🗞️ ملخصك الأسبوعي — %s\n\n'
                '🌿 كل حاجة هادية: مفيش أي متابعات مفعّلة لسه، فمفيش '
                'حاجة تتبلغ عنها الأسبوع ده.\n\n'
                'فعّل اللي يهمك وهيبدأ يظهر هنا كل جمعة:\n'
                '• 🕳️ تتبّع التسريبات: من «تسريباتي» — «تأكيد + تتبّع»\n'
                '• 📱 تتبّع بصمة الأرقام: من «فحص أرقامي» — '
                '«تأكيد + تتبّع البصمة»\n'
                '• ⏰ تتبّع الانتهاء: /expiry track على دوميناتك '
                'المعتمدة\n'
                '• 👀 تتبّع الدومينات الشبيهة: /lookalike track'
                % date_s), True
    lines = ['🗞️ ملخصك الأسبوعي — %s' % date_s, '']
    lines += _expiry_lines(watches['expiry'], now)
    lines.append('')
    lines += _leaks_lines(watches['leaks'])
    lines += _footprint_lines(watches['footprint'])
    lines += _lookalike_lines(watches['lookalike'])
    lines.append('')
    lines.append('الملخص ده بيتجمع من آخر حالة معروفة في المتابعات '
                 'المجدولة — كل متابعة ليها تنبيهها الفوري لوحدها '
                 'لما يظهر جديد.')
    return '\n'.join(lines), False


def main(argv):
    if len(argv) == 4 and argv[1] == 'compose':
        text, quiet = compose_digest(argv[2])
        with open(argv[3], 'w', encoding='utf-8') as f:
            f.write(text)
        print('digest compose: %s version, %d chars'
              % ('quiet' if quiet else 'full', len(text)))
        return 0
    print('usage: digest.py compose <watch-dir> <out.txt>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
