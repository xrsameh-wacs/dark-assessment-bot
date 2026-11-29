#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
executive.py — التقرير التنفيذي الشهري (v30).

الاستخدام:
    python3 executive.py build <watch-dir> <out.pdf> <summary.txt>

بيقرا ملفات المتابعة من <watch-dir> (الـ workflow بيجيبهم من برانش
intel-data) وبيبني تقريرًا تنفيذيًا شهريًا PDF بالمصري بلغة بسيطة
لصاحب الأصول: غلاف + ملخص تنفيذي + قسم لكل مجال متابعة + توصيات
الشهر — وبيكتب كمان رسالة ملخص قصيرة (summary.txt) بيبعتها
الـ workflow (monthlyexec.yml) مع الـ PDF للمالك على تيليجرام.

الملفات (أي واحد ممكن يكون غايب = مجاله «مش مفعّل لسه»):
- expiry-watch.json     (تتبّع الانتهاء v19 — شهادات/تسجيلات)
- leak-watch.json       (تتبّع التسريبات v12 — إيميلات واختراقاتها)
- footprint-watch.json  (تتبّع بصمة الأرقام — أرقام ومصادرها)
- lookalike-watch.json  (تتبّع الشبيهات v20 — دومينات واللي بيحل)
- stack-watch.json      (تتبّع ثغرات التقنيات v24 — منتجات وأساسها)
- nightwatch.json       (الحارس الليلي v29 — مفعّل؟ ودوميناته)

قواعد الصدق (نفس قواعد الملخص الأسبوعي v23):
- مفيش أي جلب شبكي هنا إطلاقًا: التقرير انعكاس لآخر حالة معروفة
  في ملفات المتابعة — مش فحص جديد. أيام الانتهاء بتتعاد حسابها
  من التواريخ المخزنة، والأقسام بتتوسم «حسب آخر فحص».
- ملف غايب = قسمه بيقول «مش مفعّل لسه» — مفيش أرقام بتتخترع.
- التوصيات قائمة على قواعد من الحالات الفعلية بس: مفيش توصية
  من غير حالة حقيقية وراها، واسم الدومين/المنتج بيظهر في التوصية.
- مفيش قسم «نشاط فحوصات الشهر»: سجل الشغلانات عايش في قاعدة
  بيانات البوت المحلية على Render ومش متاح لتشغيلة Actions —
  الحد ده مكتوب في التقرير نفسه، مش هنخترع نشاط.
- لو مفيش أي متابعة مفعّلة أصلًا: التقرير بيتبعت برضه كمذكرة
  تنفيذية قصيرة «لسه مفيش متابعات» (نبضة شهرية إن البوت
  والمتابعات شغالين) مع إرشاد التفعيل.
- رسم الـ PDF بيتم بماكينة v11 نفسها (scanner/pdfreport.py:
  fpdf2 + arabic-reshaper + python-bidi والخطوط المدمجة) — لو
  الحزمة مش متاحة الـ PDF بيتخطّى (بيرجع False) ورسالة الملخص
  بتتكتب برضه، فالـ workflow يقدر يبعت الملخص لوحده.
"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import expiry_track  # noqa: E402  (إعادة استخدام days_left)
import leak_track  # noqa: E402  (إعادة استخدام load_watch)
import pdfreport  # noqa: E402  (ماكينة PDF بتاعة v11 — render_pdf)

# قراءة ملفات المتابعة وحساب الأيام: دوال الملفات الأصلية نفسها
# بالحرف (نفس إعادة الاستخدام اللي في digest.py بتاع v23).
load_watch = leak_track.load_watch
days_left = expiry_track.days_left

NEAR_DAYS = 60      # نافذة «الانتهاءات القريبة» في التقرير الشهري
URGENT_DAYS = 30    # عتبة توصية التجديد العاجلة

WATCH_FILES = {'expiry': 'expiry-watch.json',
               'leaks': 'leak-watch.json',
               'footprint': 'footprint-watch.json',
               'lookalike': 'lookalike-watch.json',
               'stack': 'stack-watch.json',
               'nightwatch': 'nightwatch.json'}

MONTHS_AR = ('يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو',
             'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر')

BOT_NAME = 'Dark Assessment — بوت التقييم الأمني'


def month_label(now):
    """«نوفمبر 2026» — اسم الشهر بالعربي + السنة."""
    return '%s %d' % (MONTHS_AR[now.month - 1], now.year)


def read_watch(base_dir, key):
    """قراءة ملف متابعة: غياب الملف = None («مش مفعّل لسه»).

    ملف موجود بس تالف/فاضي: load_watch بترجع أساس فاضي — بيتحسب
    «مفعّل بس مفيش حاجة متابَعة» من غير أرقام متخترعة."""
    path = os.path.join(base_dir, WATCH_FILES[key])
    if not os.path.isfile(path):
        return None
    return load_watch(path)


# ------------------------------------------------------------ التحليل --
def expiry_analysis(watch, now):
    """بنود الانتهاء القريبة من أساس expiry-watch.

    بيرجع {'items': [(أيام, دومين, نوع, تاريخ)] مرتبة بالأقرب,
    'n_domains': عدد الدومينات المتابَعة, 'unknown': عدد البنود
    اللي تاريخها مش معروف}. الأيام بتتعاد حسابها من التاريخ
    المخزن (سالبة = انتهى خلاص)."""
    out = {'items': [], 'n_domains': 0, 'unknown': 0}
    if watch is None:
        return out
    watched = watch.get('watched') or {}
    out['n_domains'] = len(watched)
    for d in sorted(watched):
        entry = watched[d] or {}
        for kind, label in (('cert', 'شهادة'), ('domain', 'تسجيل')):
            info = entry.get(kind) or {}
            dl = days_left(info.get('expires'), now)
            if dl is None:
                out['unknown'] += 1
            elif dl <= NEAR_DAYS:
                out['items'].append((dl, d, label, info.get('expires')))
    out['items'].sort(key=lambda x: (x[0], x[1], x[2]))
    return out


def leaks_analysis(watch):
    """وضع التسريبات: عدد الإيميلات المتابَعة + إجمالي الاختراقات
    المعروفة + تفصيلة كل إيميل (مرتبة بالأكتر اختراقات)."""
    out = {'n_emails': 0, 'total': 0, 'per_email': []}
    if watch is None:
        return out
    watched = watch.get('watched') or {}
    out['n_emails'] = len(watched)
    for email in sorted(watched):
        n = len((watched[email] or {}).get('breaches') or [])
        out['per_email'].append((email, n))
        out['total'] += n
    out['per_email'].sort(key=lambda x: (-x[1], x[0]))
    return out


def footprint_analysis(watch):
    """وضع بصمة الأرقام: عدد الأرقام المتابَعة + إجمالي المصادر
    العلنية المسجلة في خطوط الأساس."""
    out = {'n_numbers': 0, 'total_sources': 0}
    if watch is None:
        return out
    watched = watch.get('watched') or {}
    out['n_numbers'] = len(watched)
    out['total_sources'] = sum(
        len((e or {}).get('sources') or []) for e in watched.values())
    return out


def lookalike_analysis(watch):
    """وضع الدومينات الشبيهة: عدد الدومينات المتابَعة + إجمالي
    الشبيهات اللي بتحل فعليًا + تفصيلة اللي بيحل لكل دومين."""
    out = {'n_domains': 0, 'total_resolving': 0, 'per_domain': []}
    if watch is None:
        return out
    watched = watch.get('watched') or {}
    out['n_domains'] = len(watched)
    for d in sorted(watched):
        res = (watched[d] or {}).get('resolving') or []
        out['per_domain'].append((d, list(res)))
        out['total_resolving'] += len(res)
    return out


def stack_analysis(watch):
    """وضع ثغرات التقنيات: عدد المنتجات المتابَعة + تفصيلة كل
    منتج (اسم/إصدار/عدد الثغرات المستحقة في الأساس/اتزرع؟)."""
    out = {'n_products': 0, 'products': []}
    if watch is None:
        return out
    watched = watch.get('watched') or {}
    out['n_products'] = len(watched)
    for slug in sorted(watched):
        e = watched[slug] or {}
        name = e.get('name') or slug
        if e.get('version'):
            name = '%s %s' % (name, e['version'])
        out['products'].append({'slug': slug, 'name': name,
                                'known': len(e.get('known_ids') or []),
                                'seeded': bool(e.get('seeded'))})
    return out


def nightwatch_analysis(watch):
    """وضع الحارس الليلي: مفعّل؟ + الدومينات المسجلة مرتبة."""
    out = {'enabled': False, 'domains': []}
    if watch is None:
        return out
    out['enabled'] = bool(watch.get('enabled'))
    watched = watch.get('watched') or {}
    if out['enabled']:
        out['domains'] = sorted(watched.keys())
    return out


def analyze(base_dir, now=None):
    """تجميع حالة كل المجالات من ملفات المتابعة في قاموس واحد —
    دي «الحالة» اللي التقرير والتوصيات والملخص بيتبنوا عليها."""
    now = now or datetime.now(timezone.utc)
    watches = {k: read_watch(base_dir, k) for k in WATCH_FILES}
    st = {'now': now,
          'active': {k: watches[k] is not None for k in WATCH_FILES},
          'expiry': expiry_analysis(watches['expiry'], now),
          'leaks': leaks_analysis(watches['leaks']),
          'footprint': footprint_analysis(watches['footprint']),
          'lookalike': lookalike_analysis(watches['lookalike']),
          'stack': stack_analysis(watches['stack']),
          'nightwatch': nightwatch_analysis(watches['nightwatch'])}
    st['tracked_total'] = (
        st['expiry']['n_domains'] + st['leaks']['n_emails']
        + st['footprint']['n_numbers'] + st['lookalike']['n_domains']
        + st['stack']['n_products'] + len(st['nightwatch']['domains']))
    return st


# ------------------------------------------------------------ التوصيات --
def recommendations(st):
    """توصيات الشهر — قواعد من الحالات الفعلية بس، العاجل أولًا.

    بيرجع قائمة نصوص. كل توصية وراها حالة حقيقية من التحليل،
    واسم الدومين/المنتج بيظهر فيها. مفيش أي حالة مستحقة =
    التوصية الهادية الصريحة «مفيش إجراءات عاجلة»."""
    recs = []
    # ١) انتهاءات: منتهي فعلًا، وبعده اللي فاضل عليه ≤ ٣٠ يوم
    for dl, d, label, exp in st['expiry']['items']:
        if dl < 0:
            recs.append('🚨 %s %s انتهت يوم %s — جدّدها فورًا قبل '
                        'أي حاجة تانية، الموقع/الإيميل ممكن يكون '
                        'واقف أو معرّض دلوقتي.' % (label, d, exp))
    for dl, d, label, exp in st['expiry']['items']:
        if 0 <= dl <= URGENT_DAYS:
            recs.append('⏰ جدّد %s %s قبل %s (فاضل %d يوم بس) — '
                        'فعّل التجديد التلقائي عشان متنتهيش على غفلة.'
                        % (label, d, exp, dl))
    if st['expiry']['unknown']:
        recs.append('❔ في %d بند متابَع تاريخ انتهائه مش معروف من '
                    'آخر فحص — شغّل /expiry track تاني على دوميناتك '
                    'عشان التواريخ تتحدث.' % st['expiry']['unknown'])
    # ٢) تسريبات معروفة
    if st['leaks']['total'] > 0:
        worst = st['leaks']['per_email'][0]
        recs.append('🕳️ في %d اختراق معروف على إيميلاتك المتابَعة '
                    '(أكتر إيميل متأثر: %s بـ %d اختراق) — غيّر '
                    'كلمات مرور الحسابات اللي اتسربت وفعّل التحقق '
                    'بخطوتين عليها كلها.' % (st['leaks']['total'],
                                             worst[0], worst[1]))
    # ٣) دومينات شبيهة بتحل فعليًا
    if st['lookalike']['total_resolving'] > 0:
        names = ['%s (شبيه %s)' % (r, d)
                 for d, res in st['lookalike']['per_domain']
                 for r in res]
        recs.append('👀 في %d دومين شبيه بدوميناتك بيحل فعليًا في '
                    'DNS: %s — راجعهم: لو مش بتوعك، نبّه عملاءك '
                    'وخلّيك متابع تنبيهات الشبيهات الأسبوعية.'
                    % (st['lookalike']['total_resolving'],
                       '، '.join(names)))
    # ٤) منتجات أساسها لسه متزرعش
    unseeded = [p['name'] for p in st['stack']['products']
                if not p['seeded']]
    if unseeded:
        recs.append('🛡️ منتجات لسه خط أساس ثغراتها متزرعش (%s) — '
                    'أول فحص يومي ناجح هيزرعه بصمت، ولو استمرت '
                    'كده راجع /stack.' % '، '.join(unseeded))
    # ٥) الحارس الليلي موقوف
    if not st['nightwatch']['enabled']:
        recs.append('🌙 الحارس الليلي مش مفعّل — فعّله من '
                    '/nightwatch عشان دوميناتك المعتمدة تتفحص '
                    'شامل تلقائيًا كل أسبوع وانت مشغول.')
    if not recs:
        recs.append('🌿 مفيش إجراءات عاجلة الشهر ده — المتابعات '
                    'شغالة ومفيش انتهاءات قريبة ولا تسريبات ولا '
                    'شبيهات بتحل. كمّل على نفس الوضع.')
    return recs


def most_urgent(st):
    """أهم بند واحد مستعجل (نص أو None): منتهي > أقرب انتهاء >
    تسريبات > شبيهات بتحل."""
    items = st['expiry']['items']
    if items:
        dl, d, label, exp = items[0]
        if dl < 0:
            return '%s %s انتهت يوم %s' % (label, d, exp)
        return '%s %s بتنتهي يوم %s (فاضل %d يوم)' % (label, d, exp, dl)
    if st['leaks']['total'] > 0:
        return '%d اختراق معروف على إيميلاتك المتابَعة' % st['leaks']['total']
    if st['lookalike']['total_resolving'] > 0:
        return '%d دومين شبيه بيحل فعليًا' % st['lookalike']['total_resolving']
    return None


def summary_lines(st):
    """سطور «الملخص التنفيذي»: ٥ لـ ٨ سطور بلغة بسيطة."""
    lines = []
    if st['tracked_total'] == 0:
        lines.append('لسه مفيش أي متابعات مفعّلة، فمفيش وضع أمني '
                     'يتلخص الشهر ده — التفعيل بياخد دقيقة من '
                     'الأوامر اللي تحت.')
        lines.append('المتابعات المتاحة: انتهاء الشهادات '
                     'والدومينات، التسريبات، بصمة الأرقام، '
                     'الدومينات الشبيهة، ثغرات تقنياتك، والحارس '
                     'الليلي للفحص الأسبوعي التلقائي.')
        return lines
    n_areas = sum(1 for v in st['active'].values() if v)
    lines.append('بتتابع دلوقتي %d عنصر في %d مجال حماية (من ٦ '
                 'متاحين) — التقرير ده بيلخص آخر حالة معروفة '
                 'ليهم، مش فحص جديد.'
                 % (st['tracked_total'], n_areas))
    urg = most_urgent(st)
    if urg:
        lines.append('أهم حاجة مستعجلة الشهر ده: %s.' % urg)
    else:
        lines.append('مفيش حاجة مستعجلة الشهر ده: مفيش انتهاءات '
                     'قريبة ولا تسريبات معروفة ولا شبيهات بتحل.')
    e = st['expiry']
    if st['active']['expiry']:
        lines.append('الانتهاءات: %d دومين متابَع، %d بند بينتهي '
                     'في الـ%d يوم الجايين أو انتهى.'
                     % (e['n_domains'], len(e['items']), NEAR_DAYS))
    lk = st['leaks']
    if st['active']['leaks']:
        lines.append('التسريبات: %d إيميل متابَع، معروف عنهم %d '
                     'اختراق لحد آخر فحص.'
                     % (lk['n_emails'], lk['total']))
    la = st['lookalike']
    if st['active']['lookalike']:
        lines.append('الدومينات الشبيهة: %d دومين متابَع، %d '
                     'شبيه بيحل فعليًا.'
                     % (la['n_domains'], la['total_resolving']))
    nw = st['nightwatch']
    lines.append('الحارس الليلي: %s.'
                 % (('مفعّل على %d دومين — فحص شامل أسبوعي تلقائي'
                     % len(nw['domains'])) if nw['enabled']
                    else 'مش مفعّل'))
    return lines[:8]


# ------------------------------------------------------------- الصياغة --
def _expiry_day_text(dl, exp):
    if dl < 0:
        return 'انتهت يوم %s (من %d يوم)' % (exp, -dl)
    if dl == 0:
        return 'بتنتهي النهاردة (%s)' % exp
    return 'بتنتهي يوم %s — فاضل %d يوم' % (exp, dl)


def build_blocks(st):
    """كتل الـ PDF بنفس أنواع كتل pdfreport.py بتاعة v11."""
    now = st['now']
    blocks = [
        {'kind': 'banner', 'text': 'التقرير التنفيذي الشهري'},
        {'kind': 'cover', 'text': BOT_NAME},
        {'kind': 'cover', 'text': 'الشهر: %s' % month_label(now)},
        {'kind': 'cover', 'text': 'تاريخ الإصدار: %s'
         % now.strftime('%Y-%m-%d')},
        {'kind': 'space', 'h': 2},
        {'kind': 'box_title', 'text': 'الملخص التنفيذي'},
    ]
    for ln in summary_lines(st):
        blocks.append({'kind': 'box_line', 'text': '• ' + ln})
    urg = most_urgent(st)
    if st['tracked_total']:
        blocks.append({'kind': 'box_bold', 'text':
                       'الأهم الشهر ده: %s' % urg if urg else
                       'الأهم الشهر ده: مفيش حاجة مستعجلة 🌿'})
    blocks.append({'kind': 'space', 'h': 3})

    if st['tracked_total'] == 0:
        blocks.append({'kind': 'section', 'text': 'لسه مفيش متابعات'})
        blocks.append({'kind': 'para', 'text':
                       'مفيش أي متابعة مفعّلة لسه، فالتقرير الشهري '
                       'ده مذكرة تأكيد إن البوت شغال — فعّل اللي '
                       'يهمك وهيبدأ يظهر هنا كل شهر:'})
        for ln in ('• ⏰ انتهاء الشهادات والدومينات: /expiry track '
                   'على دوميناتك المعتمدة',
                   '• 🕳️ تتبّع التسريبات: من «تسريباتي» — «تأكيد '
                   '+ تتبّع»',
                   '• 📱 تتبّع بصمة الأرقام: من «فحص أرقامي» — '
                   '«تأكيد + تتبّع البصمة»',
                   '• 👀 تتبّع الدومينات الشبيهة: /lookalike track',
                   '• 🛡️ تتبّع ثغرات تقنياتك: /stack — «تأكيد + '
                   'تتبّع الثغرات»',
                   '• 🌙 الحارس الليلي: /nightwatch'):
            blocks.append({'kind': 'line', 'text': ln})
        blocks.append({'kind': 'space', 'h': 3})
        blocks.append({'kind': 'para', 'text': _limit_text()})
        return blocks

    # ⏰ الانتهاءات
    blocks.append({'kind': 'section',
                   'text': '⏰ انتهاء الشهادات والدومينات'})
    if not st['active']['expiry']:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّلة لسه — فعّلها بـ /expiry track '
                       'على دوميناتك المعتمدة.'})
    else:
        e = st['expiry']
        blocks.append({'kind': 'line', 'text':
                       '%d دومين متابَع (حسب آخر فحص — التواريخ '
                       'من آخر دورة متابعة، مش فحص جديد).'
                       % e['n_domains']})
        if e['items']:
            blocks.append({'kind': 'line', 'text':
                           'الأقرب للانتهاء (لحد %d يوم):' % NEAR_DAYS})
            for dl, d, label, exp in e['items']:
                blocks.append({'kind': 'line', 'text':
                               '• %s %s: %s'
                               % (label, d, _expiry_day_text(dl, exp))})
        else:
            blocks.append({'kind': 'line', 'text':
                           '• مفيش شهادات أو تسجيلات بتنتهي في '
                           'الـ%d يوم الجايين.' % NEAR_DAYS})
        if e['unknown']:
            blocks.append({'kind': 'line', 'text':
                           '• تنبيه: %d بند تاريخ انتهائه مش '
                           'معروف من آخر فحص.' % e['unknown']})

    # 🕳️ التسريبات
    blocks.append({'kind': 'section', 'text': '🕳️ وضع التسريبات'})
    if not st['active']['leaks']:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّلة لسه — فعّلها من «تسريباتي» '
                       'بزرار «تأكيد + تتبّع».'})
    else:
        lk = st['leaks']
        blocks.append({'kind': 'line', 'text':
                       '%d إيميل متابَع — معروف عنهم %d اختراق '
                       'لحد آخر فحص.' % (lk['n_emails'], lk['total'])})
        for email, n in lk['per_email']:
            blocks.append({'kind': 'line', 'text':
                           '• %s: %d اختراق معروف' % (email, n)})

    # 📱 بصمة الأرقام
    blocks.append({'kind': 'section', 'text': '📱 بصمة الأرقام'})
    if not st['active']['footprint']:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّلة لسه — فعّلها من «فحص أرقامي» '
                       'بزرار «تأكيد + تتبّع البصمة».'})
    else:
        fp = st['footprint']
        blocks.append({'kind': 'line', 'text':
                       '%d رقم متابَع — %d مصدر علني مسجل في '
                       'خطوط أساسهم.' % (fp['n_numbers'],
                                          fp['total_sources'])})

    # 👀 الدومينات الشبيهة
    blocks.append({'kind': 'section', 'text': '👀 الدومينات الشبيهة'})
    if not st['active']['lookalike']:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّلة لسه — فعّلها بـ /lookalike '
                       'track على دوميناتك المعتمدة.'})
    else:
        la = st['lookalike']
        blocks.append({'kind': 'line', 'text':
                       '%d دومين متابَع — %d دومين شبيه بيحل '
                       'فعليًا في خطوط الأساس الحالية.'
                       % (la['n_domains'], la['total_resolving'])})
        for d, res in la['per_domain']:
            if res:
                blocks.append({'kind': 'line', 'text':
                               '• شبيهات %s اللي بتحل: %s'
                               % (d, '، '.join(res))})

    # 🛡️ ثغرات التقنيات
    blocks.append({'kind': 'section',
                   'text': '🛡️ ثغرات تقنياتك المتابَعة'})
    if not st['active']['stack']:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّلة لسه — فعّلها بـ /stack — '
                       '«تأكيد + تتبّع الثغرات».'})
    else:
        sk = st['stack']
        blocks.append({'kind': 'line', 'text':
                       '%d منتج متابَع على NVD يوميًا.'
                       % sk['n_products']})
        for p in sk['products']:
            blocks.append({'kind': 'line', 'text':
                           '• %s: %d ثغرة مستحقة معروفة في خط '
                           'الأساس%s'
                           % (p['name'], p['known'],
                              '' if p['seeded'] else
                              ' (الأساس لسه متزرعش)')})

    # 🌙 الحارس الليلي
    blocks.append({'kind': 'section', 'text': '🌙 الحارس الليلي'})
    nw = st['nightwatch']
    if nw['enabled']:
        blocks.append({'kind': 'line', 'text':
                       'مفعّل — فحص شامل تلقائي كل أسبوع لـ %d '
                       'دومين:' % len(nw['domains'])})
        for d in nw['domains']:
            blocks.append({'kind': 'line', 'text': '• %s' % d})
    else:
        blocks.append({'kind': 'line', 'text':
                       'مش مفعّل — فعّله من /nightwatch عشان '
                       'دوميناتك المعتمدة تتفحص شامل أسبوعيًا '
                       'تلقائيًا.'})

    # 🎯 توصيات الشهر
    blocks.append({'kind': 'section', 'text': '🎯 توصيات الشهر'})
    for rec in recommendations(st):
        blocks.append({'kind': 'para', 'text': '• ' + rec})
    blocks.append({'kind': 'space', 'h': 3})
    blocks.append({'kind': 'para', 'text': _limit_text()})
    return blocks


def _limit_text():
    return ('ملحوظة صادقة: التقرير ده بيتجمع من آخر حالة معروفة '
            'في ملفات المتابعات المجدولة على فرع intel-data — '
            'مش فحص جديد. ومفيهوش قسم «نشاط فحوصات الشهر»: سجل '
            'الشغلانات عايش في قاعدة بيانات البوت المحلية على '
            'Render ومش متاح لتشغيلات GitHub Actions، فمش '
            'هنخترع نشاط مش قدامنا.')


def summary_message(st):
    """رسالة تيليجرام القصيرة اللي بتوصل مع الـ PDF."""
    head = '📊 تقريرك التنفيذي الشهري — %s' % month_label(st['now'])
    if st['tracked_total'] == 0:
        return (head + '\n\nلسه مفيش متابعات مفعّلة — التقرير '
                'المرفق مذكرة تنفيذية قصيرة فيها إرشاد تفعيل كل '
                'متابعة. فعّل اللي يهمك وهيبدأ يظهر في تقرير '
                'الشهر الجاي.')
    urg = most_urgent(st)
    lines = [head, '']
    lines.append('بتتابع %d عنصر في مجالات الحماية.'
                 % st['tracked_total'])
    lines.append('الأهم الشهر ده: %s'
                 % (urg if urg else 'مفيش حاجة مستعجلة 🌿'))
    lines.append('التفاصيل والتوصيات في الـ PDF المرفق.')
    return '\n'.join(lines)


def build_report(base_dir, out_pdf, now=None):
    """بناء التقرير: بيرجع (اتكتب PDF؟, نص رسالة الملخص, الحالة).

    رسالة الملخص بتتبنى دايمًا — حتى لو رسم الـ PDF اتخطّى
    (حزمة PDF مش متاحة) الملخص بيرجع عشان الـ workflow يبعته."""
    st = analyze(base_dir, now=now)
    ok = pdfreport.render_pdf(build_blocks(st), out_pdf)
    return ok, summary_message(st), st


def main(argv):
    if len(argv) == 5 and argv[1] == 'build':
        ok, msg, st = build_report(argv[2], argv[3])
        with open(argv[4], 'w', encoding='utf-8') as f:
            f.write(msg)
        print('executive build: pdf=%s tracked=%d recs=%d'
              % ('written' if ok else 'skipped', st['tracked_total'],
                 len(recommendations(st))))
        return 0
    print('usage: executive.py build <watch-dir> <out.pdf> '
          '<summary.txt>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
