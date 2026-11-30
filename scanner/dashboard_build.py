#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dashboard_build.py — بناء «لوحتي» (v51).

الاستخدام:
    python3 dashboard_build.py build <state-dir> <out-dir>

بيقرا كل ملفات الحالة اللي الـ workflow جابها من برانش
intel-data وبيبني:
- out/dashboard.json: لقطة منظمة (أصول ومتابعات وعدّادات)
- out/dashboard.txt: رسالة ملخص واحدة بالمصري — دي اللي
  بتوصل المالك على تيليجرام من dashboard.yml (أسبوعي +
  عند الطلب من /dashboard).

طبقة بيانات بس: مفيش أي جلب شبكي ولا فحص جديد هنا —
اللوحة انعكاس لآخر حالة معروفة في ملفات المتابعة (نفس
قواعد صدق digest.py بتاعة v23): ملف غايب = قسمه بيقول
«مش مفعّلة لسه»، ومفيش رقم بيتخترع. سجل الفحوصات ونتائج
الاختبار عايشين في حالة البوت المحلية على Render — دول
بييجوا في الجزء الفوري بتاع /dashboard جوه البوت نفسه،
مش من هنا (موثق في نص اللوحة نفسها).
"""
import json
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import expiry_track  # noqa: E402
import leak_track  # noqa: E402

load_watch = leak_track.load_watch
days_left = expiry_track.days_left

# ملفات المتابعة المعروفة: مفتاح → (اسم الملف, عنوان مصري)
WATCH_FILES = {
    'leaks': ('leak-watch.json', '🕳️ تسريباتي'),
    'footprint': ('footprint-watch.json', '👣 بصمة الأرقام'),
    'expiry': ('expiry-watch.json', '⏰ الانتهاءات'),
    'lookalike': ('lookalike-watch.json', '🎭 الدومينات الشبيهة'),
    'stack': ('stack-watch.json', '🛡️ ثغرات تقنياتي'),
    'nightwatch': ('nightwatch.json', '🌙 الحارس الليلي'),
    'namewatch': ('name-watch.json', '🔤 مراقبة اسمي'),
    'impersonate': ('impersonate-watch.json', '🎭 انتحال أسماء المستخدم'),
    'pastewatch': ('paste-watch.json', '📡 رادار اللصقات'),
    'docwatch': ('doc-watch.json', '📄 رادار المستندات'),
    'ransom': ('ransomwatch.json', '💀 رادار الفدية'),
}


def read_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def watch_summary(data):
    """ملخص عام لأي ملف متابعة بنمط watched: عدد المتابَع +
    مجموع عناصر القوائم المعروفة جوه البنود (seen/breaches/...)."""
    watched = (data or {}).get('watched') or {}
    known = 0
    for entry in watched.values():
        if isinstance(entry, dict):
            for v in entry.values():
                if isinstance(v, list):
                    known += len(v)
    return {'active': True, 'items': len(watched), 'known': known,
            'updated': (data or {}).get('updated') or ''}


def build(state_dir):
    """بناء اللوحة من مجلد ملفات الحالة → (قاموس, نص مصري)."""
    now = datetime.now(timezone.utc)
    dash = {'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'asm': None, 'watches': {}, 'expiry_nearest': None}
    lines = ['📊 لوحتي — ملخص وضعك الأمني', '']

    # ---- ASM (v46) ----
    asm = read_json(os.path.join(state_dir, 'asm-state.json'))
    if asm is not None:
        hosts = asm.get('hosts') or {}
        open_hosts = len([h for h in hosts.values() if h.get('ports')])
        dash['asm'] = {'targets': len(asm.get('targets') or []),
                       'hosts': len(hosts), 'hosts_with_services': open_hosts,
                       'updated': asm.get('updated') or ''}
        lines.append('🛰️ سطح الهجوم: %d دومين متابَع، %d مضيف '
                     'معروف، %d منهم بخدمات مفتوحة (آخر لقطة %s)'
                     % (dash['asm']['targets'], dash['asm']['hosts'],
                        open_hosts, dash['asm']['updated'][:10] or '؟'))
    else:
        lines.append('🛰️ سطح الهجوم: «مش مفعّلة لسه» — فعّلها بـ /asm')

    # ---- الانتهاءات: الأقرب ----
    expiry = None
    exp_path = os.path.join(state_dir, 'expiry-watch.json')
    if os.path.isfile(exp_path):
        expiry = load_watch(exp_path)
        nearest = None
        for d, entry in sorted((expiry.get('watched') or {}).items()):
            for kind, label in (('cert', 'شهادة'), ('domain', 'تسجيل')):
                dl = days_left(((entry or {}).get(kind) or {}).get('expires'), now)
                if dl is not None and (nearest is None or dl < nearest[0]):
                    nearest = (dl, d, label)
        if nearest is not None:
            dash['expiry_nearest'] = {'days': nearest[0], 'domain': nearest[1],
                                      'kind': nearest[2]}
    # ---- باقي المتابعات ----
    active = 0
    for key, (fname, label) in WATCH_FILES.items():
        path = os.path.join(state_dir, fname)
        if not os.path.isfile(path):
            dash['watches'][key] = {'active': False, 'items': 0, 'known': 0}
            lines.append('%s: «مش مفعّلة لسه»' % label)
            continue
        data = load_watch(path)
        summ = watch_summary(data)
        dash['watches'][key] = summ
        active += 1
        extra = ''
        if key == 'expiry' and dash['expiry_nearest']:
            n = dash['expiry_nearest']
            extra = ' — الأقرب: %s %s فاضل %d يوم' % (n['kind'], n['domain'], n['days'])
        lines.append('%s: %d متابَع، %d عنصر معروف%s'
                     % (label, summ['items'], summ['known'], extra))
    dash['watches_active'] = active
    lines.append('')
    lines.append('إجمالي: %d متابعة مفعّلة من %d.'
                 % (active, len(WATCH_FILES)))
    lines.append('ملحوظة: اللوحة دي من ملفات المتابعة على '
                 'intel-data (آخر حالة معروفة — مش فحص جديد). '
                 'سجل فحوصاتك ونتائج اختبار الوعي بييجوا في '
                 'رسالة /dashboard الفورية من البوت نفسه.')
    return dash, '\n'.join(lines) + '\n'


def main(argv):
    if len(argv) == 4 and argv[1] == 'build':
        dash, text = build(argv[2])
        os.makedirs(argv[3], exist_ok=True)
        with open(os.path.join(argv[3], 'dashboard.json'), 'w', encoding='utf-8') as f:
            json.dump(dash, f, ensure_ascii=False, indent=1, sort_keys=True)
        with open(os.path.join(argv[3], 'dashboard.txt'), 'w', encoding='utf-8') as f:
            f.write(text)
        print('dashboard built: %d/%d watches active'
              % (dash['watches_active'], len(WATCH_FILES)))
        return 0
    print('usage: dashboard_build.py build <state-dir> <out-dir>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
