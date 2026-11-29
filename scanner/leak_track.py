#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
leak_track.py — تتبّع التسريبات (وضع «تسريباتي» v12، الجزء المجدول).

الاستخدام:
    python3 leak_track.py register <leaks.json> <leak-watch.json>
    python3 leak_track.py check    <leak-watch.json> <out-dir>

- register: بيستدعى من وظيفة leaks في scan.yml لما المالك يختار
  «تأكيد + تتبّع»: بيحفظ خط الأساس (أسماء الاختراقات الحالية لكل
  إيميل) في ملف المتابعة leak-watch.json اللي عايش على برانش
  intel-data (نفس نمط طبقة المنصات — حالة دائمة بره تشغيلات مؤقتة).
  أرقام الهواتف مش بتتسجل: فحص تسريباتها ملوش مصدر مجاني موثّق.
- check: بيستدعى من workflow مجدول أسبوعي (leakwatch.yml): بيعيد
  فحص كل إيميل متابَع، وبيكتب out/alerts.txt بالاختراقات الجديدة بس
  (اللي مكانتش في خط الأساس) و out/leak-watch.json بخط الأساس
  المحدّث — والـ workflow بيبعت التنبيه وبيحفظ الملف الجديد.
  مفيش جديد = ملف تنبيهات فاضي = صمت (مفيش إزعاج).

القاعدة الصارمة بتاعة leaks_check بتسري هنا كمان: أسماء اختراقات
وتواريخ وأنواع بيانات بس — مفيش أي قيم مسرّبة في أي ملف.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leaks_check  # noqa: E402


def load_watch(path):
    """قراءة ملف المتابعة — غيابه أو تلفه = قائمة متابعة فاضية."""
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get('watched'), dict):
            return d
    except Exception:
        pass
    return {'version': 1, 'updated': '', 'watched': {}}


def save_watch(path, data):
    data = dict(data)
    data['version'] = 1
    data['updated'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)


def register(leaks_json_path, watch_path):
    """دمج نتائج leaks.json في خط أساس المتابعة. بيرجع (مسجل, متخطى)."""
    with open(leaks_json_path, encoding='utf-8') as f:
        data = json.load(f)
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    added, skipped = 0, 0
    for rec in data.get('identifiers', []):
        if rec.get('kind') != 'email' or rec.get('status') == 'error':
            skipped += 1  # أرقام (مش مدعومة) أو فحص فاشل — مفيش أساس يتسجل
            continue
        email = rec['id']
        names = sorted({b['name'] for b in rec.get('breaches', []) if b.get('name')})
        old = watch['watched'].get(email) or {}
        watch['watched'][email] = {'breaches': names,
                                   'since': old.get('since') or now,
                                   'updated': now}
        added += 1
    save_watch(watch_path, watch)
    return added, skipped


def check(watch_path, out_dir):
    """إعادة فحص المتابَعين وكتابة التنبيهات + خط الأساس المحدّث.

    بيرجع عدد الاختراقات الجديدة. ملف alerts.txt بيبقى فاضي لو مفيش
    جديد (الـ workflow بيبعت بس لو الملف فيه محتوى)."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for email in sorted(watch['watched']):
        base = set(watch['watched'][email].get('breaches') or [])
        rec = leaks_check.check_email(email)
        if rec['status'] == 'error':
            continue  # المصدر مردش المرة دي — الأساس زي ما هو، من غير تنبيه كاذب
        current = {b['name']: b for b in rec['breaches']}
        new_names = sorted(set(current) - base)
        if new_names:
            new_total += len(new_names)
            alerts.append('🚨 تسريب جديد ظهر فيه إيميلك %s:' % email)
            for n in new_names:
                b = current[n]
                line = '• %s' % n
                if b.get('date'):
                    line += ' (اتكشف %s)' % b['date']
                if b.get('data_types_ar'):
                    line += ' — أنواع البيانات اللي اتسربت: %s' % (
                        '، '.join(b['data_types_ar']))
                alerts.append(line)
            alerts.append('تصرّف: غيّر كلمة مرور الحساب ده فوراً وفعّل '
                          'التحقق بخطوتين، ولو بتستخدم نفس كلمة المرور '
                          'في حتة تانية غيّرها هناك كمان.')
            alerts.append('')
        watch['watched'][email]['breaches'] = sorted(current)
        watch['watched'][email]['updated'] = time.strftime(
            '%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'leak-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 4 and argv[1] == 'register':
        added, skipped = register(argv[2], argv[3])
        print('leak-track register: %d watched, %d skipped' % (added, skipped))
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('leak-track check: %d new breaches' % n)
        return 0
    print('usage: leak_track.py register <leaks.json> <watch.json> | '
          'check <watch.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
