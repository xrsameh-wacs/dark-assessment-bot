#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v73 — سطور حالة الأدوات مش نتائج (إصلاح إنذار CORS الكاذب).

المشكلة اللي اتشافت حية (2026-11-30، فحص lilikids1.com):
أداة Corsy فشلت تطلع مخرجات JSON صالحة، فالمحول كتب سطر الحالة
«CORSY مفيش مخرجات JSON صالحة» — والسطر ده طابق شرح
cors-reflection (فيه كلمة corsy) واتختم «مؤكدة» CVSS 6.5،
مع إن الموقع فعليًا (تحقق حي) مش بيعكس أي Origin أصلًا.
الإصلاح بعينات حقيقية من نفس الفحص:
- سطور الحالة («مفيش مخرجات» / «مفيش إعدادات ... مكتشفة»)
  بتتخطى في build_structured لأي أداة.
- سطر Corsy حقيقي بصيغة المحول بيطلع نتيجة مؤكدة زي ما هو.
- classify بتاعة corsy: التأكيد مشروط بصيغة النتيجة الحقيقية
  (ACAO موثق في السطر).

التشغيل:  python3 tests/test_v73.py
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    S = load('summ73', 'scanner/summarize.py')

    # عينة الحادثة الحقيقية بالحرف: أقسام أدوات فشلت/فاضية
    rep_incident = (
        '=== corsy ===\n'
        'CORSY مفيش مخرجات JSON صالحة\n'
        '=== harvester ===\n'
        'HARVEST مفيش مخرجات JSON صالحة\n'
        '=== dnsrecon ===\n'
        'DNSREC مفيش مخرجات JSON صالحة\n'
        '=== cmseek ===\n'
        'CMSEEK مفيش مخرجات JSON صالحة\n')
    st = S.build_structured('full', 'lilikids1.com', rep_incident)
    check('سطور الحالة لا تنتج أي نتائج موحدة', st == [], st)
    check('مفيش نتيجة cors-reflection من سطر حالة',
          not any(f.get('explainer_id') == 'cors-reflection'
                  for f in st))

    # سطر «مفيش إعدادات ... مكتشفة» (فحص عدى نضيف) مش نتيجة برضه
    rep_clean = ('=== corsy ===\n'
                 'CORSY مفيش إعدادات CORS غلط مكتشفة\n')
    st2 = S.build_structured('full', 'example.com', rep_clean)
    check('سطر «مفيش إعدادات غلط مكتشفة» مش نتيجة', st2 == [], st2)

    # سطر Corsy حقيقي بصيغة المحول الموثقة: نتيجة مؤكدة زي ما هي
    rep_real = ('=== corsy ===\n'
                'CORSY [high] origin reflected on '
                'https://example.com (ACAO: https://evil.example, '
                'credentials: true)\n')
    st3 = S.build_structured('full', 'example.com', rep_real)
    check('سطر Corsy الحقيقي بيطلع نتيجة', len(st3) == 1, st3)
    if st3:
        check('النتيجة الحقيقية شرحها cors-reflection',
              st3[0].get('explainer_id') == 'cors-reflection')
        check('النتيجة الحقيقية مؤكدة',
              st3[0].get('status') == 'Confirmed')

    # classify: صيغة غير حقيقية (من غير ACAO موثق) اشتباه بس
    entry = S.match_explainer('CORSY كلام عام عن corsy')
    check('classify: سطر corsy من غير صيغة نتيجة = Potential',
          S.classify('corsy', 'CORSY كلام عام عن corsy', entry)
          == 'Potential')
    check('_is_status_line بيصطاد صيغ الحالة المعروفة',
          S._is_status_line('CORSY مفيش مخرجات JSON صالحة')
          and S._is_status_line('HARVEST مفيش مخرجات JSON صالحة')
          and S._is_status_line('CORSY مفيش إعدادات CORS غلط مكتشفة')
          and not S._is_status_line(
              'CORSY [high] origin reflected on https://x '
              '(ACAO: https://e, credentials: true)'))

    print()
    if FAIL:
        print('FAILED: %d' % len(FAIL))
        sys.exit(1)
    print('ALL GREEN')


if __name__ == '__main__':
    main()
