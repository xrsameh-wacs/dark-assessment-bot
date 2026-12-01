#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_v80_4_final.py — اختبارات إغلاق v80.4 النهائي (مراجعة الإغلاق).

العيب المُصلَح: api_check كان بيعتبر أي رد 200 على مسار اسمه فيه
swagger/openapi «مخطط API مكشوف علنًا» حتى لو جسم الرد صفحة HTML
(catch-all بتاعة SPA أو صفحة حظر) — ادعاء تعرّض من غير دليل مخطط،
بيخالف قاعدة v80.4 (§2: المخطط لازم يتشكّل كمخطط في الجسم نفسه).
الإصلاح: شرط الكشف بقى looks_like_schema(head) بس.

الاختبارات دي بتثبت الاتجاهين: الصفحة الـ HTML على مسارات المخطط
ما بتولّدش أي ادعاء، والمخطط الحقيقي (JSON وYAML) لسه بيتكشف.
"""
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name
          + ((' — ' + str(extra)) if extra and not cond else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = load('api_final', 'scanner/api_check.py')

SPA_PAGE = (b'<!DOCTYPE html><html><head><title>Store</title></head>'
            b'<body><div id="app"></div>'
            b'<script src="/assets/index.js"></script></body></html>')


def fake_get_spa(url):
    # كل مسارات الوثائق بترجع صفحة الـ SPA نفسها بـ 200 (catch-all)
    for p in A.DOC_PATHS:
        if url.endswith(p):
            return 200, 'text/html', len(SPA_PAGE), SPA_PAGE
    return 404, 'text/html', 9, b'not found'


def fake_post_none(url, payload):
    return None, b''


# --- 1: صفحة HTML ‏(catch-all) على /swagger.json و/openapi.json: لا ادعاء
findings, meta = A.run('example.com', fetch=fake_get_spa,
                       post=fake_post_none)
titles = [t for _s, t, _w in findings]
check('صفحة HTML على مسارات المخطط: مفيش «مخطط مكشوف»',
      not any('مخطط API مكشوف' in t for t in titles), titles)
check('صفحة HTML على مسارات المخطط: meta.schema فاضي',
      meta['schema'] is None, meta)
check('صفحة HTML: مفيش نقاط نهاية اتفحصت من مخطط وهمي',
      meta['tested'] == 0, meta)

# --- 2: JSON مش مخطط على /swagger.json: لا ادعاء برضه
PLAIN_JSON = json.dumps({'hello': 'world', 'items': [1, 2]}).encode()


def fake_get_plain(url):
    if url.endswith('/swagger.json'):
        return 200, 'application/json', len(PLAIN_JSON), PLAIN_JSON
    return 404, 'text/html', 9, b'not found'


findings, meta = A.run('example.com', fetch=fake_get_plain,
                       post=fake_post_none)
check('JSON عادي على /swagger.json: مفيش «مخطط مكشوف»',
      not any('مخطط API مكشوف' in t for _s, t, _w in findings)
      and meta['schema'] is None, meta)

# --- 3: كنترول إيجابي — مخطط JSON حقيقي لسه بيتكشف
SCHEMA = json.dumps({'openapi': '3.0.0',
                     'paths': {'/users': {'get': {}}}}).encode()


def fake_get_schema(url):
    if url.endswith('/openapi.json'):
        return 200, 'application/json', len(SCHEMA), SCHEMA
    if url.endswith('/users'):
        return 401, 'application/json', 12, b'{"error":"x"}'
    return 404, 'text/html', 9, b'not found'


findings, meta = A.run('example.com', fetch=fake_get_schema,
                       post=fake_post_none)
check('مخطط JSON حقيقي: بيتكشف وبيتسجل في meta',
      meta['schema'] is not None
      and meta['schema'].endswith('/openapi.json')
      and any('مخطط API مكشوف' in t for _s, t, _w in findings), meta)

# --- 4: كنترول إيجابي — مخطط YAML حقيقي لسه بيتكشف
YAML_SCHEMA = b'openapi: 3.0.0\ninfo:\n  title: t\npaths: {}\n'


def fake_get_yaml(url):
    if url.endswith('/openapi.yaml'):
        return 200, 'application/yaml', len(YAML_SCHEMA), YAML_SCHEMA
    return 404, 'text/html', 9, b'not found'


findings, meta = A.run('example.com', fetch=fake_get_yaml,
                       post=fake_post_none)
check('مخطط YAML حقيقي: بيتكشف',
      meta['schema'] is not None
      and meta['schema'].endswith('/openapi.yaml'), meta)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('ALL PASS — test_v80_4_final')
