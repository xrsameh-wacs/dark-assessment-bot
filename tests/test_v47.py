#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v47 — «ذكاء قابلية الاستغلال» (KEV + EPSS).

التصميم (التفاصيل في TESTS-V47.md):
- scanner/kev_epss.py: جلب قائمة CISA KEV الرسمية ودرجات
  EPSS من FIRST.org (مجاني من غير مفتاح)، كاش ملف 24 ساعة،
  وإثراء النتائج الموحدة في summarize (وسم + ترتيب المستغلة
  فعليًا أولًا + حقول kev/epss في findings.json).
- البوت: /cve بيضيف أسطر ذكاء KEV/EPSS لنفس الثغرة.

التشغيل:  python3 tests/test_v47.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name + ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load('kev_epss47', 'scanner/kev_epss.py')

KEV_FEED = {'vulnerabilities': [
    {'cveID': 'CVE-2021-44228', 'dateAdded': '2021-12-10',
     'knownRansomwareCampaignUse': 'Known', 'vendorProject': 'Apache', 'product': 'Log4j2'},
    {'cveID': 'CVE-2019-0708', 'dateAdded': '2021-11-03',
     'knownRansomwareCampaignUse': 'Unknown', 'vendorProject': 'Microsoft', 'product': 'Windows'}]}
EPSS_DATA = {'data': [{'cve': 'CVE-2021-44228', 'epss': '0.97565'},
                      {'cve': 'CVE-2023-12345', 'epss': '0.01234'}]}


def fake_fetch(url):
    if 'known_exploited' in url:
        return KEV_FEED
    if 'api.first.org' in url:
        return EPSS_DATA
    return None


# ---------------------------------------------------------------- الأساسيات --
check('extract_cves بيلقط وينضف التكرار', K.extract_cves('x CVE-2021-44228 y cve-2021-44228 و CVE-2019-0708') == ['CVE-2021-44228', 'CVE-2019-0708'])
kev = K.parse_kev(KEV_FEED)
check('parse_kev بيبني القاموس', set(kev) == {'CVE-2021-44228', 'CVE-2019-0708'} and kev['CVE-2021-44228']['ransomware'] == 'Known')
epss = K.parse_epss(EPSS_DATA)
check('parse_epss بيحول الدرجات لأرقام', epss['CVE-2021-44228'] == 0.97565)
lines = K.intel_lines('CVE-2021-44228', kev, epss)
check('intel_lines للمستغلة: سطر KEV + فدية + شرح', any('مستغلة فعليًا' in l for l in lines) and any('فدية' in l for l in lines) and any('CISA KEV' in l for l in lines))
check('intel_lines فيها سطر EPSS بالشرح', any('EPSS' in l and '0.976' in l for l in lines))
check('intel_lines لثغرة بره القوائم: فاضية', K.intel_lines('CVE-2000-0001', kev, epss) == [])

# -------------------------------------------------------------------- الكاش --
with tempfile.TemporaryDirectory() as td:
    cache = os.path.join(td, 'c.json')
    calls = []

    def counting_fetch(url):
        calls.append(url)
        return fake_fetch(url)

    k1, e1 = K.get_intel(['CVE-2021-44228'], cache_path=cache, fetcher=counting_fetch, ts=1000000)
    check('get_intel أول مرة: جاب KEV وEPSS', 'CVE-2021-44228' in k1 and e1.get('CVE-2021-44228') == 0.97565)
    n_calls = len(calls)
    k2, e2 = K.get_intel(['CVE-2021-44228'], cache_path=cache, fetcher=counting_fetch, ts=1000100)
    check('get_intel تاني مرة جوه TTL: من الكاش من غير شبكة', len(calls) == n_calls and k2 == k1)
    k3, _e3 = K.get_intel(['CVE-2021-44228'], cache_path=cache, fetcher=counting_fetch, ts=1000000 + K.CACHE_TTL + 10)
    check('get_intel بعد انتهاء TTL: بيجدد KEV', len(calls) > n_calls)
    k4, e4 = K.get_intel(['CVE-2021-44228'], cache_path=cache, fetcher=lambda u: None, ts=1000000 + 2 * K.CACHE_TTL + 20)
    check('get_intel والمصدر واقع: تدهور رشيق من غير استثناء', isinstance(k4, dict) and isinstance(e4, dict))

# ------------------------------------------------------------- إثراء النتائج --
with tempfile.TemporaryDirectory() as td:
    cache = os.path.join(td, 'c.json')
    structured = [
        {'id': 'a', 'type': 'x', 'title': 'ثغرة عادية', 'tools': ['nuclei'],
         'target': 'example.com', 'evidence': 'no cve here', 'cvss': 5.0,
         'severity': 'Medium', 'status': 'Potential', 'explainer_id': None},
        {'id': 'b', 'type': 'y', 'title': 'Log4Shell', 'tools': ['nuclei'],
         'target': 'example.com', 'evidence': 'CVE-2021-44228 detected', 'cvss': 10.0,
         'severity': 'Critical', 'status': 'Confirmed', 'explainer_id': None},
        {'id': 'c', 'type': 'z', 'title': 'حاجة تانية', 'tools': ['zap'],
         'target': 'example.com', 'evidence': 'ref CVE-2023-12345', 'cvss': 4.0,
         'severity': 'Medium', 'status': 'Potential', 'explainer_id': None},
    ]
    n = K.enrich_structured(structured, cache_path=cache, fetcher=fake_fetch, ts=1000000)
    check('enrich: عدّ المستغلة فعليًا = 1', n == 1)
    check('enrich: المستغلة بقت أول نتيجة', structured[0]['id'] == 'b' and structured[0]['kev'] is True)
    check('enrich: وسم KEV وEPSS في الدليل (بيوصل التقرير والـ PDF)', 'مستغلة فعليًا' in structured[0]['evidence'] and 'EPSS 0.976' in structured[0]['evidence'])
    check('enrich: نتيجة EPSS بس من غير KEV', structured[2]['kev'] is False and abs(structured[2]['epss'] - 0.01234) < 1e-9)
    check('enrich: نتيجة من غير CVE نضيفة', structured[1]['kev'] is False and structured[1]['epss'] is None)
    plain = [{'id': 'p', 'title': 'x', 'evidence': 'y'}]
    check('enrich من غير أي CVE: صفر ومن غير شبكة', K.enrich_structured(plain, cache_path=cache, fetcher=lambda u: 1 / 0) == 0)

# ------------------------------------------------------ توصيلة summarize --
src = open(os.path.join(ROOT, 'scanner/summarize.py'), encoding='utf-8').read()
check('summarize بيستدعي enrich_structured', 'enrich_structured(structured)' in src)
check('summarize بيعلن عدد المستغلة في مغلف الرسالة', 'مستغلة فعليًا في البرية (CISA KEV)' in src)
check('summarize محاط بـ try (تدهور رشيق)', 'import kev_epss as _kev47' in src)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod47', 'bot/bot.py')
    B._kev47_cache['map'] = {}
    B._kev47_cache['at'] = 0

    def fetch47(url, headers):
        if 'known_exploited' in url:
            return 200, json.dumps(KEV_FEED).encode()
        if 'api.first.org' in url:
            return 200, json.dumps(EPSS_DATA).encode()
        return 404, b''

    lines = B.cve_intel_lines('CVE-2021-44228', fetch=fetch47)
    check('bot /cve: سطر KEV للمستغلة فعليًا', any('CISA KEV' in l for l in lines), lines)
    check('bot /cve: سطر EPSS موجود', any('EPSS' in l for l in lines))
    lines = B.cve_intel_lines('CVE-2000-0001', fetch=fetch47)
    check('bot /cve: ثغرة بره KEV ليها EPSS بس أو فاضي', not any('CISA KEV' in l for l in lines))
    B._kev47_cache['map'] = {}
    B._kev47_cache['at'] = 0
    lines = B.cve_intel_lines('CVE-2021-44228', fetch=lambda u, h: None)
    check('bot /cve: فشل الجلب = مفيش أسطر ومن غير انهيار', lines == [])
    check('HELP بيذكر ذكاء KEV/EPSS في /cve', 'CISA KEV' in B.HELP)

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v47 عدّت')
