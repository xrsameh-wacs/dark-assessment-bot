# -*- coding: utf-8 -*-
"""v80.5 — P1: فرض النطاق (Scope Enforcement).

المشكلة من تشغيلة لايف #9: نتائج SecretFinder/Mantra/subjs من
هوستات بره النطاق المعتمد (CDN منصة Salla وcdnjs وucp.dev) بقت
«نتائج» بخطورة عالية وهي أصول أطراف تالتة ما اتفحصتش أصلًا.

الإصلاح: طبقة apply_v805_classification في summarize.py بتصنّف أي
نتيجة هوستها بره النطاق المعتمد (الدومين + المعتمد صراحة في قسم
scope) كـ Out of Scope: حالة مستقلة، CVSS صفر، بره كل عدّات
الخطورة/الحالات، وموثقة بمالك الطرف التالت. ومرشح scope.py
--filter-urls بيمنع الروابط الخارجية من الوصول لأدوات تحليل JS
في الـ workflow أصلًا (دفاع على مستويين).
"""
import importlib.util
import os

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


S = load('summarize_v805_scope', 'scanner/summarize.py')
SC = load('scope_v805', 'scanner/scope.py')
DOM = 'lilikids1.com'

REP = """=== scope ===
SCOPE lilikids1.com | معتمد للفحص | الدومين المعتمد نفسه
SCOPE www.lilikids1.com | مستبعد من الفحص | نطاق فرعي مكتشف لكن مش معتمد صراحة
=== secretfinder ===
SECFIND authorization_api in https://cdn.assets.salla.network/js/ticketing-system.es.js x1
SECFIND authorization_basic in https://lilikids1.com/assets/app.js x1
SECFIND authorization_basic in https://www.lilikids1.com/assets/app.js x1
=== mantra ===
[+] https://ucp.dev/assets/index-abc.js [SYNTHETIC-VALUE]
=== subjs ===
https://cdn.assets.salla.network/js/ticketing-system.es.js
https://lilikids1.com/assets/app.js
=== linkfinder ===
https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js
https://lilikids1.com/assets/app.js
=== nuclei ===
[rdap-domain-expiry] [http] [info] https://rdap.verisign.com/net/v1/domain/lilikids1.com - "Domain expires soon"
"""

fs = S.build_structured('full', DOM, REP)


def find(substr, tool=None):
    return [f for f in fs if substr in (f.get('asset_url') or '')
            and (tool is None or tool in f['tools'])]


# --- 1: نتيجة سر على CDN خارجي = مرجع خارج النطاق ---
oos = find('cdn.assets.salla.network', 'secretfinder')
check('SECFIND على cdn.assets.salla.network: حالة Out of Scope',
      len(oos) == 1 and oos[0]['status'] == 'Out of Scope', oos)
if oos:
    check('مالك الطرف التالت موثق (Salla)',
          'Salla' in oos[0]['scope_owner'], oos[0]['scope_owner'])
    check('CVSS المرجع الخارجي صفر (بره أي عدّ خطورة)',
          oos[0]['cvss'] == 0.0 and oos[0]['severity'] == 'معلوماتية')
    check('نوع المرجع reference مش ثغرة',
          oos[0]['finding_kind'] == 'reference')
    check('قيد المرجع بيقول صراحة: لم يُفحص ولم يدخل العدّ',
          'لم يُفحص' in oos[0]['limitations'])

# --- 2: نفس النمط على أصل داخلي بيبقى نتيجة عادية ---
ins = find('lilikids1.com/assets/app.js', 'secretfinder')
ins = [f for f in ins if f.get('asset_url', '').startswith(
    'https://lilikids1.com/')]
check('SECFIND على الدومين نفسه: بيفضل Potential جوه النطاق',
      len(ins) == 1 and ins[0]['status'] == 'Potential'
      and ins[0]['scope'] == 'in-scope', ins)

# --- 3: نطاق فرعي مكتشف لكن مش معتمد (قسم scope) = خارج النطاق ---
www = [f for f in fs if (f.get('asset_url') or '').startswith(
    'https://www.lilikids1.com/')]
check('www المكتشف وغير المعتمد في قسم scope: Out of Scope',
      len(www) == 1 and www[0]['status'] == 'Out of Scope', www)

# --- 4: Mantra على ucp.dev = خارج النطاق بمالكه ---
mnt = find('ucp.dev', 'mantra')
check('MANTRA على ucp.dev: Out of Scope ومالكه UCP',
      len(mnt) == 1 and mnt[0]['status'] == 'Out of Scope'
      and 'UCP' in mnt[0]['scope_owner'], mnt)

# --- 5: subjs/linkfinder على هوست خارجي = خارج النطاق ---
sj = find('cdn.assets.salla.network', 'subjs')
check('subjs على CDN خارجي: Out of Scope',
      len(sj) == 1 and sj[0]['status'] == 'Out of Scope', sj)
lf = [f for f in fs if 'cdnjs.cloudflare.com' in (f.get('asset_url') or '')]
check('linkfinder على cdnjs: Out of Scope ومالكه Cloudflare',
      len(lf) == 1 and lf[0]['status'] == 'Out of Scope'
      and 'Cloudflare' in lf[0]['scope_owner'], lf)

# --- 6: استثناء RDAP — موضوع النتيجة هو الدومين نفسه ---
rd = [f for f in fs if 'rdap.verisign.com' in (f.get('asset_url') or '')]
check('نتيجة RDAP عن الدومين: بتفضل جوه النطاق (الخدمة مصدر دليل)',
      len(rd) == 1 and rd[0]['scope'] == 'in-scope'
      and rd[0]['status'] != 'Out of Scope', rd)

# --- 7: المراجع الخارجية بره عدّات الخطورة والحالة ---
counts = (len([f for f in fs if f['cvss'] >= 9]),
          len([f for f in fs if 7 <= f['cvss'] < 9]),
          len([f for f in fs if 4 <= f['cvss'] < 7]),
          len([f for f in fs if 0 < f['cvss'] < 4]))
sc = {st: len([f for f in fs if f['status'] == st])
      for st in ('Confirmed', 'Potential', 'Informational',
                 'Blocked / Unverified', 'False Positive',
                 'Out of Scope')}
check('فحص اتساق العدّات: مفيش أخطاء والمراجع بره عدّ الخطورة',
      S.counts_consistency_errors(fs, counts, sc) == []
      and all(f['cvss'] == 0.0 for f in fs
              if f['status'] == 'Out of Scope'),
      (counts, sc))
check('عدّ المراجع الخارجية ظاهر لوحده في status_counts',
      sc['Out of Scope'] >= 4, sc)

# --- 8: مرشح روابط الـ workflow (scope.py --filter-urls) ---
urls = [
    'https://lilikids1.com/assets/app.js',
    'https://cdn.assets.salla.network/js/ticketing-system.es.js',
    'https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js',
    'https://shop.lilikids1.com/x.js',
    'https://lilikids1.com/assets/app.js',
    'not-a-url',
]
kept = SC.filter_urls(urls, DOM, set())
check('filter_urls: الدومين بس بيعدي (الفرعي المكتشف لأ)، وبدون تكرار',
      kept == ['https://lilikids1.com/assets/app.js'], kept)
kept2 = SC.filter_urls(urls, DOM, {'shop.lilikids1.com'})
check('filter_urls: الفرعي المعتمد صراحة بيعدي',
      kept2 == ['https://lilikids1.com/assets/app.js',
                'https://shop.lilikids1.com/x.js'], kept2)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
