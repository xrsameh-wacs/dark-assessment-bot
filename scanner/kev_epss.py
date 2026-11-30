#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kev_epss.py — ذكاء قابلية الاستغلال (v47).

بيغني أي CVE بمعلومتين رسميتين مجانيتين:
- CISA KEV: هل الثغرة دي في قائمة الثغرات المستغلة فعليًا في
  البرية؟ (الخلاصة الرسمية المعروفة من وكالة CISA الأمريكية —
  JSON عام من غير مفتاح). وجودها هناك معناه إن فيه هجمات
  حقيقية موثقة عليها، فهي أولوية قصوى مهما كانت درجتها.
- EPSS (FIRST.org): احتمال استغلال الثغرة في البرية خلال
  الـ 30 يوم الجايين كنسبة (0 لـ 1) — نموذج إحصائي عام
  مجاني من غير مفتاح.

الاستخدام كمكتبة من summarize.py:
    import kev_epss
    kev_epss.enrich_structured(structured)   # بيعدّل القايمة في مكانها

وكأداة: python3 kev_epss.py CVE-2021-44228 [CVE-...]

الكاش: ملف JSON (kev-epss-cache.json في مجلد الشغل افتراضيًا)
فيه رد KEV الكامل مضغوطًا لقاموس + درجات EPSS المطلوبة،
بصلاحية 24 ساعة — الفحوص المتتالية مش بتضرب الشبكة كل مرة.
أي فشل شبكة = تدهور رشيق: مفيش إثراء والفحص بيكمل عادي
(الإثراء معلومة إضافية مش شرط لصحة التقرير).
"""
import json
import os
import re
import sys
import time
import urllib.request

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://api.first.org/data/v1/epss?cve=%s'
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
CACHE_TTL = 24 * 3600
DEFAULT_CACHE = 'kev-epss-cache.json'
UA = {'User-Agent': 'dark-assessment-bot kev/epss enrichment'}

KEV_EXPLAINER = ('⚠️ «مستغلة فعليًا» يعني الثغرة دي في قائمة CISA KEV '
                 'الرسمية: فيه هجمات حقيقية موثقة عليها في البرية — '
                 'دي تتصلح قبل أي حاجة تانية مهما كانت درجتها.')
EPSS_EXPLAINER = ('درجة EPSS هي احتمال استغلال الثغرة في البرية خلال '
                  'الـ 30 يوم الجايين (من نموذج FIRST.org الإحصائي) — '
                  'كل ما الرقم يقرب من 1 الخطر أقرب.')


def now_ts():
    return int(time.time())


def extract_cves(*texts):
    """استخراج كل أرقام CVE من نصوص (عناوين/أدلة) بترتيب الظهور."""
    out = []
    for t in texts:
        for m in CVE_RE.finditer(t or ''):
            c = m.group(0).upper()
            if c not in out:
                out.append(c)
    return out


def fetch_json(url, timeout=30, fetcher=None):
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return None


# -------------------------------------------------------------------- الكاش --
def load_cache(path):
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get('kev'), dict) \
                and isinstance(d.get('epss'), dict):
            return d
    except Exception:
        pass
    return {'fetched_at': 0, 'kev': {}, 'epss': {}}


def save_cache(path, cache):
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(cache, f, ensure_ascii=False, sort_keys=True)
    except Exception:
        pass


def parse_kev(feed):
    """تحويل خلاصة KEV الرسمية لقاموس {CVE: {date_added, ransomware}}."""
    out = {}
    for v in (feed or {}).get('vulnerabilities') or []:
        cid = str(v.get('cveID') or '').upper()
        if cid:
            out[cid] = {
                'date_added': v.get('dateAdded') or '',
                'ransomware': (v.get('knownRansomwareCampaignUse') or ''),
                'product': ('%s %s' % (v.get('vendorProject') or '',
                                        v.get('product') or '')).strip(),
            }
    return out


def parse_epss(data):
    """تحويل رد FIRST EPSS لقاموس {CVE: float}."""
    out = {}
    for row in (data or {}).get('data') or []:
        cid = str(row.get('cve') or '').upper()
        try:
            out[cid] = float(row.get('epss'))
        except Exception:
            pass
    return out


def get_intel(cves, cache_path=DEFAULT_CACHE, fetcher=None, ttl=CACHE_TTL,
              ts=None):
    """جلب ذكاء KEV/EPSS لقائمة CVE — بيرجع (kev_dict, epss_dict).

    KEV بتتجاب كاملة مرة وتتكاش؛ EPSS بتتجاب للي ناقص بس.
    أي فشل = قواميس ناقصة/فاضية من غير استثناء."""
    ts = now_ts() if ts is None else ts
    cache = load_cache(cache_path)
    dirty = False
    if not cache['kev'] or ts - int(cache.get('fetched_at') or 0) > ttl:
        feed = fetch_json(KEV_URL, fetcher=fetcher)
        parsed = parse_kev(feed)
        if parsed:
            cache['kev'] = parsed
            cache['fetched_at'] = ts
            dirty = True
    missing = [c for c in cves if c not in cache['epss']]
    if missing:
        # FIRST بتقبل لحد ~30 رقم في الطلب الواحد بأمان
        for i in range(0, len(missing), 30):
            chunk = missing[i:i + 30]
            data = fetch_json(EPSS_URL % ','.join(chunk), fetcher=fetcher)
            got = parse_epss(data)
            if got:
                cache['epss'].update(got)
                dirty = True
    if dirty:
        save_cache(cache_path, cache)
    return cache['kev'], cache['epss']


def intel_lines(cid, kev, epss):
    """أسطر الشرح بالمصري لثغرة واحدة (فاضية لو مفيش ذكاء متاح)."""
    lines = []
    if cid in kev:
        k = kev[cid]
        line = '⚠️ مستغلة فعليًا — في قائمة CISA KEV من %s' % (k.get('date_added') or '؟')
        if str(k.get('ransomware') or '').lower() == 'known':
            line += '، ومعروفة في حملات فدية'
        lines.append(line + '.')
        lines.append(KEV_EXPLAINER)
    if cid in epss:
        lines.append('📈 EPSS: %.3f — %s' % (epss[cid], EPSS_EXPLAINER))
    return lines


def enrich_structured(structured, cache_path=DEFAULT_CACHE, fetcher=None,
                      ttl=CACHE_TTL, ts=None):
    """إثراء النتائج الموحدة في مكانها وترتيب المستغلة فعليًا أولًا.

    كل نتيجة فيها CVE: بيتحط لها kev (bool) وkev_cves وepss
    (أعلى درجة بين ثغراتها) وسطر الذكاء بيتزق في آخر الدليل
    عشان يظهر في التقرير العربي والـ PDF وصفحات الشرح (كلهم
    بيبنوا من structured)، وfindings.json بيحمل الحقول دي.
    بيرجع عدد النتائج المستغلة فعليًا."""
    all_cves = []
    for f in structured:
        cves = extract_cves(f.get('title'), f.get('evidence'))
        f['_cves'] = cves
        all_cves += [c for c in cves if c not in all_cves]
    if not all_cves:
        for f in structured:
            f.pop('_cves', None)
        return 0
    kev, epss = get_intel(all_cves, cache_path=cache_path,
                          fetcher=fetcher, ttl=ttl, ts=ts)
    kev_count = 0
    for f in structured:
        cves = f.pop('_cves', [])
        hit = [c for c in cves if c in kev]
        f['kev'] = bool(hit)
        f['kev_cves'] = hit
        scores = [epss[c] for c in cves if c in epss]
        f['epss'] = max(scores) if scores else None
        notes = []
        for c in hit:
            notes.append('⚠️ مستغلة فعليًا (CISA KEV): %s' % c)
        if f['epss'] is not None:
            notes.append('EPSS %.3f' % f['epss'])
        if notes:
            f['evidence'] = ('%s | %s' % (f.get('evidence') or '',
                                          ' | '.join(notes)))[:300]
        if hit:
            kev_count += 1
    # المستغلة فعليًا الأول — ترتيب ثابت بيحافظ على ترتيب الباقي
    structured.sort(key=lambda f: 0 if f.get('kev') else 1)
    return kev_count


def main(argv):
    cves = []
    for a in argv[1:]:
        cves += extract_cves(a)
    if not cves:
        print('usage: kev_epss.py CVE-YYYY-NNNN [CVE-...]', file=sys.stderr)
        return 2
    kev, epss = get_intel(cves)
    for c in cves:
        lines = intel_lines(c, kev, epss)
        print('%s: %s' % (c, ' | '.join(lines) if lines else 'لا ذكاء متاح'))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
