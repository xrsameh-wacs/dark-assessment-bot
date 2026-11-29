#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lookalike_check.py — فحص الدومينات الشبيهة (v20، التشغيلة الواحدة).

الاستخدام:
    python3 lookalike_check.py run <domains-csv> <out-dir>

بيعمل إيه (لكل دومين من دومينات المالك المعتمدة):
1. بيولّد المتغيرات الشبيهة بالدومين — الأولوية لمولّد dnstwist
   نفسه (نفس أداة وضع dnstwist الموجود في الفحوص): إما من ملف JSON
   بتاع تشغيلة CLI (dnstwist --format json) لو اتمرر، أو من وحدة
   dnstwist البايثون لو متثبتة (الـ workflow بيثبّتها مثبّتة الإصدار
   dnstwist==20250130 وبيمرر قاموس TLD عشان متغيرات tld-swap تتولّد).
   ولو dnstwist مش متاح خالص، مولّد مدمج بيطبّق نفس عائلات التعديل
   القياسية: حذف/تبديل/قلب/تكرار/شرطة/حروف شبيهة شكليًا/تبديل TLD/
   إدخال نقطة (subdomain) — والتقرير بيقول أنهي مولّد اشتغل فعلاً.
2. بيتحقق من كل متغير في DNS العام عبر DNS-over-HTTPS (نفس مقاربة
   v17 ‏MC_: ‏Cloudflare وبعده Google كاحتياطي) — استعلام A أولاً،
   واللي بيرد NOERROR بس هو اللي بيكمل AAAA/MX (وNS لو فاضي خالص).
   المتغيرات بتتفحص بأساميها الـ punycode (IDNA) وسجلات A/MX بتتلخّص.
3. بيكتب out/lookalike.json (البيانات الكاملة) و out/report.txt
   (تقرير مصري: اللي بيحل فعليًا بس بشرحه، والباقي عدّ «مش مسجل»).

أمان: المتغيرات بتتسأل في DNS بس — مفيش أي زيارة HTTP لأي دومين
شبيه أبدًا، ومفيش أي اتصال مباشر غير خوادم DoH العامة.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DOH_PROVIDERS = (('Cloudflare', 'https://cloudflare-dns.com/dns-query'),
                 ('Google', 'https://dns.google/resolve'))
DOH_TIMEOUT = 8
THREADS = 12
MAX_VARIANTS = 3000        # سقف أمان لعدد المتغيرات للدومين الواحد
REPORT_CAP = 25            # أقصى شبيهات بيتحلوا بتتlist في التقرير لكل دومين
# قاموس TLD لمتغيرات tld-swap (بيتمرر لـ dnstwist وبيستخدمه المولّد المدمج)
TLD_SWAPS = ('com', 'net', 'org', 'io', 'co', 'info', 'biz', 'xyz',
             'online', 'site')

# ------------------------------------------------------- شرح التعديلات --
FUZZER_AR = {
    'omission': 'حرف ناقص',
    'addition': 'حروف أو كلمة زيادة',
    'bitsquatting': 'اختلاف بت واحد (bitsquatting)',
    'homoglyph': 'حرف شبيه شكليًا',
    'cyrillic': 'حروف سيريلية شبيهة شكليًا',
    'hyphenation': 'شرطة زيادة',
    'insertion': 'حرف مزروع (من جيران الكيبورد)',
    'repetition': 'حرف مكرر',
    'replacement': 'حرف متبدل بحرف جنبه في الكيبورد',
    'subdomain': 'نقطة زيادة بتقسم الاسم',
    'transposition': 'حرفين مكان بعض',
    'vowel-swap': 'حرف متحرك متبدل',
    'plural': 'صيغة جمع',
    'tld-swap': 'نطاق علوي (TLD) مختلف',
    'various': 'تعديل على الامتداد',
    'dictionary': 'كلمة من قاموس مضافة',
}


def fuzzer_ar(name):
    return FUZZER_AR.get(name or '', 'تعديل على الاسم')


# ---------------------------------------------------- توليد المتغيرات --
def _valid_variant(v):
    """اسم دومين صالح شكليًا (تسميات فاضية/طويلة/بشرطة طرفية بتترفض)."""
    if not v or len(v) > 253 or v.startswith('.') or v.endswith('.'):
        return False
    for lab in v.split('.'):
        if not lab or len(lab) > 63 or lab.startswith('-') or lab.endswith('-'):
            return False
    return True


def variants_from_dnstwist_json(data):
    """استخراج (الدومين، نوع التعديل) من مخرجات dnstwist JSON.

    بيقرا حقلي domain/fuzzer بس — قيم dns_* اللي في الملف بتتجاهل
    تمامًا: الحلّ الموثوق بيه هو فحص DoH بتاعنا (مخرجات CLI ممكن
    تكون من DNS محلي مُعترَض زي ما اتوثق في عيّنة v20 الحقيقية)."""
    out, seen = [], set()
    if not isinstance(data, list):
        return out
    for e in data:
        if not isinstance(e, dict):
            continue
        dom = str(e.get('domain') or '').strip().lower()
        fz = str(e.get('fuzzer') or '').strip()
        if not dom or fz == '*original' or dom in seen:
            continue
        if not _valid_variant(dom):
            continue
        seen.add(dom)
        out.append({'domain': dom, 'fuzzer': fz or 'various'})
    return out


def variants_from_module(domain):
    """توليد بـ dnstwist نفسه (وحدة بايثون) — من غير أي حلّ DNS."""
    import dnstwist  # noqa: F401  (استيراد مقصود: غيابه = استثناء مقصود)
    fz = dnstwist.Fuzzer(domain, tld_dictionary=list(TLD_SWAPS))
    fz.generate()
    data = [{'domain': p['domain'], 'fuzzer': p['fuzzer']} for p in fz.domains]
    return variants_from_dnstwist_json(data)


# ------------------------------------------------- المولّد المدمج (احتياطي) --
_KEYBOARD = {
    '1': '2q', '2': '13qw', '3': '24we', '4': '35er', '5': '46rt',
    '6': '57ty', '7': '68yu', '8': '79ui', '9': '80io', '0': '9op',
    'q': '12wa', 'w': '23qeas', 'e': '34wrsd', 'r': '45etdf',
    't': '56ryfg', 'y': '67tugh', 'u': '78yijh', 'i': '89uojk',
    'o': '90ipkl', 'p': '0ol', 'a': 'qwsz', 's': 'weadzx', 'd': 'ersfxc',
    'f': 'rtdgcv', 'g': 'tyfhvb', 'h': 'yugjnb', 'j': 'uihknm',
    'k': 'iojlm', 'l': 'opk', 'z': 'asx', 'x': 'sdzc', 'c': 'dfxv',
    'v': 'fgcb', 'b': 'ghnv', 'n': 'hjbm', 'm': 'jkn',
}
_HOMOGLYPHS = {
    'o': ('0',), 'l': ('1',), 'i': ('1',), 's': ('5',), 'e': ('3',),
    'a': ('4',), 't': ('7',), 'b': ('8',), 'g': ('9',), 'z': ('2',),
    'm': ('rn',), 'rn': ('m',), 'cl': ('d',), 'vv': ('w',),
}


def _split_sld(domain):
    """تقسيم الدومين لـ (بادئة نطاقات فرعية, SLD, TLD)."""
    parts = domain.split('.')
    if len(parts) < 2:
        return '', domain, ''
    return '.'.join(parts[:-2]), parts[-2], parts[-1]


def _join(prefix, sld, tld):
    return '.'.join(x for x in (prefix, sld, tld) if x)


def variants_builtin(domain):
    """المولّد المدمج: نفس عائلات dnstwist القياسية (من غير IDN موسّع).

    العائلات: omission (حذف حرف)، repetition (تكرار)، transposition
    (قلب حرفين)، replacement (جيران الكيبورد)، hyphenation (شرطة)،
    homoglyph (شبيه شكليًا — مجموعة ASCII الشائعة)، tld-swap (تبديل
    النطاق العلوي)، subdomain (إدخال نقطة جوه الـ SLD — نفس فازر
    dnstwist اللي بنفس الاسم)."""
    prefix, sld, tld = _split_sld(domain)
    out, seen = [], set()

    def add(new_sld, fuzzer, new_tld=None):
        v = _join(prefix, new_sld, tld if new_tld is None else new_tld)
        if v == domain or v in seen or not _valid_variant(v):
            return
        seen.add(v)
        out.append({'domain': v, 'fuzzer': fuzzer})

    n = len(sld)
    for i in range(n):  # omission
        add(sld[:i] + sld[i + 1:], 'omission')
    for i in range(n):  # repetition
        add(sld[:i] + sld[i] + sld[i:], 'repetition')
    for i in range(n - 1):  # transposition
        if sld[i] != sld[i + 1]:
            add(sld[:i] + sld[i + 1] + sld[i] + sld[i + 2:], 'transposition')
    for i, ch in enumerate(sld):  # replacement (جيران الكيبورد)
        for rep in _KEYBOARD.get(ch, ''):
            add(sld[:i] + rep + sld[i + 1:], 'replacement')
    for i in range(1, n):  # hyphenation
        if sld[i - 1] != '-' and sld[i] != '-':
            add(sld[:i] + '-' + sld[i:], 'hyphenation')
    # homoglyph: استبدالات مفردة (وحروف مركبة زي m↔rn)
    for key, reps in _HOMOGLYPHS.items():
        start = 0
        while True:
            i = sld.find(key, start)
            if i < 0:
                break
            for rep in reps:
                add(sld[:i] + rep + sld[i + len(key):], 'homoglyph')
            start = i + 1
    for t in TLD_SWAPS:  # tld-swap
        if t != tld:
            add(sld, 'tld-swap', new_tld=t)
    for i in range(1, n - 1 + 1):  # subdomain: نقطة جوه الـ SLD
        if i < n and sld[i] not in '-.' and sld[i - 1] not in '-.':
            v = _join(prefix, sld[:i] + '.' + sld[i:], tld)
            if v != domain and v not in seen and _valid_variant(v):
                seen.add(v)
                out.append({'domain': v, 'fuzzer': 'subdomain'})
    return out


def generate_variants(domain, dnstwist_json=None):
    """بيرجع (قائمة المتغيرات [{'domain','fuzzer'}], اسم المولّد).

    الأولوية: ملف dnstwist JSON جاهز → وحدة dnstwist → المولّد
    المدمج. اسم المولّد بيتكتب في التقرير بصراحة."""
    if dnstwist_json is not None:
        v = variants_from_dnstwist_json(dnstwist_json)
        if v:
            return v[:MAX_VARIANTS], 'dnstwist'
    try:
        v = variants_from_module(domain)
        if v:
            return v[:MAX_VARIANTS], 'dnstwist'
    except Exception:
        pass
    return variants_builtin(domain)[:MAX_VARIANTS], 'builtin'


# ------------------------------------------------------------ حلّ DNS --
def _doh_fetch(url, headers):
    """جلب HTTP بسيط لواجهات DoH — يرجع (الكود, الجسم) أو None."""
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=DOH_TIMEOUT) as r:
            return r.status, r.read()
    except Exception:
        return None


def doh_query(name, rtype, fetch=None):
    """استعلام DoH واحد (Cloudflare وبعده Google) — قاموس الرد أو None."""
    fetch = fetch or _doh_fetch
    for _pname, base in DOH_PROVIDERS:
        url = '%s?name=%s&type=%s' % (
            base, urllib.parse.quote(name, safe=''), rtype)
        got = fetch(url, {'accept': 'application/dns-json'})
        if not got:
            continue
        code, body = got
        if code != 200:
            continue
        try:
            data = json.loads(body.decode('utf-8', 'replace'))
        except Exception:
            continue
        if isinstance(data, dict):
            return data
    return None


def parse_answers(resp, rtype_num):
    """قيم سجلات نوع معين من قسم Answer في رد DoH."""
    out = []
    for a in (resp or {}).get('Answer') or []:
        if isinstance(a, dict) and a.get('type') == rtype_num:
            d = str(a.get('data') or '').strip()
            if d:
                out.append(d)
    return out


def parse_mx(resp):
    """فك سجلات MX لصيغة {'priority': int, 'host': str} مرتبة بالأولوية."""
    out = []
    for d in parse_answers(resp, 15):
        parts = d.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            out.append({'priority': int(parts[0]), 'host': parts[1].rstrip('.')})
        else:
            out.append({'priority': 0, 'host': d.rstrip('.')})
    return sorted(out, key=lambda m: (m['priority'], m['host']))


def resolve_name(name, fetch=None):
    """حالة اسم واحد في DNS العام عبر DoH.

    بيرجع {'state', 'a', 'aaaa', 'mx', 'cname', 'ns'}:
    - 'resolving': الاسم موجود وبيحل (A/AAAA/MX/CNAME/NS — أي سجل).
    - 'absent': NXDOMAIN أو NOERROR من غير أي سجل (مش مسجل/مش مفعّل).
    - 'error': تعذّر الوصول للمزودين أو رد DNS غير حاسم (SERVFAIL) —
      الحالة مش معروفة، ومش بتتحسب في أي اتجاه.
    الاستعلام A أولاً؛ NXDOMAIN بيوقف الباقي، وNOERROR بيكمل AAAA/MX
    (وNS لو الكل فاضي — دومين مفوّض بس لسه مش مفعّل)."""
    res = {'state': 'error', 'a': [], 'aaaa': [], 'mx': [],
           'cname': None, 'ns': []}
    ra = doh_query(name, 'A', fetch)
    if ra is None:
        return res
    status = ra.get('Status')
    if status == 3:
        res['state'] = 'absent'
        return res
    if status != 0:
        return res
    res['a'] = parse_answers(ra, 1)
    cn = parse_answers(ra, 5)
    res['cname'] = cn[0].rstrip('.') if cn else None
    raaaa = doh_query(name, 'AAAA', fetch)
    if raaaa and raaaa.get('Status') == 0:
        res['aaaa'] = parse_answers(raaaa, 28)
    rmx = doh_query(name, 'MX', fetch)
    if rmx and rmx.get('Status') == 0:
        res['mx'] = parse_mx(rmx)
    if not (res['a'] or res['aaaa'] or res['mx'] or res['cname']):
        rns = doh_query(name, 'NS', fetch)
        if rns and rns.get('Status') == 0:
            res['ns'] = sorted(x.rstrip('.') for x in parse_answers(rns, 2))
    res['state'] = ('resolving' if (res['a'] or res['aaaa'] or res['mx']
                                    or res['cname'] or res['ns'])
                    else 'absent')
    return res


def to_dns_name(name):
    """تحويل الاسم لصيغة DNS (punycode للأسماء الدولية) — الأصلي للعرض."""
    try:
        return name.encode('idna').decode('ascii')
    except Exception:
        return name


# -------------------------------------------------------------- الفحص --
def check_domain(domain, fetch=None, dnstwist_json=None):
    """فحص دومين واحد: توليد + حلّ كل المتغيرات (متوازي).

    بيرجع {'domain', 'generator', 'variants_total', 'errors',
    'error_domains', 'resolving': [سجلات اللي بيحل بس]}."""
    variants, gen = generate_variants(domain, dnstwist_json)

    def one(v):
        return v, resolve_name(to_dns_name(v['domain']), fetch)

    resolving, error_domains = [], []
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        for v, r in ex.map(one, variants):
            if r['state'] == 'error':
                error_domains.append(v['domain'])
            elif r['state'] == 'resolving':
                resolving.append({'domain': v['domain'],
                                  'dns_name': to_dns_name(v['domain']),
                                  'fuzzer': v['fuzzer'],
                                  'a': r['a'], 'aaaa': r['aaaa'],
                                  'mx': r['mx'], 'cname': r['cname'],
                                  'ns': r['ns']})
    resolving.sort(key=lambda x: x['domain'])
    return {'domain': domain, 'generator': gen,
            'variants_total': len(variants),
            'errors': len(error_domains),
            'error_domains': sorted(error_domains)[:50],
            'resolving': resolving}


# ------------------------------------------------------------- الصياغة --
def _display(v):
    """اسم العرض: الأصلي + الـ punycode بين قوسين لو مختلف."""
    if v.get('dns_name') and v['dns_name'] != v['domain']:
        return '%s (%s)' % (v['domain'], v['dns_name'])
    return v['domain']


def _danger_line(v):
    line = ('ليه خطر؟ الاسم شبه دومينك بالحرف فممكن يتعمل عليه موقع '
            'تصيّد أو صفحة دخول مزيفة تخدع زوارك وعملاءك.')
    if v.get('mx'):
        line += (' وكمان عنده سجلات بريد (MX) — يعني يقدر يبعت '
                 'ويستقبل إيميلات باسم شبيه، فخطر انتحال البريد أعلى.')
    return line


def format_record_lines(v):
    """سطور دومين شبيه واحد بيحل فعليًا (للتقرير وللتنبيهات)."""
    lines = ['🚨 %s — %s' % (_display(v), fuzzer_ar(v.get('fuzzer')))]
    if v.get('a'):
        lines.append('   A: %s' % ', '.join(v['a'][:4]))
    if v.get('aaaa'):
        lines.append('   AAAA: %s' % v['aaaa'][0])
    if v.get('mx'):
        lines.append('   MX: %s' % ', '.join(
            '%d %s' % (m['priority'], m['host']) for m in v['mx'][:3]))
    if v.get('cname'):
        lines.append('   CNAME: %s' % v['cname'])
    if v.get('ns') and not (v.get('a') or v.get('mx') or v.get('cname')):
        lines.append('   NS: %s (مفوّض لخوادم أسماء — مسجل ومستني تفعيل)'
                     % ', '.join(v['ns'][:2]))
    lines.append('   ' + _danger_line(v))
    return lines


def format_report(data):
    """التقرير المصري للتشغيلة الواحدة من بيانات lookalike.json."""
    lines = ['🎭 تقرير الدومينات الشبيهة — مراقبة انتحال العلامة',
             'اتعمل: %s' % data.get('checked_at', ''), '']
    for rec in data.get('domains', []):
        total = rec.get('variants_total', 0)
        res = rec.get('resolving', [])
        errors = rec.get('errors', 0)
        gen = 'dnstwist' if rec.get('generator') == 'dnstwist' else 'المولّد المدمج'
        lines.append('🎯 %s' % rec['domain'])
        lines.append('اتولّد %d متغير شبيه (المولّد: %s) — اللي بيحل '
                     'فعليًا في DNS دلوقتي: %d، والباقي %d «مش مسجل» '
                     '(مفيش رد DNS).'
                     % (total, gen, len(res), max(0, total - len(res) - errors)))
        if errors:
            lines.append('⚠️ تعذّر حسم %d متغير (أخطاء DNS مؤقتة) — دول '
                         'مش محسوبين لا مسجلين ولا غير مسجلين.' % errors)
        if not res:
            lines.append('✅ مفيش أي دومين شبيه بيحل فعليًا دلوقتي.')
        for v in res[:REPORT_CAP]:
            lines.append('')
            lines.extend(format_record_lines(v))
        if len(res) > REPORT_CAP:
            lines.append('')
            lines.append('… وكمان %d دومين شبيه بيحل — القائمة الكاملة '
                         'في ملف lookalike.json المرفق مع التشغيلة.'
                         % (len(res) - REPORT_CAP))
        lines.append('')
    lines.append('ملحوظة صادقة: الفحص ده DNS بس — الدومينات الشبيهة '
                 'بتتسأل في DNS العام ومفيش أي زيارة لمواقعها. دومين '
                 'شبيه مسجل بس لسه مش بيحل (صاحبه مسجّله ومفعّلوش) مش '
                 'هيبان هنا غير لما يبدأ يحل — وعشان كده التتبّع '
                 'الأسبوعي بيراجع نفس المتغيرات وبينبّهك بأي تسجيل '
                 'جديد يبدأ يحل. وتغطية المتغيرات على قد المولّد '
                 'المستخدم (dnstwist أشمل، والمدمج بيغطي العائلات '
                 'القياسية بس).')
    return '\n'.join(lines)


def run(csv, out_dir, fetch=None):
    """التشغيلة الواحدة: فحص كل الدومينات وكتابة lookalike.json + report.txt.

    بيرجع إجمالي الدومينات الشبيهة اللي بتحل فعليًا."""
    domains = [d.strip() for d in (csv or '').split(',') if d.strip()]
    os.makedirs(out_dir, exist_ok=True)
    data = {'checked_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'domains': [check_domain(d, fetch) for d in domains]}
    with open(os.path.join(out_dir, 'lookalike.json'), 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    with open(os.path.join(out_dir, 'report.txt'), 'w', encoding='utf-8') as f:
        f.write(format_report(data))
    return sum(len(r['resolving']) for r in data['domains'])


def main(argv):
    if len(argv) == 4 and argv[1] == 'run':
        n = run(argv[2], argv[3])
        print('lookalike-check run: %d resolving lookalikes' % n)
        return 0
    print('usage: lookalike_check.py run <domains-csv> <out-dir>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
