#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
leaks_check.py — فحص تسريبات المالك (وضع «تسريباتي» v12).

الاستخدام:
    python3 leaks_check.py "<قائمة المعرّفات>" leaks.json [report.txt]

القائمة: إيميلات و/أو أرقام هواتف مفصولة بفواصل (الصيغة القانونية اللي
بيبعتها البوت)، وبادئة اختيارية `track:` في الأول معناها إن المالك طلب
تتبّع التسريبات للمعرّفات دي (بيتعالج في خطوة منفصلة بـ leak_track.py).

المصادر (مجانية ومن غير مفاتيح — اتحقّق منها حيًا 2026-11-29، والأدلة
موثّقة في TESTS-V12.md):
  - إيميلات: XposedOrNot API المجاني (api.xposedornot.com):
      * الأساسي: GET /v1/breach-analytics?email=... — تفاصيل كل اختراق:
        الاسم والتاريخ وأنواع البيانات المكشوفة وعدد السجلات وخطورة
        كلمات المرور — أنواع وبيانات وصفية بس، مفيش أي قيم مسرّبة.
      * احتياطي: GET /v1/check-email/<email> — أسماء الاختراقات بس
        (لو الـ analytics فشل لأي سبب).
  - أرقام الهواتف: مفيش مصدر مجاني موثّق بيدعم فحص تسريبات الأرقام —
    XposedOrNot للإيميلات بس (مفيش endpoint للأرقام أصلًا)، وخدمة
    Have I Been Pwned اللي بتدعم الأرقام مدفوعة المفتاح. فحالة الرقم
    بتتسجل unsupported بصراحة، ومفيش أي قيم مختلقة.
  - Have I Been Pwned (واجهة الاختراقات): مدفوعة المفتاح — مش
    متكاملة هنا أصلًا، وبتظهر في التقارير كحالة «مش مفعّلة» بس.

قاعدة صارمة: الملف ده عمره ما بيجيب أو بيحفظ أو بيطبع «قيم» مسرّبة
(كلمات مرور فعلية أو محتوى بيانات) — أسماء الاختراقات وتواريخها
وأنواع البيانات المكشوفة بس.
"""
import json
import sys
import time
import urllib.parse
import urllib.request

XON_BASE = 'https://api.xposedornot.com/v1'
UA = 'dark-assessment-leaks/1.0 (+owner breach self-check)'
TIMEOUT = 30

# حالة ثابتة صادقة: فحص تسريبات أرقام الهواتف ملوش مصدر مجاني موثّق
PHONE_UNSUPPORTED = 'unsupported'

# ترجمة أنواع البيانات المكشوفة (زي ما XposedOrNot بيرجعها) لعربي —
# الأنواع الغير معروفة بتعدي زي ما هي (لسه نوع بيانات، مش قيمة).
DATA_TYPES_AR = {
    'Email addresses': 'عناوين بريد إلكتروني',
    'Passwords': 'كلمات مرور',
    'Password hints': 'تلميحات كلمات مرور',
    'Phone numbers': 'أرقام هواتف',
    'Names': 'أسماء',
    'Usernames': 'أسماء مستخدمين',
    'Physical addresses': 'عناوين سكنية',
    'Dates of birth': 'تواريخ ميلاد',
    'IP addresses': 'عناوين IP',
    'Credit card details': 'بيانات بطاقات ائتمان',
    'Partial credit card data': 'بيانات بطاقات ائتمان جزئية',
    'Bank account numbers': 'أرقام حسابات بنكية',
    'Social media profiles': 'حسابات تواصل اجتماعي',
    'Government IDs': 'هويات حكومية',
    'Government issued IDs': 'هويات حكومية',
    'Partial Government Issued IDs': 'هويات حكومية جزئية',
    'Social security numbers': 'أرقام ضمان اجتماعي',
    'Passport numbers': 'أرقام جوازات سفر',
    'Genders': 'النوع',
    'Employers': 'جهات عمل',
    'Job titles': 'مسميات وظيفية',
    'Geographic locations': 'مواقع جغرافية',
    'Nationalities': 'جنسيات',
    'Security questions and answers': 'أسئلة أمان وإجاباتها',
    'Website Activity': 'نشاط على المواقع',
    'Auth Tokens': 'رموز مصادقة (Tokens)',
    'Profile Photos': 'صور شخصية',
    'Private Messages': 'رسائل خاصة',
    'Instant messenger identities': 'هويات مراسلة فورية',
    'Device information': 'بيانات أجهزة',
    'Browser user agent details': 'بيانات المتصفح',
    'Licence Plates': 'لوحات سيارات',
    'Account balances': 'أرصدة حسابات',
    'Purchases': 'عمليات شراء',
}


def types_ar(types_en):
    """أنواع البيانات بالإنجليزي ← قائمة عرض عربية (المجهول بيعدي زي ما هو)."""
    return [DATA_TYPES_AR.get(t, t) for t in types_en]


def fetch_json(url, timeout=TIMEOUT):
    """GET JSON — بيرجع القاموس أو None عند أي فشل (شبكة/صيغة/حالة)."""
    req = urllib.request.Request(url, headers={'User-Agent': UA,
                                                 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def _breach_entry(d):
    """سجل اختراق واحد من breaches_details — بيانات وصفية وأنواع بس."""
    types = [t.strip() for t in (d.get('xposed_data') or '').split(';') if t.strip()]
    return {'name': d.get('breach') or '',
            'date': d.get('xposed_date') or '',
            'domain': d.get('domain') or '',
            'records': d.get('xposed_records') or 0,
            'password_risk': d.get('password_risk') or '',
            'data_types': types,
            'data_types_ar': types_ar(types)}


def check_email(email):
    """فحص إيميل واحد في XposedOrNot — سجل كامل بالحالة والمصدر.

    الحالات: found (فيه اختراقات) / clean (مش ظاهر في أي اختراق معروف
    عند المصدر) / error (المصدر مردش — مش هنخمن)."""
    rec = {'id': email, 'kind': 'email', 'status': 'error', 'breaches': [],
           'risk': '', 'source': 'XposedOrNot'}
    data = fetch_json('%s/breach-analytics?email=%s'
                      % (XON_BASE, urllib.parse.quote(email, safe='')))
    if data is not None:
        details = ((data.get('ExposedBreaches') or {}).get('breaches_details')) or []
        rec['breaches'] = [_breach_entry(d) for d in details if d.get('breach')]
        risks = (data.get('BreachMetrics') or {}).get('risk') or []
        if risks:
            rec['risk'] = risks[0].get('risk_label') or ''
        rec['status'] = 'found' if rec['breaches'] else 'clean'
        return rec
    # احتياطي: أسماء الاختراقات بس من check-email
    data = fetch_json('%s/check-email/%s'
                      % (XON_BASE, urllib.parse.quote(email, safe='')))
    if data is not None:
        if data.get('status') == 'success':
            names = []
            for grp in data.get('breaches') or []:
                names += list(grp or [])
            rec['breaches'] = [{'name': n, 'date': '', 'domain': '',
                                'records': 0, 'password_risk': '',
                                'data_types': [], 'data_types_ar': []}
                               for n in names]
            rec['status'] = 'found' if names else 'clean'
        elif 'Error' in data:  # {"Error": "Not found"} = مش موجود عندهم
            rec['status'] = 'clean'
    return rec


def check_phone(phone):
    """فحص رقم هاتف: مفيش مصدر مجاني موثّق — حالة صادقة ثابتة."""
    return {'id': phone, 'kind': 'phone', 'status': PHONE_UNSUPPORTED,
            'breaches': [], 'risk': '', 'source': ''}


def parse_target(target):
    """تحليل هدف الوضع القانوني → (track, [(kind, value), ...]).

    البادئة `track:` اختيارية في الأول. أي رمز فيه @ بيتصنف إيميل،
    وأي رمز تاني بيتصنف رقم هاتف (البوت والـ workflow اتحققوا من الصيغ
    قبل ما توصل هنا)."""
    t = (target or '').strip()
    track = False
    if t.startswith('track:'):
        track = True
        t = t[len('track:'):]
    ids = []
    for tok in t.split(','):
        tok = tok.strip()
        if not tok:
            continue
        ids.append(('email', tok.lower()) if '@' in tok else ('phone', tok))
    return track, ids


def check_list(target):
    """فحص قائمة الهدف كاملة — بيرجع (السجلات, الملخص, track)."""
    track, ids = parse_target(target)
    records = []
    for kind, value in ids:
        records.append(check_email(value) if kind == 'email'
                       else check_phone(value))
    emails = [r for r in records if r['kind'] == 'email']
    summary = {
        'total': len(records),
        'emails': len(emails),
        'phones': len(records) - len(emails),
        'found': len([r for r in emails if r['status'] == 'found']),
        'clean': len([r for r in emails if r['status'] == 'clean']),
        'errors': len([r for r in emails if r['status'] == 'error']),
        'unsupported': len([r for r in records if r['status'] == PHONE_UNSUPPORTED]),
        'breaches_total': sum(len(r['breaches']) for r in records),
        'track': track,
        'source': 'XposedOrNot (مجاني، من غير مفتاح)',
        'hibp': 'not_configured',
    }
    return records, summary, track


def write_plain_report(records, summary, path):
    """قائمة نصية بسيطة بالمعرّفات وحالتها (ملف report.txt بتاع التشغيلة)."""
    L = ['فحص تسريباتي — %d معرّف (إيميلات %d | أرقام %d)'
         % (summary['total'], summary['emails'], summary['phones'])]
    for r in records:
        if r['status'] == 'found':
            L.append('%s — ظاهر في %d اختراق: %s'
                     % (r['id'], len(r['breaches']),
                        '، '.join(b['name'] for b in r['breaches'])))
        elif r['status'] == 'clean':
            L.append('%s — مش ظاهر في أي اختراق معروف عند المصدر' % r['id'])
        elif r['status'] == PHONE_UNSUPPORTED:
            L.append('%s — فحص تسريبات الأرقام مش متاح من مصدر مجاني موثّق' % r['id'])
        else:
            L.append('%s — الفحص فشل (المصدر مردش)' % r['id'])
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')


def main(argv):
    if len(argv) not in (3, 4):
        print('usage: leaks_check.py "<ids csv>" <out.json> [report.txt]',
              file=sys.stderr)
        return 2
    records, summary, _track = check_list(argv[1])
    with open(argv[2], 'w', encoding='utf-8') as f:
        json.dump({'identifiers': records, 'summary': summary,
                   'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                                 time.gmtime())},
                  f, ensure_ascii=False, indent=1)
    if len(argv) == 4:
        write_plain_report(records, summary, argv[3])
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
