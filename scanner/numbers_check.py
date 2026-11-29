#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
numbers_check.py — فحص أوفلاين لقائمة أرقام المالك (وضع «فحص أرقامي» v10).

الاستخدام:
    python3 numbers_check.py "<+20...,+20...>" numbers.json [numbers-valid.txt]

الملف التالت الاختياري: قائمة الأرقام الصالحة بس (E.164 مفصولة بفواصل) —
الـ workflow بيستخدمها عشان يشغّل PhoneInfoga على الصالحة بس ويوفر وقت.

بيعمل إيه: بيتحقق من كل رقم بمكتبة phonenumbers (بيانات خطة الترقيم
المدمجة في المكتبة — أوفلاين بالكامل، مفيش أي اتصال شبكة):
  - الصلاحية حسب خطة الترقيم (valid / possible) وسبب عدم الصلاحية
  - البلد والمنطقة الجغرافية المسجلة للبادئة
  - شركة الاتصالات المسجلة للبادئة (حسب بيانات المكتبة — مش HLR)
  - نوع الخط (موبايل / أرضي / ...)

حدود صادقة (بتتكتب في النتائج نفسها):
  - «صالح» معناها الرقم متوافق مع خطة الترقيم — مش إثبات إن الخط شغال
    فعليًا أو مخصص لحد دلوقتي؛ تأكيد النشاط الفعلي (HLR) خدمة مدفوعة
    ومش موجودة هنا.
  - حالة واتساب: مفيش API رسمي مجاني عند Meta يفحص رقم اختياري
    (الـ contacts endpoint بتاع On-Premises اتقفل نهائيًا 2025-10-23،
    والـ Cloud API ملوش lookup) — فالحالة بتتسجل unavailable_official.
  - «الناس مسجلاك إيه» (GetContact/Truecaller): قواعد بيانات جماعية
    ملهاش API رسمي مجاني — الحالة بتتسجل unavailable_official.

المخرجات: JSON فيه سجل لكل رقم + ملخص. الأرقام دي بتاعة المالك نفسه
وبتيجي من البوت بعد إقراره — مش بتتطبع في أي لوج بره ملف النتائج.
"""
import json
import sys

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, number_type, PhoneNumberType
except ImportError:
    print('phonenumbers library is required: pip install phonenumbers', file=sys.stderr)
    sys.exit(3)

# حالة ثابتة صادقة للفحوص اللي ملهاش مصدر رسمي مجاني (واتساب + «مسجلاك إيه»)
UNAVAILABLE = 'unavailable_official'

# حالة ثابتة صادقة لفحص تسريبات الرقم (v12): مفيش مصدر مجاني موثّق
# بيدعم فحص تسريبات أرقام الهواتف — XposedOrNot (المصدر المجاني
# المستخدم في وضع «تسريباتي») للإيميلات بس ومفيهوش endpoint للأرقام
# أصلًا، وHave I Been Pwned اللي بيدعم الأرقام مدفوع المفتاح.
BREACH_UNAVAILABLE = 'unsupported'

TYPE_AR = {
    PhoneNumberType.MOBILE: 'موبايل',
    PhoneNumberType.FIXED_LINE: 'خط أرضي',
    PhoneNumberType.FIXED_LINE_OR_MOBILE: 'أرضي أو موبايل',
    PhoneNumberType.TOLL_FREE: 'رقم مجاني',
    PhoneNumberType.PREMIUM_RATE: 'رقم مميز التكلفة',
    PhoneNumberType.SHARED_COST: 'رقم بتكلفة مشتركة',
    PhoneNumberType.VOIP: 'VoIP',
    PhoneNumberType.PERSONAL_NUMBER: 'رقم شخصي',
    PhoneNumberType.PAGER: 'بيجر',
    PhoneNumberType.UAN: 'رقم خدمة (UAN)',
    PhoneNumberType.VOICEMAIL: 'بريد صوتي',
    PhoneNumberType.UNKNOWN: 'مش معروف',
}

# أسماء الشركات زي ما المكتبة بترجعها (إنجليزي) ← عرض عربي + إنجليزي
CARRIER_AR = {
    'Vodafone': 'فودافون (Vodafone)',
    'Etisalat': 'اتصالات (Etisalat)',
    'Orange': 'أورانج (Orange)',
    'TE': 'WE — المصرية للاتصالات (TE)',
    '': 'مش مسجلة في بيانات المكتبة',
}


def check_one(raw):
    """سجل فحص رقم واحد — أي خطأ بيتحول لسجل «مش صالح» بسبب واضح."""
    rec = {'input': raw, 'e164': None, 'valid': False, 'possible': False,
           'country_code': None, 'region': None, 'geo': '',
           'carrier': '', 'carrier_ar': CARRIER_AR[''],
           'type': 'UNKNOWN', 'type_ar': TYPE_AR[PhoneNumberType.UNKNOWN],
           'reason': '',
           'whatsapp': UNAVAILABLE, 'saved_as': UNAVAILABLE,
           'breach': BREACH_UNAVAILABLE}
    try:
        n = phonenumbers.parse(raw, None if raw.startswith('+') else 'EG')
    except Exception:
        rec['reason'] = 'الصيغة مش بتتقرا كرقم هاتف أصلًا'
        return rec
    rec['e164'] = phonenumbers.format_number(
        n, phonenumbers.PhoneNumberFormat.E164)
    rec['possible'] = bool(phonenumbers.is_possible_number(n))
    rec['valid'] = bool(phonenumbers.is_valid_number(n))
    rec['country_code'] = n.country_code
    rec['region'] = phonenumbers.region_code_for_number(n)
    try:
        rec['geo'] = geocoder.description_for_number(n, 'en') or ''
    except Exception:
        rec['geo'] = ''
    try:
        rec['carrier'] = carrier.name_for_number(n, 'en') or ''
    except Exception:
        rec['carrier'] = ''
    rec['carrier_ar'] = CARRIER_AR.get(rec['carrier'],
                                       rec['carrier'] or CARRIER_AR[''])
    t = number_type(n)
    rec['type'] = int(t)
    rec['type_ar'] = TYPE_AR.get(t, 'مش معروف')
    if not rec['valid']:
        if not rec['possible']:
            rec['reason'] = 'الطول مش مظبوط — الرقم أقصر/أطول من خطة الترقيم'
        else:
            rec['reason'] = 'البادئة/النمط مش موجود في خطة ترقيم البلد دي'
    return rec


def check_list(csv_text):
    """فحص قائمة مفصولة بفواصل — بيرجع (السجلات, الملخص)."""
    raws = [t.strip() for t in (csv_text or '').split(',') if t.strip()]
    records = [check_one(r) for r in raws]
    valid = [r for r in records if r['valid']]
    carriers = {}
    for r in valid:
        carriers[r['carrier_ar']] = carriers.get(r['carrier_ar'], 0) + 1
    types = {}
    for r in valid:
        types[r['type_ar']] = types.get(r['type_ar'], 0) + 1
    summary = {'total': len(records), 'valid': len(valid),
               'invalid': len(records) - len(valid),
               'carriers': carriers, 'types': types,
               'whatsapp': UNAVAILABLE, 'saved_as': UNAVAILABLE,
               'breach': BREACH_UNAVAILABLE}
    return records, summary


def main(argv):
    if len(argv) not in (3, 4):
        print('usage: numbers_check.py "<csv list>" <out.json> [valid.txt]',
              file=sys.stderr)
        return 2
    records, summary = check_list(argv[1])
    with open(argv[2], 'w', encoding='utf-8') as f:
        json.dump({'numbers': records, 'summary': summary},
                  f, ensure_ascii=False, indent=1)
    if len(argv) == 4:
        with open(argv[3], 'w', encoding='utf-8') as f:
            f.write(','.join(r['e164'] for r in records
                             if r['valid'] and r['e164']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
