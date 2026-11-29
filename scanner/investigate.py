#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«محاكاة المحقق» (v36) — طبقة الاستعلامات والاشتقاق لوظيفة investigate.

المحاكاة بتشتغل على بذرة واحدة بتاعة المالك نفسه (إيميل/رقم/
اسم مستخدم/اسم) وبتوري له خطوة بخطوة اللي محقق OSINT يقدر
يوصّله منها. الملف ده هو طبقة «الخطوات اللي محتاجة سؤال مصادر
جاهزة» + اشتقاق الحلقة الجاية من السلسلة:

- `paste`: سؤال طبقة مصادر اللصقات الجاهزة (paste_track.
  query_identifier — psbdmp أساسي + DuckDuckGo احتياطي) عن أي
  سلسلة بحث (إيميل/رقم/اسم مستخدم/اسم) وكتابة النتيجة JSON.
  نفس قاعدة v35 الصارمة: بيانات وصفية بس (رابط ومصدر وتاريخ) —
  محتوى أي لصقة مش بيتفتح ولا بيتنزّل أبدًا.
- `names`: سؤال طبقة مصادر ذِكر الاسم الجاهزة (name_track.
  query_name — GDELT أساسي + DuckDuckGo Lite احتياطي) عن اسم
  وكتابة النتيجة JSON (عنوان ومصدر وتاريخ ورابط).
- `derive`: اشتقاق اسم المستخدم المرشح من بذرة إيميل (الجزء
  اللي قبل @) لو صالح كاسم مستخدم بنفس مدقق البوت — الاشتقاق
  من البذرة نفسها، مش من بيانات متخترعة: الطباعة على stdout
  بسطر `u:<الاسم>` أو لا شيء.

مفيش أي مصدر خارجي جديد هنا: الدوال دي أغلفة رفيعة فوق طبقات
v31/v35 الجاهزة، وحالات فشل المصادر بتعدي زي ما هي ('error')
عشان منشئ السلسلة في summarize.py يصيغها بصدق — الفشل مش
بيتلبس لبس «مفيش نتائج» أبدًا.

الاستخدام من وظيفة investigate في scan.yml:
  python3 scanner/investigate.py paste <سلسلة البحث> <ملف الخرج>
  python3 scanner/investigate.py names <الاسم> <ملف الخرج>
  python3 scanner/investigate.py derive <الهدف القانوني seed:...>
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import name_track
import paste_track

# نفس مدققات البوت (bot.py) بالحرف — مفيش مدققات جديدة هنا.
EMAIL_RE = paste_track.EMAIL_RE
PHONE_RE = paste_track.PHONE_RE
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{2,40}$')

KIND_BY_LETTER = {'e': 'email', 'p': 'phone', 'u': 'username', 'n': 'name'}


def _valid_name(n):
    """نفس قاعدة أسماء v31 (name_track._valid_name) + رفض الفواصل
    اللي بتكسر صيغة الهدف القانوني (اسم واحد بس في البذرة)."""
    return (isinstance(n, str) and 2 <= len(n) <= 80
            and not any(ord(c) < 32 or ord(c) == 127 for c in n)
            and '|' not in n and ',' not in n and '\n' not in n)


def parse_seed_target(target):
    """فك الهدف القانوني seed:<حرف>:<قيمة> → (حرف, نوع, قيمة) أو None.

    الأنواع: e=إيميل (بيتطبّع حروف صغيرة)، p=رقم دولي،
    u=اسم مستخدم، n=اسم (نص حر بسليم بقواعد _valid_name).
    أي صيغة تانية = None (الوظيفة بترفضها قبل ما توصل هنا —
    ده تحقق دفاعي تاني بنفس مدققات البوت)."""
    t = (target or '').strip()
    if not t.startswith('seed:'):
        return None
    letter, sep, value = t[len('seed:'):].partition(':')
    if not sep or letter not in KIND_BY_LETTER:
        return None
    value = value.strip()
    if letter == 'e':
        if not EMAIL_RE.match(value):
            return None
        value = value.lower()
    elif letter == 'p':
        if not PHONE_RE.match(value):
            return None
    elif letter == 'u':
        value = value.lstrip('@')
        if not USERNAME_RE.match(value):
            return None
    elif letter == 'n':
        if not _valid_name(value):
            return None
    return letter, KIND_BY_LETTER[letter], value


def derive_username(email):
    """اسم المستخدم المرشح المشتق من إيميل: الجزء اللي قبل @ لو
    صالح كاسم مستخدم (USERNAME_RE) — غير كده None.

    الاشتقاق من البذرة نفسها بس: المحقق الحقيقي بيجرّب الجزء
    ده كأول مرشح، والسلسلة بتسميه «اسم مشتق» دايمًا — مش
    بيتدعي أبدًا إنه اسم مؤكد لصاحب الإيميل."""
    local = (email or '').split('@', 1)[0]
    return local if USERNAME_RE.match(local) else None


def query_pastes(identifier):
    """سؤال مصادر اللصقات الجاهزة عن سلسلة بحث — نفس مخرجات
    paste_track.query_identifier بالحرف (حالة + لصقات وصفية +
    حالة كل مصدر)."""
    return paste_track.query_identifier(identifier)


def query_names(name):
    """سؤال مصادر ذِكر الاسم الجاهزة عن اسم — نفس مخرجات
    name_track.query_name بالحرف (حالة + ذِكر + حالة كل مصدر)."""
    return name_track.query_name(name)


def _write(obj, out_path):
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def main(argv):
    if len(argv) < 3:
        print('usage: investigate.py paste|names <query> <out> | '
              'derive <seed target>', file=sys.stderr)
        return 2
    mode = argv[1]
    if mode == 'paste' and len(argv) == 4:
        res = query_pastes(argv[2])
        _write({'query': argv[2], 'status': res.get('status'),
                'sources': res.get('sources', {}),
                'pastes': res.get('pastes', [])}, argv[3])
        return 0
    if mode == 'names' and len(argv) == 4:
        res = query_names(argv[2])
        _write({'query': argv[2], 'status': res.get('status'),
                'sources': res.get('sources', {}),
                'articles': res.get('articles', [])}, argv[3])
        return 0
    if mode == 'derive' and len(argv) == 3:
        parsed = parse_seed_target(argv[2])
        if parsed and parsed[1] == 'email':
            du = derive_username(parsed[2])
            if du:
                print('u:' + du)
        return 0
    print('unknown mode: %s' % mode, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
