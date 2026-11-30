#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v50 — «إثراء المؤشرات» (/ioc).

التصميم (التفاصيل في TESTS-V50.md):
- scanner/ioc_enrich.py: النسخة المرجعية (تصنيف صارم +
  بطاقة من RDAP/DNS/ip-api/CIRCL/OpenPhish بالتوازي +
  حالات «مش مفعّلة» صادقة للمصادر ذات المفاتيح).
- البوت: نفس المنطق مختصرًا جوه bot.py — بطاقة فورية من
  غير أي تخزين.

التشغيل:  python3 tests/test_v50.py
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


I = load('ioc50', 'scanner/ioc_enrich.py')

# -------------------------------------------------------------- التصنيف --
check('تصنيف IP', I.classify('8.8.8.8') == 'ip')
check('تصنيف دومين', I.classify('example.com') == 'domain')
check('تصنيف هاشات', I.classify('a' * 32) == 'hash' and I.classify('b' * 40) == 'hash' and I.classify('c' * 64) == 'hash')
check('تصنيف رابط', I.classify('https://evil.example.com/x') == 'url')
check('تصنيف فاسد بيترفض', I.classify('مش مؤشر!!') == 'invalid' and I.classify('') == 'invalid')
check('هاش ناقص بيترفض', I.classify('abc123') == 'invalid')

# --------------------------------------------------------- جالب وهمي شامل --
def fake_fetch(url):
    if 'rdap.org/domain' in url:
        return json.dumps({'entities': [{'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'RegCo']]]}],
                           'events': [{'eventAction': 'registration', 'eventDate': '2020-01-01'},
                                      {'eventAction': 'expiration', 'eventDate': '2030-01-01'}]})
    if 'dns.google' in url:
        if 'type=A' in url:
            return json.dumps({'Answer': [{'data': '1.2.3.4'}]})
        return json.dumps({'Answer': []})
    if 'ip-api.com' in url:
        return json.dumps({'status': 'success', 'country': 'Egypt', 'city': 'Cairo',
                           'regionName': 'Cairo', 'isp': 'ISP Co', 'as': 'AS123 X',
                           'proxy': True, 'hosting': False, 'reverse': 'host.example.com'})
    if 'rdap.org/ip' in url:
        return json.dumps({'name': 'NET-1', 'country': 'EG', 'startAddress': '1.2.3.0', 'endAddress': '1.2.3.255'})
    if 'hashlookup.circl.lu' in url:
        if 'a' * 32 in url:
            return json.dumps({'KnownMalicious': True})
        return json.dumps({'hash': 'x', 'FileName': 'good.exe'})
    if 'openphish.com' in url:
        return 'https://phish.example.com/login\nhttps://other.example.org/\n'
    return None


card = I.build_card('example.com', fetcher=fake_fetch)
check('بطاقة دومين: RDAP + DNS', 'RegCo' in card and '1.2.3.4' in card)
card = I.build_card('8.8.8.8', fetcher=fake_fetch)
check('بطاقة IP: جغرافيا ومزود وشبكة وبروكسي', 'Egypt' in card and 'ISP Co' in card and 'NET-1' in card and 'بروكسي' in card)
card = I.build_card('a' * 32, fetcher=fake_fetch)
check('بطاقة هاش خبيث: حكم CIRCL', 'معروف كخبيث' in card)
card = I.build_card('b' * 40, fetcher=fake_fetch)
check('بطاقة هاش معروف سليم: حكم CIRCL', 'مش موسوم كخبيث' in card)
card = I.build_card('https://phish.example.com/login', fetcher=fake_fetch)
check('بطاقة رابط تصيّد: خطر مؤكد من OpenPhish', 'خطر مؤكد' in card)
check('بطاقة رابط: حالات مش مفعّلة صادقة', 'URLhaus: «مش مفعّلة»' in card and 'GreyNoise' in card)
card = I.build_card('https://clean.example.net/page', fetcher=fake_fetch)
check('بطاقة رابط نضيف: غياب مش ضمان', 'مش ضمان سلامة' in card)
card = I.build_card('كلام فاسد', fetcher=fake_fetch)
check('مدخل فاسد: رسالة رفض بالأنواع', 'مش بيتصنف' in card)
card = I.build_card('example.com', fetcher=lambda u: None)
check('كل المصادر واقعة: البطاقة بتتبني بأسطر «مردش»', 'مردش' in card)

# ----------------------------------------------------------------- البوت --
os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod50', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B._ioc_json = lambda url: {'status': 'success', 'country': 'Egypt', 'city': 'Cairo',
                               'isp': 'ISP Co', 'as': 'AS123', 'proxy': False,
                               'hosting': True} if 'ip-api' in url else None
    B._ioc_text = lambda url: None

    def texts():
        return [t for _c, t, _m in sent]

    check('bot classify_ioc بيطابق المرجعي', B.classify_ioc('8.8.8.8') == 'ip' and B.classify_ioc('c' * 64) == 'hash' and B.classify_ioc('??') == 'invalid')
    B.handle_command(CHAT, OWNER, '/ioc 8.8.8.8')
    check('/ioc IP: بطاقة فيها المزود وإشارة الاستضافة', any('ISP Co' in t and 'داتا سنتر' in t for t in texts()))
    sent.clear()
    B.handle_command(CHAT, OWNER, '/ioc')
    check('/ioc من غير قيمة: بيفتح الجلسة', B.sessions.get(OWNER, {}).get('await') == 'ioc')
    B.handle_message(CHAT, OWNER, 'مش مؤشر')
    check('قيمة فاسدة في الجلسة: رفض بالأنواع', any('مش بيتصنف' in t for t in texts()))
    check('HELP فيه /ioc', '/ioc <مؤشر>' in B.HELP)
    check('بطاقة قسم الهوية فيها /ioc', any(v == '/ioc' for _l, (_k, v) in [(x[0], x[1]) for x in B.SEC_ACT['identity']]))

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v50 عدّت')
