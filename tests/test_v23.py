#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v23 — «الملخص الأسبوعي» (/digest + digest.yml).

الملخص بيتجمع من ملفات المتابعة الأربعة على intel-data
(leak/footprint/expiry/lookalike-watch.json) — مفيش شبكة هنا:
ملفات وهمية ببيانات معروفة بالظبط في مجلد مؤقت، وحساب الأيام
بيتأكد حسابيًا بتثبيت «النهاردة». جانب البوت: gh وهمي بيسجل
طلبات الإرسال — الإرسال لازم يروح لـ digest.yml dispatches
من غير inputs ومن غير توقيع HMAC (موثق في TESTS-V23.md).

التشغيل:  python3 tests/test_v23.py
"""
import importlib.util
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)  # جمعة ثابتة


def d(days):
    return (NOW + timedelta(days=days)).strftime('%Y-%m-%d')


def write_watch(dirpath, name, watched):
    with open(os.path.join(dirpath, name), 'w', encoding='utf-8') as f:
        json.dump({'version': 1, 'updated': 'x', 'watched': watched},
                  f, ensure_ascii=False)


def full_fixtures(dirpath):
    write_watch(dirpath, 'leak-watch.json', {
        'a@x.com': {'breaches': ['B1', 'B2'], 'since': 's', 'updated': 'u'},
        'b@x.com': {'breaches': ['B3'], 'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'footprint-watch.json', {
        '+201000000001': {'sources': ['https://s1'], 'since': 's',
                          'checked_at': 'c'},
        '+201000000002': {'sources': [], 'since': 's', 'checked_at': 'c'}})
    write_watch(dirpath, 'expiry-watch.json', {
        'near.com': {'cert': {'expires': d(10), 'last_alert': None},
                     'domain': {'expires': d(100), 'last_alert': None},
                     'since': 's', 'updated': 'u'},
        'gone.com': {'cert': {'expires': d(-3), 'last_alert': None},
                     'domain': {'expires': d(45), 'last_alert': None},
                     'since': 's', 'updated': 'u'},
        'far.com': {'cert': {'expires': d(200), 'last_alert': None},
                    'domain': {'expires': None, 'last_alert': None},
                    'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'lookalike-watch.json', {
        'near.com': {'resolving': ['n1.com', 'n2.com', 'n3.com'],
                     'since': 's', 'updated': 'u'},
        'far.com': {'resolving': [], 'since': 's', 'updated': 'u'}})


def run_digest_tests(D):
    # ===================================== تجميع كامل من 4 ملفات ==
    with tempfile.TemporaryDirectory() as td:
        full_fixtures(td)
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 كامل: مش النسخة الهادية', quiet is False)
        check('v23 كامل: العنوان فيه التاريخ', '2026-11-27' in text)
        check('v23 كامل: التسريبات — إيميلان و3 اختراقات',
              'بتتابع 2 إيميل' in text and '3 اختراق' in text)
        check('v23 كامل: البصمة — رقمان', 'بتتابع 2 رقم' in text)
        check('v23 كامل: الشبيهات — دومينان و3 بيحلوا',
              'بتتابع 2 دومين' in text and '3 دومين' in text)
        check('v23 كامل: قسم الانتهاء موسوم «حسب آخر فحص»',
              'حسب آخر فحص' in text)
        i_gone = text.find('gone.com')
        i_near = text.find('near.com')
        check('v23 كامل: المنتهي (-3) قبل القريب (10) — الأقرب أولًا',
              0 <= i_gone < i_near)
        check('v23 كامل: المنتهي بيتصاغ «انتهت»',
              'انتهت يوم %s' % d(-3) in text)
        check('v23 كامل: القريب بيتصاغ بأيامه', 'فاضل 10 يوم' in text)
        check('v23 كامل: حد النافذة 45 يوم داخل (تسجيل gone)',
              'فاضل 45 يوم' in text)
        check('v23 كامل: بره النافذة (100/200 يوم) مش بيظهر كأسماء بنود',
              'فاضل 100 يوم' not in text and 'فاضل 200 يوم' not in text)
        check('v23 كامل: تاريخ مش معروف بيتحذر عنه بصراحة',
              'مش \n' not in text and 'تاريخ انتهائه مش' in text)

    # ================================= إعادة حساب الأيام من التاريخ ==
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'expiry-watch.json', {
            'x.com': {'cert': {'expires': d(30), 'last_alert': None},
                      'domain': {'expires': d(30), 'last_alert': None},
                      'since': 's', 'updated': 'u'}})
        items, n_dom, unknown = D.expiry_items(D.read_watch(td, 'expiry'), NOW)
        check('v23 أيام: بندين (شهادة+تسجيل) كل واحد 30 يوم بالظبط',
              len(items) == 2 and all(i[0] == 30 for i in items)
              and n_dom == 1 and unknown == 0, items)
        later = NOW + timedelta(days=5)
        items2, _, _ = D.expiry_items(D.read_watch(td, 'expiry'), later)
        check('v23 أيام: بعد 5 أيام الأيام بقت 25 (إعادة حساب مش مخزنة)',
              all(i[0] == 25 for i in items2))

    # ==================================== ملفات ناقصة = «مش مفعّلة» ==
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'leak-watch.json', {
            'a@x.com': {'breaches': [], 'since': 's', 'updated': 'u'}})
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 ناقص: ملف واحد فيه عنصر = نسخة كاملة', quiet is False)
        check('v23 ناقص: التسريبات بتتابع إيميل واحد وصفر اختراقات',
              'بتتابع 1 إيميل' in text and '0 اختراق' in text)
        check('v23 ناقص: 3 أقسام «مش مفعّلة لسه»',
              text.count('مش مفعّلة لسه') == 3, text.count('مش مفعّلة لسه'))
        check('v23 ناقص: مفيش أرقام متخترعة في الأقسام الغايبة',
              'بتتابع 0' not in text)

    # ======================================== فاضي/تالف = نسخة هادية ==
    with tempfile.TemporaryDirectory() as td:
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 فاضي: مفيش ملفات خالص = نسخة هادية', quiet is True)
        check('v23 فاضي: الهادية فيها «كل حاجة هادية» وإرشاد التفعيل',
              'كل حاجة هادية' in text and '/expiry track' in text
              and '/lookalike track' in text)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'leak-watch.json'), 'w') as f:
            f.write('{مش JSON')
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 تالف: ملف تالف مش بيوقع الملخص وبيرجع هادي',
              quiet is True and 'كل حاجة هادية' in text)
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'expiry-watch.json', {})
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 فاضي: ملف موجود بس watched فاضي = هادي برضه',
              quiet is True)

    # ============================== انتهاء متابَع بس مفيش قريب ======
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'expiry-watch.json', {
            'far.com': {'cert': {'expires': d(90), 'last_alert': None},
                        'domain': {'expires': d(90), 'last_alert': None},
                        'since': 's', 'updated': 'u'}})
        text, quiet = D.compose_digest(td, now=NOW)
        check('v23 بعيد: متابعة شغالة بس مفيش قريب = كامل وبيقول مفيش',
              quiet is False and 'مفيش شهادات أو تسجيلات بتنتهي' in text)

    # =================================================== main/CLI ===
    with tempfile.TemporaryDirectory() as td:
        full_fixtures(td)
        out = os.path.join(td, 'digest.txt')
        rc = D.main(['digest.py', 'compose', td, out])
        body = open(out, encoding='utf-8').read()
        check('v23 CLI: compose بيكتب الملف وبيرجع 0',
              rc == 0 and 'ملخصك الأسبوعي' in body)
        check('v23 CLI: استخدام غلط بيرجع 2', D.main(['digest.py']) == 2)

    # ============================================= مصدر digest.py ===
    src = open(os.path.join(ROOT, 'scanner', 'digest.py'),
               encoding='utf-8').read()
    check('v23 مصدر: مفيش أي جلب شبكي في digest.py',
          'urllib' not in src and 'socket' not in src
          and 'requests' not in src)
    check('v23 مصدر: قراءة الملفات بدالة leak_track نفسها',
          'load_watch = leak_track.load_watch' in src)
    check('v23 مصدر: حساب الأيام بدالة expiry_track نفسها',
          'days_left = expiry_track.days_left' in src)


def run_bot_tests(B):
    CHAT, OWNER = 555, 123
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))

    calls = []
    _orig_gh = B.gh
    B.GH_TOKEN = 'test-gh-token'  # إعدادات وهمية — dispatch_digest بيقرا
    B.GH_REPO = 'owner/repo'       # الجلوبالز دي وقت النداء مش الاستيراد

    def fake_gh_ok(method, path, params=None, raw=False):
        calls.append((method, path, params))
        return b''  # 204 No Content بتاعة dispatches الناجحة

    B.gh = fake_gh_ok
    sent.clear()
    B.handle_command(CHAT, OWNER, '/digest')
    check('v23 بوت: /digest بيبعت طلب dispatch واحد',
          len(calls) == 1, calls)
    if calls:
        m, p, params = calls[0]
        check('v23 بوت: الإرسال POST على digest.yml dispatches',
              m == 'POST' and p.endswith(
                  '/actions/workflows/digest.yml/dispatches'), p)
        check('v23 بوت: الإرسال ref=main ومن غير inputs (مفيش HMAC)',
              params == {'ref': 'main'}, params)
    check('v23 بوت: الرد بيقول هيوصل في دقايق وبييجي كل جمعة',
          sent and 'هيوصلك هنا في خلال' in sent[-1][1]
          and 'كل جمعة' in sent[-1][1], sent[-1][1] if sent else '')

    def fake_gh_fail(method, path, params=None, raw=False):
        return None

    B.gh = fake_gh_fail
    sent.clear()
    B.handle_command(CHAT, OWNER, '/digest')
    check('v23 بوت: فشل GitHub بيتقال بصراحة ومفيش وعد كاذب',
          sent and sent[-1][1].startswith('⚠️')
          and 'ما وصلش' in sent[-1][1], sent[-1][1] if sent else '')
    B.gh = _orig_gh

    # ============================================== البطاقة والأسلاك ==
    rep = B.SEC_ACT['reports']
    check('v23 بوت: بطاقة «الملخص الأسبوعي» في قسم التقارير',
          ('🗞️ الملخص الأسبوعي', ('cmd', '/digest')) in rep)
    check('v23 بوت: شرح القسم بيذكر الملخص الأسبوعي والجمعة',
          'الملخص الأسبوعي' in B.SEC_TEXT['reports']
          and 'جمعة' in B.SEC_TEXT['reports'])
    check('v23 بوت: HELP فيه /digest', '/digest — الملخص الأسبوعي' in B.HELP)


def run_workflow_tests():
    yml = open(os.path.join(ROOT, '.github', 'workflows', 'digest.yml'),
               encoding='utf-8').read()
    check('v23 workflow: جدول جمعة 07:13 UTC',
          'cron: "13 7 * * 5"' in yml)
    check('v23 workflow: workflow_dispatch موجود (لطلب /digest)',
          'workflow_dispatch:' in yml)
    check('v23 workflow: بيجيب الملفات الأربعة من intel-data',
          'intel-data' in yml and all(
              f in yml for f in ('leak-watch.json', 'footprint-watch.json',
                                 'expiry-watch.json',
                                 'lookalike-watch.json')))
    check('v23 workflow: بيشغّل digest.py compose',
          'scanner/digest.py compose' in yml)
    check('v23 workflow: الإرسال للمالك بس (OWNER_CHAT_ID + sendMessage)',
          'OWNER_CHAT_ID' in yml and 'sendMessage' in yml
          and 'chat_id=${OWNER_CHAT}' in yml)
    check('v23 workflow: قراءة بس — مفيش حفظ راجع على intel-data',
          'contents: read' in yml and 'git push' not in yml)
    try:
        import yaml
        doc = yaml.safe_load(yml)
        check('v23 workflow: YAML سليم واسم الـ workflow digest',
              doc.get('name') == 'digest')
    except ImportError:
        check('v23 workflow: YAML (pyyaml مش متاح هنا — اتخطى)', True)


Dmod = load('digestmod23', 'scanner/digest.py')
run_digest_tests(Dmod)

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    Bmod = load('botmod23', 'bot/bot.py')
    run_bot_tests(Bmod)
run_workflow_tests()

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v23: كلها عدّت ✅')
