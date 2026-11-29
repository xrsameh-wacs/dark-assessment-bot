#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v30 — «التقرير التنفيذي الشهري» (/execreport + monthlyexec.yml).

التقرير بيتجمع من ملفات المتابعة الستة على intel-data (expiry /
leak / footprint / lookalike / stack-watch + nightwatch) — مفيش
شبكة في المُجمّع: ملفات وهمية ببيانات معروفة بالظبط في مجلد مؤقت،
وحساب الأيام بيتأكد حسابيًا بتثبيت «النهاردة». الـ PDF الحقيقي
بيتولد بنفس ماكينة v11: لو حزمة الـ PDF متاحة في البيئة بيتحقق
منه فعليًا (صفحات + حجم + طبقة نص فيها عناوين الأقسام بعد
التشكيل بـ pypdf)، ولو مش متاحة بيتحقق من التخطي الصريح
(بيرجع False والملخص بيتبنى برضه). جانب البوت: gh وهمي بيسجل
طلبات الإرسال — الإرسال لازم يروح لـ monthlyexec.yml dispatches
من غير inputs ومن غير توقيع HMAC (موثق في TESTS-V30.md).

التشغيل:  python3 tests/test_v30.py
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
# منع محاولة تثبيت pip جوه الاختبارات: الـ PDF يا متاح يا بيتخطى
os.environ['PDFREPORT_NO_BOOTSTRAP'] = '1'

NOW = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)


def d(days):
    return (NOW + timedelta(days=days)).strftime('%Y-%m-%d')


def write_watch(dirpath, name, watched, extra=None):
    data = {'version': 1, 'updated': 'x', 'watched': watched}
    if extra:
        data.update(extra)
    with open(os.path.join(dirpath, name), 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False)


def rich_fixtures(dirpath):
    write_watch(dirpath, 'expiry-watch.json', {
        'tuttosport.ly': {'cert': {'expires': d(12), 'last_alert': None},
                          'domain': {'expires': d(300), 'last_alert': None},
                          'since': 's', 'updated': 'u'},
        'oldsite.com': {'cert': {'expires': d(-5), 'last_alert': None},
                        'domain': {'expires': d(50), 'last_alert': None},
                        'since': 's', 'updated': 'u'},
        'far.com': {'cert': {'expires': d(200), 'last_alert': None},
                    'domain': {'expires': None, 'last_alert': None},
                    'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'leak-watch.json', {
        'sameh@x.com': {'breaches': ['Adobe', 'LinkedIn', 'Dropbox'],
                        'since': 's', 'updated': 'u'},
        'work@x.com': {'breaches': ['Canva'], 'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'footprint-watch.json', {
        '+201095488456': {'sources': ['https://a', 'https://b'],
                          'since': 's', 'checked_at': 'c'},
        '+201000000002': {'sources': [], 'since': 's', 'checked_at': 'c'}})
    write_watch(dirpath, 'lookalike-watch.json', {
        'tuttosport.ly': {'resolving': ['tuttosport-login.ly',
                                        'tutt0sport.ly'],
                          'since': 's', 'updated': 'u'},
        'far.com': {'resolving': [], 'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'stack-watch.json', {
        'wordpress': {'name': 'WordPress', 'keyword': 'wordpress',
                      'version': '6.4.2',
                      'known_ids': ['CVE-2024-1', 'CVE-2024-2'],
                      'seeded': True, 'since': 's', 'updated': 'u'},
        'nginx': {'name': 'nginx', 'keyword': 'nginx', 'version': None,
                  'known_ids': [], 'seeded': False,
                  'since': 's', 'updated': 'u'}})
    write_watch(dirpath, 'nightwatch.json', {
        'tuttosport.ly': {'since': 's', 'updated': 'u'}},
        {'enabled': True})


def run_exec_tests(E):
    # ================================================= تحليل غني ====
    with tempfile.TemporaryDirectory() as td:
        rich_fixtures(td)
        st = E.analyze(td, now=NOW)
        check('v30 تحليل: الإجمالي المتابَع 12 عنصر في 6 مجالات',
              st['tracked_total'] == 12
              and all(st['active'].values()), st['tracked_total'])
        items = st['expiry']['items']
        check('v30 تحليل: بنود الانتهاء 3 (منتهي + 12 + 50 يوم) '
              'والنافذة 60 بتستبعد 200/300',
              [i[0] for i in items] == [-5, 12, 50], items)
        check('v30 تحليل: الترتيب بالأقرب — المنتهي أولًا',
              items[0][1] == 'oldsite.com' and items[0][2] == 'شهادة')
        check('v30 تحليل: بند واحد تاريخه مش معروف (تسجيل far.com)',
              st['expiry']['unknown'] == 1, st['expiry']['unknown'])
        check('v30 تحليل: التسريبات — إيميلان و4 اختراقات والأكتر أولًا',
              st['leaks']['n_emails'] == 2 and st['leaks']['total'] == 4
              and st['leaks']['per_email'][0] == ('sameh@x.com', 3))
        check('v30 تحليل: البصمة — رقمان ومصدران',
              st['footprint']['n_numbers'] == 2
              and st['footprint']['total_sources'] == 2)
        check('v30 تحليل: الشبيهات — دومينان و2 بيحلوا',
              st['lookalike']['n_domains'] == 2
              and st['lookalike']['total_resolving'] == 2)
        by_slug = {p['slug']: p for p in st['stack']['products']}
        check('v30 تحليل: التقنيات — منتجان وWordPress مزروع بـ 2',
              st['stack']['n_products'] == 2
              and by_slug['wordpress']['known'] == 2
              and by_slug['wordpress']['seeded'] is True
              and by_slug['nginx']['seeded'] is False)
        check('v30 تحليل: الحارس مفعّل على tuttosport.ly',
              st['nightwatch']['enabled'] is True
              and st['nightwatch']['domains'] == ['tuttosport.ly'])
        check('v30 تحليل: الأهم = الشهادة المنتهية',
              E.most_urgent(st) is not None
              and 'oldsite.com' in E.most_urgent(st)
              and 'انتهت' in E.most_urgent(st))

        # ============================================ التوصيات ======
        recs = E.recommendations(st)
        joined = '\n'.join(recs)
        check('v30 توصيات: المنتهي أول توصية وباسمه',
              recs[0].startswith('🚨') and 'oldsite.com' in recs[0],
              recs[0] if recs else '')
        check('v30 توصيات: تجديد ≤30 يوم بيولّع وبيسمي الدومين',
              any('tuttosport.ly' in r and 'جدّد' in r for r in recs))
        check('v30 توصيات: الـ50 يوم بره عتبة التجديد العاجلة',
              not any('oldsite.com' in r and 'فاضل 50' in r
                      for r in recs))
        check('v30 توصيات: التسريبات بتولّع وبتسمي أكتر إيميل',
              any('sameh@x.com' in r and 'تحقق' in r or
                  'sameh@x.com' in r and 'خطوتين' in r for r in recs))
        check('v30 توصيات: الشبيهات اللي بتحل بتولّع وبأسمائها',
              any('tutt0sport.ly' in r for r in recs))
        check('v30 توصيات: منتج مش مزروع (nginx) بيولّع',
              any('nginx' in r for r in recs))
        check('v30 توصيات: الحارس مفعّل فمفيش توصية تفعيل',
              not any('مش مفعّل — فعّله' in r for r in recs))
        check('v30 توصيات: التاريخ المش معروف بيولّع توصية تحديث',
              any('/expiry track' in r for r in recs))
        check('v30 توصيات: مفيش «مفيش إجراءات عاجلة» مع وجود مستعجل',
              'مفيش إجراءات عاجلة' not in joined)

        # ===================================== الملخص التنفيذي =====
        lines = E.summary_lines(st)
        check('v30 ملخص: بين 5 و8 سطور', 5 <= len(lines) <= 8,
              len(lines))
        check('v30 ملخص: فيه سطر الأهم المستعجل',
              any('أهم حاجة مستعجلة' in ln and 'oldsite.com' in ln
                  for ln in lines))
        msg = E.summary_message(st)
        check('v30 رسالة: العنوان فيه الشهر بالعربي',
              'نوفمبر 2026' in msg and 'تقريري' not in msg
              and 'تقريرك التنفيذي الشهري' in msg)
        blocks = E.build_blocks(st)
        kinds = [b['kind'] for b in blocks]
        check('v30 كتل: غلاف + صندوق ملخص + 7 أقسام (6 مجالات + توصيات)',
              kinds[0] == 'banner' and 'box_title' in kinds
              and kinds.count('section') == 7, kinds.count('section'))
        all_text = '\n'.join(b.get('text', '') for b in blocks)
        check('v30 كتل: الحد الصادق مكتوب (مفيش قسم نشاط فحوصات)',
              'سجل' in all_text and 'Render' in all_text
              and 'مش هنخترع' in all_text)
        check('v30 كتل: أقسام المجالات الستة موجودة بالنص',
              all(t in all_text for t in
                  ('انتهاء الشهادات', 'وضع التسريبات', 'بصمة الأرقام',
                   'الدومينات الشبيهة', 'ثغرات تقنياتك',
                   'الحارس الليلي', 'توصيات الشهر')))

    # ===================================== حالة هادية بالكامل =====
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'expiry-watch.json', {
            'far.com': {'cert': {'expires': d(90), 'last_alert': None},
                        'domain': {'expires': d(90), 'last_alert': None},
                        'since': 's', 'updated': 'u'}})
        write_watch(td, 'nightwatch.json', {
            'far.com': {'since': 's', 'updated': 'u'}}, {'enabled': True})
        st = E.analyze(td, now=NOW)
        recs = E.recommendations(st)
        check('v30 هادي: مفيش مستعجل = توصية «مفيش إجراءات عاجلة» بس',
              len(recs) == 1 and 'مفيش إجراءات عاجلة' in recs[0], recs)
        check('v30 هادي: الأهم = None والملخص بيقول مفيش مستعجل',
              E.most_urgent(st) is None
              and any('مفيش حاجة مستعجلة' in ln
                      for ln in E.summary_lines(st)))

    # ===================================== الحارس موقوف بيولّع =====
    with tempfile.TemporaryDirectory() as td:
        write_watch(td, 'leak-watch.json', {
            'a@x.com': {'breaches': [], 'since': 's', 'updated': 'u'}})
        st = E.analyze(td, now=NOW)
        recs = E.recommendations(st)
        check('v30 حارس: موقوف/غايب بيولّع توصية التفعيل',
              any('الحارس الليلي مش مفعّل' in r for r in recs), recs)
        check('v30 حارس: صفر اختراقات مبيولّعش توصية تسريبات',
              not any('اختراق معروف على إيميلاتك' in r for r in recs))

    # ============================================ حالة فاضية ======
    with tempfile.TemporaryDirectory() as td:
        st = E.analyze(td, now=NOW)
        check('v30 فاضي: مفيش ملفات = صفر متابَع ومفيش مجال مفعّل',
              st['tracked_total'] == 0
              and not any(st['active'].values()))
        blocks = E.build_blocks(st)
        all_text = '\n'.join(b.get('text', '') for b in blocks)
        check('v30 فاضي: الكتل فيها «لسه مفيش متابعات» وإرشاد التفعيل',
              'لسه مفيش متابعات' in all_text
              and '/nightwatch' in all_text
              and '/expiry track' in all_text)
        check('v30 فاضي: رسالة الملخص نبضة صريحة',
              'لسه مفيش متابعات مفعّلة' in E.summary_message(st))
        check('v30 فاضي: مفيش أرقام متخترعة في الكتل',
              'بتتابع 0' not in all_text and 'متابَع 0' not in all_text)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'leak-watch.json'), 'w') as f:
            f.write('{مش JSON')
        st = E.analyze(td, now=NOW)
        check('v30 تالف: ملف تالف مش بيوقع التقرير وبيتحسب فاضي',
              st['tracked_total'] == 0)

    # =================================================== الـ PDF ====
    with tempfile.TemporaryDirectory() as td:
        rich_fixtures(td)
        out_pdf = os.path.join(td, 'exec.pdf')
        ok, msg, st = E.build_report(td, out_pdf, now=NOW)
        check('v30 PDF: رسالة الملخص بتتبنى دايمًا وفيها الشهر',
              'نوفمبر 2026' in msg and 'oldsite.com' in msg)
        stack_ok = False
        try:
            import fpdf  # noqa: F401
            import arabic_reshaper  # noqa: F401
            import bidi  # noqa: F401
            stack_ok = True
        except Exception:
            stack_ok = False
        if ok and stack_ok:
            data = open(out_pdf, 'rb').read()
            check('v30 PDF: اتكتب فعليًا — توقيع PDF وحجم سليم (>5KB)',
                  data[:4] == b'%PDF' and len(data) > 5000, len(data))
            try:
                from pypdf import PdfReader
                import arabic_reshaper
                rdr = PdfReader(out_pdf)
                txt = '\n'.join((p.extract_text() or '')
                                for p in rdr.pages)
                titles = ('التقرير التنفيذي الشهري', 'الملخص التنفيذي',
                          'انتهاء الشهادات والدومينات', 'وضع التسريبات',
                          'بصمة الأرقام', 'الدومينات الشبيهة',
                          'ثغرات تقنياتك', 'الحارس الليلي',
                          'توصيات الشهر')
                missing = [t for t in titles
                           if arabic_reshaper.reshape(t) not in txt]
                check('v30 PDF: أكتر من صفحة وطبقة النص فيها عناوين '
                      'الأقسام التسعة بعد التشكيل',
                      len(rdr.pages) > 1 and not missing, missing)
            except ImportError:
                check('v30 PDF: pypdf مش متاح هنا — فحص الطبقة اتخطى',
                      True)
        else:
            check('v30 PDF: حزمة الـ PDF مش متاحة = تخطي صريح '
                  '(False) والملخص اتبنى برضه', ok is False and bool(msg))
            check('v30 PDF: فحص الطبقة النصية اتخطى مع غياب الحزمة',
                  True)

    # ======================================================= CLI ====
    with tempfile.TemporaryDirectory() as td:
        rich_fixtures(td)
        out_pdf = os.path.join(td, 'e.pdf')
        out_txt = os.path.join(td, 's.txt')
        rc = E.main(['executive.py', 'build', td, out_pdf, out_txt])
        body = open(out_txt, encoding='utf-8').read()
        check('v30 CLI: build بيكتب الملخص وبيرجع 0',
              rc == 0 and 'تقريرك التنفيذي الشهري' in body)
        check('v30 CLI: استخدام غلط بيرجع 2', E.main(['executive.py']) == 2)

    # ===================================================== مصدر ====
    src = open(os.path.join(ROOT, 'scanner', 'executive.py'),
               encoding='utf-8').read()
    check('v30 مصدر: مفيش أي جلب شبكي في executive.py',
          'urllib' not in src and 'socket' not in src
          and 'requests' not in src)
    check('v30 مصدر: قراءة الملفات بدالة leak_track وحساب الأيام '
          'بدالة expiry_track', 'load_watch = leak_track.load_watch' in src
          and 'days_left = expiry_track.days_left' in src)
    check('v30 مصدر: الرسم بماكينة pdfreport بتاعة v11',
          'pdfreport.render_pdf' in src)


def run_bot_tests(B):
    CHAT, OWNER = 555, 123
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))

    calls = []
    _orig_gh = B.gh
    B.GH_TOKEN = 'tok'
    B.GH_REPO = 'owner/repo'       # الجلوبالز دي وقت النداء مش الاستيراد

    def fake_gh_ok(method, path, params=None, raw=False):
        calls.append((method, path, params))
        return b''  # 204 No Content بتاعة dispatches الناجحة

    B.gh = fake_gh_ok
    sent.clear()
    B.handle_command(CHAT, OWNER, '/execreport')
    check('v30 بوت: /execreport بيبعت طلب dispatch واحد',
          len(calls) == 1, calls)
    if calls:
        m, p, params = calls[0]
        check('v30 بوت: الإرسال POST على monthlyexec.yml dispatches',
              m == 'POST' and p.endswith(
                  '/actions/workflows/monthlyexec.yml/dispatches'), p)
        check('v30 بوت: الإرسال ref=main ومن غير inputs (مفيش HMAC)',
              params == {'ref': 'main'}, params)
    check('v30 بوت: الرد بيقول هيوصل في دقايق وبييجي أول كل شهر',
          sent and 'هيوصلك هنا في خلال' in sent[-1][1]
          and 'أول كل شهر' in sent[-1][1], sent[-1][1] if sent else '')

    def fake_gh_fail(method, path, params=None, raw=False):
        return None

    B.gh = fake_gh_fail
    sent.clear()
    B.handle_command(CHAT, OWNER, '/execreport')
    check('v30 بوت: فشل GitHub بيتقال بصراحة ومفيش وعد كاذب',
          sent and sent[-1][1].startswith('⚠️')
          and 'ما وصلش' in sent[-1][1], sent[-1][1] if sent else '')
    B.gh = _orig_gh

    # ============================================== البطاقة والأسلاك ==
    rep = B.SEC_ACT['reports']
    check('v30 بوت: بطاقة «التقرير التنفيذي الشهري» في قسم التقارير',
          ('📊 التقرير التنفيذي الشهري', ('cmd', '/execreport')) in rep)
    check('v30 بوت: شرح القسم بيذكر التقرير التنفيذي الشهري',
          'التقرير التنفيذي الشهري' in B.SEC_TEXT['reports']
          and '/execreport' in B.SEC_TEXT['reports'])
    check('v30 بوت: HELP فيه /execreport',
          '/execreport — التقرير التنفيذي الشهري' in B.HELP)


def run_workflow_tests():
    yml = open(os.path.join(ROOT, '.github', 'workflows',
                            'monthlyexec.yml'), encoding='utf-8').read()
    check('v30 workflow: جدول شهري أول الشهر 08:41 UTC',
          'cron: "41 8 1 * *"' in yml)
    check('v30 workflow: workflow_dispatch موجود (لطلب /execreport)',
          'workflow_dispatch:' in yml)
    check('v30 workflow: بيجيب الملفات الستة من intel-data',
          'intel-data' in yml and all(
              f in yml for f in ('expiry-watch.json', 'leak-watch.json',
                                 'footprint-watch.json',
                                 'lookalike-watch.json',
                                 'stack-watch.json', 'nightwatch.json')))
    check('v30 workflow: بيشغّل executive.py build',
          'scanner/executive.py build' in yml)
    check('v30 workflow: الإرسال للمالك بس — رسالة + مستند PDF',
          'OWNER_CHAT_ID' in yml and 'sendMessage' in yml
          and 'sendDocument' in yml and 'chat_id=${OWNER_CHAT}' in yml)
    check('v30 workflow: قراءة بس — مفيش حفظ راجع على intel-data',
          'contents: read' in yml and 'git push' not in yml)
    try:
        import yaml
        doc = yaml.safe_load(yml)
        check('v30 workflow: YAML سليم واسم الـ workflow monthlyexec',
              doc.get('name') == 'monthlyexec')
    except ImportError:
        check('v30 workflow: YAML (pyyaml مش متاح هنا — اتخطى)', True)


Emod = load('execmod30', 'scanner/executive.py')
run_exec_tests(Emod)

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    Bmod = load('botmod30', 'bot/bot.py')
    run_bot_tests(Bmod)
run_workflow_tests()

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v30: كلها عدّت ✅')
