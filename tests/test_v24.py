#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v24 — «تنبيهات ثغرات تقنياتي» (/stack + cvewatch).

طلب المالك: تنبيهات CVE مخصصة لتقنيات مواقعي نفسها — البوت
بيستخرج المنتجات من نتائج آخر فحص، والتتبّع اليومي على NVD
بينبّه بالجديد الخطير بس.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V24.md —
الاختبارات هنا وحدات ببدائل محلية على ردود حقيقية ملتقطة حيًا):
- NVD API 2.0 من غير مفتاح: عيّنة keywordSearch=WordPress
  بنافذة نشر 8 أيام حقيقية محفوظة في
  nvd_keyword_wordpress_pubwindow.json ‏(20 ثغرة راجعة من 216
  إجمالًا وقت الالتقاط، بدرجات مختلطة ومن غير درجات) — الفك
  والفلترة بيتركّبوا عليها نفسها.
- إثبات حي وقت البناء (بره الاختبارات): cve_track.py
  register-target على wordpress@6.4.2 + nginx زرع أساس حقيقي
  (116 + 10 معرّفات مستحقة) وcheck فوري بعده رجّع صفر تنبيهات.

التشغيل:  python3 tests/test_v24.py
"""
import importlib.util
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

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


def sample(name):
    with open(os.path.join(ROOT, 'tests', 'samples', name), 'rb') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

CT = load('cve_track', 'scanner/cve_track.py')
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import leak_track as LT  # noqa: E402

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
NO_SLEEP = lambda s: None  # noqa: E731

# تثبيت «دلوقتي» جوه register/check على نفس تاريخ الالتقاط عشان
# نافذة الـ 8 أيام متزحفش مع ساعة التشغيل الحقيقية.
_orig_fetch = CT.fetch_product


def fixed_fetch(keyword, fetcher=None, sleeper=None):
    return _orig_fetch(keyword, fetcher=fetcher, sleeper=sleeper, now=NOW)


CT.fetch_product = fixed_fetch


def mk_cve(cid, score, desc, pub='2026-11-28T10:00:00.000', mod=None):
    c = {'id': cid, 'published': pub, 'lastModified': mod or pub,
         'descriptions': [{'lang': 'en', 'value': desc}]}
    if score is not None:
        c['metrics'] = {'cvssMetricV31': [
            {'cvssData': {'baseScore': score, 'baseSeverity': 'X'}}]}
    return {'cve': c}


def page(cves, total=None):
    return {'totalResults': len(cves) if total is None else total,
            'vulnerabilities': cves}


def kw_fetcher(table):
    """fetcher بديل: جدول كلمة مفتاحية → صفحة؛ صفحات تالية فاضية."""
    def fetch(params):
        if params.get('startIndex'):
            return page([], total=table.get(params['keywordSearch'],
                                            page([]))['totalResults'])
        return table[params['keywordSearch']]
    return fetch


# ================================================= عيّنة NVD الحقيقية ==
SAMPLE = json.loads(sample('nvd_keyword_wordpress_pubwindow.json'))
entries = CT.parse_nvd_page(SAMPLE)
check('NVD حقيقي: الفك بيطلع 20 ثغرة بمعرّفات CVE سليمة',
      len(entries) == 20 and all(e['id'].startswith('CVE-') for e in entries),
      len(entries))
by_id = {e['id']: e for e in entries}
check('NVD حقيقي: الدرجات بتتقرأ من v3.1 وv4.0، والغايبة None (مش متخترعة)',
      by_id['CVE-2026-125294']['score'] == 9.8
      and by_id['CVE-2026-122090']['score'] == 8.4
      and by_id['CVE-2026-107592']['score'] is None)
high = {e['id'] for e in entries if CT.alert_worthy(e, None)}
check('NVD حقيقي: المستحق بالدرجة بس (≥7) هو الخمسة المتوقعين بالحرف',
      high == {'CVE-2026-125294', 'CVE-2026-129083', 'CVE-2026-131782',
               'CVE-2026-135446', 'CVE-2026-122090'}, high)
check('مطابقة الإصدار: حدود كلمة — 3.3.2 بتطابق و3.3.20 و9.9.9 لأ',
      CT.matches_version(by_id['CVE-2026-134748'], '3.3.2')
      and not CT.matches_version(by_id['CVE-2026-134748'], '3.3.20')
      and not CT.matches_version(by_id['CVE-2026-134748'], '9.9.9')
      and not CT.matches_version(by_id['CVE-2026-134748'], None))
check('الاستحقاق: متوسطة (5.3) بذكر الإصدار تستحق، ومن غيره لأ — '
      'وعديمة الدرجة بذكر إصدارها تستحق',
      CT.alert_worthy(by_id['CVE-2026-134748'], '3.3.2')
      and not CT.alert_worthy(by_id['CVE-2026-134748'], None)
      and CT.alert_worthy(by_id['CVE-2026-107592'], '4.16.2'))
old = dict(by_id['CVE-2026-125294'], published='2020-01-01', modified='2020-01-02')
recent_mod = dict(by_id['CVE-2026-125294'], published='2020-01-01',
                  modified='2026-11-28')
from datetime import timedelta  # noqa: E402
_w0 = NOW - timedelta(days=CT.WINDOW_DAYS)
check('النافذة: قديم نشرًا وتعديلًا بره، وقديم نشرًا حديث تعديلًا جوه',
      not CT._in_window(old, _w0, NOW) and CT._in_window(recent_mod, _w0, NOW))


def sample_fetcher(params):
    if params.get('startIndex'):
        return page([], total=SAMPLE['totalResults'])
    return SAMPLE


got, ok = _orig_fetch('WordPress', fetcher=sample_fetcher, sleeper=NO_SLEEP,
                      now=NOW)
check('جلب منتج على العيّنة الحقيقية: ناجح وكل الراجع جوه النافذة ومتفك تكراره',
      ok and len(got) == 20 and len({e['id'] for e in got}) == 20, len(got or []))


def boom(params):
    raise RuntimeError('NVD down')


got2, ok2 = _orig_fetch('WordPress', fetcher=boom, sleeper=NO_SLEEP, now=NOW)
check('جلب منتج وNVD واقع: (None, False) — فشل كلي مش نتيجة جزئية',
      got2 is None and ok2 is False)

# ================================================= الهدف القانوني ==
prods = CT.parse_target('track:wordpress@6.4.2,nginx,php@8.1.2')
check('الهدف: فك track:slug@version بيطلع الاسم والكلمة والإصدار',
      prods and [p['slug'] for p in prods] == ['wordpress', 'nginx', 'php']
      and prods[0]['version'] == '6.4.2' and prods[1]['version'] is None
      and prods[0]['keyword'] == 'WordPress')
check('الهدف: صيغ فاسدة بتترفض كلها (من غير track: / slug مجهول / فاضي / مكرر)',
      CT.parse_target('wordpress@6.4.2') is None
      and CT.parse_target('track:nosuchproduct') is None
      and CT.parse_target('track:') is None
      and CT.parse_target('track:nginx,nginx') is None
      and CT.parse_target('track:' + ','.join(['nginx'] * 1 + ['php', 'mysql',
                              'mariadb', 'drupal', 'joomla', 'magento',
                              'openssl', 'laravel', 'django', 'caddy',
                              'plesk', 'jquery'])) is None)  # 13 منتج > السقف

# ================================================= التسجيل والفحص ==
WP_HI = mk_cve('CVE-2026-900001', 9.1, 'WordPress core flaw in widget handling.')
WP_LO = mk_cve('CVE-2026-900002', 4.2, 'WordPress minor issue in a plugin.')
WP_MED_VER = mk_cve('CVE-2026-900003', 5.5,
                    'Plugin for WordPress 6.4.2 allows stored XSS via shortcode.')
WP_NEW_HI = mk_cve('CVE-2026-900004', 8.0, 'WordPress auth bypass in REST route.',
                   pub='2026-11-29T08:00:00.000')

with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'stack-watch.json')
    st = os.path.join(td, 'status.txt')
    f1 = kw_fetcher({'WordPress': page([WP_HI, WP_LO, WP_MED_VER])})
    n, seeded = CT.register_target('track:wordpress@6.4.2', wp, st,
                                   fetcher=f1, sleeper=NO_SLEEP)
    w = CT.load_watch(wp)
    e = w['watched']['wordpress']
    check('تسجيل: منتج واحد اتزرع أساسه بالمستحق بس (العالي + ذاكر الإصدار)',
          n == 1 and seeded == 1 and e['seeded'] is True
          and e['known_ids'] == ['CVE-2026-900001', 'CVE-2026-900003'],
          e.get('known_ids'))
    status = open(st, encoding='utf-8').read()
    check('تسجيل: status.txt في اسم المنتج وإصداره وعدد الأساس وتحذير التقريبية',
          'WordPress 6.4.2' in status and 'الأساس: 2' in status
          and 'تقريبية' in status)
    # فحص بنفس البيانات: صمت
    out = os.path.join(td, 'out')
    n1 = CT.check(wp, out, fetcher=f1, sleeper=NO_SLEEP)
    check('فحص: نفس بيانات الأساس = صفر تنبيهات وملف تنبيهات فاضي',
          n1 == 0 and open(os.path.join(out, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    # ثغرة عالية جديدة: تنبيه واحد بصيغة v18 المختصرة
    wp2 = os.path.join(out, 'stack-watch.json')
    out2 = os.path.join(td, 'out2')
    f2 = kw_fetcher({'WordPress': page([WP_HI, WP_LO, WP_MED_VER, WP_NEW_HI])})
    n2 = CT.check(wp2, out2, fetcher=f2, sleeper=NO_SLEEP)
    alerts = open(os.path.join(out2, 'alerts.txt'), encoding='utf-8').read()
    check('فحص: عالية جديدة = تنبيه بالمعرّف والدرجة والشريط والرابط و«راجعها»',
          n2 == 1 and 'CVE-2026-900004' in alerts and '8.0/10' in alerts
          and 'عالية' in alerts
          and 'https://nvd.nist.gov/vuln/detail/CVE-2026-900004' in alerts
          and 'راجعها' in alerts and 'تقريبية' in alerts, alerts[:120])
    check('فحص: القديم مش بيتنبّه عنه، والأساس اتحدّث بالجديد',
          'CVE-2026-900001' not in alerts
          and 'CVE-2026-900004' in CT.load_watch(
              os.path.join(out2, 'stack-watch.json'))['watched']['wordpress']['known_ids'])
    # نفس الحالة تاني: صمت (مفيش تكرار)
    n3 = CT.check(os.path.join(out2, 'stack-watch.json'),
                  os.path.join(td, 'out3'), fetcher=f2, sleeper=NO_SLEEP)
    check('فحص: نفس الحالة تاني يوم = صفر (مفيش سبام)',
          n3 == 0)
    # فشل NVD: الأساس محفوظ بالحرف ومفيش تنبيه
    wp4 = os.path.join(out2, 'stack-watch.json')
    before = CT.load_watch(wp4)['watched']['wordpress']['known_ids']
    n4 = CT.check(wp4, os.path.join(td, 'out4'), fetcher=boom,
                  sleeper=NO_SLEEP)
    after = CT.load_watch(os.path.join(td, 'out4', 'stack-watch.json'))['watched']['wordpress']['known_ids']
    check('فحص: فشل NVD = صفر تنبيهات والأساس زي ما هو بالحرف (مفيش فيضان بعده)',
          n4 == 0 and after == before)
    # تسجيل فشل زرعه: seeded=False، وأول فحص ناجح بيزرع بصمت
    wp5 = os.path.join(td, 'w5.json')
    n5, s5 = CT.register_target('track:wordpress@6.4.2', wp5,
                                os.path.join(td, 's5.txt'), fetcher=boom,
                                sleeper=NO_SLEEP)
    e5 = CT.load_watch(wp5)['watched']['wordpress']
    n6 = CT.check(wp5, os.path.join(td, 'out6'), fetcher=f1, sleeper=NO_SLEEP)
    e6 = CT.load_watch(os.path.join(td, 'out6', 'stack-watch.json'))['watched']['wordpress']
    check('تسجيل فاشل الزرع: seeded=False وأول فحص ناجح بيزرع بصمت من غير تنبيه',
          n5 == 1 and s5 == 0 and e5['seeded'] is False
          and n6 == 0 and e6['seeded'] is True
          and e6['known_ids'] == ['CVE-2026-900001', 'CVE-2026-900003'])
    # متوسطة جديدة من غير ذكر إصدار: مش مستحقة
    WP_MED_PLAIN = mk_cve('CVE-2026-900005', 5.0, 'Some WordPress plugin issue.',
                          pub='2026-11-29T09:00:00.000')
    f3 = kw_fetcher({'WordPress': page([WP_HI, WP_MED_VER, WP_MED_PLAIN])})
    n7 = CT.check(os.path.join(td, 'out6', 'stack-watch.json'),
                  os.path.join(td, 'out7'), fetcher=f3, sleeper=NO_SLEEP)
    check('فحص: متوسطة جديدة من غير ذكر الإصدار = مش مستحقة (صمت)',
          n7 == 0)

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod24', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, dispatched = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda *a, **k: None
    answered = []
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    B.dispatch = lambda tool, target, c, u: (dispatched.append((tool, target))
                                             or (7, None))

    def reset():
        sent.clear(); dispatched.clear(); answered.clear()
        B.sessions.clear()

    def tap(data):
        cb = {'id': 'cbq', 'data': data, 'from': {'id': OWNER},
              'message': {'chat': {'id': CHAT}, 'message_id': 42}}
        B.handle_callback(cb)

    def all_cbs(markup):
        return [b['callback_data'] for row in (markup or {}).get('inline_keyboard', [])
                for b in row if 'callback_data' in b]

    F = lambda tools, title, ev='': {'tools': tools, 'title': title,  # noqa: E731
                                     'evidence': ev, 'target': 'example.com',
                                     'severity': 'معلوماتية'}
    TECH = [F(['cmseek'], 'CMSEEK WordPress 6.4.2 via generator'),
            F(['recon'], 'تقنيات من WhatWeb: WordPress 6.4.2, PHP 8.1.2, nginx 1.24.0'),
            F(['httpx'], 'https://example.com [200] [Shop] [WordPress:6.4.2,PHP:8.1.2] [nginx]'),
            F(['wpscan'], 'إصدار ووردبريس: 6.4.2 (الأحدث)'),
            F(['nmap'], '443/tcp open https Apache httpd 2.4.49')]
    prods = B.extract_stack(TECH, cap=None)
    pmap = {p['slug']: p for p in prods}
    check('استخراج: 4 منتجات من 5 نتائج بصمات، والإصدارات صح',
          set(pmap) == {'wordpress', 'nginx', 'php', 'apache'}
          and pmap['wordpress']['version'] == '6.4.2'
          and pmap['nginx']['version'] == '1.24.0'
          and pmap['php']['version'] == '8.1.2'
          and pmap['apache']['version'] == '2.4.49', list(pmap))
    check('استخراج: التكرار عبر المصادر بيندمج وأدواته بتتجمع',
          set(pmap['wordpress']['tools']) == {'cmseek', 'recon', 'httpx', 'wpscan'})
    check('استخراج: الهدف القانوني بيتبني بصيغة track:slug@version',
          B.stack_target(B.extract_stack(TECH))
          == 'track:wordpress@6.4.2,nginx@1.24.0,apache@2.4.49,php@8.1.2')
    check('استخراج: ذكر اسم في عنوان قالب nuclei لوحده مش منتج (مش أداة بصمة)',
          B.extract_stack([F(['nuclei'], '[wordpress-login] [http] [info]')],
                          cap=None) == [])
    tom = B.extract_stack([F(['nmap'], '8080/tcp open http Apache Tomcat 9.0.1')],
                          cap=None)
    check('استخراج: Apache Tomcat بيطلع Tomcat بس — مش خادم Apache وهمي',
          [p['slug'] for p in tom] == ['tomcat'] and tom[0]['version'] == '9.0.1')
    check('استخراج: نتائج من غير بصمات = قائمة فاضية (مش منتجات وهمية)',
          B.extract_stack([F(['zap'], 'غياب ترويسة أمان عامة')], cap=None) == [])
    many = [F(['httpx'], 'https://x [200] [%s:%s]' % (n, v)) for n, v in
            [('WordPress', '6.0'), ('nginx', '1.0'), ('PHP', '8.0'),
             ('Joomla', '4.0'), ('Drupal', '10.0'), ('Magento', '2.4'),
             ('MySQL', '8.0'), ('OpenSSL', '3.0'), ('Laravel', '10.0'),
             ('Django', '4.2'), ('Tomcat', '9.0'), ('MariaDB', '10.6'),
             ('PostgreSQL', '15.0'), ('jQuery', '3.6'), ('Bootstrap', '5.3')]]
    capped = B.extract_stack(many)
    cslugs = {p['slug'] for p in capped}
    check('استخراج: السقف 12 والأولوية للإصدار والخادم (jQuery/Bootstrap بره)',
          len(capped) == 12 and 'wordpress' in cslugs and 'tomcat' in cslugs
          and 'jquery' not in cslugs and 'bootstrap' not in cslugs,
          sorted(cslugs))
    rt = CT.parse_target(B.stack_target(B.extract_stack(TECH)))
    check('توافق الكتالوجين: هدف البوت بيتفك في الـ scanner بنفس المنتجات',
          rt and [(p['slug'], p['version']) for p in rt]
          == [(p['slug'], p['version']) for p in B.extract_stack(TECH)])
    check('توافق الكتالوجين: نفس الـ slugs وكلمات NVD في البوت والـ scanner',
          set(CT.CATALOG) == {c[0] for c in B.STACK_CATALOG}
          and all(CT.CATALOG[c[0]] == (c[1], c[2]) for c in B.STACK_CATALOG))

    # ---- تدفق /stack ----
    FILES = {}

    def fake_files(rid):
        return FILES.get(rid, {'findings': None, 'report_ar': None,
                               'explained': None, 'pdf': None,
                               'findings_json': None, 'error': 'stub'})
    B.run_files = fake_files

    def mkjob(kind, target, rid, status='done'):
        jid = B.new_job(OWNER, CHAT, kind, target)
        B.set_job(jid, status=status, run_id=rid)
        return jid

    def fdict(tool, domain, findings):
        return {'findings': 'x', 'report_ar': b'r', 'explained': None,
                'pdf': None,
                'findings_json': {'domain': domain, 'tool': tool,
                                  'findings': findings},
                'error': None}

    reset()
    B.handle_command(CHAT, OWNER, '/stack')
    check('/stack: مفيش فحوصات أصلًا = رد صادق بيوجّه لفحص الأول',
          bool(sent) and 'مفيش فحوصات لسه' in sent[-1][1])
    j1 = mkjob('full', 'example.com', 8001)
    FILES[8001] = fdict('full', 'example.com',
                        [F(['zap'], 'ملاحظة أمان عامة من غير بصمة تقنية')])
    reset()
    B.handle_command(CHAT, OWNER, '/stack')
    check('/stack: فحص من غير بصمات = «مفيهاش بصمات تقنيات معروفة» من غير تسجيل',
          bool(sent) and 'مفيهاش بصمات تقنيات' in sent[-1][1]
          and OWNER not in B.sessions)
    j2 = mkjob('full', 'example.com', 8002)
    FILES[8002] = fdict('full', 'example.com', TECH)
    reset()
    B.handle_command(CHAT, OWNER, '/stack')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('/stack: العرض في الرسالة نفسها — الدومين والمنتجات بالإصدارات والمصادر',
          'تقنياتك من آخر فحص — example.com' in msg
          and 'WordPress 6.4.2' in msg and 'nginx 1.24.0' in msg
          and 'Apache HTTP Server 2.4.49' in msg and 'wpscan' in msg, msg[:160])
    check('/stack: زرار «تأكيد + تتبّع الثغرات» (cfms) موجود والجلسة مستنية',
          'cfms' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'stack'
          and B.sessions[OWNER]['stack_target']
          == 'track:wordpress@6.4.2,nginx@1.24.0,apache@2.4.49,php@8.1.2')
    tap('cfms')
    check('cfms: بيبعت الهدف القانوني لوظيفة stack وبيقفل الجلسة',
          dispatched == [('stack', 'track:wordpress@6.4.2,nginx@1.24.0,apache@2.4.49,php@8.1.2')]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfms')
    check('cfms من غير جلسة: رد صادق بيوجّه لـ /stack الأول',
          bool(answered) and 'مفيش قائمة تقنيات' in (answered[-1][1] or ''))
    check('الربط: /stack في HELP وبطاقة cmd في قسم الويب وتصنيف الشغلانة',
          '/stack' in B.HELP
          and ('🛡️ تنبيهات ثغرات تقنياتي', ('cmd', '/stack')) in B.SEC_ACT['web']
          and 'منتج' in B.target_label('stack', 'track:wordpress@6.4.2,nginx'))
    # v74 adaptation (AUDIT-V74.md): مهلة stack بقت مهلة وظيفتها
    # (30 دقيقة) + 900ث هامش زي باقي المهلات.
    check('التصميم الموثق: stack مش وضع فحص في TOOL_NAMES (زي /diff)',
          'stack' not in B.TOOL_NAMES and B.TIMEOUTS.get('stack') == 2700)
    _rows, elig = B._diff_eligible(OWNER)
    check('شغلانات stack نفسها مش بتتحسب فحوصات مواقع في الاستخراج/الفرق',
          all(j[3] != 'stack' for j in elig))

# ==================================================== الـ workflows ==
scan_yml = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
                encoding='utf-8').read()
check('scan.yml: وظيفة stack مخصصة بشرط tool == stack',
      '  stack:' in scan_yml and "inputs.tool == 'stack'" in scan_yml)
check('scan.yml: الوظيفة العامة بتستبعد stack',
      "inputs.tool != 'stack'" in scan_yml)
check('scan.yml: تسجيل الأساس stack-watch.json على intel-data',
      'cve_track.py register-target' in scan_yml
      and 'stack-watch.json' in scan_yml and 'HEAD:intel-data' in scan_yml)
check('scan.yml: تحقق قائمة المنتجات بسقف 12 ({0,11}) وبادئة track:',
      '{0,11}' in scan_yml and 'track:' in scan_yml)
cw = open(os.path.join(ROOT, '.github', 'workflows', 'cvewatch.yml'),
          encoding='utf-8').read()
check('cvewatch.yml: جدول يومي 29 8 * * *', 'cron: "29 8 * * *"' in cw)
check('cvewatch.yml: بيشغّل cve_track.py check وبيحفظ الأساس',
      'cve_track.py check' in cw and 'stack-watch.json' in cw
      and 'HEAD:intel-data' in cw)
check('cvewatch.yml: التنبيه لما alerts.txt فيه محتوى بس وللمالك',
      '-s out/alerts.txt' in cw and 'OWNER_CHAT_ID' in cw)
try:
    import yaml
    d1 = yaml.safe_load(scan_yml)
    d2 = yaml.safe_load(cw)
    # v29 adaptation (documented in TESTS-V29.md): the dedicated
    # 'nightwatch' job joined scan.yml — the job count grew by that one.
    # v31 adaptation (documented in TESTS-V31.md): the dedicated
    # 'namewatch' job joined scan.yml — the job count grew by that one.
    # v32 adaptation (documented in TESTS-V32.md): the dedicated
    # 'impersonate' job joined scan.yml — the job count grew by that one.
    # v35 adaptation (documented in TESTS-V35.md): the dedicated
    # 'pastewatch' job joined scan.yml — the job count grew by that one.
    # v36 adaptation (documented in TESTS-V36.md): the dedicated
    # 'investigate' job joined scan.yml — the job count grew by that one.
    # v37 adaptation (documented in TESTS-V37.md): the dedicated
    # 'docwatch' job joined scan.yml — the count grew by that one.
    check('الـ workflows YAML سليم والوظائف موجودة (35 في scan)',
          'stack' in d1['jobs'] and len(d1['jobs']) == 35
          and 'cvewatch' in d2['jobs'])
except ImportError:
    check('الـ workflows YAML سليم والوظائف موجودة (10 في scan)',
          'stack:' in scan_yml and 'cvewatch:' in cw)

print()
if FAIL:
    print('اختبارات v24: فشل %d — %s' % (len(FAIL), '، '.join(FAIL)))
    raise SystemExit(1)
print('اختبارات v24: كلها عدّت ✅')
