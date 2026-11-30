#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v31 — «مراقبة اسمي» (/namewatch + namewatch-weekly.yml).

طلب المالك: تنبيهات بذِكر علني جديد لاسمه هو نفسه — بيبعت صيغ
اسمه بنفسه (لحد 5)، التسجيل بيزرع خط الأساس من الذِكر الحالي
بصمت، والمشغّل الأسبوعي بينبّه عن الجديد بس.

حالة المصادر الحية (موثقة في TESTS-V31.md): GDELT بيرد من
بيئة البناء لكن حدّ معدله على IP الخروج المشترك بيخليه 429
باستمرار، وDuckDuckGo Lite بيرد صفحة تحدّي — فالاختبارات هنا
بتستخدم ردود حقيقية ملتقطة ({} الفاضي، نص الـ 429، صفحة
التحدي) + عينات مبنية على المخططات الموثقة ومعلّمة كده،
وأول تشغيلة Actions هي إثبات المصدر الحي.

التشغيل:  python3 tests/test_v31.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'tests', 'samples')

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
    with open(os.path.join(SAMPLES, name), encoding='utf-8') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
os.environ['SCAN_KEY'] = 'test-scan-key-31'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
NT = load('name_track', 'scanner/name_track.py')

NAME_AR = 'سامح مختار'
NAME_EN = 'Sameh Mokhtar'
ARTLIST = sample('namewatch_gdelt_artlist.json')
RATELIMIT = sample('namewatch_gdelt_ratelimit.txt')
DDG_RESULTS = sample('namewatch_ddg_results.html')
DDG_CHALLENGE = sample('namewatch_ddg_challenge.html')

# ================================================= الهدف القانوني ==
check('الهدف: names: بصيغة واحدة ولحد السقف 5 بيتفك صح وبنفس الترتيب',
      NT.parse_target('names:' + NAME_AR) == [NAME_AR]
      and NT.parse_target('names:%s|%s' % (NAME_AR, NAME_EN)) == [NAME_AR, NAME_EN]
      and NT.parse_target('names:أأ|بب|جج|دد|هه') == ['أأ', 'بب', 'جج', 'دد', 'هه'])
check('الهدف: صيغ فاسدة بتترفض (من غير بادئة/فاضي/6 صيغ/مكرر/قصير جدًا/حرف تحكم)',
      NT.parse_target('') is None
      and NT.parse_target(NAME_AR) is None
      and NT.parse_target('names:') is None
      and NT.parse_target('names:أأ|بب|جج|دد|هه|وو') is None
      and NT.parse_target('names:%s|%s' % (NAME_AR, NAME_AR)) is None
      and NT.parse_target('names:س') is None
      and NT.parse_target('names:اسم\x01فاسد') is None
      and NT.parse_target('track:x|y') is None)

# ================================================= بارسر GDELT ==
arts = NT.parse_gdelt(json.loads(ARTLIST))
check('GDELT: عينة ArtList بتتحلل لـ 3 نتائج (تكرار بنفس الرابط اتلغى، واللي من غير رابط اتخطى)',
      len(arts) == 3, len(arts))
check('GDELT: العنوان العربي والتاريخ المطبّع (20261125T143000Z → 2026-11-25) والدومين سليمين',
      arts[0]['title'].startswith('سامح مختار')
      and arts[0]['date'] == '2026-11-25'
      and arts[0]['domain'] == 'example-news.com'
      and arts[0]['source'] == 'gdelt')
check('GDELT: نتيجة ناقصة الحقول الاختيارية (من غير seendate) بتتقبل بتاريخ فاضي (مش انهيار)',
      arts[2]['url'] == 'https://minimal.example.net/item/7'
      and arts[2]['date'] == '' and arts[2]['domain'] == 'minimal.example.net')
check('GDELT: الرد الفاضي {} الحقيقي الملتقط = قائمة فاضية (كده GDELT بيرد عند غياب النتائج)',
      NT.parse_gdelt(json.loads(sample('namewatch_gdelt_empty.json'))) == []
      and NT.parse_gdelt(None) == [] and NT.parse_gdelt({'articles': None}) == [])

# ============================================ جلب GDELT (إيقاع/429) ==
calls = {'n': 0}
sleeps = []


def opener_flaky(url):
    calls['n'] += 1
    if calls['n'] <= 2:
        return 429, RATELIMIT
    return 200, ARTLIST


got, st = NT.fetch_gdelt(NAME_AR, opener=opener_flaky,
                         sleeper=sleeps.append, clock=lambda: 1000.0)
check('GDELT fetch: 429 بيتعاد بمهلات متصاعدة (15 ثم 30) وبعدين النجاح بيكمل',
      st == 'ok' and len(got) == 3 and calls['n'] == 3
      and [s for s in sleeps if s in (15, 30)] == [15, 30], (calls['n'], sleeps))
got2, st2 = NT.fetch_gdelt(NAME_AR, opener=lambda u: (429, RATELIMIT),
                           sleeper=lambda s: None, clock=lambda: 1000.0)
check('GDELT fetch: 429 مستمر = فشل صريح (مش قائمة فاضية كاذبة)',
      st2 == 'error' and got2 is None)
got3, st3 = NT.fetch_gdelt(NAME_AR, opener=lambda u: (500, 'err'),
                           sleeper=lambda s: None, clock=lambda: 1000.0)
check('GDELT fetch: خطأ خادم 500 = فشل مصدر', st3 == 'error' and got3 is None)
pace_sleeps = []
NT._last_gdelt_ts[0] = 0.0
NT.fetch_gdelt(NAME_EN, opener=lambda u: (200, '{}'),
               sleeper=pace_sleeps.append, clock=lambda: 3.0)
check('GDELT fetch: الإيقاع بيفرض فجوة 6 ثواني على الأقل بين الطلبات',
      pace_sleeps and pace_sleeps[0] >= 3.0, pace_sleeps)

# ================================================ بارسر وجلب DDG ====
ddg = NT.parse_ddg_lite(DDG_RESULTS)
check('DDG: صفحة نتائج بتتحلل لنتيجتين — التغليف uddg بيتفك للرابط الأصلي والدومين بيطلع',
      len(ddg) == 2
      and ddg[0]['url'] == 'https://example-news.com/articles/12345'
      and ddg[0]['domain'] == 'example-news.com'
      and ddg[1]['url'] == 'https://blog.example.dev/posts/sameh-mokhtar'
      and ddg[1]['title'] == 'Sameh Mokhtar & defensive tooling')
check('DDG: صفحة التحدي الحقيقية الملتقطة مفيهاش أي نتيجة (بارسر بيرجع فاضي)',
      NT.parse_ddg_lite(DDG_CHALLENGE) == [])
got4, st4 = NT.fetch_ddg_lite(NAME_EN, opener=lambda u: (202, DDG_CHALLENGE))
check('DDG fetch: رد 202 بصفحة تحدّي = فشل مصدر صريح (best-effort بيتحجب بصمت)',
      st4 == 'error' and got4 is None)
got5, st5 = NT.fetch_ddg_lite(NAME_EN, opener=lambda u: (200, DDG_RESULTS))
check('DDG fetch: صفحة نتائج 200 سليمة = ok بنتيجتين',
      st5 == 'ok' and len(got5) == 2)

# ================================================= دمج المصادر ====
def opener_both(url):
    if 'gdeltproject' in url:
        return 200, ARTLIST
    return 200, DDG_RESULTS


res = NT.query_name(NAME_AR, opener=opener_both)
check('الدمج: رابط مشترك بين المصدرين بيظهر مرة واحدة وبنسخة GDELT (اللي معاها تاريخ)',
      res['status'] == 'ok'
      and res['sources'] == {'gdelt': 'ok', 'ddglite': 'ok'}
      and len([a for a in res['articles']
               if a['url'] == 'https://example-news.com/articles/12345']) == 1
      and [a for a in res['articles']
           if a['url'] == 'https://example-news.com/articles/12345'][0]['date']
      == '2026-11-25')
res_fail = NT.query_name(NAME_AR, opener=lambda u: (503, 'down'))
check('الدمج: فشل كل المصادر = status error صريح (مش صفر نتائج)',
      res_fail['status'] == 'error' and res_fail['articles'] == [])

# ============================================ التسجيل وزرع الأساس ====
def art(url, title='عنوان', domain='ex.com', date='2026-11-20'):
    return {'url': url, 'title': title, 'domain': domain,
            'date': date, 'source': 'gdelt'}


def fake_fetcher(mapping):
    def f(name):
        r = mapping[name]
        if r == 'error':
            return {'status': 'error', 'articles': [],
                    'sources': {'gdelt': 'error', 'ddglite': 'error'}}
        return {'status': 'ok', 'articles': r,
                'sources': {'gdelt': 'ok', 'ddglite': 'error'}}
    return f


with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'name-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    base = {NAME_AR: [art('https://ex.com/1'), art('https://ex.com/2')],
            NAME_EN: []}
    n = NT.register('names:%s|%s' % (NAME_AR, NAME_EN), wp, stp,
                    fetcher=fake_fetcher(base))
    w = NT.load_watch(wp)
    status = open(stp, encoding='utf-8').read()
    check('تسجيل: اسمان اتسجلوا والأساس اتزرع من الذِكر الحالي (رابطان + صفر)',
          n == 2 and w['watched'][NAME_AR]['urls']
          == ['https://ex.com/1', 'https://ex.com/2']
          and w['watched'][NAME_AR]['seeded'] is True
          and w['watched'][NAME_EN]['urls'] == [])
    check('تسجيل: رسالة الحالة في الرسالة نفسها — العدد لكل اسم وميعاد الاتنين ونطاق الصدق',
          'اتسجلت مراقبة اسمك' in status and '2 ذِكر علني حالي' in status
          and '06:51' in status and 'مش ضمان تغطية الويب كله' in status)
    since_ar = w['watched'][NAME_AR]['since']
    # إعادة تسجيل بقائمة مختلفة: استبدال كامل + since محفوظة للباقي
    NT.register('names:%s' % NAME_AR, wp, stp, fetcher=fake_fetcher(base))
    w2 = NT.load_watch(wp)
    check('إعادة تسجيل: استبدال كامل (الاسم الإنجليزي اتشال) وsince القديمة محفوظة',
          sorted(w2['watched']) == [NAME_AR]
          and w2['watched'][NAME_AR]['since'] == since_ar)
    try:
        NT.register('names:', wp, stp, fetcher=fake_fetcher(base))
        raised = False
    except ValueError:
        raised = True
    check('تسجيل بهدف فاسد: ValueError والملف القديم سليم',
          raised and sorted(NT.load_watch(wp)['watched']) == [NAME_AR])

    # فشل المصادر وقت الزرع: seeded=False وبعده زرع صامت في أول check ناجح
    wp2 = os.path.join(td, 'nw2.json')
    NT.register('names:%s' % NAME_EN, wp2, stp,
                fetcher=fake_fetcher({NAME_EN: 'error'}))
    w3 = NT.load_watch(wp2)
    check('زرع فاشل: الاسم بيتحفظ seeded=False من غير أي روابط (حماية من سيل كاذب)',
          w3['watched'][NAME_EN]['seeded'] is False
          and w3['watched'][NAME_EN]['urls'] == [])
    n_new = NT.check(wp2, outd, fetcher=fake_fetcher(
        {NAME_EN: [art('https://ex.com/9')]}))
    w4 = NT.load_watch(os.path.join(outd, 'name-watch.json'))
    alerts_seed = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('أول check ناجح لاسم متزرعش: زرع صامت — صفر تنبيهات والأساس بقى الرابط الحالي',
          n_new == 0 and alerts_seed == ''
          and w4['watched'][NAME_EN]['seeded'] is True
          and w4['watched'][NAME_EN]['urls'] == ['https://ex.com/9'])

# ================================================= فحص أسبوعي ======
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'name-watch.json')
    stp = os.path.join(td, 'status.txt')
    outd = os.path.join(td, 'out')
    NT.register('names:%s' % NAME_AR, wp, stp, fetcher=fake_fetcher(
        {NAME_AR: [art('https://ex.com/1')]}))
    # أسبوع هادي: نفس الرابط بس
    n0 = NT.check(wp, outd, fetcher=fake_fetcher(
        {NAME_AR: [art('https://ex.com/1')]}))
    check('check هادي: مفيش جديد = صفر وملف تنبيهات فاضي (صمت)',
          n0 == 0 and open(os.path.join(outd, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    # أسبوع فيه جديد
    n1 = NT.check(os.path.join(outd, 'name-watch.json'), outd,
                  fetcher=fake_fetcher({NAME_AR: [
                      art('https://ex.com/1'),
                      art('https://news.site/story', 'خبر جديد عن سامح',
                          'news.site', '2026-11-28')]}))
    alerts = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('check بجديد: تنبيه واحد فيه الاسم والعنوان والدومين والتاريخ والرابط',
          n1 == 1 and 'ذِكر جديد لاسمك' in alerts and NAME_AR in alerts
          and 'خبر جديد عن سامح' in alerts and 'news.site' in alerts
          and '2026-11-28' in alerts
          and 'https://news.site/story' in alerts)
    w5 = NT.load_watch(os.path.join(outd, 'name-watch.json'))
    check('check بجديد: الأساس بقى اتحاد القديم والجديد (مفيش تنبيه متكرر)',
          w5['watched'][NAME_AR]['urls']
          == ['https://ex.com/1', 'https://news.site/story'])
    # فشل المصادر: الأساس زي ما هو بالحرف
    before = w5['watched'][NAME_AR]['urls']
    n2 = NT.check(os.path.join(outd, 'name-watch.json'), outd,
                  fetcher=fake_fetcher({NAME_AR: 'error'}))
    w6 = NT.load_watch(os.path.join(outd, 'name-watch.json'))
    check('check بمصادر فاشلة: صفر تنبيهات والأساس متغيرش (مفيش «كله جديد» كاذب بعدين)',
          n2 == 0 and w6['watched'][NAME_AR]['urls'] == before)
    # سقف العرض: 12 جديد → 10 معروضة + سطر الباقي، والإجمالي 12
    many = [art('https://ex.com/1')] + [
        art('https://ex.com/n%d' % i, 'ذِكر %d' % i) for i in range(12)]
    n3 = NT.check(os.path.join(outd, 'name-watch.json'), outd,
                  fetcher=fake_fetcher({NAME_AR: many}))
    alerts3 = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('سقف التنبيه: 12 جديد — الإجمالي 12 والمعروض 10 + سطر «وكمان 2»',
          n3 == 12 and alerts3.count('https://ex.com/n') == 10
          and 'وكمان 2 ذِكر جديد' in alerts3)
    rc = NT.main(['name_track.py', 'status', os.path.join(outd, 'name-watch.json')])
    check('CLI status: بيعدّي وبيطبع JSON بالحالة', rc == 0)

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b31.db')
    B = load('botmod31', 'bot/bot.py')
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

    p = B.clean_namewatch_target('سامح مختار\nSameh Mokhtar\nسامح مختار\n')
    check('تنضيف الصيغ: سطور بتتفلتر والتكرار بيتلغي والهدف القانوني names: بـ |',
          p is not None and p['names'] == [NAME_AR, NAME_EN]
          and p['target'] == 'names:%s|%s' % (NAME_AR, NAME_EN)
          and p['too_many'] is False)
    p2 = B.clean_namewatch_target('أأ|بب|جج|دد|هه|وو')
    check('تنضيف الصيغ: فاصل | في سطر واحد شغال، والسقف 5 مع علم too_many',
          p2 is not None and len(p2['names']) == 5 and p2['too_many'] is True)
    check('تنضيف الصيغ: فاضي/حرف واحد/حروف تحكم = None',
          B.clean_namewatch_target('') is None
          and B.clean_namewatch_target('س') is None
          and B.clean_namewatch_target('اسم\x02فاسد') is None)
    check('target_label: مراقبة الاسم بتتعرض بعدد الصيغ بس (مش بالأسماء نفسها)',
          B.target_label('namewatch', 'names:%s|%s' % (NAME_AR, NAME_EN))
          == 'مراقبة الاسم (2 صيغة)')

    reset()
    B.handle_command(CHAT, OWNER, '/namewatch')
    check('/namewatch: العرض بيشرح المفهوم والسقف والمصادر ونطاق الصدق، والجلسة مستنية الصيغ',
          bool(sent) and 'مراقبة اسمي' in sent[-1][1]
          and 'GDELT' in sent[-1][1] and 'مش ضمان' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'names'
          and dispatched == [])
    B.handle_message(CHAT, OWNER, 'x')
    check('إدخال فاسد وانت مستني الصيغ: رد صادق والجلسة لسه مكانها (إعادة إرسال ممكنة)',
          bool(sent) and 'مش سليمة' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'names')
    B.handle_message(CHAT, OWNER, 'سامح مختار\nSameh Mokhtar')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('الصيغ السليمة: عرض تأكيد فيه الصيغتين وزرار cfmnm والجلسة شايلة الهدف القانوني',
          NAME_AR in msg and NAME_EN in msg and 'cfmnm' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'namewatch'
          and B.sessions[OWNER].get('names_target')
          == 'names:%s|%s' % (NAME_AR, NAME_EN))
    tap('cfmnm')
    check('cfmnm: بيبعت الهدف القانوني لوظيفة namewatch وبيقفل الجلسة',
          dispatched == [('namewatch', 'names:%s|%s' % (NAME_AR, NAME_EN))]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfmnm')
    check('cfmnm من غير جلسة: رد صادق بيوجّه لـ /namewatch الأول ومن غير dispatch',
          bool(answered) and 'مفيش صيغ اسم مستنية' in (answered[-1][1] or '')
          and dispatched == [])

# ================================================= الأسلاك الثابتة ====
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('أسلاك البوت: /namewatch في HELP وفي قسم الهوية وفي توجيه الأوامر',
      "'/namewatch — مراقبة اسمي" in src
      and "('🔤 مراقبة اسمي', ('cmd', '/namewatch'))" in src
      and "cmd == '/namewatch'" in src and 'start_namewatch' in src)
check('أسلاك البوت: namewatch خاصية متابعة مش وضع فحص (مش في TOOL_NAMES) وليها مهلة',
      'namewatch' not in B.TOOL_NAMES and B.TIMEOUTS.get('namewatch') == 2700)  # v74: مهلة الوظيفة 30د + هامش

scan = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
            encoding='utf-8').read()
check('scan.yml: وظيفة namewatch مخصصة والوظيفة العامة بتستبعدها والتوصيف بيذكرها',
      "inputs.tool == 'namewatch'" in scan
      and "inputs.tool != 'namewatch'" in scan
      # v32 adaptation (documented in TESTS-V32.md): 'impersonate'
      # joined the tool description between namewatch and watch.
      # v35 adaptation (documented in TESTS-V35.md): 'pastewatch'
      # joined the tool description between impersonate and watch.
      # v36 adaptation (documented in TESTS-V36.md): 'investigate'
      # joined the tool description between pastewatch and watch.
      # v37 adaptation (documented in TESTS-V37.md): 'docwatch'
      # joined the tool description between investigate and watch.
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'namewatch' in next(l for l in scan.splitlines() if 'description: recon' in l)
      and 'scanner/name_track.py register' in scan)
try:
    import yaml
    jobs = yaml.safe_load(scan)['jobs']
    nw_jobs = yaml.safe_load(open(os.path.join(
        ROOT, '.github', 'workflows', 'namewatch-weekly.yml'),
        encoding='utf-8'))
    yerr = ''
except Exception as e:  # pragma: no cover
    jobs, nw_jobs, yerr = {}, {}, str(e)
check('YAML: scan.yml فيه 35 وظيفة ووظيفة namewatch بصلاحية contents: write بس',
      # v32 adaptation (documented in TESTS-V32.md): the dedicated
      # 'impersonate' job joined scan.yml — the count grew 12 → 13.
      # v35 adaptation (documented in TESTS-V35.md): the dedicated
      # 'pastewatch' job joined scan.yml — the count grew 13 → 14.
      # v36 adaptation (documented in TESTS-V36.md): the dedicated
      # 'investigate' job joined scan.yml — the count grew 14 → 15.
      # v37 adaptation (documented in TESTS-V37.md): the dedicated
      # 'docwatch' job joined scan.yml — the count grew 15 → 16.
      len(jobs) == 35
      and jobs.get('namewatch', {}).get('permissions') == {'contents': 'write'}
      and 'permissions' not in jobs.get('scan', {}), yerr)
sched = (nw_jobs.get(True) or nw_jobs.get('on') or {}) if nw_jobs else {}
check('namewatch-weekly.yml: جدولة الاتنين 06:51 UTC + dispatch يدوي وصلاحية كتابة للأساس',
      nw_jobs.get('permissions') == {'contents': 'write'}
      and (sched.get('schedule') or [{}])[0].get('cron') == '51 6 * * 1'
      and 'workflow_dispatch' in sched
      and 'name_track.py check' in open(os.path.join(
          ROOT, '.github', 'workflows', 'namewatch-weekly.yml'),
          encoding='utf-8').read())

print()
if FAIL:
    print('❌ فشل %d فحص في v31:' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('اختبارات v31: كلها عدّت ✅')
