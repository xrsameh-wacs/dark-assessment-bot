#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v32 — «مراقبة انتحال أسماء المستخدم» (/impersonate +
impersonate-weekly.yml).

طلب المالك: تنبيهات بحساب جديد بيظهر بنفس أسماء المستخدم
بتاعته هو نفسه — بيبعتها بنفسه (لحد 5)، التسجيل بيزرع خط
الأساس من الحسابات الظاهرة حاليًا بصمت (بنفس جامعين فحص
الهوية)، والمشغّل الأسبوعي بينبّه عن الحسابات الجديدة بس —
مع تأطير صادق إلزامي: حساب بنفس الاسم مش إثبات انتحال.

بارسرات الجامعين مختبرة على العينات الحقيقية الملتقطة في
tests/samples (sherlock.txt / maigret.json / social.json —
نفس العينات اللي محوّلات summarize.py مختبرة عليها من
v4/v14، وبتطلع نفس النتائج بالحرف).

التشغيل:  python3 tests/test_v32.py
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
os.environ['SCAN_KEY'] = 'test-scan-key-32'
os.environ['GH_ACTIONS_TOKEN'] = 'test-gh-token'
os.environ['GH_REPO'] = 'owner/repo'

sys.path.insert(0, os.path.join(ROOT, 'scanner'))
IT = load('impersonate_track', 'scanner/impersonate_track.py')

USER = 'xrsameh-wacs'
USER2 = 'sameh.mokhtar'

# ================================================= الهدف القانوني ==
check('الهدف: names: باسم واحد ولحد السقف 5 بيتفك صح وبنفس الترتيب',
      IT.parse_target('names:' + USER) == [USER]
      and IT.parse_target('names:%s|%s' % (USER, USER2)) == [USER, USER2]
      and IT.parse_target('names:aa|bb|cc|dd|ee') == ['aa', 'bb', 'cc', 'dd', 'ee'])
check('الهدف: صيغ فاسدة بتترفض (من غير بادئة/فاضي/6 أسماء/مكرر/قصير/مسافات/عربي/فاصل فاضي)',
      IT.parse_target('') is None
      and IT.parse_target(USER) is None
      and IT.parse_target('names:') is None
      and IT.parse_target('names:aa|bb|cc|dd|ee|ff') is None
      and IT.parse_target('names:%s|%s' % (USER, USER)) is None
      and IT.parse_target('names:a') is None
      and IT.parse_target('names:bad name') is None
      and IT.parse_target('names:سامح') is None
      and IT.parse_target('names:%s|' % USER) == [USER]
      and IT.parse_target('track:x|y') is None)

# ============================================ التطبيع والمفاضلة =====
check('تطبيع الروابط: www والبروتوكول والـ / الأخيرة وحالة المضيف بيتوحدوا (نفس الحساب = مفتاح واحد)',
      IT.normalize_url('https://www.github.com/xrsameh-wacs')
      == IT.normalize_url('http://github.com/xrsameh-wacs/')
      == IT.normalize_url('https://GitHub.com/xrsameh-wacs')
      == 'github.com/xrsameh-wacs'
      and IT.normalize_url('https://gist.github.com/xrsameh-wacs')
      != IT.normalize_url('https://github.com/xrsameh-wacs'))

# ================================ بارسرات الجامعين (عينات حقيقية) ==
sh = IT.parse_sherlock(sample('sherlock.txt'))
check('Sherlock (عينة حقيقية ملتقطة): حساب واحد — GitHub برابط www زي ما العينة بالحرف',
      sh == [{'site': 'GitHub', 'url': 'https://www.github.com/xrsameh-wacs'}], sh)
mg = IT.parse_maigret(json.loads(sample('maigret.json')))
check('Maigret (عينة حقيقية ملتقطة): حسابان Claimed — GitHub وGitHubGist بروابط url_user',
      mg == [{'site': 'GitHub', 'url': 'https://github.com/xrsameh-wacs'},
             {'site': 'GitHubGist', 'url': 'https://gist.github.com/xrsameh-wacs'}], mg)
so = IT.parse_social(json.loads(sample('social.json')))
check('Social-Analyzer (عينة حقيقية ملتقطة): حساب واحد من detected والاسم مستنتج من المضيف',
      so == [{'site': 'Github', 'url': 'https://github.com/xrsameh-wacs'}], so)
check('Maigret: موقع مش Claimed وHTTP مش 2xx بيُتخطى، وقاموس فاسد/فاضي = فاضي',
      IT.parse_maigret({'X': {'url_user': 'https://x.com/u',
                              'http_status': 404, 'status': 'Available'}}) == []
      and IT.parse_maigret(None) == [] and IT.parse_maigret({}) == []
      and IT.parse_social({'detected': None}) == []
      and IT.parse_social(None) == [])

# ================================================= جمع مجلد واحد ====
with tempfile.TemporaryDirectory() as td:
    d = os.path.join(td, USER)
    os.makedirs(d)
    for f in ('sherlock.txt', 'maigret.json', 'social.json'):
        with open(os.path.join(d, f), 'w', encoding='utf-8') as fh:
            fh.write(sample(f))
    r = IT.collect_dir(d)
    keys = sorted(IT.normalize_url(a['url']) for a in r['accounts'])
    check('جمع العينات الحقيقية: ok وحسابان فريدان بس بعد التطبيع (GitHub بصيغة www من sherlock كسبت الأسبقية)',
          r['status'] == 'ok' and len(r['accounts']) == 2
          and keys == ['gist.github.com/xrsameh-wacs',
                       'github.com/xrsameh-wacs']
          and [a for a in r['accounts']
               if IT.normalize_url(a['url']) == 'github.com/xrsameh-wacs'][0]['site']
          == 'GitHub', r['accounts'])
    check('جمع: مجلد مش موجود أو فاضي = error صريح (الجمع فشل — الأساس ميتلمسش)',
          IT.collect_dir(os.path.join(td, 'nope'))['status'] == 'error'
          and IT.collect_dir(td)['status'] == 'error')
    bad = os.path.join(td, 'bad')
    os.makedirs(bad)
    with open(os.path.join(bad, 'maigret.json'), 'w') as fh:
        fh.write('{مش JSON')
    check('جمع: ملف JSON تالف = error صريح (تحليل جزئي ممكن يعمل تنبيهات كاذبة)',
          IT.collect_dir(bad)['status'] == 'error')
    only = os.path.join(td, 'only')
    os.makedirs(only)
    with open(os.path.join(only, 'sherlock.txt'), 'w', encoding='utf-8') as fh:
        fh.write(sample('sherlock.txt'))
    check('جمع: جامع واحد اشتغل والباقي غايب = ok بنتائجه بس (غياب ملف مش فشل)',
          IT.collect_dir(only)['status'] == 'ok'
          and len(IT.collect_dir(only)['accounts']) == 1)


# ============================================ التسجيل وزرع الأساس ====
def acct(site, url):
    return {'site': site, 'url': url}


def fake_collector(mapping):
    def f(username):
        r = mapping[username]
        if r == 'error':
            return {'status': 'error', 'accounts': []}
        return {'status': 'ok', 'accounts': r}
    return f


GH = acct('GitHub', 'https://github.com/xrsameh-wacs')
GIST = acct('GitHubGist', 'https://gist.github.com/xrsameh-wacs')

with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'impersonate-watch.json')
    stp = os.path.join(td, 'status.txt')
    root = os.path.join(td, 'results')
    outd = os.path.join(td, 'out')
    base = {USER: [GH, GIST], USER2: []}
    n = IT.register('names:%s|%s' % (USER, USER2), wp, stp, root,
                    collector=fake_collector(base))
    w = IT.load_watch(wp)
    status = open(stp, encoding='utf-8').read()
    check('تسجيل: اسمان اتسجلوا والأساس اتزرع من الحسابات الحالية (حسابان + صفر)',
          n == 2 and w['watched'][USER]['accounts'] == [GH, GIST]
          and w['watched'][USER]['seeded'] is True
          and w['watched'][USER2]['accounts'] == [])
    check('تسجيل: رسالة الحالة في الرسالة نفسها — العدد لكل اسم وميعاد التلات والتأطير الصادق',
          'اتسجلت مراقبة انتحال' in status
          and '2 حساب ظاهر حاليًا' in status and '07:19' in status
          and 'مش إثبات انتحال' in status
          and 'مش ضمان' in status)
    since_u = w['watched'][USER]['since']
    IT.register('names:%s' % USER, wp, stp, root,
                collector=fake_collector(base))
    w2 = IT.load_watch(wp)
    check('إعادة تسجيل: استبدال كامل (الاسم التاني اتشال) وsince القديمة محفوظة',
          sorted(w2['watched']) == [USER]
          and w2['watched'][USER]['since'] == since_u)
    try:
        IT.register('names:', wp, stp, root,
                    collector=fake_collector(base))
        raised = False
    except ValueError:
        raised = True
    check('تسجيل بهدف فاسد: ValueError والملف القديم سليم',
          raised and sorted(IT.load_watch(wp)['watched']) == [USER])

    # فشل الجمع وقت الزرع: seeded=False وبعده زرع صامت في أول check ناجح
    wp2 = os.path.join(td, 'iw2.json')
    IT.register('names:%s' % USER2, wp2, stp, root,
                collector=fake_collector({USER2: 'error'}))
    w3 = IT.load_watch(wp2)
    check('زرع فاشل: الاسم بيتحفظ seeded=False من غير أي حسابات (حماية من سيل كاذب)',
          w3['watched'][USER2]['seeded'] is False
          and w3['watched'][USER2]['accounts'] == [])
    n_new = IT.check(wp2, outd, root, collector=fake_collector(
        {USER2: [acct('Reddit', 'https://reddit.com/user/sameh.mokhtar')]}))
    w4 = IT.load_watch(os.path.join(outd, 'impersonate-watch.json'))
    alerts_seed = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('أول check ناجح لاسم متزرعش: زرع صامت — صفر تنبيهات والأساس بقى الحساب الحالي',
          n_new == 0 and alerts_seed == ''
          and w4['watched'][USER2]['seeded'] is True
          and len(w4['watched'][USER2]['accounts']) == 1)

# ================================================= فحص أسبوعي ======
with tempfile.TemporaryDirectory() as td:
    wp = os.path.join(td, 'impersonate-watch.json')
    stp = os.path.join(td, 'status.txt')
    root = os.path.join(td, 'results')
    outd = os.path.join(td, 'out')
    IT.register('names:%s' % USER, wp, stp, root,
                collector=fake_collector({USER: [GH]}))
    # أسبوع هادي: نفس الحساب بس — بصيغة www المختلفة (نفس المفتاح)
    n0 = IT.check(wp, outd, root, collector=fake_collector(
        {USER: [acct('GitHub', 'https://www.github.com/xrsameh-wacs')]}))
    check('check هادي: نفس الحساب بصيغة رابط مختلفة (www) = صفر وملف تنبيهات فاضي (مفيش «جديد» كاذب)',
          n0 == 0 and open(os.path.join(outd, 'alerts.txt'),
                           encoding='utf-8').read() == '')
    cur = os.path.join(outd, 'impersonate-watch.json')
    # أسبوع فيه حساب جديد
    TW = acct('Twitter', 'https://twitter.com/xrsameh-wacs')
    n1 = IT.check(cur, outd, root,
                  collector=fake_collector({USER: [GH, TW]}))
    alerts = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('check بجديد: تنبيه واحد فيه الاسم والموقع والرابط وتأطير «مش إثبات انتحال» الإلزامي',
          n1 == 1 and 'حساب جديد ظهر باسمك' in alerts and USER in alerts
          and 'Twitter' in alerts
          and 'https://twitter.com/xrsameh-wacs' in alerts
          and 'مش' in alerts and 'إثبات انتحال' in alerts
          and 'ممكن يكون انتحال أو صدفة' in alerts)
    w5 = IT.load_watch(cur)
    check('check بجديد: الأساس بقى اتحاد القديم والجديد (مفيش تنبيه متكرر)',
          sorted(IT.normalize_url(a['url'])
                 for a in w5['watched'][USER]['accounts'])
          == ['github.com/xrsameh-wacs', 'twitter.com/xrsameh-wacs'])
    # فشل الجمع: الأساس زي ما هو بالحرف
    before = w5['watched'][USER]['accounts']
    n2 = IT.check(cur, outd, root,
                  collector=fake_collector({USER: 'error'}))
    w6 = IT.load_watch(cur)
    check('check بجمع فاشل: صفر تنبيهات والأساس متغيرش (مفيش «كله جديد» كاذب بعدين)',
          n2 == 0 and w6['watched'][USER]['accounts'] == before)
    # سقف العرض: 12 جديد → 10 معروضة + سطر الباقي، والإجمالي 12
    many = [GH, TW] + [acct('Site%d' % i, 'https://site%d.example/u' % i)
                       for i in range(12)]
    n3 = IT.check(cur, outd, root,
                  collector=fake_collector({USER: many}))
    alerts3 = open(os.path.join(outd, 'alerts.txt'), encoding='utf-8').read()
    check('سقف التنبيه: 12 جديد — الإجمالي 12 والمعروض 10 روابط + سطر «وكمان 2»',
          n3 == 12 and alerts3.count('https://site') == 10
          and 'وكمان 2 حساب جديد' in alerts3)
    rc = IT.main(['impersonate_track.py', 'status', cur])
    check('CLI status: بيعدّي وبيطبع JSON بالحالة', rc == 0)

# ======================================================== البوت ======
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b32.db')
    B = load('botmod32', 'bot/bot.py')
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

    p = B.clean_impersonate_target('@xrsameh-wacs\nsameh.mokhtar\nxrsameh-wacs\n')
    check('تنضيف الأسماء: @ بتتشال (نفس clean_identity_target) والتكرار بيتلغي والهدف القانوني names: بـ |',
          p is not None and p['usernames'] == [USER, USER2]
          and p['target'] == 'names:%s|%s' % (USER, USER2)
          and p['too_many'] is False)
    p2 = B.clean_impersonate_target('aa|bb|cc|dd|ee|ff')
    check('تنضيف الأسماء: فاصل | في سطر واحد شغال، والسقف 5 مع علم too_many',
          p2 is not None and len(p2['usernames']) == 5
          and p2['too_many'] is True)
    check('تنضيف الأسماء: فاضي/حرف واحد/مسافات/اسم عربي = None (نفس USERNAME_RE بتاع الهوية)',
          B.clean_impersonate_target('') is None
          and B.clean_impersonate_target('a') is None
          and B.clean_impersonate_target('bad name') is None
          and B.clean_impersonate_target('سامح') is None)
    check('المدقق نفسه: clean_impersonate_target بيقبل بالظبط اللي USERNAME_RE بتاع الهوية بيقبله',
          B.clean_impersonate_target('valid_user-1.2') is not None
          and B.USERNAME_RE.pattern == IT.USERNAME_RE.pattern)
    check('target_label: مراقبة الانتحال بتتعرض بعدد الأسماء بس (مش بالأسماء نفسها)',
          B.target_label('impersonate', 'names:%s|%s' % (USER, USER2))
          == 'مراقبة الانتحال (2 اسم)')

    reset()
    B.handle_command(CHAT, OWNER, '/impersonate')
    check('/impersonate: العرض بيشرح المفهوم والسقف والمصادر وتأطير «مش إثبات انتحال»، والجلسة مستنية الأسماء',
          bool(sent) and 'مراقبة انتحال اسم المستخدم' in sent[-1][1]
          and 'Sherlock' in sent[-1][1] and 'مش إثبات انتحال' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'impusernames'
          and dispatched == [])
    B.handle_message(CHAT, OWNER, 'bad name!')
    check('إدخال فاسد وانت مستني الأسماء: رد صادق والجلسة لسه مكانها (إعادة إرسال ممكنة)',
          bool(sent) and 'مش سليمة' in sent[-1][1]
          and B.sessions.get(OWNER, {}).get('await') == 'impusernames')
    B.handle_message(CHAT, OWNER, 'xrsameh-wacs\nsameh.mokhtar')
    msg, kbm = sent[-1][1], sent[-1][2]
    check('الأسماء السليمة: عرض تأكيد فيه الاسمين وزرار cfmim والجلسة شايلة الهدف القانوني',
          USER in msg and USER2 in msg and 'cfmim' in all_cbs(kbm)
          and B.sessions.get(OWNER, {}).get('await') == 'impersonate'
          and B.sessions[OWNER].get('imp_target')
          == 'names:%s|%s' % (USER, USER2))
    tap('cfmim')
    check('cfmim: بيبعت الهدف القانوني لوظيفة impersonate وبيقفل الجلسة',
          dispatched == [('impersonate', 'names:%s|%s' % (USER, USER2))]
          and OWNER not in B.sessions, dispatched)
    reset()
    tap('cfmim')
    check('cfmim من غير جلسة: رد صادق بيوجّه لـ /impersonate الأول ومن غير dispatch',
          bool(answered) and 'مفيش أسماء مستخدم مستنية' in (answered[-1][1] or '')
          and dispatched == [])
    check('مفيش تصادم بادئات: cfmim مختلف عن كل تأكيدات التتبّع اللي فاتت',
          all(x != 'cfmim' for x in
              ('cfm', 'cfmt', 'cfmn', 'cfmx', 'cfml', 'cfms', 'cfmw',
               'cfmwoff', 'cfmnm')))

# ================================================= الأسلاك الثابتة ====
src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
check('أسلاك البوت: /impersonate في HELP وفي قسم الهوية وفي توجيه الأوامر',
      "'/impersonate — مراقبة انتحال اسم المستخدم" in src
      and "('🎭 مراقبة انتحال اسم المستخدم', ('cmd', '/impersonate'))" in src
      and "cmd == '/impersonate'" in src and 'start_impersonate' in src)
check('أسلاك البوت: impersonate خاصية متابعة مش وضع فحص (مش في TOOL_NAMES) وليها مهلة',
      'impersonate' not in B.TOOL_NAMES
      and B.TIMEOUTS.get('impersonate') == 8100)  # v74: مهلة الوظيفة 120د + هامش

scan = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'),
            encoding='utf-8').read()
check('scan.yml: وظيفة impersonate مخصصة والوظيفة العامة بتستبعدها والتوصيف بيذكرها وبتشغّل نفس الجامعين',
      "inputs.tool == 'impersonate'" in scan
      and "inputs.tool != 'impersonate'" in scan
      # v35 adaptation (documented in TESTS-V35.md): 'pastewatch'
      # joined the tool description between impersonate and watch.
      # v36 adaptation (documented in TESTS-V36.md): 'investigate'
      # joined the tool description between pastewatch and watch.
      # v37 adaptation (documented in TESTS-V37.md): 'docwatch'
      # joined the tool description between investigate and watch.
      # v74 adaptation (AUDIT-V74.md): الفحص على سطر وصف الأدوات.
      and 'impersonate' in next(l for l in scan.splitlines() if 'description: recon' in l)
      and 'scanner/impersonate_track.py register' in scan
      and 'sherlock-project' in scan and 'social-analyzer' in scan)
try:
    import yaml
    jobs = yaml.safe_load(scan)['jobs']
    wk_jobs = yaml.safe_load(open(os.path.join(
        ROOT, '.github', 'workflows', 'impersonate-weekly.yml'),
        encoding='utf-8'))
    yerr = ''
except Exception as e:  # pragma: no cover
    jobs, wk_jobs, yerr = {}, {}, str(e)
check('YAML: scan.yml فيه 35 وظيفة ووظيفة impersonate بصلاحية contents: write بس',
      # v35 adaptation (documented in TESTS-V35.md): the dedicated
      # 'pastewatch' job joined scan.yml — the count grew 13 → 14.
      # v36 adaptation (documented in TESTS-V36.md): the dedicated
      # 'investigate' job joined scan.yml — the count grew 14 → 15.
      # v37 adaptation (documented in TESTS-V37.md): the dedicated
      # 'docwatch' job joined scan.yml — the count grew 15 → 16.
      len(jobs) == 35
      and jobs.get('impersonate', {}).get('permissions') == {'contents': 'write'}
      and 'permissions' not in jobs.get('scan', {}), yerr)
sched = (wk_jobs.get(True) or wk_jobs.get('on') or {}) if wk_jobs else {}
check('impersonate-weekly.yml: جدولة التلات 07:19 UTC + dispatch يدوي وصلاحية كتابة للأساس وبيعبد تشغيل الجامعين',
      wk_jobs.get('permissions') == {'contents': 'write'}
      and (sched.get('schedule') or [{}])[0].get('cron') == '19 7 * * 2'
      and 'workflow_dispatch' in sched
      and 'impersonate_track.py check' in open(os.path.join(
          ROOT, '.github', 'workflows', 'impersonate-weekly.yml'),
          encoding='utf-8').read())

print()
if FAIL:
    print('❌ فشل %d فحص في v32:' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('اختبارات v32: كلها عدّت ✅')
