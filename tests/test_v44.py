#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v44 — «فحص مصداقية حساب عام» (/credcheck).

طلب المالك: حساب عام بيكلمه على منصة — البوت يقرا صفحته العلنية
ويديله قراءة إشارات مصداقية (راسخ/مختلط/مشبوه) من بيانات علنية
بس، من غير أي تسجيل دخول ولا ادعاء هوية.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V44.md):
- GitHub API: شغال من غير مفتاح — عينة حقيقية كاملة (torvalds)
  وعينة 404 حقيقية في tests/samples.
- TikTok: الصفحة العلنية فيها userInfo مضمّن كامل — العينة
  المحفوظة هي كائن webapp.user-detail الحقيقي الملتقط؛ الاختبارات
  بتعيد تغليفه في سكربت الصفحة بنفس صيغته بالظبط قبل التحليل.
- X: صفحة علنية فيها الاسم وتاريخ الانضمام والبايو بس (العدادات
  مش معروضة علنيًا) — عينة حقيقية مقصوصة على النوافذ ذات الصلة.
- Instagram: جدار دخول (عينة حقيقية — مفيش أي بيانات بروفايل)
  وواجهته 429 → مفيش عميل، حالة يدوية. Facebook: تحويل 302
  للدخول → مفيش عميل، حالة يدوية.

التشغيل:  python3 tests/test_v44.py
"""
import importlib.util
import json
import os
import sys
import tempfile
import urllib.parse
import urllib.request
from datetime import date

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

GH_OK = sample('credcheck_github_torvalds.json')       # رد حي حقيقي كامل
GH_404 = sample('credcheck_github_notfound.json')      # رد 404 حي حقيقي
TT_DETAIL = json.loads(sample('credcheck_tiktok_tiktok.json'))
TT_NONE = json.loads(sample('credcheck_tiktok_none.json'))
X_OK = sample('credcheck_x_elonmusk.html')             # عينة حقيقية مقصوصة
X_404 = sample('credcheck_x_notfound.html')            # رأس صفحة 404 الحقيقية
IG_WALL = sample('credcheck_instagram_login.html')     # جدار الدخول الحقيقي
NOW = date(2026, 11, 29)


def tt_page(detail):
    """تغليف كائن user-detail الحقيقي في سكربت الصفحة بنفس صيغته."""
    payload = {'__DEFAULT_SCOPE__': {'webapp.user-detail': detail}}
    return ('<html><head><title>TikTok</title></head><body>'
            '<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" '
            'type="application/json">%s</script></body></html>'
            % json.dumps(payload, ensure_ascii=False)).encode('utf-8')


def make_fetch(calls=None):
    def fetch(url, timeout=12):
        if calls is not None:
            calls.append(url)
        if 'api.github.com/users/torvalds' in url:
            return 200, GH_OK
        if 'api.github.com/users/ghostzzz' in url:
            return 404, GH_404
        if 'api.github.com/users/blockedgh' in url:
            return 403, b'{"message":"API rate limit exceeded"}'
        if 'api.github.com/users/errgh' in url:
            raise ConnectionError('network down (test)')
        if 'api.github.com/users/mismatch' in url:
            return 200, b'{"login": "someoneelse", "followers": 5}'
        if 'tiktok.com/@tiktok' in url:
            return 200, tt_page(TT_DETAIL)
        if 'tiktok.com/@ghostzzz999' in url:
            return 200, tt_page(TT_NONE)
        if 'tiktok.com/@challenge' in url:
            return 200, b'<html><body>verify yourself</body></html>'
        if 'tiktok.com/@blockedtt' in url:
            return 429, b'too many requests'
        if 'x.com/elonmusk' in url:
            return 200, X_OK
        if 'x.com/ghostzzz999' in url:
            return 404, X_404
        if 'x.com/weirdx' in url:
            return 200, b'<html><head><title>X</title></head><body>???</body></html>'
        return 404, b''
    return fetch


F = make_fetch()

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod44', 'bot/bot.py')
    OWNER, OTHER, CHAT = 123, 999, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()

    def texts():
        return [t for _c, t, _m in sent]

    # ============================================ تحليل الإدخال ==
    P = B.cc_parse_input
    check('v44: رابط GitHub كامل → github/torvalds',
          P('https://github.com/torvalds') == {'platform': 'github', 'username': 'torvalds'})
    check('v44: رابط GitHub من غير سكيم وبشرطة أخيرة',
          P('github.com/torvalds/') == {'platform': 'github', 'username': 'torvalds'})
    check('v44: رابط TikTok بـ @ وبارامترات',
          P('https://www.tiktok.com/@nasa?lang=en') == {'platform': 'tiktok', 'username': 'nasa'})
    check('v44: رابط X على x.com',
          P('https://x.com/elonmusk') == {'platform': 'x', 'username': 'elonmusk'})
    check('v44: رابط X على twitter.com القديم',
          P('https://twitter.com/NASA') == {'platform': 'x', 'username': 'NASA'})
    check('v44: رابط Instagram → منصة معروفة (حالة يدوية بعدين)',
          P('https://www.instagram.com/nasa/') == {'platform': 'instagram', 'username': 'nasa'})
    check('v44: رابط Facebook مختصر fb.com',
          P('fb.com/zuck') == {'platform': 'facebook', 'username': 'zuck'})
    check('v44: صيغة «منصة: اسم» إنجليزي',
          P('github: torvalds') == {'platform': 'github', 'username': 'torvalds'})
    check('v44: صيغة «منصة: اسم» بعربي (تيك توك)',
          P('تيك توك: nasa') == {'platform': 'tiktok', 'username': 'nasa'})
    check('v44: صيغة «تويتر: اسم»',
          P('تويتر: NASA') == {'platform': 'x', 'username': 'NASA'})
    check('v44: صيغة مسافة «tiktok nasa» و@ بتتشال',
          P('tiktok @nasa') == {'platform': 'tiktok', 'username': 'nasa'})
    check('v44: اسم لوحده → need_platform (مفيش تخمين منصة)',
          P('torvalds') == {'error': 'need_platform'})
    check('v44: منصة مش مدعومة (يوتيوب) → unsupported',
          P('youtube: someone') == {'error': 'unsupported'}
          and P('https://youtube.com/@someone') == {'error': 'unsupported'})
    check('v44: رابط profile.php رقمي → fb_id (شرح مخصوص)',
          P('https://www.facebook.com/profile.php?id=100012345678') == {'error': 'fb_id'})
    check('v44: اسم GitHub بيبدأ بشرطة → bad_username',
          P('github: -bad') == {'error': 'bad_username'})
    check('v44: اسم X أطول من 15 → bad_username',
          P('x: ' + 'a' * 16) == {'error': 'bad_username'})
    check('v44: اسم TikTok فيه شرطة → bad_username (قواعده من غير شرطات)',
          P('tiktok: bad-name') == {'error': 'bad_username'})
    check('v44: مسار محجوز مش اسم مستخدم (github.com/settings)',
          P('https://github.com/settings') == {'error': 'bad_username'})
    check('v44: إدخال فاضي → bad_input', P('   ') == {'error': 'bad_input'})
    check('v44: رابط TikTok من غير @ → bad_input',
          P('https://www.tiktok.com/discover') == {'error': 'bad_input'})

    # ================================================= GitHub ==
    r = B.cc_check_github('torvalds', fetch=F)
    check('v44: GitHub torvalds (عينة حقيقية) → ok', r.get('state') == 'ok', r.get('state'))
    prof = r['profile']
    check('v44: GitHub: التاريخ والعدادات من العينة الحقيقية بالحرف',
          prof['created'] == date(2011, 9, 3) and prof['followers'] == 333684
          and prof['following'] == 0 and prof['posts'] == 14, prof)
    check('v44: GitHub: bio بتاع torvalds فاضي فعلًا → None (بيتخطى مش بيتحسب)',
          prof['bio'] is None and prof['website'] is None)
    check('v44: GitHub: الاسم والشركة/المكان من العينة',
          prof['name'] == 'Linus Torvalds' and prof['extra'] is True)
    check('v44: GitHub مش موجود (عينة 404 حقيقية) → not_found',
          B.cc_check_github('ghostzzz', fetch=F) == {'state': 'not_found'})
    check('v44: GitHub 403 (حد طلبات) → blocked مش حكم',
          B.cc_check_github('blockedgh', fetch=F) == {'state': 'blocked'})
    check('v44: GitHub فشل شبكة → error',
          B.cc_check_github('errgh', fetch=F) == {'state': 'error'})
    check('v44: GitHub رد login مش مطابق للمطلوب → error (مفيش حكم على حساب تاني)',
          B.cc_check_github('mismatch', fetch=F) == {'state': 'error'})
    calls = []
    B.cc_check_github('torvalds', fetch=make_fetch(calls))
    check('v44: GitHub: العنوان المبني هو واجهة المنصة الرسمية بالاسم المطلوب بس',
          calls == ['https://api.github.com/users/torvalds'], calls)

    # ================================================= TikTok ==
    r = B.cc_check_tiktok('tiktok', fetch=F)
    check('v44: TikTok @tiktok (بيانات حقيقية) → ok', r.get('state') == 'ok', r.get('state'))
    prof = r['profile']
    check('v44: TikTok: العدادات والتوثيق والتاريخ من البيانات الحقيقية',
          prof['followers'] == 97200000 and prof['following'] == 2
          and prof['posts'] == 1520 and prof['verified'] is True
          and prof['created'] == date(2015, 2, 28), prof)
    check('v44: TikTok: البايو والاسم المعروض والحساب مش خاص',
          prof['bio'] == 'Your next discovery is waiting on TikTok.'
          and prof['name'] == 'TikTok' and prof['private'] is False)
    check('v44: TikTok مش موجود (عينة statusCode 10221 حقيقية) → not_found',
          B.cc_check_tiktok('ghostzzz999', fetch=F) == {'state': 'not_found'})
    check('v44: TikTok صفحة تحدّي من غير سكربت البيانات → blocked مش not_found',
          B.cc_check_tiktok('challenge', fetch=F) == {'state': 'blocked'})
    check('v44: TikTok 429 → blocked',
          B.cc_check_tiktok('blockedtt', fetch=F) == {'state': 'blocked'})

    # ====================================================== X ==
    r = B.cc_check_x('elonmusk', fetch=F)
    check('v44: X @elonmusk (عينة حقيقية) → ok جزئي', r.get('state') == 'ok', r.get('state'))
    prof = r['profile']
    check('v44: X: تاريخ الانضمام من نص الصفحة الحقيقي (June 2009)',
          prof['created'] == date(2009, 6, 1), prof['created'])
    check('v44: X: الاسم والبايو من العينة الحقيقية',
          prof['name'] == 'Elon Musk' and prof['bio'] == 'https://t.co/ZdBx5WABYx')
    check('v44: X: العدادات None (مش معروضة علنيًا — مش صفر)',
          prof['followers'] is None and prof['following'] is None
          and prof['posts'] is None)
    check('v44: X: الصورة مخصصة (مش افتراضية) من og:image الحقيقي',
          prof['avatar_default'] is False)
    check('v44: X مش موجود (404 حقيقي) → not_found',
          B.cc_check_x('ghostzzz999', fetch=F) == {'state': 'not_found'})
    check('v44: X صفحة 200 بشكل مش مفهوم → blocked (تحدّي غالبًا) مش حكم',
          B.cc_check_x('weirdx', fetch=F) == {'state': 'blocked'})

    # ================================================ الميزان ==
    out = B.cc_score(B.cc_check_github('torvalds', fetch=F)['profile'],
                     'torvalds', now=NOW)
    check('v44: ميزان torvalds → 🟢 بمجموع +10 و6 إشارات مسجلة',
          out['band'] == 'green' and out['score'] == 10 and out['scored'] == 6, out)
    check('v44: ميزان torvalds: مفيش إشارة بايو (فاضي فاتخطى — مش سالب)',
          all('البايو' not in s['label'] for s in out['signals']))
    fake = {'created': date(2026, 11, 19), 'followers': 0,
            'following': 900, 'posts': 0, 'posts_label': 'فيديوهات',
            'bio': None, 'website': None, 'name': None,
            'verified': None, 'avatar_default': None, 'private': None,
            'extra': False}
    out = B.cc_score(fake, 'newuser77777', now=NOW)
    check('v44: ميزان حساب طازة فاضي بينتهي بأرقام → 🔴',
          out['band'] == 'red' and out['score'] <= 1, out)
    check('v44: نسبة المتابعة بتتخطى لما المتابِعون صفر (مش بتتقسم على صفر)',
          all('نسبة المتابعة' not in s['label'] for s in out['signals']))
    check('v44: إشارة نمط الاسم السالبة ظهرت (5 أرقام أخيرة)',
          any('شكل اسم المستخدم' in s['label'] and s['points'] == -1
              for s in out['signals']))
    only_age = dict(fake, created=date(2010, 1, 1), followers=None,
                    following=None, posts=None)
    out = B.cc_score(only_age, 'oldtimer', now=NOW)
    check('v44: إشارة واحدة بس (العمر) → ⚪ غير كافية مهما كانت قوية',
          out['band'] == 'insufficient' and out['scored'] == 1, out)
    edge = dict(fake, created=date(2021, 11, 30), followers=10000,
                following=10000, posts=50, bio='أهلًا', posts_label='x')
    out = B.cc_score(edge, 'edgeuser', now=NOW)
    sig = {s['label']: s['points'] for s in out['signals']}
    check('v44: حدود الميزان بالحرف: عمر 1825 يوم +3 و10k متابع +3 و50 منشور +2',
          sig.get('📅 عمر الحساب') == 3 and sig.get('👥 المتابِعون') == 3
          and [v for k, v in sig.items() if k.startswith('📣')] == [2], sig)
    priv = dict(fake, created=date(2020, 1, 1), followers=500,
                following=100, posts=20, private=True,
                posts_label='فيديوهات')
    out = B.cc_score(priv, 'privuser', now=NOW)
    psig = [s for s in out['signals'] if 'الخصوصية' in s['label']]
    check('v44: الحساب الخاص إشارة معلومات بس (points=None ومش في العدّاد)',
          len(psig) == 1 and psig[0]['points'] is None
          and out['scored'] == len([s for s in out['signals']
                                    if s['points'] is not None]))
    out = B.cc_score(dict(fake, created=date(2020, 1, 1), followers=500,
                          following=100, posts=20, verified=False,
                          posts_label='x'), 'plainuser', now=NOW)
    check('v44: غياب علامة التوثيق مش سالب (مفيش إشارة توثيق أصلًا)',
          all('التوثيق' not in s['label'] for s in out['signals']))

    # ================================================ الصياغة ==
    txt = B.cc_format_result('tiktok',
                             'tiktok', B.cc_check_tiktok('tiktok', fetch=F),
                             now=NOW)
    check('v44: نتيجة TikTok: الحكم 🟢 والإشارات بقيمها والتنبيهات الصادقة',
          '🟢 مؤشرات قوية' in txt and '97,200,000' in txt
          and 'مش إثبات هوية' in txt and 'الحساب الجديد مش معناه مزيف' in txt)
    txt = B.cc_format_result('x', 'elonmusk',
                             B.cc_check_x('elonmusk', fetch=F), now=NOW)
    check('v44: نتيجة X: 🟡 وسطر صادق إن العدادات مش معروضة علنيًا',
          '🟡 مؤشرات مختلطة' in txt and 'مش معروضة' in txt
          and 'مش داخلة في التقييم' in txt)
    txt = B.cc_format_result('github', 'ghostzzz', {'state': 'not_found'})
    check('v44: صياغة not_found: مفيش حساب يتقيّم ومفيش حكم مصداقية',
          'مش موجود' in txt and 'الحكم:' not in txt)
    txt = B.cc_format_result('github', 'blockedgh', {'state': 'blocked'})
    check('v44: صياغة blocked: «المصدر حجب الفحص» ومش حكم على الحساب',
          'حجب الفحص' in txt and 'مش حكم على الحساب' in txt
          and 'الحكم:' not in txt)
    txt = B.cc_format_result('github', 'errgh', {'state': 'error'})
    check('v44: صياغة error: تعذّر صريح ومفيش حكم',
          'تعذّر إكمال الفحص' in txt and 'الحكم:' not in txt)
    txt = B.cc_manual_text('instagram', 'nasa')
    check('v44: حالة Instagram اليدوية: السبب الصادق + الرابط + إرشادات',
          'مش متاح للمنصة دي' in txt and 'تسجيل الدخول' in txt
          and 'https://www.instagram.com/nasa/' in txt
          and 'مفيش أي استخدام لحسابك' in txt)
    txt = B.cc_manual_text('facebook', 'zuck')
    check('v44: حالة Facebook اليدوية: التحويل للدخول + الرابط + إرشادات',
          'تسجيل الدخول' in txt and 'https://www.facebook.com/zuck' in txt)

    # ================================================= التنفيذ ==
    reset()
    calls = []
    B.run_credcheck(CHAT, OWNER, 'https://github.com/torvalds',
                    fetch=make_fetch(calls))
    all_text = '\n'.join(texts())
    check('v44: تنفيذ كامل من رابط: نتيجة GitHub بالحكم في الرسالة نفسها',
          'فحص مصداقية حساب عام' in all_text and '🟢 مؤشرات قوية' in all_text
          and '333,684' in all_text)
    reset()
    calls = []
    B.run_credcheck(CHAT, OWNER, 'instagram: nasa', fetch=make_fetch(calls))
    check('v44: Instagram → حالة يدوية وصفر نداءات شبكة (مفيش عميل أصلًا)',
          calls == [] and any('مش متاح للمنصة دي' in t for t in texts()), calls)
    reset()
    B.run_credcheck(CHAT, OWNER, 'torvalds', fetch=F)
    check('v44: اسم من غير منصة → شرح والجلسة لسه مستنية',
          any('من غير منصة' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'credinput')
    reset()
    B.start_credcheck(CHAT, OWNER)
    check('v44: بدء الفحص: جلسة credinput ورسالة بالمنصات المدعومة وحالاتها',
          B.sessions.get(OWNER, {}).get('await') == 'credinput'
          and any('GitHub' in t and 'Instagram' in t for t in texts()))
    reset()
    # handle_command/handle_message بينادوا run_credcheck من غير
    # fetch — بنقفل الفاحصات على الـ fetch المزيف عشان التدفق
    # يتعزل عن الشبكة وبوابة بيئة البناء (نفس عزل باقي الاختبارات).
    for _p, _fn in (('github', B.cc_check_github),
                    ('tiktok', B.cc_check_tiktok),
                    ('x', B.cc_check_x)):
        B._CC_CHECKERS[_p] = (lambda fn: (lambda u, fetch=None:
                                          fn(u, fetch=F)))(_fn)
    B.handle_command(CHAT, OWNER, '/credcheck https://x.com/elonmusk')
    check('v44: /credcheck <رابط X> → فحص فوري ونتيجة جزئية صادقة',
          any('🟡 مؤشرات مختلطة' in t for t in texts()))
    reset()
    B.handle_command(CHAT, OWNER, '/credcheck')
    check('v44: /credcheck من غير وسيط → جلسة انتظار',
          B.sessions.get(OWNER, {}).get('await') == 'credinput')
    reset()
    B.sessions[OWNER] = {'await': 'credinput'}
    B.handle_message(CHAT, OWNER, 'tiktok: tiktok')
    check('v44: إدخال أثناء الانتظار → نتيجة والجلسة اتقفلت',
          any('🟢 مؤشرات قوية' in t for t in texts())
          and OWNER not in B.sessions)
    reset()
    B.start_credcheck(CHAT, OWNER)
    B.start_credcheck(CHAT, OTHER)
    B.run_credcheck(CHAT, OTHER, 'كلام فاضي من غير منصة', fetch=F)
    check('v44: عزل مستخدمين: جلسة OWNER متلمستش من تشغيل OTHER',
          B.sessions.get(OWNER, {}).get('await') == 'credinput'
          and B.sessions.get(OTHER, {}).get('await') == 'credinput')

    # ============================================ بوابة SSRF ==
    raised = None
    try:
        B._cc_http_get('https://127.0.0.1/admin')
    except Exception as e:
        raised = type(e).__name__
    check('v44: جلب لمضيف بره قائمة المنصات (127.0.0.1) بيترفض قبل أي اتصال',
          raised == '_CcFail', raised)
    raised = None
    try:
        B._cc_http_get('https://evil.example.com/x')
    except Exception as e:
        raised = type(e).__name__
    check('v44: جلب لمضيف غريب (evil.example.com) بيترفض قبل أي اتصال',
          raised == '_CcFail', raised)
    real_guard = B._gr_guard
    B._gr_guard = lambda host, resolver=None: (None, 'blocked')
    raised = None
    try:
        B._cc_http_get('https://api.github.com/users/torvalds')
    except Exception as e:
        raised = getattr(e, 'args', ('',))[0]
    check('v44: بوابة SSRF رافضة (عنوان غير عام) → الجلب بيقف بـ guard',
          raised == 'guard', raised)

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getcode(self):
            return 200

        def read(self, n=-1):
            return b'{"ok": true}'

    class _FakeOpener:
        def open(self, req, timeout=None):
            return _FakeResp()

    real_opener = B._CC_OPENER
    B._gr_guard = lambda host, resolver=None: (['93.184.216.34'], None)
    B._CC_OPENER = _FakeOpener()
    got = B._cc_http_get('https://api.github.com/users/torvalds')
    check('v44: بوابة عابرة + فاتح سليم → (200, الجسم) من غير لمس الشبكة',
          got == (200, b'{"ok": true}'), got)
    B._CC_OPENER = real_opener
    B._gr_guard = real_guard
    handler = B._CcRedirect()
    raised = None
    try:
        handler.redirect_request(None, None, 302, 'Found', {},
                                 'https://evil.example.com/steal')
    except Exception as e:
        raised = type(e).__name__
    check('v44: تحويلة لمضيف بره القائمة بتترفض', raised == '_CcFail', raised)
    raised = None
    try:
        handler.redirect_request(None, None, 302, 'Found', {},
                                 'file:///etc/passwd')
    except Exception as e:
        raised = type(e).__name__
    check('v44: تحويلة لسكيم غير http(s) بتترفض', raised == '_CcFail', raised)
    B._gr_guard = lambda host, resolver=None: (['93.184.216.34'], None)
    req = handler.redirect_request(
        urllib.request.Request('https://x.com/a'), None, 302,
        'Found', {}, 'https://www.tiktok.com/@tiktok')
    check('v44: تحويلة لمضيف منصة تاني في القائمة + بوابة عابرة → بتعدي',
          req is not None and req.full_url == 'https://www.tiktok.com/@tiktok')
    B._gr_guard = real_guard

    # ================================================= التوصيلات ==
    check('v44: /credcheck موجود في نص المساعدة', '/credcheck' in B.HELP)
    id_items = B.SEC_ACT['identity']
    check('v44: بطاقة «🔍 فحص مصداقية حساب عام» في قسم الهوية وبتشاور على /credcheck',
          any(lbl == '🔍 فحص مصداقية حساب عام' and kind == 'cmd'
              and val == '/credcheck' for lbl, (kind, val) in id_items))
    idx_dc = [i for i, (_l, v) in enumerate(id_items)
              if v == ('cmd', '/dircheck')][0]
    idx_cc = [i for i, (_l, v) in enumerate(id_items)
              if v == ('cmd', '/credcheck')][0]
    check('v44: بطاقة المصداقية جنب «فحص الظهور في الأدلة» (بعدها مباشرة)',
          idx_cc == idx_dc + 1, (idx_dc, idx_cc))
    check('v44: نص قسم الهوية بيشرح فحص المصداقية وحالات منصاته',
          'فحص مصداقية حساب عام' in B.SEC_TEXT['identity']
          and 'مش إثبات هوية' in B.SEC_TEXT['identity'])
    reset()
    cb = {'id': 'cbq', 'data': 's:t:identity:%d' % idx_cc,
          'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    check('v44: زرار البطاقة في القسم بيبدأ الفحص (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'credinput')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v44: مضيفات Instagram/Facebook مش في قائمة جلب المنصات المغلقة',
          'instagram.com' not in B.CC_ALLOWED_HOSTS
          and 'facebook.com' not in B.CC_ALLOWED_HOSTS
          and 'www.instagram.com' not in B.CC_ALLOWED_HOSTS)
    v44_sec = src.split('«فحص مصداقية حساب عام» (v44)')[1].split(
        '«اشرح CVE» (v18)')[0]
    code_only = '\n'.join(l for l in v44_sec.split('\n')
                          if not l.strip().startswith('#'))
    check('v44: كود قسم v44 مفيهوش أي endpoint واجهات لإنستجرام/فيسبوك',
          'web_profile_info' not in code_only
          and 'graph.facebook' not in code_only
          and 'i.instagram.com' not in code_only
          and 'instagram.com/api' not in code_only
          and 'facebook.com/v19' not in code_only
          and set(B._CC_CHECKERS) == {'github', 'tiktok', 'x'})
    reset()
    calls = []
    B.run_credcheck(CHAT, OWNER, 'facebook: zuck', fetch=make_fetch(calls))
    check('v44: Facebook → حالة يدوية وصفر نداءات شبكة (مفيش عميل أصلًا)',
          calls == [] and any('مش متاح للمنصة دي' in t for t in texts()), calls)
    check('v44: عينة جدار انستجرام الحقيقية مفيهاش أي بيانات بروفايل (سبب غياب العميل)',
          b'edge_followed_by' not in IG_WALL and b'biography' not in IG_WALL
          and b'"username"' not in IG_WALL)
    check('v44: قسم v44 بيستخدم بوابة v22 نفسها (_gr_guard) مش بوابة منفصلة',
          '_gr_guard' in v44_sec and '_ip_blocked' not in v44_sec)
    check('v44: مفيش أي منطق ادعاء هوية في القسم (لا تأكيد ملكية حساب لشخص)',
          'صاحب الحساب هو' not in v44_sec and 'بيثبت إنه' not in v44_sec)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v44: كلها عدّت ✅')
