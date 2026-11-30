#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nightwatch_run.py — مشغّل «الحارس الليلي» الأسبوعي (v29).

الاستخدام (من nightwatch.yml — جدول أسبوعي الأحد 02:17 UTC):
    python3 nightwatch_run.py <nightwatch.json>

بيقرا قائمة الحارس من nightwatch.json (من برانش intel-data —
التسجيل بيتم من وظيفة nightwatch في scan.yml). لو الحارس موقوف
أو القائمة فاضية بيخرج بصمت (مفيش أي طلبات ولا رسايل). لو
مفعّل: بيبعت رسالة بداية واحدة للمالك، وبعدين لكل دومين مسجل
(لحد 5) بيبعت طلب workflow_dispatch لـ scan.yml بأداة full —
بنفس التوقيع اللي البوت بيوقّع بيه بالحرف — وبيستنى 60 ثانية
بين الدومينات عشان التشغيلات ما تتصادمش. كل فحص بيجري بعدها
بالمسار العادي بتاع scan.yml وبيبعت نتائجه لتيليجرام بنفسه.

التوقيع (النسخ الدقيق مقصود ومتحقق منه باختبار تطابق مع
bot.py في tests/test_v29.py): scan.yml بيتحقق إن
sig = HMAC-SHA256(SCAN_KEY, "tool|domain|chat|ts") بصيغة hex
وإن عمر الطلب ≤ 900 ثانية — فالمشغّل بيوقّع وقت الإرسال نفسه
بمفتاح SCAN_KEY اللي في أسرار الريبو (نفس قيمة البوت).

البيئة: SCAN_KEY (سر الريبو) + GITHUB_TOKEN (توكن التشغيلة —
صلاحية actions: write من nightwatch.yml) + GITHUB_REPOSITORY
(بيتظبط تلقائيًا في Actions) + TELEGRAM_TOKEN + OWNER_CHAT_ID
(أسرار الريبو). غياب أي حاجة لازمة = خروج من غير إرسال ورسالة
خطأ في اللوج بس (مفيش قناة مضمونة يتبعت عليها تنبيه أصلًا).

حدود صادقة: الفحوص الأسبوعية بتستهلك دقايق Actions (الريبو
عام فالدقايق مجانية حاليًا). حالة اعتماد الدومينات عايشة في
قاعدة بيانات البوت على Render ومش متاحة هنا — القائمة
المسجلة اتبنت من دومينات معتمدة وقت التسجيل، وتحديثها أو
إيقافها من /nightwatch في أي وقت.
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (load_watch — نفس قارئ ملفات المتابعة)
import nightwatch_track  # noqa: E402  (registered/MAX_DOMAINS)

API = 'https://api.github.com'
STAGGER_SECONDS = 60  # بين كل دومين واللي بعده — توزيع الحمل
MAX_DOMAINS = nightwatch_track.MAX_DOMAINS


def sign(scan_key, tool, domain, chat_id, ts, profile=None):
    """توقيع طلب الفحص — نسخ حرفي لمنطق التوقيع في bot.py
    (dispatch): HMAC-SHA256 بمفتاح SCAN_KEY وhexdigest.
    v79: وضع full بيوقّع بخمس خانات 'tool|domain|chat|ts|profile'
    (البروفايل جوه التوقيع، والافتراضي standard) — المشغّل ده
    بيبعت full بس، فلازم يمشي على العقد الجديد وإلا scan.yml
    هيرفض جولاته الأسبوعية. أي تغيير هنا بيكسر التحقق في
    scan.yml — اختبار التطابق في test_v29 بيحرسه."""
    if tool == 'full':
        prof = profile or 'standard'
        return hmac.new(
            scan_key.encode(),
            ('%s|%s|%s|%s|%s' % (tool, domain, chat_id, ts, prof)).encode(),
            hashlib.sha256).hexdigest()
    return hmac.new(
        scan_key.encode(),
        ('%s|%s|%s|%s' % (tool, domain, chat_id, ts)).encode(),
        hashlib.sha256).hexdigest()


def sign2(scan_key, tool, domain, chat_id, ts, profile=None,
          hosts_csv='', wapiti_active='off', wapiti_auth=''):
    """توقيع السلامة المستقل sig2 — نسخ حرفي لعقد bot.py
    (sensitive_sig) من v80.1: بيغطي المدخلات الحساسة اللي بره
    التوقيع الأساسي (hosts وwapiti_active) بنفس الصيغة
    'sig2|tool|domain|chat|ts[|profile]|hosts|wapiti|auth'.
    المشغّل بيبعت hosts فاضية وwapiti مقفول وعلامة تصريح
    فاضية دايمًا، فتوقيعه ثابت ومعروف."""
    parts = ['sig2', tool, domain, str(chat_id), str(ts)]
    if tool == 'full':
        parts.append(profile or 'standard')
    parts += [hosts_csv or '', wapiti_active or 'off', wapiti_auth or '']
    return hmac.new(
        scan_key.encode(), '|'.join(parts).encode(),
        hashlib.sha256).hexdigest()


def build_dispatch(repo, domain, chat_id, scan_key, ts):
    """(مسار API, حمولة JSON) لطلب workflow_dispatch بتاع
    scan.yml بأداة full لدومين واحد — نفس حمولة bot.dispatch
    بالحرف (بما فيها مدخل profile من v79 وsig2 من v80.1)."""
    ts = str(ts)
    payload = {'ref': 'main',
               'inputs': {'tool': 'full', 'domain': domain,
                          'chat': str(chat_id), 'ts': ts,
                          'sig': sign(scan_key, 'full', domain,
                                      chat_id, ts),
                          'profile': 'standard',
                          # v80: نفس عقد البوت بالحرف — وحدات
                          # Wapiti النشطة مقفولة دايمًا من المشغّل
                          'wapiti_active': 'off',
                          # v80: المشغّل ملوش وصول لقاعدة اعتمادات
                          # البوت — نطاقه الأبيكس بس (fail-closed)
                          'hosts': '',
                          # v80.1: توقيع سلامة المدخلات الحساسة
                          # بنفس عقد البوت (hosts فاضية + off)
                          'sig2': sign2(scan_key, 'full', domain,
                                        chat_id, ts)}}
    return ('/repos/%s/actions/workflows/scan.yml/dispatches' % repo,
            payload)


def plan(watch):
    """الدومينات اللي هتتفحص في الجولة دي: المسجلة والمفعّلة
    بس، بسقف MAX_DOMAINS. موقوف/فاضي = قائمة فاضية = صمت."""
    enabled, domains = nightwatch_track.registered(watch)
    if not enabled:
        return []
    return domains[:MAX_DOMAINS]


def _post_json(url, payload, headers=None):
    """POST JSON بـ urllib — بيرجع كود الحالة. الافتراضي بتاع
    التشغيل الحقيقي؛ الاختبارات بتستبدله ببديل ملتقط."""
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode('utf-8'), method='POST',
        headers={'Content-Type': 'application/json',
                 **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def run(watch_path, env=None, post=None, sleeper=None, now=None):
    """جولة الحارس الليلي. بيرجع عدد الفحوصات اللي اتبعتت بنجاح.

    post بديل للاختبارات: دالة (url, payload, headers) → كود حالة.
    sleeper/now بدائل للاختبارات برضه (النوم والتوقيت)."""
    env = os.environ if env is None else env
    post = _post_json if post is None else post
    sleeper = time.sleep if sleeper is None else sleeper
    now = (lambda: int(time.time())) if now is None else now
    watch = leak_track.load_watch(watch_path)
    domains = plan(watch)
    if not domains:
        print('nightwatch: disabled or nothing registered — quiet exit')
        return 0
    scan_key = (env.get('SCAN_KEY') or '').strip()
    token = (env.get('GITHUB_TOKEN') or env.get('GH_TOKEN') or '').strip()
    repo = (env.get('GITHUB_REPOSITORY') or '').strip()
    tg = (env.get('TELEGRAM_TOKEN') or '').strip()
    chat = (env.get('OWNER_CHAT_ID') or '').strip()
    missing = [n for n, v in (('SCAN_KEY', scan_key),
                              ('GITHUB_TOKEN', token),
                              ('GITHUB_REPOSITORY', repo),
                              ('OWNER_CHAT_ID', chat)) if not v]
    if missing:
        print('nightwatch: missing env (%s) — cannot dispatch'
              % ', '.join(missing), file=sys.stderr)
        return 0
    if tg:
        try:
            post('https://api.telegram.org/bot%s/sendMessage' % tg,
                 {'chat_id': chat,
                  'text': '🌙 الحارس الليلي بدأ فحصه الأسبوعي لـ %d '
                          'دومين — فحص شامل لكل دومين، والنتائج '
                          'هتوصل هنا تباعًا.' % len(domains)})
        except Exception as e:
            print('nightwatch: start message failed: %s' % e,
                  file=sys.stderr)
    headers = {'Authorization': 'Bearer %s' % token,
               'Accept': 'application/vnd.github+json',
               'X-GitHub-Api-Version': '2022-11-28'}
    sent = 0
    for i, d in enumerate(domains):
        if i:
            sleeper(STAGGER_SECONDS)
        path, payload = build_dispatch(repo, d, chat, scan_key, now())
        try:
            st = post(API + path, payload, headers)
        except Exception as e:
            print('nightwatch: dispatch %s failed: %s' % (d, e),
                  file=sys.stderr)
            continue
        if st in (200, 201, 204):
            sent += 1
        else:
            print('nightwatch: dispatch %s -> HTTP %s' % (d, st),
                  file=sys.stderr)
    print('nightwatch: dispatched %d/%d full scans'
          % (sent, len(domains)))
    return sent


def main(argv):
    if len(argv) != 2:
        print('usage: nightwatch_run.py <nightwatch.json>',
              file=sys.stderr)
        return 2
    run(argv[1])
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
