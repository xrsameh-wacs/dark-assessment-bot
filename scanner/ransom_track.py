#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ransom_track.py — رادار عصابات الفدية (v49).

الاستخدام:
    python3 ransom_track.py register <terms:a|b|c> <ransomwatch.json> <status.txt>
    python3 ransom_track.py check    <ransomwatch.json> <out-dir>

- register: بيستدعى من وظيفة ransom في scan.yml لما المالك
  يأكّد من البوت (/ransom): بيحفظ مصطلحات المتابعة (أسماءه
  ودوميناته اللي بعتها بنفسه) في ransomwatch.json على برانش
  intel-data وبيزرع خط الأساس من الظهور الحالي في قوائم
  ضحايا العصابات العلنية (ransomware.live) بصمت.
- check: بيستدعى من ransomwatch.yml الأسبوعي: بيعيد سؤال
  المصدر عن كل مصطلح، وبيكتب out/alerts.txt بالظهور الجديد
  بس + out/ransomwatch.json بخط الأساس المحدّث. مفيش
  جديد = ملف تنبيهات فاضي = صمت.

المصدر: ransomware.live — فهرس علني مجاني لمواقع تسريب
عصابات الفدية. البوت بيقرا الفهرس العلني بس: عمره ما بيفتح
موقع تسريب نفسه ولا بيحمّل أي بيانات مسرّبة ولا بيتواصل
مع أي عصابة بأي شكل. فشل المصدر (مش بيرد/رد مش JSON) =
التشغيلة بتعدي من غير تنبيه ومن غير ما تلمس خط الأساس —
مفيش تنبيه كاذب أبدًا.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request

API_URL = 'https://api.ransomware.live/v2/searchvictims/%s'
UA = {'User-Agent': 'dark-assessment-bot ransom watch (public leak-site index)'}

GUIDANCE = ('إيه ده معناه: اسمك/دومينك ظهر في قائمة ضحايا '
            'علنية عند عصابة فدية — ده ادعاء من العصابة نفسها '
            'على موقع تسريبها، وممكن يكون صحيح أو مبالغ أو '
            'حتى غلط هوية، فهو إشارة تحقيق مش حكم نهائي.\n'
            'تعمل إيه: (1) عامله كحادث حقيقي لحد ما يثبت '
            'العكس: افصل أي جهاز/سيرفر مشكوك فيه عن الشبكة، '
            '(2) متدفعش ومتتواصلش مع العصابة — الدفع مش '
            'بيضمن رجوع البيانات ولا حذفها وبيعرضك لمشاكل '
            'قانونية وعقوبات، (3) بلّغ الجهات المختصة واتواصل '
            'مع البنك لو فيه بيانات مالية، (4) حافظ على '
            'الأدلة (لوجات وصور) ومتفرمتش حاجة قبل فحص '
            'جنائي، (5) غيّر كلمات المرور من جهاز نضيف وفعّل '
            'التحقق بخطوتين.')


def now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def load_watch(path):
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get('watched'), dict):
            return d
    except Exception:
        pass
    return {'version': 1, 'updated': '', 'watched': {}}


def save_watch(path, data):
    data = dict(data)
    data['version'] = 1
    data['updated'] = now_iso()
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)


def fetch_json(url, timeout=30, fetcher=None):
    if fetcher is not None:
        return fetcher(url)
    try:
        req = urllib.request.Request(url, headers=dict(UA, Accept='application/json'))
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def victim_key(v):
    """مفتاح هوية ظهور: الضحية + العصابة + تاريخ النشر."""
    return '|'.join([str(v.get('victim') or v.get('post_title') or '').strip().lower(),
                     str(v.get('group_name') or '').strip().lower(),
                     str(v.get('published') or v.get('discovered') or '')[:10]])


def victim_line(v):
    name = v.get('victim') or v.get('post_title') or '؟'
    group = v.get('group_name') or '؟'
    date = (v.get('published') or v.get('discovered') or '')[:10]
    line = '• %s — عصابة: %s' % (name, group)
    if date:
        line += ' — اتنشر %s' % date
    if v.get('website'):
        line += ' — الموقع المذكور: %s' % v['website']
    return line


def search_term(term, fetcher=None):
    """بحث مصطلح في فهرس الضحايا العلني.

    بيرجع (قائمة ظهور, نجح؟) — الفشل بيتفرّق عن «مفيش
    ظهور» عشان الأساس ميتلمسش على عمًى."""
    data = fetch_json(API_URL % urllib.parse.quote(term, safe=''),
                      fetcher=fetcher)
    if isinstance(data, dict):
        data = data.get('results') or data.get('victims') or []
    if not isinstance(data, list):
        return [], False
    return [v for v in data if isinstance(v, dict)], True


def parse_terms(target):
    """الهدف القانوني terms:a|b|c → قائمة مصطلحات منضّفة."""
    if not target.startswith('terms:'):
        return []
    out = []
    for chunk in target[len('terms:'):].split('|'):
        t = ' '.join(chunk.split())
        if t and t not in out:
            out.append(t)
    return out[:5]


def register(target, watch_path, status_path, fetcher=None):
    """تسجيل مصطلحات وزرع خط الأساس من الظهور الحالي."""
    terms = parse_terms(target)
    watch = load_watch(watch_path)
    lines = []
    if not terms:
        lines.append('⚠️ مفيش مصطلحات سليمة في الطلب — التسجيل ما تمش.')
    for term in terms:
        victims, ok = search_term(term, fetcher=fetcher)
        keys = sorted({victim_key(v) for v in victims})
        old = watch['watched'].get(term) or {}
        watch['watched'][term] = {'seen': keys,
                                  'since': old.get('since') or now_iso(),
                                  'updated': now_iso(),
                                  'source_ok': ok}
        if ok:
            lines.append('📌 «%s» اتسجل للمتابعة الأسبوعية — خط '
                         'الأساس: %d ظهور حالي في قوائم الضحايا '
                         'العلنية (اتحفظ بصمت، مش هيجيلك تنبيه '
                         'عنهم).' % (term, len(keys)))
        else:
            lines.append('📌 «%s» اتسجل للمتابعة الأسبوعية — '
                         'بس مصدر ransomware.live مردش وقت '
                         'التسجيل، فخط الأساس فاضي مؤقتًا وأول '
                         'فحص أسبوعي ناجح هو اللي هيزرعه.'
                         % term)
    if terms:
        save_watch(watch_path, watch)
        lines.append('المتابعة كل اتنين حوالي 07:23 UTC — '
                     'الصمت هو الطبيعي، والتنبيه بييجي بس لو '
                     'ظهور جديد حصل.')
    with open(status_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    return len(terms)


def check(watch_path, out_dir, fetcher=None):
    """إعادة فحص المتابَعين وكتابة التنبيهات + الأساس المحدّث.

    بيرجع عدد الظهور الجديد. مصدر واقع عند مصطلح = المصطلح
    ده بيعدي بأساسه زي ما هو (مفيش تنبيه كاذب)."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for term in sorted(watch['watched']):
        entry = watch['watched'][term]
        victims, ok = search_term(term, fetcher=fetcher)
        if not ok:
            continue
        by_key = {victim_key(v): v for v in victims}
        base = set(entry.get('seen') or [])
        new_keys = sorted(set(by_key) - base)
        if new_keys:
            new_total += len(new_keys)
            alerts.append('🚨 ظهور جديد في قوائم ضحايا عصابات '
                          'الفدية بيطابق «%s»:' % term)
            for k in new_keys:
                alerts.append(victim_line(by_key[k]))
            alerts.append(GUIDANCE)
            alerts.append('')
        entry['seen'] = sorted(by_key)
        entry['updated'] = now_iso()
        entry['source_ok'] = True
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'ransomwatch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 5 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4])
        print('ransom register: %d terms' % n)
        return 0
    if len(argv) == 4 and argv[1] == 'check':
        n = check(argv[2], argv[3])
        print('ransom check: %d new appearances' % n)
        return 0
    print('usage: ransom_track.py register <terms:...> <watch.json> <status.txt> | '
          'check <watch.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
