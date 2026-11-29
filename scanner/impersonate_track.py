#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
impersonate_track.py — «مراقبة انتحال أسماء المستخدم» (v32):
تنبيهات بحساب جديد بيظهر بنفس أسماء مستخدم المالك نفسه (الأسماء
اللي بيبعتها بنفسه بس).

الاستخدام:
    python3 impersonate_track.py register <names-target> <impersonate-watch.json> <status.txt> <results-dir>
    python3 impersonate_track.py check    <impersonate-watch.json> <out-dir> <results-dir>
    python3 impersonate_track.py status   <impersonate-watch.json>

- results-dir: مجلد فيه مجلد فرعي لكل اسم مستخدم باسمه، جواه
  مخرجات الجامعين الخام زي ما وظيفة identity بتنتجها بالظبط:
  sherlock.txt (stdout بتاع sherlock --print-found)،
  maigret.json (تقرير maigret --json simple)، social.json
  (مخرجات social-analyzer --output json). الجامعين بيشتغلوا
  في الـ workflows (وظيفة impersonate في scan.yml للتسجيل،
  وimpersonate-weekly.yml للفحص الأسبوعي) — السكربت ده
  بيحلّل ويفاضل بس، ومبيشغّلش أدوات بنفسه.
- register: بيستدعى من وظيفة impersonate في scan.yml لما
  المالك يدوس «📌 تأكيد + تتبّع الأسماء». الهدف القانوني
  names:<اسم>|<اسم>|... (لحد 5 — نفس صيغة v31). التسجيل
  بيزرع خط الأساس فورًا من مخرجات الجامعين الحالية: مجموعة
  روابط الحسابات الظاهرة لكل اسم — فأول تشغيلة صامتة
  بالكامل، والتنبيه بعد كده عن حسابات جديدة بس. اسم فشل
  جمعه وقت الزرع بيتحفظ «لسه متزرعش» وأول فحص أسبوعي
  ناجح بيزرعه بصمت (نفس حماية v31 من سيل كاذب).
- check: بيستدعى من impersonate-weekly.yml (التلات
  07:19 UTC): بيحلّل مخرجات الجامعين الطازة لكل اسم وبيكتب
  out/alerts.txt بالحسابات الجديدة بس + out/impersonate-
  watch.json بخط الأساس المحدّث (اتحاد القديم والجديد —
  حساب اختفى من نتائج أسبوع ورجع مبيتكررش تنبيهه). مفيش
  جديد = ملف تنبيهات فاضي = صمت. فشل الجمع لاسم معيّن
  (مفيش ولا ملف جامع، أو ملف JSON تالف) = أساس الاسم ده
  بيفضل زي ما هو بالحرف.

البابارات: نفس منطق محوّلات summarize.py بالحرف
(convert_sherlock / convert_maigret / convert_socialanalyzer
اللي فحص الهوية بيستخدمها) — نفس الصيغ الحقيقية، والاختبارات
بتتحقق منها على نفس العينات الحقيقية الملتقطة في
tests/samples (sherlock.txt / maigret.json / social.json).
تطبيع الروابط للمفاضلة: sherlock بيطبع www.github.com
وmaigret بيطبع github.com من غير www — تطبيع (شيل
http(s):// وwww. و/ الأخيرة وتوحيد حالة حروف المضيف)
بيمنع «حساب جديد» كاذب لنفس الحساب بصيغتين.

الصدق في النطاق: التغطية = مصادر فحص الهوية العلنية بس
(Sherlock + Maigret + Social-Analyzer). حساب جديد بنفس
الاسم مش إثبات انتحال أبدًا — ممكن يكون صدفة أو شخص تاني
بنفس الاسم أو حساب المالك نفسه على موقع جديد — التنبيه
بيقول «راجعها» بالنص ده.
"""
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak_track  # noqa: E402  (إعادة استخدام load_watch/save_watch)

# قراءة/كتابة ملف المتابعة: دوال leak_track نفسها بالحرف (إعادة
# استخدام حقيقي — name_track.py عمل كده في v31).
load_watch = leak_track.load_watch
save_watch = leak_track.save_watch

MAX_USERNAMES = 5         # سقف أسماء المستخدم — مكتوب في بطاقة /impersonate
MAX_ALERTS_PER_USER = 10  # سقف الحسابات المعروضة في تنبيه أسبوعي واحد لكل اسم
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{2,40}$')  # نفس مدقق الهوية/البوت
COLLECTOR_FILES = ('sherlock.txt', 'maigret.json', 'social.json')
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m|\x1b\]8;;[^\x07\x1b]*(?:\x07|\x1b\\)')
_SHERLOCK_RE = re.compile(r'^\[\+\]\s+([^:]+):\s+(https?://\S+)')


# --------------------------------------------------------- التطبيع --
def normalize_url(url):
    """مفتاح مفاضلة ثابت لرابط حساب: من غير بروتوكول، مضيف
    بحروف صغيرة ومن غير www. في الأول، ومسار من غير / أخيرة.
    الغرض الوحيد: نفس الحساب بصيغ كتابة مختلفة من جامعين
    مختلفين (أو من نفس الجامع عبر الأسابيع) يفضل حساب واحد."""
    u = (url or '').strip()
    if not u:
        return ''
    p = urllib.parse.urlsplit(u if '://' in u else 'https://' + u)
    host = (p.hostname or '').lower()
    if host.startswith('www.'):
        host = host[len('www.'):]
    path = (p.path or '').rstrip('/')
    return host + path


def _site_from_url(url):
    """اسم موقع تقريبي من المضيف لروابط social-analyzer (مخرجاته
    مفيهاش اسم موقع — الرابط بس): أول جزء من المضيف المطبّع."""
    host = normalize_url(url).split('/')[0]
    return host.split('.')[0].capitalize() if host else ''


# --------------------------------------------------- بارسرات الجامعين --
def parse_sherlock(text):
    """Sherlock stdout: سطور '[+] <Site>: <url>' للحسابات الموجودة
    (نفس تعبير convert_sherlock في summarize.py)."""
    out = []
    for line in _ANSI_RE.sub('', text or '').splitlines():
        m = _SHERLOCK_RE.match(line.strip())
        if m:
            out.append({'site': m.group(1).strip(),
                        'url': m.group(2).strip()})
    return out


def parse_maigret(data):
    """Maigret --json simple: قاموس {site: {status, url_user, ...}} —
    المواقع اللي حالتها Claimed أو HTTP بتاعها 2xx بس (نفس منطق
    convert_maigret في summarize.py — الحالة ممكن تيجي قاموس
    جواه status أو سلسلة)."""
    out = []
    if not isinstance(data, dict):
        return out
    for site, info in data.items():
        if not isinstance(info, dict):
            continue
        url = info.get('url_user') or info.get('url') or ''
        hs = str(info.get('http_status') or '')
        if url and (hs.startswith('2')
                    or 'Claimed' in str(info.get('status') or '')):
            out.append({'site': site, 'url': url.strip()})
    return out


def parse_social(data):
    """social-analyzer --output json: {detected: [{link, ...}]}
    (نفس منطق convert_socialanalyzer في summarize.py)."""
    out = []
    if not isinstance(data, dict):
        return out
    for d in data.get('detected') or []:
        if not isinstance(d, dict):
            continue
        link = (d.get('link') or '').strip()
        if link:
            out.append({'site': _site_from_url(link), 'url': link})
    return out


def _read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read()
    except Exception:
        return None


def collect_dir(dirpath):
    """تحليل مخرجات الجامعين في مجلد اسم واحد → نتيجة موحدة.

    بيرجع {'status': 'ok'/'error', 'accounts': [...]}:
    - 'ok' = جامع واحد على الأقل اشتغل (ملفه موجود)، والـ
      JSONات الموجودة كلها سليمة التحليل. الحسابات مدمجة
      وملغي تكرارها بمفتاح الرابط المطبّع (الأسبقية لترتيب
      COLLECTOR_FILES — sherlock الأول لأنه بيطبع اسم الموقع
      الرسمي، وsocial أخيرًا لأن اسمه مستنتج من المضيف).
    - 'error' = المجلد مش موجود، أو ولا ملف جامع موجود
      (الجمع كله فشل/متشغّلش)، أو ملف JSON موجود لكن تالف
      (تحليل جزئي ممكن يزرع أساس ناقص ويعمل تنبيهات كاذبة
      بعدين — فبيتعامل كفشل جامع صريح)."""
    if not dirpath or not os.path.isdir(dirpath):
        return {'status': 'error', 'accounts': []}
    merged = {}
    ran = False
    raw = _read(os.path.join(dirpath, 'sherlock.txt'))
    if raw is not None:
        ran = True
        for a in parse_sherlock(raw):
            merged.setdefault(normalize_url(a['url']), a)
    for fname, parser in (('maigret.json', parse_maigret),
                          ('social.json', parse_social)):
        raw = _read(os.path.join(dirpath, fname))
        if raw is None:
            continue
        ran = True
        try:
            data = json.loads(raw)
        except Exception:
            return {'status': 'error', 'accounts': []}
        for a in parser(data):
            merged.setdefault(normalize_url(a['url']), a)
    if not ran:
        return {'status': 'error', 'accounts': []}
    accounts = [merged[k] for k in sorted(merged)]
    return {'status': 'ok', 'accounts': accounts}


def collect(username, results_root, collector=None):
    """جمع اسم واحد من results_root/<username> — collector بديل
    للاختبارات: دالة (username) → قاموس collect_dir."""
    if collector is not None:
        return collector(username)
    return collect_dir(os.path.join(results_root or '', username))


# ------------------------------------------------------ الهدف القانوني --
def parse_target(target):
    """فك الهدف القانوني بتاع وظيفة impersonate.

    names:<اسم>|<اسم>|... من 1 لـ MAX_USERNAMES اسم سليم
    بـ USERNAME_RE (نفس مدقق فحص الهوية) من غير تكرار
    (بترتيب الإرسال). أي صيغة تانية = None (الوظيفة بترفضها
    قبل ما توصل هنا — ده تحقق دفاعي تاني)."""
    t = (target or '').strip()
    if not t.startswith('names:'):
        return None
    names = [n.strip() for n in t[len('names:'):].split('|')]
    names = [n for n in names if n]
    if not names or len(names) > MAX_USERNAMES:
        return None
    if len(set(names)) != len(names):
        return None
    if any(not USERNAME_RE.match(n) for n in names):
        return None
    return names


# -------------------------------------------------------------- الأوضاع --
def register(target, watch_path, status_path, results_root, collector=None):
    """تسجيل أسماء المستخدم + زرع خط الأساس فورًا + كتابة حالة اللحظة.

    الزرع بيحفظ مجموعة الحسابات الظاهرة حاليًا لكل اسم (من
    مخرجات الجامعين اللي وظيفة التسجيل شغّلتها) فمفيش
    تنبيهات عن حسابات قديمة أبدًا. اسم فشل جمعه وقت الزرع
    بيتحفظ seeded=False: أول فحص أسبوعي ناجح هيزرعه بصمت
    بدل ما ينبّه عن كل اللي فات. التسجيل بيستبدل القائمة
    كلها (تاريخ since بيتحفظ للأسماء اللي كانت مسجلة).
    بيرجع عدد الأسماء المسجلة."""
    names = parse_target(target)
    if names is None:
        raise ValueError('هدف مراقبة انتحال غير صالح: %r' % (target,))
    watch = load_watch(watch_path)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = watch.get('watched') or {}
    watched = {}
    lines = ['🎭 اتسجلت مراقبة انتحال أسماء المستخدم — خط الأساس اتزرع دلوقتي:']
    for u in names:
        res = collect(u, results_root, collector)
        prev = old.get(u) or {}
        if res['status'] == 'ok':
            watched[u] = {'accounts': res['accounts'], 'seeded': True,
                          'since': prev.get('since') or now,
                          'updated': now}
            lines.append('• %s — %d حساب ظاهر حاليًا اتسجل كأساس '
                         '(مش هييجي تنبيه عنه)' % (u, len(res['accounts'])))
        else:
            watched[u] = {'accounts': [], 'seeded': False,
                          'since': prev.get('since') or now,
                          'updated': now}
            lines.append('• %s — الجامعين مردوش وقت التسجيل، '
                         'فالاسم ده هيتزرع بصمت في أول فحص '
                         'أسبوعي ناجح (من غير سيل تنبيهات)' % u)
    watch['watched'] = watched
    save_watch(watch_path, watch)
    lines.append('')
    lines.append('المتابعة أسبوعية (كل تلات حوالي 07:19 UTC): '
                 'تنبيه بس لو حساب جديد ظهر باسم من دول — '
                 'والصمت هو الطبيعي.')
    lines.append('المصادر: نفس مصادر فحص الهوية العلنية '
                 '(Sherlock وMaigret وSocial-Analyzer) — '
                 'حسابات ظاهرة في المصادر دي بس، ومش ضمان '
                 'تغطية كل المواقع.')
    lines.append('⚠️ حساب جديد بنفس الاسم مش إثبات انتحال: '
                 'ممكن يكون صدفة أو شخص تاني بنفس الاسم أو '
                 'حسابك انت على موقع جديد — التنبيه «راجعها» '
                 'مش «اتأكد إنه منتحل».')
    lines.append('أسماءك محفوظة في ملف المتابعة على برانش '
                 'intel-data الخاص بالريبو بس.')
    if status_path:
        with open(status_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    return len(names)


def _alert_lines(username, new_accounts):
    """أسطر تنبيه حسابات جديدة لاسم واحد (بسقف العرض + عدّ الباقي
    + تأطير الصدق الإلزامي: ظهور مش إثبات انتحال)."""
    lines = ['🎭 حساب جديد ظهر باسمك «%s»:' % username]
    for a in new_accounts[:MAX_ALERTS_PER_USER]:
        lines.append('• %s: %s' % (a.get('site') or 'موقع', a['url']))
    rest = len(new_accounts) - MAX_ALERTS_PER_USER
    if rest > 0:
        lines.append('…وكمان %d حساب جديد تاني الأسبوع ده '
                     '(اتسجلوا في الأساس ومش هيتكرر تنبيههم)' % rest)
    lines.append('راجعها: ممكن يكون انتحال أو صدفة أو شخص '
                 'تاني بنفس الاسم — ظهور حساب بنفس الاسم مش '
                 'إثبات انتحال.')
    lines.append('')
    return lines


def check(watch_path, out_dir, results_root, collector=None):
    """إعادة جمع كل اسم وكتابة التنبيهات + الأساس المحدّث.

    بيرجع إجمالي الحسابات الجديدة. alerts.txt فاضي لو مفيش
    جديد. اسم جمعه فشل: أساسه بيفضل زي ما هو بالحرف. اسم
    لسه متزرعش: أول نجاح بيزرعه بصمت. الأساس بعد كل فحص
    ناجح = اتحاد القديم والجديد بمفتاح الرابط المطبّع
    (مفيش تنبيه متكرر لحساب اختفى أسبوع ورجع)."""
    watch = load_watch(watch_path)
    os.makedirs(out_dir, exist_ok=True)
    alerts = []
    new_total = 0
    for u in sorted(watch['watched']):
        entry = watch['watched'][u]
        res = collect(u, results_root, collector)
        if res['status'] != 'ok':
            continue  # الجمع فشل — الأساس زي ما هو، من غير تنبيه كاذب
        current = {}
        for a in res['accounts']:
            current.setdefault(normalize_url(a['url']), a)
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        if not entry.get('seeded'):
            entry['accounts'] = [current[k] for k in sorted(current)]
            entry['seeded'] = True
            entry['updated'] = now
            continue  # زرع صامت — مفيش تنبيه عن الماضي أبدًا
        base = {}
        for a in entry.get('accounts') or []:
            if isinstance(a, dict) and a.get('url'):
                base.setdefault(normalize_url(a['url']), a)
        new_accounts = [a for k, a in current.items() if k not in base]
        if new_accounts:
            new_total += len(new_accounts)
            alerts.extend(_alert_lines(u, new_accounts))
        merged = dict(base)
        merged.update(current)
        entry['accounts'] = [merged[k] for k in sorted(merged)]
        entry['updated'] = now
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(alerts))
    save_watch(os.path.join(out_dir, 'impersonate-watch.json'), watch)
    return new_total


def main(argv):
    if len(argv) == 6 and argv[1] == 'register':
        n = register(argv[2], argv[3], argv[4], argv[5])
        print('impersonate-track register: %d usernames watched' % n)
        return 0
    if len(argv) == 5 and argv[1] == 'check':
        n = check(argv[2], argv[3], argv[4])
        print('impersonate-track check: %d new accounts' % n)
        return 0
    if len(argv) == 3 and argv[1] == 'status':
        watch = load_watch(argv[2])
        print(json.dumps(
            {u: {'seeded': bool(e.get('seeded')),
                 'baseline': len(e.get('accounts') or [])}
             for u, e in sorted((watch.get('watched') or {}).items())},
            ensure_ascii=False))
        return 0
    print('usage: impersonate_track.py register <target> '
          '<watch.json> <status.txt> <results-dir> | '
          'check <watch.json> <out-dir> <results-dir> | '
          'status <watch.json>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
